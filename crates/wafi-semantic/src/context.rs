//! Request-surface context and cross-field correlation for semantic detection.
//!
//! Pure, I/O-free types that let callers (such as `wafi-modsec` or gateway
//! middlewares) pass HTTP surface metadata (URI path, query key/value, header,
//! cookie, JSON/form field, XML/raw body, and optional [`ContentKind`]) into
//! [`crate::Engine::detect_field`] and [`crate::Engine::detect_request`]
//! without breaking the stateless byte-slice [`crate::Engine::detect`] API.

use crate::profile::contains_ci;
use crate::{
    DetailedFinding, Engine, IncompleteInspection, InspectionReport, Language, LanguageSet, Tier,
};

const MAX_HPP_FIELDS_PER_NAME: usize = 8;
const MAX_HPP_JOINED_BYTES: usize = 4096;
const MAX_HPP_KEYS: usize = 128;

/// HTTP surface where a value was extracted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Surface {
    UriPath,
    QueryKey,
    QueryValue,
    Header,
    Cookie,
    JsonField,
    FormField,
    XmlBody,
    RawBody,
    Unknown,
}

/// Optional business content policy for a field (#166), letting sites tune
/// precision without weakening syntax analysers globally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ContentKind {
    /// Ordinary application parameter (default).
    #[default]
    Plain,
    /// URL or host:port parameter (enables bare `127.0.0.1:6379` / `localhost:8080` SSRF checks).
    Url,
    /// Rich HTML / CMS editor content (demotes benign embed tags like `<iframe>`).
    RichText,
    /// Technical documentation / code-snippet / ticket field (caps findings at `Tier::Low`).
    Code,
    /// Structured query API field (demotes standalone MongoDB `$gt`/`$regex`, standalone LDAP/XPath queries,
    /// while still blocking `$where`/code-exec/prototype pollution/SQL/Shell/SSTI/XXE).
    QueryDsl,
}

impl ContentKind {
    /// Parse a rule spelling: `plain`, `url`, `richtext` (`rich_text`),
    /// `code`, `querydsl` (`query_dsl`); case-insensitive.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "plain" => Some(Self::Plain),
            "url" => Some(Self::Url),
            "richtext" | "rich_text" => Some(Self::RichText),
            "code" => Some(Self::Code),
            "querydsl" | "query_dsl" => Some(Self::QueryDsl),
            _ => None,
        }
    }
}

/// Metadata describing a single inspected request field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldContext<'a> {
    pub surface: Surface,
    /// Optional field name (header name, query/form key, cookie name, or JSON key/path).
    pub name: Option<&'a str>,
    /// Optional Content-Type of the enclosing body or part.
    pub content_type: Option<&'a str>,
    /// Optional business content policy for this field.
    pub content_kind: ContentKind,
}

impl<'a> FieldContext<'a> {
    pub const fn new(surface: Surface) -> Self {
        Self {
            surface,
            name: None,
            content_type: None,
            content_kind: ContentKind::Plain,
        }
    }

    pub const fn with_name(mut self, name: &'a str) -> Self {
        self.name = Some(name);
        self
    }

    pub const fn with_content_type(mut self, content_type: &'a str) -> Self {
        self.content_type = Some(content_type);
        self
    }

    pub const fn with_content_kind(mut self, content_kind: ContentKind) -> Self {
        self.content_kind = content_kind;
        self
    }
}

/// A single request field (`context` + raw `value` bytes) for whole-request analysis.
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    pub context: FieldContext<'a>,
    pub value: &'a [u8],
}

impl<'a> Field<'a> {
    pub const fn new(surface: Surface, name: Option<&'a str>, value: &'a [u8]) -> Self {
        Self {
            context: FieldContext {
                surface,
                name,
                content_type: None,
                content_kind: ContentKind::Plain,
            },
            value,
        }
    }

    pub const fn with_content_kind(mut self, content_kind: ContentKind) -> Self {
        self.context.content_kind = content_kind;
        self
    }
}

/// A finding tied back to a specific field (or correlated HPP group) in a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldFinding {
    /// Index into the input `fields` slice (`None` when produced by HPP split-payload assembly).
    pub field_index: Option<usize>,
    pub surface: Surface,
    pub field_name: Option<String>,
    pub detail: DetailedFinding,
    /// True when produced via HTTP Parameter Pollution (duplicate-key assembly).
    pub from_hpp_assembly: bool,
}

/// Aggregated semantic verdict across all fields of an HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestVerdict {
    /// Highest effective tier across the request.
    pub effective_tier: Option<Tier>,
    /// True when cross-field correlation or HPP split-payload assembly contributed.
    pub correlated: bool,
    /// Individual field findings (plus any HPP-assembled findings), in deterministic order.
    pub findings: Vec<FieldFinding>,
    /// Any incomplete-inspection notices encountered across fields or HPP assembly (#158).
    pub incomplete: Vec<IncompleteInspection>,
}

/// A token from the subset of RFC 9110 `tchar` real transport headers use
/// (no quotes, backticks, `$`, `%`, `&`, `|`, which carry other languages).
fn is_plain_token(t: &[u8]) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'+' | b'*'))
}

/// `type/subtype` or `*/*` (RFC 9110 media-range without parameters, enforcing
/// RFC 6838 §4.2 alphanumeric start and rejecting `..` path traversal).
fn is_media_range(t: &[u8]) -> bool {
    let Some(slash) = t.iter().position(|&b| b == b'/') else {
        return false;
    };
    let lhs = &t[..slash];
    let rhs = &t[slash + 1..];
    if rhs.contains(&b'/') {
        return false;
    }
    let valid_part = |part: &[u8]| {
        part == b"*"
            || (is_plain_token(part)
                && part[0].is_ascii_alphanumeric()
                && !part.windows(2).any(|w| w == b".."))
    };
    valid_part(lhs) && valid_part(rhs)
}

/// RFC 4647 language-range: `*` or `1*8ALPHA *("-" 1*8alphanum)`.
fn is_language_range(t: &[u8]) -> bool {
    if t == b"*" {
        return true;
    }
    let mut first = true;
    for sub in t.split(|&b| b == b'-') {
        let ok = (1..=8).contains(&sub.len())
            && if first {
                sub.iter().all(u8::is_ascii_alphabetic)
            } else {
                sub.iter().all(u8::is_ascii_alphanumeric)
            };
        if !ok {
            return false;
        }
        first = false;
    }
    true
}

/// `token [ "=" token ]` (a Cache-Control or Pragma directive without quoted strings).
fn is_directive(t: &[u8]) -> bool {
    match t.iter().position(|&b| b == b'=') {
        Some(eq) => is_plain_token(&t[..eq]) && is_plain_token(&t[eq + 1..]),
        None => is_plain_token(t),
    }
}

/// RFC 9110 §12.4.2 quality value: `0` [`.` 0..=3 DIGIT] or `1` [`.` 0..=3 `0`].
fn is_qvalue(v: &[u8]) -> bool {
    match v {
        [b'0'] | [b'1'] => true,
        [b'0', b'.', rest @ ..] => rest.len() <= 3 && rest.iter().all(u8::is_ascii_digit),
        [b'1', b'.', rest @ ..] => rest.len() <= 3 && rest.iter().all(|&b| b == b'0'),
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum ParamRule {
    None,
    QOnly,
    Plain,
}

/// A `,`-separated list whose elements are `head *( OWS ";" OWS param )`.
fn list_conforms(value: &[u8], max_len: usize, head: fn(&[u8]) -> bool, params: ParamRule) -> bool {
    if value.len() > max_len {
        return false;
    }
    for element in value.split(|&b| b == b',') {
        let mut parts = element.split(|&b| b == b';');
        let first = parts.next().unwrap_or_default().trim_ascii();
        if !head(first) {
            return false;
        }
        for param in parts {
            let param = param.trim_ascii();
            let Some(eq) = param.iter().position(|&b| b == b'=') else {
                return false;
            };
            let k = &param[..eq];
            let v = &param[eq + 1..];
            match params {
                ParamRule::None => return false,
                ParamRule::QOnly => {
                    if !k.eq_ignore_ascii_case(b"q") || !is_qvalue(v) {
                        return false;
                    }
                }
                ParamRule::Plain => {
                    if !is_plain_token(k) || !is_plain_token(v) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Whether a transport header value parses in its own RFC grammar (#159, #112).
/// Only a value that parses completely skips the languages its grammar cannot
/// carry; any other value (`Accept-Language: ' UNION SELECT ...`,
/// `Accept: 1 UNION SELECT ...`, a quoted parameter) is inspected with every
/// enabled language. The header's name alone never turns a language off.
fn transport_header_conforms_to_rfc(name: &str, value: &[u8]) -> bool {
    if value.is_empty() {
        return true;
    }
    let is = |n: &str| name.eq_ignore_ascii_case(n);
    if is("accept") {
        list_conforms(value, 512, is_media_range, ParamRule::Plain)
    } else if is("accept-language") {
        list_conforms(value, 512, is_language_range, ParamRule::QOnly)
    } else if is("accept-encoding") || is("te") {
        list_conforms(value, 512, is_plain_token, ParamRule::QOnly)
    } else if is("connection") {
        list_conforms(value, 256, is_plain_token, ParamRule::None)
    } else if is("cache-control") || is("pragma") {
        list_conforms(value, 256, is_directive, ParamRule::None)
    } else if is("sec-fetch-mode") || is("sec-fetch-site") || is("sec-fetch-dest") {
        is_plain_token(value)
    } else if is("sec-fetch-user") {
        value == b"?1" || value == b"?0"
    } else if is("upgrade-insecure-requests") || is("dnt") {
        value == b"1" || value == b"0"
    } else if is("content-type") {
        value.len() <= 256
            && !value.contains(&b',')
            && list_conforms(value, 256, is_media_range, ParamRule::Plain)
    } else {
        false
    }
}

/// Compute the effective language bitset for a given [`FieldContext`] and raw `value`.
pub(crate) fn effective_languages(
    base: LanguageSet,
    ctx: &FieldContext<'_>,
    value: &[u8],
) -> LanguageSet {
    if ctx.surface == Surface::Header
        && let Some(name) = ctx.name
        && transport_header_conforms_to_rfc(name, value)
    {
        return base
            .without(Language::Path)
            .without(Language::Sql)
            .without(Language::Xml)
            .without(Language::XPath);
    }
    base
}

/// Apply optional [`ContentKind`] field policy to a finding (#166).
fn apply_content_kind_policy(
    mut detail: DetailedFinding,
    kind: ContentKind,
    min_tier: Tier,
) -> Option<DetailedFinding> {
    match kind {
        ContentKind::Plain | ContentKind::Url => {}
        ContentKind::Code => {
            detail.finding.tier = Tier::Low;
        }
        ContentKind::RichText => {
            // Editor content carries embeds and tracking handlers; a handler
            // with a dangerous call or sink stays.
            if detail.finding.construct == "xss.dangerous_tag"
                || (detail.finding.construct == "xss.event_handler"
                    && detail.finding.context == crate::xss::HANDLER_PAGE_CALL)
            {
                detail.finding.tier = Tier::Low;
            }
        }
        ContentKind::QueryDsl => {
            if matches!(
                detail.finding.construct,
                "nosql.operator_injection" | "ldap.filter_standalone" | "xpath.query_standalone"
            ) {
                detail.finding.tier = Tier::Low;
            }
        }
    }
    (detail.finding.tier >= min_tier).then_some(detail)
}

/// Fast check: does a parameter key contain genuinely structural attack syntax?
/// Avoids false triggers on ordinary `_` / `.` business names like `user_id` or `page.size` (#165).
fn key_has_structural_syntax(nb: &[u8]) -> bool {
    if nb.iter().any(|&b| {
        matches!(
            b,
            b'[' | b']' | b'$' | b'{' | b'<' | b'\'' | b'"' | b'(' | b';'
        )
    }) {
        return true;
    }
    if nb.windows(2).any(|w| w == b"__" || w == b"..") {
        return true;
    }
    nb.contains(&b'.')
        && (contains_ci(nb, b"prototype")
            || contains_ci(nb, b"constructor")
            || contains_ci(nb, b"class."))
}

/// Filter `report.findings` via `apply_content_kind_policy` and recompute
/// `report.best` (and `also_matched`) from surviving findings so a demoted
/// finding in one language never shadows a surviving finding in another.
fn filter_report_by_content_kind(
    report: &mut InspectionReport,
    content_kind: ContentKind,
    min_tier: Tier,
) {
    if content_kind == ContentKind::Plain || content_kind == ContentKind::Url {
        return;
    }
    report.findings = std::mem::take(&mut report.findings)
        .into_iter()
        .filter_map(|d| apply_content_kind_policy(d, content_kind, min_tier))
        .collect();
    let mut best: Option<DetailedFinding> = None;
    for cand in &report.findings {
        if best
            .as_ref()
            .is_none_or(|cur| cand.finding.tier > cur.finding.tier)
        {
            best = Some(cand.clone());
        }
    }
    if let Some(ref mut b) = best {
        let mut also = LanguageSet::EMPTY;
        for cand in &report.findings {
            if cand.language != b.language && cand.finding.tier >= b.finding.tier {
                also = also.with(cand.language);
            }
        }
        b.also_matched = also;
    }
    report.best = best;
}

/// Run context-aware semantic inspection on a single field (`ctx` + `value`).
pub(crate) fn inspect_field(
    engine: &Engine,
    ctx: &FieldContext<'_>,
    value: &[u8],
) -> InspectionReport {
    let base_langs = engine.config().languages;
    let langs = effective_languages(base_langs, ctx, value);
    // Keep RFC transport-header language reduction for the raw value, while
    // re-enabling all configured languages on decoded variants so Base64/Hex
    // payloads smuggled inside header parameters cannot skip SQL/Path/XML/XPath.
    let mut report = engine.inspect_with_raw_and_variant_languages(value, langs, base_langs);
    let min_tier = engine.config().min_tier;

    // For URL-typed fields, also detect schemeless `localhost:<port>` / `127.0.0.1:<port>` SSRF (#163).
    if ctx.content_kind == ContentKind::Url
        && langs.contains(Language::Ssrf)
        && report
            .best
            .as_ref()
            .is_none_or(|b| b.finding.tier < Tier::High)
        && let Some(f) = crate::ssrf::detect_schemeless_url_host(value)
        && f.tier >= min_tier
    {
        let snippet = crate::make_snippet(value, f.span.clone());
        let detailed = DetailedFinding {
            language: Language::Ssrf,
            finding: f,
            decode_path: Vec::new(),
            matched_snippet: snippet,
            span_is_raw: true,
            also_matched: LanguageSet::EMPTY,
        };
        if report
            .best
            .as_ref()
            .is_none_or(|cur| detailed.finding.tier > cur.finding.tier)
        {
            report.best = Some(detailed.clone());
        }
        report.findings.push(detailed);
    }

    filter_report_by_content_kind(&mut report, ctx.content_kind, min_tier);

    if report
        .best
        .as_ref()
        .is_some_and(|b| b.finding.tier == Tier::High)
    {
        return report;
    }

    // For keyed fields (query/form/JSON/cookie), attacks like `?user[$ne]=1`,
    // `{"__proto__":{"admin":true}}`, or key-injected SSTI/EL carry structural syntax
    // in the key name or across the `key=value` boundary.
    if matches!(
        ctx.surface,
        Surface::QueryValue
            | Surface::QueryKey
            | Surface::FormField
            | Surface::JsonField
            | Surface::Cookie
    ) && let Some(name) = ctx.name
        && !name.is_empty()
        && name.len() <= 512
        && key_has_structural_syntax(name.as_bytes())
    {
        let nb = name.as_bytes();
        let mut key_rep = engine.inspect_with_languages(nb, langs);
        filter_report_by_content_kind(&mut key_rep, ctx.content_kind, min_tier);
        report.incomplete.extend(key_rep.incomplete);
        if let Some(kf) = key_rep.best
            && report
                .best
                .as_ref()
                .is_none_or(|cur| kf.finding.tier > cur.finding.tier)
        {
            report.best = Some(kf.clone());
            report.findings.push(kf);
            if report
                .best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High)
            {
                return report;
            }
        }
        // No length cap: a long value must not silently skip the pair check (#158).
        if !value.is_empty() {
            let mut pair = Vec::with_capacity(nb.len() + 1 + value.len());
            pair.extend_from_slice(nb);
            pair.push(b'=');
            pair.extend_from_slice(value);
            let mut pair_rep = engine.inspect_with_languages(&pair, langs);
            filter_report_by_content_kind(&mut pair_rep, ctx.content_kind, min_tier);
            report.incomplete.extend(pair_rep.incomplete);
            if let Some(pf) = pair_rep.best
                && report
                    .best
                    .as_ref()
                    .is_none_or(|cur| pf.finding.tier > cur.finding.tier)
            {
                report.best = Some(pf.clone());
                report.findings.push(pf);
            }
        }
    }

    report
}

/// Run context-aware semantic detection on a single field (`ctx` + `value`).
pub(crate) fn detect_field(
    engine: &Engine,
    ctx: &FieldContext<'_>,
    value: &[u8],
) -> Option<DetailedFinding> {
    inspect_field(engine, ctx, value).best
}

struct DupGroup<'a> {
    name: &'a str,
    first_surface: Surface,
    values: Vec<&'a [u8]>,
    total_count: usize,
    max_single_tier: Option<Tier>,
}

fn assemble_hpp_window(engine: &Engine, values: &[&[u8]]) -> (Option<DetailedFinding>, bool) {
    let total_len: usize = values.iter().map(|v| v.len()).sum();
    if total_len == 0 {
        return (None, false);
    }
    let mut over_bytes = false;
    let slice_vals: &[&[u8]] = if total_len > MAX_HPP_JOINED_BYTES {
        over_bytes = true;
        // Take the trailing values that fit within MAX_HPP_JOINED_BYTES so front-padding
        // cannot hide trailing split-payload fragments (#158).
        let mut acc = 0usize;
        let mut start = values.len();
        while start > 0 && acc + values[start - 1].len() <= MAX_HPP_JOINED_BYTES {
            start -= 1;
            acc += values[start].len();
        }
        &values[start..]
    } else {
        values
    };
    if slice_vals.len() < 2 {
        return (None, over_bytes);
    }
    let len_sum: usize = slice_vals.iter().map(|v| v.len()).sum();
    let mut comma_buf = Vec::with_capacity(len_sum + slice_vals.len());
    let mut space_buf = Vec::with_capacity(len_sum + slice_vals.len());
    let mut concat_buf = Vec::with_capacity(len_sum);
    for (i, v) in slice_vals.iter().enumerate() {
        if i > 0 {
            comma_buf.push(b',');
            space_buf.push(b' ');
        }
        comma_buf.extend_from_slice(v);
        space_buf.extend_from_slice(v);
        concat_buf.extend_from_slice(v);
    }

    let mut hpp_best: Option<DetailedFinding> = None;
    for joined in [&comma_buf, &space_buf, &concat_buf] {
        let rep = engine.inspect(joined);
        over_bytes |= !rep.is_complete();
        if let Some(d) = rep.best
            && hpp_best
                .as_ref()
                .is_none_or(|cur| d.finding.tier > cur.finding.tier)
        {
            hpp_best = Some(d);
            if hpp_best
                .as_ref()
                .is_some_and(|b| b.finding.tier == Tier::High)
            {
                break;
            }
        }
    }
    (hpp_best, over_bytes)
}

/// Run context-aware semantic detection across all fields of a request (#165):
/// 1. Per-field context-tuned detection via [`inspect_field`].
/// 2. Deterministic cross-surface HTTP Parameter Pollution (HPP) split-payload
///    assembly across duplicate query + form parameter names, emitting a finding
///    ONLY when assembly produces a strictly higher tier than every individual value
///    (eliminating self-double-counting).
/// 3. Conservative cross-field promotion: promotes `Medium` to `High` ONLY when
///    2+ distinct fields with distinct raw values independently produce the same
///    repeated attack probe construct (e.g. `template.probe` across multiple fields),
///    never double-counting a single field or mirrored query/cookie values.
pub(crate) fn detect_request(engine: &Engine, fields: &[Field<'_>]) -> RequestVerdict {
    let mut findings: Vec<FieldFinding> = Vec::new();
    let mut incomplete: Vec<IncompleteInspection> = Vec::new();
    let mut effective_tier: Option<Tier> = None;
    let mut correlated = false;

    // Insertion-ordered duplicate-key groups across QueryValue + FormField (100% deterministic, #165).
    let mut dup_groups: Vec<DupGroup<'_>> = Vec::new();
    let mut hpp_key_overflow = false;

    for (idx, field) in fields.iter().enumerate() {
        let rep = inspect_field(engine, &field.context, field.value);
        incomplete.extend(rep.incomplete);
        let field_tier = rep.best.as_ref().map(|d| d.finding.tier);

        if matches!(
            field.context.surface,
            Surface::QueryValue | Surface::FormField
        ) && let Some(name) = field.context.name
            && !name.is_empty()
        {
            if let Some(group) = dup_groups.iter_mut().find(|g| g.name == name) {
                group.total_count += 1;
                if let Some(t) = field_tier
                    && group.max_single_tier.is_none_or(|cur| t > cur)
                {
                    group.max_single_tier = Some(t);
                }
                group.values.push(field.value);
            } else if dup_groups.len() < MAX_HPP_KEYS {
                dup_groups.push(DupGroup {
                    name,
                    first_surface: field.context.surface,
                    values: vec![field.value],
                    total_count: 1,
                    max_single_tier: field_tier,
                });
            } else {
                hpp_key_overflow = true;
            }
        }

        if let Some(detail) = rep.best {
            let t = detail.finding.tier;
            if effective_tier.is_none_or(|cur| t > cur) {
                effective_tier = Some(t);
            }
            findings.push(FieldFinding {
                field_index: Some(idx),
                surface: field.context.surface,
                field_name: field.context.name.map(str::to_string),
                detail,
                from_hpp_assembly: false,
            });
        }
    }

    if hpp_key_overflow {
        incomplete.push(IncompleteInspection {
            language: None,
            reason: "hpp_key_budget",
            scanned_bytes: 0,
            input_bytes: fields.len(),
        });
    }

    // 2. HPP split-payload assembly (cross-surface QueryValue + FormField, deterministic order).
    for group in dup_groups {
        if group.values.len() < 2 || group.max_single_tier == Some(Tier::High) {
            continue;
        }
        let mut hpp_over = false;
        let mut hpp_best = if group.values.len() <= MAX_HPP_FIELDS_PER_NAME {
            let (d, ob) = assemble_hpp_window(engine, &group.values);
            hpp_over |= ob;
            d
        } else {
            // Inspect BOTH head and tail windows so prepending 8 benign values never
            // hides a split payload at values 9..11 (#158, #165).
            hpp_over = true;
            let (mut d1, ob1) =
                assemble_hpp_window(engine, &group.values[..MAX_HPP_FIELDS_PER_NAME]);
            hpp_over |= ob1;
            if d1.as_ref().is_none_or(|b| b.finding.tier < Tier::High) {
                let tail_start = group.values.len() - MAX_HPP_FIELDS_PER_NAME;
                let (d2, ob2) = assemble_hpp_window(engine, &group.values[tail_start..]);
                hpp_over |= ob2;
                if let Some(d2) = d2
                    && d1
                        .as_ref()
                        .is_none_or(|cur| d2.finding.tier > cur.finding.tier)
                {
                    d1 = Some(d2);
                }
            }
            d1
        };
        let hpp_best = hpp_best.take();

        if hpp_over {
            incomplete.push(IncompleteInspection {
                language: None,
                reason: "hpp_budget",
                scanned_bytes: MAX_HPP_JOINED_BYTES,
                input_bytes: group.values.iter().map(|v| v.len()).sum(),
            });
        }

        // Only emit HPP finding when assembly strictly improves over single-value verdicts (#165).
        if let Some(detail) = hpp_best
            && group
                .max_single_tier
                .is_none_or(|single| detail.finding.tier > single)
        {
            let t = detail.finding.tier;
            if effective_tier.is_none_or(|cur| t > cur) {
                effective_tier = Some(t);
            }
            correlated = true;
            findings.push(FieldFinding {
                field_index: None,
                surface: group.first_surface,
                field_name: Some(group.name.to_string()),
                detail,
                from_hpp_assembly: true,
            });
        }
    }

    // 3. Conservative cross-field promotion (#165): only promote Medium -> High when
    //    >= 2 distinct non-HPP fields with distinct field names AND distinct raw values
    //    independently hit the same active injection probe construct (such as multi-field
    //    SSTI probes `a={{7*7}}&b={{9*9}}`), never double-counting HPP or mirrored values.
    //    O(1)-state per construct (`first_name, first_val, diff_name_same_val, same_name_diff_val`)
    //    keeps cross-field promotion strictly O(F * L) with zero heap allocations.
    if effective_tier == Some(Tier::Medium) {
        #[derive(Clone, Copy)]
        struct ProbeSeen<'a> {
            first_name: Option<&'a str>,
            first_val: &'a [u8],
            diff_name_same_val: bool,
            same_name_diff_val: bool,
        }
        let mut seen: [Option<ProbeSeen<'_>>; 4] = [None; 4];
        let mut promoted = false;
        for f in &findings {
            if f.from_hpp_assembly || f.detail.finding.tier != Tier::Medium {
                continue;
            }
            let Some(idx) = f.field_index else {
                continue;
            };
            // Only promote active probing constructs, not ambiguous standalone syntax/fragments.
            let slot = match f.detail.finding.construct {
                "template.probe" => 0,
                "sql.tautology" => 1,
                "sql.union_select" => 2,
                "path.traversal" => 3,
                _ => continue,
            };
            let raw_val = fields[idx].value;
            let name = f.field_name.as_deref();
            match &mut seen[slot] {
                None => {
                    seen[slot] = Some(ProbeSeen {
                        first_name: name,
                        first_val: raw_val,
                        diff_name_same_val: false,
                        same_name_diff_val: false,
                    });
                }
                Some(st) => {
                    let name_diff = st.first_name != name;
                    let val_diff = st.first_val != raw_val;
                    if name_diff && val_diff {
                        promoted = true;
                        break;
                    }
                    if name_diff {
                        st.diff_name_same_val = true;
                    } else if val_diff {
                        st.same_name_diff_val = true;
                    }
                    if st.diff_name_same_val && st.same_name_diff_val {
                        promoted = true;
                        break;
                    }
                }
            }
        }
        if promoted {
            effective_tier = Some(Tier::High);
            correlated = true;
        }
    }

    RequestVerdict {
        effective_tier,
        correlated,
        findings,
        incomplete,
    }
}
