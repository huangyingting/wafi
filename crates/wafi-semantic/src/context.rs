//! Request-surface context and cross-field correlation for semantic detection.
//!
//! Pure, I/O-free types that let callers (such as `wafi-modsec` or gateway
//! middlewares) pass HTTP surface metadata (URI path, query key/value, header,
//! cookie, JSON/form field, XML/raw body) into [`crate::Engine::detect_field`]
//! and [`crate::Engine::detect_request`] without breaking the stateless
//! byte-slice [`crate::Engine::detect`] API.

use std::collections::HashMap;

use crate::{DetailedFinding, Engine, Language, LanguageSet, Tier};

const MAX_HPP_FIELDS_PER_NAME: usize = 8;
const MAX_HPP_JOINED_BYTES: usize = 4096;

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

/// Metadata describing a single inspected request field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldContext<'a> {
    pub surface: Surface,
    /// Optional field name (header name, query/form key, cookie name, or JSON key/path).
    pub name: Option<&'a str>,
    /// Optional Content-Type of the enclosing body or part.
    pub content_type: Option<&'a str>,
}

impl<'a> FieldContext<'a> {
    pub const fn new(surface: Surface) -> Self {
        Self {
            surface,
            name: None,
            content_type: None,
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
            },
            value,
        }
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
    /// Highest effective tier across the request (may be promoted from `Medium` to `High`
    /// when multiple distinct fields independently trigger semantic findings).
    pub effective_tier: Option<Tier>,
    /// True when cross-field correlation or HPP split-payload assembly contributed.
    pub correlated: bool,
    /// Individual field findings (plus any HPP-assembled findings).
    pub findings: Vec<FieldFinding>,
}

/// Standard HTTP transport headers whose routine syntax (MIME lists, quality weights,
/// language tags) should not trigger Path/SQL false positives while still being inspected
/// for Log4j/Lookup, Shell, Template, and XSS injection.
fn is_low_risk_transport_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "connection"
            | "cache-control"
            | "pragma"
            | "sec-fetch-mode"
            | "sec-fetch-site"
            | "sec-fetch-dest"
            | "sec-fetch-user"
            | "upgrade-insecure-requests"
            | "dnt"
            | "te"
    )
}

/// Compute the effective language bitset for a given [`FieldContext`].
pub(crate) fn effective_languages(base: LanguageSet, ctx: &FieldContext<'_>) -> LanguageSet {
    match ctx.surface {
        Surface::Header => {
            if let Some(name) = ctx.name {
                if is_low_risk_transport_header(name) {
                    // Still inspect for Log4j/JNDI, Shell, Template, XSS, and SSRF.
                    return base
                        .without(Language::Path)
                        .without(Language::Sql)
                        .without(Language::Xml);
                }
                if name.eq_ignore_ascii_case("content-type") {
                    return base.without(Language::Path).without(Language::Xml);
                }
            }
            base
        }
        Surface::XmlBody => base,
        _ => base,
    }
}

/// Run context-aware semantic detection on a single field (`ctx` + `value`).
pub(crate) fn detect_field(
    engine: &Engine,
    ctx: &FieldContext<'_>,
    value: &[u8],
) -> Option<DetailedFinding> {
    let langs = effective_languages(engine.config().languages, ctx);
    let mut best = engine.detect_with_languages(value, langs);
    if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
        return best;
    }

    // For keyed fields (query/form/JSON/cookie), attacks like `?user[$ne]=1`,
    // `{"__proto__":{"admin":true}}`, or key-injected SSTI/EL carry structural syntax in
    // the key name or across the `key=value` boundary.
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
    {
        let nb = name.as_bytes();
        // Fast check: only inspect key or `key=value` when the key contains structural
        // attack characters (`[`, `$`, `{`, `_`, `<`, `'`, `"`, `(`, `.`).
        let key_interesting = nb.iter().any(|&b| {
            matches!(
                b,
                b'[' | b']' | b'$' | b'{' | b'_' | b'<' | b'\'' | b'"' | b'(' | b'.' | b';'
            )
        });
        if key_interesting {
            if let Some(kf) = engine.detect_with_languages(nb, langs)
                && best
                    .as_ref()
                    .is_none_or(|cur| kf.finding.tier > cur.finding.tier)
            {
                best = Some(kf);
                if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
                    return best;
                }
            }
            if !value.is_empty() && nb.len() + 1 + value.len() <= 2048 {
                let mut pair = Vec::with_capacity(nb.len() + 1 + value.len());
                pair.extend_from_slice(nb);
                pair.push(b'=');
                pair.extend_from_slice(value);
                if let Some(pf) = engine.detect_with_languages(&pair, langs)
                    && best
                        .as_ref()
                        .is_none_or(|cur| pf.finding.tier > cur.finding.tier)
                {
                    best = Some(pf);
                }
            }
        }
    }

    best
}

/// Run context-aware semantic detection across all fields of a request, including:
/// 1. Per-field context-tuned detection via [`detect_field`].
/// 2. HTTP Parameter Pollution (HPP) split-payload assembly across duplicate query/form names
///    (joining values with `,` and empty concatenation).
/// 3. Cross-field correlation promoting multiple independent `Medium` findings to `High`.
pub(crate) fn detect_request(engine: &Engine, fields: &[Field<'_>]) -> RequestVerdict {
    let mut findings: Vec<FieldFinding> = Vec::new();
    let mut effective_tier: Option<Tier> = None;
    let mut correlated = false;

    // Group duplicate QueryValue / FormField keys for HPP split-payload assembly.
    let mut dup_groups: HashMap<(Surface, &str), Vec<&[u8]>> = HashMap::new();

    for (idx, field) in fields.iter().enumerate() {
        if matches!(
            field.context.surface,
            Surface::QueryValue | Surface::FormField
        ) && let Some(name) = field.context.name
            && !name.is_empty()
        {
            let entry = dup_groups.entry((field.context.surface, name)).or_default();
            if entry.len() < MAX_HPP_FIELDS_PER_NAME {
                entry.push(field.value);
            }
        }

        if let Some(detail) = detect_field(engine, &field.context, field.value) {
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

    // 2. HPP split-payload assembly: only run when a key appears >= 2 times and the request
    //    doesn't already have a High finding on that exact key.
    for ((surface, name), values) in dup_groups {
        if values.len() < 2 {
            continue;
        }
        let total_len: usize = values.iter().map(|v| v.len()).sum();
        if total_len == 0 || total_len > MAX_HPP_JOINED_BYTES {
            continue;
        }
        let already_high_for_key = findings.iter().any(|f| {
            f.surface == surface
                && f.field_name.as_deref() == Some(name)
                && f.detail.finding.tier == Tier::High
        });
        if already_high_for_key {
            continue;
        }

        // Try both IIS/ASP.NET comma-join (`a,b`) and direct concatenation (`ab`) + space-join (`a b`).
        let mut comma_buf = Vec::with_capacity(total_len + values.len());
        let mut space_buf = Vec::with_capacity(total_len + values.len());
        let mut concat_buf = Vec::with_capacity(total_len);
        for (i, v) in values.iter().enumerate() {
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
            if let Some(d) = engine.detect(joined)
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
        if let Some(detail) = hpp_best {
            let t = detail.finding.tier;
            if effective_tier.is_none_or(|cur| t > cur) {
                effective_tier = Some(t);
            }
            correlated = true;
            findings.push(FieldFinding {
                field_index: None,
                surface,
                field_name: Some(name.to_string()),
                detail,
                from_hpp_assembly: true,
            });
        }
    }

    // 3. Cross-field promotion: 2+ distinct fields independently producing Medium findings
    //    elevate the request verdict to High.
    if effective_tier == Some(Tier::Medium) {
        let distinct_medium_fields = findings
            .iter()
            .filter(|f| f.detail.finding.tier >= Tier::Medium)
            .count();
        if distinct_medium_fields >= 2 {
            effective_tier = Some(Tier::High);
            correlated = true;
        }
    }

    RequestVerdict {
        effective_tier,
        correlated,
        findings,
    }
}
