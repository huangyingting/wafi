//! Detection operators (@detectSQLi, @detectXSS).
//!
//! These use our pure Rust libinjection implementation, on the request's
//! bytes as they came: a byte that is not UTF-8 (`%a0`) reaches the engine
//! as a stand-in character (`crate::bytes`), several bytes long, which
//! libinjection would read as other bytes than a C build does (and so miss
//! `1%a0OR%a01=1`, where 0xA0 is a separator).

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use crate::libinjection;
use wafi_semantic::context::{ContentKind, FieldContext, Surface};
use wafi_semantic::{Config, Engine, Language, LanguageSet, Tier};

/// What an operator does with an inspection that found nothing but hit a
/// budget (`InspectionReport::incomplete`, #158, `incomplete=...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncompletePolicy {
    /// Never match.
    Pass,
    /// The default: match only on a structural budget (below).
    Structural,
    /// Match on every reason; a non-structural one with tier `incomplete`.
    Match,
}

/// Budgets that mean "this value has more structure than any normal input",
/// not "this value is large": each was at most 0.001% of Dev `benign_full`
/// requests (no Medium finding) and never seen in attacks without a finding
/// (docs/waf/semantic-engine.md). Under the default policy they match like
/// a fail-closed over-budget finding (tier `medium`). A reason belongs here
/// when its Dev benign rate is below 0.001%, measured through the shipped
/// rule file and not only per field. The XML scan window was here and is
/// not: it is a size limit, and through rule 210003 on REQUEST_BODY it was
/// reached by 185 Dev `benign_hard` requests (0.068%); it scores like the
/// other reasons.
fn is_structural_budget(inc: &wafi_semantic::IncompleteInspection) -> bool {
    matches!(
        (inc.language, inc.reason),
        (Some(Language::Path), "segment_budget")
            | (Some(Language::Shell), "shell_budget")
            | (Some(Language::Template), "template_budget")
            | (Some(Language::Sql), "token_budget")
    )
}

/// Parse the arguments of a single-language semantic operator:
/// `[low|medium|high] [incomplete=pass|structural|match]` (tier `medium`,
/// policy `structural` when absent).
fn parse_single_args(op_name: &str, argument: &str) -> Result<(Tier, IncompletePolicy)> {
    let mut tier = Tier::Medium;
    let mut policy = IncompletePolicy::Structural;
    for token in argument.split_whitespace() {
        if let Some(p) = token.strip_prefix("incomplete=") {
            policy = parse_incomplete_policy(op_name, p)?;
        } else {
            tier = Tier::parse(token).ok_or_else(|| Error::Config {
                message: format!("invalid @{op_name} tier '{token}': expected low, medium or high"),
            })?;
        }
    }
    Ok((tier, policy))
}

/// `incomplete=pass`, `incomplete=structural` or `incomplete=match`.
fn parse_incomplete_policy(op_name: &str, policy: &str) -> Result<IncompletePolicy> {
    match policy.to_ascii_lowercase().as_str() {
        "pass" => Ok(IncompletePolicy::Pass),
        "structural" => Ok(IncompletePolicy::Structural),
        "match" => Ok(IncompletePolicy::Match),
        _ => Err(Error::Config {
            message: format!(
                "invalid @{op_name} incomplete policy '{policy}': expected pass, structural or match"
            ),
        }),
    }
}

/// The match, under `policy`, for an inspection that found nothing but hit
/// the budgets in `incomplete` (#158). `TX.0` is the reason (`token_budget`,
/// `decode_budget`, ...). `TX.2` is `medium` for a structural budget (it
/// counts as a finding) and `incomplete` otherwise, so a rule can record it
/// with `setvar:'tx.semantic_%{TX.2}=%{TX.0}'`
/// (crates/wafi-core/waf/semantic.conf).
fn incomplete_match<'a>(
    policy: IncompletePolicy,
    structural_matches: bool,
    incomplete: impl IntoIterator<Item = &'a wafi_semantic::IncompleteInspection>,
) -> OperatorResult {
    let mut other = None;
    for inc in incomplete {
        if structural_matches && is_structural_budget(inc) {
            if policy == IncompletePolicy::Pass {
                break;
            }
            return incomplete_result(inc, Tier::Medium.as_str());
        }
        other = other.or(Some(inc));
    }
    match other {
        Some(inc) if policy == IncompletePolicy::Match => incomplete_result(inc, "incomplete"),
        _ => OperatorResult::no_match(),
    }
}

fn incomplete_result(inc: &wafi_semantic::IncompleteInspection, tier: &str) -> OperatorResult {
    OperatorResult::matched_with_captures(
        inc.reason.to_string(),
        vec![
            inc.language.map(Language::as_str).unwrap_or("").to_string(),
            tier.to_string(),
            String::new(),
            inc.reason.to_string(),
            String::new(),
        ],
    )
}

/// One language analyser on `value`: a finding at or above `tier`, else what
/// `policy` makes of a budget the analyser hit.
fn single_language(
    language: Language,
    tier: Tier,
    policy: IncompletePolicy,
    value: &str,
) -> OperatorResult {
    let bytes = crate::bytes::request_bytes(value);
    let profile = wafi_semantic::profile::ByteProfile::of(&bytes);
    let outcome = wafi_semantic::analyser(language).inspect_with_profile(&bytes, &profile);
    match outcome.finding {
        Some(finding) if finding.tier >= tier => OperatorResult::matched_with_captures(
            finding.construct.to_string(),
            vec![
                language.as_str().to_string(),
                finding.tier.as_str().to_string(),
                String::new(),
                snippet_from(&bytes, finding.span),
            ],
        ),
        _ => incomplete_match(policy, tier <= Tier::Medium, outcome.incomplete.iter()),
    }
}

/// WaFi: SQL injection by context and grammar (`@detectSQLi2`), matching a
/// finding at or above the argument's risk tier (`medium` when empty).
pub struct DetectSqli2Operator {
    tier: Tier,
    incomplete: IncompletePolicy,
}

impl DetectSqli2Operator {
    /// `argument` is `[low|medium|high] [incomplete=pass|match]`.
    pub fn new(argument: &str) -> Result<Self> {
        let (tier, incomplete) = parse_single_args("detectSQLi2", argument)?;
        Ok(Self { tier, incomplete })
    }
}

fn snippet_from(bytes: &[u8], span: std::ops::Range<usize>) -> String {
    const MAX_SNIPPET: usize = 128;
    let start = span.start.min(bytes.len());
    let end = span.end.min(bytes.len()).max(start);
    let sub = &bytes[start..end.min(start + MAX_SNIPPET)];
    let mut s = String::from_utf8_lossy(sub).into_owned();
    if s.len() > MAX_SNIPPET {
        let mut cut = MAX_SNIPPET;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

fn format_decode_path(path: &[wafi_semantic::decode::DecodeStep]) -> String {
    let mut out = String::new();
    for (idx, step) in path.iter().enumerate() {
        if idx > 0 {
            out.push('>');
        }
        out.push_str(step.as_str());
    }
    out
}

fn format_lang_set(set: LanguageSet) -> String {
    let mut out = String::new();
    for (idx, lang) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(lang.as_str());
    }
    out
}

impl Operator for DetectSqli2Operator {
    fn execute(&self, value: &str) -> OperatorResult {
        single_language(Language::Sql, self.tier, self.incomplete, value)
    }

    fn name(&self) -> &'static str {
        "detectSQLi2"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// Generic single-language WaFi semantic detection operator (`@detectXSS2`,
/// `@detectLookup`, `@detectPath`, `@detectRCE`, `@detectSSTI`, `@detectNoSQL`,
/// `@detectSSRF`, `@detectXXE`, `@detectDeser`, `@detectLDAP`, `@detectXPath`,
/// `@detectCode`).
pub struct SemanticLanguageOperator {
    language: Language,
    op_name: &'static str,
    tier: Tier,
    incomplete: IncompletePolicy,
}

impl SemanticLanguageOperator {
    /// Create a single-language semantic operator; `argument` is
    /// `[low|medium|high] [incomplete=pass|match]`.
    pub fn new(language: Language, op_name: &'static str, argument: &str) -> Result<Self> {
        let (tier, incomplete) = parse_single_args(op_name, argument)?;
        Ok(Self {
            language,
            op_name,
            tier,
            incomplete,
        })
    }
}

impl Operator for SemanticLanguageOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        single_language(self.language, self.tier, self.incomplete, value)
    }

    fn name(&self) -> &'static str {
        self.op_name
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// Unified multi-language WaFi semantic detection operator (`@detectSemantic`).
///
/// Optional whitespace-separated argument tokens:
/// - `low` | `medium` | `high` (or `tier=…`): minimum tier (default: `medium`)
/// - `decode` | `nodecode`: enable/disable bounded multi-layer decoding (default: off)
/// - `fail_open_budget`: ignore `*.over_budget` findings (default: fail-closed)
/// - `incomplete=pass|structural|match`: what a value whose inspection hit a
///   budget (`InspectionReport::incomplete`, #158) and produced no finding does.
///   `structural` (default) matches a structural budget (`is_structural_budget`)
///   as tier `medium`; `match` also matches every other reason, as tier
///   `incomplete`; `pass` never matches. `TX.0` is the reason.
/// - `markdown`: a harmless command in a Markdown code span of a sentence matches as
///   `shell.markdown_code_span`, tier `low`, whatever the minimum tier: logged, not refused (#177)
/// - `oast=d1,d2,…`: additional SSRF OAST callback domains
/// - `langs=sql,xss,!deser,…` (or bare language names): restrict inspected languages
///   (default: all 13). Legacy umbrella names (`nosql`, `lookup`, `xml`, `template`)
///   transitionally expand to include their split-out sibling (`deser`, `ldap`, `xpath`,
///   `code`) unless excluded with `!<lang>` (#164).
///
/// When `capture` is enabled on the rule, populates:
/// - `TX.0`: construct name (e.g. `sql.union_select`)
/// - `TX.1`: primary language (`sql`, `deser`, `ldap`, `xpath`, `code`, …)
/// - `TX.2`: risk tier (`low`, `medium`, `high`)
/// - `TX.3`: decode path (`url>base64`, or empty if raw)
/// - `TX.4`: bounded matched snippet (`<= 128` bytes)
/// - `TX.5`: secondary languages matching at the same tier (comma-separated, if any)
pub struct DetectSemanticOperator {
    engine: Engine,
    incomplete: IncompletePolicy,
    /// The business content of the inspected values (`kind=`, #166).
    content_kind: ContentKind,
    /// Legacy umbrella spellings in `langs=` (#164), noticed at load.
    legacy_spellings: Vec<String>,
}

impl DetectSemanticOperator {
    /// Parse an optional `@detectSemantic` argument (`[low|medium|high]`,
    /// `[decode|nodecode]`, `[fail_open_budget]`, `[oast=...]`, `[langs=...]`).
    pub fn new(argument: &str) -> Result<Self> {
        let mut config = Config::default();
        let mut explicit_langs: Option<LanguageSet> = None;
        let mut excluded_langs = LanguageSet::EMPTY;
        let mut incomplete = IncompletePolicy::Structural;
        let mut content_kind = ContentKind::Plain;
        // Legacy umbrella spellings and the languages named outright (#164).
        let mut legacy: Vec<(String, LanguageSet)> = Vec::new();
        let mut named = LanguageSet::EMPTY;

        for token in argument.split_whitespace() {
            if let Some(tier) = Tier::parse(token) {
                config.min_tier = tier;
            } else if let Some(val) = token.strip_prefix("tier=") {
                config.min_tier = Tier::parse(val).ok_or_else(|| Error::Config {
                    message: format!(
                        "invalid @detectSemantic tier '{val}': expected low, medium or high"
                    ),
                })?;
            } else if token.eq_ignore_ascii_case("decode") {
                config = config.with_decode();
            } else if token.eq_ignore_ascii_case("nodecode") {
                config.decode = None;
            } else if token.eq_ignore_ascii_case("markdown") {
                config = config.with_markdown();
            } else if token.eq_ignore_ascii_case("fail_open_budget") {
                config.fail_closed_over_budget = false;
            } else if let Some(policy) = token.strip_prefix("incomplete=") {
                incomplete = parse_incomplete_policy("detectSemantic", policy)?;
            } else if let Some(kind) = token.strip_prefix("kind=") {
                content_kind = ContentKind::parse(kind).ok_or_else(|| Error::Config {
                    message: format!(
                        "invalid @detectSemantic kind '{kind}': expected plain, url, richtext, code or querydsl"
                    ),
                })?;
            } else if let Some(domains) = token.strip_prefix("oast=") {
                config = config.with_ssrf_oast_domains(domains.split(','));
            } else if let Some(list) = token.strip_prefix("langs=") {
                let mut had_any = false;
                for item in list.split(',') {
                    if item.is_empty() {
                        continue;
                    }
                    had_any = true;
                    if let Some(neg) = item.strip_prefix('!') {
                        let lang = Language::parse(neg).ok_or_else(|| Error::Config {
                            message: format!("invalid @detectSemantic language '{item}'"),
                        })?;
                        excluded_langs = excluded_langs.with(lang);
                    } else if item.eq_ignore_ascii_case("all") {
                        *explicit_langs.get_or_insert(LanguageSet::EMPTY) = LanguageSet::ALL;
                    } else {
                        let (langs, is_legacy) =
                            Language::parse_compat(item).ok_or_else(|| Error::Config {
                                message: format!("invalid @detectSemantic language '{item}'"),
                            })?;
                        if is_legacy {
                            legacy.push((item.to_string(), langs));
                        } else {
                            named = named.union(langs);
                        }
                        let set = explicit_langs.get_or_insert(LanguageSet::EMPTY);
                        *set = set.union(langs);
                    }
                }
                if !had_any {
                    return Err(Error::Config {
                        message: "@detectSemantic langs= must name at least one language"
                            .to_string(),
                    });
                }
            } else if let Some((langs, is_legacy)) = Language::parse_compat(token) {
                if is_legacy {
                    legacy.push((token.to_string(), langs));
                } else {
                    named = named.union(langs);
                }
                let set = explicit_langs.get_or_insert(LanguageSet::EMPTY);
                *set = set.union(langs);
            } else {
                return Err(Error::Config {
                    message: format!(
                        "invalid @detectSemantic option '{token}': expected low|medium|high, decode, or langs=..."
                    ),
                });
            }
        }

        let mut final_langs = explicit_langs.unwrap_or(LanguageSet::ALL);
        for lang in excluded_langs.iter() {
            final_langs = final_langs.without(lang);
        }
        if final_langs.is_empty() {
            return Err(Error::Config {
                message: "@detectSemantic langs= must name at least one language".to_string(),
            });
        }
        config.languages = final_langs;
        // A spelling is noticed unless the rule also names or excludes the
        // sibling language it now brings in.
        let legacy_spellings: Vec<String> = legacy
            .iter()
            .filter(|(item, langs)| {
                let own = Language::parse(item).map_or(LanguageSet::EMPTY, LanguageSet::single);
                langs
                    .iter()
                    .any(|l| !own.contains(l) && !named.contains(l) && !excluded_langs.contains(l))
            })
            .map(|(item, langs)| legacy_spelling_notice(item, *langs))
            .collect();
        for notice in &legacy_spellings {
            tracing::warn!(argument = %argument, "@detectSemantic: {notice}");
        }

        Ok(Self {
            engine: Engine::new(config),
            incomplete,
            content_kind,
            legacy_spellings,
        })
    }
}

/// Values this thread's semantic rules analysed.
#[cfg(test)]
pub(crate) mod counting {
    thread_local!(pub(crate) static ANALYSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
}
#[cfg(test)]
use counting::ANALYSES;

impl DetectSemanticOperator {
    /// The load-time notices for legacy `langs=` spellings (#164), also
    /// logged as warnings when the rule loads.
    pub fn legacy_spellings(&self) -> &[String] {
        &self.legacy_spellings
    }

    fn inspect(&self, bytes: &[u8]) -> wafi_semantic::InspectionReport {
        #[cfg(test)]
        ANALYSES.set(ANALYSES.get() + 1);
        if self.content_kind == ContentKind::Plain {
            self.engine.inspect(bytes)
        } else {
            self.engine.inspect_field(&self.field_context(), bytes)
        }
    }

    fn field_context(&self) -> FieldContext<'static> {
        FieldContext::new(Surface::Unknown).with_content_kind(self.content_kind)
    }
}

/// The load-time notice for a legacy umbrella spelling (#164): since v2.5 the
/// name covers two languages, and a rule meant for only the first should
/// exclude the second (`langs=nosql,!deser`) or name it (`langs=nosql`
/// becomes `langs=nosql,deser` to keep today's meaning).
fn legacy_spelling_notice(item: &str, langs: LanguageSet) -> String {
    let names: Vec<&str> = langs.iter().map(Language::as_str).collect();
    let added: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| !n.eq_ignore_ascii_case(item.trim()))
        .collect();
    format!(
        "legacy language spelling '{item}' also inspects {}; write langs={} to keep this, \
         or langs={item},!{} to inspect '{item}' alone",
        added.join(","),
        names.join(","),
        added.join(",!"),
    )
}

impl Operator for DetectSemanticOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        let report = self.inspect(&bytes);
        match report.best {
            Some(detailed) => OperatorResult::matched_with_captures(
                detailed.finding.construct.to_string(),
                vec![
                    detailed.language.as_str().to_string(),
                    detailed.finding.tier.as_str().to_string(),
                    format_decode_path(&detailed.decode_path),
                    detailed.matched_snippet,
                    format_lang_set(detailed.also_matched),
                ],
            ),
            // A structural budget counts as a finding only where a Medium
            // finding would, and not under `fail_open_budget`.
            None => incomplete_match(
                self.incomplete,
                self.engine.config().min_tier <= Tier::Medium
                    && self.engine.config().fail_closed_over_budget,
                &report.incomplete,
            ),
        }
    }

    fn execute_for_rule(&self, value: &str, negated: bool) -> OperatorResult {
        if negated && self.incomplete == IncompletePolicy::Pass {
            let bytes = crate::bytes::request_bytes(value);
            let best = if self.content_kind == ContentKind::Plain {
                self.engine.detect(&bytes)
            } else {
                self.engine.detect_field(&self.field_context(), &bytes)
            };
            return match best {
                Some(detailed) => OperatorResult::matched(detailed.finding.construct.to_string()),
                None => OperatorResult::no_match(),
            };
        }
        self.execute(value)
    }

    fn execute_excluding(
        &self,
        value: &str,
        negated: bool,
        excluded: LanguageSet,
    ) -> OperatorResult {
        let enabled = self.engine.config().languages;
        let languages = excluded.iter().fold(enabled, LanguageSet::without);
        if languages == enabled {
            return self.execute_for_rule(value, negated);
        }
        if languages.is_empty() {
            return OperatorResult::no_match();
        }
        // Rare: only a value a class exclusion or rule action names.
        Self {
            engine: Engine::new(Config {
                languages,
                ..self.engine.config().clone()
            }),
            incomplete: self.incomplete,
            content_kind: self.content_kind,
            legacy_spellings: Vec::new(),
        }
        .execute_for_rule(value, negated)
    }

    fn name(&self) -> &'static str {
        "detectSemantic"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// Response-side leakage and DLP detection operator (`@detectResponseLeak`, #147).
///
/// Designed for Phase 4 (`RESPONSE_BODY`) rules. Optional whitespace-separated arguments:
/// - `low` | `medium` | `high` (or `tier=…`): minimum tier (default: `medium`)
/// - `pii` | `nopii`: opt-in context-anchored PII detection (default: off)
/// - `max_bytes=<N>`: bounded response prefix scan limit (default: 262144)
///
/// Captures when `capture` is set:
/// - `TX.0`: construct (e.g. `resp.sql_error`, `resp.cloud_secret`)
/// - `TX.1`: category (`sql_error`, `stack_trace`, `private_key`, `cloud_secret`, …)
/// - `TX.2`: risk tier (`low`, `medium`, `high`)
/// - `TX.3`: bounded matched snippet (redacted for secrets and PII)
pub struct DetectResponseLeakOperator {
    config: wafi_semantic::response::ResponseConfig,
}

const DEFAULT_RESPONSE_LEAK_MAX_BYTES: usize = 256 * 1024;
const MAX_RESPONSE_LEAK_BYTES: usize = 1024 * 1024;

impl DetectResponseLeakOperator {
    /// Parse an optional `@detectResponseLeak` argument (`[low|medium|high] [pii] [max_bytes=N]`).
    pub fn new(argument: &str) -> Result<Self> {
        let mut config = wafi_semantic::response::ResponseConfig {
            max_scan_bytes: DEFAULT_RESPONSE_LEAK_MAX_BYTES,
            ..Default::default()
        };
        for token in argument.split_whitespace() {
            if let Some(tier) = Tier::parse(token) {
                config.min_tier = tier;
            } else if let Some(val) = token.strip_prefix("tier=") {
                config.min_tier = Tier::parse(val).ok_or_else(|| Error::Config {
                    message: format!(
                        "invalid @detectResponseLeak tier '{val}': expected low, medium or high"
                    ),
                })?;
            } else if token.eq_ignore_ascii_case("pii") {
                config.enable_dlp_pii = true;
            } else if token.eq_ignore_ascii_case("nopii") {
                config.enable_dlp_pii = false;
            } else if let Some(n) = token.strip_prefix("max_bytes=") {
                let parsed: usize = n.parse().map_err(|_| Error::Config {
                    message: format!("invalid @detectResponseLeak max_bytes '{n}'"),
                })?;
                if parsed == 0 || parsed > MAX_RESPONSE_LEAK_BYTES {
                    return Err(Error::Config {
                        message: format!(
                            "@detectResponseLeak max_bytes must be between 1 and {MAX_RESPONSE_LEAK_BYTES}"
                        ),
                    });
                }
                config.max_scan_bytes = parsed;
            } else {
                return Err(Error::Config {
                    message: format!(
                        "invalid @detectResponseLeak option '{token}': expected low|medium|high, pii, or max_bytes=<N>"
                    ),
                });
            }
        }
        Ok(Self { config })
    }
}

impl Operator for DetectResponseLeakOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        let findings =
            wafi_semantic::response::inspect_body(&self.config, 200, b"text/plain", &bytes, None);
        let best = findings.into_iter().max_by_key(|f| f.tier);
        match best {
            Some(f) => OperatorResult::matched_with_captures(
                f.construct.to_string(),
                vec![
                    f.category.as_str().to_string(),
                    f.tier.as_str().to_string(),
                    f.matched_snippet,
                ],
            ),
            None => OperatorResult::no_match(),
        }
    }

    fn name(&self) -> &'static str {
        "detectResponseLeak"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// SQL injection detection operator (@detectSQLi).
pub struct DetectSqliOperator;

impl Operator for DetectSqliOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        let result = libinjection::sqli::detect_sqli_bytes(&bytes);
        if result.is_injection {
            OperatorResult::matched(result.fingerprint.unwrap_or_default())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectSQLi"
    }
}

/// XSS detection operator (@detectXSS).
pub struct DetectXssOperator;

impl Operator for DetectXssOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // libinjection has no XSS fingerprint; ModSecurity reports the whole
        // input as the match (`detect_xss.cc` stores it as TX.0).
        if libinjection::xss::is_xss_bytes(&crate::bytes::request_bytes(value)) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectXSS"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every byte 0x80–0xFF between SQL or HTML words, as the engine carries
    /// it (a stand-in when it is no UTF-8), against libinjection 4.0.3 in C
    /// (test-suites' oracle, `lij_oracle_403`): only 0xA0 separates SQL
    /// words, with these fingerprints, and no such byte makes these XSS.
    #[test]
    fn bytes_above_ascii_read_as_the_c_library_reads_them() {
        let sqli = [
            (&b"1\x00OR\x001=1"[..], "1&1"),
            (b"x'\x00or\x00'1'='1", "s&sos"),
            (b"1\x00UNION\x00SELECT\x001", "1UE1"),
        ];
        let xss = [
            &b"<a\x00href=javascript:alert(1)>"[..],
            b"<img\x00src=x\x00onerror=alert(1)>",
        ];
        let with = |template: &[u8], byte: u8| {
            let bytes: Vec<u8> = template
                .iter()
                .map(|&b| if b == 0 { byte } else { b })
                .collect();
            crate::bytes::text(&bytes)
        };
        for byte in 0x80..=0xffu8 {
            for (template, fingerprint) in sqli {
                let result = DetectSqliOperator.execute(&with(template, byte));
                let want = (byte == 0xa0).then_some(fingerprint);
                assert_eq!(
                    result
                        .matched
                        .then(|| result.matched_value.clone().unwrap_or_default()),
                    want.map(str::to_string),
                    "{byte:#x} in {}",
                    String::from_utf8_lossy(template)
                );
            }
            for template in xss {
                assert!(!DetectXssOperator.execute(&with(template, byte)).matched);
            }
        }
    }

    /// A legacy umbrella spelling in `langs=` still expands, and is noticed at
    /// load; the new names and an explicit exclusion are not (issue #164).
    #[test]
    fn detect_semantic_legacy_spelling_notice() {
        let op = DetectSemanticOperator::new("medium langs=nosql,sql").unwrap();
        assert_eq!(
            op.legacy_spellings(),
            [
                "legacy language spelling 'nosql' also inspects deser; write \
              langs=nosql,deser to keep this, or langs=nosql,!deser to inspect 'nosql' alone"
            ]
        );
        assert!(op.engine.config().languages.contains(Language::Deser));
        let bare = DetectSemanticOperator::new("template").unwrap();
        assert_eq!(bare.legacy_spellings().len(), 1);
        assert!(bare.legacy_spellings()[0].contains("also inspects code"));
        for quiet in ["langs=nosql,deser", "langs=sql,deser,ldap", "medium decode"] {
            let op = DetectSemanticOperator::new(quiet).unwrap();
            assert!(op.legacy_spellings().is_empty(), "{quiet}");
        }
    }

    /// `kind=` declares the business content of the values a rule inspects;
    /// the field policies of `ContentKind` then apply (issue #166).
    #[test]
    fn detect_semantic_content_kind() {
        let handler = "<a href=\"https://example.com\" onclick=\"track('x')\">link</a>";
        let plain = DetectSemanticOperator::new("medium decode").unwrap();
        assert!(plain.execute(handler).matched);
        let rich = DetectSemanticOperator::new("medium decode kind=richtext").unwrap();
        assert!(!rich.execute(handler).matched);
        assert!(!rich.execute_for_rule(handler, true).matched);
        assert!(
            rich.execute("<img src=x onerror=alert(document.cookie)>")
                .matched
        );
        let code = DetectSemanticOperator::new("kind=code").unwrap();
        assert!(!code.execute("cat /var/log/syslog | grep error").matched);
        assert!(plain.execute("cat /var/log/syslog | grep error").matched);
        let url = DetectSemanticOperator::new("kind=url").unwrap();
        assert!(url.execute("127.0.0.1:6379").matched);
        assert!(!plain.execute("127.0.0.1:6379").matched);
        assert!(DetectSemanticOperator::new("kind=query_dsl").is_ok());
        assert!(DetectSemanticOperator::new("kind=html").is_err());
    }

    /// A value whose inspection hit a budget and found nothing passes by
    /// default and matches with tier `incomplete` under `incomplete=match`
    /// (issue #158).
    #[test]
    fn detect_semantic_incomplete_policy() {
        let enc = |s: &[u8]| s.iter().map(|b| format!("%{b:02x}")).collect::<String>();
        let mut v = b"lorem ipsum".to_vec();
        for _ in 0..6 {
            v = enc(&v).into_bytes();
        }
        let value = String::from_utf8(v).unwrap();
        let pass = DetectSemanticOperator::new("medium decode").unwrap();
        assert!(!pass.execute(&value).matched);
        let strict = DetectSemanticOperator::new("medium decode incomplete=match").unwrap();
        let result = strict.execute(&value);
        assert!(result.matched);
        assert_eq!(result.matched_value.as_deref(), Some("decode_budget"));
        assert_eq!(
            result.captures.get(1).map(String::as_str),
            Some("incomplete")
        );
        assert!(strict.execute_for_rule(&value, true).matched);
        assert!(!strict.execute("hello world").matched);
        assert!(DetectSemanticOperator::new("incomplete=maybe").is_err());

        // The single-language operators take the same policy.
        let json = format!("{}{{\"$where\":\"sleep(1000)\"}}", "a ".repeat(70_000));
        let middle = format!("{json}{}", " b".repeat(70_000));
        let nosql =
            |arg: &str| SemanticLanguageOperator::new(Language::NoSql, "detectNoSQL", arg).unwrap();
        assert!(nosql("").execute(&json).matched);
        assert!(!nosql("high").execute(&middle).matched);
        let result = nosql("high incomplete=match").execute(&middle);
        assert_eq!(
            result.matched_value.as_deref(),
            Some("scan_bytes_truncated")
        );
        assert!(DetectSqli2Operator::new("medium incomplete=match").is_ok());

        // A structural budget (5000 path segments) matches by default, as tier
        // medium; `incomplete=pass` and a `high` minimum tier do not match it.
        let segments = "a/".repeat(5000);
        let path = |arg: &str| {
            SemanticLanguageOperator::new(Language::Path, "detectPath", arg)
                .unwrap()
                .execute(&segments)
        };
        let result = path("");
        assert_eq!(result.matched_value.as_deref(), Some("segment_budget"));
        assert_eq!(result.captures.get(1).map(String::as_str), Some("medium"));
        assert!(!path("incomplete=pass").matched);
        assert!(!path("high").matched);
        let semantic = |arg: &str| DetectSemanticOperator::new(arg).unwrap().execute(&segments);
        assert_eq!(
            semantic("langs=path").matched_value.as_deref(),
            Some("segment_budget")
        );
        assert!(!semantic("langs=path incomplete=pass").matched);
        assert!(!semantic("langs=path fail_open_budget").matched);
        assert!(DetectSqli2Operator::new("incomplete=no").is_err());

        // The XML scan window is a size limit, not a structural budget (it
        // was one, and through rule 210003 refused 185 Dev benign_hard
        // bodies); the four structural budgets stay.
        let notice = |language, reason| wafi_semantic::IncompleteInspection {
            language: Some(language),
            reason,
            scanned_bytes: 0,
            input_bytes: 0,
        };
        assert!(!is_structural_budget(&notice(
            Language::Xml,
            "scan_bytes_truncated"
        )));
        for (language, reason) in [
            (Language::Path, "segment_budget"),
            (Language::Shell, "shell_budget"),
            (Language::Template, "template_budget"),
            (Language::Sql, "token_budget"),
        ] {
            assert!(is_structural_budget(&notice(language, reason)), "{reason}");
        }
    }
}
