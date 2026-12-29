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
use wafi_semantic::{Config, Engine, Language, LanguageSet, Tier};

/// Parse the arguments of a single-language semantic operator:
/// `[low|medium|high] [incomplete=pass|match]` (tier `medium` when absent).
fn parse_single_args(op_name: &str, argument: &str) -> Result<(Tier, bool)> {
    let mut tier = Tier::Medium;
    let mut match_incomplete = false;
    for token in argument.split_whitespace() {
        if let Some(policy) = token.strip_prefix("incomplete=") {
            match_incomplete = parse_incomplete_policy(op_name, policy)?;
        } else {
            tier = Tier::parse(token).ok_or_else(|| Error::Config {
                message: format!("invalid @{op_name} tier '{token}': expected low, medium or high"),
            })?;
        }
    }
    Ok((tier, match_incomplete))
}

/// `incomplete=pass` (false) or `incomplete=match` (true).
fn parse_incomplete_policy(op_name: &str, policy: &str) -> Result<bool> {
    match policy.to_ascii_lowercase().as_str() {
        "pass" => Ok(false),
        "match" => Ok(true),
        _ => Err(Error::Config {
            message: format!(
                "invalid @{op_name} incomplete policy '{policy}': expected pass or match"
            ),
        }),
    }
}

/// The match for an inspection that found nothing but hit a budget (#158):
/// `TX.0` is the reason (`decode_budget`, `scan_bytes_truncated`, ...) and
/// `TX.2` the tier `incomplete`, so a rule can record it with
/// `setvar:'tx.semantic_%{TX.2}=%{TX.0}'` (scripts/bench/eval/semantic-rules.conf).
fn incomplete_match(inc: &wafi_semantic::IncompleteInspection) -> OperatorResult {
    OperatorResult::matched_with_captures(
        inc.reason.to_string(),
        vec![
            inc.language.map(Language::as_str).unwrap_or("").to_string(),
            "incomplete".to_string(),
            String::new(),
            inc.reason.to_string(),
            String::new(),
        ],
    )
}

/// One language analyser on `value`: a finding at or above `tier`, else
/// (under `incomplete=match`) a budget the analyser hit.
fn single_language(
    language: Language,
    tier: Tier,
    match_incomplete: bool,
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
        _ => match outcome.incomplete {
            Some(inc) if match_incomplete => incomplete_match(&inc),
            _ => OperatorResult::no_match(),
        },
    }
}

/// WaFi: SQL injection by context and grammar (`@detectSQLi2`), matching a
/// finding at or above the argument's risk tier (`medium` when empty).
pub struct DetectSqli2Operator {
    tier: Tier,
    match_incomplete: bool,
}

impl DetectSqli2Operator {
    /// `argument` is `[low|medium|high] [incomplete=pass|match]`.
    pub fn new(argument: &str) -> Result<Self> {
        let (tier, match_incomplete) = parse_single_args("detectSQLi2", argument)?;
        Ok(Self {
            tier,
            match_incomplete,
        })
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
        single_language(Language::Sql, self.tier, self.match_incomplete, value)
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
    match_incomplete: bool,
}

impl SemanticLanguageOperator {
    /// Create a single-language semantic operator; `argument` is
    /// `[low|medium|high] [incomplete=pass|match]`.
    pub fn new(language: Language, op_name: &'static str, argument: &str) -> Result<Self> {
        let (tier, match_incomplete) = parse_single_args(op_name, argument)?;
        Ok(Self {
            language,
            op_name,
            tier,
            match_incomplete,
        })
    }
}

impl Operator for SemanticLanguageOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        single_language(self.language, self.tier, self.match_incomplete, value)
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
/// - `incomplete=pass` | `incomplete=match`: what a value whose inspection hit a
///   budget (`InspectionReport::incomplete`, #158) and produced no finding does;
///   `match` matches it with tier (`TX.2`) `incomplete` and the reason as
///   `TX.0` (default: `pass`)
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
    match_incomplete: bool,
}

impl DetectSemanticOperator {
    /// Parse an optional `@detectSemantic` argument (`[low|medium|high]`,
    /// `[decode|nodecode]`, `[fail_open_budget]`, `[oast=...]`, `[langs=...]`).
    pub fn new(argument: &str) -> Result<Self> {
        let mut config = Config::default();
        let mut explicit_langs: Option<LanguageSet> = None;
        let mut excluded_langs = LanguageSet::EMPTY;
        let mut match_incomplete = false;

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
            } else if token.eq_ignore_ascii_case("fail_open_budget") {
                config.fail_closed_over_budget = false;
            } else if let Some(policy) = token.strip_prefix("incomplete=") {
                match_incomplete = parse_incomplete_policy("detectSemantic", policy)?;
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
                        let (langs, _legacy) =
                            Language::parse_compat(item).ok_or_else(|| Error::Config {
                                message: format!("invalid @detectSemantic language '{item}'"),
                            })?;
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
            } else if let Some((langs, _legacy)) = Language::parse_compat(token) {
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

        Ok(Self {
            engine: Engine::new(config),
            match_incomplete,
        })
    }
}

impl Operator for DetectSemanticOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        let report = self.engine.inspect(&bytes);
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
            None => match report.incomplete.first() {
                Some(inc) if self.match_incomplete => incomplete_match(inc),
                _ => OperatorResult::no_match(),
            },
        }
    }

    fn execute_for_rule(&self, value: &str, negated: bool) -> OperatorResult {
        if negated && !self.match_incomplete {
            let bytes = crate::bytes::request_bytes(value);
            return match self.engine.detect(&bytes) {
                Some(detailed) => OperatorResult::matched(detailed.finding.construct.to_string()),
                None => OperatorResult::no_match(),
            };
        }
        self.execute(value)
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

impl DetectResponseLeakOperator {
    /// Parse an optional `@detectResponseLeak` argument (`[low|medium|high] [pii] [max_bytes=N]`).
    pub fn new(argument: &str) -> Result<Self> {
        let mut config = wafi_semantic::response::ResponseConfig::default();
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
                if parsed == 0 {
                    return Err(Error::Config {
                        message: "@detectResponseLeak max_bytes must be > 0".to_string(),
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

    /// #158: a value whose inspection hit a budget and found nothing passes by
    /// default and matches with tier `incomplete` under `incomplete=match`.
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
        assert!(DetectSqli2Operator::new("incomplete=no").is_err());
    }
}
