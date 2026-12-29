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

/// Parse an optional `[low|medium|high]` tier argument for a single-language
/// semantic operator.
fn parse_tier_arg(op_name: &str, argument: &str) -> Result<Tier> {
    match argument.trim() {
        "" => Ok(Tier::Medium),
        other => Tier::parse(other).ok_or_else(|| Error::Config {
            message: format!("invalid @{op_name} tier '{other}': expected low, medium or high"),
        }),
    }
}

/// WaFi: SQL injection by context and grammar (`@detectSQLi2`), matching a
/// finding at or above the argument's risk tier (`medium` when empty).
pub struct DetectSqli2Operator {
    tier: Tier,
}

impl DetectSqli2Operator {
    /// `argument` is `low`, `medium`, `high` or empty.
    pub fn new(argument: &str) -> Result<Self> {
        Ok(Self {
            tier: parse_tier_arg("detectSQLi2", argument)?,
        })
    }
}

impl Operator for DetectSqli2Operator {
    fn execute(&self, value: &str) -> OperatorResult {
        match wafi_semantic::sql::detect(&crate::bytes::request_bytes(value)) {
            Some(finding) if finding.tier >= self.tier => {
                OperatorResult::matched(finding.construct.to_string())
            }
            _ => OperatorResult::no_match(),
        }
    }

    fn name(&self) -> &'static str {
        "detectSQLi2"
    }
}

/// Generic single-language WaFi semantic detection operator (`@detectXSS2`,
/// `@detectLookup`, `@detectPath`, `@detectRCE`, `@detectSSTI`, `@detectNoSQL`,
/// `@detectSSRF`, `@detectXXE`).
pub struct SemanticLanguageOperator {
    language: Language,
    op_name: &'static str,
    tier: Tier,
}

impl SemanticLanguageOperator {
    /// Create a single-language semantic operator with an optional tier argument.
    pub fn new(language: Language, op_name: &'static str, argument: &str) -> Result<Self> {
        Ok(Self {
            language,
            op_name,
            tier: parse_tier_arg(op_name, argument)?,
        })
    }
}

impl Operator for SemanticLanguageOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        match wafi_semantic::analyser(self.language).detect(&bytes) {
            Some(finding) if finding.tier >= self.tier => {
                OperatorResult::matched(finding.construct.to_string())
            }
            _ => OperatorResult::no_match(),
        }
    }

    fn name(&self) -> &'static str {
        self.op_name
    }
}

/// Unified multi-language WaFi semantic detection operator (`@detectSemantic`).
///
/// Optional whitespace-separated argument tokens:
/// - `low` | `medium` | `high` (or `tier=…`): minimum tier (default: `medium`)
/// - `decode` | `nodecode`: enable/disable bounded multi-layer decoding (default: off)
/// - `langs=sql,xss,…` (or bare language names): restrict inspected languages (default: all)
pub struct DetectSemanticOperator {
    engine: Engine,
}

impl DetectSemanticOperator {
    /// Parse an optional `@detectSemantic` argument (`[low|medium|high]`,
    /// `[decode|nodecode]`, `[langs=...]`).
    pub fn new(argument: &str) -> Result<Self> {
        let mut config = Config::default();
        let mut explicit_langs: Option<LanguageSet> = None;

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
            } else if let Some(list) = token.strip_prefix("langs=") {
                let set = explicit_langs.get_or_insert(LanguageSet::EMPTY);
                for item in list.split(',') {
                    if item.is_empty() {
                        continue;
                    }
                    let lang = Language::parse(item).ok_or_else(|| Error::Config {
                        message: format!("invalid @detectSemantic language '{item}'"),
                    })?;
                    *set = set.with(lang);
                }
            } else if let Some(lang) = Language::parse(token) {
                let set = explicit_langs.get_or_insert(LanguageSet::EMPTY);
                *set = set.with(lang);
            } else {
                return Err(Error::Config {
                    message: format!(
                        "invalid @detectSemantic option '{token}': expected low|medium|high, decode, or langs=..."
                    ),
                });
            }
        }

        if let Some(langs) = explicit_langs {
            if langs.is_empty() {
                return Err(Error::Config {
                    message: "@detectSemantic langs= must name at least one language".to_string(),
                });
            }
            config.languages = langs;
        }

        Ok(Self {
            engine: Engine::new(config),
        })
    }
}

impl Operator for DetectSemanticOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        match self.engine.detect(&bytes) {
            Some(detailed) => OperatorResult::matched(detailed.finding.construct.to_string()),
            None => OperatorResult::no_match(),
        }
    }

    fn name(&self) -> &'static str {
        "detectSemantic"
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
}
