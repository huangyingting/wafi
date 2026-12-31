//! NoSQL injection (MongoDB and Redis):
//! - Structural JSON / JS-object / bracketed-parameter parser (`json_query.rs`)
//! - ECMAScript-parsed MongoDB `$where` / `db.<coll>.<method>` JS injection (via `crate::js`)
//! - Redis RESP frame + inline command grammar parser (`redis.rs`) + Lua `redis.call(...)`

mod json_query;
mod redis;

use crate::profile::{ByteClass, ByteProfile, find_byte, scan_with_head_tail};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;

/// Fast prefilter: NoSQL injection requires `$` (operator injection), `;`
/// (JS `$where` return-breakout), `.` + `(` (`db.<coll>.find(...)`, `redis.call(...)`),
/// quote + `&&`/`||` (`' && this.password`), or uppercase Redis commands / RESP `*`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 3 || !profile.has_alpha() {
        return false;
    }
    if profile.has(ByteClass::Dollar)
        || (profile.has(ByteClass::Backslash)
            && profile.has(ByteClass::Brace)
            && profile.has(ByteClass::Colon))
    {
        return true;
    }
    if profile.has(ByteClass::Semicolon)
        && (profile.has_quote() || profile.has(ByteClass::Digit) || profile.has(ByteClass::Paren))
    {
        return true;
    }
    if profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren) {
        return true;
    }
    if profile.has_quote() && profile.has_any(ByteClass::Amp as u32 | ByteClass::Pipe as u32) {
        return true;
    }
    // Redis inline commands (uppercase) or RESP frames (`*<n>\r\n$<len>\r\n`).
    (profile.has(ByteClass::Upper)
        && (profile.has_any(ByteClass::Space as u32 | ByteClass::Newline as u32)
            || matches!(profile.len, 7 | 8)))
        || (profile.has(ByteClass::Newline) && profile.has(ByteClass::OpPunct))
}

pub struct NoSqlAnalyser;

impl Analyser for NoSqlAnalyser {
    fn language(&self) -> Language {
        Language::NoSql
    }

    fn maybe_matches(&self, profile: &ByteProfile) -> bool {
        maybe_matches(profile)
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        detect(input)
    }

    fn detect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> Option<Finding> {
        detect_with_profile(input, profile)
    }

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
    }
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Fast single-pass pre-check for `db.` or `redis.` before running the full JS parser.
fn has_db_or_redis_dot(input: &[u8]) -> bool {
    let mut i = 2usize;
    while let Some(k) = input.get(i..).and_then(|rest| find_byte(rest, b'.')) {
        i += k;
        {
            if &input[i - 2..i] == b"db"
                && (i == 2 || !(input[i - 3].is_ascii_alphanumeric() || input[i - 3] == b'_'))
            {
                return true;
            }
            if i >= 5
                && &input[i - 5..i] == b"redis"
                && (i == 5 || !(input[i - 6].is_ascii_alphanumeric() || input[i - 6] == b'_'))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Parse MongoDB shell/server-side JS and `$where` breakouts via `crate::js`.
fn check_mongodb_and_lua_js(input: &[u8], profile: &ByteProfile, best: &mut Option<Finding>) {
    // 1. Direct JS analysis for `db.<coll>.<method>(...)` and Lua `redis.call(...)` / `redis.pcall(...)`.
    if profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren) && has_db_or_redis_dot(input) {
        let script = crate::js::analyze_script(input);
        if script.has_mongo_db_call {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.code_exec",
                    context: "mongo_js",
                    span: 0..input.len(),
                },
            );
        }
        if script.has_redis_call {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.code_exec",
                    context: "redis",
                    span: 0..input.len(),
                },
            );
        }
    }

    // 2. Quote / numeric breakout into `$where` JS:
    //    `';return true//`, `0;return true`, `'); return db.getCollectionNames(); var x=('`,
    //    `";return(true);var xyz='a`, `admin' && this.password.match(/.*/)//`, `' || this.a == this.a`.
    if profile.has_any(ByteClass::Semicolon as u32 | ByteClass::Amp as u32 | ByteClass::Pipe as u32)
    {
        for (quote, cls, host_q) in [
            (b'\'', ByteClass::SingleQuote, Some(b'\'')),
            (b'"', ByteClass::DoubleQuote, Some(b'"')),
        ] {
            if !profile.has(cls) {
                continue;
            }
            if let Some(pos) = input.iter().position(|&b| b == quote) {
                let mut after = input[pos + 1..].trim_ascii_start();
                // Allow closing `)` / `}` left over from host function/object context (`'); return ...`).
                while let Some(&c) = after.first()
                    && matches!(c, b')' | b'}')
                {
                    after = after[1..].trim_ascii_start();
                }
                let starts_sep =
                    after.starts_with(b";") || after.starts_with(b"&&") || after.starts_with(b"||");
                if starts_sep {
                    let tail = if after.starts_with(b";") {
                        &after[1..]
                    } else {
                        &after[2..]
                    };
                    let parsed = crate::js::analyze_breakout(tail, host_q);
                    if parsed.has_mongo_db_call
                        || (parsed.valid_syntax
                            && (parsed.has_return_truthy
                                || parsed.has_this_access
                                || parsed.has_mongo_sleep
                                || (parsed.has_logical_tautology && !after.starts_with(b";"))))
                    {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "nosql.js_breakout",
                                context: "mongo_js",
                                span: pos..input.len(),
                            },
                        );
                    }
                }
            }
        }
    }

    // Numeric breakout (`0;return true`).
    if profile.has(ByteClass::Semicolon)
        && profile.has(ByteClass::Digit)
        && let Some(semi) = input.iter().position(|&b| b == b';')
        && semi > 0
        && input[..semi].trim_ascii().iter().all(u8::is_ascii_digit)
    {
        let parsed = crate::js::analyze_breakout(&input[semi + 1..], None);
        if parsed.valid_syntax && (parsed.has_return_truthy || parsed.has_this_access) {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.js_breakout",
                    context: "mongo_js",
                    span: 0..input.len(),
                },
            );
        }
    }
}

/// Detect NoSQL operator, MongoDB JS, and Redis RESP/command injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if !maybe_matches(profile) {
        return None;
    }
    let mut best: Option<Finding> = None;

    // 1. Structural JSON/JS-object/bracketed MongoDB operators (also checks `\u0024` escapes).
    if profile.has(ByteClass::Dollar)
        || (profile.has(ByteClass::Backslash) && profile.has(ByteClass::Brace))
    {
        json_query::parse_structured_operators(slice, &mut best);
    }

    // 2. MongoDB JS (`db.<coll>.<method>`, `$where` breakouts) & Redis Lua `redis.call(...)`.
    if profile.has(ByteClass::Semicolon)
        || (profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren))
        || (profile.has_quote() && profile.has_any(ByteClass::Amp as u32 | ByteClass::Pipe as u32))
    {
        check_mongodb_and_lua_js(slice, profile, &mut best);
    }

    // 3. Redis RESP frames & inline admin/exfil commands.
    if (profile.has(ByteClass::Upper)
        && (profile.has_any(ByteClass::Space as u32 | ByteClass::Newline as u32)
            || matches!(profile.len, 7 | 8)))
        || (profile.has(ByteClass::Newline) && profile.has(ByteClass::OpPunct))
    {
        redis::detect_redis(slice, &mut best);
    }

    best
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (finding, truncated) = scan_with_head_tail(input, profile, MAX_SCAN_BYTES, detect_window);
    let incomplete = truncated.map(|scanned_bytes| IncompleteInspection {
        language: Some(Language::NoSql),
        reason: "scan_bytes_truncated",
        scanned_bytes,
        input_bytes: input.len(),
    });
    AnalysisOutcome {
        finding,
        incomplete,
    }
}
