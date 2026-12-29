//! SQL injection: the value is tried in each context an application might
//! splice it into (bare, inside a quoted string or name, or after a number);
//! what follows the breakout must be SQL that changes the query.

mod grammar;
mod lexer;

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};
use grammar::{Before, Seen};

/// Fast prefilter: any SQL injection needs at least 2 bytes (e.g. `'#`) and a
/// quote, whitespace/control separator (`0x00..=0x20`, `0xA0`), operator,
/// parenthesis, or comment/separator punctuation. Plain alphanumeric tokens
/// skip SQL analysis.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 2
        && profile.has_any(
            ByteClass::SingleQuote as u32
                | ByteClass::DoubleQuote as u32
                | ByteClass::Backtick as u32
                | ByteClass::Space as u32
                | ByteClass::Newline as u32
                | ByteClass::Nul as u32
                | ByteClass::Control as u32
                | ByteClass::Paren as u32
                | ByteClass::Semicolon as u32
                | ByteClass::Equals as u32
                | ByteClass::Lt as u32
                | ByteClass::Gt as u32
                | ByteClass::Pipe as u32
                | ByteClass::Amp as u32
                | ByteClass::Slash as u32
                | ByteClass::Hash as u32
                | ByteClass::OpPunct as u32
                | ByteClass::Bang as u32
                | ByteClass::High as u32,
        )
}

pub struct SqlAnalyser;

impl Analyser for SqlAnalyser {
    fn language(&self) -> Language {
        Language::Sql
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
}

fn judge(seen: &Seen, quoted: bool) -> Option<(Tier, &'static str)> {
    use Tier::{High, Low, Medium};
    let injected = quoted || seen.closed_paren || seen.truncated;
    // A bare identifier followed by conditions is filter syntax or prose.
    let value_head = quoted || !seen.word_head;
    let tautology = seen.boolean
        && value_head
        && (seen.constant_comparison || (seen.true_condition && injected));
    let real_union = seen.union_select && (seen.union_sql_item || seen.truncated || quoted);
    if !seen.complete {
        // Invalid further on: the database would reject it, but the
        // dangerous part is there.
        let construct = if real_union && (value_head || seen.truncated || seen.dangerous) {
            "sql.union_select"
        } else if seen.dangerous && (quoted || seen.boolean) {
            "sql.dangerous_function"
        } else if tautology && quoted {
            "sql.tautology"
        } else {
            return seen.over_budget.then_some((Medium, "sql.over_budget"));
        };
        return Some((Medium, construct));
    }
    Some(if seen.stacked {
        (High, "sql.stacked_statement")
    } else if real_union {
        (High, "sql.union_select")
    } else if seen.dangerous {
        let tier = if quoted || seen.operator {
            High
        } else {
            Medium
        };
        (tier, "sql.dangerous_function")
    } else if seen.file_write {
        (High, "sql.file_write")
    } else if seen.procedure {
        (High, "sql.procedure_analyse")
    } else if tautology {
        (High, "sql.tautology")
    } else if seen.subquery && (quoted || seen.operator) {
        (High, "sql.subquery")
    } else if seen.subquery && seen.function {
        (Medium, "sql.subquery")
    } else if seen.boolean && seen.comparison && value_head {
        let tier = if quoted || seen.function {
            High
        } else {
            Medium
        };
        (tier, "sql.boolean_condition")
    } else if quoted && seen.constant_comparison && !seen.unterminated_prose_cmp {
        (Medium, "sql.tautology")
    } else if seen.order_by && (injected || seen.order_by_position) {
        let tier = if injected { High } else { Medium };
        (tier, "sql.order_by")
    } else if quoted && seen.truncated {
        (Medium, "sql.comment_truncation")
    } else if quoted && seen.boolean {
        (Low, "sql.boolean_fragment")
    } else {
        return None;
    })
}

/// The most severe SQL injection `input` forms in any context.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    if crate::profile::is_likely_binary(input, profile) {
        return None;
    }
    let mut best: Option<Finding> = None;
    let mut consider =
        |start: usize, backslash: bool, before: Before, context: &'static str| -> bool {
            let seen = grammar::walk(input, start, backslash, before);
            let Some((mut tier, construct)) = judge(&seen, before == Before::String) else {
                return false;
            };
            // Works only if the application supplies the head of the expression.
            if before == Before::Value {
                tier = tier.min(Tier::Medium);
            }
            if best.as_ref().is_none_or(|b| tier > b.tier) {
                best = Some(Finding {
                    tier,
                    construct,
                    context,
                    span: start..input.len(),
                });
            }
            best.as_ref().is_some_and(|b| b.tier == Tier::High)
        };

    if consider(0, true, Before::Nothing, "bare") {
        return best;
    }
    // Dialects disagree on whether `\` escapes, which moves the breakout.
    let modes: &[bool] = if profile.has(ByteClass::Backslash) {
        if consider(0, false, Before::Nothing, "bare") {
            return best;
        }
        &[true, false]
    } else {
        &[true]
    };
    if profile.has_quote() {
        for (quote, cls, context) in [
            (b'\'', ByteClass::SingleQuote, "single_quoted"),
            (b'"', ByteClass::DoubleQuote, "double_quoted"),
            (b'`', ByteClass::Backtick, "backtick"),
        ] {
            if !profile.has(cls) {
                continue;
            }
            for &backslash in modes {
                let escapes = backslash && quote != b'`';
                if let Some(start) = lexer::string_end(input, 0, quote, escapes)
                    && consider(start, backslash, Before::String, context)
                {
                    return best;
                }
            }
        }
    }
    for &backslash in modes {
        consider(0, backslash, Before::Value, "after_value");
    }

    // Embedded breakout after an arbitrary prefix (e.g. a URL path `/blog)) UNION ALL SELECT ...`,
    // a random token `foo-1 waitfor delay '0:0:15' --`, or `prefix) AND (SELECT ...)`).
    let has_paren = profile.has(ByteClass::Paren);
    let has_kw_sep = profile.len >= 13
        && profile.has_any(
            ByteClass::Space as u32
                | ByteClass::Newline as u32
                | ByteClass::Slash as u32
                | ByteClass::OpPunct as u32,
        );
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && profile.has_alpha()
        && (has_paren || has_kw_sep)
    {
        let scan_len = input.len().min(64 * 1024);
        let bytes = &input[..scan_len];
        let mut i = 1usize;
        let mut probes = 0usize;
        while i < scan_len && probes < 8 {
            let b = bytes[i];
            if has_paren && b == b')' && bytes[i - 1] != b')' {
                let mut k = i;
                while k < scan_len && bytes[k] == b')' {
                    k += 1;
                }
                let mut ws = k;
                while ws < scan_len && bytes[ws] <= 0x20 {
                    ws += 1;
                }
                let rest = &bytes[ws..];
                let starts_clause = (ws >= k
                    && rest.first() == Some(&b';')
                    && rest[1..]
                        .trim_ascii_start()
                        .first()
                        .is_some_and(|&c| c == b'(' || c.is_ascii_alphabetic()))
                    || (ws > k
                        && ((rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"union"))
                            || (rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"waitfor"))
                            || (rest.len() >= 3
                                && rest[..3].eq_ignore_ascii_case(b"and")
                                && rest.get(3).is_some_and(|&c| c <= 0x20 || c == b'('))
                            || (rest.len() >= 2
                                && rest[..2].eq_ignore_ascii_case(b"or")
                                && rest.get(2).is_some_and(|&c| c <= 0x20 || c == b'('))
                            || (rest.len() >= 2
                                && rest[..2].eq_ignore_ascii_case(b"as")
                                && rest.get(2).is_some_and(|&c| c <= 0x20))));
                if starts_clause {
                    probes += 1;
                    let seen = grammar::walk(input, i, true, Before::Value);
                    if let Some((tier, construct)) = judge(&seen, false) {
                        let strong = seen.union_select
                            || seen.stacked
                            || seen.dangerous
                            || seen.subquery
                            || (seen.boolean && seen.constant_comparison);
                        if strong && best.as_ref().is_none_or(|cur| tier > cur.tier) {
                            best = Some(Finding {
                                tier,
                                construct,
                                context: "embedded_paren",
                                span: i..input.len(),
                            });
                        }
                    }
                    i = k;
                    continue;
                }
            } else if (b == b'w' || b == b'W')
                && i + 12 <= scan_len
                && !bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i..i + 7].eq_ignore_ascii_case(b"waitfor")
                && bytes.get(i + 7).is_some_and(|&c| c <= 0x20)
            {
                probes += 1;
                let seen = grammar::walk(input, i, true, Before::Value);
                if seen.stacked && best.as_ref().is_none_or(|cur| Tier::High > cur.tier) {
                    best = Some(Finding {
                        tier: Tier::High,
                        construct: "sql.stacked_statement",
                        context: "embedded_waitfor",
                        span: i..input.len(),
                    });
                }
                i += 7;
                continue;
            } else if (b == b'u' || b == b'U')
                && i + 12 <= scan_len
                && matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b'/' | b',' | b'+'
                )
                && bytes[i..i + 5].eq_ignore_ascii_case(b"union")
                && bytes.get(i + 5).is_some_and(|&c| c <= 0x20 || c == b'/')
            {
                // Avoid matching English prose like "How do I use UNION SELECT 1,2 in MySQL?".
                let prefix = &bytes[..i];
                let prose_words = prefix
                    .split(|&c| c <= 0x20)
                    .filter(|w| !w.is_empty() && w.iter().all(u8::is_ascii_alphabetic))
                    .count();
                if prose_words < 2 {
                    probes += 1;
                    let seen = grammar::walk(input, i, true, Before::Nothing);
                    if seen.union_select
                        && (seen.union_sql_item || seen.truncated)
                        && (seen.complete || seen.truncated || seen.dangerous)
                    {
                        let tier = if seen.complete {
                            Tier::High
                        } else {
                            Tier::Medium
                        };
                        if best.as_ref().is_none_or(|cur| tier > cur.tier) {
                            best = Some(Finding {
                                tier,
                                construct: "sql.union_select",
                                context: "embedded_union",
                                span: i..input.len(),
                            });
                        }
                    }
                }
                i += 5;
                continue;
            }
            i += 1;
        }
    }
    best
}
