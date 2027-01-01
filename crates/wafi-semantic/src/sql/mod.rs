//! SQL injection: the value is tried in each context an application might
//! splice it into (bare, inside a quoted string or name, or after a number);
//! what follows the breakout must be SQL that changes the query.

mod grammar;
mod lexer;

use crate::profile::{ByteClass, ByteProfile, find_any, position_in};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};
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

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
    }
}

fn judge(seen: &Seen, quoted: bool) -> Option<(Tier, &'static str)> {
    use Tier::{High, Low, Medium};
    let injected = quoted || seen.closed_paren || seen.truncated;
    // A bare identifier followed by conditions is filter syntax or prose.
    let value_head = quoted || !seen.word_head;
    let tautology = seen.boolean
        && value_head
        && (seen.constant_comparison || seen.sql_truthy || (seen.true_condition && injected));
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
    } else if seen.conditional_cmp {
        let tier = if quoted || seen.constant_comparison {
            High
        } else {
            Medium
        };
        (tier, "sql.boolean_condition")
    } else if seen.boolean && seen.comparison && value_head {
        let tier = if quoted || seen.function {
            High
        } else {
            Medium
        };
        (tier, "sql.boolean_condition")
    } else if (quoted && seen.constant_comparison && !seen.unterminated_prose_cmp)
        || seen.implicit_cast_bypass
    {
        (Medium, "sql.tautology")
    } else if seen.order_by && (injected || seen.order_by_position) {
        let tier = if injected { High } else { Medium };
        (tier, "sql.order_by")
    } else if quoted && seen.truncated {
        (Medium, "sql.comment_truncation")
    } else if seen.implicit_cast_fragment {
        (Low, "sql.implicit_cast_fragment")
    } else if quoted && seen.boolean {
        (Low, "sql.boolean_fragment")
    } else {
        return None;
    })
}

/// A parenthesised group right after the quote that closes the
/// application's string, walked as an expression of its own:
/// `'(select*from(select(sleep(20)))a)'`. No dialect lets `(` follow a
/// string literal, so as written this never runs, but it is how scanners
/// probe for time-based blind injection (Burp's active scan sends exactly
/// this); with a joining operator (`'+(select ...)+'`) the same subquery is
/// High. The caller reports it only when the group holds a subquery calling
/// a dangerous function (a delay, a file read, an error-based extractor).
fn glued_subquery(input: &[u8], start: usize, backslash: bool) -> Option<grammar::Seen> {
    let mut lexer = lexer::Lexer::new(input, start, backslash);
    let open = lexer.next_token()?;
    (open.kind == lexer::Kind::Open)
        .then(|| grammar::walk(input, open.start, backslash, Before::Nothing))
}

/// The most severe SQL injection `input` forms in any context.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

/// SQL white space, which ends a prose word.
const SQL_SPACE: [bool; 256] = {
    let mut table = [false; 256];
    let bytes = *b" \t\n\x0b\x0c\r";
    let mut k = 0;
    while k < bytes.len() {
        table[bytes[k] as usize] = true;
        k += 1;
    }
    table
};

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if profile.has(ByteClass::High)
        && let Some(spaced) = crate::spaces::with_plain_spaces(input)
    {
        return inspect_sql(&spaced, &ByteProfile::of(&spaced));
    }
    inspect_sql(input, profile)
}

fn inspect_sql(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    let mut best: Option<Finding> = None;
    let mut saw_over_budget = false;
    let mut consider =
        |start: usize, backslash: bool, before: Before, context: &'static str| -> bool {
            let seen = grammar::walk(input, start, backslash, before);
            saw_over_budget |= seen.over_budget;
            let verdict = judge(&seen, before == Before::String).or_else(|| {
                if before != Before::String {
                    return None;
                }
                let probe = glued_subquery(input, start, backslash)?;
                saw_over_budget |= probe.over_budget;
                (probe.subquery && probe.dangerous).then_some((Tier::Medium, "sql.subquery_probe"))
            });
            let Some((mut tier, construct)) = verdict else {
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
        return AnalysisOutcome {
            finding: best,
            incomplete: None,
        };
    }
    // Dialects disagree on whether `\` escapes, which moves the breakout.
    let modes: &[bool] = if profile.has(ByteClass::Backslash) {
        if consider(0, false, Before::Nothing, "bare") {
            return AnalysisOutcome {
                finding: best,
                incomplete: None,
            };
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
                    return AnalysisOutcome {
                        finding: best,
                        incomplete: None,
                    };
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
    let mut probe_budget_hit = false;
    let mut embedded_truncated = false;
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && profile.has_alpha()
        && (has_paren || has_kw_sep)
    {
        const EMBEDDED_SCAN_CAP: usize = 64 * 1024;
        const MAX_EMBEDDED_PROBES: usize = 16;
        embedded_truncated = input.len() > EMBEDDED_SCAN_CAP;
        let scan_len = input.len().min(EMBEDDED_SCAN_CAP);
        let bytes = &input[..scan_len];
        let mut i = 1usize;
        let mut probes = 0usize;
        // Incrementally count ASCII-alphabetic whitespace-delimited words before `i`
        // so embedded `union` probing stays strictly O(N) (#157).
        let mut prose_words = 0usize;
        // Only SQL white space ends a prose word: control bytes would let
        // padding switch the `union` probe off.
        let space = |c: u8| matches!(c, b' ' | 0x09..=0x0d);
        let mut in_word = !space(bytes[0]);
        let mut word_all_alpha = bytes[0].is_ascii_alphabetic();

        while i < scan_len {
            // Only `)`, `w` and `u` (either case) start a probe; the bytes
            // before the next one just move the word count, which stops
            // mattering once two prose words are seen (`union` needs fewer).
            let rest = &bytes[i..];
            let next = if prose_words >= 2 {
                find_any(rest, *b")wW")
            } else {
                find_any(rest, *b")wWuU")
            };
            let j = next.map_or(scan_len, |k| i + k);
            if prose_words < 2 {
                let mut k = i;
                while k < j {
                    let c = bytes[k];
                    if space(c) {
                        if in_word && word_all_alpha {
                            prose_words += 1;
                        }
                        in_word = false;
                    } else if !in_word {
                        in_word = true;
                        word_all_alpha = c.is_ascii_alphabetic();
                    } else if word_all_alpha {
                        word_all_alpha = c.is_ascii_alphabetic();
                    } else {
                        // The word is no prose word whatever follows in it.
                        k += position_in(&SQL_SPACE, &bytes[k..j]).unwrap_or(j - k);
                        continue;
                    }
                    k += 1;
                }
            }
            i = j;
            if i == scan_len {
                break;
            }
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
                    if probes >= MAX_EMBEDDED_PROBES {
                        probe_budget_hit = true;
                        break;
                    }
                    probes += 1;
                    let seen = grammar::walk(input, i, true, Before::Value);
                    saw_over_budget |= seen.over_budget;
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
                            if tier == Tier::High {
                                break;
                            }
                        }
                    }
                    // Advance `i` to `k` while updating incremental word state.
                    for &c in &bytes[i..k] {
                        if space(c) {
                            if in_word && word_all_alpha {
                                prose_words += 1;
                            }
                            in_word = false;
                        } else if !in_word {
                            in_word = true;
                            word_all_alpha = c.is_ascii_alphabetic();
                        } else {
                            word_all_alpha &= c.is_ascii_alphabetic();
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
                if probes >= MAX_EMBEDDED_PROBES {
                    probe_budget_hit = true;
                    break;
                }
                probes += 1;
                let seen = grammar::walk(input, i, true, Before::Value);
                saw_over_budget |= seen.over_budget;
                if seen.stacked && best.as_ref().is_none_or(|cur| Tier::High > cur.tier) {
                    best = Some(Finding {
                        tier: Tier::High,
                        construct: "sql.stacked_statement",
                        context: "embedded_waitfor",
                        span: i..input.len(),
                    });
                    break;
                }
            } else if prose_words < 2
                && (b == b'u' || b == b'U')
                && i + 12 <= scan_len
                // Any byte a database may read as a space (SQL Server
                // takes every control), a comment's end or a separator.
                && matches!(bytes[i - 1], 0..=b' ' | b'/' | b',' | b'+')
                && bytes[i..i + 5].eq_ignore_ascii_case(b"union")
                && bytes.get(i + 5).is_some_and(|&c| c <= 0x20 || c == b'/')
            {
                // Include an unclosed alphabetic word right before `i` if separated by `/` or `,`.
                let effective_words =
                    prose_words + usize::from(in_word && word_all_alpha && bytes[i - 1] <= 0x20);
                if effective_words < 2 {
                    if probes >= MAX_EMBEDDED_PROBES {
                        probe_budget_hit = true;
                        break;
                    }
                    probes += 1;
                    let seen = grammar::walk(input, i, true, Before::Nothing);
                    saw_over_budget |= seen.over_budget;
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
                            if tier == Tier::High {
                                break;
                            }
                        }
                    }
                }
            }

            if space(b) {
                if in_word && word_all_alpha {
                    prose_words += 1;
                }
                in_word = false;
            } else if !in_word {
                in_word = true;
                word_all_alpha = b.is_ascii_alphabetic();
            } else {
                word_all_alpha &= b.is_ascii_alphabetic();
            }
            i += 1;
        }
    }

    let incomplete = if probe_budget_hit {
        Some(IncompleteInspection {
            language: Some(Language::Sql),
            reason: "embedded_probe_budget",
            scanned_bytes: input.len().min(64 * 1024),
            input_bytes: input.len(),
        })
    } else if saw_over_budget {
        Some(IncompleteInspection {
            language: Some(Language::Sql),
            reason: "token_budget",
            scanned_bytes: input.len(),
            input_bytes: input.len(),
        })
    } else if embedded_truncated && best.is_none() {
        Some(IncompleteInspection {
            language: Some(Language::Sql),
            reason: "scan_bytes_truncated",
            scanned_bytes: 64 * 1024,
            input_bytes: input.len(),
        })
    } else {
        None
    };

    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
