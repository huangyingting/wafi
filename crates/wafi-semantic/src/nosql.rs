//! NoSQL injection (MongoDB and query-operator injection): detects NoSQL
//! operator keys (`$where`, `$function`, `$ne`, `$gt`, `$regex`, `$expr`,
//! etc.) in JSON object contexts, bracketed query-parameter syntax (`[$ne]`),
//! and bare operator parameter names.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_TOKENS: usize = 2048;

/// Fast prefilter: NoSQL injection requires `$` (operator injection), `;`
/// (MongoDB JS `$where` return-breakout), or `.` + `(` (`db.<coll>.insert(...)`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 3 || !profile.has_alpha() {
        return false;
    }
    if profile.has(ByteClass::Dollar) {
        return true;
    }
    if profile.has(ByteClass::Semicolon)
        && (profile.has_quote() || profile.has(ByteClass::Digit) || profile.has(ByteClass::Paren))
    {
        return true;
    }
    profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren)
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
}

/// Code-executing NoSQL operators.
fn is_exec_operator(op: &[u8]) -> bool {
    const OPS: &[&[u8]] = &[b"$where", b"$function", b"$accumulator"];
    OPS.iter().any(|o| op.eq_ignore_ascii_case(o))
}

/// Query/comparison/logical NoSQL operators.
fn is_query_operator(op: &[u8]) -> bool {
    const OPS: &[&[u8]] = &[
        b"$ne",
        b"$gt",
        b"$gte",
        b"$lt",
        b"$lte",
        b"$regex",
        b"$options",
        b"$expr",
        b"$in",
        b"$nin",
        b"$or",
        b"$and",
        b"$nor",
        b"$not",
        b"$exists",
        b"$elemMatch",
        b"$size",
        b"$type",
        b"$mod",
        b"$all",
        b"$jsonSchema",
        b"$text",
        b"$search",
        b"$comment",
    ];
    OPS.iter().any(|o| op.eq_ignore_ascii_case(o))
}

fn check_mongodb_js(input: &[u8], best: &mut Option<Finding>) {
    // 1. `db.<collection>.<method>(` MongoDB shell/server-side JS calls.
    let mut i = 0usize;
    while i + 8 < input.len() {
        if (input[i] == b'd' || input[i] == b'D')
            && (input[i + 1] == b'b' || input[i + 1] == b'B')
            && input[i + 2] == b'.'
            && (i == 0 || !input[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + 3;
            while j < input.len() && (input[j].is_ascii_alphanumeric() || input[j] == b'_') {
                j += 1;
            }
            if j > i + 3 && j < input.len() && input[j] == b'.' {
                let mstart = j + 1;
                let mut m = mstart;
                while m < input.len() && input[m].is_ascii_alphabetic() {
                    m += 1;
                }
                let method = &input[mstart..m];
                if m < input.len()
                    && input[m] == b'('
                    && (method.eq_ignore_ascii_case(b"insert")
                        || method.eq_ignore_ascii_case(b"insertone")
                        || method.eq_ignore_ascii_case(b"insertmany")
                        || method.eq_ignore_ascii_case(b"find")
                        || method.eq_ignore_ascii_case(b"findone")
                        || method.eq_ignore_ascii_case(b"update")
                        || method.eq_ignore_ascii_case(b"remove")
                        || method.eq_ignore_ascii_case(b"drop")
                        || method.eq_ignore_ascii_case(b"mapreduce"))
                {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "nosql.code_exec",
                            context: "mongo_js",
                            span: i..m + 1,
                        },
                    );
                }
            }
        }
        i += 1;
    }

    // 2. MongoDB `$where` JS breakout: `';return true`, `";return(true)`, `0;return true`.
    let mut k = 0usize;
    while k + 8 < input.len() {
        if input[k] == b';'
            && k > 0
            && (input[k - 1] == b'\'' || input[k - 1] == b'"' || input[k - 1].is_ascii_digit())
        {
            let mut p = k + 1;
            while p < input.len() && input[p].is_ascii_whitespace() {
                p += 1;
            }
            if p + 6 < input.len() && input[p..p + 6].eq_ignore_ascii_case(b"return") {
                let after = &input[p + 6..];
                if let Some(&ch) = after.first()
                    && (ch.is_ascii_whitespace() || ch == b'(' || ch == b'\'' || ch == b'"')
                {
                    let trimmed = after
                        .iter()
                        .position(|&b| !b.is_ascii_whitespace())
                        .map(|o| &after[o..])
                        .unwrap_or(&[]);
                    if trimmed.starts_with(b"true")
                        || trimmed.starts_with(b"(true")
                        || trimmed.starts_with(b"1")
                        || trimmed.starts_with(b"'")
                        || trimmed.starts_with(b"\"")
                    {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "nosql.js_breakout",
                                context: "mongo_js",
                                span: k - 1..input.len(),
                            },
                        );
                    }
                }
            }
        }
        k += 1;
    }
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Detect NoSQL operator and MongoDB JS injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }
    let input = &input[..input.len().min(MAX_SCAN_BYTES)];

    let mut best: Option<Finding> = None;

    if profile.has(ByteClass::Semicolon)
        || (profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren))
    {
        check_mongodb_js(input, &mut best);
    }

    if !profile.has(ByteClass::Dollar) {
        return best;
    }

    let trimmed = input
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map(|s| {
            let e = input
                .iter()
                .rposition(|&b| !b.is_ascii_whitespace())
                .map(|p| p + 1)
                .unwrap_or(s);
            &input[s..e]
        })
        .unwrap_or(&[]);

    // Bare operator key name (e.g. from `ARGS_NAMES` or extracted JSON key).
    if trimmed.starts_with(b"$") && trimmed[1..].iter().all(|b| b.is_ascii_alphabetic()) {
        if is_exec_operator(trimmed) {
            return Some(Finding {
                tier: Tier::High,
                construct: "nosql.code_exec",
                context: "key",
                span: 0..input.len(),
            });
        }
        if is_query_operator(trimmed) {
            return Some(Finding {
                tier: Tier::Medium,
                construct: "nosql.operator_key",
                context: "key",
                span: 0..input.len(),
            });
        }
    }

    let mut i = 0usize;
    let mut tokens = 0usize;

    while i < input.len() {
        if tokens >= MAX_TOKENS {
            update_best(
                &mut best,
                Finding {
                    tier: Tier::Medium,
                    construct: "nosql.over_budget",
                    context: "nosql",
                    span: 0..input.len(),
                },
            );
            break;
        }
        if input[i] != b'$' {
            i += 1;
            continue;
        }

        let start = i;
        let mut j = i + 1;
        while j < input.len() && input[j].is_ascii_alphabetic() {
            j += 1;
        }
        let op = &input[start..j];
        tokens += 1;

        let is_exec = is_exec_operator(op);
        let is_query = !is_exec && is_query_operator(op);
        if !is_exec && !is_query {
            i = j;
            continue;
        }

        // Context 1: Bracketed parameter `foo[$ne]` / `[$where]`.
        let prev_is_lbracket = start > 0 && input[start - 1] == b'[';
        let next_is_rbracket = j < input.len() && input[j] == b']';
        if prev_is_lbracket && next_is_rbracket {
            update_best(
                &mut best,
                Finding {
                    tier: Tier::High,
                    construct: if is_exec {
                        "nosql.code_exec"
                    } else {
                        "nosql.operator_injection"
                    },
                    context: "bracket_param",
                    span: start - 1..j + 1,
                },
            );
            i = j + 1;
            continue;
        }

        // Context 2: JSON / JS object key `{"$ne": ...}`, `{'$where': ...}`, `{$gt: 0}`,
        // or standalone `$where: '...'` / `$comment: '...'` JS object literal fragment.
        let prev_quote = if start > 0 && (input[start - 1] == b'"' || input[start - 1] == b'\'') {
            Some(input[start - 1])
        } else {
            None
        };
        let mut k = j;
        let closed_quote = match prev_quote {
            Some(q) if k < input.len() && input[k] == q => {
                k += 1;
                true
            }
            Some(_) => false,
            None => true,
        };
        if closed_quote {
            while k < input.len() && input[k].is_ascii_whitespace() {
                k += 1;
            }
            let preceded_by_obj = {
                let mut p = if prev_quote.is_some() {
                    start.saturating_sub(1)
                } else {
                    start
                };
                while p > 0 && input[p - 1].is_ascii_whitespace() {
                    p -= 1;
                }
                p == 0 || input[p - 1] == b'{' || input[p - 1] == b','
            };
            if preceded_by_obj && k < input.len() && input[k] == b':' {
                update_best(
                    &mut best,
                    Finding {
                        tier: Tier::High,
                        construct: if is_exec {
                            "nosql.code_exec"
                        } else {
                            "nosql.operator_injection"
                        },
                        context: "json_object",
                        span: start..k + 1,
                    },
                );
            }
        }

        i = j;
    }

    best
}
