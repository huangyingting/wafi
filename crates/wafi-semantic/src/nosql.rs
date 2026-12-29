//! NoSQL injection (MongoDB and query-operator injection): detects NoSQL
//! operator keys (`$where`, `$function`, `$ne`, `$gt`, `$regex`, `$expr`,
//! etc.) in JSON object contexts, bracketed query-parameter syntax (`[$ne]`),
//! and bare operator parameter names.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_TOKENS: usize = 2048;

/// Fast prefilter: NoSQL operator injection requires `$`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    profile.len >= 3 && profile.has(ByteClass::Dollar) && profile.has_alpha()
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
    ];
    OPS.iter().any(|o| op.eq_ignore_ascii_case(o))
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Detect NoSQL operator injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    if input.len() > MAX_INPUT_BYTES {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "nosql.over_budget",
            context: "nosql",
            span: 0..input.len(),
        });
    }
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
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

    let mut best: Option<Finding> = None;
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

        // Context 2: JSON / JS object key `{"$ne": ...}`, `{'$where': ...}`, `{$gt: 0}`.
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
                p > 0 && (input[p - 1] == b'{' || input[p - 1] == b',')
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
