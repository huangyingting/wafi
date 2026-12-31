//! Bounded structural parser for MongoDB JSON/BSON operator queries and
//! HTTP bracketed parameter syntax (`key[$op]=val`, `{"$ne": ""}`, `{"\u0024gt": 0}`).
//!
//! Tracks exact container nesting (`Object` key vs value, `Array`, `Paren`) so:
//! - `$op` inside a JSON string *value* (`{"note": "$ne"}`) is never flagged
//! - GraphQL variable lists `($type: CatalogType!)` inside `(...)` are ignored
//! - `"$type"` is validated against real MongoDB BSON type selectors (rejecting
//!   JSON.NET discriminators like `{"$type": "ImageItem"}`)
//! - `\u0024` JSON unicode escapes inside object keys are decoded before judging

use crate::profile::find_byte2;
use std::ops::Range;

use crate::js::decode_js_string;
use crate::{Finding, Tier};

const MAX_DEPTH: usize = 64;

/// Code-executing NoSQL operators.
pub(crate) fn is_exec_operator(op: &[u8]) -> bool {
    const OPS: &[&[u8]] = &[b"$where", b"$function", b"$accumulator"];
    OPS.iter().any(|o| op.eq_ignore_ascii_case(o))
}

/// Query/comparison/logical NoSQL operators.
pub(crate) fn is_query_operator(op: &[u8]) -> bool {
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

fn is_valid_bson_type_value(after_colon: &[u8]) -> bool {
    let trimmed = after_colon.trim_ascii_start();
    let Some(&first) = trimmed.first() else {
        return false;
    };
    if first.is_ascii_digit() || first == b'-' || first == b'[' {
        return true;
    }
    if first == b'"' || first == b'\'' {
        let rest = &trimmed[1..];
        let Some(end) = rest.iter().position(|&b| b == first) else {
            return false;
        };
        let alias = &rest[..end];
        const BSON_ALIASES: &[&[u8]] = &[
            b"double",
            b"string",
            b"object",
            b"array",
            b"bindata",
            b"undefined",
            b"objectid",
            b"bool",
            b"date",
            b"null",
            b"regex",
            b"dbpointer",
            b"javascript",
            b"symbol",
            b"javascriptwithscope",
            b"int",
            b"timestamp",
            b"long",
            b"decimal",
            b"minkey",
            b"maxkey",
            b"number",
        ];
        return BSON_ALIASES.iter().any(|a| alias.eq_ignore_ascii_case(a));
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Object { expect_key: bool },
    Array,
    Paren,
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// MongoDB update operators specific to MongoDB (never used in Mixpanel/Amplitude telemetry).
fn is_mongo_specific_update_op(op: &[u8]) -> bool {
    const OPS: &[&[u8]] = &[
        b"$pull",
        b"$rename",
        b"$currentDate",
        b"$addToSet",
        b"$pop",
        b"$mul",
        b"$bit",
        b"$setOnInsert",
    ];
    OPS.iter().any(|o| op.eq_ignore_ascii_case(o))
}

/// MongoDB update operators also used in Mixpanel/Amplitude analytics event batches
/// (`events: [{"user_properties": {"$set": {...}}}]`). Only flagged in a top-level
/// update document (not inside a JSON array `[...]` and at object depth ≤ 2).
fn is_generic_update_op(op: &[u8]) -> bool {
    const OPS: &[&[u8]] = &[b"$set", b"$unset", b"$inc", b"$push"];
    OPS.iter().any(|o| op.eq_ignore_ascii_case(o))
}

fn record_operator(
    op: &[u8],
    span: Range<usize>,
    context: &'static str,
    after_colon: Option<&[u8]>,
    in_update_doc: bool,
    best: &mut Option<Finding>,
) {
    if is_exec_operator(op) {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "nosql.code_exec",
                context,
                span,
            },
        );
        return;
    }
    if is_mongo_specific_update_op(op) || is_generic_update_op(op) {
        let allowed = is_mongo_specific_update_op(op) || in_update_doc;
        if allowed
            && let Some(val) = after_colon
            && val.trim_ascii_start().starts_with(b"{")
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.operator_injection",
                    context,
                    span,
                },
            );
        }
        return;
    }
    if !is_query_operator(op) {
        return;
    }
    // Validate `$type` against BSON type values so JSON.NET `{"$type":"ImageItem"}` never FPs.
    if op.eq_ignore_ascii_case(b"$type")
        && let Some(val) = after_colon
        && !is_valid_bson_type_value(val)
    {
        return;
    }
    update_best(
        best,
        Finding {
            tier: Tier::High,
            construct: "nosql.operator_injection",
            context,
            span,
        },
    );
}

/// Parse JSON / JS-object literals and bracketed HTTP query parameter syntax
/// (`password[$ne]`, `{"$gt": ""}`, `{"\u0024ne": ""}`, `$where: '1 == 1'`).
/// The bytes [`parse_structured_operators`] reads: white space, brackets,
/// separators, quotes and `$`.
const STRUCTURE: [bool; 256] = {
    let mut table = [false; 256];
    let bytes = *b" \t\n\x0c\r{}()[]:,\"'$";
    let mut k = 0;
    while k < bytes.len() {
        table[bytes[k] as usize] = true;
        k += 1;
    }
    table
};

pub(crate) fn parse_structured_operators(input: &[u8], best: &mut Option<Finding>) {
    // 1. Bare operator key name (`$where`, `$ne`).
    let trimmed = input.trim_ascii();
    if trimmed.starts_with(b"$")
        && trimmed.len() >= 3
        && trimmed[1..].iter().all(u8::is_ascii_alphabetic)
    {
        if is_exec_operator(trimmed) {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "nosql.code_exec",
                    context: "key",
                    span: 0..input.len(),
                },
            );
            return;
        }
        if is_query_operator(trimmed)
            && !trimmed.eq_ignore_ascii_case(b"$type")
            && !trimmed.eq_ignore_ascii_case(b"$search")
            && !trimmed.eq_ignore_ascii_case(b"$comment")
        {
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct: "nosql.operator_key",
                    context: "key",
                    span: 0..input.len(),
                },
            );
            return;
        }
    }

    // 2. Structural JSON / JS-object + bracket-parameter pass.
    let mut stack: Vec<Container> = Vec::with_capacity(16);
    let mut i = 0usize;
    let mut tokens = 0usize;

    // Every iteration consumes at least one byte, so the pass is linear without
    // a token cap (a cap here used to end the scan silently, #158).
    while i < input.len() {
        let b = input[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                if stack.len() < MAX_DEPTH {
                    stack.push(Container::Object { expect_key: true });
                }
                tokens += 1;
                i += 1;
            }
            b'}' => {
                if matches!(stack.last(), Some(Container::Object { .. })) {
                    stack.pop();
                }
                tokens += 1;
                i += 1;
            }
            b'(' => {
                if stack.len() < MAX_DEPTH {
                    stack.push(Container::Paren);
                }
                tokens += 1;
                i += 1;
            }
            b')' => {
                if matches!(stack.last(), Some(Container::Paren)) {
                    stack.pop();
                }
                tokens += 1;
                i += 1;
            }
            b'[' => {
                // Check HTTP bracketed query parameter syntax `key[$op]` (not inside a JSON object value).
                let start = i;
                let mut k = i + 1;
                while k < input.len() && input[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < input.len() && input[k] == b'$' {
                    let op_start = k;
                    k += 1;
                    while k < input.len() && input[k].is_ascii_alphabetic() {
                        k += 1;
                    }
                    let op = &input[op_start..k];
                    while k < input.len() && input[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < input.len() && input[k] == b']' {
                        record_operator(op, start..k + 1, "bracket_param", None, false, best);
                        tokens += 1;
                        i = k + 1;
                        continue;
                    }
                }
                if stack.len() < MAX_DEPTH {
                    stack.push(Container::Array);
                }
                tokens += 1;
                i += 1;
            }
            b']' => {
                if matches!(stack.last(), Some(Container::Array)) {
                    stack.pop();
                }
                tokens += 1;
                i += 1;
            }
            b':' => {
                if let Some(Container::Object { expect_key }) = stack.last_mut() {
                    *expect_key = false;
                }
                tokens += 1;
                i += 1;
            }
            b',' => {
                if let Some(Container::Object { expect_key }) = stack.last_mut() {
                    *expect_key = true;
                }
                tokens += 1;
                i += 1;
            }
            b'"' | b'\'' => {
                // Handle JS/Mongo host-string breakout at start (`', $where: '1 == 1`, `"}, {"$ne": ""}`):
                // if a leading quote is immediately followed by `,`, `}`, or `)`, treat it as closing
                // the host string rather than opening a new JSON string literal.
                if tokens == 0
                    && stack.is_empty()
                    && input
                        .get(i + 1)
                        .is_some_and(|&c| matches!(c, b',' | b'}' | b')'))
                {
                    tokens += 1;
                    i += 1;
                    continue;
                }
                let q = b;
                let start = i;
                i += 1;
                loop {
                    let Some(k) = input.get(i..).and_then(|r| find_byte2(r, b'\\', q)) else {
                        i = input.len();
                        break;
                    };
                    i += k;
                    if input[i] == b'\\' && i + 1 < input.len() {
                        i += 2;
                        continue;
                    }
                    if input[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                tokens += 1;

                // Determine if this quoted string is an object key (either inside `{...}` expecting a key,
                // OR top-level fragment `"$ne": ""` followed immediately by `:`).
                let in_obj_key =
                    matches!(stack.last(), Some(Container::Object { expect_key: true }));
                let at_top = stack.is_empty();
                if in_obj_key || at_top {
                    let mut after = i;
                    while after < input.len() && input[after].is_ascii_whitespace() {
                        after += 1;
                    }
                    if after < input.len() && input[after] == b':' {
                        let decoded = decode_js_string(&input[start..i]);
                        if decoded.starts_with(b"$") {
                            let in_update_doc =
                                !stack.iter().any(|c| matches!(c, Container::Array))
                                    && stack.len() <= 2;
                            record_operator(
                                &decoded,
                                start..after + 1,
                                "json_object",
                                Some(&input[after + 1..]),
                                in_update_doc,
                                best,
                            );
                        }
                    }
                }
            }
            b'$' => {
                // Unquoted JS/Mongo object key (`{$ne: 1}`, `$where: '1 == 1'`).
                // Never treat GraphQL variable declarations inside `(...)` as MongoDB operators!
                let start = i;
                i += 1;
                while i < input.len() && input[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let op = &input[start..i];
                tokens += 1;

                let in_paren = matches!(stack.last(), Some(Container::Paren));
                let in_obj_key =
                    matches!(stack.last(), Some(Container::Object { expect_key: true }));
                let at_top = stack.is_empty();
                if !in_paren && (in_obj_key || at_top) {
                    let mut after = i;
                    while after < input.len() && input[after].is_ascii_whitespace() {
                        after += 1;
                    }
                    if after < input.len() && input[after] == b':' {
                        let after_colon = &input[after + 1..];
                        // Guard against top-level GraphQL type annotations `$type: String!`.
                        let val_trim = after_colon.trim_ascii_start();
                        let looks_graphql_type =
                            val_trim.first().is_some_and(u8::is_ascii_uppercase)
                                && val_trim
                                    .iter()
                                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                                    .count()
                                    > 0
                                && val_trim
                                    .iter()
                                    .find(|c| !(c.is_ascii_alphanumeric() || **c == b'_'))
                                    .is_some_and(|&c| matches!(c, b'!' | b')' | b',' | b'='));
                        if !looks_graphql_type {
                            let in_update_doc =
                                !stack.iter().any(|c| matches!(c, Container::Array))
                                    && stack.len() <= 2;
                            record_operator(
                                op,
                                start..after + 1,
                                "json_object",
                                Some(after_colon),
                                in_update_doc,
                                best,
                            );
                        }
                    }
                }
            }
            _ => {
                // Skip to the next byte an arm above reads: identifiers,
                // numbers and other bytes change nothing but that there was
                // a token (`tokens` is only ever compared with zero).
                i += input[i..]
                    .iter()
                    .position(|&c| STRUCTURE[usize::from(c)])
                    .unwrap_or(input.len() - i);
                tokens += 1;
            }
        }
    }
}
