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
}

fn judge(seen: &Seen, quoted: bool) -> Option<(Tier, &'static str)> {
    use Tier::{High, Low, Medium};
    let injected = quoted || seen.closed_paren || seen.truncated;
    // A bare identifier followed by conditions is filter syntax or prose.
    let value_head = quoted || !seen.word_head;
    let tautology = seen.boolean
        && value_head
        && (seen.constant_comparison || (seen.true_condition && injected));
    if !seen.complete {
        // Invalid further on: the database would reject it, but the
        // dangerous part is there.
        let construct = if seen.union_select {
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
    } else if seen.union_select {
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
    } else if quoted && seen.constant_comparison {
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
    let mut best: Option<Finding> = None;
    let mut consider = |start: usize, backslash: bool, before: Before, context: &'static str| {
        let seen = grammar::walk(input, start, backslash, before);
        let Some((mut tier, construct)) = judge(&seen, before == Before::String) else {
            return;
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
    };

    consider(0, true, Before::Nothing, "bare");
    // Dialects disagree on whether `\` escapes, which moves the breakout.
    let modes: &[bool] = if input.contains(&b'\\') {
        consider(0, false, Before::Nothing, "bare");
        &[true, false]
    } else {
        &[true]
    };
    for (quote, context) in [
        (b'\'', "single_quoted"),
        (b'"', "double_quoted"),
        (b'`', "backtick"),
    ] {
        for &backslash in modes {
            let escapes = backslash && quote != b'`';
            if let Some(start) = lexer::string_end(input, 0, quote, escapes) {
                consider(start, backslash, Before::String, context);
            }
        }
    }
    for &backslash in modes {
        consider(0, backslash, Before::Value, "after_value");
    }
    best
}
