//! Server-Side Template Injection (SSTI): Jinja2, Twig, Freemarker, ERB/EJS,
//! Velocity, Pebble, Thymeleaf, Smarty, Razor, Handlebars, and HFS macros.
//!
//! Uses a two-stage parser:
//! 1. [`lexer::extract_blocks`] extracts quote-aware template expression and
//!    directive blocks across engines.
//! 2. [`lexer::lex_expr`] + [`parser`] lexes each expression (decoding escapes
//!    and folding `'a'+'b'` / `'a'~'b'` string concatenations) and structurally
//!    parses reflection/member chains, filter chains, sink calls, directives,
//!    and constant arithmetic probes.

mod lexer;
mod parser;

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};
use lexer::{BlockKind, MAX_SCAN_BYTES};

/// Fast prefilter: template syntax requires `{` (`{{`, `{%`, `${`, `*{`, `#{`, `{$`, `{.`),
/// `<` with `%`/`#` (`<%=`, `<#`), or `(` with `#`/`@`/`$` (`#set(`, `@(`, `$class.inspect(`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 4 {
        return false;
    }
    if profile.has(ByteClass::Brace) {
        return true;
    }
    if profile.has(ByteClass::Bracket)
        && (profile.has(ByteClass::Digit) || profile.has(ByteClass::Dollar))
    {
        return true;
    }
    if profile.has(ByteClass::Lt)
        && profile.has_any(ByteClass::Percent as u32 | ByteClass::Hash as u32)
    {
        return true;
    }
    if profile.has(ByteClass::Paren)
        && profile
            .has_any(ByteClass::Hash as u32 | ByteClass::OpPunct as u32 | ByteClass::Dollar as u32)
    {
        return true;
    }
    false
}

pub struct TemplateAnalyser;

impl Analyser for TemplateAnalyser {
    fn language(&self) -> Language {
        Language::Template
    }

    fn maybe_matches(&self, profile: &ByteProfile) -> bool {
        maybe_matches(profile)
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        detect(input)
    }
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Detect SSTI across Jinja2, Twig, Freemarker, ERB, Velocity, Thymeleaf,
/// Smarty, Razor, Handlebars, and HFS template syntax.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];
    let scan = lexer::extract_blocks(slice);
    let mut best: Option<Finding> = None;

    if scan.over_budget {
        update_best(
            &mut best,
            Finding {
                tier: Tier::Medium,
                construct: "template.over_budget",
                context: "template",
                span: 0..slice.len(),
            },
        );
    }

    for block in &scan.blocks {
        let body = &slice[block.body.clone()];
        let verdict = match block.kind {
            BlockKind::Expr { strong_delim } => {
                parser::analyze_expr(body, strong_delim, block.engine)
            }
            BlockKind::Directive => parser::analyze_directive(body, block.engine),
        };
        if let Some(tier) = verdict.best_tier {
            update_best(
                &mut best,
                Finding {
                    tier,
                    construct: verdict.construct,
                    context: block.engine,
                    span: block.span.clone(),
                },
            );
            if tier == Tier::High {
                break;
            }
        }
    }

    // Pug / Jade unbuffered code lines (`- var r = global.process.mainModule.require\n= r('child_process')...`)
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && slice.len() <= 2048
        && (slice
            .windows(18)
            .any(|w| w.eq_ignore_ascii_case(b"process.mainmodule"))
            || slice
                .windows(13)
                .any(|w| w.eq_ignore_ascii_case(b"child_process")))
    {
        let verdict = parser::analyze_expr(slice, false, "pug");
        if let Some(tier) = verdict.best_tier {
            update_best(
                &mut best,
                Finding {
                    tier,
                    construct: verdict.construct,
                    context: "pug",
                    span: 0..slice.len(),
                },
            );
        }
    }

    best
}
