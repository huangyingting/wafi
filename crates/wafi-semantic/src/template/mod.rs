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

use crate::profile::{ByteClass, ByteProfile, contains_ci, find_byte, head_tail_slices};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};
use lexer::{BlockKind, MAX_SCAN_BYTES};

/// Fast check for core (non-Jelly) template delimiters.
#[inline]
fn has_core_template_chars(profile: &ByteProfile) -> bool {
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

/// Fast prefilter: template syntax requires `{` (`{{`, `{%`, `${`, `*{`, `#{`, `{$`, `{.`),
/// `<` with `%`/`#` (`<%=`, `<#`), `<` with `:` (ServiceNow Jelly `<g:evaluate>`),
/// or `(` with `#`/`@`/`$` (`#set(`, `@(`, `$class.inspect(`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 4 {
        return false;
    }
    if has_core_template_chars(profile) {
        return true;
    }
    // ServiceNow Apache Commons Jelly XML directives (`<g:evaluate>`, `<g2:evaluate>`).
    profile.has(ByteClass::Lt)
        && profile.has_alpha()
        && profile.len >= 12
        && profile.has(ByteClass::Colon)
}

/// Detect ServiceNow / Apache Commons Jelly `<g:evaluate ...>` or `<g2:evaluate ...>`
/// server-side script evaluation tags (e.g. CVE-2024-4879, CVE-2024-5217).
fn find_jelly_evaluate(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    while i + 11 < slice.len() {
        let Some(k) = find_byte(&slice[i..slice.len() - 11], b'<') else {
            break;
        };
        i += k;
        {
            let rest = &slice[i + 1..];
            let prefix_len = if rest.len() >= 10 && rest[..10].eq_ignore_ascii_case(b"g:evaluate") {
                Some(10)
            } else if rest.len() >= 11 && rest[..11].eq_ignore_ascii_case(b"g2:evaluate") {
                Some(11)
            } else {
                None
            };
            if let Some(plen) = prefix_len {
                let after = rest.get(plen).copied();
                if matches!(
                    after,
                    Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n') | None
                ) {
                    let end = slice[i + 1 + plen..]
                        .iter()
                        .position(|&b| b == b'>')
                        .map(|r| i + 1 + plen + r + 1)
                        .unwrap_or(slice.len());
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "template.jelly_evaluate",
                        context: "jelly",
                        span: i..end,
                    });
                }
            }
        }
        i += 1;
    }
    None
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

/// Detect SSTI across Jinja2, Twig, Freemarker, ERB, Velocity, Thymeleaf,
/// Smarty, Razor, Handlebars, and HFS template syntax.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

/// The window's finding, whether a structural budget was reached, and
/// whether the block scan's byte budget was (a size limit).
fn detect_window(slice: &[u8], profile: &ByteProfile) -> (Option<Finding>, bool, bool) {
    if !maybe_matches(profile) {
        return (None, false, false);
    }
    let mut best: Option<Finding> = None;
    let mut over_budget = false;
    let mut scan_cut = false;

    if profile.has(ByteClass::Lt)
        && profile.has(ByteClass::Colon)
        && let Some(jelly) = find_jelly_evaluate(slice)
    {
        return (Some(jelly), false, false);
    }

    // Classic SSTI polyglot probe (`${{<%[%'"}}%\.`) and XWiki `{{groovy}}...{{/groovy}}` macros.
    if profile.has(ByteClass::Brace) {
        if profile.has(ByteClass::Dollar)
            && profile.has(ByteClass::Lt)
            && profile.has(ByteClass::Percent)
            && slice.windows(7).any(|w| w == b"${{<%[%")
        {
            return (
                Some(Finding {
                    tier: Tier::High,
                    construct: "template.probe",
                    context: "polyglot",
                    span: 0..slice.len(),
                }),
                false,
                false,
            );
        }
        if contains_ci(slice, b"{{/groovy}}")
            || (contains_ci(slice, b"{{groovy}}") && profile.has(ByteClass::Paren))
            || contains_ci(slice, b"{{/python}}")
        {
            return (
                Some(Finding {
                    tier: Tier::High,
                    construct: "template.directive_exec",
                    context: "xwiki",
                    span: 0..slice.len(),
                }),
                false,
                false,
            );
        }
    }

    if has_core_template_chars(profile) {
        let scan = lexer::extract_blocks(slice);
        scan_cut = scan.lookahead_exhausted;

        if scan.over_budget {
            over_budget = true;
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
            if verdict.over_budget {
                over_budget = true;
            }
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
    }

    // Pug / Jade unbuffered code lines (`- var r = global.process.mainModule.require\n= r('child_process')...`)
    // The words may be anywhere, so prose is kept out by length (blanks
    // around the value aside) unless it starts as a Pug code line.
    let text = slice.trim_ascii();
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && (text.len() <= 2048
            || [&b"- var "[..], b"- const ", b"- let "]
                .iter()
                .any(|p| text.starts_with(p)))
        && profile.has_alpha()
        && ((profile.has(ByteClass::Dot) && contains_ci(slice, b"process.mainmodule"))
            || contains_ci(slice, b"child_process"))
    {
        let verdict = parser::analyze_expr(slice, false, "pug");
        if verdict.over_budget {
            over_budget = true;
        }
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

    (best, over_budget, scan_cut)
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (head, tail) = head_tail_slices(input, MAX_SCAN_BYTES);
    let (mut best, mut over_budget, mut scan_cut) = if tail.is_none() {
        detect_window(head, profile)
    } else {
        let hp = profile.head_profile(input, MAX_SCAN_BYTES);
        detect_window(head, &hp)
    };
    let mut incomplete = None;
    let mut scanned = head.len();
    if let Some((tail_offset, tail_slice)) = tail {
        scanned += tail_slice.len();
        if best.as_ref().is_none_or(|b| b.tier < Tier::High) {
            let tp = profile.tail_profile(input, MAX_SCAN_BYTES);
            let (tf, tob, tcut) = detect_window(tail_slice, &tp);
            over_budget |= tob;
            scan_cut |= tcut;
            if let Some(mut tf) = tf {
                tf.span = (tf.span.start + tail_offset).min(input.len())
                    ..(tf.span.end + tail_offset).min(input.len());
                update_best(&mut best, tf);
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Template),
            reason: "scan_bytes_truncated",
            scanned_bytes: scanned,
            input_bytes: input.len(),
        });
    }
    if scan_cut && !over_budget {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Template),
            reason: "template_scan_budget",
            scanned_bytes: scanned,
            input_bytes: input.len(),
        });
    }
    if over_budget {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Template),
            reason: "template_budget",
            scanned_bytes: scanned,
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
