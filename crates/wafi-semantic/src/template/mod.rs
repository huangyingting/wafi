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
    // ServiceNow Apache Commons Jelly XML directives (`<g:evaluate>`, `<g2:evaluate>`)
    // and inline PHP execution tags (`<?php ... ?>`, `<?= ... ?>`).
    profile.has(ByteClass::Lt)
        && profile.has_alpha()
        && ((profile.len >= 12 && profile.has(ByteClass::Colon))
            || (profile.len >= 8 && profile.has(ByteClass::Question)))
}

/// Detect Server-Side Include directives (`<!--#set var=...-->`, `<!--#include virtual=...-->`,
/// `<!--#echo var=...-->`, `<!--#printenv-->`, `<!--#exec cmd=...-->`).
fn find_ssi_directive(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    while i + 8 < slice.len() {
        if slice[i..].starts_with(b"<!--#") {
            let rest = &slice[i + 5..];
            let end = rest
                .windows(3)
                .position(|w| w == b"-->")
                .map(|r| i + 5 + r + 3);
            let is_ssi_cmd = (rest.len() >= 4
                && rest[..4].eq_ignore_ascii_case(b"exec")
                && rest.get(4).is_some_and(u8::is_ascii_whitespace))
                || (rest.len() >= 3
                    && rest[..3].eq_ignore_ascii_case(b"set")
                    && rest.get(3).is_some_and(u8::is_ascii_whitespace)
                    && rest.windows(4).any(|w| w.eq_ignore_ascii_case(b"var=")))
                || (rest.len() >= 7
                    && rest[..7].eq_ignore_ascii_case(b"include")
                    && rest.get(7).is_some_and(u8::is_ascii_whitespace)
                    && (rest.windows(8).any(|w| w.eq_ignore_ascii_case(b"virtual="))
                        || rest.windows(5).any(|w| w.eq_ignore_ascii_case(b"file="))))
                || (rest.len() >= 4
                    && rest[..4].eq_ignore_ascii_case(b"echo")
                    && rest.get(4).is_some_and(u8::is_ascii_whitespace)
                    && rest.windows(4).any(|w| w.eq_ignore_ascii_case(b"var=")))
                || (rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"printenv"));
            if is_ssi_cmd && let Some(end_pos) = end {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "template.ssi_directive",
                    context: "ssi",
                    span: i..end_pos,
                });
            }
            i += 5;
        } else {
            i += 1;
        }
    }
    None
}

/// Detect inline PHP code execution tags (`<?php system(...); ?>`, `<?= md5(...); ?>`).
fn find_php_tag(slice: &[u8]) -> Option<Finding> {
    const PHP_SINKS: &[&[u8]] = &[
        b"system(",
        b"exec(",
        b"shell_exec(",
        b"passthru(",
        b"proc_open(",
        b"popen(",
        b"eval(",
        b"assert(",
        b"phpinfo(",
        b"md5(",
        b"base64_decode(",
        b"gethostbyname(",
        b"file_get_contents(",
        b"file_put_contents(",
        b"readfile(",
        b"echo ",
        b"print(",
        b"print ",
        b"print_r(",
        b"var_dump(",
        b"die(",
        b"exit(",
        b"$_get[",
        b"$_post[",
        b"$_request[",
    ];
    let mut i = 0usize;
    while i + 5 < slice.len() {
        if slice[i] == b'<' && slice[i + 1] == b'?' {
            let after = &slice[i + 2..];
            let body_start = if after.len() >= 3
                && after[..3].eq_ignore_ascii_case(b"php")
                && after.get(3).is_some_and(|&b| b.is_ascii_whitespace())
            {
                Some(i + 5)
            } else if after.first() == Some(&b'=') {
                Some(i + 3)
            } else {
                None
            };
            if let Some(bs) = body_start {
                let body_end = slice[bs..]
                    .windows(2)
                    .position(|w| w == b"?>")
                    .map(|r| bs + r)
                    .unwrap_or(slice.len());
                let body = &slice[bs..body_end];
                if PHP_SINKS
                    .iter()
                    .any(|s| body.windows(s.len()).any(|w| w.eq_ignore_ascii_case(s)))
                {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "template.php_tag",
                        context: "php",
                        span: i..(body_end + 2).min(slice.len()),
                    });
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

/// Detect JSP / ASP.NET server-side directives (`<%@ page import="..." %>`,
/// `<%@ Register ... %>`, `<%@ Assembly ... %>`, `<%@ Import ... %>`).
fn find_jsp_aspnet_directive(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    while i + 8 < slice.len() {
        if slice[i] == b'<' && slice[i + 1] == b'%' && slice[i + 2] == b'@' {
            let mut j = i + 3;
            while j < slice.len() && slice[j].is_ascii_whitespace() {
                j += 1;
            }
            let kw_start = j;
            while j < slice.len() && slice[j].is_ascii_alphabetic() {
                j += 1;
            }
            let kw = &slice[kw_start..j];
            let is_directive = kw.eq_ignore_ascii_case(b"page")
                || kw.eq_ignore_ascii_case(b"import")
                || kw.eq_ignore_ascii_case(b"include")
                || kw.eq_ignore_ascii_case(b"taglib")
                || kw.eq_ignore_ascii_case(b"register")
                || kw.eq_ignore_ascii_case(b"assembly")
                || kw.eq_ignore_ascii_case(b"control");
            if is_directive
                && slice.get(j).is_some_and(u8::is_ascii_whitespace)
                && let Some(rel_end) = slice[j..].windows(2).position(|w| w == b"%>")
            {
                let body = &slice[j..j + rel_end];
                let has_attr = body.contains(&b'=');
                if has_attr {
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "template.jsp_aspnet_directive",
                        context: "jsp_aspnet",
                        span: i..(j + rel_end + 2),
                    });
                }
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    None
}

/// Detect ServiceNow / Apache Commons Jelly `<g:evaluate ...>` or `<g2:evaluate ...>`
/// server-side script evaluation tags (e.g. CVE-2024-4879, CVE-2024-5217).
fn find_jelly_evaluate(slice: &[u8]) -> Option<Finding> {
    let mut i = 0usize;
    while i + 11 < slice.len() {
        if slice[i] == b'<' {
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
    if !maybe_matches(profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];
    let mut best: Option<Finding> = None;

    if profile.has(ByteClass::Lt)
        && profile.has(ByteClass::Percent)
        && slice.contains(&b'@')
        && let Some(dir) = find_jsp_aspnet_directive(slice)
    {
        return Some(dir);
    }

    if profile.has(ByteClass::Lt)
        && profile.has(ByteClass::Colon)
        && let Some(jelly) = find_jelly_evaluate(slice)
    {
        return Some(jelly);
    }

    if profile.has(ByteClass::Lt)
        && profile.has(ByteClass::Hash)
        && let Some(ssi) = find_ssi_directive(slice)
    {
        return Some(ssi);
    }

    // Classic SSTI polyglot probe (`${{<%[%'"}}%\.`) and XWiki `{{groovy}}...{{/groovy}}` macros.
    if profile.has(ByteClass::Brace) {
        if profile.has(ByteClass::Dollar)
            && profile.has(ByteClass::Lt)
            && profile.has(ByteClass::Percent)
            && slice.windows(7).any(|w| w == b"${{<%[%")
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "template.probe",
                context: "polyglot",
                span: 0..slice.len(),
            });
        }
        if slice
            .windows(11)
            .any(|w| w.eq_ignore_ascii_case(b"{{/groovy}}"))
            || (slice
                .windows(10)
                .any(|w| w.eq_ignore_ascii_case(b"{{groovy}}"))
                && profile.has(ByteClass::Paren))
            || slice
                .windows(11)
                .any(|w| w.eq_ignore_ascii_case(b"{{/python}}"))
        {
            return Some(Finding {
                tier: Tier::High,
                construct: "template.directive_exec",
                context: "xwiki",
                span: 0..slice.len(),
            });
        }
    }

    if has_core_template_chars(profile) {
        let scan = lexer::extract_blocks(slice);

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
    }

    // Pug / Jade unbuffered code lines (`- var r = global.process.mainModule.require\n= r('child_process')...`)
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && slice.len() <= 2048
        && profile.has_alpha()
        && ((profile.has(ByteClass::Dot)
            && slice
                .windows(18)
                .any(|w| w.eq_ignore_ascii_case(b"process.mainmodule")))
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

    // Inline PHP execution tags (`<?php system(...); ?>`, `<?= md5(...); ?>`) as fallback
    // so Smarty/Twig blocks embedding PHP keep their primary `template.gadget_chain` attribution.
    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && profile.has(ByteClass::Lt)
        && profile.has(ByteClass::Question)
        && let Some(php) = find_php_tag(slice)
    {
        update_best(&mut best, php);
    }

    best
}
