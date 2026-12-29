//! Server-Side Template Injection (SSTI): Jinja2, Twig, Freemarker, ERB,
//! Velocity, Pebble, and Thymeleaf. Extracts expressions inside template
//! delimiters and judges gadget chains, dangerous directives, and arithmetic
//! probes.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_BLOCKS: usize = 256;

/// Fast prefilter: template syntax requires `{` (`{{`, `{%`, `${`, `*{`), or
/// `<` with `%`/`#` (`<%=`, `<#`), or `#` with `(` (`#set(`).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 4 {
        return false;
    }
    if profile.has(ByteClass::Brace) {
        return true;
    }
    if profile.has(ByteClass::Lt)
        && profile.has_any(ByteClass::Percent as u32 | ByteClass::Hash as u32)
    {
        return true;
    }
    if profile.has(ByteClass::Hash) && profile.has(ByteClass::Paren) {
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

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// High-confidence code-execution / reflection gadgets across template engines.
const HIGH_GADGETS: &[&[u8]] = &[
    // Python / Jinja2 / Mako / Tornado
    b"__class__",
    b"__mro__",
    b"__base__",
    b"__bases__",
    b"__subclasses__",
    b"__globals__",
    b"__builtins__",
    b"__import__",
    b"__init__",
    b"lipsum.__globals__",
    b"cycler.__init__",
    b"joiner.__init__",
    b"namespace.__init__",
    b"request.application",
    b"config.items()",
    b"os.popen",
    b"os.system",
    b"subprocess",
    b"popen(",
    // Java / Freemarker / Velocity / Pebble / Thymeleaf
    b"freemarker.template.utility.execute",
    b"freemarker.template.utility.objectconstructor",
    b"freemarker.template.utility.jythonruntime",
    b"?new(",
    b"getclass()",
    b"getruntime(",
    b"processbuilder",
    b"class.forname",
    b"t(java.lang.",
    // PHP / Twig / Smarty
    b"_self.env",
    b"registerundefinedfiltercallback",
    b"getfilter(",
    b"shell_exec(",
    b"passthru(",
    // Ruby / ERB
    b"io.popen",
    b"open3.",
    b"kernel.open",
    b"system(",
];

/// Medium-confidence template introspection / filter-chain gadgets.
const MEDIUM_GADGETS: &[&[u8]] = &[
    b"|attr(",
    b"|map(",
    b"|filter(",
    b"|reduce(",
    b"['__class__']",
    b"[\"__class__\"]",
    b"lipsum",
    b"cycler",
    b"self._templatereference",
];

/// Check whether `expr` is a classic SSTI arithmetic probe like `7*7`, `7*'7'`,
/// `49*49`, `1337*1337` (pure numeric/quoted-numeric binary arithmetic).
fn is_arithmetic_probe(expr: &[u8]) -> bool {
    let trimmed = expr
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map(|s| {
            let e = expr
                .iter()
                .rposition(|&b| !b.is_ascii_whitespace())
                .map(|p| p + 1)
                .unwrap_or(s);
            &expr[s..e]
        })
        .unwrap_or(&[]);
    if trimmed.len() < 3 || trimmed.len() > 32 {
        return false;
    }
    let mut saw_left = false;
    let mut saw_op = false;
    let mut saw_right = false;
    let mut i = 0usize;

    let parse_atom = |buf: &[u8], pos: &mut usize| -> bool {
        while *pos < buf.len() && buf[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos >= buf.len() {
            return false;
        }
        if buf[*pos] == b'\'' || buf[*pos] == b'"' {
            let q = buf[*pos];
            *pos += 1;
            let start = *pos;
            while *pos < buf.len() && buf[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos > start && *pos < buf.len() && buf[*pos] == q {
                *pos += 1;
                return true;
            }
            return false;
        }
        let start = *pos;
        while *pos < buf.len() && buf[*pos].is_ascii_digit() {
            *pos += 1;
        }
        *pos > start
    };

    if parse_atom(trimmed, &mut i) {
        saw_left = true;
    }
    while i < trimmed.len() && trimmed[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < trimmed.len() && matches!(trimmed[i], b'*' | b'+' | b'-' | b'/') {
        saw_op = true;
        i += 1;
    }
    if parse_atom(trimmed, &mut i) {
        saw_right = true;
    }
    while i < trimmed.len() && trimmed[i].is_ascii_whitespace() {
        i += 1;
    }
    saw_left && saw_op && saw_right && i == trimmed.len()
}

fn judge_expr(
    expr: &[u8],
    strong_delim: bool,
    context: &'static str,
    span_start: usize,
    span_end: usize,
    best: &mut Option<Finding>,
) {
    if HIGH_GADGETS.iter().any(|g| contains_ci(expr, g)) {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "template.gadget_chain",
                context,
                span: span_start..span_end,
            },
        );
        return;
    }
    if strong_delim && MEDIUM_GADGETS.iter().any(|g| contains_ci(expr, g)) {
        update_best(
            best,
            Finding {
                tier: Tier::Medium,
                construct: "template.gadget_chain",
                context,
                span: span_start..span_end,
            },
        );
        return;
    }
    if strong_delim && is_arithmetic_probe(expr) {
        update_best(
            best,
            Finding {
                tier: Tier::Medium,
                construct: "template.probe",
                context,
                span: span_start..span_end,
            },
        );
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Detect Server-Side Template Injection in `input`.
pub fn detect(input: &[u8]) -> Option<Finding> {
    if input.len() > MAX_INPUT_BYTES {
        return Some(Finding {
            tier: Tier::Medium,
            construct: "template.over_budget",
            context: "template",
            span: 0..input.len(),
        });
    }
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }

    let mut best: Option<Finding> = None;
    let mut blocks = 0usize;
    let mut i = 0usize;

    while i + 1 < input.len() {
        if blocks >= MAX_BLOCKS {
            update_best(
                &mut best,
                Finding {
                    tier: Tier::Medium,
                    construct: "template.over_budget",
                    context: "template",
                    span: 0..input.len(),
                },
            );
            break;
        }

        // Jinja2 / Twig / Mustache: `{{ ... }}`
        if input[i] == b'{' && input[i + 1] == b'{' {
            let body_start = i + 2;
            let body_end = find_bytes(&input[body_start..], b"}}")
                .map(|r| body_start + r)
                .unwrap_or(input.len());
            judge_expr(
                &input[body_start..body_end],
                true,
                "jinja",
                i,
                (body_end + 2).min(input.len()),
                &mut best,
            );
            blocks += 1;
            i = (body_end + 2).min(input.len());
            continue;
        }

        // Jinja2 / Twig block: `{% ... %}`
        if input[i] == b'{' && input[i + 1] == b'%' {
            let body_start = i + 2;
            let body_end = find_bytes(&input[body_start..], b"%}")
                .map(|r| body_start + r)
                .unwrap_or(input.len());
            judge_expr(
                &input[body_start..body_end],
                true,
                "jinja_block",
                i,
                (body_end + 2).min(input.len()),
                &mut best,
            );
            blocks += 1;
            i = (body_end + 2).min(input.len());
            continue;
        }

        // ERB / JSP / ASP: `<%= ... %>` or `<% ... %>`
        if input[i] == b'<' && input[i + 1] == b'%' {
            let body_start = if input.get(i + 2) == Some(&b'=') {
                i + 3
            } else {
                i + 2
            };
            let body_end = find_bytes(&input[body_start..], b"%>")
                .map(|r| body_start + r)
                .unwrap_or(input.len());
            judge_expr(
                &input[body_start..body_end],
                true,
                "erb",
                i,
                (body_end + 2).min(input.len()),
                &mut best,
            );
            blocks += 1;
            i = (body_end + 2).min(input.len());
            continue;
        }

        // Freemarker directive: `<#assign ...>` / `<#list ...>`
        if input[i] == b'<' && input[i + 1] == b'#' {
            let body_start = i + 2;
            let body_end = input[body_start..]
                .iter()
                .position(|&b| b == b'>')
                .map(|r| body_start + r)
                .unwrap_or(input.len());
            let body = &input[body_start..body_end];
            if HIGH_GADGETS.iter().any(|g| contains_ci(body, g)) {
                update_best(
                    &mut best,
                    Finding {
                        tier: Tier::High,
                        construct: "template.directive_exec",
                        context: "freemarker",
                        span: i..(body_end + 1).min(input.len()),
                    },
                );
            }
            blocks += 1;
            i = (body_end + 1).min(input.len());
            continue;
        }

        // Thymeleaf / Freemarker / EL `${...}`, `*{...}`
        if (input[i] == b'$' || input[i] == b'*') && input[i + 1] == b'{' {
            let body_start = i + 2;
            let body_end = input[body_start..]
                .iter()
                .position(|&b| b == b'}')
                .map(|r| body_start + r)
                .unwrap_or(input.len());
            // Strong delimiter for Thymeleaf preprocessing `__${...}__`.
            let is_thymeleaf_pre = i >= 2 && &input[i - 2..i] == b"__";
            judge_expr(
                &input[body_start..body_end],
                is_thymeleaf_pre,
                if is_thymeleaf_pre {
                    "thymeleaf"
                } else {
                    "dollar_brace"
                },
                i,
                (body_end + 1).min(input.len()),
                &mut best,
            );
            blocks += 1;
            i = (body_end + 1).min(input.len());
            continue;
        }

        // Velocity `#set(...)` / `#foreach(...)`
        if input[i] == b'#'
            && (input[i..].len() >= 5 && input[i..i + 5].eq_ignore_ascii_case(b"#set(")
                || input[i..].len() >= 9 && input[i..i + 9].eq_ignore_ascii_case(b"#foreach("))
        {
            let rest = &input[i..];
            if HIGH_GADGETS.iter().any(|g| contains_ci(rest, g)) {
                update_best(
                    &mut best,
                    Finding {
                        tier: Tier::High,
                        construct: "template.directive_exec",
                        context: "velocity",
                        span: i..input.len(),
                    },
                );
            }
            blocks += 1;
            i += 4;
            continue;
        }

        i += 1;
    }

    best
}
