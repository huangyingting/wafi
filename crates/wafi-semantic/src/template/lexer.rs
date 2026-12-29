//! Bounded multi-engine template block scanner and expression lexer.
//!
//! Stage 1 (`extract_blocks`) finds template expression and directive blocks
//! across Jinja2, Twig, Freemarker, ERB/EJS, Velocity, Thymeleaf, Smarty,
//! Razor, Handlebars, and HFS macros.
//! Stage 2 (`lex_expr`) tokenizes an extracted expression into normalized
//! tokens with escape decoding (`\xHH`, `\uHHHH`, `\NNN`) so obfuscated
//! member names like `'\x5f\x5fclass\x5f\x5f'` and `'__cla'+'ss__'` resolve
//! cleanly during parsing.

use std::ops::Range;

pub(crate) const MAX_SCAN_BYTES: usize = 128 * 1024;
pub(crate) const MAX_BLOCKS: usize = 256;
pub(crate) const MAX_EXPR_TOKENS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockKind {
    /// Expression block (`{{...}}`, `${...}`, `#{...}`, `<%=...%>`, `@(...)`, `{$...}`).
    Expr { strong_delim: bool },
    /// Directive / statement block (`{%...%}`, `<#...>`, `#set(...)`, `{.exec|...}`).
    Directive,
}

#[derive(Debug, Clone)]
pub(crate) struct TemplateBlock {
    pub kind: BlockKind,
    pub engine: &'static str,
    pub body: Range<usize>,
    pub span: Range<usize>,
}

#[derive(Debug, Default)]
pub(crate) struct BlockScan {
    pub blocks: Vec<TemplateBlock>,
    pub over_budget: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExprTokKind {
    Ident(Vec<u8>),
    String(Vec<u8>),
    Number(Vec<u8>),
    Dot,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Pipe,
    Question,
    Plus,
    Minus,
    Star,
    Slash,
    Tilde,
    Assign,
    Comma,
    Colon,
    Semicolon,
    Other,
}

#[derive(Debug, Clone)]
pub(crate) struct ExprTok {
    pub kind: ExprTokKind,
}

fn find_bytes_bounded(haystack: &[u8], needle: &[u8], budget: &mut usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || *budget == 0 {
        return None;
    }
    let limit = (haystack.len() - needle.len() + 1).min(*budget);
    let first = needle[0];
    let mut i = 0;
    while i < limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            *budget = budget.saturating_sub(i + 1);
            return Some(i);
        }
        i += 1;
    }
    *budget = budget.saturating_sub(limit);
    None
}

/// Find closing delimiter respecting quoted strings inside template blocks,
/// consuming from the shared per-input `budget` so unclosed delimiters stay O(n).
/// Handles JSON-escaped quotes (`\"...\"`) symmetrically so JSON-wrapped
/// templates (`{"x":"{{\";\".join(...)}}"}`) never desynchronize quote tracking.
fn find_close_quote_aware(
    src: &[u8],
    start: usize,
    close: &[u8],
    budget: &mut usize,
) -> Option<usize> {
    let mut i = start;
    let mut in_quote: Option<(u8, bool)> = None;
    let close0 = close[0];
    while i + close.len() <= src.len() && *budget > 0 {
        *budget -= 1;
        let b = src[i];
        if let Some((q, json_escaped)) = in_quote {
            if json_escaped && b == b'\\' && i + 1 < src.len() && src[i + 1] == q {
                in_quote = None;
                i += 2;
                continue;
            }
            if b == b'\\' && i + 1 < src.len() {
                i += 2;
                continue;
            }
            if !json_escaped && b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < src.len() && (src[i + 1] == b'"' || src[i + 1] == b'\'') {
            in_quote = Some((src[i + 1], true));
            i += 2;
            continue;
        }
        if b == b'\'' || b == b'"' {
            in_quote = Some((b, false));
            i += 1;
            continue;
        }
        if b == close0 && &src[i..i + close.len()] == close {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Find balanced `close_ch` starting from `open_pos` (pointing at `open_ch`), consuming from
/// a shared per-input lookahead `budget` so unclosed runs like `@{@{...` stay strictly O(n).
fn find_balanced_delim(
    src: &[u8],
    open_pos: usize,
    open_ch: u8,
    close_ch: u8,
    budget: &mut usize,
) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut in_quote: Option<u8> = None;
    while i < src.len() && *budget > 0 {
        *budget -= 1;
        let b = src[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < src.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if b == open_ch {
            depth += 1;
        } else if b == close_ch {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Stage 1: Scan `input` for template expression and directive blocks.
pub(crate) fn extract_blocks(input: &[u8]) -> BlockScan {
    let input = &input[..input.len().min(MAX_SCAN_BYTES)];
    let mut out = BlockScan::default();
    let mut i = 0usize;
    let mut lookahead_budget = input.len().max(4096) * 2;

    while i + 1 < input.len() {
        if out.blocks.len() >= MAX_BLOCKS {
            out.over_budget = true;
            break;
        }

        match input[i] {
            b'{' => {
                let next = input[i + 1];
                // Jinja2 / Twig / Handlebars / Angular / doT.js: `{{ ... }}` and `{{= ... }}`
                if next == b'{' {
                    let mut body_start = i + 2;
                    if matches!(input.get(body_start), Some(b'=' | b'-')) {
                        body_start += 1;
                    }
                    let body_end =
                        find_close_quote_aware(input, body_start, b"}}", &mut lookahead_budget)
                            .or_else(|| {
                                find_bytes_bounded(
                                    &input[body_start..],
                                    b"}}",
                                    &mut lookahead_budget,
                                )
                                .map(|r| body_start + r)
                            })
                            .unwrap_or(input.len());
                    let span_end = (body_end + 2).min(input.len());
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Expr { strong_delim: true },
                        engine: "jinja",
                        body: body_start..body_end,
                        span: i..span_end,
                    });
                    i = span_end;
                    continue;
                }

                // Jinja2 / Twig / Django / Pebble directive: `{% ... %}`
                if next == b'%' {
                    let body_start = i + 2;
                    let body_end =
                        find_close_quote_aware(input, body_start, b"%}", &mut lookahead_budget)
                            .or_else(|| {
                                find_bytes_bounded(
                                    &input[body_start..],
                                    b"%}",
                                    &mut lookahead_budget,
                                )
                                .map(|r| body_start + r)
                            })
                            .unwrap_or(input.len());
                    let span_end = (body_end + 2).min(input.len());
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Directive,
                        engine: "jinja_stmt",
                        body: body_start..body_end,
                        span: i..span_end,
                    });
                    i = span_end;
                    continue;
                }

                // Smarty: `{$var...}`
                if next == b'$' && input.get(i + 2).is_some_and(u8::is_ascii_alphabetic) {
                    let body_start = i + 1;
                    if let Some(body_end) =
                        find_close_quote_aware(input, body_start, b"}", &mut lookahead_budget)
                    {
                        out.blocks.push(TemplateBlock {
                            kind: BlockKind::Expr { strong_delim: true },
                            engine: "smarty",
                            body: body_start..body_end,
                            span: i..body_end + 1,
                        });
                        i = body_end + 1;
                        continue;
                    }
                }

                // Smarty / Latte single-brace PHP block: `{php ...}`
                if input[i + 1..].len() >= 4
                    && input[i + 1..i + 4].eq_ignore_ascii_case(b"php")
                    && input[i + 4].is_ascii_whitespace()
                    && let Some(close) =
                        find_balanced_delim(input, i, b'{', b'}', &mut lookahead_budget)
                {
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Directive,
                        engine: "smarty_php",
                        body: i + 5..close,
                        span: i..close + 1,
                    });
                    i = close + 1;
                    continue;
                }

                // Smarty / Latte static method call block: `{ClassName::method(...)}`
                if next.is_ascii_alphabetic() || next == b'_' {
                    let mut k = i + 1;
                    while k < input.len() && (input[k].is_ascii_alphanumeric() || input[k] == b'_')
                    {
                        k += 1;
                    }
                    if k + 2 < input.len()
                        && input[k] == b':'
                        && input[k + 1] == b':'
                        && input[k + 2].is_ascii_alphabetic()
                        && let Some(close) =
                            find_balanced_delim(input, i, b'{', b'}', &mut lookahead_budget)
                        && input[k + 2..close].contains(&b'(')
                    {
                        out.blocks.push(TemplateBlock {
                            kind: BlockKind::Expr { strong_delim: true },
                            engine: "smarty",
                            body: i + 1..close,
                            span: i..close + 1,
                        });
                        i = close + 1;
                        continue;
                    }
                }

                // HFS macro template block: `{.exec|... .}`, `{.add|... .}`
                if next == b'.' {
                    let body_start = i + 2;
                    if let Some(rel) =
                        find_bytes_bounded(&input[body_start..], b".}", &mut lookahead_budget)
                    {
                        let body_end = body_start + rel;
                        out.blocks.push(TemplateBlock {
                            kind: BlockKind::Directive,
                            engine: "hfs",
                            body: body_start..body_end,
                            span: i..body_end + 2,
                        });
                        i = body_end + 2;
                        continue;
                    }
                }
            }
            b'$' | b'*' | b'#' => {
                let next = input[i + 1];
                // Thymeleaf / Freemarker / Ruby / EL: `${...}`, `*{...}`, `#{...}` (and nested `${{...}}`)
                if next == b'{' {
                    if input.get(i + 2) == Some(&b'{') {
                        // Delegate `${{ ... }}` to `{{ ... }}` on next byte.
                        i += 1;
                        continue;
                    }
                    let body_start = i + 2;
                    let body_end =
                        find_close_quote_aware(input, body_start, b"}", &mut lookahead_budget)
                            .unwrap_or(input.len());
                    let span_end = (body_end + 1).min(input.len());
                    let is_thymeleaf_pre = i >= 2 && &input[i - 2..i] == b"__";
                    let strong = is_thymeleaf_pre || input[i] == b'#';
                    let engine = if is_thymeleaf_pre {
                        "thymeleaf"
                    } else if input[i] == b'#' {
                        "hash_brace"
                    } else {
                        "dollar_brace"
                    };
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Expr {
                            strong_delim: strong,
                        },
                        engine,
                        body: body_start..body_end,
                        span: i..span_end,
                    });
                    i = span_end;
                    continue;
                }

                // Velocity directives: `#set(...)`, `#foreach(...)`, `#include(...)`, `#parse(...)`, `#evaluate(...)`
                if input[i] == b'#' && next.is_ascii_alphabetic() {
                    let kw_start = i + 1;
                    let mut k = kw_start;
                    while k < input.len() && input[k].is_ascii_alphabetic() {
                        k += 1;
                    }
                    let kw = &input[kw_start..k];
                    let is_vel_kw = kw.eq_ignore_ascii_case(b"set")
                        || kw.eq_ignore_ascii_case(b"foreach")
                        || kw.eq_ignore_ascii_case(b"include")
                        || kw.eq_ignore_ascii_case(b"parse")
                        || kw.eq_ignore_ascii_case(b"evaluate")
                        || kw.eq_ignore_ascii_case(b"macro");
                    let mut p = k;
                    while p < input.len() && input[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if is_vel_kw
                        && input.get(p) == Some(&b'(')
                        && let Some(close) =
                            find_balanced_delim(input, p, b'(', b')', &mut lookahead_budget)
                    {
                        out.blocks.push(TemplateBlock {
                            kind: BlockKind::Directive,
                            engine: "velocity",
                            body: kw_start..close + 1,
                            span: i..close + 1,
                        });
                        i = close + 1;
                        continue;
                    }
                }

                // Bare Velocity reflection chain (`$class.inspect(...)`, `$e.getClass()...`)
                if input[i] == b'$'
                    && next.is_ascii_alphabetic()
                    && (i == 0 || !input[i - 1].is_ascii_alphanumeric())
                {
                    // Only extract as an expression block if followed by `.` + `(` within 128 bytes.
                    let end_limit = (i + 256).min(input.len());
                    let tail = &input[i..end_limit];
                    if tail.contains(&b'.') && tail.contains(&b'(') {
                        // Scan valid Velocity expression characters.
                        let mut end = i + 1;
                        let mut paren = 0usize;
                        let mut in_q: Option<u8> = None;
                        while end < end_limit {
                            let c = input[end];
                            if let Some(q) = in_q {
                                if c == b'\\' && end + 1 < end_limit {
                                    end += 2;
                                    continue;
                                }
                                if c == q {
                                    in_q = None;
                                }
                                end += 1;
                                continue;
                            }
                            match c {
                                b'\'' | b'"' => in_q = Some(c),
                                b'(' => paren += 1,
                                b')' => {
                                    if paren == 0 {
                                        break;
                                    }
                                    paren -= 1;
                                }
                                b';' | b'\n' | b'\r' => break,
                                b' ' | b'\t' if paren == 0 => break,
                                _ => {}
                            }
                            end += 1;
                        }
                        if end > i + 4 && input[i..end].contains(&b'(') {
                            out.blocks.push(TemplateBlock {
                                kind: BlockKind::Expr {
                                    strong_delim: false,
                                },
                                engine: "velocity_ref",
                                body: i..end,
                                span: i..end,
                            });
                            i = end;
                            continue;
                        }
                    }
                }
            }
            b'[' => {
                // Thymeleaf / AngularJS / Vue / Pebble inline expression: `[[ ... ]]`
                if input[i + 1] == b'[' {
                    let body_start = i + 2;
                    if let Some(body_end) =
                        find_close_quote_aware(input, body_start, b"]]", &mut lookahead_budget)
                        && body_end > body_start
                        && body_end - body_start <= 256
                    {
                        out.blocks.push(TemplateBlock {
                            kind: BlockKind::Expr {
                                strong_delim: false,
                            },
                            engine: "thymeleaf_inline",
                            body: body_start..body_end,
                            span: i..body_end + 2,
                        });
                        i = body_end + 2;
                        continue;
                    }
                }
            }
            b'<' => {
                let next = input[i + 1];
                // ERB / EJS / JSP: `<%= ... %>` and `<% ... %>`
                if next == b'%' {
                    let is_expr = input.get(i + 2) == Some(&b'=');
                    let body_start = i + if is_expr { 3 } else { 2 };
                    let body_end =
                        find_close_quote_aware(input, body_start, b"%>", &mut lookahead_budget)
                            .or_else(|| {
                                find_bytes_bounded(
                                    &input[body_start..],
                                    b"%>",
                                    &mut lookahead_budget,
                                )
                                .map(|r| body_start + r)
                            })
                            .unwrap_or(input.len());
                    let span_end = (body_end + 2).min(input.len());
                    out.blocks.push(TemplateBlock {
                        kind: if is_expr {
                            BlockKind::Expr { strong_delim: true }
                        } else {
                            BlockKind::Directive
                        },
                        engine: "erb",
                        body: body_start..body_end,
                        span: i..span_end,
                    });
                    i = span_end;
                    continue;
                }

                // Freemarker directive: `<#assign ...>`, `<#eval ...>`, `<#include ...>`, `<#list ...>`
                if next == b'#' && input.get(i + 2).is_some_and(u8::is_ascii_alphabetic) {
                    let body_start = i + 2;
                    let body_end =
                        find_close_quote_aware(input, body_start, b">", &mut lookahead_budget)
                            .unwrap_or(input.len());
                    let span_end = (body_end + 1).min(input.len());
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Directive,
                        engine: "freemarker",
                        body: body_start..body_end,
                        span: i..span_end,
                    });
                    i = span_end;
                    continue;
                }
            }
            b'@' => {
                // Razor: `@( ... )` and `@{ ... }`
                if input[i + 1] == b'('
                    && let Some(close) =
                        find_balanced_delim(input, i + 1, b'(', b')', &mut lookahead_budget)
                {
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Expr { strong_delim: true },
                        engine: "razor",
                        body: i + 2..close,
                        span: i..close + 1,
                    });
                    i = close + 1;
                    continue;
                }
                if input[i + 1] == b'{'
                    && let Some(close) =
                        find_balanced_delim(input, i + 1, b'{', b'}', &mut lookahead_budget)
                {
                    out.blocks.push(TemplateBlock {
                        kind: BlockKind::Directive,
                        engine: "razor_code",
                        body: i + 2..close,
                        span: i..close + 1,
                    });
                    i = close + 1;
                    continue;
                }
            }
            _ => {}
        }

        i += 1;
    }

    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode string escapes (`\xHH`, `\uHHHH`, `\NNN` octal, `\\`, `\'`, `\"`).
fn decode_template_string(inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < inner.len() {
        if inner[i] == b'\\' && i + 1 < inner.len() {
            match inner[i + 1] {
                b'x' if i + 3 < inner.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(inner[i + 2]), hex_val(inner[i + 3])) {
                        out.push((hi << 4) | lo);
                        i += 4;
                        continue;
                    }
                }
                b'u' if i + 5 < inner.len() => {
                    if let (Some(a), Some(b), Some(c), Some(d)) = (
                        hex_val(inner[i + 2]),
                        hex_val(inner[i + 3]),
                        hex_val(inner[i + 4]),
                        hex_val(inner[i + 5]),
                    ) {
                        let cp =
                            ((a as u32) << 12) | ((b as u32) << 8) | ((c as u32) << 4) | (d as u32);
                        if let Some(ch) = char::from_u32(cp) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            i += 6;
                            continue;
                        }
                    }
                }
                b'0'..=b'7' => {
                    let mut val = (inner[i + 1] - b'0') as u16;
                    let mut p = i + 2;
                    for _ in 0..2 {
                        if p < inner.len() && matches!(inner[p], b'0'..=b'7') {
                            val = (val << 3) | (inner[p] - b'0') as u16;
                            p += 1;
                        } else {
                            break;
                        }
                    }
                    if val <= 0xff {
                        out.push(val as u8);
                        i = p;
                        continue;
                    }
                }
                other => {
                    out.push(other);
                    i += 2;
                    continue;
                }
            }
        }
        out.push(inner[i]);
        i += 1;
    }
    out
}

/// Stage 2: Lex an extracted template expression into bounded tokens, with
/// automatic constant string-concatenation folding (`'__cla' + 'ss__'`, `'a' ~ 'b'`).
/// Returns `(tokens, over_budget, noise_ratio_high)` so callers never silently
/// drop tail tokens (#158) while rejecting random encrypted ciphertext blobs.
pub(crate) fn lex_expr(expr: &[u8]) -> (Vec<ExprTok>, bool, bool) {
    let mut raw_tokens = Vec::with_capacity(32);
    let mut i = 0usize;
    let mut over_budget = false;
    let mut other_tokens = 0usize;

    while i < expr.len() {
        let b = expr[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if raw_tokens.len() >= MAX_EXPR_TOKENS {
            over_budget = true;
            break;
        }
        // JSON-escaped quoted string literal (`\"...\"`) inside JSON-embedded templates.
        if b == b'\\' && i + 1 < expr.len() && expr[i + 1] == b'"' {
            i += 2;
            let start = i;
            while i < expr.len() {
                if expr[i] == b'\\' && i + 1 < expr.len() {
                    if expr[i + 1] == b'"' {
                        break;
                    }
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let decoded = decode_template_string(&expr[start..i]);
            if i + 1 < expr.len() && expr[i] == b'\\' && expr[i + 1] == b'"' {
                i += 2;
            }
            raw_tokens.push(ExprTok {
                kind: ExprTokKind::String(decoded),
            });
            continue;
        }
        // Quoted string literal (`'...'` or `"..."`)
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            let start = i;
            while i < expr.len() {
                if expr[i] == b'\\' && i + 1 < expr.len() {
                    i += 2;
                    continue;
                }
                if expr[i] == q {
                    break;
                }
                i += 1;
            }
            let decoded = decode_template_string(&expr[start..i]);
            if i < expr.len() && expr[i] == q {
                i += 1;
            }
            raw_tokens.push(ExprTok {
                kind: ExprTokKind::String(decoded),
            });
            continue;
        }
        // Identifier (including optional leading `$` for Velocity/Smarty/PHP).
        if b.is_ascii_alphabetic()
            || b == b'_'
            || (b == b'$'
                && expr
                    .get(i + 1)
                    .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_'))
        {
            let start = i;
            i += 1;
            while i < expr.len() && (expr[i].is_ascii_alphanumeric() || expr[i] == b'_') {
                i += 1;
            }
            raw_tokens.push(ExprTok {
                kind: ExprTokKind::Ident(expr[start..i].to_vec()),
            });
            continue;
        }
        // Number literal
        if b.is_ascii_digit() {
            let start = i;
            while i < expr.len() && expr[i].is_ascii_digit() {
                i += 1;
            }
            raw_tokens.push(ExprTok {
                kind: ExprTokKind::Number(expr[start..i].to_vec()),
            });
            continue;
        }
        // Punctuation
        let kind = match b {
            b'.' => ExprTokKind::Dot,
            b'[' => ExprTokKind::LBracket,
            b']' => ExprTokKind::RBracket,
            b'(' => ExprTokKind::LParen,
            b')' => ExprTokKind::RParen,
            b'|' => ExprTokKind::Pipe,
            b'?' => ExprTokKind::Question,
            b'+' => ExprTokKind::Plus,
            b'-' => ExprTokKind::Minus,
            b'*' => ExprTokKind::Star,
            b'/' => ExprTokKind::Slash,
            b'~' => ExprTokKind::Tilde,
            b'=' => ExprTokKind::Assign,
            b',' => ExprTokKind::Comma,
            b':' => ExprTokKind::Colon,
            b';' => ExprTokKind::Semicolon,
            _ => {
                other_tokens += 1;
                ExprTokKind::Other
            }
        };
        i += 1;
        raw_tokens.push(ExprTok { kind });
    }

    let noise_high = raw_tokens.len() >= 16 && other_tokens * 16 >= raw_tokens.len();

    // Constant-fold adjacent string concatenations (`'a' + 'b'` or `'a' ~ 'b'`).
    let mut folded: Vec<ExprTok> = Vec::with_capacity(raw_tokens.len());
    let mut idx = 0usize;
    while idx < raw_tokens.len() {
        if let ExprTokKind::String(mut acc) = raw_tokens[idx].kind.clone() {
            while idx + 2 < raw_tokens.len()
                && matches!(
                    raw_tokens[idx + 1].kind,
                    ExprTokKind::Plus | ExprTokKind::Tilde
                )
                && let ExprTokKind::String(ref next) = raw_tokens[idx + 2].kind
            {
                if acc.len() + next.len() <= 256 {
                    acc.extend_from_slice(next);
                }
                idx += 2;
            }
            folded.push(ExprTok {
                kind: ExprTokKind::String(acc),
            });
        } else {
            folded.push(raw_tokens[idx].clone());
        }
        idx += 1;
    }

    (folded, over_budget, noise_high)
}
