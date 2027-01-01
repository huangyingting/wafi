//! The ECMAScript lexer, with string and identifier escapes decoded.

use super::{MAX_JS_BYTES, MAX_JS_TOKENS};
use std::borrow::Cow;
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokKind {
    Ident,
    String,
    /// Complete template literal without `${...}` (`...`).
    TemplateNoSub,
    /// Opening segment of template literal ending with `${`.
    TemplateHead,
    /// Closing/middle segment of template literal starting after `}`.
    TemplateTail,
    Number,
    Regex,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Dot,
    OptChain,
    Spread,
    Comma,
    Semicolon,
    Colon,
    Question,
    Assign,
    Arrow,
    Eq,
    Rel,
    LogAnd,
    LogOr,
    Plus,
    Minus,
    IncDec,
    Star,
    Slash,
    Percent,
    Bang,
    BitOp,
    Invalid,
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub kind: TokKind,
    pub span: Range<usize>,
    pub unterminated: bool,
}

/// Decode `\uXXXX` and `\u{X..}` escapes in a JS identifier.
pub(crate) fn decode_js_ident(raw: &[u8]) -> Cow<'_, [u8]> {
    if !raw.contains(&b'\\') {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 1 < raw.len()
            && raw[i + 1] == b'u'
            && let Some((cp, next)) = parse_unicode_escape(raw, i + 2)
        {
            if let Some(ch) = char::from_u32(cp) {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            i = next;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    Cow::Owned(out)
}

/// Decode a JS quoted string literal (stripping outer quotes and unescaping `\xHH`, `\uXXXX`, `\u{...}`).
pub(crate) fn decode_js_string(raw: &[u8]) -> Vec<u8> {
    if raw.len() < 2 {
        return Vec::new();
    }
    let q = raw[0];
    let inner = if raw.len() >= 2 && raw[raw.len() - 1] == q {
        &raw[1..raw.len() - 1]
    } else {
        &raw[1..]
    };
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
                b'u' => {
                    if let Some((cp, next)) = parse_unicode_escape(inner, i + 2) {
                        if let Some(ch) = char::from_u32(cp) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        i = next;
                        continue;
                    }
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                    continue;
                }
                b => {
                    out.push(b);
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

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_unicode_escape(buf: &[u8], pos: usize) -> Option<(u32, usize)> {
    if pos >= buf.len() {
        return None;
    }
    if buf[pos] == b'{' {
        let mut p = pos + 1;
        // ECMAScript §12.9.4 allows arbitrary leading zeros in `\u{00000061}`.
        let mut saw_zero = false;
        while p < buf.len() && buf[p] == b'0' {
            saw_zero = true;
            p += 1;
        }
        let mut val = 0u32;
        let mut digits = 0usize;
        while p < buf.len() && buf[p] != b'}' && digits < 6 {
            val = (val << 4) | hex_val(buf[p])? as u32;
            p += 1;
            digits += 1;
        }
        if (digits > 0 || saw_zero) && val <= 0x10_FFFF && p < buf.len() && buf[p] == b'}' {
            return Some((val, p + 1));
        }
        return None;
    }
    if pos + 4 <= buf.len() {
        let mut val = 0u32;
        for &b in &buf[pos..pos + 4] {
            val = (val << 4) | hex_val(b)? as u32;
        }
        return Some((val, pos + 4));
    }
    None
}

/// Byte length of an ECMAScript LineTerminator at `src[i..]` (`\n`, `\r`,
/// UTF-8 U+2028 LINE SEPARATOR, UTF-8 U+2029 PARAGRAPH SEPARATOR).
#[inline]
pub(crate) fn js_line_terminator_len(src: &[u8], i: usize) -> usize {
    let b = src[i];
    if b == b'\n' || b == b'\r' {
        return 1;
    }
    if b == 0xE2 && i + 2 < src.len() && src[i + 1] == 0x80 && matches!(src[i + 2], 0xA8 | 0xA9) {
        return 3;
    }
    0
}

#[inline]
pub(super) fn has_js_line_terminator(slice: &[u8]) -> bool {
    let mut k = 0usize;
    while k < slice.len() {
        if js_line_terminator_len(slice, k) > 0 {
            return true;
        }
        k += 1;
    }
    false
}

/// Byte length of ECMAScript whitespace / LineTerminator / NUL padding at `src[i..]`
/// (ASCII whitespace + VT `\x0B` + NUL + UTF-8 NBSP U+00A0 + BOM U+FEFF + U+2028/U+2029).
#[inline]
pub(crate) fn js_ws_len(src: &[u8], i: usize) -> usize {
    let b = src[i];
    if b.is_ascii_whitespace() || b == 0x0B || b == 0 {
        return 1;
    }
    if b == 0xC2 && i + 1 < src.len() && src[i + 1] == 0xA0 {
        return 2;
    }
    if b == 0xEF && i + 2 < src.len() && src[i + 1] == 0xBB && src[i + 2] == 0xBF {
        return 3;
    }
    js_line_terminator_len(src, i)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Whether a `/` token at this point in the token stream begins a regex literal
/// rather than a division operator.
fn regex_allowed_after(
    prev: Option<TokKind>,
    prev_text: &[u8],
    last_rparen_was_stmt_head: bool,
    last_rbrace_was_block: bool,
) -> bool {
    match prev {
        None => true,
        Some(
            TokKind::LParen
            | TokKind::LBracket
            | TokKind::LBrace
            | TokKind::Comma
            | TokKind::Semicolon
            | TokKind::Colon
            | TokKind::Question
            | TokKind::Assign
            | TokKind::Arrow
            | TokKind::Eq
            | TokKind::Rel
            | TokKind::LogAnd
            | TokKind::LogOr
            | TokKind::Plus
            | TokKind::Minus
            | TokKind::Star
            | TokKind::Slash
            | TokKind::Percent
            | TokKind::Bang
            | TokKind::BitOp
            | TokKind::Spread
            | TokKind::TemplateHead,
        ) => true,
        Some(TokKind::RParen) => last_rparen_was_stmt_head,
        Some(TokKind::RBrace) => last_rbrace_was_block,
        Some(TokKind::Ident) => matches!(
            prev_text,
            b"return"
                | b"throw"
                | b"typeof"
                | b"void"
                | b"delete"
                | b"in"
                | b"of"
                | b"case"
                | b"else"
                | b"do"
                | b"await"
                | b"yield"
                | b"new"
                | b"instanceof"
                | b"extends"
        ),
        _ => false,
    }
}

/// Tokenize JS source bytes into a bounded token stream plus an `over_budget`
/// flag whenever byte or token limits truncated remaining syntax (#158).
/// If `stop_at_quote` is `Some(q)`, stops cleanly right before an unescaped
/// quote `q` at top-level depth (useful for JS string-breakout tails like
/// `';alert(1);//` or `'+alert(1)+'`).
pub(crate) fn lex(src: &[u8], stop_at_quote: Option<u8>) -> (Vec<Token>, bool) {
    let (tokens, over_budget, _) = lex_internal(src, stop_at_quote, false, false);
    (tokens, over_budget)
}

/// [`lex`] for a strict breakout parse ([`analyze_breakout`]), which
/// rejects a token stream with an `Invalid` token, or an unterminated one
/// before its last, wherever it is: lexing stops at the first such token,
/// so a probe into random bytes costs the bytes up to its first syntax
/// error, not the whole byte or token budget (#171). The stream is then
/// rejected as before; `over_budget` is reported only when lexing reached
/// the byte or token budget itself, not merely because the input is long.
pub(super) fn lex_breakout(src: &[u8], stop_at_quote: Option<u8>) -> (Vec<Token>, bool) {
    let (tokens, over_budget, _) = lex_internal(src, stop_at_quote, false, true);
    (tokens, over_budget)
}

/// Find the byte offset of the matching closing `}` for a `${` JS template
/// interpolation, honoring JS comments, strings, nested template literals, and
/// regex literals, plus whether lexing hit its byte/token budget.
pub(crate) fn find_balanced_template_close(after: &[u8]) -> (Option<usize>, bool) {
    let (_, over_budget, close) = lex_internal(after, None, true, false);
    if let Some(pos) = close {
        return (Some(pos), over_budget);
    }
    if over_budget {
        // Use the last `}` (or full slice) rather than the first `}` so a leading
        // `{}` or `/*}` comment before an over-budget payload does not truncate
        // the slice before `js_tail_window`/`js_middle_comment_window` run.
        let fallback = after.iter().rposition(|&b| b == b'}').or(Some(after.len()));
        return (fallback, true);
    }
    (None, false)
}

fn lex_internal(
    full_src: &[u8],
    stop_at_quote: Option<u8>,
    stop_at_rbrace: bool,
    strict: bool,
) -> (Vec<Token>, bool, Option<usize>) {
    let truncated = !stop_at_rbrace && full_src.len() > MAX_JS_BYTES;
    let mut over_budget = truncated && !strict;
    let src = &full_src[..full_src.len().min(MAX_JS_BYTES)];
    let mut tokens: Vec<Token> = Vec::with_capacity(64);
    let mut i = 0usize;
    let mut tpl_brace_stack: Vec<usize> = Vec::new();
    let mut brace_depth = 0usize;
    let mut paren_is_stmt_head: Vec<bool> = Vec::new();
    let mut brace_is_block: Vec<bool> = Vec::new();
    let mut last_rparen_was_stmt_head = false;
    let mut last_rbrace_was_block = false;

    while i < src.len() {
        // A strict parse rejects the stream from here on (`JsParser::run`).
        if strict
            && let Some(last) = tokens.last()
            && (last.kind == TokKind::Invalid
                || tokens.len() >= 2 && tokens[tokens.len() - 2].unterminated)
        {
            return (tokens, false, None);
        }
        let ws = js_ws_len(src, i);
        if ws > 0 {
            i += ws;
            continue;
        }
        let b = src[i];
        if stop_at_rbrace && b == b'}' && brace_depth == 0 {
            return (tokens, false, Some(i));
        }
        if tokens.len() >= MAX_JS_TOKENS {
            over_budget = true;
            break;
        }
        // Line comment `//...` (terminated by `\n`, `\r`, U+2028, or U+2029)
        if b == b'/' && i + 1 < src.len() && src[i + 1] == b'/' {
            i += 2;
            while i < src.len() && js_line_terminator_len(src, i) == 0 {
                i += 1;
            }
            continue;
        }
        // Block comment `/*...*/`
        if b == b'/' && i + 1 < src.len() && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < src.len() && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(src.len());
            continue;
        }
        // HTML-in-JS line comment `<!-- ...`
        if b == b'<' && src[i..].starts_with(b"<!--") {
            i += 4;
            while i < src.len() && js_line_terminator_len(src, i) == 0 {
                i += 1;
            }
            continue;
        }

        // String literal `'...'` or `"..."`
        if b == b'\'' || b == b'"' {
            // In breakout mode, an unclosed trailing quote re-enters the host JS string (`'+alert(1)+'`).
            let start = i;
            let q = b;
            i += 1;
            let mut closed = false;
            while i < src.len() {
                if src[i] == b'\\' && i + 1 < src.len() {
                    i += 2;
                    continue;
                }
                if src[i] == q {
                    i += 1;
                    closed = true;
                    break;
                }
                if js_line_terminator_len(src, i) > 0 {
                    break;
                }
                i += 1;
            }
            if !closed && stop_at_quote == Some(q) && brace_depth == 0 {
                // Re-entered the original host string literal cleanly; stop lexing.
                break;
            }
            tokens.push(Token {
                kind: TokKind::String,
                span: start..i,
                unterminated: !closed,
            });
            continue;
        }

        // Template literal `` `...` ``
        if b == b'`' {
            let start = i;
            i += 1;
            let mut head = false;
            let mut closed = false;
            while i < src.len() {
                if src[i] == b'\\' && i + 1 < src.len() {
                    i += 2;
                    continue;
                }
                if src[i] == b'$' && i + 1 < src.len() && src[i + 1] == b'{' {
                    i += 2;
                    head = true;
                    closed = true;
                    tpl_brace_stack.push(brace_depth);
                    brace_depth += 1;
                    break;
                }
                if src[i] == b'`' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed && stop_at_quote == Some(b'`') && brace_depth == 0 {
                break;
            }
            tokens.push(Token {
                kind: if head {
                    TokKind::TemplateHead
                } else {
                    TokKind::TemplateNoSub
                },
                span: start..i,
                unterminated: !closed,
            });
            continue;
        }

        // Closing `}` of a template `${...}` interpolation
        if b == b'}'
            && tpl_brace_stack
                .last()
                .is_some_and(|&d| d + 1 == brace_depth)
        {
            let start = i;
            tpl_brace_stack.pop();
            brace_depth -= 1;
            i += 1;
            let mut head = false;
            let mut closed = false;
            while i < src.len() {
                if src[i] == b'\\' && i + 1 < src.len() {
                    i += 2;
                    continue;
                }
                if src[i] == b'$' && i + 1 < src.len() && src[i + 1] == b'{' {
                    i += 2;
                    head = true;
                    closed = true;
                    tpl_brace_stack.push(brace_depth);
                    brace_depth += 1;
                    break;
                }
                if src[i] == b'`' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            tokens.push(Token {
                kind: if head {
                    TokKind::TemplateHead
                } else {
                    TokKind::TemplateTail
                },
                span: start..i,
                unterminated: !closed,
            });
            continue;
        }

        // Identifier (including `\uXXXX` escapes)
        if is_ident_start(b) || (b == b'\\' && i + 1 < src.len() && src[i + 1] == b'u') {
            let start = i;
            while i < src.len() {
                if is_ident_cont(src[i]) {
                    i += 1;
                } else if src[i] == b'\\' && i + 1 < src.len() && src[i + 1] == b'u' {
                    if let Some((_, next)) = parse_unicode_escape(src, i + 2) {
                        i = next;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if i == start {
                tokens.push(Token {
                    kind: TokKind::Invalid,
                    span: start..start + 1,
                    unterminated: false,
                });
                i += 1;
            } else {
                tokens.push(Token {
                    kind: TokKind::Ident,
                    span: start..i,
                    unterminated: false,
                });
            }
            continue;
        }

        // Number literal (including BigInt `1n` and leading-dot float `.5`)
        if b.is_ascii_digit() || (b == b'.' && src.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let start = i;
            let mut is_int = true;
            if b == b'.' {
                is_int = false;
                i += 1;
                while i < src.len() && (src[i].is_ascii_digit() || src[i] == b'_') {
                    i += 1;
                }
                if i < src.len() && matches!(src[i], b'e' | b'E') {
                    let save = i;
                    i += 1;
                    if i < src.len() && matches!(src[i], b'+' | b'-') {
                        i += 1;
                    }
                    if i < src.len() && src[i].is_ascii_digit() {
                        while i < src.len() && src[i].is_ascii_digit() {
                            i += 1;
                        }
                    } else {
                        i = save;
                    }
                }
            } else if b == b'0'
                && i + 1 < src.len()
                && matches!(src[i + 1], b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
            {
                i += 2;
                while i < src.len() && (src[i].is_ascii_hexdigit() || src[i] == b'_') {
                    i += 1;
                }
            } else {
                while i < src.len() && (src[i].is_ascii_digit() || src[i] == b'_') {
                    i += 1;
                }
                if i < src.len() && src[i] == b'.' && src.get(i + 1).is_some_and(u8::is_ascii_digit)
                {
                    is_int = false;
                    i += 1;
                    while i < src.len() && (src[i].is_ascii_digit() || src[i] == b'_') {
                        i += 1;
                    }
                }
                if i < src.len() && matches!(src[i], b'e' | b'E') {
                    let save = i;
                    i += 1;
                    if i < src.len() && matches!(src[i], b'+' | b'-') {
                        i += 1;
                    }
                    if i < src.len() && src[i].is_ascii_digit() {
                        is_int = false;
                        while i < src.len() && src[i].is_ascii_digit() {
                            i += 1;
                        }
                    } else {
                        i = save;
                    }
                }
            }
            // ES2020 BigInt literal suffix (`1n`, `0xffn`).
            if is_int
                && i < src.len()
                && src[i] == b'n'
                && !src.get(i + 1).is_some_and(|&c| is_ident_cont(c))
            {
                i += 1;
            }
            // ECMAScript spec: a numeric literal cannot be immediately followed by an IdentifierStart (`34o`).
            if i < src.len() && is_ident_start(src[i]) {
                while i < src.len() && is_ident_cont(src[i]) {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokKind::Invalid,
                    span: start..i,
                    unterminated: false,
                });
            } else {
                tokens.push(Token {
                    kind: TokKind::Number,
                    span: start..i,
                    unterminated: false,
                });
            }
            continue;
        }

        // Regex literal `/.../` when syntactically allowed
        if b == b'/' {
            let (prev_kind, prev_text) = match tokens.last() {
                Some(t) => (Some(t.kind), &src[t.span.clone()]),
                None => (None, &[][..]),
            };
            if regex_allowed_after(
                prev_kind,
                prev_text,
                last_rparen_was_stmt_head,
                last_rbrace_was_block,
            ) {
                let start = i;
                let mut p = i + 1;
                let mut in_class = false;
                let mut closed = false;
                while p < src.len() {
                    if js_line_terminator_len(src, p) > 0 {
                        break;
                    }
                    let c = src[p];
                    if c == b'\\' && p + 1 < src.len() {
                        p += 2;
                        continue;
                    }
                    if c == b'[' {
                        in_class = true;
                    } else if c == b']' {
                        in_class = false;
                    } else if c == b'/' && !in_class {
                        p += 1;
                        while p < src.len() && src[p].is_ascii_alphabetic() {
                            p += 1;
                        }
                        closed = true;
                        break;
                    }
                    p += 1;
                }
                if closed {
                    tokens.push(Token {
                        kind: TokKind::Regex,
                        span: start..p,
                        unterminated: false,
                    });
                    i = p;
                    continue;
                }
            }
        }

        // Multi-byte and single-byte punctuation
        let start = i;
        let kind = match b {
            b'(' => {
                let is_stmt_head = tokens.last().is_some_and(|t| {
                    t.kind == TokKind::Ident
                        && matches!(&src[t.span.clone()], b"if" | b"while" | b"for" | b"with")
                });
                paren_is_stmt_head.push(is_stmt_head);
                i += 1;
                TokKind::LParen
            }
            b')' => {
                last_rparen_was_stmt_head = paren_is_stmt_head.pop().unwrap_or(false);
                i += 1;
                TokKind::RParen
            }
            b'[' => {
                i += 1;
                TokKind::LBracket
            }
            b']' => {
                i += 1;
                TokKind::RBracket
            }
            b'{' => {
                let is_block = match tokens.last() {
                    None => true,
                    Some(t) => {
                        matches!(
                            t.kind,
                            TokKind::Semicolon
                                | TokKind::LBrace
                                | TokKind::RBrace
                                | TokKind::RParen
                        ) || (t.kind == TokKind::Ident
                            && matches!(
                                &src[t.span.clone()],
                                b"else" | b"do" | b"try" | b"finally"
                            ))
                    }
                };
                brace_is_block.push(is_block);
                brace_depth += 1;
                i += 1;
                TokKind::LBrace
            }
            b'}' => {
                last_rbrace_was_block = brace_is_block.pop().unwrap_or(true);
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                TokKind::RBrace
            }
            b'.' => {
                if src.get(i + 1) == Some(&b'.') && src.get(i + 2) == Some(&b'.') {
                    i += 3;
                    TokKind::Spread
                } else {
                    i += 1;
                    TokKind::Dot
                }
            }
            b',' => {
                i += 1;
                TokKind::Comma
            }
            b';' => {
                i += 1;
                TokKind::Semicolon
            }
            b':' => {
                i += 1;
                TokKind::Colon
            }
            b'?' => {
                if src.get(i + 1) == Some(&b'.') && !src.get(i + 2).is_some_and(u8::is_ascii_digit)
                {
                    i += 2;
                    TokKind::OptChain
                } else if src.get(i + 1) == Some(&b'?') {
                    if src.get(i + 2) == Some(&b'=') {
                        i += 3;
                        TokKind::Assign
                    } else {
                        i += 2;
                        TokKind::LogOr
                    }
                } else {
                    i += 1;
                    TokKind::Question
                }
            }
            b'=' => {
                if src.get(i + 1) == Some(&b'>') {
                    i += 2;
                    TokKind::Arrow
                } else if src.get(i + 1) == Some(&b'=') {
                    i += if src.get(i + 2) == Some(&b'=') { 3 } else { 2 };
                    TokKind::Eq
                } else {
                    i += 1;
                    TokKind::Assign
                }
            }
            b'!' => {
                if src.get(i + 1) == Some(&b'=') {
                    i += if src.get(i + 2) == Some(&b'=') { 3 } else { 2 };
                    TokKind::Eq
                } else {
                    i += 1;
                    TokKind::Bang
                }
            }
            b'<' | b'>' => {
                if src.get(i + 1) == Some(&b) {
                    let shift_len = if b == b'>' && src.get(i + 2) == Some(&b'>') {
                        3
                    } else {
                        2
                    };
                    if src.get(i + shift_len) == Some(&b'=') {
                        i += shift_len + 1;
                        TokKind::Assign
                    } else {
                        i += shift_len;
                        TokKind::BitOp
                    }
                } else if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Rel
                } else {
                    i += 1;
                    TokKind::Rel
                }
            }
            b'&' => {
                if src.get(i + 1) == Some(&b'&') {
                    if src.get(i + 2) == Some(&b'=') {
                        i += 3;
                        TokKind::Assign
                    } else {
                        i += 2;
                        TokKind::LogAnd
                    }
                } else if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else {
                    i += 1;
                    TokKind::BitOp
                }
            }
            b'|' => {
                if src.get(i + 1) == Some(&b'|') {
                    if src.get(i + 2) == Some(&b'=') {
                        i += 3;
                        TokKind::Assign
                    } else {
                        i += 2;
                        TokKind::LogOr
                    }
                } else if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else {
                    i += 1;
                    TokKind::BitOp
                }
            }
            b'+' => {
                if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else if src.get(i + 1) == Some(&b'+') {
                    i += 2;
                    TokKind::IncDec
                } else {
                    i += 1;
                    TokKind::Plus
                }
            }
            b'-' => {
                if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else if src.get(i + 1) == Some(&b'-') {
                    i += 2;
                    TokKind::IncDec
                } else {
                    i += 1;
                    TokKind::Minus
                }
            }
            b'*' => {
                if src.get(i + 1) == Some(&b'*') {
                    if src.get(i + 2) == Some(&b'=') {
                        i += 3;
                        TokKind::Assign
                    } else {
                        i += 2;
                        TokKind::Star
                    }
                } else if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else {
                    i += 1;
                    TokKind::Star
                }
            }
            b'/' => {
                if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else {
                    i += 1;
                    TokKind::Slash
                }
            }
            b'%' => {
                if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else {
                    i += 1;
                    TokKind::Percent
                }
            }
            b'^' => {
                if src.get(i + 1) == Some(&b'=') {
                    i += 2;
                    TokKind::Assign
                } else {
                    i += 1;
                    TokKind::BitOp
                }
            }
            b'~' => {
                i += 1;
                TokKind::BitOp
            }
            _ => {
                i += 1;
                TokKind::Invalid
            }
        };
        tokens.push(Token {
            kind,
            span: start..i,
            unterminated: false,
        });
    }

    if stop_at_rbrace && full_src.len() > MAX_JS_BYTES {
        over_budget = true;
    }
    // Strict: the byte budget counts once lexing reached it.
    if strict && truncated && i >= src.len() {
        over_budget = true;
    }
    (tokens, over_budget, None)
}
