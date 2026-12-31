//! Bounded, iterative ECMAScript (JavaScript) lexer and expression/statement
//! parser shared by the XSS and NoSQL (`$where` / Lua-like) semantic analysers.
//!
//! Parses real JS token structure (identifiers with `\uXXXX` escapes, quoted
//! strings with escape decoding and constant `+` concatenation folding,
//! template literals, regex literals, member/computed-member chains, call
//! expressions, assignments, `return`/`throw`/`new` statements) within strict
//! byte, token, and nesting budgets.

use std::borrow::Cow;
use std::ops::Range;

use crate::profile::{find, rfind};

const MAX_JS_BYTES: usize = 16 * 1024;
const MAX_JS_TOKENS: usize = 1024;
const MAX_DEPTH: usize = 32;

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

/// Summary of parsed JavaScript constructs in a slice.
#[derive(Debug, Default, Clone)]
pub(crate) struct JsAnalysis {
    /// True if all parsed tokens formed valid JS syntax (no `Invalid` tokens
    /// and no unclosed quotes/delimiters in the active statement prefix).
    pub valid_syntax: bool,
    /// Any syntactically valid call expression (`fn(...)`, `fn\`...\``, `new Fn(...)`, `import(...)`).
    pub has_call: bool,
    /// Call to a known JS/DOM execution sink, computed member call (`w['al'+'ert'](1)`),
    /// or IIFE (`(function(){})()` / `(()=>...)()`).
    pub has_high_call: bool,
    /// Assignment to a DOM/location/event-handler sink (`location=...`, `document.cookie=...`, `onerror=...`).
    pub has_sink_assign: bool,
    /// `throw` paired with a handler assignment (`throw onerror=alert,1`).
    pub has_throw_handler: bool,
    /// `return <truthy-or-expr>` statement (MongoDB `$where` breakout).
    pub has_return_truthy: bool,
    /// `this.<prop>` or `this['<prop>']` member access (MongoDB `$where`).
    pub has_this_access: bool,
    /// `db.<collection>.<method>(...)` MongoDB shell/JS call.
    pub has_mongo_db_call: bool,
    /// Logical operator (`&&`/`||`) followed by a constant/self comparison (`1==1`, `'a'=='a'`, `true`).
    pub has_logical_tautology: bool,
    /// Bare `sleep(...)` call (MongoDB `$where` timing injection; excludes method calls like `dbms_session.sleep`).
    pub has_mongo_sleep: bool,
    /// `redis.call(...)` / `redis.pcall(...)` Lua/JS-syntax invocation.
    pub has_redis_call: bool,
    /// True if byte, token, statement, or nesting budget was exhausted (#158).
    pub over_budget: bool,
}

impl JsAnalysis {
    /// Whether the parsed JS contains an executable XSS construct.
    pub fn is_xss_executable(&self) -> bool {
        self.has_call || self.has_sink_assign || self.has_throw_handler
    }

    /// Whether the parsed JS contains a high-confidence XSS construct suitable
    /// for a breakout context (stricter than inside `<script>` / `on*=`).
    pub fn is_breakout_executable(&self) -> bool {
        self.valid_syntax && (self.has_high_call || self.has_sink_assign || self.has_throw_handler)
    }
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
fn has_js_line_terminator(slice: &[u8]) -> bool {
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
fn lex_breakout(src: &[u8], stop_at_quote: Option<u8>) -> (Vec<Token>, bool) {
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

fn is_js_exec_sink_ident(ident: &[u8]) -> bool {
    const SINKS: &[&[u8]] = &[
        b"alert",
        b"confirm",
        b"prompt",
        b"eval",
        b"Function",
        b"setTimeout",
        b"setInterval",
        b"execScript",
        b"import",
        b"fetch",
        b"open",
        b"atob",
        b"btoa",
        b"print",
        b"fromCharCode",
        b"write",
        b"writeln",
        b"createElement",
        b"appendChild",
        b"insertAdjacentHTML",
        b"replace",
        b"assign",
        b"apply",
        b"call",
        b"constructor",
        b"exec",
        b"sendBeacon",
        b"postMessage",
        b"XMLHttpRequest",
    ];
    SINKS.iter().any(|s| ident.eq_ignore_ascii_case(s))
}

fn is_dom_assign_sink(ident: &[u8]) -> bool {
    const SINKS: &[&[u8]] = &[
        b"location",
        b"href",
        b"cookie",
        b"domain",
        b"innerHTML",
        b"outerHTML",
        b"srcdoc",
        b"src",
        b"action",
        b"onerror",
        b"onload",
        b"onclick",
        b"onfocus",
        b"onmouseover",
        b"onhashchange",
    ];
    SINKS.iter().any(|s| ident.eq_ignore_ascii_case(s))
}

fn is_mongo_method(ident: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"insert",
        b"insertOne",
        b"insertMany",
        b"find",
        b"findOne",
        b"update",
        b"updateOne",
        b"updateMany",
        b"remove",
        b"deleteOne",
        b"deleteMany",
        b"drop",
        b"mapReduce",
        b"aggregate",
        b"eval",
        b"runCommand",
        b"adminCommand",
        b"getCollectionNames",
        b"getCollection",
        b"getSiblingDB",
        b"createUser",
        b"auth",
    ];
    METHODS.iter().any(|m| ident.eq_ignore_ascii_case(m))
}

fn is_js_keyword_non_callee(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"if"
            | b"for"
            | b"while"
            | b"switch"
            | b"catch"
            | b"with"
            | b"function"
            | b"return"
            | b"throw"
            | b"typeof"
            | b"void"
            | b"delete"
            | b"else"
            | b"do"
            | b"try"
            | b"finally"
            | b"var"
            | b"let"
            | b"const"
            | b"class"
            | b"case"
            | b"in"
            | b"of"
            | b"instanceof"
    )
}

/// Bounded recursive-descent JS statement/expression analyser.
struct JsParser<'a> {
    src: &'a [u8],
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
    strict_breakout: bool,
    out: JsAnalysis,
    saw_syntax_error: bool,
    saw_throw: bool,
}

impl<'a> JsParser<'a> {
    fn new(src: &'a [u8], tokens: &'a [Token], strict_breakout: bool) -> Self {
        Self {
            src,
            tokens,
            pos: 0,
            depth: 0,
            strict_breakout,
            out: JsAnalysis {
                valid_syntax: true,
                ..JsAnalysis::default()
            },
            saw_syntax_error: false,
            saw_throw: false,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_kind(&self) -> Option<TokKind> {
        self.tokens.get(self.pos).map(|t| t.kind)
    }

    fn text(&self, tok: &Token) -> &'a [u8] {
        &self.src[tok.span.clone()]
    }

    fn bump(&mut self) -> Option<&Token> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn run(mut self) -> JsAnalysis {
        // In strict breakout mode, any `Invalid` token anywhere in the active
        // breakout prefix invalidates syntax immediately (eliminates random
        // high-entropy ciphertext like Akamai `sensor_data`).
        // Allow an unterminated string ONLY if it is the very last token of a
        // multi-statement breakout (e.g. `";return(true);var xyz='a` balancing
        // a trailing host quote with a different quote char).
        if self.strict_breakout {
            let last_idx = self.tokens.len().saturating_sub(1);
            let bad = self.tokens.iter().enumerate().any(|(idx, t)| {
                t.kind == TokKind::Invalid
                    || (t.unterminated
                        && !(idx == last_idx && idx >= 2 && t.kind == TokKind::String))
            });
            if bad {
                self.out.valid_syntax = false;
                return self.out;
            }
        }

        // Skip leading statement separators (`;`, `,`, `)`, `}`, `]`) left over from host context.
        while matches!(
            self.peek_kind(),
            Some(
                TokKind::Semicolon
                    | TokKind::Comma
                    | TokKind::RParen
                    | TokKind::RBrace
                    | TokKind::RBracket
            )
        ) {
            self.bump();
        }

        let mut stmts = 0usize;
        while self.pos < self.tokens.len() && stmts < 128 {
            stmts += 1;
            let before = self.pos;
            self.parse_stmt();
            // Consume optional statement terminators (and in breakout mode, host
            // closing delimiters `)` / `]` / `}` closing the enclosing host call,
            // array, or object literal, e.g. `",1,alert(1))//` or `",1];alert(1)//`).
            let mut consumed_host_closer = false;
            loop {
                match self.peek_kind() {
                    Some(TokKind::Semicolon) => {
                        self.bump();
                    }
                    Some(TokKind::RParen | TokKind::RBrace | TokKind::RBracket)
                        if self.strict_breakout =>
                    {
                        consumed_host_closer = true;
                        self.bump();
                    }
                    Some(TokKind::Comma) if self.strict_breakout && consumed_host_closer => {
                        self.bump();
                    }
                    _ => break,
                }
            }
            if self.pos == before {
                self.saw_syntax_error = true;
                self.bump();
            }
            // In strict breakout mode, once we have parsed a clean executable
            // statement followed by `;` or EOF (or error), check syntax cleanly.
            if self.strict_breakout && self.saw_syntax_error {
                break;
            }
        }
        if self.pos < self.tokens.len() && !(self.strict_breakout && self.saw_syntax_error) {
            self.out.over_budget = true;
        }

        if self.saw_throw && self.out.has_sink_assign {
            self.out.has_throw_handler = true;
        }
        self.out.valid_syntax = !self.saw_syntax_error;
        self.out
    }

    fn parse_stmt(&mut self) {
        if self.depth >= MAX_DEPTH {
            self.out.over_budget = true;
            return;
        }
        let Some(tok) = self.peek().cloned() else {
            return;
        };
        if tok.kind == TokKind::Invalid {
            self.saw_syntax_error = true;
            self.bump();
            return;
        }
        if tok.kind == TokKind::LBrace {
            self.depth += 1;
            self.bump();
            let mut n = 0;
            while self.pos < self.tokens.len()
                && self.peek_kind() != Some(TokKind::RBrace)
                && n < 64
            {
                n += 1;
                let before = self.pos;
                self.parse_stmt();
                while self.peek_kind() == Some(TokKind::Semicolon) {
                    self.bump();
                }
                if self.pos == before {
                    self.saw_syntax_error = true;
                    self.bump();
                }
            }
            if self.peek_kind() == Some(TokKind::RBrace) {
                self.bump();
            } else {
                if n >= 64 && self.pos < self.tokens.len() {
                    self.out.over_budget = true;
                }
                self.saw_syntax_error = true;
            }
            self.depth -= 1;
            return;
        }
        if tok.kind == TokKind::Ident {
            // Labeled statement (`a: alert(1)`).
            if self
                .tokens
                .get(self.pos + 1)
                .is_some_and(|t| t.kind == TokKind::Colon)
            {
                self.bump();
                self.bump();
                self.parse_stmt();
                return;
            }
            let ident = decode_js_ident(self.text(&tok));
            if ident.as_ref() == b"return" {
                self.bump();
                if let Some(next) = self.peek().cloned() {
                    let next_text = self.text(&next);
                    if (next.kind == TokKind::Ident && next_text == b"true")
                        || (next.kind == TokKind::Number && next_text != b"0")
                        || next.kind == TokKind::String
                        || next.kind == TokKind::LParen
                    {
                        self.out.has_return_truthy = true;
                    }
                    if !matches!(next.kind, TokKind::Semicolon | TokKind::RBrace) {
                        self.parse_expr_list();
                    }
                }
                return;
            }
            if ident.as_ref() == b"throw" {
                self.saw_throw = true;
                self.bump();
                self.parse_expr_list();
                return;
            }
            if matches!(ident.as_ref(), b"var" | b"let" | b"const") {
                self.bump();
                self.parse_expr_list();
                return;
            }
            if matches!(ident.as_ref(), b"if" | b"while" | b"with" | b"switch") {
                self.bump();
                if self.peek_kind() == Some(TokKind::LParen) {
                    self.parse_paren_group();
                }
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"for" {
                self.bump();
                if self.peek_kind() == Some(TokKind::LParen) {
                    self.parse_paren_group();
                }
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"try" {
                self.bump();
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"catch" {
                self.bump();
                if self.peek_kind() == Some(TokKind::LParen) {
                    self.parse_paren_group();
                }
                self.parse_stmt();
                return;
            }
            if ident.as_ref() == b"else" || ident.as_ref() == b"finally" {
                self.bump();
                self.parse_stmt();
                return;
            }
        }
        self.parse_expr_list();
    }

    fn parse_expr_list(&mut self) {
        self.parse_expr();
        while self.peek_kind() == Some(TokKind::Comma) {
            self.bump();
            self.parse_expr();
        }
    }

    fn parse_expr(&mut self) {
        if self.depth >= MAX_DEPTH {
            self.out.over_budget = true;
            return;
        }
        self.depth += 1;
        let lhs = self.parse_unary_or_postfix();

        // Assignment (`lhs = rhs`, `lhs += rhs`)
        if self.peek_kind() == Some(TokKind::Assign) {
            self.bump();
            if lhs.is_sink_target {
                self.out.has_sink_assign = true;
            }
            self.parse_expr();
            self.depth -= 1;
            return;
        }

        // Binary / logical / comparison operators (flat loop, no stack growth).
        let mut ops = 0usize;
        while ops < 64 {
            let Some(op) = self.peek_kind() else {
                break;
            };
            let is_bin = matches!(
                op,
                TokKind::LogAnd
                    | TokKind::LogOr
                    | TokKind::Eq
                    | TokKind::Rel
                    | TokKind::Plus
                    | TokKind::Minus
                    | TokKind::Star
                    | TokKind::Slash
                    | TokKind::Percent
                    | TokKind::BitOp
                    | TokKind::Question
                    | TokKind::Arrow
            );
            if !is_bin {
                // Check `in` / `instanceof` keyword binary operators.
                if op == TokKind::Ident {
                    let t = self.text(&self.tokens[self.pos]);
                    if t == b"in" || t == b"instanceof" {
                        self.bump();
                        self.parse_unary_or_postfix();
                        ops += 1;
                        continue;
                    }
                }
                break;
            }
            ops += 1;
            self.bump();

            if op == TokKind::Question {
                self.parse_expr();
                if self.peek_kind() == Some(TokKind::Colon) {
                    self.bump();
                    self.parse_expr();
                }
                continue;
            }
            if op == TokKind::Arrow {
                if self.peek_kind() == Some(TokKind::LBrace) {
                    self.parse_stmt();
                } else {
                    self.parse_expr();
                }
                continue;
            }

            let rhs = self.parse_unary_or_postfix();

            // Check logical tautology for NoSQL `$where` (`' || '1'=='1`, `' || 1==1`, `' || true`).
            if matches!(op, TokKind::LogOr | TokKind::LogAnd) {
                if rhs.is_const_truthy {
                    self.out.has_logical_tautology = true;
                } else if self.peek_kind() == Some(TokKind::Eq) {
                    let cmp_tok = self.tokens[self.pos].clone();
                    let cmp_text = self.text(&cmp_tok);
                    let is_eq = cmp_text.starts_with(b"==");
                    self.bump();
                    let rhs2 = self.parse_unary_or_postfix();
                    if is_eq
                        && ((rhs.const_val.is_some() && rhs.const_val == rhs2.const_val)
                            || (rhs.is_this_chain && rhs2.is_this_chain))
                    {
                        self.out.has_logical_tautology = true;
                    }
                }
            } else if op == TokKind::Eq && lhs.const_val.is_some() && lhs.const_val == rhs.const_val
            {
                let cmp_text = self.text(&self.tokens[self.pos.saturating_sub(1)]);
                if cmp_text.starts_with(b"==") {
                    self.out.has_logical_tautology = true;
                }
            }
        }
        if ops >= 64 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }

        // Strict breakout check: two adjacent primary tokens with no operator/separator
        // between them (e.g. `foo bar` on the same line, or stray closing tokens) is not valid JS.
        if self.strict_breakout
            && matches!(
                self.peek_kind(),
                Some(TokKind::Ident | TokKind::Number | TokKind::String | TokKind::Invalid)
            )
        {
            // Allow ASI only if a LineTerminator (`\n`, `\r`, U+2028, U+2029) separated the tokens.
            let prev_end = self
                .pos
                .checked_sub(1)
                .map(|p| self.tokens[p].span.end)
                .unwrap_or(0);
            let next_start = self.tokens[self.pos].span.start;
            let between = &self.src[prev_end..next_start];
            if !has_js_line_terminator(between) {
                self.saw_syntax_error = true;
            }
        }

        self.depth -= 1;
    }

    fn parse_unary_or_postfix(&mut self) -> ExprInfo {
        let mut is_new = false;
        // Unary prefix operators (`!`, `+`, `-`, `++`, `--`, `~`, `...`, `typeof`, `void`, `delete`, `new`, `await`).
        let mut prefixes = 0;
        while prefixes < 8 {
            let Some(tok) = self.peek().cloned() else {
                break;
            };
            if matches!(
                tok.kind,
                TokKind::Bang
                    | TokKind::Plus
                    | TokKind::Minus
                    | TokKind::IncDec
                    | TokKind::BitOp
                    | TokKind::Spread
            ) {
                self.bump();
                prefixes += 1;
                continue;
            }
            if tok.kind == TokKind::Ident {
                let ident = decode_js_ident(self.text(&tok));
                if ident.as_ref() == b"new" {
                    is_new = true;
                    self.bump();
                    prefixes += 1;
                    continue;
                }
                if matches!(ident.as_ref(), b"typeof" | b"void" | b"delete" | b"await") {
                    self.bump();
                    prefixes += 1;
                    continue;
                }
            }
            break;
        }
        if prefixes >= 8 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }

        let mut info = self.parse_primary();
        if is_new && info.last_ident.is_some() {
            // `new Function(...)` or `new Image()` handled when `(` follows below;
            // even `new Foo` without parens is a valid constructor call in JS.
            if let Some(ref name) = info.last_ident
                && is_js_exec_sink_ident(name)
            {
                self.out.has_call = true;
                self.out.has_high_call = true;
            }
        }

        // Postfix chain: `.prop`, `?.prop`, `?.(args)`, `?.[expr]`, `[expr]`, `(args)`, `` `template` ``, `++`/`--`
        let mut steps = 0usize;
        while steps < 64 {
            let Some(kind) = self.peek_kind() else {
                break;
            };
            match kind {
                TokKind::Dot => {
                    self.bump();
                    if let Some(prop_tok) = self.peek().cloned()
                        && prop_tok.kind == TokKind::Ident
                    {
                        let prop = decode_js_ident(self.text(&prop_tok)).into_owned();
                        self.bump();
                        info.push_member(prop, false);
                        if info.is_this_chain {
                            self.out.has_this_access = true;
                        }
                    } else {
                        self.saw_syntax_error = true;
                        break;
                    }
                }
                TokKind::OptChain => {
                    self.bump();
                    match self.peek_kind() {
                        Some(TokKind::Ident) => {
                            let prop_tok = self.peek().cloned().unwrap();
                            let prop = decode_js_ident(self.text(&prop_tok)).into_owned();
                            self.bump();
                            info.push_member(prop, false);
                            if info.is_this_chain {
                                self.out.has_this_access = true;
                            }
                        }
                        // ES2020 optional call `alert?.(1)` and optional index `window?.['alert']`.
                        Some(TokKind::LParen | TokKind::LBracket) => {}
                        _ => {
                            self.saw_syntax_error = true;
                            break;
                        }
                    }
                }
                TokKind::LBracket => {
                    self.bump();
                    let folded = self.parse_computed_member_key();
                    if self.peek_kind() == Some(TokKind::RBracket) {
                        self.bump();
                    } else {
                        self.saw_syntax_error = true;
                    }
                    if let Some(key) = folded {
                        info.push_member(key, true);
                    } else {
                        info.had_computed_member = true;
                        info.is_sink_target = false;
                    }
                    if info.is_this_chain {
                        self.out.has_this_access = true;
                    }
                }
                TokKind::LParen => {
                    let arg_ok = self.parse_paren_group();
                    if !arg_ok {
                        self.saw_syntax_error = true;
                    }
                    if info.is_callable {
                        self.out.has_call = true;
                        if info.is_high_callee(is_new) {
                            self.out.has_high_call = true;
                        }
                        if info.is_mongo_db_method_call() {
                            self.out.has_mongo_db_call = true;
                        }
                        if info.is_bare_sleep_call() {
                            self.out.has_mongo_sleep = true;
                        }
                        if info.is_redis_call() {
                            self.out.has_redis_call = true;
                        }
                    }
                    // Result of a call can itself be called (`Function('...')()`).
                    info.is_callable = true;
                    info.is_iife_or_chain_call = true;
                    info.is_sink_target = false;
                    info.const_val = None;
                    info.is_const_truthy = false;
                }
                TokKind::TemplateNoSub | TokKind::TemplateHead => {
                    self.parse_template_literal();
                    if info.is_callable {
                        self.out.has_call = true;
                        if info.is_high_callee(is_new) {
                            self.out.has_high_call = true;
                        }
                    }
                    info.is_callable = true;
                    info.is_sink_target = false;
                }
                TokKind::IncDec => {
                    // Postfix `a++` / `a--`.
                    self.bump();
                    info.is_callable = false;
                    info.is_sink_target = false;
                }
                _ => break,
            }
            steps += 1;
        }
        if steps >= 64 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }

        info
    }

    /// Parse `[ ... ]`, returning the folded constant string if the key is a
    /// string literal, `'a' + 'b'` concatenation, `String.fromCharCode(...)`, or `atob(...)`.
    fn parse_computed_member_key(&mut self) -> Option<Vec<u8>> {
        let start = self.pos;
        if let Some(folded) = self.try_fold_const_string()
            && self.peek_kind() == Some(TokKind::RBracket)
        {
            return Some(folded);
        }
        // Fallback: rewind and parse general expression inside `[ ... ]`.
        self.pos = start;
        if self.peek_kind() != Some(TokKind::RBracket) {
            self.parse_expr_list();
        }
        None
    }

    /// Try to fold a bounded constant JS string expression:
    /// - string literals (`'a' + 'b' + 'c'`)
    /// - `String.fromCharCode(97, 108, ...)` / `fromCharCode(0x61, ...)`
    /// - `atob("YWxlcnQ=")` / `window.atob("...")`
    fn try_fold_const_string(&mut self) -> Option<Vec<u8>> {
        const MAX_FOLDED: usize = 256;
        let start = self.pos;
        let mut out = self.try_fold_const_string_atom(MAX_FOLDED)?;
        let mut parts = 1usize;
        while self.peek_kind() == Some(TokKind::Plus) && parts < 16 {
            let plus_pos = self.pos;
            self.bump();
            if let Some(next_part) = self.try_fold_const_string_atom(MAX_FOLDED - out.len()) {
                out.extend_from_slice(&next_part);
                parts += 1;
            } else {
                self.pos = plus_pos;
                break;
            }
        }
        if out.is_empty() {
            self.pos = start;
            return None;
        }
        Some(out)
    }

    fn try_fold_const_string_atom(&mut self, max_len: usize) -> Option<Vec<u8>> {
        let start = self.pos;
        let tok = self.peek()?.clone();
        if tok.kind == TokKind::String {
            let decoded = decode_js_string(self.text(&tok));
            if decoded.len() <= max_len {
                self.bump();
                return Some(decoded);
            }
            return None;
        }
        if tok.kind == TokKind::Ident {
            let first = decode_js_ident(self.text(&tok));
            // `atob("...")` or `window.atob("...")` / `self.atob("...")`
            // `String.fromCharCode(97, 108, ...)` or `fromCharCode(...)`
            let mut callee = first.into_owned();
            self.bump();
            if self.peek_kind() == Some(TokKind::Dot) {
                self.bump();
                if let Some(prop) = self.peek().cloned()
                    && prop.kind == TokKind::Ident
                {
                    callee = decode_js_ident(self.text(&prop)).into_owned();
                    self.bump();
                } else {
                    self.pos = start;
                    return None;
                }
            }
            if self.peek_kind() != Some(TokKind::LParen) {
                self.pos = start;
                return None;
            }
            self.bump(); // '('
            if callee.eq_ignore_ascii_case(b"fromCharCode") {
                let mut bytes = Vec::new();
                let mut count = 0usize;
                while let Some(arg) = self.peek().cloned() {
                    if arg.kind == TokKind::RParen {
                        self.bump();
                        return (!bytes.is_empty()).then_some(bytes);
                    }
                    if arg.kind != TokKind::Number || count >= max_len.min(128) {
                        break;
                    }
                    let raw = self.text(&arg);
                    let code = parse_js_u32_num(raw)?;
                    if (0x20..=0x7e).contains(&code) || matches!(code, 0x09 | 0x0a | 0x0d) {
                        bytes.push(code as u8);
                    } else {
                        break;
                    }
                    count += 1;
                    self.bump();
                    if self.peek_kind() == Some(TokKind::Comma) {
                        self.bump();
                    }
                }
                self.pos = start;
                return None;
            }
            if callee.eq_ignore_ascii_case(b"atob")
                && let Some(arg) = self.peek().cloned()
                && arg.kind == TokKind::String
            {
                let b64 = decode_js_string(self.text(&arg));
                self.bump();
                if self.peek_kind() == Some(TokKind::RParen) {
                    self.bump();
                    if let Some(decoded) = decode_ascii_base64(&b64, max_len) {
                        return Some(decoded);
                    }
                }
                self.pos = start;
                return None;
            }
            self.pos = start;
        }
        None
    }

    fn parse_primary(&mut self) -> ExprInfo {
        let Some(tok) = self.peek().cloned() else {
            return ExprInfo::default();
        };
        match tok.kind {
            TokKind::Ident => {
                let ident = decode_js_ident(self.text(&tok)).into_owned();
                self.bump();
                if ident.as_slice() == b"function" {
                    // Function expression `function [name](params) { body }`
                    if self.peek_kind() == Some(TokKind::Ident) {
                        self.bump();
                    }
                    if self.peek_kind() == Some(TokKind::LParen) {
                        self.parse_paren_group();
                    }
                    if self.peek_kind() == Some(TokKind::LBrace) {
                        self.parse_stmt();
                    }
                    return ExprInfo {
                        is_callable: true,
                        is_iife_or_chain_call: true,
                        ..ExprInfo::default()
                    };
                }
                let is_const_truthy = ident.as_slice() == b"true";
                let is_this = ident.as_slice() == b"this";
                let is_db = ident.eq_ignore_ascii_case(b"db");
                let is_redis = ident.eq_ignore_ascii_case(b"redis");
                let is_sink = is_dom_assign_sink(&ident);
                let callable = !is_js_keyword_non_callee(&ident) || ident.as_slice() == b"import";
                ExprInfo {
                    root_ident: Some(ident.clone()),
                    last_ident: Some(ident),
                    member_depth: 0,
                    had_computed_member: false,
                    is_callable: callable,
                    is_iife_or_chain_call: false,
                    is_sink_target: is_sink,
                    is_this_chain: is_this,
                    is_db_root: is_db,
                    is_redis_root: is_redis,
                    is_const_truthy,
                    const_val: if is_const_truthy {
                        Some(b"true".to_vec())
                    } else {
                        None
                    },
                }
            }
            TokKind::String => {
                let decoded = decode_js_string(self.text(&tok));
                self.bump();
                ExprInfo {
                    const_val: Some(decoded),
                    ..ExprInfo::default()
                }
            }
            TokKind::Number => {
                let raw = self.text(&tok).to_vec();
                let truthy = raw.as_slice() != b"0";
                self.bump();
                ExprInfo {
                    is_const_truthy: truthy,
                    const_val: Some(raw),
                    ..ExprInfo::default()
                }
            }
            TokKind::Regex => {
                self.bump();
                ExprInfo::default()
            }
            TokKind::TemplateNoSub | TokKind::TemplateHead => {
                self.parse_template_literal();
                ExprInfo::default()
            }
            TokKind::LParen => {
                let ok = self.parse_paren_group();
                if !ok {
                    self.saw_syntax_error = true;
                }
                // Check for arrow function `(...) => ...`
                if self.peek_kind() == Some(TokKind::Arrow) {
                    self.bump();
                    if self.peek_kind() == Some(TokKind::LBrace) {
                        self.parse_stmt();
                    } else {
                        self.parse_expr();
                    }
                    return ExprInfo {
                        is_callable: true,
                        is_iife_or_chain_call: true,
                        ..ExprInfo::default()
                    };
                }
                // Parenthesized expression may itself be an IIFE callee `(alert)(1)` or `(0,eval)('...')`.
                ExprInfo {
                    is_callable: true,
                    is_iife_or_chain_call: true,
                    ..ExprInfo::default()
                }
            }
            TokKind::LBracket => {
                self.bump();
                let mut n = 0;
                while self.pos < self.tokens.len()
                    && self.peek_kind() != Some(TokKind::RBracket)
                    && n < 64
                {
                    n += 1;
                    if self.peek_kind() == Some(TokKind::Comma) {
                        self.bump();
                        continue;
                    }
                    let before = self.pos;
                    self.parse_expr();
                    if self.pos == before {
                        self.saw_syntax_error = true;
                        self.bump();
                    }
                }
                if self.peek_kind() == Some(TokKind::RBracket) {
                    self.bump();
                } else {
                    if n >= 64 && self.pos < self.tokens.len() {
                        self.out.over_budget = true;
                    }
                    self.saw_syntax_error = true;
                }
                ExprInfo::default()
            }
            TokKind::LBrace => {
                // Object literal `{ k: v, ... }`
                self.bump();
                let mut n = 0;
                while self.pos < self.tokens.len()
                    && self.peek_kind() != Some(TokKind::RBrace)
                    && n < 64
                {
                    n += 1;
                    let before = self.pos;
                    self.parse_expr();
                    if self.peek_kind() == Some(TokKind::Colon) {
                        self.bump();
                        self.parse_expr();
                    }
                    if self.peek_kind() == Some(TokKind::Comma) {
                        self.bump();
                    }
                    if self.pos == before {
                        self.saw_syntax_error = true;
                        self.bump();
                    }
                }
                if self.peek_kind() == Some(TokKind::RBrace) {
                    self.bump();
                } else {
                    if n >= 64 && self.pos < self.tokens.len() {
                        self.out.over_budget = true;
                    }
                    self.saw_syntax_error = true;
                }
                ExprInfo::default()
            }
            _ => {
                if self.strict_breakout {
                    self.saw_syntax_error = true;
                }
                ExprInfo::default()
            }
        }
    }

    fn parse_paren_group(&mut self) -> bool {
        if self.depth >= MAX_DEPTH {
            self.out.over_budget = true;
            return false;
        }
        if self.peek_kind() != Some(TokKind::LParen) {
            return false;
        }
        self.depth += 1;
        self.bump(); // '('
        let mut n = 0;
        while self.pos < self.tokens.len() && self.peek_kind() != Some(TokKind::RParen) && n < 64 {
            n += 1;
            let before = self.pos;
            self.parse_expr();
            if self.peek_kind() == Some(TokKind::Comma) {
                self.bump();
            } else if self.peek_kind() == Some(TokKind::Semicolon) {
                // `for (a; b; c)`
                self.bump();
            } else if self.pos == before {
                self.saw_syntax_error = true;
                self.bump();
            }
        }
        let closed = if self.peek_kind() == Some(TokKind::RParen) {
            self.bump();
            true
        } else {
            if n >= 64 && self.pos < self.tokens.len() {
                self.out.over_budget = true;
            }
            false
        };
        self.depth -= 1;
        closed
    }

    fn parse_template_literal(&mut self) {
        let Some(tok) = self.bump().cloned() else {
            return;
        };
        if tok.kind == TokKind::TemplateNoSub {
            return;
        }
        let mut parts = 0;
        while self.pos < self.tokens.len() && parts < 32 {
            parts += 1;
            self.parse_expr_list();
            match self.peek_kind() {
                Some(TokKind::TemplateTail) => {
                    self.bump();
                    break;
                }
                Some(TokKind::TemplateHead) => {
                    self.bump();
                }
                _ => {
                    self.saw_syntax_error = true;
                    break;
                }
            }
        }
        if parts >= 32 && self.pos < self.tokens.len() {
            self.out.over_budget = true;
        }
    }
}

#[derive(Default)]
struct ExprInfo {
    root_ident: Option<Vec<u8>>,
    last_ident: Option<Vec<u8>>,
    member_depth: usize,
    had_computed_member: bool,
    is_callable: bool,
    is_iife_or_chain_call: bool,
    is_sink_target: bool,
    is_this_chain: bool,
    is_db_root: bool,
    is_redis_root: bool,
    is_const_truthy: bool,
    const_val: Option<Vec<u8>>,
}

impl ExprInfo {
    fn push_member(&mut self, prop: Vec<u8>, computed: bool) {
        self.member_depth += 1;
        if computed {
            self.had_computed_member = true;
        }
        self.is_sink_target = is_dom_assign_sink(&prop);
        self.is_callable = true;
        self.last_ident = Some(prop);
        self.const_val = None;
        self.is_const_truthy = false;
    }

    fn is_bare_sleep_call(&self) -> bool {
        self.member_depth == 0
            && self
                .last_ident
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(b"sleep"))
    }

    fn is_high_callee(&self, is_new: bool) -> bool {
        if let Some(ref name) = self.last_ident
            && is_js_exec_sink_ident(name)
        {
            return true;
        }
        // Dynamic computed member call on a known global (`window['...']()`, `self[...]()`),
        // or chained/IIFE call (`(function(){})()`, `Function('...')()`), or `new Function(...)`.
        if self.had_computed_member
            && self.root_ident.as_deref().is_some_and(|r| {
                r.eq_ignore_ascii_case(b"window")
                    || r.eq_ignore_ascii_case(b"self")
                    || r.eq_ignore_ascii_case(b"top")
                    || r.eq_ignore_ascii_case(b"parent")
                    || r.eq_ignore_ascii_case(b"globalThis")
                    || r.eq_ignore_ascii_case(b"document")
                    || r.eq_ignore_ascii_case(b"this")
            })
        {
            return true;
        }
        if self.is_iife_or_chain_call {
            return true;
        }
        is_new
            && self
                .last_ident
                .as_deref()
                .is_some_and(is_js_exec_sink_ident)
    }

    fn is_mongo_db_method_call(&self) -> bool {
        self.is_db_root
            && self.member_depth >= 1
            && self.last_ident.as_deref().is_some_and(is_mongo_method)
    }

    fn is_redis_call(&self) -> bool {
        self.is_redis_root
            && self.member_depth == 1
            && self.last_ident.as_deref().is_some_and(|m| {
                m.eq_ignore_ascii_case(b"call") || m.eq_ignore_ascii_case(b"pcall")
            })
    }
}

fn parse_js_u32_num(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if raw.len() > 2 && raw[0] == b'0' && (raw[1] == b'x' || raw[1] == b'X') {
        let s = std::str::from_utf8(&raw[2..]).ok()?;
        return u32::from_str_radix(s, 16).ok();
    }
    let s = std::str::from_utf8(raw).ok()?;
    s.parse::<u32>().ok()
}

fn decode_ascii_base64(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3 / 4).min(max_out));
    let mut buf = [0u8; 4];
    let mut n = 0usize;
    let mut pad = 0usize;
    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            buf[n] = 0;
            n += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                _ => return None,
            };
            buf[n] = v;
            n += 1;
        }
        if n == 4 {
            let b0 = (buf[0] << 2) | (buf[1] >> 4);
            let b1 = (buf[1] << 4) | (buf[2] >> 2);
            let b2 = (buf[2] << 6) | buf[3];
            let push_ok = |out: &mut Vec<u8>, c: u8| -> bool {
                if out.len() >= max_out {
                    return false;
                }
                if (0x20..=0x7e).contains(&c) || matches!(c, b'\t' | b'\r' | b'\n') {
                    out.push(c);
                    true
                } else {
                    false
                }
            };
            if !push_ok(&mut out, b0) {
                return None;
            }
            if pad < 2 && !push_ok(&mut out, b1) {
                return None;
            }
            if pad < 1 && !push_ok(&mut out, b2) {
                return None;
            }
            n = 0;
            pad = 0;
        }
    }
    if n != 0 || out.is_empty() {
        return None;
    }
    Some(out)
}

/// Extract a clean statement tail slice when JS lexing/parsing ran out of budget:
/// prefers the slice after the last `*/` in the trailing 4 KiB (handles `/*17K*/alert(1)`),
/// otherwise walks backwards from EOF across up to 16 `;`/`\n` statements (max 1 KiB,
/// handles `1;1;...520x...alert(1)`).
fn js_tail_window(src: &[u8]) -> &[u8] {
    let tail4k = &src[src.len().saturating_sub(4096)..];
    if let Some(end_cmt) = rfind(tail4k, b"*/") {
        let after = &tail4k[end_cmt + 2..];
        if !after.trim_ascii().is_empty() {
            return after;
        }
    }
    let min_start = src.len().saturating_sub(1024);
    let mut seps = 0usize;
    let mut pos = src.len();
    while pos > min_start {
        pos -= 1;
        if matches!(src[pos], b';' | b'\n' | b',') {
            seps += 1;
            if seps >= 16 {
                return &src[pos + 1..];
            }
        }
    }
    &src[min_start..]
}

/// Extract a middle slice past `MAX_JS_BYTES` when a script is sandwiched
/// between long comments (`/*17K*/alert(1)/*17K*/`), starting after the first
/// `*/` past `MAX_JS_BYTES` (bounded to 4 KiB).
fn js_middle_comment_window(src: &[u8]) -> Option<&[u8]> {
    if src.len() <= MAX_JS_BYTES + 4096 {
        return None;
    }
    let search_start = MAX_JS_BYTES.saturating_sub(1);
    let mid = &src[search_start..src.len() - 4096];
    let rel = find(mid, b"*/")?;
    let start = search_start + rel + 2;
    let end = (start + 4096).min(src.len());
    let slice = &src[start..end];
    (!slice.trim_ascii().is_empty()).then_some(slice)
}

/// Analyse a JavaScript body (`<script>`, `on*=` handler, or `javascript:` URI).
/// When the head hits byte/token/statement budgets, also inspects the tail (and
/// comment-sandwiched middle) window so comment/statement padding never hides
/// an executable sink, while keeping `over_budget = true` (#158).
pub(crate) fn analyze_script(src: &[u8]) -> JsAnalysis {
    let (tokens, lex_over) = lex(src, None);
    let mut out = JsParser::new(src, &tokens, false).run();
    out.over_budget |= lex_over;
    if out.over_budget && !out.is_xss_executable() {
        for win in [Some(js_tail_window(src)), js_middle_comment_window(src)]
            .into_iter()
            .flatten()
        {
            let (tt, _) = lex(win, None);
            let tout = JsParser::new(win, &tt, false).run();
            out.has_call |= tout.has_call;
            out.has_high_call |= tout.has_high_call;
            out.has_sink_assign |= tout.has_sink_assign;
            out.has_throw_handler |= tout.has_throw_handler;
            out.has_mongo_db_call |= tout.has_mongo_db_call;
            out.has_redis_call |= tout.has_redis_call;
            if out.is_xss_executable() {
                break;
            }
        }
    }
    out
}

/// Analyse a candidate JavaScript string/template breakout tail (strict syntax).
pub(crate) fn analyze_breakout(src: &[u8], host_quote: Option<u8>) -> JsAnalysis {
    let (tokens, lex_over) = lex_breakout(src, host_quote);
    let mut out = JsParser::new(src, &tokens, true).run();
    out.over_budget |= lex_over;
    if out.over_budget && !out.is_breakout_executable() {
        for win in [Some(js_tail_window(src)), js_middle_comment_window(src)]
            .into_iter()
            .flatten()
        {
            // A tail slice cut out of an over-budget parenthesized/bracketed
            // expression (e.g. `({},1,...,alert(1))`) may end with unmatched
            // closing delimiters from the head; parse in script mode when a
            // strict-breakout pass fails only on trailing closers, or trim
            // unmatched trailing `)`/`]`/`}` before strict breakout parsing.
            let win_trimmed = win.trim_ascii_end();
            let mut trimmed_end = win_trimmed.len();
            while trimmed_end > 0 && matches!(win_trimmed[trimmed_end - 1], b')' | b']' | b'}') {
                let sub = &win_trimmed[..trimmed_end];
                let (open_ch, close_ch) = match win_trimmed[trimmed_end - 1] {
                    b')' => (b'(', b')'),
                    b']' => (b'[', b']'),
                    _ => (b'{', b'}'),
                };
                let opens = sub.iter().filter(|&&b| b == open_ch).count();
                let closes = sub.iter().filter(|&&b| b == close_ch).count();
                if closes > opens {
                    trimmed_end -= 1;
                } else {
                    break;
                }
            }
            let win_eff = &win_trimmed[..trimmed_end];
            let (tt, _) = lex_breakout(win_eff, host_quote);
            let tout = JsParser::new(win_eff, &tt, true).run();
            if tout.is_breakout_executable() {
                out.valid_syntax = true;
                out.has_call |= tout.has_call;
                out.has_high_call |= tout.has_high_call;
                out.has_sink_assign |= tout.has_sink_assign;
                out.has_throw_handler |= tout.has_throw_handler;
            }
            out.has_return_truthy |= tout.has_return_truthy;
            out.has_this_access |= tout.has_this_access;
            out.has_mongo_db_call |= tout.has_mongo_db_call;
            out.has_mongo_sleep |= tout.has_mongo_sleep;
            out.has_logical_tautology |= tout.has_logical_tautology;
            out.has_redis_call |= tout.has_redis_call;
            if out.is_breakout_executable() {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A strict breakout probe stops at the first token the parse rejects,
    /// so a probe into random bytes reads up to its first syntax error, not
    /// the whole 16 KiB / 1,024-token budget (#171).
    #[test]
    fn strict_breakout_lexing_stops_at_the_first_rejected_token() {
        let mut src = b";a@".to_vec();
        src.extend(b"b;".repeat(12 * 1024));
        let (tokens, over) = lex_breakout(&src, Some(b'\''));
        assert_eq!(tokens.len(), 3, "{tokens:?}");
        assert!(!over);
        // Not lexed past the stop: the plain lexer reaches its budgets.
        let (tokens, over) = lex(&src, Some(b'\''));
        assert_eq!(tokens.len(), MAX_JS_TOKENS);
        assert!(over);
        // An unterminated string followed by another token is rejected there.
        let mut src = b";'a\n".to_vec();
        src.extend(b"b;".repeat(12 * 1024));
        assert_eq!(lex_breakout(&src, Some(b'"')).0.len(), 3);
        assert!(!analyze_breakout(&src, Some(b'"')).valid_syntax);
    }

    /// The budgets still count where lexing reaches them, and an executable
    /// breakout is the same as before.
    #[test]
    fn strict_breakout_lexing_keeps_its_budgets_and_verdicts() {
        let src = format!(";{}alert(1)//", "1;".repeat(600));
        let (_, over) = lex_breakout(src.as_bytes(), Some(b'\''));
        assert!(over, "token budget");
        assert!(analyze_breakout(src.as_bytes(), Some(b'\'')).is_breakout_executable());
        let src = format!(";/*{}*/", "x".repeat(MAX_JS_BYTES));
        assert!(lex_breakout(src.as_bytes(), None).1, "byte budget");
        // A clean stop at the host quote is not a budget, however long the
        // rest; a string running into the byte budget is.
        let src = format!(";alert(1);'a\n{}", "x".repeat(MAX_JS_BYTES));
        let (_, over) = lex_breakout(src.as_bytes(), Some(b'\''));
        assert!(!over);
        assert!(analyze_breakout(src.as_bytes(), Some(b'\'')).is_breakout_executable());
        let src = format!(";alert(1);'{}", "x".repeat(MAX_JS_BYTES));
        assert!(lex_breakout(src.as_bytes(), Some(b'\'')).1);
    }
}
