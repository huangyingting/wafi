//! Bounded POSIX / cmd.exe / PowerShell lexer.
//!
//! Performs real shell word-lexing and de-obfuscation in a single linear pass:
//! - Single quotes `'...'`, double quotes `"..."`, ANSI-C quotes `$'...'` (hex `\xHH`,
//!   unicode `\uHHHH`, octal `\NNN`, standard escapes)
//! - Backslash escapes (`c\at` -> `cat`), Windows caret (`w^h^o^a^m^i`), and
//!   PowerShell backtick escapes when inside words
//! - `$IFS` / `${IFS}` / `${IFS:0:1}` treated directly as word separators
//! - Empty/positional splice variables (`$@`, `$*`, `${x}`, empty `$()`) stripped
//!   during word normalization so `c$@at` and `c${x}at` lex to `Word("cat")`
//! - Nested command substitutions `$(...)` and `` `...` `` extracted iteratively
//!   with strict depth and token budgets

use crate::profile::{find_any, find_byte, find_byte2};
use std::borrow::Cow;
use std::ops::Range;

pub(crate) const MAX_SCAN_BYTES: usize = 128 * 1024;
pub(crate) const MAX_TOKENS: usize = 16_384;
pub(crate) const MAX_SUBSHELL_DEPTH: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SepKind {
    Semi,
    Pipe,
    Or,
    Amp,
    And,
    Newline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirKind {
    In,
    Out,
    Append,
    HereDoc,
    HereStr,
    ReadWrite,
    DupOut,
    DupIn,
}

#[derive(Debug, Clone)]
pub(crate) struct Word<'a> {
    /// De-quoted, de-escaped, splice-stripped canonical word bytes.
    pub norm: Cow<'a, [u8]>,
    /// True if quote-splitting, backslash-escaping, ANSI-C escapes, or var splicing occurred.
    pub obfuscated: bool,
    /// True if the word contained unquoted shell glob characters (`?`, `*`).
    pub has_glob: bool,
    /// True if the word contained an unclosed quote.
    pub unclosed_quote: bool,
    /// True if this word was preceded by `$IFS`/`${IFS}` word splitting.
    pub after_ifs: bool,
    /// True if the raw word was wrapped in quotes as a whole (`"foo"` or `'foo'`).
    pub whole_quoted: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum TokKind<'a> {
    Word(Word<'a>),
    Sep(SepKind),
    Redir {
        kind: RedirKind,
    },
    LParen,
    RParen,
    LBrace,
    RBrace,
    /// Nested command substitution `$( ... )` or `` ` ... ` `` with its raw inner slice span.
    Subshell {
        inner: Range<usize>,
        backtick: bool,
    },
    /// Brace expansion candidate `{a,b,c}` (unquoted comma-separated items, no whitespace).
    BraceList(Vec<Word<'a>>),
}

#[derive(Debug, Clone)]
pub(crate) struct Token<'a> {
    pub kind: TokKind<'a>,
    pub span: Range<usize>,
}

#[derive(Debug)]
pub(crate) struct LexResult<'a> {
    pub tokens: Vec<Token<'a>>,
    /// More than [`MAX_TOKENS`] tokens.
    pub over_budget: bool,
    /// A speculative lookahead (`$(`, a backtick, `{a,b}`) ran out of its
    /// byte budget: a size limit, not evidence (#158). High-entropy blobs
    /// full of `$(` and `{` reach it.
    pub scan_cut: bool,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Check if `src[pos..]` starts with `$IFS`, `${IFS}`, `${IFS:...}`, or `$IFS$9`.
/// Returns the byte length consumed by the IFS separator if matched.
pub(crate) fn match_ifs_sep(src: &[u8], pos: usize) -> Option<usize> {
    if pos >= src.len() || src[pos] != b'$' {
        return None;
    }
    let rest = &src[pos + 1..];
    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"ifs") {
        let next = rest.get(3).copied();
        if next.is_none_or(|c| !c.is_ascii_alphanumeric() && c != b'_') {
            let mut len = 4;
            // Handle common `$IFS$9` / `$IFS$@` padding.
            if src.get(pos + len) == Some(&b'$')
                && src
                    .get(pos + len + 1)
                    .is_some_and(|&c| c.is_ascii_digit() || matches!(c, b'@' | b'*'))
            {
                len += 2;
            }
            return Some(len);
        }
    }
    if rest.starts_with(b"{")
        && rest.len() >= 5
        && rest[1..4].eq_ignore_ascii_case(b"ifs")
        && let Some(close) = rest[4..].iter().take(16).position(|&b| b == b'}')
    {
        let inner_tail = &rest[4..4 + close];
        if inner_tail.is_empty()
            || matches!(
                inner_tail[0],
                b':' | b'-' | b'+' | b'=' | b'?' | b'%' | b'#' | b'/'
            )
        {
            return Some(1 + 4 + close + 1);
        }
    }
    None
}

fn is_shell_op_start(b: u8) -> bool {
    matches!(
        b,
        b';' | b'|' | b'&' | b'\n' | b'\r' | b'<' | b'>' | b'(' | b')' | b' ' | b'\t'
    )
}

/// Bytes a word takes as they are: no separator or `}`, quote, escape,
/// splice or glob character.
const PLAIN: [bool; 256] = {
    let mut table = [true; 256];
    let special = *b";|&\n\r<>() \t}'\"\\^`$?*";
    let mut k = 0;
    while k < special.len() {
        table[special[k] as usize] = false;
        k += 1;
    }
    table
};

/// The length of the plain bytes at the start of `rest`.
#[inline]
fn plain_run(rest: &[u8]) -> usize {
    rest.iter()
        .position(|&b| !PLAIN[usize::from(b)])
        .unwrap_or(rest.len())
}

/// Returns `true` only when `$((` at `start` is a genuine arithmetic expansion `$(( ... ))`
/// (its matching inner `)` is immediately followed by `)`), rather than bash command
/// substitution of a subshell like `$((whoami) )`.
pub(super) fn is_arith_expansion(src: &[u8], start: usize) -> bool {
    if src.get(start..start + 3) != Some(b"$((") {
        return false;
    }
    let mut i = start + 3;
    let limit = (start + 128).min(src.len());
    let mut depth = 1usize;
    while i < limit {
        match src[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return src.get(i + 1) == Some(&b')');
                }
            }
            b';' | b'|' | b'`' | b'\n' | b'\r' => return false,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Lex a shell input slice into a bounded stream of normalized [`Token`]s.
pub(crate) fn lex<'a>(src: &'a [u8]) -> LexResult<'a> {
    let src = &src[..src.len().min(MAX_SCAN_BYTES)];
    let mut tokens = Vec::with_capacity(32);
    let mut i = 0usize;
    let mut pending_ifs = false;
    let mut scan_cut = false;
    // Monotonic cache of whether any closing backtick exists past the last unclosed backtick.
    let mut backtick_eof = false;
    // Total byte budget for speculative `$(...)` / `` `...` `` / `{a,b}` lookahead so
    // adversarial unclosed runs stay strictly O(n).
    let mut lookahead_budget = src.len().max(4096) * 2;

    while i < src.len() {
        if tokens.len() >= MAX_TOKENS {
            return LexResult {
                tokens,
                over_budget: true,
                scan_cut,
            };
        }

        let b = src[i];
        // Horizontal whitespace.
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        // Standalone `$IFS` / `${IFS}` separator.
        if let Some(len) = match_ifs_sep(src, i) {
            pending_ifs = true;
            i += len;
            continue;
        }
        // Shell comment `# ...` (only when preceded by start/whitespace/separator; NOT `{` since `{#` is a word).
        if b == b'#'
            && (i == 0
                || matches!(
                    src[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'('
                ))
        {
            i += find_byte2(&src[i..], b'\n', b'\r').unwrap_or(src.len() - i);
            continue;
        }
        // Newline separator.
        if b == b'\n' || b == b'\r' {
            let start = i;
            while i < src.len() && (src[i] == b'\n' || src[i] == b'\r') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokKind::Sep(SepKind::Newline),
                span: start..i,
            });
            pending_ifs = false;
            continue;
        }
        // Command separators `;`, `|`, `||`, `&`, `&&`.
        if b == b';' {
            tokens.push(Token {
                kind: TokKind::Sep(SepKind::Semi),
                span: i..i + 1,
            });
            i += 1;
            pending_ifs = false;
            continue;
        }
        if b == b'|' {
            let start = i;
            if src.get(i + 1) == Some(&b'|') {
                i += 2;
                tokens.push(Token {
                    kind: TokKind::Sep(SepKind::Or),
                    span: start..i,
                });
            } else {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Sep(SepKind::Pipe),
                    span: start..i,
                });
            }
            pending_ifs = false;
            continue;
        }
        if b == b'&' {
            let start = i;
            // `>&` is handled under `>`; `&>` is bash stdout+stderr redirect.
            if src.get(i + 1) == Some(&b'>') {
                i += 2;
                tokens.push(Token {
                    kind: TokKind::Redir {
                        kind: RedirKind::DupOut,
                    },
                    span: start..i,
                });
            } else if src.get(i + 1) == Some(&b'&') {
                i += 2;
                tokens.push(Token {
                    kind: TokKind::Sep(SepKind::And),
                    span: start..i,
                });
            } else {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Sep(SepKind::Amp),
                    span: start..i,
                });
            }
            pending_ifs = false;
            continue;
        }
        // Subshell parens `(` / `)`.
        if b == b'(' {
            tokens.push(Token {
                kind: TokKind::LParen,
                span: i..i + 1,
            });
            i += 1;
            pending_ifs = false;
            continue;
        }
        if b == b')' {
            tokens.push(Token {
                kind: TokKind::RParen,
                span: i..i + 1,
            });
            i += 1;
            pending_ifs = false;
            continue;
        }
        // Brace expansion `{cmd,arg1,arg2}` vs POSIX compound group `{ ... }`
        if b == b'{' {
            if let Some((brace_words, end_pos)) =
                try_lex_brace_list(src, i, &mut lookahead_budget, &mut scan_cut)
            {
                tokens.push(Token {
                    kind: TokKind::BraceList(brace_words),
                    span: i..end_pos,
                });
                i = end_pos;
                pending_ifs = false;
                continue;
            }
            tokens.push(Token {
                kind: TokKind::LBrace,
                span: i..i + 1,
            });
            i += 1;
            pending_ifs = false;
            continue;
        }
        if b == b'}' {
            tokens.push(Token {
                kind: TokKind::RBrace,
                span: i..i + 1,
            });
            i += 1;
            pending_ifs = false;
            continue;
        }
        // FD-prefixed redirection (`2>&1`, `0<&196`, `5<>/dev/tcp/...`).
        if b.is_ascii_digit()
            && src.get(i + 1).is_some_and(|&c| c == b'<' || c == b'>')
            && (i == 0 || is_shell_op_start(src[i - 1]) || src[i - 1] == b'{')
        {
            let start = i;
            i += 1;
            let kind = lex_redir_op(src, &mut i);
            tokens.push(Token {
                kind: TokKind::Redir { kind },
                span: start..i,
            });
            pending_ifs = false;
            continue;
        }
        // Plain redirection `<`, `<<`, `<<<`, `<>`, `<&`, `>`, `>>`, `>&`.
        if b == b'<' || b == b'>' {
            let start = i;
            let kind = lex_redir_op(src, &mut i);
            tokens.push(Token {
                kind: TokKind::Redir { kind },
                span: start..i,
            });
            pending_ifs = false;
            continue;
        }
        // Standalone command substitution `$(...)` or `` `...` ``
        if b == b'$' && src.get(i + 1) == Some(&b'(') && !is_arith_expansion(src, i) {
            let start = i;
            if let Some((inner, end)) =
                scan_dollar_subshell(src, i, &mut lookahead_budget, &mut scan_cut)
            {
                tokens.push(Token {
                    kind: TokKind::Subshell {
                        inner,
                        backtick: false,
                    },
                    span: start..end,
                });
                i = end;
                pending_ifs = false;
                continue;
            }
        }
        if b == b'`' && !backtick_eof {
            let start = i;
            if let Some((inner, end)) = scan_backtick_subshell(
                src,
                i,
                &mut lookahead_budget,
                &mut scan_cut,
                &mut backtick_eof,
            ) {
                tokens.push(Token {
                    kind: TokKind::Subshell {
                        inner,
                        backtick: true,
                    },
                    span: start..end,
                });
                i = end;
                pending_ifs = false;
                continue;
            }
        }

        // Otherwise lex a shell Word (which may also emit embedded `$(...)`/`` `...` `` subshells).
        let wstart = i;
        let (word, embedded_subs) = lex_word(
            src,
            &mut i,
            pending_ifs,
            &mut lookahead_budget,
            &mut scan_cut,
            &mut backtick_eof,
        );
        pending_ifs = false;
        if !word.norm.is_empty() || word.unclosed_quote {
            tokens.push(Token {
                kind: TokKind::Word(word),
                span: wstart..i,
            });
        }
        for (inner, backtick, span) in embedded_subs {
            if tokens.len() >= MAX_TOKENS {
                return LexResult {
                    tokens,
                    over_budget: true,
                    scan_cut,
                };
            }
            tokens.push(Token {
                kind: TokKind::Subshell { inner, backtick },
                span,
            });
        }
        if i == wstart {
            i += 1;
        }
    }

    LexResult {
        tokens,
        over_budget: false,
        scan_cut,
    }
}

fn lex_redir_op(src: &[u8], i: &mut usize) -> RedirKind {
    let b = src[*i];
    if b == b'<' {
        if src[*i..].starts_with(b"<<<") {
            *i += 3;
            RedirKind::HereStr
        } else if src[*i..].starts_with(b"<<") {
            *i += 2;
            RedirKind::HereDoc
        } else if src[*i..].starts_with(b"<>") {
            *i += 2;
            RedirKind::ReadWrite
        } else if src[*i..].starts_with(b"<&") {
            *i += 2;
            RedirKind::DupIn
        } else {
            *i += 1;
            RedirKind::In
        }
    } else if src[*i..].starts_with(b">>") {
        *i += 2;
        RedirKind::Append
    } else if src[*i..].starts_with(b">&") {
        *i += 2;
        RedirKind::DupOut
    } else {
        *i += 1;
        RedirKind::Out
    }
}

/// Scan `$( ... )` respecting nested parens, quotes, `#...\n` comments, and
/// `case ... in pat) ... ;; esac` pattern parens; returns `(inner_span, end_pos)`.
pub(super) fn scan_dollar_subshell(
    src: &[u8],
    start: usize,
    budget: &mut usize,
    over_budget: &mut bool,
) -> Option<(Range<usize>, usize)> {
    let mut i = start + 2;
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut case_depth = 0usize;
    let mut expecting_case_pat = false;
    while i < src.len() && i - start < 4096 && *budget > 0 {
        *budget -= 1;
        let b = src[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < src.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        // Shell comments inside `$(...)`: `# ... \n` hides `)` inside the comment.
        if b == b'#'
            && (i == start + 2
                || matches!(
                    src[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'('
                ))
        {
            while i < src.len()
                && i - start < 4096
                && *budget > 0
                && src[i] != b'\n'
                && src[i] != b'\r'
            {
                *budget -= 1;
                i += 1;
            }
            continue;
        }
        // Track POSIX `case <word> in pat) ... ;; esac` so unmatched `)` in case patterns
        // does not prematurely close `$(...)`.
        if b.is_ascii_alphabetic()
            && (i == start + 2
                || matches!(
                    src[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'('
                ))
        {
            let kw_start = i;
            let mut kw_end = i + 1;
            while kw_end < src.len()
                && kw_end - kw_start <= 8
                && (src[kw_end].is_ascii_alphanumeric() || src[kw_end] == b'_')
            {
                kw_end += 1;
            }
            let kw = &src[kw_start..kw_end];
            if kw == b"case" {
                case_depth += 1;
                i = kw_end;
                continue;
            } else if kw == b"in" && case_depth > 0 {
                expecting_case_pat = true;
                i = kw_end;
                continue;
            } else if kw == b"esac" && case_depth > 0 {
                case_depth -= 1;
                expecting_case_pat = false;
                i = kw_end;
                continue;
            }
        }
        match b {
            b'\\' if i + 1 < src.len() => i += 2,
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b';' if case_depth > 0 && src.get(i + 1) == Some(&b';') => {
                expecting_case_pat = true;
                i += 2;
            }
            b'(' => {
                if expecting_case_pat {
                    // Optional leading `(` in POSIX `case` pattern `(pat)`.
                    i += 1;
                } else {
                    depth += 1;
                    i += 1;
                }
            }
            b')' => {
                if expecting_case_pat && depth == 1 {
                    expecting_case_pat = false;
                    i += 1;
                    continue;
                }
                depth -= 1;
                if depth == 0 {
                    return Some((start + 2..i, i + 1));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if i < src.len() && (i - start >= 4096 || *budget == 0) {
        *over_budget = true;
    }
    None
}

/// Scan `` ` ... ` `` respecting `\` escapes; returns `(inner_span, end_pos)`.
pub(super) fn scan_backtick_subshell(
    src: &[u8],
    start: usize,
    budget: &mut usize,
    over_budget: &mut bool,
    backtick_eof: &mut bool,
) -> Option<(Range<usize>, usize)> {
    if *backtick_eof {
        return None;
    }
    let mut i = start + 1;
    let limit = src.len().min(start + 4096);
    while i < limit && *budget > 0 {
        // Bytes up to the next backslash or backtick, one budget unit each.
        let window = &src[i..limit.min(i + *budget)];
        let run = find_byte2(window, b'`', b'\\').unwrap_or(window.len());
        *budget -= run;
        i += run;
        if i >= limit || *budget == 0 {
            break;
        }
        *budget -= 1;
        if src[i] == b'\\' && i + 1 < src.len() {
            i += 2;
            continue;
        }
        if src[i] == b'`' {
            return Some((start + 1..i, i + 1));
        }
        i += 1;
    }
    if i >= src.len() {
        *backtick_eof = true;
    } else if i - start >= 4096 || *budget == 0 {
        *over_budget = true;
    }
    None
}

/// Try to lex a bash brace expansion `{cmd,arg1,arg2}` (no unquoted whitespace
/// or `;`, at least one unquoted `,`, closed by `}`).
fn try_lex_brace_list<'a>(
    src: &'a [u8],
    start: usize,
    budget: &mut usize,
    over_budget: &mut bool,
) -> Option<(Vec<Word<'a>>, usize)> {
    const MAX_BRACE_BYTES: usize = 1024;
    const MAX_BRACE_ITEMS: usize = 64;

    let mut i = start + 1;
    let mut items = Vec::new();
    let mut saw_comma = false;
    let mut depth = 0usize;

    while i < src.len()
        && i - start < MAX_BRACE_BYTES
        && items.len() < MAX_BRACE_ITEMS
        && *budget > 0
    {
        *budget -= 1;
        if src[i] == b'}' && depth == 0 {
            if saw_comma && !items.is_empty() {
                return Some((items, i + 1));
            }
            return None;
        }
        // Whitespace or command separator inside `{ ... }` means compound group, not brace expansion.
        if matches!(src[i], b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&') {
            return None;
        }
        if src[i] == b',' && depth == 0 {
            saw_comma = true;
            i += 1;
            continue;
        }
        let item_start = i;
        let mut norm = Vec::new();
        let mut obfuscated = false;
        let mut has_glob = false;
        while i < src.len()
            && i - start < MAX_BRACE_BYTES
            && norm.len() < MAX_BRACE_BYTES
            && *budget > 0
        {
            *budget -= 1;
            let c = src[i];
            if c == b'{' {
                depth += 1;
                norm.push(c);
                i += 1;
            } else if c == b'}' {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                norm.push(c);
                i += 1;
            } else if c == b',' && depth == 0 {
                break;
            } else if matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&') {
                return None;
            } else if c == b'\'' {
                obfuscated = true;
                i += 1;
                while i < src.len()
                    && i - start < MAX_BRACE_BYTES
                    && norm.len() < MAX_BRACE_BYTES
                    && *budget > 0
                    && src[i] != b'\''
                {
                    *budget -= 1;
                    norm.push(src[i]);
                    i += 1;
                }
                if i < src.len() && src[i] == b'\'' {
                    i += 1;
                } else {
                    return None;
                }
            } else if c == b'"' {
                obfuscated = true;
                i += 1;
                while i < src.len()
                    && i - start < MAX_BRACE_BYTES
                    && norm.len() < MAX_BRACE_BYTES
                    && *budget > 0
                    && src[i] != b'"'
                {
                    *budget -= 1;
                    if src[i] == b'\\' && i + 1 < src.len() {
                        norm.push(src[i + 1]);
                        i += 2;
                    } else {
                        norm.push(src[i]);
                        i += 1;
                    }
                }
                if i < src.len() && src[i] == b'"' {
                    i += 1;
                } else {
                    return None;
                }
            } else if c == b'$' && src.get(i + 1).is_some_and(|&n| matches!(n, b'@' | b'*')) {
                obfuscated = true;
                i += 2;
            } else if c == b'\\' && i + 1 < src.len() {
                obfuscated = true;
                norm.push(src[i + 1]);
                i += 2;
            } else {
                if matches!(c, b'?' | b'*') {
                    has_glob = true;
                }
                norm.push(c);
                i += 1;
            }
        }
        if i == item_start {
            return None;
        }
        items.push(Word {
            norm: Cow::Owned(norm),
            obfuscated,
            has_glob,
            unclosed_quote: false,
            after_ifs: false,
            whole_quoted: false,
        });
    }
    // If a genuine brace-expansion list hit the item or byte cap, still emit the
    // parsed prefix items (and mark over_budget) when a valid closing `}` exists
    // without intervening whitespace/separators, so padding after the first items
    // cannot hide `{bash,-c,whoami,...}` or `{curl,-s,http://evil.com/<long>}`.
    if saw_comma && !items.is_empty() && i < src.len() && *budget > 0 {
        let mut scan = i;
        while scan < src.len() && *budget > 0 {
            *budget -= 1;
            let c = src[scan];
            if c == b'{' {
                depth += 1;
            } else if c == b'}' {
                if depth == 0 {
                    *over_budget = true;
                    return Some((items, scan + 1));
                }
                depth -= 1;
            } else if matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&') {
                return None;
            }
            scan += 1;
        }
        if *budget == 0 {
            *over_budget = true;
        }
    }
    None
}

type EmbeddedSubshell = (Range<usize>, bool, Range<usize>);

/// Lex a single shell word, normalizing quotes, ANSI-C escapes, backslashes,
/// Windows carets, and empty-variable splices, while extracting any embedded
/// `$(...)` or `` `...` `` command substitutions.
fn lex_word<'a>(
    src: &'a [u8],
    i: &mut usize,
    after_ifs: bool,
    budget: &mut usize,
    over_budget: &mut bool,
    backtick_eof: &mut bool,
) -> (Word<'a>, Vec<EmbeddedSubshell>) {
    // Zero-allocation fast path: scan plain unquoted/unescaped words directly as a
    // borrowed slice (covers ~98% of words in HTTP headers, cookies, and URLs).
    let word_start = *i;
    let mut has_glob = false;
    while *i < src.len() {
        *i += plain_run(&src[*i..]);
        let Some(&b) = src.get(*i) else {
            break;
        };
        if is_shell_op_start(b) || b == b'}' {
            return (
                Word {
                    norm: Cow::Borrowed(&src[word_start..*i]),
                    obfuscated: false,
                    has_glob,
                    unclosed_quote: false,
                    after_ifs,
                    whole_quoted: false,
                },
                Vec::new(),
            );
        }
        if matches!(b, b'\'' | b'"' | b'\\' | b'^' | b'`' | b'$') {
            break;
        }
        if matches!(b, b'?' | b'*') {
            has_glob = true;
        }
        *i += 1;
    }
    if *i == src.len() {
        return (
            Word {
                norm: Cow::Borrowed(&src[word_start..*i]),
                obfuscated: false,
                has_glob,
                unclosed_quote: false,
                after_ifs,
                whole_quoted: false,
            },
            Vec::new(),
        );
    }

    let mut norm = Vec::with_capacity((*i - word_start + 16).max(24));
    norm.extend_from_slice(&src[word_start..*i]);
    let mut embedded_subs = Vec::new();
    let mut obfuscated = false;
    let mut unclosed_quote = false;
    let mut quote_segments = 0usize;
    let mut had_unquoted_bytes = *i > word_start;

    while *i < src.len() {
        let run = plain_run(&src[*i..]);
        if run > 0 {
            norm.extend_from_slice(&src[*i..*i + run]);
            had_unquoted_bytes = true;
            *i += run;
            continue;
        }
        let b = src[*i];
        if is_shell_op_start(b) || b == b'}' {
            break;
        }
        // `$IFS` / `${IFS}` inside a word terminates this word immediately!
        if match_ifs_sep(src, *i).is_some() {
            break;
        }
        // ANSI-C quote `$'...'`
        if b == b'$' && src.get(*i + 1) == Some(&b'\'') {
            *i += 2;
            obfuscated = true;
            quote_segments += 1;
            let mut closed = false;
            while *i < src.len() {
                let c = src[*i];
                if c == b'\'' {
                    *i += 1;
                    closed = true;
                    break;
                }
                if c == b'\\' && *i + 1 < src.len() {
                    *i += 1;
                    match src[*i] {
                        b'x' if *i + 2 < src.len() => {
                            if let (Some(hi), Some(lo)) =
                                (hex_val(src[*i + 1]), hex_val(src[*i + 2]))
                            {
                                norm.push((hi << 4) | lo);
                                *i += 3;
                                continue;
                            }
                            norm.push(b'x');
                            *i += 1;
                        }
                        b'0'..=b'7' => {
                            let mut val = (src[*i] - b'0') as u16;
                            *i += 1;
                            for _ in 0..2 {
                                if *i < src.len() && matches!(src[*i], b'0'..=b'7') {
                                    val = (val << 3) | (src[*i] - b'0') as u16;
                                    *i += 1;
                                } else {
                                    break;
                                }
                            }
                            if val <= 0xff {
                                norm.push(val as u8);
                            }
                        }
                        b'n' => {
                            norm.push(b'\n');
                            *i += 1;
                        }
                        b'r' => {
                            norm.push(b'\r');
                            *i += 1;
                        }
                        b't' => {
                            norm.push(b'\t');
                            *i += 1;
                        }
                        other => {
                            norm.push(other);
                            *i += 1;
                        }
                    }
                    continue;
                }
                norm.push(c);
                *i += 1;
            }
            if !closed {
                unclosed_quote = true;
            }
            continue;
        }
        // Single-quoted segment `'...'`
        if b == b'\'' {
            *i += 1;
            quote_segments += 1;
            let seg_start = *i;
            let close = find_byte(&src[*i..], b'\'');
            let body = close.unwrap_or(src.len() - *i);
            norm.extend_from_slice(&src[*i..*i + body]);
            *i += body + usize::from(close.is_some());
            let closed = close.is_some();
            if !closed {
                unclosed_quote = true;
            } else if had_unquoted_bytes || (*i < src.len() && !is_shell_op_start(src[*i])) {
                // Quote-splitting inside a word (`c'a't`, `''cat`, `cat''`).
                if *i - 1 - seg_start <= 8 {
                    obfuscated = true;
                }
            }
            continue;
        }
        // Bash locale-quoted string `$"..."` (equivalent to double-quoted string).
        if b == b'$' && src.get(*i + 1) == Some(&b'"') {
            *i += 1;
            obfuscated = true;
            continue;
        }
        // Double-quoted segment `"..."`
        if b == b'"' {
            *i += 1;
            quote_segments += 1;
            let seg_start = *i;
            let mut closed = false;
            while *i < src.len() {
                let run = find_any(&src[*i..], *b"\"\\$`").unwrap_or(src.len() - *i);
                norm.extend_from_slice(&src[*i..*i + run]);
                *i += run;
                let Some(&c) = src.get(*i) else {
                    break;
                };
                if c == b'"' {
                    *i += 1;
                    closed = true;
                    break;
                }
                if c == b'\\'
                    && *i + 1 < src.len()
                    && matches!(src[*i + 1], b'"' | b'\\' | b'$' | b'`')
                {
                    norm.push(src[*i + 1]);
                    *i += 2;
                    continue;
                }
                // Embedded command substitution inside double quotes (`"$(id)"` or `` "`id`" ``).
                if c == b'$'
                    && src.get(*i + 1) == Some(&b'(')
                    && !is_arith_expansion(src, *i)
                    && let Some((inner, end)) = scan_dollar_subshell(src, *i, budget, over_budget)
                {
                    embedded_subs.push((inner, false, *i..end));
                    *i = end;
                    continue;
                }
                if c == b'`'
                    && let Some((inner, end)) =
                        scan_backtick_subshell(src, *i, budget, over_budget, backtick_eof)
                {
                    embedded_subs.push((inner, true, *i..end));
                    *i = end;
                    continue;
                }
                // Empty variable splice inside double quotes (`"c$@at"`).
                if c == b'$' && src.get(*i + 1).is_some_and(|&n| matches!(n, b'@' | b'*')) {
                    obfuscated = true;
                    *i += 2;
                    continue;
                }
                norm.push(c);
                *i += 1;
            }
            if !closed {
                unclosed_quote = true;
            } else if (had_unquoted_bytes || (*i < src.len() && !is_shell_op_start(src[*i])))
                && *i - 1 - seg_start <= 8
            {
                obfuscated = true;
            }
            continue;
        }
        // Embedded command substitution inside an unquoted word (`foo=$(id)`, `a$(whoami)b`).
        if b == b'$'
            && src.get(*i + 1) == Some(&b'(')
            && !is_arith_expansion(src, *i)
            && let Some((inner, end)) = scan_dollar_subshell(src, *i, budget, over_budget)
        {
            if inner.is_empty() {
                // Empty `$()` splice obfuscation (`c$()at`).
                obfuscated = true;
            } else {
                embedded_subs.push((inner, false, *i..end));
            }
            *i = end;
            continue;
        }
        if b == b'`' {
            if let Some((inner, end)) =
                scan_backtick_subshell(src, *i, budget, over_budget, backtick_eof)
            {
                if inner.is_empty() {
                    obfuscated = true;
                } else {
                    embedded_subs.push((inner, true, *i..end));
                }
                *i = end;
                continue;
            }
            // PowerShell backtick escape inside word (when no closing backtick follows, or single char).
            if *i + 1 < src.len() && src[*i + 1].is_ascii_alphabetic() {
                obfuscated = true;
                norm.push(src[*i + 1]);
                *i += 2;
                continue;
            }
        }
        // Empty/unset variable splicing inside a word (`c$@at`, `c$*at`, `c${x}at`, `c$9at`).
        if b == b'$' {
            if src
                .get(*i + 1)
                .is_some_and(|&n| matches!(n, b'@' | b'*' | b'0'..=b'9'))
                && (had_unquoted_bytes || src.get(*i + 2).is_some_and(u8::is_ascii_alphabetic))
            {
                obfuscated = true;
                *i += 2;
                continue;
            }
            if src.get(*i + 1) == Some(&b'{')
                && let Some(close) = src[*i + 2..].iter().take(40).position(|&c| c == b'}')
            {
                let var_spec = &src[*i + 2..*i + 2 + close];
                if (had_unquoted_bytes || norm.iter().any(u8::is_ascii_alphabetic))
                    && !var_spec.is_empty()
                    && var_spec
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
                    && src
                        .get(*i + 2 + close + 1)
                        .is_some_and(u8::is_ascii_alphabetic)
                {
                    obfuscated = true;
                    *i += 2 + close + 1;
                    continue;
                }
                // Preserve `${var}` and `${var:start:len}` intact (including closing `}`)
                // for forward variable-assignment folding in `parser.rs`.
                norm.extend_from_slice(&src[*i..*i + 2 + close + 1]);
                *i += 2 + close + 1;
                had_unquoted_bytes = true;
                continue;
            }
        }
        // POSIX backslash line continuation (`\<LF>` / `\<CR><LF>`) and unquoted
        // backslash escapes (`w\hoami`, `python\3`, `\'`, `\"`, `` \` ``). Keep
        // Windows path separators `C:\Windows\...` intact!
        if b == b'\\' && *i + 1 < src.len() {
            let looks_win_path = norm.len() >= 2 && norm[1] == b':';
            let next = src[*i + 1];
            if !looks_win_path {
                if next == b'\n' {
                    obfuscated = true;
                    *i += 2;
                    continue;
                }
                if next == b'\r' && src.get(*i + 2) == Some(&b'\n') {
                    obfuscated = true;
                    *i += 3;
                    continue;
                }
                if next.is_ascii_alphanumeric()
                    || matches!(
                        next,
                        b'/' | b'.' | b'\'' | b'"' | b'`' | b'-' | b'_' | b' ' | b';' | b'|' | b'&'
                    )
                {
                    if next.is_ascii_alphanumeric() || matches!(next, b'/' | b'.' | b'-') {
                        obfuscated = true;
                    }
                    norm.push(next);
                    *i += 2;
                    had_unquoted_bytes = true;
                    continue;
                }
            }
        }
        // Windows cmd.exe caret escape (`w^h^o^a^m^i`, `p^o^w^e^r^s^h^e^l^l`).
        if b == b'^'
            && *i + 1 < src.len()
            && src[*i + 1].is_ascii_alphabetic()
            && (had_unquoted_bytes || src.get(*i + 2).is_some_and(u8::is_ascii_alphabetic))
        {
            obfuscated = true;
            norm.push(src[*i + 1]);
            *i += 2;
            had_unquoted_bytes = true;
            continue;
        }

        if matches!(b, b'?' | b'*') {
            has_glob = true;
        }
        had_unquoted_bytes = true;
        norm.push(b);
        *i += 1;
    }

    let whole_quoted = quote_segments == 1 && !had_unquoted_bytes && !obfuscated;
    (
        Word {
            norm: Cow::Owned(norm),
            obfuscated,
            has_glob,
            unclosed_quote,
            after_ifs,
            whole_quoted,
        },
        embedded_subs,
    )
}
