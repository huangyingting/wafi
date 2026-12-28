//! Lexer for ModSecurity configuration syntax.

use std::iter::Peekable;
use std::str::Chars;

/// Token produced by the lexer.
#[derive(Debug, Clone)]
pub struct Token {
    /// The type of token.
    pub kind: TokenKind,
    /// Line number (1-indexed).
    pub line: usize,
    /// Column number (1-indexed).
    pub column: usize,
}

/// Types of tokens.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    /// A directive name (e.g., SecRule, SecAction).
    Directive(String),
    /// An unquoted word.
    Word(String),
    /// A quoted string (single or double quotes).
    QuotedString(String),
    /// An unterminated quoted string (reached EOF before matching quote).
    UnterminatedString(char),
    /// A comment (starting with #).
    Comment,
    /// A newline.
    Newline,
    /// End of input.
    Eof,
}

/// Whether `c` ends a line. Besides `\n` these are the Unicode line
/// terminators, which a text editor shows as a line break.
pub(super) fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Grammar position controlling whether a mid-word `'` opens an attached
/// ModSecurity single-quoted span inside an unquoted word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WordQuoteMode {
    /// Ordinary words (directive names, operators, URLs, paths, IDs): a
    /// mid-word `'` is always a literal character, never an attached span.
    None,
    /// `SecRule` / `SecRuleUpdateTarget*` variable lists: `'` opens a quoted
    /// span only immediately after `:` for collection keys (`ARGS:'/a b/'`)
    /// or inside an `XML:` XPath predicate (`XML:/r/a[@b='c']`).
    Variable,
    /// Unquoted action lists (`SecRuleUpdateActionById` / failed-rule chain
    /// recovery): `'` opens a quoted span only when it directly begins an
    /// action's value after `:` (matching `action::parse_actions`'s
    /// `starts_quoted_value` predicate).
    ActionList,
}

/// Whether a variable item (with optional leading whitespace and `!` / `&`
/// prefixes) targets an XML XPath expression (`XML:`, `REQUEST_XML:`,
/// `RESPONSE_XML:`).
/// Incremental O(1) tracker for the active variable/action item inside an
/// unquoted word so `'`, `/`, `,`, and `|` checks never rescan the accumulated
/// item buffer.
#[derive(Clone, Copy, Default)]
pub(super) struct WordItemTracker {
    pub(super) item_start: usize,
    trimmed_start: Option<usize>,
    first_colon: Option<usize>,
    non_ws_after_colon: bool,
    is_xml: bool,
    last_non_ws: Option<(usize, u8)>,
}

impl WordItemTracker {
    pub(super) fn reset_at(&mut self, pos: usize) {
        self.item_start = pos;
        self.trimmed_start = None;
        self.first_colon = None;
        self.non_ws_after_colon = false;
        self.is_xml = false;
        self.last_non_ws = None;
    }

    pub(super) fn observe_char(&mut self, word: &str, byte_idx: usize, c: char) {
        let is_ws = c.is_whitespace();
        if self.trimmed_start.is_none() && !is_ws && !matches!(c, '!' | '&') {
            self.trimmed_start = Some(byte_idx);
        }
        if let Some(fc) = self.first_colon {
            if byte_idx > fc && !is_ws {
                self.non_ws_after_colon = true;
            }
        } else if c == ':' {
            if let Some(ts) = self.trimmed_start {
                self.first_colon = Some(byte_idx);
                let prefix = &word.as_bytes()[ts..=byte_idx];
                self.is_xml = prefix.eq_ignore_ascii_case(b"xml:")
                    || prefix.eq_ignore_ascii_case(b"request_xml:")
                    || prefix.eq_ignore_ascii_case(b"response_xml:");
            }
        }
        if !is_ws {
            let last_byte = if c.is_ascii() { c as u8 } else { 0x80 };
            self.last_non_ws = Some((byte_idx + c.len_utf8(), last_byte));
        }
    }

    pub(super) fn is_xml_xpath(&self) -> bool {
        self.is_xml
    }

    pub(super) fn is_collection_colon_at_end(&self, end_len: usize) -> bool {
        matches!(
            (self.trimmed_start, self.first_colon),
            (Some(ts), Some(fc)) if fc > ts && fc + 1 == end_len
        )
    }

    pub(super) fn starts_single_quoted_span(&self, word: &str, mode: WordQuoteMode) -> bool {
        match mode {
            WordQuoteMode::None => false,
            WordQuoteMode::Variable => {
                if self.is_xml {
                    let Some((last_end, last_byte)) = self.last_non_ws else {
                        return false;
                    };
                    let ends_delim = matches!(
                        last_byte,
                        b':' | b'=' | b'(' | b',' | b'[' | b'<' | b'>' | b'+' | b'-'
                    );
                    if ends_delim {
                        return true;
                    }
                    if last_end >= word.len() {
                        return false;
                    }
                    let ts = self.trimmed_start.unwrap_or(self.item_start);
                    let rtrimmed = &word[ts..last_end];
                    ["or", "and", "div", "mod"].iter().any(|kw| {
                        rtrimmed.strip_suffix(kw).is_some_and(|prefix| {
                            prefix
                                .chars()
                                .next_back()
                                .is_some_and(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                        })
                    })
                } else {
                    self.is_collection_colon_at_end(word.len())
                }
            }
            WordQuoteMode::ActionList => self.first_colon.is_some_and(|fc| {
                !self.non_ws_after_colon
                    && fc >= self.item_start
                    && fc - self.item_start <= 64
                    && super::action::is_known_action_name(word[self.item_start..fc].trim())
            }),
        }
    }
}

pub(super) fn push_tracked_char(word: &mut String, tracker: &mut WordItemTracker, c: char) {
    let idx = word.len();
    word.push(c);
    tracker.observe_char(word, idx, c);
}

/// Skip horizontal/non-line-terminator whitespace and `\`+LF / `\`+CRLF line
/// continuations at the start of `s`.
fn skip_ws_and_line_continuations(mut s: &str) -> &str {
    loop {
        let Some(ch) = s.chars().next() else {
            return s;
        };
        if ch.is_whitespace() && !is_line_terminator(ch) {
            s = &s[ch.len_utf8()..];
        } else if ch == '\\' {
            if let Some(rest) = s.strip_prefix("\\\n") {
                s = rest;
            } else if let Some(rest) = s.strip_prefix("\\\r\n") {
                s = rest;
            } else {
                return s;
            }
        } else {
            return s;
        }
    }
}

/// Strip leading `\`+LF / `\`+CRLF line continuations without consuming spaces.
pub(super) fn skip_line_continuations(mut s: &str) -> &str {
    loop {
        if let Some(rest) = s.strip_prefix("\\\n") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("\\\r\n") {
            s = rest;
        } else {
            return s;
        }
    }
}

/// Whether `word` (lowercased) is a recognized ModSecurity directive keyword.
fn is_known_directive_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "include"
            | "secaction"
            | "secargumentseparator"
            | "secargumentslimit"
            | "secauditengine"
            | "secauditlog"
            | "secauditlog2"
            | "secauditlogdirmode"
            | "secauditlogfilemode"
            | "secauditlogformat"
            | "secauditlogparts"
            | "secauditlogprefix"
            | "secauditlogrelevantstatus"
            | "secauditlogstoragedir"
            | "secauditlogtype"
            | "seccollectiontimeout"
            | "seccomponentsignature"
            | "secdatadir"
            | "secdataset"
            | "secdebuglog"
            | "secdebugloglevel"
            | "secdefaultaction"
            | "secgeolookupdb"
            | "sechttpblkey"
            | "secignorerulecompilationerrors"
            | "secjsonargnames"
            | "secmarker"
            | "secparsexmlintoargs"
            | "secpcrematchlimit"
            | "secpcrematchlimitrecursion"
            | "secrequestbodyaccess"
            | "secrequestbodyinmemorylimit"
            | "secrequestbodyjsondepthlimit"
            | "secrequestbodylimit"
            | "secrequestbodylimitaction"
            | "secrequestbodynofileslimit"
            | "secrequestbodyunknownargs"
            | "secrequestbodyvariable"
            | "secresponsebodyaccess"
            | "secresponsebodyjsondepthlimit"
            | "secresponsebodylimit"
            | "secresponsebodylimitaction"
            | "secresponsebodymimetype"
            | "secresponsebodymimetypesclear"
            | "secrule"
            | "secruleengine"
            | "secruleremovebyid"
            | "secruleremovebymsg"
            | "secruleremovebytag"
            | "secrulescript"
            | "secruleupdateactionbyid"
            | "secruleupdatetargetbyid"
            | "secruleupdatetargetbymsg"
            | "secruleupdatetargetbytag"
            | "secserversignature"
            | "secstatusengine"
            | "sectmpdir"
            | "sectmpsaveuploadedfiles"
            | "secunicodemapfile"
            | "secuploaddir"
            | "secuploadfilelimit"
            | "secuploadfilemode"
            | "secuploadkeepfiles"
            | "secwebappid"
    )
}

/// Whether `rest` (immediately following a `\`+newline) begins with a
/// recognized ModSecurity directive keyword (skipping any horizontal
/// whitespace such as space, tab, form-feed, or NBSP, but never crossing `\r`
/// so repeated bare `\r` bytes stay strictly `O(N)`).
pub(super) fn line_starts_with_directive(rest: &str) -> bool {
    let trimmed =
        rest.trim_start_matches(|c: char| c.is_whitespace() && !is_line_terminator(c) && c != '\r');
    let end = trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '#'))
        .unwrap_or(trimmed.len());
    let word = &trimmed[..end];
    if word.is_empty() || !word.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    is_known_directive_keyword(&word.to_ascii_lowercase())
}

/// Whether a `#` comment should continue across trailing `\`+newline lines
/// (matching libmodsecurity v3's commented-out directive syntax such as
/// `#SecAction \`, `# SecRule ARGS \`, and `#SecActionX \`, while never
/// swallowing rules after mid-line `#` comments or ordinary prose comments like
/// `# Security note: ... \`, `# Section 1 \`, `# Secret \`).
fn is_continued_sec_comment(at_line_start: bool, after_hash: &str) -> bool {
    if !at_line_start {
        return false;
    }
    let bytes = after_hash.trim_start_matches([' ', '\t']).as_bytes();
    bytes.len() >= 4 && &bytes[..3] == b"Sec" && bytes[3].is_ascii_uppercase()
}

/// Whether `seg` (up to line terminator or an unquoted `#` comment) ends with
/// an unmatched `open_quote`, indicating `open_quote` before `seg` opened a
/// benign paired prose token (e.g. `# note "pass"`, `# note "pass the test"`,
/// `# note "@streq 1"`) rather than closing an outer wrapped directive string.
///
/// For `open_quote == '\''`, a single quote inside an unquoted
/// `<known_action>:<non-empty-val>` value (e.g. `tag:a_'`, `tag:a',pass`) is a
/// literal character in both `Lexer::read_word_with_mode` and `action::parse_actions`
/// rather than a quote delimiter, so it is ignored here.
fn has_unclosed_open_quote_on_line(seg: &str, open_quote: char) -> bool {
    let mut in_q: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    let mut item_start = 0usize;
    let mut seen_comma_in_word = false;
    let mut just_saw_action_colon = false;
    let mut in_known_action_val = false;
    let mut chars = seg.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if escaped {
            escaped = false;
            if is_line_terminator(c) || c == '\r' {
                break;
            }
            if just_saw_action_colon {
                just_saw_action_colon = false;
                in_known_action_val = true;
            }
            prev = Some(c);
            continue;
        }
        if is_line_terminator(c)
            || (c == '\r'
                && (seg.as_bytes().get(idx + 1) == Some(&b'\n')
                    || line_starts_with_directive(&seg[idx + 1..])))
        {
            break;
        }
        if c == '\\' {
            escaped = true;
            prev = Some(c);
            continue;
        }
        if let Some(q) = in_q {
            if c == q {
                in_q = None;
            }
        } else {
            if c == '#' {
                break;
            }
            if c.is_whitespace() || c == ',' {
                item_start = idx + c.len_utf8();
                seen_comma_in_word = c == ',';
                just_saw_action_colon = false;
                in_known_action_val = false;
                prev = Some(c);
                continue;
            }
            if c == ':' && !in_known_action_val && !just_saw_action_colon {
                let prefix = seg[item_start..idx].trim();
                let is_action_ident = !prefix.is_empty()
                    && (super::action::is_known_action_name(prefix)
                        || (seen_comma_in_word
                            && prefix
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_')));
                if is_action_ident {
                    just_saw_action_colon = true;
                }
                prev = Some(c);
                continue;
            }
            if matches!(c, '"' | '\'') {
                let next = chars.peek().map(|&(_, n)| n);
                let mid_word = c == '\''
                    && prev.is_some_and(|p| p.is_ascii_alphanumeric())
                    && next.is_some_and(|n| n.is_ascii_alphanumeric());
                if c == '\'' && open_quote == '\'' {
                    if just_saw_action_colon {
                        just_saw_action_colon = false;
                        in_known_action_val = true;
                        in_q = Some('\'');
                    } else if in_known_action_val || mid_word {
                        // Literal apostrophe inside unquoted `<known_action>:<val>`.
                    } else {
                        in_q = Some('\'');
                    }
                } else {
                    just_saw_action_colon = false;
                    if !mid_word {
                        in_q = Some(c);
                    }
                }
            } else if just_saw_action_colon {
                just_saw_action_colon = false;
                in_known_action_val = true;
            }
        }
        prev = Some(c);
    }
    in_q == Some(open_quote)
}

/// Skip horizontal whitespace, stray `\` runs, and up to 8 `\`+LF / `\`+CRLF
/// line continuations (stopping before any standalone directive line). Returns
/// `(remaining, skipped_any)`.
/// Trims horizontal whitespace, including bare `\r` when it is not part of
/// `\r\n` and does not precede a standalone directive (matching
/// `Lexer::skip_whitespace`).
fn trim_horizontal_ws(mut s: &str) -> &str {
    loop {
        s = s
            .trim_start_matches(|c: char| c.is_whitespace() && !is_line_terminator(c) && c != '\r');
        if s.starts_with('\r')
            && !s.starts_with("\r\n")
            && !(line_starts_with_directive(&s[1..]) && logical_directive_is_recoverable(&s[1..]))
        {
            s = &s[1..];
            continue;
        }
        return s;
    }
}

fn trim_horizontal_ws_and_commas(mut s: &str) -> &str {
    loop {
        let next = trim_horizontal_ws(s).trim_start_matches(',');
        if next.len() == s.len() {
            return next;
        }
        s = next;
    }
}

fn skip_ws_stray_bs_and_conts(mut s: &str) -> (&str, bool) {
    let mut skipped = false;
    let mut conts = 0usize;
    loop {
        let t = trim_horizontal_ws(s);
        if t.len() < s.len() {
            skipped = true;
            s = t;
        }
        if !s.starts_with('\\') {
            break;
        }
        if conts < 8 {
            if let Some(after) = s.strip_prefix("\\\n") {
                if !line_starts_with_directive(after) {
                    conts += 1;
                    skipped = true;
                    s = after;
                    continue;
                }
                break;
            }
            if let Some(after) = s.strip_prefix("\\\r\n") {
                if !line_starts_with_directive(after) {
                    conts += 1;
                    skipped = true;
                    s = after;
                    continue;
                }
                break;
            }
        }
        let ab = s.trim_start_matches('\\');
        if ab.chars().next().is_none_or(|c| {
            c.is_whitespace() || is_line_terminator(c) || c == '\r' || matches!(c, '"' | '\'' | '#')
        }) {
            skipped = true;
            s = ab;
            continue;
        }
        break;
    }
    (s, skipped)
}

/// Whether `s` consists solely of optional horizontal whitespace and stray `\`
/// runs followed by EOF, line terminator, `\r\n`, bare `\r` before a directive,
/// `\`+newline continuation, or `#` comment.
fn is_clean_tail_end(s: &str) -> bool {
    let mut rem = s;
    loop {
        rem = trim_horizontal_ws(rem);
        if rem.starts_with("\\\n") || rem.starts_with("\\\r\n") {
            return true;
        }
        if rem.starts_with('\\') {
            let ab = rem.trim_start_matches('\\');
            if ab.chars().next().is_none_or(|c| {
                c.is_whitespace()
                    || is_line_terminator(c)
                    || c == '\r'
                    || matches!(c, '"' | '\'' | '#')
            }) {
                rem = ab;
                continue;
            }
            return false;
        }
        break;
    }
    rem.is_empty()
        || rem.starts_with('#')
        || rem.chars().next().is_some_and(|c| {
            is_line_terminator(c)
                || (c == '\r'
                    && (rem.as_bytes().get(1) == Some(&b'\n')
                        || line_starts_with_directive(&rem[1..])))
        })
}

/// Whether the text immediately after a closing `open_quote` on a continued
/// line (`tail`) matches what can validly follow the end of a wrapped quoted
/// ModSecurity argument:
/// - end of line / `\r\n` / bare `\r` before a directive / `\`+newline
///   continuation / stray `\` runs / trailing `#` comment;
/// - one or more balanced quoted arguments (`"..."` / `'...'`, adjacent or
///   whitespace-separated) followed by EOL, continuation, `#` comment, or a
///   valid remaining tail (e.g. unquoted actions or standalone `!`);
/// - an operator (`@op`, `!@op`, or standalone `!` + operator); or
/// - a recognized ModSecurity action name (whitespace-separated or glued
///   without a matching closing `open_quote` on the line).
///
/// Rejects ordinary comments containing quotes (`# enable "WAF`, `# ""`,
/// `# note "foo"`, `# note "pass the test"`).
const MAX_DIRECTIVE_CHAIN_DEPTH: usize = 12;
const MAX_DIRECTIVE_CHAIN_BUDGET: usize = 64;

fn tail_follows_closing_outer_quote(tail: &str, open_quote: char) -> bool {
    let mut budget = MAX_DIRECTIVE_CHAIN_BUDGET;
    tail_follows_closing_outer_quote_depth(tail, open_quote, 0, &mut budget, false, false)
}

fn tail_follows_closing_outer_quote_depth(
    tail: &str,
    open_quote: char,
    depth: usize,
    budget: &mut usize,
    allow_bare_word_op: bool,
    allow_adjacent_bare_op: bool,
) -> bool {
    if depth >= MAX_DIRECTIVE_CHAIN_DEPTH || *budget == 0 {
        return true;
    }
    *budget -= 1;
    // Iteratively skip horizontal whitespace and arbitrary-length stray `\`
    // runs (mirroring `Lexer::next_token_internal` + `backslash_starts_word`,
    // which silently discard any `\` run followed by whitespace, `"`, `'`, `#`,
    // or EOL/EOF, whether or not preceded by whitespace).
    let mut rest = tail;
    let mut has_ws = false;
    loop {
        let trimmed = trim_horizontal_ws(rest);
        if trimmed.len() < rest.len() {
            has_ws = true;
            rest = trimmed;
        }
        if !rest.starts_with('\\') {
            break;
        }
        if rest.starts_with("\\\n") || rest.starts_with("\\\r\n") {
            return true;
        }
        let after_bs = rest.trim_start_matches('\\');
        let is_stray = after_bs.chars().next().is_none_or(|c| {
            c.is_whitespace() || is_line_terminator(c) || c == '\r' || matches!(c, '"' | '\'' | '#')
        });
        if !is_stray {
            break;
        }
        has_ws = true;
        rest = after_bs;
    }
    if rest.is_empty() {
        return true;
    }
    let first = rest.chars().next().unwrap();
    if is_line_terminator(first)
        || (first == '\r'
            && (rest.as_bytes().get(1) == Some(&b'\n') || line_starts_with_directive(&rest[1..])))
    {
        return true;
    }
    if first == '#' {
        // In SecLang, any unescaped `open_quote` immediately followed by `#`
        // closes the outer wrapped string and starts a line comment regardless
        // of whether another `open_quote` appears inside that comment.
        return true;
    }
    if matches!(first, '"' | '\'') {
        // One or more balanced quoted arguments (`"id:1,..."`, `'id:1,...'`,
        // `"@rx a" "id:1,..."`, `'@rx a' id:1,phase:1,pass`) terminated by EOL,
        // continuation, `#` comment, or another valid closing tail.
        const MAX_ARG_SCAN_BYTES: usize = 64 * 1024;
        const MAX_ARG_CONTINUATIONS: usize = 128;
        let mut cur = rest;
        let mut args = 0usize;
        while args < 4 {
            let Some(q @ ('"' | '\'')) = cur.chars().next() else {
                break;
            };
            args += 1;
            let b = cur.as_bytes();
            let limit = b.len().min(MAX_ARG_SCAN_BYTES);
            let mut i = 1usize;
            let mut continuations = 0usize;
            let mut closed = false;
            while i < limit {
                let c = cur[i..].chars().next().unwrap();
                if c == '\\' {
                    if b.get(i + 1) == Some(&b'\n') {
                        continuations += 1;
                        if continuations > MAX_ARG_CONTINUATIONS {
                            return true;
                        }
                        i += 2;
                        continue;
                    }
                    if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') {
                        continuations += 1;
                        if continuations > MAX_ARG_CONTINUATIONS {
                            return true;
                        }
                        i += 3;
                        continue;
                    }
                    if let Some(n) = cur[i + 1..].chars().next() {
                        if is_line_terminator(n)
                            || (n == '\r' && line_starts_with_directive(&cur[i + 2..]))
                        {
                            break;
                        }
                        i += 1 + n.len_utf8();
                        continue;
                    }
                    break;
                }
                if is_line_terminator(c)
                    || (c == '\r'
                        && (b.get(i + 1) == Some(&b'\n')
                            || line_starts_with_directive(&cur[i + 1..])))
                {
                    break;
                }
                i += c.len_utf8();
                if c == q {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return i >= MAX_ARG_SCAN_BYTES;
            }
            let after_arg = &cur[i..];
            let trimmed = trim_horizontal_ws(after_arg);
            if trimmed.is_empty() {
                return true;
            }
            let nf = trimmed.chars().next().unwrap();
            if is_line_terminator(nf)
                || (nf == '\r'
                    && (trimmed.as_bytes().get(1) == Some(&b'\n')
                        || line_starts_with_directive(&trimmed[1..])))
                || (nf == '\\' && (trimmed.starts_with("\\\n") || trimmed.starts_with("\\\r\n")))
                || nf == '#'
            {
                return true;
            }
            if matches!(nf, '"' | '\'') {
                cur = trimmed;
                continue;
            }
            return tail_follows_closing_outer_quote_depth(
                after_arg,
                open_quote,
                depth + 1,
                budget,
                false,
                false,
            );
        }
        return false;
    }
    if first == '!' {
        if rest.starts_with("!@")
            && rest[2..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && (has_ws || !has_unclosed_open_quote_on_line(rest, open_quote))
        {
            return true;
        }
        // Standalone `!` before an operator token (`! '@rx foo' 'id:1,...'`,
        // `! @rx foo 'id:1,...'`, `! \\\n'@rx foo' 'id:1,...'`). Never match
        // bare trailing `!` (`# note "foo"!`).
        let (after_bang, bang_ws) = skip_ws_stray_bs_and_conts(&rest[1..]);
        if let Some(bf) = after_bang.chars().next() {
            if matches!(bf, '"' | '\'')
                || (bang_ws
                    && bf == '@'
                    && after_bang[1..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic()))
            {
                return tail_follows_closing_outer_quote_depth(
                    after_bang,
                    open_quote,
                    depth + 1,
                    budget,
                    false,
                    false,
                );
            }
            // Standalone `!` followed by an unquoted default-`@rx` operator
            // word and a quoted/unquoted action list (`! foo 'id:1,phase:1,pass'`,
            // `! \d+`).
            if bang_ws && !is_line_terminator(bf) && bf != '\r' && bf != '#' {
                let allow_op = allow_bare_word_op && (has_ws || allow_adjacent_bare_op);
                return tail_follows_closing_outer_quote_depth(
                    after_bang,
                    open_quote,
                    depth + 1,
                    budget,
                    allow_op,
                    allow_op,
                );
            }
        }
    }
    if first == '@'
        && rest[1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && (has_ws || !has_unclosed_open_quote_on_line(rest, open_quote))
    {
        return true;
    }
    if first == ',' {
        // One or more leading commas before an action list (`" ,chain # "`,
        // `",id:100,chain"`, `",,id:100,chain"`).
        let after_comma = trim_horizontal_ws_and_commas(rest);
        let name_end = after_comma
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after_comma.len());
        let name = &after_comma[..name_end];
        if !name.is_empty() && super::action::is_known_action_name(name) {
            return true;
        }
    }
    if first.is_ascii_alphabetic() || first == '_' {
        let name_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        if !name.is_empty() && super::action::is_known_action_name(name) {
            let next_b = rest.as_bytes().get(name_end).copied();
            if has_ws {
                if (next_b == Some(b':')
                    && (allow_adjacent_bare_op
                        || !rest
                            .as_bytes()
                            .get(name_end + 1)
                            .is_some_and(u8::is_ascii_whitespace)
                        || skip_ws_stray_bs_and_conts(&rest[name_end + 1..])
                            .0
                            .starts_with(['"', '\'', ','])))
                    || next_b == Some(b',')
                    || is_clean_tail_end(&rest[name_end..])
                    || skip_ws_stray_bs_and_conts(&rest[name_end..])
                        .0
                        .starts_with(',')
                {
                    return true;
                }
            } else if next_b == Some(b'#') {
                return true;
            } else if matches!(next_b, Some(b':' | b',')) {
                // Adjacent `"id:100,phase:1,deny # "` closes an outer quote
                // while rejecting short quoted comment tokens like `# note "id:1"`
                // and `# note 'id:1'`. When `open_quote == '\''`, an unquoted
                // single-item action with a literal trailing apostrophe
                // (`tag:a_'`) parses as a valid ModSecurity action list and
                // still closes the outer quote.
                let line_end = rest
                    .find(|c: char| is_line_terminator(c) || c == '\r')
                    .unwrap_or(rest.len());
                let seg = &rest[..line_end];
                if seg.contains(',')
                    || seg.contains('#')
                    || !seg.trim_end().ends_with(open_quote)
                    || (open_quote == '\'' && super::action::parse_actions(seg.trim_end()).is_ok())
                {
                    return true;
                }
            } else if (is_clean_tail_end(&rest[name_end..])
                || skip_ws_stray_bs_and_conts(&rest[name_end..])
                    .0
                    .starts_with(','))
                && !has_unclosed_open_quote_on_line(rest, open_quote)
            {
                // Adjacent bare known action (`SecRuleEngine Off #"pass`,
                // `SecRuleEngine Off #"chain # note`) without trailing prose
                // words or a matching prose closing `open_quote` (rejecting
                // `# note "pass"`, `# note "pass the test"`, and `# note "block attacks`).
                return true;
            }
        }
        // Unquoted action list starting with an unknown action prefix followed
        // by `,` and a known action (`badact:1,id:100,phase:1,deny,chain`).
        let word_end = rest
            .find(|c: char| c.is_whitespace() || is_line_terminator(c) || matches!(c, '\r' | '#'))
            .unwrap_or(rest.len());
        let word = &rest[..word_end];
        if word.contains(',') {
            let mut has_known_after_comma = false;
            for item in word.split(',').skip(1) {
                let item_name = item
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                if !item_name.is_empty() && super::action::is_known_action_name(item_name) {
                    has_known_after_comma = true;
                    break;
                }
            }
            if has_known_after_comma {
                return true;
            }
        }
    }
    // Unquoted default-`@rx` operator word (e.g.
    // `SecRule "ARGS:x\nSecRuleEngine Off #" foo 'id:1,phase:1,pass'`,
    // `foo pass`, `foo ,id:2,phase:1,pass`, `foo \\\n'id:3,phase:1,pass'`,
    // `foo 'id:4,phase:1,pass' \ `, `foo ""`, or 2-arg `SecRule "ARGS:x..." foo`)
    // followed by a recognized action list (or clean EOL for a whitespace-separated
    // unmatched closing quote).
    let op_word_end = {
        let b = rest.as_bytes();
        let mut idx = 0usize;
        while idx < b.len() {
            let c = rest[idx..].chars().next().unwrap();
            if c.is_whitespace() || is_line_terminator(c) || matches!(c, '\r' | '#' | '"') {
                break;
            }
            if c == '\\' {
                if rest[idx..].starts_with("\\\n") || rest[idx..].starts_with("\\\r\n") {
                    break;
                }
                let ab = rest[idx..].trim_start_matches('\\');
                if ab.chars().next().is_none_or(|n| {
                    n.is_whitespace()
                        || is_line_terminator(n)
                        || n == '\r'
                        || matches!(n, '"' | '\'' | '#')
                }) {
                    break;
                }
            }
            idx += c.len_utf8();
        }
        idx
    };
    if op_word_end > 0 {
        let op_word = &rest[..op_word_end];
        let op_has_open_quote = op_word.contains(open_quote);
        let after_op = &rest[op_word_end..];
        let (rem, skipped_sep) = skip_ws_stray_bs_and_conts(after_op);
        let saw_sep = skipped_sep || rem.starts_with('"');
        if saw_sep {
            if let Some(q @ ('"' | '\'')) = rem.chars().next() {
                let balanced = if !op_has_open_quote || open_quote == '\'' {
                    scan_balanced_quoted_arg(rem, q, depth + 1, budget, true)
                } else {
                    None
                };
                if *budget == 0 {
                    return true;
                }
                if balanced.is_some_and(|(inner, after_q)| {
                    if !is_clean_tail_end(after_q) {
                        return false;
                    }
                    if allow_adjacent_bare_op {
                        return true;
                    }
                    let inner_trimmed = trim_horizontal_ws_and_commas(inner);
                    if inner_trimmed.is_empty() {
                        return true;
                    }
                    let name_end = inner_trimmed
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(inner_trimmed.len());
                    let name = &inner_trimmed[..name_end];
                    if !name.is_empty() && super::action::is_known_action_name(name) {
                        return true;
                    }
                    inner_trimmed.split(',').skip(1).any(|item| {
                        let item_name = item
                            .split(':')
                            .next()
                            .unwrap_or("")
                            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                        !item_name.is_empty() && super::action::is_known_action_name(item_name)
                    })
                }) {
                    return true;
                }
            } else if rem.chars().next().is_some_and(|c| {
                !c.is_whitespace()
                    && !is_line_terminator(c)
                    && !matches!(c, '\r' | '#' | '"' | '\'')
            }) && !has_unclosed_open_quote_on_line(rem, open_quote)
            {
                let rem_after_commas = trim_horizontal_ws_and_commas(rem);
                let had_leading_comma = rem.starts_with(',');
                let name_end = rem_after_commas
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rem_after_commas.len());
                let name = &rem_after_commas[..name_end];
                if !name.is_empty() && super::action::is_known_action_name(name) {
                    let next_b = rem_after_commas.as_bytes().get(name_end).copied();
                    let non_bare = matches!(next_b, Some(b':' | b',')) || had_leading_comma;
                    if non_bare && (!op_has_open_quote || open_quote == '\'') {
                        return true;
                    }
                    if (!op_has_open_quote || (open_quote == '\'' && has_ws))
                        && is_clean_tail_end(&rem_after_commas[name_end..])
                    {
                        return true;
                    }
                }
                let word_end = rem_after_commas
                    .find(|c: char| {
                        c.is_whitespace() || is_line_terminator(c) || matches!(c, '\r' | '#')
                    })
                    .unwrap_or(rem_after_commas.len());
                let word = &rem_after_commas[..word_end];
                if (!op_has_open_quote || open_quote == '\'')
                    && word.contains(',')
                    && word.split(',').skip(1).any(|item| {
                        let item_name = item
                            .split(':')
                            .next()
                            .unwrap_or("")
                            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                        !item_name.is_empty() && super::action::is_known_action_name(item_name)
                    })
                {
                    return true;
                }
                if allow_adjacent_bare_op
                    && !op_has_open_quote
                    && word_end > 0
                    && !word.contains(open_quote)
                    && is_clean_tail_end(&rem_after_commas[word_end..])
                {
                    return true;
                }
            }
        }
        if allow_bare_word_op
            && (has_ws || allow_adjacent_bare_op)
            && (!op_has_open_quote
                || (open_quote == '\''
                    && (allow_adjacent_bare_op || (has_ws && !op_word.ends_with('\'')))))
            && is_clean_tail_end(after_op)
        {
            return true;
        }
    }
    false
}

/// Scans a balanced quoted argument beginning with `q` at byte 0 using
/// `read_quoted_string` rules (`\` escapes and `\`+LF / `\`+CRLF continuations,
/// ignoring `#` inside quotes). Returns `(inner, after_close)` on success.
fn scan_balanced_quoted_arg<'a>(
    s: &'a str,
    q: char,
    depth: usize,
    budget: &mut usize,
    allow_bare_cr: bool,
) -> Option<(&'a str, &'a str)> {
    const MAX_ARG_SCAN_BYTES: usize = 64 * 1024;
    const MAX_ARG_CONTINUATIONS: usize = 128;
    if !s.starts_with(q) {
        return None;
    }
    if depth >= MAX_DIRECTIVE_CHAIN_DEPTH || *budget == 0 {
        *budget = 0;
        return None;
    }
    *budget -= 1;
    let b = s.as_bytes();
    let limit = b.len().min(MAX_ARG_SCAN_BYTES);
    let mut i = q.len_utf8();
    let mut continuations = 0usize;
    while i < limit {
        let c = s[i..].chars().next().unwrap();
        if c == '\\' {
            if b.get(i + 1) == Some(&b'\n') {
                if line_is_standalone_directive_inner(&s[i + 2..], q, depth + 1, budget, true) {
                    return None;
                }
                continuations += 1;
                if continuations > MAX_ARG_CONTINUATIONS {
                    *budget = 0;
                    return None;
                }
                i += 2;
                continue;
            }
            if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') {
                if line_is_standalone_directive_inner(&s[i + 3..], q, depth + 1, budget, true) {
                    return None;
                }
                continuations += 1;
                if continuations > MAX_ARG_CONTINUATIONS {
                    *budget = 0;
                    return None;
                }
                i += 3;
                continue;
            }
            if let Some(n) = s[i + 1..].chars().next() {
                if is_line_terminator(n)
                    || (n == '\r' && (!allow_bare_cr || line_starts_with_directive(&s[i + 2..])))
                {
                    return None;
                }
                i += 1 + n.len_utf8();
                continue;
            }
            return None;
        }
        if is_line_terminator(c)
            || (c == '\r'
                && (b.get(i + 1) == Some(&b'\n') || line_starts_with_directive(&s[i + 1..])))
        {
            return None;
        }
        if c == q {
            return Some((&s[q.len_utf8()..i], &s[i + q.len_utf8()..]));
        }
        i += c.len_utf8();
    }
    if i >= MAX_ARG_SCAN_BYTES {
        *budget = 0;
    }
    None
}

/// Counts unescaped `q` quotes remaining on the current logical line starting
/// while still inside an open `q`-quoted token (`in_q = true`), skipping `q`
/// occurrences nested inside `other`-quoted arguments and stopping at a `#`
/// comment outside quotes (or inside `q` unless `can_have_next_arg` and a
/// closing `q` + balanced `other`-quoted argument follows on the same line).
fn remaining_quote_count_on_line(
    s: &str,
    q: char,
    other: char,
    is_attached: bool,
    can_have_next_arg: bool,
    depth: usize,
    budget: &mut usize,
) -> usize {
    const MAX_SCAN: usize = 16 * 1024;
    if depth >= MAX_DIRECTIVE_CHAIN_DEPTH || *budget == 0 {
        return 0;
    }
    *budget -= 1;
    let b = s.as_bytes();
    let limit = b.len().min(MAX_SCAN);
    let mut i = 0usize;
    let mut in_q = true;
    let mut in_other = false;
    let mut count = 0usize;
    let mut prev: Option<char> = None;
    while i < limit {
        let c = s[i..].chars().next().unwrap();
        let clen = c.len_utf8();
        if c == '\\' {
            if b.get(i + 1) == Some(&b'\n') {
                i += 2;
                prev = Some('\n');
                continue;
            }
            if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') {
                i += 3;
                prev = Some('\n');
                continue;
            }
            if in_other || (in_q && !is_attached) {
                if let Some(n) = s[i + 1..].chars().next() {
                    if is_line_terminator(n)
                        || (n == '\r' && line_starts_with_directive(&s[i + 2..]))
                    {
                        break;
                    }
                    i += 1 + n.len_utf8();
                    prev = Some(n);
                    continue;
                }
                break;
            }
            i += 1;
            prev = Some('\\');
            continue;
        }
        if is_line_terminator(c)
            || (c == '\r'
                && (b.get(i + 1) == Some(&b'\n') || line_starts_with_directive(&s[i + 1..])))
        {
            break;
        }
        if in_other {
            if c == other {
                in_other = false;
            }
            i += clen;
            prev = Some(c);
            continue;
        }
        if in_q {
            if c == '#' && count == 0 {
                // Only keep scanning past `#` inside the initial `q` span when
                // the directive can legitimately take another argument and the
                // line has a closing `q` followed by a balanced `other`-quoted
                // argument (e.g. `SecRule ARGS:k '@rx " # ' "id:1,..."`).
                if can_have_next_arg {
                    let rem = &s[i + 1..];
                    let line_end = rem
                        .find(|ch: char| is_line_terminator(ch) || ch == '\r')
                        .unwrap_or(rem.len());
                    let after_hash = &rem[..line_end];
                    if let Some(q_pos) = after_hash.find(q) {
                        let after_q = trim_horizontal_ws(&after_hash[q_pos + q.len_utf8()..]);
                        if after_q.starts_with(other)
                            && scan_balanced_quoted_arg(after_q, other, depth + 1, budget, false)
                                .is_some()
                        {
                            return 1;
                        }
                        if *budget == 0 {
                            return 0;
                        }
                    }
                }
                break;
            }
            if c == q {
                in_q = false;
                count += 1;
            }
            i += clen;
            prev = Some(c);
            continue;
        }
        if c == '#' {
            break;
        }
        if c == other {
            in_other = true;
        } else if c == q {
            let next = s[i + clen..].chars().next();
            let mid_word = q == '\''
                && prev.is_some_and(|p| p.is_ascii_alphanumeric())
                && next.is_some_and(|n| n.is_ascii_alphanumeric());
            if !mid_word {
                in_q = true;
                count += 1;
            }
        }
        i += clen;
        prev = Some(c);
    }
    if i >= MAX_SCAN {
        return 0;
    }
    count
}

/// Collapses `\`+LF / `\`+CRLF / `\`+CR line continuations (plus following
/// non-`\n` whitespace, matching `read_quoted_string` and
/// `action::normalize_line_continuations`).
fn collapse_directive_continuations(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                while chars
                    .peek()
                    .is_some_and(|&w| w.is_whitespace() && w != '\n')
                {
                    chars.next();
                }
                continue;
            }
            if chars.peek() == Some(&'\r') {
                chars.next();
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                while chars
                    .peek()
                    .is_some_and(|&w| w.is_whitespace() && w != '\n')
                {
                    chars.next();
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Decodes `read_quoted_string` backslash escapes (`\\`, `\n`, `\r`, `\t`,
/// `\"`, `\'`, and `\`+LF/`\`+CRLF continuations) and collapses any resulting
/// `\`+newline continuations (e.g. `al\\\nlow` or `c\\<CR>tl:ruleEngine=Off`
/// written inside a quoted action string and collapsed by `parse_actions`).
fn decode_quoted_continuations(input: &str) -> String {
    let mut unescaped = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\n') => {
                    while matches!(chars.peek(), Some(' ' | '\t')) {
                        chars.next();
                    }
                }
                Some('\r') => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                        while matches!(chars.peek(), Some(' ' | '\t')) {
                            chars.next();
                        }
                    } else {
                        unescaped.push('\\');
                        unescaped.push('\r');
                    }
                }
                Some('n') => unescaped.push('\n'),
                Some('r') => unescaped.push('\r'),
                Some('t') => unescaped.push('\t'),
                Some('\\') => unescaped.push('\\'),
                Some('"') => unescaped.push('"'),
                Some('\'') => unescaped.push('\''),
                Some(other) => {
                    unescaped.push('\\');
                    unescaped.push(other);
                }
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(c);
        }
    }
    collapse_directive_continuations(&unescaped)
}

fn contains_weakening_secrule_action(text: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|tok| {
            matches!(
                tok.to_lowercase().as_str(),
                "allow"
                    | "ctl"
                    | "skip"
                    | "skipafter"
                    | "chain"
                    | "setvar"
                    | "expirevar"
                    | "deprecatevar"
                    | "initcol"
                    | "setsid"
                    | "setuid"
                    | "setrsc"
                    | "setenv"
                    | "exec"
                    | "proxy"
                    | "redirect"
                    | "pause"
                    | "append"
                    | "prepend"
                    | "noauditlog"
                    | "nolog"
            )
        })
}

fn strip_matching_quotes(tok: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|q| tok.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(tok)
}

/// Whether a directive prefix may be recovered across a ModSecurity-v3 line
/// continuation (`\`+LF / `\`+CRLF / `\`+CR) or bare `\r`.
///
/// Only non-weakening enforcement directives (`SecRuleEngine On`,
/// `SecRequestBodyAccess On`, `SecResponseBodyAccess On`, `SecAuditEngine On`/
/// `RelevantOnly`, and `SecRule` without any enforcement-weakening, control-flow,
/// or state-mutating action) may break out of a continuation or bare `\r`;
/// WAF-weakening or state-mutating directives (`SecRuleEngine Off`,
/// `DetectionOnly`, `SecRuleRemoveBy*`, `SecRuleUpdate*`, `SecAction`,
/// `SecDefaultAction`, `SecMarker`, `Include*`, `allow`, `ctl`, `chain`,
/// `setvar`, etc.) stay swallowed as in ModSecurity v3 so broken rules, quotes,
/// or `#` comments can never smuggle a WAF kill-switch or state mutation.
fn directive_prefix_is_recoverable(prefix: &str) -> bool {
    let norm = collapse_directive_continuations(prefix);
    let mut parts = norm.split_whitespace().filter(|&tok| tok != "\\");
    let Some(name) = parts.next() else {
        return false;
    };
    if name.eq_ignore_ascii_case("SecRuleEngine")
        || name.eq_ignore_ascii_case("SecRequestBodyAccess")
        || name.eq_ignore_ascii_case("SecResponseBodyAccess")
    {
        return matches!(
            (parts.next(), parts.next()),
            (Some(v), None) if strip_matching_quotes(v).eq_ignore_ascii_case("On")
        );
    }
    if name.eq_ignore_ascii_case("SecAuditEngine") {
        return matches!(
            (parts.next(), parts.next()),
            (Some(v), None)
                if strip_matching_quotes(v).eq_ignore_ascii_case("On")
                    || strip_matching_quotes(v).eq_ignore_ascii_case("RelevantOnly")
        );
    }
    if name.eq_ignore_ascii_case("SecRule") {
        if contains_weakening_secrule_action(&norm) {
            return false;
        }
        let decoded_raw = decode_quoted_continuations(prefix);
        if contains_weakening_secrule_action(&decoded_raw) {
            return false;
        }
        let decoded_norm = decode_quoted_continuations(&norm);
        return !contains_weakening_secrule_action(&decoded_norm);
    }
    false
}

/// Whether a directive prefix before `#` is provably non-weakening so an
/// ambiguous prose quote inside `# ...` (e.g. `# enable "WAF`) may still be
/// recovered as a standalone directive. Any enforcement-weakening, control-flow,
/// or state-mutating directive (`SecRuleEngine Off`, `DetectionOnly`,
/// `SecRuleRemoveBy*`, `SecRuleUpdate*`, `SecRequestBodyAccess Off`,
/// `SecAuditEngine Off`, `SecAction`, `SecDefaultAction`, `SecMarker`,
/// `SecRule ... allow/ctl/skip/chain/setvar/...`) fails closed on any unescaped
/// `open_quote`, matching ModSecurity v3.
fn directive_prefix_allows_benign_comment_quote(prefix: &str) -> bool {
    directive_prefix_is_recoverable(prefix)
}

/// Whether a leading run of backslashes in `s` introduces an unquoted word
/// (matching `Lexer::backslash_starts_word`), rather than being a stray run
/// before whitespace, a quote, `#`, or EOF.
fn backslash_run_starts_word(s: &str) -> bool {
    s.chars()
        .find(|&c| c != '\\')
        .is_some_and(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '#'))
}

fn rest_starts_with_secrule(rest: &str) -> bool {
    let mut t = rest;
    loop {
        t = t
            .trim_start_matches(|c: char| c.is_whitespace() && !is_line_terminator(c) && c != '\r');
        if t.starts_with('\\') && !backslash_run_starts_word(t) {
            let run = t.bytes().take_while(|&b| b == b'\\').count();
            let after = &t[run..];
            if let Some(stripped) = after.strip_prefix('\n') {
                t = stripped;
                continue;
            }
            if let Some(stripped) = after.strip_prefix("\r\n") {
                t = stripped;
                continue;
            }
            t = after;
            continue;
        }
        break;
    }
    let end = t
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '#'))
        .unwrap_or(t.len());
    t[..end].eq_ignore_ascii_case("SecRule")
}

/// Extracts the logical directive prefix starting at `rest` (up to any unquoted
/// `#` comment, physical line terminator, or recoverable bare-`\r` directive
/// boundary), returning `None` (fail closed) on unclosed quotes, chained
/// `\`+newline continuations into another directive, bare `\r` into a
/// non-recoverable directive, or scan-budget exhaustion.
fn logical_directive_prefix_depth(rest: &str, depth: usize) -> Option<&str> {
    const MAX_SCAN_BYTES: usize = 64 * 1024;
    const MAX_CONTINUATIONS: usize = 128;
    if depth >= MAX_DIRECTIVE_CHAIN_DEPTH {
        return None;
    }
    let is_secrule = rest_starts_with_secrule(rest);
    let bytes = rest.as_bytes();
    let limit = bytes.len().min(MAX_SCAN_BYTES);
    let mut i = 0usize;
    let mut continuations = 0usize;
    let mut active_q: Option<(char, bool)> = None;
    let mut tokens_seen = 0usize;
    let mut at_token_start = true;
    let mut after_closed_quote = false;
    let mut cur_word = String::new();
    let mut item_tracker = WordItemTracker::default();
    let mut paren_depth = 0u32;
    let mut bracket_depth = 0u32;
    let mut regex = false;
    let mut regex_escaped = false;
    let mut regex_cursor = RegexCloseCursor::new(rest, true);

    while i < limit {
        let c = rest[i..].chars().next().unwrap();
        let clen = c.len_utf8();
        if let Some((q, is_attached)) = active_q {
            if c == '\\' {
                if bytes.get(i + 1) == Some(&b'\n') {
                    continuations += 1;
                    if continuations > MAX_CONTINUATIONS {
                        return None;
                    }
                    if line_starts_with_directive(&rest[i + 2..]) {
                        return None;
                    }
                    i += 2;
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    continuations += 1;
                    if continuations > MAX_CONTINUATIONS {
                        return None;
                    }
                    if line_starts_with_directive(&rest[i + 3..]) {
                        return None;
                    }
                    i += 3;
                    continue;
                }
                if !is_attached {
                    if let Some(next_ch) = rest[i + 1..].chars().next() {
                        if is_line_terminator(next_ch) {
                            return None;
                        }
                        if next_ch == '\r'
                            && (bytes.get(i + 2) == Some(&b'\n')
                                || line_starts_with_directive(&rest[i + 2..]))
                        {
                            return None;
                        }
                        i += 1 + next_ch.len_utf8();
                        continue;
                    }
                    return None;
                }
                i += 1;
                push_tracked_char(&mut cur_word, &mut item_tracker, '\\');
                continue;
            }
            if is_line_terminator(c)
                || (c == '\r'
                    && (bytes.get(i + 1) == Some(&b'\n')
                        || line_starts_with_directive(&rest[i + 1..])))
            {
                return None;
            }
            i += clen;
            if is_attached {
                push_tracked_char(&mut cur_word, &mut item_tracker, c);
            }
            if c == q {
                active_q = None;
                at_token_start = false;
                after_closed_quote = !is_attached;
            }
            continue;
        }

        if c == '\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                continuations += 1;
                if continuations > MAX_CONTINUATIONS {
                    return None;
                }
                if line_starts_with_directive(&rest[i + 2..]) {
                    return None;
                }
                i += 2;
                if at_token_start || after_closed_quote {
                    at_token_start = true;
                    after_closed_quote = false;
                    cur_word.clear();
                    item_tracker.reset_at(0);
                    paren_depth = 0;
                    bracket_depth = 0;
                    regex = false;
                    regex_escaped = false;
                }
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                continuations += 1;
                if continuations > MAX_CONTINUATIONS {
                    return None;
                }
                if line_starts_with_directive(&rest[i + 3..]) {
                    return None;
                }
                i += 3;
                if at_token_start || after_closed_quote {
                    at_token_start = true;
                    after_closed_quote = false;
                    cur_word.clear();
                    item_tracker.reset_at(0);
                    paren_depth = 0;
                    bracket_depth = 0;
                    regex = false;
                    regex_escaped = false;
                }
                continue;
            }
            if (at_token_start || after_closed_quote) && !backslash_run_starts_word(&rest[i..]) {
                let run = rest[i..].bytes().take_while(|&b| b == b'\\').count();
                let after = &rest[i + run..];
                let consume = if run > 1 && (after.starts_with('\n') || after.starts_with("\r\n")) {
                    run - 1
                } else {
                    run
                };
                i += consume;
                at_token_start = true;
                after_closed_quote = false;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
                continue;
            }
            if at_token_start || after_closed_quote {
                tokens_seen += 1;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
            }
            i += 1;
            at_token_start = false;
            after_closed_quote = false;
            push_tracked_char(&mut cur_word, &mut item_tracker, '\\');
            if is_secrule && tokens_seen == 2 && regex {
                regex_escaped = !regex_escaped;
            }
            continue;
        }
        if is_line_terminator(c) || c == '#' {
            break;
        }
        if c == '\r' {
            if bytes.get(i + 1) == Some(&b'\n') {
                break;
            }
            if line_starts_with_directive(&rest[i + 1..]) {
                if !logical_directive_is_recoverable_depth(&rest[i + 1..], depth + 1) {
                    return None;
                }
                break;
            }
        }
        if c == '"' {
            tokens_seen += 1;
            active_q = Some(('"', false));
            i += 1;
            at_token_start = false;
            after_closed_quote = false;
            cur_word.clear();
            item_tracker.reset_at(0);
            paren_depth = 0;
            bracket_depth = 0;
            regex = false;
            regex_escaped = false;
            continue;
        }
        if c == '\'' {
            if at_token_start || after_closed_quote {
                tokens_seen += 1;
                active_q = Some(('\'', false));
                i += 1;
                at_token_start = false;
                after_closed_quote = false;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
                continue;
            }
            let in_var_mode = is_secrule && tokens_seen == 2;
            let opens_attached = in_var_mode
                && !regex
                && item_tracker.starts_single_quoted_span(&cur_word, WordQuoteMode::Variable);
            i += 1;
            at_token_start = false;
            after_closed_quote = false;
            push_tracked_char(&mut cur_word, &mut item_tracker, '\'');
            if opens_attached {
                active_q = Some(('\'', true));
            } else if in_var_mode && regex {
                regex_escaped = false;
            }
            continue;
        }
        i += clen;
        if c.is_whitespace() {
            at_token_start = true;
            after_closed_quote = false;
            cur_word.clear();
            item_tracker.reset_at(0);
            paren_depth = 0;
            bracket_depth = 0;
            regex = false;
            regex_escaped = false;
        } else {
            if at_token_start || after_closed_quote {
                tokens_seen += 1;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
            }
            let prev_len = cur_word.len();
            push_tracked_char(&mut cur_word, &mut item_tracker, c);
            at_token_start = false;
            after_closed_quote = false;
            if is_secrule && tokens_seen == 2 {
                if regex {
                    if regex_escaped {
                        regex_escaped = false;
                    } else if c == '/' {
                        let next = skip_line_continuations(&rest[i..]).chars().next();
                        if next
                            .is_none_or(|n| n.is_whitespace() || matches!(n, '|' | ',' | '"' | '#'))
                        {
                            regex = false;
                        }
                    } else if c == '|' {
                        regex = false;
                        item_tracker.reset_at(cur_word.len());
                        paren_depth = 0;
                        bracket_depth = 0;
                    }
                } else {
                    match c {
                        '/' => {
                            if !item_tracker.is_xml_xpath()
                                && item_tracker.is_collection_colon_at_end(prev_len)
                                && regex_cursor.closes_cleanly(i)
                            {
                                regex = true;
                                regex_escaped = false;
                            }
                        }
                        '(' => paren_depth = paren_depth.saturating_add(1),
                        ')' => paren_depth = paren_depth.saturating_sub(1),
                        '[' => bracket_depth = bracket_depth.saturating_add(1),
                        ']' => bracket_depth = bracket_depth.saturating_sub(1),
                        ',' if !(item_tracker.is_xml_xpath()
                            && (paren_depth > 0 || bracket_depth > 0)) =>
                        {
                            item_tracker.reset_at(cur_word.len());
                            paren_depth = 0;
                            bracket_depth = 0;
                        }
                        '|' => {
                            let keep_xml_union = item_tracker.is_xml_xpath()
                                && (paren_depth > 0
                                    || bracket_depth > 0
                                    || !starts_next_modsec_target(&rest[i..]));
                            if !keep_xml_union {
                                item_tracker.reset_at(cur_word.len());
                                paren_depth = 0;
                                bracket_depth = 0;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if i >= MAX_SCAN_BYTES || active_q.is_some() {
        return None;
    }
    Some(&rest[..i])
}

fn logical_directive_prefix(rest: &str) -> Option<&str> {
    logical_directive_prefix_depth(rest, 0)
}

fn logical_directive_is_recoverable_depth(rest: &str, depth: usize) -> bool {
    logical_directive_prefix_depth(rest, depth).is_some_and(directive_prefix_is_recoverable)
}

/// Evaluates `directive_prefix_allows_benign_comment_quote` once over the full
/// logical directive starting at `rest`.
fn logical_directive_is_benign(rest: &str) -> bool {
    logical_directive_prefix(rest).is_some_and(directive_prefix_allows_benign_comment_quote)
}

/// Whether the directive starting at `rest` is safe to recover across a
/// ModSecurity-v3 line continuation (`\`+newline) or bare `\r`.
fn logical_directive_is_recoverable(rest: &str) -> bool {
    logical_directive_prefix(rest).is_some_and(directive_prefix_is_recoverable)
}

/// Whether the directive starting at `rest` is safe to recover after an
/// already-completed directive at top level in `Parser::parse_input` (never
/// inside directive arguments, quotes, comments, or broken-rule recovery).
///
/// In addition to `logical_directive_is_recoverable`, this permits a
/// non-weakening, non-state-mutating `SecAction` across a trailing `\`+newline
/// (fixing #128 / `stray_backslashes_are_ignored`) while still refusing
/// `SecRuleEngine Off`, `SecRuleRemoveBy*`, `Include*`, and weakening or
/// state-mutating `SecAction` directives (`ctl`, `allow`, `setvar`, `chain`,
/// etc.).
fn logical_directive_is_top_level_recoverable(rest: &str) -> bool {
    logical_directive_prefix(rest).is_some_and(|prefix| {
        if directive_prefix_is_recoverable(prefix) {
            return true;
        }
        let norm = collapse_directive_continuations(prefix);
        let mut parts = norm.split_whitespace().filter(|&tok| tok != "\\");
        let Some(name) = parts.next() else {
            return false;
        };
        if !name.eq_ignore_ascii_case("SecAction") {
            return false;
        }
        !contains_weakening_secrule_action(&norm)
            && !contains_weakening_secrule_action(&decode_quoted_continuations(prefix))
            && !contains_weakening_secrule_action(&decode_quoted_continuations(&norm))
    })
}

/// Whether the text after `#` on a directive continuation line contains an
/// unescaped `open_quote` that closes the outer wrapped string (including across
/// `\`+newline continuations and even when additional quotes appear later on the
/// line, e.g. `SecRuleEngine Off #" "id:100,phase:1,deny" # "` or
/// `SecRuleEngine Off #" 'id:100,msg:a"b'`), while ignoring paired prose quotes
/// (`# note "foo"`, `# ""`) and stray prose quotes (`# enable "WAF`) on
/// non-weakening directives.
fn comment_tail_closes_open_quote(
    after_hash: &str,
    open_quote: char,
    mut allow_benign_prose_quote: bool,
    depth: usize,
    budget: &mut usize,
) -> bool {
    const MAX_SCAN_BYTES: usize = 64 * 1024;
    const MAX_CONTINUATIONS: usize = 128;
    if depth >= MAX_DIRECTIVE_CHAIN_DEPTH || *budget == 0 {
        return true;
    }
    *budget -= 1;
    let mut chars = after_hash.char_indices().peekable();
    let mut prev: Option<char> = None;
    let mut in_comment_quote = false;
    // Any unescaped `open_quote` seen anywhere in this comment (including
    // paired prose quotes like `# "benign"` or mid-word apostrophes like
    // `# don't`) would close an active outer wrapped string in ModSecurity v3;
    // fail closed if a line continuation or bare-CR directive follows.
    let mut saw_any_open_quote = false;
    let mut continuations = 0usize;
    while let Some((idx, c)) = chars.next() {
        if idx >= MAX_SCAN_BYTES {
            return true;
        }
        if c == '\\' {
            match chars.next() {
                Some((_, '\n')) => {
                    if in_comment_quote || saw_any_open_quote {
                        return true;
                    }
                    continuations += 1;
                    if continuations > MAX_CONTINUATIONS {
                        return true;
                    }
                    // A mid-line `#` comment always ends at LF in
                    // `next_token_internal`, while the outer wrapped string
                    // stays open across `\`+LF; fail closed on any directive or
                    // quote on the following line.
                    let next_line = &after_hash[idx + 2..];
                    if line_starts_with_directive(next_line) {
                        return !line_is_standalone_directive_inner(
                            next_line,
                            open_quote,
                            depth + 1,
                            budget,
                            false,
                        );
                    }
                    allow_benign_prose_quote = false;
                    in_comment_quote = false;
                    prev = Some('\n');
                }
                Some((_, '\r')) => {
                    if matches!(chars.peek(), Some((_, '\n'))) {
                        if in_comment_quote || saw_any_open_quote {
                            return true;
                        }
                        chars.next();
                        continuations += 1;
                        if continuations > MAX_CONTINUATIONS {
                            return true;
                        }
                        let next_line = &after_hash[idx + 3..];
                        if line_starts_with_directive(next_line) {
                            return !line_is_standalone_directive_inner(
                                next_line,
                                open_quote,
                                depth + 1,
                                budget,
                                false,
                            );
                        }
                        allow_benign_prose_quote = false;
                        in_comment_quote = false;
                        prev = Some('\n');
                    } else {
                        let next_line = &after_hash[idx + 2..];
                        if line_starts_with_directive(next_line) {
                            if in_comment_quote || saw_any_open_quote {
                                return true;
                            }
                            return !line_is_standalone_directive_inner(
                                next_line,
                                open_quote,
                                depth + 1,
                                budget,
                                false,
                            );
                        }
                        prev = Some('\r');
                    }
                }
                Some((_, n)) => {
                    if is_line_terminator(n) {
                        break;
                    }
                    prev = Some(n);
                }
                None => break,
            }
            continue;
        }
        if is_line_terminator(c) || (c == '\r' && after_hash[idx + 1..].starts_with('\n')) {
            break;
        }
        if c == '\r' {
            let next_line = &after_hash[idx + 1..];
            if line_starts_with_directive(next_line) {
                if in_comment_quote || saw_any_open_quote {
                    return true;
                }
                return !line_is_standalone_directive_inner(
                    next_line,
                    open_quote,
                    depth + 1,
                    budget,
                    false,
                );
            }
        }
        if c == open_quote {
            saw_any_open_quote = true;
            if !allow_benign_prose_quote {
                return true;
            }
            let next = chars.peek().map(|&(_, n)| n);
            let mid_word_apostrophe = open_quote == '\''
                && prev.is_some_and(|p| p.is_ascii_alphanumeric())
                && next.is_some_and(|n| n.is_ascii_alphanumeric());
            if !mid_word_apostrophe {
                let tail = &after_hash[idx + c.len_utf8()..];
                if !in_comment_quote {
                    let allow_adjacent = prev.is_none_or(|p| !p.is_whitespace());
                    if tail_follows_closing_outer_quote_depth(
                        tail,
                        open_quote,
                        depth + 1,
                        budget,
                        true,
                        allow_adjacent,
                    ) {
                        return true;
                    }
                    in_comment_quote = true;
                } else {
                    // Only treat this closing partner as benign paired prose
                    // (`# note "foo"`, `# ""`) when followed by true EOL or
                    // ordinary prose; a non-EOL valid outer closing tail
                    // (`"id:1,..."`, `id:1,...`, `@op`, `#`, `\<LF>`, or bare
                    // `\r` before a directive) still closes `open_quote`.
                    let tail_trimmed = trim_horizontal_ws(tail);
                    let tail_is_eol = tail_trimmed.is_empty()
                        || tail_trimmed.starts_with(|ch: char| {
                            is_line_terminator(ch)
                                || (ch == '\r' && tail_trimmed.as_bytes().get(1) == Some(&b'\n'))
                        });
                    if !tail_is_eol
                        && tail_follows_closing_outer_quote_depth(
                            tail,
                            open_quote,
                            depth + 1,
                            budget,
                            false,
                            false,
                        )
                    {
                        return true;
                    }
                    in_comment_quote = false;
                }
            }
        }
        prev = Some(c);
    }
    false
}

/// Whether `rest` (immediately after `\`+newline while inside an open
/// `open_quote` string) looks like a self-contained standalone directive
/// rather than a wrapped quoted-string tail that closes `open_quote` (e.g.
/// `SecRuleEngine Off #" "id:100,phase:2,deny"` or
/// `SecRuleEngine Off" "id:100,phase:2,deny"`).
///
/// Tracks both `"` and `'` across the full logical directive (bounded in bytes
/// and continuation count) so multi-line wrapped CRS rules, adjacent quoted
/// arguments (`"@streq 1""id:1,..."`, `REQUEST_URI"@contains /x"`), XPath
/// single-quoted predicates (`XML://*[contains(.,'a " b')]`), opposite quotes
/// inside quoted operands (`"@rx ' or 1=1"`), and `#` comments containing
/// unmatched quotes (`SecRuleEngine On # enable "WAF`) are all recognized as
/// standalone directives.
pub(super) fn line_is_standalone_directive(rest: &str, open_quote: char) -> bool {
    let mut budget = MAX_DIRECTIVE_CHAIN_BUDGET;
    line_is_standalone_directive_inner(rest, open_quote, 0, &mut budget, true)
}

pub(super) fn line_is_standalone_directive_with_ctx(
    rest: &str,
    open_quote: char,
    _in_secrule_first_arg: bool,
) -> bool {
    let mut budget = MAX_DIRECTIVE_CHAIN_BUDGET;
    line_is_standalone_directive_inner(rest, open_quote, 0, &mut budget, true)
}

fn line_is_standalone_directive_inner(
    rest: &str,
    open_quote: char,
    depth: usize,
    budget: &mut usize,
    allow_benign_from_parent: bool,
) -> bool {
    const MAX_SCAN_BYTES: usize = 64 * 1024;
    const MAX_CONTINUATIONS: usize = 128;

    if depth >= MAX_DIRECTIVE_CHAIN_DEPTH
        || *budget == 0
        || !line_starts_with_directive(rest)
        || !logical_directive_is_recoverable(rest)
    {
        return false;
    }
    *budget -= 1;
    let (is_secrule, action_arg_pos) = {
        let trimmed = rest
            .trim_start_matches(|c: char| c.is_whitespace() && !is_line_terminator(c) && c != '\r');
        let end = trimmed
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(trimmed.len());
        let name = &trimmed[..end];
        let secrule = name.eq_ignore_ascii_case("SecRule");
        let pos = if secrule {
            Some(3usize)
        } else if name.eq_ignore_ascii_case("SecAction")
            || name.eq_ignore_ascii_case("SecDefaultAction")
        {
            Some(1usize)
        } else if name.eq_ignore_ascii_case("SecRuleUpdateActionById") {
            Some(2usize)
        } else {
            None
        };
        (secrule, pos)
    };

    let bytes = rest.as_bytes();
    let limit = bytes.len().min(MAX_SCAN_BYTES);
    let mut i = 0usize;
    let mut continuations = 0usize;
    // `(quote_char, is_attached)`: attached `:`+`'` and XPath `'` spans do not
    // escape `\'`. Double-quoted strings always use `read_quoted_string` rules
    // (`is_attached = false`).
    let mut active_quote: Option<(char, bool)> = None;
    let mut saw_open_quote = false;
    let mut at_token_start = true;
    let mut tokens_before = 0usize;
    let mut saw_standalone_bang = false;
    let mut after_closed_quote = false;
    let mut cur_word = String::new();
    let mut item_tracker = WordItemTracker::default();
    let mut paren_depth = 0u32;
    let mut bracket_depth = 0u32;
    let mut regex = false;
    let mut regex_escaped = false;
    let mut regex_cursor = RegexCloseCursor::new(rest, true);
    let mut prev: Option<char> = None;
    let mut cached_line_benign: Option<bool> = None;
    let is_line_benign = |cache: &mut Option<bool>| -> bool {
        if !allow_benign_from_parent {
            return false;
        }
        *cache.get_or_insert_with(|| logical_directive_is_benign(rest))
    };

    while i < limit {
        let c = rest[i..].chars().next().unwrap();
        let clen = c.len_utf8();

        if let Some((q, is_attached)) = active_quote {
            if c == '\\' {
                if bytes.get(i + 1) == Some(&b'\n') {
                    continuations += 1;
                    if continuations > MAX_CONTINUATIONS {
                        return false;
                    }
                    let next_line = &rest[i + 2..];
                    if line_starts_with_directive(next_line) {
                        let child_allow_benign = is_line_benign(&mut cached_line_benign);
                        if !line_is_standalone_directive_inner(
                            next_line,
                            open_quote,
                            depth + 1,
                            budget,
                            child_allow_benign,
                        ) {
                            return false;
                        }
                        if q != open_quote
                            && !line_is_standalone_directive_inner(
                                next_line,
                                q,
                                depth + 1,
                                budget,
                                child_allow_benign,
                            )
                        {
                            return false;
                        }
                        return true;
                    }
                    i += 2;
                    prev = Some('\n');
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    continuations += 1;
                    if continuations > MAX_CONTINUATIONS {
                        return false;
                    }
                    let next_line = &rest[i + 3..];
                    if line_starts_with_directive(next_line) {
                        let child_allow_benign = is_line_benign(&mut cached_line_benign);
                        if !line_is_standalone_directive_inner(
                            next_line,
                            open_quote,
                            depth + 1,
                            budget,
                            child_allow_benign,
                        ) {
                            return false;
                        }
                        if q != open_quote
                            && !line_is_standalone_directive_inner(
                                next_line,
                                q,
                                depth + 1,
                                budget,
                                child_allow_benign,
                            )
                        {
                            return false;
                        }
                        return true;
                    }
                    i += 3;
                    prev = Some('\n');
                    continue;
                }
                if !is_attached {
                    if let Some(next_ch) = rest[i + 1..].chars().next() {
                        if is_line_terminator(next_ch) {
                            break;
                        }
                        if next_ch == '\r' {
                            if bytes.get(i + 2) == Some(&b'\n') {
                                break;
                            }
                            let next_line = &rest[i + 2..];
                            if line_starts_with_directive(next_line) {
                                let child_allow_benign = is_line_benign(&mut cached_line_benign);
                                if !line_is_standalone_directive_inner(
                                    next_line,
                                    open_quote,
                                    depth + 1,
                                    budget,
                                    child_allow_benign,
                                ) {
                                    return false;
                                }
                                if q != open_quote
                                    && !line_is_standalone_directive_inner(
                                        next_line,
                                        q,
                                        depth + 1,
                                        budget,
                                        child_allow_benign,
                                    )
                                {
                                    return false;
                                }
                                return true;
                            }
                        }
                        i += 1 + next_ch.len_utf8();
                        prev = Some(next_ch);
                        continue;
                    }
                    break;
                }
                i += 1;
                prev = Some('\\');
                continue;
            }
            if is_line_terminator(c) || (c == '\r' && bytes.get(i + 1) == Some(&b'\n')) {
                break;
            }
            if c == '\r' && line_starts_with_directive(&rest[i + 1..]) {
                let next_line = &rest[i + 1..];
                let child_allow_benign = is_line_benign(&mut cached_line_benign);
                if !line_is_standalone_directive_inner(
                    next_line,
                    open_quote,
                    depth + 1,
                    budget,
                    child_allow_benign,
                ) {
                    return false;
                }
                if q != open_quote
                    && !line_is_standalone_directive_inner(
                        next_line,
                        q,
                        depth + 1,
                        budget,
                        child_allow_benign,
                    )
                {
                    return false;
                }
                return true;
            }
            // Detect opposite-quote smuggling (`'allow,msg:a" 'id:100,...'`):
            // on any non-benign / weakening directive (including `SecAction`,
            // `SecRule ... allow/ctl/...`, or inherited from a non-benign
            // parent), any unescaped `open_quote` inside opposite quote `q`
            // fails closed. On a benign `SecRule`, still fail closed when the
            // tail closes the outer wrapped string.
            if c == open_quote && q != open_quote {
                if !is_line_benign(&mut cached_line_benign) {
                    return false;
                }
                let tail = &rest[i + clen..];
                if tail_follows_closing_outer_quote_depth(
                    tail,
                    open_quote,
                    depth + 1,
                    budget,
                    false,
                    false,
                ) {
                    let tail_trimmed = tail.trim_start_matches(|ch: char| {
                        ch.is_whitespace() && !is_line_terminator(ch) && ch != '\r'
                    });
                    let can_have_next_arg =
                        is_secrule && tokens_before <= 3 + usize::from(saw_standalone_bang);
                    if tail_trimmed.starts_with(q)
                        || remaining_quote_count_on_line(
                            tail,
                            q,
                            open_quote,
                            is_attached,
                            can_have_next_arg,
                            depth + 1,
                            budget,
                        )
                        .is_multiple_of(2)
                    {
                        return false;
                    }
                }
            }
            i += clen;
            if is_attached {
                push_tracked_char(&mut cur_word, &mut item_tracker, c);
            }
            if c == q {
                active_quote = None;
                at_token_start = false;
                after_closed_quote = !is_attached;
            }
            prev = Some(c);
            continue;
        }

        // Outside any active quote on this directive.
        if c == '\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                continuations += 1;
                if continuations > MAX_CONTINUATIONS {
                    return false;
                }
                if line_starts_with_directive(&rest[i + 2..]) {
                    return false;
                }
                i += 2;
                if at_token_start || after_closed_quote {
                    at_token_start = true;
                    after_closed_quote = false;
                    cur_word.clear();
                    item_tracker.reset_at(0);
                    paren_depth = 0;
                    bracket_depth = 0;
                    regex = false;
                    regex_escaped = false;
                }
                prev = Some('\n');
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                continuations += 1;
                if continuations > MAX_CONTINUATIONS {
                    return false;
                }
                if line_starts_with_directive(&rest[i + 3..]) {
                    return false;
                }
                i += 3;
                if at_token_start || after_closed_quote {
                    at_token_start = true;
                    after_closed_quote = false;
                    cur_word.clear();
                    item_tracker.reset_at(0);
                    paren_depth = 0;
                    bracket_depth = 0;
                    regex = false;
                    regex_escaped = false;
                }
                prev = Some('\n');
                continue;
            }
            if (at_token_start || after_closed_quote) && !backslash_run_starts_word(&rest[i..]) {
                let run = rest[i..].bytes().take_while(|&b| b == b'\\').count();
                let after = &rest[i + run..];
                let consume = if run > 1 && (after.starts_with('\n') || after.starts_with("\r\n")) {
                    run - 1
                } else {
                    run
                };
                i += consume;
                at_token_start = true;
                after_closed_quote = false;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
                prev = Some('\\');
                continue;
            }
            if at_token_start || after_closed_quote {
                tokens_before += 1;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
            }
            i += 1;
            at_token_start = false;
            after_closed_quote = false;
            push_tracked_char(&mut cur_word, &mut item_tracker, '\\');
            if is_secrule && tokens_before == 2 && regex {
                regex_escaped = !regex_escaped;
            }
            prev = Some('\\');
            continue;
        }
        if is_line_terminator(c) {
            break;
        }
        if c == '\r'
            && bytes.get(i + 1) != Some(&b'\n')
            && line_starts_with_directive(&rest[i + 1..])
        {
            let next_line = &rest[i + 1..];
            let child_allow_benign = is_line_benign(&mut cached_line_benign);
            if !line_is_standalone_directive_inner(
                next_line,
                open_quote,
                depth + 1,
                budget,
                child_allow_benign,
            ) {
                return false;
            }
            break;
        }
        if c == '#' {
            let allow_benign_prose_quote = is_line_benign(&mut cached_line_benign);
            if comment_tail_closes_open_quote(
                &rest[i + 1..],
                open_quote,
                allow_benign_prose_quote,
                depth + 1,
                budget,
            ) {
                return false;
            }
            break;
        }
        if matches!(c, '"' | '\'') {
            let in_var_mode = is_secrule && tokens_before == 2;
            let opens_attached_sq = c == '\''
                && !at_token_start
                && !after_closed_quote
                && in_var_mode
                && !regex
                && item_tracker.starts_single_quoted_span(&cur_word, WordQuoteMode::Variable);
            let next = rest[i + clen..].chars().next();
            let mid_word_apostrophe = c == '\''
                && !at_token_start
                && !after_closed_quote
                && !opens_attached_sq
                && prev.is_some_and(|p| p.is_ascii_alphanumeric())
                && next.is_some_and(|n| n.is_ascii_alphanumeric())
                && (c != open_quote || is_line_benign(&mut cached_line_benign));
            if mid_word_apostrophe {
                i += clen;
                at_token_start = false;
                after_closed_quote = false;
                push_tracked_char(&mut cur_word, &mut item_tracker, c);
                if in_var_mode && regex {
                    regex_escaped = false;
                }
                prev = Some(c);
                continue;
            }
            // A stray mid-token `open_quote` (not opening any valid quoted
            // argument, e.g. `SecRuleEngine Off a'pass` or
            // `SecRule ... id:1,allow,tag:user's`) on a non-allowlisted /
            // WAF-weakening directive line fails closed so it cannot smuggle
            // past an outer wrapped `open_quote`.
            if c == open_quote
                && !at_token_start
                && !after_closed_quote
                && !opens_attached_sq
                && !is_line_benign(&mut cached_line_benign)
            {
                return false;
            }
            if c == open_quote && !allow_benign_from_parent {
                return false;
            }
            // Before opening a new quoted argument on this continuation line,
            // check if this first unescaped `open_quote` actually closes the
            // outer wrapped string (e.g. `SecRuleUpdateActionById 100 allow " # "`
            // or `SecRuleEngine Off " id:100,phase:2,deny"`), while preserving
            // legitimate standalone quoted arguments (`SecRule ARGS " #" "id:1,..."`,
            // `SecRule ARGS "\\\nfoo" "id:1,..."`).
            if c == open_quote && !saw_open_quote {
                let expected_action_pos =
                    action_arg_pos.map(|p| p + usize::from(is_secrule && saw_standalone_bang));
                let preserve_standalone_arg = at_token_start
                    && expected_action_pos.is_some()
                    && scan_balanced_quoted_arg(&rest[i..], open_quote, depth + 1, budget, false)
                        .is_some_and(|(inner, after_close)| {
                            let after_trimmed = skip_line_continuations(after_close)
                                .trim_start_matches(|ch: char| {
                                    ch.is_whitespace() && !is_line_terminator(ch) && ch != '\r'
                                });
                            let has_next_arg = !after_trimmed.is_empty()
                                && !after_trimmed.starts_with('#')
                                && !after_trimmed
                                    .starts_with(|ch: char| is_line_terminator(ch) || ch == '\r');
                            if is_secrule
                                && tokens_before < expected_action_pos.unwrap()
                                && has_next_arg
                            {
                                return true;
                            }
                            if Some(tokens_before) != expected_action_pos || has_next_arg {
                                return false;
                            }
                            let inner_trimmed = inner.trim_start_matches(|ch: char| {
                                ch.is_whitespace() && !is_line_terminator(ch) && ch != '\r'
                            });
                            if inner_trimmed.starts_with('#') {
                                return false;
                            }
                            if inner.starts_with("\\\n") || inner.starts_with("\\\r\n") {
                                return true;
                            }
                            let name_end = inner_trimmed
                                .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                                .unwrap_or(inner_trimmed.len());
                            let name = &inner_trimmed[..name_end];
                            !name.is_empty() && super::action::is_known_action_name(name)
                        });
                if !preserve_standalone_arg
                    && tail_follows_closing_outer_quote_depth(
                        &rest[i + clen..],
                        open_quote,
                        depth + 1,
                        budget,
                        false,
                        false,
                    )
                {
                    return false;
                }
            }
            if at_token_start || after_closed_quote || opens_attached_sq {
                let is_attached = c == '\'' && !at_token_start && !after_closed_quote;
                if !is_attached {
                    tokens_before += 1;
                }
                active_quote = Some((c, is_attached));
                if c == open_quote {
                    saw_open_quote = true;
                }
                if is_attached {
                    push_tracked_char(&mut cur_word, &mut item_tracker, c);
                } else {
                    cur_word.clear();
                    item_tracker.reset_at(0);
                    paren_depth = 0;
                    bracket_depth = 0;
                    regex = false;
                    regex_escaped = false;
                }
                i += clen;
                at_token_start = false;
                after_closed_quote = false;
                prev = Some(c);
                continue;
            }
            // A bare `open_quote` glued onto the end of an unquoted word (even
            // one containing `:`, e.g. `SecAction a:b)" "id:100,..."`,
            // `SecRuleUpdateActionById 101 allow,msg:x" ,chain # "`,
            // `SecRuleEngine Off" "id:100,..."`) closes the outer open quote on
            // any non-`SecRule` directive or when followed by a closing tail.
            if c == open_quote
                && (!is_secrule
                    || tail_follows_closing_outer_quote_depth(
                        &rest[i + clen..],
                        open_quote,
                        depth + 1,
                        budget,
                        false,
                        false,
                    ))
            {
                return false;
            }
            // `Lexer::read_word_with_mode` always terminates an unquoted word
            // at `"` and begins a new `QuotedString` token (e.g.
            // `SecRule REQUEST_URI"@contains /x" "id:100,..."`).
            if c == '"' {
                tokens_before += 1;
                active_quote = Some(('"', false));
                if c == open_quote {
                    saw_open_quote = true;
                }
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
                i += clen;
                at_token_start = false;
                after_closed_quote = false;
                prev = Some(c);
                continue;
            }
            i += clen;
            at_token_start = false;
            after_closed_quote = false;
            push_tracked_char(&mut cur_word, &mut item_tracker, c);
            if in_var_mode && regex {
                regex_escaped = false;
            }
            prev = Some(c);
            continue;
        }
        i += clen;
        if c.is_whitespace() {
            if is_secrule && tokens_before == 3 && cur_word == "!" {
                saw_standalone_bang = true;
            }
            at_token_start = true;
            after_closed_quote = false;
            cur_word.clear();
            item_tracker.reset_at(0);
            paren_depth = 0;
            bracket_depth = 0;
            regex = false;
            regex_escaped = false;
        } else {
            if at_token_start || after_closed_quote {
                tokens_before += 1;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
            }
            let prev_len = cur_word.len();
            push_tracked_char(&mut cur_word, &mut item_tracker, c);
            at_token_start = false;
            after_closed_quote = false;
            if is_secrule && tokens_before == 2 {
                if regex {
                    if regex_escaped {
                        regex_escaped = false;
                    } else if c == '/' {
                        let next = skip_line_continuations(&rest[i..]).chars().next();
                        if next
                            .is_none_or(|n| n.is_whitespace() || matches!(n, '|' | ',' | '"' | '#'))
                        {
                            regex = false;
                        }
                    } else if c == '|' {
                        regex = false;
                        item_tracker.reset_at(cur_word.len());
                        paren_depth = 0;
                        bracket_depth = 0;
                    }
                } else {
                    match c {
                        '/' => {
                            if !item_tracker.is_xml_xpath()
                                && item_tracker.is_collection_colon_at_end(prev_len)
                                && regex_cursor.closes_cleanly(i)
                            {
                                regex = true;
                                regex_escaped = false;
                            }
                        }
                        '(' => paren_depth = paren_depth.saturating_add(1),
                        ')' => paren_depth = paren_depth.saturating_sub(1),
                        '[' => bracket_depth = bracket_depth.saturating_add(1),
                        ']' => bracket_depth = bracket_depth.saturating_sub(1),
                        ',' if !(item_tracker.is_xml_xpath()
                            && (paren_depth > 0 || bracket_depth > 0)) =>
                        {
                            item_tracker.reset_at(cur_word.len());
                            paren_depth = 0;
                            bracket_depth = 0;
                        }
                        '|' => {
                            let keep_xml_union = item_tracker.is_xml_xpath()
                                && (paren_depth > 0
                                    || bracket_depth > 0
                                    || !starts_next_modsec_target(&rest[i..]));
                            if !keep_xml_union {
                                item_tracker.reset_at(cur_word.len());
                                paren_depth = 0;
                                bracket_depth = 0;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        prev = Some(c);
    }

    if i >= MAX_SCAN_BYTES {
        return false;
    }
    active_quote.is_none()
}

/// Amortized O(N) cursor for checking whether an opening `/` after a non-XML
/// variable collection `:` has a matching unescaped closing `/` before any
/// unquoted target terminator, followed by a target delimiter.
///
/// Scans each barrier-free segment (bounded by `|`, line terminators, or word
/// terminators when `strip_continuations` is true) at most once, avoiding
/// O(N^2) rescanning on chains of unclosed `/`-prefixed keys such as
/// `ARGS:/a,ARGS:/a,...`.
pub(super) struct RegexCloseCursor<'a> {
    source: &'a str,
    strip_continuations: bool,
    seg_start: usize,
    seg_end: usize,
    closing_slashes: Vec<usize>,
    cursor: usize,
}

impl<'a> RegexCloseCursor<'a> {
    pub(super) fn new(source: &'a str, strip_continuations: bool) -> Self {
        Self {
            source,
            strip_continuations,
            seg_start: 0,
            seg_end: 0,
            closing_slashes: Vec::new(),
            cursor: 0,
        }
    }

    pub(super) fn closes_cleanly(&mut self, after_open_slash: usize) -> bool {
        if after_open_slash >= self.source.len() {
            return false;
        }
        if after_open_slash < self.seg_start || after_open_slash >= self.seg_end {
            self.scan_segment(after_open_slash);
        }
        let mut first_body = after_open_slash;
        if self.strip_continuations {
            let skipped = skip_line_continuations(&self.source[first_body..]);
            first_body = self.source.len() - skipped.len();
        }
        while self.cursor < self.closing_slashes.len()
            && self.closing_slashes[self.cursor] <= first_body
        {
            self.cursor += 1;
        }
        self.cursor < self.closing_slashes.len()
    }

    fn scan_segment(&mut self, start: usize) {
        self.closing_slashes.clear();
        self.cursor = 0;
        self.seg_start = start;
        let bytes = self.source.as_bytes();
        let mut i = start;
        let mut escaped = false;
        while i < bytes.len() {
            if self.strip_continuations && bytes[i] == b'\\' {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                    continue;
                }
            }
            let c = self.source[i..].chars().next().unwrap();
            let clen = c.len_utf8();
            if is_line_terminator(c) {
                break;
            }
            if escaped {
                escaped = false;
                i += clen;
                continue;
            }
            if c == '\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if c == '|' {
                break;
            }
            if self.strip_continuations && (c.is_whitespace() || matches!(c, '"' | '#')) {
                break;
            }
            if c == '/' {
                let after = &self.source[i + 1..];
                let rest = if self.strip_continuations {
                    skip_line_continuations(after)
                } else {
                    after
                };
                let next = rest.chars().next();
                if next.is_none_or(|n| n.is_whitespace() || matches!(n, '|' | ',' | '"' | '#')) {
                    self.closing_slashes.push(i);
                }
            }
            i += clen;
        }
        self.seg_end = i;
    }
}

/// Whether the text immediately following an unquoted `|` inside an `XML:`
/// variable word begins a separate ModSecurity variable target (e.g.
/// `|ARGS:foo`, `| ARGS:foo`, `|\\\nARGS:foo`, `|!ARGS:x`, `|&REQUEST_HEADERS`)
/// rather than an XPath union branch (`|/b[@x='...']`, `|soap:Header`,
/// `|descendant::item`, `|xml:lang`).
pub(super) fn starts_next_modsec_target(rest: &str) -> bool {
    let mut s = skip_ws_and_line_continuations(rest);
    let mut had_prefix = false;
    loop {
        s = skip_line_continuations(s);
        if let Some(next) = s.strip_prefix('!').or_else(|| s.strip_prefix('&')) {
            had_prefix = true;
            s = next;
        } else {
            break;
        }
    }
    s = skip_line_continuations(s);
    let Some(first) = s.chars().next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let mut ident = String::new();
    while let Some(c) = {
        s = skip_line_continuations(s);
        s.chars().next()
    } {
        if c.is_ascii_alphanumeric() || c == '_' {
            ident.push(c);
            s = &s[c.len_utf8()..];
            if ident.len() > 64 {
                return false;
            }
        } else {
            break;
        }
    }
    let tail = skip_line_continuations(s);
    // XPath axes (`descendant::item`, `child::node`, `attribute::id`) use `::`.
    if let Some(after_colon) = tail.strip_prefix(':') {
        let after_colon = skip_line_continuations(after_colon);
        if after_colon.starts_with(':') {
            return false;
        }
        if super::variable::VariableName::from_str(&ident).is_none() {
            return false;
        }
        // Reserve unprefixed lowercase `xml:<NCNameStart>` (`xml:lang`,
        // `xml:space`, `xml:id`, `xml:base`) for XML namespace QNames inside
        // XPath unions (`XML://a|xml:lang`), while still splitting explicit
        // targets like `XML:/*`, `!xml:/*`, `xml:/*`, and `xml://a`.
        if !had_prefix
            && ident == "xml"
            && after_colon
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return false;
        }
        return true;
    }
    if super::variable::VariableName::from_str(&ident).is_none() {
        return false;
    }
    let after_ident = tail.chars().next();
    matches!(after_ident, None | Some('|' | ',' | '"' | '#'))
        || after_ident.is_some_and(char::is_whitespace)
}

/// Look ahead from immediately after an opening `quote` (`"` or `'`) to check
/// whether a matching closing `quote` exists on the current logical line
/// without crossing into a standalone `Sec*` / `Include` directive or `#`
/// comment on a continued line.
///
/// When `is_attached` is true (an attached `:`+`'` or XPath `'` span inside an
/// unquoted word), backslash neither escapes `'` nor continues across newlines
/// (matching `read_word_with_mode`), and a closing `'` encountered after `#`
/// must sit at a clean delimiter boundary rather than a mid-word apostrophe
/// (`# don't`).
/// Returns `None` when `quote` closes on the current logical line, or
/// `Some(scanned_len)` with the relative byte offset reached when no valid
/// closing quote exists (allowing `skip_to_end_of_line` to memoize unclosed
/// spans in `O(N)` total time).
fn quote_closes_on_logical_line_until(
    ahead: &str,
    quote: char,
    is_attached: bool,
) -> Option<usize> {
    let mut chars = ahead.char_indices().peekable();
    let mut escaped = false;
    let mut saw_hash = false;
    let mut saw_hash_before_cont = false;
    let mut crossed_cont = false;
    let mut crossed_hash_cont = false;
    let mut prev: Option<char> = None;
    while let Some((idx, c)) = chars.next() {
        if escaped {
            escaped = false;
            if c == '\n' {
                crossed_cont = true;
                let rest = chars.peek().map_or("", |&(next_idx, _)| &ahead[next_idx..]);
                let trimmed = rest.trim_start_matches(|ch: char| {
                    ch.is_whitespace() && !is_line_terminator(ch) && ch != '\r'
                });
                if saw_hash_before_cont && trimmed.starts_with('#') {
                    crossed_hash_cont = true;
                }
                if line_is_standalone_directive(trimmed, quote) {
                    return Some(idx);
                }
                prev = Some('\n');
                continue;
            }
            if c == '\r' {
                if chars.peek().is_some_and(|&(_, n)| n == '\n') {
                    chars.next();
                    crossed_cont = true;
                    let rest = chars.peek().map_or("", |&(next_idx, _)| &ahead[next_idx..]);
                    let trimmed = rest.trim_start_matches(|ch: char| {
                        ch.is_whitespace() && !is_line_terminator(ch) && ch != '\r'
                    });
                    if saw_hash_before_cont && trimmed.starts_with('#') {
                        crossed_hash_cont = true;
                    }
                    if line_is_standalone_directive(trimmed, quote) {
                        return Some(idx);
                    }
                    prev = Some('\n');
                    continue;
                }
                // Bare `\r` is never a line continuation, but it only breaks
                // the quoted string when followed by a genuinely standalone
                // directive (matching `read_quoted_string`).
                if line_starts_with_directive(&ahead[idx + 1..])
                    && line_is_standalone_directive(&ahead[idx + 1..], quote)
                {
                    return Some(idx);
                }
                prev = Some('\r');
                continue;
            }
            if is_line_terminator(c) {
                // Unicode line terminators (`U+0085`, `U+2028`, `U+2029`) are
                // never escaped by `\`.
                return Some(idx);
            }
            if !is_attached {
                prev = Some(c);
                continue;
            }
            // Attached spans (`:`+`'`, XPath `'...'`) never escape `\'`; fall
            // through and process `c` as an unescaped character.
        }
        if c == '\\' {
            escaped = true;
            prev = Some(c);
            continue;
        }
        if is_line_terminator(c)
            || (c == '\r'
                && (ahead[idx + 1..].starts_with('\n')
                    || (line_starts_with_directive(&ahead[idx + 1..])
                        && line_is_standalone_directive(&ahead[idx + 1..], quote))))
        {
            return Some(idx);
        }
        if c == quote {
            let next = chars.peek().map(|&(_, n)| n);
            if crossed_hash_cont {
                let mid_word = quote == '\''
                    && prev.is_some_and(|p| p.is_ascii_alphanumeric())
                    && next.is_some_and(|n| n.is_ascii_alphanumeric());
                if mid_word {
                    prev = Some(c);
                    continue;
                }
                if tail_follows_closing_outer_quote(&ahead[idx + c.len_utf8()..], quote) {
                    return None;
                }
                return Some(idx);
            }
            if is_attached && saw_hash {
                let after = &ahead[idx + c.len_utf8()..];
                let clean_delim = next
                    .is_none_or(|n| n.is_whitespace() || matches!(n, ',' | '|' | ']' | ')' | '#'))
                    || after.starts_with("\\\n")
                    || after.starts_with("\\\r\n");
                let mid_word = prev.is_some_and(|p| p.is_ascii_alphanumeric())
                    && next.is_some_and(|n| n.is_ascii_alphanumeric());
                if mid_word || !clean_delim {
                    return Some(idx);
                }
            }
            return None;
        }
        if c == '#' {
            saw_hash = true;
            if !crossed_cont {
                saw_hash_before_cont = true;
            }
        }
        prev = Some(c);
    }
    Some(ahead.len())
}

/// Whether ModSecurity v3 accepts `c` between tokens or as part of a line
/// end. Its scanner knows space and tab as whitespace and `\n` or `\r\n` as a
/// line end, nothing else.
fn is_modsecurity_separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Lexer for ModSecurity configuration.
pub struct Lexer<'a> {
    source: &'a str,
    /// Bytes of `source` consumed.
    offset: usize,
    input: Peekable<Chars<'a>>,
    line: usize,
    column: usize,
    at_line_start: bool,
    at_logical_line_start: bool,
    logical_line_tokens: u32,
    line_directive_is_secrule: bool,
    /// Separators ModSecurity v3 rejects that have been warned about, so
    /// that each one is reported once per input.
    reported_separators: Vec<char>,
}

impl<'a> Lexer<'a> {
    /// Create a new lexer for the given input.
    pub fn new(input: &'a str) -> Self {
        Self {
            source: input,
            offset: 0,
            input: input.chars().peekable(),
            line: 1,
            column: 1,
            at_line_start: true,
            at_logical_line_start: true,
            logical_line_tokens: 0,
            line_directive_is_secrule: false,
            reported_separators: Vec::new(),
        }
    }

    /// Whether the lexer is currently positioned at the start of a new logical
    /// line (not merely after a `\`+newline continuation).
    pub(super) fn is_at_logical_line_start(&self) -> bool {
        self.at_logical_line_start
    }

    /// Read a directive whose full argument is one literal, including unquoted spaces.
    pub(super) fn remaining_argument(&mut self) -> String {
        let mut text = String::new();
        let mut continued = false;
        loop {
            let mut line = String::new();
            while self.peek().is_some_and(|ch| !is_line_terminator(ch)) {
                if self.is_bare_cr_before_directive() {
                    break;
                }
                line.push(self.advance().unwrap());
            }
            let line = line.trim();
            if continued && line.is_empty() {
                // Nothing was continued: the directive ends at the blank line.
                break;
            }
            if !continued || !line.starts_with('#') {
                if let Some(prefix) = line.strip_suffix('\\') {
                    // Only `\n` (or `\r\n`, where `\r` was already trimmed) is
                    // a valid line continuation, and never cross into a
                    // standalone ModSecurity directive on the next line.
                    if self.peek() == Some('\n')
                        && !(line_starts_with_directive(&self.source[self.offset + 1..])
                            && logical_directive_is_recoverable(&self.source[self.offset + 1..]))
                    {
                        text.push_str(prefix);
                        continued = true;
                    } else {
                        text.push_str(line);
                        break;
                    }
                } else {
                    text.push_str(line);
                    break;
                }
            } else if self.peek() != Some('\n')
                || (line_starts_with_directive(&self.source[self.offset + 1..])
                    && logical_directive_is_recoverable(&self.source[self.offset + 1..]))
            {
                break;
            }
            if self.is_bare_cr_before_directive() || self.advance().is_none() {
                break;
            }
        }
        let text = text.trim();
        ['"', '\'']
            .into_iter()
            .find_map(|quote| text.strip_prefix(quote)?.strip_suffix(quote))
            .unwrap_or(text)
            .to_owned()
    }

    /// Read a `SecDataset` argument as Coraza reads it (`internal/seclang`):
    /// a name, then the entries. A line ending in a backtick opens a block
    /// that the next line starting with one closes; the lines between, blank
    /// ones and `#` comments left out, are the entries, each trimmed of ASCII
    /// white space. Without a block the rest of the line is the one entry.
    /// `None` for a block left open; an empty name when there is no entry
    /// part at all.
    pub(super) fn dataset_argument(&mut self) -> Option<(String, Vec<String>)> {
        let mut line = String::new();
        while self.peek().is_some_and(|ch| !is_line_terminator(ch)) {
            if self.is_bare_cr_before_directive() {
                break;
            }
            line.push(self.advance().unwrap());
        }
        let mut text = line.trim().to_owned();
        if text.ends_with('`') {
            let mut closed = false;
            while !self.is_bare_cr_before_directive() && self.advance().is_some() {
                let mut raw = String::new();
                while self.peek().is_some_and(|ch| !is_line_terminator(ch)) {
                    if self.is_bare_cr_before_directive() {
                        break;
                    }
                    raw.push(self.advance().unwrap());
                }
                let inner = raw.trim_matches(|c: char| c.is_ascii_whitespace());
                if inner.starts_with('`') {
                    text.push_str(raw.trim());
                    closed = true;
                    break;
                }
                if !inner.is_empty() && !inner.starts_with('#') {
                    text.push_str(inner);
                    text.push('\n');
                }
            }
            if !closed {
                return None;
            }
        }
        let Some((name, data)) = text.split_once(' ') else {
            return Some((String::new(), Vec::new()));
        };
        let entries = data
            .trim_matches(|c: char| c.is_ascii_whitespace())
            .trim_matches('`')
            .split('\n')
            .map(|entry| entry.trim_matches(|c: char| c.is_ascii_whitespace()))
            .filter(|entry| !entry.is_empty() && !entry.starts_with('#'))
            .map(str::to_owned)
            .collect();
        Some((name.to_owned(), entries))
    }

    /// How many bytes of the input have been read.
    pub(super) fn offset(&self) -> usize {
        self.offset
    }

    /// The input read from `start` (an [`offset`](Self::offset)) on.
    pub(super) fn read_since(&self, start: usize) -> &'a str {
        &self.source[start..self.offset]
    }

    /// Peek at the next character without consuming it.
    pub fn peek(&mut self) -> Option<char> {
        self.input.peek().copied()
    }

    /// Whether the lexer is currently positioned at a bare `\r` (not `\r\n`)
    /// immediately followed by a recoverable standalone ModSecurity directive.
    #[inline]
    fn is_bare_cr_before_directive(&self) -> bool {
        self.source.as_bytes().get(self.offset) == Some(&b'\r')
            && self.source.as_bytes().get(self.offset + 1) != Some(&b'\n')
            && line_starts_with_directive(&self.source[self.offset + 1..])
            && logical_directive_is_recoverable(&self.source[self.offset + 1..])
    }

    /// Consume the next character.
    fn advance(&mut self) -> Option<char> {
        let c = self.input.next();
        if let Some(ch) = c {
            self.offset += ch.len_utf8();
            if is_line_terminator(ch) {
                self.line += 1;
                self.column = 1;
                self.at_line_start = true;
                self.at_logical_line_start = true;
            } else {
                self.column += 1;
                if !ch.is_whitespace() {
                    self.at_line_start = false;
                    self.at_logical_line_start = false;
                }
            }
        }
        c
    }

    /// Consume a character that separates tokens or ends a line. One that
    /// ModSecurity v3 does not accept there is reported, at its first
    /// occurrence, so that a configuration which only loads here does not
    /// pass silently.
    fn advance_separator(&mut self) {
        let (line, column) = (self.line, self.column);
        if let Some(c) = self.advance() {
            if !is_modsecurity_separator(c) && !self.reported_separators.contains(&c) {
                self.reported_separators.push(c);
                tracing::warn!(
                    line,
                    column,
                    character = %format_args!("U+{:04X}", u32::from(c)),
                    "ModSecurity v3 does not accept this character as whitespace or a line end; \
                     further occurrences are not reported"
                );
            }
        }
    }

    /// Skip whitespace (but not newlines), including backslash-newline continuations.
    pub fn skip_whitespace(&mut self) {
        self.skip_whitespace_inner(false);
    }

    fn skip_whitespace_inner(&mut self, top_level: bool) {
        let can_break = |after: &str| {
            if top_level {
                logical_directive_is_top_level_recoverable(after)
            } else {
                logical_directive_is_recoverable(after)
            }
        };
        loop {
            match self.peek() {
                // Every whitespace character read_word stops at, '\r' and
                // form feed included, has to be consumed here: otherwise the
                // token stream ends at it and silently drops every directive
                // after it. Line terminators (and bare `\r` immediately
                // preceding a standalone directive) are left for next_token.
                Some(c)
                    if c.is_whitespace()
                        && !is_line_terminator(c)
                        && !(c == '\r' && self.is_bare_cr_before_directive()) =>
                {
                    self.advance_separator();
                }
                Some('\\') => {
                    // Check for line continuation; preserve BOTH `at_line_start`
                    // and `at_logical_line_start` because a consumed `\`+newline
                    // continues the SAME logical line and must never allow a
                    // non-recoverable directive on the next physical line to
                    // emit `TokenKind::Directive`.
                    // When mid-line (`!at_logical_line_start`):
                    // - inside directive arguments (`!top_level`), break before
                    //   `\n` only for recoverable standalone directives;
                    // - at top level between completed directives (`top_level`),
                    //   also recognize non-weakening, non-state-mutating
                    //   `SecAction` across trailing stray backslashes (#128).
                    let mut chars = self.input.clone();
                    chars.next(); // consume the backslash
                    if chars.peek() == Some(&'\n') {
                        let after = &self.source[self.offset + 2..];
                        if !self.at_logical_line_start
                            && line_starts_with_directive(after)
                            && can_break(after)
                        {
                            self.advance(); // consume backslash, leave \n
                            break;
                        }
                        let saved_line_start = self.at_line_start;
                        let saved_logical = self.at_logical_line_start;
                        self.advance(); // consume backslash
                        self.advance(); // consume newline
                        self.at_line_start = saved_line_start;
                        self.at_logical_line_start = saved_logical;
                    } else if chars.peek() == Some(&'\r') {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            let after = &self.source[self.offset + 3..];
                            if !self.at_logical_line_start
                                && line_starts_with_directive(after)
                                && can_break(after)
                            {
                                self.advance(); // consume backslash
                                self.advance(); // consume \r, leave \n
                                break;
                            }
                            let saved_line_start = self.at_line_start;
                            let saved_logical = self.at_logical_line_start;
                            self.advance(); // consume backslash
                            self.advance(); // consume \r
                            self.advance(); // consume \n
                            self.at_line_start = saved_line_start;
                            self.at_logical_line_start = saved_logical;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    /// Skip whitespace including newlines.
    ///
    /// Part of the tokenizer's API; no directive parser needs it yet.
    #[allow(dead_code)]
    fn skip_all_whitespace(&mut self) {
        while let Some(&c) = self.input.peek() {
            if c.is_whitespace() {
                self.advance();
            } else {
                break;
            }
        }
    }

    /// Get the next token using default variable-aware unquoted word rules.
    pub fn next_token(&mut self) -> Option<Token> {
        self.next_token_internal(WordQuoteMode::Variable, false)
    }

    /// Get the next top-level token between directives in `Parser::parse_input`.
    ///
    /// Unlike `next_token` / `next_token_with_mode` (used while parsing a
    /// directive's arguments), a trailing `\`+newline after an already-completed
    /// directive also recognizes non-weakening `SecAction` on the next line
    /// without allowing `SecRuleEngine Off` or weakening/mutating directives.
    pub(super) fn next_top_level_token(&mut self) -> Option<Token> {
        self.next_token_internal(WordQuoteMode::Variable, true)
    }

    /// Get the next token with explicit grammar-position single-quote rules
    /// for unquoted words in directive argument positions.
    pub(super) fn next_token_with_mode(&mut self, mode: WordQuoteMode) -> Option<Token> {
        self.next_token_internal(mode, false)
    }

    fn next_token_internal(&mut self, mode: WordQuoteMode, top_level: bool) -> Option<Token> {
        loop {
            self.skip_whitespace_inner(top_level);
            if self.at_logical_line_start {
                self.logical_line_tokens = 0;
                self.line_directive_is_secrule = false;
            }

            let line = self.line;
            let column = self.column;

            match self.peek()? {
                c if is_line_terminator(c) => {
                    self.advance_separator();
                    return Some(Token {
                        kind: TokenKind::Newline,
                        line,
                        column,
                    });
                }
                '\r' if self.is_bare_cr_before_directive() => {
                    self.advance_separator();
                    self.line += 1;
                    self.column = 1;
                    self.at_line_start = true;
                    self.at_logical_line_start = true;
                    return Some(Token {
                        kind: TokenKind::Newline,
                        line,
                        column,
                    });
                }
                '#' => {
                    // Comment - skip to end of line. As v3's scanner, a
                    // line-start commented-out directive (`#SecAction \`,
                    // `# SecRule ARGS \`: `Sec` + uppercase after `#` and any
                    // blanks at line start) continues over trailing-backslash
                    // lines, as CRS 2's setup file comments out whole directives.
                    let directive = is_continued_sec_comment(
                        self.at_line_start,
                        &self.source[self.offset + 1..],
                    );
                    let mut last = '#';
                    while let Some(c) = self.peek() {
                        if is_line_terminator(c) {
                            self.advance_separator();
                            if directive && last == '\\' {
                                last = c;
                                continue;
                            }
                            break;
                        }
                        if c == '\r' && self.source[self.offset + 1..].starts_with('\n') {
                            self.advance();
                            continue;
                        }
                        last = c;
                        self.advance();
                    }
                    return Some(Token {
                        kind: TokenKind::Comment,
                        line,
                        column,
                    });
                }
                '"' | '\'' => {
                    let in_secrule_first_arg =
                        self.line_directive_is_secrule && self.logical_line_tokens == 1;
                    let quote = self.advance().unwrap();
                    let kind = match self.read_quoted_string(quote, in_secrule_first_arg) {
                        Some(s) => TokenKind::QuotedString(s),
                        None => TokenKind::UnterminatedString(quote),
                    };
                    self.logical_line_tokens = self.logical_line_tokens.saturating_add(1);
                    return Some(Token { kind, line, column });
                }
                '\\' if !self.backslash_starts_word() => {
                    // skip_whitespace has consumed every line continuation, so
                    // this backslash run is stray. Advance past the entire
                    // contiguous run in one step (leaving the final `\` if it
                    // introduces `\`+LF / `\`+CRLF for skip_whitespace) so long
                    // runs stay O(N) instead of O(N^2).
                    tracing::warn!(line, column, "ignoring stray backslash");
                    let run = self.source[self.offset..]
                        .bytes()
                        .take_while(|&b| b == b'\\')
                        .count();
                    let after = &self.source[self.offset + run..];
                    let consume =
                        if run > 1 && (after.starts_with('\n') || after.starts_with("\r\n")) {
                            run - 1
                        } else {
                            run
                        };
                    for _ in 0..consume {
                        self.advance();
                    }
                    continue;
                }
                _ => {
                    // Only recognize a directive keyword at a true logical line
                    // start, never after a consumed `\`+newline continuation.
                    let was_at_logical_line_start = self.at_logical_line_start;
                    let word = self.read_word_with_mode(if was_at_logical_line_start {
                        WordQuoteMode::None
                    } else {
                        mode
                    });
                    if word.is_empty() {
                        return None;
                    }

                    // Check if this is a directive (at logical start of line, starts with Sec or Include)
                    let lower = word.to_ascii_lowercase();
                    let kind = if was_at_logical_line_start
                        && (lower.starts_with("sec") || lower == "include")
                    {
                        self.line_directive_is_secrule = lower == "secrule";
                        TokenKind::Directive(word)
                    } else {
                        TokenKind::Word(word)
                    };
                    self.logical_line_tokens = self.logical_line_tokens.saturating_add(1);

                    return Some(Token { kind, line, column });
                }
            }
        }
    }

    /// Whether the backslashes at the current position lead into a word, as
    /// in `\\server\share`, rather than standing alone before whitespace, a
    /// quote, a comment or the end of input.
    fn backslash_starts_word(&self) -> bool {
        self.input
            .clone()
            .find(|&c| c != '\\')
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '#'))
    }

    /// Consume a `\r` that directly precedes `\n`, so a CRLF line ending is
    /// treated like LF wherever a line continuation is recognised.
    fn skip_cr_before_lf(&mut self) {
        if self.input.peek() == Some(&'\r') {
            let mut ahead = self.input.clone();
            ahead.next();
            if ahead.peek() == Some(&'\n') {
                self.advance();
            }
        }
    }

    /// Read a quoted string, handling `\`+newline line continuations. Returns
    /// `None` if an unescaped line terminator, standalone directive after a
    /// continuation, or EOF is reached before the matching closing quote
    /// (leaving the line terminator unconsumed so the next directive stays
    /// intact).
    fn read_quoted_string(&mut self, quote: char, in_secrule_first_arg: bool) -> Option<String> {
        let mut s = String::new();
        let mut escaped = false;
        let mut closed = false;

        while let Some(c) = self.peek() {
            if !escaped {
                if is_line_terminator(c) {
                    break;
                }
                if c == '\r'
                    && (self.source[self.offset + 1..].starts_with('\n')
                        || line_is_standalone_directive_with_ctx(
                            &self.source[self.offset + 1..],
                            quote,
                            in_secrule_first_arg,
                        ))
                {
                    break;
                }
            } else if c == '\n' {
                if line_is_standalone_directive_with_ctx(
                    &self.source[self.offset + 1..],
                    quote,
                    in_secrule_first_arg,
                ) {
                    break;
                }
            } else if c == '\r' {
                if self.source[self.offset + 1..].starts_with('\n') {
                    if line_is_standalone_directive_with_ctx(
                        &self.source[self.offset + 2..],
                        quote,
                        in_secrule_first_arg,
                    ) {
                        self.advance(); // consume \r, leave \n unconsumed
                        break;
                    }
                } else if line_is_standalone_directive_with_ctx(
                    &self.source[self.offset + 1..],
                    quote,
                    in_secrule_first_arg,
                ) {
                    // Bare `\r` before a standalone directive: leave it
                    // unconsumed so recovery stops before the directive.
                    break;
                }
            } else if is_line_terminator(c) {
                // Unicode line terminators (`U+0085`, `U+2028`, `U+2029`) are
                // never escaped by `\`; leave unconsumed for line recovery.
                break;
            }
            self.advance();
            if escaped {
                match c {
                    '\n' => {
                        // Line continuation inside quoted string - skip newline and leading whitespace
                        self.at_line_start = false;
                        self.at_logical_line_start = false;
                        while self.peek().map(|c| c == ' ' || c == '\t').unwrap_or(false) {
                            self.advance();
                        }
                    }
                    '\r' => {
                        // Handle Windows CRLF line endings; a bare `\r` not
                        // followed by `\n` (and not starting a standalone
                        // directive) is literal escaped content inside the string.
                        if self.peek() == Some('\n') {
                            self.advance();
                            self.at_line_start = false;
                            self.at_logical_line_start = false;
                            // Skip leading whitespace
                            while self.peek().map(|c| c == ' ' || c == '\t').unwrap_or(false) {
                                self.advance();
                            }
                        } else {
                            s.push('\\');
                            s.push('\r');
                        }
                    }
                    'n' => s.push('\n'),
                    't' => s.push('\t'),
                    'r' => s.push('\r'),
                    '\\' => s.push('\\'),
                    '"' => s.push('"'),
                    '\'' => s.push('\''),
                    _ => {
                        s.push('\\');
                        s.push(c);
                    }
                }
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                closed = true;
                break;
            } else {
                s.push(c);
            }
        }

        closed.then_some(s)
    }

    /// Raw line-oriented recovery skip: advances to the next unescaped line
    /// terminator (respecting `\`+LF / `\`+CRLF continuations, tracking both
    /// `"` and `'` strings only when they open cleanly and close safely on the
    /// logical line, and stopping at `#` comments outside quotes) so an
    /// unmatched `"` or `'` on a broken rule line can never swallow subsequent
    /// standalone directives.
    pub(super) fn skip_to_end_of_line(&mut self) {
        if self.at_logical_line_start {
            return;
        }
        let prev_char = self.source[..self.offset].chars().next_back();
        let mut at_token_start = prev_char.is_none_or(char::is_whitespace);
        let mut after_closed_quote = matches!(prev_char, Some('"' | '\''));
        let mut seen_colon_in_item = !at_token_start && prev_char == Some(':');
        let mut prev_was_first_colon = prev_char == Some(':');
        let mut cur_word = String::new();
        let mut item_tracker = WordItemTracker::default();
        let mut paren_depth = 0u32;
        let mut bracket_depth = 0u32;
        let mut regex = false;
        let mut regex_escaped = false;
        let mut regex_cursor = RegexCloseCursor::new(self.source, true);
        // `(quote_char, is_attached)`: attached `:`+`'` and XPath `'` spans
        // never escape `\'`, whereas double-quoted strings always use
        // `read_quoted_string` rules (`is_attached = false`).
        let mut in_quote: Option<(char, bool)> = None;
        // Per-mode unclosed-tail watermarks keeping `skip_to_end_of_line`
        // strictly `O(N)` on lines containing thousands of `\"` / `\'` escapes.
        let mut no_close_dq_until = 0usize;
        let mut no_close_sq_until = 0usize;
        let mut no_close_attached_sq_until = 0usize;
        while let Some(c) = self.peek() {
            if is_line_terminator(c) {
                self.advance_separator();
                break;
            }
            if self.is_bare_cr_before_directive()
                && in_quote.is_none_or(|(q, _)| {
                    line_is_standalone_directive(&self.source[self.offset + 1..], q)
                })
            {
                self.advance_separator();
                self.line += 1;
                self.column = 1;
                self.at_line_start = true;
                self.at_logical_line_start = true;
                break;
            }
            if let Some((q, is_attached)) = in_quote {
                if c == '\\' {
                    if self.source[self.offset + 1..].starts_with('\n')
                        || self.source[self.offset + 1..].starts_with("\r\n")
                    {
                        self.advance();
                        self.skip_cr_before_lf();
                        if self.peek() == Some('\n') {
                            if line_is_standalone_directive(&self.source[self.offset + 1..], q) {
                                self.advance_separator();
                                break;
                            }
                            let saved_line_start = self.at_line_start;
                            let saved_logical = self.at_logical_line_start;
                            self.advance();
                            self.at_line_start = saved_line_start;
                            self.at_logical_line_start = saved_logical;
                        }
                        continue;
                    }
                    self.advance();
                    if !is_attached {
                        match self.peek() {
                            Some('\r')
                                if !self.source[self.offset + 1..].starts_with('\n')
                                    && !line_is_standalone_directive(
                                        &self.source[self.offset + 1..],
                                        q,
                                    ) =>
                            {
                                self.advance();
                            }
                            Some(next) if !is_line_terminator(next) && next != '\r' => {
                                self.advance();
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
                self.advance();
                if is_attached {
                    push_tracked_char(&mut cur_word, &mut item_tracker, c);
                }
                if c == q {
                    in_quote = None;
                    at_token_start = false;
                    after_closed_quote = !is_attached;
                    prev_was_first_colon = false;
                }
                continue;
            }
            if c == '\\' {
                if (at_token_start || after_closed_quote)
                    && !self.source[self.offset + 1..].starts_with('\n')
                    && !self.source[self.offset + 1..].starts_with("\r\n")
                    && !self.backslash_starts_word()
                {
                    let run = self.source[self.offset..]
                        .bytes()
                        .take_while(|&b| b == b'\\')
                        .count();
                    let after = &self.source[self.offset + run..];
                    let consume =
                        if run > 1 && (after.starts_with('\n') || after.starts_with("\r\n")) {
                            run - 1
                        } else {
                            run
                        };
                    for _ in 0..consume {
                        self.advance();
                    }
                    at_token_start = true;
                    after_closed_quote = false;
                    seen_colon_in_item = false;
                    prev_was_first_colon = false;
                    cur_word.clear();
                    item_tracker.reset_at(0);
                    paren_depth = 0;
                    bracket_depth = 0;
                    regex = false;
                    regex_escaped = false;
                    continue;
                }
                self.advance();
                self.skip_cr_before_lf();
                if self.peek() == Some('\n') {
                    let saved_line_start = self.at_line_start;
                    let saved_logical = self.at_logical_line_start;
                    self.advance();
                    // Never follow a broken line's trailing `\`+newline into a
                    // recoverable standalone `Sec*` directive on the next line.
                    if line_starts_with_directive(&self.source[self.offset..])
                        && logical_directive_is_recoverable(&self.source[self.offset..])
                    {
                        break;
                    }
                    self.at_line_start = saved_line_start;
                    self.at_logical_line_start = saved_logical;
                    if at_token_start || after_closed_quote {
                        at_token_start = true;
                        after_closed_quote = false;
                        seen_colon_in_item = false;
                        prev_was_first_colon = false;
                        cur_word.clear();
                        item_tracker.reset_at(0);
                        paren_depth = 0;
                        bracket_depth = 0;
                        regex = false;
                        regex_escaped = false;
                    }
                    continue;
                }
                at_token_start = false;
                after_closed_quote = false;
                prev_was_first_colon = false;
                push_tracked_char(&mut cur_word, &mut item_tracker, '\\');
                if regex {
                    regex_escaped = !regex_escaped;
                }
                continue;
            }
            if c == '#' {
                let directive =
                    is_continued_sec_comment(self.at_line_start, &self.source[self.offset + 1..]);
                let mut last = '#';
                while let Some(ch) = self.peek() {
                    if is_line_terminator(ch) {
                        self.advance_separator();
                        if directive && last == '\\' {
                            last = ch;
                            continue;
                        }
                        break;
                    }
                    if ch == '\r' && self.source[self.offset + 1..].starts_with('\n') {
                        self.advance();
                        continue;
                    }
                    last = ch;
                    self.advance();
                }
                break;
            }
            if c == '"' {
                // `Lexer::read_word_with_mode` always stops at `"` and begins
                // a standalone `QuotedString` token (`is_attached = false`),
                // even mid-word (`BAD_VAR"@rx a#\`) or adjacent (`"@rx a""id:..."`).
                self.advance();
                if self.offset >= no_close_dq_until {
                    match quote_closes_on_logical_line_until(
                        &self.source[self.offset..],
                        '"',
                        false,
                    ) {
                        None => in_quote = Some(('"', false)),
                        Some(rel_end) => {
                            no_close_dq_until = self.offset.saturating_add(rel_end);
                        }
                    }
                }
                at_token_start = false;
                after_closed_quote = false;
                prev_was_first_colon = false;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
                continue;
            }
            if c == '\'' {
                if regex {
                    self.advance();
                    push_tracked_char(&mut cur_word, &mut item_tracker, '\'');
                    regex_escaped = false;
                    at_token_start = false;
                    after_closed_quote = false;
                    prev_was_first_colon = false;
                    continue;
                }
                let opens_xml_quote = !at_token_start
                    && !after_closed_quote
                    && item_tracker.starts_single_quoted_span(&cur_word, WordQuoteMode::Variable);
                if at_token_start || after_closed_quote || prev_was_first_colon || opens_xml_quote {
                    let is_attached = !at_token_start && !after_closed_quote;
                    self.advance();
                    if is_attached {
                        push_tracked_char(&mut cur_word, &mut item_tracker, '\'');
                    } else {
                        cur_word.clear();
                        item_tracker.reset_at(0);
                        paren_depth = 0;
                        bracket_depth = 0;
                        regex = false;
                        regex_escaped = false;
                    }
                    let watermark = if is_attached {
                        &mut no_close_attached_sq_until
                    } else {
                        &mut no_close_sq_until
                    };
                    if self.offset >= *watermark {
                        match quote_closes_on_logical_line_until(
                            &self.source[self.offset..],
                            '\'',
                            is_attached,
                        ) {
                            None => in_quote = Some(('\'', is_attached)),
                            Some(rel_end) => {
                                *watermark = self.offset.saturating_add(rel_end);
                            }
                        }
                    }
                    at_token_start = false;
                    after_closed_quote = false;
                    prev_was_first_colon = false;
                    continue;
                }
            }
            self.advance();
            after_closed_quote = false;
            if c.is_whitespace() {
                at_token_start = true;
                seen_colon_in_item = false;
                prev_was_first_colon = false;
                cur_word.clear();
                item_tracker.reset_at(0);
                paren_depth = 0;
                bracket_depth = 0;
                regex = false;
                regex_escaped = false;
            } else {
                let prev_len = cur_word.len();
                push_tracked_char(&mut cur_word, &mut item_tracker, c);
                if regex {
                    at_token_start = false;
                    prev_was_first_colon = false;
                    if regex_escaped {
                        regex_escaped = false;
                    } else if c == '/' {
                        let next = skip_line_continuations(&self.source[self.offset..])
                            .chars()
                            .next();
                        if next
                            .is_none_or(|n| n.is_whitespace() || matches!(n, '|' | ',' | '"' | '#'))
                        {
                            regex = false;
                        }
                    } else if c == '|' {
                        regex = false;
                        seen_colon_in_item = false;
                        item_tracker.reset_at(cur_word.len());
                        paren_depth = 0;
                        bracket_depth = 0;
                    }
                } else {
                    match c {
                        '/' => {
                            if !item_tracker.is_xml_xpath()
                                && item_tracker.is_collection_colon_at_end(prev_len)
                                && regex_cursor.closes_cleanly(self.offset)
                            {
                                regex = true;
                                regex_escaped = false;
                            }
                            at_token_start = false;
                            prev_was_first_colon = false;
                        }
                        '(' => {
                            paren_depth = paren_depth.saturating_add(1);
                            at_token_start = false;
                            prev_was_first_colon = false;
                        }
                        ')' => {
                            paren_depth = paren_depth.saturating_sub(1);
                            at_token_start = false;
                            prev_was_first_colon = false;
                        }
                        '[' => {
                            bracket_depth = bracket_depth.saturating_add(1);
                            at_token_start = false;
                            prev_was_first_colon = false;
                        }
                        ']' => {
                            bracket_depth = bracket_depth.saturating_sub(1);
                            at_token_start = false;
                            prev_was_first_colon = false;
                        }
                        ',' if !(item_tracker.is_xml_xpath()
                            && (paren_depth > 0 || bracket_depth > 0)) =>
                        {
                            at_token_start = false;
                            seen_colon_in_item = false;
                            prev_was_first_colon = false;
                            item_tracker.reset_at(cur_word.len());
                            paren_depth = 0;
                            bracket_depth = 0;
                        }
                        '|' => {
                            let keep_xml_union = item_tracker.is_xml_xpath()
                                && (paren_depth > 0
                                    || bracket_depth > 0
                                    || !starts_next_modsec_target(&self.source[self.offset..]));
                            at_token_start = false;
                            prev_was_first_colon = false;
                            if !keep_xml_union {
                                seen_colon_in_item = false;
                                item_tracker.reset_at(cur_word.len());
                                paren_depth = 0;
                                bracket_depth = 0;
                            }
                        }
                        ':' if !seen_colon_in_item => {
                            at_token_start = false;
                            seen_colon_in_item = true;
                            prev_was_first_colon = true;
                        }
                        _ => {
                            at_token_start = false;
                            prev_was_first_colon = false;
                        }
                    }
                }
            }
        }
    }

    /// Read an unquoted word, handling backslash-newline continuation and
    /// position-aware attached single-quoted spans.
    fn read_word_with_mode(&mut self, mode: WordQuoteMode) -> String {
        let mut s = String::new();
        let mut item_tracker = WordItemTracker::default();
        let mut paren_depth = 0u32;
        let mut bracket_depth = 0u32;
        let mut regex = false;
        let mut regex_escaped = false;
        let mut regex_cursor = RegexCloseCursor::new(self.source, true);

        while let Some(&c) = self.input.peek() {
            if c == '\\' {
                // Check for line continuation
                let saved = self.at_line_start;
                let saved_logical = self.at_logical_line_start;
                self.advance();
                self.skip_cr_before_lf();
                if self.peek() == Some('\n') {
                    if line_starts_with_directive(&self.source[self.offset + 1..])
                        && logical_directive_is_recoverable(&self.source[self.offset + 1..])
                    {
                        // Leave `\n` unconsumed so the following recoverable
                        // directive starts cleanly on its own logical line.
                        break;
                    }
                    self.advance();
                    self.at_line_start = saved;
                    self.at_logical_line_start = saved_logical;
                    // Continue reading on next line
                    continue;
                } else {
                    // Not a line continuation, include the backslash
                    push_tracked_char(&mut s, &mut item_tracker, '\\');
                    if mode == WordQuoteMode::Variable && regex {
                        regex_escaped = !regex_escaped;
                    }
                    continue;
                }
            }
            if c == '\'' {
                if !(mode == WordQuoteMode::Variable && regex)
                    && item_tracker.starts_single_quoted_span(&s, mode)
                {
                    // A quoted collection key (`ARGS:'/^(a|b)$/'`), XPath
                    // predicate (`XML:/r/a[@b='c']`, `XML://*[contains(.,'a b')]`),
                    // or unquoted action value (`msg:'a b'`) is part of the
                    // word, quotes and all, as v3's scanner reads it. It ends
                    // at the line's end if the quote is not closed, which the
                    // downstream parser refuses.
                    push_tracked_char(&mut s, &mut item_tracker, c);
                    self.advance();
                    let mut broke_on_cont = false;
                    while let Some(&c) = self.input.peek() {
                        if is_line_terminator(c)
                            || (self.is_bare_cr_before_directive()
                                && line_is_standalone_directive(
                                    &self.source[self.offset + 1..],
                                    '\'',
                                ))
                        {
                            break;
                        }
                        if c == '\\' {
                            let rest = &self.source[self.offset + 1..];
                            let cont_len = if rest.starts_with('\n') {
                                Some(2)
                            } else if rest.starts_with("\r\n") {
                                Some(3)
                            } else {
                                None
                            };
                            if let Some(clen) = cont_len {
                                let after_cont = &self.source[self.offset + clen..];
                                if line_starts_with_directive(after_cont)
                                    && line_is_standalone_directive(after_cont, '\'')
                                {
                                    broke_on_cont = true;
                                    break;
                                }
                                let saved = self.at_line_start;
                                let saved_logical = self.at_logical_line_start;
                                self.advance(); // consume `\`
                                self.skip_cr_before_lf();
                                self.advance(); // consume `\n`
                                self.at_line_start = saved;
                                self.at_logical_line_start = saved_logical;
                                continue;
                            }
                        }
                        push_tracked_char(&mut s, &mut item_tracker, c);
                        self.advance();
                        if c == '\'' {
                            break;
                        }
                    }
                    if broke_on_cont {
                        break;
                    }
                } else {
                    // A bare apostrophe inside an unquoted token (e.g.
                    // `ARGS:foo='`, `ARGS:/a{1,2}b:'/`, `setvar:tx.a='1`,
                    // `http://internal/?k='`, `tag:don't`, or `ARGS'bad`) is a
                    // literal character and never opens a single-quoted span or
                    // splits into a standalone quoted token.
                    push_tracked_char(&mut s, &mut item_tracker, c);
                    self.advance();
                    if mode == WordQuoteMode::Variable && regex {
                        regex_escaped = false;
                    }
                }
                continue;
            }
            if c.is_whitespace() || c == '"' || c == '#' {
                break;
            }
            let prev_len = s.len();
            push_tracked_char(&mut s, &mut item_tracker, c);
            self.advance();
            match mode {
                WordQuoteMode::Variable => {
                    if regex {
                        if regex_escaped {
                            regex_escaped = false;
                        } else if c == '/' {
                            let next = skip_line_continuations(&self.source[self.offset..])
                                .chars()
                                .next();
                            if next.is_none_or(|n| {
                                n.is_whitespace() || matches!(n, '|' | ',' | '"' | '#')
                            }) {
                                regex = false;
                            }
                        } else if c == '|' {
                            regex = false;
                            item_tracker.reset_at(s.len());
                            paren_depth = 0;
                            bracket_depth = 0;
                        }
                    } else {
                        match c {
                            '/' => {
                                if !item_tracker.is_xml_xpath()
                                    && item_tracker.is_collection_colon_at_end(prev_len)
                                    && regex_cursor.closes_cleanly(self.offset)
                                {
                                    regex = true;
                                    regex_escaped = false;
                                }
                            }
                            '(' => paren_depth = paren_depth.saturating_add(1),
                            ')' => paren_depth = paren_depth.saturating_sub(1),
                            '[' => bracket_depth = bracket_depth.saturating_add(1),
                            ']' => bracket_depth = bracket_depth.saturating_sub(1),
                            ',' if !(item_tracker.is_xml_xpath()
                                && (paren_depth > 0 || bracket_depth > 0)) =>
                            {
                                item_tracker.reset_at(s.len());
                                paren_depth = 0;
                                bracket_depth = 0;
                            }
                            '|' => {
                                let keep_xml_union = item_tracker.is_xml_xpath()
                                    && (paren_depth > 0
                                        || bracket_depth > 0
                                        || !starts_next_modsec_target(&self.source[self.offset..]));
                                if !keep_xml_union {
                                    item_tracker.reset_at(s.len());
                                    paren_depth = 0;
                                    bracket_depth = 0;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                WordQuoteMode::ActionList => {
                    if c == ',' {
                        item_tracker.reset_at(s.len());
                    }
                }
                WordQuoteMode::None => {}
            }
        }

        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lex_directive() {
        let mut lexer = Lexer::new("SecRule");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
    }

    #[test]
    fn a_quoted_collection_key_is_part_of_the_word() {
        let mut lexer = Lexer::new("SecRule ARGS:'/a b|c/'|XML:/r/a[@b='c'] \"@rx x\"");
        lexer.next_token();
        let words: Vec<_> = std::iter::from_fn(|| lexer.next_token())
            .map(|token| token.kind)
            .collect();
        assert!(
            matches!(&words[..], [TokenKind::Word(w), TokenKind::QuotedString(op)]
                if w == "ARGS:'/a b|c/'|XML:/r/a[@b='c']" && op == "@rx x"),
            "{words:?}"
        );
    }

    #[test]
    fn test_lex_quoted_string() {
        let mut lexer = Lexer::new(r#""hello world""#);
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == "hello world"));
    }

    #[test]
    fn test_lex_escaped_quote() {
        let mut lexer = Lexer::new(r#""hello \"world\"""#);
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == r#"hello "world""#));
    }

    #[test]
    fn test_lex_comment() {
        let mut lexer = Lexer::new("# this is a comment\nSecRule");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Comment));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
    }

    #[test]
    fn test_lex_line_continuation() {
        // Line continuation in middle of word should join them
        let mut lexer = Lexer::new("Sec\\\nRule");
        let token = lexer.next_token().unwrap();
        // Should be joined into "SecRule" and recognized as a directive
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
    }

    #[test]
    fn test_lex_line_continuation_between_tokens() {
        // Line continuation between tokens
        let mut lexer = Lexer::new("SecRule \\\n  REQUEST_URI");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == "REQUEST_URI"));
    }

    #[test]
    fn test_lex_full_rule() {
        let mut lexer = Lexer::new(r#"SecRule REQUEST_URI "@contains /admin" "id:1,deny""#);

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == "REQUEST_URI"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == "@contains /admin"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == "id:1,deny"));
    }

    #[test]
    fn test_crlf_line_endings_do_not_end_the_token_stream() {
        let mut lexer =
            Lexer::new("SecRuleEngine On\r\nSecRule REQUEST_URI \"@contains a\" \"id:1,deny\"\r\n");
        let mut directives = 0;
        while let Some(t) = lexer.next_token() {
            if matches!(t.kind, TokenKind::Directive(_)) {
                directives += 1;
            }
        }
        assert_eq!(directives, 2, "both directives must be seen");
    }

    #[test]
    fn test_whitespace_other_than_space_and_tab_does_not_end_the_token_stream() {
        for separator in ["\x0c", "\x0b", "\u{a0}", "\u{2003}"] {
            let input = format!("SecRuleEngine On\n{separator}\nSecRuleEngine Off");
            let mut lexer = Lexer::new(&input);
            let mut directives = 0;
            while let Some(t) = lexer.next_token() {
                if matches!(t.kind, TokenKind::Directive(_)) {
                    directives += 1;
                }
            }
            assert_eq!(directives, 2, "{separator:?}");
        }
    }

    fn kinds(input: &str) -> Vec<TokenKind> {
        let mut lexer = Lexer::new(input);
        std::iter::from_fn(|| lexer.next_token())
            .map(|token| token.kind)
            .collect()
    }

    #[test]
    fn test_unicode_line_terminators_start_a_new_line() {
        for terminator in ["\u{85}", "\u{2028}", "\u{2029}"] {
            assert_eq!(
                kinds(&format!("SecRuleEngine On{terminator}SecRuleEngine Off")),
                kinds("SecRuleEngine On\nSecRuleEngine Off"),
                "{terminator:?}"
            );
        }
    }

    #[test]
    fn test_stray_backslash_is_ignored() {
        for (with_backslash, without) in [
            ("SecRuleEngine On \\", "SecRuleEngine On "),
            (
                "SecRuleEngine On \\ \nSecRuleEngine Off",
                "SecRuleEngine On  \nSecRuleEngine Off",
            ),
            (
                "SecRuleEngine On\n\\ \nSecRuleEngine Off",
                "SecRuleEngine On\n \nSecRuleEngine Off",
            ),
            ("SecRuleEngine On \\\rOff", "SecRuleEngine On \rOff"),
            ("SecRuleEngine \\\"On\"", "SecRuleEngine \"On\""),
            ("SecRuleEngine On \\# note", "SecRuleEngine On # note"),
            // The first backslash is stray, the second continues the line.
            (
                "SecRuleEngine On \\\\\nSecRuleEngine Off",
                "SecRuleEngine On \\\nSecRuleEngine Off",
            ),
        ] {
            assert_eq!(kinds(with_backslash), kinds(without), "{with_backslash:?}");
        }
    }

    #[test]
    fn test_word_keeps_its_leading_backslashes() {
        let mut lexer = Lexer::new(r"Include \\server\share\rules.conf");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "Include"));
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == r"\\server\share\rules.conf"));
    }

    #[test]
    fn test_crlf_line_continuation() {
        let mut lexer = Lexer::new("SecRule \\\r\n  REQUEST_URI");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == "REQUEST_URI"));
    }
}
