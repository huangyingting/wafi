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
    /// An unterminated quoted string (reached line end or EOF before matching quote).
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

/// Whether ModSecurity v3 accepts `c` between tokens or as part of a line
/// end. Its scanner knows space and tab as whitespace and `\n` or `\r\n` as a
/// line end, nothing else.
fn is_modsecurity_separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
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
    /// inspection): `'` opens a quoted span only when it directly begins a
    /// known action's value after `:`.
    ActionList,
}

/// Incremental O(1) tracker for the active variable/action item inside an
/// unquoted word so `'`, `/`, `,`, and `|` checks never rescan the accumulated
/// item buffer.
#[derive(Clone, Copy, Default)]
pub(super) struct WordItemTracker {
    item_start: usize,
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

fn push_tracked_char(word: &mut String, tracker: &mut WordItemTracker, c: char) {
    let idx = word.len();
    word.push(c);
    tracker.observe_char(word, idx, c);
}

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

/// Whether a `#` comment at `at_line_start` is a commented-out `Sec*`
/// directive (matching libmodsecurity v3's `#\s*Sec[A-Z]... \` continuation).
fn is_continued_sec_comment(at_line_start: bool, after_hash: &str) -> bool {
    if !at_line_start {
        return false;
    }
    let bytes = after_hash.trim_start_matches([' ', '\t']).as_bytes();
    bytes.len() >= 4 && &bytes[..3] == b"Sec" && bytes[3].is_ascii_uppercase()
}

/// Whether the text immediately following an unquoted `|` inside an `XML:`
/// variable word begins a separate ModSecurity variable target (e.g.
/// `|ARGS:foo`, `|\\\nARGS:foo`, `|!ARGS:x`) rather than an XPath union branch.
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
    if let Some(after_colon) = tail.strip_prefix(':') {
        let after_colon = skip_line_continuations(after_colon);
        if after_colon.starts_with(':') {
            return false;
        }
        if super::variable::VariableName::from_str(&ident).is_none() {
            return false;
        }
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

/// Amortized O(N) cursor checking whether an opening `/` after a collection
/// colon (`ARGS:/.../`) has a clean closing `/` before a target delimiter.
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
    had_lexical_error: bool,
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
            had_lexical_error: false,
            reported_separators: Vec::new(),
        }
    }

    /// Whether the lexer is currently positioned at the start of a physical line.
    #[allow(dead_code)]
    pub(super) fn is_at_line_start(&self) -> bool {
        self.at_line_start
    }

    /// Whether the lexer is currently positioned at the start of a logical line
    /// (not mid-continuation of a directive).
    pub(super) fn is_at_logical_line_start(&self) -> bool {
        self.at_logical_line_start
    }

    /// Whether an unterminated outer or attached quoted span was observed
    /// since the last [`clear_lexical_error`](Self::clear_lexical_error).
    pub(super) fn had_lexical_error(&self) -> bool {
        self.had_lexical_error
    }

    /// Reset the per-directive lexical-error latch before parsing the next directive.
    pub(super) fn clear_lexical_error(&mut self) {
        self.had_lexical_error = false;
    }

    /// Read a directive whose full argument is one literal, including unquoted spaces.
    pub(super) fn remaining_argument(&mut self) -> String {
        let mut text = String::new();
        let mut continued = false;
        loop {
            let mut line = String::new();
            while self.peek().is_some_and(|ch| ch != '\n') {
                line.push(self.advance().unwrap());
            }
            let line = line.trim();
            if continued && line.is_empty() {
                break;
            }
            if !continued || !line.starts_with('#') {
                if let Some(prefix) = line.strip_suffix('\\') {
                    text.push_str(prefix);
                    continued = true;
                } else {
                    text.push_str(line);
                    break;
                }
            }
            if self.advance().is_none() {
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

    /// Read a `SecDataset` argument as Coraza reads it (`internal/seclang`).
    pub(super) fn dataset_argument(&mut self) -> Option<(String, Vec<String>)> {
        let mut line = String::new();
        while self.peek().is_some_and(|ch| !is_line_terminator(ch)) {
            line.push(self.advance().unwrap());
        }
        let mut text = line.trim().to_owned();
        if text.ends_with('`') {
            let mut closed = false;
            while self.advance().is_some() {
                let mut raw = String::new();
                while self.peek().is_some_and(|ch| !is_line_terminator(ch)) {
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

    /// Consume a character that separates tokens or ends a line, warning once
    /// per code point ModSecurity v3 rejects.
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
        loop {
            match self.input.peek() {
                Some(&c) if c.is_whitespace() && !is_line_terminator(c) => {
                    self.advance_separator();
                }
                Some(&'\\') => {
                    let after = &self.source[self.offset + 1..];
                    let is_crlf = after.starts_with("\r\n");
                    if after.starts_with('\n') || is_crlf {
                        let saved_line_start = self.at_line_start;
                        let saved_logical_line_start = self.at_logical_line_start;
                        self.advance(); // consume backslash
                        if is_crlf {
                            self.advance(); // consume \r
                        }
                        self.advance(); // consume \n
                        if !top_level {
                            self.at_line_start = saved_line_start;
                            self.at_logical_line_start = saved_logical_line_start;
                        }
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    /// Advance to the end of the current logical line using the regular lexer
    /// rules, setting [`had_lexical_error`](Self::had_lexical_error) if an
    /// unterminated quote is encountered.
    pub(super) fn skip_to_end_of_line(&mut self) {
        while !self.at_logical_line_start {
            match self.next_token_with_mode(WordQuoteMode::ActionList) {
                None
                | Some(Token {
                    kind: TokenKind::Newline | TokenKind::Comment | TokenKind::Eof,
                    ..
                }) => break,
                Some(Token {
                    kind: TokenKind::UnterminatedString(_),
                    ..
                }) => {
                    self.had_lexical_error = true;
                    break;
                }
                Some(_) => {}
            }
        }
    }

    /// Get the next token.
    pub fn next_token(&mut self) -> Option<Token> {
        self.next_token_internal(WordQuoteMode::Variable, false)
    }

    /// Get the next top-level token between directives.
    pub(super) fn next_top_level_token(&mut self) -> Option<Token> {
        self.next_token_internal(WordQuoteMode::Variable, true)
    }

    /// Get the next argument token with explicit mid-word single-quote mode.
    pub(super) fn next_token_with_mode(&mut self, mode: WordQuoteMode) -> Option<Token> {
        self.next_token_internal(mode, false)
    }

    fn next_token_internal(&mut self, mode: WordQuoteMode, top_level: bool) -> Option<Token> {
        loop {
            self.skip_whitespace_inner(top_level);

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
                '#' => {
                    let continued = is_continued_sec_comment(
                        self.at_line_start,
                        &self.source[self.offset + 1..],
                    );
                    self.advance(); // consume '#'
                    loop {
                        let mut last_non_cr: Option<char> = None;
                        while let Some(c) = self.peek() {
                            if is_line_terminator(c) {
                                self.advance_separator();
                                break;
                            }
                            if c != '\r' {
                                last_non_cr = Some(c);
                            }
                            self.advance();
                        }
                        if continued && last_non_cr == Some('\\') && self.peek().is_some() {
                            continue;
                        }
                        break;
                    }
                    return Some(Token {
                        kind: TokenKind::Comment,
                        line,
                        column,
                    });
                }
                '"' | '\'' => {
                    let quote = self.advance().unwrap();
                    let kind = match self.read_quoted_string(quote) {
                        Some(s) => TokenKind::QuotedString(s),
                        None => {
                            self.had_lexical_error = true;
                            TokenKind::UnterminatedString(quote)
                        }
                    };
                    return Some(Token { kind, line, column });
                }
                '\\' if !self.backslash_starts_word() => {
                    // Consume the entire stray-backslash run iteratively in O(N).
                    // If `run > 1` precedes `\n` or `\r\n`, leave the final `\`
                    // for `skip_whitespace_inner` to treat as a line continuation.
                    let run = self.source.as_bytes()[self.offset..]
                        .iter()
                        .take_while(|&&b| b == b'\\')
                        .count();
                    let after = &self.source[self.offset + run..];
                    let to_skip =
                        if run > 1 && (after.starts_with('\n') || after.starts_with("\r\n")) {
                            run - 1
                        } else {
                            run
                        };
                    tracing::warn!(line, column, "ignoring stray backslash");
                    for _ in 0..to_skip {
                        self.advance();
                    }
                    continue;
                }
                _ => {
                    let was_at_logical_line_start = self.at_logical_line_start;
                    let word = self.read_word_with_mode(mode);
                    if word.is_empty() {
                        return None;
                    }
                    let is_directive = was_at_logical_line_start
                        && ((word.len() >= 3 && word.as_bytes()[..3].eq_ignore_ascii_case(b"sec"))
                            || word.eq_ignore_ascii_case("include"));
                    let kind = if is_directive {
                        TokenKind::Directive(word)
                    } else {
                        TokenKind::Word(word)
                    };
                    return Some(Token { kind, line, column });
                }
            }
        }
    }

    /// Whether the backslashes at the current position lead into a word, as
    /// in `\\server\share`, rather than standing alone before whitespace, a
    /// quote, a comment or the end of input.
    fn backslash_starts_word(&self) -> bool {
        let rest = self.source[self.offset..].trim_start_matches('\\');
        rest.chars()
            .next()
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '#'))
    }

    /// Consume a `\r` that directly precedes `\n`.
    fn skip_cr_before_lf(&mut self) {
        if self.input.peek() == Some(&'\r') && self.source[self.offset + 1..].starts_with('\n') {
            self.advance();
        }
    }

    /// Read a quoted string, handling `\`+LF / `\`+CRLF line continuations.
    /// Returns `None` if an unescaped line terminator or EOF is reached before
    /// the matching closing quote.
    fn read_quoted_string(&mut self, quote: char) -> Option<String> {
        let mut s = String::new();
        let mut escaped = false;
        let mut closed = false;

        while let Some(c) = self.peek() {
            if !escaped {
                if is_line_terminator(c)
                    || (c == '\r' && self.source[self.offset + 1..].starts_with('\n'))
                {
                    break;
                }
            } else if is_line_terminator(c) && c != '\n' {
                // Unicode line terminators (`U+0085`, `U+2028`, `U+2029`) are
                // never escaped by `\`.
                break;
            }
            self.advance();
            if escaped {
                match c {
                    '\n' => {
                        self.at_line_start = false;
                        self.at_logical_line_start = false;
                        while matches!(self.peek(), Some(' ' | '\t')) {
                            self.advance();
                        }
                    }
                    '\r' => {
                        if self.peek() == Some('\n') {
                            self.advance();
                            self.at_line_start = false;
                            self.at_logical_line_start = false;
                            while matches!(self.peek(), Some(' ' | '\t')) {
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

    /// Read an unquoted word, handling `\`+LF / `\`+CRLF line continuations and
    /// grammar-scoped single-quoted spans (`ARGS:'/a b/'`, `XML:/a[@b='c']`,
    /// `msg:'a b'`).
    fn read_word_with_mode(&mut self, mode: WordQuoteMode) -> String {
        let mut s = String::new();
        let mut tracker = WordItemTracker::default();
        let mut regex = false;
        let mut regex_escaped = false;
        let mut regex_cursor = RegexCloseCursor::new(self.source, true);

        while let Some(&c) = self.input.peek() {
            if c == '\\' {
                let after = &self.source[self.offset + 1..];
                if after.starts_with('\n') || after.starts_with("\r\n") {
                    let saved_ls = self.at_line_start;
                    let saved_lls = self.at_logical_line_start;
                    self.advance(); // consume backslash
                    self.skip_cr_before_lf();
                    self.advance(); // consume \n
                    self.at_line_start = saved_ls;
                    self.at_logical_line_start = saved_lls;
                    continue;
                }
                self.advance();
                push_tracked_char(&mut s, &mut tracker, '\\');
                if mode == WordQuoteMode::Variable && regex {
                    regex_escaped = !regex_escaped;
                }
                continue;
            }

            if c == '\''
                && !(mode == WordQuoteMode::Variable && regex)
                && tracker.starts_single_quoted_span(&s, mode)
            {
                push_tracked_char(&mut s, &mut tracker, c);
                self.advance();
                let mut closed = false;
                while let Some(&ch) = self.input.peek() {
                    if is_line_terminator(ch)
                        || (ch == '\r' && self.source[self.offset + 1..].starts_with('\n'))
                    {
                        break;
                    }
                    push_tracked_char(&mut s, &mut tracker, ch);
                    self.advance();
                    if ch == '\'' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    self.had_lexical_error = true;
                }
                continue;
            }

            if c.is_whitespace() || c == '"' || c == '#' {
                break;
            }

            push_tracked_char(&mut s, &mut tracker, c);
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
                            tracker.reset_at(s.len());
                        }
                    } else if c == '/'
                        && tracker.is_collection_colon_at_end(s.len() - 1)
                        && !tracker.is_xml_xpath()
                        && regex_cursor.closes_cleanly(self.offset)
                    {
                        regex = true;
                        regex_escaped = false;
                    } else if c == '|'
                        && (!tracker.is_xml_xpath()
                            || starts_next_modsec_target(&self.source[self.offset..]))
                    {
                        tracker.reset_at(s.len());
                    }
                }
                WordQuoteMode::ActionList => {
                    if c == ',' {
                        tracker.reset_at(s.len());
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
        let mut lexer = Lexer::new("Sec\\\nRule");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
    }

    #[test]
    fn test_lex_line_continuation_between_tokens() {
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
