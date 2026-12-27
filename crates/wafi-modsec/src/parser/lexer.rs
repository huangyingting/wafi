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
pub(super) fn is_xml_xpath_item(item: &str) -> bool {
    let trimmed = item.trim_start().trim_start_matches(['!', '&']);
    let bytes = trimmed.as_bytes();
    (bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"xml:"))
        || (bytes.len() >= 12 && bytes[..12].eq_ignore_ascii_case(b"request_xml:"))
        || (bytes.len() >= 13 && bytes[..13].eq_ignore_ascii_case(b"response_xml:"))
}

/// Whether the text immediately following an unquoted `|` inside an `XML:`
/// variable word begins a separate ModSecurity variable target (e.g.
/// `|ARGS:foo`, `| ARGS:foo`, `|!ARGS:x`, `|&REQUEST_HEADERS`) rather than an
/// XPath union branch (`|/b[@x='...']`, `|soap:Header`, `|descendant::item`,
/// `|xml:lang`).
pub(super) fn starts_next_modsec_target(rest: &str) -> bool {
    let after_ws = rest.trim_start();
    let had_prefix = after_ws.starts_with(['!', '&']);
    let stripped = after_ws.trim_start_matches(['!', '&']);
    let Some(first) = stripped.chars().next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let ident_len = stripped
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(stripped.len());
    let ident = &stripped[..ident_len];
    let tail = &stripped[ident_len..];
    // XPath axes (`descendant::item`, `child::node`, `attribute::id`) use `::`.
    if tail.starts_with("::") {
        return false;
    }
    if super::variable::VariableName::from_str(ident).is_none() {
        return false;
    }
    let after_ident = tail.chars().next();
    if after_ident == Some(':') {
        // Reserve unprefixed lowercase `xml:<NCNameStart>` (`xml:lang`,
        // `xml:space`, `xml:id`, `xml:base`) for XML namespace QNames inside
        // XPath unions (`XML://a|xml:lang`), while still splitting explicit
        // targets like `XML:/*`, `!xml:/*`, `xml:/*`, and `xml://a`.
        if !had_prefix
            && ident == "xml"
            && tail[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return false;
        }
        return true;
    }
    matches!(after_ident, None | Some('|' | ',' | '"' | '#'))
        || after_ident.is_some_and(char::is_whitespace)
}

/// Whether `word` (whose current `|`- or `,`-delimited item starts at
/// `item_start`) opens a ModSecurity single-quoted span at an upcoming `'`,
/// given the token's grammar position `mode`.
pub(super) fn word_starts_single_quoted_span(
    word: &str,
    item_start: usize,
    mode: WordQuoteMode,
) -> bool {
    let item = &word[item_start.min(word.len())..];
    match mode {
        WordQuoteMode::None => false,
        WordQuoteMode::Variable => {
            let trimmed = item.trim_start().trim_start_matches(['!', '&']);
            if is_xml_xpath_item(trimmed) {
                let rtrimmed = trimmed.trim_end();
                let ends_delim = rtrimmed.as_bytes().last().is_some_and(|&b| {
                    matches!(
                        b,
                        b':' | b'=' | b'(' | b',' | b'[' | b'<' | b'>' | b'+' | b'-'
                    )
                });
                let ends_xpath_op = !ends_delim
                    && rtrimmed.len() < trimmed.len()
                    && ["or", "and", "div", "mod"].iter().any(|kw| {
                        rtrimmed.strip_suffix(kw).is_some_and(|prefix| {
                            prefix
                                .chars()
                                .next_back()
                                .is_some_and(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                        })
                    });
                ends_delim || ends_xpath_op
            } else {
                // Only open a non-XML variable single-quoted span when `:` is
                // the FIRST (collection) colon, not a secondary `:` inside a
                // key or regex (`ARGS:/foo:'/`, `ARGS:a:'|ARGS:b:'`).
                trimmed.len() > 1 && trimmed.find(':') == Some(trimmed.len() - 1)
            }
        }
        WordQuoteMode::ActionList => item.find(':').is_some_and(|i| {
            item[i + 1..].trim().is_empty() && super::action::is_known_action_name(item[..i].trim())
        }),
    }
}

/// Look ahead from immediately after an opening `quote` (`"` or `'`) to check
/// whether a matching closing `quote` exists on the current logical line
/// without crossing into a standalone `Sec*` / `Include` directive or `#`
/// comment on a continued line.
fn quote_closes_on_logical_line(ahead: &str, quote: char) -> bool {
    let mut chars = ahead.chars().peekable();
    let mut escaped = false;
    let mut saw_hash_before_cont = false;
    let mut crossed_cont = false;
    while let Some(c) = chars.next() {
        if escaped {
            escaped = false;
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            if c == '\n' || c == '\r' {
                crossed_cont = true;
                // Inspect the start of the continued line: never follow an
                // unclosed quote across `\`+newline into a standalone directive
                // (`SecRule`, `SecAction`, `Include`, etc.) or into a `#`
                // comment when `#` already appeared before `\`.
                let mut rest = chars.clone();
                while rest.peek().is_some_and(|&ch| ch == ' ' || ch == '\t') {
                    rest.next();
                }
                if saw_hash_before_cont && rest.peek() == Some(&'#') {
                    return false;
                }
                let word: String = rest
                    .take_while(|&ch| !ch.is_whitespace() && ch != quote)
                    .collect();
                let lower = word.to_ascii_lowercase();
                if lower.starts_with("sec") || lower == "include" {
                    return false;
                }
            }
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if is_line_terminator(c) {
            return false;
        }
        if c == quote {
            return true;
        }
        if c == '#' && !crossed_cont {
            saw_hash_before_cont = true;
        }
    }
    false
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
            while self.peek().is_some_and(|ch| ch != '\n') {
                line.push(self.advance().unwrap());
            }
            let line = line.trim();
            if continued && line.is_empty() {
                // Nothing was continued: the directive ends at the blank line.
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
        loop {
            match self.input.peek() {
                // Every whitespace character read_word stops at, '\r' and
                // form feed included, has to be consumed here: otherwise the
                // token stream ends at it and silently drops every directive
                // after it. Line terminators are left for next_token.
                Some(&c) if c.is_whitespace() && !is_line_terminator(c) => {
                    self.advance_separator();
                }
                Some(&'\\') => {
                    // Check for line continuation; preserve `at_logical_line_start`
                    // because `\`+newline continues the SAME logical line, while
                    // letting physical `at_line_start` advance across `\n`.
                    let mut chars = self.input.clone();
                    chars.next(); // consume the backslash
                    if chars.peek() == Some(&'\n') {
                        let saved_logical = self.at_logical_line_start;
                        self.advance(); // consume backslash
                        self.advance(); // consume newline
                        self.at_logical_line_start = saved_logical;
                    } else if chars.peek() == Some(&'\r') {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            let saved_logical = self.at_logical_line_start;
                            self.advance(); // consume backslash
                            self.advance(); // consume \r
                            self.advance(); // consume \n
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
        self.next_token_with_mode(WordQuoteMode::Variable)
    }

    /// Get the next token with explicit grammar-position single-quote rules
    /// for unquoted words.
    pub(super) fn next_token_with_mode(&mut self, mode: WordQuoteMode) -> Option<Token> {
        self.skip_whitespace();

        let line = self.line;
        let column = self.column;

        match self.peek()? {
            c if is_line_terminator(c) => {
                self.advance_separator();
                Some(Token {
                    kind: TokenKind::Newline,
                    line,
                    column,
                })
            }
            '#' => {
                // Comment - skip to end of line
                while let Some(c) = self.peek() {
                    if is_line_terminator(c) {
                        self.advance_separator();
                        break;
                    }
                    self.advance();
                }
                Some(Token {
                    kind: TokenKind::Comment,
                    line,
                    column,
                })
            }
            '"' | '\'' => {
                let quote = self.advance().unwrap();
                let kind = match self.read_quoted_string(quote) {
                    Some(s) => TokenKind::QuotedString(s),
                    None => TokenKind::UnterminatedString(quote),
                };
                Some(Token { kind, line, column })
            }
            '\\' if !self.backslash_starts_word() => {
                // skip_whitespace has consumed every line continuation, so
                // this backslash is stray. It has always been ignored.
                tracing::warn!(line, column, "ignoring stray backslash");
                self.advance();
                self.next_token_with_mode(mode)
            }
            _ => {
                // Capture at_line_start BEFORE reading the word (since advance() will set it to false)
                let was_at_line_start = self.at_line_start;
                let word = self.read_word_with_mode(if was_at_line_start {
                    WordQuoteMode::None
                } else {
                    mode
                });
                if word.is_empty() {
                    return None;
                }

                // Check if this is a directive (at start of line, starts with Sec or Include)
                let kind = if was_at_line_start
                    && (word.to_lowercase().starts_with("sec") || word.to_lowercase() == "include")
                {
                    TokenKind::Directive(word)
                } else {
                    TokenKind::Word(word)
                };

                Some(Token { kind, line, column })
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

    /// Read a quoted string, handling line continuation. Returns `None` if EOF
    /// is reached before the matching closing quote.
    fn read_quoted_string(&mut self, quote: char) -> Option<String> {
        let mut s = String::new();
        let mut escaped = false;
        let mut closed = false;

        while let Some(c) = self.advance() {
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
                        // Handle Windows line endings
                        if self.peek() == Some('\n') {
                            self.advance();
                        }
                        self.at_line_start = false;
                        self.at_logical_line_start = false;
                        // Skip leading whitespace
                        while self.peek().map(|c| c == ' ' || c == '\t').unwrap_or(false) {
                            self.advance();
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
        let mut seen_colon_in_token = !at_token_start && prev_char == Some(':');
        let mut prev_was_first_colon = prev_char == Some(':');
        let mut in_quote: Option<char> = None;
        while let Some(c) = self.peek() {
            if is_line_terminator(c) {
                self.advance_separator();
                break;
            }
            if c == '\\' {
                self.advance();
                self.skip_cr_before_lf();
                if self.peek() == Some('\n') {
                    let saved_logical = self.at_logical_line_start;
                    self.advance();
                    self.at_logical_line_start = saved_logical;
                    if in_quote.is_none() {
                        at_token_start = true;
                        seen_colon_in_token = false;
                        prev_was_first_colon = false;
                    }
                    continue;
                }
                if in_quote.is_some() && self.peek().is_some_and(|next| !is_line_terminator(next)) {
                    self.advance();
                } else {
                    at_token_start = false;
                    prev_was_first_colon = false;
                }
                continue;
            }
            if let Some(q) = in_quote {
                self.advance();
                if c == q {
                    in_quote = None;
                    at_token_start = false;
                    prev_was_first_colon = false;
                }
                continue;
            }
            if c == '#' {
                while let Some(ch) = self.peek() {
                    if is_line_terminator(ch) {
                        self.advance_separator();
                        break;
                    }
                    self.advance();
                }
                break;
            }
            if (c == '"' && at_token_start)
                || (c == '\'' && (at_token_start || prev_was_first_colon))
            {
                self.advance();
                if quote_closes_on_logical_line(&self.source[self.offset..], c) {
                    in_quote = Some(c);
                }
                at_token_start = false;
                prev_was_first_colon = false;
                continue;
            }
            self.advance();
            if c.is_whitespace() {
                at_token_start = true;
                seen_colon_in_token = false;
                prev_was_first_colon = false;
            } else if c == ':' && !seen_colon_in_token {
                at_token_start = false;
                seen_colon_in_token = true;
                prev_was_first_colon = true;
            } else {
                at_token_start = false;
                prev_was_first_colon = false;
            }
        }
    }

    /// Read an unquoted word, handling backslash-newline continuation and
    /// position-aware attached single-quoted spans.
    fn read_word_with_mode(&mut self, mode: WordQuoteMode) -> String {
        let mut s = String::new();
        let mut item_start = 0usize;
        let mut paren_depth = 0u32;
        let mut bracket_depth = 0u32;

        while let Some(&c) = self.input.peek() {
            if c == '\\' {
                // Check for line continuation
                let saved = self.at_line_start;
                let saved_logical = self.at_logical_line_start;
                self.advance();
                self.skip_cr_before_lf();
                if self.peek() == Some('\n') {
                    self.advance();
                    self.at_line_start = saved;
                    self.at_logical_line_start = saved_logical;
                    // Continue reading on next line
                    continue;
                } else {
                    // Not a line continuation, include the backslash
                    s.push('\\');
                    continue;
                }
            }
            if c == '\'' {
                if word_starts_single_quoted_span(&s, item_start, mode) {
                    // A quoted collection key (`ARGS:'/^(a|b)$/'`), XPath
                    // predicate (`XML:/r/a[@b='c']`, `XML://*[contains(.,'a b')]`),
                    // or unquoted action value (`msg:'a b'`) is part of the
                    // word, quotes and all, as v3's scanner reads it. It ends
                    // at the line's end if the quote is not closed, which the
                    // downstream parser refuses.
                    s.push(c);
                    self.advance();
                    while let Some(&c) = self.input.peek() {
                        if is_line_terminator(c) {
                            break;
                        }
                        s.push(c);
                        self.advance();
                        if c == '\'' {
                            break;
                        }
                    }
                } else {
                    // A bare apostrophe inside an unquoted token (e.g.
                    // `ARGS:foo='`, `setvar:tx.a='1`, `http://internal/?k='`,
                    // `tag:don't`, or `ARGS'bad`) is a literal character and
                    // never opens a single-quoted span or splits into a
                    // standalone quoted token.
                    s.push(c);
                    self.advance();
                }
                continue;
            }
            if c.is_whitespace() || c == '"' || c == '#' {
                break;
            }
            s.push(c);
            self.advance();
            match mode {
                WordQuoteMode::Variable => match c {
                    '(' => paren_depth = paren_depth.saturating_add(1),
                    ')' => paren_depth = paren_depth.saturating_sub(1),
                    '[' => bracket_depth = bracket_depth.saturating_add(1),
                    ']' => bracket_depth = bracket_depth.saturating_sub(1),
                    ',' if !(is_xml_xpath_item(&s[item_start..])
                        && (paren_depth > 0 || bracket_depth > 0)) =>
                    {
                        item_start = s.len();
                        paren_depth = 0;
                        bracket_depth = 0;
                    }
                    '|' => {
                        let keep_xml_union = is_xml_xpath_item(&s[item_start..])
                            && (paren_depth > 0
                                || bracket_depth > 0
                                || !starts_next_modsec_target(&self.source[self.offset..]));
                        if !keep_xml_union {
                            item_start = s.len();
                            paren_depth = 0;
                            bracket_depth = 0;
                        }
                    }
                    _ => {}
                },
                WordQuoteMode::ActionList => match c {
                    '(' => paren_depth = paren_depth.saturating_add(1),
                    ')' => paren_depth = paren_depth.saturating_sub(1),
                    ',' if paren_depth == 0 => item_start = s.len(),
                    _ => {}
                },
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
