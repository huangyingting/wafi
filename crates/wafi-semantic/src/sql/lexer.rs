//! A lazy, byte-level SQL lexer covering the quirks of MySQL, MSSQL,
//! PostgreSQL, Oracle and SQLite that injections use.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Number,
    /// A quoted literal; `terminated` is false when the input ends inside it.
    Str {
        terminated: bool,
    },
    /// A bare word: keyword or identifier.
    Word,
    /// `` `name` `` or `[name]`.
    Name,
    /// `@x`, `@@x`, `$1`.
    Variable,
    Compare,
    /// PostgreSQL JSONB `?` key-existence operator (only valid after a cast or boolean clause).
    JsonQuestion,
    /// Arithmetic, bit and concatenation operators.
    Arithmetic,
    /// `&&` and `||`.
    Logical,
    /// PostgreSQL's `::`, before a type name.
    Cast,
    Open,
    Close,
    Comma,
    Semicolon,
    Dot,
    /// A comment that runs to the end of the input, cutting off whatever the
    /// application appends.
    Terminator,
    Other,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Token {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub(super) struct Lexer<'a> {
    input: &'a [u8],
    pos: usize,
    /// Whether `\` escapes inside strings (MySQL) or is literal (the standard).
    backslash: bool,
    /// Inside `/*! ... */`, whose text MySQL runs.
    executable: bool,
    /// Monotonic EOF flags preventing O(N²) rescans on unclosed delimiters.
    no_close_backtick: bool,
    no_close_rbracket: bool,
    no_close_dollar_empty: bool,
    no_close_dollar_any: bool,
    unclosed_dollar_probes: usize,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// The index after the closing `quote` of a string whose text starts at
/// `from`, or `None` when the input ends inside it.
pub(super) fn string_end(input: &[u8], from: usize, quote: u8, backslash: bool) -> Option<usize> {
    let mut i = from;
    while i < input.len() {
        let b = input[i];
        if b == b'\\' && backslash {
            i += 2;
        } else if b == quote {
            if input.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return Some(i + 1);
            }
        } else {
            i += 1;
        }
    }
    None
}

impl<'a> Lexer<'a> {
    pub fn new(input: &'a [u8], pos: usize, backslash: bool) -> Self {
        Self {
            input,
            pos,
            backslash,
            executable: false,
            no_close_backtick: false,
            no_close_rbracket: false,
            no_close_dollar_empty: false,
            no_close_dollar_any: false,
            unclosed_dollar_probes: 0,
        }
    }

    pub fn text(&self, token: Token) -> &'a [u8] {
        &self.input[token.start..token.end]
    }

    pub fn byte(&self, i: usize) -> u8 {
        self.input.get(i).copied().unwrap_or(0)
    }

    fn at(&self, i: usize) -> u8 {
        self.byte(i)
    }

    /// Controls and space, and a lone Latin-1 no-break space (not the second
    /// byte of a UTF-8 character).
    fn is_space(&self, i: usize) -> bool {
        match self.at(i) {
            b if b <= 0x20 => i < self.input.len(),
            0xa0 => i == 0 || self.input[i - 1] < 0x80,
            _ => false,
        }
    }

    fn line_end(&self, from: usize) -> usize {
        self.input[from..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(self.input.len(), |n| from + n)
    }

    /// Skips spaces and comments that do not end the input. Returns the start
    /// of a comment that does.
    fn skip_trivia(&mut self) -> Option<usize> {
        loop {
            if self.is_space(self.pos) {
                self.pos += 1;
                continue;
            }
            // MySQL scientific-notation whitespace tamper filler (`1.e(`, `1.e,`, `1.e)`).
            if self.at(self.pos).is_ascii_digit()
                && self.at(self.pos + 1) == b'.'
                && (self.at(self.pos + 2) | 0x20) == b'e'
                && matches!(self.at(self.pos + 3), b'(' | b',' | b')')
            {
                self.pos += 3;
                continue;
            }
            let (b, next) = (self.at(self.pos), self.at(self.pos + 1));
            if (b == b'#' && next != b'>') || (b == b'-' && next == b'-') {
                let start = self.pos;
                self.pos = self.line_end(start);
                if self.pos >= self.input.len() {
                    return Some(start);
                }
            } else if b == b'/' && next == b'*' {
                if self.at(self.pos + 2) == b'!' {
                    self.pos += 3;
                    while self.at(self.pos).is_ascii_digit() {
                        self.pos += 1;
                    }
                    self.executable = true;
                    continue;
                }
                let start = self.pos;
                match self.input[start + 2..].windows(2).position(|w| w == b"*/") {
                    Some(n) => self.pos = start + 2 + n + 2,
                    None => {
                        self.pos = self.input.len();
                        return Some(start);
                    }
                }
            } else if self.executable && b == b'*' && next == b'/' {
                self.pos += 2;
                self.executable = false;
            } else {
                return None;
            }
        }
    }

    fn word_end(&self, mut i: usize) -> usize {
        // `$` continues a name (`v$version`, `rdb$fields`) without starting one.
        while i < self.input.len()
            && (is_word(self.input[i]) || self.input[i] == b'$')
            && !self.is_space(i)
        {
            i += 1;
        }
        i
    }

    fn number_end(&self, start: usize) -> usize {
        let mut i = start;
        if self.at(i) == b'0' && matches!(self.at(i + 1) | 0x20, b'x' | b'b') {
            i += 2;
            while self.at(i).is_ascii_hexdigit() {
                i += 1;
            }
            return i;
        }
        while self.at(i).is_ascii_digit() {
            i += 1;
        }
        if self.at(i) == b'.' {
            i += 1;
            while self.at(i).is_ascii_digit() {
                i += 1;
            }
        }
        if self.at(i) | 0x20 == b'e' {
            let sign = usize::from(matches!(self.at(i + 1), b'+' | b'-'));
            if self.at(i + 1 + sign).is_ascii_digit() {
                i += 2 + sign;
                while self.at(i).is_ascii_digit() {
                    i += 1;
                }
            }
        }
        i
    }

    fn quoted(&self, start: usize, quote: u8) -> (Kind, usize) {
        match string_end(self.input, start + 1, quote, self.backslash) {
            Some(end) => (Kind::Str { terminated: true }, end),
            None => (Kind::Str { terminated: false }, self.input.len()),
        }
    }

    fn dollar_quoted(&mut self, start: usize) -> Option<(Kind, usize)> {
        const MAX_UNCLOSED_DOLLAR_PROBES: usize = 32;
        if self.no_close_dollar_any {
            return None;
        }
        // PostgreSQL dollar-quoted string: `$$...$$` or `$tag$...$tag$` (tag <= 32 ident chars).
        let mut tag_end = start + 1;
        while tag_end < self.input.len() && tag_end - start <= 33 {
            let c = self.input[tag_end];
            if c == b'$' {
                let delim = &self.input[start..=tag_end];
                if delim == b"$$" && self.no_close_dollar_empty {
                    return None;
                }
                if delim != b"$$" && self.unclosed_dollar_probes >= MAX_UNCLOSED_DOLLAR_PROBES {
                    return None;
                }
                let body_start = tag_end + 1;
                if let Some(rel) = self.input[body_start..]
                    .windows(delim.len())
                    .position(|w| w == delim)
                {
                    return Some((
                        Kind::Str { terminated: true },
                        body_start + rel + delim.len(),
                    ));
                }
                if delim == b"$$" {
                    self.no_close_dollar_empty = true;
                } else {
                    self.unclosed_dollar_probes += 1;
                }
                if !self.input[body_start..].contains(&b'$') {
                    self.no_close_dollar_any = true;
                }
                return None;
            }
            if !(c.is_ascii_alphanumeric() || c == b'_') {
                return None;
            }
            tag_end += 1;
        }
        None
    }

    pub fn next_token(&mut self) -> Option<Token> {
        if let Some(start) = self.skip_trivia() {
            return Some(Token {
                kind: Kind::Terminator,
                start,
                end: self.input.len(),
            });
        }
        let start = self.pos;
        let b = *self.input.get(start)?;
        let next = self.at(start + 1);
        let (kind, end) = match b {
            b'\'' | b'"' => self.quoted(start, b),
            b'$' if next == b'$' || next.is_ascii_alphabetic() || next == b'_' => {
                if let Some(dq) = self.dollar_quoted(start) {
                    dq
                } else {
                    (Kind::Other, start + 1)
                }
            }
            b'`' | b'[' => {
                let (close, no_close) = if b == b'`' {
                    (b'`', &mut self.no_close_backtick)
                } else {
                    (b']', &mut self.no_close_rbracket)
                };
                if *no_close {
                    (Kind::Other, start + 1)
                } else {
                    match self.input[start + 1..].iter().position(|&c| c == close) {
                        Some(n) => (Kind::Name, start + n + 2),
                        None => {
                            *no_close = true;
                            (Kind::Other, start + 1)
                        }
                    }
                }
            }
            b'0'..=b'9' => (Kind::Number, self.number_end(start)),
            b'.' if next.is_ascii_digit() => (Kind::Number, self.number_end(start)),
            b'.' => (Kind::Dot, start + 1),
            b'@' if next == b'>' => (Kind::Compare, start + 2),
            b'@' => {
                let from = start + 1 + usize::from(next == b'@');
                (Kind::Variable, self.word_end(from))
            }
            b'$' if next.is_ascii_digit() => (Kind::Variable, self.word_end(start + 1)),
            b'(' => (Kind::Open, start + 1),
            b')' => (Kind::Close, start + 1),
            b',' => (Kind::Comma, start + 1),
            b';' => (Kind::Semicolon, start + 1),
            b'<' if next == b'=' && self.at(start + 2) == b'>' => (Kind::Compare, start + 3),
            b'<' if matches!(next, b'=' | b'>' | b'@') => (Kind::Compare, start + 2),
            b'>' | b'!' | b'=' | b':' if next == b'=' => (Kind::Compare, start + 2),
            b'!' if next == b'~' => {
                let len = if self.at(start + 2) == b'*' { 3 } else { 2 };
                (Kind::Compare, start + len)
            }
            b'~' if next == b'*' => (Kind::Compare, start + 2),
            b'?' if matches!(next, b'|' | b'&') => (Kind::Compare, start + 2),
            b'?' => (Kind::JsonQuestion, start + 1),
            b'-' | b'#' if next == b'>' => {
                let len = if self.at(start + 2) == b'>' { 3 } else { 2 };
                (Kind::Arithmetic, start + len)
            }
            b':' if next == b':' => (Kind::Cast, start + 2),
            b'<' if next == b'<' => (Kind::Arithmetic, start + 2),
            b'>' if next == b'>' => (Kind::Arithmetic, start + 2),
            b'<' | b'>' | b'=' => (Kind::Compare, start + 1),
            b'&' if next == b'&' => (Kind::Logical, start + 2),
            b'|' if next == b'|' => (Kind::Logical, start + 2),
            b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'~' | b'!' => {
                (Kind::Arithmetic, start + 1)
            }
            _ if is_word(b) => {
                let end = self.word_end(start);
                // `N'..'`, `X'..'`, `_utf8'..'`: a prefixed literal.
                let word = &self.input[start..end];
                let prefix = matches!(word, [p] if b"nxbeNXBE".contains(p)) || word[0] == b'_';
                if prefix && self.at(end) == b'\'' {
                    self.quoted(end, b'\'')
                } else {
                    (Kind::Word, end)
                }
            }
            _ => (Kind::Other, start + 1),
        };
        self.pos = end;
        Some(Token { kind, start, end })
    }
}
