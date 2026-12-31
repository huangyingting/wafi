//! The pattern's syntax: the parser into a tree of nodes, character classes,
//! and the scanners the rule parser shares.

use super::MAX_NESTING;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Assert {
    /// `^` without MULTILINE, `\A`: the start of the subject.
    Start,
    /// `^` with MULTILINE: the start, or after a `\n` that is not last.
    LineStart,
    /// `$` without either option, `\Z`: the end, or before a final `\n`.
    End,
    /// `$` with DOLLAR_ENDONLY, `\z`: the end.
    EndOnly,
    /// `$` with MULTILINE: the end, or before any `\n`.
    LineEnd,
    Word,
    NotWord,
    /// `\G`: where the search started.
    SearchStart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RepKind {
    Greedy,
    Lazy,
    Possessive,
}

/// A class: code point ranges, negated or not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct Class {
    pub(super) ranges: Vec<(u32, u32)>,
    negated: bool,
}

impl Class {
    pub(super) fn of(ranges: &[(u32, u32)]) -> Self {
        Self {
            ranges: ranges.to_vec(),
            negated: false,
        }
    }

    fn negate(mut self) -> Self {
        self.negated = !self.negated;
        self
    }

    pub(super) fn normalize(&mut self) {
        if self.ranges.len() <= 1 {
            return;
        }
        self.ranges.sort_unstable();
        let mut write = 0;
        for read in 1..self.ranges.len() {
            let (a, b) = self.ranges[read];
            let prev = &mut self.ranges[write];
            if a <= prev.1.saturating_add(1) {
                prev.1 = prev.1.max(b);
            } else {
                write += 1;
                self.ranges[write] = (a, b);
            }
        }
        self.ranges.truncate(write + 1);
    }

    pub(super) fn contains(&self, c: u32) -> bool {
        self.ranges.iter().any(|&(a, b)| a <= c && c <= b) != self.negated
    }

    /// Add the other case of each ASCII letter, and in UTF mode of each
    /// code point with a single-character simple case mapping.
    pub(super) fn fold_case(&mut self, utf: bool) {
        self.normalize();
        let mut extra = Vec::new();
        for &(a, b) in &self.ranges {
            for (lo, hi, delta) in [
                (b'a' as u32, b'z' as u32, -32i64),
                (b'A' as u32, b'Z' as u32, 32),
            ] {
                let (s, e) = (a.max(lo), b.min(hi));
                if s <= e {
                    extra.push(((s as i64 + delta) as u32, (e as i64 + delta) as u32));
                }
            }
            if utf && b >= 0x80 && b - a.max(0x80) < 0x3000 {
                for c in a.max(0x80)..=b {
                    if let Some(ch) = char::from_u32(c) {
                        for other in other_cases(ch) {
                            extra.push((other as u32, other as u32));
                        }
                    }
                }
            }
        }
        self.ranges.extend(extra);
        self.normalize();
    }
}

/// The other single-character cases of `c`.
pub(super) fn other_cases(c: char) -> Vec<char> {
    let mut out = Vec::new();
    let mut single = |mut it: Box<dyn Iterator<Item = char>>| {
        if let (Some(x), None) = (it.next(), it.next()) {
            if x != c && !out.contains(&x) {
                out.push(x);
            }
        }
    };
    single(Box::new(c.to_lowercase()));
    single(Box::new(c.to_uppercase()));
    out
}

#[derive(Clone, Debug)]
pub(super) enum Node {
    Empty,
    /// A code unit (a byte; a code point with `(*UTF)`), with its case
    /// ignored or not.
    Char(u32, bool),
    Class(Class),
    /// `.`: with DOTALL any character, else any but `\n`.
    Any(bool),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Capture(usize, Box<Node>),
    Atomic(Box<Node>),
    Look {
        behind: bool,
        negate: bool,
        node: Box<Node>,
    },
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        kind: RepKind,
    },
    Assert(Assert),
    Backref(usize, bool),
    /// A back-reference by name, resolved once the groups are all known.
    NamedBackref(String, bool),
    Keep,
    Fail,
}

#[derive(Clone, Copy)]
pub(super) struct Flags {
    pub(super) caseless: bool,
    pub(super) multiline: bool,
    pub(super) dotall: bool,
    pub(super) extended: bool,
    pub(super) no_auto_capture: bool,
    pub(super) ungreedy: bool,
    pub(super) dollar_endonly: bool,
}

pub(super) struct Parser<'p> {
    pub(super) p: &'p [u8],
    pub(super) i: usize,
    pub(super) flags: Flags,
    pub(super) utf: bool,
    pub(super) next_group: usize,
    pub(super) total_groups: usize,
    pub(super) names: Vec<(String, usize)>,
    pub(super) depth: usize,
    /// How many look-arounds the parse is in: `\K` is refused in one, as
    /// PCRE2 refuses it since 10.38.
    pub(super) looks: usize,
}

pub(super) type PResult<T> = Result<T, String>;

const fn digit(b: u8) -> bool {
    b.is_ascii_digit()
}

impl<'p> Parser<'p> {
    pub(super) fn err<T>(&self, what: &str) -> PResult<T> {
        Err(format!("{what} at offset {}", self.i))
    }

    fn peek(&self) -> Option<u8> {
        self.p.get(self.i).copied()
    }

    fn eat(&mut self, s: &[u8]) -> bool {
        if self.p[self.i..].starts_with(s) {
            self.i += s.len();
            true
        } else {
            false
        }
    }

    /// Blanks and `#` comments, in extended mode.
    fn skip_extended(&mut self) {
        if !self.flags.extended {
            return;
        }
        while let Some(c) = self.peek() {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') {
                self.i += 1;
            } else if c == b'#' {
                while let Some(c) = self.peek() {
                    self.i += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    pub(super) fn parse_alt(&mut self) -> PResult<Node> {
        let mut alts = vec![self.parse_concat()?];
        while self.peek() == Some(b'|') {
            self.i += 1;
            alts.push(self.parse_concat()?);
        }
        Ok(if alts.len() == 1 {
            alts.pop().unwrap()
        } else {
            Node::Alt(alts)
        })
    }

    fn parse_concat(&mut self) -> PResult<Node> {
        // An option set inline (`(?i)`) lasts to the end of its group,
        // through the branches after it; `group_body` restores the flags.
        let mut items = Vec::new();
        loop {
            self.skip_extended();
            match self.peek() {
                None | Some(b'|') | Some(b')') => break,
                _ => {}
            }
            // `\Q...\E` emits literal characters directly into the sequence so
            // a trailing quantifier applies only to the final character (PCRE2),
            // and rejects a quantifier after an empty `\Q\E`.
            if self.peek() == Some(b'\\') && self.p.get(self.i + 1) == Some(&b'Q') {
                self.i += 2;
                let mut quoted = Vec::new();
                while self.i < self.p.len() {
                    if self.eat(b"\\E") {
                        break;
                    }
                    quoted.push(self.literal());
                }
                if let Some(last) = quoted.pop() {
                    items.extend(quoted);
                    let last = self.parse_quantifier(last)?;
                    items.push(last);
                } else {
                    self.skip_extended();
                    let next_is_quant = matches!(self.peek(), Some(b'*' | b'+' | b'?')) || {
                        let saved = self.i;
                        let is_c = self.peek() == Some(b'{') && self.counted().is_some();
                        self.i = saved;
                        is_c
                    };
                    if next_is_quant {
                        return self.err("quantifier does not follow a repeatable item");
                    }
                }
                continue;
            }
            let Some(atom) = self.parse_atom()? else {
                continue;
            };
            let atom = self.parse_quantifier(atom)?;
            items.push(atom);
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().unwrap(),
            _ => Node::Concat(items),
        })
    }

    fn parse_quantifier(&mut self, atom: Node) -> PResult<Node> {
        let mut atom = atom;
        let mut quantified = false;
        loop {
            self.skip_extended();
            let (min, max) = match self.peek() {
                Some(b'*' | b'+' | b'?') if quantified => {
                    return self.err("quantifier does not follow a repeatable item");
                }
                Some(b'*') => {
                    self.i += 1;
                    (0, None)
                }
                Some(b'+') => {
                    self.i += 1;
                    (1, None)
                }
                Some(b'?') => {
                    self.i += 1;
                    (0, Some(1))
                }
                Some(b'{') => match self.counted() {
                    Some(_) if quantified => {
                        return self.err("quantifier does not follow a repeatable item");
                    }
                    Some(range) => range,
                    None => return Ok(atom),
                },
                _ => return Ok(atom),
            };
            if matches!(atom, Node::Assert(_) | Node::Keep) {
                return self.err("quantifier does not follow a repeatable item");
            }
            if let Some(max) = max {
                if max < min {
                    return self.err("numbers out of order in {} quantifier");
                }
            }
            let mut kind = if self.flags.ungreedy {
                RepKind::Lazy
            } else {
                RepKind::Greedy
            };
            match self.peek() {
                Some(b'?') => {
                    self.i += 1;
                    kind = if self.flags.ungreedy {
                        RepKind::Greedy
                    } else {
                        RepKind::Lazy
                    };
                }
                Some(b'+') => {
                    self.i += 1;
                    kind = RepKind::Possessive;
                }
                _ => {}
            }
            atom = Node::Repeat {
                node: Box::new(atom),
                min,
                max,
                kind,
            };
            quantified = true;
        }
    }

    /// `{n}`, `{n,}` or `{n,m}` at `self.i`, consumed; `None` (nothing
    /// consumed) when the brace is a literal one.
    fn counted(&mut self) -> Option<(u32, Option<u32>)> {
        let rest = &self.p[self.i..];
        let close = rest.iter().position(|&c| c == b'}')?;
        let inner = std::str::from_utf8(&rest[1..close]).ok()?;
        let number = |s: &str| -> Option<u32> {
            if s.is_empty() || !s.bytes().all(digit) {
                return None;
            }
            s.parse::<u32>().ok().filter(|&n| n <= 65535)
        };
        let range = match inner.split_once(',') {
            None => {
                let n = number(inner)?;
                (n, Some(n))
            }
            Some((a, "")) => (number(a)?, None),
            Some((a, b)) => (number(a)?, Some(number(b)?)),
        };
        self.i += close + 1;
        Some(range)
    }

    /// One atom, or `None` for something that matches nothing and is not
    /// repeatable (an option setting, a comment).
    fn parse_atom(&mut self) -> PResult<Option<Node>> {
        let c = self.peek().expect("not at the end");
        Ok(Some(match c {
            b'(' => return self.parse_group(),
            b'[' => {
                self.i += 1;
                Node::Class(self.parse_class()?)
            }
            b'.' => {
                self.i += 1;
                Node::Any(self.flags.dotall)
            }
            b'^' => {
                self.i += 1;
                Node::Assert(if self.flags.multiline {
                    Assert::LineStart
                } else {
                    Assert::Start
                })
            }
            b'$' => {
                self.i += 1;
                Node::Assert(if self.flags.multiline {
                    Assert::LineEnd
                } else if self.flags.dollar_endonly {
                    Assert::EndOnly
                } else {
                    Assert::End
                })
            }
            b'\\' => {
                self.i += 1;
                return self.parse_escape();
            }
            b'*' | b'+' | b'?' => return self.err("quantifier does not follow a repeatable item"),
            b'{' if self.counted_here() => {
                return self.err("quantifier does not follow a repeatable item");
            }
            _ => self.literal(),
        }))
    }

    fn counted_here(&mut self) -> bool {
        let at = self.i;
        let found = self.counted().is_some();
        self.i = at;
        found
    }

    /// The literal character at `self.i`: a code point with `(*UTF)`, else
    /// a byte (a character of the pattern that is not ASCII is its bytes).
    fn literal(&mut self) -> Node {
        if self.utf {
            let text = std::str::from_utf8(&self.p[self.i..]).unwrap_or("");
            if let Some(ch) = text.chars().next() {
                self.i += ch.len_utf8();
                return Node::Char(ch as u32, self.flags.caseless);
            }
        }
        let b = self.p[self.i];
        self.i += 1;
        Node::Char(u32::from(b), self.flags.caseless)
    }

    fn name_until(&mut self, end: u8) -> PResult<String> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c == end {
                let name = String::from_utf8_lossy(&self.p[start..self.i]).into_owned();
                self.i += 1;
                if name.is_empty()
                    || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || name.as_bytes()[0].is_ascii_digit()
                {
                    return self.err("bad group name");
                }
                return Ok(name);
            }
            self.i += 1;
        }
        self.err("missing terminator for group name")
    }

    fn enter(&mut self) -> PResult<()> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return self.err("parentheses are too deeply nested");
        }
        Ok(())
    }

    /// The group body up to its `)`, which is consumed. A group may be
    /// repeated whatever it holds, so an assertion alone in one is wrapped.
    fn group_body(&mut self) -> PResult<Node> {
        self.enter()?;
        let saved = self.flags;
        let node = self.parse_alt()?;
        self.flags = saved;
        if !self.eat(b")") {
            return self.err("missing closing parenthesis");
        }
        self.depth -= 1;
        Ok(match node {
            Node::Assert(_) | Node::Keep => Node::Concat(vec![node]),
            node => node,
        })
    }

    fn look_body(&mut self) -> PResult<Node> {
        self.looks += 1;
        let body = self.group_body();
        self.looks -= 1;
        body
    }

    fn capture(&mut self, name: Option<String>) -> PResult<Node> {
        self.next_group += 1;
        let index = self.next_group;
        if let Some(name) = name {
            if self.names.iter().any(|(n, _)| *n == name) {
                return self.err("two named subpatterns have the same name");
            }
            self.names.push((name, index));
        }
        let body = self.group_body()?;
        Ok(Node::Capture(index, Box::new(body)))
    }

    fn parse_group(&mut self) -> PResult<Option<Node>> {
        self.i += 1; // (
        if self.eat(b"*") {
            return self.parse_verb().map(Some);
        }
        if !self.eat(b"?") {
            if self.flags.no_auto_capture {
                return self.group_body().map(Some);
            }
            return self.capture(None).map(Some);
        }
        let Some(c) = self.peek() else {
            return self.err("unrecognized character after (?");
        };
        Ok(Some(match c {
            b'#' => {
                while let Some(c) = self.peek() {
                    self.i += 1;
                    if c == b')' {
                        return Ok(None);
                    }
                }
                return self.err("missing ) after (?# comment");
            }
            b':' => {
                self.i += 1;
                self.group_body()?
            }
            b'>' => {
                self.i += 1;
                Node::Atomic(Box::new(self.group_body()?))
            }
            b'=' | b'!' => {
                self.i += 1;
                Node::Look {
                    behind: false,
                    negate: c == b'!',
                    node: Box::new(self.look_body()?),
                }
            }
            b'<' if matches!(self.p.get(self.i + 1), Some(b'=' | b'!')) => {
                let negate = self.p[self.i + 1] == b'!';
                self.i += 2;
                Node::Look {
                    behind: true,
                    negate,
                    node: Box::new(self.look_body()?),
                }
            }
            b'<' => {
                self.i += 1;
                let name = self.name_until(b'>')?;
                self.capture(Some(name))?
            }
            b'\'' => {
                self.i += 1;
                let name = self.name_until(b'\'')?;
                self.capture(Some(name))?
            }
            b'P' => {
                self.i += 1;
                if self.eat(b"<") {
                    let name = self.name_until(b'>')?;
                    self.capture(Some(name))?
                } else if self.eat(b"=") {
                    let name = self.name_until(b')')?;
                    Node::NamedBackref(name, self.flags.caseless)
                } else {
                    return self.err("unsupported (?P construct");
                }
            }
            _ => return self.parse_options(),
        }))
    }

    /// `(?imnsxU-imnsxU)` or `(?imnsxU-imnsxU:...)`, `(?^...)`.
    fn parse_options(&mut self) -> PResult<Option<Node>> {
        let mut flags = self.flags;
        let mut on = true;
        if self.eat(b"^") {
            flags.caseless = false;
            flags.multiline = false;
            flags.dotall = false;
            flags.extended = false;
            flags.no_auto_capture = false;
            flags.ungreedy = false;
        }
        loop {
            let Some(c) = self.peek() else {
                return self.err("missing ) after option setting");
            };
            self.i += 1;
            match c {
                b'i' => flags.caseless = on,
                b'm' => flags.multiline = on,
                b's' => flags.dotall = on,
                b'x' => flags.extended = on,
                b'n' => flags.no_auto_capture = on,
                b'U' => flags.ungreedy = on,
                b'-' if on => on = false,
                b')' => {
                    self.flags = flags;
                    return Ok(None);
                }
                b':' => {
                    let saved = self.flags;
                    self.flags = flags;
                    let body = self.group_body();
                    self.flags = saved;
                    return body.map(Some);
                }
                _ => {
                    self.i -= 1;
                    return self.err("unsupported group construct");
                }
            }
        }
    }

    /// A verb inside the pattern: only `(*FAIL)` / `(*F)` is supported.
    fn parse_verb(&mut self) -> PResult<Node> {
        let start = self.i;
        while let Some(c) = self.peek() {
            self.i += 1;
            if c == b')' {
                let verb = &self.p[start..self.i - 1];
                return match verb {
                    b"FAIL" | b"F" => Ok(Node::Fail),
                    _ => self.err("unsupported backtracking control verb"),
                };
            }
        }
        self.err("missing ) after verb")
    }

    fn hex_digits(&mut self, max: usize) -> u32 {
        let mut value = 0u32;
        let mut n = 0;
        while n < max {
            match self.peek().and_then(|c| (c as char).to_digit(16)) {
                Some(d) => {
                    value = value * 16 + d;
                    self.i += 1;
                    n += 1;
                }
                None => break,
            }
        }
        value
    }

    /// A code unit given by an escape (`\x`, `\o`, octal, `\c`, `\n`...),
    /// the backslash consumed and `c` its letter, not yet consumed.
    fn char_escape(&mut self, c: u8) -> PResult<Option<u32>> {
        let value = match c {
            b'a' => 7,
            b'e' => 0x1b,
            b'f' => 0x0c,
            b'n' => 0x0a,
            b'r' => 0x0d,
            b't' => 0x09,
            b'x' => {
                self.i += 1;
                if self.eat(b"{") {
                    let start = self.i;
                    let v = self.hex_digits(8);
                    if self.i == start || !self.eat(b"}") {
                        return self.err("\\x{ is not followed by hex digits and }");
                    }
                    return self.code_unit(v).map(Some);
                }
                return Ok(Some(self.hex_digits(2)));
            }
            b'o' => {
                self.i += 1;
                if !self.eat(b"{") {
                    return self.err("missing opening brace after \\o");
                }
                let mut v = 0u32;
                let start = self.i;
                while let Some(d @ b'0'..=b'7') = self.peek() {
                    v = v.saturating_mul(8).saturating_add(u32::from(d - b'0'));
                    self.i += 1;
                }
                if self.i == start || !self.eat(b"}") {
                    return self.err("bad \\o{} escape");
                }
                return self.code_unit(v).map(Some);
            }
            b'c' => {
                self.i += 1;
                let Some(x) = self.peek() else {
                    return self.err("\\c at end of pattern");
                };
                if !(0x20..0x7f).contains(&x) {
                    return self.err("\\c must be followed by a printable ASCII character");
                }
                self.i += 1;
                return Ok(Some(u32::from(x.to_ascii_uppercase() ^ 0x40)));
            }
            b'0' => {
                // \0 and up to two more octal digits
                self.i += 1;
                let mut v = 0u32;
                for _ in 0..2 {
                    match self.peek() {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            self.i += 1;
                        }
                        _ => break,
                    }
                }
                return Ok(Some(v));
            }
            _ => return Ok(None),
        };
        self.i += 1;
        Ok(Some(value))
    }

    fn code_unit(&self, v: u32) -> PResult<u32> {
        if (!self.utf && v > 0xff) || v > 0x10ffff {
            return self.err("character code point value is too large");
        }
        Ok(v)
    }

    /// The class of `\d`, `\w`, `\s`, `\h`, `\v` and their negations.
    fn class_escape(&self, c: u8) -> Option<Class> {
        let digit: &[(u32, u32)] = &[(0x30, 0x39)];
        let word: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x5a), (0x5f, 0x5f), (0x61, 0x7a)];
        let space: &[(u32, u32)] = &[(0x09, 0x0d), (0x20, 0x20)];
        let horizontal: Vec<(u32, u32)> = if self.utf {
            vec![
                (0x09, 0x09),
                (0x20, 0x20),
                (0xa0, 0xa0),
                (0x1680, 0x1680),
                (0x180e, 0x180e),
                (0x2000, 0x200a),
                (0x202f, 0x202f),
                (0x205f, 0x205f),
                (0x3000, 0x3000),
            ]
        } else {
            vec![(0x09, 0x09), (0x20, 0x20), (0xa0, 0xa0)]
        };
        let vertical: Vec<(u32, u32)> = if self.utf {
            vec![(0x0a, 0x0d), (0x85, 0x85), (0x2028, 0x2029)]
        } else {
            vec![(0x0a, 0x0d), (0x85, 0x85)]
        };
        Some(match c {
            b'd' => Class::of(digit),
            b'D' => Class::of(digit).negate(),
            b'w' => Class::of(word),
            b'W' => Class::of(word).negate(),
            b's' => Class::of(space),
            b'S' => Class::of(space).negate(),
            b'h' => Class::of(&horizontal),
            b'H' => Class::of(&horizontal).negate(),
            b'v' => Class::of(&vertical),
            b'V' => Class::of(&vertical).negate(),
            _ => return None,
        })
    }

    /// After a `\` outside a class.
    fn parse_escape(&mut self) -> PResult<Option<Node>> {
        let Some(c) = self.peek() else {
            return self.err("\\ at end of pattern");
        };
        if let Some(class) = self.class_escape(c) {
            self.i += 1;
            return Ok(Some(Node::Class(class)));
        }
        let caseless = self.flags.caseless;
        let assert = |a| Ok(Some(Node::Assert(a)));
        match c {
            b'b' => {
                self.i += 1;
                return assert(Assert::Word);
            }
            b'B' => {
                self.i += 1;
                return assert(Assert::NotWord);
            }
            b'A' => {
                self.i += 1;
                return assert(Assert::Start);
            }
            b'Z' => {
                self.i += 1;
                return assert(Assert::End);
            }
            b'z' => {
                self.i += 1;
                return assert(Assert::EndOnly);
            }
            b'G' => {
                self.i += 1;
                return assert(Assert::SearchStart);
            }
            b'K' => {
                if self.looks > 0 {
                    return self.err("\\K is not allowed in lookarounds");
                }
                self.i += 1;
                return Ok(Some(Node::Keep));
            }
            b'N' => {
                self.i += 1;
                return Ok(Some(Node::Any(false)));
            }
            b'C' if !self.utf => {
                self.i += 1;
                return Ok(Some(Node::Any(true)));
            }
            b'R' => {
                self.i += 1;
                let mut newlines = vec![(0x0a, 0x0d), (0x85, 0x85)];
                if self.utf {
                    newlines.push((0x2028, 0x2029));
                }
                return Ok(Some(Node::Atomic(Box::new(Node::Alt(vec![
                    Node::Concat(vec![Node::Char(0x0d, false), Node::Char(0x0a, false)]),
                    Node::Class(Class::of(&newlines)),
                ])))));
            }
            b'Q' => {
                self.i += 1;
                let mut items = Vec::new();
                while self.i < self.p.len() {
                    if self.eat(b"\\E") {
                        break;
                    }
                    items.push(self.literal());
                }
                return Ok(Some(Node::Concat(items)));
            }
            b'E' => {
                self.i += 1;
                return Ok(None);
            }
            b'g' => {
                self.i += 1;
                return self.g_reference(caseless).map(Some);
            }
            b'k' => {
                self.i += 1;
                let end = match self.peek() {
                    Some(b'<') => b'>',
                    Some(b'\'') => b'\'',
                    Some(b'{') => b'}',
                    _ => return self.err("\\k is not followed by a name"),
                };
                self.i += 1;
                let name = self.name_until(end)?;
                return Ok(Some(Node::NamedBackref(name, caseless)));
            }
            b'1'..=b'9' => {
                // A back-reference, or an octal escape when a number of
                // more than one digit names no group and is octal.
                let start = self.i;
                while self.peek().is_some_and(digit) {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.p[start..self.i]).unwrap_or("0");
                let n: usize = text.parse().unwrap_or(usize::MAX);
                if text.len() == 1 || n <= self.total_groups {
                    return Ok(Some(Node::Backref(n, caseless)));
                }
                self.i = start;
                if !matches!(c, b'1'..=b'7') {
                    return self.err("reference to non-existent subpattern");
                }
                let mut v = 0u32;
                for _ in 0..3 {
                    match self.peek() {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            self.i += 1;
                        }
                        _ => break,
                    }
                }
                let v = self.code_unit(v)?;
                return Ok(Some(Node::Char(v, caseless)));
            }
            b'p' | b'P' | b'X' | b'u' | b'U' | b'L' | b'l' => {
                return self.err("unsupported escape sequence");
            }
            _ => {}
        }
        if let Some(v) = self.char_escape(c)? {
            return Ok(Some(Node::Char(v, caseless)));
        }
        if c.is_ascii_alphanumeric() {
            return self.err("unrecognized character follows \\");
        }
        // An escaped character that is not a letter or digit is itself.
        Ok(Some(self.literal()))
    }

    /// `\g` and what follows: `{n}`, `{-n}`, `{name}`, `n`, `-n`.
    fn g_reference(&mut self, caseless: bool) -> PResult<Node> {
        let braced = self.eat(b"{");
        let start = self.i;
        let negative = self.eat(b"-");
        if braced && !negative && self.peek().is_some_and(|c| !c.is_ascii_digit()) {
            self.i = start;
            let name = self.name_until(b'}')?;
            return Ok(Node::NamedBackref(name, caseless));
        }
        let digits = self.i;
        while self.peek().is_some_and(digit) {
            self.i += 1;
        }
        let end = self.i;
        if end == digits || (braced && !self.eat(b"}")) {
            return self.err("\\g is not followed by a group number or name");
        }
        let n: usize = std::str::from_utf8(&self.p[digits..end])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(usize::MAX);
        let group = if negative {
            // Relative: counted back from the groups opened so far.
            match (self.next_group + 1).checked_sub(n) {
                Some(g) if g >= 1 && n >= 1 => g,
                _ => return self.err("reference to non-existent subpattern"),
            }
        } else {
            n
        };
        if group == 0 {
            return self.err("a group number of zero is not allowed");
        }
        Ok(Node::Backref(group, caseless))
    }

    /// After `[`: a class up to its `]`, consumed.
    fn parse_class(&mut self) -> PResult<Class> {
        let mut class = Class::default();
        if self.eat(b"^") {
            class.negated = true;
        }
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return self.err("missing terminating ] for character class");
            };
            if c == b']' && !first {
                self.i += 1;
                break;
            }
            first = false;
            if c == b'[' {
                if let Some(posix) = self.posix_class()? {
                    class.ranges.extend(posix.positive_ranges());
                    continue;
                }
            }
            if self.eat(b"\\Q") {
                while self.i < self.p.len() && !self.eat(b"\\E") {
                    let ch = self.class_char_literal();
                    class.ranges.push((ch, ch));
                }
                continue;
            }
            if self.eat(b"\\E") {
                continue;
            }
            let low = match self.class_atom()? {
                ClassAtom::Set(set) => {
                    class.ranges.extend(set.positive_ranges());
                    continue;
                }
                ClassAtom::Char(ch) => ch,
            };
            // A range: `a-z`; a `-` before `]` or a class escape is itself.
            if self.peek() == Some(b'-') && !matches!(self.p.get(self.i + 1), None | Some(b']')) {
                let at = self.i;
                self.i += 1;
                if self.peek() == Some(b'[') && self.posix_class_here() {
                    self.i = at;
                    class.ranges.push((low, low));
                    continue;
                }
                match self.class_atom()? {
                    ClassAtom::Char(high) => {
                        if high < low {
                            return self.err("range out of order in character class");
                        }
                        class.ranges.push((low, high));
                    }
                    ClassAtom::Set(set) => {
                        // `[a-\d]`: PCRE2 errors on it
                        let _ = set;
                        return self.err("invalid range in character class");
                    }
                }
                continue;
            }
            class.ranges.push((low, low));
        }
        if self.flags.caseless {
            class.fold_case(self.utf);
        }
        Ok(class)
    }

    fn class_char_literal(&mut self) -> u32 {
        match self.literal() {
            Node::Char(c, _) => c,
            _ => unreachable!(),
        }
    }

    fn class_atom(&mut self) -> PResult<ClassAtom> {
        if self.peek() != Some(b'\\') {
            return Ok(ClassAtom::Char(self.class_char_literal()));
        }
        self.i += 1;
        let Some(c) = self.peek() else {
            return self.err("\\ at end of pattern");
        };
        if let Some(set) = self.class_escape(c) {
            self.i += 1;
            return Ok(ClassAtom::Set(set));
        }
        match c {
            b'b' => {
                self.i += 1;
                return Ok(ClassAtom::Char(0x08));
            }
            b'1'..=b'7' => {
                // Octal in a class, up to three digits.
                let mut v = 0u32;
                for _ in 0..3 {
                    match self.peek() {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            self.i += 1;
                        }
                        _ => break,
                    }
                }
                return Ok(ClassAtom::Char(self.code_unit(v)?));
            }
            b'N' | b'R' | b'X' | b'B' | b'p' | b'P' => {
                return self.err("escape sequence is invalid in character class");
            }
            _ => {}
        }
        if let Some(v) = self.char_escape(c)? {
            return Ok(ClassAtom::Char(v));
        }
        if c.is_ascii_alphanumeric() {
            return self.err("unrecognized character follows \\");
        }
        Ok(ClassAtom::Char(self.class_char_literal()))
    }

    fn posix_class_here(&self) -> bool {
        let rest = &self.p[self.i..];
        rest.starts_with(b"[:") && rest[2..].windows(2).any(|w| w == b":]")
    }

    /// A POSIX class (`[:alpha:]`, `[:^digit:]`) at `self.i`, consumed.
    fn posix_class(&mut self) -> PResult<Option<Class>> {
        let rest = &self.p[self.i..];
        if !rest.starts_with(b"[:") {
            return Ok(None);
        }
        let Some(end) = rest[2..].windows(2).position(|w| w == b":]") else {
            return Ok(None);
        };
        let mut name = &rest[2..2 + end];
        let negated = name.first() == Some(&b'^');
        if negated {
            name = &name[1..];
        }
        let ranges: &[(u32, u32)] = match name {
            b"alpha" => &[(0x41, 0x5a), (0x61, 0x7a)],
            b"digit" => &[(0x30, 0x39)],
            b"alnum" => &[(0x30, 0x39), (0x41, 0x5a), (0x61, 0x7a)],
            b"upper" => &[(0x41, 0x5a)],
            b"lower" => &[(0x61, 0x7a)],
            b"space" => &[(0x09, 0x0d), (0x20, 0x20)],
            b"blank" => &[(0x09, 0x09), (0x20, 0x20)],
            b"cntrl" => &[(0x00, 0x1f), (0x7f, 0x7f)],
            b"punct" => &[(0x21, 0x2f), (0x3a, 0x40), (0x5b, 0x60), (0x7b, 0x7e)],
            b"graph" => &[(0x21, 0x7e)],
            b"print" => &[(0x20, 0x7e)],
            b"xdigit" => &[(0x30, 0x39), (0x41, 0x46), (0x61, 0x66)],
            b"word" => &[(0x30, 0x39), (0x41, 0x5a), (0x5f, 0x5f), (0x61, 0x7a)],
            b"ascii" => &[(0x00, 0x7f)],
            _ => return self.err("unknown POSIX class name"),
        };
        self.i += 2 + end + 2;
        let class = Class::of(ranges);
        Ok(Some(if negated { class.negate() } else { class }))
    }
}

enum ClassAtom {
    Char(u32),
    Set(Class),
}

impl Class {
    /// The code points the class matches, as ranges without negation (up to
    /// U+10FFFF).
    pub(super) fn positive_ranges(&self) -> Vec<(u32, u32)> {
        if !self.negated {
            return self.ranges.clone();
        }
        let mut sorted = self.ranges.clone();
        sorted.sort_unstable();
        let mut out = Vec::new();
        let mut next = 0u32;
        for (a, b) in sorted {
            if a > next {
                out.push((next, a - 1));
            }
            next = next.max(b.saturating_add(1));
        }
        if next <= 0x10ffff {
            out.push((next, 0x10ffff));
        }
        out
    }
}

/// Character-class bracket state shared by `count_groups` and `byte_escapes`
/// so negated classes such as `[^^]` and `[^]]` close identically to
/// `Parser::parse_class` and `regex-syntax`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum ClassState {
    Outside,
    Start,
    AfterCaret,
    Inside,
}

impl ClassState {
    #[inline]
    pub(crate) fn in_class(self) -> bool {
        self != Self::Outside
    }

    #[inline]
    pub(crate) fn advance_member(self) -> Self {
        match self {
            Self::Outside => Self::Outside,
            Self::Start | Self::AfterCaret | Self::Inside => Self::Inside,
        }
    }
}

/// If `p[i..]` starts a nested POSIX character class (`[:alpha:]`) inside a
/// character class (requiring a non-empty name, matching `Parser::posix_class`
/// and `regex-syntax`), return the byte index past its closing `]`.
pub(crate) fn posix_class_end(p: &[u8], i: usize) -> Option<usize> {
    if p.get(i) != Some(&b'[') || p.get(i + 1) != Some(&b':') {
        return None;
    }
    let mut j = i + 2;
    while j + 1 < p.len() {
        let c = p[j];
        if c == b':' && p[j + 1] == b']' {
            return (j > i + 2).then_some(j + 2);
        }
        if matches!(c, b']' | b'[' | b'\n') {
            return None;
        }
        j += 1;
    }
    None
}

/// If `rest` (the slice immediately after `(`) is an inline option prefix
/// (`(?x)`, `(?-x)`, `(?im-x:...)`, `(?^i:...)`), return
/// `(x_flag_override, is_scoped_colon, bytes_consumed_after_lparen)`.
pub(crate) fn scan_inline_x_flag(rest: &[u8]) -> Option<(Option<bool>, bool, usize)> {
    if rest.first() != Some(&b'?') {
        return None;
    }
    let mut j = 1;
    let mut neg = false;
    let mut x_change = None;
    if rest.get(j) == Some(&b'^') {
        x_change = Some(false);
        j += 1;
    }
    let mut saw_flag = x_change.is_some();
    while j < rest.len() {
        match rest[j] {
            b'-' if !neg => {
                neg = true;
                j += 1;
            }
            b'x' => {
                x_change = Some(!neg);
                saw_flag = true;
                j += 1;
            }
            b'i' | b'm' | b's' | b'U' | b'n' | b'J' | b'a' | b'd' | b'u' => {
                saw_flag = true;
                j += 1;
            }
            b')' if saw_flag => return Some((x_change, false, j + 1)),
            b':' if saw_flag => return Some((x_change, true, j + 1)),
            _ => return None,
        }
    }
    None
}

/// How many capturing groups `pattern` opens, counted before it is parsed
/// so that `\10` can be told from an octal escape, as PCRE2 does.
pub(crate) fn count_groups(p: &[u8]) -> usize {
    let (mut i, mut n) = (0, 0);
    let mut class = ClassState::Outside;
    let mut extended = false;
    let mut x_stack: Vec<bool> = Vec::new();
    while i < p.len() {
        if !class.in_class() && extended && p[i] == b'#' {
            match p[i + 1..].iter().position(|&c| c == b'\n') {
                Some(nl) => i += nl + 2,
                None => return n,
            }
            continue;
        }
        match p[i] {
            b'\\' => {
                if p[i + 1..].starts_with(b"Q") {
                    match p[i + 2..].windows(2).position(|w| w == b"\\E") {
                        Some(e) => i += e + 4,
                        None => return n,
                    }
                    class = class.advance_member();
                    continue;
                }
                class = class.advance_member();
                i += 2;
                continue;
            }
            b'[' if !class.in_class() => class = ClassState::Start,
            b'[' if class.in_class() => {
                if let Some(end) = posix_class_end(p, i) {
                    class = ClassState::Inside;
                    i = end;
                    continue;
                }
                class = ClassState::Inside;
            }
            b'^' if class == ClassState::Start => class = ClassState::AfterCaret,
            b'^' if class == ClassState::AfterCaret => class = ClassState::Inside,
            b']' if matches!(class, ClassState::Start | ClassState::AfterCaret) => {
                class = ClassState::Inside;
            }
            b']' if class == ClassState::Inside => class = ClassState::Outside,
            b'(' if !class.in_class() => {
                let rest = &p[i + 1..];
                if rest.starts_with(b"?#") {
                    if let Some(close) = rest[2..].iter().position(|&c| c == b')') {
                        i += 4 + close;
                        continue;
                    }
                    return n;
                }
                if let Some((x_change, scoped, consumed)) = scan_inline_x_flag(rest) {
                    if scoped {
                        x_stack.push(extended);
                        if let Some(x) = x_change {
                            extended = x;
                        }
                    } else if let Some(x) = x_change {
                        extended = x;
                    }
                    i += 1 + consumed;
                    continue;
                }
                x_stack.push(extended);
                let plain = !rest.starts_with(b"?") && !rest.starts_with(b"*");
                let named = rest.starts_with(b"?<")
                    && !rest.starts_with(b"?<=")
                    && !rest.starts_with(b"?<!")
                    || rest.starts_with(b"?'")
                    || rest.starts_with(b"?P<");
                if plain || named {
                    n += 1;
                }
            }
            b')' if !class.in_class() => {
                if let Some(prev) = x_stack.pop() {
                    extended = prev;
                }
            }
            _ if class.in_class() => class = ClassState::Inside,
            _ => {}
        }
        i += 1;
    }
    n
}
