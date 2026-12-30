//! A backtracking matcher for the patterns ModSecurity v3 compiles with
//! PCRE2 that the linear-time engine (`regex-automata`) cannot run (#106):
//! look-around, back-references, atomic groups and possessive quantifiers,
//! `\K`, `\G`, `\Z`, `\h`, `\R`, `\Q...\E` and `(*UTF)`. Every other
//! pattern keeps the linear-time engine; a rule only gets this one when the
//! other refuses its pattern.
//!
//! It reads PCRE2's syntax and matches as PCRE2 10.4x does without UTF (a
//! byte a character, ASCII case folding, `\n` the newline), with the
//! options `Utils::Regex` compiles a rule's pattern with (DOTALL, and
//! MULTILINE or DOLLAR_ENDONLY): checked against libpcre2 match for match
//! and group for group (`tests`, `WAFI_PCRE_REF`).
//!
//! Hostile input meets a pattern written for backtracking, so the work is
//! bounded as PCRE2's is: a search that takes more than [`match_limit`]
//! steps, or keeps more than [`MAX_STACK`] backtracking points, stops with
//! [`MatchError::Limit`]; the rule then neither matches nor fails to, and
//! the transaction sets MSC_PCRE_LIMITS_EXCEEDED and MSC_PCRE_ERROR (v3's
//! `reportRegexSearchError`), which the recommended rule 200005 denies on.
//! The matcher keeps its backtracking points on the heap, never on the
//! thread's stack; it recurses only into look-around and atomic groups, as
//! deep as the pattern nests them ([`MAX_NESTING`]).
//!
//! Not supported (the pattern is refused when the rules load, as before):
//! recursion and subroutine calls, conditionals, callouts, `\p`/`\X`,
//! branch reset groups, and the backtracking control verbs but `(*FAIL)`.

use std::cell::Cell;
use std::collections::HashMap;

/// How deep groups may nest (PCRE2's default parenthesis limit).
pub(crate) const MAX_NESTING: usize = 250;
/// The most instructions a compiled pattern may have.
const MAX_PROGRAM: usize = 1 << 19;
/// Total character-class ranges allowed across one compiled pattern.
const MAX_CLASS_RANGES: usize = 65_536;
/// Maximum compile-time AST/repetition operations per pattern.
const MAX_COMPILE_WORK: usize = MAX_PROGRAM * 4;
/// The most backtracking points a search may keep (PCRE2's default heap
/// limit, 20 MB, holds about as many of its larger frames).
pub(crate) const MAX_STACK: usize = 1 << 18;
/// The steps a search may take when the rules set no `SecPcreMatchLimit`.
/// PCRE2's own default is ten times this; a pattern that needs more on a
/// request is one an attacker can make expensive.
pub(crate) const DEFAULT_MATCH_LIMIT: u64 = 1_000_000;

thread_local! {
    static LIMIT: Cell<u64> = const { Cell::new(DEFAULT_MATCH_LIMIT) };
    static ERROR: Cell<Option<MatchError>> = const { Cell::new(None) };
    static ERRORS: Cell<u64> = const { Cell::new(0) };
}

/// How many searches on this thread have stopped without an answer: an
/// operator compares it before and after its search to know whether its
/// own did.
pub(crate) fn error_count() -> u64 {
    ERRORS.with(Cell::get)
}

/// The match limit searches on this thread use: `SecPcreMatchLimit`, set by
/// the transaction before it runs its rules.
pub(crate) fn set_match_limit(limit: Option<u64>) {
    LIMIT.with(|l| l.set(limit.filter(|&n| n > 0).unwrap_or(DEFAULT_MATCH_LIMIT)));
}

/// The match limit in use.
pub(crate) fn match_limit() -> u64 {
    LIMIT.with(Cell::get)
}

/// [`error_pending`], cleared.
pub(crate) fn take_error() -> Option<MatchError> {
    ERROR.with(|e| e.take())
}

fn report(error: MatchError) {
    ERRORS.with(|n| n.set(n.get() + 1));
    ERROR.with(|e| {
        if e.get() != Some(MatchError::Limit) {
            e.set(Some(error));
        }
    });
}

/// Why a search gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchError {
    /// The match limit or the backtracking stack limit was reached.
    Limit,
    /// A `(*UTF)` pattern met a subject that is not UTF-8.
    BadUtf8,
}

/// How a pattern is compiled, as v3's `Utils::Regex` sets PCRE2's options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) caseless: bool,
    pub(crate) multiline: bool,
    pub(crate) dotall: bool,
    pub(crate) dollar_endonly: bool,
}

// ---------------------------------------------------------------- syntax

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assert {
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
enum RepKind {
    Greedy,
    Lazy,
    Possessive,
}

/// A class: code point ranges, negated or not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Class {
    ranges: Vec<(u32, u32)>,
    negated: bool,
}

impl Class {
    fn of(ranges: &[(u32, u32)]) -> Self {
        Self {
            ranges: ranges.to_vec(),
            negated: false,
        }
    }

    fn negate(mut self) -> Self {
        self.negated = !self.negated;
        self
    }

    fn normalize(&mut self) {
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

    fn contains(&self, c: u32) -> bool {
        self.ranges.iter().any(|&(a, b)| a <= c && c <= b) != self.negated
    }

    /// Add the other case of each ASCII letter, and in UTF mode of each
    /// code point with a single-character simple case mapping.
    fn fold_case(&mut self, utf: bool) {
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
fn other_cases(c: char) -> Vec<char> {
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
enum Node {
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
struct Flags {
    caseless: bool,
    multiline: bool,
    dotall: bool,
    extended: bool,
    no_auto_capture: bool,
    ungreedy: bool,
    dollar_endonly: bool,
}

struct Parser<'p> {
    p: &'p [u8],
    i: usize,
    flags: Flags,
    utf: bool,
    next_group: usize,
    total_groups: usize,
    names: Vec<(String, usize)>,
    depth: usize,
    /// How many look-arounds the parse is in: `\K` is refused in one, as
    /// PCRE2 refuses it since 10.38.
    looks: usize,
}

type PResult<T> = Result<T, String>;

const fn digit(b: u8) -> bool {
    b.is_ascii_digit()
}

impl<'p> Parser<'p> {
    fn err<T>(&self, what: &str) -> PResult<T> {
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

    fn parse_alt(&mut self) -> PResult<Node> {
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
        if self.i == digits || (braced && !self.eat(b"}")) {
            return self.err("\\g is not followed by a group number or name");
        }
        let n: usize = std::str::from_utf8(&self.p[digits..self.i])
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
    fn positive_ranges(&self) -> Vec<(u32, u32)> {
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

// --------------------------------------------------------------- program

#[derive(Clone, Copy, Debug)]
enum Unit {
    Byte(u8),
    Set(u32),
    Any,
    AnyNoNl,
}

#[derive(Clone, Debug)]
enum Inst {
    Unit(Unit),
    /// UTF mode: one code point in a class.
    UClass(u32),
    /// UTF mode: one code point, exactly.
    UChar(u32),
    /// UTF mode: any code point (with DOTALL), or any but `\n`.
    UAny(bool),
    Split(u32, u32),
    Jmp(u32),
    /// Where group `n` opened, kept apart until it closes: a
    /// back-reference inside the group reads its last complete capture.
    Open(u32),
    /// Group `n` closes: its capture is where it opened to here.
    Close(u32),
    Assert(Assert),
    Backref(u32, bool),
    Look {
        behind: Option<(usize, usize)>,
        negate: bool,
        end: u32,
    },
    Atomic {
        end: u32,
    },
    SubEnd,
    Keep,
    ProgressSet(u32),
    ProgressCheck(u32, u32),
    Run {
        unit: Unit,
        min: u32,
        max: u32,
        greedy: bool,
    },
    Fail,
    Match,
}

/// Where each group of a match is, the whole match first; `None` for a
/// group that did not take part.
pub(crate) type Groups = Vec<Option<(usize, usize)>>;

/// A compiled pattern.
#[derive(Debug)]
pub(crate) struct Regex {
    prog: Vec<Inst>,
    sets: Vec<[u64; 4]>,
    classes: Vec<Class>,
    /// Groups, the whole match included.
    groups: usize,
    regs: usize,
    utf: bool,
    /// The bytes a match can start with, when known.
    first: Option<Box<[u64; 4]>>,
    /// Whether a match can only start at the subject's start.
    anchored: bool,
    /// `(*LIMIT_MATCH=n)`.
    limit: Option<u64>,
}

struct Compiler {
    prog: Vec<Inst>,
    sets: Vec<[u64; 4]>,
    classes: Vec<Class>,
    class_index: HashMap<Class, u32>,
    class_ranges: usize,
    work: usize,
    regs: u32,
    utf: bool,
}

fn set_bit(set: &mut [u64; 4], b: u8) {
    set[usize::from(b >> 6)] |= 1 << (b & 63);
}

fn has_bit(set: &[u64; 4], b: u8) -> bool {
    set[usize::from(b >> 6)] & (1 << (b & 63)) != 0
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> PResult<u32> {
        if self.prog.len() >= MAX_PROGRAM {
            return Err("regular expression is too large".into());
        }
        self.prog.push(inst);
        Ok((self.prog.len() - 1) as u32)
    }

    fn pc(&self) -> u32 {
        self.prog.len() as u32
    }

    fn patch(&mut self, at: u32, target: u32) {
        match &mut self.prog[at as usize] {
            Inst::Split(_, b) => *b = target,
            Inst::Jmp(t) => *t = target,
            Inst::Look { end, .. } | Inst::Atomic { end } => *end = target,
            Inst::ProgressCheck(_, exit) => *exit = target,
            _ => unreachable!("patching {:?}", self.prog[at as usize]),
        }
    }

    fn byte_set(&mut self, class: &Class) -> u32 {
        let mut set = [0u64; 4];
        for b in 0..=255u8 {
            if class.contains(u32::from(b)) {
                set_bit(&mut set, b);
            }
        }
        self.sets.push(set);
        (self.sets.len() - 1) as u32
    }

    /// The single-byte matcher of `node`, if it is one (byte mode).
    fn unit(&mut self, node: &Node) -> Option<Unit> {
        if self.utf {
            return None;
        }
        Some(match node {
            Node::Char(c, false) => Unit::Byte(*c as u8),
            Node::Char(c, true) => {
                let b = *c as u8;
                if b.is_ascii_alphabetic() {
                    let mut class = Class::of(&[(u32::from(b), u32::from(b))]);
                    class.fold_case(false);
                    Unit::Set(self.byte_set(&class))
                } else {
                    Unit::Byte(b)
                }
            }
            Node::Class(class) => Unit::Set(self.byte_set(class)),
            Node::Any(true) => Unit::Any,
            Node::Any(false) => Unit::AnyNoNl,
            _ => return None,
        })
    }

    fn tick_work(&mut self) -> PResult<()> {
        self.work += 1;
        if self.work > MAX_COMPILE_WORK {
            return Err("regular expression is too large".into());
        }
        Ok(())
    }

    fn push_class(&mut self, mut class: Class) -> PResult<u32> {
        class.normalize();
        if let Some(&id) = self.class_index.get(&class) {
            return Ok(id);
        }
        let next_ranges = self.class_ranges.saturating_add(class.ranges.len().max(1));
        if next_ranges > MAX_CLASS_RANGES {
            return Err("regular expression is too large".into());
        }
        let id = self.classes.len() as u32;
        self.class_ranges = next_ranges;
        self.class_index.insert(class.clone(), id);
        self.classes.push(class);
        Ok(id)
    }

    fn compile(&mut self, node: &Node) -> PResult<()> {
        self.tick_work()?;
        match node {
            Node::Empty => {}
            Node::Char(..) | Node::Class(_) | Node::Any(_) if !self.utf => {
                let unit = self.unit(node).expect("a single byte");
                self.emit(Inst::Unit(unit))?;
            }
            Node::Char(c, caseless) => {
                let variants: Vec<char> = char::from_u32(*c)
                    .filter(|_| *caseless)
                    .map(other_cases)
                    .unwrap_or_default();
                if variants.is_empty() {
                    self.emit(Inst::UChar(*c))?;
                } else {
                    let mut class = Class::of(&[(*c, *c)]);
                    class
                        .ranges
                        .extend(variants.iter().map(|&v| (v as u32, v as u32)));
                    let id = self.push_class(class)?;
                    self.emit(Inst::UClass(id))?;
                }
            }
            Node::Class(class) => {
                let id = self.push_class(class.clone())?;
                self.emit(Inst::UClass(id))?;
            }
            Node::Any(dotall) => {
                self.emit(Inst::UAny(*dotall))?;
            }
            Node::Concat(items) => {
                for item in items {
                    self.compile(item)?;
                }
            }
            Node::Alt(alts) => {
                let mut jumps = Vec::new();
                for (k, alt) in alts.iter().enumerate() {
                    if k + 1 < alts.len() {
                        let split = self.emit(Inst::Split(0, 0))?;
                        if let Inst::Split(a, _) = &mut self.prog[split as usize] {
                            *a = split + 1;
                        }
                        self.compile(alt)?;
                        jumps.push(self.emit(Inst::Jmp(0))?);
                        let next = self.pc();
                        self.patch(split, next);
                    } else {
                        self.compile(alt)?;
                    }
                }
                let end = self.pc();
                for j in jumps {
                    self.patch(j, end);
                }
            }
            Node::Capture(g, body) => {
                self.emit(Inst::Open(*g as u32))?;
                self.compile(body)?;
                self.emit(Inst::Close(*g as u32))?;
            }
            Node::Atomic(body) => {
                let at = self.emit(Inst::Atomic { end: 0 })?;
                self.compile(body)?;
                self.emit(Inst::SubEnd)?;
                let end = self.pc();
                self.patch(at, end);
            }
            Node::Look {
                behind,
                negate,
                node: body,
            } => {
                let behind = if *behind {
                    let (min, max) = byte_lengths(body, self.utf)?;
                    let Some(max) = max else {
                        return Err("lookbehind assertion is not of bounded length".into());
                    };
                    Some((min, max))
                } else {
                    None
                };
                let at = self.emit(Inst::Look {
                    behind,
                    negate: *negate,
                    end: 0,
                })?;
                self.compile(body)?;
                self.emit(Inst::SubEnd)?;
                let end = self.pc();
                self.patch(at, end);
            }
            Node::Repeat {
                node: body,
                min,
                max,
                kind,
            } => self.repeat(body, *min, *max, *kind)?,
            Node::Assert(a) => {
                self.emit(Inst::Assert(*a))?;
            }
            Node::Backref(g, caseless) => {
                self.emit(Inst::Backref(*g as u32, *caseless))?;
            }
            Node::NamedBackref(..) => unreachable!("resolved before compiling"),
            Node::Keep => {
                self.emit(Inst::Keep)?;
            }
            Node::Fail => {
                self.emit(Inst::Fail)?;
            }
        }
        Ok(())
    }

    fn repeat(&mut self, body: &Node, min: u32, max: Option<u32>, kind: RepKind) -> PResult<()> {
        if kind == RepKind::Possessive {
            let at = self.emit(Inst::Atomic { end: 0 })?;
            self.repeat(body, min, max, RepKind::Greedy)?;
            self.emit(Inst::SubEnd)?;
            let end = self.pc();
            self.patch(at, end);
            return Ok(());
        }
        let greedy = kind == RepKind::Greedy;
        if let Some(unit) = self.unit(body) {
            self.emit(Inst::Run {
                unit,
                min,
                max: max.unwrap_or(u32::MAX),
                greedy,
            })?;
            return Ok(());
        }
        let copies = match max {
            // The last required pass of an unbounded repeat is the loop's
            // first, as PCRE2 compiles `X+`: an empty pass there ends it.
            None if min > 0 => min - 1,
            _ => min,
        };
        for _ in 0..copies {
            self.tick_work()?;
            let before = self.pc();
            self.compile(body)?;
            if self.pc() == before {
                break;
            }
        }
        match max {
            None if min > 0 => {
                let nullable = byte_lengths(body, self.utf).map_or(true, |(min, _)| min == 0);
                let reg = self.regs;
                if nullable {
                    self.regs += 1;
                }
                let start = self.pc();
                if nullable {
                    self.emit(Inst::ProgressSet(reg))?;
                }
                self.compile(body)?;
                let check = if nullable {
                    Some(self.emit(Inst::ProgressCheck(reg, 0))?)
                } else {
                    None
                };
                let split = self.emit(Inst::Split(0, 0))?;
                let end = self.pc();
                self.set_split(split, start, greedy);
                self.set_split_exit(split, end, greedy);
                if let Some(check) = check {
                    self.patch(check, end);
                }
            }
            Some(max) => {
                // `(?:X(?:X(?:X)?)?)?`, flattened: each optional copy may
                // end the repetition.
                let mut exits = Vec::new();
                for _ in min..max {
                    let split = self.emit(Inst::Split(0, 0))?;
                    exits.push(split);
                    let next = self.pc();
                    self.set_split(split, next, greedy);
                    self.compile(body)?;
                }
                let end = self.pc();
                for split in exits {
                    self.set_split_exit(split, end, greedy);
                }
            }
            None => {
                let nullable = byte_lengths(body, self.utf).map_or(true, |(min, _)| min == 0);
                let reg = self.regs;
                if nullable {
                    self.regs += 1;
                }
                let split = self.emit(Inst::Split(0, 0))?;
                let start = self.pc();
                self.set_split(split, start, greedy);
                if nullable {
                    self.emit(Inst::ProgressSet(reg))?;
                }
                self.compile(body)?;
                let check = if nullable {
                    Some(self.emit(Inst::ProgressCheck(reg, 0))?)
                } else {
                    None
                };
                self.emit(Inst::Jmp(split))?;
                let end = self.pc();
                self.set_split_exit(split, end, greedy);
                if let Some(check) = check {
                    self.patch(check, end);
                }
            }
        }
        Ok(())
    }

    /// Point `split`'s preferred branch at `body` (greedy) or its other one
    /// (lazy); the exit is set later.
    fn set_split(&mut self, split: u32, body: u32, greedy: bool) {
        if let Inst::Split(a, b) = &mut self.prog[split as usize] {
            if greedy {
                *a = body;
            } else {
                *b = body;
            }
        }
    }

    fn set_split_exit(&mut self, split: u32, exit: u32, greedy: bool) {
        if let Inst::Split(a, b) = &mut self.prog[split as usize] {
            if greedy {
                *b = exit;
            } else {
                *a = exit;
            }
        }
    }
}

/// The shortest and longest match of `node`, in bytes (`None`: unbounded).
fn byte_lengths(node: &Node, utf: bool) -> PResult<(usize, Option<usize>)> {
    let char_len = |c: u32| char::from_u32(c).map_or(1, char::len_utf8);
    Ok(match node {
        Node::Empty | Node::Assert(_) | Node::Keep | Node::Look { .. } | Node::Fail => (0, Some(0)),
        Node::Char(c, caseless) if utf => {
            let mut lens = vec![char_len(*c)];
            if *caseless {
                if let Some(ch) = char::from_u32(*c) {
                    lens.extend(other_cases(ch).iter().map(|o| o.len_utf8()));
                }
            }
            (
                *lens.iter().min().unwrap(),
                Some(*lens.iter().max().unwrap()),
            )
        }
        Node::Class(class) if utf => {
            let ranges = class.positive_ranges();
            let min = ranges.iter().map(|&(a, _)| char_len(a)).min().unwrap_or(1);
            let max = ranges.iter().map(|&(_, b)| char_len(b)).max().unwrap_or(4);
            (min, Some(max))
        }
        Node::Any(_) if utf => (1, Some(4)),
        Node::Char(..) | Node::Class(_) | Node::Any(_) => (1, Some(1)),
        Node::Concat(items) => {
            let (mut lo, mut hi) = (0usize, Some(0usize));
            for item in items {
                let (a, b) = byte_lengths(item, utf)?;
                lo = lo.saturating_add(a);
                hi = hi.zip(b).map(|(x, y)| x.saturating_add(y));
            }
            (lo, hi)
        }
        Node::Alt(alts) => {
            let (mut lo, mut hi) = (usize::MAX, Some(0usize));
            for alt in alts {
                let (a, b) = byte_lengths(alt, utf)?;
                lo = lo.min(a);
                hi = hi.zip(b).map(|(x, y)| x.max(y));
            }
            (lo, hi)
        }
        Node::Capture(_, body) | Node::Atomic(body) => byte_lengths(body, utf)?,
        Node::Repeat { node, min, max, .. } => {
            let (a, b) = byte_lengths(node, utf)?;
            let lo = a.saturating_mul(*min as usize);
            let hi = match (b, max) {
                (Some(0), _) => Some(0),
                (Some(b), Some(m)) => Some(b.saturating_mul(*m as usize)),
                _ => None,
            };
            (lo, hi)
        }
        Node::Backref(..) | Node::NamedBackref(..) => (0, None),
    })
}

/// The bytes a match of `node` can start with (and whether it can be
/// empty, so that what follows it counts too), when known.
fn first_bytes(node: &Node, set: &mut [u64; 4]) -> Option<bool> {
    Some(match node {
        Node::Empty | Node::Keep => true,
        Node::Assert(_) | Node::Look { .. } => true,
        Node::Fail => false,
        Node::Char(c, caseless) => {
            let b = u8::try_from(*c).ok()?;
            set_bit(set, b);
            if *caseless && b.is_ascii_alphabetic() {
                set_bit(set, b ^ 0x20);
            }
            false
        }
        Node::Class(class) => {
            for b in 0..=255u8 {
                if class.contains(u32::from(b)) {
                    set_bit(set, b);
                }
            }
            false
        }
        Node::Any(_) => return None,
        Node::Concat(items) => {
            for item in items {
                if !first_bytes(item, set)? {
                    return Some(false);
                }
            }
            true
        }
        Node::Alt(alts) => {
            let mut empty = false;
            for alt in alts {
                empty |= first_bytes(alt, set)?;
            }
            empty
        }
        Node::Capture(_, body) | Node::Atomic(body) => first_bytes(body, set)?,
        Node::Repeat { node, min, .. } => {
            let empty = first_bytes(node, set)?;
            empty || *min == 0
        }
        Node::Backref(..) | Node::NamedBackref(..) => return None,
    })
}

/// Whether every match of `node` must start at the subject's start.
fn anchored(node: &Node) -> bool {
    match node {
        Node::Assert(Assert::Start) => true,
        Node::Concat(items) => items.first().is_some_and(anchored),
        Node::Alt(alts) => alts.iter().all(anchored),
        Node::Capture(_, body) | Node::Atomic(body) => anchored(body),
        _ => false,
    }
}

fn resolve_names(node: &mut Node, names: &[(String, usize)]) -> PResult<()> {
    match node {
        Node::NamedBackref(name, caseless) => {
            let Some(&(_, g)) = names.iter().find(|(n, _)| n == name) else {
                return Err(format!("reference to non-existent subpattern {name}"));
            };
            *node = Node::Backref(g, *caseless);
        }
        Node::Concat(items) | Node::Alt(items) => {
            for item in items {
                resolve_names(item, names)?;
            }
        }
        Node::Capture(_, body)
        | Node::Atomic(body)
        | Node::Look { node: body, .. }
        | Node::Repeat { node: body, .. } => resolve_names(body, names)?,
        _ => {}
    }
    Ok(())
}

fn check_backrefs(node: &Node, groups: usize) -> PResult<()> {
    match node {
        Node::Backref(g, _) if *g > groups => Err("reference to non-existent subpattern".into()),
        Node::Concat(items) | Node::Alt(items) => {
            items.iter().try_for_each(|i| check_backrefs(i, groups))
        }
        Node::Capture(_, body)
        | Node::Atomic(body)
        | Node::Look { node: body, .. }
        | Node::Repeat { node: body, .. } => check_backrefs(body, groups),
        _ => Ok(()),
    }
}

impl Regex {
    /// `pattern` compiled with `options`; the error is PCRE2-like text.
    pub(crate) fn new(pattern: &str, options: Options) -> Result<Self, String> {
        let mut p = pattern.as_bytes();
        let mut utf = false;
        let mut limit = None;
        // Options at the start: `(*UTF)`, `(*LIMIT_MATCH=n)`...
        while p.starts_with(b"(*") {
            let Some(close) = p.iter().position(|&c| c == b')') else {
                break;
            };
            let verb = &p[2..close];
            match verb {
                b"UTF" | b"UTF8" => utf = true,
                b"NO_START_OPT" | b"NO_AUTO_POSSESS" | b"NO_DOTSTAR_ANCHOR" | b"NO_JIT" | b"LF"
                | b"BSR_ANYCRLF" | b"BSR_UNICODE" => {}
                _ if verb.starts_with(b"LIMIT_MATCH=") => {
                    let n = std::str::from_utf8(&verb[12..])
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or("bad (*LIMIT_MATCH=) value")?;
                    limit = Some(n);
                }
                _ if verb.starts_with(b"LIMIT_DEPTH=") || verb.starts_with(b"LIMIT_HEAP=") => {}
                _ => break,
            }
            p = &p[close + 1..];
        }
        if utf && std::str::from_utf8(p).is_err() {
            return Err("UTF-8 error in pattern".into());
        }
        let mut parser = Parser {
            p,
            i: 0,
            flags: Flags {
                caseless: options.caseless,
                multiline: options.multiline,
                dotall: options.dotall,
                extended: false,
                no_auto_capture: false,
                ungreedy: false,
                dollar_endonly: options.dollar_endonly,
            },
            utf,
            next_group: 0,
            total_groups: count_groups(p),
            names: Vec::new(),
            depth: 0,
            looks: 0,
        };
        let mut node = parser.parse_alt()?;
        if parser.i < p.len() {
            return parser.err("unmatched closing parenthesis");
        }
        let names = std::mem::take(&mut parser.names);
        resolve_names(&mut node, &names)?;
        check_backrefs(&node, parser.next_group)?;
        let mut compiler = Compiler {
            prog: Vec::new(),
            sets: Vec::new(),
            classes: Vec::new(),
            class_index: HashMap::new(),
            class_ranges: 0,
            work: 0,
            regs: 0,
            utf,
        };
        compiler.compile(&node)?;
        compiler.emit(Inst::Match)?;
        let mut first = [0u64; 4];
        let first = match (utf, first_bytes(&node, &mut first)) {
            (false, Some(false)) => Some(Box::new(first)),
            _ => None,
        };
        Ok(Self {
            prog: compiler.prog,
            sets: compiler.sets,
            classes: compiler.classes,
            groups: parser.next_group + 1,
            regs: compiler.regs as usize,
            utf,
            first,
            anchored: anchored(&node),
            limit,
        })
    }

    /// The number of groups, the whole match included.
    pub(crate) fn groups(&self) -> usize {
        self.groups
    }

    /// The leftmost match starting at `start` or later, with each group's
    /// place, as PCRE2 finds it; the bytes before `start` are there for
    /// look-behind and `\b` to read.
    #[cfg(test)]
    pub(crate) fn search(&self, hay: &[u8], start: usize) -> Result<Option<Groups>, MatchError> {
        let mut budget = match_limit();
        self.search_with_budget(hay, start, &mut budget)
    }

    /// [`search`](Self::search) charging its steps against a shared `budget`.
    pub(crate) fn search_with_budget(
        &self,
        hay: &[u8],
        start: usize,
        budget: &mut u64,
    ) -> Result<Option<Groups>, MatchError> {
        if self.utf && std::str::from_utf8(hay).is_err() {
            return Err(MatchError::BadUtf8);
        }
        if *budget == 0 {
            return Err(MatchError::Limit);
        }
        let limit = match self.limit {
            Some(own) => own.min(*budget),
            None => *budget,
        };
        let mut vm = Vm {
            re: self,
            hay,
            caps: vec![usize::MAX; 2 * self.groups],
            opens: vec![usize::MAX; self.groups],
            regs: vec![usize::MAX; self.regs],
            keep: 0,
            stack: Vec::new(),
            steps: 0,
            limit,
            search_start: start,
            sub_depth: 0,
        };
        let mut at = start;
        let result = loop {
            if at > hay.len() {
                break Ok(None);
            }
            if self.anchored && at > 0 {
                break Ok(None);
            }
            if let Some(first) = &self.first {
                match hay[at..].iter().position(|&b| has_bit(first, b)) {
                    Some(skip) => at += skip,
                    None => break Ok(None),
                }
            }
            vm.caps.fill(usize::MAX);
            vm.opens.fill(usize::MAX);
            vm.keep = at;
            vm.stack.clear();
            match vm.run(0, at, None) {
                Ok(Some(end)) => {
                    let mut out = Vec::with_capacity(self.groups);
                    out.push(Some((vm.keep.min(end), end)));
                    for g in 1..self.groups {
                        let (s, e) = (vm.caps[2 * g], vm.caps[2 * g + 1]);
                        out.push((s != usize::MAX && e != usize::MAX).then_some((s, e)));
                    }
                    break Ok(Some(out));
                }
                Ok(None) => {}
                Err(err) => break Err(err),
            }
            at += 1;
            if self.utf {
                while at < hay.len() && (hay[at] & 0xc0) == 0x80 {
                    at += 1;
                }
            }
        };
        *budget = budget.saturating_sub(vm.steps);
        result
    }

    /// [`search`](Self::search), its error recorded for the transaction
    /// ([`take_error`]) and taken as no match.
    pub(crate) fn search_reporting(&self, hay: &[u8], start: usize) -> Option<Groups> {
        let mut budget = match_limit();
        self.search_reporting_with_budget(hay, start, &mut budget)
    }

    /// [`search_with_budget`](Self::search_with_budget), recording any error
    /// and exhausting `budget` on failure.
    pub(crate) fn search_reporting_with_budget(
        &self,
        hay: &[u8],
        start: usize,
        budget: &mut u64,
    ) -> Option<Groups> {
        match self.search_with_budget(hay, start, budget) {
            Ok(found) => found,
            Err(error) => {
                *budget = 0;
                report(error);
                None
            }
        }
    }
}

// -------------------------------------------------------------- matching

enum Frame {
    Alt(u32, usize),
    Cap(u32, usize),
    Open(u32, usize),
    Reg(u32, usize),
    Keep(usize),
    GiveBack {
        pc: u32,
        min: usize,
        pos: usize,
    },
    TakeMore {
        pc: u32,
        unit: Unit,
        max: usize,
        pos: usize,
    },
}

struct Vm<'r, 'h> {
    re: &'r Regex,
    hay: &'h [u8],
    caps: Vec<usize>,
    opens: Vec<usize>,
    regs: Vec<usize>,
    keep: usize,
    stack: Vec<Frame>,
    steps: u64,
    limit: u64,
    search_start: usize,
    sub_depth: usize,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

impl Vm<'_, '_> {
    fn unit_matches(&self, unit: Unit, b: u8) -> bool {
        match unit {
            Unit::Byte(x) => b == x,
            Unit::Set(i) => has_bit(&self.re.sets[i as usize], b),
            Unit::Any => true,
            Unit::AnyNoNl => b != b'\n',
        }
    }

    /// The code point at `pos` (UTF mode; the subject was checked) and its
    /// length.
    fn char_at(&self, pos: usize) -> Option<(u32, usize)> {
        let rest = self.hay.get(pos..)?;
        let len = match *rest.first()? {
            b if b < 0x80 => 1,
            b if b >= 0xf0 => 4,
            b if b >= 0xe0 => 3,
            _ => 2,
        };
        let text = std::str::from_utf8(rest.get(..len)?).ok()?;
        Some((text.chars().next()? as u32, len))
    }

    /// Compare two equal-length byte slices while charging `self.steps` per
    /// 64-byte chunk so long backreferences cannot bypass `SecPcreMatchLimit`.
    fn match_bytes_budgeted(
        &mut self,
        a: &[u8],
        b: &[u8],
        caseless: bool,
    ) -> Result<bool, MatchError> {
        for (ca, cb) in a.chunks(64).zip(b.chunks(64)) {
            let same = if caseless {
                ca.eq_ignore_ascii_case(cb)
            } else {
                ca == cb
            };
            if !same {
                return Ok(false);
            }
            self.steps += 1;
            if self.steps > self.limit {
                return Err(MatchError::Limit);
            }
        }
        Ok(true)
    }

    /// Where a caseless back-reference to `hay[s..e]` ends at `pos` (UTF
    /// mode: code points compared by their simple case folding), if it
    /// matches there.
    fn caseless_utf_backref(
        &mut self,
        s: usize,
        e: usize,
        mut pos: usize,
    ) -> Result<Option<usize>, MatchError> {
        let fold = |c: u32| {
            char::from_u32(c).map_or(c, |ch| {
                let mut lower = ch.to_lowercase();
                match (lower.next(), lower.next()) {
                    (Some(l), None) => l as u32,
                    _ => c,
                }
            })
        };
        let mut at = s;
        let mut compared = 0usize;
        while at < e {
            let Some((want, len)) = self.char_at(at) else {
                return Ok(None);
            };
            let Some((got, got_len)) = self.char_at(pos) else {
                return Ok(None);
            };
            if want != got && fold(want) != fold(got) {
                return Ok(None);
            }
            compared += 1;
            if compared & 63 == 0 {
                self.steps += 1;
                if self.steps > self.limit {
                    return Err(MatchError::Limit);
                }
            }
            at += len;
            pos += got_len;
        }
        Ok(Some(pos))
    }

    fn assert(&self, a: Assert, pos: usize) -> bool {
        let h = self.hay;
        let n = h.len();
        match a {
            Assert::Start => pos == 0,
            Assert::LineStart => pos == 0 || (h[pos - 1] == b'\n' && pos < n),
            Assert::End => pos == n || (pos + 1 == n && h[pos] == b'\n'),
            Assert::EndOnly => pos == n,
            Assert::LineEnd => pos == n || h[pos] == b'\n',
            Assert::Word | Assert::NotWord => {
                let before = pos > 0 && is_word(h[pos - 1]);
                let after = pos < n && is_word(h[pos]);
                (before != after) == (a == Assert::Word)
            }
            Assert::SearchStart => pos == self.search_start,
        }
    }

    fn push(&mut self, frame: Frame) -> Result<(), MatchError> {
        if self.stack.len() >= MAX_STACK {
            return Err(MatchError::Limit);
        }
        self.stack.push(frame);
        Ok(())
    }

    fn set_cap(&mut self, slot: u32, pos: usize) -> Result<(), MatchError> {
        let old = self.caps[slot as usize];
        self.push(Frame::Cap(slot, old))?;
        self.caps[slot as usize] = pos;
        Ok(())
    }

    /// Undo back to `base`, or to the latest branch to try: its place.
    fn backtrack(&mut self, base: usize) -> Result<Option<(u32, usize)>, MatchError> {
        while self.stack.len() > base {
            match self.stack.pop().expect("above base") {
                Frame::Alt(pc, pos) => return Ok(Some((pc, pos))),
                Frame::Cap(slot, old) => self.caps[slot as usize] = old,
                Frame::Open(g, old) => self.opens[g as usize] = old,
                Frame::Reg(reg, old) => self.regs[reg as usize] = old,
                Frame::Keep(old) => self.keep = old,
                Frame::GiveBack { pc, min, pos } => {
                    let mut new = pos - 1;
                    if self.re.utf {
                        while new > min && (self.hay[new] & 0xc0) == 0x80 {
                            new -= 1;
                        }
                    }
                    if new > min {
                        self.push(Frame::GiveBack { pc, min, pos: new })?;
                    }
                    return Ok(Some((pc, new)));
                }
                Frame::TakeMore { pc, unit, max, pos } => {
                    if pos < max && self.unit_matches(unit, self.hay[pos]) {
                        if pos + 1 < max {
                            self.push(Frame::TakeMore {
                                pc,
                                unit,
                                max,
                                pos: pos + 1,
                            })?;
                        }
                        return Ok(Some((pc, pos + 1)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Drop the branches a successful sub-match left above `base`, keeping
    /// one undo record for each capture, register and `\K` it changed (the
    /// value from before it), so that backtracking past it restores them.
    fn commit(&mut self, base: usize) {
        let mut kept: Vec<Frame> = Vec::new();
        let mut seen_caps: Vec<u32> = Vec::new();
        let mut seen_opens: Vec<u32> = Vec::new();
        let mut seen_regs: Vec<u32> = Vec::new();
        let mut seen_keep = false;
        for frame in self.stack.drain(base..) {
            match frame {
                Frame::Cap(slot, old) if !seen_caps.contains(&slot) => {
                    seen_caps.push(slot);
                    kept.push(Frame::Cap(slot, old));
                }
                Frame::Open(g, old) if !seen_opens.contains(&g) => {
                    seen_opens.push(g);
                    kept.push(Frame::Open(g, old));
                }
                Frame::Reg(reg, old) if !seen_regs.contains(&reg) => {
                    seen_regs.push(reg);
                    kept.push(Frame::Reg(reg, old));
                }
                Frame::Keep(old) if !seen_keep => {
                    seen_keep = true;
                    kept.push(Frame::Keep(old));
                }
                _ => {}
            }
        }
        self.stack.extend(kept);
    }

    /// Undo everything above `base`.
    fn unwind(&mut self, base: usize) {
        while self.stack.len() > base {
            match self.stack.pop().expect("above base") {
                Frame::Cap(slot, old) => self.caps[slot as usize] = old,
                Frame::Open(g, old) => self.opens[g as usize] = old,
                Frame::Reg(reg, old) => self.regs[reg as usize] = old,
                Frame::Keep(old) => self.keep = old,
                _ => {}
            }
        }
    }

    /// Run from `pc` at `pos` to `Match` or `SubEnd` (ending at `end_at`,
    /// when given): the end of the match found, its branches left on the
    /// stack above where it began, or `None` with the state as it was.
    fn run(
        &mut self,
        mut pc: u32,
        mut pos: usize,
        end_at: Option<usize>,
    ) -> Result<Option<usize>, MatchError> {
        let base = self.stack.len();
        let hay = self.hay;
        loop {
            self.steps += 1;
            if self.steps > self.limit {
                return Err(MatchError::Limit);
            }
            let ok = match &self.re.prog[pc as usize] {
                Inst::Unit(unit) => {
                    if pos < hay.len() && self.unit_matches(*unit, hay[pos]) {
                        pos += 1;
                        pc += 1;
                        true
                    } else {
                        false
                    }
                }
                Inst::UChar(c) => match self.char_at(pos) {
                    Some((x, len)) if x == *c => {
                        pos += len;
                        pc += 1;
                        true
                    }
                    _ => false,
                },
                Inst::UClass(i) => match self.char_at(pos) {
                    Some((x, len)) if self.re.classes[*i as usize].contains(x) => {
                        pos += len;
                        pc += 1;
                        true
                    }
                    _ => false,
                },
                Inst::UAny(dotall) => match self.char_at(pos) {
                    Some((x, len)) if *dotall || x != 0x0a => {
                        pos += len;
                        pc += 1;
                        true
                    }
                    _ => false,
                },
                Inst::Split(a, b) => {
                    self.push(Frame::Alt(*b, pos))?;
                    pc = *a;
                    true
                }
                Inst::Jmp(t) => {
                    pc = *t;
                    true
                }
                Inst::Open(g) => {
                    let g = *g as usize;
                    let old = self.opens[g];
                    self.push(Frame::Open(g as u32, old))?;
                    self.opens[g] = pos;
                    pc += 1;
                    true
                }
                Inst::Close(g) => {
                    let g = *g;
                    let open = self.opens[g as usize];
                    self.set_cap(2 * g, open)?;
                    self.set_cap(2 * g + 1, pos)?;
                    pc += 1;
                    true
                }
                Inst::Assert(a) => {
                    if self.assert(*a, pos) {
                        pc += 1;
                        true
                    } else {
                        false
                    }
                }
                Inst::Backref(g, caseless) => {
                    let (s, e) = (self.caps[2 * *g as usize], self.caps[2 * *g as usize + 1]);
                    if s == usize::MAX || e == usize::MAX {
                        false
                    } else if *caseless && self.re.utf {
                        match self.caseless_utf_backref(s, e, pos)? {
                            Some(after) => {
                                pos = after;
                                pc += 1;
                                true
                            }
                            None => false,
                        }
                    } else {
                        let len = e - s;
                        let same = if let Some(here) = hay.get(pos..pos + len) {
                            self.match_bytes_budgeted(here, &hay[s..e], *caseless)?
                        } else {
                            false
                        };
                        if same {
                            pos += len;
                            pc += 1;
                        }
                        same
                    }
                }
                Inst::Look {
                    behind,
                    negate,
                    end,
                } => {
                    if self.sub_depth >= MAX_NESTING {
                        return Err(MatchError::Limit);
                    }
                    let (body, end, negate, behind) = (pc + 1, *end, *negate, *behind);
                    let inner = self.stack.len();
                    self.sub_depth += 1;
                    let found = match behind {
                        None => self.run(body, pos, None).map(|r| r.is_some()),
                        Some((min, max)) => {
                            let mut matched = Ok(false);
                            for len in (min..=max.min(pos)).rev() {
                                let from = pos - len;
                                if self.re.utf && from < hay.len() && (hay[from] & 0xc0) == 0x80 {
                                    continue;
                                }
                                match self.run(body, from, Some(pos)) {
                                    Ok(Some(_)) => {
                                        matched = Ok(true);
                                        break;
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        matched = Err(err);
                                        break;
                                    }
                                }
                            }
                            matched
                        }
                    };
                    self.sub_depth -= 1;
                    let found = found?;
                    match (found, negate) {
                        (true, false) => {
                            self.commit(inner);
                            pc = end;
                            true
                        }
                        (false, true) => {
                            pc = end;
                            true
                        }
                        (true, true) => {
                            self.unwind(inner);
                            false
                        }
                        (false, false) => false,
                    }
                }
                Inst::Atomic { end } => {
                    if self.sub_depth >= MAX_NESTING {
                        return Err(MatchError::Limit);
                    }
                    let end = *end;
                    let inner = self.stack.len();
                    self.sub_depth += 1;
                    let res = self.run(pc + 1, pos, None);
                    self.sub_depth -= 1;
                    match res? {
                        Some(after) => {
                            self.commit(inner);
                            pos = after;
                            pc = end;
                            true
                        }
                        None => false,
                    }
                }
                Inst::SubEnd | Inst::Match => {
                    if end_at.is_none_or(|e| e == pos) {
                        return Ok(Some(pos));
                    }
                    false
                }
                Inst::Keep => {
                    let old = self.keep;
                    self.push(Frame::Keep(old))?;
                    self.keep = pos;
                    pc += 1;
                    true
                }
                Inst::ProgressSet(reg) => {
                    let old = self.regs[*reg as usize];
                    self.push(Frame::Reg(*reg, old))?;
                    self.regs[*reg as usize] = pos;
                    pc += 1;
                    true
                }
                Inst::ProgressCheck(reg, exit) => {
                    pc = if self.regs[*reg as usize] == pos {
                        *exit
                    } else {
                        pc + 1
                    };
                    true
                }
                Inst::Run {
                    unit,
                    min,
                    max,
                    greedy,
                } => {
                    let (unit, min, max, greedy) = (*unit, *min as usize, *max as usize, *greedy);
                    let room = hay.len() - pos;
                    let mut k = 0;
                    let cap = max.min(room);
                    while k < cap && self.unit_matches(unit, hay[pos + k]) {
                        k += 1;
                    }
                    self.steps += (k / 64) as u64;
                    if self.steps > self.limit {
                        return Err(MatchError::Limit);
                    }
                    if k < min {
                        false
                    } else if greedy {
                        if k > min {
                            self.push(Frame::GiveBack {
                                pc: pc + 1,
                                min: pos + min,
                                pos: pos + k,
                            })?;
                        }
                        pos += k;
                        pc += 1;
                        true
                    } else {
                        if k > min {
                            self.push(Frame::TakeMore {
                                pc: pc + 1,
                                unit,
                                max: pos + k,
                                pos: pos + min,
                            })?;
                        }
                        pos += min;
                        pc += 1;
                        true
                    }
                }
                Inst::Fail => false,
            };
            if !ok {
                match self.backtrack(base)? {
                    Some((next_pc, next_pos)) => {
                        pc = next_pc;
                        pos = next_pos;
                    }
                    None => return Ok(None),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RX: Options = Options {
        caseless: false,
        multiline: true,
        dotall: true,
        dollar_endonly: false,
    };

    fn find(pattern: &str, hay: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
        Regex::new(pattern, RX).unwrap().search(hay, 0).unwrap()
    }

    fn whole(pattern: &str, hay: &[u8]) -> Option<(usize, usize)> {
        find(pattern, hay).map(|c| c[0].unwrap())
    }

    #[test]
    fn look_around() {
        assert_eq!(whole("<\\?(?!xml)", b"<?php"), Some((0, 2)));
        assert_eq!(whole("<\\?(?!xml)", b"<?xml"), None);
        assert_eq!(whole("(?<=a)b", b"xab"), Some((2, 3)));
        assert_eq!(whole("(?<![0-9])[0-9]{3}", b"x1234 567"), Some((1, 4)));
        assert_eq!(whole("foo(?=bar)", b"foobaz foobar"), Some((7, 10)));
    }

    #[test]
    fn backrefs_atomic_possessive_keep() {
        assert_eq!(whole("(a+)b\\1", b"aaabaa"), Some((1, 6)));
        assert_eq!(whole("(?i)(ab)\\1", b"abAB"), Some((0, 4)));
        assert_eq!(whole("(?>a+)ab", b"aaab"), None);
        assert_eq!(whole("a++b", b"aaab"), Some((0, 4)));
        assert_eq!(whole("a++a", b"aaa"), None);
        assert_eq!(whole("\\d\\K\\d{3}", b"x12345"), Some((2, 5)));
        assert_eq!(whole("(?<n>x)\\k<n>", b"axx"), Some((1, 3)));
    }

    #[test]
    fn anchors_and_newlines() {
        assert_eq!(whole("^b", b"a\nb"), Some((2, 3)));
        assert_eq!(whole("^", b"a\n"), Some((0, 0)));
        assert_eq!(find("^$", b"a\n").map(|c| c[0]), None);
        assert_eq!(whole("a\\Z", b"a\n"), Some((0, 1)));
        assert_eq!(whole("a\\z", b"a\n"), None);
    }

    #[test]
    fn empty_loops_end() {
        assert_eq!(whole("(a|)*b", b"b"), Some((0, 1)));
        assert_eq!(whole("(?:a*)*c", b"aac"), Some((0, 3)));
    }

    #[test]
    fn limits_stop_a_runaway_search() {
        let re = Regex::new("(a+)+$", RX).unwrap();
        let mut hay = vec![b'a'; 40];
        hay.push(b'!');
        assert_eq!(re.search(&hay, 0), Err(MatchError::Limit));
        set_match_limit(Some(50));
        assert_eq!(
            Regex::new("(x|y)*z", RX)
                .unwrap()
                .search(b"xyxyxyxyxyxyxyxyxyxyxyxyxyxyxyxyxy", 0),
            Err(MatchError::Limit)
        );
        set_match_limit(None);
    }

    #[test]
    fn refused_constructs() {
        for pattern in [
            "(?R)",
            "(?1)",
            "(*COMMIT)a",
            "\\p{L}",
            "(?(1)a|b)",
            "(",
            "a)",
            "a{2,1}",
        ] {
            assert!(Regex::new(pattern, RX).is_err(), "{pattern}");
        }
    }

    /// Against libpcre2, where it is at hand: `WAFI_PCRE_REF` names a
    /// program reading `flags<TAB>pattern hex<TAB>subject hex` lines and
    /// printing PCRE2's match (`ERR`, `NOMATCH`, `LIMIT` or the groups).
    #[test]
    fn same_as_pcre2() {
        let Some(reference) = wafi_common::test_env::require("WAFI_PCRE_REF") else {
            return;
        };
        let cases = generated_cases();
        let input: String = cases
            .iter()
            .map(|(flags, p, s)| format!("{flags}\t{}\t{}\n", hex(p.as_bytes()), hex(s)))
            .collect();
        let mut child = std::process::Command::new(reference)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        let lines: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), cases.len());
        let (mut compared, mut differ, mut accepted_more, mut limited) =
            (0, Vec::new(), Vec::new(), 0);
        for ((flags, pattern, subject), theirs) in cases.iter().zip(&lines) {
            let options = Options {
                caseless: flags.contains('i'),
                multiline: flags.contains('m'),
                dotall: flags.contains('s'),
                dollar_endonly: flags.contains('e'),
            };
            let ours = match Regex::new(pattern, options) {
                Err(_) => "ERR".to_string(),
                Ok(re) => match re.search(subject, 0) {
                    Err(MatchError::Limit) => "LIMIT".to_string(),
                    Err(MatchError::BadUtf8) => "MERR".to_string(),
                    Ok(None) => "NOMATCH".to_string(),
                    Ok(Some(groups)) => groups
                        .iter()
                        .map(|g| g.map_or("-1,-1".to_string(), |(s, e)| format!("{s},{e}")))
                        .collect::<Vec<_>>()
                        .join(" "),
                },
            };
            // Patterns PCRE2 refuses that this matcher takes (variable
            // look-behind) are not compared.
            if theirs == "ERR" || theirs == "LIMIT" {
                if ours != "ERR" && theirs == "ERR" {
                    accepted_more.push(pattern.clone());
                }
                continue;
            }
            // This matcher counts its steps finer than PCRE2 counts its
            // match limit: past its own limit on a search PCRE2 finishes,
            // it stops (a rule then neither matches nor fails).
            if ours == "LIMIT" {
                limited += 1;
                continue;
            }
            compared += 1;
            if ours != *theirs {
                differ.push(format!(
                    "{flags} /{pattern}/ {:?}: ours {ours}, pcre2 {theirs}",
                    String::from_utf8_lossy(subject)
                ));
            }
        }
        assert!(
            differ.is_empty(),
            "{} of {compared} differ:\n{}",
            differ.len(),
            differ[..differ.len().min(40)].join("\n")
        );
        assert!(compared > 1000, "only {compared} compared");
        accepted_more.dedup();
        eprintln!(
            "PCRE2 reference: {compared} compared, {limited} past the match limit here, {} refused by PCRE2 ({} of them taken here: {:?})",
            cases.len() - compared - limited,
            accepted_more.len(),
            &accepted_more[..accepted_more.len().min(60)]
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Patterns made of the constructs this matcher supports, nested, and
    /// subjects over a small alphabet, so that they match in many ways.
    fn generated_cases() -> Vec<(String, String, Vec<u8>)> {
        // More, or others, with WAFI_PCRE_CASES and WAFI_PCRE_SEED.
        let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
        let mut seed = env("WAFI_PCRE_SEED").unwrap_or(0x2545_f491_4f6c_dd1d) | 1;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        let count = env("WAFI_PCRE_CASES").unwrap_or(1500);
        let subjects: [&[u8]; 17] = [
            b"",
            b"a",
            b"ab",
            b"aab",
            b"abab",
            b"ba",
            b"a\nb",
            b"ab\n",
            b"xaby",
            b"aaa",
            b"bbb",
            b"a1 b2\n",
            b"abba\nbaab",
            b"Ab aB",
            "a\u{e9}b".as_bytes(),
            "\u{c9}\u{e9}a".as_bytes(),
            b"a\xe9b",
        ];
        let mut cases = Vec::new();
        for _ in 0..count {
            let mut groups = 0;
            let mut pattern = gen_seq(&mut next, 3, &mut groups);
            let flags = ["ms", "s", "", "i", "ime", "e", "mi"][next() % 7];
            if next() % 4 == 0 {
                pattern = format!("(*UTF){pattern}");
            }
            for subject in subjects {
                cases.push((flags.to_string(), pattern.clone(), subject.to_vec()));
            }
        }
        cases
    }

    /// A sequence of quantified atoms, `depth` levels of groups at most.
    fn gen_seq(next: &mut impl FnMut() -> usize, depth: usize, groups: &mut usize) -> String {
        let atoms = [
            "a",
            "b",
            "ab",
            "[ab]",
            "[^a]",
            ".",
            "\\d",
            "\\w",
            "\\s",
            "x",
            "\\n",
            "[a-b\\d]",
            "A",
            "\u{e9}",
            "[\u{e9}-\u{ea}]",
            "[^\u{e9}]",
            "\\x{e9}",
            "\\h",
        ];
        let asserts = ["\\b", "\\B", "^", "$", "\\Z", "\\z", "\\A", "\\K"];
        let quantifiers = [
            "", "", "", "*", "+", "?", "{2}", "{1,2}", "*?", "+?", "??", "*+", "++", "{0,2}+",
            "{2,}",
        ];
        let mut out = String::new();
        for _ in 0..1 + next() % 4 {
            let pick = next() % 10;
            let atom = if pick < 4 || depth == 0 {
                atoms[next() % atoms.len()].to_string()
            } else if pick == 4 {
                out.push_str(asserts[next() % asserts.len()]);
                continue;
            } else if pick == 5 && *groups > 0 {
                format!("\\{}", 1 + next() % *groups)
            } else {
                let inner = gen_alt(next, depth - 1, groups);
                match next() % 8 {
                    0 | 1 => {
                        *groups += 1;
                        format!("({inner})")
                    }
                    2 => format!("(?:{inner})"),
                    3 => format!("(?>{inner})"),
                    4 => format!("(?={inner})"),
                    5 => format!("(?!{inner})"),
                    6 => {
                        // Look-behind of one fixed length per branch.
                        let fixed = ["a", "ab", "[ab]", "a|b", "ab|ba", "\\d"][next() % 6];
                        return format!(
                            "{out}(?<{}{fixed})",
                            if next() % 2 == 0 { "=" } else { "!" }
                        );
                    }
                    _ => format!("(?i:{inner})"),
                }
            };
            out.push_str(&atom);
            out.push_str(quantifiers[next() % quantifiers.len()]);
        }
        out
    }

    fn gen_alt(next: &mut impl FnMut() -> usize, depth: usize, groups: &mut usize) -> String {
        let mut alts = vec![gen_seq(next, depth, groups)];
        if next() % 3 == 0 {
            alts.push(gen_seq(next, depth, groups));
        }
        alts.join("|")
    }
}
