//! `pattern`s: a [`Sequence`] matched a byte at a time where the pattern
//! is one, else a regex.

use anyhow::Context;
use regex::Regex;

use super::compile::Compiler;

impl Compiler<'_> {
    /// A pattern, made once however often it is used.
    pub(super) fn pattern(&mut self, p: &str) -> anyhow::Result<Pattern> {
        if let Some(re) = self.regexes.get(p) {
            return Ok(re.clone());
        }
        let text = ecma(p);
        let re = match Sequence::parse(p) {
            Some(sequence) => Pattern::Sequence(sequence, text.into()),
            None => Pattern::Regex(
                regex::RegexBuilder::new(&text)
                    .size_limit(1 << 20)
                    .build()
                    .with_context(|| {
                        format!(
                            "pattern {p:?} is not supported (the regex crate's syntax, no lookaround)"
                        )
                    })?,
            ),
        };
        self.regexes.insert(p.to_string(), re.clone());
        Ok(re)
    }
}

/// A pattern: a [`Sequence`] where it is one, else a regex.
#[derive(Clone, Debug)]
pub(super) enum Pattern {
    /// With the regex crate's text of the pattern (for messages).
    Sequence(Sequence, Box<str>),
    Regex(Regex),
}

impl Pattern {
    #[inline]
    pub(super) fn is_match(&self, s: &str) -> bool {
        match self {
            Pattern::Sequence(sequence, _) => sequence.is_match(s.as_bytes()),
            Pattern::Regex(re) => re.is_match(s),
        }
    }

    /// The regex crate's text of the pattern.
    pub(super) fn as_str(&self) -> &str {
        match self {
            Pattern::Sequence(_, text) => text,
            Pattern::Regex(re) => re.as_str(),
        }
    }
}

/// The patterns schemas mostly have: `^`, then ASCII sets (characters,
/// classes, `\d`, `\w`) each a number of times, then `$` (`^[A-Z]{2}$`,
/// `^\+[1-9][0-9]{6,14}$`). Matched a byte at a time without a regex:
/// greedily, which finds a match when there is one, as no set taken a
/// varying number of times shares a character with what may follow it
/// (else the pattern is no sequence).
#[derive(Clone, Debug)]
pub(super) struct Sequence(Vec<Repeat>);

/// A set of ASCII bytes, taken `min..=max` times.
#[derive(Clone, Debug)]
struct Repeat {
    /// By byte, whether it is in the set (a load, not a shift, per byte).
    set: [bool; 128],
    min: u32,
    max: u32,
}

impl Sequence {
    pub(super) fn parse(pattern: &str) -> Option<Sequence> {
        // (An escaped `$` last leaves a lone `\`: no sequence.)
        let body = pattern.strip_prefix('^')?.strip_suffix('$')?;
        let b = body.as_bytes();
        // An escape the regex crate reads alike: a set (`\d`, `\w`) or
        // one of the characters it would mean otherwise.
        let escape = |c: u8| -> Option<(u128, bool)> {
            match c {
                b'd' => Some((range(b'0', b'9'), false)),
                b'w' => Some((
                    range(b'0', b'9') | range(b'A', b'Z') | range(b'a', b'z') | 1 << b'_',
                    false,
                )),
                c if b"\\.+*?()[]{}|^$-/".contains(&c) => Some((1 << c, true)),
                _ => None,
            }
        };
        let mut repeats: Vec<Repeat> = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let set = match b[i] {
                b'[' => {
                    i += 1;
                    let mut set = 0u128;
                    let mut first = true;
                    loop {
                        let c = *b.get(i)?;
                        if c == b']' && !first {
                            i += 1;
                            break;
                        }
                        // (No negation, nesting, non-ASCII; a `-` is itself
                        // first or last only.)
                        if (c == b'^' && first)
                            || c == b'['
                            || !c.is_ascii()
                            || (c == b'-' && !first && b.get(i + 1) != Some(&b']'))
                        {
                            return None;
                        }
                        first = false;
                        let (single, lo) = if c == b'\\' {
                            let (set, one) = escape(*b.get(i + 1)?)?;
                            i += 2;
                            (set, one.then_some(b[i - 1]))
                        } else {
                            i += 1;
                            (1u128 << c, Some(c))
                        };
                        // A range `a-z`.
                        if b.get(i) == Some(&b'-') && b.get(i + 1).is_some_and(|c| *c != b']') {
                            let hi = b[i + 1];
                            match lo {
                                Some(lo) if hi.is_ascii() && hi >= lo && !b"\\[".contains(&hi) => {
                                    set |= range(lo, hi);
                                    i += 2;
                                }
                                _ => return None,
                            }
                        } else {
                            set |= single;
                        }
                    }
                    set
                }
                b'\\' => {
                    let (set, _) = escape(*b.get(i + 1)?)?;
                    i += 2;
                    set
                }
                c if c.is_ascii() && !b"^$.|?*+()[]{}".contains(&c) => {
                    i += 1;
                    1 << c
                }
                _ => return None,
            };
            let (min, max) = match b.get(i) {
                Some(b'?') => (0, 1),
                Some(b'*') => (0, u32::MAX),
                Some(b'+') => (1, u32::MAX),
                Some(b'{') => {
                    let end = i + body[i..].find('}')?;
                    let inner = &body[i + 1..end];
                    if !inner.bytes().all(|c| c.is_ascii_digit() || c == b',') {
                        return None;
                    }
                    let (lo, hi): (u32, u32) = match inner.split_once(',') {
                        Some((lo, "")) => (lo.parse().ok()?, u32::MAX),
                        Some((lo, hi)) => (lo.parse().ok()?, hi.parse().ok()?),
                        None => (inner.parse().ok()?, inner.parse().ok()?),
                    };
                    // (Large counts: the regex crate's size limit decides.)
                    if lo > hi || (hi > 1000 && hi != u32::MAX) {
                        return None;
                    }
                    i = end;
                    (lo, hi)
                }
                _ => {
                    i -= 1;
                    (1, 1)
                }
            };
            i += 1;
            // (No lazy or stacked quantifiers.)
            if matches!(b.get(i), Some(b'?' | b'*' | b'+' | b'{')) {
                return None;
            }
            repeats.push(Repeat {
                set: std::array::from_fn(|c| set & (1 << c) != 0),
                min,
                max,
            });
        }
        // What a varying repeat takes may not start what follows.
        for (at, r) in repeats.iter().enumerate() {
            if r.min == r.max {
                continue;
            }
            for next in &repeats[at + 1..] {
                if next.set.iter().zip(&r.set).any(|(a, b)| *a && *b) {
                    return None;
                }
                if next.min > 0 {
                    break;
                }
            }
        }
        Some(Sequence(repeats))
    }

    pub(super) fn is_match(&self, s: &[u8]) -> bool {
        let mut at = 0;
        for r in &self.0 {
            let mut taken = 0;
            while taken < r.max
                && let Some(c) = s.get(at)
                && r.set.get(usize::from(*c)) == Some(&true)
            {
                taken += 1;
                at += 1;
            }
            if taken < r.min {
                return false;
            }
        }
        at == s.len()
    }
}

/// The ASCII bytes `lo..=hi`.
fn range(lo: u8, hi: u8) -> u128 {
    (lo..=hi).fold(0, |set, c| set | 1 << c)
}

/// An ECMA-262 pattern (the dialect of JSON Schema) in the regex crate's
/// syntax: `\d`, `\w` and `\s` as ECMA-262 defines them (ASCII digits and
/// word characters; its whitespace set), `.` not matching line
/// terminators, and `[`, `&`, `~` literal in a class (they are set
/// operators in the regex crate's classes).
pub(super) fn ecma(pattern: &str) -> String {
    const SPACE: &str = "\\t\\n\\x0B\\x0C\\r \\x{A0}\\x{1680}\\x{2000}-\\x{200A}\\x{2028}\\x{2029}\\x{202F}\\x{205F}\\x{3000}\\x{FEFF}";
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    let mut class_start = false;
    while let Some(c) = chars.next() {
        let first = std::mem::take(&mut class_start);
        match c {
            '\\' => {
                let Some(e) = chars.next() else {
                    out.push('\\');
                    break;
                };
                let (set, negated) = match e {
                    'd' | 'D' => ("0-9", e == 'D'),
                    'w' | 'W' => ("A-Za-z0-9_", e == 'W'),
                    's' | 'S' => (SPACE, e == 'S'),
                    _ => {
                        out.push('\\');
                        out.push(e);
                        continue;
                    }
                };
                // In a class, a nested class (a union in the regex crate).
                out.push_str(&format!("[{}{set}]", if negated { "^" } else { "" }));
            }
            '.' if !in_class => out.push_str("[^\\n\\r\\x{2028}\\x{2029}]"),
            '[' if !in_class => {
                in_class = true;
                class_start = true;
                out.push('[');
                if chars.peek() == Some(&'^') {
                    out.push(chars.next().expect("peeked"));
                    class_start = true;
                }
            }
            '[' | '&' | '~' if in_class => {
                out.push('\\');
                out.push(c);
            }
            ']' if in_class && !first => {
                in_class = false;
                out.push(']');
            }
            _ => out.push(c),
        }
    }
    out
}
