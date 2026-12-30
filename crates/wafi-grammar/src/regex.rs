//! Token patterns: a byte regular-expression subset, Thompson NFA, and the
//! per-mode DFA with its load-time linearity check
//! (docs/semantic-declarative-engine.md §1.4).

use std::collections::HashMap;

use crate::spec::MAX_NESTING;

pub(crate) type Mask = [u64; 4];

pub(crate) const EMPTY: Mask = [0; 4];
pub(crate) const FULL: Mask = [u64::MAX; 4];

#[inline]
pub(crate) fn mask_has(m: &Mask, b: u8) -> bool {
    m[(b >> 6) as usize] & (1u64 << (b & 63)) != 0
}

#[inline]
pub(crate) fn mask_set(m: &mut Mask, b: u8) {
    m[(b >> 6) as usize] |= 1u64 << (b & 63);
}

pub(crate) fn mask_or(a: &Mask, b: &Mask) -> Mask {
    [a[0] | b[0], a[1] | b[1], a[2] | b[2], a[3] | b[3]]
}

pub(crate) fn mask_and(a: &Mask, b: &Mask) -> Mask {
    [a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3]]
}

pub(crate) fn mask_count(m: &Mask) -> u32 {
    m.iter().map(|w| w.count_ones()).sum()
}

/// A byte and, when `ci`, its other ASCII case.
pub(crate) fn byte_mask(b: u8, ci: bool) -> Mask {
    let mut m = EMPTY;
    mask_set(&mut m, b);
    if ci && b.is_ascii_alphabetic() {
        mask_set(&mut m, b ^ 0x20);
    }
    m
}

#[derive(Debug, Clone)]
pub(crate) enum Re {
    Set(Mask),
    Seq(Vec<Re>),
    Alt(Vec<Re>),
    Rep(Box<Re>, u32, Option<u32>),
}

const MAX_REPEAT: u32 = 255;

struct ReParser<'a> {
    s: &'a [u8],
    i: usize,
    ci: bool,
}

impl ReParser<'_> {
    fn alt(&mut self, depth: usize) -> Result<Re, String> {
        if depth > MAX_NESTING {
            return Err("regular expression nested too deeply".into());
        }
        let mut alts = vec![self.seq(depth)?];
        while self.s.get(self.i) == Some(&b'|') {
            self.i += 1;
            alts.push(self.seq(depth)?);
        }
        Ok(if alts.len() == 1 {
            alts.pop().unwrap_or(Re::Seq(Vec::new()))
        } else {
            Re::Alt(alts)
        })
    }

    fn seq(&mut self, depth: usize) -> Result<Re, String> {
        let mut items = Vec::new();
        while let Some(&b) = self.s.get(self.i) {
            if b == b'|' || b == b')' {
                break;
            }
            let mut atom = self.atom(depth)?;
            loop {
                match self.s.get(self.i) {
                    Some(b'*') => {
                        self.i += 1;
                        atom = Re::Rep(Box::new(atom), 0, None);
                    }
                    Some(b'+') => {
                        self.i += 1;
                        atom = Re::Rep(Box::new(atom), 1, None);
                    }
                    Some(b'?') => {
                        self.i += 1;
                        atom = Re::Rep(Box::new(atom), 0, Some(1));
                    }
                    Some(b'{') => {
                        self.i += 1;
                        let min = self.num()?;
                        let max = if self.s.get(self.i) == Some(&b',') {
                            self.i += 1;
                            if self.s.get(self.i) == Some(&b'}') {
                                None
                            } else {
                                Some(self.num()?)
                            }
                        } else {
                            Some(min)
                        };
                        if self.s.get(self.i) != Some(&b'}') {
                            return Err("expected `}` in a repetition".into());
                        }
                        self.i += 1;
                        if max.is_some_and(|m| m < min) {
                            return Err("repetition maximum below its minimum".into());
                        }
                        atom = Re::Rep(Box::new(atom), min, max);
                    }
                    _ => break,
                }
            }
            items.push(atom);
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap_or(Re::Seq(Vec::new()))
        } else {
            Re::Seq(items)
        })
    }

    fn num(&mut self) -> Result<u32, String> {
        let st = self.i;
        while self.s.get(self.i).is_some_and(|b| b.is_ascii_digit()) {
            self.i += 1;
        }
        let txt = std::str::from_utf8(&self.s[st..self.i]).unwrap_or("");
        let n: u32 = txt.parse().map_err(|_| "expected a number".to_string())?;
        if n > MAX_REPEAT {
            return Err(format!("repetition count above {MAX_REPEAT}"));
        }
        Ok(n)
    }

    /// One escape after `\`, as a set.
    fn escape(&mut self) -> Result<Mask, String> {
        let Some(&e) = self.s.get(self.i) else {
            return Err("dangling `\\`".into());
        };
        self.i += 1;
        let mut m = EMPTY;
        match e {
            b'x' => {
                let h = self.s.get(self.i).copied().and_then(hex);
                let l = self.s.get(self.i + 1).copied().and_then(hex);
                let (Some(h), Some(l)) = (h, l) else {
                    return Err("bad \\x escape".into());
                };
                self.i += 2;
                return Ok(byte_mask(h << 4 | l, self.ci));
            }
            b'n' => mask_set(&mut m, b'\n'),
            b't' => mask_set(&mut m, b'\t'),
            b'r' => mask_set(&mut m, b'\r'),
            b'0' => mask_set(&mut m, 0),
            b'd' => (b'0'..=b'9').for_each(|b| mask_set(&mut m, b)),
            b'w' => (0..=255u8)
                .filter(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .for_each(|b| mask_set(&mut m, b)),
            b's' => b" \t\r\n\x0b\x0c".iter().for_each(|&b| mask_set(&mut m, b)),
            other => return Ok(byte_mask(other, self.ci)),
        }
        Ok(m)
    }

    fn class_char(&mut self) -> Result<(Mask, Option<u8>), String> {
        let Some(&b) = self.s.get(self.i) else {
            return Err("unterminated class".into());
        };
        self.i += 1;
        if b == b'\\' {
            let st = self.i;
            let m = self.escape()?;
            // A single-byte escape can be a range end.
            let single = if mask_count(&m) == 1 || (self.ci && mask_count(&m) == 2) {
                match self.s[st] {
                    b'x' => {
                        let h = hex(self.s[st + 1]).unwrap_or(0);
                        let l = hex(self.s[st + 2]).unwrap_or(0);
                        Some(h << 4 | l)
                    }
                    b'n' => Some(b'\n'),
                    b't' => Some(b'\t'),
                    b'r' => Some(b'\r'),
                    b'0' => Some(0),
                    b'd' | b'w' | b's' => None,
                    other => Some(other),
                }
            } else {
                None
            };
            return Ok((m, single));
        }
        Ok((byte_mask(b, self.ci), Some(b)))
    }

    fn class(&mut self) -> Result<Mask, String> {
        let mut neg = false;
        if self.s.get(self.i) == Some(&b'^') {
            neg = true;
            self.i += 1;
        }
        let mut m = EMPTY;
        let mut first = true;
        loop {
            match self.s.get(self.i) {
                None => return Err("unterminated class".into()),
                Some(b']') if !first => {
                    self.i += 1;
                    break;
                }
                _ => {}
            }
            first = false;
            let (cm, lo) = self.class_char()?;
            if self.s.get(self.i) == Some(&b'-')
                && self.s.get(self.i + 1).is_some_and(|&c| c != b']')
            {
                self.i += 1;
                let (_, hi) = self.class_char()?;
                let (Some(lo), Some(hi)) = (lo, hi) else {
                    return Err("bad class range".into());
                };
                if hi < lo {
                    return Err("class range out of order".into());
                }
                for b in lo..=hi {
                    m = mask_or(&m, &byte_mask(b, self.ci));
                }
            } else {
                m = mask_or(&m, &cm);
            }
        }
        if neg {
            for w in &mut m {
                *w = !*w;
            }
        }
        Ok(m)
    }

    fn atom(&mut self, depth: usize) -> Result<Re, String> {
        let Some(&b) = self.s.get(self.i) else {
            return Err("unexpected end".into());
        };
        self.i += 1;
        Ok(match b {
            b'(' => {
                let r = self.alt(depth + 1)?;
                if self.s.get(self.i) != Some(&b')') {
                    return Err("expected `)`".into());
                }
                self.i += 1;
                r
            }
            b'[' => Re::Set(self.class()?),
            b'.' => Re::Set(FULL),
            b'\\' => Re::Set(self.escape()?),
            b'*' | b'+' | b'?' | b'{' => {
                return Err(format!("nothing to repeat before `{}`", b as char));
            }
            b => Re::Set(byte_mask(b, self.ci)),
        })
    }
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

pub(crate) fn parse_regex(s: &[u8], ci: bool) -> Result<Re, String> {
    let mut p = ReParser { s, i: 0, ci };
    let r = p.alt(0)?;
    if p.i != s.len() {
        return Err("unbalanced `)`".into());
    }
    Ok(r)
}

pub(crate) fn literal(s: &[u8], ci: bool) -> Re {
    Re::Seq(s.iter().map(|&b| Re::Set(byte_mask(b, ci))).collect())
}

/// The strings `re` matches, ASCII lowercased, when they are few (at most
/// `cap`) and short.
pub(crate) fn finite_strings(re: &Re, cap: usize) -> Option<Vec<Vec<u8>>> {
    match re {
        Re::Set(m) => {
            // ASCII case folded: the literal prefilter compares that way.
            let mut v: Vec<Vec<u8>> = Vec::new();
            for b in (0..=255u8).filter(|&b| mask_has(m, b)) {
                let l = vec![b.to_ascii_lowercase()];
                if !v.contains(&l) {
                    v.push(l);
                }
                if v.len() > cap {
                    return None;
                }
            }
            Some(v)
        }
        Re::Seq(v) => {
            let mut acc: Vec<Vec<u8>> = vec![Vec::new()];
            for e in v {
                let next = finite_strings(e, cap)?;
                if acc.len() * next.len() > cap {
                    return None;
                }
                acc = acc
                    .iter()
                    .flat_map(|a| {
                        next.iter().map(move |b| {
                            let mut s = a.clone();
                            s.extend_from_slice(b);
                            s
                        })
                    })
                    .collect();
            }
            Some(acc)
        }
        Re::Alt(v) => {
            let mut acc: Vec<Vec<u8>> = Vec::new();
            for e in v {
                for x in finite_strings(e, cap)? {
                    if !acc.contains(&x) {
                        acc.push(x);
                    }
                }
                if acc.len() > cap {
                    return None;
                }
            }
            Some(acc)
        }
        Re::Rep(e, min, Some(max)) if *max <= 4 => {
            let one = finite_strings(e, cap)?;
            let mut acc: Vec<Vec<u8>> = Vec::new();
            let mut layer: Vec<Vec<u8>> = vec![Vec::new()];
            for n in 0..=*max {
                if n >= *min {
                    acc.extend(layer.iter().cloned());
                }
                if n == *max {
                    break;
                }
                if layer.len() * one.len() > cap {
                    return None;
                }
                layer = layer
                    .iter()
                    .flat_map(|a| {
                        one.iter().map(move |b| {
                            let mut s = a.clone();
                            s.extend_from_slice(b);
                            s
                        })
                    })
                    .collect();
            }
            (acc.len() <= cap).then_some(acc)
        }
        Re::Rep(..) => None,
    }
}

/// Byte sets every match contains a byte of (each set a requirement).
pub(crate) fn must_bytes(re: &Re) -> Vec<Mask> {
    match re {
        Re::Set(m) => vec![*m],
        Re::Seq(v) => {
            let mut out: Vec<Mask> = Vec::new();
            for e in v {
                for m in must_bytes(e) {
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
            }
            out
        }
        Re::Alt(v) => {
            let mut it = v.iter().map(must_bytes);
            let Some(mut common) = it.next() else {
                return Vec::new();
            };
            for other in it {
                common.retain(|m| other.contains(m));
            }
            common
        }
        Re::Rep(e, min, _) if *min > 0 => must_bytes(e),
        Re::Rep(..) => Vec::new(),
    }
}

/// Bytes a match can start with.
pub(crate) fn first_bytes(re: &Re) -> Mask {
    fn go(re: &Re) -> (Mask, bool) {
        match re {
            Re::Set(m) => (*m, false),
            Re::Seq(v) => {
                let mut acc = EMPTY;
                for r in v {
                    let (m, nullable) = go(r);
                    acc = mask_or(&acc, &m);
                    if !nullable {
                        return (acc, false);
                    }
                }
                (acc, true)
            }
            Re::Alt(v) => {
                let mut acc = EMPTY;
                let mut nullable = false;
                for r in v {
                    let (m, n) = go(r);
                    acc = mask_or(&acc, &m);
                    nullable |= n;
                }
                (acc, nullable)
            }
            Re::Rep(r, min, _) => {
                let (m, n) = go(r);
                (m, n || *min == 0)
            }
        }
    }
    go(re).0
}

#[derive(Debug, Clone)]
pub(crate) enum N {
    Set(Mask, u32),
    Split(u32, u32),
    Accept(u32),
}

/// Cap on NFA states per lexer mode.
const MAX_NFA: usize = 50_000;
/// Cap on DFA states per lexer mode.
pub(crate) const MAX_DFA: usize = 8_192;

pub(crate) struct NfaBuilder {
    pub states: Vec<N>,
}

impl NfaBuilder {
    fn push(&mut self, n: N) -> Result<u32, String> {
        if self.states.len() >= MAX_NFA {
            return Err("token patterns too large".into());
        }
        self.states.push(n);
        Ok((self.states.len() - 1) as u32)
    }

    /// Compile `re` so that it continues at `next`; returns the entry state.
    pub(crate) fn build(&mut self, re: &Re, next: u32) -> Result<u32, String> {
        match re {
            Re::Set(m) => self.push(N::Set(*m, next)),
            Re::Seq(v) => {
                let mut n = next;
                for r in v.iter().rev() {
                    n = self.build(r, n)?;
                }
                Ok(n)
            }
            Re::Alt(v) => {
                let mut entries = Vec::with_capacity(v.len());
                for r in v {
                    entries.push(self.build(r, next)?);
                }
                let mut n = *entries.last().unwrap_or(&next);
                for &e in entries.iter().rev().skip(1) {
                    n = self.push(N::Split(e, n))?;
                }
                Ok(n)
            }
            Re::Rep(r, min, max) => {
                let mut n = match max {
                    None => {
                        let split = self.push(N::Split(0, next))?;
                        let body = self.build(r, split)?;
                        self.states[split as usize] = N::Split(body, next);
                        split
                    }
                    Some(max) => {
                        let mut n = next;
                        for _ in 0..(max - min) {
                            let body = self.build(r, n)?;
                            n = self.push(N::Split(body, next))?;
                        }
                        n
                    }
                };
                for _ in 0..*min {
                    n = self.build(r, n)?;
                }
                Ok(n)
            }
        }
    }
}

/// A mode's lexer automaton. State 0 is dead, state 1 the start.
#[derive(Debug, Clone)]
pub(crate) struct Dfa {
    pub class: [u16; 256],
    pub nclass: usize,
    pub trans: Vec<u32>,
    /// Token rule index accepted in each state, `u32::MAX` if none.
    pub accept: Vec<u32>,
    /// Longest run of non-accepting states (the lexer's over-scan bound).
    pub overscan: usize,
    /// Per state: when the state loops on itself for at least
    /// `ACCEL_MIN` bytes, those bytes (the lexer skips runs of them in a
    /// tight loop). Only accepting states can loop (the linearity check).
    pub accel: Vec<Option<Box<[bool; 256]>>>,
    /// Per accelerated state that leaves its run on at most four bytes:
    /// those bytes (the run ends at the first of them, found eight bytes
    /// at a time).
    pub stops: Vec<Option<([u8; 4], u8)>>,
}

/// The first index from `i` on whose byte is in `stops` (`input.len()`
/// when none): eight bytes a step, a zero-byte test per stop byte.
pub(crate) fn find_stop(input: &[u8], mut i: usize, stops: &[u8]) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    while let Some(c) = input.get(i..).and_then(|r| r.first_chunk::<8>()) {
        let w = u64::from_le_bytes(*c);
        let mut hit = 0;
        for &b in stops {
            let x = w ^ (LO * b as u64);
            // The lowest bit set marks the first byte equal to `b`.
            hit |= x.wrapping_sub(LO) & !x & HI;
        }
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < input.len() && !stops.contains(&input[i]) {
        i += 1;
    }
    i
}

const ACCEL_MIN: usize = 16;

fn closure(nfa: &[N], seeds: &[u32], out: &mut Vec<u32>, seen: &mut [bool]) {
    let mut stack: Vec<u32> = seeds.to_vec();
    out.clear();
    while let Some(s) = stack.pop() {
        if seen[s as usize] {
            continue;
        }
        seen[s as usize] = true;
        out.push(s);
        if let N::Split(a, b) = nfa[s as usize] {
            stack.push(b);
            stack.push(a);
        }
    }
    for &s in out.iter() {
        seen[s as usize] = false;
    }
    out.sort_unstable();
}

/// Subset construction over byte equivalence classes, then the linearity check.
pub(crate) fn build_dfa(nfa: &[N], starts: &[u32], mode: &str) -> Result<Dfa, String> {
    // Byte classes: bytes no token pattern tells apart share a class.
    let mut class = [0u16; 256];
    let mut nclass = 1usize;
    let mut seen_masks: Vec<Mask> = Vec::new();
    for n in nfa {
        if let N::Set(m, _) = n
            && !seen_masks.contains(m)
        {
            seen_masks.push(*m);
            let mut remap: HashMap<(u16, bool), u16> = HashMap::new();
            let mut next = 0u16;
            for b in 0..=255u8 {
                let key = (class[b as usize], mask_has(m, b));
                let id = *remap.entry(key).or_insert_with(|| {
                    next += 1;
                    next - 1
                });
                class[b as usize] = id;
            }
            nclass = next as usize;
        }
    }
    let mut rep = vec![0u8; nclass];
    for b in (0..=255u8).rev() {
        rep[class[b as usize] as usize] = b;
    }

    let mut seen = vec![false; nfa.len()];
    let mut sets: Vec<Vec<u32>> = vec![Vec::new()];
    let mut index: HashMap<Vec<u32>, u32> = HashMap::new();
    index.insert(Vec::new(), 0);
    let mut start = Vec::new();
    closure(nfa, starts, &mut start, &mut seen);
    index.insert(start.clone(), 1);
    sets.push(start);
    let mut trans: Vec<u32> = vec![0; 2 * nclass];
    let mut accept: Vec<u32> = vec![u32::MAX; 2];
    let mut moved = Vec::new();
    let mut closed = Vec::new();
    let mut d = 1usize;
    while d < sets.len() {
        let acc = sets[d]
            .iter()
            .filter_map(|&s| match nfa[s as usize] {
                N::Accept(t) => Some(t),
                _ => None,
            })
            .min()
            .unwrap_or(u32::MAX);
        accept[d] = acc;
        for (c, &b) in rep.iter().enumerate() {
            moved.clear();
            for &s in &sets[d] {
                if let N::Set(m, next) = &nfa[s as usize]
                    && mask_has(m, b)
                {
                    moved.push(*next);
                }
            }
            closure(nfa, &moved, &mut closed, &mut seen);
            let id = match index.get(&closed) {
                Some(&id) => id,
                None => {
                    if sets.len() >= MAX_DFA {
                        return Err(format!(
                            "mode {mode:?}: lexer automaton above {MAX_DFA} states"
                        ));
                    }
                    let id = sets.len() as u32;
                    index.insert(closed.clone(), id);
                    sets.push(closed.clone());
                    trans.extend(std::iter::repeat_n(0, nclass));
                    accept.push(u32::MAX);
                    id
                }
            };
            trans[d * nclass + c] = id;
        }
        d += 1;
    }
    if accept[1] != u32::MAX {
        return Err(format!("mode {mode:?}: a token matches the empty string"));
    }

    // Linearity: the non-accepting live states must form a DAG. Then a
    // longest-match scan reads at most `overscan` bytes past the last accept.
    let n = sets.len();
    let live = |s: usize| s != 0 && accept[s] == u32::MAX;
    let mut indeg = vec![0u32; n];
    for s in 1..n {
        if !live(s) {
            continue;
        }
        for c in 0..nclass {
            let t = trans[s * nclass + c] as usize;
            if live(t) {
                indeg[t] += 1;
            }
        }
    }
    let mut order: Vec<usize> = (1..n).filter(|&s| live(s) && indeg[s] == 0).collect();
    let mut longest = vec![0usize; n];
    let mut k = 0;
    while k < order.len() {
        let s = order[k];
        k += 1;
        for c in 0..nclass {
            let t = trans[s * nclass + c] as usize;
            if live(t) {
                longest[t] = longest[t].max(longest[s] + 1);
                indeg[t] -= 1;
                if indeg[t] == 0 {
                    order.push(t);
                }
            }
        }
    }
    let live_count = (1..n).filter(|&s| live(s)).count();
    if order.len() != live_count {
        return Err(format!(
            "mode {mode:?}: a token can read without bound before it matches \
             (quadratic lexing); give it an unterminated alternative such as /'[^']*'?/"
        ));
    }
    let overscan = longest.iter().copied().max().unwrap_or(0) + 1;
    let accel = (0..n)
        .map(|st| {
            if st == 0 {
                return None;
            }
            let mut t = [false; 256];
            let mut k = 0;
            for b in 0..256 {
                if trans[st * nclass + class[b] as usize] as usize == st {
                    t[b] = true;
                    k += 1;
                }
            }
            (k >= ACCEL_MIN).then(|| Box::new(t))
        })
        .collect::<Vec<_>>();
    let stops = accel
        .iter()
        .map(|a| {
            let a = a.as_ref()?;
            let out: Vec<u8> = (0..=255u8).filter(|&b| !a[b as usize]).collect();
            (out.len() <= 4).then(|| {
                let mut s = [0u8; 4];
                s[..out.len()].copy_from_slice(&out);
                (s, out.len() as u8)
            })
        })
        .collect();
    Ok(Dfa {
        accel,
        stops,
        class,
        nclass,
        trans,
        accept,
        overscan,
    })
}

#[cfg(test)]
mod tests {
    use super::find_stop;

    #[test]
    fn find_stop_finds_the_first_stop_byte() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..5000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 40) as usize;
            let v: Vec<u8> = (0..len)
                .map(|k| [b'a', b'\'', 0x80, 0x00, 0xff, b'x'][((x >> (k % 60)) % 6) as usize])
                .collect();
            for stops in [&b"'"[..], &[0x80, 0][..], &[0xff, b'x', b'a', b'\''][..]] {
                for i in 0..=len {
                    let want = (i..len).find(|&j| stops.contains(&v[j])).unwrap_or(len);
                    assert_eq!(find_stop(&v, i, stops), want, "{v:?} {i} {stops:?}");
                }
            }
        }
    }
}
