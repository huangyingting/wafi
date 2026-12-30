//! The literal prefilter, derived from the rules
//! (docs/semantic-declarative-engine.md §1.4).
//!
//! Every match of a rule contains certain byte strings: a token kind whose
//! tokens are all literals (`(`, `//`), a word of a set, a pattern text,
//! and, in a spec with no skipped tokens (where consecutive tokens are
//! consecutive bytes), the concatenation of consecutive such elements
//! (`)(`, `(&`). A rule can only match a value that contains one string of
//! each of its requirements, so a value without them is never lexed. One
//! pass of an Aho-Corasick automaton (ASCII case-insensitive, which only
//! finds more) finds which of the spec's strings occur.

use std::collections::HashMap;

use crate::spec::Pat;

/// Alternatives, one of which must occur (lowercase).
pub(crate) type LitReq = Vec<Vec<u8>>;

const MAX_ALTS: usize = 32;
/// Strings per automaton (one bit each; the last bit is [`ALWAYS`]).
const MAX_LITS: usize = 127;

pub(crate) struct LitCx<'a> {
    /// Per kind: its tokens' literals when every token of the kind is one.
    pub kind_lits: &'a HashMap<String, Option<LitReq>>,
    pub set_words: &'a HashMap<String, LitReq>,
    /// No token is skipped: consecutive tokens are consecutive bytes.
    pub adjacent: bool,
}

fn union(mut a: LitReq, b: &LitReq) -> Option<LitReq> {
    for x in b {
        if !a.contains(x) {
            a.push(x.clone());
        }
    }
    (a.len() <= MAX_ALTS).then_some(a)
}

/// The alternatives of a pattern that is exactly one token.
fn one_token(p: &Pat, cx: &LitCx<'_>) -> Option<LitReq> {
    match p {
        Pat::Kind(k) => cx.kind_lits.get(k).cloned().flatten(),
        Pat::KindSet(_, s) => cx.set_words.get(s).cloned(),
        Pat::Text(t) => Some(vec![t.to_ascii_lowercase()]),
        Pat::Alt(v) => {
            let mut acc: LitReq = Vec::new();
            for e in v {
                acc = union(acc, &one_token(e, cx)?)?;
            }
            Some(acc)
        }
        _ => None,
    }
}

fn concat(c: &LitReq, a: &LitReq) -> LitReq {
    c.iter()
        .flat_map(|x| {
            a.iter().map(move |y| {
                let mut s = x.clone();
                s.extend_from_slice(y);
                s
            })
        })
        .collect()
}

fn flatten<'p>(v: &'p [Pat], out: &mut Vec<&'p Pat>) {
    for e in v {
        match e {
            Pat::Seq(w) => flatten(w, out),
            e => out.push(e),
        }
    }
}

/// The alternatives of the first token of every match of `p`.
fn first_lit(p: &Pat, cx: &LitCx<'_>) -> Option<LitReq> {
    match p {
        Pat::Seq(v) => v
            .iter()
            .find(|e| !matches!(e, Pat::Escape | Pat::Start | Pat::End))
            .and_then(|e| first_lit(e, cx)),
        Pat::Alt(v) => {
            let mut acc: LitReq = Vec::new();
            for e in v {
                acc = union(acc, &first_lit(e, cx)?)?;
            }
            Some(acc)
        }
        Pat::Plus(x) => first_lit(x, cx),
        Pat::Group(k, _) => one_token(&Pat::Kind(k.clone()), cx),
        _ => one_token(p, cx),
    }
}

fn shortest(r: &LitReq) -> usize {
    r.iter().map(Vec::len).min().unwrap_or(0)
}

/// Requirements every match of `p` meets.
pub(crate) fn lit_reqs(p: &Pat, cx: &LitCx<'_>) -> Vec<LitReq> {
    let mut out = Vec::new();
    match p {
        Pat::Seq(v) => {
            // Defs expand to nested sequences: flatten them, so chains run
            // across them.
            let mut flat = Vec::new();
            flatten(v, &mut flat);
            let join = |c: &LitReq, a: &LitReq| {
                (cx.adjacent && c.len() * a.len() <= MAX_ALTS).then(|| concat(c, a))
            };
            let mut chain: Option<LitReq> = None;
            for e in flat {
                if matches!(e, Pat::Escape | Pat::Start | Pat::End) {
                    continue;
                }
                // `x+`: its first `x` follows what is before, its last one
                // precedes what is after.
                let (single, plus) = match e {
                    Pat::Plus(x) => (one_token(x, cx), true),
                    _ => (one_token(e, cx), false),
                };
                match single {
                    Some(a) => {
                        let joined = chain.as_ref().and_then(|c| join(c, &a));
                        match (chain.take(), joined) {
                            (_, Some(j)) if plus => {
                                out.push(j);
                                chain = Some(a);
                            }
                            (_, Some(j)) => chain = Some(j),
                            (Some(c), None) => {
                                out.push(c);
                                chain = Some(a);
                            }
                            (None, None) => chain = Some(a),
                        }
                    }
                    None => {
                        if let Some(c) = chain.take() {
                            // The element's first token is next to the chain.
                            out.push(first_lit(e, cx).and_then(|f| join(&c, &f)).unwrap_or(c));
                        }
                        out.extend(lit_reqs(e, cx));
                    }
                }
            }
            out.extend(chain);
        }
        Pat::Alt(v) => {
            let mut acc: LitReq = Vec::new();
            for e in v {
                let Some(best) = lit_reqs(e, cx).into_iter().max_by_key(shortest) else {
                    return out;
                };
                match union(acc, &best) {
                    Some(u) => acc = u,
                    None => return out,
                }
            }
            out.push(acc);
        }
        Pat::Plus(e) => out = lit_reqs(e, cx),
        Pat::Group(k, inner) => {
            out.extend(one_token(&Pat::Kind(k.clone()), cx));
            if let Some(i) = inner {
                out.extend(lit_reqs(i, cx));
            }
        }
        Pat::Kind(_) | Pat::KindSet(..) | Pat::Text(_) => out.extend(one_token(p, cx)),
        _ => {}
    }
    // Single bytes are the byte-class prefilter's job.
    out.retain(|r| shortest(r) >= 2);
    out
}

/// Which strings of a [`Lits`] occur in a value, one bit each.
pub(crate) type Found = u128;

/// A bit every scan sets: the requirement of a rule that needs no string.
pub(crate) const ALWAYS: Found = 1 << 127;

/// The automaton's transition table: indexed by a `u16`, so no lookup needs
/// a bounds check.
const TABLE: usize = 1 << 16;

/// The strings and the automaton that finds them.
#[derive(Debug, Clone)]
pub(crate) struct Lits {
    strings: Vec<Vec<u8>>,
    /// Byte to class (case folded; 0 for bytes no string holds).
    class: [u8; 256],
    /// log2 of the row width (classes rounded up to a power of two).
    shift: u32,
    /// Next state, premultiplied by the row width; states that end a string
    /// come last, from `acc` on.
    trans: Box<[u16; TABLE]>,
    acc: u16,
    /// Strings that end in each state from `acc` on (its own and its
    /// suffixes').
    out: Vec<Found>,
}

/// Classes and trie states of `strings` (an upper bound on the states).
fn shape(strings: &[&Vec<u8>]) -> (usize, usize) {
    let mut seen = [false; 256];
    let mut nclass = 1;
    let mut states = 1;
    for s in strings {
        states += s.len();
        for &b in s.iter() {
            let l = b.to_ascii_lowercase() as usize;
            if !std::mem::replace(&mut seen[l], true) {
                nclass += 1;
            }
        }
    }
    (nclass, states)
}

impl Lits {
    /// Keep at most 127 strings, as many as the table holds (the
    /// requirements with the longest shortest alternative first), and turn
    /// each rule's requirements into bit masks. A requirement left out only
    /// lets more values through.
    pub(crate) fn build(rule_reqs: &[Vec<LitReq>]) -> (Lits, Vec<Vec<Found>>) {
        let mut all: Vec<&LitReq> = rule_reqs.iter().flatten().collect();
        all.sort_by_key(|r| std::cmp::Reverse(shortest(r)));
        let mut strings: Vec<Vec<u8>> = Vec::new();
        let mut kept: Vec<&LitReq> = Vec::new();
        for r in all {
            let new: Vec<&Vec<u8>> = r.iter().filter(|s| !strings.contains(s)).collect();
            if strings.len() + new.len() > MAX_LITS {
                continue;
            }
            let mut probe: Vec<&Vec<u8>> = strings.iter().collect();
            probe.extend(new.iter().copied());
            let (nclass, states) = shape(&probe);
            if states * nclass.next_power_of_two() > TABLE {
                continue;
            }
            let new: Vec<Vec<u8>> = new.into_iter().cloned().collect();
            for s in new {
                if !strings.contains(&s) {
                    strings.push(s);
                }
            }
            kept.push(r);
        }
        let masks = rule_reqs
            .iter()
            .map(|reqs| {
                reqs.iter()
                    .filter(|r| kept.contains(r))
                    .map(|r| {
                        r.iter().fold(0, |m: Found, s| {
                            m | 1 << strings.iter().position(|x| x == s).unwrap_or(0)
                        })
                    })
                    .collect()
            })
            .collect();
        (Lits::automaton(&strings), masks)
    }

    fn automaton(strings: &[Vec<u8>]) -> Lits {
        let mut class = [0u8; 256];
        let mut nclass = 1usize;
        for s in strings {
            for &b in s {
                let l = b.to_ascii_lowercase();
                if class[l as usize] == 0 {
                    class[l as usize] = nclass as u8;
                    class[l.to_ascii_uppercase() as usize] = nclass as u8;
                    nclass += 1;
                }
            }
        }
        // Trie.
        let mut goto: Vec<Vec<u32>> = vec![vec![u32::MAX; nclass]];
        let mut out: Vec<Found> = vec![0];
        for (i, s) in strings.iter().enumerate() {
            let mut st = 0usize;
            for &b in s {
                let c = class[b as usize] as usize;
                if goto[st][c] == u32::MAX {
                    goto.push(vec![u32::MAX; nclass]);
                    out.push(0);
                    goto[st][c] = (goto.len() - 1) as u32;
                }
                st = goto[st][c] as usize;
            }
            out[st] |= 1 << i;
        }
        // Breadth first: failure links folded into a full transition table.
        let n = goto.len();
        let mut trans = vec![0u32; n * nclass];
        let mut fail = vec![0usize; n];
        let mut queue = std::collections::VecDeque::new();
        for c in 0..nclass {
            let t = goto[0][c];
            if t != u32::MAX {
                trans[c] = t;
                queue.push_back(t as usize);
            }
        }
        while let Some(st) = queue.pop_front() {
            out[st] |= out[fail[st]];
            for c in 0..nclass {
                let t = goto[st][c];
                if t == u32::MAX {
                    trans[st * nclass + c] = trans[fail[st] * nclass + c];
                } else {
                    fail[t as usize] = trans[fail[st] * nclass + c] as usize;
                    trans[st * nclass + c] = t;
                    queue.push_back(t as usize);
                }
            }
        }
        // Renumber: the states that end no string first (the root stays 0),
        // then the others, so one comparison tells a hit.
        let mut order: Vec<usize> = (0..n).filter(|&s| out[s] == 0).collect();
        let acc = order.len();
        order.extend((0..n).filter(|&s| out[s] != 0));
        let mut new_id = vec![0usize; n];
        for (i, &s) in order.iter().enumerate() {
            new_id[s] = i;
        }
        let width = nclass.next_power_of_two();
        let shift = width.trailing_zeros();
        let mut table = Box::new([0u16; TABLE]);
        for (i, &s) in order.iter().enumerate() {
            for c in 0..nclass {
                let to = new_id[trans[s * nclass + c] as usize];
                table[(i << shift) + c] = (to << shift) as u16;
            }
        }
        Lits {
            strings: strings.to_vec(),
            class,
            shift,
            trans: table,
            acc: (acc << shift) as u16,
            out: order[acc..].iter().map(|&s| out[s]).collect(),
        }
    }

    /// The strings of mask `m` (for measurements).
    pub(crate) fn strings_of(&self, m: Found) -> Vec<String> {
        (0..127)
            .filter(|i| m & (1 << i) != 0)
            .map(|i| {
                String::from_utf8_lossy(self.strings.get(i).map_or(&[][..], |s| s)).into_owned()
            })
            .collect()
    }

    /// Which strings occur in `input`, and [`ALWAYS`].
    pub(crate) fn scan(&self, input: &[u8]) -> Found {
        if self.strings.is_empty() {
            return ALWAYS;
        }
        let (t, class, acc) = (&*self.trans, &self.class, self.acc);
        let mut st = 0u16;
        let mut found: Found = 0;
        let mut step = |b: u8| {
            st = t[(st | class[b as usize] as u16) as usize];
            if st >= acc {
                found |= self.out[((st - acc) >> self.shift) as usize];
            }
        };
        let (chunks, rest) = input.as_chunks::<4>();
        for c in chunks {
            step(c[0]);
            step(c[1]);
            step(c[2]);
            step(c[3]);
        }
        for &b in rest {
            step(b);
        }
        found | ALWAYS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_every_string_case_insensitively() {
        let reqs = vec![vec![
            vec![b"he".to_vec(), b"she".to_vec()],
            vec![b"his".to_vec()],
        ]];
        let (l, masks) = Lits::build(&reqs);
        assert_eq!(masks[0].len(), 2);
        let found = l.scan(b"uSHErs");
        assert_ne!(found & masks[0][0], 0);
        assert_eq!(found & masks[0][1], 0);
        assert_ne!(l.scan(b"xHiS") & masks[0][1], 0);
    }
}
