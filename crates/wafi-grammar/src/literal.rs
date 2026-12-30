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
/// Strings per spec (one bit each).
const MAX_LITS: usize = 64;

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

/// The spec's strings and the automaton that finds them.
#[derive(Debug, Clone)]
pub(crate) struct Lits {
    strings: Vec<Vec<u8>>,
    /// Bytes a string starts with (either case): the only ones that leave
    /// the root.
    first: [bool; 256],
    class: [u8; 256],
    nclass: usize,
    trans: Vec<u16>,
    /// Strings that end in each state (its own and its suffixes').
    out: Vec<u64>,
}

impl Lits {
    /// Keep at most 64 strings (the requirements with the longest shortest
    /// alternative first) and turn each rule's requirements into bit masks.
    pub(crate) fn build(rule_reqs: &[Vec<LitReq>]) -> (Lits, Vec<Vec<u64>>) {
        let mut all: Vec<&LitReq> = rule_reqs.iter().flatten().collect();
        all.sort_by_key(|r| std::cmp::Reverse(shortest(r)));
        let mut strings: Vec<Vec<u8>> = Vec::new();
        let mut kept: Vec<&LitReq> = Vec::new();
        for r in all {
            let new: Vec<&Vec<u8>> = r.iter().filter(|s| !strings.contains(s)).collect();
            if strings.len() + new.len() > MAX_LITS {
                continue;
            }
            strings.extend(new.into_iter().cloned());
            kept.push(r);
        }
        let masks = rule_reqs
            .iter()
            .map(|reqs| {
                reqs.iter()
                    .filter(|r| kept.contains(r))
                    .map(|r| {
                        r.iter().fold(0u64, |m, s| {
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
        let mut goto: Vec<Vec<u16>> = vec![vec![u16::MAX; nclass]];
        let mut out: Vec<u64> = vec![0];
        for (i, s) in strings.iter().enumerate() {
            let mut st = 0usize;
            for &b in s {
                let c = class[b as usize] as usize;
                if goto[st][c] == u16::MAX {
                    goto.push(vec![u16::MAX; nclass]);
                    out.push(0);
                    goto[st][c] = (goto.len() - 1) as u16;
                }
                st = goto[st][c] as usize;
            }
            out[st] |= 1 << i;
        }
        // Breadth first: failure links folded into a full transition table.
        let n = goto.len();
        let mut trans = vec![0u16; n * nclass];
        let mut fail = vec![0usize; n];
        let mut queue = std::collections::VecDeque::new();
        for c in 0..nclass {
            let t = goto[0][c];
            if t != u16::MAX {
                trans[c] = t;
                queue.push_back(t as usize);
            }
        }
        while let Some(st) = queue.pop_front() {
            out[st] |= out[fail[st]];
            for c in 0..nclass {
                let t = goto[st][c];
                if t == u16::MAX {
                    trans[st * nclass + c] = trans[fail[st] * nclass + c];
                } else {
                    fail[t as usize] = trans[fail[st] * nclass + c] as usize;
                    trans[st * nclass + c] = t;
                    queue.push_back(t as usize);
                }
            }
        }
        let mut first = [false; 256];
        for s in strings {
            if let Some(&b) = s.first() {
                first[b.to_ascii_lowercase() as usize] = true;
                first[b.to_ascii_uppercase() as usize] = true;
            }
        }
        Lits {
            strings: strings.to_vec(),
            first,
            class,
            nclass,
            trans,
            out,
        }
    }

    /// The strings of mask `m` (for measurements).
    pub(crate) fn strings_of(&self, m: u64) -> Vec<String> {
        (0..64)
            .filter(|i| m & (1 << i) != 0)
            .map(|i| {
                String::from_utf8_lossy(self.strings.get(i).map_or(&[][..], |s| s)).into_owned()
            })
            .collect()
    }

    /// Which strings occur in `input`.
    pub(crate) fn scan(&self, input: &[u8]) -> u64 {
        if self.nclass == 1 {
            return 0;
        }
        let mut st = 0usize;
        let mut found = 0u64;
        let mut i = 0;
        while i < input.len() {
            if st == 0 {
                // At the root, only a byte a string starts with moves on.
                while i < input.len() && !self.first[input[i] as usize] {
                    i += 1;
                }
                if i == input.len() {
                    break;
                }
            }
            st = self.trans[st * self.nclass + self.class[input[i] as usize] as usize] as usize;
            found |= self.out[st];
            i += 1;
        }
        found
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
