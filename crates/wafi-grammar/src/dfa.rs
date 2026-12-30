//! A lazy token DFA that tells whether any rule of a context can match
//! (docs/semantic-declarative-engine.md §1.5): one table lookup a token on
//! the common path, so the Pike VM runs only on values some rule may match.
//!
//! The DFA reads a superset of the rules' language: `{kind}` and `{kind P}`
//! become `kind ...`, and `whole`, `balanced` and `bytes` are left to the
//! VM. A state is the set of pattern-automaton states alive before a token
//! (closed under the anchors of its position), and whether the escape has
//! passed; plain positions are cached per (state, token class), the first
//! token, the escape and the end are stepped without the cache. Built per
//! thread and context, at most [`MAX_STATES`] states, then started afresh,
//! so a value costs at most one state construction a token.

use std::collections::HashMap;

use crate::compile::{Anch, Compiled, Context, NONE, Ps};
use crate::{Tok, pred_ok};

/// States a cache holds before it is cleared.
const MAX_STATES: usize = 4096;
const UNKNOWN: u32 = u32::MAX;

const AT_START: u8 = 1;
const AT_ESCAPE: u8 = 2;
const AT_END: u8 = 4;

#[derive(Default)]
pub(crate) struct Dfa {
    /// The state sets; `past` (the escape has passed) is the key's flag.
    sets: Vec<Box<[u32]>>,
    past: Vec<bool>,
    ids: HashMap<(Box<[u32]>, bool), u32>,
    /// Token classes: a kind, or a kind with words.
    classes: HashMap<(u16, u64), u32>,
    nclass: usize,
    /// `trans[state * stride + class]`: to the next state at a plain
    /// position, at the escape, and whether the end is a hit (0 or 1).
    trans: Vec<u32>,
    trans_esc: Vec<u32>,
    trans_end: Vec<u32>,
    /// The state at the first token, without and with the escape there.
    starts: [u32; 2],
    stride: usize,
    /// Scratch for stepping.
    work: Vec<u32>,
    seen: Vec<u32>,
    stamp: u32,
    kernel: Vec<u32>,
}

impl Dfa {
    fn reset(&mut self, nkinds: usize) {
        self.sets.clear();
        self.past.clear();
        self.ids.clear();
        self.classes.clear();
        self.nclass = nkinds;
        self.stride = (nkinds + 8).next_power_of_two();
        self.trans.clear();
        self.trans_esc.clear();
        self.trans_end.clear();
        self.starts = [UNKNOWN; 2];
    }

    fn class(&mut self, t: &Tok) -> usize {
        if t.words == 0 {
            return t.kind as usize;
        }
        let n = self.nclass;
        let c = *self.classes.entry((t.kind, t.words)).or_insert(n as u32) as usize;
        if c == n {
            self.nclass += 1;
            if self.nclass > self.stride {
                // Widen every row.
                let old = self.stride;
                self.stride *= 2;
                for tab in [&mut self.trans, &mut self.trans_esc, &mut self.trans_end] {
                    let mut t2 = vec![UNKNOWN; self.sets.len() * self.stride];
                    for s in 0..self.sets.len() {
                        t2[s * self.stride..s * self.stride + old]
                            .copy_from_slice(&tab[s * old..(s + 1) * old]);
                    }
                    *tab = t2;
                }
            }
        }
        c
    }

    /// Close `self.kernel` plus `seeds` under the anchors `flags`; intern.
    fn close(&mut self, c: &Compiled, seeds: &[u32], flags: u8, past: bool) -> u32 {
        let p = c.prog.len();
        if self.seen.len() < 2 * p {
            self.seen.resize(2 * p, 0);
        }
        if self.stamp == u32::MAX {
            self.seen.fill(0);
            self.stamp = 0;
        }
        self.stamp += 1;
        let stamp = self.stamp;
        let mut out: Vec<u32> = Vec::new();
        let mut hit = false;
        self.work.clear();
        self.work
            .extend(seeds.iter().copied().filter(|&s| s != NONE));
        self.work.append(&mut self.kernel);
        while let Some(s) = self.work.pop() {
            let su = s as usize;
            if self.seen[su] == stamp {
                continue;
            }
            self.seen[su] = stamp;
            if su >= p {
                // After a group's open token: any token, or go on.
                out.push(s);
                if let Ps::Group { next, .. } = c.prog[su - p] {
                    self.work.push(next);
                }
                continue;
            }
            match c.prog[su] {
                Ps::Split(a, b) => {
                    self.work.push(a);
                    self.work.push(b);
                }
                Ps::Anchor(a, n) => {
                    let bit = match a {
                        Anch::Start => AT_START,
                        Anch::Escape => AT_ESCAPE,
                        Anch::End => AT_END,
                    };
                    if flags & bit != 0 {
                        self.work.push(n);
                    }
                }
                Ps::Tok(..) | Ps::Group { .. } => out.push(s),
                Ps::MatchRule(_) => hit = true,
                Ps::MatchInner(_) => {}
            }
        }
        out.sort_unstable();
        let key = (out.into_boxed_slice(), past);
        if let Some(&id) = self.ids.get(&key) {
            // The same set can be a hit at one position and not another
            // (anchors): a hit is reported by the caller from `hit`.
            return id | if hit { 1 << 31 } else { 0 };
        }
        let id = self.sets.len() as u32;
        self.sets.push(key.0.clone());
        self.past.push(past);
        self.ids.insert(key, id);
        let n = (id as usize + 1) * self.stride;
        self.trans.resize(n, UNKNOWN);
        self.trans_esc.resize(n, UNKNOWN);
        self.trans_end.resize(n, UNKNOWN);
        id | if hit { 1 << 31 } else { 0 }
    }

    /// The pattern states after state `s` takes token `t`.
    fn kernel(&mut self, c: &Compiled, s: u32, t: &Tok) {
        let p = c.prog.len();
        self.kernel.clear();
        for &x in self.sets[s as usize].iter() {
            let xu = x as usize;
            if xu >= p {
                self.kernel.push(x);
                continue;
            }
            match c.prog[xu] {
                Ps::Tok(pred, next) if pred_ok(c, pred, t) => self.kernel.push(next),
                Ps::Group { kind, .. } if kind == t.kind => self.kernel.push(x + p as u32),
                _ => {}
            }
        }
    }
}

/// Whether some rule of context `ctx` may match `toks` (escape token
/// `escape`, `NONE` when none). False only when none can.
pub(crate) fn may_match(
    c: &Compiled,
    ctx: &Context,
    toks: &[Tok],
    escape: u32,
    dfa: &mut Dfa,
) -> bool {
    let t = toks.len();
    if t == 0 {
        return false;
    }
    if dfa.sets.len() >= MAX_STATES || dfa.stride == 0 {
        dfa.reset(c.kinds.len());
    }
    let st = ctx.starts;
    let esc = escape as usize;
    // Position 0.
    let past = esc == 0;
    let mut s = dfa.starts[past as usize];
    if s == UNKNOWN {
        let flags = AT_START | if past { AT_ESCAPE } else { 0 };
        dfa.kernel.clear();
        let mut seeds = [st[0], NONE, st[2], NONE];
        if past {
            seeds[1] = st[1];
            seeds[3] = st[3];
        }
        s = dfa.close(c, &seeds, flags, past);
        dfa.starts[past as usize] = s;
    }
    if s >> 31 != 0 {
        return true;
    }
    for (i, tok) in toks.iter().enumerate() {
        let next = i + 1;
        let cl = dfa.class(tok);
        let slot = s as usize * dfa.stride + cl;
        let to = if next == t {
            // The end: no token follows, so nothing new starts.
            let mut to = dfa.trans_end[slot];
            if to == UNKNOWN {
                dfa.kernel(c, s, tok);
                to = dfa.close(c, &[], AT_END, dfa.past[s as usize]) >> 31;
                dfa.trans_end[s as usize * dfa.stride + cl] = to;
            }
            return to != 0;
        } else if next == esc {
            let mut to = dfa.trans_esc[slot];
            if to == UNKNOWN {
                dfa.kernel(c, s, tok);
                to = dfa.close(c, &[st[0], st[1], st[3]], AT_ESCAPE, true);
                dfa.trans_esc[s as usize * dfa.stride + cl] = to;
            }
            to
        } else {
            let mut to = dfa.trans[slot];
            if to == UNKNOWN {
                let past = dfa.past[s as usize];
                dfa.kernel(c, s, tok);
                let seeds = [st[0], if past { st[3] } else { NONE }];
                to = dfa.close(c, &seeds, 0, past);
                dfa.trans[s as usize * dfa.stride + cl] = to;
            }
            to
        };
        if to >> 31 != 0 || dfa.sets.len() > MAX_STATES {
            // A rule may match; or too many states for this cache: the VM
            // decides this value (the cache starts afresh with the next).
            return true;
        }
        s = to;
    }
    false
}
