//! A lazy token DFA that tells whether any rule of a context can match
//! (docs/semantic-declarative-engine.md §1.5): one table lookup a token on
//! the common path, so the Pike VM runs only on values some rule may match.
//!
//! The DFA reads a superset of the rules' language: `{kind}` and `{kind P}`
//! become `kind ...`, and `whole`, `balanced` and `bytes` are left to the
//! VM. A state is the set of pattern-automaton states alive before a token
//! (closed under the anchors of its position), and whether the escape has
//! passed; transitions are cached per (state, token class) for plain
//! positions, the escape and the end. One DFA per thread, spec and context,
//! at most [`MAX_STATES`] states: a value that needs more is left to the
//! VM, and the cache starts afresh.

use std::collections::HashMap;

use crate::compile::{Anch, Compiled, Context, NONE, Ps};
use crate::{Tok, pred_ok};

/// States a cache holds before it is cleared.
const MAX_STATES: usize = 4096;
/// DFAs a scratch keeps (per spec and context).
pub(crate) const MAX_DFAS: usize = 64;
const UNKNOWN: u32 = u32::MAX;
/// In a step's result: a rule may match.
pub(crate) const HIT: u32 = 1 << 31;
/// In a step's result: no rule can match any more.
pub(crate) const DEAD: u32 = 1 << 30;
const ID: u32 = DEAD - 1;

const AT_START: u8 = 1;
const AT_ESCAPE: u8 = 2;
const AT_END: u8 = 4;

/// What the position after a token is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    Plain,
    Escape,
    End,
}

#[derive(Default)]
pub(crate) struct Dfa {
    /// Automaton entries of the rules it reads, by where they start (as
    /// `Compiled::rule_starts`).
    seeds: [Vec<u32>; 4],
    /// The state sets; `past` (the escape has passed) is the key's flag.
    sets: Vec<Box<[u32]>>,
    past: Vec<bool>,
    ids: HashMap<(Box<[u32]>, bool), u32>,
    /// Token classes: a kind, or a kind with words.
    classes: HashMap<(u16, u64), u32>,
    nclass: usize,
    /// `trans[state * stride + class]`: the step's result to a plain
    /// position, to the escape, and to the end.
    trans: Vec<u32>,
    trans_esc: Vec<u32>,
    trans_end: Vec<u32>,
    stride: usize,
    /// The state at the first token, without and with the escape there.
    starts: [u32; 2],
    /// Scratch for stepping.
    work: Vec<u32>,
    seen: Vec<u32>,
    stamp: u32,
    kernel: Vec<u32>,
    seed_buf: Vec<u32>,
}

impl Dfa {
    /// The DFA of the rules of `ctx` (`nkinds` token kinds).
    pub(crate) fn new(ctx: &Context, nkinds: usize) -> Dfa {
        let mut d = Dfa::default();
        for (l, &s) in ctx.starts.iter().enumerate() {
            if s != NONE {
                d.seeds[l].push(s);
            }
        }
        d.reset(nkinds);
        d
    }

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

    /// The class of token `t`.
    #[inline(always)]
    pub(crate) fn class(&mut self, t: &Tok) -> usize {
        if t.words == 0 {
            return t.kind as usize;
        }
        self.word_class(t)
    }

    #[inline(never)]
    fn word_class(&mut self, t: &Tok) -> usize {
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

    /// Close `self.kernel` plus the seeds of the `leads` classes under the
    /// anchors `flags`; intern. Returns the state with [`HIT`] and [`DEAD`].
    fn close(&mut self, c: &Compiled, leads: &[usize], flags: u8, past: bool) -> u32 {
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
        self.seed_buf.clear();
        for &l in leads {
            self.seed_buf.extend_from_slice(&self.seeds[l]);
        }
        self.work.append(&mut self.seed_buf);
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
        // Nothing alive and nothing can start: no rule can match from here.
        let dead = out.is_empty()
            && self.seeds[0].is_empty()
            && self.seeds[3].is_empty()
            && (past || self.seeds[1].is_empty());
        let key = (out.into_boxed_slice(), past);
        let id = match self.ids.get(&key) {
            Some(&id) => id,
            None => {
                let id = self.sets.len() as u32;
                self.sets.push(key.0.clone());
                self.past.push(past);
                self.ids.insert(key, id);
                let n = (id as usize + 1) * self.stride;
                self.trans.resize(n, UNKNOWN);
                self.trans_esc.resize(n, UNKNOWN);
                self.trans_end.resize(n, UNKNOWN);
                id
            }
        };
        id | if hit { HIT } else { 0 } | if dead { DEAD } else { 0 }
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

    /// The state before the first token (the escape when `escape`).
    pub(crate) fn start(&mut self, c: &Compiled, escape: bool) -> u32 {
        if self.sets.len() >= MAX_STATES {
            self.reset(c.kinds.len());
        }
        let mut s = self.starts[escape as usize];
        if s == UNKNOWN {
            self.kernel.clear();
            s = if escape {
                self.close(c, &[0, 1, 2, 3], AT_START | AT_ESCAPE, true)
            } else {
                self.close(c, &[0, 2], AT_START, false)
            };
            self.starts[escape as usize] = s;
        }
        s
    }

    /// The cached result of state `s` taking a token of class `cl` with
    /// `next` after it, or `None`.
    #[inline(always)]
    pub(crate) fn cached(&self, s: u32, cl: usize, next: Next) -> Option<u32> {
        let slot = (s & ID) as usize * self.stride + cl;
        let to = match next {
            Next::Plain => self.trans[slot],
            Next::Escape => self.trans_esc[slot],
            Next::End => self.trans_end[slot],
        };
        (to != UNKNOWN).then_some(to)
    }

    /// State `s` takes token `t` (class `cl`); the position after it is
    /// `next`. With [`Next::End`] the result is [`HIT`] or 0.
    #[inline(never)]
    pub(crate) fn step(&mut self, c: &Compiled, s: u32, t: &Tok, cl: usize, next: Next) -> u32 {
        let s = s & ID;
        let past = self.past[s as usize];
        self.kernel(c, s, t);
        let to = match next {
            Next::Plain => {
                let leads: &[usize] = if past { &[0, 3] } else { &[0] };
                self.close(c, leads, 0, past)
            }
            Next::Escape => self.close(c, &[0, 1, 3], AT_ESCAPE, true),
            // No token follows, so nothing new starts.
            Next::End => self.close(c, &[], AT_END, past) & HIT,
        };
        if self.sets.len() > MAX_STATES {
            // Too many states for this cache: the VM decides this value
            // (the cache starts afresh with the next).
            return HIT;
        }
        let slot = s as usize * self.stride + cl;
        match next {
            Next::Plain => self.trans[slot] = to,
            Next::Escape => self.trans_esc[slot] = to,
            Next::End => self.trans_end[slot] = to,
        }
        to
    }
}
