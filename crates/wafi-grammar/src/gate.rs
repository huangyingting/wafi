//! The derived prefilter, flattened (docs/semantic-declarative-engine.md
//! §1.4): every rule's byte-class and literal requirements, deduplicated
//! across rules, contexts and specs, with the checks another check already
//! implies dropped. Up to 32 checks are decided together by eight table
//! lookups on the value's byte-class presence, so a value no rule of any
//! spec can match costs a few dozen instructions.

use crate::compile::Context;
use crate::literal::{ALWAYS, Found};

/// Most checks a gate evaluates; the rest are merged into one weaker check.
const MAX_CHECKS: usize = 64;
/// Most checks the lookup tables decide (one bit per check and `any` slot).
const TABLE_CHECKS: usize = 32;

/// One distinct check: the byte classes it needs (all of `all`, one of each
/// `any`), the literal strings (one of each `lits` mask; [`ALWAYS`] when
/// none), and the contexts of one spec it lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Check {
    all: u64,
    any: [u64; 2],
    lits: [Found; 2],
    spec: usize,
    ctxs: u64,
}

impl Check {
    #[inline]
    fn passes(&self, p: u64) -> bool {
        p & self.all == self.all && p & self.any[0] != 0 && p & self.any[1] != 0
    }

    fn same_needs(&self, other: &Check) -> bool {
        self.all == other.all && self.any == other.any && self.lits == other.lits
    }

    /// Whether every value that passes `other` passes `self`.
    fn implied_by(&self, other: &Check) -> bool {
        self.all & !other.all == 0
            && self.any.iter().all(|&a| {
                a == u64::MAX || a & other.all != 0 || other.any.iter().any(|&b| b & !a == 0)
            })
            && self
                .lits
                .iter()
                .all(|&l| l == ALWAYS || other.lits.iter().any(|&m| m != ALWAYS && m & !l == 0))
    }
}

/// Per byte of a presence and its value: `(kill, unmet)` (see [`Gate`]).
type Tables = [[(u64, u64); 256]; 8];

/// The checks of one or more specs: which contexts of each a value can
/// match in.
#[derive(Debug, Clone, Default)]
pub(crate) struct Gate {
    checks: Vec<Check>,
    /// Checks with a literal requirement (bit per check).
    lit_checks: u64,
    /// With at most [`TABLE_CHECKS`] checks, per byte of the presence:
    /// the checks one of whose `all` classes the byte lacks (`kill`), and the
    /// `any` slots (bit `slot * 32 + check`) the byte has no class of
    /// (`unmet`). A check fails when one byte kills it or every byte leaves
    /// one of its slots unmet.
    tables: Option<Box<Tables>>,
}

/// The `n` most selective masks (fewest bits), padded with `pad`.
fn pick<T: Copy + Ord, const N: usize>(mut v: Vec<T>, bits: impl Fn(&T) -> u32, pad: T) -> [T; N] {
    v.sort_by_key(|m| (bits(m), *m));
    v.dedup();
    let mut out = [pad; N];
    for (o, m) in out.iter_mut().zip(v) {
        *o = m;
    }
    out
}

impl Gate {
    /// The gate of several specs: per spec, its contexts and its rule `r`'s
    /// literal requirements `lit_masks[r]`.
    pub(crate) fn build(specs: &[(&[Context], &[Vec<Found>])]) -> Gate {
        let mut checks: Vec<Check> = Vec::new();
        for (spec, (contexts, lit_masks)) in specs.iter().enumerate() {
            for (ci, ctx) in contexts.iter().enumerate() {
                for (rc, &r) in ctx.reqs.iter().zip(&ctx.rules) {
                    let c = Check {
                        all: rc.all,
                        any: pick(rc.any.clone(), |m| m.count_ones(), u64::MAX),
                        lits: pick(lit_masks[r as usize].clone(), |m| m.count_ones(), ALWAYS),
                        spec,
                        ctxs: 1 << ci,
                    };
                    match checks
                        .iter_mut()
                        .find(|x| x.spec == spec && x.same_needs(&c))
                    {
                        Some(x) => x.ctxs |= c.ctxs,
                        None => checks.push(c),
                    }
                }
            }
        }
        // Drop a check that a weaker one of the same spec and contexts covers
        // (of two equivalent ones, the later).
        let mut keep: Vec<Check> = Vec::new();
        for (i, c) in checks.iter().enumerate() {
            let covered = checks.iter().enumerate().any(|(j, w)| {
                j != i
                    && w.spec == c.spec
                    && w.ctxs & c.ctxs == c.ctxs
                    && w.implied_by(c)
                    && !(c.implied_by(w) && c.ctxs == w.ctxs && j > i)
            });
            if !covered {
                keep.push(*c);
            }
        }
        if keep.len() > MAX_CHECKS {
            // Merge the rest per spec into one check each that drops their
            // differences (weaker, so sound).
            let rest = keep.split_off(MAX_CHECKS - specs.len());
            for spec in 0..specs.len() {
                let mine: Vec<&Check> = rest.iter().filter(|c| c.spec == spec).collect();
                if mine.is_empty() {
                    continue;
                }
                keep.push(Check {
                    all: mine.iter().fold(u64::MAX, |a, c| a & c.all),
                    any: [u64::MAX; 2],
                    lits: [ALWAYS; 2],
                    spec,
                    ctxs: mine.iter().fold(0, |a, c| a | c.ctxs),
                });
            }
        }
        let mut g = Gate {
            checks: keep,
            ..Gate::default()
        };
        for (i, c) in g.checks.iter().enumerate() {
            if c.lits != [ALWAYS; 2] {
                g.lit_checks |= 1 << i;
            }
        }
        g.fill_tables();
        g
    }

    fn fill_tables(&mut self) {
        if self.checks.len() > TABLE_CHECKS {
            return;
        }
        let mut t = Box::new([[(0u64, 0u64); 256]; 8]);
        for (j, tj) in t.iter_mut().enumerate() {
            let byte = 0xffu64 << (8 * j);
            for (x, e) in tj.iter_mut().enumerate() {
                let x = (x as u64) << (8 * j);
                for (i, c) in self.checks.iter().enumerate() {
                    if c.all & byte & !x != 0 {
                        e.0 |= 1 << i;
                    }
                    for (s, &a) in c.any.iter().enumerate() {
                        if a & byte & x == 0 {
                            e.1 |= 1 << (s * 32 + i);
                        }
                    }
                }
            }
        }
        self.tables = Some(t);
    }

    /// The checks whose byte classes are present in `p` (bit per check); 0
    /// when no rule of any context can match.
    #[inline]
    pub(crate) fn by_presence(&self, p: u64) -> u64 {
        match &self.tables {
            Some(t) => {
                let (mut kill, mut unmet) = (0u64, u64::MAX);
                for (j, tj) in t.iter().enumerate() {
                    let e = tj[(p >> (8 * j)) as u8 as usize];
                    kill |= e.0;
                    unmet &= e.1;
                }
                kill |= unmet | unmet >> 32;
                !kill & ((1u64 << self.checks.len()) - 1)
            }
            None => {
                let mut out = 0;
                for (i, c) in self.checks.iter().enumerate() {
                    if c.passes(p) {
                        out |= 1 << i;
                    }
                }
                out
            }
        }
    }

    /// Whether the checks `passing` include one with a literal requirement.
    #[inline]
    pub(crate) fn needs_literals(&self, passing: u64) -> bool {
        passing & self.lit_checks != 0
    }

    /// The contexts the checks `passing` let through, given the strings
    /// `found` (with [`ALWAYS`] set): `ctxs[spec]` (bit per context).
    #[inline]
    pub(crate) fn contexts(&self, mut passing: u64, found: Found, ctxs: &mut [u64]) {
        while passing != 0 {
            let c = &self.checks[passing.trailing_zeros() as usize];
            passing &= passing - 1;
            if found & c.lits[0] != 0 && found & c.lits[1] != 0 {
                ctxs[c.spec] |= c.ctxs;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_agree_with_the_checks() {
        let mut g = Gate::default();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..TABLE_CHECKS {
            let (a, b, c) = (next(), next(), next());
            g.checks.push(Check {
                all: a & next() & next(),
                any: [b, if c & 1 == 0 { u64::MAX } else { c & next() }],
                lits: [ALWAYS; 2],
                spec: 0,
                ctxs: 1,
            });
        }
        let plain = g.clone();
        g.fill_tables();
        assert!(g.tables.is_some());
        for _ in 0..20_000 {
            let p = next() & next() | next() & next() & next();
            assert_eq!(g.by_presence(p), plain.by_presence(p), "{p:#x}");
        }
    }
}
