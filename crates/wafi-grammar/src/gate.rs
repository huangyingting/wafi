//! The derived prefilter, flattened (docs/semantic-declarative-engine.md
//! §1.4): every rule's byte-class and literal requirements, deduplicated
//! across rules, contexts and specs, with the checks another check already
//! implies dropped. Up to 64 checks are decided together by eight table
//! lookups on the value's byte-class presence, and their literal
//! requirements by one lookup per string found, so a value no rule of any
//! spec can match costs a few dozen instructions.

use crate::compile::Context;
use crate::literal::{ALWAYS, Found};

/// Most checks a gate evaluates; the rest are merged into one weaker check.
const MAX_CHECKS: usize = 64;

/// One distinct check: the byte classes it needs (all of `all`, one of each
/// `any`), the literal strings (one of each `lits` mask; [`ALWAYS`] when
/// none), and the (context, rule) pairs of one spec it lets through (bit
/// per pair; pairs from 127 on share bit 127).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Check {
    all: u64,
    any: [u64; 2],
    lits: [Found; 2],
    spec: usize,
    pairs: u128,
}

impl Check {
    #[cfg(test)]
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

/// Per byte of a presence and its value: `(kill, unmet[0], unmet[1])` (see
/// [`Gate`]).
type Tables = [[(u64, u64, u64); 256]; 8];

/// The checks of one or more specs: which contexts of each a value can
/// match in.
#[derive(Debug, Clone)]
pub(crate) struct Gate {
    checks: Vec<Check>,
    /// A bit per check.
    all: u64,
    /// Checks with a literal requirement (bit per check).
    lit_checks: u64,
    /// Per byte of the presence: the checks one of whose `all` classes the
    /// byte lacks (`kill`), and per `any` slot the checks the byte has no
    /// class of that slot for (`unmet`). A check fails when one byte kills
    /// it or every byte leaves one of its slots unmet.
    tables: Box<Tables>,
    /// Per `lits` slot and string bit: the checks whose slot that string
    /// meets.
    sat: [Vec<u64>; 2],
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
            for ctx in contexts.iter() {
                for (i, (rc, &r)) in ctx.reqs.iter().zip(&ctx.rules).enumerate() {
                    let c = Check {
                        all: rc.all,
                        any: pick(rc.any.clone(), |m| m.count_ones(), u64::MAX),
                        lits: pick(lit_masks[r as usize].clone(), |m| m.count_ones(), ALWAYS),
                        spec,
                        pairs: 1 << (ctx.pair_base + i).min(127),
                    };
                    match checks
                        .iter_mut()
                        .find(|x| x.spec == spec && x.same_needs(&c))
                    {
                        Some(x) => x.pairs |= c.pairs,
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
                    && w.pairs & c.pairs == c.pairs
                    && w.implied_by(c)
                    && !(c.implied_by(w) && c.pairs == w.pairs && j > i)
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
                    pairs: mine.iter().fold(0, |a, c| a | c.pairs),
                });
            }
        }
        let mut g = Gate {
            checks: keep,
            all: 0,
            lit_checks: 0,
            tables: Box::new([[(0, 0, 0); 256]; 8]),
            sat: [Vec::new(), Vec::new()],
        };
        g.all = u64::MAX >> (64 - g.checks.len().max(1));
        if g.checks.is_empty() {
            g.all = 0;
        }
        for (i, c) in g.checks.iter().enumerate() {
            if c.lits != [ALWAYS; 2] {
                g.lit_checks |= 1 << i;
            }
        }
        g.fill_tables();
        g
    }

    fn fill_tables(&mut self) {
        let mut t = Box::new([[(0u64, 0u64, 0u64); 256]; 8]);
        for (j, tj) in t.iter_mut().enumerate() {
            let byte = 0xffu64 << (8 * j);
            for (x, e) in tj.iter_mut().enumerate() {
                let x = (x as u64) << (8 * j);
                for (i, c) in self.checks.iter().enumerate() {
                    if c.all & byte & !x != 0 {
                        e.0 |= 1 << i;
                    }
                    if c.any[0] & byte & x == 0 {
                        e.1 |= 1 << i;
                    }
                    if c.any[1] & byte & x == 0 {
                        e.2 |= 1 << i;
                    }
                }
            }
        }
        self.tables = t;
        self.sat = [vec![0; 128], vec![0; 128]];
        for (i, c) in self.checks.iter().enumerate() {
            for (slot, &l) in c.lits.iter().enumerate() {
                for (b, sat) in self.sat[slot].iter_mut().enumerate() {
                    if l & (1 << b) != 0 {
                        *sat |= 1 << i;
                    }
                }
            }
        }
    }

    /// The checks whose byte classes are present in `p` (bit per check); 0
    /// when no rule of any context can match.
    #[inline]
    pub(crate) fn by_presence(&self, p: u64) -> u64 {
        let (mut kill, mut unmet0, mut unmet1) = (0u64, u64::MAX, u64::MAX);
        for (j, tj) in self.tables.iter().enumerate() {
            let e = tj[(p >> (8 * j)) as u8 as usize];
            kill |= e.0;
            unmet0 &= e.1;
            unmet1 &= e.2;
        }
        !(kill | unmet0 | unmet1) & self.all
    }

    /// Whether the checks `passing` include one with a literal requirement.
    #[inline]
    pub(crate) fn needs_literals(&self, passing: u64) -> bool {
        passing & self.lit_checks != 0
    }

    /// Of the checks `passing`, those whose strings are in `found` (with
    /// [`ALWAYS`] set; `Found::MAX` when the strings were not looked for).
    #[inline]
    pub(crate) fn with_literals(&self, passing: u64, mut found: Found) -> u64 {
        if found == Found::MAX {
            return passing;
        }
        let (mut ok0, mut ok1) = (0, 0);
        while found != 0 {
            let b = found.trailing_zeros() as usize;
            found &= found - 1;
            ok0 |= self.sat[0][b];
            ok1 |= self.sat[1][b];
        }
        passing & ok0 & ok1
    }

    /// The (context, rule) pairs of spec `spec` the checks `checks` (that
    /// pass both prefilters) let through.
    #[inline]
    pub(crate) fn pairs(&self, spec: usize, mut checks: u64) -> u128 {
        let mut pairs = 0;
        while checks != 0 {
            let c = &self.checks[checks.trailing_zeros() as usize];
            checks &= checks - 1;
            if c.spec == spec {
                pairs |= c.pairs;
            }
        }
        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_agree_with_the_checks() {
        let mut g = Gate::build(&[]);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..MAX_CHECKS {
            let (a, b, c) = (next(), next(), next());
            g.checks.push(Check {
                all: a & next() & next(),
                any: [b, if c & 1 == 0 { u64::MAX } else { c & next() }],
                lits: [ALWAYS; 2],
                spec: 0,
                pairs: 1,
            });
        }
        g.all = u64::MAX;
        g.fill_tables();
        for _ in 0..20_000 {
            let p = next() & next() | next() & next() & next();
            let want = g
                .checks
                .iter()
                .enumerate()
                .filter(|(_, c)| c.passes(p))
                .fold(0, |m, (i, _)| m | 1 << i);
            assert_eq!(g.by_presence(p), want, "{p:#x}");
        }
    }
}
