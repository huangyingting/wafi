//! Declarative injection grammars (docs/semantic-declarative-engine.md).
//!
//! A language is a spec: lexer modes and tokens, the contexts a value can
//! land in, and rules (patterns over the token stream and its bracket tree).
//! [`Spec::compile`] turns it into lexer DFAs and one token-pattern automaton;
//! [`Spec::inspect`] judges a value. The engine knows no language.
//!
//! Every value is handled in linear time: the lexer's over-scan is bounded at
//! load (the non-accepting automaton states must form a DAG), the pattern
//! automaton is simulated (Pike VM, no backtracking), group nesting is
//! bounded and iterative, and every budget that ends inspection early is
//! reported in [`Outcome::incomplete`].
#![forbid(unsafe_code)]

mod compile;
mod dfa;
mod gate;
mod literal;
mod regex;
mod spec;

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ops::Range;

use compile::{Anch, Compiled, Context, NONE, Pred, Ps};
use literal::Found;
pub use spec::Expect;

/// How sure and how dangerous a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Low,
    Medium,
    High,
}

impl Tier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Tier::Low => "low",
            Tier::Medium => "medium",
            Tier::High => "high",
        }
    }
}

/// A spec that does not load: the line (0 when not tied to one) and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError {
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for SpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for SpecError {}

/// A token the spec cannot describe with a regular pattern (here-doc
/// delimiters, `$tag$` strings, regex-versus-division). Called at `pos` with
/// the previous token's text; returns the token's length. It must read at
/// most the bytes it consumes plus a constant, so lexing stays linear.
pub trait LexPlugin: Send + Sync {
    fn scan(&self, input: &[u8], pos: usize, prev: Option<&[u8]>) -> Option<usize>;
}

/// Which byte classes occur in a value: the input of every spec's prefilter.
/// Computed once per value and shared by all spec languages.
///
/// 64 fixed classes: NUL, other controls, `\t`, `\n`, `\r`, space, each
/// ASCII punctuation byte, digits, DEL and non-ASCII, and the letters in
/// case-insensitive pairs (`j`/`q` and `x`/`z` share one). A requirement on a
/// byte is checked as one on its class, which can only let more values
/// through, never fewer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Presence(u64);

pub(crate) const fn class_of(b: u8) -> u32 {
    const PUNCT: &[u8; 32] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    match b {
        0 => 0,
        b'\t' => 2,
        b'\n' => 3,
        b'\r' => 4,
        1..=31 => 1,
        b' ' => 5,
        b'0'..=b'9' => 6,
        b'a'..=b'z' | b'A'..=b'Z' => {
            let l = (b | 0x20) - b'a';
            // j and q, x and z share a class: 24 letter classes.
            let l = match l {
                16 => 9,
                25 => 23,
                26.. => 0,
                _ => l,
            };
            let l = if l > 16 { l - 1 } else { l };
            8 + l as u32
        }
        127..=255 => 7,
        _ => {
            let mut i = 0;
            while i < 32 {
                if PUNCT[i] == b {
                    return 32 + i as u32;
                }
                i += 1;
            }
            1
        }
    }
}

const fn class_bits() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut b = 0;
    while b < 256 {
        t[b] = 1u64 << class_of(b as u8);
        b += 1;
    }
    t
}

static CLASS_BIT: [u64; 256] = class_bits();

/// The classes of the bytes in `m`.
pub(crate) fn mask_classes(m: &regex::Mask) -> u64 {
    let mut out = 0;
    for b in 0..=255u8 {
        if regex::mask_has(m, b) {
            out |= CLASS_BIT[b as usize];
        }
    }
    out
}

impl Presence {
    pub fn of(bytes: &[u8]) -> Self {
        let (mut a, mut b) = (0u64, 0u64);
        let (chunks, rest) = bytes.as_chunks::<4>();
        for c in chunks {
            a |= CLASS_BIT[c[0] as usize] | CLASS_BIT[c[1] as usize];
            b |= CLASS_BIT[c[2] as usize] | CLASS_BIT[c[3] as usize];
        }
        for &x in rest {
            a |= CLASS_BIT[x as usize];
        }
        Presence(a | b)
    }
}

/// A rule that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match<'s> {
    pub tier: Tier,
    pub construct: &'s str,
    /// The context the value was read in.
    pub context: &'s str,
    /// Bytes of the value from the first to the last matched token.
    pub span: Range<usize>,
    /// Index of the rule in the spec.
    pub rule: usize,
}

/// A budget that ended inspection early (#158).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Incomplete {
    /// `scan_bytes_truncated`, `token_budget` or `depth_budget`.
    pub reason: &'static str,
    pub scanned_bytes: usize,
    pub input_bytes: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome<'s> {
    pub best: Option<Match<'s>>,
    pub incomplete: Option<Incomplete>,
}

#[derive(Debug, Clone, Copy)]
struct Tok {
    kind: u16,
    open: bool,
    /// An open token's group ended with its own close token.
    closed: bool,
    start: u32,
    end: u32,
    /// For open tokens: index of the first token after the group, or `NONE`
    /// while unclosed.
    after: u32,
    /// The sets and pattern texts the token's text is in.
    words: u64,
}

/// Reusable buffers; one per thread, kept across values.
#[derive(Default)]
pub struct Scratch {
    toks: Vec<Tok>,
    stack: Vec<(u8, u32)>,
    vm: Vm,
    /// Token DFAs by (spec id, context).
    dfas: Vec<((usize, usize), dfa::Dfa)>,
    /// Judge with the VM alone (no prefilter, no token DFA).
    unfiltered: bool,
}

#[derive(Default)]
struct Vm {
    clist: Vec<(u32, u32)>,
    nlist: Vec<(u32, u32)>,
    mark: Vec<u32>,
    stamp: u32,
    work: Vec<u32>,
    pending: BinaryHeap<Reverse<(u32, u32, u32)>>,
    memo: Vec<Vec<bool>>,
    found: Vec<(u32, u32)>,
}

impl Vm {
    fn next_gen(&mut self) -> u32 {
        if self.stamp == u32::MAX - 1 {
            self.mark.fill(0);
            self.stamp = 0;
        }
        self.stamp += 1;
        self.stamp
    }
}

/// A compiled language spec.
pub struct Spec {
    c: Compiled,
    /// Tells this spec's token DFAs apart in a [`Scratch`].
    id: usize,
    /// Per context: kinds a match can start with (`true` for all when any).
    first_kinds: Vec<Vec<bool>>,
    /// Per context, when every unanchored rule starts with a token or a
    /// group: per kind, the first states that can take a token of that kind.
    first_steps: Vec<[Option<Vec<Vec<u32>>>; 2]>,
    /// Per context and kind: [`word_gates`] of `first_steps`.
    gates: Vec<[Vec<u64>; 2]>,
}

struct LexOut {
    escape: u32,
    /// Kinds (by [`compile::kind_bit`]) and words of the tokens.
    kinds: u64,
    words: u64,
    balanced: bool,
    tok_budget: bool,
    depth_budget: bool,
}

enum Hit {
    Rule(u32),
    Inner(u32),
}

impl Spec {
    /// Compile a spec with no plugins.
    pub fn compile(src: &str) -> Result<Spec, SpecError> {
        Self::compile_with_plugins(src, &[])
    }

    /// Compile a spec whose `token NAME plugin P` lines name these plugins.
    pub fn compile_with_plugins(
        src: &str,
        plugins: &[(&str, &'static dyn LexPlugin)],
    ) -> Result<Spec, SpecError> {
        let c = compile::compile(src, plugins)?;
        let first_kinds = c
            .contexts
            .iter()
            .map(|ctx| first_kinds(&c, ctx.starts[0]))
            .collect();
        let first_steps: Vec<[Option<Vec<Vec<u32>>>; 2]> = c
            .contexts
            .iter()
            .map(|ctx| {
                [
                    first_steps(&c, ctx.starts[0]),
                    first_steps(&c, ctx.starts[3]),
                ]
            })
            .collect();
        let gates = first_steps
            .iter()
            .map(|fs: &[Option<Vec<Vec<u32>>>; 2]| {
                [0, 1].map(|i| {
                    fs[i]
                        .as_ref()
                        .map_or_else(Vec::new, |steps| word_gates(&c, steps))
                })
            })
            .collect();
        static IDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        Ok(Spec {
            c,
            id: IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            first_kinds,
            first_steps,
            gates,
        })
    }

    pub fn name(&self) -> &str {
        &self.c.name
    }

    /// The spec's own test corpus (`expect` lines).
    pub fn expects(&self) -> &[Expect] {
        &self.c.expects
    }

    /// Longest over-scan of any lexer mode, in bytes (the linearity constant).
    pub fn overscan(&self) -> usize {
        self.c.overscan
    }

    /// Lexer automaton states (all modes) and pattern automaton states.
    pub fn sizes(&self) -> (usize, usize) {
        let dfa = self.c.modes.iter().map(|m| m.dfa.accept.len()).sum();
        (dfa, self.c.prog.len())
    }

    /// Which contexts' derived prefilters pass (for measurements).
    #[doc(hidden)]
    pub fn contexts_passing(&self, presence: &Presence) -> Vec<(&str, bool)> {
        let g = &self.c.gate;
        self.context_bits(g.pairs(0, g.by_presence(presence.0)))
    }

    fn context_bits(&self, pairs: u128) -> Vec<(&str, bool)> {
        self.c
            .contexts
            .iter()
            .map(|ctx| (ctx.name.as_str(), rule_mask(ctx, pairs) != 0))
            .collect()
    }

    /// Per context and rule, the literal requirements and how many
    /// byte-class requirements (for measurements).
    #[doc(hidden)]
    pub fn prefilter_summary(&self) -> Vec<String> {
        let c = &self.c;
        let mut out = Vec::new();
        for ctx in &c.contexts {
            for (i, &r) in ctx.rules.iter().enumerate() {
                out.push(format!(
                    "{} rule {} {}: {} class sets, literal reqs {:?}",
                    ctx.name,
                    r,
                    c.rules[r as usize].construct,
                    ctx.reqs[i].all.count_ones() as usize + ctx.reqs[i].any.len(),
                    c.lit_masks[r as usize]
                        .iter()
                        .map(|m| c.lits.strings_of(*m))
                        .collect::<Vec<_>>()
                ));
            }
        }
        out
    }

    /// Which contexts pass both prefilters (for measurements).
    #[doc(hidden)]
    pub fn contexts_passing_literals(&self, input: &[u8]) -> Vec<(&str, bool)> {
        let g = &self.c.gate;
        let checks = g.with_literals(
            g.by_presence(Presence::of(input).0),
            self.c.lits.scan(input),
        );
        self.context_bits(g.pairs(0, checks))
    }

    /// The derived prefilter: false only when no rule of any context can match.
    pub fn maybe_matches(&self, presence: &Presence) -> bool {
        self.c.gate.by_presence(presence.0) != 0
    }

    /// Judge `input`, whose byte presence is `presence`.
    pub fn inspect<'s>(
        &'s self,
        input: &[u8],
        presence: &Presence,
        scratch: &mut Scratch,
    ) -> Outcome<'s> {
        self.inspect_inner(input, presence, scratch, true)
    }

    /// [`Spec::inspect`] without the derived prefilters and the token DFA,
    /// for the fuzz targets that check they never change a verdict.
    #[doc(hidden)]
    pub fn inspect_unfiltered<'s>(&'s self, input: &[u8], scratch: &mut Scratch) -> Outcome<'s> {
        scratch.unfiltered = true;
        let out = self.inspect_inner(input, &Presence::of(input), scratch, false);
        scratch.unfiltered = false;
        out
    }

    fn inspect_inner<'s>(
        &'s self,
        input: &[u8],
        presence: &Presence,
        scratch: &mut Scratch,
        filtered: bool,
    ) -> Outcome<'s> {
        let mut out = Outcome::default();
        if input.is_empty() {
            return out;
        }
        // The contexts whose rules can match: by byte classes, then by the
        // strings of the literal prefilter (one pass, only when needed).
        let mut pairs = u128::MAX;
        if filtered {
            let g = &self.c.gate;
            let passing = g.by_presence(presence.0);
            if passing == 0 {
                return out;
            }
            let found = if g.needs_literals(passing) {
                self.c.lits.scan(input)
            } else {
                Found::MAX
            };
            let checks = g.with_literals(passing, found);
            if checks == 0 {
                return out;
            }
            pairs = g.pairs(0, checks);
        }
        self.inspect_contexts(input, pairs, scratch, &mut out);
        out
    }

    /// Read `input` with the (context, rule) pairs `pairs` (as the
    /// prefilter reports them).
    fn inspect_contexts<'s>(
        &'s self,
        input: &[u8],
        pairs: u128,
        scratch: &mut Scratch,
        out: &mut Outcome<'s>,
    ) {
        let scan = self.c.scan;
        let tail_len = scan.min(self.c.tokens);
        if input.len() <= scan {
            let hit_tok_budget = self.window(input, 0, pairs, scratch, out);
            if hit_tok_budget
                && out.best.as_ref().is_none_or(|m| m.tier != Tier::High)
                && tail_len > 0
                && input.len() > tail_len
            {
                let off = input.len() - tail_len;
                self.window(&input[off..], off, pairs, scratch, out);
            }
        } else {
            out.incomplete = Some(Incomplete {
                reason: "scan_bytes_truncated",
                scanned_bytes: (2 * scan).min(input.len()),
                input_bytes: input.len(),
            });
            self.window(&input[..scan], 0, pairs, scratch, out);
            if out.best.as_ref().is_none_or(|m| m.tier != Tier::High) {
                let off = input.len() - scan;
                let tail_hit_tok_budget = self.window(&input[off..], off, pairs, scratch, out);
                if tail_hit_tok_budget
                    && out.best.as_ref().is_none_or(|m| m.tier != Tier::High)
                    && tail_len > 0
                    && tail_len < scan
                {
                    let soff = input.len() - tail_len;
                    self.window(&input[soff..], soff, pairs, scratch, out);
                }
            }
        }
    }

    /// Run the spec's `expect` corpus; returns a description of each failure.
    pub fn check_expects(&self) -> Vec<String> {
        let mut scratch = Scratch::default();
        let mut failures = Vec::new();
        for e in &self.c.expects {
            let got = self.inspect(&e.input, &Presence::of(&e.input), &mut scratch);
            let ok = match (&e.tier, &got.best) {
                (None, None) => true,
                (Some(t), Some(m)) => {
                    *t == m.tier && e.construct.as_deref().is_none_or(|c| c == m.construct)
                }
                _ => false,
            };
            if !ok {
                failures.push(format!(
                    "line {}: {:?} expected {:?} {:?}, got {:?}",
                    e.line,
                    String::from_utf8_lossy(&e.input),
                    e.tier,
                    e.construct,
                    got.best
                ));
            }
        }
        failures
    }

    fn window<'s>(
        &'s self,
        input: &[u8],
        offset: usize,
        pairs: u128,
        s: &mut Scratch,
        out: &mut Outcome<'s>,
    ) -> bool {
        let c = &self.c;
        let mut hit_tok_budget = false;
        for (ci, ctx) in c.contexts.iter().enumerate() {
            let rules = rule_mask(ctx, pairs);
            if rules == 0 {
                continue;
            }
            let lx = lex(c, ctx, rules, input, s);
            if lx.tok_budget {
                hit_tok_budget = true;
            }

            if (lx.tok_budget || lx.depth_budget) && out.incomplete.is_none() {
                out.incomplete = Some(Incomplete {
                    reason: if lx.tok_budget {
                        "token_budget"
                    } else {
                        "depth_budget"
                    },
                    scanned_bytes: s.toks.last().map_or(0, |t| t.end as usize),
                    input_bytes: input.len(),
                });
            }
            if !ctx.stack.is_empty() && lx.escape == NONE {
                continue;
            }
            // Some rule's tokens all occur.
            if !s.unfiltered
                && !ctx.treqs.iter().enumerate().any(|(i, rq)| {
                    (i >= 64 || rules & (1 << i) != 0)
                        && rq
                            .iter()
                            .all(|&(k, w)| lx.kinds & k != 0 || lx.words & w != 0)
                })
            {
                continue;
            }
            // The token DFA.
            if !s.unfiltered {
                let d = dfa_index(s, self, ci, ctx);
                if !dfa_hits(c, &mut s.dfas[d].1, &s.toks, lx.escape) {
                    continue;
                }
            }
            let Some((r, st, en)) = self.judge(ci, ctx, input, &lx, s) else {
                continue;
            };
            let rule = &c.rules[r as usize];
            if out.best.as_ref().is_some_and(|b| b.tier >= rule.tier) {
                continue;
            }
            let toks = &s.toks;
            let span = toks[st as usize].start as usize + offset
                ..toks[en as usize - 1].end as usize + offset;
            out.best = Some(Match {
                tier: rule.tier,
                construct: &rule.construct,
                context: &ctx.name,
                span,
                rule: r as usize,
            });
            if rule.tier == Tier::High {
                return hit_tok_budget;
            }
        }
        hit_tok_budget
    }

    /// The first rule of `ctx` (spec order) that matches the lexed tokens.
    fn judge(
        &self,
        ci: usize,
        ctx: &Context,
        input: &[u8],
        lx: &LexOut,
        s: &mut Scratch,
    ) -> Option<(u32, u32, u32)> {
        let c = &self.c;
        let mut win_mask = regex::EMPTY;
        let need_win_mask = ctx
            .rules
            .iter()
            .any(|&r| c.rules[r as usize].bytes.is_some());
        if need_win_mask {
            for &x in input {
                regex::mask_set(&mut win_mask, x);
            }
        }
        let best_rule = ctx.rules.iter().copied().find(|&r| {
            c.rules[r as usize]
                .bytes
                .is_none_or(|b| regex::mask_and(&win_mask, &b) != regex::EMPTY)
        })?;
        let Scratch { toks, vm, .. } = s;
        let t = toks.len();
        if vm.mark.len() < c.prog.len() {
            vm.mark.resize(c.prog.len(), 0);
        }
        // `{kind P}` interiors, innermost patterns first (ids are post-order).
        if vm.memo.len() < c.inners.len() {
            vm.memo.resize_with(c.inners.len(), Vec::new);
        }
        for (id, inner) in c.inners.iter().enumerate() {
            let mut memo = std::mem::take(&mut vm.memo[id]);
            memo.clear();
            memo.resize(t, false);
            for i in 0..t {
                let tk = toks[i];
                if tk.kind != inner.kind || !tk.open {
                    continue;
                }
                let hi = if tk.after == NONE {
                    t
                } else if tk.closed {
                    tk.after as usize - 1
                } else {
                    tk.after as usize
                };
                let mut ok = false;
                run(
                    c,
                    None,
                    [None, None],
                    [&[], &[]],
                    [NONE, NONE, inner.start, NONE],
                    toks,
                    i + 1,
                    hi,
                    lx.escape,
                    vm,
                    &mut |h, _, end| {
                        if matches!(h, Hit::Inner(x) if x as usize == id) && end as usize == hi {
                            ok = true;
                            return true;
                        }
                        false
                    },
                );
                memo[i] = ok;
            }
            vm.memo[id] = memo;
        }

        vm.found.clear();
        vm.found.resize(c.rules.len(), (NONE, NONE));
        let mut found = std::mem::take(&mut vm.found);
        run(
            c,
            Some(&self.first_kinds[ci]),
            [
                self.first_steps[ci][0].as_deref(),
                self.first_steps[ci][1].as_deref(),
            ],
            [&self.gates[ci][0], &self.gates[ci][1]],
            ctx.starts,
            toks,
            0,
            t,
            lx.escape,
            vm,
            &mut |h, st, mut en| {
                let Hit::Rule(r) = h else { return false };
                let rule = &c.rules[r as usize];
                if rule.to_end {
                    en = t as u32;
                }
                if found[r as usize].0 != NONE
                    || (rule.whole && (st != 0 || en as usize != t))
                    || (rule.balanced && !lx.balanced)
                    || rule
                        .bytes
                        .is_some_and(|b| regex::mask_and(&win_mask, &b) == regex::EMPTY)
                {
                    return false;
                }
                found[r as usize] = (st, en);
                r == best_rule
            },
        );
        let res = ctx.rules.iter().find_map(|&r| {
            let (st, en) = found[r as usize];
            (st != NONE).then_some((r, st, en))
        });
        vm.found = found;
        res
    }
}

/// Several specs judged together: one byte-class gate and one literal scan
/// per value for all of them (docs/semantic-declarative-engine.md §1.5).
pub struct SpecSet {
    specs: Vec<Spec>,
    lits: literal::Lits,
    /// Every spec's checks, on the shared literal automaton.
    gate: gate::Gate,
}

/// Most specs a [`SpecSet`] holds.
pub const MAX_SET: usize = 16;

/// The prefilter checks of a [`SpecSet`] a value passes (they name the
/// (context, rule) pairs of each spec that can match it); see
/// [`SpecSet::gate`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetGate(u64);

impl SpecSet {
    /// Panics with more than [`MAX_SET`] specs.
    pub fn new(specs: Vec<Spec>) -> SpecSet {
        assert!(specs.len() <= MAX_SET, "more than {MAX_SET} specs");
        let all: Vec<Vec<literal::LitReq>> = specs
            .iter()
            .flat_map(|s| s.c.rule_lits.iter().cloned())
            .collect();
        let (lits, masks) = literal::Lits::build(&all);
        let mut parts = Vec::new();
        let mut off = 0;
        for s in &specs {
            let n = s.c.rule_lits.len();
            parts.push((&s.c.contexts[..], &masks[off..off + n]));
            off += n;
        }
        let gate = gate::Gate::build(&parts);
        SpecSet { specs, lits, gate }
    }

    pub fn specs(&self) -> &[Spec] {
        &self.specs
    }

    /// Both derived prefilters of every spec on `input`, whose byte presence
    /// is `presence`: `None` when no rule of any spec can match.
    #[inline]
    pub fn gate(&self, input: &[u8], presence: &Presence) -> Option<SetGate> {
        let g = &self.gate;
        let passing = g.by_presence(presence.0);
        if passing == 0 || input.is_empty() {
            return None;
        }
        let found = if g.needs_literals(passing) {
            self.lits.scan(input)
        } else {
            Found::MAX
        };
        let checks = g.with_literals(passing, found);
        (checks != 0).then_some(SetGate(checks))
    }

    /// Judge `input` with every spec its gate lets through: `out[i]` is spec
    /// `i`'s outcome (`out` holds at least as many).
    pub fn inspect<'s>(
        &'s self,
        input: &[u8],
        gate: &SetGate,
        scratch: &mut Scratch,
        out: &mut [Outcome<'s>],
    ) {
        for (i, spec) in self.specs.iter().enumerate() {
            let pairs = self.gate.pairs(i, gate.0);
            if pairs != 0 {
                spec.inspect_contexts(input, pairs, scratch, &mut out[i]);
            }
        }
    }
}

/// Kinds of the first token any match from `start` must consume.
fn first_kinds(c: &Compiled, start: u32) -> Vec<bool> {
    let mut out = vec![false; c.kinds.len()];
    if start == NONE {
        return out;
    }
    let mut seen = vec![false; c.prog.len()];
    let mut stack = vec![start];
    while let Some(s) = stack.pop() {
        if std::mem::replace(&mut seen[s as usize], true) {
            continue;
        }
        match c.prog[s as usize] {
            Ps::Split(a, b) => {
                stack.push(a);
                stack.push(b);
            }
            Ps::Anchor(_, n) => stack.push(n),
            Ps::Tok(Pred::Kind(k) | Pred::KindSet(k, _), _) | Ps::Group { kind: k, .. } => {
                out[k as usize] = true;
            }
            Ps::Tok(Pred::Text(t), _) => {
                // A token with this text starts with its first byte.
                let b = c.texts[t as usize][0];
                for (k, m) in c.kind_first.iter().enumerate() {
                    if regex::mask_has(m, b) || regex::mask_has(m, b.to_ascii_uppercase()) {
                        out[k] = true;
                    }
                }
            }
            Ps::Tok(Pred::Any, _) => out.fill(true),
            Ps::MatchRule(_) | Ps::MatchInner(_) => out.fill(true),
        }
    }
    out
}

/// The states reachable from `start` through splits, by the token kinds
/// they can take; `None` when an anchor or a match is reachable first.
fn first_steps(c: &Compiled, start: u32) -> Option<Vec<Vec<u32>>> {
    let mut out = vec![Vec::new(); c.kinds.len()];
    if start == NONE {
        return Some(out);
    }
    first_steps_into(c, start, &mut out)?;
    Some(out)
}

/// Per kind: the word bits one of which a token of that kind needs to take
/// any first step (`u64::MAX`: no such need, some step takes any token).
fn word_gates(c: &Compiled, steps: &[Vec<u32>]) -> Vec<u64> {
    steps
        .iter()
        .map(|v| {
            let mut need = 0u64;
            for &s in v {
                match c.prog[s as usize] {
                    Ps::Tok(Pred::KindSet(_, set), _) => need |= 1 << set,
                    Ps::Tok(Pred::Text(t), _) => need |= 1 << (c.sets.len() + t as usize),
                    _ => return u64::MAX,
                }
            }
            need
        })
        .collect()
}

fn first_steps_into(c: &Compiled, start: u32, out: &mut [Vec<u32>]) -> Option<()> {
    let mut seen = vec![false; c.prog.len()];
    let mut stack = vec![start];
    while let Some(s) = stack.pop() {
        if std::mem::replace(&mut seen[s as usize], true) {
            continue;
        }
        match c.prog[s as usize] {
            Ps::Split(a, b) => {
                stack.push(b);
                stack.push(a);
            }
            Ps::Tok(Pred::Kind(k) | Pred::KindSet(k, _), _) | Ps::Group { kind: k, .. } => {
                out[k as usize].push(s);
            }
            Ps::Tok(Pred::Text(t), _) => {
                let b = c.texts[t as usize][0];
                for (k, m) in c.kind_first.iter().enumerate() {
                    if regex::mask_has(m, b) || regex::mask_has(m, b.to_ascii_uppercase()) {
                        out[k].push(s);
                    }
                }
            }
            Ps::Tok(Pred::Any, _) => out.iter_mut().for_each(|v| v.push(s)),
            Ps::Anchor(..) | Ps::MatchRule(_) | Ps::MatchInner(_) => return None,
        }
    }
    Some(())
}

/// The rules of `ctx` among the (context, rule) pairs `pairs`: bit per
/// rule of the context in its order (all bits from rule 64 on, or when the
/// context's pairs reach the shared bit 127, are kept together).
#[inline]
fn rule_mask(ctx: &Context, pairs: u128) -> u64 {
    let (b, n) = (ctx.pair_base, ctx.rules.len());
    if n == 0 {
        return 0;
    }
    if b + n <= 127 && n <= 64 {
        return (pairs >> b) as u64 & (u64::MAX >> (64 - n));
    }
    let mut m = 0;
    for i in 0..n.min(64) {
        if pairs & (1 << (b + i).min(127)) != 0 {
            m |= 1 << i;
        }
    }
    if n > 64 && pairs >> b.min(127) != 0 {
        m = u64::MAX;
    }
    m
}

/// The sets and pattern texts `text` is in (bits of [`Compiled::words`]).
#[inline(always)]
fn words_of(c: &Compiled, text: &[u8]) -> u64 {
    let mut out = 0;
    for (w, ci, bit) in &c.words[text[0].to_ascii_lowercase() as usize] {
        if w.len() == text.len()
            && (if *ci {
                w.eq_ignore_ascii_case(text)
            } else {
                **w == *text
            })
        {
            out |= bit;
        }
    }
    out
}

/// The scratch's token DFA for context `ci` of `spec`.
fn dfa_index(s: &mut Scratch, spec: &Spec, ci: usize, ctx: &Context) -> usize {
    let key = (spec.id, ci);
    match s.dfas.iter().position(|(k, _)| *k == key) {
        Some(i) => i,
        None => {
            if s.dfas.len() >= dfa::MAX_DFAS {
                s.dfas.clear();
            }
            s.dfas.push((key, dfa::Dfa::new(ctx, spec.c.kinds.len())));
            s.dfas.len() - 1
        }
    }
}

/// Whether some rule `d` reads may match `toks` (escape token `escape`).
fn dfa_hits(c: &Compiled, d: &mut dfa::Dfa, toks: &[Tok], escape: u32) -> bool {
    let t = toks.len();
    if t == 0 {
        return false;
    }
    let mut s = d.start(c, escape == 0);
    if s & dfa::HIT != 0 {
        return true;
    }
    for (i, tok) in toks.iter().enumerate() {
        let next = if i + 1 == t {
            dfa::Next::End
        } else if i + 1 == escape as usize {
            dfa::Next::Escape
        } else {
            dfa::Next::Plain
        };
        let cl = d.class(tok);
        s = match d.cached(s, cl, next) {
            Some(to) => to,
            None => d.step(c, s, tok, cl, next),
        };
        if s & dfa::HIT != 0 {
            return true;
        }
        if s & dfa::DEAD != 0 || next == dfa::Next::End {
            return false;
        }
    }
    false
}

/// Lex `input` in context `ctx` into `s.toks`.
fn lex(c: &Compiled, ctx: &Context, rules: u64, input: &[u8], s: &mut Scratch) -> LexOut {
    // When only rules that start at the escape and read at most `bound`
    // tokens can match, lexing stops that many tokens after the escape.
    let stop = (!s.unfiltered && rules & !ctx.bounded == 0).then_some(ctx.bound);
    let toks = &mut s.toks;
    let stack = &mut s.stack;
    toks.clear();
    stack.clear();
    stack.extend(ctx.stack.iter().map(|&g| (g, NONE)));
    let prefix = ctx.stack.len();
    let mut group_depth = [0usize; compile::MAX_GROUPS];
    let mut overflow = [0usize; compile::MAX_GROUPS];
    for &g in &ctx.stack {
        group_depth[g as usize] += 1;
    }
    let mut mode = ctx.mode as usize;
    let mut pos = 0usize;
    let mut escape = NONE;
    let mut stray = false;
    let mut out = LexOut {
        escape: NONE,
        kinds: 0,
        words: 0,
        balanced: false,
        tok_budget: false,
        depth_budget: false,
    };
    while pos < input.len() {
        let m = &c.modes[mode];
        let mut hit: Option<(usize, u32)> = None;
        for &r in &m.plugins {
            let Some(p) = c.toks[r as usize].plugin else {
                continue;
            };
            let prev = toks
                .last()
                .map(|t| &input[t.start as usize..t.end as usize]);
            if let Some(n) = c.plugins[p as usize].scan(input, pos, prev)
                && n > 0
                && n <= input.len() - pos
            {
                hit = Some((n, r));
                break;
            }
        }
        if hit.is_none() {
            let dfa = &m.dfa;
            let mut st = 1usize;
            let mut i = pos;
            while i < input.len() {
                st = dfa.trans[st * dfa.nclass + dfa.class[input[i] as usize] as usize] as usize;
                if st == 0 {
                    break;
                }
                i += 1;
                if let Some(run) = &dfa.accel[st] {
                    if let Some((stops, n)) = &dfa.stops[st] {
                        i = regex::find_stop(input, i, &stops[..*n as usize]);
                    } else {
                        while i < input.len() && run[input[i] as usize] {
                            i += 1;
                        }
                    }
                }
                let a = dfa.accept[st];
                if a != NONE {
                    hit = Some((i - pos, a));
                }
            }
        }
        let Some((n, r)) = hit else {
            // A byte no token matches: runs of them are one `other` token.
            match toks.last_mut() {
                Some(t) if t.kind == 0 && t.end as usize == pos => t.end += 1,
                _ => {
                    if toks.len() >= c.tokens {
                        out.tok_budget = true;
                        break;
                    }
                    toks.push(Tok {
                        kind: 0,
                        open: false,
                        closed: false,
                        start: pos as u32,
                        end: pos as u32 + 1,
                        after: NONE,
                        words: 0,
                    });
                }
            }
            pos += 1;
            continue;
        };
        let tr = &c.toks[r as usize];
        if !tr.skip {
            if toks.len() >= c.tokens {
                out.tok_budget = true;
                break;
            }
            let idx = toks.len() as u32;
            let mut tok = Tok {
                kind: tr.kind,
                open: false,
                closed: false,
                start: pos as u32,
                end: (pos + n) as u32,
                after: NONE,
                words: 0,
            };
            if let Some(g) = tr.open {
                let gu = g as usize;
                if group_depth[gu] >= c.depth {
                    out.depth_budget = true;
                }
                if c.inner_groups & (1u64 << gu) == 0 || group_depth[gu] < c.depth {
                    stack.push((g, idx));
                    group_depth[gu] += 1;
                    tok.open = true;
                } else {
                    overflow[gu] += 1;
                }
            } else if let Some(g) = tr.close {
                let gu = g as usize;
                if overflow[gu] > 0 {
                    overflow[gu] -= 1;
                } else if group_depth[gu] > 0 {
                    let j = stack.iter().rposition(|e| e.0 == g).unwrap();
                    // Groups opened above `j` end here without their own close.
                    for &(eg, o) in &stack[j + 1..] {
                        let egu = eg as usize;
                        group_depth[egu] -= 1;
                        if group_depth[egu] < c.depth && overflow[egu] > 0 {
                            overflow[egu] = 0;
                            stray = true;
                        }
                        if o == NONE {
                            if escape == NONE {
                                escape = idx;
                            }
                        } else {
                            toks[o as usize].after = idx;
                        }
                    }
                    let (_, o) = stack[j];
                    group_depth[gu] -= 1;
                    if o == NONE {
                        if escape == NONE {
                            escape = idx;
                        }
                    } else {
                        toks[o as usize].after = idx + 1;
                        toks[o as usize].closed = true;
                    }
                    stack.truncate(j);
                } else {
                    stray = true;
                }
            }
            toks.push(tok);
            if let Some(b) = stop
                && escape != NONE
                && toks.len() > escape as usize + b
            {
                break;
            }
        }
        pos += n;
        if let Some(g) = tr.goto {
            mode = g as usize;
        }
    }
    // Which sets and texts each token is (one lookup a token).
    for t in toks.iter_mut() {
        out.kinds |= compile::kind_bit(t.kind);
        if c.kind_words[t.kind as usize] {
            t.words = words_of(c, &input[t.start as usize..t.end as usize]);
        }
        out.words |= t.words;
    }
    out.escape = escape;
    out.balanced =
        !stray && escape == NONE && overflow.iter().all(|&o| o == 0) && stack.len() == prefix;
    out
}

#[inline]
fn pred_ok(c: &Compiled, pred: Pred, t: &Tok) -> bool {
    match pred {
        Pred::Any => true,
        Pred::Kind(k) => t.kind == k,
        Pred::KindSet(k, set) => t.kind == k && t.words & (1 << set) != 0,
        Pred::Text(x) => t.words & (1 << (c.sets.len() + x as usize)) != 0,
    }
}

/// Add `state` (and its epsilon closure) at token position `p`; Tok states
/// go to `list`. Returns true when `on_hit` asks to stop.
#[allow(clippy::too_many_arguments)]
fn add(
    c: &Compiled,
    toks: &[Tok],
    lo: usize,
    hi: usize,
    escape: u32,
    vm: &mut Vm,
    list: &mut Vec<(u32, u32)>,
    stamp: u32,
    state: u32,
    start: u32,
    p: usize,
    on_hit: &mut dyn FnMut(Hit, u32, u32) -> bool,
) -> bool {
    vm.work.clear();
    vm.work.push(state);
    while let Some(st) = vm.work.pop() {
        let su = st as usize;
        if vm.mark[su] == stamp {
            continue;
        }
        vm.mark[su] = stamp;
        match c.prog[su] {
            Ps::Split(a, b) => {
                vm.work.push(b);
                vm.work.push(a);
            }
            Ps::Anchor(a, n) => {
                let ok = match a {
                    Anch::Escape => p as u32 == escape,
                    Anch::Start => p == lo,
                    Anch::End => p == hi,
                };
                if ok {
                    vm.work.push(n);
                }
            }
            Ps::Group { kind, inner, next } => {
                if p < hi {
                    let t = toks[p];
                    if t.kind == kind && t.open && (inner == NONE || vm.memo[inner as usize][p]) {
                        let after = if t.after == NONE {
                            hi
                        } else {
                            (t.after as usize).min(hi)
                        };
                        vm.pending.push(Reverse((after as u32, next, start)));
                    }
                }
            }
            Ps::Tok(..) => list.push((st, start)),
            Ps::MatchRule(r) => {
                if on_hit(Hit::Rule(r), start, p as u32) {
                    return true;
                }
            }
            Ps::MatchInner(i) => {
                if on_hit(Hit::Inner(i), start, p as u32) {
                    return true;
                }
            }
        }
    }
    false
}

/// Pike VM over `toks[lo..hi]`. New threads start from `starts[0]` at every
/// token whose kind is in `first` (or, with `dispatch[0]`, only the first
/// steps that take the token's kind), from `starts[1]` at the escape, from
/// `starts[2]` at `lo`, and from `starts[3]` like `starts[0]` but only from
/// the escape on (`dispatch[1]`).
#[allow(clippy::too_many_arguments)]
fn run(
    c: &Compiled,
    first: Option<&[bool]>,
    dispatch: [Option<&[Vec<u32>]>; 2],
    gates: [&[u64]; 2],
    starts: [u32; 4],
    toks: &[Tok],
    lo: usize,
    hi: usize,
    escape: u32,
    vm: &mut Vm,
    on_hit: &mut dyn FnMut(Hit, u32, u32) -> bool,
) {
    if starts == [NONE; 4] {
        return;
    }
    let esc = escape as usize;
    // Group states only queue pending threads; they never fill a list.
    let mut groups: Vec<(u32, u32)> = Vec::new();
    let mut clist = std::mem::take(&mut vm.clist);
    let mut nlist = std::mem::take(&mut vm.nlist);
    clist.clear();
    nlist.clear();
    vm.pending.clear();
    let mut stamp = vm.next_gen();
    let mut p = lo;
    'outer: loop {
        while let Some(&Reverse((pos, st, sp))) = vm.pending.peek() {
            if pos as usize != p {
                break;
            }
            vm.pending.pop();
            if add(
                c, toks, lo, hi, escape, vm, &mut clist, stamp, st, sp, p, on_hit,
            ) {
                break 'outer;
            }
        }
        let mut news = [NONE; 4];
        if p < hi {
            if dispatch[0].is_none() && first.is_none_or(|f| f[toks[p].kind as usize]) {
                news[0] = starts[0];
            }
            if dispatch[1].is_none() && p >= esc {
                news[3] = starts[3];
            }
        }
        if p == esc {
            news[1] = starts[1];
        }
        if p == lo {
            news[2] = starts[2];
        }
        for st in news {
            if st != NONE
                && add(
                    c, toks, lo, hi, escape, vm, &mut clist, stamp, st, p as u32, p, on_hit,
                )
            {
                break 'outer;
            }
        }
        if p >= hi {
            break;
        }
        if clist.is_empty() && vm.pending.is_empty() {
            // Nothing alive: skip to the next token where a match can start.
            let can_start = |q: usize| {
                let t = &toks[q];
                let k = t.kind as usize;
                let open = |i: usize| {
                    dispatch[i].is_some_and(|d| {
                        !d[k].is_empty() && (gates[i][k] == u64::MAX || gates[i][k] & t.words != 0)
                    })
                };
                q == esc || open(0) || (q >= esc && open(1))
            };
            if dispatch[0].is_some()
                && (starts[3] == NONE || dispatch[1].is_some())
                && !can_start(p)
            {
                let mut q = p + 1;
                while q < hi && !can_start(q) {
                    q += 1;
                }
                p = q;
                stamp = vm.next_gen();
                continue;
            }
        }
        if clist.is_empty()
            && vm.pending.is_empty()
            && starts[0] == NONE
            && !(starts[3] != NONE && p >= esc)
        {
            // Nothing alive and no thread can start before the escape.
            if (starts[1] != NONE || starts[3] != NONE) && esc > p && esc < hi {
                p = esc;
                stamp = vm.next_gen();
                continue;
            }
            break;
        }
        let nstamp = vm.next_gen();
        let t = toks[p];
        for &(st, sp) in clist.iter() {
            if let Ps::Tok(pred, next) = c.prog[st as usize]
                && pred_ok(c, pred, &t)
                && add(
                    c,
                    toks,
                    lo,
                    hi,
                    escape,
                    vm,
                    &mut nlist,
                    nstamp,
                    next,
                    sp,
                    p + 1,
                    on_hit,
                )
            {
                break 'outer;
            }
        }
        // New unanchored matches: only the first steps that take this kind.
        for (i, d) in dispatch.iter().enumerate() {
            let Some(d) = d else { continue };
            if i == 1 && p < esc {
                continue;
            }
            for &st in &d[t.kind as usize] {
                let stop = match c.prog[st as usize] {
                    Ps::Tok(pred, next) => {
                        pred_ok(c, pred, &t)
                            && add(
                                c,
                                toks,
                                lo,
                                hi,
                                escape,
                                vm,
                                &mut nlist,
                                nstamp,
                                next,
                                p as u32,
                                p + 1,
                                on_hit,
                            )
                    }
                    _ => add(
                        c,
                        toks,
                        lo,
                        hi,
                        escape,
                        vm,
                        &mut groups,
                        stamp,
                        st,
                        p as u32,
                        p,
                        on_hit,
                    ),
                };
                if stop {
                    break 'outer;
                }
            }
        }
        std::mem::swap(&mut clist, &mut nlist);
        nlist.clear();
        stamp = nstamp;
        p += 1;
    }
    vm.clist = clist;
    vm.nlist = nlist;
    vm.pending.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_classes_cover_64_bits_and_fold_case() {
        let mut seen = 0u64;
        for b in 0..=255u8 {
            let c = class_of(b);
            assert!(c < 64, "{b}");
            seen |= 1 << c;
            if b.is_ascii_alphabetic() {
                assert_eq!(c, class_of(b ^ 0x20));
            }
        }
        assert_eq!(seen, u64::MAX);
        assert_ne!(class_of(b'x'), class_of(b'y'));
        assert_ne!(class_of(b'p'), class_of(b'r'));
        assert_eq!(class_of(b'j'), class_of(b'q'));
        assert_eq!(class_of(b'('), 32 + 7);
    }
}
