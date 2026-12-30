//! Spec AST to tables: lexer DFAs per mode, one token-pattern automaton per
//! spec, contexts, and the derived prefilter (docs/semantic-declarative-engine.md §1.4).

use std::collections::HashMap;

use crate::regex::{
    self, EMPTY, FULL, Mask, N, NfaBuilder, Re, byte_mask, mask_and, mask_count, mask_or,
};
use crate::spec::{self, Cond, Pat, SpecAst, TokSrc};
use crate::{LexPlugin, SpecError, Tier};

/// Cap on token-pattern automaton states per spec.
const MAX_PROG: usize = 200_000;
/// Longest word a `set` may hold.
pub(crate) const MAX_SET_WORD: usize = 64;
/// Default limits when a spec gives none.
const DEFAULT_SCAN: usize = 256 * 1024;
const DEFAULT_TOKENS: usize = 65_536;
const DEFAULT_DEPTH: usize = 32;
pub(crate) const MAX_GROUPS: usize = 64;

pub(crate) const NONE: u32 = u32::MAX;

/// A set word or pattern text: the bytes, whether it compares ASCII
/// case-insensitively, and its bit.
pub(crate) type Word = (Box<[u8]>, bool, u64);

#[derive(Debug, Clone)]
pub(crate) struct TokRule {
    pub kind: u16,
    pub open: Option<u8>,
    pub close: Option<u8>,
    pub goto: Option<u16>,
    pub skip: bool,
    pub plugin: Option<u16>,
}

#[derive(Debug, Clone)]
pub(crate) struct Mode {
    pub dfa: regex::Dfa,
    /// Plugin token rules of this mode, tried before the automaton.
    pub plugins: Vec<u32>,
}

#[derive(Debug, Clone)]
pub(crate) struct SetTab {
    pub ci: bool,
    pub words: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pred {
    Any,
    Kind(u16),
    KindSet(u16, u16),
    Text(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Anch {
    Escape,
    Start,
    End,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Ps {
    Tok(Pred, u32),
    Split(u32, u32),
    Anchor(Anch, u32),
    Group { kind: u16, inner: u32, next: u32 },
    MatchRule(u32),
    MatchInner(u32),
}

#[derive(Debug, Clone)]
pub(crate) struct Rule {
    pub tier: Tier,
    pub construct: String,
    pub whole: bool,
    /// A `whole` rule whose pattern ends in `...`, compiled without it: a
    /// match of the rest from the first token reaches the end.
    pub to_end: bool,
    pub balanced: bool,
    pub bytes: Option<Mask>,
}

#[derive(Debug, Clone)]
pub(crate) struct Inner {
    pub start: u32,
    pub kind: u16,
}

/// A rule's byte-class prefilter, folded for one mask test in the common
/// case.
#[derive(Debug, Clone, Default)]
pub(crate) struct RuleCheck {
    pub all: u64,
    pub any: Vec<u64>,
}

impl RuleCheck {
    fn of(reqs: &[u64]) -> Self {
        let mut all = 0u64;
        for &m in reqs {
            if m.count_ones() == 1 {
                all |= m;
            }
        }
        let mut any: Vec<u64> = Vec::new();
        for &m in reqs {
            if m.count_ones() != 1 && m & all == 0 && !any.contains(&m) {
                any.push(m);
            }
        }
        RuleCheck { all, any }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub name: String,
    pub mode: u16,
    pub stack: Vec<u8>,
    /// Entries of the automata that search for this context's rules: those
    /// that may start anywhere, at the escape (`@ x`), at the first token
    /// (`^ x`), at any token from the escape on (`@ ... x`). `NONE` when
    /// there are none.
    pub starts: [u32; 4],
    /// The context's rules, in spec order.
    pub rules: Vec<u32>,
    /// Per rule (same order): its token-level requirements.
    pub treqs: Vec<Vec<TokReq>>,
    /// Number of the context's first (context, rule) pair: pairs count the
    /// rules of each context in turn, as the prefilter reports them.
    pub pair_base: usize,
    /// The rules (bit per rule, in order; none past 64) whose matches start
    /// at the escape and read at most `bound` tokens (no repetition, `...`
    /// or group; no `whole` or `balanced`): when only these can match,
    /// lexing stops `bound` tokens after the escape.
    pub bounded: u64,
    pub bound: usize,
    /// Per rule (same order): the byte classes that must all be present
    /// (`all`), and class sets each of which must have one present (`any`).
    pub reqs: Vec<RuleCheck>,
}

pub(crate) struct Compiled {
    pub name: String,
    pub scan: usize,
    pub tokens: usize,
    pub depth: usize,
    pub kinds: Vec<String>,
    pub toks: Vec<TokRule>,
    pub modes: Vec<Mode>,
    pub sets: Vec<SetTab>,
    pub texts: Vec<Vec<u8>>,
    /// Every set word and pattern text, by its first byte (lowercased): the
    /// word, whether it compares ASCII case-insensitively, and its bit (sets
    /// first, then texts). A token's bits are looked up once, after lexing.
    pub words: Vec<Vec<Word>>,
    pub prog: Vec<Ps>,
    pub inners: Vec<Inner>,
    /// Bitmask of group IDs referenced by `{kind P}` inner-pattern checks.
    pub inner_groups: u64,
    pub rules: Vec<Rule>,
    pub contexts: Vec<Context>,
    pub expects: Vec<spec::Expect>,
    /// Bytes a token of each kind can start with.
    pub kind_first: Vec<Mask>,
    /// Per kind: whether a token of it can start like some set word or
    /// pattern text (the others are never looked up in [`Compiled::words`]).
    pub kind_words: Vec<bool>,
    /// The literal prefilter's strings.
    pub lits: crate::literal::Lits,
    /// Per rule: the strings every match contains (one of each list), and
    /// their masks in [`Compiled::lits`].
    pub rule_lits: Vec<Vec<crate::literal::LitReq>>,
    pub lit_masks: Vec<Vec<crate::literal::Found>>,
    /// Both prefilters, flattened over rules and contexts.
    pub gate: crate::gate::Gate,
    pub plugins: Vec<&'static dyn LexPlugin>,
    /// Union of every context's prefilter, for `maybe_matches`.
    pub overscan: usize,
}

/// A token-level requirement: a token of one of these kinds (bit per kind;
/// kinds from 63 on share bit 63) or one whose text is in one of these sets
/// or pattern texts (bits as in [`Compiled::words`]) occurs.
pub(crate) type TokReq = (u64, u64);

#[inline]
pub(crate) fn kind_bit(k: u16) -> u64 {
    1 << k.min(63)
}

struct TokCx<'a> {
    kinds: &'a HashMap<String, u16>,
    sets: &'a HashMap<String, u16>,
    texts: &'a [Vec<u8>],
}

/// Token-level requirements every match of `p` meets (sound, not tight).
fn tok_reqs(p: &Pat, cx: &TokCx<'_>) -> Vec<TokReq> {
    let kind = |k: &str| cx.kinds.get(k).map_or(u64::MAX, |&k| kind_bit(k));
    match p {
        Pat::Kind(k) => vec![(kind(k), 0)],
        Pat::KindSet(k, s) => {
            let mut out = vec![(kind(k), 0)];
            if let Some(&s) = cx.sets.get(s) {
                out.push((0, 1 << s));
            }
            out
        }
        Pat::Text(t) => match cx.texts.iter().position(|x| x == t) {
            Some(i) => vec![(0, 1 << (cx.sets.len() + i))],
            None => Vec::new(),
        },
        Pat::Seq(v) => v.iter().flat_map(|e| tok_reqs(e, cx)).collect(),
        Pat::Alt(v) => {
            let mut acc = (0u64, 0u64);
            for e in v {
                // One requirement of each branch: any match meets its
                // branch's, so it meets their union.
                let Some(r) = tok_reqs(e, cx)
                    .into_iter()
                    .min_by_key(|r| r.0.count_ones() + r.1.count_ones())
                else {
                    return Vec::new();
                };
                acc = (acc.0 | r.0, acc.1 | r.1);
            }
            vec![acc]
        }
        Pat::Plus(e) => tok_reqs(e, cx),
        Pat::Group(k, inner) => {
            let mut out = vec![(kind(k), 0)];
            if let Some(i) = inner {
                out.extend(tok_reqs(i, cx));
            }
            out
        }
        _ => Vec::new(),
    }
}

fn err(line: usize, msg: impl Into<String>) -> SpecError {
    SpecError {
        line,
        msg: msg.into(),
    }
}

struct PatCx<'a> {
    ast: &'a SpecAst,
    kinds: &'a HashMap<String, u16>,
    openers: &'a [bool],
    sets: &'a HashMap<String, u16>,
    texts: Vec<Vec<u8>>,
    prog: Vec<Ps>,
    inners: Vec<Inner>,
    expanding: Vec<String>,
}

impl PatCx<'_> {
    fn push(&mut self, p: Ps, line: usize) -> Result<u32, SpecError> {
        if self.prog.len() >= MAX_PROG {
            return Err(err(line, "patterns too large"));
        }
        self.prog.push(p);
        Ok((self.prog.len() - 1) as u32)
    }

    fn kind(&self, k: &str, line: usize) -> Result<u16, SpecError> {
        self.kinds
            .get(k)
            .copied()
            .ok_or_else(|| err(line, format!("unknown token kind {k:?}")))
    }

    fn def(&self, name: &str, line: usize) -> Result<&Pat, SpecError> {
        self.ast
            .defs
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, p, _)| p)
            .ok_or_else(|| err(line, format!("unknown def <{name}>")))
    }

    fn build(&mut self, p: &Pat, next: u32, line: usize) -> Result<u32, SpecError> {
        Ok(match p {
            Pat::Kind(k) => {
                let k = self.kind(k, line)?;
                self.push(Ps::Tok(Pred::Kind(k), next), line)?
            }
            Pat::KindSet(k, s) => {
                let k = self.kind(k, line)?;
                let s = *self
                    .sets
                    .get(s)
                    .ok_or_else(|| err(line, format!("unknown set {s:?}")))?;
                self.push(Ps::Tok(Pred::KindSet(k, s), next), line)?
            }
            Pat::Text(t) => {
                let id = match self.texts.iter().position(|x| x == t) {
                    Some(i) => i,
                    None => {
                        self.texts.push(t.clone());
                        self.texts.len() - 1
                    }
                };
                self.push(Ps::Tok(Pred::Text(id as u16), next), line)?
            }
            Pat::Any => self.push(Ps::Tok(Pred::Any, next), line)?,
            Pat::AnyRun => self.build(&Pat::Star(Box::new(Pat::Any)), next, line)?,
            Pat::Escape => self.push(Ps::Anchor(Anch::Escape, next), line)?,
            Pat::Start => self.push(Ps::Anchor(Anch::Start, next), line)?,
            Pat::End => self.push(Ps::Anchor(Anch::End, next), line)?,
            Pat::Seq(v) => {
                let mut n = next;
                for e in v.iter().rev() {
                    n = self.build(e, n, line)?;
                }
                n
            }
            Pat::Alt(v) => {
                let mut entries = Vec::with_capacity(v.len());
                for e in v {
                    entries.push(self.build(e, next, line)?);
                }
                let mut n = *entries.last().unwrap_or(&next);
                for &e in entries.iter().rev().skip(1) {
                    n = self.push(Ps::Split(e, n), line)?;
                }
                n
            }
            Pat::Opt(e) => {
                let body = self.build(e, next, line)?;
                self.push(Ps::Split(body, next), line)?
            }
            Pat::Star(e) => {
                let split = self.push(Ps::Split(0, next), line)?;
                let body = self.build(e, split, line)?;
                self.prog[split as usize] = Ps::Split(body, next);
                split
            }
            Pat::Plus(e) => {
                let split = self.push(Ps::Split(0, next), line)?;
                let body = self.build(e, split, line)?;
                self.prog[split as usize] = Ps::Split(body, next);
                body
            }
            Pat::Group(k, inner) => {
                let kid = self.kind(k, line)?;
                if !self.openers[kid as usize] {
                    return Err(err(line, format!("{{{k}}}: {k:?} opens no group")));
                }
                let inner_id = match inner {
                    None => NONE,
                    Some(ip) => {
                        let accept = self.push(Ps::MatchInner(0), line)?;
                        let start = self.build(ip, accept, line)?;
                        let id = self.inners.len() as u32;
                        self.prog[accept as usize] = Ps::MatchInner(id);
                        self.inners.push(Inner { start, kind: kid });
                        id
                    }
                };
                self.push(
                    Ps::Group {
                        kind: kid,
                        inner: inner_id,
                        next,
                    },
                    line,
                )?
            }
            Pat::Ref(name) => {
                if self.expanding.iter().any(|n| n == name) {
                    return Err(err(line, format!("def <{name}> refers to itself")));
                }
                if self.expanding.len() > spec::MAX_NESTING {
                    return Err(err(line, "defs nested too deeply"));
                }
                let body = self.def(name, line)?.clone();
                self.expanding.push(name.clone());
                let r = self.build(&body, next, line);
                self.expanding.pop();
                r?
            }
        })
    }
}

/// Expand `<def>` references (for the analyses below).
fn expand(ast: &SpecAst, p: &Pat, stack: &mut Vec<String>, line: usize) -> Result<Pat, SpecError> {
    Ok(match p {
        Pat::Seq(v) => Pat::Seq(
            v.iter()
                .map(|e| expand(ast, e, stack, line))
                .collect::<Result<_, _>>()?,
        ),
        Pat::Alt(v) => Pat::Alt(
            v.iter()
                .map(|e| expand(ast, e, stack, line))
                .collect::<Result<_, _>>()?,
        ),
        Pat::Opt(e) => Pat::Opt(Box::new(expand(ast, e, stack, line)?)),
        Pat::Star(e) => Pat::Star(Box::new(expand(ast, e, stack, line)?)),
        Pat::Plus(e) => Pat::Plus(Box::new(expand(ast, e, stack, line)?)),
        Pat::Group(k, Some(e)) => {
            Pat::Group(k.clone(), Some(Box::new(expand(ast, e, stack, line)?)))
        }
        Pat::Ref(name) => {
            if stack.iter().any(|n| n == name) {
                return Err(err(line, format!("def <{name}> refers to itself")));
            }
            if stack.len() > spec::MAX_NESTING {
                return Err(err(line, "defs nested too deeply"));
            }
            let body = ast
                .defs
                .iter()
                .find(|(n, _, _)| n == name)
                .map(|(_, p, _)| p)
                .ok_or_else(|| err(line, format!("unknown def <{name}>")))?;
            stack.push(name.clone());
            let r = expand(ast, body, stack, line);
            stack.pop();
            r?
        }
        other => other.clone(),
    })
}

/// Where a rule's matches can start: 0 anywhere, 1 at the escape, 2 at the
/// first token.
fn lead(p: &Pat) -> u8 {
    match p {
        Pat::Escape => 1,
        Pat::Start => 2,
        Pat::Seq(v) => v.first().map_or(0, lead),
        Pat::Alt(v) => {
            let l = v.first().map_or(0, lead);
            if v.iter().all(|e| lead(e) == l) { l } else { 0 }
        }
        _ => 0,
    }
}

/// The most tokens a match of `p` reads; `None` when unbounded.
fn max_tokens(p: &Pat) -> Option<usize> {
    match p {
        Pat::Kind(_) | Pat::KindSet(..) | Pat::Text(_) | Pat::Any => Some(1),
        Pat::Escape | Pat::Start | Pat::End => Some(0),
        Pat::Seq(v) => v.iter().map(max_tokens).sum(),
        Pat::Alt(v) => v.iter().map(max_tokens).try_fold(0, |m, n| Some(m.max(n?))),
        Pat::Opt(e) => max_tokens(e),
        Pat::AnyRun | Pat::Star(_) | Pat::Plus(_) | Pat::Group(..) | Pat::Ref(_) => None,
    }
}

/// Whether `p` can match without consuming a token.
fn nullable(p: &Pat) -> bool {
    match p {
        Pat::Kind(_) | Pat::KindSet(..) | Pat::Text(_) | Pat::Any | Pat::Group(..) => false,
        Pat::AnyRun | Pat::Opt(_) | Pat::Star(_) | Pat::Escape | Pat::Start | Pat::End => true,
        Pat::Seq(v) => v.iter().all(nullable),
        Pat::Alt(v) => v.iter().any(nullable),
        Pat::Plus(e) => nullable(e),
        Pat::Ref(_) => true,
    }
}

struct ReqCx<'a> {
    kind_first: &'a HashMap<String, Mask>,
    kind_must: &'a HashMap<String, Vec<Mask>>,
    set_must: &'a HashMap<String, Vec<Mask>>,
    set_first: &'a HashMap<String, Mask>,
    escape: Mask,
}

/// Byte sets every match of `p` must contain one byte of (sound, not tight).
fn reqs(p: &Pat, cx: &ReqCx<'_>) -> Vec<Mask> {
    match p {
        Pat::Kind(k) => {
            let mut out = vec![*cx.kind_first.get(k).unwrap_or(&FULL)];
            out.extend(cx.kind_must.get(k).into_iter().flatten().copied());
            out
        }
        Pat::KindSet(k, s) => {
            let mut out = vec![mask_and(
                cx.kind_first.get(k).unwrap_or(&FULL),
                cx.set_first.get(s).unwrap_or(&FULL),
            )];
            out.extend(cx.kind_must.get(k).into_iter().flatten().copied());
            out.extend(cx.set_must.get(s).into_iter().flatten().copied());
            out
        }
        Pat::Text(t) => {
            let mut out: Vec<Mask> = Vec::new();
            for &b in t {
                let m = byte_mask(b, true);
                if !out.contains(&m) {
                    out.push(m);
                }
            }
            out
        }
        Pat::Any | Pat::AnyRun | Pat::Start | Pat::End | Pat::Opt(_) | Pat::Star(_) => Vec::new(),
        Pat::Escape => vec![cx.escape],
        Pat::Seq(v) => v.iter().flat_map(|e| reqs(e, cx)).collect(),
        Pat::Alt(v) => {
            let mut acc = EMPTY;
            for e in v {
                let r = reqs(e, cx);
                // The most selective requirement of each branch; any branch
                // that matches has its own present, so their union is too.
                let Some(best) = r.iter().min_by_key(|m| mask_count(m)) else {
                    return Vec::new();
                };
                acc = mask_or(&acc, best);
            }
            vec![acc]
        }
        Pat::Plus(e) => reqs(e, cx),
        Pat::Group(k, inner) => {
            let mut out = vec![*cx.kind_first.get(k).unwrap_or(&FULL)];
            if let Some(i) = inner {
                out.extend(reqs(i, cx));
            }
            out
        }
        Pat::Ref(_) => Vec::new(),
    }
}

pub(crate) fn compile(
    src: &str,
    plugins: &[(&str, &'static dyn LexPlugin)],
) -> Result<Compiled, SpecError> {
    let ast = spec::parse(src)?;
    if ast.modes.is_empty() {
        return Err(err(0, "no `mode`"));
    }
    if ast.contexts.is_empty() {
        return Err(err(0, "no `context`"));
    }
    if ast.contexts.len() > 64 {
        return Err(err(0, "more than 64 contexts"));
    }
    let scan = ast.limit_scan.unwrap_or(DEFAULT_SCAN).max(1);
    let tokens = ast.limit_tokens.unwrap_or(DEFAULT_TOKENS).max(1);
    let depth = ast.limit_depth.unwrap_or(DEFAULT_DEPTH).clamp(1, 1024);

    // Names: kinds (0 is `other`, the bytes no token matches), groups, modes, sets.
    let mut kinds: Vec<String> = vec!["other".into()];
    let mut kind_ids: HashMap<String, u16> = HashMap::from([("other".into(), 0)]);
    let mut groups: Vec<String> = Vec::new();
    let mode_ids: HashMap<String, u16> = ast
        .modes
        .iter()
        .enumerate()
        .map(|(i, m)| (m.name.clone(), i as u16))
        .collect();
    let group_id = |g: &str, line: usize, groups: &mut Vec<String>| -> Result<u8, SpecError> {
        if let Some(i) = groups.iter().position(|x| x == g) {
            return Ok(i as u8);
        }
        if groups.len() >= MAX_GROUPS {
            return Err(err(line, "too many groups"));
        }
        groups.push(g.to_string());
        Ok((groups.len() - 1) as u8)
    };

    let mut toks: Vec<TokRule> = Vec::new();
    let mut tok_first: Vec<Mask> = Vec::new();
    let mut tok_must: Vec<Vec<Mask>> = Vec::new();
    let mut modes: Vec<Mode> = Vec::new();
    let mut overscan = 1;
    for m in &ast.modes {
        let mut nb = NfaBuilder { states: Vec::new() };
        let mut starts = Vec::new();
        let mut mode_plugins = Vec::new();
        if m.tokens.is_empty() {
            return Err(err(0, format!("mode {:?} has no tokens", m.name)));
        }
        for t in &m.tokens {
            let kid = match kind_ids.get(&t.kind) {
                Some(&k) => k,
                None => {
                    if kinds.len() >= u16::MAX as usize {
                        return Err(err(t.line, "too many token kinds"));
                    }
                    kinds.push(t.kind.clone());
                    let k = (kinds.len() - 1) as u16;
                    kind_ids.insert(t.kind.clone(), k);
                    k
                }
            };
            let open = t
                .open
                .as_deref()
                .map(|g| group_id(g, t.line, &mut groups))
                .transpose()?;
            let close = t
                .close
                .as_deref()
                .map(|g| group_id(g, t.line, &mut groups))
                .transpose()?;
            let goto = match &t.goto {
                None => None,
                Some(g) => Some(
                    *mode_ids
                        .get(g)
                        .ok_or_else(|| err(t.line, format!("unknown mode {g:?}")))?,
                ),
            };
            let idx = toks.len() as u32;
            let (re, plugin): (Option<Re>, Option<u16>) = match &t.src {
                TokSrc::Lit(s, ci) => (Some(regex::literal(s, *ci)), None),
                TokSrc::Re(s, ci) => (
                    Some(regex::parse_regex(s, *ci).map_err(|e| err(t.line, e))?),
                    None,
                ),
                TokSrc::Plugin(name) => {
                    let p = plugins
                        .iter()
                        .position(|(n, _)| n == name)
                        .ok_or_else(|| err(t.line, format!("no plugin {name:?} registered")))?;
                    (None, Some(p as u16))
                }
            };
            match &re {
                Some(re) => {
                    tok_first.push(regex::first_bytes(re));
                    tok_must.push(regex::must_bytes(re));
                    let acc = nb
                        .states
                        .len()
                        .try_into()
                        .map_err(|_| err(t.line, "token patterns too large"))?;
                    nb.states.push(N::Accept(idx));
                    let entry = nb.build(re, acc).map_err(|e| err(t.line, e))?;
                    starts.push(entry);
                }
                None => {
                    tok_first.push(FULL);
                    tok_must.push(Vec::new());
                    mode_plugins.push(idx);
                }
            }
            toks.push(TokRule {
                kind: kid,
                open,
                close,
                goto,
                skip: t.skip,
                plugin,
            });
        }
        if starts.is_empty() {
            return Err(err(0, format!("mode {:?} has only plugin tokens", m.name)));
        }
        let dfa = regex::build_dfa(&nb.states, &starts, &m.name).map_err(|e| err(0, e))?;
        overscan = overscan.max(dfa.overscan);
        modes.push(Mode {
            dfa,
            plugins: mode_plugins,
        });
    }

    let mut openers = vec![false; kinds.len()];
    let mut kind_first: HashMap<String, Mask> = HashMap::new();
    kind_first.insert("other".into(), FULL);
    // Byte sets every token of a kind contains one byte of (common to all
    // its token patterns).
    let mut kind_must: HashMap<String, Vec<Mask>> = HashMap::new();
    for (i, t) in toks.iter().enumerate() {
        let name = &kinds[t.kind as usize];
        match kind_must.get_mut(name) {
            None => {
                kind_must.insert(name.clone(), tok_must[i].clone());
            }
            Some(common) => common.retain(|m| tok_must[i].contains(m)),
        }
    }
    for (i, t) in toks.iter().enumerate() {
        if t.open.is_some() {
            openers[t.kind as usize] = true;
        }
        let e = kind_first
            .entry(kinds[t.kind as usize].clone())
            .or_insert(EMPTY);
        *e = mask_or(e, &tok_first[i]);
    }

    // Sets.
    let mut sets = Vec::new();
    let mut set_ids: HashMap<String, u16> = HashMap::new();
    let mut set_first: HashMap<String, Mask> = HashMap::new();
    let mut set_must: HashMap<String, Vec<Mask>> = HashMap::new();
    for s in &ast.sets {
        let mut words: Vec<Vec<u8>> = Vec::new();
        let mut first = EMPTY;
        for w in &s.words {
            if w.len() > MAX_SET_WORD {
                return Err(err(
                    0,
                    format!("set {:?}: word longer than {MAX_SET_WORD}", s.name),
                ));
            }
            let w = if s.ci {
                w.to_ascii_lowercase()
            } else {
                w.clone()
            };
            first = mask_or(&first, &byte_mask(w[0], s.ci));
            words.push(w);
        }
        words.sort();
        words.dedup();
        set_ids.insert(s.name.clone(), sets.len() as u16);
        set_first.insert(s.name.clone(), first);
        let mut common: Option<Vec<Mask>> = None;
        for w in &words {
            let mine: Vec<Mask> = w.iter().map(|&b| byte_mask(b, s.ci)).collect();
            common = Some(match common {
                None => mine,
                Some(mut c) => {
                    c.retain(|m| mine.contains(m));
                    c
                }
            });
        }
        set_must.insert(s.name.clone(), common.unwrap_or_default());
        sets.push(SetTab { ci: s.ci, words });
    }

    // Defs must be well formed even when unused.
    for (name, p, line) in &ast.defs {
        if ast.defs.iter().filter(|(n, _, _)| n == name).count() > 1 {
            return Err(err(*line, format!("def <{name}> declared twice")));
        }
        expand(&ast, p, &mut vec![name.clone()], *line)?;
    }

    let mut pcx = PatCx {
        ast: &ast,
        kinds: &kind_ids,
        openers: &openers,
        sets: &set_ids,
        texts: Vec::new(),
        prog: Vec::new(),
        inners: Vec::new(),
        expanding: Vec::new(),
    };
    let mut rules = Vec::new();
    let mut rule_starts = Vec::new();
    let mut expanded = Vec::new();
    for (r, rd) in ast.rules.iter().enumerate() {
        let full = expand(&ast, &rd.pat, &mut Vec::new(), rd.line)?;
        if nullable(&full) {
            return Err(err(rd.line, "the rule can match without a token"));
        }
        let mut bytes = None;
        let mut whole = false;
        let mut balanced = false;
        for c in &rd.conds {
            match c {
                Cond::Whole => whole = true,
                Cond::Balanced => balanced = true,
                Cond::Bytes(b) => {
                    let mut m = bytes.unwrap_or(EMPTY);
                    for &x in b {
                        m = mask_or(&m, &byte_mask(x, false));
                    }
                    bytes = Some(m);
                }
            }
        }
        let accept = pcx.push(Ps::MatchRule(r as u32), rd.line)?;
        // A `whole` match starts at the first token; one that ends in `...`
        // reaches the end once its head matches: no thread starts elsewhere
        // or carries the `...` to the end.
        let mut to_end = false;
        let mut pat = rd.pat.clone();
        if whole {
            let mut core = full.clone();
            if let Pat::Seq(v) = &full
                && v.len() > 1
                && v.last() == Some(&Pat::AnyRun)
                && !nullable(&Pat::Seq(v[..v.len() - 1].to_vec()))
            {
                core = Pat::Seq(v[..v.len() - 1].to_vec());
                to_end = true;
            }
            pat = if lead(&core) == 0 {
                Pat::Seq(vec![Pat::Start, core])
            } else {
                core
            };
        }
        // `@ ... rest` is `rest` started at any token from the escape on:
        // no thread has to carry the `...` from the escape to each start.
        let (start, lead_class) = match &pat {
            Pat::Seq(v) if v.len() > 2 && v[0] == Pat::Escape && v[1] == Pat::AnyRun => {
                (pcx.build(&Pat::Seq(v[2..].to_vec()), accept, rd.line)?, 3)
            }
            _ => (pcx.build(&pat, accept, rd.line)?, lead(&pat)),
        };
        rule_starts.push((start, lead_class));
        rules.push(Rule {
            tier: rd.tier,
            construct: rd.construct.clone(),
            whole,
            to_end,
            balanced,
            bytes,
        });
        expanded.push(full);
    }

    // The literal prefilter.
    let mut kind_lits: HashMap<String, Option<crate::literal::LitReq>> = HashMap::new();
    let mut adjacent = true;
    for m in &ast.modes {
        for t in &m.tokens {
            adjacent &= !t.skip;
            let e = kind_lits
                .entry(t.kind.clone())
                .or_insert_with(|| Some(Vec::new()));
            let strings = match &t.src {
                TokSrc::Lit(l, _) => Some(vec![l.clone()]),
                TokSrc::Re(r, ci) => regex::parse_regex(r, *ci)
                    .ok()
                    .and_then(|re| regex::finite_strings(&re, 32)),
                TokSrc::Plugin(_) => None,
            };
            match (strings, e.as_mut()) {
                (Some(ls), Some(v)) => {
                    for l in ls {
                        let l = l.to_ascii_lowercase();
                        if !v.contains(&l) {
                            v.push(l);
                        }
                    }
                    if v.len() > 32 {
                        *e = None;
                    }
                }
                _ => *e = None,
            }
        }
    }
    kind_lits.insert("other".into(), None);
    let set_words: HashMap<String, crate::literal::LitReq> = ast
        .sets
        .iter()
        .map(|st| {
            (
                st.name.clone(),
                st.words.iter().map(|w| w.to_ascii_lowercase()).collect(),
            )
        })
        .collect();
    let lcx = crate::literal::LitCx {
        kind_lits: &kind_lits,
        set_words: &set_words,
        adjacent,
    };
    let rule_lits: Vec<Vec<crate::literal::LitReq>> = expanded
        .iter()
        .map(|p| crate::literal::lit_reqs(p, &lcx))
        .collect();
    let (lits, lit_masks) = crate::literal::Lits::build(&rule_lits);

    let mut contexts = Vec::new();
    let mut pairs = 0;
    for cd in &ast.contexts {
        if contexts.iter().any(|c: &Context| c.name == cd.name) {
            return Err(err(
                cd.line,
                format!("context {:?} declared twice", cd.name),
            ));
        }
        let mode = *mode_ids
            .get(&cd.mode)
            .ok_or_else(|| err(cd.line, format!("unknown mode {:?}", cd.mode)))?;
        let mut stack = Vec::new();
        for g in &cd.stack {
            let gid = groups
                .iter()
                .position(|x| x == g)
                .ok_or_else(|| err(cd.line, format!("unknown group {g:?}")))?;
            stack.push(gid as u8);
        }
        if stack.len() >= depth {
            return Err(err(cd.line, "context stack deeper than `limit depth`"));
        }
        // Bytes that can start a token closing one of the context's groups.
        let mut escape = EMPTY;
        for (i, t) in toks.iter().enumerate() {
            if t.close.is_some_and(|g| stack.contains(&g)) {
                escape = mask_or(&escape, &tok_first[i]);
            }
        }
        let rcx = ReqCx {
            kind_first: &kind_first,
            kind_must: &kind_must,
            set_must: &set_must,
            set_first: &set_first,
            escape,
        };
        let mut ctx_rules = Vec::new();
        let mut ctx_reqs = Vec::new();
        let mut ctx_treqs = Vec::new();
        for (r, rd) in ast.rules.iter().enumerate() {
            if !rd.contexts.iter().any(|c| c == &cd.name) {
                continue;
            }
            let mut rq: Vec<u64> = reqs(&expanded[r], &rcx)
                .iter()
                .map(crate::mask_classes)
                .collect();
            if let Some(b) = rules[r].bytes {
                rq.push(crate::mask_classes(&b));
            }
            // A context that opens groups is only read once the value escapes.
            if !stack.is_empty() {
                rq.push(crate::mask_classes(&escape));
            }
            ctx_rules.push(r as u32);
            ctx_reqs.push(RuleCheck::of(&rq));
            let tcx = TokCx {
                kinds: &kind_ids,
                sets: &set_ids,
                texts: &pcx.texts,
            };
            let mut tr = tok_reqs(&expanded[r], &tcx);
            tr.sort_unstable();
            tr.dedup();
            ctx_treqs.push(tr);
        }
        let (mut bounded, mut bound) = (0u64, 0usize);
        for (i, &r) in ctx_rules.iter().enumerate() {
            let rl = &rules[r as usize];
            if let Some(n) = max_tokens(&expanded[r as usize])
                && i < 64
                && rule_starts[r as usize].1 == 1
                && !rl.whole
                && !rl.balanced
            {
                bounded |= 1 << i;
                bound = bound.max(n);
            }
        }
        let mut starts = [NONE; 4];
        for &r in ctx_rules.iter().rev() {
            let (s, l) = rule_starts[r as usize];
            let slot = &mut starts[l as usize];
            *slot = if *slot == NONE {
                s
            } else {
                pcx.push(Ps::Split(s, *slot), cd.line)?
            };
        }
        contexts.push(Context {
            name: cd.name.clone(),
            mode,
            stack,
            starts,
            bounded,
            bound,
            pair_base: pairs,
            rules: ctx_rules,
            treqs: ctx_treqs,
            reqs: ctx_reqs,
        });
        pairs += contexts.last().map_or(0, |c: &Context| c.rules.len());
    }
    for rd in &ast.rules {
        for c in &rd.contexts {
            if !ast.contexts.iter().any(|x| &x.name == c) {
                return Err(err(rd.line, format!("unknown context {c:?}")));
            }
        }
    }

    if sets.len() + pcx.texts.len() > 64 {
        return Err(err(0, "more than 64 sets and pattern texts"));
    }
    let mut words: Vec<Vec<Word>> = vec![Vec::new(); 256];
    for (i, st) in sets.iter().enumerate() {
        for w in &st.words {
            words[w[0].to_ascii_lowercase() as usize].push((w.clone().into(), st.ci, 1 << i));
        }
    }
    for (i, t) in pcx.texts.iter().enumerate() {
        words[t[0].to_ascii_lowercase() as usize].push((
            t.clone().into(),
            true,
            1 << (sets.len() + i),
        ));
    }
    let kind_first_by_id: Vec<Mask> = kinds
        .iter()
        .map(|k| *kind_first.get(k).unwrap_or(&FULL))
        .collect();
    let kind_words = kind_first_by_id
        .iter()
        .map(|m| {
            words.iter().enumerate().any(|(b, v)| {
                !v.is_empty()
                    && (regex::mask_has(m, b as u8)
                        || regex::mask_has(m, (b as u8).to_ascii_uppercase()))
            })
        })
        .collect();
    let PatCx {
        texts,
        prog,
        inners,
        ..
    } = pcx;
    let mut inner_groups = 0u64;
    for inner in &inners {
        for t in &toks {
            if t.kind == inner.kind
                && let Some(g) = t.open
            {
                inner_groups |= 1u64 << g;
            }
        }
    }
    let gate = crate::gate::Gate::build(&[(&contexts[..], &lit_masks[..])]);
    Ok(Compiled {
        name: ast.name.clone(),
        scan,
        tokens,
        depth,
        kinds,
        toks,
        modes,
        sets,
        texts,
        words,
        prog,
        inners,
        inner_groups,
        rules,
        contexts,
        expects: ast.expects.clone(),
        kind_words,
        kind_first: kind_first_by_id,
        lits,
        rule_lits,
        lit_masks,
        gate,
        plugins: plugins.iter().map(|(_, p)| *p).collect(),
        overscan,
    })
}
