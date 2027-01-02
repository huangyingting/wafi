//! Splits across texts, found through the detectors' automata rather than by
//! trying combinations of the texts.
//!
//! For each detector, each text is run once, from as far back as a match
//! reaches. The partial matches still alive at its end are carried, without starting new ones, into the other texts
//! until they die; one alive at the end of a whole text is carried further.
//! Where a carried match completes, the texts on a path to it are a
//! candidate, for the detectors themselves to judge when joined.
//!
//! An automaton reads its detector's pattern with the assertions (`\b`, `^`,
//! `\z`) removed, so it matches whatever the pattern matches and more, never
//! less; a bounded detector's starts and ends only where the detector allows. There is one per detector: in one over all of them their counters
//! would multiply.

use std::borrow::Cow;
use std::collections::HashMap;

use regex_automata::nfa::thompson::{self, NFA, State};
use regex_automata::util::primitives::StateID;
use regex_syntax::hir::{Hir, HirKind};

use super::cross_scan::{Cut, only_a_number};
use super::detectors::{ends_bounded, starts_bounded};

/// Texts on a path: the most pieces a split is found in unless they are in
/// neighbouring texts, in order or backwards, where the texts joined whole show
/// it. Longer paths would make checksum-valid numbers of any few numeric fields.
const MAX_PIECES: usize = 4;
/// The same where there are no more texts than this.
const FEW_TEXTS: usize = 5;
/// Keys a repeated text is used under, so one path can hold it more than once.
const MAX_COPIES: usize = 4;
/// Sets of states an automaton is built out to when the policy loads; one
/// that needs more is built as each scan reads.
const BUILD_SETS: usize = 4096;
/// Sets of states one scan may meet.
const MAX_SETS: usize = 20_000;
/// Sets met in the texts' own runs before they are dropped: however long the
/// texts, their own runs never run out.
const OWN_SETS: usize = MAX_SETS / 2;
/// Texts stitched at once, half of them again with the next: pieces out of
/// order are found among texts this near, and the work of pairing texts stays
/// linear in their number.
const WINDOW: usize = 128;
/// Pieces out of order are found among texts this near to each other.
pub(super) const REACH: usize = WINDOW / 2;
/// Paths of texts that are each only a number judged per detector in a scan.
/// Such a path is only ever recorded, so enough are tried to record one where
/// checksum digits make one in ten a finding, and no more: they must not use
/// up the allowance.
const NUMBER_PATHS: usize = 64;
/// Bytes of allowance for each edge or candidate stored, to bound them.
const EDGE_BYTES: usize = 64;
const UNKNOWN: u32 = u32::MAX;
/// The set of no states: nothing carried.
const DEAD: u32 = 0;
/// The set a match starts from.
const START: u32 = 1;

fn without_assertions(hir: &Hir) -> Hir {
    match hir.kind() {
        HirKind::Look(_) => Hir::empty(),
        HirKind::Capture(capture) => without_assertions(&capture.sub),
        HirKind::Repetition(repetition) => {
            let mut repetition = repetition.clone();
            repetition.sub = Box::new(without_assertions(&repetition.sub));
            Hir::repetition(repetition)
        }
        HirKind::Concat(parts) => Hir::concat(parts.iter().map(without_assertions).collect()),
        HirKind::Alternation(parts) => {
            Hir::alternation(parts.iter().map(without_assertions).collect())
        }
        _ => hir.clone(),
    }
}

/// The sets of states met so far and the steps between them.
#[derive(Clone, Default)]
struct Tables {
    sets: Vec<Box<[StateID]>>,
    ids: HashMap<Box<[StateID]>, u32>,
    /// Per set and byte class: the next set, carrying on only.
    carried: Vec<u32>,
    /// The same with a match also starting at this byte.
    read: Vec<u32>,
    /// Whether the pattern ends at each set.
    matched: Vec<bool>,
}

/// One detector's pattern.
pub(super) struct Automaton {
    nfa: NFA,
    stride: usize,
    tables: Tables,
    /// Whether `tables` holds every set and step.
    built: bool,
    /// The longest match in bytes, if the pattern bounds it.
    max_len: Option<usize>,
    /// Whether the detector rejects a match that starts or ends inside a word.
    bounded: bool,
}

/// An automaton met more sets than a scan may.
struct TooMany;

impl Automaton {
    pub fn new(pattern: &str, bounded: bool) -> anyhow::Result<Self> {
        let hir = without_assertions(&regex_syntax::parse(pattern)?);
        let config = thompson::Config::new()
            .which_captures(thompson::WhichCaptures::None)
            .nfa_size_limit(Some(16 << 20));
        let nfa = thompson::Compiler::new()
            .configure(config)
            .build_from_hir(&hir)?;
        let mut automaton = Self {
            stride: nfa.byte_classes().alphabet_len(),
            nfa,
            tables: Tables::default(),
            built: false,
            max_len: hir.properties().maximum_len(),
            bounded,
        };
        (automaton.tables, automaton.built) = automaton.build();
        Ok(automaton)
    }

    /// All the sets and steps and true, or none but the first two sets if
    /// there are too many.
    fn build(&self) -> (Tables, bool) {
        let mut run = Run::new(self);
        let _ = run.intern(Vec::new());
        let mut start = Vec::new();
        run.close(self.nfa.start_anchored(), &mut start);
        run.seen.fill(false);
        start.sort_unstable();
        // START is a set of its own even when empty: of a pattern that matches
        // nothing.
        run.push(start);
        let initial = run.tables.clone().into_owned();
        run.tables = Cow::Owned(initial.clone());
        let mut bytes: Vec<u8> = (0..=u8::MAX).collect();
        bytes.dedup_by_key(|&mut byte| self.nfa.byte_classes().get(byte));
        let mut set = 0;
        while set < run.tables.sets.len() {
            if set >= BUILD_SETS || bytes.iter().any(|&b| run.read(set as u32, b).is_err()) {
                return (initial, false);
            }
            set += 1;
        }
        (run.tables.into_owned(), true)
    }

    pub fn is_built(&self) -> bool {
        self.built
    }

    #[cfg(test)]
    pub fn sets(&self) -> usize {
        self.tables.sets.len()
    }
}

/// An automaton being run, adding to its own copy of the tables if they are
/// not complete.
struct Run<'a> {
    automaton: &'a Automaton,
    tables: Cow<'a, Tables>,
    seen: Vec<bool>,
    stack: Vec<StateID>,
}

impl<'a> Run<'a> {
    fn new(automaton: &'a Automaton) -> Self {
        Self {
            automaton,
            tables: Cow::Borrowed(&automaton.tables),
            seen: vec![false; automaton.nfa.states().len()],
            stack: Vec::new(),
        }
    }

    /// Add what `from` reaches without reading: the states that read a byte
    /// and the ones that end the pattern.
    fn close(&mut self, from: StateID, into: &mut Vec<StateID>) {
        self.stack.push(from);
        while let Some(id) = self.stack.pop() {
            if std::mem::replace(&mut self.seen[id.as_usize()], true) {
                continue;
            }
            match &self.automaton.nfa.states()[id.as_usize()] {
                State::Union { alternates } => self.stack.extend(alternates.iter().copied()),
                State::BinaryUnion { alt1, alt2 } => self.stack.extend([*alt1, *alt2]),
                State::Capture { next, .. } | State::Look { next, .. } => self.stack.push(*next),
                State::Fail => {}
                State::ByteRange { .. }
                | State::Sparse(_)
                | State::Dense(_)
                | State::Match { .. } => into.push(id),
            }
        }
    }

    fn intern(&mut self, set: Vec<StateID>) -> Result<u32, TooMany> {
        if let Some(&id) = self.tables.ids.get(set.as_slice()) {
            return Ok(id);
        }
        if self.tables.sets.len() >= MAX_SETS {
            return Err(TooMany);
        }
        Ok(self.push(set))
    }

    /// Add `set`; looking it up finds the first one of its states.
    fn push(&mut self, set: Vec<StateID>) -> u32 {
        let states = self.automaton.nfa.states();
        let matched = set
            .iter()
            .any(|id| matches!(states[id.as_usize()], State::Match { .. }));
        let stride = self.automaton.stride;
        let tables = self.tables.to_mut();
        let id = tables.sets.len() as u32;
        let set = set.into_boxed_slice();
        tables.sets.push(set.clone());
        tables.ids.entry(set).or_insert(id);
        tables.matched.push(matched);
        tables.carried.resize(tables.sets.len() * stride, UNKNOWN);
        tables.read.resize(tables.sets.len() * stride, UNKNOWN);
        id
    }

    fn at(&self, set: u32, byte: u8) -> usize {
        set as usize * self.automaton.stride
            + usize::from(self.automaton.nfa.byte_classes().get(byte))
    }

    /// The matches under way in `set`, after `byte`.
    fn step(&mut self, set: u32, byte: u8) -> Result<u32, TooMany> {
        let at = self.at(set, byte);
        if self.tables.carried[at] != UNKNOWN {
            return Ok(self.tables.carried[at]);
        }
        let mut next = Vec::new();
        for i in 0..self.tables.sets[set as usize].len() {
            let id = self.tables.sets[set as usize][i];
            let to = match &self.automaton.nfa.states()[id.as_usize()] {
                State::ByteRange { trans } => trans.matches_byte(byte).then_some(trans.next),
                State::Sparse(sparse) => sparse.matches_byte(byte),
                State::Dense(dense) => dense.matches_byte(byte),
                _ => None,
            };
            if let Some(to) = to {
                self.close(to, &mut next);
            }
        }
        self.seen.fill(false);
        next.sort_unstable();
        let next = self.intern(next)?;
        self.tables.to_mut().carried[at] = next;
        Ok(next)
    }

    /// [`step`](Self::step), with a match also starting at `byte`.
    fn read(&mut self, set: u32, byte: u8) -> Result<u32, TooMany> {
        let at = self.at(set, byte);
        if self.tables.read[at] != UNKNOWN {
            return Ok(self.tables.read[at]);
        }
        let (old, new) = (self.step(set, byte)?, self.step(START, byte)?);
        let mut both = self.tables.sets[old as usize].to_vec();
        both.extend_from_slice(&self.tables.sets[new as usize]);
        both.sort_unstable();
        both.dedup();
        let both = self.intern(both)?;
        self.tables.to_mut().read[at] = both;
        Ok(both)
    }
}

/// A set carried out of some texts.
#[derive(Default)]
struct Node {
    set: u32,
    /// The fewest texts that leave it.
    depth: usize,
    /// Texts that leave it at their end.
    origins: Vec<usize>,
    /// Nodes and the text read whole from them that also does.
    preds: Vec<(usize, usize)>,
}

#[derive(Default)]
struct Graph {
    nodes: Vec<Node>,
    by_set: HashMap<u32, usize>,
}

impl Graph {
    /// The node of `set`, new ones `depth` texts long. Nodes are asked for
    /// in order of depth, so the first asking is the shortest way.
    fn node(&mut self, set: u32, depth: usize) -> usize {
        *self.by_set.entry(set).or_insert_with(|| {
            self.nodes.push(Node {
                set,
                depth,
                ..Node::default()
            });
            self.nodes.len() - 1
        })
    }
}

impl Graph {
    /// Which nodes a path through one of the `marked` texts leads to.
    fn reached_by(&self, marked: &[bool]) -> Vec<bool> {
        let mut next = vec![Vec::new(); self.nodes.len()];
        let mut through = vec![false; self.nodes.len()];
        let mut reached = Vec::new();
        for (n, node) in self.nodes.iter().enumerate() {
            let mut texts = node.origins.iter().chain(node.preds.iter().map(|(_, t)| t));
            if texts.any(|&t| marked[t]) {
                through[n] = true;
                reached.push(n);
            }
            for &(from, _) in &node.preds {
                next[from].push(n);
            }
        }
        while let Some(n) = reached.pop() {
            for &m in &next[n] {
                if !std::mem::replace(&mut through[m], true) {
                    reached.push(m);
                }
            }
        }
        through
    }
}

/// A match completed in `text`, its first `end` bytes, reached from `node`.
struct Candidate {
    node: usize,
    text: usize,
    end: usize,
}

/// Bytes a scan may still read; `Err` once they are read.
fn charge(left: &mut usize, bytes: usize) -> Result<(), TooMany> {
    match left.checked_sub(bytes) {
        Some(rest) => {
            *left = rest;
            Ok(())
        }
        None => {
            *left = 0;
            Err(TooMany)
        }
    }
}

/// A detector's paths of numbers only, in one scan.
#[derive(Clone, Copy, Default)]
struct Numbers {
    tried: usize,
    /// One is recorded, or enough were tried.
    done: bool,
}

/// What the caller makes of a candidate path.
pub(super) struct Judged {
    /// No more candidates of this detector are needed.
    pub settled: bool,
    /// Nor any of texts that are each only a number.
    pub numbers_recorded: bool,
    /// Nothing more is needed at all.
    pub done: bool,
    /// Bytes read to judge it.
    pub read: usize,
}

struct Paths<'a, K, F> {
    segments: &'a [(K, &'a str)],
    /// Paths of none of these segments were judged before.
    fresh: &'a [bool],
    /// Which texts stand in such a segment, which nodes a path through one of
    /// them leads to, and how many the path has.
    fresh_texts: Vec<bool>,
    fresh_nodes: Vec<bool>,
    news: usize,
    /// Which texts are each only a number.
    number_texts: Vec<bool>,
    /// Which nodes a path with more than numbers leads to.
    mixed: Vec<bool>,
    /// Texts of the path that are more than a number.
    others: usize,
    numbers: &'a mut Numbers,
    copies: &'a [Vec<usize>],
    graph: Graph,
    /// Times each text is on the path being walked.
    used: Vec<usize>,
    /// Texts of the path, last first.
    path: Vec<usize>,
    judge: &'a mut F,
    max_pieces: usize,
    settled: bool,
    done: bool,
}

impl<K: PartialEq, F: FnMut(&[usize], usize) -> Judged> Paths<'_, K, F> {
    fn walk(
        &mut self,
        node: usize,
        candidate: &Candidate,
        left: &mut usize,
    ) -> Result<(), TooMany> {
        charge(left, 1)?;
        // No way to a text's end within the pieces left.
        if self.path.len() + self.graph.nodes[node].depth > self.max_pieces {
            return Ok(());
        }
        for i in 0..self.graph.nodes[node].origins.len() {
            let origin = self.graph.nodes[node].origins[i];
            if self.done || self.settled {
                return Ok(());
            }
            charge(left, 1)?;
            if self.adds_nothing(origin, false, false) {
                continue;
            }
            if self.used[origin] < self.copies[origin].len() {
                self.push(origin);
                let numbers_only = self.others == 0;
                let judged = self.judge_path(candidate.end);
                self.pop();
                if let Some(judged) = judged {
                    if numbers_only {
                        self.numbers.tried += 1;
                    }
                    self.numbers.done |=
                        judged.numbers_recorded || self.numbers.tried >= NUMBER_PATHS;
                    self.settled |= judged.settled;
                    self.done |= judged.done;
                    charge(left, judged.read)?;
                }
            }
        }
        if self.path.len() + 1 >= self.max_pieces {
            return Ok(());
        }
        for i in 0..self.graph.nodes[node].preds.len() {
            let (from, text) = self.graph.nodes[node].preds[i];
            if self.done || self.settled {
                return Ok(());
            }
            charge(left, 1)?;
            if self.adds_nothing(text, self.fresh_nodes[from], self.mixed[from]) {
                continue;
            }
            if self.used[text] < self.copies[text].len() {
                self.push(text);
                let walked = self.walk(from, candidate, left);
                self.pop();
                walked?;
            }
        }
        Ok(())
    }

    fn push(&mut self, text: usize) {
        self.used[text] += 1;
        self.path.push(text);
        self.news += usize::from(self.fresh_texts[text]);
        self.others += usize::from(!self.number_texts[text]);
    }

    fn pop(&mut self) {
        if let Some(text) = self.path.pop() {
            self.used[text] -= 1;
            self.news -= usize::from(self.fresh_texts[text]);
            self.others -= usize::from(!self.number_texts[text]);
        }
    }

    /// Whether the paths through `text` add nothing: none of their texts is
    /// new, unless one leads on (`new`); or all are numbers, unless something
    /// else leads on (`other`), and no more of those are tried.
    fn adds_nothing(&self, text: usize, new: bool, other: bool) -> bool {
        let old = self.news == 0 && !self.fresh_texts[text] && !new;
        let numbers = self.others == 0 && self.number_texts[text] && !other;
        old || (numbers && self.numbers.done)
    }

    /// The path as segments in order, if they are not all of one key.
    fn judge_path(&mut self, end: usize) -> Option<Judged> {
        let mut order = Vec::with_capacity(self.path.len());
        for (position, &text) in self.path.iter().enumerate().rev() {
            // The copies used by earlier places of the same text.
            let earlier = self.path[position + 1..]
                .iter()
                .filter(|&&t| t == text)
                .count();
            order.push(self.copies[text][earlier]);
        }
        let first = &self.segments[order[0]].0;
        (order.iter().any(|&i| self.fresh[i])
            && order[1..].iter().any(|&i| self.segments[i].0 != *first))
        .then(|| (self.judge)(&order, end))
    }
}

/// Give `judge` each path of `segments` (their indices, in reading order, and
/// how many bytes of the last one the match reaches) on which a match of one
/// of `automata` crosses from one text into the next, among texts within
/// [`WINDOW`] of each other, one of them `fresh`. Reads at most `left` bytes on
/// carried matches and candidates, and with `linear` on each window's texts
/// too; stores one edge per [`EDGE_BYTES`] of them at most. `false` when that,
/// or the sets of states a scan may meet, ran out before every path was seen.
pub(super) fn stitch<K: PartialEq>(
    automata: &[Automaton],
    segments: &[(K, &str)],
    cuts: &[Cut],
    fresh: &[bool],
    linear: bool,
    left: &mut usize,
    mut judge: impl FnMut(usize, &[usize], usize) -> Judged,
) -> bool {
    let mut settled = vec![false; automata.len()];
    let mut numbers = vec![Numbers::default(); automata.len()];
    let mut done = false;
    let mut from = 0;
    loop {
        let to = segments.len().min(from + WINDOW);
        let window = &segments[from..to];
        let fresh = &fresh[from..to];
        if fresh.contains(&true) {
            let bytes = window.iter().map(|(_, text)| text.len()).sum();
            if linear && charge(left, bytes).is_err() {
                return false;
            }
            let texts = Texts::of(window, &cuts[from..to]);
            for (detector, automaton) in automata.iter().enumerate() {
                if settled[detector] {
                    continue;
                }
                let mut judge = |path: &[usize], end: usize| {
                    let path: Vec<usize> = path.iter().map(|&i| from + i).collect();
                    let judged = judge(detector, &path, end);
                    settled[detector] |= judged.settled;
                    done |= judged.done;
                    judged
                };
                if texts
                    .scan(
                        automaton,
                        window,
                        fresh,
                        &mut numbers[detector],
                        left,
                        &mut judge,
                    )
                    .is_err()
                {
                    return false;
                }
                if done {
                    return true;
                }
            }
        }
        if to == segments.len() {
            return true;
        }
        from += REACH;
    }
}

/// Each text once, with the segments of distinct keys that hold it.
struct Texts<'a> {
    texts: Vec<&'a str>,
    /// Which end of each was cut off: a text cut at its start opens a path
    /// only, one cut at its end closes one only.
    cuts: Vec<Cut>,
    copies: Vec<Vec<usize>>,
    /// The texts by first byte.
    by_first: Vec<Vec<usize>>,
}

impl<'a> Texts<'a> {
    fn of<K: PartialEq>(segments: &[(K, &'a str)], cuts: &[Cut]) -> Self {
        let mut texts: Vec<&str> = Vec::new();
        let mut text_cuts = Vec::new();
        let mut copies: Vec<Vec<usize>> = Vec::new();
        let mut by_first = vec![Vec::new(); 256];
        let mut known: HashMap<(&str, Cut), usize> = HashMap::new();
        for (i, (key, text)) in segments.iter().enumerate() {
            let Some(&first) = text.as_bytes().first() else {
                continue;
            };
            let t = *known.entry((text, cuts[i])).or_insert_with(|| {
                texts.push(text);
                text_cuts.push(cuts[i]);
                copies.push(Vec::new());
                by_first[usize::from(first)].push(texts.len() - 1);
                texts.len() - 1
            });
            if copies[t].len() < MAX_COPIES && copies[t].iter().all(|&o| segments[o].0 != *key) {
                copies[t].push(i);
            }
        }
        Self {
            texts,
            cuts: text_cuts,
            copies,
            by_first,
        }
    }

    fn scan<K: PartialEq>(
        &self,
        automaton: &Automaton,
        segments: &[(K, &str)],
        fresh: &[bool],
        numbers: &mut Numbers,
        left: &mut usize,
        judge: &mut impl FnMut(&[usize], usize) -> Judged,
    ) -> Result<(), TooMany> {
        let mut run = Run::new(automaton);
        let mut graph = Graph::default();
        // Each text once: linear.
        let mut own = Run::new(automaton);
        for (t, text) in self.texts.iter().enumerate() {
            if self.cuts[t] == Cut::End {
                continue;
            }
            if own.tables.sets.len() >= OWN_SETS {
                own = Run::new(automaton);
            }
            // A partial match is no longer than a match.
            let from = automaton
                .max_len
                .map_or(0, |max| text.len().saturating_sub(max));
            let mut set = DEAD;
            let bytes = text.as_bytes();
            for (at, &byte) in bytes.iter().enumerate().skip(from) {
                set = if !automaton.bounded || starts_bounded(bytes, at) {
                    own.read(set, byte)?
                } else {
                    own.step(set, byte)?
                };
            }
            if set != DEAD {
                let set = run.intern(own.tables.sets[set as usize].to_vec())?;
                let node = graph.node(set, 1);
                graph.nodes[node].origins.push(t);
            }
        }

        let mut candidates = Vec::new();
        let mut at = 0;
        while at < graph.nodes.len() {
            let from = graph.nodes[at].set;
            for (byte, starting) in self.by_first.iter().enumerate() {
                if starting.is_empty() {
                    continue;
                }
                let first = run.step(from, byte as u8)?;
                if first == DEAD {
                    continue;
                }
                for &t in starting {
                    let bytes = self.texts[t].as_bytes();
                    let (mut set, mut read, mut end) = (first, 1, 0);
                    loop {
                        if run.tables.matched[set as usize]
                            && (!automaton.bounded || ends_bounded(bytes, read))
                        {
                            end = read;
                        }
                        if read == bytes.len() {
                            break;
                        }
                        set = run.step(set, bytes[read])?;
                        read += 1;
                        if set == DEAD {
                            break;
                        }
                    }
                    charge(left, read)?;
                    if end != 0 && self.cuts[t] != Cut::Start {
                        charge(left, EDGE_BYTES)?;
                        candidates.push(Candidate {
                            node: at,
                            text: t,
                            end,
                        });
                    }
                    if set != DEAD && self.cuts[t] == Cut::No {
                        charge(left, EDGE_BYTES)?;
                        let node = graph.node(set, graph.nodes[at].depth + 1);
                        graph.nodes[node].preds.push((at, t));
                    }
                }
            }
            at += 1;
        }

        let number_texts: Vec<bool> = self.texts.iter().map(|t| only_a_number(t)).collect();
        let others: Vec<bool> = number_texts.iter().map(|&number| !number).collect();
        let mixed = graph.reached_by(&others);
        let fresh_texts: Vec<bool> = self
            .copies
            .iter()
            .map(|copies| copies.iter().any(|&i| fresh[i]))
            .collect();
        let fresh_nodes = graph.reached_by(&fresh_texts);
        let mut paths = Paths {
            segments,
            fresh,
            fresh_texts,
            fresh_nodes,
            news: 0,
            number_texts,
            mixed,
            others: 0,
            numbers,
            used: vec![0; self.texts.len()],
            copies: &self.copies,
            graph,
            path: Vec::new(),
            judge,
            max_pieces: if self.texts.len() <= FEW_TEXTS {
                FEW_TEXTS
            } else {
                MAX_PIECES
            },
            settled: false,
            done: false,
        };
        for candidate in &candidates {
            if paths.done || paths.settled {
                break;
            }
            let (new, other) = (
                paths.fresh_nodes[candidate.node],
                paths.mixed[candidate.node],
            );
            if paths.adds_nothing(candidate.text, new, other) {
                continue;
            }
            paths.push(candidate.text);
            let walked = paths.walk(candidate.node, candidate, left);
            paths.pop();
            walked?;
        }
        Ok(())
    }
}
