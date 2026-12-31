//! The program: the tree compiled into instructions, and [`Regex`].

use std::collections::HashMap;

use super::parse::{
    count_groups, other_cases, Assert, Class, Flags, Node, PResult, Parser, RepKind,
};
use super::vm::Vm;
use super::{
    match_limit, report, MatchError, Options, MAX_CLASS_RANGES, MAX_COMPILE_WORK, MAX_PROGRAM,
};

#[derive(Clone, Copy, Debug)]
pub(super) enum Unit {
    Byte(u8),
    Set(u32),
    Any,
    AnyNoNl,
}

#[derive(Clone, Debug)]
pub(super) enum Inst {
    Unit(Unit),
    /// UTF mode: one code point in a class.
    UClass(u32),
    /// UTF mode: one code point, exactly.
    UChar(u32),
    /// UTF mode: any code point (with DOTALL), or any but `\n`.
    UAny(bool),
    Split(u32, u32),
    Jmp(u32),
    /// Where group `n` opened, kept apart until it closes: a
    /// back-reference inside the group reads its last complete capture.
    Open(u32),
    /// Group `n` closes: its capture is where it opened to here.
    Close(u32),
    Assert(Assert),
    Backref(u32, bool),
    Look {
        behind: Option<(usize, usize)>,
        negate: bool,
        end: u32,
    },
    Atomic {
        end: u32,
    },
    SubEnd,
    Keep,
    ProgressSet(u32),
    ProgressCheck(u32, u32),
    Run {
        unit: Unit,
        min: u32,
        max: u32,
        greedy: bool,
    },
    Fail,
    Match,
}

/// Where each group of a match is, the whole match first; `None` for a
/// group that did not take part.
pub(crate) type Groups = Vec<Option<(usize, usize)>>;

/// A compiled pattern.
#[derive(Debug)]
pub(crate) struct Regex {
    pub(super) prog: Vec<Inst>,
    pub(super) sets: Vec<[u64; 4]>,
    pub(super) classes: Vec<Class>,
    /// Groups, the whole match included.
    groups: usize,
    regs: usize,
    pub(super) utf: bool,
    /// The bytes a match can start with, when known.
    first: Option<Box<[u64; 4]>>,
    /// Whether a match can only start at the subject's start.
    anchored: bool,
    /// `(*LIMIT_MATCH=n)`.
    limit: Option<u64>,
}

struct Compiler {
    prog: Vec<Inst>,
    sets: Vec<[u64; 4]>,
    classes: Vec<Class>,
    class_index: HashMap<Class, u32>,
    class_ranges: usize,
    work: usize,
    regs: u32,
    utf: bool,
}

fn set_bit(set: &mut [u64; 4], b: u8) {
    set[usize::from(b >> 6)] |= 1 << (b & 63);
}

pub(super) fn has_bit(set: &[u64; 4], b: u8) -> bool {
    set[usize::from(b >> 6)] & (1 << (b & 63)) != 0
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> PResult<u32> {
        if self.prog.len() >= MAX_PROGRAM {
            return Err("regular expression is too large".into());
        }
        self.prog.push(inst);
        Ok((self.prog.len() - 1) as u32)
    }

    fn pc(&self) -> u32 {
        self.prog.len() as u32
    }

    fn patch(&mut self, at: u32, target: u32) {
        match &mut self.prog[at as usize] {
            Inst::Split(_, b) => *b = target,
            Inst::Jmp(t) => *t = target,
            Inst::Look { end, .. } | Inst::Atomic { end } => *end = target,
            Inst::ProgressCheck(_, exit) => *exit = target,
            _ => unreachable!("patching {:?}", self.prog[at as usize]),
        }
    }

    fn byte_set(&mut self, class: &Class) -> u32 {
        let mut set = [0u64; 4];
        for b in 0..=255u8 {
            if class.contains(u32::from(b)) {
                set_bit(&mut set, b);
            }
        }
        self.sets.push(set);
        (self.sets.len() - 1) as u32
    }

    /// The single-byte matcher of `node`, if it is one (byte mode).
    fn unit(&mut self, node: &Node) -> Option<Unit> {
        if self.utf {
            return None;
        }
        Some(match node {
            Node::Char(c, false) => Unit::Byte(*c as u8),
            Node::Char(c, true) => {
                let b = *c as u8;
                if b.is_ascii_alphabetic() {
                    let mut class = Class::of(&[(u32::from(b), u32::from(b))]);
                    class.fold_case(false);
                    Unit::Set(self.byte_set(&class))
                } else {
                    Unit::Byte(b)
                }
            }
            Node::Class(class) => Unit::Set(self.byte_set(class)),
            Node::Any(true) => Unit::Any,
            Node::Any(false) => Unit::AnyNoNl,
            _ => return None,
        })
    }

    fn tick_work(&mut self) -> PResult<()> {
        self.work += 1;
        if self.work > MAX_COMPILE_WORK {
            return Err("regular expression is too large".into());
        }
        Ok(())
    }

    fn push_class(&mut self, mut class: Class) -> PResult<u32> {
        class.normalize();
        if let Some(&id) = self.class_index.get(&class) {
            return Ok(id);
        }
        let next_ranges = self.class_ranges.saturating_add(class.ranges.len().max(1));
        if next_ranges > MAX_CLASS_RANGES {
            return Err("regular expression is too large".into());
        }
        let id = self.classes.len() as u32;
        self.class_ranges = next_ranges;
        self.class_index.insert(class.clone(), id);
        self.classes.push(class);
        Ok(id)
    }

    fn compile(&mut self, node: &Node) -> PResult<()> {
        self.tick_work()?;
        match node {
            Node::Empty => {}
            Node::Char(..) | Node::Class(_) | Node::Any(_) if !self.utf => {
                let unit = self.unit(node).expect("a single byte");
                self.emit(Inst::Unit(unit))?;
            }
            Node::Char(c, caseless) => {
                let variants: Vec<char> = char::from_u32(*c)
                    .filter(|_| *caseless)
                    .map(other_cases)
                    .unwrap_or_default();
                if variants.is_empty() {
                    self.emit(Inst::UChar(*c))?;
                } else {
                    let mut class = Class::of(&[(*c, *c)]);
                    class
                        .ranges
                        .extend(variants.iter().map(|&v| (v as u32, v as u32)));
                    let id = self.push_class(class)?;
                    self.emit(Inst::UClass(id))?;
                }
            }
            Node::Class(class) => {
                let id = self.push_class(class.clone())?;
                self.emit(Inst::UClass(id))?;
            }
            Node::Any(dotall) => {
                self.emit(Inst::UAny(*dotall))?;
            }
            Node::Concat(items) => {
                for item in items {
                    self.compile(item)?;
                }
            }
            Node::Alt(alts) => {
                let mut jumps = Vec::new();
                for (k, alt) in alts.iter().enumerate() {
                    if k + 1 < alts.len() {
                        let split = self.emit(Inst::Split(0, 0))?;
                        if let Inst::Split(a, _) = &mut self.prog[split as usize] {
                            *a = split + 1;
                        }
                        self.compile(alt)?;
                        jumps.push(self.emit(Inst::Jmp(0))?);
                        let next = self.pc();
                        self.patch(split, next);
                    } else {
                        self.compile(alt)?;
                    }
                }
                let end = self.pc();
                for j in jumps {
                    self.patch(j, end);
                }
            }
            Node::Capture(g, body) => {
                self.emit(Inst::Open(*g as u32))?;
                self.compile(body)?;
                self.emit(Inst::Close(*g as u32))?;
            }
            Node::Atomic(body) => {
                let at = self.emit(Inst::Atomic { end: 0 })?;
                self.compile(body)?;
                self.emit(Inst::SubEnd)?;
                let end = self.pc();
                self.patch(at, end);
            }
            Node::Look {
                behind,
                negate,
                node: body,
            } => {
                let behind = if *behind {
                    let (min, max) = byte_lengths(body, self.utf)?;
                    let Some(max) = max else {
                        return Err("lookbehind assertion is not of bounded length".into());
                    };
                    Some((min, max))
                } else {
                    None
                };
                let at = self.emit(Inst::Look {
                    behind,
                    negate: *negate,
                    end: 0,
                })?;
                self.compile(body)?;
                self.emit(Inst::SubEnd)?;
                let end = self.pc();
                self.patch(at, end);
            }
            Node::Repeat {
                node: body,
                min,
                max,
                kind,
            } => self.repeat(body, *min, *max, *kind)?,
            Node::Assert(a) => {
                self.emit(Inst::Assert(*a))?;
            }
            Node::Backref(g, caseless) => {
                self.emit(Inst::Backref(*g as u32, *caseless))?;
            }
            Node::NamedBackref(..) => unreachable!("resolved before compiling"),
            Node::Keep => {
                self.emit(Inst::Keep)?;
            }
            Node::Fail => {
                self.emit(Inst::Fail)?;
            }
        }
        Ok(())
    }

    fn repeat(&mut self, body: &Node, min: u32, max: Option<u32>, kind: RepKind) -> PResult<()> {
        if kind == RepKind::Possessive {
            let at = self.emit(Inst::Atomic { end: 0 })?;
            self.repeat(body, min, max, RepKind::Greedy)?;
            self.emit(Inst::SubEnd)?;
            let end = self.pc();
            self.patch(at, end);
            return Ok(());
        }
        let greedy = kind == RepKind::Greedy;
        if let Some(unit) = self.unit(body) {
            self.emit(Inst::Run {
                unit,
                min,
                max: max.unwrap_or(u32::MAX),
                greedy,
            })?;
            return Ok(());
        }
        let copies = match max {
            // The last required pass of an unbounded repeat is the loop's
            // first, as PCRE2 compiles `X+`: an empty pass there ends it.
            None if min > 0 => min - 1,
            _ => min,
        };
        for _ in 0..copies {
            self.tick_work()?;
            let before = self.pc();
            self.compile(body)?;
            if self.pc() == before {
                break;
            }
        }
        match max {
            None if min > 0 => {
                let nullable = byte_lengths(body, self.utf).map_or(true, |(min, _)| min == 0);
                let reg = self.regs;
                if nullable {
                    self.regs += 1;
                }
                let start = self.pc();
                if nullable {
                    self.emit(Inst::ProgressSet(reg))?;
                }
                self.compile(body)?;
                let check = if nullable {
                    Some(self.emit(Inst::ProgressCheck(reg, 0))?)
                } else {
                    None
                };
                let split = self.emit(Inst::Split(0, 0))?;
                let end = self.pc();
                self.set_split(split, start, greedy);
                self.set_split_exit(split, end, greedy);
                if let Some(check) = check {
                    self.patch(check, end);
                }
            }
            Some(max) => {
                // `(?:X(?:X(?:X)?)?)?`, flattened: each optional copy may
                // end the repetition.
                let mut exits = Vec::new();
                for _ in min..max {
                    let split = self.emit(Inst::Split(0, 0))?;
                    exits.push(split);
                    let next = self.pc();
                    self.set_split(split, next, greedy);
                    self.compile(body)?;
                }
                let end = self.pc();
                for split in exits {
                    self.set_split_exit(split, end, greedy);
                }
            }
            None => {
                let nullable = byte_lengths(body, self.utf).map_or(true, |(min, _)| min == 0);
                let reg = self.regs;
                if nullable {
                    self.regs += 1;
                }
                let split = self.emit(Inst::Split(0, 0))?;
                let start = self.pc();
                self.set_split(split, start, greedy);
                if nullable {
                    self.emit(Inst::ProgressSet(reg))?;
                }
                self.compile(body)?;
                let check = if nullable {
                    Some(self.emit(Inst::ProgressCheck(reg, 0))?)
                } else {
                    None
                };
                self.emit(Inst::Jmp(split))?;
                let end = self.pc();
                self.set_split_exit(split, end, greedy);
                if let Some(check) = check {
                    self.patch(check, end);
                }
            }
        }
        Ok(())
    }

    /// Point `split`'s preferred branch at `body` (greedy) or its other one
    /// (lazy); the exit is set later.
    fn set_split(&mut self, split: u32, body: u32, greedy: bool) {
        if let Inst::Split(a, b) = &mut self.prog[split as usize] {
            if greedy {
                *a = body;
            } else {
                *b = body;
            }
        }
    }

    fn set_split_exit(&mut self, split: u32, exit: u32, greedy: bool) {
        if let Inst::Split(a, b) = &mut self.prog[split as usize] {
            if greedy {
                *b = exit;
            } else {
                *a = exit;
            }
        }
    }
}

/// The shortest and longest match of `node`, in bytes (`None`: unbounded).
fn byte_lengths(node: &Node, utf: bool) -> PResult<(usize, Option<usize>)> {
    let char_len = |c: u32| char::from_u32(c).map_or(1, char::len_utf8);
    Ok(match node {
        Node::Empty | Node::Assert(_) | Node::Keep | Node::Look { .. } | Node::Fail => (0, Some(0)),
        Node::Char(c, caseless) if utf => {
            let mut lens = vec![char_len(*c)];
            if *caseless {
                if let Some(ch) = char::from_u32(*c) {
                    lens.extend(other_cases(ch).iter().map(|o| o.len_utf8()));
                }
            }
            (
                *lens.iter().min().unwrap(),
                Some(*lens.iter().max().unwrap()),
            )
        }
        Node::Class(class) if utf => {
            let ranges = class.positive_ranges();
            let min = ranges.iter().map(|&(a, _)| char_len(a)).min().unwrap_or(1);
            let max = ranges.iter().map(|&(_, b)| char_len(b)).max().unwrap_or(4);
            (min, Some(max))
        }
        Node::Any(_) if utf => (1, Some(4)),
        Node::Char(..) | Node::Class(_) | Node::Any(_) => (1, Some(1)),
        Node::Concat(items) => {
            let (mut lo, mut hi) = (0usize, Some(0usize));
            for item in items {
                let (a, b) = byte_lengths(item, utf)?;
                lo = lo.saturating_add(a);
                hi = hi.zip(b).map(|(x, y)| x.saturating_add(y));
            }
            (lo, hi)
        }
        Node::Alt(alts) => {
            let (mut lo, mut hi) = (usize::MAX, Some(0usize));
            for alt in alts {
                let (a, b) = byte_lengths(alt, utf)?;
                lo = lo.min(a);
                hi = hi.zip(b).map(|(x, y)| x.max(y));
            }
            (lo, hi)
        }
        Node::Capture(_, body) | Node::Atomic(body) => byte_lengths(body, utf)?,
        Node::Repeat { node, min, max, .. } => {
            let (a, b) = byte_lengths(node, utf)?;
            let lo = a.saturating_mul(*min as usize);
            let hi = match (b, max) {
                (Some(0), _) => Some(0),
                (Some(b), Some(m)) => Some(b.saturating_mul(*m as usize)),
                _ => None,
            };
            (lo, hi)
        }
        Node::Backref(..) | Node::NamedBackref(..) => (0, None),
    })
}

/// The bytes a match of `node` can start with (and whether it can be
/// empty, so that what follows it counts too), when known.
fn first_bytes(node: &Node, set: &mut [u64; 4]) -> Option<bool> {
    Some(match node {
        Node::Empty | Node::Keep => true,
        Node::Assert(_) | Node::Look { .. } => true,
        Node::Fail => false,
        Node::Char(c, caseless) => {
            let b = u8::try_from(*c).ok()?;
            set_bit(set, b);
            if *caseless && b.is_ascii_alphabetic() {
                set_bit(set, b ^ 0x20);
            }
            false
        }
        Node::Class(class) => {
            for b in 0..=255u8 {
                if class.contains(u32::from(b)) {
                    set_bit(set, b);
                }
            }
            false
        }
        Node::Any(_) => return None,
        Node::Concat(items) => {
            for item in items {
                if !first_bytes(item, set)? {
                    return Some(false);
                }
            }
            true
        }
        Node::Alt(alts) => {
            let mut empty = false;
            for alt in alts {
                empty |= first_bytes(alt, set)?;
            }
            empty
        }
        Node::Capture(_, body) | Node::Atomic(body) => first_bytes(body, set)?,
        Node::Repeat { node, min, .. } => {
            let empty = first_bytes(node, set)?;
            empty || *min == 0
        }
        Node::Backref(..) | Node::NamedBackref(..) => return None,
    })
}

/// Whether every match of `node` must start at the subject's start.
fn anchored(node: &Node) -> bool {
    match node {
        Node::Assert(Assert::Start) => true,
        Node::Concat(items) => items.first().is_some_and(anchored),
        Node::Alt(alts) => alts.iter().all(anchored),
        Node::Capture(_, body) | Node::Atomic(body) => anchored(body),
        _ => false,
    }
}

fn resolve_names(node: &mut Node, names: &[(String, usize)]) -> PResult<()> {
    match node {
        Node::NamedBackref(name, caseless) => {
            let Some(&(_, g)) = names.iter().find(|(n, _)| n == name) else {
                return Err(format!("reference to non-existent subpattern {name}"));
            };
            *node = Node::Backref(g, *caseless);
        }
        Node::Concat(items) | Node::Alt(items) => {
            for item in items {
                resolve_names(item, names)?;
            }
        }
        Node::Capture(_, body)
        | Node::Atomic(body)
        | Node::Look { node: body, .. }
        | Node::Repeat { node: body, .. } => resolve_names(body, names)?,
        _ => {}
    }
    Ok(())
}

fn check_backrefs(node: &Node, groups: usize) -> PResult<()> {
    match node {
        Node::Backref(g, _) if *g > groups => Err("reference to non-existent subpattern".into()),
        Node::Concat(items) | Node::Alt(items) => {
            items.iter().try_for_each(|i| check_backrefs(i, groups))
        }
        Node::Capture(_, body)
        | Node::Atomic(body)
        | Node::Look { node: body, .. }
        | Node::Repeat { node: body, .. } => check_backrefs(body, groups),
        _ => Ok(()),
    }
}

impl Regex {
    /// `pattern` compiled with `options`; the error is PCRE2-like text.
    pub(crate) fn new(pattern: &str, options: Options) -> Result<Self, String> {
        let mut p = pattern.as_bytes();
        let mut utf = false;
        let mut limit = None;
        // Options at the start: `(*UTF)`, `(*LIMIT_MATCH=n)`...
        while p.starts_with(b"(*") {
            let Some(close) = p.iter().position(|&c| c == b')') else {
                break;
            };
            let verb = &p[2..close];
            match verb {
                b"UTF" | b"UTF8" => utf = true,
                b"NO_START_OPT" | b"NO_AUTO_POSSESS" | b"NO_DOTSTAR_ANCHOR" | b"NO_JIT" | b"LF"
                | b"BSR_ANYCRLF" | b"BSR_UNICODE" => {}
                _ if verb.starts_with(b"LIMIT_MATCH=") => {
                    let n = std::str::from_utf8(&verb[12..])
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or("bad (*LIMIT_MATCH=) value")?;
                    limit = Some(n);
                }
                _ if verb.starts_with(b"LIMIT_DEPTH=") || verb.starts_with(b"LIMIT_HEAP=") => {}
                _ => break,
            }
            p = &p[close + 1..];
        }
        if utf && std::str::from_utf8(p).is_err() {
            return Err("UTF-8 error in pattern".into());
        }
        let mut parser = Parser {
            p,
            i: 0,
            flags: Flags {
                caseless: options.caseless,
                multiline: options.multiline,
                dotall: options.dotall,
                extended: false,
                no_auto_capture: false,
                ungreedy: false,
                dollar_endonly: options.dollar_endonly,
            },
            utf,
            next_group: 0,
            total_groups: count_groups(p),
            names: Vec::new(),
            depth: 0,
            looks: 0,
        };
        let mut node = parser.parse_alt()?;
        if parser.i < p.len() {
            return parser.err("unmatched closing parenthesis");
        }
        let names = std::mem::take(&mut parser.names);
        resolve_names(&mut node, &names)?;
        check_backrefs(&node, parser.next_group)?;
        let mut compiler = Compiler {
            prog: Vec::new(),
            sets: Vec::new(),
            classes: Vec::new(),
            class_index: HashMap::new(),
            class_ranges: 0,
            work: 0,
            regs: 0,
            utf,
        };
        compiler.compile(&node)?;
        compiler.emit(Inst::Match)?;
        let mut first = [0u64; 4];
        let first = match (utf, first_bytes(&node, &mut first)) {
            (false, Some(false)) => Some(Box::new(first)),
            _ => None,
        };
        Ok(Self {
            prog: compiler.prog,
            sets: compiler.sets,
            classes: compiler.classes,
            groups: parser.next_group + 1,
            regs: compiler.regs as usize,
            utf,
            first,
            anchored: anchored(&node),
            limit,
        })
    }

    /// The number of groups, the whole match included.
    pub(crate) fn groups(&self) -> usize {
        self.groups
    }

    /// The leftmost match starting at `start` or later, with each group's
    /// place, as PCRE2 finds it; the bytes before `start` are there for
    /// look-behind and `\b` to read.
    #[cfg(test)]
    pub(crate) fn search(&self, hay: &[u8], start: usize) -> Result<Option<Groups>, MatchError> {
        let mut budget = match_limit();
        self.search_with_budget(hay, start, &mut budget)
    }

    /// [`search`](Self::search) charging its steps against a shared `budget`.
    pub(crate) fn search_with_budget(
        &self,
        hay: &[u8],
        start: usize,
        budget: &mut u64,
    ) -> Result<Option<Groups>, MatchError> {
        if self.utf && std::str::from_utf8(hay).is_err() {
            return Err(MatchError::BadUtf8);
        }
        if *budget == 0 {
            return Err(MatchError::Limit);
        }
        let limit = match self.limit {
            Some(own) => own.min(*budget),
            None => *budget,
        };
        let mut vm = Vm {
            re: self,
            hay,
            caps: vec![usize::MAX; 2 * self.groups],
            opens: vec![usize::MAX; self.groups],
            regs: vec![usize::MAX; self.regs],
            keep: 0,
            stack: Vec::new(),
            steps: 0,
            limit,
            search_start: start,
            sub_depth: 0,
        };
        let mut at = start;
        let result = loop {
            if at > hay.len() {
                break Ok(None);
            }
            if self.anchored && at > 0 {
                break Ok(None);
            }
            if let Some(first) = &self.first {
                match hay[at..].iter().position(|&b| has_bit(first, b)) {
                    Some(skip) => at += skip,
                    None => break Ok(None),
                }
            }
            vm.caps.fill(usize::MAX);
            vm.opens.fill(usize::MAX);
            vm.keep = at;
            vm.stack.clear();
            match vm.run(0, at, None) {
                Ok(Some(end)) => {
                    let mut out = Vec::with_capacity(self.groups);
                    out.push(Some((vm.keep.min(end), end)));
                    for g in 1..self.groups {
                        let (s, e) = (vm.caps[2 * g], vm.caps[2 * g + 1]);
                        out.push((s != usize::MAX && e != usize::MAX).then_some((s, e)));
                    }
                    break Ok(Some(out));
                }
                Ok(None) => {}
                Err(err) => break Err(err),
            }
            at += 1;
            if self.utf {
                while at < hay.len() && (hay[at] & 0xc0) == 0x80 {
                    at += 1;
                }
            }
        };
        *budget = budget.saturating_sub(vm.steps);
        result
    }

    /// [`search`](Self::search), its error recorded for the transaction
    /// ([`take_error`]) and taken as no match.
    pub(crate) fn search_reporting(&self, hay: &[u8], start: usize) -> Option<Groups> {
        let mut budget = match_limit();
        self.search_reporting_with_budget(hay, start, &mut budget)
    }

    /// [`search_with_budget`](Self::search_with_budget), recording any error
    /// and exhausting `budget` on failure.
    pub(crate) fn search_reporting_with_budget(
        &self,
        hay: &[u8],
        start: usize,
        budget: &mut u64,
    ) -> Option<Groups> {
        match self.search_with_budget(hay, start, budget) {
            Ok(found) => found,
            Err(error) => {
                *budget = 0;
                report(error);
                None
            }
        }
    }
}
