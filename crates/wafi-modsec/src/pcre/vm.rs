//! Matching: the backtracking machine that runs a program, bounded by the
//! match limit and the stack cap.

use super::compile::{has_bit, Inst, Regex, Unit};
use super::parse::Assert;
use super::{MatchError, MAX_NESTING, MAX_STACK};

pub(super) enum Frame {
    Alt(u32, usize),
    Cap(u32, usize),
    Open(u32, usize),
    Reg(u32, usize),
    Keep(usize),
    GiveBack {
        pc: u32,
        min: usize,
        pos: usize,
    },
    TakeMore {
        pc: u32,
        unit: Unit,
        max: usize,
        pos: usize,
    },
}

pub(super) struct Vm<'r, 'h> {
    pub(super) re: &'r Regex,
    pub(super) hay: &'h [u8],
    pub(super) caps: Vec<usize>,
    pub(super) opens: Vec<usize>,
    pub(super) regs: Vec<usize>,
    pub(super) keep: usize,
    pub(super) stack: Vec<Frame>,
    pub(super) steps: u64,
    pub(super) limit: u64,
    pub(super) search_start: usize,
    pub(super) sub_depth: usize,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

impl Vm<'_, '_> {
    fn unit_matches(&self, unit: Unit, b: u8) -> bool {
        match unit {
            Unit::Byte(x) => b == x,
            Unit::Set(i) => has_bit(&self.re.sets[i as usize], b),
            Unit::Any => true,
            Unit::AnyNoNl => b != b'\n',
        }
    }

    /// The code point at `pos` (UTF mode; the subject was checked) and its
    /// length.
    fn char_at(&self, pos: usize) -> Option<(u32, usize)> {
        let rest = self.hay.get(pos..)?;
        let len = match *rest.first()? {
            b if b < 0x80 => 1,
            b if b >= 0xf0 => 4,
            b if b >= 0xe0 => 3,
            _ => 2,
        };
        let text = std::str::from_utf8(rest.get(..len)?).ok()?;
        Some((text.chars().next()? as u32, len))
    }

    /// Compare two equal-length byte slices while charging `self.steps` per
    /// 64-byte chunk so long backreferences cannot bypass `SecPcreMatchLimit`.
    fn match_bytes_budgeted(
        &mut self,
        a: &[u8],
        b: &[u8],
        caseless: bool,
    ) -> Result<bool, MatchError> {
        for (ca, cb) in a.chunks(64).zip(b.chunks(64)) {
            let same = if caseless {
                ca.eq_ignore_ascii_case(cb)
            } else {
                ca == cb
            };
            if !same {
                return Ok(false);
            }
            self.steps += 1;
            if self.steps > self.limit {
                return Err(MatchError::Limit);
            }
        }
        Ok(true)
    }

    /// Where a caseless back-reference to `hay[s..e]` ends at `pos` (UTF
    /// mode: code points compared by their simple case folding), if it
    /// matches there.
    fn caseless_utf_backref(
        &mut self,
        s: usize,
        e: usize,
        mut pos: usize,
    ) -> Result<Option<usize>, MatchError> {
        let fold = |c: u32| {
            char::from_u32(c).map_or(c, |ch| {
                let mut lower = ch.to_lowercase();
                match (lower.next(), lower.next()) {
                    (Some(l), None) => l as u32,
                    _ => c,
                }
            })
        };
        let mut at = s;
        let mut compared = 0usize;
        while at < e {
            let Some((want, len)) = self.char_at(at) else {
                return Ok(None);
            };
            let Some((got, got_len)) = self.char_at(pos) else {
                return Ok(None);
            };
            if want != got && fold(want) != fold(got) {
                return Ok(None);
            }
            compared += 1;
            if compared & 63 == 0 {
                self.steps += 1;
                if self.steps > self.limit {
                    return Err(MatchError::Limit);
                }
            }
            at += len;
            pos += got_len;
        }
        Ok(Some(pos))
    }

    fn assert(&self, a: Assert, pos: usize) -> bool {
        let h = self.hay;
        let n = h.len();
        match a {
            Assert::Start => pos == 0,
            Assert::LineStart => pos == 0 || (h[pos - 1] == b'\n' && pos < n),
            Assert::End => pos == n || (pos + 1 == n && h[pos] == b'\n'),
            Assert::EndOnly => pos == n,
            Assert::LineEnd => pos == n || h[pos] == b'\n',
            Assert::Word | Assert::NotWord => {
                let before = pos > 0 && is_word(h[pos - 1]);
                let after = pos < n && is_word(h[pos]);
                (before != after) == (a == Assert::Word)
            }
            Assert::SearchStart => pos == self.search_start,
        }
    }

    fn push(&mut self, frame: Frame) -> Result<(), MatchError> {
        if self.stack.len() >= MAX_STACK {
            return Err(MatchError::Limit);
        }
        self.stack.push(frame);
        Ok(())
    }

    fn set_cap(&mut self, slot: u32, pos: usize) -> Result<(), MatchError> {
        let old = self.caps[slot as usize];
        self.push(Frame::Cap(slot, old))?;
        self.caps[slot as usize] = pos;
        Ok(())
    }

    /// Undo back to `base`, or to the latest branch to try: its place.
    fn backtrack(&mut self, base: usize) -> Result<Option<(u32, usize)>, MatchError> {
        while self.stack.len() > base {
            match self.stack.pop().expect("above base") {
                Frame::Alt(pc, pos) => return Ok(Some((pc, pos))),
                Frame::Cap(slot, old) => self.caps[slot as usize] = old,
                Frame::Open(g, old) => self.opens[g as usize] = old,
                Frame::Reg(reg, old) => self.regs[reg as usize] = old,
                Frame::Keep(old) => self.keep = old,
                Frame::GiveBack { pc, min, pos } => {
                    let mut new = pos - 1;
                    if self.re.utf {
                        while new > min && (self.hay[new] & 0xc0) == 0x80 {
                            new -= 1;
                        }
                    }
                    if new > min {
                        self.push(Frame::GiveBack { pc, min, pos: new })?;
                    }
                    return Ok(Some((pc, new)));
                }
                Frame::TakeMore { pc, unit, max, pos } => {
                    if pos < max && self.unit_matches(unit, self.hay[pos]) {
                        if pos + 1 < max {
                            self.push(Frame::TakeMore {
                                pc,
                                unit,
                                max,
                                pos: pos + 1,
                            })?;
                        }
                        return Ok(Some((pc, pos + 1)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Drop the branches a successful sub-match left above `base`, keeping
    /// one undo record for each capture, register and `\K` it changed (the
    /// value from before it), so that backtracking past it restores them.
    fn commit(&mut self, base: usize) {
        let mut kept: Vec<Frame> = Vec::new();
        let mut seen_caps: Vec<u32> = Vec::new();
        let mut seen_opens: Vec<u32> = Vec::new();
        let mut seen_regs: Vec<u32> = Vec::new();
        let mut seen_keep = false;
        for frame in self.stack.drain(base..) {
            match frame {
                Frame::Cap(slot, old) if !seen_caps.contains(&slot) => {
                    seen_caps.push(slot);
                    kept.push(Frame::Cap(slot, old));
                }
                Frame::Open(g, old) if !seen_opens.contains(&g) => {
                    seen_opens.push(g);
                    kept.push(Frame::Open(g, old));
                }
                Frame::Reg(reg, old) if !seen_regs.contains(&reg) => {
                    seen_regs.push(reg);
                    kept.push(Frame::Reg(reg, old));
                }
                Frame::Keep(old) if !seen_keep => {
                    seen_keep = true;
                    kept.push(Frame::Keep(old));
                }
                _ => {}
            }
        }
        self.stack.extend(kept);
    }

    /// Undo everything above `base`.
    fn unwind(&mut self, base: usize) {
        while self.stack.len() > base {
            match self.stack.pop().expect("above base") {
                Frame::Cap(slot, old) => self.caps[slot as usize] = old,
                Frame::Open(g, old) => self.opens[g as usize] = old,
                Frame::Reg(reg, old) => self.regs[reg as usize] = old,
                Frame::Keep(old) => self.keep = old,
                _ => {}
            }
        }
    }

    /// Run from `pc` at `pos` to `Match` or `SubEnd` (ending at `end_at`,
    /// when given): the end of the match found, its branches left on the
    /// stack above where it began, or `None` with the state as it was.
    pub(super) fn run(
        &mut self,
        mut pc: u32,
        mut pos: usize,
        end_at: Option<usize>,
    ) -> Result<Option<usize>, MatchError> {
        let base = self.stack.len();
        let hay = self.hay;
        loop {
            self.steps += 1;
            if self.steps > self.limit {
                return Err(MatchError::Limit);
            }
            let ok = match &self.re.prog[pc as usize] {
                Inst::Unit(unit) => {
                    if pos < hay.len() && self.unit_matches(*unit, hay[pos]) {
                        pos += 1;
                        pc += 1;
                        true
                    } else {
                        false
                    }
                }
                Inst::UChar(c) => match self.char_at(pos) {
                    Some((x, len)) if x == *c => {
                        pos += len;
                        pc += 1;
                        true
                    }
                    _ => false,
                },
                Inst::UClass(i) => match self.char_at(pos) {
                    Some((x, len)) if self.re.classes[*i as usize].contains(x) => {
                        pos += len;
                        pc += 1;
                        true
                    }
                    _ => false,
                },
                Inst::UAny(dotall) => match self.char_at(pos) {
                    Some((x, len)) if *dotall || x != 0x0a => {
                        pos += len;
                        pc += 1;
                        true
                    }
                    _ => false,
                },
                Inst::Split(a, b) => {
                    self.push(Frame::Alt(*b, pos))?;
                    pc = *a;
                    true
                }
                Inst::Jmp(t) => {
                    pc = *t;
                    true
                }
                Inst::Open(g) => {
                    let g = *g as usize;
                    let old = self.opens[g];
                    self.push(Frame::Open(g as u32, old))?;
                    self.opens[g] = pos;
                    pc += 1;
                    true
                }
                Inst::Close(g) => {
                    let g = *g;
                    let open = self.opens[g as usize];
                    self.set_cap(2 * g, open)?;
                    self.set_cap(2 * g + 1, pos)?;
                    pc += 1;
                    true
                }
                Inst::Assert(a) => {
                    if self.assert(*a, pos) {
                        pc += 1;
                        true
                    } else {
                        false
                    }
                }
                Inst::Backref(g, caseless) => {
                    let (s, e) = (self.caps[2 * *g as usize], self.caps[2 * *g as usize + 1]);
                    if s == usize::MAX || e == usize::MAX {
                        false
                    } else if *caseless && self.re.utf {
                        match self.caseless_utf_backref(s, e, pos)? {
                            Some(after) => {
                                pos = after;
                                pc += 1;
                                true
                            }
                            None => false,
                        }
                    } else {
                        let len = e - s;
                        let same = if let Some(here) = hay.get(pos..pos + len) {
                            self.match_bytes_budgeted(here, &hay[s..e], *caseless)?
                        } else {
                            false
                        };
                        if same {
                            pos += len;
                            pc += 1;
                        }
                        same
                    }
                }
                Inst::Look {
                    behind,
                    negate,
                    end,
                } => {
                    if self.sub_depth >= MAX_NESTING {
                        return Err(MatchError::Limit);
                    }
                    let (body, end, negate, behind) = (pc + 1, *end, *negate, *behind);
                    let inner = self.stack.len();
                    self.sub_depth += 1;
                    let found = match behind {
                        None => self.run(body, pos, None).map(|r| r.is_some()),
                        Some((min, max)) => {
                            let mut matched = Ok(false);
                            for len in (min..=max.min(pos)).rev() {
                                let from = pos - len;
                                if self.re.utf && from < hay.len() && (hay[from] & 0xc0) == 0x80 {
                                    continue;
                                }
                                match self.run(body, from, Some(pos)) {
                                    Ok(Some(_)) => {
                                        matched = Ok(true);
                                        break;
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        matched = Err(err);
                                        break;
                                    }
                                }
                            }
                            matched
                        }
                    };
                    self.sub_depth -= 1;
                    let found = found?;
                    match (found, negate) {
                        (true, false) => {
                            self.commit(inner);
                            pc = end;
                            true
                        }
                        (false, true) => {
                            pc = end;
                            true
                        }
                        (true, true) => {
                            self.unwind(inner);
                            false
                        }
                        (false, false) => false,
                    }
                }
                Inst::Atomic { end } => {
                    if self.sub_depth >= MAX_NESTING {
                        return Err(MatchError::Limit);
                    }
                    let end = *end;
                    let inner = self.stack.len();
                    self.sub_depth += 1;
                    let res = self.run(pc + 1, pos, None);
                    self.sub_depth -= 1;
                    match res? {
                        Some(after) => {
                            self.commit(inner);
                            pos = after;
                            pc = end;
                            true
                        }
                        None => false,
                    }
                }
                Inst::SubEnd | Inst::Match => {
                    if end_at.is_none_or(|e| e == pos) {
                        return Ok(Some(pos));
                    }
                    false
                }
                Inst::Keep => {
                    let old = self.keep;
                    self.push(Frame::Keep(old))?;
                    self.keep = pos;
                    pc += 1;
                    true
                }
                Inst::ProgressSet(reg) => {
                    let old = self.regs[*reg as usize];
                    self.push(Frame::Reg(*reg, old))?;
                    self.regs[*reg as usize] = pos;
                    pc += 1;
                    true
                }
                Inst::ProgressCheck(reg, exit) => {
                    pc = if self.regs[*reg as usize] == pos {
                        *exit
                    } else {
                        pc + 1
                    };
                    true
                }
                Inst::Run {
                    unit,
                    min,
                    max,
                    greedy,
                } => {
                    let (unit, min, max, greedy) = (*unit, *min as usize, *max as usize, *greedy);
                    let room = hay.len() - pos;
                    let mut k = 0;
                    let cap = max.min(room);
                    while k < cap && self.unit_matches(unit, hay[pos + k]) {
                        k += 1;
                    }
                    self.steps += (k / 64) as u64;
                    if self.steps > self.limit {
                        return Err(MatchError::Limit);
                    }
                    if k < min {
                        false
                    } else if greedy {
                        if k > min {
                            self.push(Frame::GiveBack {
                                pc: pc + 1,
                                min: pos + min,
                                pos: pos + k,
                            })?;
                        }
                        pos += k;
                        pc += 1;
                        true
                    } else {
                        if k > min {
                            self.push(Frame::TakeMore {
                                pc: pc + 1,
                                unit,
                                max: pos + k,
                                pos: pos + min,
                            })?;
                        }
                        pos += min;
                        pc += 1;
                        true
                    }
                }
                Inst::Fail => false,
            };
            if !ok {
                match self.backtrack(base)? {
                    Some((next_pc, next_pos)) => {
                        pc = next_pc;
                        pos = next_pos;
                    }
                    None => return Ok(None),
                }
            }
        }
    }
}
