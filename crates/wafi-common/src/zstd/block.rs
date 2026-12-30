//! Compressed blocks (RFC 8878 §3.1.1.3): the literals section, the
//! sequences section, and executing the sequences into the frame's history.

use std::sync::OnceLock;

use super::Error;
use super::bits::Backward;
use super::fse::{
    Cell as FseCell, LL_DEFAULT, ML_DEFAULT, OF_DEFAULT, Table as FseTable, read_ncount_into,
};
use super::huffman::{Table as HufTable, read_table_into};

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const MAX_LL: usize = 35;
const MAX_ML: usize = 52;
const MAX_OF: usize = 31;

/// Reusable decoder state hoisted onto [`super::Decoder`]: keeps backing
/// buffers allocated across blocks and concatenated frames while resetting
/// logical validity (`huffman_valid`, `tables_valid`, `reps`) at every frame
/// boundary so state never leaks across frames.
pub(super) struct FrameState {
    huffman: Option<HufTable>,
    huffman_valid: bool,
    tables: [SeqTable; 3],
    tables_valid: bool,
    fse_scratch: Vec<FseCell>,
    pub(super) reps: [usize; 3],
    /// The block's literals (`lits_len` of them), then `SLACK` bytes at
    /// least: grown, never shrunk, so not zeroed again a block.
    literals: Vec<u8>,
    lits_len: usize,
    /// The block's sequences, decoded before they are executed: (literal
    /// length, match length, offset).
    seqs: Vec<(u32, u32, usize)>,
    /// Cumulative Huffman + FSE table cells written since last read by `Decoder`.
    table_work: u64,
}

impl FrameState {
    pub(super) fn new() -> Self {
        Self {
            huffman: None,
            huffman_valid: false,
            tables: [SeqTable::empty(), SeqTable::empty(), SeqTable::empty()],
            tables_valid: false,
            fse_scratch: Vec::new(),
            reps: [1, 4, 8],
            literals: Vec::new(),
            lits_len: 0,
            seqs: Vec::new(),
            table_work: 0,
        }
    }

    /// Reset per-frame logical state while retaining allocated scratch buffers.
    pub(super) fn reset_for_frame(&mut self) {
        self.huffman_valid = false;
        self.tables_valid = false;
        self.reps = [1, 4, 8];
        self.lits_len = 0;
        self.seqs.clear();
        self.table_work = 0;
    }

    pub(super) fn take_table_work(&mut self) -> u64 {
        std::mem::take(&mut self.table_work)
    }
}

/// How far back a match may reach: the frame's output so far, no more
/// than the window.
#[derive(Clone, Copy)]
pub(super) struct Reach {
    pub(super) produced: u64,
    pub(super) window: u64,
}

/// Decodes the compressed block `src` onto `hist` (the frame's output so far,
/// its last `window` bytes at least), producing at most `block_max` bytes.
pub(super) fn decode(
    src: &[u8],
    state: &mut FrameState,
    hist: &mut Vec<u8>,
    reach: Reach,
    block_max: usize,
) -> Result<(), Error> {
    if src.len() < 2 {
        return Err(Error::Corrupt("compressed block under 2 bytes"));
    }
    let used = literals(src, state, block_max)?;
    sequences(&src[used..], state, hist, reach, block_max)
}

/// The literals section into `state.literals`; the bytes it took.
fn literals(src: &[u8], state: &mut FrameState, block_max: usize) -> Result<usize, Error> {
    let b0 = src[0];
    let kind = b0 & 3;
    let format = (b0 >> 2) & 3;
    state.lits_len = 0;
    match kind {
        // Raw and RLE.
        0 | 1 => {
            let (header, size) = match format {
                0 | 2 => (1, (b0 >> 3) as usize),
                1 => {
                    if src.len() < if kind == 1 { 3 } else { 2 } {
                        return Err(Error::Corrupt("literals header past the block"));
                    }
                    (2, (u16::from_le_bytes([src[0], src[1]]) >> 4) as usize)
                }
                _ => {
                    if src.len() < if kind == 1 { 4 } else { 3 } {
                        return Err(Error::Corrupt("literals header past the block"));
                    }
                    (
                        3,
                        (u32::from_le_bytes([src[0], src[1], src[2], 0]) >> 4) as usize,
                    )
                }
            };
            if size > block_max {
                return Err(Error::Corrupt("literals larger than the block maximum"));
            }
            if kind == 0 {
                let body = src
                    .get(header..header + size)
                    .ok_or(Error::Corrupt("raw literals past the block"))?;
                literals_room(&mut state.literals, size).copy_from_slice(body);
                state.lits_len = size;
                Ok(header + size)
            } else {
                let &b = src
                    .get(header)
                    .ok_or(Error::Corrupt("RLE literals past the block"))?;
                literals_room(&mut state.literals, size).fill(b);
                state.lits_len = size;
                Ok(header + 1)
            }
        }
        // Compressed (with a tree) and treeless (the previous tree).
        _ => {
            if src.len() < 5 {
                return Err(Error::Corrupt("compressed literals header past the block"));
            }
            let lhc = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            let (header, size, csize, four) = match format {
                0 | 1 => (
                    3,
                    ((lhc >> 4) & 0x3FF) as usize,
                    ((lhc >> 14) & 0x3FF) as usize,
                    format == 1,
                ),
                2 => (
                    4,
                    ((lhc >> 4) & 0x3FFF) as usize,
                    (lhc >> 18) as usize,
                    true,
                ),
                _ => (
                    5,
                    ((lhc >> 4) & 0x3FFFF) as usize,
                    ((lhc >> 22) as usize) + ((src[4] as usize) << 10),
                    true,
                ),
            };
            if size > block_max {
                return Err(Error::Corrupt("literals larger than the block maximum"));
            }
            if four && size < 6 {
                return Err(Error::Corrupt("too few literals for four streams"));
            }
            let body = src
                .get(header..header + csize)
                .ok_or(Error::Corrupt("compressed literals past the block"))?;
            let streams = if kind == 2 {
                let (used, work) =
                    read_table_into(body, &mut state.huffman, &mut state.fse_scratch)?;
                state.huffman_valid = true;
                state.table_work = state.table_work.saturating_add(work);
                &body[used..]
            } else {
                if !state.huffman_valid {
                    return Err(Error::Corrupt("treeless literals without a previous tree"));
                }
                body
            };
            let table = state.huffman.as_mut().expect("set above");
            let out = literals_room(&mut state.literals, size);
            let work = table.decode(streams, four, out)?;
            state.table_work = state.table_work.saturating_add(work);
            state.lits_len = size;
            Ok(header + csize)
        }
    }
}

/// The literals buffer with room for `n` literals and the slack after them
/// (grown, never shrunk: zeroed once): the room for the literals.
fn literals_room(lits: &mut Vec<u8>, n: usize) -> &mut [u8] {
    if lits.len() < n + SLACK {
        lits.resize(n + SLACK, 0);
    }
    &mut lits[..n]
}

/// A sequence decoding-table cell: the FSE cell with its code's value
/// baked in (as libzstd's `ZSTD_seqSymbol`): the value is `base` plus
/// `extra` bits read; then `bits` bits plus `next` are the next state.
#[derive(Clone, Copy, Debug, Default)]
struct SeqCell {
    base: u32,
    extra: u8,
    bits: u8,
    next: u16,
}

#[derive(Clone, Debug)]
pub(super) struct SeqTable {
    log: u32,
    cells: Vec<SeqCell>,
}

/// Which of the three codes a table decodes.
#[derive(Clone, Copy)]
enum Code {
    LitLen,
    Offset,
    MatchLen,
}

#[inline]
fn code_base_extra(code: Code, symbol: u8) -> (u32, u8) {
    let s = symbol as usize;
    match code {
        Code::LitLen => (LL_BASE[s], LL_BITS[s]),
        Code::MatchLen => (ML_BASE[s], ML_BITS[s]),
        Code::Offset => (1u32 << s, s as u8),
    }
}

impl SeqTable {
    fn empty() -> Self {
        Self {
            log: 0,
            cells: Vec::new(),
        }
    }

    fn fill_rle(&mut self, symbol: u8, code: Code) {
        let (base, extra) = code_base_extra(code, symbol);
        self.log = 0;
        self.cells.clear();
        self.cells.push(SeqCell {
            base,
            extra,
            bits: 0,
            next: 0,
        });
    }

    fn fill_from_fse(&mut self, fse_cells: &[FseCell], log: u32, code: Code) {
        self.log = log;
        self.cells.clear();
        self.cells.extend(fse_cells.iter().map(|c| {
            let (base, extra) = code_base_extra(code, c.symbol);
            SeqCell {
                base,
                extra,
                bits: c.bits,
                next: c.base,
            }
        }));
    }
}

fn default_seq_table(code: Code) -> &'static SeqTable {
    fn build(norm: &[i16], log: u32, code: Code) -> SeqTable {
        let mut fse_cells = Vec::with_capacity(1usize << log);
        FseTable::build_into(norm, log, &mut fse_cells).expect("predefined FSE table is valid");
        let mut t = SeqTable::empty();
        t.fill_from_fse(&fse_cells, log, code);
        t
    }
    match code {
        Code::LitLen => {
            static LL: OnceLock<SeqTable> = OnceLock::new();
            LL.get_or_init(|| build(&LL_DEFAULT, 6, Code::LitLen))
        }
        Code::Offset => {
            static OF: OnceLock<SeqTable> = OnceLock::new();
            OF.get_or_init(|| build(&OF_DEFAULT, 5, Code::Offset))
        }
        Code::MatchLen => {
            static ML: OnceLock<SeqTable> = OnceLock::new();
            ML.get_or_init(|| build(&ML_DEFAULT, 6, Code::MatchLen))
        }
    }
}

/// Builds or keeps one sequence table in place by its mode; returns
/// `(bytes_consumed, table_cells_written)`.
#[allow(clippy::too_many_arguments)]
fn table_for_into(
    mode: u8,
    src: &[u8],
    code: Code,
    max_symbol: usize,
    max_log: u32,
    dst: &mut SeqTable,
    prev_valid: bool,
    fse_scratch: &mut Vec<FseCell>,
) -> Result<(usize, u64), Error> {
    match mode {
        0 => {
            let def = default_seq_table(code);
            dst.log = def.log;
            dst.cells.clear();
            dst.cells.extend_from_slice(&def.cells);
            Ok((0, def.cells.len() as u64))
        }
        1 => {
            let &s = src
                .first()
                .ok_or(Error::Corrupt("RLE sequence code past the block"))?;
            if s as usize > max_symbol {
                return Err(Error::Corrupt("RLE sequence code out of range"));
            }
            dst.fill_rle(s, code);
            Ok((1, 1))
        }
        2 => {
            let mut norm = [0i16; 256];
            let (n_sym, log, used) = read_ncount_into(src, max_symbol, max_log, &mut norm)?;
            FseTable::build_into(&norm[..n_sym], log, fse_scratch)?;
            dst.fill_from_fse(fse_scratch, log, code);
            // Charge both FSE build + SeqTable copy plus fixed `norm`/`next` zeroing.
            Ok((used, (2u64 << log).saturating_add(256)))
        }
        _ => {
            if !prev_valid {
                return Err(Error::Corrupt(
                    "repeat sequence table without a previous one",
                ));
            }
            Ok((0, 0))
        }
    }
}

fn sequences(
    src: &[u8],
    state: &mut FrameState,
    hist: &mut Vec<u8>,
    reach: Reach,
    block_max: usize,
) -> Result<(), Error> {
    let &b0 = src
        .first()
        .ok_or(Error::Corrupt("missing sequences section"))?;
    let (count, mut at) = if b0 < 128 {
        (b0 as usize, 1)
    } else if b0 < 255 {
        let &b1 = src
            .get(1)
            .ok_or(Error::Corrupt("sequence count past the block"))?;
        ((((b0 - 128) as usize) << 8) + b1 as usize, 2)
    } else {
        let b = src
            .get(1..3)
            .ok_or(Error::Corrupt("sequence count past the block"))?;
        (u16::from_le_bytes([b[0], b[1]]) as usize + 0x7F00, 3)
    };
    if count == 0 {
        if at != src.len() {
            return Err(Error::Corrupt("data after an empty sequences section"));
        }
        if state.lits_len > block_max {
            return Err(Error::Corrupt("block larger than the block maximum"));
        }
        hist.extend_from_slice(&state.literals[..state.lits_len]);
        return Ok(());
    }
    // Every RFC 8878 sequence has match_length >= 3 (`ML_BASE[0] == 3`), so a
    // block producing at most `block_max` bytes can never hold more than
    // `block_max / 3` sequences. Reject impossible counts before reading tables
    // or allocating `state.seqs`.
    if count > block_max / 3 {
        return Err(Error::Corrupt("too many sequences for the block maximum"));
    }
    let &modes = src
        .get(at)
        .ok_or(Error::Corrupt("sequence modes past the block"))?;
    at += 1;
    if modes & 3 != 0 {
        return Err(Error::Corrupt("reserved sequence mode bits set"));
    }
    let prev_valid = state.tables_valid;
    let [ll_slot, of_slot, ml_slot] = &mut state.tables;
    let (n, w_ll) = table_for_into(
        modes >> 6,
        &src[at..],
        Code::LitLen,
        MAX_LL,
        9,
        ll_slot,
        prev_valid,
        &mut state.fse_scratch,
    )?;
    at += n;
    let (n, w_of) = table_for_into(
        (modes >> 4) & 3,
        &src[at..],
        Code::Offset,
        MAX_OF,
        8,
        of_slot,
        prev_valid,
        &mut state.fse_scratch,
    )?;
    at += n;
    let (n, w_ml) = table_for_into(
        (modes >> 2) & 3,
        &src[at..],
        Code::MatchLen,
        MAX_ML,
        9,
        ml_slot,
        prev_valid,
        &mut state.fse_scratch,
    )?;
    at += n;
    state.tables_valid = true;
    state.table_work = state
        .table_work
        .saturating_add(w_ll)
        .saturating_add(w_of)
        .saturating_add(w_ml);
    let [ll, of, ml] = &state.tables;

    // Decode every sequence first, checking each against the literals,
    // the block maximum and the window; then execute them.
    let mut bits = Backward::new(&src[at..])?;
    let ls = bits.read(ll.log) as usize;
    let os = bits.read(of.log) as usize;
    let ms = bits.read(ml.log) as usize;
    let lits_len = state.lits_len;
    let seqs = &mut state.seqs;
    seqs.clear();
    // Reserve only a modest prefix up front; invalid streams that fail early
    // must not force an upfront allocation for the entire declared count.
    seqs.reserve(count.min(1024));
    let mut dec = Decoding {
        states: [ls, os, ms],
        reps: state.reps,
        lit_at: 0,
        out: 0,
    };
    let limits = (lits_len, block_max, reach);
    let mut i = 0;
    // Two refills a sequence at most: while they both leave 57 bits, the
    // reads go unchecked (all but the last sequence, which reads no states).
    while i + 1 < count && bits.far_from_start(2) {
        seqs.push(dec.next::<true>([ll, of, ml], &mut bits, true, limits)?);
        i += 1;
    }
    while i < count {
        seqs.push(dec.next::<false>([ll, of, ml], &mut bits, i + 1 < count, limits)?);
        i += 1;
    }
    state.reps = dec.reps;
    let (lit_at, out) = (dec.lit_at, dec.out);
    if !bits.finished() {
        return Err(Error::Corrupt("sequences stream not used up exactly"));
    }
    let rest = lits_len - lit_at;
    if out + rest > block_max {
        return Err(Error::Corrupt("block larger than the block maximum"));
    }
    execute(hist, &state.literals, lits_len, &state.seqs, out + rest);
    Ok(())
}

/// The low `n` bits (n < 32), by `n`.
const MASK: [u64; 32] = {
    let mut m = [0u64; 32];
    let mut n = 0;
    while n < 32 {
        m[n] = (1 << n) - 1;
        n += 1;
    }
    m
};

/// The state of decoding a block's sequences.
struct Decoding {
    /// LL, OF and ML states.
    states: [usize; 3],
    reps: [usize; 3],
    /// Literals used so far.
    lit_at: usize,
    /// Output so far.
    out: usize,
}

impl Decoding {
    /// The next sequence, checked against the literals (`limits.0`), the
    /// block maximum and the window. `FAST`: the stream is far enough from
    /// its start for unchecked reads ([`Backward::far_from_start`]).
    #[inline(always)]
    fn next<const FAST: bool>(
        &mut self,
        [llt, oft, mlt]: [&SeqTable; 3],
        bits: &mut Backward<'_>,
        more: bool,
        (lits_len, block_max, reach): (usize, usize, Reach),
    ) -> Result<(u32, u32, usize), Error> {
        let l = llt.cells[self.states[0]];
        let o = oft.cells[self.states[1]];
        let m = mlt.cells[self.states[2]];
        let (of_value, match_len, lit_len);
        if FAST {
            // Far from the stream's start, and not the last sequence.
            bits.refill_fast();
            let (oe, me, le) = (u32::from(o.extra), u32::from(m.extra), u32::from(l.extra));
            let (lb, mb, ob) = (u32::from(l.bits), u32::from(m.bits), u32::from(o.bits));
            let total = oe + me + le + lb + mb + ob;
            if total <= 56 {
                // All six fields (they follow one another) in one read,
                // then apart: fewer variable shifts, which x86-64 without
                // BMI2 makes slow (7 bits at most were left read).
                let v = bits.read_fast(total);
                let mut r = total - oe;
                of_value = o.base as u64 + (v >> r);
                r -= me;
                match_len = m.base as usize + (v >> r & MASK[me as usize & 31]) as usize;
                r -= le;
                lit_len = l.base as usize + (v >> r & MASK[le as usize & 31]) as usize;
                r -= lb;
                self.states[0] = l.next as usize + (v >> r & MASK[lb as usize & 31]) as usize;
                r -= mb;
                self.states[2] = m.next as usize + (v >> r & MASK[mb as usize & 31]) as usize;
                self.states[1] = o.next as usize + (v & MASK[ob as usize & 31]) as usize;
            } else {
                // At most 31 + 16 bits, then a refill for the rest (16 +
                // 3 × 9), as libzstd's check.
                of_value = o.base as u64 + bits.read_fast(oe);
                match_len = m.base as usize + bits.read_fast(me) as usize;
                bits.refill_fast();
                lit_len = l.base as usize + bits.read_fast(le) as usize;
                self.states[0] = l.next as usize + bits.read_fast(lb) as usize;
                self.states[2] = m.next as usize + bits.read_fast(mb) as usize;
                self.states[1] = o.next as usize + bits.read_fast(ob) as usize;
            }
        } else {
            of_value = o.base as u64 + bits.read(o.extra as u32);
            match_len = m.base as usize + bits.read(m.extra as u32) as usize;
            lit_len = l.base as usize + bits.read(l.extra as u32) as usize;
            if more {
                self.states[0] = l.next as usize + bits.read(l.bits as u32) as usize;
                self.states[2] = m.next as usize + bits.read(m.bits as u32) as usize;
                self.states[1] = o.next as usize + bits.read(o.bits as u32) as usize;
            }
        }
        let reps = &mut self.reps;
        let offset = if of_value > 3 {
            let o = (of_value - 3) as usize;
            reps[2] = reps[1];
            reps[1] = reps[0];
            reps[0] = o;
            o
        } else {
            let idx = of_value as usize + usize::from(lit_len == 0);
            match idx {
                1 => reps[0],
                2 => {
                    reps.swap(0, 1);
                    reps[0]
                }
                3 => {
                    let o = reps[2];
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = o;
                    o
                }
                _ => {
                    let o = reps[0].wrapping_sub(1);
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = o;
                    o
                }
            }
        };
        self.lit_at = self
            .lit_at
            .checked_add(lit_len)
            .filter(|&e| e <= lits_len)
            .ok_or(Error::Corrupt(
                "sequence takes more literals than there are",
            ))?;
        if self.out + lit_len + match_len > block_max {
            return Err(Error::Corrupt("block larger than the block maximum"));
        }
        self.out += lit_len;
        let produced = reach.produced + self.out as u64;
        if offset == 0 || offset as u64 > produced.min(reach.window) {
            return Err(Error::Corrupt("match offset before the window"));
        }
        self.out += match_len;
        Ok((lit_len as u32, match_len as u32, offset))
    }
}

/// Slack after the output and the literals, so that copies may go in
/// whole 16-byte chunks past their end.
const SLACK: usize = 32;

/// Appends the block's output (`total` bytes): each sequence's literals,
/// then its match, then the literals left (`lits_len` of them in `lits`,
/// then `SLACK` bytes). The sequences were checked.
fn execute(
    hist: &mut Vec<u8>,
    lits: &[u8],
    lits_len: usize,
    seqs: &[(u32, u32, usize)],
    total: usize,
) {
    let start = hist.len();
    hist.resize(start + total + SLACK, 0);
    let mut op = start;
    let mut lp = 0;
    for &(ll, ml, off) in seqs {
        let (ll, ml) = (ll as usize, ml as usize);
        let mut i = 0;
        while i < ll {
            hist[op + i..op + i + 16].copy_from_slice(&lits[lp + i..lp + i + 16]);
            i += 16;
        }
        op += ll;
        lp += ll;
        copy_match(hist, op, off, ml);
        op += ml;
    }
    let rest = lits_len - lp;
    hist[op..op + rest].copy_from_slice(&lits[lp..lits_len]);
    hist.truncate(op + rest);
}

/// Writes `len` bytes at `op` copied from `offset` back, overlapping as
/// LZ77 does (a short offset repeats its bytes), in whole chunks that may
/// write past `op + len` (into the slack, or what comes next).
#[inline(always)]
fn copy_match(out: &mut [u8], op: usize, offset: usize, len: usize) {
    let end = op + len;
    let mut dst = op;
    if offset >= 16 {
        while dst < end {
            out.copy_within(dst - offset..dst - offset + 16, dst);
            dst += 16;
        }
    } else if offset >= 8 {
        while dst < end {
            out.copy_within(dst - offset..dst - offset + 8, dst);
            dst += 8;
        }
    } else {
        // A period under 8 bytes: lay its first repetitions byte by byte,
        // then copy 8 at a time from a whole number of periods back.
        let far = offset * 8usize.div_ceil(offset);
        let first = (far - offset).min(len);
        for d in dst..dst + first {
            out[d] = out[d - offset];
        }
        dst += first;
        while dst < end {
            out.copy_within(dst - far..dst - far + 8, dst);
            dst += 8;
        }
    }
}
