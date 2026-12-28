//! Compressed blocks (RFC 8878 §3.1.1.3): the literals section, the
//! sequences section, and executing the sequences into the frame's history.

use super::Error;
use super::bits::Backward;
use super::fse::{LL_DEFAULT, ML_DEFAULT, OF_DEFAULT, Table as FseTable, read_ncount};
use super::huffman::{Table as HufTable, read_table};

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

/// What a frame carries from block to block: the last Huffman table and
/// sequence tables (for the repeat modes), and the repeat offsets.
pub(super) struct FrameState {
    huffman: Option<HufTable>,
    tables: Option<[FseTable; 3]>,
    pub(super) reps: [usize; 3],
    literals: Vec<u8>,
}

impl FrameState {
    pub(super) fn new() -> Self {
        Self {
            huffman: None,
            tables: None,
            reps: [1, 4, 8],
            literals: Vec::new(),
        }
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
    state.literals.clear();
    match kind {
        // Raw and RLE.
        0 | 1 => {
            let (header, size) = match format {
                0 | 2 => (1, (b0 >> 3) as usize),
                1 => {
                    if kind == 1 && src.len() < 3 {
                        return Err(Error::Corrupt("RLE literals header past the block"));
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
                state.literals.extend_from_slice(body);
                Ok(header + size)
            } else {
                let &b = src
                    .get(header)
                    .ok_or(Error::Corrupt("RLE literals past the block"))?;
                state.literals.resize(size, b);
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
                let (table, used) = read_table(body)?;
                state.huffman = Some(table);
                &body[used..]
            } else {
                if state.huffman.is_none() {
                    return Err(Error::Corrupt("treeless literals without a previous tree"));
                }
                body
            };
            let table = state.huffman.as_ref().expect("set above");
            let mut lits = std::mem::take(&mut state.literals);
            let res = table.decode(streams, size, four, &mut lits);
            state.literals = lits;
            res?;
            Ok(header + csize)
        }
    }
}

/// Builds or keeps one sequence table by its mode; the bytes it took.
fn table_for(
    mode: u8,
    src: &[u8],
    default: (&[i16], u32),
    max_symbol: usize,
    max_log: u32,
    previous: Option<&FseTable>,
) -> Result<(FseTable, usize), Error> {
    match mode {
        0 => Ok((FseTable::build(default.0, default.1)?, 0)),
        1 => {
            let &s = src
                .first()
                .ok_or(Error::Corrupt("RLE sequence code past the block"))?;
            if s as usize > max_symbol {
                return Err(Error::Corrupt("RLE sequence code out of range"));
            }
            Ok((FseTable::rle(s), 1))
        }
        2 => {
            let (norm, log, used) = read_ncount(src, max_symbol, max_log)?;
            Ok((FseTable::build(&norm, log)?, used))
        }
        _ => match previous {
            Some(t) => Ok((t.clone(), 0)),
            None => Err(Error::Corrupt(
                "repeat sequence table without a previous one",
            )),
        },
    }
}

fn sequences(
    src: &[u8],
    state: &mut FrameState,
    hist: &mut Vec<u8>,
    reach: Reach,
    block_max: usize,
) -> Result<(), Error> {
    let start_len = hist.len();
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
        if state.literals.len() > block_max {
            return Err(Error::Corrupt("block larger than the block maximum"));
        }
        hist.extend_from_slice(&state.literals);
        return Ok(());
    }
    let &modes = src
        .get(at)
        .ok_or(Error::Corrupt("sequence modes past the block"))?;
    at += 1;
    if modes & 3 != 0 {
        return Err(Error::Corrupt("reserved sequence mode bits set"));
    }
    let prev = state.tables.as_ref();
    let (ll, n) = table_for(
        modes >> 6,
        &src[at..],
        (&LL_DEFAULT, 6),
        MAX_LL,
        9,
        prev.map(|t| &t[0]),
    )?;
    at += n;
    let (of, n) = table_for(
        (modes >> 4) & 3,
        &src[at..],
        (&OF_DEFAULT, 5),
        MAX_OF,
        8,
        prev.map(|t| &t[1]),
    )?;
    at += n;
    let (ml, n) = table_for(
        (modes >> 2) & 3,
        &src[at..],
        (&ML_DEFAULT, 6),
        MAX_ML,
        9,
        prev.map(|t| &t[2]),
    )?;
    at += n;
    let tables = state.tables.insert([ll, of, ml]);
    let [ll, of, ml] = &*tables;

    let mut bits = Backward::new(&src[at..])?;
    let mut ls = bits.read(ll.log) as usize;
    let mut os = bits.read(of.log) as usize;
    let mut ms = bits.read(ml.log) as usize;
    let lits = &state.literals;
    let mut lit_at = 0usize;
    let reps = &mut state.reps;
    for i in 0..count {
        let lc = ll.cells[ls];
        let oc = of.cells[os];
        let mc = ml.cells[ms];
        let ll_code = lc.symbol as usize;
        let ml_code = mc.symbol as usize;
        let of_code = oc.symbol as u32;
        let of_value = (1u64 << of_code) + bits.read(of_code);
        let match_len = ML_BASE[ml_code] as usize + bits.read(ML_BITS[ml_code] as u32) as usize;
        let lit_len = LL_BASE[ll_code] as usize + bits.read(LL_BITS[ll_code] as u32) as usize;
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
        if i + 1 < count {
            ls = lc.base as usize + bits.read(lc.bits as u32) as usize;
            ms = mc.base as usize + bits.read(mc.bits as u32) as usize;
            os = oc.base as usize + bits.read(oc.bits as u32) as usize;
        }
        // Execute: literals, then the match.
        let lit_end = lit_at
            .checked_add(lit_len)
            .filter(|&e| e <= lits.len())
            .ok_or(Error::Corrupt(
                "sequence takes more literals than there are",
            ))?;
        if hist.len() - start_len + lit_len + match_len > block_max {
            return Err(Error::Corrupt("block larger than the block maximum"));
        }
        hist.extend_from_slice(&lits[lit_at..lit_end]);
        lit_at = lit_end;
        let produced = reach.produced + (hist.len() - start_len) as u64;
        if offset == 0 || offset as u64 > produced.min(reach.window) {
            return Err(Error::Corrupt("match offset before the window"));
        }
        copy_match(hist, offset, match_len);
    }
    if !bits.finished() {
        return Err(Error::Corrupt("sequences stream not used up exactly"));
    }
    let rest = &lits[lit_at..];
    if hist.len() - start_len + rest.len() > block_max {
        return Err(Error::Corrupt("block larger than the block maximum"));
    }
    hist.extend_from_slice(rest);
    Ok(())
}

/// Appends `len` bytes copied from `offset` back, overlapping as LZ77 does
/// (a short offset repeats its bytes).
#[inline]
fn copy_match(hist: &mut Vec<u8>, offset: usize, len: usize) {
    let start = hist.len() - offset;
    if offset >= len {
        hist.extend_from_within(start..start + len);
        return;
    }
    let mut copied = 0;
    while copied < len {
        let chunk = (len - copied).min(hist.len() - (start + copied));
        hist.extend_from_within(start + copied..start + copied + chunk);
        copied += chunk;
    }
}
