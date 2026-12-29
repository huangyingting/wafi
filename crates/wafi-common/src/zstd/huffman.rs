//! Huffman-coded literals (RFC 8878 §4.2): the tree description (weights,
//! direct or FSE-compressed), the decoding table, and one or four streams.

use super::Error;
use super::bits::{Backward, load};
use super::fse::{Cell as FseCell, Table as FseTable, read_ncount_into};

/// The longest code libzstd decodes (its table capacity); the format's
/// encoders stay at 11.
const MAX_LOG: u32 = 12;

/// Cells a table has room for: `1 << MAX_LOG`, so that an index masked to
/// it needs no bounds check.
const CELLS: usize = 1 << MAX_LOG;

#[derive(Clone, Debug)]
pub(super) struct Table {
    pub(super) log: u32,
    /// Indexed by the next `log` bits: (symbol, code length).
    cells: Box<[(u8, u8); CELLS]>,
}

/// Reads a Huffman tree description at the start of `src` into `slot`
/// (reusing its heap table buffer across blocks and concatenated frames),
/// returning `(bytes_read, table_cells_written)`. As libzstd's `HUF_readStats`.
pub(super) fn read_table_into(
    src: &[u8],
    slot: &mut Option<Table>,
    fse_scratch: &mut Vec<FseCell>,
) -> Result<(usize, u64), Error> {
    let &header = src.first().ok_or(Error::Corrupt("missing Huffman tree"))?;
    let mut weights = [0u8; 256];
    let (count, used, fse_work) = if header >= 128 {
        let count = header as usize - 127;
        let bytes = count.div_ceil(2);
        if bytes + 1 > src.len() {
            return Err(Error::Corrupt("Huffman weights past the section"));
        }
        for i in 0..count {
            let b = src[1 + i / 2];
            weights[i] = if i % 2 == 0 { b >> 4 } else { b & 15 };
        }
        (count, bytes + 1, 0u64)
    } else {
        let size = header as usize;
        if size + 1 > src.len() {
            return Err(Error::Corrupt("Huffman weights past the section"));
        }
        let (count, work) = fse_weights(&src[1..1 + size], &mut weights, fse_scratch)?;
        (count, size + 1, work)
    };
    // The last weight is implied: what makes the total a power of two.
    let mut rank = [0u32; MAX_LOG as usize + 1];
    let mut total = 0u32;
    for &w in &weights[..count] {
        if w as u32 > MAX_LOG {
            return Err(Error::Corrupt("Huffman weight too large"));
        }
        rank[w as usize] += 1;
        total += (1 << w) >> 1;
    }
    if total == 0 {
        return Err(Error::Corrupt("Huffman weights all zero"));
    }
    let log = 32 - total.leading_zeros();
    if log > MAX_LOG {
        return Err(Error::Corrupt("Huffman codes too long"));
    }
    let rest = (1u32 << log) - total;
    if !rest.is_power_of_two() {
        return Err(Error::Corrupt("Huffman weights do not complete a tree"));
    }
    let last = rest.trailing_zeros() + 1;
    weights[count] = last as u8;
    rank[last as usize] += 1;
    if rank[1] < 2 || rank[1] & 1 != 0 {
        return Err(Error::Corrupt(
            "Huffman tree with an odd number of longest codes",
        ));
    }
    let symbols = count + 1;
    // Cells by weight, lightest (longest code) first, symbols in order.
    // Every cell in `0..(1 << log)` is overwritten below because the tree is
    // complete, so reusing `slot`'s buffer needs no 8 KiB zero-fill.
    let mut start = [0u32; MAX_LOG as usize + 2];
    let mut next = 0u32;
    for w in 1..=log as usize {
        start[w] = next;
        next += rank[w] << (w - 1);
    }
    let table = slot.get_or_insert_with(|| Table {
        log,
        cells: Box::new([(0u8, 0u8); CELLS]),
    });
    table.log = log;
    for (s, &w) in weights[..symbols].iter().enumerate() {
        if w == 0 {
            continue;
        }
        let len = (1u32 << w) >> 1;
        let bits = (log + 1 - w as u32) as u8;
        let from = start[w as usize] as usize;
        for c in &mut table.cells[from..from + len as usize] {
            *c = (s as u8, bits);
        }
        start[w as usize] += len;
    }
    // Charge table cells plus fixed/linear work (`weights` zeroing + rank/fill loops + FSE weights).
    let work = (1u64 << log)
        .saturating_add(256)
        .saturating_add(count as u64)
        .saturating_add(fse_work);
    Ok((used, work))
}

/// Errors of one of four Huffman streams: the start marker is named, as it
/// is a deliberate difference (libzstd's fast loop does not check it).
fn unmarked(e: Error) -> Error {
    match e {
        Error::Corrupt("bitstream without its start marker") => {
            Error::Corrupt("Huffman stream without its start marker")
        }
        e => e,
    }
}

/// A Huffman stream in the fast loop (as libzstd's): the container shifted
/// as bits are read, a sentinel bit below its last bit counting them.
#[derive(Clone, Copy, Default)]
struct Fast {
    /// Where the container was loaded from (0: not started).
    ip: usize,
    bits: u64,
}

impl Fast {
    /// `data` has 8 bytes at least.
    fn new(data: &[u8]) -> Result<Self, Error> {
        let padding = Backward::padding(data)?;
        let ip = data.len() - 8;
        Ok(Self {
            ip,
            bits: (load(data, ip) | 1) << padding,
        })
    }

    #[inline(always)]
    fn symbol(&mut self, cells: &[(u8, u8); CELLS], shift: u32) -> u8 {
        let (s, len) = cells[(self.bits >> shift) as usize & (CELLS - 1)];
        self.bits <<= len;
        s
    }

    /// Moves the container down by the whole bytes read (`ip` >= 8, and
    /// fewer than 64 bits read).
    #[inline(always)]
    fn reload(&mut self, data: &[u8]) {
        let read = self.bits.trailing_zeros();
        self.ip -= (read >> 3) as usize;
        self.bits = (load(data, self.ip) | 1) << (read & 7);
    }

    /// The general reader at this position (or at the start of `data` when
    /// the fast loop did not run).
    fn resume<'a>(&self, data: &'a [u8]) -> Result<Backward<'a>, Error> {
        if self.bits == 0 {
            return Backward::new(data).map_err(unmarked);
        }
        Ok(Backward::resume(data, self.ip, self.bits.trailing_zeros()))
    }
}

/// FSE-compressed weights: two interleaved states over one backward
/// stream, as libzstd's `FSE_decompress_usingDTable` (at most 255 out).
fn fse_weights(
    src: &[u8],
    out: &mut [u8; 256],
    scratch: &mut Vec<FseCell>,
) -> Result<(usize, u64), Error> {
    let mut norm = [0i16; 256];
    let (n_sym, log, used) = read_ncount_into(src, 255, 6, &mut norm)?;
    FseTable::build_into(&norm[..n_sym], log, scratch)?;
    let mut bits = Backward::new(&src[used..])?;
    let mut s1 = bits.read(log) as usize;
    let mut s2 = bits.read(log) as usize;
    if bits.overflowed() {
        return Err(Error::Corrupt("Huffman weight stream too short"));
    }
    const CAP: usize = 255;
    let mut n = 0usize;
    loop {
        if n > CAP - 2 {
            return Err(Error::Corrupt("too many Huffman weights"));
        }
        let c = scratch[s1];
        out[n] = c.symbol;
        n += 1;
        s1 = c.base as usize + bits.read(c.bits as u32) as usize;
        if bits.overflowed() {
            out[n] = scratch[s2].symbol;
            n += 1;
            break;
        }
        if n > CAP - 2 {
            return Err(Error::Corrupt("too many Huffman weights"));
        }
        let c = scratch[s2];
        out[n] = c.symbol;
        n += 1;
        s2 = c.base as usize + bits.read(c.bits as u32) as usize;
        if bits.overflowed() {
            out[n] = scratch[s1].symbol;
            n += 1;
            break;
        }
    }
    // Charge FSE table cells plus fixed `norm`/`next` zeroing and per-weight decode loop.
    let work = (1u64 << log).saturating_add(256).saturating_add(n as u64);
    Ok((n, work))
}

impl Table {
    /// One symbol from `bits`, which holds at least `log` more bits.
    #[inline(always)]
    fn symbol(&self, bits: &mut Backward<'_>) -> u8 {
        let (s, len) = self.cells[bits.peek_fast(self.log) as usize & (CELLS - 1)];
        bits.consume(len as u32);
        s
    }

    /// The rest of a stream's symbols into `out`, from `at`; then the stream
    /// must be used up exactly.
    fn finish_stream(
        &self,
        bits: &mut Backward<'_>,
        out: &mut [u8],
        mut at: usize,
    ) -> Result<(), Error> {
        // Four symbols a refill (4 × 12 bits) while 57 bits are at hand.
        while at + 4 <= out.len() && bits.far_from_start(1) {
            bits.refill();
            for o in &mut out[at..at + 4] {
                *o = self.symbol(bits);
            }
            at += 4;
        }
        for o in &mut out[at..] {
            bits.ensure(self.log);
            let (s, len) = self.cells[bits.peek(self.log) as usize & (CELLS - 1)];
            *o = s;
            bits.consume(len as u32);
        }
        if !bits.finished() {
            return Err(Error::Corrupt("Huffman stream not used up exactly"));
        }
        Ok(())
    }

    /// The literals of a block: `n` symbols from one stream or four, into
    /// `out` (replacing what it held).
    pub(super) fn decode(
        &self,
        src: &[u8],
        n: usize,
        four: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        out.clear();
        out.resize(n, 0);
        if !four {
            let mut bits = Backward::new(src)?;
            return self.finish_stream(&mut bits, out, 0);
        }
        if src.len() < 10 {
            return Err(Error::Corrupt("four Huffman streams in under 10 bytes"));
        }
        let l1 = u16::from_le_bytes([src[0], src[1]]) as usize;
        let l2 = u16::from_le_bytes([src[2], src[3]]) as usize;
        let l3 = u16::from_le_bytes([src[4], src[5]]) as usize;
        let used = 6 + l1 + l2 + l3;
        if used > src.len() {
            return Err(Error::Corrupt("Huffman jump table past the literals"));
        }
        let segment = n.div_ceil(4);
        if 3 * segment > n {
            return Err(Error::Corrupt("too few literals for four streams"));
        }
        let (s1, rest) = src[6..].split_at(l1);
        let (s2, rest) = rest.split_at(l2);
        let (s3, s4) = rest.split_at(l3);
        let (o1, rest) = out.split_at_mut(segment);
        let (o2, rest) = rest.split_at_mut(segment);
        let (o3, o4) = rest.split_at_mut(segment);
        let streams = [s1, s2, s3, s4];
        let mut fast = [Fast::default(); 4];
        let mut at = 0;
        if streams.iter().all(|s| s.len() >= 16) {
            for (f, s) in fast.iter_mut().zip(streams) {
                *f = Fast::new(s).map_err(unmarked)?;
            }
            // The four streams interleaved (independent work for the CPU
            // to overlap), four symbols each a reload, while every stream
            // has 8 bytes below its window and room for four more (the last
            // stream is the shortest).
            let shift = 64 - self.log;
            let cells = &*self.cells;
            let [mut f1, mut f2, mut f3, mut f4] = fast;
            let chunks = o1
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(o2.as_chunks_mut::<4>().0)
                .zip(o3.as_chunks_mut::<4>().0)
                .zip(o4.as_chunks_mut::<4>().0);
            for (((c1, c2), c3), c4) in chunks {
                if f1.ip < 8 || f2.ip < 8 || f3.ip < 8 || f4.ip < 8 {
                    break;
                }
                for k in 0..4 {
                    c1[k] = f1.symbol(cells, shift);
                    c2[k] = f2.symbol(cells, shift);
                    c3[k] = f3.symbol(cells, shift);
                    c4[k] = f4.symbol(cells, shift);
                }
                f1.reload(s1);
                f2.reload(s2);
                f3.reload(s3);
                f4.reload(s4);
                at += 4;
            }
            fast = [f1, f2, f3, f4];
        }
        let mut bits = [
            fast[0].resume(s1)?,
            fast[1].resume(s2)?,
            fast[2].resume(s3)?,
            fast[3].resume(s4)?,
        ];
        let [b1, b2, b3, b4] = &mut bits;
        self.finish_stream(b1, o1, at)?;
        self.finish_stream(b2, o2, at)?;
        self.finish_stream(b3, o3, at)?;
        self.finish_stream(b4, o4, at)
    }
}
