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
    /// Indexed by the next `MAX_LOG` bits: the one or two symbols whose
    /// codes fit in them (as libzstd's `HUF_DEltX2`). Built from `cells`
    /// when a block's literals are worth it, at most once a tree.
    pairs: Option<Box<[Pair; CELLS]>>,
    has_pairs: bool,
}

/// A double-symbol cell, from the low byte: the symbols (the second one
/// meaningless when there is one), the bits their codes take, and how many
/// there are.
type Pair = u32;

fn pair(first: u8, second: u8, bits: u8, count: u8) -> Pair {
    u32::from_le_bytes([first, second, bits, count])
}

/// Literals from which double-symbol decoding pays for building its table
/// (4096 cells): two symbols a lookup when their codes take 12 bits at
/// most (libzstd's double-symbol tables take 11, too few for two of the
/// 6-bit codes of 64 even symbols), so half the dependent lookups. A block
/// this large has at least 1 KiB of streams (a bit a literal), so the
/// build is well inside the table-work budget it is charged to.
const PAIR_FROM: usize = 8192;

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
        pairs: None,
        has_pairs: false,
    });
    table.log = log;
    table.has_pairs = false;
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

    /// Builds the double-symbol cells; returns the work done (cells
    /// written and read). In the single-symbol table each symbol's cells
    /// are a run, the longest codes first; a first symbol's cells here are
    /// its run (in `MAX_LOG` bits), within which the bits after its code
    /// pick what follows, the same for every first symbol of that code
    /// length: a row, built once a length and copied for the next symbol
    /// of that length (whose run comes right after), the first symbol added.
    fn build_pairs(&mut self) -> u64 {
        let log = self.log;
        let scale = MAX_LOG - log;
        let cells = &*self.cells;
        let pairs = self
            .pairs
            .get_or_insert_with(|| vec![0; CELLS].try_into().expect("CELLS cells"));
        let mut row_len = 0;
        let mut i = 0;
        let mut work = 0u64;
        while i < 1 << log {
            let (s1, n1) = cells[i];
            // Codes are 1 to `log` bits long (a complete tree).
            let len = CELLS >> n1;
            let at = i << scale;
            let (done, run) = pairs.split_at_mut(at);
            let run = &mut run[..len];
            if len == row_len {
                for (p, &q) in run.iter_mut().zip(&done[at - len..]) {
                    *p = (q & !0xFF) | s1 as Pair;
                }
            } else {
                for (j, p) in run.iter_mut().enumerate() {
                    let (s2, n2) = cells[((j << n1) >> scale) & (CELLS - 1)];
                    *p = if n1 + n2 <= MAX_LOG as u8 {
                        pair(s1, s2, n1 + n2, 2)
                    } else {
                        pair(s1, 0, n1, 1)
                    };
                }
                row_len = len;
            }
            work += len as u64 + 1;
            i += 1 << (log - n1 as u32);
        }
        self.has_pairs = true;
        work
    }

    /// The literals of a block: `n` symbols from one stream or four, into
    /// `out` (replacing what it held); returns the table work done (the
    /// double-symbol cells, when built). `&mut`: they may be.
    pub(super) fn decode(
        &mut self,
        src: &[u8],
        n: usize,
        four: bool,
        out: &mut Vec<u8>,
    ) -> Result<u64, Error> {
        out.clear();
        out.resize(n, 0);
        if !four {
            let mut bits = Backward::new(src)?;
            self.finish_stream(&mut bits, out, 0)?;
            return Ok(0);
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
        let mut at = [0; 4];
        let mut work = 0;
        if streams.iter().all(|s| s.len() >= 16) {
            for (f, s) in fast.iter_mut().zip(streams) {
                *f = Fast::new(s).map_err(unmarked)?;
            }
            let outs = [&mut *o1, &mut *o2, &mut *o3, &mut *o4];
            at = if n >= PAIR_FROM {
                if !self.has_pairs {
                    work = self.build_pairs();
                }
                self.pairs_loop(streams, outs, &mut fast)
            } else if self.log == MAX_LOG {
                [self.fast_loop::<4>(MAX_LOG, streams, outs, &mut fast); 4]
            } else if self.log == 11 {
                // The usual log (encoders stay at 11): a constant shift.
                [self.fast_loop::<5>(11, streams, outs, &mut fast); 4]
            } else {
                [self.fast_loop::<5>(self.log, streams, outs, &mut fast); 4]
            };
        }
        let mut bits = [
            fast[0].resume(s1)?,
            fast[1].resume(s2)?,
            fast[2].resume(s3)?,
            fast[3].resume(s4)?,
        ];
        let [b1, b2, b3, b4] = &mut bits;
        self.finish_stream(b1, o1, at[0])?;
        self.finish_stream(b2, o2, at[1])?;
        self.finish_stream(b3, o3, at[2])?;
        self.finish_stream(b4, o4, at[3])?;
        Ok(work)
    }

    /// The four streams interleaved (independent work for the CPU to
    /// overlap), `N` symbols each a reload, `log` bits a lookup (the
    /// table's log; `N * log` <= 55), while every stream has 8 bytes below
    /// its container and its output room for `N` more (the last segment
    /// is the shortest): the symbols written to each output.
    #[inline(always)]
    fn fast_loop<const N: usize>(
        &self,
        log: u32,
        [s1, s2, s3, s4]: [&[u8]; 4],
        [o1, o2, o3, o4]: [&mut [u8]; 4],
        fast: &mut [Fast; 4],
    ) -> usize {
        debug_assert!(N as u32 * log <= 55);
        let shift = 64 - log;
        let cells = &*self.cells;
        let [mut f1, mut f2, mut f3, mut f4] = *fast;
        let mut at = 0;
        loop {
            // A reload moves a container down at most 7 bytes (55 bits and
            // the 7 left over), so this many rounds keep every `ip` >= 8
            // before each, unchecked (as libzstd's fast loop).
            let ip = f1.ip.min(f2.ip).min(f3.ip).min(f4.ip);
            if ip < 8 {
                break;
            }
            let rounds = ((ip - 8) / 7 + 1).min((o4.len() - at) / N);
            if rounds == 0 {
                break;
            }
            let end = at + rounds * N;
            let chunks = o1[at..end]
                .as_chunks_mut::<N>()
                .0
                .iter_mut()
                .zip(o2[at..end].as_chunks_mut::<N>().0)
                .zip(o3[at..end].as_chunks_mut::<N>().0)
                .zip(o4[at..end].as_chunks_mut::<N>().0);
            for (((c1, c2), c3), c4) in chunks {
                for k in 0..N {
                    c1[k] = f1.symbol(cells, shift);
                    c2[k] = f2.symbol(cells, shift);
                    c3[k] = f3.symbol(cells, shift);
                    c4[k] = f4.symbol(cells, shift);
                }
                f1.reload(s1);
                f2.reload(s2);
                f3.reload(s3);
                f4.reload(s4);
            }
            at = end;
        }
        *fast = [f1, f2, f3, f4];
        at
    }

    /// As [`Table::fast_loop`] with double-symbol cells (libzstd's
    /// `HUF_decompress4X2`, wider): four lookups a reload (4 × 12 bits),
    /// each one or two symbols, while every output has room for ten more
    /// (so that no lookup decodes past its segment's last symbol). The
    /// symbols written to each output.
    fn pairs_loop(
        &self,
        [s1, s2, s3, s4]: [&[u8]; 4],
        [o1, o2, o3, o4]: [&mut [u8]; 4],
        fast: &mut [Fast; 4],
    ) -> [usize; 4] {
        let pairs = self.pairs.as_deref().expect("pairs built");
        let [mut f1, mut f2, mut f3, mut f4] = *fast;
        let [mut p1, mut p2, mut p3, mut p4] = [0usize; 4];
        /// A round's output: up to 8 symbols, each write 2 bytes, at an
        /// offset kept under 8 (so the writes need no check).
        type Window = [u8; 10];
        #[inline(always)]
        fn step(f: &mut Fast, pairs: &[Pair; CELLS], w: &mut Window, k: &mut usize) {
            let c = pairs[(f.bits >> (64 - MAX_LOG)) as usize];
            f.bits <<= (c >> 16) & 0xFF;
            let at = *k & 7;
            w[at..at + 2].copy_from_slice(&(c as u16).to_le_bytes());
            *k += (c >> 24) as usize;
        }
        #[inline(always)]
        fn window(out: &mut [u8], at: usize) -> &mut Window {
            (&mut out[at..at + 10]).try_into().expect("10 bytes")
        }
        loop {
            let ip = f1.ip.min(f2.ip).min(f3.ip).min(f4.ip);
            if ip < 8 {
                break;
            }
            let room = (o1.len() - p1)
                .min(o2.len() - p2)
                .min(o3.len() - p3)
                .min(o4.len() - p4);
            // 48 bits a round: a reload moves a container down 7 bytes at most.
            let rounds = ((ip - 8) / 7 + 1).min(room.saturating_sub(2) / 8);
            if rounds == 0 {
                break;
            }
            for _ in 0..rounds {
                let (w1, w2) = (window(o1, p1), window(o2, p2));
                let (w3, w4) = (window(o3, p3), window(o4, p4));
                let mut k = [0usize; 4];
                for _ in 0..4 {
                    step(&mut f1, pairs, w1, &mut k[0]);
                    step(&mut f2, pairs, w2, &mut k[1]);
                    step(&mut f3, pairs, w3, &mut k[2]);
                    step(&mut f4, pairs, w4, &mut k[3]);
                }
                p1 += k[0];
                p2 += k[1];
                p3 += k[2];
                p4 += k[3];
                f1.reload(s1);
                f2.reload(s2);
                f3.reload(s3);
                f4.reload(s4);
            }
        }
        *fast = [f1, f2, f3, f4];
        [p1, p2, p3, p4]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trees from random weights (direct representation), the double-symbol
    /// cells against their definition: the first code in the index's bits,
    /// then the next if it fits in the rest.
    #[test]
    fn pairs_are_the_codes_that_fit() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut slot = None;
        let mut scratch = Vec::new();
        let mut built = 0;
        while built < 300 {
            let count = 2 + (rand() % 120) as usize;
            let top = 1 + (rand() % 12) as u8;
            let mut src = vec![127 + count as u8];
            for _ in 0..count.div_ceil(2) {
                let w = |r: u64| {
                    if r % 3 == 0 {
                        0
                    } else {
                        (r % top as u64) as u8 + 1
                    }
                };
                src.push(w(rand()) << 4 | w(rand()));
            }
            if read_table_into(&src, &mut slot, &mut scratch).is_err() {
                continue;
            }
            built += 1;
            let table = slot.as_mut().expect("built");
            let work = table.build_pairs();
            assert!(work <= 2 * CELLS as u64, "work {work}");
            let scale = MAX_LOG - table.log;
            let cells = &table.cells;
            let cell = |i: usize| cells[(i & (CELLS - 1)) >> scale];
            for (i, &got) in table.pairs.as_deref().expect("built").iter().enumerate() {
                let (s1, n1) = cell(i);
                let (s2, n2) = cell(i << n1);
                let want = if n1 + n2 <= MAX_LOG as u8 {
                    pair(s1, s2, n1 + n2, 2)
                } else {
                    pair(s1, 0, n1, 1)
                };
                let mask = if want >> 24 == 2 {
                    u32::MAX
                } else {
                    0xFFFF_00FF
                };
                assert_eq!(got & mask, want, "index {i} of {src:?}");
            }
        }
    }
}
