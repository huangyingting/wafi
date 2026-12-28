//! Huffman-coded literals (RFC 8878 §4.2): the tree description (weights,
//! direct or FSE-compressed), the decoding table, and one or four streams.

use super::Error;
use super::bits::Backward;
use super::fse::{Table as FseTable, read_ncount};

/// The longest code libzstd decodes (its table capacity); the format's
/// encoders stay at 11.
const MAX_LOG: u32 = 12;

#[derive(Clone, Debug)]
pub(super) struct Table {
    pub(super) log: u32,
    /// Indexed by the next `log` bits: (symbol, code length).
    cells: Vec<(u8, u8)>,
}

/// Reads a Huffman tree description at the start of `src`: the decoding
/// table and the bytes it took. As libzstd's `HUF_readStats`.
pub(super) fn read_table(src: &[u8]) -> Result<(Table, usize), Error> {
    let &header = src.first().ok_or(Error::Corrupt("missing Huffman tree"))?;
    let mut weights = [0u8; 256];
    let (count, used) = if header >= 128 {
        let count = header as usize - 127;
        let bytes = count.div_ceil(2);
        if bytes + 1 > src.len() {
            return Err(Error::Corrupt("Huffman weights past the section"));
        }
        for i in 0..count {
            let b = src[1 + i / 2];
            weights[i] = if i % 2 == 0 { b >> 4 } else { b & 15 };
        }
        (count, bytes + 1)
    } else {
        let size = header as usize;
        if size + 1 > src.len() {
            return Err(Error::Corrupt("Huffman weights past the section"));
        }
        let count = fse_weights(&src[1..1 + size], &mut weights)?;
        (count, size + 1)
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
    let mut start = [0u32; MAX_LOG as usize + 2];
    let mut next = 0u32;
    for w in 1..=log as usize {
        start[w] = next;
        next += rank[w] << (w - 1);
    }
    let mut cells = vec![(0u8, 0u8); 1 << log];
    for (s, &w) in weights[..symbols].iter().enumerate() {
        if w == 0 {
            continue;
        }
        let len = (1u32 << w) >> 1;
        let bits = (log + 1 - w as u32) as u8;
        let from = start[w as usize] as usize;
        for c in &mut cells[from..from + len as usize] {
            *c = (s as u8, bits);
        }
        start[w as usize] += len;
    }
    Ok((Table { log, cells }, used))
}

/// FSE-compressed weights: two interleaved states over one backward
/// stream, as libzstd's `FSE_decompress_usingDTable` (at most 255 out).
fn fse_weights(src: &[u8], out: &mut [u8; 256]) -> Result<usize, Error> {
    let (norm, log, used) = read_ncount(src, 255, 6)?;
    let table = FseTable::build(&norm, log)?;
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
        let c = table.cells[s1];
        out[n] = c.symbol;
        n += 1;
        s1 = c.base as usize + bits.read(c.bits as u32) as usize;
        if bits.overflowed() {
            out[n] = table.cells[s2].symbol;
            n += 1;
            break;
        }
        if n > CAP - 2 {
            return Err(Error::Corrupt("too many Huffman weights"));
        }
        let c = table.cells[s2];
        out[n] = c.symbol;
        n += 1;
        s2 = c.base as usize + bits.read(c.bits as u32) as usize;
        if bits.overflowed() {
            out[n] = table.cells[s1].symbol;
            n += 1;
            break;
        }
    }
    Ok(n)
}

impl Table {
    /// Decodes `n` symbols of one stream, which they must use up exactly.
    fn decode_stream(&self, src: &[u8], n: usize, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut bits = Backward::new(src)?;
        let log = self.log;
        out.reserve(n);
        for _ in 0..n {
            let (s, len) = self.cells[bits.peek(log) as usize];
            out.push(s);
            bits.consume(len as u32);
        }
        if !bits.finished() {
            return Err(Error::Corrupt("Huffman stream not used up exactly"));
        }
        Ok(())
    }

    /// The literals of a block: `n` symbols from one stream or four.
    pub(super) fn decode(
        &self,
        src: &[u8],
        n: usize,
        four: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if !four {
            return self.decode_stream(src, n, out);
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
        let mut at = 6;
        for (len, count) in [(l1, segment), (l2, segment), (l3, segment)] {
            self.decode_stream(&src[at..at + len], count, out)?;
            at += len;
        }
        self.decode_stream(&src[at..], n - 3 * segment, out)
    }
}
