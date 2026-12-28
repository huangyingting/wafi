//! Finite State Entropy (tANS) tables: reading a table description
//! (normalized counts, RFC 8878 §4.1.1), building the decoding table, and
//! the predefined distributions of the sequence codes.

use super::Error;
use super::bits::Forward;

/// One decoding-table cell: the symbol it emits, then how many bits to
/// read and the base of the next state.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Cell {
    pub(super) symbol: u8,
    pub(super) bits: u8,
    pub(super) base: u16,
}

#[derive(Clone, Debug)]
pub(super) struct Table {
    pub(super) log: u32,
    pub(super) cells: Vec<Cell>,
}

impl Table {
    /// A table of one symbol (the RLE mode): every state emits it, reading
    /// no bits.
    pub(super) fn rle(symbol: u8) -> Self {
        Self {
            log: 0,
            cells: vec![Cell {
                symbol,
                bits: 0,
                base: 0,
            }],
        }
    }

    /// The decoding table of normalized counts `norm` (sum `1 << log`, -1 for
    /// "less than one"), spread as the format defines.
    pub(super) fn build(norm: &[i16], log: u32) -> Result<Self, Error> {
        let size = 1usize << log;
        let mut cells = vec![Cell::default(); size];
        let mut next = vec![0u32; norm.len()];
        let mut high = size - 1;
        for (s, &n) in norm.iter().enumerate() {
            if n == -1 {
                cells[high].symbol = s as u8;
                high = high.wrapping_sub(1);
                next[s] = 1;
            } else {
                next[s] = n.max(0) as u32;
            }
        }
        let mask = size - 1;
        let step = (size >> 1) + (size >> 3) + 3;
        let mut pos = 0usize;
        for (s, &n) in norm.iter().enumerate() {
            for _ in 0..n.max(0) {
                cells[pos].symbol = s as u8;
                pos = (pos + step) & mask;
                while pos > high {
                    pos = (pos + step) & mask;
                }
            }
        }
        if pos != 0 {
            return Err(Error::Corrupt("FSE counts do not fill the table"));
        }
        for cell in &mut cells {
            let s = cell.symbol as usize;
            let state = next[s];
            next[s] += 1;
            let bits = log - (31 - state.leading_zeros());
            cell.bits = bits as u8;
            cell.base = ((state << bits) as usize - size) as u16;
        }
        Ok(Self { log, cells })
    }
}

/// Reads a table description at the start of `src`: the normalized counts
/// of symbols `0..=max_symbol`, the accuracy log, and the bytes it took.
/// As libzstd's `FSE_readNCount`, which defines what is accepted.
pub(super) fn read_ncount(
    src: &[u8],
    max_symbol: usize,
    max_log: u32,
) -> Result<(Vec<i16>, u32, usize), Error> {
    let mut r = Forward::new(src);
    let log = r.peek(4) + 5;
    r.skip(4);
    if log > 15 || log > max_log {
        return Err(Error::Corrupt("FSE accuracy log too large"));
    }
    let max_sv1 = max_symbol + 1;
    let mut norm = vec![0i16; max_sv1];
    let mut remaining: i32 = (1 << log) + 1;
    let mut threshold: i32 = 1 << log;
    let mut nb_bits: u32 = log + 1;
    let mut charnum = 0usize;
    let mut previous0 = false;
    loop {
        if previous0 {
            // Runs of zero-probability symbols: 2-bit repeat codes, each
            // 0b11 adding three and asking for another.
            loop {
                let v = r.peek(2) as usize;
                r.skip(2);
                if v == 3 {
                    charnum += 3;
                    // Past the symbols there is nothing to repeat into: the
                    // description is invalid (and the loop would not end on
                    // the zero bits past the input).
                    if charnum > max_sv1 {
                        return Err(Error::Corrupt("FSE zero run past the alphabet"));
                    }
                } else {
                    charnum += v;
                    break;
                }
            }
            if charnum >= max_sv1 {
                break;
            }
        }
        let max = (2 * threshold - 1) - remaining;
        let low = r.peek(nb_bits) as i32;
        let mut count;
        if (low & (threshold - 1)) < max {
            count = low & (threshold - 1);
            r.skip(nb_bits - 1);
        } else {
            count = low & (2 * threshold - 1);
            if count >= threshold {
                count -= max;
            }
            r.skip(nb_bits);
        }
        count -= 1;
        if count >= 0 {
            remaining -= count;
        } else {
            remaining += count;
        }
        norm[charnum] = count as i16;
        charnum += 1;
        previous0 = count == 0;
        if remaining < threshold {
            if remaining <= 1 {
                break;
            }
            nb_bits = 32 - (remaining as u32).leading_zeros();
            threshold = 1 << (nb_bits - 1);
        }
        if charnum >= max_sv1 {
            break;
        }
    }
    if remaining != 1 {
        return Err(Error::Corrupt("FSE counts do not sum to the table size"));
    }
    if charnum > max_sv1 {
        return Err(Error::Corrupt("FSE counts past the alphabet"));
    }
    let used = r.bytes_used();
    if used > src.len() {
        return Err(Error::Corrupt("FSE table description past its section"));
    }
    norm.truncate(charnum);
    Ok((norm, log, used))
}

/// Literal length codes: the predefined distribution (accuracy log 6).
pub(super) const LL_DEFAULT: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
/// Match length codes: the predefined distribution (accuracy log 6).
pub(super) const ML_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
/// Offset codes: the predefined distribution (accuracy log 5).
pub(super) const OF_DEFAULT: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predefined_tables_fill() {
        for (norm, log) in [
            (&LL_DEFAULT[..], 6),
            (&ML_DEFAULT[..], 6),
            (&OF_DEFAULT[..], 5),
        ] {
            let sum: i32 = norm.iter().map(|&n| (n as i32).abs()).sum();
            assert_eq!(sum, 1 << log);
            let t = Table::build(norm, log).unwrap();
            assert_eq!(t.cells.len(), 1 << log);
        }
    }

    #[test]
    fn descriptions_must_add_up() {
        // Accuracy log 5, then counts that never reach the sum: zeros past
        // the input end the alphabet with the sum unmet.
        assert!(read_ncount(&[0x00], 35, 9).is_err());
        // An accuracy log above the table's maximum.
        assert!(read_ncount(&[0x0F, 0xFF, 0xFF, 0xFF], 35, 9).is_err());
    }
}
