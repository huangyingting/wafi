//! zstd's two bit orders: table descriptions read forwards from the low
//! bit of the first byte, entropy-coded streams backwards from the high end
//! of the last byte (whose highest set bit only marks where they start).

use super::Error;

/// The `n` bits (n <= 56) of `data` starting at bit `start`, low bit first;
/// bits past the end read as zero.
#[inline(always)]
fn bits_at(data: &[u8], start: usize, n: u32) -> u64 {
    let byte = start >> 3;
    let shift = (start & 7) as u32;
    let word = match data.get(byte..byte + 8) {
        Some(w) => u64::from_le_bytes(w.try_into().expect("8 bytes")),
        None => {
            let mut buf = [0u8; 8];
            if byte < data.len() {
                buf[..data.len() - byte].copy_from_slice(&data[byte..]);
            }
            u64::from_le_bytes(buf)
        }
    };
    (word >> shift) & ((1u64 << n) - 1)
}

/// A forward reader (FSE table descriptions).
pub(super) struct Forward<'a> {
    data: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> Forward<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// The next `n` bits without consuming them.
    #[inline]
    pub(super) fn peek(&self, n: u32) -> u32 {
        bits_at(self.data, self.pos, n) as u32
    }

    #[inline]
    pub(super) fn skip(&mut self, n: u32) {
        self.pos += n as usize;
    }

    /// Bytes the bits read so far take.
    pub(super) fn bytes_used(&self) -> usize {
        self.pos.div_ceil(8)
    }
}

/// A backward reader (Huffman and FSE streams). Reading past the start
/// yields zeros and drives the position negative, which callers check.
pub(super) struct Backward<'a> {
    data: &'a [u8],
    /// Bits not yet read; negative once reads ran past the start.
    pub(super) pos: i64,
}

impl<'a> Backward<'a> {
    pub(super) fn new(data: &'a [u8]) -> Result<Self, Error> {
        let last = *data.last().ok_or(Error::Corrupt("empty bitstream"))?;
        if last == 0 {
            return Err(Error::Corrupt("bitstream without its start marker"));
        }
        let padding = last.leading_zeros() + 1;
        Ok(Self {
            data,
            pos: (data.len() * 8) as i64 - padding as i64,
        })
    }

    /// The `n` bits (n <= 56) below the position, as one value.
    #[inline(always)]
    pub(super) fn peek(&self, n: u32) -> u64 {
        let start = self.pos - n as i64;
        if start >= 0 {
            bits_at(self.data, start as usize, n)
        } else {
            let avail = start + n as i64;
            if avail <= 0 {
                0
            } else {
                bits_at(self.data, 0, avail as u32) << (-start) as u32
            }
        }
    }

    #[inline(always)]
    pub(super) fn consume(&mut self, n: u32) {
        self.pos -= n as i64;
    }

    #[inline(always)]
    pub(super) fn read(&mut self, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        let v = self.peek(n);
        self.consume(n);
        v
    }

    /// Reads ran past the start of the stream.
    #[inline(always)]
    pub(super) fn overflowed(&self) -> bool {
        self.pos < 0
    }

    /// Every bit was read, no more.
    pub(super) fn finished(&self) -> bool {
        self.pos == 0
    }
}
