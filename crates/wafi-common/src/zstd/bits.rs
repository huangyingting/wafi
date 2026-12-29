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

/// A backward reader (Huffman and FSE streams), as libzstd's
/// `BIT_DStream_t`: a 64-bit container holding the 8 bytes at `ptr`, read
/// from its high end, reloaded lower in the stream as bits are consumed.
/// Reading past the start yields zeros and makes [`Backward::remaining`]
/// negative, which callers check.
pub(super) struct Backward<'a> {
    data: &'a [u8],
    /// The byte the container starts at (0 for streams under 8 bytes).
    ptr: usize,
    container: u64,
    /// Bits of the container read, from its high end.
    consumed: u32,
    /// The container's bits that are stream bits: 64, or 8 a byte for a
    /// stream under 8 bytes (the rest, below its start, are zeros).
    valid: u32,
}

#[inline(always)]
pub(super) fn load(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("8 bytes"))
}

impl<'a> Backward<'a> {
    pub(super) fn new(data: &'a [u8]) -> Result<Self, Error> {
        let padding = Self::padding(data)?;
        Ok(if data.len() >= 8 {
            Self {
                data,
                ptr: data.len() - 8,
                container: load(data, data.len() - 8),
                consumed: padding,
                valid: 64,
            }
        } else {
            let mut buf = [0u8; 8];
            buf[8 - data.len()..].copy_from_slice(data);
            Self {
                data,
                ptr: 0,
                container: u64::from_le_bytes(buf),
                consumed: padding,
                valid: 8 * data.len() as u32,
            }
        })
    }

    /// A reader of `data` whose container is at `ptr` (>= 0, with 8 bytes
    /// there) with `consumed` of its bits read: a fast loop's position.
    pub(super) fn resume(data: &'a [u8], ptr: usize, consumed: u32) -> Self {
        Self {
            data,
            ptr,
            container: load(data, ptr),
            consumed,
            valid: 64,
        }
    }

    /// The padding bits of a stream's last byte, its start marker included.
    pub(super) fn padding(data: &[u8]) -> Result<u32, Error> {
        match data.last() {
            None => Err(Error::Corrupt("empty bitstream")),
            Some(0) => Err(Error::Corrupt("bitstream without its start marker")),
            Some(&last) => Ok(last.leading_zeros() + 1),
        }
    }

    /// Bits not yet read; negative once reads ran past the start.
    #[inline(always)]
    pub(super) fn remaining(&self) -> i64 {
        (self.ptr as i64) * 8 + self.valid as i64 - self.consumed as i64
    }

    /// Moves the container down the stream so that at least 57 bits are
    /// unread in it (or all that are left).
    #[inline(always)]
    pub(super) fn refill(&mut self) {
        if self.ptr == 0 {
            return;
        }
        let step = ((self.consumed >> 3) as usize).min(self.ptr);
        self.ptr -= step;
        self.consumed -= 8 * step as u32;
        self.container = load(self.data, self.ptr);
    }

    /// [`Backward::refill`] far from the start of the stream
    /// ([`Backward::far_from_start`]): the container moves down by every
    /// whole byte read.
    #[inline(always)]
    pub(super) fn refill_fast(&mut self) {
        self.ptr -= (self.consumed >> 3) as usize;
        self.consumed &= 7;
        self.container = load(self.data, self.ptr);
    }

    /// The next `n` bits (1 <= n, `consumed + n <= 64` after a refill)
    /// without the checks of [`Backward::read`]: the Huffman loops.
    #[inline(always)]
    pub(super) fn peek_fast(&self, n: u32) -> u64 {
        (self.container << self.consumed) >> (64 - n)
    }

    /// The next `n` bits (n <= 56), zeros past the start.
    #[inline(always)]
    pub(super) fn peek(&self, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        self.container.checked_shl(self.consumed).unwrap_or(0) >> (64 - n)
    }

    #[inline(always)]
    pub(super) fn consume(&mut self, n: u32) {
        self.consumed += n;
    }

    /// Refills if fewer than `n` bits are left in the container.
    #[inline(always)]
    pub(super) fn ensure(&mut self, n: u32) {
        if self.consumed + n > 64 {
            self.refill();
        }
    }

    /// The next `n` bits (n <= 56), refilling first when needed.
    #[inline(always)]
    pub(super) fn read(&mut self, n: u32) -> u64 {
        self.ensure(n);
        let v = self.peek(n);
        self.consume(n);
        v
    }

    /// The next `n` bits (n <= 56) when they are in the container (after
    /// a refill far from the start: at most 57 bits from one to the next).
    #[inline(always)]
    pub(super) fn read_fast(&mut self, n: u32) -> u64 {
        // Shifted in two steps so that n = 0 reads 0; `consumed` is 64 at
        // most, and only for n = 0.
        let v = (self.container.wrapping_shl(self.consumed) >> 1) >> (63 - n);
        self.consumed += n;
        v
    }

    /// Whether `refills` refills each leave 57 stream bits in the
    /// container (each moves it down at most 8 bytes).
    #[inline(always)]
    pub(super) fn far_from_start(&self, refills: usize) -> bool {
        self.ptr >= 8 * refills
    }

    /// Reads ran past the start of the stream.
    #[inline(always)]
    pub(super) fn overflowed(&self) -> bool {
        self.remaining() < 0
    }

    /// Every bit was read, no more.
    pub(super) fn finished(&self) -> bool {
        self.remaining() == 0
    }
}
