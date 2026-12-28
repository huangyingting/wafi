//! QPACK (RFC 9204) with a dynamic table of capacity 0: the static table,
//! field-section decoding and encoding, and the encoder- and decoder-stream
//! instructions. Integers and strings use HPACK's prefixed forms (RFC 7541
//! §5.1, §5.2) and its Huffman code (`crate::proto::h2::hpack`).

pub mod decoder;
pub mod encoder;
pub mod instructions;
pub mod static_table;

use bytes::Bytes;

/// A decoded field line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: Bytes,
    pub value: Bytes,
}

/// The size a field counts against SETTINGS_MAX_FIELD_SECTION_SIZE:
/// name, value and 32 (RFC 9114 §4.2.2).
#[inline]
pub fn field_size(name_len: usize, value_len: usize) -> usize {
    name_len.saturating_add(value_len).saturating_add(32)
}

/// A prefixed integer (RFC 7541 §5.1) with `prefix_bits` (1..=8) bits in the
/// first byte: its value and length, `Ok(None)` if `buf` ends first, `Err`
/// if it exceeds 2^62 - 1.
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<Option<(u64, usize)>, IntOverflow> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut value = u64::from(first & mask);
    if value < u64::from(mask) {
        return Ok(Some((value, 1)));
    }
    let mut shift = 0u32;
    for (i, &b) in buf[1..].iter().enumerate() {
        // Nine continuation bytes carry 63 bits, past 2^62 - 1: a tenth is
        // never needed.
        if shift > 56 {
            return Err(IntOverflow);
        }
        value += u64::from(b & 0x7f) << shift;
        if value > super::varint::MAX {
            return Err(IntOverflow);
        }
        if b & 0x80 == 0 {
            return Ok(Some((value, i + 2)));
        }
        shift += 7;
    }
    Ok(None)
}

/// A prefixed integer past 2^62 - 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntOverflow;

/// Append a prefixed integer: `pattern` holds the bits above the prefix.
pub fn encode_int(value: u64, prefix_bits: u8, pattern: u8, out: &mut Vec<u8>) {
    let mask = ((1u16 << prefix_bits) - 1) as u64;
    if value < mask {
        out.push(pattern | value as u8);
        return;
    }
    out.push(pattern | mask as u8);
    let mut rest = value - mask;
    while rest >= 0x80 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// A string literal (RFC 7541 §5.2) whose Huffman flag is the bit just
/// above a `prefix_bits`-bit length: its bytes (a slice of `buf` when not
/// Huffman-coded) and the bytes it took; `Ok(None)` if `buf` ends first;
/// `Err` on a bad length or bad Huffman code. `limit` bounds the decoded
/// length.
pub fn decode_string(
    buf: &Bytes,
    prefix_bits: u8,
    limit: usize,
) -> Result<Option<(Bytes, usize)>, StringError> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let huffman = first & (1 << prefix_bits) != 0;
    let Some((len, n)) = decode_int(buf, prefix_bits).map_err(|_| StringError::Invalid)? else {
        return Ok(None);
    };
    let len = usize::try_from(len).map_err(|_| StringError::Invalid)?;
    let end = n.checked_add(len).ok_or(StringError::Invalid)?;
    if end > buf.len() {
        return Ok(None);
    }
    let raw = buf.slice(n..end);
    if !huffman {
        if raw.len() > limit {
            return Err(StringError::TooLarge);
        }
        return Ok(Some((raw, end)));
    }
    let mut out = Vec::new();
    match crate::proto::huffman::decode_bounded(&raw, limit, &mut out) {
        Ok(()) => Ok(Some((Bytes::from(out), end))),
        Err(crate::proto::huffman::HuffmanError::TooLong) => Err(StringError::TooLarge),
        Err(crate::proto::huffman::HuffmanError::Invalid) => Err(StringError::Invalid),
    }
}

/// Append a string literal with its Huffman flag just above a
/// `prefix_bits`-bit length, Huffman-coded when that is shorter.
pub fn encode_string(s: &[u8], prefix_bits: u8, pattern: u8, out: &mut Vec<u8>) {
    let huff_len = crate::proto::huffman::encoded_len(s);
    if huff_len < s.len() {
        encode_int(
            huff_len as u64,
            prefix_bits,
            pattern | (1 << prefix_bits),
            out,
        );
        crate::proto::huffman::encode(s, out);
    } else {
        encode_int(s.len() as u64, prefix_bits, pattern, out);
        out.extend_from_slice(s);
    }
}

/// Why a string literal did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringError {
    Invalid,
    TooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_and_bound() {
        for prefix in 1..=8u8 {
            for v in [
                0u64,
                1,
                30,
                31,
                127,
                128,
                255,
                1337,
                1 << 40,
                super::super::varint::MAX,
            ] {
                let mut out = Vec::new();
                encode_int(v, prefix, 0, &mut out);
                assert_eq!(
                    decode_int(&out, prefix),
                    Ok(Some((v, out.len()))),
                    "{v} {prefix}"
                );
                for cut in 0..out.len() {
                    assert_eq!(decode_int(&out[..cut], prefix), Ok(None));
                }
            }
        }
        // RFC 7541 C.1.2: 1337 with a 5-bit prefix.
        assert_eq!(decode_int(&[0x1f, 0x9a, 0x0a], 5), Ok(Some((1337, 3))));
        // Overlong: past 2^62, or too many continuation bytes.
        assert!(
            decode_int(
                &[
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
                ],
                8
            )
            .is_err()
        );
        let mut many = vec![0xff];
        many.extend(std::iter::repeat_n(0x80, 20));
        assert!(decode_int(&many, 8).is_err());
    }

    #[test]
    fn strings_round_trip() {
        for s in [
            &b""[..],
            b"www.example.com",
            b"\x00\xff binary",
            b"custom-value",
        ] {
            let mut out = Vec::new();
            encode_string(s, 7, 0, &mut out);
            let buf = Bytes::from(out);
            let (got, n) = decode_string(&buf, 7, 1 << 20).unwrap().unwrap();
            assert_eq!((&got[..], n), (s, buf.len()));
        }
        // Cut short and too large.
        let mut out = Vec::new();
        encode_string(b"abcdefghijklmnop", 7, 0, &mut out);
        let buf = Bytes::from(out);
        assert_eq!(decode_string(&buf.slice(..buf.len() - 1), 7, 100), Ok(None));
        assert_eq!(decode_string(&buf, 7, 3), Err(StringError::TooLarge));
    }
}
