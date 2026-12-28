//! Field-section decoding (RFC 9204 §4.5) with a dynamic table of
//! capacity 0. Every error is QPACK_DECOMPRESSION_FAILED, a connection
//! error (§2.2.3, §6), except a section larger than the limit, which the
//! caller answers like an over-long header section.

use bytes::Bytes;

use super::static_table::TABLE;
use super::{Field, StringError, decode_int, decode_string, field_size};

/// Why a field section did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Malformed, or referring to the (empty) dynamic table:
    /// QPACK_DECOMPRESSION_FAILED.
    Failed(&'static str),
    /// Larger than `max_size` (name + value + 32 per field).
    TooLarge,
}

/// Decode `block`, the payload of a HEADERS frame. `max_size` bounds the
/// decoded section (SETTINGS_MAX_FIELD_SECTION_SIZE as advertised).
pub fn decode(block: &Bytes, max_size: usize) -> Result<Vec<Field>, DecodeError> {
    use DecodeError::Failed;
    // Encoded Required Insert Count: 0, as no entry can ever be inserted.
    let (ric, n) = decode_int(block, 8)
        .map_err(|_| Failed("bad Required Insert Count"))?
        .ok_or(Failed("field section cut short"))?;
    if ric != 0 {
        return Err(Failed("field section refers to the dynamic table"));
    }
    let mut pos = n;
    // Sign and Delta Base: meaningless when the count is 0, but present.
    decode_int(&block[pos..], 7)
        .map_err(|_| Failed("bad Delta Base"))?
        .ok_or(Failed("field section cut short"))
        .map(|(_, n)| pos += n)?;
    let mut fields = Vec::new();
    let mut size = 0usize;
    while pos < block.len() {
        let first = block[pos];
        let rest = block.slice(pos..);
        let (field, used) = if first & 0x80 != 0 {
            // Indexed field line: 1 T index(6).
            if first & 0x40 == 0 {
                return Err(Failed("field line refers to the dynamic table"));
            }
            let (idx, n) = int(&rest, 6)?;
            let (name, value) = static_entry(idx)?;
            (
                Field {
                    name: Bytes::from_static(name),
                    value: Bytes::from_static(value),
                },
                n,
            )
        } else if first & 0x40 != 0 {
            // Literal with name reference: 0 1 N T index(4), value.
            if first & 0x10 == 0 {
                return Err(Failed("field line refers to the dynamic table"));
            }
            let (idx, n) = int(&rest, 4)?;
            let (name, _) = static_entry(idx)?;
            let value_limit = remaining(max_size, size, name.len(), 0);
            let (value, m) = string(&rest.slice(n..), 7, value_limit)?;
            (
                Field {
                    name: Bytes::from_static(name),
                    value,
                },
                n + m,
            )
        } else if first & 0x20 != 0 {
            // Literal with literal name: 0 0 1 N H len(3) name, value.
            let name_limit = remaining(max_size, size, 0, 0);
            let (name, n) = string(&rest, 3, name_limit)?;
            let value_limit = remaining(max_size, size, name.len(), 0);
            let (value, m) = string(&rest.slice(n..), 7, value_limit)?;
            (Field { name, value }, n + m)
        } else {
            // 0001: indexed with post-base index; 0000: literal with
            // post-base name reference. Both need the dynamic table.
            return Err(Failed("field line refers to the dynamic table"));
        };
        size = size.saturating_add(field_size(field.name.len(), field.value.len()));
        if size > max_size {
            return Err(DecodeError::TooLarge);
        }
        fields.push(field);
        pos += used;
    }
    Ok(fields)
}

/// What is left of `max_size` for a string, given what is decoded so far.
#[inline]
fn remaining(max_size: usize, size: usize, name_len: usize, value_len: usize) -> usize {
    max_size.saturating_sub(size.saturating_add(field_size(name_len, value_len)))
}

#[inline]
fn int(buf: &[u8], prefix: u8) -> Result<(u64, usize), DecodeError> {
    decode_int(buf, prefix)
        .map_err(|_| DecodeError::Failed("integer too large"))?
        .ok_or(DecodeError::Failed("field line cut short"))
}

#[inline]
fn string(buf: &Bytes, prefix: u8, limit: usize) -> Result<(Bytes, usize), DecodeError> {
    match decode_string(buf, prefix, limit) {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(DecodeError::Failed("field line cut short")),
        Err(StringError::TooLarge) => Err(DecodeError::TooLarge),
        Err(StringError::Invalid) => Err(DecodeError::Failed("bad string literal")),
    }
}

#[inline]
fn static_entry(idx: u64) -> Result<(&'static [u8], &'static [u8]), DecodeError> {
    usize::try_from(idx)
        .ok()
        .and_then(|i| TABLE.get(i).copied())
        .ok_or(DecodeError::Failed("static table index out of range"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::h3::qpack::encoder;

    fn round_trip(fields: &[(&[u8], &[u8])]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        encoder::encode(fields.iter().map(|&(n, v)| (n, v)), &mut out);
        decode(&Bytes::from(out), 1 << 20)
            .unwrap()
            .into_iter()
            .map(|f| (f.name.to_vec(), f.value.to_vec()))
            .collect()
    }

    #[test]
    fn every_representation_we_encode_decodes() {
        let fields: Vec<(&[u8], &[u8])> = vec![
            (b":status", b"200"),
            (b":status", b"418"),
            (b"content-type", b"application/json"),
            (b"content-type", b"application/x-custom"),
            (b"x-custom", b"value"),
            (b"x-empty", b""),
            (b"server", b"wafi"),
        ];
        let got = round_trip(&fields);
        let want: Vec<_> = fields
            .iter()
            .map(|&(n, v)| (n.to_vec(), v.to_vec()))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn h3spec_cases() {
        // Static index 99 (out of range), Indexed field line.
        let bad_static = Bytes::from_static(&[0x00, 0x00, 0xff, 0x24]);
        assert!(matches!(
            decode(&bad_static, 4096),
            Err(DecodeError::Failed(_))
        ));
        // Dynamic index 0, nothing inserted.
        let dynamic = Bytes::from_static(&[0x00, 0x00, 0x80]);
        assert!(matches!(
            decode(&dynamic, 4096),
            Err(DecodeError::Failed(_))
        ));
        // A literal value of 5 octets with 2 present.
        let cut = Bytes::from_static(&[0x00, 0x00, 0x5f, 0x1d, 0x05, b'a', b'b']);
        assert!(matches!(decode(&cut, 4096), Err(DecodeError::Failed(_))));
        // Huffman string padded with a zero bit.
        let bad_pad = Bytes::from_static(&[0x00, 0x00, 0x5f, 0x1d, 0x81, 0x00]);
        assert!(matches!(
            decode(&bad_pad, 4096),
            Err(DecodeError::Failed(_))
        ));
        // Required Insert Count other than 0.
        let ric = Bytes::from_static(&[0x02, 0x00, 0xd1]);
        assert!(matches!(decode(&ric, 4096), Err(DecodeError::Failed(_))));
        // Post-base forms.
        for line in [0x10u8, 0x00] {
            let b = Bytes::from(vec![0x00, 0x00, line, 0x00]);
            assert!(matches!(decode(&b, 4096), Err(DecodeError::Failed(_))));
        }
    }

    #[test]
    fn the_size_limit_counts_names_values_and_32() {
        let fields: Vec<(&[u8], &[u8])> = vec![(b"x-a", b"1234567890"); 10];
        let mut out = Vec::new();
        encoder::encode(fields.iter().map(|&(n, v)| (n, v)), &mut out);
        let block = Bytes::from(out);
        let one = field_size(3, 10);
        assert!(decode(&block, one * 10).is_ok());
        assert_eq!(decode(&block, one * 10 - 1), Err(DecodeError::TooLarge));
    }

    #[test]
    fn empty_and_short_sections() {
        assert!(
            decode(&Bytes::from_static(&[0x00, 0x00]), 100)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            decode(&Bytes::from_static(&[0x00]), 100),
            Err(DecodeError::Failed(_))
        ));
        assert!(matches!(
            decode(&Bytes::new(), 100),
            Err(DecodeError::Failed(_))
        ));
    }
}
