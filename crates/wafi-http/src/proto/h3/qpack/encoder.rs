//! Field-section encoding (RFC 9204 §4.5) without the dynamic table:
//! Required Insert Count 0, Base 0, then for each field the static entry
//! when it matches exactly, else a literal with the static name when the
//! table has the name, else a literal name; strings Huffman-coded when that
//! is shorter.

use super::static_table::find;
use super::{encode_int, encode_string};

/// Append the field section of `fields` (names lowercase) to `out`.
pub fn encode<'a>(fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0x00, 0x00]);
    for (name, value) in fields {
        match find(name, value) {
            // Indexed field line, static: 1 1 index(6).
            (Some(idx), _) => encode_int(idx as u64, 6, 0xc0, out),
            // Literal with static name reference: 0 1 N=0 T=1 index(4).
            (None, Some(idx)) => {
                encode_int(idx as u64, 4, 0x50, out);
                encode_string(value, 7, 0x00, out);
            }
            // Literal with literal name: 0 0 1 N=0 H len(3).
            (None, None) => {
                encode_string(name, 3, 0x20, out);
                encode_string(value, 7, 0x00, out);
            }
        }
    }
}
