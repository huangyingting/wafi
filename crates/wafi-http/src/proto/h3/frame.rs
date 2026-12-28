//! HTTP/3 frames (RFC 9114 §7) and unidirectional stream types (§6.2).
//!
//! A frame is `type (varint) length (varint) payload`. The readers in
//! `crate::server::h3` take the header from [`decode_header`], stream DATA
//! payloads and skip unknown frames without buffering them, and hand the
//! payloads they must hold (SETTINGS, GOAWAY, MAX_PUSH_ID, CANCEL_PUSH,
//! HEADERS) to the decoders here, each bounded: a control frame longer than
//! [`MAX_CONTROL_PAYLOAD`] is refused before any of it is read (H3_EXCESSIVE_LOAD).

use super::code::*;
use super::{Error, varint};

/// Frame types (RFC 9114 §7.2).
pub mod ty {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;
}

/// Unidirectional stream types (RFC 9114 §6.2, RFC 9204 §4.2).
pub mod stream_type {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
}

/// Settings identifiers (RFC 9114 §7.2.4.1, RFC 9204 §5, RFC 9220,
/// RFC 9297).
pub mod setting {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
    pub const H3_DATAGRAM: u64 = 0x33;
}

/// The longest control-stream frame (SETTINGS, GOAWAY, MAX_PUSH_ID,
/// CANCEL_PUSH) held in memory. Real SETTINGS frames are tens of bytes;
/// the ID frames hold one varint.
pub const MAX_CONTROL_PAYLOAD: u64 = 16 * 1024;

/// Whether `t` is a reserved ("grease") frame, stream or setting type:
/// `0x1f * N + 0x21` (RFC 9114 §7.2.8, §6.2.3, §7.2.4.1). Such types are
/// ignored.
#[inline]
pub fn is_reserved(t: u64) -> bool {
    t >= 0x21 && (t - 0x21) % 0x1f == 0
}

/// Whether `t` is an HTTP/2 frame type HTTP/3 reserved and forbids
/// (PRIORITY, PING, WINDOW_UPDATE, CONTINUATION; RFC 9114 §7.2.8): receiving
/// one is H3_FRAME_UNEXPECTED.
#[inline]
pub fn is_h2_only(t: u64) -> bool {
    matches!(t, 0x02 | 0x06 | 0x08 | 0x09)
}

/// A frame's type and payload length, and the bytes the two took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub ty: u64,
    pub len: u64,
    pub header_len: usize,
}

/// The frame header at the start of `buf`, or `None` if `buf` ends first.
#[inline]
pub fn decode_header(buf: &[u8]) -> Option<Header> {
    let (ty, a) = varint::decode(buf)?;
    let (len, b) = varint::decode(&buf[a..])?;
    Some(Header {
        ty,
        len,
        header_len: a + b,
    })
}

/// Append a frame header.
#[inline]
pub fn encode_header(ty: u64, len: u64, out: &mut Vec<u8>) {
    varint::encode(ty, out);
    varint::encode(len, out);
}

/// The peer's SETTINGS (RFC 9114 §7.2.4), with defaults for those absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// SETTINGS_MAX_FIELD_SECTION_SIZE; `None` is unlimited.
    pub max_field_section_size: Option<u64>,
    pub qpack_max_table_capacity: u64,
    pub qpack_blocked_streams: u64,
    pub enable_connect_protocol: bool,
    pub h3_datagram: bool,
}

/// Decode a SETTINGS payload. A payload that ends inside a pair is
/// H3_FRAME_ERROR (§7.1); an HTTP/2 setting (0x02 to 0x05) or an identifier
/// given twice, whatever its value, is H3_SETTINGS_ERROR (§7.2.4, §7.2.4.1);
/// unknown and reserved identifiers are ignored but count as given.
pub fn decode_settings(mut payload: &[u8]) -> Result<Settings, Error> {
    let truncated = Error::new(H3_FRAME_ERROR, "SETTINGS frame ends inside a setting");
    let mut seen: Vec<u64> = Vec::new();
    let mut seen_set: Option<std::collections::HashSet<u64>> = None;
    let mut s = Settings::default();
    while !payload.is_empty() {
        let (id, a) = varint::decode(payload).ok_or(truncated)?;
        let (value, b) = varint::decode(&payload[a..]).ok_or(truncated)?;
        payload = &payload[a + b..];
        // A set once there are many, so a long frame stays linear.
        let fresh = match &mut seen_set {
            Some(set) => set.insert(id),
            None if seen.len() < 16 => {
                let fresh = !seen.contains(&id);
                seen.push(id);
                fresh
            }
            None => {
                let mut set: std::collections::HashSet<u64> = seen.drain(..).collect();
                let fresh = set.insert(id);
                seen_set = Some(set);
                fresh
            }
        };
        if !fresh {
            return Err(Error::new(H3_SETTINGS_ERROR, "repeated setting identifier"));
        }
        match id {
            0x02..=0x05 => return Err(Error::new(H3_SETTINGS_ERROR, "HTTP/2 setting in SETTINGS")),
            setting::QPACK_MAX_TABLE_CAPACITY => s.qpack_max_table_capacity = value,
            setting::MAX_FIELD_SECTION_SIZE => s.max_field_section_size = Some(value),
            setting::QPACK_BLOCKED_STREAMS => s.qpack_blocked_streams = value,
            setting::ENABLE_CONNECT_PROTOCOL | setting::H3_DATAGRAM => {
                if value > 1 {
                    return Err(Error::new(
                        H3_SETTINGS_ERROR,
                        "boolean setting other than 0 or 1",
                    ));
                }
                if id == setting::ENABLE_CONNECT_PROTOCOL {
                    s.enable_connect_protocol = value == 1;
                } else {
                    s.h3_datagram = value == 1;
                }
            }
            _ => {}
        }
    }
    Ok(s)
}

/// Append a SETTINGS frame holding `pairs`.
pub fn encode_settings(pairs: &[(u64, u64)], out: &mut Vec<u8>) {
    let len: usize = pairs
        .iter()
        .map(|&(id, v)| varint::encoded_len(id) + varint::encoded_len(v))
        .sum();
    encode_header(ty::SETTINGS, len as u64, out);
    for &(id, v) in pairs {
        varint::encode(id, out);
        varint::encode(v, out);
    }
}

/// Decode the payload of GOAWAY, MAX_PUSH_ID or CANCEL_PUSH: exactly one
/// varint, else H3_FRAME_ERROR (§7.1).
pub fn decode_id(payload: &[u8]) -> Result<u64, Error> {
    match varint::decode(payload) {
        Some((id, n)) if n == payload.len() => Ok(id),
        _ => Err(Error::new(
            H3_FRAME_ERROR,
            "frame payload is not exactly one identifier",
        )),
    }
}

/// Append a GOAWAY, MAX_PUSH_ID or CANCEL_PUSH frame.
pub fn encode_id(ty: u64, id: u64, out: &mut Vec<u8>) {
    encode_header(ty, varint::encoded_len(id) as u64, out);
    varint::encode(id, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_types() {
        assert!(is_reserved(0x21));
        assert!(is_reserved(0x21 + 0x1f));
        assert!(is_reserved(0x21 + 0x1f * 1000));
        assert!(!is_reserved(0x20));
        assert!(!is_reserved(0x22));
        assert!(!is_reserved(ty::SETTINGS));
    }

    #[test]
    fn headers_round_trip_and_truncate() {
        let mut out = Vec::new();
        encode_header(ty::HEADERS, 1_000_000, &mut out);
        let h = decode_header(&out).unwrap();
        assert_eq!(
            (h.ty, h.len, h.header_len),
            (ty::HEADERS, 1_000_000, out.len())
        );
        for cut in 0..out.len() {
            assert_eq!(decode_header(&out[..cut]), None);
        }
    }

    #[test]
    fn settings_rules() {
        // A pair cut in half (h3spec: one octet).
        assert_eq!(decode_settings(&[0x01]).unwrap_err().code, H3_FRAME_ERROR);
        // HTTP/2 settings, also after a reserved one.
        for id in 2..=5u8 {
            assert_eq!(
                decode_settings(&[id, 0]).unwrap_err().code,
                H3_SETTINGS_ERROR
            );
            assert_eq!(
                decode_settings(&[0x21, 0, id, 0]).unwrap_err().code,
                H3_SETTINGS_ERROR
            );
        }
        // Repeated identifiers, whatever the value (h3spec: 0x40 twice).
        assert_eq!(
            decode_settings(&[0x40, 0x40, 0x00, 0x40, 0x40, 0x00])
                .unwrap_err()
                .code,
            H3_SETTINGS_ERROR
        );
        assert_eq!(
            decode_settings(&[0x06, 1, 0x06, 2]).unwrap_err().code,
            H3_SETTINGS_ERROR
        );
        let mut out = Vec::new();
        encode_settings(
            &[(setting::MAX_FIELD_SECTION_SIZE, 16_384), (0x21, 7)],
            &mut out,
        );
        let h = decode_header(&out).unwrap();
        let s = decode_settings(&out[h.header_len..]).unwrap();
        assert_eq!(s.max_field_section_size, Some(16_384));
        assert_eq!(
            decode_settings(&[0x08, 2]).unwrap_err().code,
            H3_SETTINGS_ERROR
        );
    }

    #[test]
    fn many_distinct_settings_stay_linear() {
        let mut payload = Vec::new();
        for i in 0..5_000u64 {
            varint::encode(0x100 + i, &mut payload);
            varint::encode(0, &mut payload);
        }
        assert!(decode_settings(&payload).is_ok());
        varint::encode(0x100, &mut payload);
        varint::encode(0, &mut payload);
        assert_eq!(
            decode_settings(&payload).unwrap_err().code,
            H3_SETTINGS_ERROR
        );
    }

    #[test]
    fn id_frames() {
        assert_eq!(decode_id(&[0x05]), Ok(5));
        assert_eq!(decode_id(&[0x05, 0x00]).unwrap_err().code, H3_FRAME_ERROR);
        assert_eq!(decode_id(&[]).unwrap_err().code, H3_FRAME_ERROR);
        assert_eq!(decode_id(&[0x40]).unwrap_err().code, H3_FRAME_ERROR);
        let mut out = Vec::new();
        encode_id(ty::GOAWAY, 400, &mut out);
        let h = decode_header(&out).unwrap();
        assert_eq!(decode_id(&out[h.header_len..]), Ok(400));
    }
}
