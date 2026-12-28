//! The peer's encoder-stream and decoder-stream instructions (RFC 9204
//! §4.3, §4.4), checked against a dynamic table of capacity 0 that never
//! inserts. Each parser takes the stream's unread bytes and says how many
//! the next instruction took (`Ok(Some)`), that more are needed
//! (`Ok(None)`), or the connection error it is.

use super::super::Error;
use super::super::code::{QPACK_DECODER_STREAM_ERROR, QPACK_ENCODER_STREAM_ERROR};
use super::decode_int;

/// The next encoder-stream instruction. `max_capacity` is the
/// SETTINGS_QPACK_MAX_TABLE_CAPACITY advertised (0).
pub fn encoder_instruction(buf: &[u8], max_capacity: u64) -> Result<Option<usize>, Error> {
    let err = |reason| Error::new(QPACK_ENCODER_STREAM_ERROR, reason);
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if first & 0xe0 == 0x20 {
        // Set Dynamic Table Capacity: 0 0 1 capacity(5).
        let Some((cap, n)) = decode_int(buf, 5).map_err(|_| err("capacity too large"))? else {
            return Ok(None);
        };
        if cap > max_capacity {
            return Err(err("dynamic table capacity over the advertised limit"));
        }
        return Ok(Some(n));
    }
    // Insert with name reference (1 T), with literal name (0 1 H) and
    // Duplicate (0 0 0) all add an entry to a table that holds none.
    Err(err("insertion into a dynamic table of capacity 0"))
}

/// The next decoder-stream instruction. No field section WaFi sends refers
/// to the dynamic table, so a Section Acknowledgment or any Insert Count
/// Increment (0 included, §4.4.3) is an error; Stream Cancellation is
/// fine.
pub fn decoder_instruction(buf: &[u8]) -> Result<Option<usize>, Error> {
    let err = |reason| Error::new(QPACK_DECODER_STREAM_ERROR, reason);
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if first & 0x80 != 0 {
        // Section Acknowledgment: 1 stream(7).
        return match decode_int(buf, 7).map_err(|_| err("stream ID too large"))? {
            None => Ok(None),
            Some(_) => Err(err("acknowledgment of a section that needed none")),
        };
    }
    let prefix_ok = decode_int(buf, 6).map_err(|_| err("integer too large"))?;
    let Some((value, n)) = prefix_ok else {
        return Ok(None);
    };
    if first & 0x40 != 0 {
        // Stream Cancellation: 0 1 stream(6).
        return Ok(Some(n));
    }
    // Insert Count Increment: 0 0 increment(6).
    if value == 0 {
        return Err(err("Insert Count Increment of 0"));
    }
    Err(err("Insert Count Increment past the entries sent"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_stream() {
        // Capacity 0 is allowed; h3spec's 10,000,000,000 is not.
        assert_eq!(encoder_instruction(&[0x20], 0), Ok(Some(1)));
        assert_eq!(
            encoder_instruction(&[0x3f, 0xe1, 0xc7, 0xaf, 0xa0, 0x25], 0)
                .unwrap_err()
                .code,
            QPACK_ENCODER_STREAM_ERROR
        );
        // Cut inside the integer: more needed (the stream closing there is
        // H3_CLOSED_CRITICAL_STREAM, decided by the reader).
        assert_eq!(encoder_instruction(&[0x3f], 0), Ok(None));
        for first in [0xc0u8, 0x80, 0x40, 0x00] {
            assert!(encoder_instruction(&[first, 0x00], 0).is_err());
        }
    }

    #[test]
    fn decoder_stream() {
        assert_eq!(
            decoder_instruction(&[0x00]).unwrap_err().code,
            QPACK_DECODER_STREAM_ERROR
        );
        assert!(decoder_instruction(&[0x01]).is_err());
        assert!(decoder_instruction(&[0x84]).is_err());
        assert_eq!(decoder_instruction(&[0x44]), Ok(Some(1)));
        assert_eq!(decoder_instruction(&[0x7f]), Ok(None));
        assert_eq!(decoder_instruction(&[]), Ok(None));
    }
}
