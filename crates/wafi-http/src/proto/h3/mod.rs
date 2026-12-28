//! HTTP/3 (RFC 9114) and QPACK (RFC 9204) codecs.
//!
//! * [`varint`]: QUIC variable-length integers (RFC 9000 §16).
//! * [`frame`]: frame headers and the payloads of control frames
//!   (SETTINGS, GOAWAY, MAX_PUSH_ID, CANCEL_PUSH), with the frame and stream
//!   type registries.
//! * [`qpack`]: the static table, field-section decoding and encoding, and
//!   the encoder- and decoder-stream instructions. WaFi advertises a dynamic
//!   table of capacity 0 and no blocked streams, so every reference to the
//!   dynamic table, and every instruction that would insert into it, is an
//!   error (RFC 9204 §2.2.3, §4.3).

pub mod frame;
pub mod qpack;
pub mod varint;

/// HTTP/3 error codes (RFC 9114 §8.1) and QPACK's (RFC 9204 §6).
pub mod code {
    pub const H3_NO_ERROR: u64 = 0x100;
    pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
    pub const H3_INTERNAL_ERROR: u64 = 0x102;
    pub const H3_STREAM_CREATION_ERROR: u64 = 0x103;
    pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
    pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
    pub const H3_FRAME_ERROR: u64 = 0x106;
    pub const H3_EXCESSIVE_LOAD: u64 = 0x107;
    pub const H3_ID_ERROR: u64 = 0x108;
    pub const H3_SETTINGS_ERROR: u64 = 0x109;
    pub const H3_MISSING_SETTINGS: u64 = 0x10a;
    pub const H3_REQUEST_REJECTED: u64 = 0x10b;
    pub const H3_REQUEST_CANCELLED: u64 = 0x10c;
    pub const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
    pub const H3_MESSAGE_ERROR: u64 = 0x10e;
    pub const H3_CONNECT_ERROR: u64 = 0x10f;
    pub const H3_VERSION_FALLBACK: u64 = 0x110;
    pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
    pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x201;
    pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x202;
}

/// An error and the code it closes the connection (or resets the stream)
/// with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub code: u64,
    pub reason: &'static str,
}

impl Error {
    pub const fn new(code: u64, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (0x{:x})", self.reason, self.code)
    }
}

impl std::error::Error for Error {}
