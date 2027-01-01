//! The limits every HTTP version enforces, in one struct
//! (docs/architecture/http.md, L2). The gateway fills it once from its
//! configuration (`wafi-core`'s `edge_limits`) and every server driver takes
//! its numbers from it, so a limit means the same thing whichever version
//! carries the request. What only one version has (HTTP/2 window sizes,
//! reset and control-frame budgets, HTTP/1.1 keep-alive) stays in that
//! driver's own config, built from these with `from_limits`.

use std::time::Duration;

/// Limits shared by HTTP/1.1, HTTP/2 and HTTP/3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The largest request head: HTTP/1.1's request line and fields as sent,
    /// HTTP/2's and HTTP/3's decoded field section (RFC 9113 §6.5.2,
    /// RFC 9114 §4.2.2 count 32 bytes per field on top of name and value).
    pub max_field_section_size: usize,
    /// The most fields in a request head (pseudo-fields not counted).
    pub max_fields: usize,
    /// The most requests in flight on one connection (HTTP/2 and HTTP/3
    /// streams; HTTP/1.1 has one).
    pub max_concurrent_streams: u32,
    /// Time to receive a whole request head.
    pub header_read_timeout: Duration,
    /// How long a connection may wait for its next request.
    pub idle_timeout: Duration,
    /// The longest silence while a request body is read. What bounds a whole
    /// body is the reader's: whoever buffers one sets a time for it, and a
    /// streamed one may go on while it moves.
    pub body_read_idle: Duration,
    /// The longest a response write may wait for the client.
    pub send_timeout: Duration,
    /// Requests one connection serves before it is closed gracefully (GOAWAY,
    /// `Connection: close`); 0: no cap.
    pub max_requests_per_connection: u64,
    /// How long a connection takes new requests before it is closed
    /// gracefully; zero: no cap. Requests in flight run on.
    pub max_connection_age: Duration,
    /// Offer requests [`crate::early_hints::EarlyHints`] (HTTP/2 and
    /// HTTP/3).
    pub early_hints: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_field_section_size: crate::proto::h1::DEFAULT_MAX_HEADER_BYTES,
            max_fields: crate::proto::h1::DEFAULT_MAX_HEADERS,
            max_concurrent_streams: 128,
            header_read_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            body_read_idle: Duration::from_secs(30),
            send_timeout: Duration::from_secs(60),
            max_requests_per_connection: 0,
            max_connection_age: Duration::ZERO,
            early_hints: false,
        }
    }
}
