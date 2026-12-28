//! One taxonomy of why a request or a connection was refused, whichever
//! HTTP version carried it (docs/http-architecture.md, L2): each driver
//! maps a [`Kind`] to its wire (HTTP/1.1 a status and a close, HTTP/2 a
//! RST_STREAM or a GOAWAY code, HTTP/3 a stream or connection error code),
//! and logs and metrics use [`Kind::as_str`], so a refusal counts the same
//! whichever version brought it.

use wafi_http_types::StatusCode;

/// What a limit bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Limit {
    /// The request line or target.
    Target,
    /// The field section (all fields of a head, as sent or decoded).
    FieldSection,
    /// The number of fields.
    FieldCount,
    /// The request body.
    Body,
    /// Concurrent requests on one connection.
    Streams,
    /// A frame or a control-stream message.
    Frame,
}

/// Why a request or a connection was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The message breaks the HTTP rules (`crate::semantics`): bad fields,
    /// pseudo-fields, target form, `Host`, `Content-Length`, framing.
    Malformed,
    /// A limit of `crate::limits::Limits` was exceeded.
    LimitExceeded(Limit),
    /// The client was too slow (head, body or idle deadline).
    Timeout,
    /// The connection broke the protocol itself (frames, streams, settings,
    /// header compression): the whole connection is closed.
    ProtocolViolation,
    /// Abuse of the protocol's own mechanisms (resets, control frames,
    /// CONTINUATION, compression bombs): the connection is closed.
    Flood,
    /// A feature this server does not implement (a transfer coding, a
    /// version, an expectation).
    Unsupported,
}

impl Kind {
    /// A short stable name for logs and metrics labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Malformed => "malformed",
            Kind::LimitExceeded(Limit::Target) => "limit:target",
            Kind::LimitExceeded(Limit::FieldSection) => "limit:field_section",
            Kind::LimitExceeded(Limit::FieldCount) => "limit:field_count",
            Kind::LimitExceeded(Limit::Body) => "limit:body",
            Kind::LimitExceeded(Limit::Streams) => "limit:streams",
            Kind::LimitExceeded(Limit::Frame) => "limit:frame",
            Kind::Timeout => "timeout",
            Kind::ProtocolViolation => "protocol",
            Kind::Flood => "flood",
            Kind::Unsupported => "unsupported",
        }
    }

    /// The HTTP/1.1 status a refusal of this kind is answered with (the
    /// connection is then closed).
    pub fn h1_status(self) -> StatusCode {
        match self {
            Kind::LimitExceeded(Limit::Target) => StatusCode::URI_TOO_LONG,
            Kind::LimitExceeded(Limit::FieldSection | Limit::FieldCount) => {
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            Kind::LimitExceeded(Limit::Body) => StatusCode::PAYLOAD_TOO_LARGE,
            Kind::LimitExceeded(Limit::Streams) => StatusCode::SERVICE_UNAVAILABLE,
            Kind::Timeout => StatusCode::REQUEST_TIMEOUT,
            Kind::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Kind::Malformed
            | Kind::LimitExceeded(Limit::Frame)
            | Kind::ProtocolViolation
            | Kind::Flood => StatusCode::BAD_REQUEST,
        }
    }

    /// The HTTP/2 error code (RFC 9113 §7) and whether it ends the
    /// connection (GOAWAY) rather than the stream (RST_STREAM).
    pub fn h2_code(self) -> (u32, bool) {
        const PROTOCOL_ERROR: u32 = 0x1;
        const REFUSED_STREAM: u32 = 0x7;
        const CANCEL: u32 = 0x8;
        const ENHANCE_YOUR_CALM: u32 = 0xb;
        match self {
            Kind::Malformed => (PROTOCOL_ERROR, false),
            // HPACK has been cut off mid-block: its table is out of step, so
            // the connection ends (RFC 9113 §4.3).
            Kind::LimitExceeded(Limit::FieldSection) => (ENHANCE_YOUR_CALM, true),
            Kind::LimitExceeded(Limit::Streams) => (REFUSED_STREAM, false),
            Kind::LimitExceeded(_) => (PROTOCOL_ERROR, false),
            Kind::Timeout => (CANCEL, false),
            Kind::ProtocolViolation => (PROTOCOL_ERROR, true),
            Kind::Flood => (ENHANCE_YOUR_CALM, true),
            Kind::Unsupported => (PROTOCOL_ERROR, false),
        }
    }

    /// The HTTP/3 error code (RFC 9114 §8.1) and whether it ends the
    /// connection rather than the stream.
    pub fn h3_code(self) -> (u64, bool) {
        use crate::proto::h3::code;
        match self {
            Kind::Malformed | Kind::Unsupported => (code::H3_MESSAGE_ERROR, false),
            Kind::LimitExceeded(Limit::Streams) => (code::H3_REQUEST_REJECTED, false),
            Kind::LimitExceeded(Limit::FieldSection | Limit::FieldCount) => {
                (code::H3_MESSAGE_ERROR, false)
            }
            Kind::LimitExceeded(_) => (code::H3_EXCESSIVE_LOAD, false),
            Kind::Timeout => (code::H3_REQUEST_CANCELLED, false),
            Kind::ProtocolViolation => (code::H3_GENERAL_PROTOCOL_ERROR, true),
            Kind::Flood => (code::H3_EXCESSIVE_LOAD, true),
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_mapping_and_a_name() {
        let kinds = [
            Kind::Malformed,
            Kind::LimitExceeded(Limit::Target),
            Kind::LimitExceeded(Limit::FieldSection),
            Kind::LimitExceeded(Limit::FieldCount),
            Kind::LimitExceeded(Limit::Body),
            Kind::LimitExceeded(Limit::Streams),
            Kind::LimitExceeded(Limit::Frame),
            Kind::Timeout,
            Kind::ProtocolViolation,
            Kind::Flood,
            Kind::Unsupported,
        ];
        let mut names = std::collections::HashSet::new();
        for k in kinds {
            assert!(names.insert(k.as_str()), "{k:?}");
            let s = k.h1_status();
            assert!(s.is_client_error() || s.is_server_error(), "{k:?}");
            let _ = (k.h2_code(), k.h3_code());
        }
        assert_eq!(Kind::Malformed.h1_status(), StatusCode::BAD_REQUEST);
        assert_eq!(Kind::Malformed.h2_code(), (0x1, false));
        assert_eq!(
            Kind::LimitExceeded(Limit::FieldSection).h1_status(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );
    }
}
