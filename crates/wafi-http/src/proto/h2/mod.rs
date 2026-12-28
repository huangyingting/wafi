//! Strict RFC 9113 HTTP/2 frame codec and RFC 7541 HPACK header compression
//! (the connection drivers: `crate::server::h2`, `crate::client::h2`).

#![forbid(unsafe_code)]

pub mod frame;
pub mod hpack;

/// Validates an HTTP/2 regular (non-pseudo) header name per RFC 9113 §8.2:
/// non-empty, strictly lowercase `tchar` (no uppercase, `:`, whitespace, CTL, or non-ASCII).
#[inline]
pub fn is_valid_regular_header_name(name: &[u8]) -> bool {
    crate::simd::is_valid_h2_header_name(name)
}

/// Validates an HTTP/2 header field value per RFC 9113 §8.2.1:
/// rejects NUL, CR, LF, other CTLs (except HTAB), DEL, and leading/trailing SP or HTAB.
#[inline]
pub fn is_valid_header_value(value: &[u8]) -> bool {
    crate::semantics::is_valid_field_value(value)
}

/// Validates an HTTP/2 or HTTP/3 `:authority` or `Host` value per RFC 9110 §7.2
/// and RFC 9113 §8.3.1 (`crate::semantics::is_valid_authority`).
#[inline]
pub fn is_valid_authority(a: &[u8]) -> bool {
    crate::semantics::is_valid_authority(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_header_validation_helpers() {
        assert!(is_valid_regular_header_name(b"content-type"));
        assert!(is_valid_regular_header_name(b"x-custom_header.1"));
        assert!(!is_valid_regular_header_name(b""));
        assert!(!is_valid_regular_header_name(b"Content-Type"));
        assert!(!is_valid_regular_header_name(b":status"));
        assert!(!is_valid_regular_header_name(b"bad header"));

        assert!(is_valid_header_value(b""));
        assert!(is_valid_header_value(b"application/json; charset=utf-8"));
        assert!(is_valid_header_value(b"a\tb"));
        assert!(!is_valid_header_value(b" leading"));
        assert!(!is_valid_header_value(b"trailing "));
        assert!(!is_valid_header_value(b"\tleading"));
        assert!(!is_valid_header_value(b"trailing\t"));
        assert!(!is_valid_header_value(b"bad\r\nvalue"));
        assert!(!is_valid_header_value(b"bad\0value"));
        assert!(!is_valid_header_value(b"bad\x7fvalue"));

        assert!(is_valid_authority(b"example.com"));
        assert!(is_valid_authority(b"example.com:443"));
        assert!(is_valid_authority(b"example.com:65535"));
        assert!(is_valid_authority(b"[::1]"));
        assert!(is_valid_authority(b"[::1]:8443"));
        assert!(!is_valid_authority(b""));
        assert!(!is_valid_authority(b"example.com:"));
        assert!(!is_valid_authority(b"example.com:x"));
        assert!(!is_valid_authority(b"example.com:0"));
        assert!(!is_valid_authority(b"example.com:65536"));
        assert!(!is_valid_authority(b"example.com:80:80"));
        assert!(!is_valid_authority(b"[::1]:"));
        assert!(!is_valid_authority(b"[::1]:x"));
        assert!(!is_valid_authority(b"[::1]extra"));
        assert!(!is_valid_authority(b"user@example.com"));
        assert!(!is_valid_authority(b":443"));
    }
}
