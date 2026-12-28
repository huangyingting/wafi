//! Strict RFC 9113 HTTP/2 frame codec and RFC 7541 HPACK header compression.

#![forbid(unsafe_code)]

pub mod client;
pub mod frame;
pub mod hpack;
pub mod server;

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
    if let (Some(&first), Some(&last)) = (value.first(), value.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return false;
    }
    crate::simd::find_ctl_or_crlf(value).is_none()
}

/// Validates an HTTP/2 or HTTP/3 `:authority` or `Host` value per RFC 9110 §7.2
/// and RFC 9113 §8.3.1: non-empty, no userinfo/path/control bytes, valid
/// bracketed IPv6 literal if `[`-prefixed, and if a `:port` is present it must
/// be strictly numeric in `1..=65535` (matching HTTP/1.1 `is_valid_host_header`).
#[inline]
pub fn is_valid_authority(a: &[u8]) -> bool {
    if a.is_empty() {
        return false;
    }
    for &b in a {
        // Reject CTLs, whitespace, userinfo '@', path/query/fragment delimiters,
        // backslash, DEL, and non-ASCII.
        if b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#') {
            return false;
        }
    }
    let port = if a[0] == b'[' {
        let Some(end) = a.iter().position(|&b| b == b']') else {
            return false;
        };
        if end <= 1
            || !a[1..end]
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'%'))
        {
            return false;
        }
        let rest = &a[end + 1..];
        if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(b":") {
            Some(p)
        } else {
            return false;
        }
    } else if let Some(colon) = a.iter().position(|&b| b == b':') {
        if colon == 0 {
            return false;
        }
        Some(&a[colon + 1..])
    } else {
        None
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.iter().all(u8::is_ascii_digit) {
            return false;
        }
        let mut n = 0u32;
        for &b in p {
            n = n * 10 + u32::from(b - b'0');
        }
        if n == 0 || n > 65535 {
            return false;
        }
    }
    http::uri::Authority::try_from(a).is_ok()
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
