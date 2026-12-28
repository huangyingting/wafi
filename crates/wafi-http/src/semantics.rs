//! Message semantics shared by every HTTP version: the field rules of
//! RFC 9110, and the request rules HTTP/2 (RFC 9113 §8.2, §8.3) and HTTP/3
//! (RFC 9114 §4.2, §4.3) share, as functions over names and values, so each
//! version accepts and refuses alike. HTTP/3 uses them now
//! (`crate::server::h3`); HTTP/1.1 and HTTP/2 are to call the same
//! functions (their own copies in `h1`/`h2` predate this module).

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

/// A request the field rules refused, and why: a malformed message
/// (HTTP/2 PROTOCOL_ERROR, HTTP/3 H3_MESSAGE_ERROR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

/// Fields that make an HTTP/2 or HTTP/3 message malformed
/// (RFC 9113 §8.2.2, RFC 9114 §4.2): they belong to HTTP/1.1 connections.
pub const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Whether `name` (lowercase) is connection-specific.
#[inline]
pub fn is_connection_specific(name: &[u8]) -> bool {
    CONNECTION_SPECIFIC.iter().any(|c| c.as_bytes() == name)
}

/// A field name as HTTP/2 and HTTP/3 carry it: a non-empty lowercase token.
#[inline]
pub fn is_valid_lowercase_name(name: &[u8]) -> bool {
    crate::simd::is_valid_h2_header_name(name)
}

/// A field value (RFC 9110 §5.5): no NUL, CR, LF or other controls but
/// HTAB, no DEL, and no space or tab at either end.
#[inline]
pub fn is_valid_field_value(value: &[u8]) -> bool {
    if let (Some(&first), Some(&last)) = (value.first(), value.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return false;
    }
    crate::simd::find_ctl_or_crlf(value).is_none()
}

/// An `:authority` or `Host` value (RFC 9110 §7.2): non-empty, no userinfo,
/// path or control bytes, a bracketed IPv6 literal if `[`-prefixed, and a
/// port, if any, numeric in `1..=65535`.
pub fn is_valid_authority(a: &[u8]) -> bool {
    if a.is_empty() {
        return false;
    }
    for &b in a {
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
        let n = p.iter().fold(0u32, |n, &b| n * 10 + u32::from(b - b'0'));
        if n == 0 || n > 65535 {
            return false;
        }
    }
    http::uri::Authority::try_from(a).is_ok()
}

/// A `:scheme` value (RFC 3986 §3.1).
#[inline]
pub fn is_valid_scheme(s: &[u8]) -> bool {
    let Some(&first) = s.first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && s[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// A `:path` value: non-empty visible ASCII.
#[inline]
pub fn is_valid_path(p: &[u8]) -> bool {
    !p.is_empty() && p.iter().all(|&b| b > 0x20 && b < 0x7f)
}

/// A `Content-Length` value: digits only, fitting in 64 bits.
#[inline]
pub fn parse_content_length(v: &[u8]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.iter().try_fold(0u64, |acc, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// The request line and fields of an HTTP/2 or HTTP/3 request.
#[derive(Debug)]
pub struct RequestHead {
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    /// The `Content-Length` given (all copies equal), if any.
    pub content_length: Option<u64>,
}

/// Build a request from its decoded field lines (pseudo-fields first), by
/// RFC 9113 §8.3.1 and RFC 9114 §4.3.1: each of `:method`, `:scheme`,
/// `:path`, `:authority` at most once and before any field; no `:status` or
/// unknown pseudo-field; `:method` a token, `:scheme` and `:path` required
/// but for CONNECT (which needs `:authority` alone), `:path` `*` only for
/// OPTIONS, `:authority` or `Host` for http and https; lowercase names,
/// valid values; no connection-specific field,
/// `TE` only `trailers`; one `Host`, valid and equal to `:authority`;
/// `Content-Length` digits, all copies equal. `Cookie` fields are joined
/// with `"; "` (RFC 9113 §8.2.3, RFC 9114 §4.2.1).
pub fn request_from_fields<'a>(
    fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<RequestHead, Malformed> {
    let mut method: Option<&[u8]> = None;
    let mut scheme: Option<&[u8]> = None;
    let mut path: Option<&[u8]> = None;
    let mut authority: Option<&[u8]> = None;
    let mut seen_regular = false;
    let mut host: Option<&[u8]> = None;
    let mut content_length: Option<u64> = None;
    let mut cookies: Vec<&[u8]> = Vec::new();
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        if name.first() == Some(&b':') {
            if seen_regular {
                return Err(Malformed("pseudo-field after a field"));
            }
            let slot = match name {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":path" => &mut path,
                b":authority" => &mut authority,
                _ => return Err(Malformed("unknown or response pseudo-field")),
            };
            if slot.is_some() {
                return Err(Malformed("pseudo-field repeated"));
            }
            *slot = Some(value);
            continue;
        }
        seen_regular = true;
        if !is_valid_lowercase_name(name) {
            return Err(Malformed("field name not a lowercase token"));
        }
        if !is_valid_field_value(value) {
            return Err(Malformed("invalid field value"));
        }
        if is_connection_specific(name) {
            return Err(Malformed("connection-specific field"));
        }
        match name {
            b"te" if !value.eq_ignore_ascii_case(b"trailers") => {
                return Err(Malformed("TE other than trailers"));
            }
            b"host" => {
                if host.is_some() {
                    return Err(Malformed("more than one Host"));
                }
                if !is_valid_authority(value) {
                    return Err(Malformed("invalid Host"));
                }
                host = Some(value);
            }
            b"content-length" => {
                let n = parse_content_length(value).ok_or(Malformed("invalid Content-Length"))?;
                if content_length.is_some_and(|prev| prev != n) {
                    return Err(Malformed("conflicting Content-Length"));
                }
                content_length = Some(n);
            }
            b"cookie" => {
                cookies.push(value);
                continue;
            }
            _ => {}
        }
        let name = HeaderName::from_bytes(name).map_err(|_| Malformed("invalid field name"))?;
        let value = HeaderValue::from_bytes(value).map_err(|_| Malformed("invalid field value"))?;
        headers.append(name, value);
    }
    match cookies.len() {
        0 => {}
        1 => {
            let v = HeaderValue::from_bytes(cookies[0]).map_err(|_| Malformed("invalid Cookie"))?;
            headers.append(http::header::COOKIE, v);
        }
        _ => {
            let joined = cookies.join(&b"; "[..]);
            let v = HeaderValue::from_bytes(&joined).map_err(|_| Malformed("invalid Cookie"))?;
            headers.append(http::header::COOKIE, v);
        }
    }
    let method = Method::from_bytes(method.ok_or(Malformed(":method missing"))?)
        .map_err(|_| Malformed("invalid :method"))?;
    if let Some(a) = authority
        && !is_valid_authority(a)
    {
        return Err(Malformed("invalid :authority"));
    }
    if let (Some(a), Some(h)) = (authority, host)
        && !a.eq_ignore_ascii_case(h)
    {
        return Err(Malformed(":authority and Host differ"));
    }
    let uri = if method == Method::CONNECT {
        if scheme.is_some() || path.is_some() {
            return Err(Malformed("CONNECT with :scheme or :path"));
        }
        let a = authority.ok_or(Malformed("CONNECT without :authority"))?;
        Uri::builder()
            .authority(a)
            .build()
            .map_err(|_| Malformed("invalid :authority"))?
    } else {
        let scheme = scheme.ok_or(Malformed(":scheme missing"))?;
        let path = path.ok_or(Malformed(":path missing"))?;
        if !is_valid_scheme(scheme) {
            return Err(Malformed("invalid :scheme"));
        }
        if !is_valid_path(path) {
            return Err(Malformed("invalid :path"));
        }
        // A scheme with a mandatory authority (http, https) needs
        // :authority or Host (RFC 9113 §8.3.1, RFC 9114 §4.3.1).
        if (scheme.eq_ignore_ascii_case(b"https") || scheme.eq_ignore_ascii_case(b"http"))
            && authority.is_none()
            && host.is_none()
        {
            return Err(Malformed("no :authority or Host"));
        }
        if path == b"*" {
            if method != Method::OPTIONS {
                return Err(Malformed(":path * other than for OPTIONS"));
            }
            Uri::builder()
                .path_and_query("*")
                .build()
                .map_err(|_| Malformed("invalid :path"))?
        } else if !path.starts_with(b"/") {
            return Err(Malformed(":path not origin-form"));
        } else if let Some(a) = authority {
            Uri::builder()
                .scheme(scheme)
                .authority(a)
                .path_and_query(path)
                .build()
                .map_err(|_| Malformed("invalid request target"))?
        } else {
            Uri::builder()
                .path_and_query(path)
                .build()
                .map_err(|_| Malformed("invalid request target"))?
        }
    };
    Ok(RequestHead {
        method,
        uri,
        headers,
        content_length,
    })
}

/// Trailer fields of an HTTP/2 or HTTP/3 message: no pseudo-fields,
/// lowercase names, valid values, none of the fields a trailer may not
/// carry (framing, routing, authentication: `crate::headers::is_forbidden_trailer`).
pub fn trailers_from_fields<'a>(
    fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<HeaderMap, Malformed> {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        if name.first() == Some(&b':') {
            return Err(Malformed("pseudo-field in trailers"));
        }
        if !is_valid_lowercase_name(name) || !is_valid_field_value(value) {
            return Err(Malformed("invalid trailer field"));
        }
        if crate::headers::is_forbidden_trailer(name) {
            return Err(Malformed("forbidden trailer field"));
        }
        let name = HeaderName::from_bytes(name).map_err(|_| Malformed("invalid field name"))?;
        let value = HeaderValue::from_bytes(value).map_err(|_| Malformed("invalid field value"))?;
        map.append(name, value);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(extra: &[(&[u8], &[u8])]) -> Result<RequestHead, Malformed> {
        let mut f: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", b"/"),
        ];
        f.extend_from_slice(extra);
        request_from_fields(f)
    }

    #[test]
    fn connection_specific_fields_and_te() {
        for name in CONNECTION_SPECIFIC {
            assert!(req(&[(name.as_bytes(), b"x")]).is_err(), "{name}");
        }
        assert!(req(&[(b"te", b"gzip")]).is_err());
        assert!(req(&[(b"te", b"trailers")]).is_ok());
    }

    #[test]
    fn values_with_surrounding_blanks_are_refused() {
        for v in [
            &b"\tapplication/json"[..],
            b" application/json",
            b"application/json ",
            b"a\t",
        ] {
            assert!(req(&[(b"content-type", v)]).is_err());
        }
        assert!(req(&[(b"x-test", b"a \t b")]).is_ok());
    }

    #[test]
    fn pseudo_field_rules() {
        assert!(request_from_fields([(&b":method"[..], &b"GET"[..])]).is_err());
        assert!(req(&[(b":path", b"/again")]).is_err());
        assert!(req(&[(b"x", b"1"), (b":status", b"200")]).is_err());
        assert!(
            request_from_fields([
                (&b":method"[..], &b"GET"[..]),
                (b"x", b"1"),
                (b":scheme", b"https"),
                (b":path", b"/"),
            ])
            .is_err()
        );
        assert!(req(&[(b"X-Upper", b"1")]).is_err());
    }

    #[test]
    fn host_authority_and_content_length() {
        assert!(req(&[(b"host", b"example.com")]).is_ok());
        assert!(req(&[(b"host", b"other.example")]).is_err());
        assert!(req(&[(b"host", b"example.com"), (b"host", b"example.com")]).is_err());
        for bad in [
            &b"strict.example.com:"[..],
            b"strict.example.com:0",
            b"[::1]:",
        ] {
            assert!(!is_valid_authority(bad), "{bad:?}");
        }
        assert_eq!(
            req(&[(b"content-length", b"5")]).unwrap().content_length,
            Some(5)
        );
        assert!(req(&[(b"content-length", b"5"), (b"content-length", b"6")]).is_err());
        assert!(req(&[(b"content-length", b"+5")]).is_err());
    }

    #[test]
    fn cookies_are_joined() {
        let r = req(&[(b"cookie", b"a=1"), (b"cookie", b"b=2")]).unwrap();
        assert_eq!(r.headers.get("cookie").unwrap(), "a=1; b=2");
    }

    #[test]
    fn connect_and_asterisk() {
        let c = request_from_fields([
            (&b":method"[..], &b"CONNECT"[..]),
            (b":authority", b"example.com:443"),
        ])
        .unwrap();
        assert_eq!(c.uri.authority().unwrap().as_str(), "example.com:443");
        assert!(
            request_from_fields([
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":path", b"*"),
            ])
            .is_err()
        );
    }

    #[test]
    fn trailers() {
        assert!(trailers_from_fields([(&b"x-checksum"[..], &b"abc"[..])]).is_ok());
        assert!(trailers_from_fields([(&b":status"[..], &b"200"[..])]).is_err());
        assert!(trailers_from_fields([(&b"content-length"[..], &b"5"[..])]).is_err());
    }

    #[test]
    fn http_and_https_need_an_authority() {
        let no_authority = [
            (&b":method"[..], &b"GET"[..]),
            (b":scheme", b"https"),
            (b":path", b"/"),
        ];
        assert_eq!(
            request_from_fields(no_authority).unwrap_err(),
            Malformed("no :authority or Host")
        );
        let mut with_host = no_authority.to_vec();
        with_host.push((b"host", b"example.com"));
        assert!(request_from_fields(with_host).is_ok());
    }
}
