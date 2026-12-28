//! Message semantics shared by every HTTP version (docs/http-architecture.md,
//! L2): the field rules of RFC 9110 and the request rules of HTTP/1.1
//! (RFC 9112), HTTP/2 (RFC 9113 §8.2, §8.3) and HTTP/3 (RFC 9114 §4.2,
//! §4.3), as functions over names and values that every server driver
//! calls (`crate::server::{h1, h2, h3}`, `crate::proto::h1`), so each
//! version accepts and refuses alike. Where the RFCs differ between
//! versions the rule says so in its name or takes the version:
//! - field names: HTTP/1.1 tokens of any case (`crate::proto::h1` checks
//!   them in its scan), HTTP/2 and HTTP/3 lowercase tokens
//!   ([`is_valid_lowercase_name`]);
//! - an empty `Host` is allowed in HTTP/1.1 only ([`is_valid_host`]);
//! - connection-specific fields and `TE` other than `trailers` belong to
//!   HTTP/1.1 and make an HTTP/2 or HTTP/3 message malformed.
//!
//! The rest is one rule for all: field values, `Host` and `:authority`
//! syntax, one `Host` equal to the authority, `Content-Length` values
//! ([`content_length_value`]), and which request-target form a method may
//! use ([`check_target_form`]).

use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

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
    wafi_http_types::uri::Authority::try_from(a).is_ok()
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

/// A `Content-Length` number: digits only, fitting in 64 bits.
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

/// One `Content-Length` field value, given the length the message's earlier
/// `Content-Length` fields gave (RFC 9110 §8.6, every version): a number,
/// or a comma-separated list of the same number (optional whitespace around
/// each), equal to any earlier one. Anything else is malformed.
pub fn content_length_value(v: &[u8], earlier: Option<u64>) -> Result<u64, Malformed> {
    let mut found = earlier;
    if v.is_empty() {
        return Err(Malformed("invalid Content-Length"));
    }
    for part in v.split(|&b| b == b',') {
        let part = trim_ows(part);
        let n = parse_content_length(part).ok_or(Malformed("invalid Content-Length"))?;
        if found.is_some_and(|prev| prev != n) {
            return Err(Malformed("conflicting Content-Length"));
        }
        found = Some(n);
    }
    found.ok_or(Malformed("invalid Content-Length"))
}

fn trim_ows(mut b: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = b {
        b = rest;
    }
    b
}

/// A `Host` field value: an authority ([`is_valid_authority`]); empty only
/// in HTTP/1.x, where a request whose target has no authority sends an
/// empty `Host` (RFC 9112 §3.2), while HTTP/2 and HTTP/3 forbid it (RFC 9113
/// §8.3.1, RFC 9114 §4.3.1).
#[inline]
pub fn is_valid_host(version: wafi_http_types::Version, v: &[u8]) -> bool {
    (v.is_empty() && version <= wafi_http_types::Version::HTTP_11) || is_valid_authority(v)
}

/// Whether a `Host` value names the same authority as the request target's
/// (absolute-form in HTTP/1.1, `:authority` in HTTP/2 and HTTP/3): they must
/// agree, or a WAF, a router and an origin could each pick a different one.
#[inline]
pub fn host_matches_authority(host: &[u8], authority: &[u8]) -> bool {
    host.eq_ignore_ascii_case(authority)
}

/// The form of a request target (RFC 9112 §3.2; HTTP/2 and HTTP/3 carry the
/// same forms in `:path` and `:authority`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetForm {
    /// `/path?query`
    Origin,
    /// `scheme://authority/path?query`
    Absolute,
    /// `host:port`
    Authority,
    /// `*`
    Asterisk,
}

/// Which request-target form a method may use, in every version
/// (RFC 9112 §3.2.3–§3.2.4, RFC 9113 §8.3.1 and §8.5, RFC 9114 §4.3.1 and
/// §4.4): CONNECT the authority form and only it, OPTIONS also the asterisk
/// form, every other method the origin or absolute form.
pub fn check_target_form(method: &Method, form: TargetForm) -> Result<(), Malformed> {
    match (method == Method::CONNECT, form) {
        (true, TargetForm::Authority) => Ok(()),
        (true, _) => Err(Malformed("CONNECT without an authority-form target")),
        (false, TargetForm::Authority) => {
            Err(Malformed("authority-form target other than CONNECT"))
        }
        (false, TargetForm::Asterisk) if method != Method::OPTIONS => {
            Err(Malformed("asterisk-form target other than OPTIONS"))
        }
        (false, _) => Ok(()),
    }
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
    let fields = fields.into_iter();
    let mut method: Option<&[u8]> = None;
    let mut scheme: Option<&[u8]> = None;
    let mut path: Option<&[u8]> = None;
    let mut authority: Option<&[u8]> = None;
    let mut seen_regular = false;
    let mut host: Option<&[u8]> = None;
    let mut content_length: Option<u64> = None;
    let mut cookies: Vec<&[u8]> = Vec::new();
    let mut headers = HeaderMap::with_capacity(fields.size_hint().0);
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
        // One dispatch on the name for every field with a rule of its own.
        match name {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => return Err(Malformed("connection-specific field")),
            b"te" => {
                if !value.eq_ignore_ascii_case(b"trailers") {
                    return Err(Malformed("TE other than trailers"));
                }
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
                content_length = Some(content_length_value(value, content_length)?);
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
    // RFC 9113 §8.2.3, RFC 9114 §4.2.1: Cookie fields joined with "; ".
    match cookies.len() {
        0 => {}
        1 => {
            let v = HeaderValue::from_bytes(cookies[0]).map_err(|_| Malformed("invalid Cookie"))?;
            headers.append(wafi_http_types::header::COOKIE, v);
        }
        n => {
            let total = cookies.iter().map(|c| c.len()).sum::<usize>() + (n - 1) * 2;
            let mut joined = Vec::with_capacity(total);
            for (i, part) in cookies.iter().enumerate() {
                if i > 0 {
                    joined.extend_from_slice(b"; ");
                }
                joined.extend_from_slice(part);
            }
            let v = HeaderValue::from_bytes(&joined).map_err(|_| Malformed("invalid Cookie"))?;
            headers.append(wafi_http_types::header::COOKIE, v);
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
        && !host_matches_authority(h, a)
    {
        return Err(Malformed(":authority and Host differ"));
    }
    let form = match (scheme, path) {
        (None, None) if authority.is_some() => TargetForm::Authority,
        (_, Some(b"*")) => TargetForm::Asterisk,
        _ => TargetForm::Origin,
    };
    check_target_form(&method, form)?;
    let uri = if form == TargetForm::Authority {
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
        if form == TargetForm::Asterisk {
            // Asterisk-form `Uri` cannot carry an authority component, so
            // preserve `:authority` in `Host` when no `Host` header was sent
            // (RFC 9113 §8.3.1 / RFC 9114 §4.3.1) to prevent site-routing
            // fallback to the default site.
            if let (Some(a), None) = (authority, host) {
                let v = HeaderValue::from_bytes(a).map_err(|_| Malformed("invalid :authority"))?;
                headers.insert(wafi_http_types::header::HOST, v);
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
    let fields = fields.into_iter();
    let mut map = HeaderMap::with_capacity(fields.size_hint().0);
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
        // OPTIONS * with `:authority` and no `Host` must preserve `:authority`
        // in `Host` so site routing does not fall back to the default site.
        let opt = request_from_fields([
            (&b":method"[..], &b"OPTIONS"[..]),
            (b":scheme", b"https"),
            (b":authority", b"tenant.example.com:8443"),
            (b":path", b"*"),
        ])
        .unwrap();
        assert_eq!(opt.uri.path(), "*");
        assert_eq!(
            opt.headers.get(wafi_http_types::header::HOST).unwrap(),
            "tenant.example.com:8443"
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

    #[test]
    fn lowercase_names_values_and_authorities() {
        assert!(is_valid_lowercase_name(b"content-type"));
        assert!(is_valid_lowercase_name(b"x-custom_header.1"));
        assert!(!is_valid_lowercase_name(b""));
        assert!(!is_valid_lowercase_name(b"Content-Type"));
        assert!(!is_valid_lowercase_name(b":status"));
        assert!(!is_valid_lowercase_name(b"bad header"));

        assert!(is_valid_field_value(b""));
        assert!(is_valid_field_value(b"application/json; charset=utf-8"));
        assert!(is_valid_field_value(b"a\tb"));
        assert!(!is_valid_field_value(b" leading"));
        assert!(!is_valid_field_value(b"trailing "));
        assert!(!is_valid_field_value(b"\tleading"));
        assert!(!is_valid_field_value(b"trailing\t"));
        assert!(!is_valid_field_value(b"bad\r\nvalue"));
        assert!(!is_valid_field_value(b"bad\0value"));
        assert!(!is_valid_field_value(b"bad\x7fvalue"));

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
