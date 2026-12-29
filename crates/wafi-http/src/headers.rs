//! Zero-allocation offset-based HTTP headers and O(1) known-header lookup.
//!
//! Instead of hashing every header name into `wafi_http_types::HeaderMap` on the wire
//! path, headers are recorded as `(name_off, name_len, val_off, val_len)`
//! spans into the connection's read buffer, together with a pre-resolved
//! `KnownHeader` tag and an O(1) index array for hot headers.

#![forbid(unsafe_code)]

use crate::simd::is_valid_header_value;

/// RFC 9110 §5.6.2 token character (`tchar`) lookup table.
pub const TCHAR_LUT: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
        );
        i += 1;
    }
    t
};

/// Returns true iff `bytes` is a non-empty valid HTTP token (RFC 9110 §5.6.2).
#[inline]
pub fn is_valid_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| TCHAR_LUT[b as usize])
}

/// Returns true iff `bytes` is a valid HTTP header value (RFC 9110 §5.5).
#[inline]
pub fn is_valid_value(bytes: &[u8]) -> bool {
    is_valid_header_value(bytes)
}

/// Frequently inspected HTTP headers classified without hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KnownHeader {
    Host = 0,
    ContentLength = 1,
    TransferEncoding = 2,
    Connection = 3,
    KeepAlive = 4,
    Upgrade = 5,
    Te = 6,
    Trailer = 7,
    ProxyConnection = 8,
    ProxyAuthenticate = 9,
    ProxyAuthorization = 10,
    Expect = 11,
    ContentType = 12,
    AcceptEncoding = 13,
    UserAgent = 14,
    Cookie = 15,
    SetCookie = 16,
    Authorization = 17,
    XForwardedFor = 18,
    XForwardedHost = 19,
    XForwardedProto = 20,
    XRealIp = 21,
    Forwarded = 22,
    Date = 23,
    Other = 24,
}

pub const KNOWN_COUNT: usize = 24;

impl KnownHeader {
    /// Classify an ASCII header name case-insensitively without hashing or
    /// allocation. Dispatches on length first so non-matching lengths finish
    /// in a single branch.
    #[inline]
    pub fn from_bytes(name: &[u8]) -> Self {
        match name.len() {
            2 => {
                if name.eq_ignore_ascii_case(b"te") {
                    Self::Te
                } else {
                    Self::Other
                }
            }
            4 => {
                if name.eq_ignore_ascii_case(b"host") {
                    Self::Host
                } else if name.eq_ignore_ascii_case(b"date") {
                    Self::Date
                } else {
                    Self::Other
                }
            }
            6 => {
                if name.eq_ignore_ascii_case(b"cookie") {
                    Self::Cookie
                } else if name.eq_ignore_ascii_case(b"expect") {
                    Self::Expect
                } else {
                    Self::Other
                }
            }
            7 => {
                if name.eq_ignore_ascii_case(b"upgrade") {
                    Self::Upgrade
                } else if name.eq_ignore_ascii_case(b"trailer") {
                    Self::Trailer
                } else {
                    Self::Other
                }
            }
            9 => {
                if name.eq_ignore_ascii_case(b"x-real-ip") {
                    Self::XRealIp
                } else if name.eq_ignore_ascii_case(b"forwarded") {
                    Self::Forwarded
                } else {
                    Self::Other
                }
            }
            10 => {
                if name.eq_ignore_ascii_case(b"connection") {
                    Self::Connection
                } else if name.eq_ignore_ascii_case(b"keep-alive") {
                    Self::KeepAlive
                } else if name.eq_ignore_ascii_case(b"user-agent") {
                    Self::UserAgent
                } else if name.eq_ignore_ascii_case(b"set-cookie") {
                    Self::SetCookie
                } else {
                    Self::Other
                }
            }
            12 => {
                if name.eq_ignore_ascii_case(b"content-type") {
                    Self::ContentType
                } else {
                    Self::Other
                }
            }
            13 => {
                if name.eq_ignore_ascii_case(b"authorization") {
                    Self::Authorization
                } else {
                    Self::Other
                }
            }
            14 => {
                if name.eq_ignore_ascii_case(b"content-length") {
                    Self::ContentLength
                } else {
                    Self::Other
                }
            }
            15 => {
                if name.eq_ignore_ascii_case(b"accept-encoding") {
                    Self::AcceptEncoding
                } else if name.eq_ignore_ascii_case(b"x-forwarded-for") {
                    Self::XForwardedFor
                } else {
                    Self::Other
                }
            }
            16 => {
                if name.eq_ignore_ascii_case(b"x-forwarded-host") {
                    Self::XForwardedHost
                } else if name.eq_ignore_ascii_case(b"proxy-connection") {
                    Self::ProxyConnection
                } else {
                    Self::Other
                }
            }
            17 => {
                if name.eq_ignore_ascii_case(b"transfer-encoding") {
                    Self::TransferEncoding
                } else if name.eq_ignore_ascii_case(b"x-forwarded-proto") {
                    Self::XForwardedProto
                } else {
                    Self::Other
                }
            }
            18 => {
                if name.eq_ignore_ascii_case(b"proxy-authenticate") {
                    Self::ProxyAuthenticate
                } else {
                    Self::Other
                }
            }
            19 => {
                if name.eq_ignore_ascii_case(b"proxy-authorization") {
                    Self::ProxyAuthorization
                } else {
                    Self::Other
                }
            }
            _ => Self::Other,
        }
    }

    /// True if this header is standard HTTP/1.1 hop-by-hop (RFC 9110 §7.6.1).
    #[inline]
    pub fn is_hop_by_hop(self) -> bool {
        matches!(
            self,
            Self::Connection
                | Self::KeepAlive
                | Self::ProxyAuthenticate
                | Self::ProxyAuthorization
                | Self::ProxyConnection
                | Self::Te
                | Self::Trailer
                | Self::TransferEncoding
                | Self::Upgrade
        )
    }

    /// Pre-built `wafi_http_types::HeaderName` for known headers, avoiding redundant
    /// `HeaderName::from_bytes` lowercasing/parsing on the hot path.
    #[inline]
    pub fn to_header_name(self) -> Option<wafi_http_types::header::HeaderName> {
        use wafi_http_types::header::{self, HeaderName};
        Some(match self {
            Self::Host => header::HOST,
            Self::ContentLength => header::CONTENT_LENGTH,
            Self::TransferEncoding => header::TRANSFER_ENCODING,
            Self::Connection => header::CONNECTION,
            Self::KeepAlive => HeaderName::from_static("keep-alive"),
            Self::Upgrade => header::UPGRADE,
            Self::Te => header::TE,
            Self::Trailer => header::TRAILER,
            Self::ProxyConnection => HeaderName::from_static("proxy-connection"),
            Self::ProxyAuthenticate => header::PROXY_AUTHENTICATE,
            Self::ProxyAuthorization => header::PROXY_AUTHORIZATION,
            Self::Expect => header::EXPECT,
            Self::ContentType => header::CONTENT_TYPE,
            Self::AcceptEncoding => header::ACCEPT_ENCODING,
            Self::UserAgent => header::USER_AGENT,
            Self::Cookie => header::COOKIE,
            Self::SetCookie => header::SET_COOKIE,
            Self::Authorization => header::AUTHORIZATION,
            Self::XForwardedFor => HeaderName::from_static("x-forwarded-for"),
            Self::XForwardedHost => HeaderName::from_static("x-forwarded-host"),
            Self::XForwardedProto => HeaderName::from_static("x-forwarded-proto"),
            Self::XRealIp => HeaderName::from_static("x-real-ip"),
            Self::Forwarded => header::FORWARDED,
            Self::Date => header::DATE,
            Self::Other => return None,
        })
    }
}

/// One parsed header represented as offsets into the connection's read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawHeader {
    pub name_off: u32,
    pub name_len: u16,
    pub val_off: u32,
    pub val_len: u16,
    pub known: KnownHeader,
}

impl RawHeader {
    #[inline]
    pub fn name<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        let start = self.name_off as usize;
        &buf[start..start + self.name_len as usize]
    }

    #[inline]
    pub fn value<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        let start = self.val_off as usize;
        &buf[start..start + self.val_len as usize]
    }
}

/// Reusable parsed header list with O(1) first-occurrence slots for known
/// headers.
#[derive(Clone, Debug)]
pub struct ParsedHeaders {
    headers: Vec<RawHeader>,
    first: [u16; KNOWN_COUNT],
}

impl ParsedHeaders {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            headers: Vec::with_capacity(cap),
            first: [u16::MAX; KNOWN_COUNT],
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.headers.clear();
        self.first = [u16::MAX; KNOWN_COUNT];
    }

    #[inline]
    pub fn push(&mut self, header: RawHeader) {
        let idx = self.headers.len();
        let slot = header.known as usize;
        if slot < KNOWN_COUNT && self.first[slot] == u16::MAX && idx < u16::MAX as usize {
            self.first[slot] = idx as u16;
        }
        self.headers.push(header);
    }

    #[inline]
    pub fn as_slice(&self) -> &[RawHeader] {
        &self.headers
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// O(1) lookup of the first header matching `known`.
    #[inline]
    pub fn get_first(&self, known: KnownHeader) -> Option<&RawHeader> {
        let slot = known as usize;
        if slot >= KNOWN_COUNT {
            return None;
        }
        let idx = self.first[slot];
        if idx == u16::MAX {
            None
        } else {
            self.headers.get(idx as usize)
        }
    }

    /// Iterate over all headers matching `known` (starts at the O(1) first
    /// occurrence and skips absent headers immediately).
    #[inline]
    pub fn iter_known(&self, known: KnownHeader) -> impl Iterator<Item = &RawHeader> {
        let start = {
            let slot = known as usize;
            if slot < KNOWN_COUNT && self.first[slot] != u16::MAX {
                self.first[slot] as usize
            } else {
                self.headers.len()
            }
        };
        self.headers[start..]
            .iter()
            .filter(move |h| h.known == known)
    }

    /// The bytes every header value lies in, copied once: each value is
    /// then a shared slice of them rather than an allocation of its own
    /// (`HeaderValue::from_bytes` copies; `from_maybe_shared` with `Bytes`
    /// does not, and validates the same).
    fn values_block(&self, buf: &[u8]) -> (bytes::Bytes, usize) {
        let start = self
            .headers
            .iter()
            .map(|h| h.val_off as usize)
            .min()
            .unwrap_or(0);
        let end = self
            .headers
            .iter()
            .map(|h| h.val_off as usize + h.val_len as usize)
            .max()
            .unwrap_or(0);
        (
            bytes::Bytes::copy_from_slice(&buf[start..end.max(start)]),
            start,
        )
    }

    fn shared_value(
        block: &bytes::Bytes,
        base: usize,
        h: &RawHeader,
    ) -> Result<wafi_http_types::header::HeaderValue, wafi_http_types::header::InvalidHeaderValue>
    {
        let start = h.val_off as usize - base;
        wafi_http_types::header::HeaderValue::from_maybe_shared(
            block.slice(start..start + h.val_len as usize),
        )
    }

    /// Convert parsed wire headers into an `wafi_http_types::HeaderMap` (used at the
    /// adapter boundary for `axum`/WAF layers that still expect `HeaderMap`).
    pub fn to_header_map(
        &self,
        buf: &[u8],
    ) -> Result<wafi_http_types::HeaderMap, wafi_http_types::Error> {
        // Pre-size past the 16-slot threshold so downstream `X-Forwarded-*`
        // insertions never trigger the `HeaderMap` 4->8->16->32 resize cascade.
        let mut map =
            wafi_http_types::HeaderMap::with_capacity(self.headers.len().saturating_add(6).max(12));
        let (block, base) = self.values_block(buf);
        for h in &self.headers {
            let name = match h.known.to_header_name() {
                Some(n) => n,
                None => wafi_http_types::header::HeaderName::from_bytes(h.name(buf))?,
            };
            map.append(name, Self::shared_value(&block, base, h)?);
        }
        Ok(map)
    }

    /// Convert parsed wire headers into an `wafi_http_types::HeaderMap`, omitting RFC 9110
    /// §7.6.1 hop-by-hop headers and any header nominated by `Connection` in a
    /// single pass (no post-insert `strip_hop_by_hop` hash probes).
    pub fn to_header_map_stripped(
        &self,
        buf: &[u8],
    ) -> Result<wafi_http_types::HeaderMap, wafi_http_types::Error> {
        // Check O(1) whether `Connection` nominated any non-hop-by-hop headers
        // (`close` is a connection option, RFC 9112 §9.6, not a header name).
        let has_connection_extras = self.first[KnownHeader::Connection as usize] != u16::MAX
            && self.iter_known(KnownHeader::Connection).any(|conn| {
                conn.value(buf).split(|&b| b == b',').any(|tok| {
                    let tok = trim_ows(tok);
                    !tok.is_empty()
                        && !tok.eq_ignore_ascii_case(b"close")
                        && !KnownHeader::from_bytes(tok).is_hop_by_hop()
                })
            });

        // Headers `Connection` nominated, found once (rare: only when it
        // named something); otherwise which headers are kept is a tag test,
        // made again on each pass below rather than recorded in a list
        // allocated for every response.
        let nominated: Option<Vec<bool>> = has_connection_extras.then(|| {
            self.headers
                .iter()
                .map(|h| {
                    let raw_name = h.name(buf);
                    self.iter_known(KnownHeader::Connection).any(|conn| {
                        conn.value(buf)
                            .split(|&b| b == b',')
                            .any(|tok| trim_ows(tok).eq_ignore_ascii_case(raw_name))
                    })
                })
                .collect()
        });
        let kept_headers = || {
            self.headers.iter().enumerate().filter_map(|(i, h)| {
                (!h.known.is_hop_by_hop() && nominated.as_ref().is_none_or(|n| !n[i])).then_some(h)
            })
        };
        let (mut kept, mut kept_bytes) = (0usize, 0usize);
        for h in kept_headers() {
            kept += 1;
            kept_bytes += h.val_len as usize;
        }

        // Pack only the kept values contiguously into one `Bytes` buffer so
        // stripped hop-by-hop and `Connection`-nominated headers (which may
        // carry tens of KiB of padding) are never retained by surviving slices.
        let mut packed = Vec::with_capacity(kept_bytes);
        for h in kept_headers() {
            packed.extend_from_slice(h.value(buf));
        }
        let block = bytes::Bytes::from(packed);

        // Leave headroom for gateway response security headers without resizing.
        let mut map = wafi_http_types::HeaderMap::with_capacity(kept.saturating_add(4).max(12));
        let mut off = 0usize;
        for h in kept_headers() {
            let name = match h.known.to_header_name() {
                Some(n) => n,
                None => wafi_http_types::header::HeaderName::from_bytes(h.name(buf))?,
            };
            let end = off + h.val_len as usize;
            let val =
                wafi_http_types::header::HeaderValue::from_maybe_shared(block.slice(off..end))?;
            off = end;
            map.append(name, val);
        }
        Ok(map)
    }
}

#[inline]
fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Returns true if `name` is forbidden in HTTP trailer sections per RFC 9110 §6.5.1
/// (message framing, routing, request modifiers, authentication, and response control
/// fields that must never be injected via chunked or HTTP/2 trailers).
#[inline]
pub fn is_forbidden_trailer(name: &[u8]) -> bool {
    if !matches!(
        KnownHeader::from_bytes(name),
        KnownHeader::Other
            | KnownHeader::AcceptEncoding
            | KnownHeader::UserAgent
            | KnownHeader::XForwardedFor
            | KnownHeader::XForwardedHost
            | KnownHeader::XForwardedProto
            | KnownHeader::XRealIp
            | KnownHeader::Forwarded
    ) {
        // Rejects Host, Content-Length, Transfer-Encoding, Connection,
        // Keep-Alive, Upgrade, TE, Trailer, Proxy-Connection,
        // Proxy-Authenticate, Proxy-Authorization, Expect, Content-Type,
        // Cookie, Set-Cookie, Authorization, and Date.
        return true;
    }
    // Additional RFC 9110 §6.5.1 forbidden trailer fields not in KnownHeader.
    match name.len() {
        3 => name.eq_ignore_ascii_case(b"age"),
        4 => name.eq_ignore_ascii_case(b"vary"),
        5 => name.eq_ignore_ascii_case(b"range"),
        7 => name.eq_ignore_ascii_case(b"expires") || name.eq_ignore_ascii_case(b"warning"),
        8 => {
            name.eq_ignore_ascii_case(b"if-match")
                || name.eq_ignore_ascii_case(b"if-range")
                || name.eq_ignore_ascii_case(b"location")
        }
        11 => name.eq_ignore_ascii_case(b"retry-after"),
        12 => name.eq_ignore_ascii_case(b"max-forwards"),
        13 => {
            name.eq_ignore_ascii_case(b"cache-control")
                || name.eq_ignore_ascii_case(b"content-range")
                || name.eq_ignore_ascii_case(b"if-none-match")
        }
        16 => {
            name.eq_ignore_ascii_case(b"content-encoding")
                || name.eq_ignore_ascii_case(b"www-authenticate")
        }
        17 => name.eq_ignore_ascii_case(b"if-modified-since"),
        19 => name.eq_ignore_ascii_case(b"if-unmodified-since"),
        _ => false,
    }
}

impl Default for ParsedHeaders {
    fn default() -> Self {
        Self::with_capacity(32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_header_classification_is_case_insensitive() {
        assert_eq!(KnownHeader::from_bytes(b"Host"), KnownHeader::Host);
        assert_eq!(KnownHeader::from_bytes(b"HOST"), KnownHeader::Host);
        assert_eq!(
            KnownHeader::from_bytes(b"Content-Length"),
            KnownHeader::ContentLength
        );
        assert_eq!(
            KnownHeader::from_bytes(b"Transfer-Encoding"),
            KnownHeader::TransferEncoding
        );
        assert_eq!(
            KnownHeader::from_bytes(b"X-Forwarded-For"),
            KnownHeader::XForwardedFor
        );
        assert_eq!(KnownHeader::from_bytes(b"X-Custom"), KnownHeader::Other);
    }

    #[test]
    fn tchar_rejects_separators_and_controls() {
        assert!(is_valid_token(b"Content-Type"));
        assert!(is_valid_token(b"X-My_Header.1"));
        assert!(!is_valid_token(b""));
        assert!(!is_valid_token(b"Host "));
        assert!(!is_valid_token(b" Host"));
        assert!(!is_valid_token(b"Host:val"));
        assert!(!is_valid_token(b"Bad\rHeader"));
        assert!(!is_valid_token(b"Bad\0Header"));
    }

    #[test]
    fn to_header_map_stripped_packs_only_kept_values_without_stripped_padding() {
        let pad = "A".repeat(32 * 1024);
        let entries = [
            ("Content-Type", "text/plain"),
            ("Connection", "X-Bulk"),
            ("X-Bulk", pad.as_str()),
            ("ETag", "\"v1\""),
        ];
        let mut raw = Vec::new();
        let mut parsed = ParsedHeaders::with_capacity(entries.len());
        for (name, val) in entries {
            let name_off = raw.len() as u32;
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(b": ");
            let val_off = raw.len() as u32;
            raw.extend_from_slice(val.as_bytes());
            raw.extend_from_slice(b"\r\n");
            parsed.push(RawHeader {
                name_off,
                name_len: name.len() as u16,
                val_off,
                val_len: val.len() as u16,
                known: KnownHeader::from_bytes(name.as_bytes()),
            });
        }
        let map = parsed.to_header_map_stripped(&raw).unwrap();
        assert!(map.get("connection").is_none());
        assert!(map.get("x-bulk").is_none());
        let ct = map.get("content-type").unwrap();
        let etag = map.get("etag").unwrap();
        assert_eq!(ct, "text/plain");
        assert_eq!(etag, "\"v1\"");
        // Kept values must be packed contiguously with zero stripped-padding gap.
        let ct_end = ct.as_bytes().as_ptr() as usize + ct.len();
        let etag_start = etag.as_bytes().as_ptr() as usize;
        assert_eq!(
            etag_start, ct_end,
            "stripped 32 KiB X-Bulk header must not remain in the shared Bytes slab"
        );
    }
}
