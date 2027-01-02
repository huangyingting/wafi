//! Strict RFC 9112 HTTP/1.1 request/response head parser, anti-smuggling
//! framing resolver, and incremental chunked transfer-coding decoder.
//!
//! Security invariants enforced here:
//! - Rejects `Content-Length` + `Transfer-Encoding` in the same message (CL.TE / TE.CL).
//! - Rejects conflicting or non-ASCII-digit `Content-Length` values (CL.CL / signed / whitespace).
//! - Rejects obfuscated, duplicate, or non-final `Transfer-Encoding` values (TE.TE).
//! - Rejects obs-fold (multiline header continuations), bare LF (`\n` without `\r`),
//!   whitespace before `:` in header names, non-`tchar` names, and CTL/NUL/DEL bytes.
//! - Requires exactly one valid `Host` header on HTTP/1.1 requests.
//! - Enforces zero-length wire bodies on `HEAD` / `1xx` / `204` / `304` responses
//!   to prevent response desync.
//! - Rejects forbidden framing/routing headers inside chunked trailers.

#![forbid(unsafe_code)]

use std::fmt;

use crate::headers::{KnownHeader, ParsedHeaders, RawHeader, TCHAR_LUT};
use crate::simd::find_ctl_or_crlf;

/// Default maximum header block size (16 KiB; callers can configure higher/lower).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
/// Default maximum number of headers per message.
pub const DEFAULT_MAX_HEADERS: usize = 128;
/// Maximum length of a single chunk-size line (including optional chunk-ext).
pub const MAX_CHUNK_LINE_BYTES: usize = 4096;
/// Default maximum size of chunked trailers.
pub const DEFAULT_MAX_TRAILER_BYTES: usize = 16 * 1024;
/// Maximum number of trailer fields.
pub const MAX_TRAILERS: usize = 64;

/// HTTP/1.x wire version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    #[inline]
    pub fn to_http(self) -> wafi_http_types::Version {
        match self {
            Self::Http10 => wafi_http_types::Version::HTTP_10,
            Self::Http11 => wafi_http_types::Version::HTTP_11,
        }
    }
}

/// Wire body framing resolved per RFC 9112 §6.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body bytes follow on the wire.
    Empty,
    /// Exactly `n` body bytes follow.
    Fixed(u64),
    /// `Transfer-Encoding: chunked` body follows.
    Chunked,
    /// Response only: read until TCP/TLS EOF (connection cannot be reused).
    UntilEof,
}

/// Strict HTTP/1.1 parse error with the exact RFC status code to answer
/// (for server-side requests) before immediately closing the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Malformed request/status line.
    MalformedStartLine,
    /// HTTP version not supported (e.g. HTTP/2.0 or HTTP/1.2 on H1 wire).
    UnsupportedVersion,
    /// Bare `\n` without preceding `\r`.
    BareLf,
    /// Obsolete line folding (header line starting with SP or HTAB).
    ObsFold,
    /// Invalid header name (empty, whitespace before `:`, or non-`tchar`).
    InvalidHeaderName,
    /// Invalid header value (NUL, CTL, DEL, or missing `\r\n`).
    InvalidHeaderValue,
    /// Request target too long (414) or malformed.
    InvalidRequestTarget,
    /// Request head or header count exceeds configured bounds (431).
    HeadersTooLarge,
    /// Request-line exceeds configured bounds (414).
    UriTooLong,
    /// Missing or duplicate/invalid `Host` header in HTTP/1.1 (400).
    InvalidHost,
    /// Both `Content-Length` and `Transfer-Encoding` present (400).
    ConflictingFraming,
    /// Invalid, duplicate-differing, or overflowing `Content-Length` (400).
    InvalidContentLength,
    /// Malformed or obfuscated `Transfer-Encoding` (400).
    InvalidTransferEncoding,
    /// Unsupported transfer coding (501).
    UnsupportedTransferEncoding,
    /// Unsupported `Expect` header value (417).
    ExpectationFailed,
    /// Invalid status code in response line.
    InvalidStatusCode,
    /// Invalid chunked encoding syntax, size overflow, or forbidden trailer.
    InvalidChunked,
}

impl ParseError {
    /// The kind of refusal (`crate::error`), for logs and metrics.
    pub fn kind(self) -> crate::error::Kind {
        use crate::error::{Kind, Limit};
        match self {
            Self::HeadersTooLarge => Kind::LimitExceeded(Limit::FieldSection),
            Self::UriTooLong => Kind::LimitExceeded(Limit::Target),
            Self::UnsupportedVersion
            | Self::UnsupportedTransferEncoding
            | Self::ExpectationFailed => Kind::Unsupported,
            _ => Kind::Malformed,
        }
    }

    /// Exact HTTP status code a server MUST return (and then close the
    /// connection) for this client parse error.
    pub fn status_code(self) -> u16 {
        match self {
            Self::UnsupportedVersion => 505,
            Self::UriTooLong => 414,
            Self::HeadersTooLarge => 431,
            Self::UnsupportedTransferEncoding => 501,
            Self::ExpectationFailed => 417,
            _ => 400,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "HTTP Version Not Supported",
            Self::UriTooLong => "URI Too Long",
            Self::HeadersTooLarge => "Request Header Fields Too Large",
            Self::UnsupportedTransferEncoding => "Not Implemented",
            Self::ExpectationFailed => "Expectation Failed",
            _ => "Bad Request",
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ParseError {}

/// Result of an incremental head parse attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseStatus<T> {
    Complete(T),
    Incomplete,
}

/// Parsed HTTP/1.x request head (zero-copy spans into the input buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestHead {
    pub method_off: u32,
    pub method_len: u16,
    pub target_off: u32,
    pub target_len: u32,
    pub version: Version,
    /// Total bytes consumed by the request head (including trailing `\r\n`).
    pub head_len: usize,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub expect_continue: bool,
}

impl RequestHead {
    #[inline]
    pub fn method<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        let s = self.method_off as usize;
        &buf[s..s + self.method_len as usize]
    }

    #[inline]
    pub fn target<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        let s = self.target_off as usize;
        &buf[s..s + self.target_len as usize]
    }
}

/// Parsed HTTP/1.x response head (zero-copy spans into the input buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    pub version: Version,
    pub status: u16,
    pub head_len: usize,
    pub framing: BodyFraming,
    pub keep_alive: bool,
}

/// Parser limits for HTTP/1.x heads.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_header_bytes: usize,
    pub max_headers: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
        }
    }
}

/// Parse an HTTP/1.x request head from the start of `buf`, populating
/// `headers` with offsets into `buf`. For a head that arrives over several
/// reads, [`HeadReader`] goes on from where it got to.
pub fn parse_request_head(
    buf: &[u8],
    headers: &mut ParsedHeaders,
    limits: Limits,
) -> Result<ParseStatus<RequestHead>, ParseError> {
    HeadReader::default().request(buf, headers, limits)
}

/// [`parse_request_head`] for a response head.
pub fn parse_response_head(
    buf: &[u8],
    req_is_head: bool,
    headers: &mut ParsedHeaders,
    limits: Limits,
) -> Result<ParseStatus<ResponseHead>, ParseError> {
    HeadReader::default().response(buf, req_is_head, headers, limits)
}

/// A head that arrives over several reads: it keeps how far it got, so that
/// each byte is looked at a bounded number of times however the head is cut.
///
/// Until a head completes, each call must be given the bytes of the last one
/// (with more after them) and the same `headers`. A completed head leaves the
/// reader ready for the next.
#[derive(Debug, Default)]
pub struct HeadReader {
    /// Bytes already looked at for what makes reading on worthwhile.
    seen: usize,
    /// The end of the start line.
    line_end: usize,
    /// The start of the first header line not yet read; 0 until the start
    /// line is.
    next: usize,
}

impl HeadReader {
    /// Whether `buf` may now complete the head or have it refused: its first
    /// bytes, new bytes that end a line or hold a control byte, the byte
    /// after a CR, or a head at its limit.
    fn worth_reading(&mut self, buf: &[u8], limits: Limits) -> bool {
        let seen = std::mem::replace(&mut self.seen, buf.len());
        seen == 0
            || buf.len() >= limits.max_header_bytes
            || (seen < buf.len() && buf[seen - 1] == b'\r')
            || scan(&buf[seen.min(buf.len())..]).is_some()
    }

    /// The header lines after the start line `start_line` accepts: the head's
    /// length, and the start line read again, once the head is whole.
    fn lines<T>(
        &mut self,
        buf: &[u8],
        headers: &mut ParsedHeaders,
        limits: Limits,
        too_long: ParseError,
        start_line: impl Fn(&[u8]) -> Result<T, ParseError>,
    ) -> Result<ParseStatus<(usize, T)>, ParseError> {
        if self.next == 0 {
            headers.clear();
        }
        if buf.is_empty() || !self.worth_reading(buf, limits) {
            return Ok(ParseStatus::Incomplete);
        }
        let mut line = None;
        if self.next == 0 {
            // `\r\n` ends it; bare `\n` and CTLs are refused.
            let ParseStatus::Complete(end) =
                find_crlf_line(buf, limits.max_header_bytes, too_long)?
            else {
                return Ok(ParseStatus::Incomplete);
            };
            line = Some(start_line(&buf[..end])?);
            self.line_end = end;
            self.next = end + 2;
        }
        let ParseStatus::Complete(head_len) =
            parse_header_lines(buf, &mut self.next, headers, limits)?
        else {
            return Ok(ParseStatus::Incomplete);
        };
        // Read again only for a head that took more than one call.
        let line = match line {
            Some(line) => line,
            None => start_line(&buf[..self.line_end])?,
        };
        *self = Self::default();
        Ok(ParseStatus::Complete((head_len, line)))
    }

    /// [`parse_request_head`], on from where the last call got to.
    pub fn request(
        &mut self,
        buf: &[u8],
        headers: &mut ParsedHeaders,
        limits: Limits,
    ) -> Result<ParseStatus<RequestHead>, ParseError> {
        let ParseStatus::Complete((head_len, line)) = self.lines(
            buf,
            headers,
            limits,
            ParseError::UriTooLong,
            parse_request_line,
        )?
        else {
            return Ok(ParseStatus::Incomplete);
        };

        // Host, Expect, framing (anti-smuggling) and keep-alive.
        validate_request_host(buf, headers, line.version)?;
        let expect_continue = validate_expect(buf, headers)?;
        let framing = resolve_request_framing(line.version, buf, headers)?;
        let keep_alive = resolve_keep_alive(buf, headers, line.version);

        Ok(ParseStatus::Complete(RequestHead {
            method_off: 0,
            method_len: line.method_len,
            target_off: u32::from(line.method_len) + 1,
            target_len: line.target_len,
            version: line.version,
            head_len,
            framing,
            keep_alive,
            expect_continue,
        }))
    }

    /// [`parse_response_head`], on from where the last call got to.
    pub fn response(
        &mut self,
        buf: &[u8],
        req_is_head: bool,
        headers: &mut ParsedHeaders,
        limits: Limits,
    ) -> Result<ParseStatus<ResponseHead>, ParseError> {
        let ParseStatus::Complete((head_len, (version, status))) = self.lines(
            buf,
            headers,
            limits,
            ParseError::HeadersTooLarge,
            parse_status_line,
        )?
        else {
            return Ok(ParseStatus::Incomplete);
        };

        let framing = resolve_response_framing(req_is_head, status, buf, headers)?;
        let keep_alive =
            framing != BodyFraming::UntilEof && resolve_keep_alive(buf, headers, version);

        Ok(ParseStatus::Complete(ResponseHead {
            version,
            status,
            head_len,
            framing,
            keep_alive,
        }))
    }
}

struct RequestLine {
    method_len: u16,
    target_len: u32,
    version: Version,
}

/// `METHOD SP REQUEST-TARGET SP HTTP/1.x`.
fn parse_request_line(line: &[u8]) -> Result<RequestLine, ParseError> {
    let sp1 = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or(ParseError::MalformedStartLine)?;
    if sp1 == 0 || sp1 > 32 {
        return Err(ParseError::MalformedStartLine);
    }
    if !line[..sp1].iter().all(|&b| TCHAR_LUT[b as usize]) {
        return Err(ParseError::MalformedStartLine);
    }

    let rest = &line[sp1 + 1..];
    let sp2_rel = rest
        .iter()
        .position(|&b| b == b' ')
        .ok_or(ParseError::MalformedStartLine)?;
    if sp2_rel == 0 {
        return Err(ParseError::MalformedStartLine);
    }
    // Visible ASCII only (`0x21..=0x7E`); rejects spaces, tabs, CTLs, NUL, non-ASCII.
    if !rest[..sp2_rel].iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(ParseError::InvalidRequestTarget);
    }
    Ok(RequestLine {
        method_len: sp1 as u16,
        target_len: sp2_rel as u32,
        version: parse_version(&rest[sp2_rel + 1..])?,
    })
}

/// `HTTP/1.x SP DDD [SP reason-phrase]`.
fn parse_status_line(line: &[u8]) -> Result<(Version, u16), ParseError> {
    if line.len() < 12 {
        return Err(ParseError::MalformedStartLine);
    }
    let version = parse_version(&line[..8])?;
    if line[8] != b' ' {
        return Err(ParseError::MalformedStartLine);
    }
    let d0 = line[9];
    let d1 = line[10];
    let d2 = line[11];
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return Err(ParseError::InvalidStatusCode);
    }
    let status = ((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16);
    if !(100..=599).contains(&status) {
        return Err(ParseError::InvalidStatusCode);
    }
    // Optional SP + reason-phrase (if extra bytes exist, byte 12 must be SP).
    if line.len() > 12 && line[12] != b' ' {
        return Err(ParseError::MalformedStartLine);
    }
    Ok((version, status))
}

#[inline]
fn parse_version(bytes: &[u8]) -> Result<Version, ParseError> {
    if bytes == b"HTTP/1.1" {
        Ok(Version::Http11)
    } else if bytes == b"HTTP/1.0" {
        Ok(Version::Http10)
    } else if bytes.len() == 8
        && bytes.starts_with(b"HTTP/")
        && bytes[5].is_ascii_digit()
        && bytes[6] == b'.'
        && bytes[7].is_ascii_digit()
    {
        Err(ParseError::UnsupportedVersion)
    } else {
        Err(ParseError::MalformedStartLine)
    }
}

/// [`find_ctl_or_crlf`]; tests count the bytes it looks at.
#[inline]
fn scan(buf: &[u8]) -> Option<usize> {
    let found = find_ctl_or_crlf(buf);
    #[cfg(test)]
    tests::count(found.map_or(buf.len(), |at| at + 1));
    found
}

/// Scan `buf` for the first `\r\n` within `max_len` bytes, rejecting bare
/// `\n` and any forbidden CTL/DEL bytes before `\r\n`.
fn find_crlf_line(
    buf: &[u8],
    max_len: usize,
    too_long: ParseError,
) -> Result<ParseStatus<usize>, ParseError> {
    find_crlf_line_from(buf, 0, max_len, too_long)
}

/// [`find_crlf_line`] when the first `from` bytes are known to hold no CTL.
fn find_crlf_line_from(
    buf: &[u8],
    from: usize,
    max_len: usize,
    too_long: ParseError,
) -> Result<ParseStatus<usize>, ParseError> {
    let cap = buf.len().min(max_len);
    let from = from.min(cap);
    match scan(&buf[from..cap]).map(|at| from + at) {
        Some(pos) => match buf[pos] {
            b'\r' => {
                if pos + 1 >= buf.len() {
                    if buf.len() >= max_len {
                        return Err(too_long);
                    }
                    return Ok(ParseStatus::Incomplete);
                }
                if buf[pos + 1] != b'\n' {
                    return Err(ParseError::MalformedStartLine);
                }
                Ok(ParseStatus::Complete(pos))
            }
            b'\n' => Err(ParseError::BareLf),
            _ => Err(ParseError::InvalidHeaderValue),
        },
        None => {
            if buf.len() >= max_len {
                Err(too_long)
            } else {
                Ok(ParseStatus::Incomplete)
            }
        }
    }
}

/// Parse header lines starting at `*next` in `buf` until the terminating
/// empty line `\r\n`. Returns the byte offset immediately after the final
/// `\r\n`; until then, `*next` is the start of the first line not yet read.
fn parse_header_lines(
    buf: &[u8],
    next: &mut usize,
    headers: &mut ParsedHeaders,
    limits: Limits,
) -> Result<ParseStatus<usize>, ParseError> {
    loop {
        let pos = *next;
        if pos >= limits.max_header_bytes {
            return Err(ParseError::HeadersTooLarge);
        }
        if pos >= buf.len() {
            return Ok(ParseStatus::Incomplete);
        }
        let first = buf[pos];
        if first == b'\r' {
            if pos + 1 >= buf.len() {
                return Ok(ParseStatus::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(ParseError::MalformedStartLine);
            }
            let end = pos + 2;
            if end > limits.max_header_bytes {
                return Err(ParseError::HeadersTooLarge);
            }
            return Ok(ParseStatus::Complete(end));
        }
        if first == b'\n' {
            return Err(ParseError::BareLf);
        }
        // Reject obs-fold (multiline folded header starting with SP/HTAB).
        if first == b' ' || first == b'\t' {
            return Err(ParseError::ObsFold);
        }
        if headers.len() >= limits.max_headers {
            return Err(ParseError::HeadersTooLarge);
        }

        // Scan header name up to `:` — every byte must be a valid `tchar`
        // (rejects spaces/tabs before `:`, empty names, CTLs, non-ASCII).
        let max_end = buf.len().min(limits.max_header_bytes);
        let mut colon = pos;
        loop {
            if colon >= max_end {
                #[cfg(test)]
                tests::count(colon - pos);
                if buf.len() >= limits.max_header_bytes {
                    return Err(ParseError::HeadersTooLarge);
                }
                return Ok(ParseStatus::Incomplete);
            }
            let b = buf[colon];
            if b == b':' {
                break;
            }
            if !TCHAR_LUT[b as usize] {
                return Err(ParseError::InvalidHeaderName);
            }
            colon += 1;
        }
        let name_len = colon - pos;
        #[cfg(test)]
        tests::count(name_len);
        if name_len == 0 || name_len > u16::MAX as usize {
            return Err(ParseError::InvalidHeaderName);
        }

        // Scan header value up to `\r\n` using SIMD/SWAR CTL scanner.
        let val_scan_start = colon + 1;
        if val_scan_start >= buf.len() {
            if buf.len() >= limits.max_header_bytes {
                return Err(ParseError::HeadersTooLarge);
            }
            return Ok(ParseStatus::Incomplete);
        }
        let rel_end = match scan(&buf[val_scan_start..max_end]) {
            Some(off) => {
                let abs = val_scan_start + off;
                match buf[abs] {
                    b'\r' => {
                        if abs + 1 >= buf.len() {
                            if buf.len() >= limits.max_header_bytes {
                                return Err(ParseError::HeadersTooLarge);
                            }
                            return Ok(ParseStatus::Incomplete);
                        }
                        if buf[abs + 1] != b'\n' {
                            return Err(ParseError::InvalidHeaderValue);
                        }
                        abs
                    }
                    b'\n' => return Err(ParseError::BareLf),
                    _ => return Err(ParseError::InvalidHeaderValue),
                }
            }
            None => {
                if buf.len() >= limits.max_header_bytes {
                    return Err(ParseError::HeadersTooLarge);
                }
                return Ok(ParseStatus::Incomplete);
            }
        };

        // Trim leading and trailing OWS (SP / HTAB) per RFC 9110 §5.5.
        let mut vs = val_scan_start;
        let mut ve = rel_end;
        while vs < ve && matches!(buf[vs], b' ' | b'\t') {
            vs += 1;
        }
        while ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
            ve -= 1;
        }
        let val_len = ve - vs;
        if val_len > u16::MAX as usize {
            return Err(ParseError::HeadersTooLarge);
        }

        let known = KnownHeader::from_bytes(&buf[pos..colon]);
        headers.push(RawHeader {
            name_off: pos as u32,
            name_len: name_len as u16,
            val_off: vs as u32,
            val_len: val_len as u16,
            known,
        });

        *next = rel_end + 2;
    }
}

/// Validate RFC 9110 §7.2 / RFC 9112 §3.2 `Host` rules: HTTP/1.1 MUST carry
/// exactly one `Host`, and its value is an authority by the rule every
/// version shares (`crate::semantics::is_valid_host`; empty is allowed in
/// HTTP/1.x only).
fn validate_request_host(
    buf: &[u8],
    headers: &ParsedHeaders,
    version: Version,
) -> Result<(), ParseError> {
    let mut count = 0usize;
    for h in headers.iter_known(KnownHeader::Host) {
        count += 1;
        if count > 1 {
            return Err(ParseError::InvalidHost);
        }
        let val = h.value(buf);
        if !crate::semantics::is_valid_host(version.to_http(), val) {
            return Err(ParseError::InvalidHost);
        }
    }
    if version == Version::Http11 && count != 1 {
        return Err(ParseError::InvalidHost);
    }
    Ok(())
}

/// Validate `Expect` header per RFC 9110 §10.1.1 (only `100-continue` allowed).
fn validate_expect(buf: &[u8], headers: &ParsedHeaders) -> Result<bool, ParseError> {
    let mut expect_100 = false;
    for h in headers.iter_known(KnownHeader::Expect) {
        let val = h.value(buf);
        if val.eq_ignore_ascii_case(b"100-continue") {
            expect_100 = true;
        } else {
            return Err(ParseError::ExpectationFailed);
        }
    }
    Ok(expect_100)
}

/// Parse all `Content-Length` headers strictly: exact ASCII digits only, no
/// signs/spaces inside numbers, checked `u64`, all comma-separated or
/// repeated values MUST be numerically identical.
fn parse_content_length(buf: &[u8], headers: &ParsedHeaders) -> Result<Option<u64>, ParseError> {
    // The value rule every version shares (crate::semantics).
    let mut found: Option<u64> = None;
    for h in headers.iter_known(KnownHeader::ContentLength) {
        found = Some(
            crate::semantics::content_length_value(h.value(buf), found)
                .map_err(|_| ParseError::InvalidContentLength)?,
        );
    }
    Ok(found)
}

/// Validate `Transfer-Encoding` headers on requests (strict anti-smuggling):
/// ONLY a single `chunked` coding is accepted; duplicate `chunked`,
/// non-final `chunked`, empty tokens, or unknown codings are rejected.
fn parse_request_transfer_encoding(
    buf: &[u8],
    headers: &ParsedHeaders,
) -> Result<bool, ParseError> {
    let mut seen_any = false;
    let mut codings = 0usize;
    for h in headers.iter_known(KnownHeader::TransferEncoding) {
        seen_any = true;
        let val = h.value(buf);
        if val.is_empty() {
            return Err(ParseError::InvalidTransferEncoding);
        }
        for part in val.split(|&b| b == b',') {
            let token = trim_ows(part);
            if token.is_empty() {
                return Err(ParseError::InvalidTransferEncoding);
            }
            codings += 1;
            if token.eq_ignore_ascii_case(b"chunked") {
                if codings > 1 {
                    // Reject `chunked, chunked` or `foo, chunked` on requests.
                    return Err(ParseError::InvalidTransferEncoding);
                }
            } else {
                // Unknown or non-chunked transfer coding on a request.
                return Err(ParseError::UnsupportedTransferEncoding);
            }
        }
    }
    if seen_any && codings != 1 {
        return Err(ParseError::InvalidTransferEncoding);
    }
    Ok(seen_any)
}

/// Validate response `Transfer-Encoding`: only a single `chunked` coding is
/// supported (unhandled codings such as `gzip, chunked` are rejected so
/// compressed transfer payloads cannot bypass upstream/WAF framing).
fn parse_response_transfer_encoding(
    buf: &[u8],
    headers: &ParsedHeaders,
) -> Result<bool, ParseError> {
    parse_request_transfer_encoding(buf, headers).map_err(|e| match e {
        ParseError::UnsupportedTransferEncoding => ParseError::InvalidTransferEncoding,
        other => other,
    })
}

fn resolve_request_framing(
    version: Version,
    buf: &[u8],
    headers: &ParsedHeaders,
) -> Result<BodyFraming, ParseError> {
    let has_te = headers.get_first(KnownHeader::TransferEncoding).is_some();
    let has_cl = headers.get_first(KnownHeader::ContentLength).is_some();
    // RFC 9112 §6.3 item 3: reject CL + TE together unconditionally!
    if has_te && has_cl {
        return Err(ParseError::ConflictingFraming);
    }
    if has_te {
        // RFC 9112 §6.1 / §6.3: HTTP/1.0 does not define Transfer-Encoding.
        if version == Version::Http10 {
            return Err(ParseError::InvalidTransferEncoding);
        }
        let chunked = parse_request_transfer_encoding(buf, headers)?;
        return Ok(if chunked {
            BodyFraming::Chunked
        } else {
            BodyFraming::Empty
        });
    }
    if let Some(len) = parse_content_length(buf, headers)? {
        return Ok(if len == 0 {
            BodyFraming::Empty
        } else {
            BodyFraming::Fixed(len)
        });
    }
    Ok(BodyFraming::Empty)
}

fn resolve_response_framing(
    req_is_head: bool,
    status: u16,
    buf: &[u8],
    headers: &ParsedHeaders,
) -> Result<BodyFraming, ParseError> {
    let has_te = headers.get_first(KnownHeader::TransferEncoding).is_some();
    let has_cl = headers.get_first(KnownHeader::ContentLength).is_some();
    // RFC 9112 §6.3: 1xx responses (including 101 Switching Protocols) MUST NOT
    // contain Content-Length or Transfer-Encoding.
    if (100..200).contains(&status) && (has_cl || has_te) {
        return Err(ParseError::ConflictingFraming);
    }
    // Still reject smuggled CL+TE from a broken/malicious upstream!
    if has_te && has_cl {
        return Err(ParseError::ConflictingFraming);
    }
    // Validate syntax of CL/TE even on HEAD/204/304 so malformed upstream
    // responses are never blindly forwarded.
    let cl = if has_cl {
        parse_content_length(buf, headers)?
    } else {
        None
    };
    let chunked = if has_te {
        parse_response_transfer_encoding(buf, headers)?
    } else {
        false
    };
    // RFC 9112 §6.3 item 1: HEAD, 1xx, 204, 304 NEVER have a wire body.
    if req_is_head || (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok(BodyFraming::Empty);
    }
    if chunked {
        return Ok(BodyFraming::Chunked);
    }
    if let Some(len) = cl {
        return Ok(if len == 0 {
            BodyFraming::Empty
        } else {
            BodyFraming::Fixed(len)
        });
    }
    Ok(BodyFraming::UntilEof)
}

/// Resolve whether the connection stays alive per RFC 9112 §9.3.
pub fn resolve_keep_alive(buf: &[u8], headers: &ParsedHeaders, version: Version) -> bool {
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    for h in headers.iter_known(KnownHeader::Connection) {
        for token in h.value(buf).split(|&b| b == b',') {
            let t = trim_ows(token);
            if t.eq_ignore_ascii_case(b"close") {
                saw_close = true;
            } else if t.eq_ignore_ascii_case(b"keep-alive") {
                saw_keep_alive = true;
            }
        }
    }
    if saw_close {
        false
    } else {
        match version {
            Version::Http11 => true,
            Version::Http10 => saw_keep_alive,
        }
    }
}

/// True if `Connection` lists `token` (case-insensitive, comma-separated).
pub fn has_connection_token(buf: &[u8], headers: &ParsedHeaders, target: &[u8]) -> bool {
    for h in headers.iter_known(KnownHeader::Connection) {
        for token in h.value(buf).split(|&b| b == b',') {
            if trim_ows(token).eq_ignore_ascii_case(target) {
                return true;
            }
        }
    }
    false
}

#[inline]
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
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

// ---------------------------------------------------------------------------
// Strict incremental RFC 9112 §7.1 Chunked Transfer-Coding Decoder
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(u64),
    DataCrlf,
    Trailers { bytes_seen: usize, count: usize },
    Done,
}

/// Output of one step of [`ChunkDecoder::decode`].
#[derive(Debug, PartialEq, Eq)]
pub enum ChunkStep {
    /// Need more bytes from the socket (buffer has fewer bytes than needed).
    NeedMore,
    /// Decoded a chunk payload slice `buf[start..end]`; caller MUST consume
    /// `consumed` bytes from `buf` after reading `buf[start..end]`.
    Data {
        start: usize,
        end: usize,
        consumed: usize,
    },
    /// Chunked stream finished cleanly; caller MUST consume `consumed` bytes
    /// from `buf` (any bytes after `consumed` belong to the next pipelined
    /// message).
    Done { consumed: usize },
}

/// Strict incremental HTTP/1.1 chunked body decoder.
#[derive(Debug)]
pub struct ChunkDecoder {
    state: ChunkState,
    max_trailer_bytes: usize,
    /// Bytes of the unfinished size or trailer line already searched.
    line_seen: usize,
}

impl ChunkDecoder {
    pub fn new() -> Self {
        Self {
            state: ChunkState::SizeLine,
            max_trailer_bytes: DEFAULT_MAX_TRAILER_BYTES,
            line_seen: 0,
        }
    }

    pub fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    /// The end of the line at the start of `rem`, once it is all there.
    fn line(&mut self, rem: &[u8], max: usize) -> Result<Option<usize>, ParseError> {
        match find_crlf_line_from(rem, self.line_seen, max, ParseError::InvalidChunked) {
            Ok(ParseStatus::Complete(end)) => {
                self.line_seen = 0;
                Ok(Some(end))
            }
            // The last byte may be the CR of the ending still coming.
            Ok(ParseStatus::Incomplete) => {
                self.line_seen = rem.len() - usize::from(rem.last() == Some(&b'\r'));
                Ok(None)
            }
            Err(_) => Err(ParseError::InvalidChunked),
        }
    }

    /// Advance the chunked decoder against `buf`.
    /// Callers must consume `consumed` bytes from `buf` whenever `Data` or
    /// `Done` is returned, or when `NeedMore` is returned after partial
    /// header consumption is never needed (all state transitions consume
    /// atomically on return).
    pub fn decode(&mut self, buf: &[u8]) -> Result<ChunkStep, ParseError> {
        let mut off = 0usize;
        loop {
            match self.state {
                ChunkState::Done => return Ok(ChunkStep::Done { consumed: off }),
                ChunkState::SizeLine => {
                    let rem = &buf[off..];
                    if rem.is_empty() {
                        return Ok(if off > 0 {
                            ChunkStep::Data {
                                start: 0,
                                end: 0,
                                consumed: off,
                            }
                        } else {
                            ChunkStep::NeedMore
                        });
                    }
                    let Some(line_end) = self.line(rem, MAX_CHUNK_LINE_BYTES)? else {
                        return Ok(if off > 0 {
                            ChunkStep::Data {
                                start: 0,
                                end: 0,
                                consumed: off,
                            }
                        } else {
                            ChunkStep::NeedMore
                        });
                    };
                    let size = parse_chunk_size_line(&rem[..line_end])?;
                    off += line_end + 2;
                    if size == 0 {
                        self.state = ChunkState::Trailers {
                            bytes_seen: 0,
                            count: 0,
                        };
                    } else {
                        self.state = ChunkState::Data(size);
                    }
                }
                ChunkState::Data(remaining) => {
                    let rem = &buf[off..];
                    if rem.is_empty() {
                        return Ok(if off > 0 {
                            ChunkStep::Data {
                                start: 0,
                                end: 0,
                                consumed: off,
                            }
                        } else {
                            ChunkStep::NeedMore
                        });
                    }
                    let take = (rem.len() as u64).min(remaining) as usize;
                    let start = off;
                    let end = off + take;
                    let left = remaining - take as u64;
                    if left == 0 {
                        self.state = ChunkState::DataCrlf;
                    } else {
                        self.state = ChunkState::Data(left);
                    }
                    return Ok(ChunkStep::Data {
                        start,
                        end,
                        consumed: end,
                    });
                }
                ChunkState::DataCrlf => {
                    let rem = &buf[off..];
                    if rem.len() < 2 {
                        if rem.len() == 1 && rem[0] != b'\r' {
                            return Err(ParseError::InvalidChunked);
                        }
                        return Ok(if off > 0 {
                            ChunkStep::Data {
                                start: 0,
                                end: 0,
                                consumed: off,
                            }
                        } else {
                            ChunkStep::NeedMore
                        });
                    }
                    if rem[0] != b'\r' || rem[1] != b'\n' {
                        return Err(ParseError::InvalidChunked);
                    }
                    off += 2;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailers {
                    mut bytes_seen,
                    mut count,
                } => {
                    let rem = &buf[off..];
                    if rem.is_empty() {
                        return Ok(if off > 0 {
                            ChunkStep::Data {
                                start: 0,
                                end: 0,
                                consumed: off,
                            }
                        } else {
                            ChunkStep::NeedMore
                        });
                    }
                    if rem[0] == b'\r' {
                        if rem.len() < 2 {
                            return Ok(if off > 0 {
                                ChunkStep::Data {
                                    start: 0,
                                    end: 0,
                                    consumed: off,
                                }
                            } else {
                                ChunkStep::NeedMore
                            });
                        }
                        if rem[1] != b'\n' {
                            return Err(ParseError::InvalidChunked);
                        }
                        off += 2;
                        self.state = ChunkState::Done;
                        return Ok(ChunkStep::Done { consumed: off });
                    }
                    if rem[0] == b'\n' || rem[0] == b' ' || rem[0] == b'\t' {
                        return Err(ParseError::InvalidChunked);
                    }
                    let budget = self.max_trailer_bytes.saturating_sub(bytes_seen);
                    if budget == 0 || count >= MAX_TRAILERS {
                        return Err(ParseError::InvalidChunked);
                    }
                    let Some(line_end) = self.line(rem, budget)? else {
                        return Ok(if off > 0 {
                            ChunkStep::Data {
                                start: 0,
                                end: 0,
                                consumed: off,
                            }
                        } else {
                            ChunkStep::NeedMore
                        });
                    };
                    validate_trailer_line(&rem[..line_end])?;
                    bytes_seen += line_end + 2;
                    count += 1;
                    off += line_end + 2;
                    self.state = ChunkState::Trailers { bytes_seen, count };
                }
            }
        }
    }
}

impl Default for ChunkDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Strictly parse `1*HEXDIG [ *( SP / HTAB ) ";" chunk-ext ]`.
/// Rejects leading whitespace, `+`/`-`/`0x`, overflow (> u64), and invalid
/// bytes after the hex digits unless starting a `;` chunk extension.
fn parse_chunk_size_line(line: &[u8]) -> Result<u64, ParseError> {
    if line.is_empty() {
        return Err(ParseError::InvalidChunked);
    }
    let mut i = 0usize;
    let mut size = 0u64;
    let mut digits = 0usize;
    while i < line.len() {
        let b = line[i];
        let val = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => break,
        };
        digits += 1;
        // Cap hex digits to prevent leading-zero padding DoS / u64 overflow.
        if digits > 16 {
            return Err(ParseError::InvalidChunked);
        }
        size = size
            .checked_mul(16)
            .and_then(|v| v.checked_add(val))
            .ok_or(ParseError::InvalidChunked)?;
        i += 1;
    }
    if digits == 0 {
        return Err(ParseError::InvalidChunked);
    }
    // Optional BWS (SP/HTAB) before `;` chunk-ext (RFC 9112 §7.1.1).
    // Reject trailing whitespace without `;` or junk bytes after digits!
    if i < line.len() {
        let mut j = i;
        while j < line.len() && matches!(line[j], b' ' | b'\t') {
            j += 1;
        }
        if j >= line.len() || line[j] != b';' {
            return Err(ParseError::InvalidChunked);
        }
        // Rest of chunk-ext already verified CTL-free by `find_crlf_line`.
    }
    Ok(size)
}

/// Validate a chunked trailer line: valid `tchar` header name, `:`, valid
/// value, and forbid framing/routing headers in trailers (RFC 9110 §6.5.1).
fn validate_trailer_line(line: &[u8]) -> Result<(), ParseError> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(ParseError::InvalidChunked)?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|&b| TCHAR_LUT[b as usize]) {
        return Err(ParseError::InvalidChunked);
    }
    // Reject dangerous headers smuggled inside trailers.
    let known = KnownHeader::from_bytes(name);
    if matches!(
        known,
        KnownHeader::TransferEncoding
            | KnownHeader::ContentLength
            | KnownHeader::Host
            | KnownHeader::Connection
            | KnownHeader::KeepAlive
            | KnownHeader::Upgrade
            | KnownHeader::Te
            | KnownHeader::Trailer
            | KnownHeader::Authorization
            | KnownHeader::ProxyAuthorization
            | KnownHeader::ProxyAuthenticate
            | KnownHeader::ProxyConnection
    ) {
        return Err(ParseError::InvalidChunked);
    }
    Ok(())
}

#[cfg(test)]
#[path = "h1_tests.rs"]
mod tests;
