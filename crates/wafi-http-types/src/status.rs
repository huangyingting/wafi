//! The response status code (RFC 9110 §15): any three-digit code from 100
//! to 999, the registered ones as constants with their reason phrases, as
//! `http::StatusCode`.

use std::fmt;
use std::num::NonZeroU16;
use std::str::FromStr;

/// An HTTP status code, 100 to 999.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(NonZeroU16);

/// A number outside 100–999, or text that is not three digits.
pub struct InvalidStatusCode {
    _priv: (),
}

/// Every code 100–999 as three ASCII digits, for `as_str`, at index
/// `code - 100`. 1,024 entries (the last 124 unused) so that an index masked
/// with 1023 is provably in bounds: no check where `http` uses `unsafe`.
static DIGITS: [[u8; 3]; 1024] = {
    let mut out = [*b"000"; 1024];
    let mut code = 100;
    while code < 1000 {
        out[code - 100] = [
            b'0' + (code / 100) as u8,
            b'0' + (code / 10 % 10) as u8,
            b'0' + (code % 10) as u8,
        ];
        code += 1;
    }
    out
};

impl StatusCode {
    /// The status code for a number from 100 to 999.
    #[inline]
    pub const fn from_u16(src: u16) -> Result<StatusCode, InvalidStatusCode> {
        if src >= 100
            && src <= 999
            && let Some(code) = NonZeroU16::new(src)
        {
            return Ok(StatusCode(code));
        }
        Err(InvalidStatusCode { _priv: () })
    }

    /// The status code three ASCII digits spell (the first not 0).
    pub fn from_bytes(src: &[u8]) -> Result<StatusCode, InvalidStatusCode> {
        let &[a, b, c] = src else {
            return Err(InvalidStatusCode { _priv: () });
        };
        let digit = |d: u8| d.wrapping_sub(b'0');
        let (a, b, c) = (digit(a), digit(b), digit(c));
        if a == 0 || a > 9 || b > 9 || c > 9 {
            return Err(InvalidStatusCode { _priv: () });
        }
        StatusCode::from_u16(u16::from(a) * 100 + u16::from(b) * 10 + u16::from(c))
    }

    /// The code as a number.
    #[inline]
    pub const fn as_u16(&self) -> u16 {
        self.0.get()
    }

    /// The code as three digits.
    #[inline]
    pub fn as_str(&self) -> &str {
        // 0..=899 for a code of 100..=999; the mask changes nothing but
        // proves the index in bounds.
        let at = usize::from(self.0.get() - 100) & 1023;
        crate::ascii_str(&DIGITS[at])
    }

    /// The registered reason phrase, if the code is registered.
    pub fn canonical_reason(&self) -> Option<&'static str> {
        canonical_reason(self.0.get())
    }

    /// 1xx
    #[inline]
    pub fn is_informational(&self) -> bool {
        (100..200).contains(&self.0.get())
    }

    /// 2xx
    #[inline]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.0.get())
    }

    /// 3xx
    #[inline]
    pub fn is_redirection(&self) -> bool {
        (300..400).contains(&self.0.get())
    }

    /// 4xx
    #[inline]
    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.0.get())
    }

    /// 5xx
    #[inline]
    pub fn is_server_error(&self) -> bool {
        (500..600).contains(&self.0.get())
    }
}

impl fmt::Debug for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// `200 OK`; a code with no registered phrase as `<unknown status code>`.
impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}",
            self.0.get(),
            self.canonical_reason().unwrap_or("<unknown status code>")
        )
    }
}

impl Default for StatusCode {
    fn default() -> StatusCode {
        StatusCode::OK
    }
}

impl PartialEq<u16> for StatusCode {
    fn eq(&self, other: &u16) -> bool {
        self.as_u16() == *other
    }
}

impl PartialEq<StatusCode> for u16 {
    fn eq(&self, other: &StatusCode) -> bool {
        *self == other.as_u16()
    }
}

impl From<StatusCode> for u16 {
    fn from(status: StatusCode) -> u16 {
        status.0.get()
    }
}

impl FromStr for StatusCode {
    type Err = InvalidStatusCode;
    fn from_str(s: &str) -> Result<StatusCode, InvalidStatusCode> {
        StatusCode::from_bytes(s.as_bytes())
    }
}

impl From<&StatusCode> for StatusCode {
    fn from(status: &StatusCode) -> Self {
        *status
    }
}

impl TryFrom<&[u8]> for StatusCode {
    type Error = InvalidStatusCode;
    fn try_from(src: &[u8]) -> Result<Self, Self::Error> {
        StatusCode::from_bytes(src)
    }
}

impl TryFrom<&str> for StatusCode {
    type Error = InvalidStatusCode;
    fn try_from(src: &str) -> Result<Self, Self::Error> {
        src.parse()
    }
}

impl TryFrom<u16> for StatusCode {
    type Error = InvalidStatusCode;
    fn try_from(src: u16) -> Result<Self, Self::Error> {
        StatusCode::from_u16(src)
    }
}

/// The registered codes: constants and reason phrases (IANA's HTTP Status
/// Code Registry, the set `http` 1.x defines).
macro_rules! status_codes {
    ($(($num:expr, $name:ident, $phrase:expr);)+) => {
        impl StatusCode {
            $(
                #[doc = concat!(stringify!($num), " ", $phrase)]
                pub const $name: StatusCode = match StatusCode::from_u16($num) {
                    Ok(code) => code,
                    Err(_) => panic!("a registered code is 100-999"),
                };
            )+
        }

        fn canonical_reason(num: u16) -> Option<&'static str> {
            match num {
                $($num => Some($phrase),)+
                _ => None,
            }
        }
    };
}

status_codes! {
    (100, CONTINUE, "Continue");
    (101, SWITCHING_PROTOCOLS, "Switching Protocols");
    (102, PROCESSING, "Processing");
    (103, EARLY_HINTS, "Early Hints");
    (200, OK, "OK");
    (201, CREATED, "Created");
    (202, ACCEPTED, "Accepted");
    (203, NON_AUTHORITATIVE_INFORMATION, "Non Authoritative Information");
    (204, NO_CONTENT, "No Content");
    (205, RESET_CONTENT, "Reset Content");
    (206, PARTIAL_CONTENT, "Partial Content");
    (207, MULTI_STATUS, "Multi-Status");
    (208, ALREADY_REPORTED, "Already Reported");
    (226, IM_USED, "IM Used");
    (300, MULTIPLE_CHOICES, "Multiple Choices");
    (301, MOVED_PERMANENTLY, "Moved Permanently");
    (302, FOUND, "Found");
    (303, SEE_OTHER, "See Other");
    (304, NOT_MODIFIED, "Not Modified");
    (305, USE_PROXY, "Use Proxy");
    (307, TEMPORARY_REDIRECT, "Temporary Redirect");
    (308, PERMANENT_REDIRECT, "Permanent Redirect");
    (400, BAD_REQUEST, "Bad Request");
    (401, UNAUTHORIZED, "Unauthorized");
    (402, PAYMENT_REQUIRED, "Payment Required");
    (403, FORBIDDEN, "Forbidden");
    (404, NOT_FOUND, "Not Found");
    (405, METHOD_NOT_ALLOWED, "Method Not Allowed");
    (406, NOT_ACCEPTABLE, "Not Acceptable");
    (407, PROXY_AUTHENTICATION_REQUIRED, "Proxy Authentication Required");
    (408, REQUEST_TIMEOUT, "Request Timeout");
    (409, CONFLICT, "Conflict");
    (410, GONE, "Gone");
    (411, LENGTH_REQUIRED, "Length Required");
    (412, PRECONDITION_FAILED, "Precondition Failed");
    (413, PAYLOAD_TOO_LARGE, "Payload Too Large");
    (414, URI_TOO_LONG, "URI Too Long");
    (415, UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type");
    (416, RANGE_NOT_SATISFIABLE, "Range Not Satisfiable");
    (417, EXPECTATION_FAILED, "Expectation Failed");
    (418, IM_A_TEAPOT, "I'm a teapot");
    (421, MISDIRECTED_REQUEST, "Misdirected Request");
    (422, UNPROCESSABLE_ENTITY, "Unprocessable Entity");
    (423, LOCKED, "Locked");
    (424, FAILED_DEPENDENCY, "Failed Dependency");
    (425, TOO_EARLY, "Too Early");
    (426, UPGRADE_REQUIRED, "Upgrade Required");
    (428, PRECONDITION_REQUIRED, "Precondition Required");
    (429, TOO_MANY_REQUESTS, "Too Many Requests");
    (431, REQUEST_HEADER_FIELDS_TOO_LARGE, "Request Header Fields Too Large");
    (451, UNAVAILABLE_FOR_LEGAL_REASONS, "Unavailable For Legal Reasons");
    (500, INTERNAL_SERVER_ERROR, "Internal Server Error");
    (501, NOT_IMPLEMENTED, "Not Implemented");
    (502, BAD_GATEWAY, "Bad Gateway");
    (503, SERVICE_UNAVAILABLE, "Service Unavailable");
    (504, GATEWAY_TIMEOUT, "Gateway Timeout");
    (505, HTTP_VERSION_NOT_SUPPORTED, "HTTP Version Not Supported");
    (506, VARIANT_ALSO_NEGOTIATES, "Variant Also Negotiates");
    (507, INSUFFICIENT_STORAGE, "Insufficient Storage");
    (508, LOOP_DETECTED, "Loop Detected");
    (510, NOT_EXTENDED, "Not Extended");
    (511, NETWORK_AUTHENTICATION_REQUIRED, "Network Authentication Required");
}

impl fmt::Debug for InvalidStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidStatusCode").finish()
    }
}

impl fmt::Display for InvalidStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid status code")
    }
}

impl std::error::Error for InvalidStatusCode {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_text_and_reasons() {
        assert_eq!(StatusCode::from_u16(200).unwrap(), StatusCode::OK);
        assert_eq!(StatusCode::OK.as_str(), "200");
        assert_eq!(StatusCode::from_u16(999).unwrap().as_str(), "999");
        assert!(StatusCode::from_u16(99).is_err() && StatusCode::from_u16(1000).is_err());
        assert_eq!(
            StatusCode::from_bytes(b"404").unwrap(),
            StatusCode::NOT_FOUND
        );
        assert!(StatusCode::from_bytes(b"099").is_err() && StatusCode::from_bytes(b"20").is_err());
        assert_eq!(format!("{}", StatusCode::OK), "200 OK");
        assert_eq!(
            format!("{}", StatusCode::from_u16(599).unwrap()),
            "599 <unknown status code>"
        );
        assert_eq!(format!("{:?}", StatusCode::OK), "200");
    }
}
