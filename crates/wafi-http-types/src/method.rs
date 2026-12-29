//! The request method (RFC 9110 §9): the standard ones as constants, any
//! other token as an extension method, as `http::Method`.

use std::fmt;
use std::str::FromStr;

/// An HTTP request method.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Method(Inner);

/// A method that is not a token (RFC 9110 §5.6.2), or empty.
pub struct InvalidMethod {
    _priv: (),
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Inner {
    Options,
    Get,
    Post,
    Put,
    Delete,
    Head,
    Trace,
    Connect,
    Patch,
    Query,
    /// An extension method of up to `Short::MAX` bytes, held in place.
    Short(Short),
    /// A longer extension method.
    Long(Box<str>),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Short {
    bytes: [u8; Short::MAX],
    len: u8,
}

impl Short {
    const MAX: usize = 15;

    fn as_str(&self) -> &str {
        // Only token bytes (ASCII) are ever stored.
        crate::ascii_str(&self.bytes[..usize::from(self.len)])
    }
}

/// The bytes of a method of 3 to 8 bytes as one integer: two loads that
/// overlap, so that each length has one key per spelling (the length is
/// compared too). Const, so the standard methods' keys are constants.
#[inline(always)]
const fn method_key(src: &[u8]) -> u64 {
    let n = src.len();
    if n < 4 {
        // 3 bytes: two, then the last.
        (src[0] as u64) | (src[1] as u64) << 8 | (src[2] as u64) << 16
    } else {
        let lo = u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as u64;
        let hi = u32::from_le_bytes([src[n - 4], src[n - 3], src[n - 2], src[n - 1]]) as u64;
        lo | hi << 32
    }
}

/// Whether each byte may appear in a token (`tchar`, RFC 9110 §5.6.2).
const TCHAR: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 256 {
        let c = b as u8;
        table[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        b += 1;
    }
    table
};

impl Method {
    /// GET
    pub const GET: Method = Method(Inner::Get);
    /// POST
    pub const POST: Method = Method(Inner::Post);
    /// PUT
    pub const PUT: Method = Method(Inner::Put);
    /// DELETE
    pub const DELETE: Method = Method(Inner::Delete);
    /// HEAD
    pub const HEAD: Method = Method(Inner::Head);
    /// OPTIONS
    pub const OPTIONS: Method = Method(Inner::Options);
    /// CONNECT
    pub const CONNECT: Method = Method(Inner::Connect);
    /// PATCH
    pub const PATCH: Method = Method(Inner::Patch);
    /// TRACE
    pub const TRACE: Method = Method(Inner::Trace);
    /// QUERY
    pub const QUERY: Method = Method(Inner::Query);

    /// The method these bytes name: a standard one (case-sensitive, as
    /// RFC 9110 has it), else an extension method if they are a token.
    pub fn from_bytes(src: &[u8]) -> Result<Method, InvalidMethod> {
        // By length, then the bytes as one integer: a compare or two for
        // most requests, where matching the bytes compares them one by one.
        // Anything else out of line, so that this inlines into its callers.
        let key = match src.len() {
            3..=8 => method_key(src),
            _ => return Method::extension(src),
        };
        let inner = match (src.len(), key) {
            (3, k) if k == const { method_key(b"GET") } => Inner::Get,
            (3, k) if k == const { method_key(b"PUT") } => Inner::Put,
            (4, k) if k == const { method_key(b"POST") } => Inner::Post,
            (4, k) if k == const { method_key(b"HEAD") } => Inner::Head,
            (5, k) if k == const { method_key(b"PATCH") } => Inner::Patch,
            (5, k) if k == const { method_key(b"TRACE") } => Inner::Trace,
            (5, k) if k == const { method_key(b"QUERY") } => Inner::Query,
            (6, k) if k == const { method_key(b"DELETE") } => Inner::Delete,
            (7, k) if k == const { method_key(b"OPTIONS") } => Inner::Options,
            (7, k) if k == const { method_key(b"CONNECT") } => Inner::Connect,
            _ => return Method::extension(src),
        };
        Ok(Method(inner))
    }

    /// A method other than the standard ones: token bytes only.
    #[inline(never)]
    fn extension(src: &[u8]) -> Result<Method, InvalidMethod> {
        if src.is_empty() {
            return Err(InvalidMethod { _priv: () });
        }
        if src.len() <= Short::MAX {
            // Checked as copied: one pass, and no call to copy a few bytes.
            let mut bytes = [0; Short::MAX];
            for (to, &b) in bytes.iter_mut().zip(src) {
                if !TCHAR[usize::from(b)] {
                    return Err(InvalidMethod { _priv: () });
                }
                *to = b;
            }
            return Ok(Method(Inner::Short(Short {
                bytes,
                len: src.len() as u8,
            })));
        }
        if !src.iter().all(|&b| TCHAR[usize::from(b)]) {
            return Err(InvalidMethod { _priv: () });
        }
        let text = std::str::from_utf8(src).map_err(|_| InvalidMethod { _priv: () })?;
        Ok(Method(Inner::Long(text.into())))
    }

    /// Whether the method is safe (RFC 9110 §9.2.1).
    pub fn is_safe(&self) -> bool {
        matches!(
            self.0,
            Inner::Get | Inner::Head | Inner::Options | Inner::Trace | Inner::Query
        )
    }

    /// Whether the method is idempotent (RFC 9110 §9.2.2).
    pub fn is_idempotent(&self) -> bool {
        matches!(self.0, Inner::Put | Inner::Delete) || self.is_safe()
    }

    /// The method's name.
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Inner::Options => "OPTIONS",
            Inner::Get => "GET",
            Inner::Post => "POST",
            Inner::Put => "PUT",
            Inner::Delete => "DELETE",
            Inner::Head => "HEAD",
            Inner::Trace => "TRACE",
            Inner::Connect => "CONNECT",
            Inner::Patch => "PATCH",
            Inner::Query => "QUERY",
            Inner::Short(short) => short.as_str(),
            Inner::Long(long) => long,
        }
    }
}

impl AsRef<str> for Method {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Ord for Method {
    fn cmp(&self, other: &Method) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Method {
    fn partial_cmp(&self, other: &Method) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq<&Method> for Method {
    fn eq(&self, other: &&Method) -> bool {
        self == *other
    }
}

impl PartialEq<Method> for &Method {
    fn eq(&self, other: &Method) -> bool {
        *self == other
    }
}

impl PartialEq<str> for Method {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<Method> for str {
    fn eq(&self, other: &Method) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<&str> for Method {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<Method> for &str {
    fn eq(&self, other: &Method) -> bool {
        *self == other.as_str()
    }
}

impl fmt::Debug for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Default for Method {
    fn default() -> Method {
        Method::GET
    }
}

impl From<&Method> for Method {
    fn from(method: &Method) -> Self {
        method.clone()
    }
}

impl TryFrom<&[u8]> for Method {
    type Error = InvalidMethod;
    fn try_from(src: &[u8]) -> Result<Self, Self::Error> {
        Method::from_bytes(src)
    }
}

impl TryFrom<&str> for Method {
    type Error = InvalidMethod;
    fn try_from(src: &str) -> Result<Self, Self::Error> {
        Method::from_bytes(src.as_bytes())
    }
}

impl FromStr for Method {
    type Err = InvalidMethod;
    fn from_str(src: &str) -> Result<Self, Self::Err> {
        Method::from_bytes(src.as_bytes())
    }
}

impl fmt::Debug for InvalidMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidMethod").finish()
    }
}

impl fmt::Display for InvalidMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP method")
    }
}

impl std::error::Error for InvalidMethod {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_and_extension_methods() {
        assert_eq!(Method::from_bytes(b"GET").unwrap(), Method::GET);
        assert_eq!(Method::GET, "GET");
        assert_eq!("GET", &Method::GET);
        assert_eq!(Method::from_bytes(b"get").unwrap().as_str(), "get");
        let long = "This_is_a_very_long_method.It_is_valid_but_unlikely.";
        assert_eq!(Method::from_str(long).unwrap(), long);
        let fifteen = "A".repeat(Short::MAX);
        assert_eq!(Method::from_str(&fifteen).unwrap(), fifteen.as_str());
        assert!(Method::from_bytes(b"").is_err());
        assert!(Method::from_bytes(&[0xC0]).is_err());
        assert!(Method::from_bytes(b"GE T").is_err());
        assert!(!Method::POST.is_safe() && Method::PUT.is_idempotent());
    }

    /// Each standard method with any one byte changed is an extension
    /// method of those bytes (or refused), never a standard one: the
    /// integer keys cover every byte.
    #[test]
    fn standard_methods_differ_by_any_byte() {
        let standard = [
            Method::GET,
            Method::PUT,
            Method::POST,
            Method::HEAD,
            Method::PATCH,
            Method::TRACE,
            Method::QUERY,
            Method::DELETE,
            Method::OPTIONS,
            Method::CONNECT,
        ];
        for method in &standard {
            let name = method.as_str().as_bytes();
            assert_eq!(&Method::from_bytes(name).unwrap(), method);
            for at in 0..name.len() {
                for b in 0..=255u8 {
                    let mut src = name.to_vec();
                    src[at] = b;
                    let Ok(parsed) = Method::from_bytes(&src) else {
                        continue;
                    };
                    assert_eq!(parsed.as_str().as_bytes(), &src[..]);
                    if src != name {
                        assert!(!standard.contains(&parsed), "{src:?}");
                        assert!(matches!(parsed.0, Inner::Short(_)), "{src:?}");
                    }
                }
            }
        }
    }

    /// Every byte at every place of a method of every length around the
    /// in-place size: accepted exactly when all its bytes are token bytes,
    /// and then kept as sent.
    #[test]
    fn methods_are_checked_byte_by_byte() {
        for len in 1..=Short::MAX + 2 {
            for at in 0..len {
                for b in 0..=255u8 {
                    let mut src = vec![b'X'; len];
                    src[at] = b;
                    let method = Method::from_bytes(&src);
                    assert_eq!(method.is_ok(), TCHAR[usize::from(b)], "{src:?}");
                    if let Ok(method) = method {
                        assert_eq!(method.as_str().as_bytes(), &src[..]);
                    }
                }
            }
        }
    }
}
