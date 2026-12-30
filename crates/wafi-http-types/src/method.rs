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

/// Each byte itself if it may appear in a token, else 0.
const TOKEN_BYTE: [u8; 256] = {
    let mut table = [0; 256];
    let mut b = 0;
    while b < 256 {
        if TCHAR[b] {
            table[b] = b as u8;
        }
        b += 1;
    }
    table
};

/// The bytes of a method of 3 to 8 bytes as one word: its first and last
/// four bytes (overlapping below 8; a 3-byte one's first two and last
/// two), which together are every byte, so two methods of one length have
/// the same key only if they are the same.
#[inline(always)]
const fn key_of(src: &[u8]) -> u64 {
    let n = src.len();
    if n < 4 {
        return u16::from_le_bytes([src[0], src[1]]) as u64
            | (u16::from_le_bytes([src[n - 2], src[n - 1]]) as u64) << 16;
    }
    u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as u64
        | (u32::from_le_bytes([src[n - 4], src[n - 3], src[n - 2], src[n - 1]]) as u64) << 32
}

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
    /// The standard names are matched inline, at the caller; an extension
    /// method is made out of line.
    #[inline]
    pub fn from_bytes(src: &[u8]) -> Result<Method, InvalidMethod> {
        // By length first, then the bytes as one word against each name of
        // that length: a byte-by-byte match compiled to a test per byte
        // (seven for `OPTIONS`).
        let standard = match src.len() {
            3..=7 => {
                let key = key_of(src);
                let is = |name: &[u8]| key == key_of(name);
                match src.len() {
                    3 if is(b"GET") => Some(Inner::Get),
                    3 if is(b"PUT") => Some(Inner::Put),
                    4 if is(b"POST") => Some(Inner::Post),
                    4 if is(b"HEAD") => Some(Inner::Head),
                    5 if is(b"PATCH") => Some(Inner::Patch),
                    5 if is(b"TRACE") => Some(Inner::Trace),
                    5 if is(b"QUERY") => Some(Inner::Query),
                    6 if is(b"DELETE") => Some(Inner::Delete),
                    7 if is(b"OPTIONS") => Some(Inner::Options),
                    7 if is(b"CONNECT") => Some(Inner::Connect),
                    _ => None,
                }
            }
            _ => None,
        };
        match standard {
            Some(inner) => Ok(Method(inner)),
            None => Self::extension(src),
        }
    }

    /// An extension method, if `src` is a token.
    fn extension(src: &[u8]) -> Result<Method, InvalidMethod> {
        if src.len() <= Short::MAX {
            // Checked as it is copied, in one pass with no early exit (as
            // `http` does): each byte goes through the table, 0 if it may
            // not stand in a token. Copying the bytes as they are would be
            // compiled to a call to copy a few bytes and a second pass.
            let mut bytes = [0; Short::MAX];
            let mut ok = !src.is_empty();
            for (out, &b) in bytes.iter_mut().zip(src) {
                *out = TOKEN_BYTE[usize::from(b)];
                ok &= *out != 0;
            }
            if !ok {
                return Err(InvalidMethod { _priv: () });
            }
            return Ok(Method(Inner::Short(Short {
                bytes,
                len: src.len() as u8,
            })));
        }
        if !src.iter().all(|&b| TCHAR[usize::from(b)]) {
            return Err(InvalidMethod { _priv: () });
        }
        // Token bytes are ASCII.
        Ok(Method(Inner::Long(crate::ascii_str(src).into())))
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

    #[test]
    fn every_one_byte_change_of_a_standard_name_is_an_extension() {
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
        for m in &standard {
            let name = m.as_str().as_bytes();
            assert_eq!(Method::from_bytes(name).unwrap(), *m);
            assert!(matches!(
                Method::from_bytes(name).unwrap().0,
                Inner::Get
                    | Inner::Put
                    | Inner::Post
                    | Inner::Head
                    | Inner::Patch
                    | Inner::Trace
                    | Inner::Query
                    | Inner::Delete
                    | Inner::Options
                    | Inner::Connect
            ));
            for at in 0..name.len() {
                for b in 0..=255u8 {
                    if b == name[at] || !TCHAR[usize::from(b)] {
                        continue;
                    }
                    let mut other = name.to_vec();
                    other[at] = b;
                    let parsed = Method::from_bytes(&other).unwrap();
                    assert!(matches!(parsed.0, Inner::Short(_)), "{other:?}");
                    assert_eq!(parsed.as_str().as_bytes(), &other[..]);
                }
            }
            // Shorter and longer by a byte.
            assert!(matches!(
                Method::from_bytes(&name[1..]).unwrap().0,
                Inner::Short(_)
            ));
            let mut longer = name.to_vec();
            longer.push(b'X');
            assert!(matches!(
                Method::from_bytes(&longer).unwrap().0,
                Inner::Short(_)
            ));
        }
    }

    #[test]
    fn every_byte_at_every_place_either_side_of_the_short_limit() {
        for len in 1..=Short::MAX + 2 {
            for at in 0..len {
                for b in 0..=255u8 {
                    let mut src = vec![b'X'; len];
                    src[at] = b;
                    let m = Method::from_bytes(&src);
                    assert_eq!(m.is_ok(), TCHAR[usize::from(b)], "{len} {at} {b}");
                    if let Ok(m) = m {
                        assert_eq!(m.as_str().as_bytes(), &src[..]);
                        assert_eq!(m.clone(), m);
                    }
                }
            }
        }
    }
}
