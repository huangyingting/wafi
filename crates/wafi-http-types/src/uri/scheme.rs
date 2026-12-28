//! The scheme of a URI, as `http::uri::Scheme`: `http` and `https` without
//! allocation, anything else of `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`
//! (and `~`, which `http` admits too) kept as text.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use bytes::Bytes;

use super::byte_str::ByteStr;
use super::{ErrorKind, InvalidUri};

/// A URI scheme.
#[derive(Clone)]
pub struct Scheme {
    pub(super) inner: Inner,
}

#[derive(Clone)]
pub(super) enum Inner {
    /// No scheme (only inside a `Uri`, never handed out).
    None,
    Http,
    Https,
    Other(Box<ByteStr>),
}

/// What a scheme prefix of a URI turned out to be: the bytes to skip and
/// the scheme.
pub(super) enum Prefix {
    None,
    Http,
    Https,
    /// A scheme of this many bytes, followed by `://`.
    Other(usize),
}

// Schemes longer than this are refused (as `http` does).
const MAX_SCHEME_LEN: usize = 64;

/// The bytes of a scheme: letters, digits, `+`, `-`, `.`, `~`, and `:`
/// (which ends it).
const fn scheme_class(b: u8) -> u8 {
    match b {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'+' | b'-' | b'.' | b'~' => 1,
        b':' => b':',
        _ => 0,
    }
}

const fn build_classes() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = scheme_class(i as u8);
        i += 1;
    }
    t
}

static CLASSES: [u8; 256] = build_classes();

#[inline]
fn scheme_byte(b: u8) -> u8 {
    CLASSES[b as usize]
}

impl Scheme {
    /// `http`
    pub const HTTP: Scheme = Scheme { inner: Inner::Http };
    /// `https`
    pub const HTTPS: Scheme = Scheme {
        inner: Inner::Https,
    };

    pub(super) const fn empty() -> Self {
        Scheme { inner: Inner::None }
    }

    pub(super) fn is_none(&self) -> bool {
        matches!(self.inner, Inner::None)
    }

    /// The scheme as text.
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.inner {
            Inner::Http => "http",
            Inner::Https => "https",
            Inner::Other(s) => s,
            Inner::None => unreachable!("a Scheme handed out is never empty"),
        }
    }

    /// The scheme a URI starts with, if it starts with one followed by `://`.
    pub(super) fn parse_prefix(s: &[u8]) -> Result<Prefix, InvalidUri> {
        if s.len() >= 7 && s[..7].eq_ignore_ascii_case(b"http://") {
            return Ok(Prefix::Http);
        }
        if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"https://") {
            return Ok(Prefix::Https);
        }
        if s.len() > 3 {
            for i in 0..s.len() {
                match scheme_byte(s[i]) {
                    b':' => {
                        if s.len() < i + 3 || &s[i + 1..i + 3] != b"//" {
                            break;
                        }
                        if i > MAX_SCHEME_LEN {
                            return Err(ErrorKind::SchemeTooLong.into());
                        }
                        return Ok(Prefix::Other(i));
                    }
                    0 => break,
                    _ => {}
                }
            }
        }
        Ok(Prefix::None)
    }

    /// A scheme from text of a scheme alone.
    fn parse_exact(s: &[u8]) -> Result<Scheme, InvalidUri> {
        if s.eq_ignore_ascii_case(b"http") {
            return Ok(Scheme::HTTP);
        }
        if s.eq_ignore_ascii_case(b"https") {
            return Ok(Scheme::HTTPS);
        }
        if s.len() > MAX_SCHEME_LEN {
            return Err(ErrorKind::SchemeTooLong.into());
        }
        if s.iter().any(|&b| scheme_byte(b) != 1) {
            return Err(ErrorKind::InvalidScheme.into());
        }
        Ok(Scheme::other(Bytes::copy_from_slice(s)))
    }

    /// A scheme other than `http(s)` from bytes the caller checked.
    pub(super) fn other(bytes: Bytes) -> Scheme {
        Scheme {
            inner: Inner::Other(Box::new(ByteStr::from_checked(bytes))),
        }
    }
}

impl TryFrom<&[u8]> for Scheme {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &[u8]) -> Result<Self, Self::Error> {
        Scheme::parse_exact(s)
    }
}

impl TryFrom<&str> for Scheme {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Scheme::parse_exact(s.as_bytes())
    }
}

impl FromStr for Scheme {
    type Err = InvalidUri;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Scheme::parse_exact(s.as_bytes())
    }
}

impl fmt::Debug for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for Scheme {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for Scheme {
    fn eq(&self, other: &Scheme) -> bool {
        match (&self.inner, &other.inner) {
            (Inner::Http, Inner::Http) | (Inner::Https, Inner::Https) => true,
            (Inner::Other(a), Inner::Other(b)) => a.eq_ignore_ascii_case(b),
            (Inner::None, _) | (_, Inner::None) => {
                unreachable!("a Scheme handed out is never empty")
            }
            _ => false,
        }
    }
}

impl Eq for Scheme {}

impl PartialEq<str> for Scheme {
    fn eq(&self, other: &str) -> bool {
        self.as_str().eq_ignore_ascii_case(other)
    }
}

impl PartialEq<Scheme> for str {
    fn eq(&self, other: &Scheme) -> bool {
        other == self
    }
}

impl Hash for Scheme {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match &self.inner {
            Inner::None => {}
            Inner::Http => state.write_u8(1),
            Inner::Https => state.write_u8(2),
            Inner::Other(s) => {
                s.len().hash(state);
                for &b in s.as_bytes() {
                    state.write_u8(b.to_ascii_lowercase());
                }
            }
        }
    }
}
