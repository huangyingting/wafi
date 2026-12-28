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
}

// Schemes longer than this are refused (as `http` does).
const MAX_SCHEME_LEN: usize = 64;

/// The bytes of a scheme (RFC 3986 §3.1: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`),
/// plus `:` which ends it in a URI prefix.
const fn scheme_class(b: u8) -> u8 {
    match b {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'+' | b'-' | b'.' => 1,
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

    /// `http://` or `https://` at the start of `s`, in any case.
    #[inline]
    pub(super) fn known_prefix(s: &[u8]) -> Prefix {
        // One 8-byte load and two compares instead of two case-insensitive
        // byte loops. OR-ing 0x20 lowercases a letter, and maps no other
        // byte onto `h`, `t`, `p` or `s` (each has only its two cases), so
        // the letters compare exactly in any case; `:` and `/` compare as
        // they are.
        const HTTP: u64 = u64::from_le_bytes(*b"http://\0");
        const HTTPS: u64 = u64::from_le_bytes(*b"https://");
        if let Some(first) = s.first_chunk::<8>() {
            let x = u64::from_le_bytes(*first);
            if (x | 0x0000_0000_2020_2020) & 0x00ff_ffff_ffff_ffff == HTTP {
                return Prefix::Http;
            }
            if x | 0x0000_0020_2020_2020 == HTTPS {
                return Prefix::Https;
            }
            return Prefix::None;
        }
        if s.eq_ignore_ascii_case(b"http://") {
            return Prefix::Http;
        }
        Prefix::None
    }

    /// Given where an authority scan of all of `s` stopped (`end`: its first
    /// `/`, `?` or `#`, or the end), whether `s` starts with another scheme
    /// and `://`: `Some(n)` for a scheme of `n` bytes. `http` finds it with
    /// a scan of its own (the scheme ends at its first byte that is not a
    /// scheme character, which must be `:` followed by `//`, in a target
    /// longer than 3 bytes); here it comes from the scan the authority needs
    /// anyway: scheme characters are plain authority characters, so a
    /// `scheme://` prefix stops the authority scan just after its `:`.
    #[inline]
    pub(super) fn other_prefix(s: &[u8], end: usize) -> Result<Option<usize>, InvalidUri> {
        if s.len() <= 3 || end == 0 || end == s.len() || s[end - 1] != b':' {
            return Ok(None);
        }
        if !s[end..].starts_with(b"//") {
            return Ok(None);
        }
        let n = end - 1;
        // RFC 3986 §3.1: `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
        if n == 0 || !s[0].is_ascii_alphabetic() || !s[1..n].iter().all(|&b| scheme_byte(b) == 1) {
            return Ok(None);
        }
        if n > MAX_SCHEME_LEN {
            return Err(ErrorKind::SchemeTooLong.into());
        }
        Ok(Some(n))
    }

    /// A scheme from text of a scheme alone.
    fn parse_exact(s: &[u8]) -> Result<Scheme, InvalidUri> {
        if s.eq_ignore_ascii_case(b"http") {
            return Ok(Scheme::HTTP);
        }
        if s.eq_ignore_ascii_case(b"https") {
            return Ok(Scheme::HTTPS);
        }
        if s.is_empty() || !s[0].is_ascii_alphabetic() {
            return Err(ErrorKind::InvalidScheme.into());
        }
        if s.len() > MAX_SCHEME_LEN {
            return Err(ErrorKind::SchemeTooLong.into());
        }
        if s[1..].iter().any(|&b| scheme_byte(b) != 1) {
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
