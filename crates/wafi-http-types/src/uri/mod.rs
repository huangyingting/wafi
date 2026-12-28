//! URIs, as the `http` crate's `uri` module (1.x): `Uri` and its parts
//! (`Scheme`, `Authority`, `PathAndQuery`, `Port`), `Parts`, `Builder` and
//! the errors, with the same acceptance, accessors, equality and hashing.
//!
//! A request target is one of RFC 9112's forms: origin (`/path?query`),
//! absolute (`scheme://authority/path?query`), authority (`host:port`) or
//! asterisk (`*`). Components share the parsed buffer (no copy from
//! `Bytes`); a fragment (`#...`) is dropped, as `http` does.
//!
//! **Two deliberate differences from `http`**:
//! 1. (issue #135) bytes that `http` refuses in a path or query but that
//!    browsers percent-encode there (the printable members of the WHATWG URL
//!    standard's path and query percent-encode sets) are accepted and stored
//!    percent-encoded, so the router, the WAF and the upstream all see the
//!    same, valid target, and an attack sent raw reaches the WAF instead of a
//!    bare 400:
//!
//!    | where | bytes encoded | `http` |
//!    | --- | --- | --- |
//!    | path | `<` → `%3C`, `>` → `%3E`, `` ` `` → `%60` | refuses them (it already takes `"`, `{`, `}` raw) |
//!    | query | `"` → `%22`, `<` → `%3C`, `>` → `%3E` | refuses them |
//!
//! 2. Stricter RFC 3986 validation on scheme (§3.1), authority (§3.2), and
//!    port (§3.2.3) than `http 1.x`: empty or non-ALPHA-leading schemes
//!    (`://h/`, `1://h/`, `~`), trailing bytes after `]` (`[::1]evil`), `@`
//!    inside/after `[...]` or repeated (`a@b@c`), mid-host `[` (`a[b]`),
//!    empty `[]`, and non-digit or out-of-range ports (`host:+80`, `host:abc`,
//!    `host:65536`) are rejected to prevent host/port/scheme confusion across
//!    routing, WAF, and outbound proxy layers.
//!
//! Everything else `http` refuses is still refused: control bytes, space,
//! DEL, and (in an authority) anything but its own characters. Non-ASCII
//! bytes are accepted in a path or query when they are UTF-8, as `http`
//! does (wafi-http's HTTP/1.1 parser refuses them before this). A target
//! whose encoded form exceeds the length limit is "uri too long".

use std::any::Any;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use bytes::{Buf, Bytes};

pub use self::authority::Authority;
pub use self::builder::Builder;
pub use self::path::PathAndQuery;
pub use self::port::Port;
pub use self::scheme::Scheme;

mod authority;
mod builder;
mod byte_str;
mod path;
mod port;
mod scheme;

use self::byte_str::ByteStr;
use self::scheme::Prefix;

/// A URI: an HTTP request target, or a full URI with scheme and authority.
#[derive(Clone)]
pub struct Uri {
    scheme: Scheme,
    authority: Authority,
    path_and_query: PathAndQuery,
}

/// The parts of a `Uri`, any of which may be absent (made with
/// `Parts::default()` or `Uri::into_parts`, as `http`'s).
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Parts {
    /// The scheme.
    pub scheme: Option<Scheme>,
    /// The authority.
    pub authority: Option<Authority>,
    /// The path and query.
    pub path_and_query: Option<PathAndQuery>,
}

/// Bytes that are not a URI (or not the URI part asked for).
#[derive(Debug)]
pub struct InvalidUri(ErrorKind);

/// Parts that do not make a URI.
#[derive(Debug)]
pub struct InvalidUriParts(InvalidUri);

#[derive(Debug, Eq, PartialEq)]
enum ErrorKind {
    InvalidUriChar,
    InvalidScheme,
    InvalidAuthority,
    InvalidPort,
    InvalidFormat,
    SchemeMissing,
    AuthorityMissing,
    PathAndQueryMissing,
    PathDoesNotStartWithSlash,
    TooLong,
    Empty,
    SchemeTooLong,
}

// The longest URI; `u16::MAX` marks "no query" in `PathAndQuery`.
const MAX_LEN: usize = (u16::MAX - 1) as usize;

/// The bytes of a URI outside a path or query: unreserved, reserved and
/// `#`, `[`, `]`; zero for the rest (and everything non-ASCII, so a run of
/// accepted bytes is UTF-8). `%` is zero here: the authority checks it.
const fn uri_char(b: u8) -> u8 {
    match b {
        b'!' | b'#' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b'-' | b'.'
        | b'/' => b,
        b'0'..=b'9' | b':' | b';' | b'=' | b'?' | b'@' => b,
        b'A'..=b'Z' | b'[' | b']' | b'_' | b'a'..=b'z' | b'~' => b,
        _ => 0,
    }
}

const fn build_uri_chars() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = uri_char(i as u8);
        i += 1;
    }
    t
}

static URI_CHARS: [u8; 256] = build_uri_chars();

/// `src` as `Bytes` without a copy when it is `Bytes`, else back.
pub(crate) fn downcast_bytes<T: Any>(src: T) -> Result<Bytes, T> {
    let mut slot = Some(src);
    if let Some(bytes) = (&mut slot as &mut dyn Any).downcast_mut::<Option<Bytes>>() {
        return Ok(bytes.take().expect("the slot is full"));
    }
    Err(slot.expect("the slot is full"))
}

impl Uri {
    /// A builder.
    pub fn builder() -> Builder {
        Builder::new()
    }

    /// A URI from parts: a scheme needs an authority and a path; an
    /// authority with a path needs a scheme.
    pub fn from_parts(src: Parts) -> Result<Uri, InvalidUriParts> {
        if src.scheme.is_some() {
            if src.authority.is_none() {
                return Err(ErrorKind::AuthorityMissing.into());
            }
            if src.path_and_query.is_none() {
                return Err(ErrorKind::PathAndQueryMissing.into());
            }
        } else if src.authority.is_some() && src.path_and_query.is_some() {
            return Err(ErrorKind::SchemeMissing.into());
        }
        Ok(Uri {
            scheme: src.scheme.unwrap_or(Scheme::empty()),
            authority: src.authority.unwrap_or(Authority::empty()),
            path_and_query: src.path_and_query.unwrap_or(PathAndQuery::empty()),
        })
    }

    /// A URI from bytes, sharing them if they are `Bytes`.
    pub fn from_maybe_shared<T>(src: T) -> Result<Self, InvalidUri>
    where
        T: AsRef<[u8]> + 'static,
    {
        match downcast_bytes(src) {
            Ok(bytes) => Uri::from_shared(bytes),
            Err(src) => Uri::try_from(src.as_ref()),
        }
    }

    fn from_shared(s: Bytes) -> Result<Uri, InvalidUri> {
        // One match on the length for every check that depends on it.
        match s.len() {
            0 => Err(ErrorKind::Empty.into()),
            1 => Ok(match s[0] {
                b'/' => PathAndQuery::slash().into(),
                b'*' => PathAndQuery::star().into(),
                _ => Authority::from_shared(s)?.into(),
            }),
            2..=MAX_LEN => {
                if s[0] == b'/' {
                    Ok(PathAndQuery::from_shared(s)?.into())
                } else {
                    parse_full(s)
                }
            }
            _ => Err(ErrorKind::TooLong.into()),
        }
    }

    /// A URI from a static string; panics if it is not one.
    pub fn from_static(src: &'static str) -> Self {
        match Uri::from_shared(Bytes::from_static(src.as_bytes())) {
            Ok(uri) => uri,
            Err(e) => panic!("static str is not valid URI: {e}"),
        }
    }

    /// The parts.
    #[inline]
    pub fn into_parts(self) -> Parts {
        self.into()
    }

    /// The path and query: absent for an authority-form URI.
    #[inline]
    pub fn path_and_query(&self) -> Option<&PathAndQuery> {
        if !self.scheme.is_none() || self.authority.data.is_empty() {
            Some(&self.path_and_query)
        } else {
            None
        }
    }

    /// The path: empty for an authority-form URI, `/` when absolute and
    /// empty.
    #[inline]
    pub fn path(&self) -> &str {
        if self.has_path() {
            self.path_and_query.path()
        } else {
            ""
        }
    }

    /// The scheme.
    #[inline]
    pub fn scheme(&self) -> Option<&Scheme> {
        if self.scheme.is_none() {
            None
        } else {
            Some(&self.scheme)
        }
    }

    /// The scheme as text.
    #[inline]
    pub fn scheme_str(&self) -> Option<&str> {
        self.scheme().map(Scheme::as_str)
    }

    /// The authority.
    #[inline]
    pub fn authority(&self) -> Option<&Authority> {
        if self.authority.data.is_empty() {
            None
        } else {
            Some(&self.authority)
        }
    }

    /// The authority's host.
    #[inline]
    pub fn host(&self) -> Option<&str> {
        self.authority().map(Authority::host)
    }

    /// The authority's port.
    pub fn port(&self) -> Option<Port<&str>> {
        self.authority().and_then(Authority::port)
    }

    /// The authority's port as a number.
    pub fn port_u16(&self) -> Option<u16> {
        self.port().map(|p| p.as_u16())
    }

    /// The query, without its `?`.
    #[inline]
    pub fn query(&self) -> Option<&str> {
        self.path_and_query.query()
    }

    fn has_path(&self) -> bool {
        !self.path_and_query.data.is_empty() || !self.scheme.is_none()
    }
}

/// An absolute-form or authority-form URI.
fn parse_full(mut s: Bytes) -> Result<Uri, InvalidUri> {
    let scheme = match Scheme::known_prefix(&s) {
        Prefix::Http => {
            s.advance(7);
            Scheme::HTTP
        }
        Prefix::Https => {
            s.advance(8);
            Scheme::HTTPS
        }
        _ => {
            // One authority scan of the whole target: it is the authority
            // of an authority-form target, or it stops just after another
            // scheme's `:` (Scheme::other_prefix). `http` scans for a
            // scheme first and the authority again.
            let end = Authority::parse(&s)?;
            match Scheme::other_prefix(&s, end)? {
                None => {
                    if end != s.len() {
                        return Err(ErrorKind::InvalidFormat.into());
                    }
                    return Ok(Authority {
                        data: ByteStr::from_checked(s),
                    }
                    .into());
                }
                Some(n) => {
                    let mut name = s.split_to(n + 3);
                    name.truncate(n);
                    Scheme::other(name)
                }
            }
        }
    };
    let end = Authority::parse(&s)?;
    if end == 0 {
        return Err(ErrorKind::InvalidFormat.into());
    }
    let authority = Authority {
        data: ByteStr::from_checked(s.split_to(end)),
    };
    let path_and_query = if s.is_empty() {
        PathAndQuery::slash()
    } else {
        PathAndQuery::from_shared(s)?
    };
    Ok(Uri {
        scheme,
        authority,
        path_and_query,
    })
}

impl TryFrom<&[u8]> for Uri {
    type Error = InvalidUri;

    #[inline]
    fn try_from(t: &[u8]) -> Result<Self, Self::Error> {
        Uri::from_shared(Bytes::copy_from_slice(t))
    }
}

impl TryFrom<&str> for Uri {
    type Error = InvalidUri;

    #[inline]
    fn try_from(t: &str) -> Result<Self, Self::Error> {
        Uri::try_from(t.as_bytes())
    }
}

impl TryFrom<&String> for Uri {
    type Error = InvalidUri;

    #[inline]
    fn try_from(t: &String) -> Result<Self, Self::Error> {
        Uri::try_from(t.as_bytes())
    }
}

impl TryFrom<String> for Uri {
    type Error = InvalidUri;

    #[inline]
    fn try_from(t: String) -> Result<Self, Self::Error> {
        Uri::from_shared(Bytes::from(t))
    }
}

impl TryFrom<Vec<u8>> for Uri {
    type Error = InvalidUri;

    #[inline]
    fn try_from(vec: Vec<u8>) -> Result<Self, Self::Error> {
        Uri::from_shared(Bytes::from(vec))
    }
}

impl TryFrom<Bytes> for Uri {
    type Error = InvalidUri;

    #[inline]
    fn try_from(bytes: Bytes) -> Result<Self, Self::Error> {
        Uri::from_shared(bytes)
    }
}

impl TryFrom<Parts> for Uri {
    type Error = InvalidUriParts;

    #[inline]
    fn try_from(src: Parts) -> Result<Self, Self::Error> {
        Uri::from_parts(src)
    }
}

impl TryFrom<&Uri> for Uri {
    type Error = crate::Error;

    #[inline]
    fn try_from(src: &Uri) -> Result<Self, Self::Error> {
        Ok(src.clone())
    }
}

impl From<Authority> for Uri {
    fn from(authority: Authority) -> Self {
        Uri {
            scheme: Scheme::empty(),
            authority,
            path_and_query: PathAndQuery::empty(),
        }
    }
}

impl From<PathAndQuery> for Uri {
    fn from(path_and_query: PathAndQuery) -> Self {
        Uri {
            scheme: Scheme::empty(),
            authority: Authority::empty(),
            path_and_query,
        }
    }
}

impl From<Uri> for Parts {
    fn from(src: Uri) -> Self {
        let path_and_query = src.has_path().then_some(src.path_and_query);
        Parts {
            scheme: (!src.scheme.is_none()).then_some(src.scheme),
            authority: (!src.authority.data.is_empty()).then_some(src.authority),
            path_and_query,
        }
    }
}

impl FromStr for Uri {
    type Err = InvalidUri;

    #[inline]
    fn from_str(s: &str) -> Result<Uri, InvalidUri> {
        Uri::try_from(s.as_bytes())
    }
}

impl PartialEq for Uri {
    fn eq(&self, other: &Uri) -> bool {
        self.scheme() == other.scheme()
            && self.authority() == other.authority()
            && self.path() == other.path()
            && self.query() == other.query()
    }
}

impl Eq for Uri {}

impl PartialEq<str> for Uri {
    fn eq(&self, other: &str) -> bool {
        let mut other = other.as_bytes();
        let mut absolute = false;
        if let Some(scheme) = self.scheme() {
            let scheme = scheme.as_str().as_bytes();
            absolute = true;
            if other.len() < scheme.len() + 3
                || !scheme.eq_ignore_ascii_case(&other[..scheme.len()])
            {
                return false;
            }
            other = &other[scheme.len()..];
            if &other[..3] != b"://" {
                return false;
            }
            other = &other[3..];
        }
        if let Some(auth) = self.authority() {
            let len = auth.data.len();
            absolute = true;
            if other.len() < len || !auth.data.as_bytes().eq_ignore_ascii_case(&other[..len]) {
                return false;
            }
            other = &other[len..];
        }
        let path = self.path();
        if other.len() < path.len() || path.as_bytes() != &other[..path.len()] {
            // An absolute URI's "/" may be left out.
            if !(absolute && path == "/") {
                return false;
            }
        } else {
            other = &other[path.len()..];
        }
        if let Some(query) = self.query() {
            if other.is_empty() {
                return query.is_empty();
            }
            if other[0] != b'?' {
                return false;
            }
            other = &other[1..];
            if other.len() < query.len() || query.as_bytes() != &other[..query.len()] {
                return false;
            }
            other = &other[query.len()..];
        }
        other.is_empty() || other[0] == b'#'
    }
}

impl PartialEq<Uri> for str {
    fn eq(&self, uri: &Uri) -> bool {
        uri == self
    }
}

impl PartialEq<&str> for Uri {
    fn eq(&self, other: &&str) -> bool {
        self == *other
    }
}

impl PartialEq<Uri> for &str {
    fn eq(&self, uri: &Uri) -> bool {
        uri == *self
    }
}

impl Default for Uri {
    #[inline]
    fn default() -> Uri {
        PathAndQuery::slash().into()
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(scheme) = self.scheme() {
            f.write_str(scheme.as_str())?;
            f.write_str("://")?;
        }
        if let Some(authority) = self.authority() {
            f.write_str(authority.as_str())?;
        }
        // An absolute-form asterisk target has an empty path (RFC 9112
        // §3.2.4): a `*` after the authority would read as part of it.
        if self.authority().is_none() || self.path() != "*" {
            f.write_str(self.path())?;
        }
        if let Some(query) = self.query() {
            f.write_str("?")?;
            f.write_str(query)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Hash for Uri {
    fn hash<H: Hasher>(&self, state: &mut H) {
        if !self.scheme.is_none() {
            self.scheme.hash(state);
            state.write_u8(0xff);
        }
        if let Some(auth) = self.authority() {
            auth.hash(state);
        }
        Hash::hash_slice(self.path().as_bytes(), state);
        if let Some(query) = self.query() {
            b'?'.hash(state);
            Hash::hash_slice(query.as_bytes(), state);
        }
    }
}

impl From<ErrorKind> for InvalidUri {
    fn from(kind: ErrorKind) -> InvalidUri {
        InvalidUri(kind)
    }
}

impl From<ErrorKind> for InvalidUriParts {
    fn from(kind: ErrorKind) -> InvalidUriParts {
        InvalidUriParts(kind.into())
    }
}

impl InvalidUri {
    /// Whether the bytes were empty (`Builder::path_and_query` takes an
    /// empty path as none given).
    pub(crate) fn is_empty(&self) -> bool {
        self.0 == ErrorKind::Empty
    }

    fn text(&self) -> &'static str {
        match self.0 {
            ErrorKind::InvalidUriChar => "invalid uri character",
            ErrorKind::InvalidScheme => "invalid scheme",
            ErrorKind::InvalidAuthority => "invalid authority",
            ErrorKind::InvalidPort => "invalid port",
            ErrorKind::InvalidFormat => "invalid format",
            ErrorKind::SchemeMissing => "scheme missing",
            ErrorKind::AuthorityMissing => "authority missing",
            ErrorKind::PathAndQueryMissing => "path missing",
            ErrorKind::PathDoesNotStartWithSlash => "path does not start with slash",
            ErrorKind::TooLong => "uri too long",
            ErrorKind::Empty => "empty string",
            ErrorKind::SchemeTooLong => "scheme too long",
        }
    }
}

impl fmt::Display for InvalidUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for InvalidUri {}

impl fmt::Display for InvalidUriParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for InvalidUriParts {}
