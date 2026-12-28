//! The path and query of a URI, as `http::uri::PathAndQuery`, with one
//! difference (see the module docs of `uri`): bytes `http` refuses but
//! browsers percent-encode are percent-encoded here instead of refused.

use std::cmp;
use std::fmt;
use std::hash;
use std::str::FromStr;

use bytes::{BufMut, Bytes, BytesMut};

use super::byte_str::ByteStr;
use super::{ErrorKind, InvalidUri, MAX_LEN};

/// A URI's path and query.
#[derive(Clone)]
pub struct PathAndQuery {
    pub(super) data: ByteStr,
    /// Where the `?` is, or `NONE`.
    pub(super) query: u16,
}

const NONE: u16 = u16::MAX;

// A byte's class in the path and in the query.
const VALID: u8 = 0;
const QUERY: u8 = 1;
const FRAGMENT: u8 = 2;
const HIGH: u8 = 3;
const ENCODE: u8 = 4;
const INVALID: u8 = 5;

/// The path's classes. `http`'s, from the WHATWG path state: bytes a path
/// may hold as they are, and `"`, `{`, `}` (which clients send raw, e.g.
/// JSON in a path). Here `<`, `>` and `` ` ``, which `http` refuses and the
/// WHATWG path percent-encode set encodes, are ENCODE.
const fn path_class(b: u8) -> u8 {
    match b {
        b'?' => QUERY,
        b'#' => FRAGMENT,
        0x21 | 0x24..=0x3B | 0x3D | 0x40..=0x5F | 0x61..=0x7A | 0x7C | 0x7E => VALID,
        b'"' | b'{' | b'}' => VALID,
        b'<' | b'>' | b'`' => ENCODE,
        0x80..=0xFF => HIGH,
        _ => INVALID,
    }
}

/// The query's classes: `http`'s (0x21, 0x24–0x3B, 0x3D, 0x3F–0x7E), with
/// `"`, `<` and `>` (the WHATWG query percent-encode set's printable bytes)
/// ENCODE instead of refused.
const fn query_class(b: u8) -> u8 {
    match b {
        b'#' => FRAGMENT,
        0x21 | 0x24..=0x3B | 0x3D | 0x3F..=0x7E => VALID,
        b'"' | b'<' | b'>' => ENCODE,
        0x80..=0xFF => HIGH,
        _ => INVALID,
    }
}

const fn build(query: bool) -> [u8; 256] {
    let mut t = [INVALID; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = if query {
            query_class(i as u8)
        } else {
            path_class(i as u8)
        };
        i += 1;
    }
    t
}

// Statics, so a lookup reads the one table (indexing a `const` array can
// copy it at each use).
static PATH: [u8; 256] = build(false);
static QUERY_CLASSES: [u8; 256] = build(true);

struct Scanned {
    query: u16,
    fragment: Option<u16>,
    maybe_not_utf8: bool,
    /// Bytes to percent-encode (before any fragment).
    encode: usize,
}

/// The first index from `i` whose class in `table` is not VALID, or
/// `bytes.len()`: byte by byte (usable in a `const fn`).
const fn skip_valid_const(table: &[u8; 256], bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && table[bytes[i] as usize] == VALID {
        i += 1;
    }
    i
}

/// As `skip_valid_const`, eight bytes at a time while their classes OR to
/// VALID (zero), with no bounds checks.
#[inline]
fn skip_valid(table: &[u8; 256], bytes: &[u8], i: usize) -> usize {
    let (chunks, _) = bytes[i..].as_chunks::<8>();
    let mut j = i;
    for chunk in chunks {
        if chunk.iter().fold(0, |any, &b| any | table[b as usize]) != VALID {
            break;
        }
        j += 8;
    }
    for &b in &bytes[j..] {
        if table[b as usize] != VALID {
            break;
        }
        j += 1;
    }
    j
}

/// The scanner, twice: `scan` at run time, `scan_const` for `from_static`;
/// they differ only in how they skip runs of plain bytes.
macro_rules! scanner {
    ([$($kw:tt)*] $name:ident, $skip:ident) => {
        $($kw)* fn $name(bytes: &[u8]) -> Result<Scanned, ErrorKind> {
    if bytes.is_empty() {
        return Err(ErrorKind::Empty);
    }
    if bytes.len() > MAX_LEN {
        return Err(ErrorKind::TooLong);
    }
    let mut query = NONE;
    let mut maybe_not_utf8 = false;
    let mut encode = 0;
    if bytes.len() == 1 && bytes[0] == b'*' {
        return Ok(Scanned {
            query,
            fragment: None,
            maybe_not_utf8,
            encode,
        });
    }
    if !matches!(bytes[0], b'/' | b'?' | b'#') {
        return Err(ErrorKind::PathDoesNotStartWithSlash);
    }
    let mut i = 0;
    // The path.
    loop {
        i = $skip(&PATH, bytes, i);
        if i == bytes.len() {
            break;
        }
        match PATH[bytes[i] as usize] {
            QUERY => {
                query = i as u16;
                i += 1;
                break;
            }
            FRAGMENT => {
                return Ok(Scanned {
                    query,
                    fragment: Some(i as u16),
                    maybe_not_utf8,
                    encode,
                });
            }
            HIGH => maybe_not_utf8 = true,
            ENCODE => encode += 1,
            _ => return Err(ErrorKind::InvalidUriChar),
        }
        i += 1;
    }
    // The query.
    if query != NONE {
        loop {
            i = $skip(&QUERY_CLASSES, bytes, i);
            if i == bytes.len() {
                break;
            }
            match QUERY_CLASSES[bytes[i] as usize] {
                FRAGMENT => {
                    return Ok(Scanned {
                        query,
                        fragment: Some(i as u16),
                        maybe_not_utf8,
                        encode,
                    });
                }
                HIGH => maybe_not_utf8 = true,
                ENCODE => encode += 1,
                _ => return Err(ErrorKind::InvalidUriChar),
            }
            i += 1;
        }
    }
    Ok(Scanned {
        query,
        fragment: None,
        maybe_not_utf8,
        encode,
    })
}
    };
}

scanner!([] scan, skip_valid);
scanner!([const] scan_const, skip_valid_const);

/// `src` (up to any fragment) with its ENCODE bytes percent-encoded, and
/// where its `?` is now.
fn encoded(src: &[u8], query: u16, extra: usize) -> Result<(Bytes, u16), InvalidUri> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let len = src.len() + 2 * extra;
    if len > MAX_LEN {
        return Err(ErrorKind::TooLong.into());
    }
    let mut out = BytesMut::with_capacity(len);
    let mut new_query = NONE;
    for (i, &b) in src.iter().enumerate() {
        let in_query = query != NONE && i > query as usize;
        if query != NONE && i == query as usize {
            new_query = out.len() as u16;
        }
        let class = if in_query {
            QUERY_CLASSES[b as usize]
        } else {
            PATH[b as usize]
        };
        if class == ENCODE {
            out.put_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
        } else {
            out.put_u8(b);
        }
    }
    Ok((out.freeze(), new_query))
}

impl PathAndQuery {
    pub(super) fn from_shared(mut src: Bytes) -> Result<Self, InvalidUri> {
        let scanned = scan(&src)?;
        if let Some(i) = scanned.fragment {
            src.truncate(i as usize);
        }
        let mut query = scanned.query;
        if scanned.encode > 0 {
            (src, query) = encoded(&src, query, scanned.encode)?;
        }
        let data = if scanned.maybe_not_utf8 {
            ByteStr::from_utf8(src).map_err(|_| ErrorKind::InvalidUriChar)?
        } else {
            ByteStr::from_checked(src)
        };
        Ok(PathAndQuery { data, query })
    }

    /// A path and query from a static string; panics if it is not one (or
    /// has a fragment, non-ASCII bytes, or bytes that would need encoding).
    #[inline]
    pub const fn from_static(src: &'static str) -> Self {
        match scan_const(src.as_bytes()) {
            Ok(Scanned {
                query,
                fragment: None,
                maybe_not_utf8: false,
                encode: 0,
            }) => PathAndQuery {
                data: ByteStr::from_static(src),
                query,
            },
            _ => panic!("static str is not valid path"),
        }
    }

    /// A path and query from bytes, sharing them if they are `Bytes` and
    /// need no encoding.
    pub fn from_maybe_shared<T>(src: T) -> Result<Self, InvalidUri>
    where
        T: AsRef<[u8]> + 'static,
    {
        match super::downcast_bytes(src) {
            Ok(bytes) => PathAndQuery::from_shared(bytes),
            Err(src) => PathAndQuery::try_from(src.as_ref()),
        }
    }

    pub(super) const fn empty() -> Self {
        PathAndQuery {
            data: ByteStr::new(),
            query: NONE,
        }
    }

    pub(super) const fn slash() -> Self {
        PathAndQuery {
            data: ByteStr::from_static("/"),
            query: NONE,
        }
    }

    pub(super) const fn star() -> Self {
        PathAndQuery {
            data: ByteStr::from_static("*"),
            query: NONE,
        }
    }

    /// The path (`/` when empty).
    #[inline]
    pub fn path(&self) -> &str {
        let path = if self.query == NONE {
            &self.data[..]
        } else {
            &self.data[..self.query as usize]
        };
        if path.is_empty() { "/" } else { path }
    }

    /// The query, without its `?`.
    #[inline]
    pub fn query(&self) -> Option<&str> {
        if self.query == NONE {
            None
        } else {
            Some(&self.data[self.query as usize + 1..])
        }
    }

    /// The path and query as text (`/` when empty).
    #[inline]
    pub fn as_str(&self) -> &str {
        if self.data.is_empty() {
            "/"
        } else {
            &self.data
        }
    }
}

impl TryFrom<&[u8]> for PathAndQuery {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &[u8]) -> Result<Self, Self::Error> {
        PathAndQuery::from_shared(Bytes::copy_from_slice(s))
    }
}

impl TryFrom<&str> for PathAndQuery {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        PathAndQuery::try_from(s.as_bytes())
    }
}

impl TryFrom<Vec<u8>> for PathAndQuery {
    type Error = InvalidUri;

    #[inline]
    fn try_from(vec: Vec<u8>) -> Result<Self, Self::Error> {
        PathAndQuery::from_shared(vec.into())
    }
}

impl TryFrom<String> for PathAndQuery {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: String) -> Result<Self, Self::Error> {
        PathAndQuery::from_shared(s.into())
    }
}

impl TryFrom<&String> for PathAndQuery {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &String) -> Result<Self, Self::Error> {
        PathAndQuery::try_from(s.as_bytes())
    }
}

impl FromStr for PathAndQuery {
    type Err = InvalidUri;

    #[inline]
    fn from_str(s: &str) -> Result<Self, InvalidUri> {
        PathAndQuery::try_from(s)
    }
}

impl fmt::Debug for PathAndQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for PathAndQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.data.as_bytes().first() {
            None => f.write_str("/"),
            Some(b'/' | b'*') => f.write_str(&self.data),
            Some(_) => {
                f.write_str("/")?;
                f.write_str(&self.data)
            }
        }
    }
}

impl hash::Hash for PathAndQuery {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.data.hash(state);
    }
}

impl PartialEq for PathAndQuery {
    #[inline]
    fn eq(&self, other: &PathAndQuery) -> bool {
        self.data == other.data
    }
}

impl Eq for PathAndQuery {}

impl PartialEq<str> for PathAndQuery {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<PathAndQuery> for &str {
    #[inline]
    fn eq(&self, other: &PathAndQuery) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<&str> for PathAndQuery {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<PathAndQuery> for str {
    #[inline]
    fn eq(&self, other: &PathAndQuery) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<String> for PathAndQuery {
    #[inline]
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<PathAndQuery> for String {
    #[inline]
    fn eq(&self, other: &PathAndQuery) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialOrd for PathAndQuery {
    #[inline]
    fn partial_cmp(&self, other: &PathAndQuery) -> Option<cmp::Ordering> {
        self.as_str().partial_cmp(other.as_str())
    }
}

impl PartialOrd<str> for PathAndQuery {
    #[inline]
    fn partial_cmp(&self, other: &str) -> Option<cmp::Ordering> {
        self.as_str().partial_cmp(other)
    }
}

impl PartialOrd<PathAndQuery> for str {
    #[inline]
    fn partial_cmp(&self, other: &PathAndQuery) -> Option<cmp::Ordering> {
        self.partial_cmp(other.as_str())
    }
}

impl PartialOrd<&str> for PathAndQuery {
    #[inline]
    fn partial_cmp(&self, other: &&str) -> Option<cmp::Ordering> {
        self.as_str().partial_cmp(*other)
    }
}

impl PartialOrd<PathAndQuery> for &str {
    #[inline]
    fn partial_cmp(&self, other: &PathAndQuery) -> Option<cmp::Ordering> {
        self.partial_cmp(&other.as_str())
    }
}

impl PartialOrd<String> for PathAndQuery {
    #[inline]
    fn partial_cmp(&self, other: &String) -> Option<cmp::Ordering> {
        self.as_str().partial_cmp(other.as_str())
    }
}

impl PartialOrd<PathAndQuery> for String {
    #[inline]
    fn partial_cmp(&self, other: &PathAndQuery) -> Option<cmp::Ordering> {
        self.as_str().partial_cmp(other.as_str())
    }
}
