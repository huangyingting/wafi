//! The authority of a URI (`[userinfo@]host[:port]`), as
//! `http::uri::Authority`: compared without regard to ASCII case.

use std::cmp;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use bytes::Bytes;

use super::byte_str::ByteStr;
use super::{ErrorKind, InvalidUri, Port, URI_CHARS};

/// A URI authority.
#[derive(Clone)]
pub struct Authority {
    pub(super) data: ByteStr,
}

/// Why bytes are not an authority (all but two are "invalid authority" to
/// the caller).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    Empty,
    BadChar,
    Other,
}

// An authority byte's role: PLAIN (zero, so runs of them are skipped eight
// bytes at a time) for host and userinfo bytes, PERCENT for `%`, BAD for a
// byte no authority holds, itself for the bytes that structure an
// authority or end it.
const PLAIN: u8 = 0;
const BAD: u8 = 1;
const PERCENT: u8 = 2;

const fn authority_class(b: u8) -> u8 {
    match URI_CHARS[b as usize] {
        0 if b == b'%' => PERCENT,
        0 => BAD,
        c @ (b'/' | b'?' | b'#' | b':' | b'[' | b']' | b'@') => c,
        _ => PLAIN,
    }
}

const fn build_classes() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = authority_class(i as u8);
        i += 1;
    }
    t
}

// A static: indexing a `const` array can copy it at each use.
static CLASSES: [u8; 256] = build_classes();

/// The first index from `i` that is not PLAIN, or `s.len()`: byte by byte
/// (usable in a `const fn`).
const fn skip_plain_const(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && CLASSES[s[i] as usize] == PLAIN {
        i += 1;
    }
    i
}

/// As `skip_plain_const`, eight bytes at a time while their classes OR to
/// PLAIN (zero), with no bounds checks.
#[inline]
fn skip_plain(s: &[u8], i: usize) -> usize {
    let (chunks, _) = s[i..].as_chunks::<8>();
    let mut j = i;
    for chunk in chunks {
        if chunk.iter().fold(0, |any, &b| any | CLASSES[b as usize]) != PLAIN {
            break;
        }
        j += 8;
    }
    for &b in &s[j..] {
        if CLASSES[b as usize] != PLAIN {
            break;
        }
        j += 1;
    }
    j
}

/// The validator, twice: `validate` at run time, `validate_const` for
/// `from_static`; they differ only in how they skip runs of plain bytes.
///
/// Where the authority at the start of `s` ends (at `/`, `?`, `#` or the
/// end), enforcing RFC 3986 §3.2 strictly: valid characters, `%` only in the
/// userinfo or an IPv6 zone, at most one `@` (never inside or after `[...]`),
/// `[` only at the start of the host (index 0 or immediately after `@`),
/// non-empty `[...]` followed only by end-of-authority or `:port`, and a
/// host `:port` of ASCII digits in `0..=65535` (or empty `*DIGIT`). Every
/// accepted byte before the end is ASCII.
macro_rules! validator {
    ([$($kw:tt)*] $name:ident, $skip:ident) => {
        $($kw)* fn $name(s: &[u8]) -> Result<usize, Fault> {
            if s.is_empty() {
                return Err(Fault::Empty);
            }
            const MAX_COLONS: u32 = 8;
            let mut colons: u32 = 0;
            let mut open = false;
            let mut open_idx = s.len();
            let mut close = false;
            let mut percent = false;
            let mut end = s.len();
            let mut at = s.len();
            let mut port_colon = s.len();
            // The host or userinfo's first run (most of an authority) is
            // skipped by `$skip`; the short runs after a `:`, `@` or `]` byte
            // by byte.
            let mut i = $skip(s, 0);
            loop {
                if close && port_colon == s.len() {
                    // RFC 3986 §3.2: immediately after `]`, only end-of-authority
                    // or `:port` is valid — reject trailing host bytes (`[::1]evil`).
                    if i == s.len() {
                        break;
                    }
                    let c = CLASSES[s[i] as usize];
                    if c == b'/' || c == b'?' || c == b'#' {
                        end = i;
                        break;
                    }
                    if c == BAD {
                        return Err(Fault::BadChar);
                    }
                    if c != b':' {
                        return Err(Fault::Other);
                    }
                    port_colon = i;
                    colons = 1;
                    i += 1;
                    continue;
                }
                i = skip_plain_const(s, i);
                if i == s.len() {
                    break;
                }
                let c = CLASSES[s[i] as usize];
                if c == b'/' || c == b'?' || c == b'#' {
                    end = i;
                    break;
                }
                if c == BAD {
                    return Err(Fault::BadChar);
                } else if c == PERCENT {
                    percent = true;
                } else if c == b':' {
                    if colons >= MAX_COLONS {
                        return Err(Fault::Other);
                    }
                    if !open && colons == 0 {
                        port_colon = i;
                    }
                    colons += 1;
                } else if c == b'[' {
                    let at_host_start = i == 0 || (at != s.len() && i == at + 1);
                    if percent || open || !at_host_start {
                        return Err(Fault::Other);
                    }
                    open = true;
                    open_idx = i;
                } else if c == b']' {
                    if !open || close || i <= open_idx + 1 {
                        return Err(Fault::Other);
                    }
                    close = true;
                    // The colons and a `%` (zone) were the IPv6 address's.
                    colons = 0;
                    percent = false;
                } else if c == b'@' {
                    if open || at != s.len() {
                        return Err(Fault::Other);
                    }
                    at = i;
                    // The colons and `%` so far were the userinfo's.
                    colons = 0;
                    port_colon = s.len();
                    percent = false;
                }
                i += 1;
            }
            if open != close || colons > 1 || (end > 0 && at == end - 1) || percent {
                return Err(Fault::Other);
            }
            if port_colon < end {
                // RFC 3986 §3.2.3: port is `*DIGIT` within `0..=65535` (no `+`,
                // letters, or overflow).
                let mut p = port_colon + 1;
                let mut val: u32 = 0;
                while p < end {
                    let b = s[p];
                    if !b.is_ascii_digit() {
                        return Err(Fault::Other);
                    }
                    val = val * 10 + (b - b'0') as u32;
                    if val > 65535 {
                        return Err(Fault::Other);
                    }
                    p += 1;
                }
            }
            Ok(end)
        }
    };
}

validator!([] validate, skip_plain);
validator!([const] validate_const, skip_plain_const);

impl Authority {
    pub(super) const fn empty() -> Self {
        Authority {
            data: ByteStr::new(),
        }
    }

    /// Where the authority at the start of `s` ends; `0` for none.
    pub(super) fn parse(s: &[u8]) -> Result<usize, InvalidUri> {
        validate(s).map_err(|fault| {
            match fault {
                Fault::Empty => ErrorKind::Empty,
                Fault::BadChar => ErrorKind::InvalidUriChar,
                Fault::Other => ErrorKind::InvalidAuthority,
            }
            .into()
        })
    }

    /// The whole of `bytes` as an authority.
    pub(super) fn from_shared(bytes: Bytes) -> Result<Self, InvalidUri> {
        Self::whole(&bytes)?;
        Ok(Authority {
            data: ByteStr::from_checked(bytes),
        })
    }

    fn whole(s: &[u8]) -> Result<(), InvalidUri> {
        if s.is_empty() {
            return Err(ErrorKind::Empty.into());
        }
        if Authority::parse(s)? != s.len() {
            return Err(ErrorKind::InvalidUriChar.into());
        }
        Ok(())
    }

    /// An authority from a static string; panics if it is not one.
    #[inline]
    pub const fn from_static(src: &'static str) -> Self {
        match validate_const(src.as_bytes()) {
            Ok(end) if end == src.len() => Authority {
                data: ByteStr::from_static(src),
            },
            _ => panic!("static str is not valid authority"),
        }
    }

    /// An authority from bytes, sharing them if they are `Bytes`.
    pub fn from_maybe_shared<T>(src: T) -> Result<Self, InvalidUri>
    where
        T: AsRef<[u8]> + 'static,
    {
        match super::downcast_bytes(src) {
            Ok(bytes) => Authority::from_shared(bytes),
            Err(src) => Authority::try_from(src.as_ref()),
        }
    }

    /// The host: after any userinfo, without the port; an IPv6 address keeps
    /// its brackets.
    #[inline]
    pub fn host(&self) -> &str {
        host(self.as_str())
    }

    /// The port, if there is one and it is a number.
    pub fn port(&self) -> Option<Port<&str>> {
        let s = self.as_str();
        let host_port = s.rsplit('@').next().unwrap_or(s);
        let after_host = if host_port.starts_with('[') {
            &host_port[host_port.find(']')? + 1..]
        } else {
            host_port
        };
        let colon = after_host.find(':')?;
        Port::from_str(&after_host[colon + 1..]).ok()
    }

    /// The port as a number.
    pub fn port_u16(&self) -> Option<u16> {
        self.port().map(|p| p.as_u16())
    }

    /// The authority as text.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.data
    }
}

fn host(auth: &str) -> &str {
    let host_port = auth.rsplit('@').next().unwrap_or(auth);
    if host_port.as_bytes().first() == Some(&b'[') {
        match host_port.find(']') {
            Some(i) => &host_port[..=i],
            None => host_port,
        }
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
}

impl AsRef<str> for Authority {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for Authority {
    fn eq(&self, other: &Authority) -> bool {
        self.data.eq_ignore_ascii_case(&other.data)
    }
}

impl Eq for Authority {}

impl PartialEq<str> for Authority {
    fn eq(&self, other: &str) -> bool {
        self.data.eq_ignore_ascii_case(other)
    }
}

impl PartialEq<Authority> for str {
    fn eq(&self, other: &Authority) -> bool {
        self.eq_ignore_ascii_case(other.as_str())
    }
}

impl PartialEq<Authority> for &str {
    fn eq(&self, other: &Authority) -> bool {
        self.eq_ignore_ascii_case(other.as_str())
    }
}

impl PartialEq<&str> for Authority {
    fn eq(&self, other: &&str) -> bool {
        self.data.eq_ignore_ascii_case(other)
    }
}

impl PartialEq<String> for Authority {
    fn eq(&self, other: &String) -> bool {
        self.data.eq_ignore_ascii_case(other)
    }
}

impl PartialEq<Authority> for String {
    fn eq(&self, other: &Authority) -> bool {
        self.eq_ignore_ascii_case(other.as_str())
    }
}

fn lower(s: &str) -> impl Iterator<Item = u8> + '_ {
    s.bytes().map(|b| b.to_ascii_lowercase())
}

impl PartialOrd for Authority {
    fn partial_cmp(&self, other: &Authority) -> Option<cmp::Ordering> {
        lower(self.as_str()).partial_cmp(lower(other.as_str()))
    }
}

impl PartialOrd<str> for Authority {
    fn partial_cmp(&self, other: &str) -> Option<cmp::Ordering> {
        lower(self.as_str()).partial_cmp(lower(other))
    }
}

impl PartialOrd<Authority> for str {
    fn partial_cmp(&self, other: &Authority) -> Option<cmp::Ordering> {
        lower(self).partial_cmp(lower(other.as_str()))
    }
}

impl PartialOrd<Authority> for &str {
    fn partial_cmp(&self, other: &Authority) -> Option<cmp::Ordering> {
        lower(self).partial_cmp(lower(other.as_str()))
    }
}

impl PartialOrd<&str> for Authority {
    fn partial_cmp(&self, other: &&str) -> Option<cmp::Ordering> {
        lower(self.as_str()).partial_cmp(lower(other))
    }
}

impl PartialOrd<String> for Authority {
    fn partial_cmp(&self, other: &String) -> Option<cmp::Ordering> {
        lower(self.as_str()).partial_cmp(lower(other))
    }
}

impl PartialOrd<Authority> for String {
    fn partial_cmp(&self, other: &Authority) -> Option<cmp::Ordering> {
        lower(self).partial_cmp(lower(other.as_str()))
    }
}

impl Hash for Authority {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.data.len().hash(state);
        for &b in self.data.as_bytes() {
            state.write_u8(b.to_ascii_lowercase());
        }
    }
}

impl TryFrom<&[u8]> for Authority {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &[u8]) -> Result<Self, Self::Error> {
        // Checked first, copied only if valid.
        Self::whole(s)?;
        Ok(Authority {
            data: ByteStr::from_checked(Bytes::copy_from_slice(s)),
        })
    }
}

impl TryFrom<&str> for Authority {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Authority::try_from(s.as_bytes())
    }
}

impl TryFrom<Vec<u8>> for Authority {
    type Error = InvalidUri;

    #[inline]
    fn try_from(vec: Vec<u8>) -> Result<Self, Self::Error> {
        Authority::from_shared(vec.into())
    }
}

impl TryFrom<String> for Authority {
    type Error = InvalidUri;

    #[inline]
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Authority::from_shared(s.into())
    }
}

impl FromStr for Authority {
    type Err = InvalidUri;

    fn from_str(s: &str) -> Result<Self, InvalidUri> {
        Authority::try_from(s)
    }
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
