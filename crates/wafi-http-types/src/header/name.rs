//! `HeaderName`: a header field name, lowercase. A standard name (the
//! `http` crate's list) is held as its index; any other as its text,
//! static or shared. Validation and case folding follow `http` 1.x: the
//! token characters of RFC 9110 §5.6.2, at most 65,535 bytes, lowercased
//! by `from_bytes` and refused when uppercase by `from_lowercase`.

use std::borrow::Borrow;
use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::sync::Arc;

use bytes::Bytes;

use super::standard::{self, StandardHeader};

/// The longest header name accepted.
pub(super) const MAX_LEN: usize = (1 << 16) - 1;

/// An HTTP header field name, always lowercase.
///
/// Its text (static for standard names and `from_static`, shared
/// otherwise) and a tag: the standard name's index, or `CUSTOM`. Every
/// standard name is tagged, so names compare by tag, and by text only
/// when both are custom.
#[derive(Clone)]
pub struct HeaderName {
    text: Text,
    tag: u8,
}

/// The tag of a name that is not standard.
pub(super) const CUSTOM: u8 = u8::MAX;

/// A name's text: valid lowercase token bytes (so ASCII). A custom name of
/// up to `INLINE` bytes (most are) is held in place: making, cloning and
/// dropping it allocates nothing and touches no reference count (an
/// `Arc`'s atomic decrement on every drop cost more time than its
/// instruction count shows). Every custom name that short is held in
/// place, however it was made, with zeros after its bytes, so two such
/// names are equal exactly when their buffers are; `Static` and `Shared`
/// hold standard names and longer custom ones.
#[derive(Clone)]
enum Text {
    Static(&'static str),
    Inline { len: u8, buf: [u8; INLINE] },
    Shared(Arc<str>),
}

/// The longest custom name held in place (what fits beside the variant
/// and the length in the 24 bytes the other two take).
const INLINE: usize = 22;

/// A header name was not valid.
pub struct InvalidHeaderName {
    _priv: (),
}

impl InvalidHeaderName {
    pub(super) const fn new() -> InvalidHeaderName {
        InvalidHeaderName { _priv: () }
    }
}

/// Each byte's lowercase form when it may appear in a header name (an RFC
/// 9110 token character), else 0.
const TOKEN_LOWER: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        let ok = c.is_ascii_alphanumeric()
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
        if ok {
            t[b] = c.to_ascii_lowercase();
        }
        b += 1;
    }
    t
};

/// Names up to this long are folded on the stack (all standard names are
/// shorter: the longest has 35 bytes).
const STACK: usize = 64;
/// The shortest name folded on the heap.
const LONG_FROM: usize = STACK + 1;

impl HeaderName {
    pub(super) const fn from_standard(std: StandardHeader) -> HeaderName {
        HeaderName {
            text: Text::Static(std.as_str()),
            tag: std as u8,
        }
    }

    /// The standard name of this index.
    #[inline]
    fn from_index(index: u8) -> HeaderName {
        HeaderName {
            text: Text::Static(standard::name_at(index)),
            tag: index,
        }
    }

    /// The standard name's index, or `CUSTOM`.
    #[inline]
    pub(super) fn tag(&self) -> u8 {
        self.tag
    }

    /// Parses a header name, lowercasing it.
    pub fn from_bytes(src: &[u8]) -> Result<HeaderName, InvalidHeaderName> {
        Self::parse::<true>(src)
    }

    /// Parses a header name that must already be lowercase.
    pub fn from_lowercase(src: &[u8]) -> Result<HeaderName, InvalidHeaderName> {
        Self::parse::<false>(src)
    }

    fn parse<const FOLD: bool>(src: &[u8]) -> Result<HeaderName, InvalidHeaderName> {
        // A standard name is found in any case without a folded copy (its
        // bytes are all allowed: no further check); `from_lowercase`
        // refuses one with an uppercase letter.
        if let Some(index) = standard::find_any_case(src) {
            let name = HeaderName::from_index(index);
            if !FOLD && name.as_str().as_bytes() != src {
                return Err(InvalidHeaderName::new());
            }
            return Ok(name);
        }
        // The folded copy goes to a stack buffer sized to the name: zeroing
        // it is the one cost `http`'s uninitialised scratch buffer avoids,
        // and most names fit in 16 bytes (every standard name in 40).
        match src.len() {
            0 => Err(InvalidHeaderName::new()),
            1..=16 => Self::parse_short::<FOLD, 16>(src),
            17..=32 => Self::parse_short::<FOLD, 32>(src),
            33..=STACK => Self::parse_short::<FOLD, STACK>(src),
            LONG_FROM..=MAX_LEN => Self::parse_long::<FOLD>(src),
            _ => Err(InvalidHeaderName::new()),
        }
    }

    #[inline(always)]
    fn parse_short<const FOLD: bool, const N: usize>(
        src: &[u8],
    ) -> Result<HeaderName, InvalidHeaderName> {
        let mut buf = [0u8; N];
        let lower = &mut buf[..src.len()];
        // Fold through the table (internal iteration, no checks), noting
        // in the same pass any 0: a byte not allowed.
        let mut bad = false;
        lower.iter_mut().zip(src).for_each(|(out, &b)| {
            *out = TOKEN_LOWER[b as usize];
            bad |= *out == 0;
        });
        // Without folding, any change was an uppercase letter.
        if bad || (!FOLD && *lower != *src) {
            return Err(InvalidHeaderName::new());
        }
        // Not a standard name (`parse` looked): a custom one.
        let lower = &*lower;
        Ok(Self::custom_from_lower(lower))
    }

    fn parse_long<const FOLD: bool>(src: &[u8]) -> Result<HeaderName, InvalidHeaderName> {
        let valid = |b: u8| {
            let l = TOKEN_LOWER[b as usize];
            l != 0 && (FOLD || l == b)
        };
        if !src.iter().all(|&b| valid(b)) {
            return Err(InvalidHeaderName::new());
        }
        let lower: Vec<u8> = src.iter().map(|&b| TOKEN_LOWER[b as usize]).collect();
        Ok(Self::custom_from_lower(&lower))
    }

    /// A custom name from folded bytes, every one a token character
    /// (both callers checked: not 0, out of `TOKEN_LOWER`).
    fn custom_from_lower(lower: &[u8]) -> HeaderName {
        debug_assert!(
            lower
                .iter()
                .all(|&b| b != 0 && TOKEN_LOWER[b as usize] == b)
        );
        let text = if lower.len() <= INLINE {
            let mut buf = [0u8; INLINE];
            buf[..lower.len()].copy_from_slice(lower);
            Text::Inline {
                len: lower.len() as u8,
                buf,
            }
        } else {
            Text::Shared(Arc::from(ascii(lower)))
        };
        HeaderName { text, tag: CUSTOM }
    }

    /// A custom name from a static string (valid lowercase token bytes):
    /// in place if short, as every short custom name is.
    const fn custom_static(src: &'static str) -> HeaderName {
        let bytes = src.as_bytes();
        let text = if bytes.len() <= INLINE {
            let mut buf = [0u8; INLINE];
            let mut i = 0;
            while i < bytes.len() {
                buf[i] = bytes[i];
                i += 1;
            }
            Text::Inline {
                len: bytes.len() as u8,
                buf,
            }
        } else {
            Text::Static(src)
        };
        HeaderName { text, tag: CUSTOM }
    }

    /// A name from a static string, which must be a valid lowercase header
    /// name.
    ///
    /// # Panics
    ///
    /// If the string is empty, too long, or holds a byte not allowed
    /// (including an uppercase letter).
    pub const fn from_static(src: &'static str) -> HeaderName {
        let bytes = src.as_bytes();
        if let Some(std) = StandardHeader::from_lowercase(bytes) {
            return HeaderName::from_standard(std);
        }
        if bytes.is_empty() || bytes.len() > MAX_LEN {
            panic!("HeaderName::from_static with invalid bytes");
        }
        let mut i = 0;
        while i < bytes.len() {
            let l = TOKEN_LOWER[bytes[i] as usize];
            if l == 0 || l != bytes[i] {
                panic!("HeaderName::from_static with invalid bytes");
            }
            i += 1;
        }
        HeaderName::custom_static(src)
    }

    /// A name from a static string in any case, lowercased (what
    /// `HeaderMap::insert("X-Name", v)` does); `None` if invalid.
    pub(super) fn from_static_any_case(src: &'static str) -> Option<HeaderName> {
        let bytes = src.as_bytes();
        if !bytes.is_empty()
            && bytes.len() <= MAX_LEN
            && bytes
                .iter()
                .all(|&b| b != 0 && TOKEN_LOWER[b as usize] == b)
        {
            return Some(match StandardHeader::from_lowercase(bytes) {
                Some(std) => HeaderName::from_standard(std),
                None => HeaderName::custom_static(src),
            });
        }
        HeaderName::from_bytes(bytes).ok()
    }

    /// The name, lowercase.
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.text {
            Text::Static(s) => s,
            Text::Inline { len, buf } => ascii(&buf[..*len as usize]),
            Text::Shared(s) => s,
        }
    }

    pub(super) fn into_bytes(self) -> Bytes {
        match self.text {
            Text::Static(s) => Bytes::from_static(s.as_bytes()),
            Text::Inline { .. } | Text::Shared(_) => {
                Bytes::copy_from_slice(self.as_str().as_bytes())
            }
        }
    }

    /// Whether `text`, in any case, is this name.
    #[inline]
    pub(super) fn eq_ignore_case(&self, text: &[u8]) -> bool {
        self.as_str().as_bytes().eq_ignore_ascii_case(text)
    }
}

/// Name bytes as text: they are token characters, which are ASCII.
#[inline]
fn ascii(bytes: &[u8]) -> &str {
    debug_assert!(bytes.is_ascii());
    // SAFETY: every caller passes bytes that came out of `TOKEN_LOWER` (a
    // name's folded text) or were checked to be their own image there (a
    // static name), and that table holds only ASCII token characters;
    // ASCII is UTF-8. The crate's one unchecked conversion: names are read as
    // text on every lookup and iteration, and validating them each time
    // cost a sixth of parsing a name.
    #[allow(unsafe_code)]
    unsafe {
        std::str::from_utf8_unchecked(bytes)
    }
}

/// The index of the standard header `text` (any case) names, if any:
/// `None` for anything else, valid or not.
#[inline]
pub(super) fn standard_any_case(text: &[u8]) -> Option<u8> {
    standard::find_any_case(text)
}

impl PartialEq for HeaderName {
    /// Standard names by tag alone (inline at the caller); custom names
    /// by text, out of line.
    #[inline]
    fn eq(&self, other: &HeaderName) -> bool {
        self.tag == other.tag && (self.tag != CUSTOM || self.text_eq(other))
    }
}

impl HeaderName {
    /// Whether two custom names have the same text.
    fn text_eq(&self, other: &HeaderName) -> bool {
        match (&self.text, &other.text) {
            // A fixed-size compare: zeros follow both names' bytes.
            (Text::Inline { len: a, buf: x }, Text::Inline { len: b, buf: y }) => a == b && x == y,
            // A short name is only ever held in place.
            (Text::Inline { .. }, _) | (_, Text::Inline { .. }) => false,
            _ => self.as_str() == other.as_str(),
        }
    }
}

impl Eq for HeaderName {}

impl Hash for HeaderName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u8(self.tag);
        if self.tag == CUSTOM {
            self.as_str().hash(state);
        }
    }
}

impl FromStr for HeaderName {
    type Err = InvalidHeaderName;

    fn from_str(s: &str) -> Result<HeaderName, InvalidHeaderName> {
        HeaderName::from_bytes(s.as_bytes())
    }
}

impl AsRef<str> for HeaderName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for HeaderName {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl Borrow<str> for HeaderName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl From<&HeaderName> for HeaderName {
    fn from(src: &HeaderName) -> HeaderName {
        src.clone()
    }
}

impl TryFrom<&str> for HeaderName {
    type Error = InvalidHeaderName;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        HeaderName::from_bytes(s.as_bytes())
    }
}

impl TryFrom<&String> for HeaderName {
    type Error = InvalidHeaderName;

    fn try_from(s: &String) -> Result<Self, Self::Error> {
        HeaderName::from_bytes(s.as_bytes())
    }
}

impl TryFrom<&[u8]> for HeaderName {
    type Error = InvalidHeaderName;

    fn try_from(s: &[u8]) -> Result<Self, Self::Error> {
        HeaderName::from_bytes(s)
    }
}

impl TryFrom<String> for HeaderName {
    type Error = InvalidHeaderName;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        HeaderName::from_bytes(s.as_bytes())
    }
}

impl TryFrom<Vec<u8>> for HeaderName {
    type Error = InvalidHeaderName;

    fn try_from(s: Vec<u8>) -> Result<Self, Self::Error> {
        HeaderName::from_bytes(&s)
    }
}

impl PartialEq<&HeaderName> for HeaderName {
    fn eq(&self, other: &&HeaderName) -> bool {
        *self == **other
    }
}

impl PartialEq<HeaderName> for &HeaderName {
    fn eq(&self, other: &HeaderName) -> bool {
        **self == *other
    }
}

/// Compares without regard to ASCII case, as `http` does.
impl PartialEq<str> for HeaderName {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.eq_ignore_case(other.as_bytes())
    }
}

impl PartialEq<HeaderName> for str {
    #[inline]
    fn eq(&self, other: &HeaderName) -> bool {
        other.eq_ignore_case(self.as_bytes())
    }
}

impl PartialEq<&str> for HeaderName {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.eq_ignore_case(other.as_bytes())
    }
}

impl PartialEq<HeaderName> for &str {
    #[inline]
    fn eq(&self, other: &HeaderName) -> bool {
        other.eq_ignore_case(self.as_bytes())
    }
}

impl fmt::Debug for InvalidHeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidHeaderName").finish()
    }
}

impl fmt::Display for InvalidHeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP header name")
    }
}

impl Error for InvalidHeaderName {}

#[cfg(test)]
mod tests {
    use super::super::standard::COUNT;
    use super::*;

    #[test]
    fn custom_names_of_every_length_round_trip_in_place_or_shared() {
        use std::hash::BuildHasher;
        assert_eq!(std::mem::size_of::<HeaderName>(), 32);
        let at_limit = HeaderName::from_bytes("X".repeat(INLINE).as_bytes()).unwrap();
        let past_limit = HeaderName::from_bytes("X".repeat(INLINE + 1).as_bytes()).unwrap();
        assert!(matches!(at_limit.text, Text::Inline { .. }));
        assert!(matches!(past_limit.text, Text::Shared(_)));
        assert_eq!(at_limit.as_str(), "x".repeat(INLINE));
        assert_eq!(past_limit.as_str(), "x".repeat(INLINE + 1));
        assert_ne!(at_limit, past_limit);
        let leak = |n: usize| -> &'static str { Box::leak("x".repeat(n).into_boxed_str()) };
        let static_at = HeaderName::from_static(leak(INLINE));
        let static_past = HeaderName::from_static(leak(INLINE + 1));
        assert!(matches!(static_at.text, Text::Inline { .. }));
        assert!(matches!(static_past.text, Text::Static(_)));
        assert_eq!(static_at, at_limit);
        assert_eq!(static_past, past_limit);
        assert_ne!(static_at, static_past);
        for n in 1..=STACK + 8 {
            let text: String = (0..n).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            let text = format!("x{}", &text[1..]);
            let upper = text.to_ascii_uppercase();
            let a = HeaderName::from_bytes(text.as_bytes()).unwrap();
            let b = HeaderName::from_bytes(upper.as_bytes()).unwrap();
            let c = HeaderName::from_lowercase(text.as_bytes()).unwrap();
            for name in [&a, &b, &c, &a.clone()] {
                assert_eq!(name.as_str(), text);
                assert_eq!(*name, a);
                assert_eq!(name.tag(), CUSTOM);
            }
            let leaked: &'static str = Box::leak(text.clone().into_boxed_str());
            let st = HeaderName::from_static(leaked);
            assert_eq!(st, a);
            let state = std::collections::hash_map::RandomState::new();
            assert_eq!(state.hash_one(&st), state.hash_one(&b));
            let mut bad = text.clone().into_bytes();
            bad[n / 2] = b' ';
            assert!(HeaderName::from_bytes(&bad).is_err());
            assert!(HeaderName::from_lowercase(upper.as_bytes()).is_err());
        }
    }

    #[test]
    fn standard_names_are_held_as_indexes() {
        for i in 0..COUNT {
            let text = super::super::standard::NAMES_FOR_TESTS[i];
            let n = HeaderName::from_bytes(text.to_ascii_uppercase().as_bytes()).unwrap();
            assert_ne!(n.tag(), CUSTOM, "{text}");
            assert_eq!(n.as_str(), text);
            assert_eq!(HeaderName::from_static(text), n);
        }
    }

    #[test]
    fn custom_names_fold_case_and_compare_by_text() {
        let a = HeaderName::from_bytes(b"X-Custom").unwrap();
        let b = HeaderName::from_static("x-custom");
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "x-custom");
        assert!(HeaderName::from_lowercase(b"X-Custom").is_err());
        assert!(HeaderName::from_bytes(b"").is_err());
        assert!(HeaderName::from_bytes(b"a b").is_err());
        assert!(HeaderName::from_bytes(&vec![b'a'; MAX_LEN]).is_ok());
        assert!(HeaderName::from_bytes(&vec![b'a'; MAX_LEN + 1]).is_err());
        assert!(HeaderName::from_bytes(&[b'A'; 100]).unwrap() == *"a".repeat(100));
    }

    #[test]
    #[should_panic]
    fn from_static_refuses_uppercase() {
        let _ = HeaderName::from_static("X-Custom");
    }
}
