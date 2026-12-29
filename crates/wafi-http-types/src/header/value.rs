//! `HeaderValue`: a header field value, held as `Bytes` (a value sliced out
//! of a request's buffer is shared, not copied: `from_maybe_shared`).
//! Validation follows `http` 1.x: `from_str` and `from_static` take
//! visible ASCII, space and tab; the byte constructors also take opaque
//! bytes 0x80–0xFF; nothing takes other control bytes or DEL.

use std::any::Any;
use std::cmp::Ordering;
use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use bytes::Bytes;

use super::name::HeaderName;

/// An HTTP header field value.
#[derive(Clone)]
pub struct HeaderValue {
    inner: Bytes,
    is_sensitive: bool,
}

/// A header value was not valid.
pub struct InvalidHeaderValue {
    _priv: (),
}

/// A header value held bytes that are not visible ASCII.
#[derive(Debug)]
pub struct ToStrError {
    _priv: (),
}

/// Visible ASCII, space or tab: what a value may hold as text.
#[inline]
const fn is_text(b: u8) -> bool {
    (b >= 32 && b < 127) || b == b'\t'
}

/// Text or an opaque byte (0x80–0xFF).
#[inline]
const fn is_value_byte(b: u8) -> bool {
    (b >= 32 && b != 127) || b == b'\t'
}

/// Whether every byte passes (no early exit, so the loop vectorises).
#[inline(always)]
fn all(bytes: &[u8], ok: impl Fn(u8) -> bool) -> bool {
    let mut bad = false;
    for &b in bytes {
        bad |= !ok(b);
    }
    !bad
}

impl HeaderValue {
    /// A value from a static string.
    ///
    /// # Panics
    ///
    /// If the string holds a byte other than visible ASCII, space or tab.
    pub const fn from_static(src: &'static str) -> HeaderValue {
        let bytes = src.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !is_text(bytes[i]) {
                panic!("HeaderValue::from_static with invalid bytes");
            }
            i += 1;
        }
        HeaderValue {
            inner: Bytes::from_static(bytes),
            is_sensitive: false,
        }
    }

    /// A value from text (visible ASCII, space, tab), copied.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(src: &str) -> Result<HeaderValue, InvalidHeaderValue> {
        if !all(src.as_bytes(), is_text) {
            return Err(InvalidHeaderValue::new());
        }
        Ok(HeaderValue::unchecked(Bytes::copy_from_slice(
            src.as_bytes(),
        )))
    }

    /// A value holding a header name's text.
    pub fn from_name(name: HeaderName) -> HeaderValue {
        name.into()
    }

    /// A value from bytes (text or opaque bytes), copied.
    pub fn from_bytes(src: &[u8]) -> Result<HeaderValue, InvalidHeaderValue> {
        if !all(src, is_value_byte) {
            return Err(InvalidHeaderValue::new());
        }
        Ok(HeaderValue::unchecked(Bytes::copy_from_slice(src)))
    }

    /// A value from bytes, shared rather than copied when `src` is `Bytes`.
    pub fn from_maybe_shared<T>(src: T) -> Result<HeaderValue, InvalidHeaderValue>
    where
        T: AsRef<[u8]> + 'static,
    {
        let mut src = Some(src);
        if let Some(shared) = (&mut src as &mut dyn Any).downcast_mut::<Option<Bytes>>() {
            let shared = shared.take().expect("set just above");
            return HeaderValue::from_shared(shared);
        }
        HeaderValue::from_bytes(src.as_ref().expect("not taken").as_ref())
    }

    fn from_shared(src: Bytes) -> Result<HeaderValue, InvalidHeaderValue> {
        if !all(&src, is_value_byte) {
            return Err(InvalidHeaderValue::new());
        }
        Ok(HeaderValue::unchecked(src))
    }

    #[inline]
    fn unchecked(inner: Bytes) -> HeaderValue {
        HeaderValue {
            inner,
            is_sensitive: false,
        }
    }

    /// The value as text, if it is visible ASCII (with space and tab).
    pub fn to_str(&self) -> Result<&str, ToStrError> {
        if !all(&self.inner, is_text) {
            return Err(ToStrError { _priv: () });
        }
        std::str::from_utf8(&self.inner).map_err(|_| ToStrError { _priv: () })
    }

    /// The length in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the value is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner
    }

    /// Marks the value sensitive (shown as `Sensitive` by `Debug`; HPACK
    /// encoders never index it).
    #[inline]
    pub fn set_sensitive(&mut self, val: bool) {
        self.is_sensitive = val;
    }

    /// Whether the value is marked sensitive.
    #[inline]
    pub fn is_sensitive(&self) -> bool {
        self.is_sensitive
    }
}

/// Bytes every one of which may stand in a header value, checked once in
/// one pass: values cut from it need no check of their own. A parser's
/// fields, their values packed together, become values for the price of
/// one scan rather than one call each.
#[derive(Clone)]
pub struct HeaderValueBlock {
    bytes: Bytes,
}

impl HeaderValueBlock {
    /// The block, if every byte is text or opaque (as `from_bytes`).
    pub fn new(bytes: Bytes) -> Result<HeaderValueBlock, InvalidHeaderValue> {
        if !all(&bytes, is_value_byte) {
            return Err(InvalidHeaderValue::new());
        }
        Ok(HeaderValueBlock { bytes })
    }

    /// The value at `range` of the block, shared, not copied.
    ///
    /// # Panics
    ///
    /// If `range` is not within the block.
    #[inline]
    pub fn value(&self, range: std::ops::Range<usize>) -> HeaderValue {
        HeaderValue::unchecked(self.bytes.slice(range))
    }

    /// The block's length.
    #[inline]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the block is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl InvalidHeaderValue {
    const fn new() -> InvalidHeaderValue {
        InvalidHeaderValue { _priv: () }
    }
}

impl AsRef<[u8]> for HeaderValue {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

/// As `http` prints it: the text quoted, `"` escaped, other bytes as
/// `\xNN`; a sensitive value as `Sensitive`.
impl fmt::Debug for HeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_sensitive {
            return f.write_str("Sensitive");
        }
        f.write_str("\"")?;
        let bytes = self.as_bytes();
        let mut from = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if !is_text(b) || b == b'"' {
                if from != i {
                    f.write_str(std::str::from_utf8(&bytes[from..i]).map_err(|_| fmt::Error)?)?;
                }
                if b == b'"' {
                    f.write_str("\\\"")?;
                } else {
                    write!(f, "\\x{b:x}")?;
                }
                from = i + 1;
            }
        }
        f.write_str(std::str::from_utf8(&bytes[from..]).map_err(|_| fmt::Error)?)?;
        f.write_str("\"")
    }
}

impl From<HeaderName> for HeaderValue {
    #[inline]
    fn from(name: HeaderName) -> HeaderValue {
        HeaderValue::unchecked(name.into_bytes())
    }
}

macro_rules! from_integers {
    ($($t:ty),*) => {$(
        impl From<$t> for HeaderValue {
            fn from(num: $t) -> HeaderValue {
                let mut buf = [0u8; 20];
                HeaderValue::unchecked(Bytes::copy_from_slice(format_int(num as i128, &mut buf)))
            }
        }
    )*};
}

// u8 is left out, as in `http`: `HeaderValue::from(b'3')` would be
// ambiguous.
from_integers!(u16, i16, u32, i32, u64, i64, usize, isize);

/// The decimal digits of `n` (which fits in 64 bits, signed or not) at the
/// end of `buf`.
fn format_int(n: i128, buf: &mut [u8; 20]) -> &[u8] {
    let negative = n < 0;
    let mut m = n.unsigned_abs();
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (m % 10) as u8;
        m /= 10;
        if m == 0 {
            break;
        }
    }
    if negative {
        at -= 1;
        buf[at] = b'-';
    }
    &buf[at..]
}

impl FromStr for HeaderValue {
    type Err = InvalidHeaderValue;

    #[inline]
    fn from_str(s: &str) -> Result<HeaderValue, InvalidHeaderValue> {
        HeaderValue::from_str(s)
    }
}

impl From<&HeaderValue> for HeaderValue {
    #[inline]
    fn from(v: &HeaderValue) -> HeaderValue {
        v.clone()
    }
}

impl TryFrom<&str> for HeaderValue {
    type Error = InvalidHeaderValue;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        HeaderValue::from_str(s)
    }
}

impl TryFrom<&String> for HeaderValue {
    type Error = InvalidHeaderValue;

    #[inline]
    fn try_from(s: &String) -> Result<Self, Self::Error> {
        HeaderValue::from_str(s)
    }
}

impl TryFrom<&[u8]> for HeaderValue {
    type Error = InvalidHeaderValue;

    #[inline]
    fn try_from(s: &[u8]) -> Result<Self, Self::Error> {
        HeaderValue::from_bytes(s)
    }
}

impl TryFrom<String> for HeaderValue {
    type Error = InvalidHeaderValue;

    #[inline]
    fn try_from(s: String) -> Result<Self, Self::Error> {
        // Text only, as `from_str`; kept without a copy.
        if !all(s.as_bytes(), is_text) {
            return Err(InvalidHeaderValue::new());
        }
        Ok(HeaderValue::unchecked(s.into()))
    }
}

impl TryFrom<Vec<u8>> for HeaderValue {
    type Error = InvalidHeaderValue;

    #[inline]
    fn try_from(v: Vec<u8>) -> Result<Self, Self::Error> {
        HeaderValue::from_shared(v.into())
    }
}

impl fmt::Debug for InvalidHeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidHeaderValue").finish()
    }
}

impl fmt::Display for InvalidHeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("failed to parse header value")
    }
}

impl Error for InvalidHeaderValue {}

impl fmt::Display for ToStrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("failed to convert header to a str")
    }
}

impl Error for ToStrError {}

// Comparisons are by bytes; sensitivity is not part of a value's identity.

impl Hash for HeaderValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

impl PartialEq for HeaderValue {
    #[inline]
    fn eq(&self, other: &HeaderValue) -> bool {
        self.inner == other.inner
    }
}

impl Eq for HeaderValue {}

impl PartialOrd for HeaderValue {
    #[inline]
    fn partial_cmp(&self, other: &HeaderValue) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeaderValue {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl PartialEq<str> for HeaderValue {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.inner == other.as_bytes()
    }
}

impl PartialEq<[u8]> for HeaderValue {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.inner == other
    }
}

impl PartialOrd<str> for HeaderValue {
    #[inline]
    fn partial_cmp(&self, other: &str) -> Option<Ordering> {
        (*self.inner).partial_cmp(other.as_bytes())
    }
}

impl PartialOrd<[u8]> for HeaderValue {
    #[inline]
    fn partial_cmp(&self, other: &[u8]) -> Option<Ordering> {
        (*self.inner).partial_cmp(other)
    }
}

impl PartialEq<HeaderValue> for str {
    #[inline]
    fn eq(&self, other: &HeaderValue) -> bool {
        *other == *self
    }
}

impl PartialEq<HeaderValue> for [u8] {
    #[inline]
    fn eq(&self, other: &HeaderValue) -> bool {
        *other == *self
    }
}

impl PartialOrd<HeaderValue> for str {
    #[inline]
    fn partial_cmp(&self, other: &HeaderValue) -> Option<Ordering> {
        self.as_bytes().partial_cmp(other.as_bytes())
    }
}

impl PartialOrd<HeaderValue> for [u8] {
    #[inline]
    fn partial_cmp(&self, other: &HeaderValue) -> Option<Ordering> {
        self.partial_cmp(other.as_bytes())
    }
}

impl PartialEq<String> for HeaderValue {
    #[inline]
    fn eq(&self, other: &String) -> bool {
        *self == other[..]
    }
}

impl PartialOrd<String> for HeaderValue {
    #[inline]
    fn partial_cmp(&self, other: &String) -> Option<Ordering> {
        self.inner.as_ref().partial_cmp(other.as_bytes())
    }
}

impl PartialEq<HeaderValue> for String {
    #[inline]
    fn eq(&self, other: &HeaderValue) -> bool {
        *other == *self
    }
}

impl PartialOrd<HeaderValue> for String {
    #[inline]
    fn partial_cmp(&self, other: &HeaderValue) -> Option<Ordering> {
        self.as_bytes().partial_cmp(other.as_bytes())
    }
}

impl PartialEq<HeaderValue> for &HeaderValue {
    #[inline]
    fn eq(&self, other: &HeaderValue) -> bool {
        **self == *other
    }
}

impl PartialOrd<HeaderValue> for &HeaderValue {
    #[inline]
    fn partial_cmp(&self, other: &HeaderValue) -> Option<Ordering> {
        (**self).partial_cmp(other)
    }
}

impl<T: ?Sized> PartialEq<&T> for HeaderValue
where
    HeaderValue: PartialEq<T>,
{
    #[inline]
    fn eq(&self, other: &&T) -> bool {
        *self == **other
    }
}

impl<T: ?Sized> PartialOrd<&T> for HeaderValue
where
    HeaderValue: PartialOrd<T>,
{
    #[inline]
    fn partial_cmp(&self, other: &&T) -> Option<Ordering> {
        self.partial_cmp(*other)
    }
}

impl PartialEq<HeaderValue> for &str {
    #[inline]
    fn eq(&self, other: &HeaderValue) -> bool {
        *other == *self
    }
}

impl PartialOrd<HeaderValue> for &str {
    #[inline]
    fn partial_cmp(&self, other: &HeaderValue) -> Option<Ordering> {
        self.as_bytes().partial_cmp(other.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_print_in_decimal() {
        assert_eq!(HeaderValue::from(0u16), "0");
        assert_eq!(HeaderValue::from(u64::MAX), u64::MAX.to_string());
        assert_eq!(HeaderValue::from(i64::MIN), i64::MIN.to_string());
        assert_eq!(HeaderValue::from(-55isize), "-55");
    }

    #[test]
    fn shared_bytes_are_not_copied() {
        let block = Bytes::from_static(b"text/html; charset=utf-8");
        let v = HeaderValue::from_maybe_shared(block.slice(0..9)).unwrap();
        assert_eq!(v.as_bytes().as_ptr(), block.as_ptr());
        assert!(HeaderValue::from_maybe_shared(Bytes::from_static(b"a\nb")).is_err());
        assert_eq!(HeaderValue::from_maybe_shared(vec![b'x']).unwrap(), "x");
    }

    #[test]
    fn opaque_bytes_only_through_byte_constructors() {
        assert!(HeaderValue::from_bytes(b"caf\xc3\xa9").is_ok());
        assert!(HeaderValue::from_str("café").is_err());
        assert!(
            HeaderValue::from_bytes(b"caf\xc3\xa9")
                .unwrap()
                .to_str()
                .is_err()
        );
        assert!(HeaderValue::from_bytes(b"\x7f").is_err());
        assert!(HeaderValue::from_bytes(b"a\tb").is_ok());
    }
}
