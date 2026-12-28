//! Bytes known to be UTF-8: the storage of every URI component, so a
//! component is shared with the buffer it was parsed from (no copy) and read
//! back as `&str` without checking it again.

use std::ops::Deref;

use bytes::Bytes;

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ByteStr {
    // Invariant: valid UTF-8 (checked or table-validated by every
    // constructor).
    bytes: Bytes,
}

impl ByteStr {
    pub(crate) const fn new() -> Self {
        ByteStr {
            bytes: Bytes::new(),
        }
    }

    pub(crate) const fn from_static(s: &'static str) -> Self {
        ByteStr {
            bytes: Bytes::from_static(s.as_bytes()),
        }
    }

    /// Bytes the caller has already checked byte by byte against a table
    /// whose accepted bytes are all ASCII, or with `std::str::from_utf8`.
    pub(crate) fn from_checked(bytes: Bytes) -> Self {
        debug_assert!(std::str::from_utf8(&bytes).is_ok(), "{bytes:?}");
        ByteStr { bytes }
    }

    pub(crate) fn from_utf8(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        std::str::from_utf8(&bytes)?;
        Ok(ByteStr { bytes })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Deref for ByteStr {
    type Target = str;

    #[inline]
    #[allow(unsafe_code)]
    fn deref(&self) -> &str {
        // SAFETY: every constructor establishes that `bytes` is UTF-8
        // (`from_checked` after a table check that admits ASCII only, or a
        // full `from_utf8`), and `Bytes` is immutable.
        unsafe { std::str::from_utf8_unchecked(&self.bytes) }
    }
}

impl std::fmt::Debug for ByteStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&**self, f)
    }
}
