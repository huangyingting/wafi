//! Request bytes carried in `String` values.
//!
//! ModSecurity works on bytes. This engine's values are `String`s, so a
//! decoder that produced bytes which are not UTF-8 (`%c0%af`, a Latin-1 form
//! field, a binary multipart part) had to change them, and replacing them
//! with U+FFFD lost exactly what `@validateUtf8Encoding` and
//! `@validateByteRange` look for.
//!
//! Instead each byte of an invalid sequence is kept as one stand-in
//! character, U+F700 plus the byte (U+F780..=U+F7FF, a private-use range;
//! only bytes from 0x80 up can be part of an invalid sequence). Valid UTF-8
//! stays as it is. The operators that judge bytes (`@rx`,
//! `@validateUtf8Encoding`, `@validateByteRange`) read a stand-in back as the
//! byte it stands for, so they see the request's bytes, as ModSecurity does.
//!
//! A code point of that range that the request itself sends (valid UTF-8,
//! `EF 9E xx` or `EF 9F xx`) is kept as the stand-ins of its three bytes,
//! so every character of the range in a value is a stand-in, and reading a
//! value back gives exactly the bytes it was made of: `text` and
//! [`request_bytes`] are inverses. Text a parser hands over (a header given
//! as `&str`, a JSON string, an XML entity) goes through [`text_str`] for
//! the same reason. Two consequences:
//! - `text` is not idempotent: bytes become text once, and text is read
//!   back with [`request_bytes`], never with `as_bytes`, before being made
//!   text again;
//! - a rule's own literal of the range (`@streq` U+F7A0, compared as text)
//!   no longer equals the same text in a request. Rules have none (CRS
//!   holds no private-use characters); a byte comparison (`@rx`, `@pm`)
//!   matches as ModSecurity's does.

use std::borrow::Cow;

/// The first code point of the stand-ins: U+F700 + byte.
const BASE: u32 = 0xF700;

/// The stand-in for `byte` (0x80 or above).
#[inline]
pub(crate) fn stand_in(byte: u8) -> char {
    char::from_u32(BASE + u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte `c` stands for, if it is a stand-in.
#[inline]
pub(crate) fn raw_byte(c: char) -> Option<u8> {
    let n = u32::from(c);
    (BASE + 0x80..=BASE + 0xFF)
        .contains(&n)
        .then(|| (n - BASE) as u8)
}

/// `bytes` as text: runs of valid UTF-8 as they are, each byte of an invalid
/// sequence, and each byte of a code point of the stand-ins' range, as its
/// stand-in.
pub(crate) fn text(bytes: &[u8]) -> String {
    text_cow(bytes).into_owned()
}

/// `bytes` as text, without copying when they are UTF-8 holding no code
/// point of the stand-ins' range.
pub(crate) fn text_cow(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => text_str(s),
        Err(_) => {
            let mut out = String::with_capacity(bytes.len() + bytes.len() / 2);
            // One search of the whole value for a code point of the range,
            // rather than one per run of valid UTF-8
            let escape = wafi_common::find::byte_iter(0xEF, bytes)
                .any(|i| matches!(bytes.get(i + 1), Some(0x9E | 0x9F)));
            for chunk in bytes.utf8_chunks() {
                if escape {
                    push_text(&mut out, chunk.valid());
                } else {
                    out.push_str(chunk.valid());
                }
                out.extend(chunk.invalid().iter().map(|&b| stand_in(b)));
            }
            Cow::Owned(out)
        }
    }
}

/// `bytes` as text, reusing the buffer when they are UTF-8 holding no code
/// point of the stand-ins' range.
pub(crate) fn text_from_vec(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => text_string(s),
        Err(e) => text_cow(e.as_bytes()).into_owned(),
    }
}

/// The request's own text (UTF-8 it sent, not a value made here) as a
/// value: each code point of the stand-ins' range as the stand-ins of its
/// three bytes, so that it reads back as those bytes.
pub(crate) fn text_str(s: &str) -> Cow<'_, str> {
    if may_hold_stand_in(s) {
        let mut out = String::with_capacity(s.len() + 6);
        push_text(&mut out, s);
        Cow::Owned(out)
    } else {
        Cow::Borrowed(s)
    }
}

/// [`text_str`] of an owned string, which is kept when nothing changes.
pub(crate) fn text_string(s: String) -> String {
    if may_hold_stand_in(&s) {
        text_str(&s).into_owned()
    } else {
        s
    }
}

/// Append the valid UTF-8 `s`, each code point of the stand-ins' range
/// (`EF 9E xx`, `EF 9F xx`) as the stand-ins of its three bytes.
fn push_text(out: &mut String, s: &str) {
    if !may_hold_stand_in(s) {
        out.push_str(s);
        return;
    }
    let bytes = s.as_bytes();
    let mut run = 0;
    // 0xEF only ever leads a character, so one found here is whole and the
    // slices fall on character boundaries
    for i in wafi_common::find::byte_iter(0xEF, bytes) {
        if matches!(bytes.get(i + 1), Some(0x9E | 0x9F)) {
            out.push_str(&s[run..i]);
            out.extend(bytes[i..i + 3].iter().map(|&b| stand_in(b)));
            run = i + 3;
        }
    }
    out.push_str(&s[run..]);
}

/// Whether `s` may hold a stand-in: their UTF-8 is `EF 9E xx` or `EF 9F xx`.
#[inline]
fn may_hold_stand_in(s: &str) -> bool {
    let bytes = s.as_bytes();
    // Most values are short and ASCII: a few word-wide tests settle those
    // for less than setting up the search. On the portable path the search
    // goes a word at a time, while the ASCII test is the standard
    // library's, which the compiler vectorizes for any CPU of the
    // architecture: about a sixth of the instructions over a long value
    // (226 against 1,400 for 1 KiB).
    let portable = || wafi_common::simd::level() == wafi_common::simd::Level::Portable;
    if (bytes.len() < 64 || portable()) && bytes.is_ascii() {
        return false;
    }
    wafi_common::find::byte_iter(0xEF, bytes).any(|i| matches!(bytes.get(i + 1), Some(0x9E | 0x9F)))
}

/// The bytes `s` stands for: its own UTF-8, borrowed, unless it holds a
/// stand-in, which is then read back as its byte.
pub(crate) fn request_bytes(s: &str) -> Cow<'_, [u8]> {
    if !may_hold_stand_in(s) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for c in s.chars() {
        match raw_byte(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// The bytes of an alphabet, as a [`Profile`] holds them.
pub(crate) type ByteSet = [u64; 4];

/// The [`ByteSet`] of the bytes a `const fn(u8) -> bool` accepts, as a
/// constant.
macro_rules! byte_set {
    ($member:expr) => {{
        let mut set: $crate::bytes::ByteSet = [0; 4];
        let mut b = 0;
        while b < 256 {
            if $member(b as u8) {
                set[b >> 6] |= 1 << (b & 63);
            }
            b += 1;
        }
        set
    }};
}
pub(crate) use byte_set;

/// The byte values `bytes` holds. Setting their bits directly makes each
/// byte wait for the last update of its word; a long input instead marks a
/// table, a store a byte with nothing to wait for, folded once at the end.
fn byte_set_of(bytes: &[u8]) -> ByteSet {
    let mut set: ByteSet = [0; 4];
    if bytes.len() < 512 {
        for &b in bytes {
            set[usize::from(b >> 6)] |= 1 << (b & 63);
        }
        return set;
    }
    let mut seen = [0u8; 256];
    for &b in bytes {
        seen[usize::from(b)] = 1;
    }
    for (b, &s) in seen.iter().enumerate() {
        set[b >> 6] |= u64::from(s) << (b & 63);
    }
    set
}

/// What the bytes an operator reads of a value ([`request_bytes`]) hold:
/// their number and which byte values occur. Worked out in one pass, it
/// answers in constant time the checks made before a regex runs (the
/// alphabet of the value, a byte every match needs, a line feed), however
/// many rules ask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    len: usize,
    set: ByteSet,
    /// Whether the value holds a stand-in, so that its bytes are not its
    /// UTF-8.
    stand_in: bool,
}

impl Profile {
    /// The profile of `s`'s bytes as [`request_bytes`] gives them.
    pub(crate) fn of(s: &str) -> Self {
        let bytes = request_bytes(s);
        Self {
            len: bytes.len(),
            set: byte_set_of(&bytes),
            stand_in: matches!(bytes, Cow::Owned(_)),
        }
    }

    /// Add `other` to this profile, of the bytes of several values: one as
    /// long as the longest, holding every byte any of them holds. A check
    /// that rules this out rules out each of the values (as a match is a
    /// piece of one value), except that the values' alphabet is that of all
    /// of them together.
    pub(crate) fn add(&mut self, other: &Profile) {
        self.len = self.len.max(other.len);
        for (word, other) in self.set.iter_mut().zip(other.set) {
            *word |= other;
        }
        self.stand_in |= other.stand_in;
    }

    /// How many bytes there are.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Whether `byte` occurs.
    #[inline]
    pub(crate) fn has(&self, byte: u8) -> bool {
        self.set[usize::from(byte >> 6)] & (1 << (byte & 63)) != 0
    }

    /// This profile with every ASCII upper-case letter also counted as its
    /// lower-case one: what a match that folds ASCII case can find.
    pub(crate) fn ascii_lowercased(&self) -> Self {
        // `A`..=`Z` are bits 1..=26 of word 1; `a`..=`z` are 32 bits higher.
        const UPPER: u64 = ((1 << 26) - 1) << 1;
        let mut folded = *self;
        folded.set[1] |= (self.set[1] & UPPER) << 32;
        folded
    }

    /// Whether every byte of `bytes` occurs.
    #[inline]
    pub(crate) fn holds_all(&self, bytes: &ByteSet) -> bool {
        (bytes[0] & !self.set[0])
            | (bytes[1] & !self.set[1])
            | (bytes[2] & !self.set[2])
            | (bytes[3] & !self.set[3])
            == 0
    }

    /// Whether some byte of `bytes` occurs.
    #[inline]
    pub(crate) fn holds_any(&self, bytes: &ByteSet) -> bool {
        (self.set[0] & bytes[0])
            | (self.set[1] & bytes[1])
            | (self.set[2] & bytes[2])
            | (self.set[3] & bytes[3])
            != 0
    }

    /// Whether every byte is in `alphabet` (also when there is none).
    #[inline]
    pub(crate) fn within(&self, alphabet: &ByteSet) -> bool {
        (self.set[0] & !alphabet[0])
            | (self.set[1] & !alphabet[1])
            | (self.set[2] & !alphabet[2])
            | (self.set[3] & !alphabet[3])
            == 0
    }

    /// The bytes of `s`, whose profile this is.
    #[inline]
    pub(crate) fn bytes<'s>(&self, s: &'s str) -> Cow<'s, [u8]> {
        if self.stand_in {
            request_bytes(s)
        } else {
            Cow::Borrowed(s.as_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_values_profile_as_short_ones() {
        // The table a long input marks gives the bits set one by one.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for len in [0, 1, 511, 512, 513, 4096, 70_000] {
            for spread in [1u64, 7, 256] {
                let bytes: Vec<u8> = (0..len)
                    .map(|_| {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        (seed % spread * (255 / spread.clamp(2, 255))) as u8
                    })
                    .collect();
                let mut direct: ByteSet = [0; 4];
                for &b in &bytes {
                    direct[usize::from(b >> 6)] |= 1 << (b & 63);
                }
                assert_eq!(byte_set_of(&bytes), direct, "len {len} spread {spread}");
            }
        }
    }

    #[test]
    fn invalid_bytes_round_trip() {
        let input = b"a\xc0\xafb\xe2\x82\xacc\xff\x00";
        let t = text(input);
        assert!(t.starts_with('a') && t.contains('\u{20ac}'));
        assert_eq!(&*request_bytes(&t), input);
        assert_eq!(text_from_vec(input.to_vec()), t);
        assert_eq!(&*text_cow(input), t);
    }

    #[test]
    fn utf8_is_left_alone() {
        let s = "caf\u{e9} \u{2019}";
        assert_eq!(text(s.as_bytes()), s);
        assert!(matches!(text_cow(s.as_bytes()), Cow::Borrowed(_)));
        assert!(matches!(text_str(s), Cow::Borrowed(_)));
        assert!(matches!(request_bytes(s), Cow::Borrowed(_)));
    }

    /// Text and bytes are inverses: random bytes, rich in the stand-ins'
    /// own UTF-8 (whole, cut short, at the end), become text one way and
    /// come back as the same bytes, whichever conversion made the text.
    #[test]
    fn text_and_request_bytes_are_inverses() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let pieces: [&[u8]; 12] = [
            b"a",
            b"\xef",
            b"\xef\x9e",
            b"\xef\x9f",
            b"\x9e",
            b"\x80",
            b"\xff",
            b"\xc3\xa9",
            "\u{f780}".as_bytes(),
            "\u{f7ff}".as_bytes(),
            "\u{f77f}".as_bytes(),
            "\u{f800}".as_bytes(),
        ];
        let check = |bytes: &[u8]| {
            let t = text(bytes);
            assert_eq!(&*request_bytes(&t), bytes, "{bytes:x?}");
            assert_eq!(*text_cow(bytes), t, "{bytes:x?}");
            assert_eq!(text_from_vec(bytes.to_vec()), t, "{bytes:x?}");
            assert_eq!(Profile::of(&t).len(), bytes.len());
        };
        // Every stand-in's UTF-8, alone and between others
        for b in 0x80..=0xffu8 {
            let genuine = char::from_u32(0xf700 + u32::from(b)).unwrap().to_string();
            check(genuine.as_bytes());
            check(format!("x{genuine}y").as_bytes());
            check(&[0xef, 0x9e + (b & 1), b]);
            check(&[0xef, 0x9e + (b & 1), b][..2]);
        }
        for _ in 0..50_000 {
            let mut bytes = Vec::new();
            for _ in 0..next() % 10 {
                bytes.extend_from_slice(pieces[(next() % pieces.len() as u64) as usize]);
            }
            check(&bytes);
        }
    }

    #[test]
    fn the_requests_own_text_reads_back_as_its_bytes() {
        let s = "1\u{f7a0}OR\u{f7a0}1=1 caf\u{e9}";
        let t = text_str(s);
        assert!(matches!(t, Cow::Owned(_)));
        assert_eq!(&*request_bytes(&t), s.as_bytes());
        assert_eq!(text_string(s.to_string()), *t);
        assert_eq!(t, text(s.as_bytes()));
    }

    #[test]
    fn stand_ins_cover_only_high_bytes() {
        assert_eq!(raw_byte('\u{f780}'), Some(0x80));
        assert_eq!(raw_byte('\u{f7ff}'), Some(0xff));
        assert_eq!(raw_byte('\u{f77f}'), None);
        assert_eq!(raw_byte('a'), None);
    }

    #[test]
    fn a_profile_holds_the_bytes_operators_read() {
        let p = Profile::of("ab\n");
        assert_eq!(p.len(), 3);
        assert!(p.has(b'a') && p.has(b'\n') && !p.has(b'c'));
        let letters: ByteSet = byte_set!(|b: u8| b.is_ascii_lowercase());
        assert!(!p.within(&letters));
        assert!(Profile::of("abc").within(&letters));
        assert!(Profile::of("").within(&letters));
        let t = text(b"a\xff");
        let p = Profile::of(&t);
        assert_eq!(p.len(), 2);
        assert!(p.has(0xff) && !p.has(0xef));
        assert_eq!(&*p.bytes(&t), b"a\xff");
        assert!(matches!(
            Profile::of("caf\u{e9}").bytes("caf\u{e9}"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn only_a_stand_in_prefix_counts_as_one() {
        assert!(may_hold_stand_in(&text(b"\x80")));
        assert!(!may_hold_stand_in("\u{ef}\u{2019}x"));
        assert!(!may_hold_stand_in("\u{fe0f}"));
        assert!(may_hold_stand_in("x\u{f7ff}"));
    }
}
