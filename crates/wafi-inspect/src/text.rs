//! Request bytes carried in `String` values (wafi-modsec's `bytes`, moved
//! with the request model).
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
