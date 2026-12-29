//! Single-pass byte-class profile for the guess stage (Step 2).
//!
//! Computed once per value (or decoded variant) so each language analyser can
//! rule out non-plausible inputs in a few bitwise instructions.

/// Bit flags for byte classes relevant to semantic prefiltering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ByteClass {
    Lower = 1 << 0,
    Upper = 1 << 1,
    Digit = 1 << 2,
    /// `' '`, `'\t'`.
    Space = 1 << 3,
    /// `'\r'`, `'\n'`.
    Newline = 1 << 4,
    /// `'`
    SingleQuote = 1 << 5,
    /// `"`
    DoubleQuote = 1 << 6,
    /// `` ` ``
    Backtick = 1 << 7,
    /// `<`
    Lt = 1 << 8,
    /// `>`
    Gt = 1 << 9,
    /// `{` or `}`
    Brace = 1 << 10,
    /// `(` or `)`
    Paren = 1 << 11,
    /// `[` or `]`
    Bracket = 1 << 12,
    /// `$`
    Dollar = 1 << 13,
    /// `#`
    Hash = 1 << 14,
    /// `%`
    Percent = 1 << 15,
    /// `;`
    Semicolon = 1 << 16,
    /// `|`
    Pipe = 1 << 17,
    /// `&`
    Amp = 1 << 18,
    /// `/`
    Slash = 1 << 19,
    /// `\`
    Backslash = 1 << 20,
    /// `.`
    Dot = 1 << 21,
    /// `:`
    Colon = 1 << 22,
    /// `=`
    Equals = 1 << 23,
    /// `!`
    Bang = 1 << 24,
    /// `?`
    Question = 1 << 25,
    /// `+`, `-`, `*`, `~`, `^`, `@`, `,`
    OpPunct = 1 << 26,
    /// NUL (`0x00`)
    Nul = 1 << 27,
    /// Other ASCII control bytes (`0x01..=0x1f` excluding `\t\r\n`, and `0x7f`)
    Control = 1 << 28,
    /// Non-ASCII bytes (`0x80..=0xff`)
    High = 1 << 29,
    /// `+` (also sets `OpPunct` so existing callers see no change)
    Plus = 1 << 30,
}

const fn class_of(b: u8) -> u32 {
    match b {
        b'a'..=b'z' => ByteClass::Lower as u32,
        b'A'..=b'Z' => ByteClass::Upper as u32,
        b'0'..=b'9' => ByteClass::Digit as u32,
        b' ' | b'\t' => ByteClass::Space as u32,
        b'\r' | b'\n' => ByteClass::Newline as u32,
        b'\'' => ByteClass::SingleQuote as u32,
        b'"' => ByteClass::DoubleQuote as u32,
        b'`' => ByteClass::Backtick as u32,
        b'<' => ByteClass::Lt as u32,
        b'>' => ByteClass::Gt as u32,
        b'{' | b'}' => ByteClass::Brace as u32,
        b'(' | b')' => ByteClass::Paren as u32,
        b'[' | b']' => ByteClass::Bracket as u32,
        b'$' => ByteClass::Dollar as u32,
        b'#' => ByteClass::Hash as u32,
        b'%' => ByteClass::Percent as u32,
        b';' => ByteClass::Semicolon as u32,
        b'|' => ByteClass::Pipe as u32,
        b'&' => ByteClass::Amp as u32,
        b'/' => ByteClass::Slash as u32,
        b'\\' => ByteClass::Backslash as u32,
        b'.' => ByteClass::Dot as u32,
        b':' => ByteClass::Colon as u32,
        b'=' => ByteClass::Equals as u32,
        b'!' => ByteClass::Bang as u32,
        b'?' => ByteClass::Question as u32,
        b'+' => ByteClass::OpPunct as u32 | ByteClass::Plus as u32,
        b'-' | b'*' | b'~' | b'^' | b'@' | b',' => ByteClass::OpPunct as u32,
        0 => ByteClass::Nul as u32,
        1..=0x1f | 0x7f => ByteClass::Control as u32,
        0x80..=0xff => ByteClass::High as u32,
        _ => 0,
    }
}

const ALL_BITS: u32 = (1u32 << 31) - 1;

const TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = class_of(i as u8);
        i += 1;
    }
    t
};

/// Byte-class summary of a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ByteProfile {
    pub len: usize,
    pub mask: u32,
}

impl ByteProfile {
    /// Compute the profile of `input` in a single linear pass.
    pub fn of(input: &[u8]) -> Self {
        let mut mask = 0u32;
        for chunk in input.chunks(64) {
            for &b in chunk {
                mask |= TABLE[b as usize];
            }
            if mask == ALL_BITS {
                break;
            }
        }
        Self {
            len: input.len(),
            mask,
        }
    }

    #[inline]
    pub const fn has(&self, class: ByteClass) -> bool {
        self.mask & (class as u32) != 0
    }

    #[inline]
    pub const fn has_any(&self, bits: u32) -> bool {
        self.mask & bits != 0
    }

    #[inline]
    pub const fn has_all(&self, bits: u32) -> bool {
        self.mask & bits == bits
    }

    #[inline]
    pub const fn has_alpha(&self) -> bool {
        self.has_any(ByteClass::Lower as u32 | ByteClass::Upper as u32)
    }

    #[inline]
    pub const fn has_quote(&self) -> bool {
        self.has_any(
            ByteClass::SingleQuote as u32
                | ByteClass::DoubleQuote as u32
                | ByteClass::Backtick as u32,
        )
    }
}

/// Fast check for raw binary payloads (PNG/JPEG/GZIP/PDF/ZIP or dense non-NUL
/// control bytes such as compressed streams and raw protobuf). Excludes NUL
/// from the density count so UTF-16 NUL-interleaved ASCII attacks are never skipped.
pub(crate) fn is_likely_binary(input: &[u8], profile: &ByteProfile) -> bool {
    if input.len() >= 4
        && (input.starts_with(b"\x89PNG")
            || input.starts_with(b"\xff\xd8\xff")
            || input.starts_with(b"\x1f\x8b\x08")
            || input.starts_with(b"PK\x03\x04")
            || input.starts_with(b"%PDF-"))
    {
        return true;
    }
    if !profile.has(ByteClass::Control) {
        return false;
    }
    let sample = &input[..input.len().min(512)];
    if sample.len() < 32 {
        return false;
    }
    let ctl = sample
        .iter()
        .filter(|&&b| (b > 0 && b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
        .count();
    ctl * 10 >= sample.len()
}
