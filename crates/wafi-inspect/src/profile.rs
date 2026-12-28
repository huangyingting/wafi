//! A value's byte profile: its length and which classes of bytes occur in
//! it, computed once. A stage rules a value out in constant time when the
//! bytes its patterns need do not occur (wafi-modsec's byte profiles do the
//! same for its rules).

/// Classes of bytes, one bit each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Class {
    Lower = 1 << 0,
    Upper = 1 << 1,
    Digit = 1 << 2,
    /// Space, tab, CR, LF.
    Space = 1 << 3,
    /// `'` and `"` and `` ` ``.
    Quote = 1 << 4,
    /// `<` and `>`.
    Angle = 1 << 5,
    /// `%`.
    Percent = 1 << 6,
    /// `\`.
    Backslash = 1 << 7,
    /// `;`, `|`, `&`.
    Separator = 1 << 8,
    /// `(`, `)`, `{`, `}`, `[`, `]`.
    Bracket = 1 << 9,
    /// `/`, `.`.
    Path = 1 << 10,
    /// `=`, `:`, `$`, `#`.
    Operator = 1 << 11,
    /// Other ASCII punctuation.
    Punct = 1 << 12,
    /// Control bytes other than whitespace, and DEL.
    Control = 1 << 13,
    /// Bytes from 0x80 up.
    High = 1 << 14,
    /// NUL.
    Nul = 1 << 15,
}

const fn class_of(b: u8) -> u16 {
    (match b {
        b'a'..=b'z' => Class::Lower,
        b'A'..=b'Z' => Class::Upper,
        b'0'..=b'9' => Class::Digit,
        b' ' | b'\t' | b'\r' | b'\n' => Class::Space,
        b'\'' | b'"' | b'`' => Class::Quote,
        b'<' | b'>' => Class::Angle,
        b'%' => Class::Percent,
        b'\\' => Class::Backslash,
        b';' | b'|' | b'&' => Class::Separator,
        b'(' | b')' | b'{' | b'}' | b'[' | b']' => Class::Bracket,
        b'/' | b'.' => Class::Path,
        b'=' | b':' | b'$' | b'#' => Class::Operator,
        0 => Class::Nul,
        1..=0x1f | 0x7f => Class::Control,
        0x80..=0xff => Class::High,
        _ => Class::Punct,
    }) as u16
}

const TABLE: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = class_of(i as u8);
        i += 1;
    }
    t
};

/// Length and byte classes of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ByteProfile {
    pub len: usize,
    pub classes: u16,
}

impl ByteProfile {
    /// The profile of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let mut classes = 0u16;
        for chunk in bytes.chunks(64) {
            for &b in chunk {
                classes |= TABLE[b as usize];
            }
            if classes == u16::MAX {
                break;
            }
        }
        ByteProfile {
            len: bytes.len(),
            classes,
        }
    }

    /// Whether a byte of `class` occurs.
    pub fn has(&self, class: Class) -> bool {
        self.classes & class as u16 != 0
    }

    /// Whether every class in `mask` occurs.
    pub fn has_all(&self, mask: u16) -> bool {
        self.classes & mask == mask
    }

    /// Whether some class in `mask` occurs.
    pub fn has_any(&self, mask: u16) -> bool {
        self.classes & mask != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        let p = ByteProfile::of(b"' OR 1=1 --");
        assert_eq!(p.len, 11);
        assert!(p.has(Class::Quote) && p.has(Class::Upper) && p.has(Class::Digit));
        assert!(p.has(Class::Operator) && p.has(Class::Punct) && p.has(Class::Space));
        assert!(!p.has(Class::Angle) && !p.has(Class::High) && !p.has(Class::Lower));
        let p = ByteProfile::of(&[0, 0x80, 0x01]);
        assert!(p.has(Class::Nul) && p.has(Class::High) && p.has(Class::Control));
        assert_eq!(ByteProfile::of(b""), ByteProfile::default());
    }
}
