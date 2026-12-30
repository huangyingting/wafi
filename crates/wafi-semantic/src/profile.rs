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

/// The window sizes analysers scan values longer than (as a head and a
/// tail window, [`head_tail_slices`]). [`ByteProfile::of`] computes those
/// windows' masks with the value's own, so no analyser profiles a window
/// again (#167).
/// Ascending.
pub(crate) const SCAN_WINDOWS: [usize; 3] = [16 * 1024, 128 * 1024, 256 * 1024];

/// Byte-class summary of a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ByteProfile {
    pub len: usize,
    pub mask: u32,
    /// Head and tail masks per [`SCAN_WINDOWS`] size shorter than `len`.
    windows: Option<[(u32, u32); SCAN_WINDOWS.len()]>,
}

/// OR of the classes of `bytes`, stopping once every class is seen.
#[inline]
fn mask_of(bytes: &[u8]) -> u32 {
    let mut mask = 0u32;
    for chunk in bytes.chunks(64) {
        for &b in chunk {
            mask |= TABLE[b as usize];
        }
        if mask == ALL_BITS {
            break;
        }
    }
    mask
}

impl ByteProfile {
    /// Compute the profile of `input` in a single linear pass.
    #[inline]
    pub fn of(input: &[u8]) -> Self {
        if input.len() <= SCAN_WINDOWS[0] {
            return Self {
                len: input.len(),
                mask: mask_of(input),
                windows: None,
            };
        }
        Self::of_long(input)
    }

    /// [`ByteProfile::of`] for a value longer than the smallest window.
    #[inline(never)]
    fn of_long(input: &[u8]) -> Self {
        let len = input.len();
        // The value in segments cut at each head window's end: the whole
        // mask and every head mask are ORs of leading segments. Tails are
        // nested suffixes, grown from the shortest. Only windows shorter
        // than the value are filled ([`ByteProfile::window`] checks).
        let mut windows = [(0u32, 0u32); SCAN_WINDOWS.len()];
        let mut mask = 0u32;
        let mut at = 0usize;
        let mut tail = 0u32;
        let mut from = len;
        for (k, &w) in SCAN_WINDOWS.iter().enumerate() {
            if len <= w {
                break;
            }
            let (head, tail_start) = ((w * 3) / 4, len - (w - (w * 3) / 4));
            if mask != ALL_BITS {
                mask |= mask_of(&input[at..head]);
            }
            at = head;
            if tail != ALL_BITS {
                tail |= mask_of(&input[tail_start..from]);
            }
            from = tail_start;
            windows[k] = (mask, tail);
        }
        if mask != ALL_BITS {
            mask |= mask_of(&input[at..]);
        }
        Self {
            len,
            mask,
            windows: Some(windows),
        }
    }

    /// The profile of the head window [`head_tail_slices`] cuts from
    /// `input` (this profile's value, longer than `max_bytes`): taken from
    /// this profile for a [`SCAN_WINDOWS`] size, else computed.
    pub(crate) fn head_profile(&self, input: &[u8], max_bytes: usize) -> ByteProfile {
        let head = &input[..(max_bytes * 3) / 4];
        match self.window(input, max_bytes) {
            Some((mask, _)) => ByteProfile {
                len: head.len(),
                mask,
                windows: None,
            },
            None => ByteProfile::of(head),
        }
    }

    /// The profile of the tail window [`head_tail_slices`] cuts from
    /// `input`, as [`ByteProfile::head_profile`].
    pub(crate) fn tail_profile(&self, input: &[u8], max_bytes: usize) -> ByteProfile {
        let tail = &input[input.len() - (max_bytes - (max_bytes * 3) / 4)..];
        match self.window(input, max_bytes) {
            Some((_, mask)) => ByteProfile {
                len: tail.len(),
                mask,
                windows: None,
            },
            None => ByteProfile::of(tail),
        }
    }

    fn window(&self, input: &[u8], max_bytes: usize) -> Option<(u32, u32)> {
        let windows = self.windows.as_ref()?;
        if self.len != input.len() || input.len() <= max_bytes {
            return None;
        }
        let k = SCAN_WINDOWS.iter().position(|&w| w == max_bytes)?;
        Some(windows[k])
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

/// Verified check for genuine binary uploads (PNG, JPEG, GZIP, ZIP, PDF, or
/// sustained binary control-byte streams across both head and tail).
///
/// Unlike a naive 4-byte magic prefix check (which an attacker could trivially
/// forge by prepending `%PDF-` or `PK\x03\x04` before a SQL/Shell payload),
/// every format check requires structural header/trailer invariants and minimum
/// payload length, and the control-byte fallback checks both head and tail so
/// prepending 50 bytes of `\x01` cannot exempt a trailing text payload.
/// Excludes NUL from the density count so UTF-16 NUL-interleaved ASCII attacks
/// are never classified as binary.
pub(crate) fn is_verified_binary(input: &[u8], profile: &ByteProfile) -> bool {
    if input.len() >= 33
        && input.starts_with(b"\x89PNG\r\n\x1a\n")
        && input[8..12] == [0, 0, 0, 13]
        && &input[12..16] == b"IHDR"
    {
        return true;
    }
    if input.len() >= 64
        && input.starts_with(b"\xff\xd8\xff")
        && matches!(input[3], 0xe0..=0xef | 0xdb | 0xc0 | 0xc2 | 0xfe)
        && has_binary_byte_density(&input[4..input.len().min(512)], 15)
    {
        return true;
    }
    if input.len() >= 32
        && input.starts_with(b"\x1f\x8b\x08")
        && (input[3] & 0xe0) == 0
        && has_binary_byte_density(&input[10..input.len().min(512)], 15)
    {
        return true;
    }
    if input.len() >= 64
        && input.starts_with(b"PK\x03\x04")
        && matches!(u16::from_le_bytes([input[8], input[9]]), 0 | 8)
    {
        let fname_len = u16::from_le_bytes([input[26], input[27]]) as usize;
        if (1..=256).contains(&fname_len)
            && 30 + fname_len <= input.len()
            && (input
                .windows(4)
                .any(|w| w == b"PK\x01\x02" || w == b"PK\x05\x06")
                || has_binary_byte_density(&input[30..input.len().min(512)], 20))
        {
            return true;
        }
    }
    if input.len() >= 64
        && (input.starts_with(b"%PDF-1.") || input.starts_with(b"%PDF-2."))
        && input[7].is_ascii_digit()
        && matches!(input[8], b'\r' | b'\n')
        && (input.windows(5).any(|w| w == b"%%EOF")
            || (input.windows(4).any(|w| w == b" obj") && input.windows(6).any(|w| w == b"endobj")))
    {
        return true;
    }
    if !profile.has(ByteClass::Control) || input.len() < 256 {
        return false;
    }
    let head = &input[..input.len().min(512)];
    let tail = &input[input.len().saturating_sub(512)..];
    has_non_nul_control_density(head, 20) && has_non_nul_control_density(tail, 20)
}

/// The exemption a verified binary may claim (#159): its findings below
/// `High` are dropped, but a `High` finding is kept. Every structure
/// `is_verified_binary` checks can be written by an attacker in front of a
/// text payload, so it may lower noise, never hide a complete attack.
#[inline]
pub(crate) fn binary_policy(
    finding: Option<crate::Finding>,
    is_binary: bool,
) -> Option<crate::Finding> {
    finding.filter(|f| !is_binary || f.tier == crate::Tier::High)
}

#[inline]
fn has_non_nul_control_density(sample: &[u8], pct: usize) -> bool {
    if sample.is_empty() {
        return false;
    }
    let ctl = sample
        .iter()
        .filter(|&&b| (b > 0 && b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
        .count();
    ctl * 100 >= sample.len() * pct
}

#[inline]
fn has_binary_byte_density(sample: &[u8], pct: usize) -> bool {
    if sample.is_empty() {
        return false;
    }
    let bin = sample
        .iter()
        .filter(|&&b| (b > 0 && b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b >= 0x7f)
        .count();
    bin * 100 >= sample.len() * pct
}

/// Measure whether `sample` exhibits dense high-entropy non-language symbol
/// soup (such as encrypted bot-telemetry / Akamai `sensor_data`).
fn is_symbol_soup(sample: &[u8]) -> bool {
    if sample.len() < 48 {
        return false;
    }
    let mut mask = 0u32;
    let mut spaces = 0usize;
    let mut syms = 0usize;
    for &b in sample {
        if b == b' ' {
            spaces += 1;
            continue;
        }
        if !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-' | b'.' | b'/') {
            syms += 1;
        }
        let bit = match b {
            b'!' => 0,
            b'@' => 1,
            b'#' => 2,
            b'%' => 3,
            b'^' => 4,
            b'*' => 5,
            b'~' => 6,
            b'[' => 7,
            b']' => 8,
            b'{' => 9,
            b'}' => 10,
            b'?' => 11,
            b':' => 12,
            b'\\' => 13,
            b'"' => 14,
            b'\'' => 15,
            b'`' => 16,
            b'$' => 17,
            b'<' => 18,
            b'>' => 19,
            _ => continue,
        };
        mask |= 1u32 << bit;
    }
    mask.count_ones() >= 9 && syms * 100 >= sample.len() * 16 && spaces * 6 <= sample.len()
}

/// Localized check for dense encrypted telemetry noise around a candidate match
/// `span`.
///
/// Unlike a global prefix check (which an attacker can forge by prepending or
/// appending 56 bytes of punctuation soup to a real payload), this requires
/// either the matched span itself to be symbol soup OR dense symbol soup on
/// BOTH sides immediately framing the candidate span.
pub(crate) fn has_local_telemetry_noise(slice: &[u8], span: std::ops::Range<usize>) -> bool {
    let start = span.start.min(slice.len());
    let end = span.end.min(slice.len()).max(start);
    if is_symbol_soup(&slice[start..end]) {
        return true;
    }
    let left_start = start.saturating_sub(96);
    let right_end = (end + 96).min(slice.len());
    is_symbol_soup(&slice[left_start..start]) && is_symbol_soup(&slice[end..right_end])
}

/// Case-insensitive (ASCII) substring search; `None` for an empty needle.
/// Candidates are found by the needle's first byte in either case, eight
/// bytes at a time (SWAR), so the full compare runs only where it can
/// match. Shared by every analyser: one implementation, one cost.
pub(crate) fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 || haystack.len() < n {
        return None;
    }
    let rest = &needle[1..];
    let last = haystack.len() - n;
    let mut from = 0usize;
    while let Some(i) = find_byte_ci(&haystack[from..=last], needle[0]) {
        let at = from + i;
        if haystack[at + 1..at + n].eq_ignore_ascii_case(rest) {
            return Some(at);
        }
        from = at + 1;
        if from > last {
            break;
        }
    }
    None
}

/// First position of `b` in either ASCII case.
#[inline]
fn find_byte_ci(hay: &[u8], b: u8) -> Option<usize> {
    let lower = b.to_ascii_lowercase();
    let upper = b.to_ascii_uppercase();
    let (pl, pu) = (SWAR_LO * lower as u64, SWAR_LO * upper as u64);
    let mut i = 0usize;
    while i + 8 <= hay.len() {
        let w = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        if swar_has(w, pl) | swar_has(w, pu) != 0 {
            break;
        }
        i += 8;
    }
    hay[i..]
        .iter()
        .position(|&c| c == lower || c == upper)
        .map(|p| i + p)
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

/// Nonzero when some byte of `w` equals the byte repeated in `p` (it may
/// also flag a byte above a match, so callers confirm per byte).
#[inline]
fn swar_has(w: u64, p: u64) -> u64 {
    let x = w ^ p;
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

/// First position of `b`, eight bytes at a time.
#[inline]
pub(crate) fn find_byte(hay: &[u8], b: u8) -> Option<usize> {
    let p = SWAR_LO * b as u64;
    let mut i = 0usize;
    while i + 8 <= hay.len() {
        let w = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        if swar_has(w, p) != 0 {
            break;
        }
        i += 8;
    }
    hay[i..].iter().position(|&c| c == b).map(|p| i + p)
}

/// First position of `a` or `b`, eight bytes at a time.
#[inline]
pub(crate) fn find_byte2(hay: &[u8], a: u8, b: u8) -> Option<usize> {
    let (pa, pb) = (SWAR_LO * a as u64, SWAR_LO * b as u64);
    let mut i = 0usize;
    while i + 8 <= hay.len() {
        let w = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        if swar_has(w, pa) | swar_has(w, pb) != 0 {
            break;
        }
        i += 8;
    }
    hay[i..]
        .iter()
        .position(|&c| c == a || c == b)
        .map(|p| i + p)
}

/// First position of any byte of `set`, eight bytes at a time.
#[inline]
pub(crate) fn find_any<const N: usize>(hay: &[u8], set: [u8; N]) -> Option<usize> {
    let pats = set.map(|b| SWAR_LO * b as u64);
    let mut i = 0usize;
    while i + 8 <= hay.len() {
        let w = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        if pats.iter().fold(0, |acc, &p| acc | swar_has(w, p)) != 0 {
            break;
        }
        i += 8;
    }
    hay[i..].iter().position(|c| set.contains(c)).map(|p| i + p)
}

/// The first position of each needle in `haystack`, ignoring ASCII case,
/// as [`find_ci`] per needle would give, in one pass: every needle starts
/// with the same byte (either case), so only that byte's positions are
/// tried. Needles must be non-empty.
pub(crate) fn find_each_ci<const N: usize>(
    haystack: &[u8],
    needles: &[&[u8]; N],
) -> [Option<usize>; N] {
    let mut found = [None; N];
    let Some(lead) = needles.first().and_then(|n| n.first()) else {
        return found;
    };
    debug_assert!(
        needles
            .iter()
            .all(|n| n.first().is_some_and(|b| b.eq_ignore_ascii_case(lead)))
    );
    let mut left = N;
    let mut from = 0usize;
    while left > 0
        && from < haystack.len()
        && let Some(k) = find_byte_ci(&haystack[from..], *lead)
    {
        let at = from + k;
        let rest = &haystack[at..];
        for (slot, needle) in found.iter_mut().zip(needles) {
            if slot.is_none()
                && rest.len() >= needle.len()
                && rest[..needle.len()].eq_ignore_ascii_case(needle)
            {
                *slot = Some(at);
                left -= 1;
            }
        }
        from = at + 1;
    }
    found
}

/// Last position of `needle` in `haystack` (exact bytes), as
/// `windows(n).rposition(..)` would give it.
pub(crate) fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let mut last = None;
    let mut from = 0usize;
    while let Some(k) = find(&haystack[from..], needle) {
        last = Some(from + k);
        from += k + 1;
    }
    last
}

/// Exact substring search ([`find_ci`] without case folding); `None` for
/// an empty needle.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 || haystack.len() < n {
        return None;
    }
    let rest = &needle[1..];
    let last = haystack.len() - n;
    let mut from = 0usize;
    while let Some(i) = find_byte(&haystack[from..=last], needle[0]) {
        let at = from + i;
        if &haystack[at + 1..at + n] == rest {
            return Some(at);
        }
        from = at + 1;
        if from > last {
            break;
        }
    }
    None
}

/// Whether `haystack` contains `needle`, ignoring ASCII case ([`find_ci`]).
#[inline]
pub(crate) fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    find_ci(haystack, needle).is_some()
}

/// Split an oversized input (`input.len() > max_bytes`) into a head window and
/// a tail window `(tail_offset, tail_slice)` so prepending large harmless
/// padding can never push an attack past the scan limit.
#[inline]
pub(crate) fn head_tail_slices(input: &[u8], max_bytes: usize) -> (&[u8], Option<(usize, &[u8])>) {
    if input.len() <= max_bytes {
        return (input, None);
    }
    let head_len = (max_bytes * 3) / 4;
    let tail_len = max_bytes - head_len;
    let tail_offset = input.len() - tail_len;
    (
        &input[..head_len],
        Some((tail_offset, &input[tail_offset..])),
    )
}

/// Run an analyser closure over `input` bounded by `max_bytes`, automatically
/// scanning both head and tail windows when `input.len() > max_bytes` and
/// returning `(best_finding, truncated_scanned_bytes)`.
pub(crate) fn scan_with_head_tail<F>(
    input: &[u8],
    profile: &ByteProfile,
    max_bytes: usize,
    mut f: F,
) -> (Option<crate::Finding>, Option<usize>)
where
    F: FnMut(&[u8], &ByteProfile) -> Option<crate::Finding>,
{
    let (head, tail) = head_tail_slices(input, max_bytes);
    let mut best = if tail.is_none() {
        f(head, profile)
    } else {
        let hp = profile.head_profile(input, max_bytes);
        f(head, &hp)
    };
    let Some((tail_offset, tail_slice)) = tail else {
        return (best, None);
    };
    let scanned = head.len() + tail_slice.len();
    if best.as_ref().is_none_or(|b| b.tier < crate::Tier::High) {
        let tp = profile.tail_profile(input, max_bytes);
        if let Some(mut tf) = f(tail_slice, &tp) {
            tf.span = (tf.span.start + tail_offset).min(input.len())
                ..(tf.span.end + tail_offset).min(input.len());
            if best.as_ref().is_none_or(|cur| tf.tier > cur.tier) {
                best = Some(tf);
            }
        }
    }
    (best, Some(scanned))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window profiles a value's profile hands out are the ones
    /// `ByteProfile::of` gives the windows themselves (#167).
    #[test]
    fn window_profiles_match_the_windows() {
        let mut x: u32 = 7;
        let mut rand = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for len in [
            16 * 1024 + 1,
            20_000,
            128 * 1024 + 7,
            200_000,
            256 * 1024 + 1,
            300_000,
        ] {
            // Text with a few rare classes placed near the window edges.
            let mut v: Vec<u8> = (0..len).map(|_| b'a' + (rand() % 26) as u8).collect();
            for _ in 0..6 {
                let at = rand() as usize % len;
                v[at] = [b'<', b'$', 0, 0x80, b'\\', b'\''][rand() as usize % 6];
            }
            let p = ByteProfile::of(&v);
            assert_eq!(p.mask, mask_of(&v));
            for w in SCAN_WINDOWS.into_iter().chain([20 * 1024, 64 * 1024]) {
                if len <= w {
                    continue;
                }
                let (head, tail) = head_tail_slices(&v, w);
                let (_, tail) = tail.unwrap();
                let (hp, tp) = (p.head_profile(&v, w), p.tail_profile(&v, w));
                let (hq, tq) = (ByteProfile::of(head), ByteProfile::of(tail));
                assert_eq!((hp.len, hp.mask), (hq.len, hq.mask), "head of {len} at {w}");
                assert_eq!((tp.len, tp.mask), (tq.len, tq.mask), "tail of {len} at {w}");
            }
        }
    }
}
