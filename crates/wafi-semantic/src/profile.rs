//! Single-pass byte-class profile for the guess stage (Step 2).
//!
//! Computed once per value (or decoded variant) so each language analyser can
//! rule out non-plausible inputs in a few bitwise instructions.

use wafi_common::find;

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
        let (eights, rest) = chunk.as_chunks::<8>();
        for e in eights {
            mask |= e.iter().fold(0, |m, &b| m | TABLE[b as usize]);
        }
        for &b in rest {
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

/// Whether the match at `span` is itself dense encrypted-telemetry noise.
/// What surrounds it is not asked: an attacker writes that.
pub(crate) fn has_local_telemetry_noise(slice: &[u8], span: std::ops::Range<usize>) -> bool {
    let start = span.start.min(slice.len());
    let end = span.end.min(slice.len()).max(start);
    is_symbol_soup(&slice[start..end])
}

/// Case-insensitive (ASCII) substring search; `None` for an empty needle.
/// Candidates are found by the needle's first byte in either case, a vector
/// at a time (`wafi_common::find`), so the full compare runs only where it
/// can match. Shared by every analyser: one implementation, one cost.
pub(crate) fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 || haystack.len() < n {
        return None;
    }
    let rest = &needle[1..];
    let mut missed = 0usize;
    for at in either_case(needle[0], &haystack[..=haystack.len() - n]) {
        if haystack[at + 1..at + n].eq_ignore_ascii_case(rest) {
            return Some(at);
        }
        missed += 1;
        if n > 1 && first_byte_too_common(missed, at) {
            return find_ci_by_pair(haystack, needle, at + 1);
        }
    }
    None
}

/// Whether `missed` candidates in `passed` bytes are too many: restarting the
/// vector search at each then costs more than another way of finding them.
#[inline]
fn first_byte_too_common(missed: usize, passed: usize) -> bool {
    missed > 8 + passed / 128
}

/// [`find_ci`] from `from` on (`needle` of two bytes or more), comparing its
/// first byte and a second, rarer one at 32 positions a round.
fn find_ci_by_pair(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    const W: usize = 32;
    let n = needle.len();
    let positions = haystack.len() - n + 1;
    let second = (1..n)
        .rev()
        .min_by_key(|&i| commonness(needle[i]))
        .expect("two bytes or more");
    let fold = |b: u8| {
        if b.is_ascii_alphabetic() {
            (b | 0x20, 0x20)
        } else {
            (b, 0)
        }
    };
    let (a, fold_a) = fold(needle[0]);
    let (b, fold_b) = fold(needle[second]);
    let pair = |x: u8, y: u8| u8::from((x | fold_a) == a) & u8::from((y | fold_b) == b);
    let matches = |p: usize| haystack[p..p + n].eq_ignore_ascii_case(needle);
    let mut at = from;
    while at + W <= positions {
        let first: &[u8; W] = haystack[at..at + W].try_into().expect("W bytes");
        let other: &[u8; W] = haystack[at + second..at + second + W]
            .try_into()
            .expect("W bytes");
        let mut any = 0u8;
        for k in 0..W {
            any |= pair(first[k], other[k]);
        }
        if any != 0
            && let Some(k) = (0..W).find(|&k| pair(first[k], other[k]) != 0 && matches(at + k))
        {
            return Some(at + k);
        }
        at += W;
    }
    (at..positions).find(|&p| matches(p))
}

/// How common a byte is in text and traffic, roughly.
fn commonness(b: u8) -> u8 {
    match b.to_ascii_lowercase() {
        b' ' | b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 3,
        b'h' | b'l' | b'd' | b'c' | b'u' | b'm' | b'p' => 2,
        b'a'..=b'z' | b'0'..=b'9' => 1,
        _ => 0,
    }
}

/// The positions of `b` in either ASCII case.
#[inline]
fn either_case(b: u8, hay: &[u8]) -> find::Positions<'_, 2> {
    find::byte2_iter(b.to_ascii_lowercase(), b.to_ascii_uppercase(), hay)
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

/// First position of a byte `table` holds, the table read eight bytes a
/// round.
#[inline]
pub(crate) fn position_in(table: &[bool; 256], hay: &[u8]) -> Option<usize> {
    let mut i = 0;
    while let Some(chunk) = hay.get(i..i + 8) {
        if chunk
            .iter()
            .fold(false, |any, &b| any | table[usize::from(b)])
        {
            break;
        }
        i += 8;
    }
    hay[i..]
        .iter()
        .position(|&b| table[usize::from(b)])
        .map(|k| i + k)
}

/// First position of `b`.
#[inline]
pub(crate) fn find_byte(hay: &[u8], b: u8) -> Option<usize> {
    find::byte(b, hay)
}

/// First position of `a` or `b`.
#[inline]
pub(crate) fn find_byte2(hay: &[u8], a: u8, b: u8) -> Option<usize> {
    find::byte2(a, b, hay)
}

/// First position of any byte of `set`, eight bytes at a time.
#[inline]
pub(crate) fn find_any<const N: usize>(hay: &[u8], set: [u8; N]) -> Option<usize> {
    if N == 3 {
        return find::byte3(set[0], set[1], set[2], hay);
    }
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
    // The needles' second bytes: most places a common lead byte is at are
    // ruled out by the byte after it, before any needle is compared.
    let mut second = [needles.iter().any(|n| n.len() < 2); 256];
    for &b in needles.iter().filter_map(|n| n.get(1)) {
        second[usize::from(b.to_ascii_lowercase())] = true;
        second[usize::from(b.to_ascii_uppercase())] = true;
    }
    let mut left = N;
    for at in either_case(*lead, haystack) {
        if haystack
            .get(at + 1)
            .is_some_and(|&b| !second[usize::from(b)])
        {
            continue;
        }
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
        if left == 0 {
            break;
        }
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
    // The needles are short and fixed: scanning for their first byte costs
    // less per call than choosing the two rarest, until it proves common.
    let rest = &needle[1..];
    let mut missed = 0usize;
    for at in find::byte_iter(needle[0], &haystack[..=haystack.len() - n]) {
        if &haystack[at + 1..at + n] == rest {
            return Some(at);
        }
        missed += 1;
        if n > 1 && first_byte_too_common(missed, at) {
            let from = at + 1;
            return find::sub(&haystack[from..], needle).map(|p| from + p);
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

    /// [`find_ci`] and [`find`] give the naive search's answer, also past the
    /// point where common first bytes change their way of searching.
    #[test]
    fn substring_searches_match_the_naive_ones() {
        let mut x: u32 = 99;
        let mut rand = |n: usize| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as usize % n
        };
        let alphabet = b"aAbB:;$ .{e\x80";
        for round in 0..4000 {
            let len = rand(if round % 10 == 0 { 3000 } else { 120 });
            let hay: Vec<u8> = (0..len).map(|_| alphabet[rand(alphabet.len())]).collect();
            let n = 1 + rand(9);
            let mut needle: Vec<u8> = (0..n).map(|_| alphabet[rand(alphabet.len())]).collect();
            // Half of the needles are taken from the haystack, in either case.
            if len > n && rand(2) == 0 {
                let at = rand(len - n);
                needle.copy_from_slice(&hay[at..at + n]);
                if rand(2) == 0 {
                    needle.make_ascii_uppercase();
                }
            }
            let naive_ci = hay.windows(n).position(|w| w.eq_ignore_ascii_case(&needle));
            let naive = hay.windows(n).position(|w| w == &needle[..]);
            assert_eq!(find_ci(&hay, &needle), naive_ci, "{hay:?} {needle:?}");
            assert_eq!(find(&hay, &needle), naive, "{hay:?} {needle:?}");
            let lead = needle[0];
            let mut other = vec![lead.to_ascii_uppercase()];
            other.extend((0..rand(4)).map(|_| alphabet[rand(alphabet.len())]));
            let each = find_each_ci(&hay, &[&needle, &other]);
            assert_eq!(each, [find_ci(&hay, &needle), find_ci(&hay, &other)]);
        }
    }
}
