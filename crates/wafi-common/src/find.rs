//! Searching bytes: for one byte ([`byte`], [`byte_rev`]), any of two or
//! three ([`byte2`], [`byte3`]), every position of one or two
//! ([`byte_iter`], [`byte2_iter`]), and a byte string ([`sub`],
//! [`sub_rev`], [`sub_iter`], a reusable [`Finder`]): the WAF's scans of
//! request bytes.
//!
//! Bytes are compared a vector at a time where the CPU has one (32 with
//! AVX2, 16 with SSE2 or NEON; `crate::simd` decides, `WAFI_SIMD=portable`
//! keeps to plain code), four vectors a round in long inputs (one branch
//! for 128 bytes), else eight bytes a word (SWAR), four words a round past
//! 40 bytes (one branch for 32), skipping words without a top bit when every
//! needle has one. The end of an input is
//! read as one last, overlapping vector rather than byte by byte.
//!
//! A byte string is found by its two rarest bytes (by a table of how often
//! each byte appears in HTTP traffic and text): positions where both are
//! in place, a vector of positions at a time, are the candidates checked
//! in full (Wojciech Muła's SIMD-friendly search, with rare bytes as the
//! memchr crate's "packed pair" chooses them). Hostile input can make
//! every position a candidate (`aaaa…` searched for `aaab`), so checks are
//! budgeted against the bytes passed: past the budget the search goes on
//! by Knuth–Morris–Pratt, linear in the input whatever it holds.

use std::sync::OnceLock;

/// The vector code this CPU runs.
///
/// Only constructible via [`Path::chosen`] or [`Path::all`], which verify CPU
/// feature support before minting a SIMD path token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path(PathKind);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathKind {
    Portable,
    /// Made only where AVX2 is detected (and allowed).
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// SSE2 is in every x86-64 CPU: made where x86-64-v2 is allowed.
    #[cfg(target_arch = "x86_64")]
    Sse2,
    /// Made only on Arm, where NEON always is.
    #[cfg(target_arch = "aarch64")]
    Neon,
}

impl Path {
    /// The best this CPU has, decided once.
    pub fn chosen() -> Path {
        static PATH: OnceLock<Path> = OnceLock::new();
        *PATH.get_or_init(|| Path::all()[0])
    }

    /// Every path this CPU can run, best first (for tests).
    pub fn all() -> Vec<Path> {
        #[allow(unused_mut)]
        let mut paths = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            use crate::simd::{Level, allows};
            if allows(Level::X86V3) && is_x86_feature_detected!("avx2") {
                paths.push(Path(PathKind::Avx2));
            }
            if allows(Level::X86V2) {
                paths.push(Path(PathKind::Sse2));
            }
        }
        #[cfg(target_arch = "aarch64")]
        if crate::simd::allows(crate::simd::Level::Neon) {
            paths.push(Path(PathKind::Neon));
        }
        paths.push(Path(PathKind::Portable));
        paths
    }

    /// The first position of any of `needles` in `hay`.
    #[inline]
    pub fn forward<const N: usize>(self, needles: [u8; N], hay: &[u8]) -> Option<usize> {
        match self.0 {
            // SAFETY: `PathKind::Avx2` is private and constructed only in
            // `Path::all()` after `is_x86_feature_detected!("avx2")`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Avx2 => unsafe { x86::forward_avx2(needles, hay) },
            // SAFETY: SSE2 is in every x86-64 CPU.
            #[cfg(target_arch = "x86_64")]
            PathKind::Sse2 => unsafe { x86::forward_sse2(needles, hay) },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            PathKind::Neon => unsafe { arm::forward_neon(needles, hay) },
            PathKind::Portable => portable::forward(needles, hay),
        }
    }

    /// The last position of any of `needles` in `hay`.
    #[inline]
    pub fn reverse<const N: usize>(self, needles: [u8; N], hay: &[u8]) -> Option<usize> {
        match self.0 {
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Avx2 => unsafe { x86::reverse_avx2(needles, hay) },
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Sse2 => unsafe { x86::reverse_sse2(needles, hay) },
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "aarch64")]
            PathKind::Neon => unsafe { arm::reverse_neon(needles, hay) },
            PathKind::Portable => portable::reverse(needles, hay),
        }
    }

    /// How many bytes of `hay` are any of `needles`.
    #[inline]
    pub fn count<const N: usize>(self, needles: [u8; N], hay: &[u8]) -> usize {
        match self.0 {
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Avx2 => unsafe { x86::count_avx2(needles, hay) },
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Sse2 => unsafe { x86::count_sse2(needles, hay) },
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "aarch64")]
            PathKind::Neon => unsafe { arm::count_neon(needles, hay) },
            PathKind::Portable => portable::count(needles, hay),
        }
    }

    /// The first candidate position of a needle of `len` bytes from
    /// `start` on: where `pair` (two of its bytes, at their offsets) both
    /// match; `None` when none is left before `hay.len() - len`.
    #[inline]
    fn pair(self, pair: Pair, len: usize, hay: &[u8], start: usize) -> Option<usize> {
        match self.0 {
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Avx2 => unsafe { x86::pair_avx2(pair, len, hay, start) },
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "x86_64")]
            PathKind::Sse2 => unsafe { x86::pair_sse2(pair, len, hay, start) },
            // SAFETY: as in `forward`.
            #[cfg(target_arch = "aarch64")]
            PathKind::Neon => unsafe { arm::pair_neon(pair, len, hay, start) },
            PathKind::Portable => portable::pair(pair, len, hay, start),
        }
    }
}

/// Two bytes of a needle and their offsets in it: (byte, offset).
#[derive(Clone, Copy, Debug)]
struct Pair((u8, usize), (u8, usize));

/// The position of `needle` in `hay`, if any.
#[inline]
pub fn byte(needle: u8, hay: &[u8]) -> Option<usize> {
    Path::chosen().forward([needle], hay)
}

/// The last position of `needle` in `hay`, if any.
#[inline]
pub fn byte_rev(needle: u8, hay: &[u8]) -> Option<usize> {
    Path::chosen().reverse([needle], hay)
}

/// The first position of `a` or `b` in `hay`, if any.
#[inline]
pub fn byte2(a: u8, b: u8, hay: &[u8]) -> Option<usize> {
    Path::chosen().forward([a, b], hay)
}

/// The first position of `a`, `b` or `c` in `hay`, if any.
#[inline]
pub fn byte3(a: u8, b: u8, c: u8, hay: &[u8]) -> Option<usize> {
    Path::chosen().forward([a, b, c], hay)
}

/// Every position of `needle` in `hay`, in order.
pub fn byte_iter(needle: u8, hay: &[u8]) -> Positions<'_, 1> {
    Positions {
        needles: [needle],
        hay,
        at: 0,
        path: Path::chosen(),
    }
}

/// Every position of `a` or `b` in `hay`, in order.
pub fn byte2_iter(a: u8, b: u8, hay: &[u8]) -> Positions<'_, 2> {
    Positions {
        needles: [a, b],
        hay,
        at: 0,
        path: Path::chosen(),
    }
}

/// The iterator of [`byte_iter`] and [`byte2_iter`].
pub struct Positions<'h, const N: usize> {
    needles: [u8; N],
    hay: &'h [u8],
    at: usize,
    path: Path,
}

impl<const N: usize> Iterator for Positions<'_, N> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        let found = self.at + self.path.forward(self.needles, &self.hay[self.at..])?;
        self.at = found + 1;
        Some(found)
    }

    /// Counted a vector at a time, not found one by one.
    fn count(self) -> usize {
        self.path.count(self.needles, &self.hay[self.at..])
    }
}

/// How common each byte is in HTTP traffic and text (higher: more
/// common): the two rarest bytes of a needle are the ones searched for.
static RANK: [u8; 256] = {
    let mut rank = [0u8; 256];
    let mut b = 0;
    while b < 256 {
        rank[b] = match b as u8 {
            b' ' => 255,
            b'e' => 250,
            b't' | b'a' => 245,
            b'o' | b'i' | b'n' => 240,
            b's' | b'r' | b'h' => 235,
            b'l' | b'd' | b'c' | b'u' => 225,
            b'm' | b'p' | b'f' | b'g' | b'w' | b'y' | b'b' => 210,
            b'/' | b'.' | b'=' | b'-' | b'&' | b'%' | b'_' | b':' => 205,
            b'0'..=b'9' => 200,
            b'v' | b'k' => 190,
            b'"' | b',' | b';' | b'\r' | b'\n' | b'?' => 185,
            b'A'..=b'Z' => 175,
            b'x' | b'j' | b'q' | b'z' => 160,
            b'(' | b')' | b'\'' | b'<' | b'>' | b'+' | b'[' | b']' | b'{' | b'}' => 150,
            b'!' | b'#' | b'$' | b'*' | b'@' | b'\\' | b'|' | b'^' | b'`' | b'~' => 130,
            b'\t' => 120,
            0x80..=0xff => 60,
            _ => 20,
        };
        b += 1;
    }
    rank
};

/// The needle's two rarest bytes (distinct offsets; the later offset of
/// equal ranks, nearer the end, so a mismatch shows sooner).
fn rare_pair(needle: &[u8]) -> Pair {
    debug_assert!(needle.len() >= 2);
    let mut first = needle.len() - 1;
    for (i, &b) in needle.iter().enumerate().rev() {
        if RANK[usize::from(b)] < RANK[usize::from(needle[first])] {
            first = i;
        }
    }
    let mut second = if first == 0 { 1 } else { 0 };
    for (i, &b) in needle.iter().enumerate() {
        if i != first && RANK[usize::from(b)] <= RANK[usize::from(needle[second])] {
            second = i;
        }
    }
    Pair((needle[first], first), (needle[second], second))
}

/// A byte string to find, prepared once (its rare bytes; its
/// Knuth–Morris–Pratt table when first needed).
#[derive(Clone, Debug)]
pub struct Finder {
    needle: Box<[u8]>,
    pair: Option<Pair>,
    table: OnceLock<Box<[usize]>>,
}

impl Finder {
    pub fn new(needle: &[u8]) -> Self {
        Finder {
            needle: needle.into(),
            pair: (needle.len() >= 2).then(|| rare_pair(needle)),
            table: OnceLock::new(),
        }
    }

    pub fn needle(&self) -> &[u8] {
        &self.needle
    }

    /// The first position of the needle in `hay`, if any.
    pub fn find(&self, hay: &[u8]) -> Option<usize> {
        let needle = &*self.needle;
        match needle.len() {
            0 => Some(0),
            1 => byte(needle[0], hay),
            _ => search(needle, self.pair.expect("a pair"), hay, Some(&self.table)),
        }
    }
}

/// Whether `a` and `b` (as long) are equal: eight bytes a word, the last
/// word overlapping (no call for short needles, as a slice comparison
/// makes).
#[inline(always)]
fn equal(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    let n = a.len();
    let w8 = |s: &[u8], i: usize| u64::from_le_bytes(s[i..i + 8].try_into().expect("8 bytes"));
    let w4 = |s: &[u8], i: usize| u32::from_le_bytes(s[i..i + 4].try_into().expect("4 bytes"));
    if n >= 8 {
        let mut i = 0;
        while i + 8 < n {
            if w8(a, i) != w8(b, i) {
                return false;
            }
            i += 8;
        }
        w8(a, n - 8) == w8(b, n - 8)
    } else if n >= 4 {
        w4(a, 0) == w4(b, 0) && w4(a, n - 4) == w4(b, n - 4)
    } else {
        a == b
    }
}

/// `needle` (two bytes or more) in `hay`, by the prefilter on `pair` and,
/// past the budget, KMP (its table cached in `table` when there is one).
fn search(
    needle: &[u8],
    pair: Pair,
    hay: &[u8],
    table: Option<&OnceLock<Box<[usize]>>>,
) -> Option<usize> {
    let m = needle.len();
    if m > hay.len() {
        return None;
    }
    let path = Path::chosen();
    // Checks may cost as many bytes as were passed, and a margin: past
    // that the prefilter is not paying, and KMP takes over.
    let mut budget: isize = 64 + 2 * m as isize;
    let mut at = 0;
    while let Some(candidate) = path.pair(pair, m, hay, at) {
        if equal(&hay[candidate..candidate + m], needle) {
            return Some(candidate);
        }
        budget += (candidate - at) as isize - m as isize;
        at = candidate + 1;
        if budget < 0 {
            let found = match table {
                Some(table) => kmp(needle, table.get_or_init(|| kmp_table(needle)), &hay[at..]),
                None => kmp(needle, &kmp_table(needle), &hay[at..]),
            };
            return found.map(|p| at + p);
        }
    }
    None
}

/// The first position of `needle` in `hay`, if any (an empty needle is at
/// 0).
pub fn sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    match needle.len() {
        0 => Some(0),
        1 => byte(needle[0], hay),
        _ => search(needle, rare_pair(needle), hay, None),
    }
}

/// The last position of `needle` in `hay`, if any (an empty needle is at
/// the end).
pub fn sub_rev(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let m = needle.len();
    if m == 0 {
        return Some(hay.len());
    }
    if m > hay.len() {
        return None;
    }
    if m == 1 {
        return byte_rev(needle[0], hay);
    }
    // The needle's rarest byte from the end, each place it is checked in
    // full; past the budget, KMP over the reversed bytes.
    let Pair((rare, offset), _) = rare_pair(needle);
    let path = Path::chosen();
    let mut budget: isize = 64 + 2 * m as isize;
    // Candidates start at most `hay.len() - m`: the rare byte at most at
    // that plus its offset.
    let mut end = hay.len() - m + offset + 1;
    while let Some(i) = path.reverse([rare], &hay[offset..end]) {
        let candidate = i;
        if hay[candidate..candidate + m] == *needle {
            return Some(candidate);
        }
        budget += (end - offset - candidate) as isize - m as isize;
        end = candidate + offset;
        if budget < 0 {
            let reversed: Vec<u8> = needle.iter().rev().copied().collect();
            let table = kmp_table(&reversed);
            let rest: Vec<u8> = hay[..candidate + m - 1].iter().rev().copied().collect();
            return kmp(&reversed, &table, &rest).map(|p| candidate + m - 1 - p - m);
        }
    }
    None
}

/// Every position of `needle` in `hay`, in order, not overlapping (an
/// empty needle is at every position).
pub fn sub_iter<'h>(hay: &'h [u8], needle: &[u8]) -> Matches<'h> {
    Matches {
        hay,
        finder: Finder::new(needle),
        at: 0,
    }
}

/// The iterator of [`sub_iter`].
pub struct Matches<'h> {
    hay: &'h [u8],
    finder: Finder,
    at: usize,
}

impl Iterator for Matches<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        if self.at > self.hay.len() {
            return None;
        }
        let found = self.at + self.finder.find(&self.hay[self.at..])?;
        self.at = found + self.finder.needle.len().max(1);
        Some(found)
    }
}

/// For each prefix of `needle`, the length of its longest proper prefix
/// that is also its suffix.
fn kmp_table(needle: &[u8]) -> Box<[usize]> {
    let mut table = vec![0; needle.len()];
    let mut k = 0;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = table[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        table[i] = k;
    }
    table.into()
}

/// Knuth–Morris–Pratt: linear in `hay`, whatever it holds.
fn kmp(needle: &[u8], table: &[usize], hay: &[u8]) -> Option<usize> {
    let mut k = 0;
    for (i, &b) in hay.iter().enumerate() {
        while k > 0 && b != needle[k] {
            k = table[k - 1];
        }
        if b == needle[k] {
            k += 1;
            if k == needle.len() {
                return Some(i + 1 - k);
            }
        }
    }
    None
}

mod portable {
    use super::Pair;

    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;

    #[inline]
    fn word(hay: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(hay[at..at + 8].try_into().expect("8 bytes"))
    }

    /// The zero bytes of `v` as their top bits: the lowest one exact.
    #[inline]
    fn zeros_low(v: u64) -> u64 {
        v.wrapping_sub(LO) & !v & HI
    }

    /// The zero bytes of `v` as their top bits, every one exact.
    #[inline]
    fn zeros_exact(v: u64) -> u64 {
        !(((v & !HI).wrapping_add(!HI)) | v | !HI)
    }

    #[inline]
    fn matches_low<const N: usize>(needles: [u8; N], w: u64) -> u64 {
        needles
            .iter()
            .fold(0, |m, &n| m | zeros_low(w ^ (LO * u64::from(n))))
    }

    #[inline]
    fn matches_exact<const N: usize>(needles: [u8; N], w: u64) -> u64 {
        needles
            .iter()
            .fold(0, |m, &n| m | zeros_exact(w ^ (LO * u64::from(n))))
    }

    pub(super) fn forward<const N: usize>(needles: [u8; N], hay: &[u8]) -> Option<usize> {
        // Inputs with a whole 32-byte block past the first word take the
        // block loop, kept out of line so short inputs (most values) keep
        // a small, register-light function.
        if hay.len() >= 40 {
            // The first word here: a match near the start (the common case)
            // is found without the call or a block's other three words.
            let m = matches_low(needles, word(hay, 0));
            if m != 0 {
                return Some((m.trailing_zeros() / 8) as usize);
            }
            return forward_long(needles, hay);
        }
        let mut at = 0;
        while at + 8 <= hay.len() {
            let m = matches_low(needles, word(hay, at));
            if m != 0 {
                return Some(at + (m.trailing_zeros() / 8) as usize);
            }
            at += 8;
        }
        hay[at..]
            .iter()
            .position(|b| needles.contains(b))
            .map(|i| at + i)
    }

    /// [`forward`] for 40 bytes or more past their first word (checked by
    /// the caller): four words a round, one branch for 32 bytes. Needles
    /// that all have the top bit set (0x80..=0xFF) cannot be in a word
    /// without a top bit: such words are passed on one OR and one AND a
    /// word, which is most of text.
    #[inline(never)]
    fn forward_long<const N: usize>(needles: [u8; N], hay: &[u8]) -> Option<usize> {
        let mut at = 8;
        let high = needles.iter().all(|&n| n >= 0x80);
        let (blocks, _) = hay[8..].as_chunks::<32>();
        for block in blocks {
            let w: [u64; 4] = std::array::from_fn(|k| {
                u64::from_le_bytes(block[8 * k..8 * k + 8].try_into().expect("8 bytes"))
            });
            if high && (w[0] | w[1] | w[2] | w[3]) & HI == 0 {
                at += 32;
                continue;
            }
            let m = w.map(|w| matches_low(needles, w));
            if (m[0] | m[1] | m[2] | m[3]) != 0 {
                // A word without a match has no bit set; in the first with
                // one, the lowest set bit is exact.
                let k = m.iter().position(|&m| m != 0).expect("a match");
                return Some(at + 8 * k + (m[k].trailing_zeros() / 8) as usize);
            }
            at += 32;
        }
        while at + 8 <= hay.len() {
            let m = matches_low(needles, word(hay, at));
            if m != 0 {
                return Some(at + (m.trailing_zeros() / 8) as usize);
            }
            at += 8;
        }
        hay[at..]
            .iter()
            .position(|b| needles.contains(b))
            .map(|i| at + i)
    }

    pub(super) fn reverse<const N: usize>(needles: [u8; N], hay: &[u8]) -> Option<usize> {
        let mut end = hay.len();
        while end >= 8 {
            let m = matches_exact(needles, word(hay, end - 8));
            if m != 0 {
                return Some(end - 1 - (m.leading_zeros() / 8) as usize);
            }
            end -= 8;
        }
        hay[..end].iter().rposition(|b| needles.contains(b))
    }

    pub(super) fn count<const N: usize>(needles: [u8; N], hay: &[u8]) -> usize {
        let mut n = 0;
        let mut at = 0;
        while at + 8 <= hay.len() {
            n += matches_exact(needles, word(hay, at)).count_ones() as usize;
            at += 8;
        }
        n + hay[at..].iter().filter(|b| needles.contains(b)).count()
    }

    /// Candidates by the rarer byte (a `forward` search), the other byte
    /// checked at each.
    pub(super) fn pair(pair: Pair, len: usize, hay: &[u8], start: usize) -> Option<usize> {
        let Pair((b1, o1), (b2, o2)) = pair;
        let last = hay.len() - len;
        let mut at = start;
        while at <= last {
            let candidate = at + forward([b1], &hay[at + o1..=last + o1])?;
            if hay[candidate + o2] == b2 {
                return Some(candidate);
            }
            at = candidate + 1;
        }
        None
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::Pair;
    use std::arch::x86_64::*;

    macro_rules! kernels {
        ($width:literal, $vec:ty, $feature:literal, $set1:ident, $loadu:ident, $cmpeq:ident,
         $or:ident, $and:ident, $movemask:ident, $forward:ident, $reverse:ident, $count:ident,
         $pair:ident, $smaller:expr, $smaller_rev:expr, $smaller_count:expr,
         $smaller_pair:expr) => {
            #[target_feature(enable = $feature)]
            #[inline]
            /// Safety: the CPU has the feature.
            unsafe fn eq<const N: usize>(v: $vec, needles: &[$vec; N]) -> $vec {
                let mut m = $cmpeq(v, needles[0]);
                for n in &needles[1..] {
                    m = $or(m, $cmpeq(v, *n));
                }
                m
            }

            #[target_feature(enable = $feature)]
            #[inline]
            /// Safety: `at + width <= hay.len()`, and the CPU has the feature.
            unsafe fn load(hay: &[u8], at: usize) -> $vec {
                debug_assert!(at + $width <= hay.len());
                // SAFETY: `at + width` is within `hay` (every caller
                // checks); unaligned loads are allowed.
                unsafe { $loadu(hay.as_ptr().add(at) as *const $vec) }
            }

            #[target_feature(enable = $feature)]
            /// Safety: the CPU has the feature (bounds are checked inside).
            pub(crate) unsafe fn $forward<const N: usize>(
                needles: [u8; N],
                hay: &[u8],
            ) -> Option<usize> {
                if hay.len() < $width {
                    return $smaller(needles, hay);
                }
                let vs = needles.map(|n| $set1(n as i8));
                let len = hay.len();
                let mut at = 0;
                // SAFETY: every load ends by `len` (each loop's bound), and `len >= width`.
                unsafe {
                    while at + 4 * $width <= len {
                        let a = eq(load(hay, at), &vs);
                        let b = eq(load(hay, at + $width), &vs);
                        let c = eq(load(hay, at + 2 * $width), &vs);
                        let d = eq(load(hay, at + 3 * $width), &vs);
                        if $movemask($or($or(a, b), $or(c, d))) != 0 {
                            for (k, m) in [a, b, c, d].into_iter().enumerate() {
                                let m = $movemask(m) as u32;
                                if m != 0 {
                                    return Some(at + k * $width + m.trailing_zeros() as usize);
                                }
                            }
                        }
                        at += 4 * $width;
                    }
                    while at + $width <= len {
                        let m = $movemask(eq(load(hay, at), &vs)) as u32;
                        if m != 0 {
                            return Some(at + m.trailing_zeros() as usize);
                        }
                        at += $width;
                    }
                    if at < len {
                        // The rest as one last vector, overlapping.
                        let back = len - $width;
                        let m = ($movemask(eq(load(hay, back), &vs)) as u32) >> (at - back);
                        if m != 0 {
                            return Some(at + m.trailing_zeros() as usize);
                        }
                    }
                }
                None
            }

            #[target_feature(enable = $feature)]
            /// Safety: the CPU has the feature (bounds are checked inside).
            pub(crate) unsafe fn $reverse<const N: usize>(
                needles: [u8; N],
                hay: &[u8],
            ) -> Option<usize> {
                if hay.len() < $width {
                    return $smaller_rev(needles, hay);
                }
                let vs = needles.map(|n| $set1(n as i8));
                let mut end = hay.len();
                // (The mask of a vector, its top bit the last byte.)
                let high = |m: u32| (m << (32 - $width)).leading_zeros() as usize;
                // SAFETY: every load ends by `end` or by `width`, both within `hay`.
                unsafe {
                    while end >= 4 * $width {
                        let at = end - 4 * $width;
                        let a = eq(load(hay, at), &vs);
                        let b = eq(load(hay, at + $width), &vs);
                        let c = eq(load(hay, at + 2 * $width), &vs);
                        let d = eq(load(hay, at + 3 * $width), &vs);
                        if $movemask($or($or(a, b), $or(c, d))) != 0 {
                            for (k, m) in [d, c, b, a].into_iter().enumerate() {
                                let m = $movemask(m) as u32;
                                if m != 0 {
                                    return Some(end - k * $width - 1 - high(m));
                                }
                            }
                        }
                        end = at;
                    }
                    while end >= $width {
                        let m = $movemask(eq(load(hay, end - $width), &vs)) as u32;
                        if m != 0 {
                            return Some(end - 1 - high(m));
                        }
                        end -= $width;
                    }
                    if end > 0 {
                        // The rest as one first vector, overlapping: only
                        // its first `end` bytes count.
                        let m = ($movemask(eq(load(hay, 0), &vs)) as u32) & ((1u32 << end) - 1);
                        if m != 0 {
                            return Some(31 - m.leading_zeros() as usize);
                        }
                    }
                }
                None
            }

            #[target_feature(enable = $feature)]
            /// Safety: the CPU has the feature (bounds are checked inside).
            pub(crate) unsafe fn $count<const N: usize>(needles: [u8; N], hay: &[u8]) -> usize {
                if hay.len() < $width {
                    return $smaller_count(needles, hay);
                }
                let vs = needles.map(|n| $set1(n as i8));
                let len = hay.len();
                let mut n = 0;
                let mut at = 0;
                // SAFETY: every load ends by `len` (the loop's bound), and `len >= width`.
                unsafe {
                    while at + $width <= len {
                        n += ($movemask(eq(load(hay, at), &vs)) as u32).count_ones() as usize;
                        at += $width;
                    }
                    if at < len {
                        let back = len - $width;
                        n += (($movemask(eq(load(hay, back), &vs)) as u32) >> (at - back))
                            .count_ones() as usize;
                    }
                }
                n
            }

            #[target_feature(enable = $feature)]
            /// Safety: the CPU has the feature (bounds are checked inside).
            pub(crate) unsafe fn $pair(
                pair: Pair,
                len: usize,
                hay: &[u8],
                start: usize,
            ) -> Option<usize> {
                let Pair((b1, o1), (b2, o2)) = pair;
                let last = hay.len() - len;
                let reach = o1.max(o2);
                let (v1, v2) = ($set1(b1 as i8), $set1(b2 as i8));
                let mut at = start;
                // A vector of candidate positions at a time while both
                // bytes' vectors fit.
                while at <= last && at + reach + $width <= hay.len() {
                    // SAFETY: both loads end by `at + reach + width`.
                    let m = unsafe {
                        $movemask($and(
                            $cmpeq(load(hay, at + o1), v1),
                            $cmpeq(load(hay, at + o2), v2),
                        )) as u32
                    };
                    if m != 0 {
                        let candidate = at + m.trailing_zeros() as usize;
                        return (candidate <= last).then_some(candidate);
                    }
                    at += $width;
                }
                if at > last {
                    return None;
                }
                $smaller_pair(pair, len, hay, at)
            }
        };
    }

    mod avx2 {
        use super::*;
        kernels!(
            32,
            __m256i,
            "avx2",
            _mm256_set1_epi8,
            _mm256_loadu_si256,
            _mm256_cmpeq_epi8,
            _mm256_or_si256,
            _mm256_and_si256,
            _mm256_movemask_epi8,
            forward_avx2,
            reverse_avx2,
            count_avx2,
            pair_avx2,
            // SAFETY: AVX2 includes SSE2.
            |n, h| unsafe { super::sse2::forward_sse2(n, h) },
            // SAFETY: AVX2 includes SSE2.
            |n, h| unsafe { super::sse2::reverse_sse2(n, h) },
            // SAFETY: AVX2 includes SSE2.
            |n, h| unsafe { super::sse2::count_sse2(n, h) },
            // SAFETY: AVX2 includes SSE2.
            |p, l, h, s| unsafe { super::sse2::pair_sse2(p, l, h, s) }
        );
    }

    mod sse2 {
        use super::*;
        kernels!(
            16,
            __m128i,
            "sse2",
            _mm_set1_epi8,
            _mm_loadu_si128,
            _mm_cmpeq_epi8,
            _mm_or_si128,
            _mm_and_si128,
            _mm_movemask_epi8,
            forward_sse2,
            reverse_sse2,
            count_sse2,
            pair_sse2,
            super::super::portable::forward,
            super::super::portable::reverse,
            super::super::portable::count,
            super::super::portable::pair
        );
    }

    pub(super) use avx2::{count_avx2, forward_avx2, pair_avx2, reverse_avx2};
    pub(super) use sse2::{count_sse2, forward_sse2, pair_sse2, reverse_sse2};
}

#[cfg(target_arch = "aarch64")]
mod arm {
    use super::Pair;
    use std::arch::aarch64::*;

    /// The matches of a comparison, four bits a byte.
    #[target_feature(enable = "neon")]
    #[inline]
    /// Safety: the CPU has NEON.
    unsafe fn mask(m: uint8x16_t) -> u64 {
        vget_lane_u64(
            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)),
            0,
        )
    }

    #[target_feature(enable = "neon")]
    #[inline]
    /// Safety: the CPU has the feature.
    unsafe fn eq<const N: usize>(v: uint8x16_t, needles: &[uint8x16_t; N]) -> uint8x16_t {
        let mut m = vceqq_u8(v, needles[0]);
        for n in &needles[1..] {
            m = vorrq_u8(m, vceqq_u8(v, *n));
        }
        m
    }

    #[target_feature(enable = "neon")]
    #[inline]
    /// Safety: `at + width <= hay.len()`, and the CPU has the feature.
    unsafe fn load(hay: &[u8], at: usize) -> uint8x16_t {
        debug_assert!(at + 16 <= hay.len());
        // SAFETY: `at + 16` is within `hay` (every caller checks).
        unsafe { vld1q_u8(hay.as_ptr().add(at)) }
    }

    #[target_feature(enable = "neon")]
    /// Safety: the CPU has the feature (bounds are checked inside).
    pub(super) unsafe fn forward_neon<const N: usize>(
        needles: [u8; N],
        hay: &[u8],
    ) -> Option<usize> {
        if hay.len() < 16 {
            return super::portable::forward(needles, hay);
        }
        let vs = needles.map(|n| vdupq_n_u8(n));
        let len = hay.len();
        let mut at = 0;
        // SAFETY: every load ends by `len` (each loop's bound), and `len >= 16`.
        unsafe {
            while at + 64 <= len {
                let a = eq(load(hay, at), &vs);
                let b = eq(load(hay, at + 16), &vs);
                let c = eq(load(hay, at + 32), &vs);
                let d = eq(load(hay, at + 48), &vs);
                if vmaxvq_u8(vorrq_u8(vorrq_u8(a, b), vorrq_u8(c, d))) != 0 {
                    for (k, m) in [a, b, c, d].into_iter().enumerate() {
                        let m = mask(m);
                        if m != 0 {
                            return Some(at + k * 16 + (m.trailing_zeros() / 4) as usize);
                        }
                    }
                }
                at += 64;
            }
            while at + 16 <= len {
                let m = mask(eq(load(hay, at), &vs));
                if m != 0 {
                    return Some(at + (m.trailing_zeros() / 4) as usize);
                }
                at += 16;
            }
            if at < len {
                let back = len - 16;
                let m = mask(eq(load(hay, back), &vs)) >> (4 * (at - back));
                if m != 0 {
                    return Some(at + (m.trailing_zeros() / 4) as usize);
                }
            }
        }
        None
    }

    #[target_feature(enable = "neon")]
    /// Safety: the CPU has the feature (bounds are checked inside).
    pub(super) unsafe fn reverse_neon<const N: usize>(
        needles: [u8; N],
        hay: &[u8],
    ) -> Option<usize> {
        if hay.len() < 16 {
            return super::portable::reverse(needles, hay);
        }
        let vs = needles.map(|n| vdupq_n_u8(n));
        let mut end = hay.len();
        // SAFETY: every load ends by `end` or by 16, both within `hay`.
        unsafe {
            while end >= 16 {
                let m = mask(eq(load(hay, end - 16), &vs));
                if m != 0 {
                    return Some(end - 1 - (m.leading_zeros() / 4) as usize);
                }
                end -= 16;
            }
            if end > 0 {
                let m = mask(eq(load(hay, 0), &vs)) & ((1u64 << (4 * end)) - 1);
                if m != 0 {
                    return Some(15 - (m.leading_zeros() / 4) as usize);
                }
            }
        }
        None
    }

    #[target_feature(enable = "neon")]
    /// Safety: the CPU has the feature (bounds are checked inside).
    pub(super) unsafe fn count_neon<const N: usize>(needles: [u8; N], hay: &[u8]) -> usize {
        if hay.len() < 16 {
            return super::portable::count(needles, hay);
        }
        let vs = needles.map(|n| vdupq_n_u8(n));
        let len = hay.len();
        let mut n = 0;
        let mut at = 0;
        // SAFETY: every load ends by `len` (the loop's bound), and `len >= 16`.
        unsafe {
            while at + 16 <= len {
                n += (mask(eq(load(hay, at), &vs)).count_ones() / 4) as usize;
                at += 16;
            }
            if at < len {
                let back = len - 16;
                n += ((mask(eq(load(hay, back), &vs)) >> (4 * (at - back))).count_ones() / 4)
                    as usize;
            }
        }
        n
    }

    #[target_feature(enable = "neon")]
    /// Safety: the CPU has the feature (bounds are checked inside).
    pub(super) unsafe fn pair_neon(
        pair: Pair,
        len: usize,
        hay: &[u8],
        start: usize,
    ) -> Option<usize> {
        let Pair((b1, o1), (b2, o2)) = pair;
        let last = hay.len() - len;
        let reach = o1.max(o2);
        let (v1, v2) = (vdupq_n_u8(b1), vdupq_n_u8(b2));
        let mut at = start;
        while at <= last && at + reach + 16 <= hay.len() {
            // SAFETY: both loads end by `at + reach + 16`.
            let m = unsafe {
                mask(vandq_u8(
                    vceqq_u8(load(hay, at + o1), v1),
                    vceqq_u8(load(hay, at + o2), v2),
                ))
            };
            if m != 0 {
                let candidate = at + (m.trailing_zeros() / 4) as usize;
                return (candidate <= last).then_some(candidate);
            }
            at += 16;
        }
        if at > last {
            return None;
        }
        super::portable::pair(pair, len, hay, at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive(hay: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn naive_rev(hay: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(hay.len());
        }
        hay.windows(needle.len()).rposition(|w| w == needle)
    }

    /// A small-alphabet generator, so matches and near-matches are common.
    fn bytes(seed: &mut u64, len: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..len)
            .map(|_| {
                *seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                alphabet[(*seed >> 33) as usize % alphabet.len()]
            })
            .collect()
    }

    #[test]
    fn bytes_are_found_on_every_path() {
        let mut seed = 1;
        for path in Path::all() {
            for len in (0..300).chain([511, 512, 513, 1000, 4097]) {
                for _ in 0..4 {
                    let hay = bytes(&mut seed, len, b"abcxyz\0\xff");
                    for n in [b'a', b'x', 0, 0xff, b'q'] {
                        let expect = hay.iter().position(|&b| b == n);
                        assert_eq!(path.forward([n], &hay), expect, "{path:?} {len}");
                        let expect = hay.iter().rposition(|&b| b == n);
                        assert_eq!(path.reverse([n], &hay), expect, "{path:?} {len}");
                        let expect = hay.iter().position(|&b| b == n || b == b'z');
                        assert_eq!(path.forward([n, b'z'], &hay), expect);
                        let expect = hay.iter().position(|&b| b == n || b == b'z' || b == b'q');
                        assert_eq!(path.forward([n, b'z', b'q'], &hay), expect);
                        let expect = hay.iter().rposition(|&b| b == n || b == b'c');
                        assert_eq!(path.reverse([n, b'c'], &hay), expect);
                        let expect = hay.iter().filter(|&&b| b == n || b == b'c').count();
                        assert_eq!(path.count([n, b'c'], &hay), expect);
                    }
                }
            }
        }
    }

    /// One needle at every position of ASCII text (and none), for needles
    /// with and without the top bit and their mixes: every length around
    /// the portable path's first word and 32-byte blocks.
    #[test]
    fn a_lone_match_is_found_wherever_it_is() {
        let text = b"the quick brown fox jumps over the lazy dog ";
        for path in Path::all() {
            for len in 0..200 {
                let base: Vec<u8> = text.iter().cycle().take(len).copied().collect();
                for at in (0..len).map(Some).chain([None]) {
                    for n in [0xEF, 0x80, b'~', 0] {
                        let mut hay = base.clone();
                        if let Some(at) = at {
                            hay[at] = n;
                        }
                        assert_eq!(path.forward([n], &hay), at, "{path:?} {len} {n}");
                        assert_eq!(path.forward([n, 0xFF], &hay), at, "{path:?} {len} {n}");
                        assert_eq!(path.forward([0xFE, n, 0xFF], &hay), at, "{path:?} {len}");
                        let it: Vec<usize> = byte_iter(n, &hay).collect();
                        assert_eq!(it, at.into_iter().collect::<Vec<_>>(), "{len} {n}");
                    }
                }
            }
        }
    }

    #[test]
    fn iterators_give_every_position() {
        let hay = b"a/b\\c//d\\";
        assert_eq!(
            byte2_iter(b'/', b'\\', hay).collect::<Vec<_>>(),
            [1, 3, 5, 6, 8]
        );
        assert_eq!(byte_iter(b'/', hay).collect::<Vec<_>>(), [1, 5, 6]);
        assert_eq!(byte_iter(b'q', hay).count(), 0);
        assert_eq!(sub_iter(b"aaaa", b"aa").collect::<Vec<_>>(), [0, 2]);
        assert_eq!(sub_iter(b"ab", b"").collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(sub_iter(b"x=?y=?", b"=?").collect::<Vec<_>>(), [1, 4]);
    }

    #[test]
    fn strings_are_found_as_naively() {
        let mut seed = 7;
        for (alphabet, rounds) in [(&b"ab"[..], 3000), (b"abc", 3000), (b"abcdefgh\x00", 2000)] {
            for _ in 0..rounds {
                let len = (seed as usize >> 40) % 200;
                let hay = bytes(&mut seed, len, alphabet);
                let m = (seed as usize >> 40) % 9;
                let needle = if seed % 3 == 0 && hay.len() > m {
                    let at = (seed as usize >> 20) % (hay.len() - m);
                    hay[at..at + m].to_vec()
                } else {
                    bytes(&mut seed, m, alphabet)
                };
                assert_eq!(
                    sub(&hay, &needle),
                    naive(&hay, &needle),
                    "{hay:?} {needle:?}"
                );
                assert_eq!(
                    sub_rev(&hay, &needle),
                    naive_rev(&hay, &needle),
                    "{hay:?} {needle:?}"
                );
                assert_eq!(Finder::new(&needle).find(&hay), naive(&hay, &needle));
            }
        }
    }

    /// The prefilter's worst case falls back to KMP: linear time.
    #[test]
    fn hostile_input_stays_linear() {
        let hay = vec![b'a'; 1 << 20];
        let mut needle = vec![b'a'; 1000];
        needle.push(b'b');
        let started = std::time::Instant::now();
        assert_eq!(sub(&hay, &needle), None);
        assert_eq!(sub_rev(&hay, &needle), None);
        let mut rev_needle = vec![b'b'];
        rev_needle.extend(vec![b'a'; 1000]);
        assert_eq!(sub_rev(&hay, &rev_needle), None);
        assert_eq!(sub(&hay, &rev_needle), None);
        // (Quadratic would be ~2·10^9 byte compares: seconds.)
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        let mut hay = hay;
        hay.extend_from_slice(&needle);
        assert_eq!(sub(&hay, &needle), Some((1 << 20) - 1000 + 1000));
    }
}
