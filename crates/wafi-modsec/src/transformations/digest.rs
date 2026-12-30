//! MD5 (RFC 1321) and SHA-1 (FIPS 180-4) for the `t:md5` and `t:sha1`
//! transformations. Neither is a secure hash any more; ModSecurity rules
//! use them to fingerprint values, which is all they are for here.
//!
//! Whole blocks are compressed straight from the input; only the last one
//! or two, with the padding, are copied (to the stack). The steps are
//! written out four (MD5) or five (SHA-1) at a time, so the working
//! variables never move, and SHA-1's message schedule is kept as its last
//! 16 words. SHA-1 runs on the CPU's SHA instructions where it has them
//! (x86-64 SHA extensions, Armv8 SHA1; detected once, at first use), about
//! three times as fast; `WAFI_SIMD=portable` keeps to the portable rounds.
//! MD5 has no such instructions anywhere.

/// The 16-byte MD5 digest.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let (blocks, rest) = data.as_chunks::<64>();
    for block in blocks {
        md5_block(&mut h, block);
    }
    let (tail, n) = last_blocks(rest, data.len(), false);
    for block in &tail.as_chunks::<64>().0[..n] {
        md5_block(&mut h, block);
    }
    let mut out = [0u8; 16];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *chunk = word.to_le_bytes();
    }
    out
}

// floor(abs(sin(i + 1)) * 2^32)
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_block(h: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    // The constants as loads, for speed only (the digest is the same
    // either way). As constants, LLVM's reassociation moves `+ K` to the
    // end of each step's sum, after the round function, so every step's
    // critical path (f, add, rotate, add) carries one more add; written as
    // `(a + K + M) + f` it moves it back. Through `black_box` the table is
    // memory the compiler knows nothing of, so `a + K + M` is summed while
    // f waits for b: 22% less time than md-5 at 64 KiB on Ice Lake and
    // Zen 4, against level with plain constants. It costs one instruction
    // a step (a load, where a constant folds into md-5's `lea` with a and
    // M): md-5 runs about 12% fewer instructions, so callgrind shows ours
    // behind while the clock shows it ahead. With the LLVM backend
    // `black_box` is an empty inline-asm barrier, which LLVM cannot see
    // through; its documented "best effort" covers other backends, where
    // the worst case is this speed-up lost, never a wrong digest. A
    // volatile read would need `unsafe`; atomics cost a copy per block.
    let k = std::hint::black_box(&MD5_K);
    let [mut a, mut b, mut c, mut d] = *h;
    macro_rules! steps {
        ($r:expr, $g:expr, $s:expr) => {
            for j in 0..4 {
                let i = $r * 16 + j * 4;
                let g = |i: usize| $g(i) % 16;
                let s = $s;
                a = md5_step($r, a, b, c, d, k[i], m[g(i)], s[0]);
                d = md5_step($r, d, a, b, c, k[i + 1], m[g(i + 1)], s[1]);
                c = md5_step($r, c, d, a, b, k[i + 2], m[g(i + 2)], s[2]);
                b = md5_step($r, b, c, d, a, k[i + 3], m[g(i + 3)], s[3]);
            }
        };
    }
    steps!(0, |i| i, [7, 12, 17, 22]);
    steps!(1, |i| 5 * i + 1, [5, 9, 14, 20]);
    steps!(2, |i| 3 * i + 5, [4, 11, 16, 23]);
    steps!(3, |i| 7 * i, [6, 10, 15, 21]);
    for (x, y) in h.iter_mut().zip([a, b, c, d]) {
        *x = x.wrapping_add(y);
    }
}

/// One step of round `r`: `b + ((a + f(b, c, d) + K + M) <<< s)`.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn md5_step(r: usize, a: u32, b: u32, c: u32, d: u32, k: u32, m: u32, s: u32) -> u32 {
    let f = match r {
        0 => d ^ (b & (c ^ d)),
        1 => {
            // (b & d) | (c & !d): the two never overlap, so a sum, and the
            // half without b is added to a while b is still being worked
            // out. Added to the sum apart, around the message word: written
            // as one term, LLVM folds the two halves back into the masked
            // merge ((b ^ c) & d) ^ c, two operations longer on b's path
            // (16 steps a block, ~10% of MD5's time; OpenSSL's
            // md5-x86_64 adds them apart too).
            let t = a.wrapping_add(k).wrapping_add(c & !d).wrapping_add(m);
            return b.wrapping_add(t.wrapping_add(b & d).rotate_left(s));
        }
        2 => b ^ c ^ d,
        _ => c ^ (b | !d),
    };
    b.wrapping_add(
        a.wrapping_add(k)
            .wrapping_add(m)
            .wrapping_add(f)
            .rotate_left(s),
    )
}

/// The 20-byte SHA-1 digest.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    sha1_with(sha1_kernel(), data).0
}

/// The SHA-1 digest of the bytes a value stands for
/// (`crate::bytes::request_bytes`), as `t:sha1` takes it. They differ from
/// its UTF-8 only where it holds a stand-in, whose UTF-8 starts with the
/// byte 0xEF. The CPU's SHA-1 instructions look for that byte in the
/// blocks they hash, in the time the rounds leave over, so the value is
/// hashed as it is and read again only if the byte is there (the search
/// before hashing cost about 2% of a long value's time); so do the
/// portable rounds' vector schedule (`vector`). The plain rounds have no
/// such spare time: there the search comes first.
pub(crate) fn sha1_of_text(value: &str) -> [u8; 20] {
    sha1_of_text_with(sha1_kernel(), value)
}

fn sha1_of_text_with(kernel: Sha1Kernel, value: &str) -> [u8; 20] {
    if !kernel.finds_ef {
        return sha1_with(kernel, &crate::bytes::request_bytes(value)).0;
    }
    match sha1_with(kernel, value.as_bytes()) {
        (digest, false) => digest,
        (digest, true) => match crate::bytes::request_bytes(value) {
            std::borrow::Cow::Borrowed(_) => digest,
            std::borrow::Cow::Owned(bytes) => sha1_with(kernel, &bytes).0,
        },
    }
}

/// The digest, and whether the data may hold the byte 0xEF (always true
/// for a kernel that does not look).
fn sha1_with(kernel: Sha1Kernel, data: &[u8]) -> ([u8; 20], bool) {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let (blocks, rest) = data.as_chunks::<64>();
    let (tail, n) = last_blocks(rest, data.len(), true);
    let in_blocks = (kernel.compress)(&mut h, blocks, &tail.as_chunks::<64>().0[..n]);
    let mut out = [0u8; 20];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *chunk = word.to_be_bytes();
    }
    (out, in_blocks || rest.contains(&0xEF))
}

/// A SHA-1 compression function: the state through whole blocks, those of
/// the message and then those of its padded end (one call, so the state
/// is loaded and stored once). It returns whether the message blocks may
/// hold the byte 0xEF: whether they do where `finds_ef`, else true.
#[derive(Clone, Copy)]
struct Sha1Kernel {
    compress: Sha1Compress,
    finds_ef: bool,
}

/// The state, the message's whole blocks, its padded end; whether the
/// blocks may hold 0xEF.
type Sha1Compress = fn(&mut [u32; 5], &[[u8; 64]], &[[u8; 64]]) -> bool;

/// The CPU's SHA-1 instructions where it has them and `WAFI_SIMD` allows
/// (chosen once), else the portable rounds.
fn sha1_kernel() -> Sha1Kernel {
    static KERNEL: std::sync::OnceLock<Sha1Kernel> = std::sync::OnceLock::new();
    *KERNEL.get_or_init(|| hw::sha1().unwrap_or(SHA1_PORTABLE))
}

/// The portable rounds: the schedule on the architecture's baseline
/// vector unit (`vector`), the plain rounds elsewhere.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
))]
const SHA1_PORTABLE: Sha1Kernel = Sha1Kernel {
    compress: vector::sha1,
    finds_ef: true,
};
#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
)))]
const SHA1_PORTABLE: Sha1Kernel = SHA1_PLAIN;

/// The plain rounds: the portable ones elsewhere, the tests' reference
/// everywhere.
#[cfg_attr(
    any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon")
    ),
    allow(dead_code, reason = "only the tests' reference here")
)]
const SHA1_PLAIN: Sha1Kernel = Sha1Kernel {
    compress: sha1_portable,
    finds_ef: false,
};

fn sha1_portable(h: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
    for block in blocks.iter().chain(tail) {
        sha1_block(h, block);
    }
    true
}

fn sha1_block(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    // Step `$t`: `$e` takes the round's sum, `$b` turns; the schedule kept
    // as its last 16 words.
    macro_rules! step {
        ($t:expr, $f:expr, $k:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
            let t: usize = $t;
            if t >= 16 {
                m[t % 16] = (m[(t + 13) % 16] ^ m[(t + 8) % 16] ^ m[(t + 2) % 16] ^ m[t % 16])
                    .rotate_left(1);
            }
            $e = $e
                .wrapping_add($a.rotate_left(5))
                .wrapping_add($f($b, $c, $d))
                .wrapping_add($k)
                .wrapping_add(m[t % 16]);
            $b = $b.rotate_left(30);
        };
    }
    macro_rules! five {
        ($t:expr, $f:expr, $k:expr) => {
            step!($t, $f, $k, a, b, c, d, e);
            step!($t + 1, $f, $k, e, a, b, c, d);
            step!($t + 2, $f, $k, d, e, a, b, c);
            step!($t + 3, $f, $k, c, d, e, a, b);
            step!($t + 4, $f, $k, b, c, d, e, a);
        };
    }
    let choose = |b: u32, c: u32, d: u32| d ^ (b & (c ^ d));
    let parity = |b: u32, c: u32, d: u32| b ^ c ^ d;
    let majority = |b: u32, c: u32, d: u32| (b & c) | (d & (b | c));
    five!(0, choose, 0x5A827999);
    five!(5, choose, 0x5A827999);
    five!(10, choose, 0x5A827999);
    five!(15, choose, 0x5A827999);
    five!(20, parity, 0x6ED9EBA1);
    five!(25, parity, 0x6ED9EBA1);
    five!(30, parity, 0x6ED9EBA1);
    five!(35, parity, 0x6ED9EBA1);
    five!(40, majority, 0x8F1BBCDC);
    five!(45, majority, 0x8F1BBCDC);
    five!(50, majority, 0x8F1BBCDC);
    five!(55, majority, 0x8F1BBCDC);
    five!(60, parity, 0xCA62C1D6);
    five!(65, parity, 0xCA62C1D6);
    five!(70, parity, 0xCA62C1D6);
    five!(75, parity, 0xCA62C1D6);
    for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
        *x = x.wrapping_add(y);
    }
}

/// The portable rounds on x86-64 and aarch64: the rounds of `sha1_block`,
/// with the message schedule and the round constants on the vector unit
/// every CPU of the architecture has (SSE2, NEON: no detection, and
/// `WAFI_SIMD=portable` runs this too). The rounds keep the integer pipes
/// busy (about 1,000 instructions a block on aarch64, 1,400 on x86-64, and
/// the sha1 crate's are as many), so the schedule's 256 operations moved to
/// the vector pipes are what makes this faster: 0.77-0.92x the crate's time
/// from 1 KiB on Neoverse N1 and N2, Ice Lake and Zen 4
/// (docs/performance/component-results.md). Four words at a time, each made four
/// rounds ahead of its use: the whole schedule first, then the rounds, was
/// 1.2-1.7x slower (the rounds wait behind its dependence chain). The
/// vectors also look for 0xEF, as the SHA-1 instructions' kernels do, so
/// `t:sha1` skips the search before hashing.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
))]
mod vector {
    /// The kernel, given the vector operations as closures: `load`
    /// (16 bytes as four big-endian words, the first in lane 0), `xor`,
    /// `mid` (`[a2, a3, b0, b1]`), `up` (`[v1, v2, v3, 0]`), `top`
    /// (`[0, 0, 0, v0]`), `rotl1`, `rotl2`, `add` (a word to each lane),
    /// `lanes` (the four words), `ef` (the lanes' bytes equal to 0xEF, or
    /// what was seen) and `any` (whether `ef` found one).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn rounds<V: Copy, S>(
        state: &mut [u32; 5],
        blocks: &[[u8; 64]],
        tail: &[[u8; 64]],
        zero: V,
        seen: S,
        load: impl Fn(&[u8; 16]) -> V,
        xor: impl Fn(V, V) -> V,
        mid: impl Fn(V, V) -> V,
        up: impl Fn(V) -> V,
        top: impl Fn(V) -> V,
        rotl1: impl Fn(V) -> V,
        rotl2: impl Fn(V) -> V,
        add: impl Fn(V, u32) -> V,
        lanes: impl Fn(V) -> [u32; 4],
        ef: impl Fn(S, [V; 4]) -> S,
        any: impl Fn(S) -> bool,
    ) -> bool {
        const K: [u32; 4] = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6];
        let choose = |b: u32, c: u32, d: u32| d ^ (b & (c ^ d));
        let parity = |b: u32, c: u32, d: u32| b ^ c ^ d;
        let majority = |b: u32, c: u32, d: u32| (b & c) | (d & (b | c));
        let mut seen = seen;
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        // One block (a macro, not a closure: the state stays in
        // registers).
        macro_rules! compress {
            ($block:expr, $look:expr) => {{
                let block: &[u8; 64] = $block;
                let [m0, m1, m2, m3] = block.as_chunks::<16>().0 else {
                    unreachable!("a block is four 16-byte parts")
                };
                // Vector `j` holds schedule words 4j..4j+3.
                let mut v = [zero; 20];
                [v[0], v[1], v[2], v[3]] = [load(m0), load(m1), load(m2), load(m3)];
                if $look {
                    seen = ef(seen, [v[0], v[1], v[2], v[3]]);
                }
                macro_rules! schedule {
                    ($j:expr) => {{
                        let j: usize = $j;
                        v[j] = if j < 8 {
                            // w[t] = rotl1(w[t-3] ^ w[t-8] ^ w[t-14] ^
                            // w[t-16]): lane 3's w[t-3] is this vector's
                            // lane 0, added after (rotl1 of a xor is the
                            // xor of the rotl1s).
                            let x = xor(
                                xor(v[j - 4], mid(v[j - 4], v[j - 3])),
                                xor(v[j - 2], up(v[j - 1])),
                            );
                            let r = rotl1(x);
                            xor(r, rotl1(top(r)))
                        } else {
                            // From word 32 the recurrence applied twice:
                            // w[t] = rotl2(w[t-6] ^ w[t-16] ^ w[t-28] ^
                            // w[t-32]), nothing within four words.
                            let x = xor(
                                xor(mid(v[j - 2], v[j - 1]), v[j - 4]),
                                xor(v[j - 7], v[j - 8]),
                            );
                            rotl2(x)
                        };
                    }};
                }
                // Step: `$e` takes the round's sum, `$b` turns.
                macro_rules! step {
                    ($wk:expr, $f:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
                        $e = $e
                            .wrapping_add($a.rotate_left(5))
                            .wrapping_add($f($b, $c, $d))
                            .wrapping_add($wk);
                        $b = $b.rotate_left(30);
                    };
                }
                // Rounds 4j..4j+3 on vector `j` plus the round constant
                // (vector j+4 is made just before).
                macro_rules! four {
                    ($j:expr, $f:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {{
                        let j: usize = $j;
                        let wk = add(v[j], K[j / 5]);
                        // Through memory: a store and loads (or, on
                        // x86-64, memory operands) take the load and
                        // store pipes, where moving each lane out took
                        // Neoverse N2 14% longer.
                        let mut w = lanes(wk);
                        let w = *std::hint::black_box(&mut w);
                        step!(w[0], $f, $a, $b, $c, $d, $e);
                        step!(w[1], $f, $e, $a, $b, $c, $d);
                        step!(w[2], $f, $d, $e, $a, $b, $c);
                        step!(w[3], $f, $c, $d, $e, $a, $b);
                    }};
                }
                let [a0, b0, c0, d0, e0] = [a, b, c, d, e];
                // The roles turn by one a round, so by four each call.
                schedule!(4);
                four!(0, choose, a, b, c, d, e);
                schedule!(5);
                four!(1, choose, b, c, d, e, a);
                schedule!(6);
                four!(2, choose, c, d, e, a, b);
                schedule!(7);
                four!(3, choose, d, e, a, b, c);
                schedule!(8);
                four!(4, choose, e, a, b, c, d);
                schedule!(9);
                four!(5, parity, a, b, c, d, e);
                schedule!(10);
                four!(6, parity, b, c, d, e, a);
                schedule!(11);
                four!(7, parity, c, d, e, a, b);
                schedule!(12);
                four!(8, parity, d, e, a, b, c);
                schedule!(13);
                four!(9, parity, e, a, b, c, d);
                schedule!(14);
                four!(10, majority, a, b, c, d, e);
                schedule!(15);
                four!(11, majority, b, c, d, e, a);
                schedule!(16);
                four!(12, majority, c, d, e, a, b);
                schedule!(17);
                four!(13, majority, d, e, a, b, c);
                schedule!(18);
                four!(14, majority, e, a, b, c, d);
                schedule!(19);
                four!(15, parity, a, b, c, d, e);
                four!(16, parity, b, c, d, e, a);
                four!(17, parity, c, d, e, a, b);
                four!(18, parity, d, e, a, b, c);
                four!(19, parity, e, a, b, c, d);
                a = a.wrapping_add(a0);
                b = b.wrapping_add(b0);
                c = c.wrapping_add(c0);
                d = d.wrapping_add(d0);
                e = e.wrapping_add(e0);
            }};
        }
        for block in blocks {
            compress!(block, true);
        }
        for block in tail {
            compress!(block, false);
        }
        *state = [a, b, c, d, e];
        any(seen)
    }

    #[allow(unsafe_code)]
    pub(super) fn sha1(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        // SAFETY: the build targets SSE2 or NEON (this module's `cfg`), the
        // one feature the kernel enables.
        unsafe { sha1_kernel(state, blocks, tail) }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sse2")]
    fn sha1_kernel(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        use std::arch::x86_64::*;
        let i = |w: u32| w as i32;
        let load = |bytes: &[u8; 16]| {
            let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
                unreachable!("16 bytes are four words")
            };
            let [a, b, c, d] = [a, b, c, d].map(|w| i(u32::from_be_bytes(*w)));
            _mm_set_epi32(d, c, b, a)
        };
        let xor = |x, y| _mm_xor_si128(x, y);
        let mid = |x, y| {
            _mm_castps_si128(_mm_shuffle_ps::<0b01_00_11_10>(
                _mm_castsi128_ps(x),
                _mm_castsi128_ps(y),
            ))
        };
        let up = |x| _mm_srli_si128::<4>(x);
        let top = |x| _mm_slli_si128::<12>(x);
        let rotl1 = |x| _mm_or_si128(_mm_slli_epi32::<1>(x), _mm_srli_epi32::<31>(x));
        let rotl2 = |x| _mm_or_si128(_mm_slli_epi32::<2>(x), _mm_srli_epi32::<30>(x));
        let add = |x, k: u32| _mm_add_epi32(x, _mm_set1_epi32(i(k)));
        let lanes = |x| {
            [
                _mm_cvtsi128_si32(x),
                _mm_cvtsi128_si32(_mm_shuffle_epi32::<1>(x)),
                _mm_cvtsi128_si32(_mm_shuffle_epi32::<2>(x)),
                _mm_cvtsi128_si32(_mm_shuffle_epi32::<3>(x)),
            ]
            .map(|w| w as u32)
        };
        let ef = |seen, [a, b, c, d]: [__m128i; 4]| {
            let eq = |x| _mm_cmpeq_epi8(x, _mm_set1_epi8(0xEFu8 as i8));
            _mm_or_si128(
                seen,
                _mm_or_si128(_mm_or_si128(eq(a), eq(b)), _mm_or_si128(eq(c), eq(d))),
            )
        };
        let any = |seen| _mm_movemask_epi8(seen) != 0;
        let zero = _mm_setzero_si128();
        rounds(
            state, blocks, tail, zero, zero, load, xor, mid, up, top, rotl1, rotl2, add, lanes, ef,
            any,
        )
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    fn sha1_kernel(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        use std::arch::aarch64::*;
        let zero = vdupq_n_u32(0);
        let load = |bytes: &[u8; 16]| {
            let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
                unreachable!("16 bytes are four words")
            };
            let [a, b, c, d] = [a, b, c, d].map(|w| u32::from_be_bytes(*w));
            let pair = |lo: u32, hi: u32| vcreate_u32(u64::from(lo) | u64::from(hi) << 32);
            vcombine_u32(pair(a, b), pair(c, d))
        };
        let xor = |x, y| veorq_u32(x, y);
        let mid = |x, y| vextq_u32::<2>(x, y);
        let up = |x| vextq_u32::<1>(x, zero);
        let top = |x| vextq_u32::<1>(zero, x);
        let rotl1 = |x| vsriq_n_u32::<31>(vshlq_n_u32::<1>(x), x);
        let rotl2 = |x| vsriq_n_u32::<30>(vshlq_n_u32::<2>(x), x);
        let add = |x, k: u32| vaddq_u32(x, vdupq_n_u32(k));
        let lanes = |x| {
            [
                vgetq_lane_u32::<0>(x),
                vgetq_lane_u32::<1>(x),
                vgetq_lane_u32::<2>(x),
                vgetq_lane_u32::<3>(x),
            ]
        };
        let ef = |seen, [a, b, c, d]: [uint32x4_t; 4]| {
            let eq = |x| vceqq_u8(vreinterpretq_u8_u32(x), vdupq_n_u8(0xEF));
            vorrq_u8(
                seen,
                vorrq_u8(vorrq_u8(eq(a), eq(b)), vorrq_u8(eq(c), eq(d))),
            )
        };
        let any = |seen| vmaxvq_u8(seen) != 0;
        rounds(
            state,
            blocks,
            tail,
            zero,
            vdupq_n_u8(0),
            load,
            xor,
            mid,
            up,
            top,
            rotl1,
            rotl2,
            add,
            lanes,
            ef,
            any,
        )
    }
}

/// SHA-1 on the CPU's own instructions: the SHA extensions on x86-64
/// (`sha1rnds4` and friends, on x86-64-v2 for SSSE3 and SSE4.1), the
/// Armv8 SHA1 instructions on aarch64 (the `sha2` feature, which brings
/// SHA-1 too), each where the CPU has them and `WAFI_SIMD` allows its
/// level. The rounds follow the instructions' reference sequence (four
/// rounds an instruction, the schedule interleaved). The words are built
/// from bytes (no pointer loads), so the one unsafe operation is the call
/// into the kernel, which needs the features detection found.
mod hw {
    use super::Sha1Kernel;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use wafi_common::simd::{self, Level};

    #[cfg(target_arch = "x86_64")]
    pub(super) fn sha1() -> Option<Sha1Kernel> {
        (simd::allows(Level::X86V2) && std::arch::is_x86_feature_detected!("sha")).then_some(
            Sha1Kernel {
                compress: sha1_x86,
                finds_ef: true,
            },
        )
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code)]
    fn sha1_x86(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        // SAFETY: `sha1` hands this out only where detection found SHA,
        // SSSE3 and SSE4.1 (x86-64-v2), all the kernel enables.
        unsafe { sha1_x86_kernel(state, blocks, tail) }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn sha1_x86_kernel(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        use std::arch::x86_64::*;
        // The message blocks' bytes equal to 0xEF, gathered (byte order
        // does not matter to it).
        let ef = _mm_set1_epi8(0xEFu8 as i8);
        let mut seen = _mm_setzero_si128();
        let i = |w: u32| w as i32;
        // Four big-endian words, the first in the top lane: the bytes in
        // reverse order (which compiles to one load and one shuffle).
        let load = |b: &[u8; 16]| {
            let b = b.map(|b| b as i8);
            _mm_set_epi8(
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            )
        };
        let mut abcd = _mm_set_epi32(i(state[0]), i(state[1]), i(state[2]), i(state[3]));
        let mut e0 = _mm_set_epi32(i(state[4]), 0, 0, 0);
        // One block (a macro, not a closure: the state stays in registers).
        // Each schedule word is made right before the rounds that use it.
        macro_rules! compress {
            ($block:expr, $look:expr) => {{
                let block: &[u8; 64] = $block;
                let [m0, m1, m2, m3] = block.as_chunks::<16>().0 else {
                    unreachable!("a block is four 16-byte parts")
                };
                let mut w = [load(m0), load(m1), load(m2), load(m3), _mm_setzero_si128()];
                if $look {
                    let eq = |v| _mm_cmpeq_epi8(v, ef);
                    let any = _mm_or_si128(
                        _mm_or_si128(eq(w[0]), eq(w[1])),
                        _mm_or_si128(eq(w[2]), eq(w[3])),
                    );
                    seen = _mm_or_si128(seen, any);
                }
                let mut h0 = abcd;
                let mut h1 = _mm_add_epi32(e0, w[0]);
                h1 = _mm_sha1rnds4_epu32::<0>(h0, h1);
                h0 = _mm_sha1rnds4_epu32::<0>(h1, _mm_sha1nexte_epu32(h0, w[1]));
                h1 = _mm_sha1rnds4_epu32::<0>(h0, _mm_sha1nexte_epu32(h1, w[2]));
                h0 = _mm_sha1rnds4_epu32::<0>(h1, _mm_sha1nexte_epu32(h0, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h1 = _mm_sha1rnds4_epu32::<0>(h0, _mm_sha1nexte_epu32(h1, w[4]));
                w[0] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[1], w[2]), w[3]), w[4]);
                h0 = _mm_sha1rnds4_epu32::<1>(h1, _mm_sha1nexte_epu32(h0, w[0]));
                w[1] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[2], w[3]), w[4]), w[0]);
                h1 = _mm_sha1rnds4_epu32::<1>(h0, _mm_sha1nexte_epu32(h1, w[1]));
                w[2] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[3], w[4]), w[0]), w[1]);
                h0 = _mm_sha1rnds4_epu32::<1>(h1, _mm_sha1nexte_epu32(h0, w[2]));
                w[3] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[4], w[0]), w[1]), w[2]);
                h1 = _mm_sha1rnds4_epu32::<1>(h0, _mm_sha1nexte_epu32(h1, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h0 = _mm_sha1rnds4_epu32::<1>(h1, _mm_sha1nexte_epu32(h0, w[4]));
                w[0] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[1], w[2]), w[3]), w[4]);
                h1 = _mm_sha1rnds4_epu32::<2>(h0, _mm_sha1nexte_epu32(h1, w[0]));
                w[1] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[2], w[3]), w[4]), w[0]);
                h0 = _mm_sha1rnds4_epu32::<2>(h1, _mm_sha1nexte_epu32(h0, w[1]));
                w[2] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[3], w[4]), w[0]), w[1]);
                h1 = _mm_sha1rnds4_epu32::<2>(h0, _mm_sha1nexte_epu32(h1, w[2]));
                w[3] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[4], w[0]), w[1]), w[2]);
                h0 = _mm_sha1rnds4_epu32::<2>(h1, _mm_sha1nexte_epu32(h0, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h1 = _mm_sha1rnds4_epu32::<2>(h0, _mm_sha1nexte_epu32(h1, w[4]));
                w[0] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[1], w[2]), w[3]), w[4]);
                h0 = _mm_sha1rnds4_epu32::<3>(h1, _mm_sha1nexte_epu32(h0, w[0]));
                w[1] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[2], w[3]), w[4]), w[0]);
                h1 = _mm_sha1rnds4_epu32::<3>(h0, _mm_sha1nexte_epu32(h1, w[1]));
                w[2] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[3], w[4]), w[0]), w[1]);
                h0 = _mm_sha1rnds4_epu32::<3>(h1, _mm_sha1nexte_epu32(h0, w[2]));
                w[3] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[4], w[0]), w[1]), w[2]);
                h1 = _mm_sha1rnds4_epu32::<3>(h0, _mm_sha1nexte_epu32(h1, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h0 = _mm_sha1rnds4_epu32::<3>(h1, _mm_sha1nexte_epu32(h0, w[4]));
                abcd = _mm_add_epi32(abcd, h0);
                e0 = _mm_sha1nexte_epu32(h1, e0);
            }};
        }
        for block in blocks {
            compress!(block, true);
        }
        for block in tail {
            compress!(block, false);
        }
        *state = [
            _mm_extract_epi32::<3>(abcd) as u32,
            _mm_extract_epi32::<2>(abcd) as u32,
            _mm_extract_epi32::<1>(abcd) as u32,
            _mm_extract_epi32::<0>(abcd) as u32,
            _mm_extract_epi32::<3>(e0) as u32,
        ];
        _mm_movemask_epi8(seen) != 0
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn sha1() -> Option<Sha1Kernel> {
        (simd::allows(Level::Neon) && std::arch::is_aarch64_feature_detected!("sha2")).then_some(
            Sha1Kernel {
                compress: sha1_arm,
                finds_ef: true,
            },
        )
    }

    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    fn sha1_arm(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        // SAFETY: `sha1` hands this out only where detection found NEON
        // and the SHA instructions (`sha2`), all the kernel enables.
        unsafe { sha1_arm_kernel(state, blocks, tail) }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,sha2")]
    fn sha1_arm_kernel(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) -> bool {
        use std::arch::aarch64::*;
        // The message blocks' bytes equal to 0xEF, gathered (byte order
        // does not matter to it).
        let ef = vdupq_n_u8(0xEF);
        let mut seen = vdupq_n_u8(0);
        const K: [u32; 4] = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6];
        // Four words, the first in lane 0.
        let words = |w: [u32; 4]| {
            let pair = |lo: u32, hi: u32| vcreate_u32(u64::from(lo) | u64::from(hi) << 32);
            vcombine_u32(pair(w[0], w[1]), pair(w[2], w[3]))
        };
        let load = |bytes: &[u8; 16]| {
            let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
                unreachable!("16 bytes are four words")
            };
            words([a, b, c, d].map(|w| u32::from_be_bytes(*w)))
        };
        let mut abcd = words([state[0], state[1], state[2], state[3]]);
        let mut e0 = state[4];
        // One block (a macro, not a closure: the state stays in registers).
        macro_rules! compress {
            ($block:expr, $look:expr) => {{
                let block: &[u8; 64] = $block;
                let (abcd_before, e_before) = (abcd, e0);
                let [m0, m1, m2, m3] = block.as_chunks::<16>().0 else {
                    unreachable!("a block is four 16-byte parts")
                };
                let (mut m0, mut m1, mut m2, mut m3) = (load(m0), load(m1), load(m2), load(m3));
                if $look {
                    let eq = |v| vceqq_u8(vreinterpretq_u8_u32(v), ef);
                    let any = vorrq_u8(vorrq_u8(eq(m0), eq(m1)), vorrq_u8(eq(m2), eq(m3)));
                    seen = vorrq_u8(seen, any);
                }
                let mut t0 = vaddq_u32(m0, vdupq_n_u32(K[0]));
                let mut t1 = vaddq_u32(m1, vdupq_n_u32(K[0]));
                let mut e1;
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[0]));
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[0]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[0]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[1]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[1]));
                m3 = vsha1su1q_u32(m3, m2);
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[1]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[1]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[1]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[2]));
                m3 = vsha1su1q_u32(m3, m2);
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[2]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[2]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[2]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[2]));
                m3 = vsha1su1q_u32(m3, m2);
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[3]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[3]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[3]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[3]));
                m3 = vsha1su1q_u32(m3, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[3]));
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                e0 = e0.wrapping_add(e_before);
                abcd = vaddq_u32(abcd, abcd_before);
            }};
        }
        for block in blocks {
            compress!(block, true);
        }
        for block in tail {
            compress!(block, false);
        }
        *state = [
            vgetq_lane_u32::<0>(abcd),
            vgetq_lane_u32::<1>(abcd),
            vgetq_lane_u32::<2>(abcd),
            vgetq_lane_u32::<3>(abcd),
            e0,
        ];
        vmaxvq_u8(seen) != 0
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn sha1() -> Option<Sha1Kernel> {
        None
    }
}

/// A digest as text: `crate::bytes::text` of it, made for a few bytes. A
/// digest's bytes are mostly not UTF-8, so the general function's search
/// for a stand-in, its walk by `Utf8Chunks` and the growth of its string
/// (a stand-in takes three bytes for one) cost more than the hash of a
/// short value; here each byte is judged in place, the string sized once.
pub(crate) fn text(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 3);
    let cont = |i: usize, range: std::ops::RangeInclusive<u8>| {
        digest.get(i).is_some_and(|b| range.contains(b))
    };
    let mut i = 0;
    while let Some(&b) = digest.get(i) {
        // The length of a well-formed sequence led by b at i (RFC 3629's
        // table), or 0.
        let width = match b {
            0x00..=0x7F => 1,
            0xC2..=0xDF if cont(i + 1, 0x80..=0xBF) => 2,
            0xE0 if cont(i + 1, 0xA0..=0xBF) && cont(i + 2, 0x80..=0xBF) => 3,
            0xE1..=0xEC | 0xEE..=0xEF if cont(i + 1, 0x80..=0xBF) && cont(i + 2, 0x80..=0xBF) => 3,
            0xED if cont(i + 1, 0x80..=0x9F) && cont(i + 2, 0x80..=0xBF) => 3,
            0xF0 if cont(i + 1, 0x90..=0xBF)
                && cont(i + 2, 0x80..=0xBF)
                && cont(i + 3, 0x80..=0xBF) =>
            {
                4
            }
            0xF1..=0xF3
                if cont(i + 1, 0x80..=0xBF)
                    && cont(i + 2, 0x80..=0xBF)
                    && cont(i + 3, 0x80..=0xBF) =>
            {
                4
            }
            0xF4 if cont(i + 1, 0x80..=0x8F)
                && cont(i + 2, 0x80..=0xBF)
                && cont(i + 3, 0x80..=0xBF) =>
            {
                4
            }
            _ => 0,
        };
        match width {
            0 => {
                // A byte of an invalid sequence: its stand-in.
                out.push(crate::bytes::stand_in(b));
                i += 1;
            }
            // A character of the stand-ins' range (EF 9E xx, EF 9F xx):
            // the stand-ins of its three bytes.
            3 if b == 0xEF && matches!(digest[i + 1], 0x9E | 0x9F) => {
                out.extend(digest[i..i + 3].iter().map(|&b| crate::bytes::stand_in(b)));
                i += 3;
            }
            1 => {
                out.push(char::from(b));
                i += 1;
            }
            _ => {
                let tail = digest[i + 1..i + width]
                    .iter()
                    .fold(0, |c, &t| c << 6 | u32::from(t & 0x3F));
                let lead = u32::from(b & (0x7F >> width)) << (6 * (width - 1));
                out.push(char::from_u32(lead | tail).expect("well-formed"));
                i += width;
            }
        }
    }
    out
}

/// The last bytes (`rest`, under a block) padded to one or two whole
/// blocks: a 1 bit, zeros, and the message length in bits (little-endian
/// for MD5, big-endian for SHA-1). Also how many blocks that is.
fn last_blocks(rest: &[u8], len: usize, big_endian: bool) -> ([u8; 128], usize) {
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let n = if rest.len() < 56 { 1 } else { 2 };
    let bits = (len as u64).wrapping_mul(8);
    tail[n * 64 - 8..n * 64].copy_from_slice(&if big_endian {
        bits.to_be_bytes()
    } else {
        bits.to_le_bytes()
    });
    (tail, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha1_of_text_reads_stand_ins_back_as_bytes() {
        // Values with stand-ins (from bytes that are not UTF-8), with 0xEF
        // in characters that are not stand-ins (U+FF21), and with neither,
        // at lengths around the blocks' edges and with the byte in a whole
        // block or only in the rest.
        let stand_ins = crate::bytes::text(b"\xff\xc0\xaf");
        let pieces = ["a", "\u{FF21}", stand_ins.as_str(), "\u{e9}"];
        let kernels = [Some(SHA1_PLAIN), Some(SHA1_PORTABLE), hw::sha1()];
        for kernel in kernels.into_iter().flatten() {
            for len in [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 300] {
                for (i, piece) in pieces.iter().enumerate() {
                    for at in [0, len / 2, len] {
                        let mut value: String = "x".repeat(len);
                        value.insert_str(at.min(value.len()), piece);
                        if i == 3 {
                            value = "y".repeat(len);
                        }
                        assert_eq!(
                            sha1_of_text_with(kernel, &value),
                            sha1_with(kernel, &crate::bytes::request_bytes(&value)).0,
                            "{len} {i} {at}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn digest_text_is_the_general_text() {
        // Every one and two bytes, then random digests of both lengths and
        // three- and four-byte sequences in them (an xorshift stream).
        for a in 0..=255u8 {
            assert_eq!(text(&[a]), crate::bytes::text(&[a]));
            for b in 0..=255u8 {
                assert_eq!(text(&[a, b]), crate::bytes::text(&[a, b]));
            }
        }
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let leads = [0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF1, 0xC2];
        for round in 0..200_000 {
            let mut d = [0u8; 20];
            for b in d.iter_mut() {
                *b = next() as u8;
            }
            // Plant a lead byte and continuations in their ranges' edges.
            let at = (next() % 18) as usize;
            d[at] = leads[round % leads.len()];
            for k in 1..4 {
                if at + k < d.len() && next() % 4 != 0 {
                    d[at + k] = [0x80, 0x8F, 0x90, 0x9E, 0x9F, 0xA0, 0xBF][(next() % 7) as usize];
                }
            }
            for len in [16, 20] {
                assert_eq!(
                    text(&d[..len]),
                    crate::bytes::text(&d[..len]),
                    "{:02x?}",
                    &d[..len]
                );
            }
        }
    }

    #[test]
    fn md5_test_suite() {
        // RFC 1321 §A.5.
        for (input, digest) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(hex(&md5(input.as_bytes())), digest, "{input}");
        }
    }

    #[test]
    fn sha1_test_vectors() {
        // FIPS 180 examples and lengths around the block boundary.
        for (input, digest) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
            (
                "The quick brown fox jumps over the lazy dog",
                "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
            ),
        ] {
            assert_eq!(hex(&sha1(input.as_bytes())), digest, "{input}");
        }
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&million)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        assert_eq!(hex(&md5(&million)), "7707d6ae4e027c70eea2a935c2296f21");
    }

    /// The CPU's SHA-1 instructions, where this CPU has them, and the
    /// portable rounds (the vector schedule on x86-64 and aarch64) compress
    /// any run of blocks as the plain rounds do.
    #[test]
    fn sha1_kernels_agree_with_the_plain_rounds() {
        // 0xEF first in the fifth block, so some runs hold it and some not.
        let data: Vec<u8> = (0..64 * 9u32)
            .map(|i| {
                if i < 64 * 4 {
                    (i % 0xEF) as u8
                } else {
                    (i * 131 + i / 7) as u8
                }
            })
            .collect();
        assert!(data[..64 * 4].iter().all(|&b| b != 0xEF) && data.contains(&0xEF));
        let blocks = data.as_chunks::<64>().0;
        for kernel in [Some(SHA1_PORTABLE), hw::sha1()].into_iter().flatten() {
            for n in 0..=blocks.len() {
                let mut fast = [1, 0xffff_ffff, 0x8000_0000, 12345, 0xdead_beef];
                let mut plain = fast;
                let (body, tail) = blocks[..n].split_at(n / 2);
                let seen = (kernel.compress)(&mut fast, body, tail);
                sha1_portable(&mut plain, body, tail);
                assert_eq!(fast, plain, "{n} blocks");
                // Whether the message blocks (not the padded end) hold 0xEF.
                if kernel.finds_ef {
                    assert_eq!(seen, body.as_flattened().contains(&0xEF), "{n} blocks");
                }
            }
        }
    }

    /// Every length across the block and padding boundaries, and some of
    /// many blocks, against the RustCrypto `md-5` and `sha1` crates (their
    /// digests of each, chained, so one value checks them all); SHA-1 on
    /// the plain and portable rounds and on the CPU's instructions where it
    /// has them.
    #[test]
    fn lengths_around_the_padding() {
        let chain = |digest: &dyn Fn(&[u8]) -> Vec<u8>, data: &[u8], lengths: &[usize]| {
            let chained: Vec<u8> = lengths.iter().flat_map(|&n| digest(&data[..n])).collect();
            hex(&digest(&chained))
        };
        let short: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let long: Vec<u8> = (0..70_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let (all, many) = ((0..=300).collect::<Vec<_>>(), [1000, 4097, 65536, 65599]);
        let md5 = |d: &[u8]| md5(d).to_vec();
        assert_eq!(
            chain(&md5, &short, &all),
            "bbc8219ce2f09cb1b1235ce3b7ef018c"
        );
        assert_eq!(
            chain(&md5, &long, &many),
            "39cfdfa955f51e53c7caa52af0d787ac"
        );
        let kernels = [Some(SHA1_PLAIN), Some(SHA1_PORTABLE), hw::sha1()];
        for kernel in kernels.into_iter().flatten() {
            let sha1 = |d: &[u8]| sha1_with(kernel, d).0.to_vec();
            assert_eq!(
                chain(&sha1, &short, &all),
                "43debf5006166594c976375f1c06253e43d53ddf"
            );
            assert_eq!(
                chain(&sha1, &long, &many),
                "2589adcdf4b393cbe6d63c1f979a062ee926ccde"
            );
        }
    }
}
