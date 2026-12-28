//! SHA-256 (FIPS 180-4), in place of the `sha2` crate: one-shot
//! ([`Sha256::digest`]) and incremental ([`Sha256::new`],
//! [`update`](Sha256::update), [`finalize`](Sha256::finalize)), for the
//! WAF's `t:sha256`, key and token fingerprints, PKCE and release digests.
//!
//! The compression function is chosen once per process (`wafi_common::simd`
//! levels, `WAFI_SIMD`): the SHA extensions on x86-64 (`sha256rnds2` and its
//! message instructions, x86-64-v2 for SSSE3 and SSE4.1), the Armv8 SHA2
//! instructions on aarch64, else portable rounds. Every path is checked
//! against the others and against the `sha2` crate (`tools/compare`).

/// The round constants: the first 32 bits of the fractional parts of the
/// cube roots of the first 64 primes.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The initial state: the first 32 bits of the fractional parts of the
/// square roots of the first 8 primes.
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A compression function: the state through whole blocks.
type Kernel = fn(&mut [u32; 8], &[[u8; 64]]);

/// The CPU's SHA-256 instructions where it has them and `WAFI_SIMD` allows
/// (chosen once), else the portable rounds.
fn kernel() -> Kernel {
    static KERNEL: std::sync::OnceLock<Kernel> = std::sync::OnceLock::new();
    *KERNEL.get_or_init(|| hw::kernel().unwrap_or(portable))
}

/// An incremental SHA-256 hash.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
    kernel: Kernel,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha256").finish_non_exhaustive()
    }
}

impl Sha256 {
    /// A hash of nothing yet.
    pub fn new() -> Self {
        Self::with_kernel(kernel())
    }

    fn with_kernel(kernel: Kernel) -> Self {
        Self {
            state: H0,
            buffer: [0; 64],
            buffered: 0,
            length: 0,
            kernel,
        }
    }

    /// The digest of `data`.
    pub fn digest(data: impl AsRef<[u8]>) -> [u8; 32] {
        one_shot(kernel(), data.as_ref())
    }

    /// Add `data` to what is hashed.
    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        let mut data = data.as_ref();
        self.length = self.length.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 64 {
                return;
            }
            (self.kernel)(&mut self.state, std::slice::from_ref(&self.buffer));
            self.buffered = 0;
        }
        let (blocks, rest) = data.as_chunks::<64>();
        if !blocks.is_empty() {
            (self.kernel)(&mut self.state, blocks);
        }
        self.buffer[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    /// The digest of everything added.
    pub fn finalize(mut self) -> [u8; 32] {
        let rest = &self.buffer[..self.buffered];
        let (tail, n) = padded(rest, self.length);
        (self.kernel)(&mut self.state, &tail.as_chunks::<64>().0[..n]);
        to_bytes(&self.state)
    }
}

fn one_shot(kernel: Kernel, data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let (blocks, rest) = data.as_chunks::<64>();
    if !blocks.is_empty() {
        kernel(&mut state, blocks);
    }
    let (tail, n) = padded(rest, data.len() as u64);
    kernel(&mut state, &tail.as_chunks::<64>().0[..n]);
    to_bytes(&state)
}

/// The message's last bytes, padded: a 1 bit, zeros, and the length in
/// bits (big-endian), in one block or two.
fn padded(rest: &[u8], length: u64) -> ([u8; 128], usize) {
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let n = if rest.len() < 56 { 1 } else { 2 };
    tail[n * 64 - 8..n * 64].copy_from_slice(&length.wrapping_mul(8).to_be_bytes());
    (tail, n)
}

fn to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// The portable rounds: all 64 unrolled, the schedule kept as its last 16
/// words and made as the rounds need it. (The last round's `a ^ b`, kept
/// for a next round, goes unused.)
#[allow(unused_assignments)]
fn portable(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        let mut w = [0u32; 16];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut bc = b ^ c;
        macro_rules! round {
            ($t:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                let t: usize = $t;
                if t >= 16 {
                    let w15 = w[(t + 1) % 16];
                    let w2 = w[(t + 14) % 16];
                    let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                    let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                    w[t % 16] = w[t % 16]
                        .wrapping_add(s0)
                        .wrapping_add(w[(t + 9) % 16])
                        .wrapping_add(s1);
                }
                let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let ch = $g ^ ($e & ($f ^ $g));
                let t1 = $h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[t])
                    .wrapping_add(w[t % 16]);
                let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                // Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c)), and this round's
                // b ^ c is the last round's a ^ b.
                let ab = $a ^ $b;
                let maj = $b ^ (ab & bc);
                bc = ab;
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(s0).wrapping_add(maj);
            }};
        }
        macro_rules! eight {
            ($t:expr) => {
                round!($t, a, b, c, d, e, f, g, h);
                round!($t + 1, h, a, b, c, d, e, f, g);
                round!($t + 2, g, h, a, b, c, d, e, f);
                round!($t + 3, f, g, h, a, b, c, d, e);
                round!($t + 4, e, f, g, h, a, b, c, d);
                round!($t + 5, d, e, f, g, h, a, b, c);
                round!($t + 6, c, d, e, f, g, h, a, b);
                round!($t + 7, b, c, d, e, f, g, h, a);
            };
        }
        eight!(0);
        eight!(8);
        eight!(16);
        eight!(24);
        eight!(32);
        eight!(40);
        eight!(48);
        eight!(56);
        for (x, y) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *x = x.wrapping_add(y);
        }
    }
}

/// SHA-256 on the CPU's own instructions, where it has them and
/// `WAFI_SIMD` allows its level. The rounds follow the instructions'
/// reference sequences (four rounds a step, the schedule interleaved). The
/// unsafe operations are the call into the kernel, which needs the
/// features detection found, and x86's unaligned loads of the block.
mod hw {
    use super::Kernel;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use crate::simd::{self, Level};

    #[cfg(target_arch = "x86_64")]
    pub(super) fn kernel() -> Option<Kernel> {
        (simd::allows(Level::X86V2) && std::arch::is_x86_feature_detected!("sha"))
            .then_some(sha_x86)
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn kernel() -> Option<Kernel> {
        (simd::allows(Level::Neon) && std::arch::is_aarch64_feature_detected!("sha2"))
            .then_some(sha_arm)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn kernel() -> Option<Kernel> {
        None
    }

    #[cfg(target_arch = "x86_64")]
    fn sha_x86(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        // SAFETY: `kernel` hands this out only where detection found SHA,
        // SSSE3 and SSE4.1 (x86-64-v2), all the kernel enables.
        unsafe { sha_x86_kernel(state, blocks) }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn sha_x86_kernel(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        use std::arch::x86_64::*;
        let i = |w: u32| w as i32;
        // The bytes of each word reversed: big-endian words, the first in
        // lane 0.
        let swap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
        let load = |block: &[u8; 64], part: usize| {
            // SAFETY: the 16 bytes at `16 * part` (part < 4) are within the
            // 64-byte block; the load is unaligned.
            let bytes = unsafe { _mm_loadu_si128(block.as_ptr().add(16 * part).cast()) };
            _mm_shuffle_epi8(bytes, swap)
        };
        let k = |g: usize| {
            _mm_set_epi32(
                i(super::K[4 * g + 3]),
                i(super::K[4 * g + 2]),
                i(super::K[4 * g + 1]),
                i(super::K[4 * g]),
            )
        };
        // The state as the instructions take it: ABEF and CDGH, A and C in
        // the top lanes.
        let [a, b, c, d, e, f, g, h] = state.map(i);
        let mut abef = _mm_set_epi32(a, b, e, f);
        let mut cdgh = _mm_set_epi32(c, d, g, h);
        for block in blocks {
            let (abef_before, cdgh_before) = (abef, cdgh);
            let mut m = [
                load(block, 0),
                load(block, 1),
                load(block, 2),
                load(block, 3),
            ];
            // Rounds 4g to 4g + 3 (two `sha256rnds2`); from group 4 on, the
            // group's four schedule words made first from the four before
            // them (`m` is a ring of the last 16 words, by group).
            macro_rules! group {
                ($g:expr) => {{
                    const G: usize = $g;
                    if G >= 4 {
                        let t = _mm_alignr_epi8::<4>(m[(G + 3) % 4], m[(G + 2) % 4]);
                        let w = _mm_add_epi32(_mm_sha256msg1_epu32(m[G % 4], m[(G + 1) % 4]), t);
                        m[G % 4] = _mm_sha256msg2_epu32(w, m[(G + 3) % 4]);
                    }
                    let msg = _mm_add_epi32(m[G % 4], k(G));
                    cdgh = _mm_sha256rnds2_epu32(cdgh, abef, msg);
                    abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0E>(msg));
                }};
            }
            group!(0);
            group!(1);
            group!(2);
            group!(3);
            group!(4);
            group!(5);
            group!(6);
            group!(7);
            group!(8);
            group!(9);
            group!(10);
            group!(11);
            group!(12);
            group!(13);
            group!(14);
            group!(15);
            abef = _mm_add_epi32(abef, abef_before);
            cdgh = _mm_add_epi32(cdgh, cdgh_before);
        }
        let w = |v: __m128i, lane: i32| match lane {
            3 => _mm_extract_epi32::<3>(v) as u32,
            2 => _mm_extract_epi32::<2>(v) as u32,
            1 => _mm_extract_epi32::<1>(v) as u32,
            _ => _mm_extract_epi32::<0>(v) as u32,
        };
        *state = [
            w(abef, 3),
            w(abef, 2),
            w(cdgh, 3),
            w(cdgh, 2),
            w(abef, 1),
            w(abef, 0),
            w(cdgh, 1),
            w(cdgh, 0),
        ];
    }

    #[cfg(target_arch = "aarch64")]
    fn sha_arm(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        // SAFETY: `kernel` hands this out only where detection found NEON
        // and the SHA2 instructions, all the kernel enables.
        unsafe { sha_arm_kernel(state, blocks) }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,sha2")]
    fn sha_arm_kernel(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        use std::arch::aarch64::*;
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
        let k = |g: usize| {
            words([
                super::K[4 * g],
                super::K[4 * g + 1],
                super::K[4 * g + 2],
                super::K[4 * g + 3],
            ])
        };
        let mut abcd = words([state[0], state[1], state[2], state[3]]);
        let mut efgh = words([state[4], state[5], state[6], state[7]]);
        for block in blocks {
            let [p0, p1, p2, p3] = block.as_chunks::<16>().0 else {
                unreachable!("a block is four 16-byte parts")
            };
            let (abcd_before, efgh_before) = (abcd, efgh);
            let mut m = [load(p0), load(p1), load(p2), load(p3)];
            // Rounds 4g to 4g + 3; through group 11 each makes the schedule
            // words four groups on.
            macro_rules! rounds {
                ($g:expr, $msg:expr) => {{
                    let msg = $msg;
                    let abcd_was = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, msg);
                    efgh = vsha256h2q_u32(efgh, abcd_was, msg);
                }};
            }
            macro_rules! group {
                ($g:expr) => {{
                    const G: usize = $g;
                    let msg = vaddq_u32(m[G % 4], k(G));
                    let next = vsha256su0q_u32(m[G % 4], m[(G + 1) % 4]);
                    rounds!(G, msg);
                    m[G % 4] = vsha256su1q_u32(next, m[(G + 2) % 4], m[(G + 3) % 4]);
                }};
            }
            macro_rules! last {
                ($g:expr) => {{
                    const G: usize = $g;
                    rounds!(G, vaddq_u32(m[G % 4], k(G)));
                }};
            }
            group!(0);
            group!(1);
            group!(2);
            group!(3);
            group!(4);
            group!(5);
            group!(6);
            group!(7);
            group!(8);
            group!(9);
            group!(10);
            group!(11);
            last!(12);
            last!(13);
            last!(14);
            last!(15);
            abcd = vaddq_u32(abcd, abcd_before);
            efgh = vaddq_u32(efgh, efgh_before);
        }
        *state = [
            vgetq_lane_u32::<0>(abcd),
            vgetq_lane_u32::<1>(abcd),
            vgetq_lane_u32::<2>(abcd),
            vgetq_lane_u32::<3>(abcd),
            vgetq_lane_u32::<0>(efgh),
            vgetq_lane_u32::<1>(efgh),
            vgetq_lane_u32::<2>(efgh),
            vgetq_lane_u32::<3>(efgh),
        ];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// FIPS 180-4's examples and NIST's long-message vector.
    #[test]
    fn known_answers() {
        for (input, digest) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(hex(&Sha256::digest(input)), digest);
        }
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&Sha256::digest(&million)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// Every path the CPU has gives the portable rounds' digest, one-shot
    /// and in pieces of every size.
    #[test]
    fn every_path_and_every_split_agree() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        let kernels: Vec<Kernel> = std::iter::once(portable as Kernel)
            .chain(hw::kernel())
            .collect();
        for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 999] {
            let want = one_shot(portable, &data[..len]);
            for &kernel in &kernels {
                assert_eq!(one_shot(kernel, &data[..len]), want, "len {len}");
                for piece in [1, 3, 63, 64, 65] {
                    let mut hash = Sha256::with_kernel(kernel);
                    for part in data[..len].chunks(piece) {
                        hash.update(part);
                    }
                    assert_eq!(hash.finalize(), want, "len {len} piece {piece}");
                }
            }
        }
    }
}
