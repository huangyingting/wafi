//! Differential: wafi_mem's copy (memcpy/memmove), fill (memset), compare
//! (memcmp) and equal (bcmp) against byte loops. Every region lies at the
//! start or at the end of a heap buffer of exactly its size plus an
//! alignment pad, so AddressSanitizer reports any access outside it.
//! A difference panics, with the case.
#![no_main]
// The reference loops must stay loops, not calls to what they check.
#![no_builtins]

use libfuzzer_sys::fuzz_target;

/// A buffer of `pad + n` bytes from `bytes`, the region `n` long at its
/// start or (`at_end`) its end.
fn buffer(bytes: &[u8], n: usize, pad: usize, at_end: bool) -> (Vec<u8>, usize) {
    let mut v = vec![0u8; n + pad];
    for (i, x) in v.iter_mut().enumerate() {
        *x = bytes
            .get(i % bytes.len().max(1))
            .copied()
            .unwrap_or(i as u8);
    }
    (v, if at_end { pad } else { 0 })
}

fn sign(x: i32) -> i32 {
    x.signum()
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let (op, pad, at_end) = (data[0] % 5, data[1] as usize % 64, data[0] & 0x80 != 0);
    let k = u16::from_le_bytes([data[2], data[3]]) as usize;
    let c = data[4];
    let body = &data[5..];
    let n = body.len();
    match op {
        // Copy between two buffers.
        0 => {
            let (src, s) = buffer(body, n, pad, at_end);
            let (mut dst, d) = buffer(&[], n, k % 64, !at_end);
            let before = dst.clone();
            // SAFETY: n bytes at s and at d lie within their buffers.
            unsafe { wafi_mem::copy(dst.as_mut_ptr().add(d), src.as_ptr().add(s), n) };
            for i in 0..dst.len() {
                let want = if i >= d && i < d + n {
                    src[s + i - d]
                } else {
                    before[i]
                };
                assert_eq!(dst[i], want, "copy n={n} s={s} d={d}: byte {i}");
            }
        }
        // A move within one buffer, the regions overlapping by any
        // distance, one at each end of it.
        1 => {
            let len = n;
            let dist = k % (len + 1);
            let m = len - dist;
            let (mut buf, _) = buffer(body, len, 0, false);
            let orig = buf.clone();
            // Upwards (source first) or downwards.
            let (s, d) = if at_end { (0, dist) } else { (dist, 0) };
            // SAFETY: s + m and d + m are at most len.
            unsafe { wafi_mem::copy(buf.as_mut_ptr().add(d), buf.as_ptr().add(s), m) };
            for i in 0..len {
                let want = if i >= d && i < d + m {
                    orig[s + i - d]
                } else {
                    orig[i]
                };
                assert_eq!(buf[i], want, "move m={m} s={s} d={d}: byte {i}");
            }
        }
        // Fill.
        2 => {
            let (mut buf, d) = buffer(body, n, pad, at_end);
            let before = buf.clone();
            // SAFETY: n bytes at d lie within the buffer.
            unsafe { wafi_mem::fill(buf.as_mut_ptr().add(d), c, n) };
            for i in 0..buf.len() {
                let want = if i >= d && i < d + n { c } else { before[i] };
                assert_eq!(buf[i], want, "fill n={n} d={d} c={c}: byte {i}");
            }
        }
        // Compare: equal regions, or differing at k (and maybe later).
        _ => {
            let (a, x) = buffer(body, n, pad, at_end);
            let (mut b, y) = buffer(body, n, k % 64, !at_end);
            if n > 0 && op == 4 {
                b[y + k % n] = c;
                let j = k % n + 1 + (c as usize % 17);
                if j < n {
                    b[y + j] = !b[y + j];
                }
            }
            let mut want = 0;
            for i in 0..n {
                if a[x + i] != b[y + i] {
                    want = a[x + i] as i32 - b[y + i] as i32;
                    break;
                }
            }
            // SAFETY: n bytes at x and at y lie within their buffers.
            let (got, ne) = unsafe {
                let (p, q) = (a.as_ptr().add(x), b.as_ptr().add(y));
                (wafi_mem::compare(p, q, n), wafi_mem::equal(p, q, n))
            };
            assert_eq!(sign(got), sign(want), "compare n={n}: {got} vs {want}");
            assert_eq!(ne != 0, want != 0, "bcmp n={n}");
        }
    }
});
