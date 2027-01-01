//! x86-64 with SSE2, the architecture's baseline (every x86-64 CPU has it).
//!
//! Unaligned 8- to 16-byte loads and stores cost the same as aligned ones on
//! every x86-64 CPU since Nehalem and Bulldozer, and sizes are covered with
//! two overlapping accesses (the first and the last 8 or 16 bytes) instead
//! of a loop and a tail.

use core::arch::asm;
use core::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8, _mm_storeu_si128,
};

/// From this size, disjoint copies use `rep movsb` and fills `rep stosb`
/// (fast strings: whole cache lines a step once started, on every x86-64
/// CPU with ERMS, Ivy Bridge and Zen on); below it their start-up costs
/// more than the vector loop (glibc's threshold for 16-byte vectors).
pub const LARGE: usize = 2048;

#[inline(always)]
/// Safety: `p..p + 16` is readable.
unsafe fn ld(p: *const u8) -> __m128i {
    // SAFETY: the caller guarantees `p..p + 16` is readable; `loadu`
    // needs no alignment.
    unsafe { _mm_loadu_si128(p.cast()) }
}

#[inline(always)]
/// Safety: `p..p + 16` is writable.
unsafe fn st(p: *mut u8, v: __m128i) {
    // SAFETY: the caller guarantees `p..p + 16` is writable; `storeu`
    // needs no alignment.
    unsafe { _mm_storeu_si128(p.cast(), v) }
}

/// Copy `n` bytes from `src` to `dst`; the regions may overlap (C's
/// `memmove`, and `memcpy`).
///
/// # Safety
/// `src` must be valid for reads and `dst` for writes of `n` bytes.
#[inline(always)]
pub unsafe fn copy(dst: *mut u8, src: *const u8, n: usize) {
    // SAFETY: each access is within
    // `src..src + n` or `dst..dst + n` (the size checks bound the offsets),
    // which the caller guarantees; in the paths up to 128 bytes every load
    // comes before any store, so an overlap cannot change what is read.
    unsafe {
        if n <= 16 {
            copy_16(dst, src, n);
        } else if n <= 32 {
            let (a, b) = (ld(src), ld(src.add(n - 16)));
            st(dst, a);
            st(dst.add(n - 16), b);
        } else if n <= 64 {
            let (a, b) = (ld(src), ld(src.add(16)));
            let (c, d) = (ld(src.add(n - 32)), ld(src.add(n - 16)));
            st(dst, a);
            st(dst.add(16), b);
            st(dst.add(n - 32), c);
            st(dst.add(n - 16), d);
        } else if n <= 128 {
            let (a, b, c, d) = (ld(src), ld(src.add(16)), ld(src.add(32)), ld(src.add(48)));
            let (e, f) = (ld(src.add(n - 64)), ld(src.add(n - 48)));
            let (g, h) = (ld(src.add(n - 32)), ld(src.add(n - 16)));
            st(dst, a);
            st(dst.add(16), b);
            st(dst.add(32), c);
            st(dst.add(48), d);
            st(dst.add(n - 64), e);
            st(dst.add(n - 48), f);
            st(dst.add(n - 32), g);
            st(dst.add(n - 16), h);
        } else {
            let (d, s) = (dst as usize, src as usize);
            // `dst` not inside `src + 1..src + n`: a forward copy never
            // overwrites a byte before reading it.
            if d.wrapping_sub(s) >= n {
                if n >= LARGE && s.wrapping_sub(d) >= n {
                    // Disjoint. The direction flag is clear (the ABI, and
                    // Rust's `asm!` contract), so this copies upwards.
                    asm!(
                        "rep movsb",
                        inout("rcx") n => _,
                        inout("rdi") dst => _,
                        inout("rsi") src => _,
                        options(nostack, preserves_flags),
                    );
                } else {
                    forward(dst, src, n);
                }
            } else {
                backward(dst, src, n);
            }
        }
    }
}

/// Up to 16 bytes: the first and the last 8, 4, 2 or 1, both loaded before
/// either is stored.
#[inline(always)]
/// Safety: n <= 16; `src` is readable and `dst` writable for `n` bytes.
unsafe fn copy_16(dst: *mut u8, src: *const u8, n: usize) {
    // SAFETY: n <= 16 and each pair of accesses covers `0..n` within it.
    unsafe {
        if n >= 8 {
            let a = src.cast::<u64>().read_unaligned();
            let b = src.add(n - 8).cast::<u64>().read_unaligned();
            dst.cast::<u64>().write_unaligned(a);
            dst.add(n - 8).cast::<u64>().write_unaligned(b);
        } else if n >= 4 {
            let a = src.cast::<u32>().read_unaligned();
            let b = src.add(n - 4).cast::<u32>().read_unaligned();
            dst.cast::<u32>().write_unaligned(a);
            dst.add(n - 4).cast::<u32>().write_unaligned(b);
        } else if n >= 2 {
            let a = src.cast::<u16>().read_unaligned();
            let b = src.add(n - 2).cast::<u16>().read_unaligned();
            dst.cast::<u16>().write_unaligned(a);
            dst.add(n - 2).cast::<u16>().write_unaligned(b);
        } else if n == 1 {
            *dst = *src;
        }
    }
}

/// n > 64, and `dst` is below `src` or past `src + n`: 64-byte blocks
/// upwards. The last 64 bytes are loaded first and stored last (the last
/// block overlaps them), so no source byte is overwritten before it is read.
#[inline(always)]
/// Safety: n > 64; `src` readable and `dst` writable for `n` bytes; `dst` below `src` or past `src + n`.
unsafe fn forward(dst: *mut u8, src: *const u8, n: usize) {
    // SAFETY: n > 64; every block starts at i with i + 64 < n, and the tail
    // is `n - 64..n`; a block's store `dst + i..dst + i + 64` lies below the
    // source of every later block (`dst + i < src + i` or disjoint).
    unsafe {
        let (t0, t1) = (ld(src.add(n - 64)), ld(src.add(n - 48)));
        let (t2, t3) = (ld(src.add(n - 32)), ld(src.add(n - 16)));
        let mut i = 0;
        while i + 64 < n {
            let (a, b) = (ld(src.add(i)), ld(src.add(i + 16)));
            let (c, d) = (ld(src.add(i + 32)), ld(src.add(i + 48)));
            st(dst.add(i), a);
            st(dst.add(i + 16), b);
            st(dst.add(i + 32), c);
            st(dst.add(i + 48), d);
            i += 64;
        }
        st(dst.add(n - 64), t0);
        st(dst.add(n - 48), t1);
        st(dst.add(n - 32), t2);
        st(dst.add(n - 16), t3);
    }
}

/// n > 64, and `dst` is inside `src + 1..src + n`: 64-byte blocks
/// downwards from the end. The first 64 bytes are loaded first and stored
/// last (the lowest block may overlap them).
#[inline(always)]
/// Safety: n > 64; `src` readable and `dst` writable for `n` bytes; `dst` inside `src + 1..src + n`.
unsafe fn backward(dst: *mut u8, src: *const u8, n: usize) {
    // SAFETY: n > 64; every block is `end - 64..end` with 64 < end <= n;
    // a block's store `dst + end - 64..dst + end` lies above the source of
    // every later (lower) block, which ends at `src + end - 64`.
    unsafe {
        let (h0, h1, h2, h3) = (ld(src), ld(src.add(16)), ld(src.add(32)), ld(src.add(48)));
        let mut end = n;
        while end > 64 {
            let i = end - 64;
            let (a, b) = (ld(src.add(i)), ld(src.add(i + 16)));
            let (c, d) = (ld(src.add(i + 32)), ld(src.add(i + 48)));
            st(dst.add(i), a);
            st(dst.add(i + 16), b);
            st(dst.add(i + 32), c);
            st(dst.add(i + 48), d);
            end = i;
        }
        st(dst, h0);
        st(dst.add(16), h1);
        st(dst.add(32), h2);
        st(dst.add(48), h3);
    }
}

/// Set `n` bytes at `dst` to `c` (C's `memset`).
///
/// # Safety
/// `dst` must be valid for writes of `n` bytes.
#[inline(always)]
pub unsafe fn fill(dst: *mut u8, c: u8, n: usize) {
    let v = 0x0101_0101_0101_0101u64 * c as u64;
    // SAFETY: each store is within `dst..dst + n`, which the
    // caller guarantees writable; the size checks bound the offsets.
    unsafe {
        if n <= 16 {
            if n >= 8 {
                dst.cast::<u64>().write_unaligned(v);
                dst.add(n - 8).cast::<u64>().write_unaligned(v);
            } else if n >= 4 {
                dst.cast::<u32>().write_unaligned(v as u32);
                dst.add(n - 4).cast::<u32>().write_unaligned(v as u32);
            } else if n >= 2 {
                dst.cast::<u16>().write_unaligned(v as u16);
                dst.add(n - 2).cast::<u16>().write_unaligned(v as u16);
            } else if n == 1 {
                *dst = c;
            }
            return;
        }
        if n >= LARGE {
            // The direction flag is clear (the ABI, and `asm!`'s contract).
            asm!(
                "rep stosb",
                inout("rcx") n => _,
                inout("rdi") dst => _,
                in("al") c,
                options(nostack, preserves_flags),
            );
            return;
        }
        let x = _mm_set1_epi8(c as i8);
        if n <= 32 {
            st(dst, x);
            st(dst.add(n - 16), x);
            return;
        }
        let mut i = 0;
        while i + 32 < n {
            st(dst.add(i), x);
            st(dst.add(i + 16), x);
            i += 32;
        }
        st(dst.add(n - 32), x);
        st(dst.add(n - 16), x);
    }
}

/// The sign of the first difference: `a[i] - b[i]` at the first `i` where
/// they differ (as unsigned bytes), 0 if none (C's `memcmp`).
///
/// # Safety
/// `a` and `b` must be valid for reads of `n` bytes.
#[inline(always)]
pub unsafe fn compare(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: each load is within `a..a + n` or `b..b + n`,
    // which the caller guarantees readable; the size checks bound them.
    unsafe {
        if n >= 16 {
            let mut i = 0;
            while i + 16 <= n {
                let m = eq_mask(a.add(i), b.add(i));
                if m != 0xffff {
                    return diff_at(a.add(i), b.add(i), m);
                }
                i += 16;
            }
            if i < n {
                // The last 16 bytes; those before `i` are equal, so the
                // first difference in them is the first overall.
                let m = eq_mask(a.add(n - 16), b.add(n - 16));
                if m != 0xffff {
                    return diff_at(a.add(n - 16), b.add(n - 16), m);
                }
            }
            return 0;
        }
        if n >= 8 {
            // Big-endian, so integer order is byte order.
            let x = a.cast::<u64>().read_unaligned().swap_bytes();
            let y = b.cast::<u64>().read_unaligned().swap_bytes();
            if x != y {
                return sign(x, y);
            }
            let x = a.add(n - 8).cast::<u64>().read_unaligned().swap_bytes();
            let y = b.add(n - 8).cast::<u64>().read_unaligned().swap_bytes();
            return sign(x, y);
        }
        if n >= 4 {
            // The first and the last 4 bytes (overlapping below 8) as one
            // big-endian number: the overlap is compared in the high half
            // first, so the order is the bytes' order.
            let x = (a.cast::<u32>().read_unaligned().swap_bytes() as u64) << 32
                | a.add(n - 4).cast::<u32>().read_unaligned().swap_bytes() as u64;
            let y = (b.cast::<u32>().read_unaligned().swap_bytes() as u64) << 32
                | b.add(n - 4).cast::<u32>().read_unaligned().swap_bytes() as u64;
            return sign(x, y);
        }
        if n == 0 {
            return 0;
        }
        // 1 to 3 bytes as (first, middle, last): (a0, a0, a0), (a0, a1, a1)
        // or (a0, a1, a2), each in the bytes' order.
        let x = (*a as i32) << 16 | (*a.add(n / 2) as i32) << 8 | *a.add(n - 1) as i32;
        let y = (*b as i32) << 16 | (*b.add(n / 2) as i32) << 8 | *b.add(n - 1) as i32;
        x - y
    }
}

/// 0 if the `n` bytes at `a` and `b` are equal, nonzero if not (`bcmp`).
///
/// # Safety
/// `a` and `b` must be valid for reads of `n` bytes.
#[inline(always)]
pub unsafe fn equal(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: each load is within `a..a + n` or `b..b + n`,
    // which the caller guarantees readable; the size checks bound them.
    unsafe {
        if n >= 16 {
            let mut i = 0;
            while i + 16 <= n {
                if eq_mask(a.add(i), b.add(i)) != 0xffff {
                    return 1;
                }
                i += 16;
            }
            return (i < n && eq_mask(a.add(n - 16), b.add(n - 16)) != 0xffff) as i32;
        }
        if n >= 8 {
            let x = a.cast::<u64>().read_unaligned() ^ b.cast::<u64>().read_unaligned();
            let y = a.add(n - 8).cast::<u64>().read_unaligned()
                ^ b.add(n - 8).cast::<u64>().read_unaligned();
            return (x | y != 0) as i32;
        }
        if n >= 4 {
            let x = a.cast::<u32>().read_unaligned() ^ b.cast::<u32>().read_unaligned();
            let y = a.add(n - 4).cast::<u32>().read_unaligned()
                ^ b.add(n - 4).cast::<u32>().read_unaligned();
            return (x | y != 0) as i32;
        }
        if n >= 2 {
            let x = a.cast::<u16>().read_unaligned() ^ b.cast::<u16>().read_unaligned();
            let y = a.add(n - 2).cast::<u16>().read_unaligned()
                ^ b.add(n - 2).cast::<u16>().read_unaligned();
            return (x | y != 0) as i32;
        }
        (n == 1 && *a != *b) as i32
    }
}

/// Bit i set where byte i of the 16 at `a` and `b` is equal.
#[inline(always)]
/// Safety: 16 bytes are readable at `a` and at `b`.
unsafe fn eq_mask(a: *const u8, b: *const u8) -> u32 {
    // SAFETY: the caller guarantees 16 readable bytes at each.
    unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(ld(a), ld(b))) as u32 }
}

/// The difference of the first unequal bytes of a 16-byte block whose
/// equality mask `m` is not all ones.
#[inline(always)]
/// Safety: 16 bytes are readable at `a` and at `b`; `m` is not all ones.
unsafe fn diff_at(a: *const u8, b: *const u8, m: u32) -> i32 {
    let i = (!m & 0xffff).trailing_zeros() as usize;
    // SAFETY: i < 16 (some bit of the low 16 is clear), within the block.
    unsafe { *a.add(i) as i32 - *b.add(i) as i32 }
}

#[inline(always)]
fn sign(x: u64, y: u64) -> i32 {
    (x > y) as i32 - (x < y) as i32
}
