//! The functions against reference byte loops: every size to 1 KiB and
//! sampled sizes to 64 KiB, every alignment of source and destination
//! modulo 64, moves overlapping both ways at every distance to 128 and
//! sampled beyond, the first difference of a comparison at every position
//! with either sign, every byte value of a fill, and no access outside the
//! regions (guard pages). Release builds run the dense sets; debug builds
//! and Miri sparser ones.

// The reference loops must stay loops: LLVM would otherwise turn them into
// calls to the very functions under test (on musl, ours).
#![no_builtins]
#![cfg(target_arch = "x86_64")]

use wafi_mem::{compare, copy, equal, fill};

type Cmp = unsafe fn(*const u8, *const u8, usize) -> i32;

const DENSE: bool = !cfg!(debug_assertions) && !cfg!(miri);

/// Step through alignments 0..64: all of them in dense runs.
fn aligns() -> impl Iterator<Item = usize> {
    (0..64).step_by(if DENSE {
        1
    } else if cfg!(miri) {
        31
    } else {
        7
    })
}

/// Every size to 1 KiB, then sampled sizes to 64 KiB (both sides of each
/// power of two and of the `rep` threshold).
fn sizes() -> Vec<usize> {
    let top = if cfg!(miri) { 140 } else { 1024 };
    let mut v: Vec<usize> = (0..=top).collect();
    if cfg!(miri) {
        return v;
    }
    let mut p = 2048;
    while p <= 65536 {
        for n in [
            p - 65,
            p - 64,
            p - 63,
            p - 17,
            p - 16,
            p - 1,
            p,
            p + 1,
            p + 15,
            p + 16,
            p + 63,
        ] {
            v.push(n);
        }
        p *= 2;
    }
    for n in [
        1025,
        1100,
        1535,
        1999,
        2000,
        2047 + 64,
        3000,
        5000,
        12345,
        40000,
    ] {
        v.push(n);
    }
    v
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = self.next() as u8;
        }
    }
}

fn same(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len());
    for i in 0..got.len() {
        if got[i] != want[i] {
            panic!(
                "{what}: byte {i}: got {:#04x}, want {:#04x}",
                got[i], want[i]
            );
        }
    }
}

/// A byte loop on purpose: `copy_from_slice` is the function under test.
#[allow(clippy::manual_memcpy)]
fn set(dst: &mut [u8], src: &[u8]) {
    for i in 0..dst.len() {
        dst[i] = src[i];
    }
}

const PAD: usize = 128;

#[test]
fn copy_disjoint() {
    let max = *sizes().iter().max().unwrap();
    let mut rng = Rng(1);
    let mut src = vec![0u8; max + 2 * PAD];
    rng.fill(&mut src);
    let mut dst = vec![0u8; max + 2 * PAD];
    rng.fill(&mut dst);
    let mut want = vec![0u8; dst.len()];
    set(&mut want, &dst);
    for n in sizes() {
        // Large sizes at a sample of alignments.
        let (sa, da): (Vec<usize>, Vec<usize>) = if n <= 1024 {
            (aligns().collect(), aligns().collect())
        } else {
            ((0..64).step_by(13).collect(), (0..64).step_by(11).collect())
        };
        for &s in &sa {
            for &d in &da {
                let (s, d) = (PAD / 2 + s, PAD / 2 + d);
                // SAFETY: both ranges lie within their buffers.
                unsafe { copy(dst.as_mut_ptr().add(d), src.as_ptr().add(s), n) };
                set(&mut want[d..d + n], &src[s..s + n]);
                // The copy and the bytes around it.
                let w = d - PAD / 2..d + n + PAD / 2;
                same(
                    &dst[w.clone()],
                    &want[w.clone()],
                    &format!("copy n={n} s={s} d={d}"),
                );
                // Back to the background for the next case.
                rng.fill(&mut want[d..d + n]);
                set(&mut dst[d..d + n], &want[d..d + n]);
            }
        }
    }
}

#[test]
fn move_overlapping() {
    let max = *sizes().iter().max().unwrap();
    let mut rng = Rng(2);
    // Source in the middle, destinations up to max + PAD either side.
    let len = 3 * max + 4 * PAD + 64;
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf);
    let mut want = vec![0u8; len];
    set(&mut want, &buf);
    let mut tmp = vec![0u8; max];
    for n in sizes() {
        // Every distance to 128 both ways, then samples to beyond n.
        let mut dists: Vec<isize> = (-128..=128).collect();
        if cfg!(miri) {
            dists.retain(|d| d % 31 == 0 || d.abs() <= 2);
        } else if !DENSE {
            dists.retain(|d| d % 5 == 0 || d.abs() <= 17);
        }
        let n_ = n as isize;
        for d in [192, 255, 256, 257, n_ / 2, n_ - 1, n_, n_ + 1] {
            dists.push(d);
            dists.push(-d);
        }
        let base_aligns: &[usize] = if cfg!(miri) {
            &[0, 33]
        } else {
            &[0, 1, 15, 33]
        };
        for &base_align in base_aligns {
            for &dist in &dists {
                if dist.unsigned_abs() > max + PAD {
                    continue;
                }
                let s = max + 2 * PAD + base_align;
                let d = (s as isize + dist) as usize;
                // SAFETY: s + n and d + n are within the buffer (d >= PAD).
                unsafe { copy(buf.as_mut_ptr().add(d), buf.as_ptr().add(s), n) };
                set(&mut tmp[..n], &want[s..s + n]);
                set(&mut want[d..d + n], &tmp[..n]);
                let lo = s.min(d) - PAD / 2;
                let hi = s.max(d) + n + PAD / 2;
                same(
                    &buf[lo..hi],
                    &want[lo..hi],
                    &format!("move n={n} dist={dist} align={base_align}"),
                );
                // Fresh bytes for the next case: repeated moves within one
                // region would make it repetitive, and a misplaced byte
                // could then hold the value expected.
                rng.fill(&mut want[lo..hi]);
                set(&mut buf[lo..hi], &want[lo..hi]);
            }
        }
    }
}

#[test]
fn fill_every_value() {
    let max = *sizes().iter().max().unwrap();
    let mut rng = Rng(3);
    let mut dst = vec![0u8; max + 2 * PAD];
    rng.fill(&mut dst);
    let mut want = vec![0u8; dst.len()];
    set(&mut want, &dst);
    for n in sizes() {
        let every = n <= 72 || [127, 128, 129, 255, 256, 2047, 2048, 2049].contains(&n);
        let values: Vec<u8> = if every && DENSE {
            (0..=255).collect()
        } else {
            vec![0, 0xff, 0x80, (n * 7) as u8]
        };
        for c in values {
            for d in aligns().filter(|a| DENSE && n <= 1024 || a % 9 == 0) {
                let d = PAD / 2 + d;
                // SAFETY: the range lies within the buffer.
                unsafe { fill(dst.as_mut_ptr().add(d), c, n) };
                for b in &mut want[d..d + n] {
                    *b = c;
                }
                let w = d - PAD / 2..d + n + PAD / 2;
                same(
                    &dst[w.clone()],
                    &want[w.clone()],
                    &format!("fill n={n} c={c} d={d}"),
                );
                rng.fill(&mut want[d..d + n]);
                set(&mut dst[d..d + n], &want[d..d + n]);
            }
        }
    }
}

fn ref_compare(a: &[u8], b: &[u8]) -> i32 {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return a[i] as i32 - b[i] as i32;
        }
    }
    0
}

#[test]
fn compare_first_difference() {
    first_difference(compare, equal);
}

fn first_difference(compare: Cmp, equal: Cmp) {
    let max = *sizes().iter().max().unwrap();
    let mut rng = Rng(4);
    let mut a = vec![0u8; max + PAD];
    rng.fill(&mut a);
    let mut b = vec![0u8; max + PAD];
    // Pairs that differ in the high bit too, so a signed comparison fails.
    let pairs = [
        (0u8, 1u8),
        (0x7f, 0x80),
        (0, 0xff),
        (0x41, 0x61),
        (0xfe, 0xff),
    ];
    let offsets: &[(usize, usize)] = if DENSE {
        &[(0, 0), (1, 0), (0, 7), (13, 50), (63, 1)]
    } else {
        &[(0, 0), (13, 50)]
    };
    for n in sizes() {
        // Every position in dense runs up to 1 KiB; a sample beyond.
        let positions: Vec<usize> = if n <= 1024 && (DENSE || n <= 80) {
            (0..n).collect()
        } else {
            let mut p: Vec<usize> = (0..n).step_by(n / 37 + 1).collect();
            p.extend([
                n.saturating_sub(1),
                n.saturating_sub(16),
                n.saturating_sub(17),
            ]);
            p.retain(|&k| k < n);
            p
        };
        for &(oa, ob) in offsets {
            let (pa, pb) = (&a[oa..oa + n], ob);
            set(&mut b[ob..ob + n], pa);
            let (x, y) = (pa.as_ptr(), b[pb..].as_ptr());
            // SAFETY: n bytes are readable at both.
            unsafe {
                assert_eq!(compare(x, y, n), 0, "equal n={n}");
                assert_eq!(equal(x, y, n), 0, "equal n={n}");
            }
            for &k in &positions {
                let (lo, hi) = pairs[k % pairs.len()];
                let save_a = a[oa + k];
                let save_b = b[ob + k];
                for flip in [false, true] {
                    let (u, v) = if flip { (hi, lo) } else { (lo, hi) };
                    a[oa + k] = u;
                    b[ob + k] = v;
                    // A later difference of the other sign must not win.
                    let later = k + 1 + (k * 7) % 31;
                    let saved_later = (later < n).then(|| (a[oa + later], b[ob + later]));
                    if later < n {
                        a[oa + later] = v;
                        b[ob + later] = u;
                    }
                    let want = ref_compare(&a[oa..oa + n], &b[ob..ob + n]);
                    // SAFETY: n bytes are readable at both.
                    let (got, ne) = unsafe {
                        (
                            compare(a.as_ptr().add(oa), b.as_ptr().add(ob), n),
                            equal(a.as_ptr().add(oa), b.as_ptr().add(ob), n),
                        )
                    };
                    assert_eq!(
                        got.signum(),
                        want.signum(),
                        "compare n={n} k={k} oa={oa} ob={ob} flip={flip}: {got} vs {want}"
                    );
                    assert_ne!(ne, 0, "bcmp n={n} k={k}");
                    if let Some((sa, sb)) = saved_later {
                        a[oa + later] = sa;
                        b[ob + later] = sb;
                    }
                }
                a[oa + k] = save_a;
                b[ob + k] = save_b;
            }
        }
    }
}

/// Pages that fault on access around readable/writable ones, so a load or
/// store past either end of a region crashes the test.
#[cfg(all(target_os = "linux", not(miri)))]
mod guard {
    use super::*;

    pub struct Guarded {
        base: *mut u8,
        len: usize,
        pub page: usize,
    }

    impl Guarded {
        /// `pages` usable pages between two inaccessible ones.
        pub fn new(pages: usize) -> Self {
            // SAFETY: sysconf has no preconditions.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            let len = (pages + 2) * page;
            // SAFETY: an anonymous private mapping; the result is checked.
            let base = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(base, libc::MAP_FAILED);
            let base = base.cast::<u8>();
            // SAFETY: the middle pages of the mapping just made.
            let r = unsafe {
                libc::mprotect(
                    base.add(page).cast(),
                    pages * page,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            assert_eq!(r, 0);
            Guarded { base, len, page }
        }
        pub fn start(&self) -> *mut u8 {
            // SAFETY: within the mapping.
            unsafe { self.base.add(self.page) }
        }
        pub fn end(&self) -> *mut u8 {
            // SAFETY: within the mapping (the last guard page's start).
            unsafe { self.base.add(self.len - self.page) }
        }
    }

    impl Drop for Guarded {
        fn drop(&mut self) {
            // SAFETY: the mapping made in `new`.
            unsafe { libc::munmap(self.base.cast(), self.len) };
        }
    }

    #[test]
    fn no_access_outside_the_regions() {
        let (a, b) = (Guarded::new(4), Guarded::new(4));
        let top = 2 * a.page + 300;
        // SAFETY: for every call here, each region is `n` bytes from a usable page's
        // start or up to its end; n <= the usable size.
        unsafe {
            fill(a.start(), 0x5a, 4 * a.page);
            fill(b.start(), 0x5a, 4 * b.page);
            for n in 0..=top {
                for (d, s) in [
                    (b.start(), a.end().sub(n)),
                    (b.end().sub(n), a.start()),
                    (a.start(), a.end().sub(n)),
                ] {
                    copy(d, s, n);
                }
                fill(b.end().sub(n), 0x5a, n);
                fill(b.start(), 0x5a, n);
                compare_within(
                    &a,
                    &b,
                    n,
                    wafi_mem::x86_64::compare,
                    wafi_mem::x86_64::equal,
                );
                // Overlapping moves touching both ends of the usable pages.
                if n >= 1 {
                    let m = 4 * a.page - n;
                    copy(a.start(), a.start().add(n), m);
                    copy(a.start().add(n), a.start(), m);
                }
            }
        }
    }
}

/// Comparisons of `n` equal bytes (all of them read) at the ends of the
/// usable pages.
#[cfg(all(target_os = "linux", not(miri)))]
fn compare_within(a: &guard::Guarded, b: &guard::Guarded, n: usize, compare: Cmp, equal: Cmp) {
    // SAFETY: every region is `n` bytes from a usable page's start or up to
    // its end; n <= the usable size.
    unsafe {
        assert_eq!(compare(a.end().sub(n), b.end().sub(n), n), 0);
        assert_eq!(compare(a.start(), b.start(), n), 0);
        assert_eq!(compare(a.end().sub(n), b.start(), n), 0);
        assert_eq!(equal(a.end().sub(n), b.end().sub(n), n), 0);
        assert_eq!(equal(a.start(), b.start(), n), 0);
        assert_eq!(equal(a.start(), b.end().sub(n), n), 0);
    }
}

/// On musl the C symbols are ours: every copy in the process (and this
/// test binary) goes through them.
#[cfg(all(target_env = "musl", target_arch = "x86_64"))]
#[test]
fn c_symbols_are_ours() {
    use core::ffi::{c_int, c_void};
    unsafe extern "C" {
        fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
        fn memmove(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
        fn memset(d: *mut c_void, c: c_int, n: usize) -> *mut c_void;
        fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
        fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
    }
    use wafi_mem::export;
    assert!(wafi_mem::c_symbols_are_ours!());
    assert_eq!(
        memcpy as *const () as usize,
        export::memcpy as *const () as usize
    );
    assert_eq!(
        memmove as *const () as usize,
        export::memmove as *const () as usize
    );
    assert_eq!(
        memset as *const () as usize,
        export::memset as *const () as usize
    );
    assert_eq!(
        memcmp as *const () as usize,
        export::memcmp as *const () as usize
    );
    assert_eq!(
        bcmp as *const () as usize,
        export::bcmp as *const () as usize
    );
    // And through them, with their C contracts.
    let mut buf = [0u8; 300];
    let src: Vec<u8> = (0..300).map(|i| (i * 7) as u8).collect();
    // SAFETY: 300 bytes each.
    unsafe {
        assert_eq!(
            memcpy(buf.as_mut_ptr().cast(), src.as_ptr().cast(), 300),
            buf.as_mut_ptr().cast()
        );
        assert_eq!(memcmp(buf.as_ptr().cast(), src.as_ptr().cast(), 300), 0);
        assert_eq!(
            memset(buf.as_mut_ptr().cast(), 0x1ff, 10),
            buf.as_mut_ptr().cast()
        );
        assert_eq!(buf[9], 0xff);
        assert!(memcmp(buf.as_ptr().cast(), src.as_ptr().cast(), 300) > 0);
        assert_ne!(bcmp(buf.as_ptr().cast(), src.as_ptr().cast(), 300), 0);
        memmove(buf.as_mut_ptr().add(1).cast(), buf.as_ptr().cast(), 299);
        assert_eq!(buf[10], 0xff);
    }
}

/// Where the crate defines no C symbols, the check says so.
#[cfg(not(target_env = "musl"))]
#[test]
fn c_symbols_are_libc_s_elsewhere() {
    assert!(!wafi_mem::c_symbols_are_ours!());
}
