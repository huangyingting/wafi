//! `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp` for the static (musl)
//! release, in place of musl's (docs/performance/tuning.md §28).
//!
//! musl's x86-64 `memcpy` and `memset` are `rep movsq`/`rep stosq` with
//! byte-wise `movsb`/`stosb` heads and tails, which take tens of cycles to
//! start, and its `memcmp` is a byte loop in C; the gateway's copies and
//! comparisons are mostly tens to hundreds of bytes (Rust's slice `==`
//! calls `bcmp`). Here, on x86-64 with SSE2 (the architecture's baseline:
//! no CPU check):
//! - up to 128 bytes: overlapping loads and stores, every load before any
//!   store, so one code path serves any overlap;
//! - above: 64-byte blocks, the block that would be clobbered loaded first;
//! - from [`x86_64::LARGE`] bytes: `rep movsb`/`rep stosb` when the
//!   regions are disjoint.
//!
//! `memcpy` is `memmove` (as glibc's x86-64 `memcpy` is): a caller that
//! passes overlapping regions gets a correct move, not corruption.
//! No load or store touches a byte outside the regions given.
//!
//! On aarch64 the release keeps musl's: its `memcpy` and `memset` are
//! optimised assembly there, and a word-wise `memcmp` measured no gain
//! (§28), so the crate has no aarch64 code and exports nothing there.
//!
//! The symbols are defined only when the target's C library is musl
//! (`target_env = "musl"`); everywhere the functions are callable under
//! their Rust names ([`copy`], [`fill`], [`compare`], [`equal`]) for the
//! tests, the fuzz target and the benchmarks. A binary that wants them
//! names the crate (`use wafi_mem as _;`), and its linker then takes these
//! definitions ahead of libc's.
//!
//! `#![no_builtins]`: LLVM must not turn the loops here into calls to the
//! functions they implement.

#![no_std]
#![no_builtins]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::{compare, copy, equal, fill};

/// The C symbols, for static musl binaries.
#[cfg(all(target_env = "musl", target_arch = "x86_64"))]
pub mod export {
    use core::ffi::{c_int, c_void};

    /// # Safety
    /// C's `memcpy`: `src` readable and `dst` writable for `n` bytes.
    /// Overlapping regions are moved correctly (as by `memmove`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        // SAFETY: the caller's contract is `copy`'s.
        unsafe { crate::copy(dst.cast(), src.cast(), n) };
        dst
    }

    /// # Safety
    /// C's `memmove`: `src` readable and `dst` writable for `n` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memmove(
        dst: *mut c_void,
        src: *const c_void,
        n: usize,
    ) -> *mut c_void {
        // SAFETY: the caller's contract is `copy`'s.
        unsafe { crate::copy(dst.cast(), src.cast(), n) };
        dst
    }

    /// # Safety
    /// C's `memset`: `dst` writable for `n` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memset(dst: *mut c_void, c: c_int, n: usize) -> *mut c_void {
        // SAFETY: the caller's contract is `fill`'s; C converts `c` to
        // `unsigned char`.
        unsafe { crate::fill(dst.cast(), c as u8, n) };
        dst
    }

    /// # Safety
    /// C's `memcmp`: `a` and `b` readable for `n` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
        // SAFETY: the caller's contract is `compare`'s.
        unsafe { crate::compare(a.cast(), b.cast(), n) }
    }

    /// # Safety
    /// `bcmp`: `a` and `b` readable for `n` bytes; 0 when equal.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
        // SAFETY: the caller's contract is `equal`'s.
        unsafe { crate::equal(a.cast(), b.cast(), n) }
    }
}

/// Whether the binary's `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp`
/// are this crate's: the addresses the C names resolve to, declared in the
/// crate that expands the macro (the binary's own code, not this crate's),
/// against these functions'. The gateway binaries answer it (`mem-check`),
/// and scripts/release/package-gateway.sh asks the stripped release binaries.
/// Always false where the crate defines no symbols (glibc builds).
#[macro_export]
macro_rules! c_symbols_are_ours {
    () => {{
        #[cfg(all(target_env = "musl", target_arch = "x86_64"))]
        let ours = {
            unsafe extern "C" {
                fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
                fn memmove(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
                fn memset(d: *mut u8, c: i32, n: usize) -> *mut u8;
                fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
                fn bcmp(a: *const u8, b: *const u8, n: usize) -> i32;
            }
            $crate::resolved_to_ours(::core::hint::black_box([
                memcpy as *const () as usize,
                memmove as *const () as usize,
                memset as *const () as usize,
                memcmp as *const () as usize,
                bcmp as *const () as usize,
            ]))
        };
        #[cfg(not(all(target_env = "musl", target_arch = "x86_64")))]
        let ours = false;
        ours
    }};
}

/// [`c_symbols_are_ours!`]'s comparison: `resolved` are the addresses of
/// `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp` as the binary's
/// linker resolved them.
pub fn resolved_to_ours(resolved: [usize; 5]) -> bool {
    #[cfg(all(target_env = "musl", target_arch = "x86_64"))]
    {
        resolved
            == [
                export::memcpy as *const () as usize,
                export::memmove as *const () as usize,
                export::memset as *const () as usize,
                export::memcmp as *const () as usize,
                export::bcmp as *const () as usize,
            ]
    }
    #[cfg(not(all(target_env = "musl", target_arch = "x86_64")))]
    {
        let _ = resolved;
        false
    }
}
