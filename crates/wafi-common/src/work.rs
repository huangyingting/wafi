//! How much work a path does on its input, for the tests and fuzz targets of
//! the code that takes untrusted data in pieces: it must stay in proportion
//! to the input, however the input is cut (docs/development/testing.md,
//! "Work stays linear").
//!
//! Two things are counted, both for the calling thread only: the bytes
//! allocated (a buffer copied to grow it, or a copy made per piece, shows
//! here) and the CPU time (a buffer scanned or moved again with every piece
//! allocates nothing and shows only here). A test binary installs the
//! counter:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOCATOR: wafi_common::work::CountingAllocator = wafi_common::work::CountingAllocator;
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::time::Duration;

/// The system allocator, counting what each thread asks it for.
pub struct CountingAllocator;

thread_local! {
    static ALLOCATED: Cell<u64> = const { Cell::new(0) };
}

fn count(bytes: usize) {
    let _ = ALLOCATED.try_with(|total| total.set(total.get() + bytes as u64));
}

// SAFETY: every operation delegates unchanged to the system allocator; the
// thread-local counter neither allocates nor looks at the memory.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(size);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Bytes this thread has asked [`CountingAllocator`] for; always 0 without it.
pub fn allocated() -> u64 {
    ALLOCATED.get()
}

/// CPU time this thread has used.
fn cpu_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid, writable timespec.
    unsafe {
        libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time);
    }
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// What one run cost.
#[derive(Clone, Copy, Debug)]
pub struct Work {
    pub allocated: u64,
    pub cpu: Duration,
}

/// The cost of `run` on this thread. Async work counts if it runs here (a
/// current-thread runtime).
pub fn measure(run: impl FnOnce()) -> Work {
    let (allocated_before, cpu_before) = (allocated(), cpu_time());
    run();
    Work {
        allocated: allocated() - allocated_before,
        cpu: cpu_time().saturating_sub(cpu_before),
    }
}

/// The input is this many times larger in the second measurement: linear
/// work grows as much, quadratic work this much again.
const SCALE: usize = 16;

/// Allowances over proportional growth.
const ALLOCATION_SLACK: u64 = 2;
const CPU_SLACK: u32 = 3;
/// What pieces may cost over one piece: a factor, and a fixed cost a piece.
const SPLIT_ALLOCATION: u64 = 4;
const SPLIT_CPU: u32 = 8;
const PER_PIECE_BYTES: u64 = 1024;
const PER_PIECE_CPU: Duration = Duration::from_micros(5);
/// Below these, a difference is noise.
const ALLOCATION_FLOOR: u64 = 64 * 1024;
const CPU_FLOOR: Duration = Duration::from_millis(20);

/// Further runs [`assert_split_confirmed`] takes of one over the allowance.
const CONFIRM_RUNS: u32 = 4;

fn least(a: Work, b: Work) -> Work {
    Work {
        allocated: a.allocated.min(b.allocated),
        cpu: a.cpu.min(b.cpu),
    }
}

/// The least of three runs: the CPU time of a run varies, what it must do
/// does not.
fn best(run: &mut impl FnMut()) -> Work {
    let mut work = measure(&mut *run);
    for _ in 0..2 {
        work = least(work, measure(&mut *run));
    }
    work
}

/// Fails unless the work of `feed(data, piece)` (take `data` in pieces of
/// `piece` bytes, from a fresh state) stays linear: 16 times the input costs
/// about 16 times as much, and pieces of `piece` bytes cost a bounded multiple
/// of one piece. `input(n)` builds about `n` bytes of one shape; `n` is the
/// smaller size, so `16 * n` must be within the path's limits.
///
/// # Panics
///
/// When the work grows faster, or [`CountingAllocator`] is not installed.
pub fn assert_linear(
    what: &str,
    n: usize,
    piece: usize,
    input: impl Fn(usize) -> Vec<u8>,
    mut feed: impl FnMut(&[u8], usize),
) {
    let probe = measure(|| drop(black_box(vec![1u8; 100])));
    assert!(
        probe.allocated >= 100,
        "{what}: wafi_common::work::CountingAllocator is not the global allocator"
    );
    let (small, large) = (input(n), input(n * SCALE));
    let grown = (large.len() / small.len().max(1)).max(1) as u64;
    let mut at = |data: &[u8], piece: usize| best(&mut || feed(data, piece));
    let mut check = |delivery: &str, piece: usize| {
        let (a, b) = (at(&small, piece), at(&large, piece));
        assert!(
            b.allocated <= a.allocated * grown * ALLOCATION_SLACK + ALLOCATION_FLOOR,
            "{what}, {delivery}: {grown} times the input allocates {} bytes, {} for one",
            b.allocated,
            a.allocated
        );
        assert!(
            b.cpu <= a.cpu * grown as u32 * CPU_SLACK + CPU_FLOOR,
            "{what}, {delivery}: {grown} times the input takes {:?}, {:?} for one",
            b.cpu,
            a.cpu
        );
        b
    };
    let whole = check("in one piece", usize::MAX);
    let split = check("in pieces", piece);
    assert_split(what, large.len(), piece, whole, split);
}

/// Fails unless `split`, the work of `len` bytes in pieces of `piece`, is a
/// bounded multiple of `whole`, their work in one piece.
///
/// # Panics
///
/// When it is not.
pub fn assert_split(what: &str, len: usize, piece: usize, whole: Work, split: Work) {
    let pieces = len.div_ceil(piece.max(1)) as u64;
    let allowed = split_allowance(pieces, whole);
    assert!(
        split.allocated <= allowed.allocated,
        "{what}: {len} bytes in {pieces} pieces allocate {} bytes, {} in one piece",
        split.allocated,
        whole.allocated
    );
    assert!(
        split.cpu <= allowed.cpu,
        "{what}: {len} bytes in {pieces} pieces take {:?}, {:?} in one piece",
        split.cpu,
        whole.cpu
    );
}

/// What `pieces` pieces may cost where one piece costs `whole`.
fn split_allowance(pieces: u64, whole: Work) -> Work {
    Work {
        allocated: whole.allocated * SPLIT_ALLOCATION + pieces * PER_PIECE_BYTES + ALLOCATION_FLOOR,
        cpu: whole.cpu * SPLIT_CPU + PER_PIECE_CPU * pieces as u32 + CPU_FLOOR,
    }
}

/// [`assert_split`] for a fuzz target: `run` measures the work in one piece
/// and in pieces, each from a fresh state. The CPU time of one run includes
/// whatever pauses fell into it (a sanitizer's, mostly), so a run over the
/// allowance is taken again and the least of each counts: work that grows
/// with the pieces stays over.
///
/// # Panics
///
/// When every run is over.
pub fn assert_split_confirmed(
    what: &str,
    len: usize,
    piece: usize,
    mut run: impl FnMut() -> (Work, Work),
) {
    let pieces = len.div_ceil(piece.max(1)) as u64;
    let (mut whole, mut split) = run();
    for _ in 0..CONFIRM_RUNS {
        let allowed = split_allowance(pieces, whole);
        if split.allocated <= allowed.allocated && split.cpu <= allowed.cpu {
            return;
        }
        let (again_whole, again_split) = run();
        whole = least(whole, again_whole);
        split = least(split, again_split);
    }
    assert_split(what, len, piece, whole, split);
}

/// Fails unless a table keyed by what clients send keeps at most `capacity`
/// entries: `insert(i)` adds the `i`th key, `len` counts the entries. Ten
/// times the capacity (and no fewer than 1000 keys more) are inserted.
///
/// # Panics
///
/// When the table holds more, during the flood or after.
pub fn assert_bounded(
    what: &str,
    capacity: usize,
    mut insert: impl FnMut(u64),
    len: impl Fn() -> usize,
) {
    let keys = (capacity * 10).max(capacity + 1000) as u64;
    for i in 0..keys {
        insert(i);
        if i % 97 == 0 || i + 1 == keys {
            let held = len();
            assert!(
                held <= capacity,
                "{what}: {held} entries after {} keys, capacity {capacity}",
                i + 1
            );
        }
    }
}

#[cfg(test)]
mod tests;
