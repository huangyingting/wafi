//! `wafi_common::zstd` on hostile frames: it never panics, the output
//! stays within the bound asked for, and it agrees with libzstd (zstd
//! 0.14.4) as tools/compare's tests check (tools/compare/src/diff/zstd.rs).
//! The first byte picks the window cap (1 KiB, 128 KiB, 8 MiB or 128 MiB);
//! the rest is the input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::zstd::{Limits, decode_all};

fuzz_target!(|data: &[u8]| {
    let Some((&pick, input)) = data.split_first() else {
        return;
    };
    let wlog = [10, 17, 23, 27][usize::from(pick & 3)];
    let limits = Limits {
        max_window: 1 << wlog,
    };
    let max = usize::from(pick >> 2) << 10;
    if let Ok(out) = decode_all(input, limits, max) {
        assert!(out.len() <= max);
    }
    if let Err(why) = wafi_compare::diff::zstd::compare(input, wlog) {
        panic!("{why}");
    }
});
