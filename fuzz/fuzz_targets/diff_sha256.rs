//! Differential: SHA-256 against sha2 0.10.9, the comparison
//! tools/compare's tests make (tools/compare/src/diff/sha256.rs): the
//! input hashed whole and in pieces of a size its first byte gives.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let piece = data.first().map_or(1, |&b| usize::from(b) + 1);
    if let Err(why) = wafi_compare::diff::sha256::compare(data, piece) {
        panic!("{why}");
    }
});
