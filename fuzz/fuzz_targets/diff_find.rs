//! Differential: wafi_common::find against memchr 2.8.4, the comparison
//! tools/compare's tests make (tools/compare/src/diff/find.rs). A
//! difference panics, with what each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = wafi_compare::diff::find::compare(data) {
        panic!("{why}");
    }
});
