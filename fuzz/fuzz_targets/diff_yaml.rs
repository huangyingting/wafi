//! Differential: wafi_common::yaml against serde_yaml 0.9.34 on what both
//! read (tools/compare/src/diff, where the deliberate differences are). A
//! different value that is not one of those panics, with what each side
//! gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    if let Err(why) = wafi_compare::diff::yaml::compare_values(text) {
        panic!("{why}");
    }
});
