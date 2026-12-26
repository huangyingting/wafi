//! Differential: IP network text against ipnet 2.12.3, the comparison
//! tools/compare's tests make (tools/compare/src/diff/ipnet.rs). A
//! difference panics, with what each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    if let Err(why) = wafi_compare::diff::ipnet::compare(text) {
        panic!("{why}");
    }
});
