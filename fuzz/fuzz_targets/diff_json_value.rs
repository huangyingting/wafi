//! Differential: wafi_common::json (the LLM API's values) against
//! serde_json 1.0.157, the comparison tools/compare's tests make
//! (tools/compare/src/diff/json_value.rs). A difference panics, with what
//! each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = wafi_compare::diff::json_value::compare(data) {
        panic!("{why}");
    }
});
