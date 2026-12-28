//! The SQL injection analyser (wafi-semantic's `sql::detect`) on any bytes.
//! No panic, no hang; a finding's span lies within the input.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(finding) = wafi_semantic::sql::detect(data) {
        assert!(finding.span.start <= finding.span.end);
        assert!(finding.span.end <= data.len());
    }
});
