//! Multi-language semantic detection engine (`wafi_semantic::Engine` with
//! bounded decoding) on arbitrary bytes. Asserts no panic, no hang, and that
//! every direct finding's span lies within the input and every prefilter
//! accepts any input for which its analyser produces a finding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{Config, Engine, Language, analyser};

fuzz_target!(|data: &[u8]| {
    let profile = ByteProfile::of(data);
    for &lang in &Language::ALL {
        let a = analyser(lang);
        if let Some(finding) = a.detect(data) {
            assert!(finding.span.start <= finding.span.end);
            assert!(finding.span.end <= data.len());
            if !finding.is_over_budget() {
                assert!(
                    a.maybe_matches(&profile),
                    "prefilter rejected positive finding for {lang:?}"
                );
            }
        }
    }

    let engine = Engine::new(Config::default().with_decode());
    let _ = engine.analyze(data);
});
