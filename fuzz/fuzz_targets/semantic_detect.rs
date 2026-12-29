//! Multi-language semantic detection engine (`wafi_semantic::Engine` with
//! bounded decoding) on arbitrary bytes. Asserts no panic, no hang, and that:
//! - every direct finding's span lies within the input,
//! - every prefilter accepts any input for which its analyser produces a finding,
//! - `detect` and `detect_with_profile` produce identical findings,
//! - `decode_variants` and `decode_variants_with_profile` produce identical variants,
//! - `Engine::detect` and `Engine::analyze` agree on presence and max tier.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_semantic::decode::{DecodeConfig, decode_variants, decode_variants_with_profile};
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{Config, Engine, Language, analyser};

fuzz_target!(|data: &[u8]| {
    let profile = ByteProfile::of(data);
    for &lang in &Language::ALL {
        let a = analyser(lang);
        let direct = a.detect(data);
        let with_prof = a.detect_with_profile(data, &profile);
        assert_eq!(
            direct, with_prof,
            "detect vs detect_with_profile mismatch for {lang:?}"
        );
        if let Some(finding) = direct {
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

    let dcfg = DecodeConfig::default();
    let d1 = decode_variants(data, &dcfg);
    let d2 = decode_variants_with_profile(data, &profile, &dcfg);
    assert_eq!(d1.variants, d2.variants);

    let engine = Engine::new(
        Config::default()
            .with_decode()
            .with_ssrf_oast_domains(["interact.sh", "oastify.com"]),
    );
    let best = engine.detect(data);
    let all = engine.analyze(data);
    let max_all = all.iter().map(|d| d.finding.tier).max();
    let best_tier = best.as_ref().map(|d| d.finding.tier);
    assert_eq!(
        best_tier, max_all,
        "Engine::detect vs Engine::analyze max tier mismatch"
    );
});
