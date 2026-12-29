//! Multi-language semantic detection engine (`wafi_semantic::Engine` with
//! bounded decoding) on arbitrary bytes. Asserts no panic, no hang, and that:
//! - every direct finding's span lies within the input across all 13 languages,
//! - every prefilter accepts any input for which its analyser produces a finding,
//! - `detect`, `detect_with_profile`, and `inspect_with_profile` agree,
//! - `decode_variants` and `decode_variants_with_profile` produce identical variants,
//! - `Engine::detect` and `Engine::inspect` agree on presence and max tier,
//! - every `DetailedFinding.matched_snippet` is bounded to `<= 128` bytes,
//! - `detect_request` is deterministic across repeated calls.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_semantic::context::{Field, Surface};
use wafi_semantic::decode::{DecodeConfig, decode_variants, decode_variants_with_profile};
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{Config, Engine, Language, analyser};

fuzz_target!(|data: &[u8]| {
    let profile = ByteProfile::of(data);
    for &lang in &Language::ALL {
        let a = analyser(lang);
        let direct = a.detect(data);
        let with_prof = a.detect_with_profile(data, &profile);
        let outcome = a.inspect_with_profile(data, &profile);
        assert_eq!(
            direct, with_prof,
            "detect vs detect_with_profile mismatch for {lang:?}"
        );
        assert_eq!(
            direct, outcome.finding,
            "detect vs inspect_with_profile mismatch for {lang:?}"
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
    assert_eq!(d1.over_budget, d2.over_budget);

    let engine = Engine::new(
        Config::default()
            .with_decode()
            .with_ssrf_oast_domains(["interact.sh", "oastify.com"]),
    );
    let best = engine.detect(data);
    let report = engine.inspect(data);
    let max_all = report.findings.iter().map(|d| d.finding.tier).max();
    let best_tier = best.as_ref().map(|d| d.finding.tier);
    assert_eq!(
        best_tier, max_all,
        "Engine::detect vs Engine::inspect max tier mismatch"
    );
    for d in &report.findings {
        assert!(d.matched_snippet.len() <= 128);
    }

    // Completeness & fake-magic invariant (#158, #159):
    // Prepending a fake `%PDF-1.4\n` header when `data` produced a raw finding
    // and begins with an explicit syntactic boundary (`'`, `"`, `;`, `<`, `{`, `|`)
    // must never silently clear a finding (valid PDF binary verification must reject fake magic).
    if let Some(ref b) = best
        && b.decode_path.is_empty()
        && data.len() <= 2048
        && matches!(data.first(), Some(b'\'' | b'"' | b';' | b'<' | b'{' | b'|'))
    {
        let mut padded = Vec::with_capacity(9 + data.len());
        padded.extend_from_slice(b"%PDF-1.4\n");
        padded.extend_from_slice(data);
        let pad_rep = engine.inspect(&padded);
        assert!(
            pad_rep.best.is_some() || !pad_rep.is_complete(),
            "fake %PDF-1.4\\n prefix silently cleared {:?} finding",
            b.finding.construct
        );
    }

    // Whole-request determinism (#165).
    if data.len() >= 4 {
        let mid = data.len() / 2;
        let fields = [
            Field::new(Surface::QueryValue, Some("a"), &data[..mid]),
            Field::new(Surface::FormField, Some("a"), &data[mid..]),
        ];
        let v1 = engine.detect_request(&fields);
        let v2 = engine.detect_request(&fields);
        assert_eq!(v1, v2);
    }
});
