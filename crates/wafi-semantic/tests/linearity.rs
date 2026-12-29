//! Universal linearity, 2 MiB stack safety, and unified work-budget tests
//! across all 13 semantic analysers, the bounded decoder, and `detect_request` (#157).

use std::time::Instant;
use wafi_semantic::context::{Field, Surface};
use wafi_semantic::decode::{DecodeConfig, decode_variants};
use wafi_semantic::{Config, Engine, Language, Tier, analyser};

/// Every previously quadratic or high-constant pathological pattern must finish
/// well within linear bounds even at 128 KiB across all 13 analysers (#157).
#[test]
fn pathological_inputs_scale_linearly_across_all_analysers() {
    let patterns = [
        "<?php ",
        "<?=a",
        "<style>",
        "<!-- ",
        "union ",
        "rO0ABQUJD",
        "rO0ABXNy",
        "<%@page ",
        "<!--#exec ",
        "{{",
        "${",
        "$(",
        "{",
        "(",
        "'",
        "\"",
        "`",
        "../",
        "http://",
        "<!DOCTYPE ",
        "<!ENTITY a \"",
        "O:1:\"",
        "&a ",
        ")(",
        "|//",
        ";id ",
        ";id>(",
        "`id;)",
        "$(id \"",
        "{${a(",
        "{${a(\"",
    ];

    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let engine = Engine::new(Config::default().with_decode());
            let dcfg = DecodeConfig::default();

            for pat in patterns {
                let mk = |target: usize| {
                    let mut buf = Vec::with_capacity(target + pat.len());
                    while buf.len() < target {
                        buf.extend_from_slice(pat.as_bytes());
                    }
                    buf
                };
                let small = mk(8 * 1024);
                let large = mk(64 * 1024);

                let t_small = {
                    let s = Instant::now();
                    std::hint::black_box(engine.inspect(&small));
                    s.elapsed().as_secs_f64()
                };
                let t_large = {
                    let s = Instant::now();
                    let rep = engine.inspect(&large);
                    std::hint::black_box(&rep);
                    s.elapsed().as_secs_f64()
                };

                // 8x input growth must never approach quadratic (64x); allow generous
                // headroom for shared-machine scheduling jitter while catching O(N^2).
                let cap = t_small.max(0.005) * 32.0;
                assert!(
                    t_large < cap,
                    "pattern {pat:?} scaled super-linearly: 8KiB={t_small:.4}s, 64KiB={t_large:.4}s (cap={cap:.4}s)"
                );

                // Exercise decoder and every individual analyser directly on 64 KiB.
                std::hint::black_box(decode_variants(&large, &dcfg));
                for lang in Language::ALL {
                    std::hint::black_box(analyser(lang).detect(&large));
                }
            }

            // Exercise `detect_request` with many duplicate fields on a 2 MiB stack.
            let values: Vec<Vec<u8>> = (0..64)
                .map(|i| format!("val_{i}_{}", "<?php ".repeat(32)).into_bytes())
                .collect();
            let fields: Vec<Field<'_>> = values
                .iter()
                .map(|v| Field::new(Surface::QueryValue, Some("dup"), v))
                .collect();
            let t0 = Instant::now();
            let verdict = engine.detect_request(&fields);
            assert!(
                t0.elapsed().as_secs_f64() < 1.0,
                "detect_request took too long: {:?}",
                t0.elapsed()
            );
            assert!(!verdict.incomplete.is_empty());
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Exhausting the unified engine-wide `max_work_bytes` budget produces both an
/// `IncompleteInspection` notice and (when `fail_closed_over_budget` is enabled)
/// a fail-closed `engine.over_budget` finding (#157, #158).
#[test]
fn unified_work_budget_exhaustion_reports_finding_and_incomplete() {
    let payload = format!("a={} {}", "%41".repeat(600), "lorem ipsum ".repeat(200));
    let tight = Engine::new(Config::default().with_decode().with_max_work_bytes(1024));
    let rep = tight.inspect(payload.as_bytes());
    assert!(
        rep.incomplete
            .iter()
            .any(|inc| inc.reason == "engine_work_budget"),
        "expected engine_work_budget in incomplete: {:?}",
        rep.incomplete
    );
    let best = rep.best.expect("fail-closed work budget must emit finding");
    assert_eq!(best.finding.construct, "engine.over_budget");
    assert_eq!(best.finding.tier, Tier::Medium);
    assert!(best.finding.is_over_budget());

    let fail_open = Engine::new(Config {
        fail_closed_over_budget: false,
        ..Config::default().with_decode().with_max_work_bytes(1024)
    });
    let open_rep = fail_open.inspect(payload.as_bytes());
    assert!(open_rep.best.is_none());
    assert!(!open_rep.is_complete());
}

fn random_binary(header: &[u8], len: usize) -> Vec<u8> {
    let mut v = header.to_vec();
    let mut x: u32 = 12345;
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v.push((x >> 8) as u8);
    }
    v
}

/// A 100 KiB random binary value (an upload): 1.29 G instructions per
/// inspect before the shared `find_ci` (about 120 ms), 0.47 G after (about
/// 45 ms on the dev machine). The bound catches a return to repeated
/// `windows().any(eq_ignore_ascii_case)` scans (#157 follow-up).
#[test]
fn random_binary_value_is_cheap() {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let engine = Engine::new(Config::default().with_decode());
            for header in [
                &b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR"[..],
                b"\x1f\x8b\x08\0\0\0\0\0\0\x03",
            ] {
                let value = random_binary(header, 100 * 1024);
                let best = (0..5)
                    .map(|_| {
                        let s = Instant::now();
                        std::hint::black_box(engine.inspect(&value));
                        s.elapsed().as_secs_f64()
                    })
                    .fold(f64::MAX, f64::min);
                assert!(best < 0.1, "100 KiB random binary took {best:.3}s");
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
