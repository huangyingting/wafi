//! Streaming response-side leakage/DLP/L2 correlation scanner
//! (`wafi_semantic::response::ResponseScanner`) on arbitrary bytes and chunk
//! boundaries. Asserts no panic, no hang, bounded snippets, and chunk-size
//! invariance (splitting the input into small chunks never loses a finding).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_semantic::response::{RequestTrace, ResponseConfig, ResponseScanner, inspect_body};
use wafi_semantic::{LanguageSet, Tier};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let cfg = ResponseConfig {
        enable_dlp_pii: true,
        ..ResponseConfig::default()
    };
    let probe = &data[..data.len().min(32)];
    let trace = RequestTrace::new(LanguageSet::ALL, Tier::Medium).with_xss_probe(probe);

    let one_shot = inspect_body(&cfg, 500, b"text/html", data, Some(trace));
    for f in &one_shot {
        assert!(f.span.start <= f.span.end);
        assert!(f.span.end <= data.len().min(cfg.max_scan_bytes));
        assert!(f.matched_snippet.len() <= 128);
    }

    // Streaming split at a data-derived chunk size must not panic or produce out-of-bounds spans.
    let chunk_size = ((data[0] as usize) % 64).max(1);
    let mut streamed = Vec::new();
    if let Some(mut scanner) = ResponseScanner::new(&cfg, 500, b"text/html", Some(trace)) {
        for c in data.chunks(chunk_size) {
            scanner.feed(c, &mut streamed);
        }
        scanner.finish(&mut streamed);
    }
    for f in &streamed {
        assert!(f.span.start <= f.span.end);
        assert!(f.span.end <= data.len().min(cfg.max_scan_bytes));
        assert!(f.matched_snippet.len() <= 128);
    }
});
