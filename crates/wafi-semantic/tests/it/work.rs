//! The streaming response scanner's work stays linear in the body, however it
//! arrives (`wafi_common::work`).

use std::hint::black_box;

use wafi_common::work::{CountingAllocator, assert_linear};
use wafi_semantic::response::{ResponseConfig, ResponseScanner};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn the_streaming_response_scanner() {
    let cfg = ResponseConfig {
        max_scan_bytes: 4 << 20,
        ..ResponseConfig::default()
    };
    // Openings of the signatures it looks for, none completed.
    let text = |n: usize| b"<p>at java. Traceback -----BEGIN postgres:// \n".repeat(n / 46);
    assert_linear("a response body", 32 * 1024, 64, text, |data, piece| {
        let mut scanner = ResponseScanner::new(&cfg, 500, b"text/html", None).expect("inspected");
        let mut findings = Vec::new();
        for part in data.chunks(piece) {
            scanner.feed(part, &mut findings);
        }
        scanner.finish(&mut findings);
        black_box(findings);
    });
}
