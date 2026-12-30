//! Pure-Rust explicit-stack GraphQL lexer/AST anti-DoS parser (`wafi_inspect::graphql`, #151).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_inspect::graphql::{GraphQlConfig, inspect_document, inspect_http_request};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 32 * 1024 {
        return;
    }
    let cfg = GraphQlConfig::default();
    let _ = inspect_http_request("POST", "", Some("application/json"), data, &cfg);
    let _ = inspect_http_request("POST", "", Some("application/graphql"), data, &cfg);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = inspect_document(s, None, None, &cfg);
        let _ = inspect_http_request("GET", s, None, b"", &cfg);
    }
});
