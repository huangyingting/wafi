//! Pure-Rust explicit-stack GraphQL lexer/AST anti-DoS parser (`wafi_inspect::graphql`, #151).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_inspect::graphql::{
    GraphQlConfig, GraphQlReport, inspect_document, inspect_http_request, value_budget,
};

/// Projected names and values stay within the budget of the input's size.
fn bounded(report: Result<GraphQlReport, impl Sized>, input: usize) {
    if let Ok(report) = report {
        let bytes: usize = report
            .values
            .iter()
            .map(|v| v.name.len() + v.value.len())
            .sum();
        assert!(bytes <= value_budget(input), "{bytes} > budget of {input}");
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 32 * 1024 {
        return;
    }
    let cfg = GraphQlConfig::default();
    bounded(
        inspect_http_request("POST", "", Some("application/json"), data, &cfg),
        data.len(),
    );
    bounded(
        inspect_http_request("POST", "", Some("application/graphql"), data, &cfg),
        data.len(),
    );
    if let Ok(s) = std::str::from_utf8(data) {
        bounded(inspect_document(s, None, None, &cfg), s.len());
        bounded(inspect_http_request("GET", s, None, b"", &cfg), s.len());
    }
});
