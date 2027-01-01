//! wafi-semantic's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate").

mod budget_and_exemption_invariants;
mod cve;
mod declarative;
mod detector_branches;
mod framework;
mod linearity;
mod markdown_code_spans;
mod probed_spans;
mod reported_payload_rows;
mod response;
mod robustness;
mod sql;
mod work;
