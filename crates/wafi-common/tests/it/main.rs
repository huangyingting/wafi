//! wafi-common's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate"). The
//! conformance runners (`tests/ext_*.rs`) are binaries of their own.

mod ct_eq_timing;
mod limits;
mod security_invariants;
mod simd_levels;
mod yaml_conformance;
