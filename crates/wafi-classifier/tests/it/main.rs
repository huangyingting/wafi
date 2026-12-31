//! wafi-classifier's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate"). The
//! conformance runners (`tests/ext_*.rs`) are binaries of their own.

mod reference;
mod safetensors_crafted;
mod simd_kernels;
mod tokenizer;
mod tokenizer_limits;
