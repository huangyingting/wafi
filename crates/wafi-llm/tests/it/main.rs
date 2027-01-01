//! wafi-llm's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate").

mod encoded_prompts;
mod guard_invariants;
mod node_table;
mod request_guard_positions;
mod request_limits;
mod response_guard_shapes;
mod sse_stream;
mod work;
