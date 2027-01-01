//! wafi-auth's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate").
//! `tests/module.rs` is a binary of its own: it installs the process's
//! product (`wafi_core::ext::install`), which a test here parsing a
//! configuration first would otherwise fix to the bare core.

mod admin_signin;
mod bound_tokens;
mod common;
mod credentials;
mod oauth_tokens;
mod security_invariants;
