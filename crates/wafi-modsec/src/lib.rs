//! # zentinel-modsec
//!
//! Pure Rust ModSecurity rule engine, measured against the OWASP CRS
//! regression suite.
//!
//! This crate provides a ModSecurity rule engine without any C/C++
//! dependencies, making it easier to deploy, audit, and maintain.
//!
//! CRS compatibility is reported as a number rather than asserted: the upstream
//! regression corpus runs in CI on every push, and the README carries the
//! current figure and the known gaps.
//!
//! ## Features
//!
//! - SecLang rule parsing and evaluation
//! - Loads the stock OWASP CRS rule set
//! - Pure Rust libinjection for @detectSQLi/@detectXSS
//! - Thread-safe, async-ready transaction processing
//! - Zero external C/C++ dependencies
//!
//! ## Quick Start
//!
//! ```ignore
//! use wafi_modsec::ModSecurity;
//!
//! // Load rules from an inline string (or use ModSecurity::from_file(path)).
//! let modsec = ModSecurity::from_string(r#"
//!     SecRuleEngine On
//!     SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny,status:403"
//! "#)?;
//!
//! // Process a request
//! let mut tx = modsec.new_transaction();
//! tx.process_uri("/api/users?id=1", "GET", "HTTP/1.1")?;
//! tx.add_request_header("Host", "example.com")?;
//! tx.process_request_headers()?;
//!
//! // Check for intervention
//! if let Some(intervention) = tx.intervention() {
//!     println!("Blocked: status={}", intervention.status);
//! }
//! ```

#![warn(missing_docs)]
#![warn(clippy::all)]
#![deny(unsafe_code)]

pub mod actions;
// The stand-in byte encoding and the XML reader moved to wafi-inspect with
// the request model's parsers.
pub(crate) use wafi_inspect::bytes;
pub mod engine;
pub mod error;
pub mod libinjection;
pub(crate) mod line_regex;
pub mod operators;
pub mod parser;
pub(crate) mod pcre;
pub mod transformations;
pub mod variables;
pub use wafi_inspect::xml;

// Re-export main types at crate root
pub use engine::ruleset::{CompiledRuleset, DeadRule, Rules};
pub use engine::{Intervention, ModSecurity, Transaction};
pub use error::{Error, Result};
pub use parser::validate_inline_secrule;

/// Protocol version for compatibility tracking
pub const PROTOCOL_VERSION: u32 = 1;

/// Crate version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
