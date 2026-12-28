//! ModSecurity v3's request model: how a request's arguments, cookies and
//! body fields are named and valued (query string, cookies, urlencoded,
//! JSON with `SecJsonArgNames` V2/V3 names, XML with `SecParseXmlIntoArgs`,
//! multipart), with `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit`, the
//! argument byte budget and the body errors v3 reports.
//!
//! **A temporary copy.** These are wafi-modsec's body parsers
//! (`variables/request.rs`, `json.rs`, `multipart.rs`, `budget.rs`,
//! `collection.rs`, `xml.rs`), copied as of commit `6626167` (Pass-35) with
//! module paths renamed (`crate::bytes` is `crate::text` here), its tests
//! left behind, and clippy's edition-2024 rewrites. The plan is one copy:
//! the migration step makes wafi-modsec read its arguments through this
//! crate and deletes its own (docs/performance-architecture.md §4, issue
//! #138 step 3). Until then `tests/differential.rs` runs both on the same
//! requests and fails on any difference; it runs in plain `cargo test`
//! (a generated corpus and thousands of mutations of edge-case seeds) and,
//! with `WAFI_TEST_DATA`, the CRS corpus and the ModSecurity suite too. When
//! it fails after a wafi-modsec change, port that change here: apply
//! `git diff <old>..<new> -- crates/wafi-modsec/src/variables
//! crates/wafi-modsec/src/xml.rs` with `crate::bytes::` rewritten to
//! `crate::text::`, and fix what does not apply by hand.

// Moved whole from wafi-modsec: items only the WAF engine reads (spans,
// flags, helpers of its transaction) stay until it reads through here.
#![allow(dead_code)]

pub(crate) mod budget;
pub(crate) mod collection;
pub(crate) mod content_type;
pub(crate) mod json;
pub(crate) mod multipart;
pub(crate) mod request;
pub(crate) mod xml;

pub use collection::HashMapCollection;
pub use multipart::{Multipart, MultipartFlags, Part};
pub use request::{BodyLimits, RequestData};

/// `SecParseXmlIntoArgs`: whether, and how, the XML body processor adds the
/// document's leaf elements to `ARGS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XmlArgsMode {
    /// The document is only in `XML:`, v3's default.
    #[default]
    Off,
    /// The document is in `XML:`, and its leaf elements are in `ARGS`.
    On,
    /// The leaf elements are in `ARGS`, and `XML:` is empty.
    OnlyArgs,
}
