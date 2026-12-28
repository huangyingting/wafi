//! ModSecurity v3's request model: how a request's arguments, cookies and
//! body fields are named and valued (query string, cookies, urlencoded,
//! JSON with `SecJsonArgNames` V2/V3 names, XML with `SecParseXmlIntoArgs`,
//! multipart), with `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit`, the
//! argument byte budget and the body errors v3 reports.
//!
//! This is wafi-modsec's request model (`variables/request.rs`, `json.rs`,
//! `multipart.rs`, `budget.rs`, `xml.rs`), moved here so the WAF and every
//! other inspection stage read the same arguments from one parse
//! (docs/performance-architecture.md §4). Until the migration step makes
//! wafi-modsec read through this crate and drops its own copy, the two are
//! kept identical by `tests/differential.rs`, which runs both on the same
//! requests.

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
