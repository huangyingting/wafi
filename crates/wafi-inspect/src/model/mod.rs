//! ModSecurity v3's request model: how a request's arguments, cookies and
//! body fields are named and valued (query string, cookies, urlencoded,
//! JSON with `SecJsonArgNames` V2/V3 names, XML with `SecParseXmlIntoArgs`,
//! multipart, uploads), with `SecArgumentsLimit`,
//! `SecRequestBodyNoFilesLimit`, the argument byte budget and the body errors
//! v3 reports.
//!
//! These are wafi-modsec's parsers, moved here so there is one copy
//! (docs/performance-architecture.md §4, issue #138): the WAF engine reads
//! its arguments through this module, and the inspection IR
//! ([`crate::ir`]) reads the same code. Moved from wafi-modsec
//! (`src/variables/{budget,collection,json,multipart,request,uploads}.rs`,
//! `src/xml.rs`, `src/bytes.rs`, the Content-Type helpers of
//! `src/engine/transaction.rs`); derived from zentinel-modsec 0.20.0,
//! Apache-2.0 (see the crate's NOTICE).

// Edition 2021 code moved into this edition 2024 crate unchanged, to keep the
// moves reviewable and the other machine's edits merging.
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod budget;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod collection;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod content_type;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod json;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod multipart;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod request;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod uploads;

pub use collection::{HashMapCollection, KeyMatch};
pub use multipart::{Multipart, MultipartFlags, Part};
pub use request::{BodyLimits, RequestData};

/// Whether PHP might file `name` under another name (wafi-modsec's
/// `php_name`): it holds a byte PHP changes or cuts at.
#[inline]
pub fn may_have_php_name(name: &str) -> bool {
    name.bytes().any(|b| matches!(b, b' ' | b'.' | b'[' | 0))
}

/// `SecParseXmlIntoArgs` and `ctl:parseXmlIntoArgs`: whether, and how, the
/// XML body processor puts the document into `ARGS`, as ModSecurity v3 does
/// (`request_body_processor/xml.cc`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XmlArgsMode {
    /// The document is only in `XML:`, v3's default.
    #[default]
    Off,
    /// The document is in `XML:`, and its leaf elements are in `ARGS`.
    On,
    /// The leaf elements are in `ARGS`, and `XML:` is empty.
    OnlyArgs,
}

impl XmlArgsMode {
    /// `On`, `Off` or `OnlyArgs`, compared without case as v3's scanner does.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            "onlyargs" => Some(Self::OnlyArgs),
            _ => None,
        }
    }
}
