//! WaFi's inspection layer (docs/performance/architecture.md §4).
//!
//! - [`ir`]: the request analysis IR. A request is parsed once, lazily, into
//!   named values (query, form, JSON, XML and multipart fields, NDJSON
//!   lines, cookies, headers) with ModSecurity v3's names and values
//!   ([`model`], the parsers the WAF engine itself uses), and each value carries its decoded variants ([`decode`]), its
//!   byte profile ([`profile`]) and room for prefilter marks. Every stage
//!   reads the same parse.
//! - [`fields`]: which of those values a content classifier reads, for
//!   training and for live requests alike.
//! - [`stage`]: the interface every inspector implements, and the findings
//!   it returns.
//! - [`cascade`]: runs stages by precedence, cheap first within one,
//!   skips those that cannot change the verdict, and combines findings into
//!   one verdict.
//! - [`pipeline`]: checks that decide (allow, refuse with the caller's
//!   answer, note, or findings) and may await, run by precedence and cost;
//!   the first refusal answers.
//! - [`stream`]: chunked inspection of bodies as they arrive (SSE events,
//!   NDJSON lines, multipart parts), with a buffered fallback.
//! - [`sched`]: the integration points with the compute scheduler
//!   (`wafi-runtime`): placement by cost and a shared result cache.

#![deny(unsafe_code)]

pub mod cascade;
pub mod decode;
pub mod fields;
pub mod graphql;
pub mod ir;
pub mod pipeline;
pub mod profile;
pub mod protobuf;
pub mod sched;
pub mod stage;
pub mod stream;
// Moved from wafi-modsec with the request model (edition 2021 code, kept as
// it was): the stand-in byte encoding of request text and the XML reader.
#[allow(
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::len_without_is_empty
)]
pub mod bytes;
pub mod model;
#[allow(clippy::collapsible_if, clippy::collapsible_else_if)]
pub mod xml;

pub use cascade::{Cascade, Outcome, Verdict, VerdictPolicy};
pub use decode::{DecodeBudget, Decoding, Variant};
pub use ir::{Config, Ir, Processor, Request, Source, Value};
pub use pipeline::{Check, Decision, Pipeline, Run};
pub use profile::ByteProfile;
pub use stage::{Cost, Evidence, Finding, Findings, Precedence, Reads, Stage, StageCtx, Tier};

/// A value's bytes as the request carried them, from the text the v3 model
/// keeps (bytes that are not UTF-8 travel as stand-in characters; see
/// [`bytes`]).
pub fn value_bytes(text: &str) -> std::borrow::Cow<'_, [u8]> {
    bytes::request_bytes(text)
}
