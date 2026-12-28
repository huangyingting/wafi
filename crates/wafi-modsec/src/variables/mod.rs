//! Variable system for ModSecurity.
//!
//! This module handles variable resolution and collection management.

// The request model's parsers live in wafi-inspect (one copy, shared with
// the inspection IR); these names keep their old paths here.
use wafi_inspect::model::{json, multipart, request};
mod collection;
mod key_regex;
mod resolver;
mod response;
mod tx;
pub use wafi_inspect::model::uploads;

pub use collection::{Collection, HashMapCollection, MutableCollection};
pub(crate) use json::V2Names;
pub use key_regex::KeyRegex;
pub(crate) use multipart::extract_boundary as extract_multipart_boundary;
pub use multipart::{parse as parse_multipart, Multipart, MultipartFlags, Part};
pub(crate) use request::decode_xml_wide_with_spans;
pub use request::{BodyLimits, RequestData};
pub(crate) use resolver::{php_name, same_key, since_epoch};
pub use resolver::{
    PersistentVars, ResolvedName, ResolvedValue, RuleContext, TransactionVars, VariableResolver,
    MODSEC_BUILD,
};
pub use response::ResponseData;
pub use tx::TxCollection;
pub(crate) use tx::CAPTURE_KEYS;
