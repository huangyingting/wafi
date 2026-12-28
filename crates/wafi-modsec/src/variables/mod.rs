//! Variable system for ModSecurity.
//!
//! This module handles variable resolution and collection management.

mod budget;
mod collection;
mod json;
mod key_regex;
mod multipart;
mod request;
mod resolver;
mod response;
mod tx;
pub mod uploads;

pub use collection::{Collection, HashMapCollection, MutableCollection};
pub(crate) use json::V2Names;
pub use key_regex::KeyRegex;
pub(crate) use multipart::extract_boundary as extract_multipart_boundary;
pub use multipart::{parse as parse_multipart, Multipart, MultipartFlags, Part};
pub(crate) use request::decode_xml_wide_with_spans;
pub use request::{BodyLimits, RequestData};
pub(crate) use resolver::{may_have_php_name, php_name, same_key, since_epoch};
pub use resolver::{
    PersistentVars, ResolvedName, ResolvedValue, RuleContext, TransactionVars, VariableResolver,
    MODSEC_BUILD,
};
pub use response::ResponseData;
pub use tx::TxCollection;
pub(crate) use tx::CAPTURE_KEYS;
