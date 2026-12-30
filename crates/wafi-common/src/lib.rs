//! Types and helpers shared by the gateway, controller, and node agent.
//!
//! The actuator protocol types mirror `fleet/actuator/wafi_actuator/models.py`;
//! keep field names in sync with that module. The other modules are small
//! readers and helpers kept here rather than taken from third parties.

pub mod actuator;
pub mod agent;
pub mod arena;
pub mod cache;
pub mod cidr;
pub mod cli;
pub mod codec;
pub mod current;
pub mod ecma_regex;
pub mod find;
pub mod form;
pub mod future;
pub mod gateway;
pub mod idna;
pub mod json;
pub mod json_schema;
pub mod logging;
pub mod metrics;
pub mod mmdb;
pub mod multi_literal;
pub mod ordered;
pub mod scratch;
pub mod sha256;
pub mod sharded;
pub mod simd;
pub mod ssdeep;
pub mod tar;
pub mod tools;
pub mod unicode;
#[allow(clippy::unreadable_literal)]
mod unicode_data;
#[cfg(unix)]
pub mod unix_sys;
pub mod util;
pub mod yaml;
pub mod zstd;

pub use codec::{base64, hex, percent};
pub use tools::{glob, http_date, rand};
