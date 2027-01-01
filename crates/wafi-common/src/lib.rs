//! Types and helpers shared by WaFi's crates: small readers, codecs and
//! helpers kept here rather than taken from third parties.

#![deny(unsafe_code)]

pub mod arena;
pub mod cache;
pub mod cidr;
pub mod cli;
#[allow(unsafe_code)]
pub mod codec;
pub mod current;
pub mod ecma_regex;
#[allow(unsafe_code)]
pub mod find;
pub mod form;
pub mod future;
pub mod idna;
pub mod json;
pub mod json_schema;
pub mod logging;
pub mod metrics;
pub mod mmdb;
pub mod multi_literal;
pub mod ordered;
pub mod scratch;
#[allow(unsafe_code)]
pub mod sha256;
#[allow(unsafe_code)]
pub mod sharded;
pub mod simd;
pub mod ssdeep;
pub mod tar;
pub mod test_env;
pub mod tools;
pub mod unicode;
#[allow(clippy::unreadable_literal)]
mod unicode_data;
#[cfg(unix)]
#[allow(unsafe_code)]
pub mod unix_sys;
pub mod util;
#[cfg(unix)]
#[allow(unsafe_code)]
pub mod work;
pub mod yaml;
pub mod zstd;

pub use codec::{base64, hex, percent};
pub use tools::{glob, http_date, rand};
