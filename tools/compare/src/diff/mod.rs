//! The comparisons the differential tests and the differential fuzz
//! targets (fuzz/) both make: one input, ours against the replaced
//! crate, `Err` describing a difference that is not one of the
//! deliberate ones.

pub mod codec;
pub mod find;
pub mod httpdate;
pub mod ipnet;
pub mod sha256;
pub mod json;
pub mod json_value;
pub mod unicode;
pub mod yaml;
pub mod zstd;
