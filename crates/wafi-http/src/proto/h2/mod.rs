//! Strict RFC 9113 HTTP/2 frame codec and RFC 7541 HPACK header compression
//! (the connection drivers: `crate::server::h2`, `crate::client::h2`).

#![forbid(unsafe_code)]

pub mod frame;
pub mod hpack;
