//! High-performance, security-hardened HTTP/1.1, HTTP/2 and HTTP/3 engine for
//! WaFi. Layers (docs/architecture/http.md): `proto` (wire codecs, no I/O),
//! `semantics` (message rules shared by every version), `server` and
//! `client` (connection drivers), `router`.
//!
//! Design principles:
//! 1. **Security first**: strict RFC 9110 / 9112 / 9113 parsing and framing
//!    (anti-smuggling, anti-desync, anti-HPACK-bomb, Rapid Reset and
//!    CONTINUATION flood protection).
//! 2. **Architecture & data layout first, SIMD second**: every hot path runs
//!    on reusable unzeroed connection buffers, offset-based headers, inline
//!    upstream I/O (no per-connection dispatch tasks or channels), and
//!    connection-local HTTP/2 without per-stream spawns or locks. Optional
//!    SIMD kernels dispatch through [`wafi_common::simd`] and are tested
//!    bit-for-bit against the portable implementation (`WAFI_SIMD=portable`).

#![deny(unsafe_code)]

pub mod body;
pub mod buf;
pub mod client;
pub mod early_hints;
pub mod error;
pub mod headers;
pub mod limits;
pub mod priority;
pub mod proto;
pub mod router;
pub mod semantics;
pub mod server;
#[allow(unsafe_code)]
pub mod simd;
pub mod sse;
#[doc(hidden)]
pub mod testing;
pub mod url;
pub mod verifier;
pub mod ws;

pub use body::{Body, Error};

/// The HTTP message model (crate `wafi-http-types`: request, response, URI,
/// headers, method, status, version, extensions, and the body traits under
/// `types::body`), re-exported so most crates need only `wafi-http`.
pub use wafi_http_types as types;
pub use wafi_http_types::{
    Extensions, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
    Version, header, uri,
};
