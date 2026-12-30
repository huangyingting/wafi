//! WaFi's HTTP message model and body traits, replacing the `http` (1.x),
//! `http-body` (1.x) and `http-body-util` (0.1) crates on the request path
//! (docs/development/decisions.md, 2026-12-28; issue #136; docs/architecture/http.md,
//! layer L0).
//!
//! The API mirrors the parts of those crates WaFi uses, with the same
//! signatures, and is reached by this crate's own name, mostly through
//! `wafi_http`'s re-exports. Behaviour is the originals', proven by
//! differential tests against them (`tests/`), with one deliberate
//! difference: a request target may hold raw `"`, `<` and `>`, which are
//! percent-encoded (as browsers do) instead of refused (issue #135; `uri`).
//!
//! Modules: `header` (names, values, the map), `uri`, `method`, `status`,
//! `version`, `extensions`, `request`, `response`, `error`, `body` (the
//! `Body` trait, frames, and `body::util`'s bodies and combinators).

#![deny(unsafe_code)]

pub mod body;
pub mod error;
pub mod extensions;
pub mod header;
pub mod method;
pub mod request;
pub mod response;
pub mod status;
pub mod uri;
pub mod version;

pub use crate::error::{Error, Result};

/// Text of bytes known to be ASCII (method tokens, status digits), without
/// validating them again on every read.
#[inline]
pub(crate) fn ascii_str(bytes: &[u8]) -> &str {
    debug_assert!(bytes.is_ascii());
    #[allow(unsafe_code)]
    // SAFETY: callers pass bytes they only ever filled with ASCII (a token
    // checked against the tchar table, or digits), and ASCII is UTF-8.
    unsafe {
        std::str::from_utf8_unchecked(bytes)
    }
}
pub use crate::extensions::Extensions;
pub use crate::header::{HeaderMap, HeaderName, HeaderValue};
pub use crate::method::Method;
pub use crate::request::Request;
pub use crate::response::Response;
pub use crate::status::StatusCode;
pub use crate::uri::Uri;
pub use crate::version::Version;
