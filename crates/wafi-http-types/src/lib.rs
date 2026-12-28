//! WaFi's own HTTP types, replacing the `http` crate (1.x) on the request
//! path (docs/decisions.md, 2026-12-26 replacement list; issue #136).
//!
//! The public API mirrors the parts of `http` 1.x the workspace uses, with
//! the same paths and signatures, so the workspace depends on this crate
//! under the name `http` (`http = { package = "wafi-http-types", ... }`) and
//! call sites do not change. Behaviour is `http`'s, proven by differential
//! tests against it (`tests/`), with one deliberate difference: a request
//! target may hold raw `"`, `<` and `>`, which are percent-encoded (as
//! browsers do) instead of refused (issue #135; uri module).
//!
//! Modules: `header` (names, values, the map), `uri`, `method`, `status`,
//! `version`, `extensions`, `request`, `response`, `error`.

#![deny(unsafe_code)]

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
