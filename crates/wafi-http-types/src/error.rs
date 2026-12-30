//! The crate's error: any of the modules' errors, as `http::Error`.

use std::fmt;

use crate::{header, method, status, uri};

/// A failure to build a request, a response or one of their parts.
pub struct Error {
    inner: Kind,
}

/// `Result` with this crate's `Error`.
pub type Result<T> = std::result::Result<T, Error>;

enum Kind {
    StatusCode(status::InvalidStatusCode),
    Method(method::InvalidMethod),
    Uri(uri::InvalidUri),
    UriParts(uri::InvalidUriParts),
    HeaderName(header::InvalidHeaderName),
    HeaderValue(header::InvalidHeaderValue),
    MaxSize(header::MaxSizeReached),
}

impl Error {
    /// Whether it wraps an empty URI's error (the URI builder's default).
    pub(crate) fn is_empty_uri(&self) -> bool {
        matches!(&self.inner, Kind::Uri(err) if err.is_empty())
    }

    /// Whether the wrapped error is a `T`.
    pub fn is<T: std::error::Error + 'static>(&self) -> bool {
        self.get_ref().is::<T>()
    }

    /// The wrapped error.
    pub fn get_ref(&self) -> &(dyn std::error::Error + 'static) {
        match &self.inner {
            Kind::StatusCode(err) => err,
            Kind::Method(err) => err,
            Kind::Uri(err) => err,
            Kind::UriParts(err) => err,
            Kind::HeaderName(err) => err,
            Kind::HeaderValue(err) => err,
            Kind::MaxSize(err) => err,
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("http::Error").field(&self.get_ref()).finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.get_ref(), f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.get_ref().source()
    }
}

macro_rules! from {
    ($($ty:ty => $kind:ident),+ $(,)?) => {
        $(
            impl From<$ty> for Error {
                fn from(err: $ty) -> Error {
                    Error { inner: Kind::$kind(err) }
                }
            }
        )+
    };
}

from! {
    status::InvalidStatusCode => StatusCode,
    method::InvalidMethod => Method,
    uri::InvalidUri => Uri,
    uri::InvalidUriParts => UriParts,
    header::InvalidHeaderName => HeaderName,
    header::InvalidHeaderValue => HeaderValue,
    header::MaxSizeReached => MaxSize,
}

impl From<std::convert::Infallible> for Error {
    fn from(err: std::convert::Infallible) -> Error {
        match err {}
    }
}
