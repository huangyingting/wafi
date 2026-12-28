//! An HTTP response: its head (`Parts`) and a body, and a `Builder`, as
//! `http::Response`.

use std::any::Any;
use std::fmt;

use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::{Extensions, Result, StatusCode, Version};

/// A response with a body of type `T`.
pub struct Response<T> {
    head: Parts,
    body: T,
}

/// A response's head: everything but the body.
#[derive(Clone)]
#[non_exhaustive]
pub struct Parts {
    /// The status code.
    pub status: StatusCode,
    /// The protocol version.
    pub version: Version,
    /// The header fields.
    pub headers: HeaderMap,
    /// Values attached to the response.
    pub extensions: Extensions,
}

/// Builds a response; the first error stays and `body` returns it.
#[derive(Debug)]
pub struct Builder {
    inner: Result<Parts>,
}

impl Response<()> {
    /// A builder with the defaults (200, HTTP/1.1).
    #[inline]
    pub fn builder() -> Builder {
        Builder::new()
    }
}

impl<T> Response<T> {
    /// A response with this body and the default head (200, HTTP/1.1).
    #[inline]
    pub fn new(body: T) -> Response<T> {
        Response {
            head: Parts::new(),
            body,
        }
    }

    /// A response from a head and a body.
    #[inline]
    pub fn from_parts(parts: Parts, body: T) -> Response<T> {
        Response { head: parts, body }
    }

    /// The status code.
    #[inline]
    pub fn status(&self) -> StatusCode {
        self.head.status
    }

    /// The status code, mutably.
    #[inline]
    pub fn status_mut(&mut self) -> &mut StatusCode {
        &mut self.head.status
    }

    /// The protocol version.
    #[inline]
    pub fn version(&self) -> Version {
        self.head.version
    }

    /// The protocol version, mutably.
    #[inline]
    pub fn version_mut(&mut self) -> &mut Version {
        &mut self.head.version
    }

    /// The header fields.
    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.head.headers
    }

    /// The header fields, mutably.
    #[inline]
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.head.headers
    }

    /// The extensions.
    #[inline]
    pub fn extensions(&self) -> &Extensions {
        &self.head.extensions
    }

    /// The extensions, mutably.
    #[inline]
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.head.extensions
    }

    /// The body.
    #[inline]
    pub fn body(&self) -> &T {
        &self.body
    }

    /// The body, mutably.
    #[inline]
    pub fn body_mut(&mut self) -> &mut T {
        &mut self.body
    }

    /// The body, the head dropped.
    #[inline]
    pub fn into_body(self) -> T {
        self.body
    }

    /// The head and the body apart.
    #[inline]
    pub fn into_parts(self) -> (Parts, T) {
        (self.head, self.body)
    }

    /// The same head with the body `f` makes of this one.
    #[inline]
    pub fn map<F, U>(self, f: F) -> Response<U>
    where
        F: FnOnce(T) -> U,
    {
        Response {
            head: self.head,
            body: f(self.body),
        }
    }
}

impl<T: Default> Default for Response<T> {
    fn default() -> Response<T> {
        Response::new(T::default())
    }
}

impl<T: fmt::Debug> fmt::Debug for Response<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status())
            .field("version", &self.version())
            .field("headers", self.headers())
            .field("body", self.body())
            .finish()
    }
}

impl Parts {
    fn new() -> Parts {
        Parts {
            status: StatusCode::default(),
            version: Version::default(),
            headers: HeaderMap::default(),
            extensions: Extensions::default(),
        }
    }
}

impl fmt::Debug for Parts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parts")
            .field("status", &self.status)
            .field("version", &self.version)
            .field("headers", &self.headers)
            .finish()
    }
}

impl Builder {
    /// A builder with the defaults (200, HTTP/1.1).
    #[inline]
    pub fn new() -> Builder {
        Builder::default()
    }

    /// Sets the status code.
    pub fn status<T>(self, status: T) -> Builder
    where
        T: TryInto<StatusCode>,
        <T as TryInto<StatusCode>>::Error: Into<crate::Error>,
    {
        self.and_then(move |mut head| {
            head.status = status.try_into().map_err(Into::into)?;
            Ok(head)
        })
    }

    /// The status code so far (None after an error).
    pub fn status_ref(&self) -> Option<&StatusCode> {
        self.inner.as_ref().ok().map(|head| &head.status)
    }

    /// Sets the protocol version.
    pub fn version(self, version: Version) -> Builder {
        self.and_then(move |mut head| {
            head.version = version;
            Ok(head)
        })
    }

    /// The protocol version so far (None after an error).
    pub fn version_ref(&self) -> Option<&Version> {
        self.inner.as_ref().ok().map(|head| &head.version)
    }

    /// Appends a header field.
    pub fn header<K, V>(self, key: K, value: V) -> Builder
    where
        K: TryInto<HeaderName>,
        <K as TryInto<HeaderName>>::Error: Into<crate::Error>,
        V: TryInto<HeaderValue>,
        <V as TryInto<HeaderValue>>::Error: Into<crate::Error>,
    {
        self.and_then(move |mut head| {
            let name = key.try_into().map_err(Into::into)?;
            let value = value.try_into().map_err(Into::into)?;
            head.headers.append(name, value);
            Ok(head)
        })
    }

    /// The header fields so far (None after an error).
    pub fn headers_ref(&self) -> Option<&HeaderMap> {
        self.inner.as_ref().ok().map(|head| &head.headers)
    }

    /// The header fields so far, mutably (None after an error).
    pub fn headers_mut(&mut self) -> Option<&mut HeaderMap> {
        self.inner.as_mut().ok().map(|head| &mut head.headers)
    }

    /// Inserts an extension.
    pub fn extension<T>(self, extension: T) -> Builder
    where
        T: Clone + Any + Send + Sync + 'static,
    {
        self.and_then(move |mut head| {
            head.extensions.insert(extension);
            Ok(head)
        })
    }

    /// The extensions so far (None after an error).
    pub fn extensions_ref(&self) -> Option<&Extensions> {
        self.inner.as_ref().ok().map(|head| &head.extensions)
    }

    /// The extensions so far, mutably (None after an error).
    pub fn extensions_mut(&mut self) -> Option<&mut Extensions> {
        self.inner.as_mut().ok().map(|head| &mut head.extensions)
    }

    /// The response with this body, or the first error.
    pub fn body<T>(self, body: T) -> Result<Response<T>> {
        self.inner.map(move |head| Response { head, body })
    }

    fn and_then<F>(self, func: F) -> Self
    where
        F: FnOnce(Parts) -> Result<Parts>,
    {
        Builder {
            inner: self.inner.and_then(func),
        }
    }
}

impl Default for Builder {
    #[inline]
    fn default() -> Builder {
        Builder {
            inner: Ok(Parts::new()),
        }
    }
}
