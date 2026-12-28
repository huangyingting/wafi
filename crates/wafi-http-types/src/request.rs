//! An HTTP request: its head (`Parts`) and a body, and a `Builder`, as
//! `http::Request`.

use std::any::Any;
use std::fmt;

use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::{Extensions, Method, Result, Uri, Version};

/// A request with a body of type `T`.
pub struct Request<T> {
    head: Parts,
    body: T,
}

/// A request's head: everything but the body.
#[derive(Clone)]
#[non_exhaustive]
pub struct Parts {
    /// The method.
    pub method: Method,
    /// The request target.
    pub uri: Uri,
    /// The protocol version.
    pub version: Version,
    /// The header fields.
    pub headers: HeaderMap,
    /// Values the server attaches to the request.
    pub extensions: Extensions,
}

/// Builds a request; the first error stays and `body` returns it.
#[derive(Debug)]
pub struct Builder {
    inner: Result<Parts>,
}

macro_rules! shortcuts {
    ($($name:ident => $method:ident),+ $(,)?) => {
        impl Request<()> {
            $(
                #[doc = concat!("A builder for a ", stringify!($method), " request to `uri`.")]
                pub fn $name<T>(uri: T) -> Builder
                where
                    T: TryInto<Uri>,
                    <T as TryInto<Uri>>::Error: Into<crate::Error>,
                {
                    Builder::new().method(Method::$method).uri(uri)
                }
            )+
        }
    };
}

shortcuts! {
    get => GET,
    put => PUT,
    post => POST,
    delete => DELETE,
    options => OPTIONS,
    head => HEAD,
    connect => CONNECT,
    patch => PATCH,
    trace => TRACE,
}

impl Request<()> {
    /// A builder with the defaults (GET, `/`, HTTP/1.1).
    #[inline]
    pub fn builder() -> Builder {
        Builder::new()
    }
}

impl<T> Request<T> {
    /// A request with this body and the default head.
    #[inline]
    pub fn new(body: T) -> Request<T> {
        Request {
            head: Parts::new(),
            body,
        }
    }

    /// A request from a head and a body.
    #[inline]
    pub fn from_parts(parts: Parts, body: T) -> Request<T> {
        Request { head: parts, body }
    }

    /// The method.
    #[inline]
    pub fn method(&self) -> &Method {
        &self.head.method
    }

    /// The method, mutably.
    #[inline]
    pub fn method_mut(&mut self) -> &mut Method {
        &mut self.head.method
    }

    /// The request target.
    #[inline]
    pub fn uri(&self) -> &Uri {
        &self.head.uri
    }

    /// The request target, mutably.
    #[inline]
    pub fn uri_mut(&mut self) -> &mut Uri {
        &mut self.head.uri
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
    pub fn map<F, U>(self, f: F) -> Request<U>
    where
        F: FnOnce(T) -> U,
    {
        Request {
            head: self.head,
            body: f(self.body),
        }
    }
}

impl<T: Default> Default for Request<T> {
    fn default() -> Request<T> {
        Request::new(T::default())
    }
}

impl<T: fmt::Debug> fmt::Debug for Request<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", self.method())
            .field("uri", self.uri())
            .field("version", &self.version())
            .field("headers", self.headers())
            .field("body", self.body())
            .finish()
    }
}

impl Parts {
    fn new() -> Parts {
        Parts {
            method: Method::default(),
            uri: Uri::default(),
            version: Version::default(),
            headers: HeaderMap::default(),
            extensions: Extensions::default(),
        }
    }
}

impl fmt::Debug for Parts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parts")
            .field("method", &self.method)
            .field("uri", &self.uri)
            .field("version", &self.version)
            .field("headers", &self.headers)
            .finish()
    }
}

impl Builder {
    /// A builder with the defaults (GET, `/`, HTTP/1.1).
    #[inline]
    pub fn new() -> Builder {
        Builder::default()
    }

    /// Sets the method.
    pub fn method<T>(self, method: T) -> Builder
    where
        T: TryInto<Method>,
        <T as TryInto<Method>>::Error: Into<crate::Error>,
    {
        self.and_then(move |mut head| {
            head.method = method.try_into().map_err(Into::into)?;
            Ok(head)
        })
    }

    /// The method so far (None after an error).
    pub fn method_ref(&self) -> Option<&Method> {
        self.inner.as_ref().ok().map(|head| &head.method)
    }

    /// Sets the request target.
    pub fn uri<T>(self, uri: T) -> Builder
    where
        T: TryInto<Uri>,
        <T as TryInto<Uri>>::Error: Into<crate::Error>,
    {
        self.and_then(move |mut head| {
            head.uri = uri.try_into().map_err(Into::into)?;
            Ok(head)
        })
    }

    /// The request target so far (None after an error).
    pub fn uri_ref(&self) -> Option<&Uri> {
        self.inner.as_ref().ok().map(|head| &head.uri)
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

    /// The request with this body, or the first error.
    pub fn body<T>(self, body: T) -> Result<Request<T>> {
        self.inner.map(move |head| Request { head, body })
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
