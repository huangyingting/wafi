//! `Uri::builder()`, as `http::uri::Builder`.

use super::{Authority, Parts, PathAndQuery, Scheme};
use crate::Uri;

/// Builds a `Uri` from its parts; the first error is kept and returned by
/// `build`.
#[derive(Debug)]
pub struct Builder {
    parts: Result<Parts, crate::Error>,
}

impl Builder {
    /// An empty builder.
    #[inline]
    pub fn new() -> Builder {
        Builder::default()
    }

    /// Sets the scheme.
    pub fn scheme<T>(self, scheme: T) -> Self
    where
        T: TryInto<Scheme>,
        <T as TryInto<Scheme>>::Error: Into<crate::Error>,
    {
        self.map(move |mut parts| {
            parts.scheme = Some(scheme.try_into().map_err(Into::into)?);
            Ok(parts)
        })
    }

    /// Sets the authority.
    pub fn authority<T>(self, auth: T) -> Self
    where
        T: TryInto<Authority>,
        <T as TryInto<Authority>>::Error: Into<crate::Error>,
    {
        self.map(move |mut parts| {
            parts.authority = Some(auth.try_into().map_err(Into::into)?);
            Ok(parts)
        })
    }

    /// Sets the path and query; an empty one is taken as none given.
    pub fn path_and_query<T>(self, p_and_q: T) -> Self
    where
        T: TryInto<PathAndQuery>,
        <T as TryInto<PathAndQuery>>::Error: Into<crate::Error>,
    {
        self.map(move |mut parts| {
            let p_and_q = match p_and_q.try_into() {
                Ok(p) => p,
                Err(err) => {
                    let err: crate::Error = err.into();
                    if err.is_empty_uri() {
                        PathAndQuery::empty()
                    } else {
                        return Err(err);
                    }
                }
            };
            parts.path_and_query = Some(p_and_q);
            Ok(parts)
        })
    }

    /// The URI, or the first error.
    pub fn build(self) -> Result<Uri, crate::Error> {
        Uri::from_parts(self.parts?).map_err(Into::into)
    }

    fn map<F>(self, f: F) -> Self
    where
        F: FnOnce(Parts) -> Result<Parts, crate::Error>,
    {
        Builder {
            parts: self.parts.and_then(f),
        }
    }
}

impl Default for Builder {
    #[inline]
    fn default() -> Builder {
        Builder {
            parts: Ok(Parts::default()),
        }
    }
}

impl From<Uri> for Builder {
    fn from(uri: Uri) -> Self {
        Builder {
            parts: Ok(uri.into_parts()),
        }
    }
}
