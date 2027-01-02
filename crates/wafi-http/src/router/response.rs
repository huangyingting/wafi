//! [`IntoResponse`]: what handlers may return, and [`Json`].

use std::convert::Infallible;

use bytes::Bytes;
use futures_core::Stream;
use serde::Serialize;
use wafi_http_types::header::{HeaderName, HeaderValue};
use wafi_http_types::{HeaderMap, StatusCode, header};

use super::Response;
use crate::body::Body;
use crate::sse::{Event, Sse};

/// Types that can be converted into an HTTP [`Response`].
pub trait IntoResponse {
    fn into_response(self) -> Response;
}

impl IntoResponse for Response {
    #[inline]
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for Body {
    #[inline]
    fn into_response(self) -> Response {
        wafi_http_types::Response::new(self)
    }
}

impl IntoResponse for () {
    #[inline]
    fn into_response(self) -> Response {
        wafi_http_types::Response::new(Body::empty())
    }
}

impl IntoResponse for Infallible {
    #[inline]
    fn into_response(self) -> Response {
        match self {}
    }
}

impl IntoResponse for StatusCode {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = wafi_http_types::Response::new(Body::empty());
        *resp.status_mut() = self;
        resp
    }
}

impl IntoResponse for &'static str {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = wafi_http_types::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    }
}

impl IntoResponse for String {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = wafi_http_types::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    }
}

impl IntoResponse for &'static [u8] {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = wafi_http_types::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp
    }
}

impl IntoResponse for Vec<u8> {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = wafi_http_types::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp
    }
}

impl IntoResponse for Bytes {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = wafi_http_types::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    #[inline]
    fn into_response(self) -> Response {
        match self {
            Ok(ok) => ok.into_response(),
            Err(err) => err.into_response(),
        }
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, R) {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        *resp.status_mut() = self.0;
        resp
    }
}

impl<R: IntoResponse> IntoResponse for (HeaderMap, R) {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        extend_headers(resp.headers_mut(), self.0);
        resp
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, HeaderMap, R) {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = self.2.into_response();
        *resp.status_mut() = self.0;
        extend_headers(resp.headers_mut(), self.1);
        resp
    }
}

impl<K, V, const N: usize> IntoResponse for [(K, V); N]
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
{
    fn into_response(self) -> Response {
        (self, ()).into_response()
    }
}

impl<K, V, R, const N: usize> IntoResponse for ([(K, V); N], R)
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
    R: IntoResponse,
{
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        for (k, v) in self.0 {
            if let (Ok(name), Ok(val)) = (k.try_into(), v.try_into()) {
                resp.headers_mut().insert(name, val);
            }
        }
        resp
    }
}

impl<K, V, R, const N: usize> IntoResponse for (StatusCode, [(K, V); N], R)
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
    R: IntoResponse,
{
    fn into_response(self) -> Response {
        let mut resp = self.2.into_response();
        *resp.status_mut() = self.0;
        for (k, v) in self.1 {
            if let (Ok(name), Ok(val)) = (k.try_into(), v.try_into()) {
                resp.headers_mut().insert(name, val);
            }
        }
        resp
    }
}

impl<S, E> IntoResponse for Sse<S>
where
    S: Stream<Item = Result<Event, E>> + Send + 'static,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>> + 'static,
{
    #[inline]
    fn into_response(self) -> Response {
        self.into_http_response()
    }
}

fn extend_headers(dst: &mut HeaderMap, src: HeaderMap) {
    let mut current: Option<HeaderName> = None;
    for (name, value) in src {
        if let Some(n) = name {
            dst.insert(n.clone(), value);
            current = Some(n);
        } else if let Some(n) = &current {
            dst.append(n.clone(), value);
        }
    }
}

/// JSON request extractor and response serializer (`application/json`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match wafi_common::json::to_vec(&self.0) {
            Ok(bytes) => {
                let mut resp = wafi_http_types::Response::new(Body::from(bytes));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                resp
            }
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("JSON serialization error: {err}"),
            )
                .into_response(),
        }
    }
}
