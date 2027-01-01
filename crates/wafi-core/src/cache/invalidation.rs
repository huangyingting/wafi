//! Invalidation by unsafe requests (RFC 9111 §4.4): after a non-error
//! response to one, no variant of the URI, stored or being fetched, may be
//! served again.
//!
//! Entries are not searched for: a cache holds many, and clients send as
//! many unsafe requests as they like. Each URI hashes to a slot holding the
//! number of its last invalidation, and an entry fetched before that is not
//! served. URIs that share a slot cost each other a miss, never a stale
//! answer.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use wafi_common::cache::FastState;
use wafi_http::router::{Request, Response};
use wafi_http_types::{HeaderMap, Uri, header};

use super::{AsSent, Cache, sent};

/// One per `u16`: 512 KiB a cache.
const SLOTS: usize = 1 << 16;

pub(super) struct Invalidations {
    count: AtomicU64,
    slots: Box<[AtomicU64]>,
    keys: FastState,
}

/// When an entry's request went upstream, against invalidations of its URI.
#[derive(Clone, Copy, Default)]
pub(super) struct Stamp {
    slot: u16,
    at: u64,
}

impl Invalidations {
    pub(super) fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            slots: (0..SLOTS).map(|_| AtomicU64::new(0)).collect(),
            keys: FastState::default(),
        }
    }

    fn slot(&self, key: &str) -> u16 {
        // The URI's part of the key: what `key` adds makes variants of it.
        let uri = key.split("\0\u{1}").next().unwrap_or(key);
        self.keys.hash_bytes(uri.as_bytes()) as u16
    }

    /// Taken before the request for `key` goes upstream.
    pub(super) fn stamp(&self, key: &str) -> Stamp {
        Stamp {
            slot: self.slot(key),
            at: self.count.load(SeqCst),
        }
    }

    /// Whether no invalidation came since the stamp.
    pub(super) fn current(&self, stamp: Stamp) -> bool {
        self.slots[usize::from(stamp.slot)].load(SeqCst) <= stamp.at
    }

    fn invalidate(&self, key: &str) {
        let n = self.count.fetch_add(1, SeqCst) + 1;
        self.slots[usize::from(self.slot(key))].fetch_max(n, SeqCst);
    }
}

impl Cache {
    /// Forward a request with an unsafe method, and after a non-error
    /// response forget what it may have changed.
    pub(super) async fn forward_unsafe<F, Fut>(
        &self,
        req: Request,
        as_sent: Option<AsSent>,
        inner: F,
    ) -> Response
    where
        F: FnOnce(Request) -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        let host = crate::sites::request_host(&req).unwrap_or_default();
        let uri = req.uri().clone();
        let response = inner(req).await;
        let status = response.status();
        if status.is_success() || status.is_redirection() {
            let headers = sent(as_sent.as_deref(), response.headers());
            self.invalidate(&host, &uri, &headers);
        }
        response
    }

    /// Forget `uri` of `host` and what the response's `Location` and
    /// `Content-Location` name on the same host.
    fn invalidate(&self, host: &str, uri: &Uri, response: &HeaderMap) {
        self.invalidate_uri(host, uri);
        for name in [header::LOCATION, header::CONTENT_LOCATION] {
            let named = response
                .get(name)
                .and_then(|value| same_host(value.to_str().ok()?, host));
            if let Some(named) = named {
                self.invalidate_uri(host, &named);
            }
        }
    }

    fn invalidate_uri(&self, host: &str, uri: &Uri) {
        let uri = self
            .without_ignored(uri)
            .map_or(Cow::Borrowed(uri), Cow::Owned);
        self.invalidations
            .invalidate(&Self::cache_key(host, &uri, self.path_case));
    }
}

/// A URI reference (absolute, or an absolute path) on `host`. Relative
/// paths and other hosts give None.
fn same_host(value: &str, host: &str) -> Option<Uri> {
    let value = value.split('#').next()?;
    let uri: Uri = value.parse().ok()?;
    match uri.authority() {
        Some(authority) => {
            let named =
                crate::sites::strip_authority_host_port_bytes(authority.as_str().as_bytes());
            named.eq_ignore_ascii_case(host.as_bytes()).then_some(uri)
        }
        None => (value.starts_with('/') && !value.starts_with("//")).then_some(uri),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::tests::{make_req, test_cache, test_cache_keyed, text};
    use wafi_http::Body;
    use wafi_http_types::{Method, StatusCode};

    /// An upstream answering 200 `body`, cacheable for a minute.
    fn origin(body: &'static str) -> impl FnOnce(Request) -> std::future::Ready<Response> + Send {
        move |_| {
            std::future::ready(
                wafi_http_types::Response::builder()
                    .header(header::CACHE_CONTROL, "max-age=60")
                    .body(Body::from(body))
                    .unwrap(),
            )
        }
    }

    fn status(
        status: StatusCode,
        headers: &'static [(&'static str, &'static str)],
    ) -> impl FnOnce(Request) -> std::future::Ready<Response> + Send {
        move |_| {
            let mut response = wafi_http_types::Response::builder().status(status);
            for (name, value) in headers {
                response = response.header(*name, *value);
            }
            std::future::ready(response.body(Body::empty()).unwrap())
        }
    }

    async fn get(
        cache: &std::sync::Arc<Cache>,
        uri: &str,
        headers: &[(&str, &str)],
        body: &'static str,
    ) -> String {
        let response = cache
            .serve(make_req(uri, headers), false, origin(body))
            .await;
        text(response).await.2
    }

    async fn send(
        cache: &std::sync::Arc<Cache>,
        method: Method,
        uri: &str,
        code: StatusCode,
        headers: &'static [(&'static str, &'static str)],
    ) {
        let mut req = make_req(uri, &[]);
        *req.method_mut() = method;
        let response = cache.serve(req, false, status(code, headers)).await;
        assert_eq!(response.status(), code);
    }

    #[tokio::test]
    async fn a_successful_unsafe_request_drops_every_variant_of_the_uri() {
        let cache = test_cache_keyed(&["x-tenant"]);
        let a: &[(&str, &str)] = &[("x-tenant", "a")];
        let b: &[(&str, &str)] = &[("x-tenant", "b")];
        for method in [
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::from_bytes(b"PROPPATCH").unwrap(),
        ] {
            assert_eq!(get(&cache, "/item", a, "a1").await, "a1");
            assert_eq!(get(&cache, "/item", b, "b1").await, "b1");
            assert_eq!(get(&cache, "/other", a, "o1").await, "o1");
            send(&cache, method.clone(), "/item", StatusCode::OK, &[]).await;
            assert_eq!(get(&cache, "/item", a, "a2").await, "a2", "{method}");
            assert_eq!(get(&cache, "/item", b, "b2").await, "b2", "{method}");
            assert_eq!(get(&cache, "/other", a, "o2").await, "o1", "{method}");
            cache.purge(None, None);
        }
    }

    #[tokio::test]
    async fn errors_and_safe_methods_keep_the_entry() {
        let cache = test_cache();
        assert_eq!(get(&cache, "/item", &[], "1").await, "1");
        for code in [
            StatusCode::BAD_REQUEST,
            StatusCode::FORBIDDEN,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            send(&cache, Method::POST, "/item", code, &[]).await;
        }
        send(&cache, Method::OPTIONS, "/item", StatusCode::OK, &[]).await;
        assert_eq!(get(&cache, "/item", &[], "2").await, "1");
        send(&cache, Method::POST, "/item", StatusCode::SEE_OTHER, &[]).await;
        assert_eq!(get(&cache, "/item", &[], "3").await, "3");
    }

    #[tokio::test]
    async fn location_and_content_location_of_the_same_host_are_dropped() {
        let cache = test_cache();
        for uri in ["/list", "/doc?v=1", "/kept", "/items"] {
            assert_eq!(get(&cache, uri, &[], "1").await, "1");
        }
        send(
            &cache,
            Method::POST,
            "/items",
            StatusCode::CREATED,
            &[
                ("location", "/list#top"),
                ("content-location", "https://EXAMPLE.test:8443/doc?v=1"),
            ],
        )
        .await;
        for uri in ["/list", "/doc?v=1", "/items"] {
            assert_eq!(get(&cache, uri, &[], "2").await, "2", "{uri}");
        }
        for location in ["https://other.test/kept", "//other.test/kept", "kept", ""] {
            assert!(same_host(location, "example.test").is_none(), "{location}");
        }
        assert_eq!(get(&cache, "/kept", &[], "2").await, "1");
    }

    #[tokio::test]
    async fn a_fetch_under_way_does_not_store_what_was_invalidated() {
        let cache = test_cache();
        let changing = cache.clone();
        // The update arrives while the old representation is on its way.
        let response = cache
            .serve(make_req("/item", &[]), false, move |req| async move {
                send(&changing, Method::PUT, "/item", StatusCode::OK, &[]).await;
                origin("old")(req).await
            })
            .await;
        assert_eq!(text(response).await.2, "old");
        assert_eq!(get(&cache, "/item", &[], "new").await, "new");
    }
}
