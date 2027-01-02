//! The response cache of proxy sites (`cache`): a shared HTTP cache in
//! memory (RFC 9111).
//!
//! * Stored: GET responses with explicit freshness (`s-maxage`, `max-age`,
//!   `Expires`), or 200s for `default_ttl_secs`. Not stored: `no-store`,
//!   `private`, `no-cache`, `Set-Cookie`, `Vary: *`, responses over
//!   `max_entry_bytes`.
//! * Authenticated requests (`Authorization`, a caller the gateway
//!   authenticated, a `forward_auth` site) are answered from the cache, and
//!   stored, only for responses marked `public`, `s-maxage` or
//!   `must-revalidate` (§3.5).
//! * `Vary` keeps a response per variant (up to 8).
//! * Stale entries with validators are revalidated (`If-None-Match`,
//!   `If-Modified-Since`); `stale-if-error` (or `stale_if_error_secs`)
//!   serves a stale entry when the upstream fails, and
//!   `stale-while-revalidate` (or `stale_while_revalidate_secs`) serves it at
//!   once while it is refreshed behind (RFC 5861; not for
//!   `must-revalidate`, `proxy-revalidate` or, for the latter, `s-maxage`).
//! * A `Range` is answered from a fresh entry; without one the request
//!   passes through and nothing is stored.
//! * A GET or HEAD with a body passes through: the key holds none of it.
//! * Response header rules and CORS are applied to every response served,
//!   not stored ([`AsSent`]).
//! * `key` drops query parameters (also from the upstream's request) and
//!   adds headers or cookies to the key.
//! * `Cache-Tag` and `Surrogate-Key` name an entry for purging.
//! * Concurrent misses for one entry wait for the first (request
//!   collapsing).
//! * A non-error response to an unsafe method invalidates the URI and the
//!   `Location` and `Content-Location` it names (RFC 9111 §4.4).
//! * Clients' `If-None-Match` / `If-Modified-Since` get 304s from the
//!   cache. Clients' `Cache-Control` is ignored unless
//!   `honor_client_no_cache` (as nginx and Varnish).
//! * `Cache-Status` (RFC 9211) tells what happened.

mod invalidation;

use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use wafi_common::future::BoxFuture;
use wafi_common::sharded::ShardedMap;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::body::Frame;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};

/// The changes a caller makes to the headers of every response the cache
/// hands it (response header rules, CORS). The cache judges storability and
/// `Vary` with them applied, and keeps the upstream's own headers: what the
/// rules take from one request never reaches another.
pub type AsSent = Box<dyn Fn(&mut HeaderMap) + Send + Sync>;

/// What a request without a body still owes before the cache may answer it
/// (the WAF's body phase, left pending while the stream had not ended): it
/// gives the request back, or the refusal that answers it.
pub type Judge = Box<dyn FnOnce(Request) -> BoxFuture<'static, Result<Request, Response>> + Send>;

/// `headers` as the caller will send them.
fn sent<'a>(
    as_sent: Option<&(dyn Fn(&mut HeaderMap) + Send + Sync)>,
    headers: &'a HeaderMap,
) -> Cow<'a, HeaderMap> {
    match as_sent {
        Some(apply) => {
            let mut headers = headers.clone();
            apply(&mut headers);
            Cow::Owned(headers)
        }
        None => Cow::Borrowed(headers),
    }
}

const MAX_VARIANTS: usize = 8;
/// Bounds on a response's tags; one with more is not stored, since purging
/// by a tag left out would miss it.
const MAX_TAGS: usize = 64;
const MAX_TAG_BYTES: usize = 128;
/// A header or cookie value in the key may be this long; longer requests
/// bypass the cache.
const MAX_KEY_VALUE: usize = 1024;
/// Refreshes running behind stale answers, per site.
const MAX_REVALIDATIONS: usize = 64;
/// Stale entries with validators are kept this long for revalidation.
const KEEP_FOR_REVALIDATION: Duration = Duration::from_secs(600);
const NAME: &str = "wafi-gateway";

struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    /// Request header values the response varies on.
    vary: Vec<(HeaderName, Option<HeaderValue>)>,
    stored: Instant,
    /// `Age` when it was received.
    initial_age: Duration,
    fresh_for: Duration,
    /// How long past freshness it may answer for a failing upstream.
    stale_if_error: Duration,
    /// How long past freshness it may answer while being refreshed.
    stale_while_revalidate: Duration,
    /// May answer authenticated requests.
    shared_with_auth: bool,
    tags: Vec<String>,
    stamp: invalidation::Stamp,
}

impl Entry {
    fn age(&self) -> Duration {
        self.initial_age + self.stored.elapsed()
    }

    fn fresh(&self) -> bool {
        self.age() < self.fresh_for
    }

    fn validators(&self) -> (Option<&HeaderValue>, Option<&HeaderValue>) {
        (
            self.headers.get(header::ETAG),
            self.headers.get(header::LAST_MODIFIED),
        )
    }

    fn retention(&self) -> Duration {
        let stale = self.stale_if_error.max(self.stale_while_revalidate);
        let keep = match self.validators() {
            (None, None) => stale,
            _ => stale.max(KEEP_FOR_REVALIDATION),
        };
        (self.fresh_for + keep).saturating_sub(self.initial_age)
    }

    fn weight(&self) -> u64 {
        let headers: usize = self
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        let vary: usize = self
            .vary
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_ref().map_or(0, HeaderValue::len))
            .sum();
        let tags: usize = self.tags.iter().map(String::len).sum();
        (self.body.len() + headers + vary + tags + 256) as u64
    }

    fn matches(&self, request: &HeaderMap) -> bool {
        self.vary
            .iter()
            .all(|(name, value)| matches_header(request, name, value.as_ref()))
    }
}

/// Copy a `HeaderValue` into an independent allocation so long-lived cache
/// entries never pin a shared wire-header `Bytes` slab (which could retain
/// stripped request/response padding or client credentials such as
/// `Authorization` / `Cookie` past the request lifetime).
fn detach_header_value(value: &HeaderValue) -> HeaderValue {
    let mut out = HeaderValue::from_bytes(value.as_bytes()).expect("valid HeaderValue");
    if value.is_sensitive() {
        out.set_sensitive(true);
    }
    out
}

fn matches_header(headers: &HeaderMap, name: &HeaderName, expected: Option<&HeaderValue>) -> bool {
    let mut iter = headers.get_all(name).iter();
    match (iter.next(), iter.next()) {
        (None, _) => expected.is_none(),
        (Some(v), None) => expected == Some(v),
        (Some(first), Some(second)) => {
            let mut buf = Vec::with_capacity(first.len() + second.len() + 2);
            buf.extend_from_slice(first.as_bytes());
            buf.extend_from_slice(b", ");
            buf.extend_from_slice(second.as_bytes());
            for v in iter {
                buf.extend_from_slice(b", ");
                buf.extend_from_slice(v.as_bytes());
            }
            expected.is_some_and(|e| e.as_bytes() == buf.as_slice())
        }
    }
}

/// A header's values as one detached `HeaderValue` (comma-joined).
fn joined_detached(headers: &HeaderMap, name: &HeaderName) -> Option<HeaderValue> {
    let values: Vec<&[u8]> = headers.get_all(name).iter().map(|v| v.as_bytes()).collect();
    match values.len() {
        0 => None,
        1 => headers.get(name).map(detach_header_value),
        _ => HeaderValue::from_bytes(&values.join(&b", "[..])).ok(),
    }
}

#[derive(Clone)]
struct Variants(Arc<Vec<Arc<Entry>>>);

pub struct Cache {
    config: crate::config::Cache,
    entries: wafi_common::cache::Cache<String, Variants>,
    locks: Arc<ShardedMap<String, Arc<tokio::sync::Mutex<()>>>>,
    lookups: wafi_common::metrics::IntCounterVec,
    bytes: wafi_common::metrics::IntGauge,
    revalidations: Arc<tokio::sync::Semaphore>,
    invalidations: invalidation::Invalidations,
    site: String,
    /// The site's `path_case`: keys and purges fold case with it.
    path_case: crate::paths::PathCase,
}

/// What the response directives say.
#[derive(Default)]
struct Directives {
    no_store: bool,
    no_cache: bool,
    private: bool,
    public: bool,
    must_revalidate: bool,
    s_maxage: Option<u64>,
    max_age: Option<u64>,
    stale_if_error: Option<u64>,
    stale_while_revalidate: Option<u64>,
}

fn directives(headers: &HeaderMap) -> Directives {
    let mut d = Directives::default();
    for value in headers.get_all(header::CACHE_CONTROL).iter() {
        let Ok(value) = value.to_str() else { continue };
        for item in value.split(',') {
            let (name, arg) = match item.split_once('=') {
                Some((n, a)) => (n.trim(), Some(a.trim().trim_matches('"'))),
                None => (item.trim(), None),
            };
            let seconds = || arg.and_then(|a| a.parse::<u64>().ok());
            match name.to_ascii_lowercase().as_str() {
                "no-store" => d.no_store = true,
                // A qualified no-cache (with field names) is treated as plain.
                "no-cache" => d.no_cache = true,
                "private" => d.private = true,
                "public" => d.public = true,
                "must-revalidate" | "proxy-revalidate" => d.must_revalidate = true,
                "s-maxage" => d.s_maxage = seconds(),
                "max-age" => d.max_age = seconds(),
                "stale-if-error" => d.stale_if_error = seconds(),
                "stale-while-revalidate" => d.stale_while_revalidate = seconds(),
                _ => {}
            }
        }
    }
    d
}

fn date(headers: &HeaderMap, name: header::HeaderName) -> Option<SystemTime> {
    wafi_common::http_date::parse(headers.get(name)?.to_str().ok()?)
}

/// Cleans up a key's collapsing mutex entry when the last handle drops,
/// including when a waiter times out or is cancelled before acquiring the lock.
struct LockSlot {
    key: String,
    locks: Arc<ShardedMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Drop for LockSlot {
    fn drop(&mut self) {
        self.locks
            .remove_if(&self.key, |_, lock| Arc::strong_count(lock) == 1);
    }
}

/// Lock for one entry's miss; the lock's slot goes when nobody waits.
/// Field order matters: `guard` drops before `_slot` so `Arc::strong_count`
/// drops to 1 before `LockSlot::drop` checks whether to remove the map entry.
struct Fill {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    _slot: LockSlot,
}

/// A request's place in the cache, on its way to the upstream.
struct Lookup {
    key: String,
    /// The entry to revalidate.
    stale: Option<Arc<Entry>>,
    fill: Option<Fill>,
    vary_headers: Option<HeaderMap>,
    authenticated: bool,
    as_sent: Option<AsSent>,
}

/// A stale entry to refresh behind its answer.
struct Refresh {
    key: String,
    entry: Arc<Entry>,
    vary_headers: Option<HeaderMap>,
    authenticated: bool,
    as_sent: Option<AsSent>,
}

impl Cache {
    pub fn new(
        config: &crate::config::Cache,
        site: &str,
        path_case: crate::paths::PathCase,
        lookups: wafi_common::metrics::IntCounterVec,
        bytes: wafi_common::metrics::IntGauge,
    ) -> Self {
        Self {
            path_case,
            entries: wafi_common::cache::Cache::new(config.max_bytes),
            config: config.clone(),
            locks: Arc::default(),
            revalidations: Arc::new(tokio::sync::Semaphore::new(MAX_REVALIDATIONS)),
            invalidations: invalidation::Invalidations::new(),
            lookups,
            bytes,
            site: site.to_string(),
        }
    }

    fn count(&self, result: &str) {
        self.lookups
            .with_label_values(&[self.site.as_str(), result])
            .inc();
    }

    /// Drop entries: those whose path starts with `prefix` and, with `tag`,
    /// that carry it; all without either.
    pub fn purge(&self, prefix: Option<&str>, tag: Option<&str>) {
        if prefix.is_none() && tag.is_none() {
            self.entries.clear();
        } else {
            let norm = prefix.map(|prefix| {
                let norm = crate::sites::encode_uri_path_bytes(
                    &crate::security::policy::normalize_path(prefix),
                );
                self.path_case.fold(&norm).into_owned()
            });
            self.entries.retain(|key, variants| {
                let path = key.split('\0').nth(1).unwrap_or("");
                let in_prefix = norm.as_ref().is_none_or(|p| path.starts_with(p.as_str()));
                let tagged = tag
                    .is_none_or(|tag| variants.0.iter().any(|e| e.tags.iter().any(|t| t == tag)));
                !(in_prefix && tagged)
            });
        }
        self.bytes.set(self.entries.weight() as i64);
    }

    /// `uri` without the query parameters `key.ignore_query` names (None:
    /// unchanged). They are left out of the upstream's request as well, so a
    /// response can never depend on what its key does not hold.
    fn without_ignored(&self, uri: &wafi_http_types::Uri) -> Option<wafi_http_types::Uri> {
        let ignored = &self.config.key.ignore_query;
        let query = uri.query().filter(|_| !ignored.is_empty())?;
        let is_ignored = |pair: &str| {
            let name = pair.split_once('=').map_or(pair, |(name, _)| name);
            ignored
                .iter()
                .any(|pattern| match pattern.strip_suffix('*') {
                    Some(prefix) => name.starts_with(prefix),
                    None => name == pattern,
                })
        };
        if !query.split('&').any(is_ignored) {
            return None;
        }
        let kept: Vec<&str> = query.split('&').filter(|p| !is_ignored(p)).collect();
        let path_and_query = if kept.is_empty() {
            uri.path().to_string()
        } else {
            format!("{}?{}", uri.path(), kept.join("&"))
        };
        let mut parts = uri.clone().into_parts();
        parts.path_and_query = Some(path_and_query.parse().ok()?);
        wafi_http_types::Uri::from_parts(parts).ok()
    }

    /// The entry's key: host, path, query, and the headers and cookies
    /// `key` adds. None when one of those is too long to keep.
    fn key(&self, host: &str, uri: &wafi_http_types::Uri, headers: &HeaderMap) -> Option<String> {
        let mut key = Self::cache_key(host, uri, self.path_case);
        // `\u{1}` cannot start a query, so added parts never pass for one.
        let mut add = |kind: &str, name: &str, value: &[u8]| {
            if value.len() > MAX_KEY_VALUE {
                return None;
            }
            key.push_str("\0\u{1}");
            key.push_str(kind);
            key.push_str(name);
            key.push('=');
            // Bytes outside ASCII one for one: no two values share a key.
            key.extend(value.iter().map(|&b| char::from(b)));
            Some(())
        };
        for name in &self.config.key.headers {
            for value in headers.get_all(name.as_str()) {
                add("h:", name, value.as_bytes())?;
            }
        }
        if !self.config.key.cookies.is_empty() {
            let pairs = headers
                .get_all(header::COOKIE)
                .iter()
                .flat_map(|v| v.as_bytes().split(|&b| b == b';'));
            for pair in pairs {
                let pair = pair.trim_ascii();
                let Some(eq) = pair.iter().position(|&b| b == b'=') else {
                    continue;
                };
                if let Some(name) = self
                    .config
                    .key
                    .cookies
                    .iter()
                    .find(|name| name.as_bytes() == &pair[..eq])
                {
                    add("c:", name, &pair[eq + 1..])?;
                }
            }
        }
        Some(key)
    }

    fn cache_key(host: &str, uri: &wafi_http_types::Uri, case: crate::paths::PathCase) -> String {
        // Re-encode URI-reserved delimiters (`?`, `#`, `%`, spaces, etc.) after
        // path normalization and separate host/path/query with `\0` so `%3F` in
        // a path can never collide with a real `?` query string and cache keys
        // match `ProxyRoute::upstream_target`.
        let norm_path = crate::sites::encode_uri_path_bytes(
            &crate::security::policy::normalize_path(uri.path()),
        );
        // A site that ignores case serves one entry for every spelling, and
        // a purge by prefix drops them all.
        let norm_path = case.fold(&norm_path);
        match uri.query() {
            Some(q) => format!("{host}\0{norm_path}\0{q}"),
            None => format!("{host}\0{norm_path}"),
        }
    }

    fn evict_variant(&self, key: &str, vary: &[(HeaderName, Option<HeaderValue>)]) {
        let Some(existing) = self.entries.get(key) else {
            return;
        };
        let mut variants: Vec<Arc<Entry>> = existing.0.as_ref().clone();
        variants.retain(|e| e.vary != vary);
        if variants.is_empty() {
            self.entries.remove(key);
        } else {
            let ttl = variants.iter().map(|e| e.retention()).max();
            let weight = variants.iter().map(|e| e.weight()).sum();
            self.entries
                .insert(key.to_string(), Variants(Arc::new(variants)), weight, ttl);
        }
        self.bytes.set(self.entries.weight() as i64);
    }

    fn lookup(&self, key: &str, request: &HeaderMap, authenticated: bool) -> Option<Arc<Entry>> {
        self.entries
            .get(key)?
            .0
            .iter()
            .find(|e| {
                self.invalidations.current(e.stamp)
                    && e.matches(request)
                    && (!authenticated || e.shared_with_auth)
            })
            .cloned()
    }

    /// Serve `req` from the cache, or through `inner` (the proxy),
    /// storing what may be stored. A request with a body goes to `inner`.
    pub async fn serve<F, Fut>(
        self: &Arc<Self>,
        req: Request,
        authenticated: bool,
        inner: F,
    ) -> Response
    where
        F: FnOnce(Request) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Response> + Send + 'static,
    {
        self.serve_with_vary_headers(req, None, authenticated, None, None, inner)
            .await
    }

    /// Like [`Self::serve`], evaluating `Vary` variant keys against
    /// `vary_headers` (the canonical upstream-visible headers after
    /// sanitization, `X-Forwarded-*` synthesis, and request header rules)
    /// when supplied, preventing cache poisoning via spoofed headers that are
    /// stripped or rewritten before reaching the origin.
    ///
    /// `as_sent` is what the caller does to the headers of every response it
    /// is handed (see [`AsSent`]). `judge` runs for a request that turns out
    /// to have no body, before it is looked up (see [`Judge`]); one with a
    /// body goes to `inner` as it is.
    pub async fn serve_with_vary_headers<F, Fut>(
        self: &Arc<Self>,
        mut req: Request,
        vary_headers: Option<HeaderMap>,
        authenticated: bool,
        as_sent: Option<AsSent>,
        judge: Option<Judge>,
        inner: F,
    ) -> Response
    where
        F: FnOnce(Request) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Response> + Send + 'static,
    {
        let method = req.method().clone();
        let cacheable_request = (method == Method::GET || method == Method::HEAD)
            && !req.headers().contains_key(header::UPGRADE);
        if !cacheable_request {
            if method.is_safe() {
                return inner(req).await;
            }
            return self.forward_unsafe(req, as_sent, inner).await;
        }
        // The key holds nothing of a body, which an application may read.
        if has_body(&mut req).await {
            self.count("bypass");
            return inner(req).await;
        }
        if let Some(judge) = judge {
            req = match judge(req).await {
                Ok(req) => req,
                Err(refusal) => return refusal,
            };
        }
        if let Some(uri) = self.without_ignored(req.uri()) {
            *req.uri_mut() = uri;
        }
        let authenticated = authenticated
            || req.headers().contains_key(header::AUTHORIZATION)
            || vary_headers
                .as_ref()
                .is_some_and(|h| h.contains_key(header::AUTHORIZATION));
        let host = crate::sites::request_host(&req).unwrap_or_default();
        let key_headers = vary_headers.as_ref().unwrap_or_else(|| req.headers());
        let Some(key) = self.key(&host, req.uri(), key_headers) else {
            self.count("bypass");
            return inner(req).await;
        };
        let client_no_cache = self.config.honor_client_no_cache && {
            let d = directives(req.headers());
            d.no_cache || d.no_store || d.max_age == Some(0)
        };
        let mut stale = None;
        if !client_no_cache {
            let vary_ref = vary_headers.as_ref().unwrap_or_else(|| req.headers());
            if let Some(entry) = self.lookup(&key, vary_ref, authenticated) {
                if entry.fresh() {
                    self.count("hit");
                    return self.answer(&entry, &req, "hit");
                }
                stale = Some(entry);
            }
        }
        if req.headers().contains_key(header::RANGE) {
            self.count("miss");
            let mut response = inner(req).await;
            mark(&mut response, "fwd=miss");
            return response;
        }
        // Within `stale-while-revalidate`: answered now, refreshed behind.
        if let Some(entry) = &stale
            && entry.age() < entry.fresh_for + entry.stale_while_revalidate
        {
            self.count("stale");
            let response = self.answer(entry, &req, "hit; fwd=stale");
            let refresh = Refresh {
                key,
                entry: entry.clone(),
                vary_headers,
                authenticated,
                as_sent,
            };
            self.revalidate_behind(&req, refresh, inner);
            return response;
        }
        // One miss at a time per entry; the others wait for its response.
        let mut fill = None;
        if method == Method::GET && !client_no_cache && self.config.lock_timeout_ms > 0 {
            let slot = LockSlot {
                key: key.clone(),
                locks: self.locks.clone(),
            };
            let lock = self.locks.entry(key.clone()).or_default().clone();
            let wait = Duration::from_millis(self.config.lock_timeout_ms);
            let acquired = tokio::time::timeout(wait, lock.lock_owned()).await;
            if let Ok(guard) = acquired {
                fill = Some(Fill {
                    _guard: guard,
                    _slot: slot,
                });
                let vary_ref = vary_headers.as_ref().unwrap_or_else(|| req.headers());
                if let Some(entry) = self.lookup(&key, vary_ref, authenticated)
                    && entry.fresh()
                {
                    self.count("hit");
                    return self.answer(&entry, &req, "hit; collapsed");
                }
            }
            // If `acquired` timed out (or this future is cancelled mid-await),
            // `lock` / the `lock_owned()` future drops before `slot`, so
            // `LockSlot::drop` reclaims the ShardedMap entry when nobody else waits.
        }
        let lookup = Lookup {
            key,
            stale,
            fill,
            vary_headers,
            authenticated,
            as_sent,
        };
        self.fetch(req, lookup, inner).await
    }

    /// Refresh a stale entry without anyone waiting: one refresh per entry
    /// at a time, and a bounded number per site.
    fn revalidate_behind<F, Fut>(self: &Arc<Self>, req: &Request, refresh: Refresh, inner: F)
    where
        F: FnOnce(Request) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Response> + Send + 'static,
    {
        let Ok(permit) = self.revalidations.clone().try_acquire_owned() else {
            return;
        };
        let Refresh {
            key,
            entry,
            vary_headers,
            authenticated,
            as_sent,
        } = refresh;
        // `slot` is declared first so the lock's handle goes before it.
        let slot = LockSlot {
            key: key.clone(),
            locks: self.locks.clone(),
        };
        let lock = self.locks.entry(key.clone()).or_default().clone();
        let Ok(guard) = lock.try_lock_owned() else {
            return;
        };
        let fill = Fill {
            _guard: guard,
            _slot: slot,
        };
        let mut request = wafi_http_types::Request::new(Body::empty());
        *request.method_mut() = Method::GET;
        *request.uri_mut() = req.uri().clone();
        *request.version_mut() = req.version();
        *request.headers_mut() = req.headers().clone();
        *request.extensions_mut() = req.extensions().clone();
        for name in [
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
        ] {
            request.headers_mut().remove(name);
        }
        let cache = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let lookup = Lookup {
                key,
                stale: Some(entry),
                fill: Some(fill),
                vary_headers,
                authenticated,
                as_sent,
            };
            let response = cache.fetch(request, lookup, inner).await;
            // Read to the end: that is what stores it.
            let mut body = response.into_body();
            while let Some(Ok(_)) = wafi_http_types::body::util::BodyExt::frame(&mut body).await {}
        });
    }

    /// Go to the upstream (revalidating `stale`), and store what may be.
    async fn fetch<F, Fut>(self: &Arc<Self>, mut req: Request, lookup: Lookup, inner: F) -> Response
    where
        F: FnOnce(Request) -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        let Lookup {
            key,
            stale,
            fill,
            vary_headers,
            authenticated,
            as_sent,
        } = lookup;
        let as_sent = as_sent.as_deref();
        let method = req.method().clone();
        // The client's own headers (conditional validators go by them) and
        // canonical upstream-visible headers (Vary variants go by them).
        let client_headers = req.headers().clone();
        let vary_snapshot = vary_headers.unwrap_or_else(|| client_headers.clone());
        // Revalidate a stale entry, unless the client brought its own
        // conditions.
        let client_conditional = req.headers().contains_key(header::IF_NONE_MATCH)
            || req.headers().contains_key(header::IF_MODIFIED_SINCE);
        let mut revalidating = false;
        if let Some(entry) = &stale
            && method == Method::GET
            && !client_conditional
        {
            let (etag, modified) = entry.validators();
            if let Some(etag) = etag {
                req.headers_mut()
                    .insert(header::IF_NONE_MATCH, etag.clone());
                revalidating = true;
            } else if let Some(modified) = modified {
                req.headers_mut()
                    .insert(header::IF_MODIFIED_SINCE, modified.clone());
                revalidating = true;
            }
        }
        let stamp = self.invalidations.stamp(&key);
        let mut response = inner(req).await;
        let status = response.status();

        if let Some(entry) = &stale {
            if revalidating && status == StatusCode::NOT_MODIFIED {
                let not_modified = response.headers();
                let renewed =
                    self.refresh(entry, not_modified, authenticated, &vary_snapshot, as_sent);
                match renewed {
                    Ok(mut refreshed) => {
                        refreshed.stamp = stamp;
                        let refreshed = Arc::new(refreshed);
                        if refreshed.vary != entry.vary {
                            self.evict_variant(&key, &entry.vary);
                        }
                        self.put(&key, refreshed.clone());
                        self.count("revalidated");
                        return self.respond(
                            &refreshed,
                            &method,
                            &client_headers,
                            "hit; fwd=stale; fwd-status=304",
                        );
                    }
                    Err(merged_headers) => {
                        // The 304 response updated directives or Vary in a way
                        // that forbids shared caching (e.g. private, no-store,
                        // no-cache, Set-Cookie, Vary: *). Evict the stale
                        // entry and serve this caller once without storing.
                        self.evict_variant(&key, &entry.vary);
                        self.count("expired");
                        let body = if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from(entry.body.clone())
                        };
                        let mut out = Response::new(body);
                        *out.status_mut() = entry.status;
                        *out.headers_mut() = merged_headers;
                        mark(&mut out, "fwd=stale; fwd-status=304");
                        return out;
                    }
                }
            }
            if (status.is_server_error() || status == StatusCode::GATEWAY_TIMEOUT)
                && entry.age() < entry.fresh_for + entry.stale_if_error
                && self.invalidations.current(entry.stamp)
            {
                self.count("stale");
                return self.respond(
                    entry,
                    &method,
                    &client_headers,
                    "hit; fwd=stale; fwd-status=error",
                );
            }
        }
        if method == Method::HEAD {
            self.count("miss");
            mark(&mut response, "fwd=miss");
            return response;
        }
        let judged = sent(as_sent, response.headers());
        let policy = self.storable(status, &judged, authenticated);
        drop(judged);
        match policy {
            Some(policy) => {
                self.count("miss");
                mark(&mut response, "fwd=miss; stored");
                let (parts, body) = response.into_parts();
                let vary: Vec<_> = policy
                    .vary
                    .iter()
                    .map(|name| (name.clone(), joined_detached(&vary_snapshot, name)))
                    .collect();
                if let Some(entry) = &stale
                    && entry.vary != vary
                {
                    self.evict_variant(&key, &entry.vary);
                }
                let fill_body = FillBody {
                    inner: body,
                    buffer: Vec::new(),
                    size: 0,
                    max: self.config.max_entry_bytes,
                    expected: parts
                        .headers
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok()?.parse().ok()),
                    done: Some(Pending {
                        cache: self.clone(),
                        key,
                        status: parts.status,
                        headers: stored_headers(&parts.headers),
                        vary,
                        policy,
                        stamp,
                        _fill: fill,
                    }),
                };
                Response::from_parts(parts, Body::new(fill_body))
            }
            None => {
                // What the upstream now answers may not be kept, or is gone:
                // neither may the old copy be served again.
                if let Some(entry) = &stale
                    && matches!(status.as_u16(), 200 | 404 | 410)
                {
                    self.evict_variant(&key, &entry.vary);
                }
                self.count(if stale.is_some() { "expired" } else { "miss" });
                mark(&mut response, "fwd=miss");
                response
            }
        }
    }

    /// Freshness of a response that may be stored, or None.
    fn storable(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
        authenticated: bool,
    ) -> Option<Policy> {
        let status = status.as_u16();
        let d = directives(headers);
        if d.no_store || d.private || d.no_cache || headers.contains_key(header::SET_COOKIE) {
            return None;
        }
        let vary = vary_names(headers)?;
        if authenticated && !(d.public || d.s_maxage.is_some() || d.must_revalidate) {
            return None;
        }
        if headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            .is_some_and(|len| len > self.config.max_entry_bytes)
        {
            return None;
        }
        let explicit = d
            .s_maxage
            .or(d.max_age)
            .map(Duration::from_secs)
            .or_else(|| {
                let expires = date(headers, header::EXPIRES)?;
                let now = date(headers, header::DATE).unwrap_or_else(SystemTime::now);
                Some(expires.duration_since(now).unwrap_or_default())
            });
        let fresh_for = match explicit {
            Some(f)
                if matches!(
                    status,
                    200 | 203 | 204 | 300 | 301 | 302 | 307 | 308 | 404 | 405 | 410 | 414 | 501
                ) =>
            {
                f
            }
            None if status == 200 && self.config.default_ttl_secs > 0 => {
                Duration::from_secs(self.config.default_ttl_secs)
            }
            _ => return None,
        };
        let (stale_if_error, stale_while_revalidate) = self.stale_windows(&d);
        if fresh_for.is_zero()
            && stale_while_revalidate.is_zero()
            && !headers.contains_key(header::ETAG)
            && !headers.contains_key(header::LAST_MODIFIED)
        {
            return None;
        }
        let initial_age = headers
            .get(header::AGE)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        Some(Policy {
            fresh_for,
            initial_age,
            stale_if_error,
            stale_while_revalidate,
            shared_with_auth: d.public || d.s_maxage.is_some() || d.must_revalidate,
            vary,
            tags: tags(headers)?,
        })
    }

    /// `stale-if-error` and `stale-while-revalidate`, each the longer of the
    /// response's and the site's. None for `must-revalidate` and
    /// `proxy-revalidate`, and no refreshing behind for `s-maxage`, which
    /// implies the latter (RFC 9111 §5.2.2.10).
    fn stale_windows(&self, d: &Directives) -> (Duration, Duration) {
        if d.must_revalidate {
            return (Duration::ZERO, Duration::ZERO);
        }
        let window = |own: Option<u64>, site: u64| Duration::from_secs(own.unwrap_or(0).max(site));
        let refresh = if d.s_maxage.is_some() {
            Duration::ZERO
        } else {
            window(
                d.stale_while_revalidate,
                self.config.stale_while_revalidate_secs,
            )
        };
        (
            window(d.stale_if_error, self.config.stale_if_error_secs),
            refresh,
        )
    }

    fn put(&self, key: &str, entry: Arc<Entry>) {
        if !self.invalidations.current(entry.stamp) {
            return;
        }
        let mut variants: Vec<Arc<Entry>> = self
            .entries
            .get(key)
            .map(|v| v.0.as_ref().clone())
            .unwrap_or_default();
        // The same variant is replaced, invalidated ones go, and the oldest
        // goes beyond the limit.
        variants.retain(|e| e.vary != entry.vary && self.invalidations.current(e.stamp));
        variants.insert(0, entry);
        variants.truncate(MAX_VARIANTS);
        // Kept as long as its longest-kept variant, weighed as all of them.
        let ttl = variants.iter().map(|e| e.retention()).max();
        let weight = variants.iter().map(|e| e.weight()).sum();
        self.entries
            .insert(key.to_string(), Variants(Arc::new(variants)), weight, ttl);
        self.bytes.set(self.entries.weight() as i64);
    }

    /// A stale entry renewed by a 304 (all values of updated headers merged,
    /// and storability / Vary / auth rules re-evaluated). Returns `Err(headers)`
    /// when the refreshed representation must NOT remain in the shared cache.
    fn refresh(
        &self,
        entry: &Entry,
        not_modified: &HeaderMap,
        authenticated: bool,
        request_headers: &HeaderMap,
        as_sent: Option<&(dyn Fn(&mut HeaderMap) + Send + Sync)>,
    ) -> Result<Entry, HeaderMap> {
        let mut headers = entry.headers.clone();
        for name in [
            header::CACHE_CONTROL,
            header::EXPIRES,
            header::DATE,
            header::ETAG,
            header::LAST_MODIFIED,
            header::VARY,
            header::AGE,
            header::SET_COOKIE,
        ] {
            if not_modified.contains_key(&name) {
                headers.remove(&name);
                for value in not_modified.get_all(&name) {
                    headers.append(name.clone(), value.clone());
                }
            }
        }
        let judged = sent(as_sent, &headers);
        let d = directives(&judged);
        if d.no_store || d.private || d.no_cache || judged.contains_key(header::SET_COOKIE) {
            drop(judged);
            return Err(headers);
        }
        let Some(vary_list) = vary_names(&judged) else {
            drop(judged);
            return Err(headers);
        };
        let shared_with_auth = d.public || d.s_maxage.is_some() || d.must_revalidate;
        if authenticated && !shared_with_auth {
            drop(judged);
            return Err(headers);
        }
        let fresh_for = d
            .s_maxage
            .or(d.max_age)
            .map(Duration::from_secs)
            .or_else(|| {
                let expires = date(&judged, header::EXPIRES)?;
                let now = date(&judged, header::DATE).unwrap_or_else(SystemTime::now);
                Some(expires.duration_since(now).unwrap_or_default())
            })
            .unwrap_or_else(|| {
                if self.config.default_ttl_secs > 0 {
                    Duration::from_secs(self.config.default_ttl_secs)
                } else {
                    entry.fresh_for
                }
            });
        if fresh_for.is_zero()
            && !judged.contains_key(header::ETAG)
            && !judged.contains_key(header::LAST_MODIFIED)
        {
            drop(judged);
            return Err(headers);
        }
        let initial_age = judged
            .get(header::AGE)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        let vary = vary_list
            .into_iter()
            .map(|name| {
                let value = joined_detached(request_headers, &name);
                (name, value)
            })
            .collect();
        let (stale_if_error, stale_while_revalidate) = self.stale_windows(&d);
        drop(judged);
        Ok(Entry {
            status: entry.status,
            headers: stored_headers(&headers),
            body: entry.body.clone(),
            vary,
            stored: Instant::now(),
            initial_age,
            fresh_for,
            stale_if_error,
            stale_while_revalidate,
            shared_with_auth,
            tags: entry.tags.clone(),
            stamp: entry.stamp,
        })
    }

    fn answer(&self, entry: &Entry, req: &Request, status: &str) -> Response {
        self.respond(entry, req.method(), req.headers(), status)
    }

    /// An entry as the response: 304 when the client's conditions hold.
    fn respond(
        &self,
        entry: &Entry,
        method: &Method,
        request: &HeaderMap,
        status: &str,
    ) -> Response {
        let ttl = entry.fresh_for.saturating_sub(entry.age()).as_secs();
        let not_modified = match request.get(header::IF_NONE_MATCH) {
            Some(condition) => entry
                .headers
                .get(header::ETAG)
                .is_some_and(|etag| etag_matches(condition, etag)),
            None => match (
                date(request, header::IF_MODIFIED_SINCE),
                date(&entry.headers, header::LAST_MODIFIED),
            ) {
                (Some(since), Some(modified)) => modified <= since,
                _ => false,
            },
        } && matches!(entry.status, StatusCode::OK);
        let mut response = if not_modified {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            for name in [
                header::ETAG,
                header::CACHE_CONTROL,
                header::EXPIRES,
                header::VARY,
                header::LAST_MODIFIED,
                header::DATE,
            ] {
                for v in entry.headers.get_all(&name) {
                    r.headers_mut().append(name.clone(), v.clone());
                }
            }
            r
        } else {
            let body = if *method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(entry.body.clone())
            };
            let mut r = Response::new(body);
            *r.status_mut() = entry.status;
            *r.headers_mut() = entry.headers.clone();
            r
        };
        if !not_modified && *method == Method::GET && entry.status == StatusCode::OK {
            apply_range(entry, request, &mut response);
        }
        let headers = response.headers_mut();
        headers.insert(header::AGE, HeaderValue::from(entry.age().as_secs()));
        if let Ok(v) = HeaderValue::from_str(&format!("{NAME}; {status}; ttl={ttl}")) {
            headers.insert("cache-status", v);
        }
        response
    }
}

/// How long a request that declares no body may take to end after its
/// headers (HTTP/2, HTTP/3) before it is forwarded past the cache.
const BODY_END_WAIT: Duration = Duration::from_secs(1);

/// Whether `req` declares or carries a body. One that has not ended with its
/// headers is read up to its first frame, which is put back.
async fn has_body(req: &mut Request) -> bool {
    let headers = req.headers();
    if headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|v| v.as_bytes() != b"0")
    {
        return true;
    }
    if wafi_http_types::body::Body::is_end_stream(req.body()) {
        return false;
    }
    // Buffered (the WAF's body phase): it keeps its known length.
    if req.body().as_bytes().is_some() {
        return true;
    }
    let mut body = std::mem::take(req.body_mut());
    let first = tokio::time::timeout(BODY_END_WAIT, async {
        loop {
            match wafi_http_types::body::util::BodyExt::frame(&mut body).await {
                Some(Ok(frame)) if frame.data_ref().is_some_and(Bytes::is_empty) => {}
                first => return first,
            }
        }
    })
    .await;
    match first {
        Ok(None) => return false,
        Ok(Some(first)) => {
            *req.body_mut() = Body::from_body(Peeked {
                first: Some(first),
                rest: body,
            });
        }
        Err(_) => *req.body_mut() = body,
    }
    true
}

/// A body whose first frame was read to see that it has one.
struct Peeked {
    first: Option<Result<Frame<Bytes>, wafi_http::body::Error>>,
    rest: Body,
}

impl wafi_http_types::body::Body for Peeked {
    type Data = Bytes;
    type Error = wafi_http::body::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.first.take() {
            Some(first) => Poll::Ready(Some(first)),
            None => Pin::new(&mut self.rest).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && wafi_http_types::body::Body::is_end_stream(&self.rest)
    }
}

/// What a `Range` asks of a body of `len` bytes: its one satisfiable range
/// (inclusive), `Err` for one that is not, or None to send it whole (no
/// range, several, or not understood).
fn byte_range(value: &str, len: u64) -> Option<Result<(u64, u64), ()>> {
    let (first, last) = value.strip_prefix("bytes=")?.trim().split_once('-')?;
    let number = |text: &str| {
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    if first.is_empty() {
        let suffix = number(last)?;
        return Some(if suffix == 0 || len == 0 {
            Err(())
        } else {
            Ok((len - suffix.min(len), len - 1))
        });
    }
    let first = number(first)?;
    let last = if last.is_empty() {
        u64::MAX
    } else {
        number(last)?
    };
    if last < first {
        return None;
    }
    Some(if first < len {
        Ok((first, last.min(len - 1)))
    } else {
        Err(())
    })
}

/// Make the whole response the part the request's `Range` asks for, when its
/// `If-Range` (if any) still names this representation.
fn apply_range(entry: &Entry, request: &HeaderMap, response: &mut Response) {
    let mut ranges = request.get_all(header::RANGE).iter();
    let (Some(range), None) = (ranges.next(), ranges.next()) else {
        return;
    };
    if let Some(condition) = request.get(header::IF_RANGE) {
        // A strong ETag, or the exact date (RFC 9110 §13.1.5).
        let current = match condition.as_bytes().first() {
            Some(b'"') => entry.headers.get(header::ETAG) == Some(condition),
            _ => entry.headers.get(header::LAST_MODIFIED) == Some(condition),
        };
        if !current {
            return;
        }
    }
    let len = entry.body.len() as u64;
    let Some(range) = range.to_str().ok().and_then(|r| byte_range(r, len)) else {
        return;
    };
    let (status, content_range, body) = match range {
        Ok((first, last)) => (
            StatusCode::PARTIAL_CONTENT,
            format!("bytes {first}-{last}/{len}"),
            entry.body.slice(first as usize..=last as usize),
        ),
        Err(()) => (
            StatusCode::RANGE_NOT_SATISFIABLE,
            format!("bytes */{len}"),
            Bytes::new(),
        ),
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len() as u64));
    if let Ok(v) = HeaderValue::from_str(&content_range) {
        headers.insert(header::CONTENT_RANGE, v);
    }
    *response.status_mut() = status;
    *response.body_mut() = Body::from(body);
}

/// The response's purge tags (`Cache-Tag`, comma-separated; `Surrogate-Key`,
/// space-separated), or None for more, or longer, than are kept.
fn tags(headers: &HeaderMap) -> Option<Vec<String>> {
    let mut tags = Vec::new();
    for (name, separator) in [("cache-tag", ','), ("surrogate-key", ' ')] {
        for value in headers.get_all(name) {
            for tag in value.to_str().ok()?.split(separator) {
                let tag = tag.trim();
                if tag.is_empty() {
                    continue;
                }
                if tag.len() > MAX_TAG_BYTES || tags.len() >= MAX_TAGS {
                    return None;
                }
                tags.push(tag.to_string());
            }
        }
    }
    Some(tags)
}

/// `If-None-Match` against an ETag: weak comparison (RFC 9110 §13.1.2).
fn etag_matches(condition: &HeaderValue, etag: &HeaderValue) -> bool {
    let Ok(condition) = condition.to_str() else {
        return false;
    };
    let strip = |t: &str| t.trim().trim_start_matches("W/").to_string();
    let etag = strip(etag.to_str().unwrap_or(""));
    condition.trim() == "*" || condition.split(',').any(|c| strip(c) == etag)
}

/// The request headers a response varies on; None for `Vary: *`.
fn vary_names(headers: &HeaderMap) -> Option<Vec<HeaderName>> {
    let mut names: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(header::VARY).iter() {
        for name in value.to_str().ok()?.split(',') {
            let name = name.trim();
            if name == "*" {
                return None;
            }
            if let Ok(name) = HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
    }
    // An encoded body without `Vary: Accept-Encoding` would reach clients
    // that cannot decode it.
    if headers.contains_key(header::CONTENT_ENCODING) && !names.contains(&header::ACCEPT_ENCODING) {
        names.push(header::ACCEPT_ENCODING);
    }
    Some(names)
}

/// The headers kept with an entry (not hop-by-hop ones), detached from any
/// shared wire-header `Bytes` slab.
fn stored_headers(headers: &HeaderMap) -> HeaderMap {
    let mut filtered = headers.clone();
    crate::upstream_pool::strip_hop_by_hop(&mut filtered);
    // No entry holds a cookie, even one a response rule takes out.
    for name in ["cache-status", "age", "set-cookie"] {
        filtered.remove(name);
    }
    let mut detached = HeaderMap::with_capacity(filtered.len());
    for (name, value) in &filtered {
        detached.append(name.clone(), detach_header_value(value));
    }
    detached
}

fn mark(response: &mut Response, status: &str) {
    if let Ok(v) = HeaderValue::from_str(&format!("{NAME}; {status}")) {
        response.headers_mut().insert("cache-status", v);
    }
}

struct Policy {
    fresh_for: Duration,
    initial_age: Duration,
    stale_if_error: Duration,
    stale_while_revalidate: Duration,
    shared_with_auth: bool,
    vary: Vec<HeaderName>,
    tags: Vec<String>,
}

/// An entry waiting for its body.
struct Pending {
    cache: Arc<Cache>,
    key: String,
    status: StatusCode,
    headers: HeaderMap,
    vary: Vec<(HeaderName, Option<HeaderValue>)>,
    policy: Policy,
    stamp: invalidation::Stamp,
    _fill: Option<Fill>,
}

/// A response body copied into the cache as it streams to the client;
/// stored once complete (not when cut short or too large).
struct FillBody {
    inner: Body,
    buffer: Vec<Bytes>,
    size: usize,
    max: usize,
    /// `Content-Length`: hyper stops at that many bytes, without a last
    /// poll.
    expected: Option<usize>,
    done: Option<Pending>,
}

impl FillBody {
    /// The whole body went through: store it.
    /// Everything came: by the stream's end, or by the declared length.
    fn whole(&self) -> bool {
        wafi_http_types::body::Body::is_end_stream(&self.inner) || self.expected == Some(self.size)
    }

    fn complete(&mut self) {
        let Some(pending) = self.done.take() else {
            return;
        };
        let body: Bytes = std::mem::take(&mut self.buffer).concat().into();
        let entry = Arc::new(Entry {
            status: pending.status,
            headers: pending.headers,
            body,
            vary: pending.vary,
            stored: Instant::now(),
            initial_age: pending.policy.initial_age,
            fresh_for: pending.policy.fresh_for,
            stale_if_error: pending.policy.stale_if_error,
            stale_while_revalidate: pending.policy.stale_while_revalidate,
            shared_with_auth: pending.policy.shared_with_auth,
            tags: pending.policy.tags,
            stamp: pending.stamp,
        });
        pending.cache.put(&pending.key, entry);
    }
}

impl Drop for FillBody {
    fn drop(&mut self) {
        // An empty body is never polled; a sized one ends without a last
        // poll.
        if self.whole() {
            self.complete();
        }
    }
}

impl wafi_http_types::body::Body for FillBody {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<wafi_http_types::body::Frame<Bytes>, wafi_http::Error>>>
    {
        use std::task::Poll;
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.size += data.len();
                    if self.size > self.max {
                        // Too large: let it through, keep nothing.
                        self.done = None;
                        self.buffer.clear();
                    } else if self.done.is_some() {
                        let data = data.clone();
                        self.buffer.push(data);
                    }
                }
            }
            Poll::Ready(Some(Err(_))) => {
                self.done = None;
                self.buffer.clear();
            }
            Poll::Ready(None) => self.complete(),
            Poll::Pending => {}
        }
        if self.whole() {
            self.complete();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> wafi_http_types::body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_directives_and_etags() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CACHE_CONTROL,
            "public, max-age=60, s-maxage=\"120\"".parse().unwrap(),
        );
        h.append(header::CACHE_CONTROL, "stale-if-error=30".parse().unwrap());
        let d = directives(&h);
        assert!(d.public && !d.private);
        assert_eq!(
            (d.max_age, d.s_maxage, d.stale_if_error),
            (Some(60), Some(120), Some(30))
        );
        let etag = HeaderValue::from_static("\"v1\"");
        assert!(etag_matches(&HeaderValue::from_static("W/\"v1\""), &etag));
        assert!(etag_matches(
            &HeaderValue::from_static("\"v0\", \"v1\""),
            &etag
        ));
        assert!(etag_matches(&HeaderValue::from_static("*"), &etag));
        assert!(!etag_matches(&HeaderValue::from_static("\"v2\""), &etag));
        let mut v = HeaderMap::new();
        v.insert(header::VARY, "Accept-Language".parse().unwrap());
        v.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert_eq!(
            vary_names(&v).unwrap(),
            [
                HeaderName::from_static("accept-language"),
                header::ACCEPT_ENCODING
            ]
        );
        v.insert(header::VARY, "*".parse().unwrap());
        assert!(vary_names(&v).is_none());
    }

    pub(super) fn test_cache() -> Arc<Cache> {
        test_cache_case(crate::paths::PathCase::Sensitive)
    }

    pub(super) fn test_cache_keyed(headers: &[&str]) -> Arc<Cache> {
        let mut cache = Arc::into_inner(test_cache()).unwrap();
        cache.config.key.headers = headers.iter().map(ToString::to_string).collect();
        Arc::new(cache)
    }

    fn test_cache_case(case: crate::paths::PathCase) -> Arc<Cache> {
        let reg = wafi_common::metrics::Registry::new();
        let lookups = wafi_common::metrics::IntCounterVec::new(
            wafi_common::metrics::Opts::new("test_cache_lookups", "lookups"),
            &["site", "result"],
        )
        .unwrap();
        let bytes = wafi_common::metrics::IntGauge::new("test_cache_bytes", "bytes").unwrap();
        let _ = reg.register(Box::new(lookups.clone()));
        let _ = reg.register(Box::new(bytes.clone()));
        Arc::new(Cache::new(
            &crate::config::Cache {
                max_bytes: 1 << 20,
                max_entry_bytes: 1 << 16,
                default_ttl_secs: 0,
                stale_if_error_secs: 0,
                stale_while_revalidate_secs: 0,
                key: Default::default(),
                honor_client_no_cache: false,
                lock_timeout_ms: 0,
            },
            "test",
            case,
            lookups,
            bytes,
        ))
    }

    pub(super) fn make_req(uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut b = wafi_http_types::Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, "example.test");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn normalized_cache_key_matches_purge_prefix() {
        let cache = test_cache();
        for uri in ["/a/../secret", "/%73ecret?x=1", "//secret"] {
            let resp = cache
                .serve(make_req(uri, &[]), false, |_| async {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "public, max-age=60")
                        .body(Body::from("secret-data"))
                        .unwrap()
                })
                .await;
            let _ = wafi_http_types::body::util::BodyExt::collect(resp.into_body()).await;
        }
        // Canonical path hits immediately before purge.
        let hit = cache
            .serve(make_req("/secret", &[]), false, |_| async {
                panic!("should hit normalized cache key");
            })
            .await;
        assert!(
            hit.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("hit")
        );
        // Purging /secret evicts all non-canonical spellings too.
        cache.purge(Some("/secret"), None);
        for uri in ["/secret", "/a/../secret", "/%73ecret?x=1"] {
            let miss = cache
                .serve(make_req(uri, &[]), false, |_| async {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("fresh"))
                        .unwrap()
                })
                .await;
            assert!(
                miss.headers()["cache-status"]
                    .to_str()
                    .unwrap()
                    .contains("fwd=miss"),
                "URI {uri} survived purge"
            );
        }
    }

    #[tokio::test]
    async fn refresh_304_merges_multi_headers_evicts_private_and_updates_vary() {
        let cache = test_cache();
        // Prime an immediately stale entry (max-age=0 with ETag).
        let first = cache
            .serve(make_req("/doc", &[("x-tenant", "a")]), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"v1\"")
                    .header(header::CACHE_CONTROL, "public, max-age=0")
                    .body(Body::from("body-a"))
                    .unwrap()
            })
            .await;
        let _ = wafi_http_types::body::util::BodyExt::collect(first.into_body()).await;

        // 304 adds Vary: X-Tenant and extends TTL.
        let reval = cache
            .serve(make_req("/doc", &[("x-tenant", "a")]), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .header(header::VARY, "X-Tenant")
                    .body(Body::empty())
                    .unwrap()
            })
            .await;
        assert_eq!(reval.status(), StatusCode::OK);

        // Tenant B must NOT hit Tenant A's refreshed entry after Vary updated.
        let tenant_b = cache
            .serve(make_req("/doc", &[("x-tenant", "b")]), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::from("body-b"))
                    .unwrap()
            })
            .await;
        assert!(
            tenant_b.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );

        // Now prime a stale entry and revalidate with multi-header Cache-Control: private.
        let stale = cache
            .serve(make_req("/priv", &[]), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"p1\"")
                    .header(header::CACHE_CONTROL, "public, max-age=0")
                    .body(Body::from("was-public"))
                    .unwrap()
            })
            .await;
        let _ = wafi_http_types::body::util::BodyExt::collect(stale.into_body()).await;

        let reval_priv = cache
            .serve(make_req("/priv", &[]), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::CACHE_CONTROL, "max-age=60")
                    .header(header::CACHE_CONTROL, "private")
                    .body(Body::empty())
                    .unwrap()
            })
            .await;
        assert_eq!(reval_priv.status(), StatusCode::OK);

        // Entry must have been evicted so the next caller misses.
        let after = cache
            .serve(make_req("/priv", &[]), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::from("now-private"))
                    .unwrap()
            })
            .await;
        assert!(
            after.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );
    }

    /// On a site whose upstreams ignore case (`path_case = "insensitive"`),
    /// every spelling of a path is one entry, and a purge by prefix in any
    /// spelling drops it; a case-sensitive site keeps them apart.
    #[tokio::test]
    async fn case_insensitive_sites_cache_and_purge_one_entry_per_path() {
        async fn get(cache: &Arc<Cache>, path: &str, body: &'static str) -> String {
            let req = wafi_http_types::Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = cache
                .serve(req, false, move |_| async move {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "public, max-age=60")
                        .body(Body::from(body))
                        .unwrap()
                })
                .await;
            let bytes = wafi_http::body::to_bytes(resp.into_body(), 1024)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
        let insensitive = test_cache_case(crate::paths::PathCase::Insensitive);
        assert_eq!(get(&insensitive, "/Img/A.png", "first").await, "first");
        assert_eq!(get(&insensitive, "/img/a.png", "second").await, "first");
        insensitive.purge(Some("/IMG/"), None);
        assert_eq!(get(&insensitive, "/img/A.PNG", "third").await, "third");

        let sensitive = test_cache();
        assert_eq!(get(&sensitive, "/Img/A.png", "first").await, "first");
        assert_eq!(get(&sensitive, "/img/a.png", "second").await, "second");
        sensitive.purge(Some("/IMG/"), None);
        assert_eq!(get(&sensitive, "/Img/A.png", "third").await, "first");
    }

    #[tokio::test]
    async fn cache_keys_keep_encodings_distinct_purge_is_exact_and_upgrades_bypass() {
        let k_encoded_q = Cache::cache_key(
            "example.test",
            &"/a%3Fb".parse::<wafi_http_types::Uri>().unwrap(),
            crate::paths::PathCase::Sensitive,
        );
        let k_real_q = Cache::cache_key(
            "example.test",
            &"/a?b".parse::<wafi_http_types::Uri>().unwrap(),
            crate::paths::PathCase::Sensitive,
        );
        assert_ne!(
            k_encoded_q, k_real_q,
            "percent-encoded '?' in path must not collide with real query string"
        );
        let k_pct = Cache::cache_key(
            "example.test",
            &"/a%252Fb".parse::<wafi_http_types::Uri>().unwrap(),
            crate::paths::PathCase::Sensitive,
        );
        let k_slash = Cache::cache_key(
            "example.test",
            &"/a%2Fb".parse::<wafi_http_types::Uri>().unwrap(),
            crate::paths::PathCase::Sensitive,
        );
        assert_ne!(k_pct, k_slash, "double-encoded percent must stay distinct");

        let cache = test_cache();

        // Populate /a and /b; drain bodies so tee stream commits entries.
        for path in ["/a", "/b"] {
            let req = wafi_http_types::Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = cache
                .serve(req, false, move |_| async move {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "public, max-age=60")
                        .body(Body::from(path))
                        .unwrap()
                })
                .await;
            let _ = wafi_http::body::to_bytes(resp.into_body(), 1024)
                .await
                .unwrap();
        }
        cache.purge(Some("/a"), None);
        let check_a = cache
            .serve(
                wafi_http_types::Request::builder()
                    .method(Method::GET)
                    .uri("/a")
                    .header(header::HOST, "site.test")
                    .body(Body::empty())
                    .unwrap(),
                false,
                |_| async {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("fresh-a"))
                        .unwrap()
                },
            )
            .await;
        assert!(
            check_a.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );
        let check_b = cache
            .serve(
                wafi_http_types::Request::builder()
                    .method(Method::GET)
                    .uri("/b")
                    .header(header::HOST, "site.test")
                    .body(Body::empty())
                    .unwrap(),
                false,
                |_| async {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("should-not-be-called"))
                        .unwrap()
                },
            )
            .await;
        assert!(
            check_b.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("hit")
        );

        // Upgrade requests must never hit or populate the cache.
        let ws_req = || {
            wafi_http_types::Request::builder()
                .method(Method::GET)
                .uri("/ws")
                .header(header::HOST, "site.test")
                .header(header::UPGRADE, "websocket")
                .body(Body::empty())
                .unwrap()
        };
        let r1 = cache
            .serve(ws_req(), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .body(Body::from("v1"))
                    .unwrap()
            })
            .await;
        assert!(r1.headers().get("cache-status").is_none());
        assert_eq!(
            wafi_http::body::to_bytes(r1.into_body(), 1024)
                .await
                .unwrap()
                .as_ref(),
            b"v1"
        );
        let r2 = cache
            .serve(ws_req(), false, |_| async {
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .body(Body::from("v2"))
                    .unwrap()
            })
            .await;
        assert!(r2.headers().get("cache-status").is_none());
        assert_eq!(
            wafi_http::body::to_bytes(r2.into_body(), 1024)
                .await
                .unwrap()
                .as_ref(),
            b"v2"
        );
        let normal_ws = cache
            .serve(
                wafi_http_types::Request::builder()
                    .method(Method::GET)
                    .uri("/ws")
                    .header(header::HOST, "site.test")
                    .body(Body::empty())
                    .unwrap(),
                false,
                |_| async {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("v3"))
                        .unwrap()
                },
            )
            .await;
        assert!(
            normal_ws.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );
    }

    #[tokio::test]
    async fn cache_lock_slot_reclaimed_on_waiter_timeout() {
        let cfg = crate::config::Cache {
            max_bytes: 1024 * 1024,
            max_entry_bytes: 64 * 1024,
            default_ttl_secs: 60,
            stale_if_error_secs: 0,
            stale_while_revalidate_secs: 0,
            key: Default::default(),
            lock_timeout_ms: 25,
            honor_client_no_cache: false,
        };
        let lookups = wafi_common::metrics::IntCounterVec::new(
            wafi_common::metrics::Opts::new("cache_lock_test_lookups", "-"),
            &["site", "result"],
        )
        .unwrap();
        let bytes = wafi_common::metrics::IntGauge::new("cache_lock_test_bytes", "-").unwrap();
        let cache = Arc::new(Cache::new(
            &cfg,
            "t",
            crate::paths::PathCase::Sensitive,
            lookups,
            bytes,
        ));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let c1 = cache.clone();
        let h1 = tokio::spawn(async move {
            let req = wafi_http_types::Request::builder()
                .method(Method::GET)
                .uri("/slow")
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = c1
                .serve(req, false, |_| async move {
                    let _ = rx.await;
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("done"))
                        .unwrap()
                })
                .await;
            let _ = wafi_http::body::to_bytes(resp.into_body(), 1024).await;
        });

        // Give h1 time to acquire the lock, then launch a waiter that times out.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let c2 = cache.clone();
        let h2 = tokio::spawn(async move {
            let req = wafi_http_types::Request::builder()
                .method(Method::GET)
                .uri("/slow")
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = c2
                .serve(req, false, |_| async {
                    wafi_http_types::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("waiter"))
                        .unwrap()
                })
                .await;
            let _ = wafi_http::body::to_bytes(resp.into_body(), 1024).await;
        });

        let _ = tx.send(());
        h1.await.unwrap();
        h2.await.unwrap();
        assert_eq!(
            cache.locks.len(),
            0,
            "collapsing lock ShardedMap must not leak entries after timeout/completion"
        );
    }

    #[test]
    fn stored_headers_and_vary_detach_shared_bytes_slab_and_account_weight() {
        // Simulate a 32 KiB wire-header slab containing client credentials +
        // padding + a 4-byte Vary value (`gzip`) and a small response header.
        let mut slab_vec = Vec::with_capacity(32 * 1024);
        slab_vec.extend_from_slice(b"Bearer TOP_SECRET_TOKEN_XYZ ");
        slab_vec.extend_from_slice(b"gzip");
        let gzip_off = b"Bearer TOP_SECRET_TOKEN_XYZ ".len();
        let pad_len = 32 * 1024 - slab_vec.len() - 10;
        slab_vec.resize(slab_vec.len() + pad_len, b'P');
        let ct_off = slab_vec.len();
        slab_vec.extend_from_slice(b"text/plain");
        let slab = Bytes::from(slab_vec);
        let slab_start = slab.as_ptr() as usize;
        let slab_end = slab_start + slab.len();

        let shared_gzip =
            HeaderValue::from_maybe_shared(slab.slice(gzip_off..gzip_off + 4)).unwrap();
        let shared_ct = HeaderValue::from_maybe_shared(slab.slice(ct_off..ct_off + 10)).unwrap();

        let mut req_headers = HeaderMap::new();
        req_headers.insert(header::ACCEPT_ENCODING, shared_gzip);
        let detached_vary = joined_detached(&req_headers, &header::ACCEPT_ENCODING).unwrap();
        assert_eq!(detached_vary, "gzip");
        let vary_ptr = detached_vary.as_bytes().as_ptr() as usize;
        assert!(
            !(vary_ptr >= slab_start && vary_ptr < slab_end),
            "Entry.vary HeaderValue must be detached from the shared request Bytes slab"
        );

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(header::CONTENT_TYPE, shared_ct);
        let stored = stored_headers(&resp_headers);
        let stored_ct = stored.get(header::CONTENT_TYPE).unwrap();
        assert_eq!(stored_ct, "text/plain");
        let ct_ptr = stored_ct.as_bytes().as_ptr() as usize;
        assert!(
            !(ct_ptr >= slab_start && ct_ptr < slab_end),
            "Entry.headers HeaderValue must be detached from the shared response Bytes slab"
        );

        // Entry::weight must include `vary` key+value bytes.
        let empty_vary_entry = Entry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            vary: Vec::new(),
            stored: Instant::now(),
            initial_age: Duration::ZERO,
            fresh_for: Duration::from_secs(60),
            stale_if_error: Duration::ZERO,
            stale_while_revalidate: Duration::ZERO,
            shared_with_auth: false,
            tags: Vec::new(),
            stamp: Default::default(),
        };
        let large_vary_val = HeaderValue::from_bytes(&vec![b'x'; 2048]).unwrap();
        let with_vary_entry = Entry {
            vary: vec![(
                HeaderName::from_static("x-custom-vary"),
                Some(large_vary_val),
            )],
            ..Entry {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::new(),
                vary: Vec::new(),
                stored: Instant::now(),
                initial_age: Duration::ZERO,
                fresh_for: Duration::from_secs(60),
                stale_if_error: Duration::ZERO,
                stale_while_revalidate: Duration::ZERO,
                shared_with_auth: false,
                tags: Vec::new(),
                stamp: Default::default(),
            }
        };
        assert_eq!(
            with_vary_entry.weight() - empty_vary_entry.weight(),
            ("x-custom-vary".len() + 2048) as u64
        );
    }

    fn answering(
        control: &'static str,
        body: &'static str,
        tag: &'static str,
    ) -> impl FnOnce(Request) -> std::future::Ready<Response> + Send + 'static {
        move |_| {
            std::future::ready(
                wafi_http_types::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, control)
                    .header(header::ETAG, "\"v1\"")
                    .header("cache-tag", tag)
                    .body(Body::from(body))
                    .unwrap(),
            )
        }
    }

    pub(super) async fn text(response: Response) -> (StatusCode, String, String) {
        let status = response.status();
        let cache = response
            .headers()
            .get("cache-status")
            .map_or("", |v| v.to_str().unwrap())
            .to_string();
        let body = wafi_http::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, cache, String::from_utf8(body.to_vec()).unwrap())
    }

    fn unreachable_upstream(_: Request) -> std::future::Ready<Response> {
        panic!("answered from the cache")
    }

    #[tokio::test]
    async fn stale_while_revalidate_answers_at_once_and_refreshes_behind() {
        let cache = test_cache();
        let swr = "max-age=0, stale-while-revalidate=60";
        text(
            cache
                .serve(make_req("/a", &[]), false, answering(swr, "one", ""))
                .await,
        )
        .await;
        let (_, status, body) = text(
            cache
                .serve(make_req("/a", &[]), false, answering(swr, "two", ""))
                .await,
        )
        .await;
        assert_eq!(body, "one");
        assert!(status.contains("fwd=stale"), "{status}");
        // The refresh stores the new body.
        let mut latest = String::new();
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            latest = text(
                cache
                    .serve(make_req("/a", &[]), false, answering(swr, "two", ""))
                    .await,
            )
            .await
            .2;
            if latest == "two" {
                break;
            }
        }
        assert_eq!(latest, "two");

        // Not for `must-revalidate`: the client waits for the upstream.
        let strict = "max-age=0, stale-while-revalidate=60, must-revalidate";
        text(
            cache
                .serve(make_req("/b", &[]), false, answering(strict, "one", ""))
                .await,
        )
        .await;
        let (_, _, body) = text(
            cache
                .serve(make_req("/b", &[]), false, answering(strict, "two", ""))
                .await,
        )
        .await;
        assert_eq!(body, "two");
    }

    #[tokio::test]
    async fn ranges_come_from_the_stored_response() {
        let cache = test_cache();
        let fresh = "max-age=60";
        // A range with nothing stored passes through and stores nothing.
        let (_, status, _) = text(
            cache
                .serve(
                    make_req("/r", &[("range", "bytes=0-1")]),
                    false,
                    answering(fresh, "0123456789", ""),
                )
                .await,
        )
        .await;
        assert!(
            status.contains("fwd=miss") && !status.contains("stored"),
            "{status}"
        );
        text(
            cache
                .serve(
                    make_req("/r", &[]),
                    false,
                    answering(fresh, "0123456789", ""),
                )
                .await,
        )
        .await;
        for (range, status, body) in [
            ("bytes=2-4", 206, "234"),
            ("bytes=7-", 206, "789"),
            ("bytes=-3", 206, "789"),
            ("bytes=0-99", 206, "0123456789"),
            ("bytes=10-", 416, ""),
            ("bytes=0-1,3-4", 200, "0123456789"),
            ("bytes=4-2", 200, "0123456789"),
            ("items=1-2", 200, "0123456789"),
        ] {
            let response = cache
                .serve(
                    make_req("/r", &[("range", range)]),
                    false,
                    unreachable_upstream,
                )
                .await;
            if status == 206 {
                assert!(
                    response.headers()[header::CONTENT_RANGE]
                        .to_str()
                        .unwrap()
                        .ends_with("/10")
                );
            }
            let got = text(response).await;
            assert_eq!((got.0.as_u16(), got.2.as_str()), (status, body), "{range}");
        }
        // `If-Range` naming another representation: the whole body.
        for (validator, status) in [("\"v1\"", 206), ("\"v0\"", 200), ("W/\"v1\"", 200)] {
            let response = cache
                .serve(
                    make_req("/r", &[("range", "bytes=0-0"), ("if-range", validator)]),
                    false,
                    unreachable_upstream,
                )
                .await;
            assert_eq!(response.status().as_u16(), status, "{validator}");
        }
    }

    #[tokio::test]
    async fn purge_by_tag_drops_the_tagged_entries_only() {
        let cache = test_cache();
        for (path, tag) in [("/x", "red, blue"), ("/y", "green")] {
            text(
                cache
                    .serve(
                        make_req(path, &[]),
                        false,
                        answering("max-age=60", "b", tag),
                    )
                    .await,
            )
            .await;
        }
        cache.purge(None, Some("blue"));
        let (_, status, _) = text(
            cache
                .serve(make_req("/x", &[]), false, answering("no-store", "b", ""))
                .await,
        )
        .await;
        assert!(status.contains("fwd=miss"), "{status}");
        text(
            cache
                .serve(make_req("/y", &[]), false, unreachable_upstream)
                .await,
        )
        .await;
        assert!(
            tags(&{
                let mut h = HeaderMap::new();
                h.insert("cache-tag", "t,".repeat(65).parse().unwrap());
                h
            })
            .is_none()
        );
    }

    #[tokio::test]
    async fn the_key_drops_ignored_parameters_and_adds_headers_and_cookies() {
        let mut cache = test_cache();
        let config = &mut Arc::get_mut(&mut cache).unwrap().config.key;
        config.ignore_query = vec!["utm_*".into(), "fbclid".into()];
        config.headers = vec!["x-tenant".into()];
        config.cookies = vec!["lang".into()];
        let first = cache
            .serve(
                make_req(
                    "/k?id=1&utm_source=a&fbclid=b",
                    &[("cookie", "lang=en; s=1")],
                ),
                false,
                |req: Request| {
                    // The upstream does not see what the key leaves out.
                    assert_eq!(req.uri().query(), Some("id=1"));
                    answering("max-age=60", "en", "")(req)
                },
            )
            .await;
        text(first).await;
        let hit = cache
            .serve(
                make_req("/k?id=1&utm_medium=z", &[("cookie", "s=2; lang=en")]),
                false,
                unreachable_upstream,
            )
            .await;
        assert_eq!(text(hit).await.2, "en");
        for headers in [
            &[("cookie", "lang=fr")][..],
            &[("cookie", "lang=en"), ("x-tenant", "b")][..],
        ] {
            let miss = cache
                .serve(
                    make_req("/k?id=1", headers),
                    false,
                    answering("max-age=60", "other", ""),
                )
                .await;
            assert_eq!(text(miss).await.2, "other", "{headers:?}");
        }
        let long = "v".repeat(MAX_KEY_VALUE + 1);
        let bypass = cache
            .serve(
                make_req("/k?id=1", &[("x-tenant", &long)]),
                false,
                answering("max-age=60", "long", ""),
            )
            .await;
        assert_eq!(
            text(bypass).await,
            (StatusCode::OK, String::new(), "long".into())
        );
    }
}
