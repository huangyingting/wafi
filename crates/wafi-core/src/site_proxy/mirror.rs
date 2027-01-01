//! Request mirroring (`mirror`): a copy of a request the gateway is about to
//! forward goes to a shadow upstream and its answer is discarded. The copy is
//! made after every check has passed, never delays the request, and is
//! bounded in number and body size; the client's credentials stay out of it
//! unless `forward_credentials`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Semaphore;
use wafi_http::Body;
use wafi_http_types::{HeaderMap, Method, Uri, header};

use super::headers::origin_form;
use crate::App;
use crate::sites::Site;

/// Removed from a copy unless `forward_credentials`.
const CREDENTIALS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-amz-security-token",
    "x-forwarded-access-token",
    "x-auth-request-access-token",
];

/// A route's shadow upstream.
pub(crate) struct Mirror {
    base: String,
    origin: Arc<crate::upstream_pool::Origin>,
    in_flight: Arc<Semaphore>,
    percent: u8,
    max_body_bytes: usize,
    forward_credentials: bool,
}

impl Mirror {
    pub(crate) fn new(config: &crate::config::Mirror) -> anyhow::Result<Self> {
        let base = config.upstream.trim_end_matches('/').to_string();
        let origin = crate::upstream_pool::Origin::parse(&base)
            .ok_or_else(|| anyhow::anyhow!("mirror.upstream {base} is not an http(s) URL"))?;
        Ok(Self {
            base,
            origin: Arc::new(origin),
            in_flight: Arc::new(Semaphore::new(
                config.max_in_flight.min(Semaphore::MAX_PERMITS),
            )),
            percent: config.percent,
            max_body_bytes: config.max_body_bytes,
            forward_credentials: config.forward_credentials,
        })
    }

    /// The headers a copy carries.
    fn headers(&self, site: &Site, headers: &HeaderMap) -> HeaderMap {
        let mut headers = headers.clone();
        if !self.forward_credentials {
            for name in CREDENTIALS {
                headers.remove(*name);
            }
            if let Some(auth) = &site.forward_auth {
                for name in &auth.copy_headers {
                    headers.remove(name.as_str());
                }
            }
        }
        headers.remove(header::EXPECT);
        headers
    }

    /// Send a copy, if this request is chosen and there is room for it.
    /// `headers` and `target` are what the upstream gets, `body` the whole
    /// request body (None: streamed, so not copied).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send(
        &self,
        app: &Arc<App>,
        site: &Site,
        method: &Method,
        target: &str,
        client_uri: &Uri,
        headers: &HeaderMap,
        body: Option<&Bytes>,
        first_byte: Duration,
    ) {
        if self.percent < 100 && wafi_common::rand::u64(0..100) >= u64::from(self.percent) {
            return;
        }
        let count = |result: &str| {
            app.metrics
                .mirrored
                .with_label_values(&[site.name.as_str(), result])
                .inc();
        };
        let Some(body) = body.filter(|b| b.len() <= self.max_body_bytes) else {
            count("skipped_body");
            return;
        };
        let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
            count("skipped_busy");
            return;
        };
        let Some(uri) = origin_form(&self.origin, target, client_uri) else {
            count("error");
            return;
        };
        let body = if body.is_empty() {
            Body::empty()
        } else {
            // A copy: the request's own buffer is accounted to it alone.
            Body::from(Bytes::copy_from_slice(body))
        };
        let mut request = wafi_http_types::Request::new(body);
        *request.method_mut() = method.clone();
        *request.uri_mut() = uri;
        *request.headers_mut() = self.headers(site, headers);
        let app = app.clone();
        let origin = self.origin.clone();
        let base = self.base.clone();
        let site = site.name.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let sent = tokio::time::timeout(
                first_byte,
                crate::upstream_pool::send_raw_proxied(&app.upstream, &origin, request),
            )
            .await;
            let result = match sent {
                Ok(Ok(_)) => "sent",
                Ok(Err(e)) => {
                    tracing::debug!(site, upstream = %base, error = %e, "mirrored request failed");
                    "error"
                }
                Err(_) => "timeout",
            };
            app.metrics
                .mirrored
                .with_label_values(&[site.as_str(), result])
                .inc();
        });
    }
}
