//! Tap sites (`kind = "tap"`): copies of requests another proxy serves
//! (nginx `mirror`, Envoy request mirroring). Each is answered 204 as soon as
//! its body is read, then judged in the background by the edge guard and the
//! body checks, as the request would be inline. Nothing is forwarded or
//! refused (a refusal is audited as `would_block`) and nothing mirrored
//! counts against a client. The work and the body memory are bounded on
//! their own (`[tap]`): past them, requests are dropped (204, unjudged), so
//! the sender and inline traffic are never held up.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wafi_common::future::StreamExt;
use wafi_http::router::{IntoResponse, Request, Response};
use wafi_http_types::{StatusCode, header, request::Parts};

use crate::bulkhead::{MemoryBudget, MemoryPermit};
use crate::config::{Config, SiteKind};
use crate::ext::Gateway;
use crate::security::RequestContext;
use crate::sites::{Site, Sites};

/// The tap sites' own limits.
pub struct Tap {
    /// Whether any site is a tap: requests are not looked at here otherwise.
    enabled: bool,
    in_flight: Arc<Semaphore>,
    pub(crate) bodies: Arc<MemoryBudget>,
}

/// What a mirrored request would have met inline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Passed,
    WouldBlock,
    /// Not judged: the gateway would have shed it, or could not read it.
    Error,
}

impl Outcome {
    /// Of a refusal's status.
    pub(crate) fn refused(status: StatusCode) -> Self {
        if status.is_server_error() {
            Self::Error
        } else {
            Self::WouldBlock
        }
    }
}

/// The address a request's compute is charged to: all mirrored traffic takes
/// one client's fair share of the pool.
pub(crate) fn offload_ip(ctx: &RequestContext) -> IpAddr {
    if ctx.tap {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        ctx.ip
    }
}

impl Tap {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            enabled: config
                .sites
                .iter()
                .any(|s| s.kind.resolved() == SiteKind::TAP),
            in_flight: Arc::new(Semaphore::new(config.tap.max_in_flight)),
            bodies: MemoryBudget::new(config.tap.max_buffered_bytes, None),
        }
    }

    /// The tap site a request is for, when it is one.
    #[inline]
    pub(crate) fn site(&self, sites: &Sites, req: &Request) -> Option<Arc<Site>> {
        if !self.enabled {
            return None;
        }
        sites
            .find_ref(crate::sites::request_host_cow(req).as_deref())
            .filter(|s| s.is_tap())
            .cloned()
    }
}

fn accepted() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

fn count(gw: &Gateway, site: &Site, outcome: &str) {
    gw.app
        .metrics
        .tap_requests
        .with_label_values(&[site.name.as_str(), outcome])
        .inc();
}

/// A mirrored request's body, as far as it was read.
enum Read {
    Whole(Bytes, Option<MemoryPermit>),
    /// Over the route's `max_body_bytes`: refused inline before its body.
    TooLarge,
}

/// Why a mirrored body was not read.
enum Unread {
    /// No room for it in `[tap]`'s budget.
    Busy,
    /// The sender failed or was too slow.
    Failed,
}

async fn read_body(
    gw: &Gateway,
    site: &Site,
    parts: &Parts,
    body: wafi_http::Body,
) -> Result<Read, Unread> {
    // The route the guard will resolve: rewrites have run already.
    let limit = site.body_limit(site.resolve(parts.uri.path()));
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Ok(Read::TooLarge);
    }
    if wafi_http_types::body::Body::is_end_stream(&body) {
        return Ok(Read::Whole(Bytes::new(), None));
    }
    let tap = &gw.app.tap;
    let mut permit = tap
        .bodies
        .try_reserve(declared.unwrap_or(0))
        .ok_or(Unread::Busy)?;
    let mut stream = body.into_data_stream();
    let mut buf = BytesMut::with_capacity(declared.unwrap_or(0).min(64 * 1024));
    let read = async {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| Unread::Failed)?;
            let len = buf.len().saturating_add(chunk.len());
            if len > limit {
                return Ok(false);
            }
            if len > permit.reserved() && !permit.try_grow(len - permit.reserved()) {
                return Err(Unread::Busy);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(true)
    };
    let timeout = Duration::from_millis(gw.app.config.edge.body_read_timeout_ms);
    let whole = tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| Unread::Failed)??;
    if !whole {
        return Ok(Read::TooLarge);
    }
    permit.shrink_to(buf.len());
    Ok(Read::Whole(buf.freeze(), Some(permit)))
}

/// Answer a mirrored request 204 once its body is read, and judge it after.
pub(crate) async fn accept(
    gw: Arc<Gateway>,
    peer: SocketAddr,
    site: Arc<Site>,
    req: Request,
) -> Response {
    let Ok(slot) = Arc::clone(&gw.app.tap.in_flight).try_acquire_owned() else {
        count(&gw, &site, "dropped");
        return accepted();
    };
    if gw.app.rss_guard.is_overloaded() {
        gw.app.rss_guard.record_shed();
        count(&gw, &site, "dropped");
        return accepted();
    }
    let (parts, body) = req.into_parts();
    match read_body(&gw, &site, &parts, body).await {
        Ok(read) => {
            tokio::spawn(Box::pin(judge(gw, peer, site, parts, read, slot)));
        }
        Err(Unread::Busy) => count(&gw, &site, "dropped"),
        Err(Unread::Failed) => count(&gw, &site, "error"),
    }
    accepted()
}

/// Judge a mirrored request as the edge guard and the proxy's body checks
/// would.
async fn judge(
    gw: Arc<Gateway>,
    peer: SocketAddr,
    site: Arc<Site>,
    parts: Parts,
    read: Read,
    _slot: OwnedSemaphorePermit,
) {
    let (body, too_large, _memory) = match read {
        Read::Whole(body, memory) => (body, false, memory),
        Read::TooLarge => (Bytes::new(), true, None),
    };
    let req = Request::from_parts(parts, wafi_http::Body::from(body.clone()));
    let outcome = match crate::edge_guard::guard_tap(&gw, peer, req).await {
        Err(response) => Outcome::refused(response.status()),
        Ok(pass) if too_large => crate::site_proxy::refuse_tapped_size(&gw.app, pass).await,
        Ok(pass) => crate::site_proxy::judge_tapped(&gw.app, peer, pass, body).await,
    };
    count(
        &gw,
        &site,
        match outcome {
            Outcome::Passed => "passed",
            Outcome::WouldBlock => "would_block",
            Outcome::Error => "error",
        },
    );
}
