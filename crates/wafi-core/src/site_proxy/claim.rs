//! The upstream of a call that is not retried (a gRPC call, a WebSocket),
//! and its place under `max_upstream_in_flight` for as long as it lasts.

use std::sync::Arc;

use crate::balance::Pick;
use crate::bulkhead::BulkheadPermit;
use crate::sites::{HalfOpenPermit, ProxyRoute, Upstream};

pub(super) struct Claim<'a> {
    pub upstream: &'a Arc<Upstream>,
    /// Held while the call or connection lasts.
    pub permit: Option<BulkheadPermit>,
    pub generation: u64,
    pub half_open: Option<HalfOpenPermit<'a>>,
}

/// Why no upstream took the call.
pub(super) enum Unclaimed {
    NoUpstream,
    /// Its circuit is half open and another call is probing it.
    HalfOpen(Arc<Upstream>),
    /// Every upstream is at its limit.
    Saturated {
        upstream: Arc<Upstream>,
        retry_after_secs: u64,
    },
}

/// The balancer's choice among `upstreams`, another with room when it has
/// none, or else a wait for the choice's (`queue_timeout_ms`).
pub(super) async fn claim<'a>(
    route: &ProxyRoute,
    upstreams: &'a [Arc<Upstream>],
    pick: &Pick<'_>,
) -> Result<Claim<'a>, Unclaimed> {
    let choice = route.balancer.first(upstreams, Some(pick));
    let Some(choice) = choice.and_then(|c| upstreams.iter().find(|u| Arc::ptr_eq(u, &c))) else {
        return Err(Unclaimed::NoUpstream);
    };
    let now = |upstream: &'a Arc<Upstream>| {
        let (generation, half_open) = upstream.try_begin_attempt()?;
        let permit = match &upstream.bulkhead {
            Some(bulkhead) => Some(bulkhead.try_acquire().ok()?),
            None => None,
        };
        Some(Claim {
            upstream,
            permit,
            generation,
            half_open,
        })
    };
    if let Some(claim) = now(choice) {
        return Ok(claim);
    }
    let any_healthy = upstreams.iter().any(|u| u.healthy());
    for other in route.balancer.order(upstreams, Some(pick)) {
        if any_healthy && !other.healthy() {
            continue;
        }
        if let Some(claim) = upstreams
            .iter()
            .find(|u| Arc::ptr_eq(u, &other))
            .and_then(now)
        {
            return Ok(claim);
        }
    }
    let Some((generation, half_open)) = choice.try_begin_attempt() else {
        return Err(Unclaimed::HalfOpen(choice.clone()));
    };
    let permit = match &choice.bulkhead {
        Some(bulkhead) => match bulkhead.acquire().await {
            Ok(permit) => Some(permit),
            Err(_) => {
                return Err(Unclaimed::Saturated {
                    upstream: choice.clone(),
                    retry_after_secs: bulkhead.retry_after_secs(),
                });
            }
        },
        None => None,
    };
    Ok(Claim {
        upstream: choice,
        permit,
        generation,
        half_open,
    })
}
