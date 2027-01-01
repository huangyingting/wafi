//! Active health checks of proxy sites' upstreams.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use wafi_http::Body;
use wafi_http_types::header;

use crate::sites::{Site, Upstream};
use crate::upstream_pool::Connector;

const AGENT: &str = "wafi-gateway-health-check";

/// Active health checks of one proxy site: every upstream is probed each
/// `interval_secs`; `fails` failures in a row take it out of rotation,
/// `passes` successes bring it back. When every upstream is out, requests
/// still try them (in rotation order): checks never take a site down by
/// themselves. Probes carry no credentials: health endpoints are expected to
/// be open.
pub async fn health_checks(
    client: wafi_http::client::Client,
    connector: Connector,
    site: Arc<Site>,
    gauge: wafi_common::metrics::IntGaugeVec,
) {
    let Some(check) = site.health_check.clone() else {
        return;
    };
    let timeout = Duration::from_millis(check.timeout_ms);
    // Failures and successes in a row, by upstream.
    let mut counts: HashMap<usize, (Arc<Upstream>, u32, u32)> = HashMap::new();
    // The site's first host; the default site's probes name the upstream's.
    let host = site.hosts.first().cloned();
    let mut tick = tokio::time::interval(Duration::from_secs(check.interval_secs));
    loop {
        tick.tick().await;
        // The upstreams now (discovery changes them), each with its route's
        // clients (`upstream_tls`).
        let upstreams: Vec<_> = site
            .routes
            .iter()
            .flat_map(|r| {
                let tls = r.tls.as_ref();
                r.upstreams
                    .load()
                    .iter()
                    .map(|u| (u.clone(), tls.map(|t| t.current())))
                    .collect::<Vec<_>>()
            })
            .collect();
        let probes = upstreams.iter().map(|(upstream, tls)| {
            // An address found by discovery is probed itself, not whichever
            // one its name resolves to.
            let pinned = upstream
                .origin
                .clone()
                .filter(|o| o.address().is_some())
                .map(|origin| {
                    let connector = tls.as_ref().map_or(&connector, |t| &t.upstream).clone();
                    let path = format!("{}{}", origin.path, check.path);
                    let host = host.as_deref().unwrap_or(origin.authority.as_str());
                    let request = wafi_http_types::Request::get(path)
                        .header(header::HOST, host)
                        .header(header::USER_AGENT, AGENT)
                        .body(Body::empty());
                    (connector, origin, request)
                });
            let named = pinned.is_none().then(|| {
                let client = tls.as_ref().map_or(&client, |t| &t.http);
                let mut request = client
                    .get(format!("{}{}", upstream.base, check.path))
                    .header(header::USER_AGENT, AGENT)
                    .timeout(timeout);
                if let Some(host) = &host {
                    request = request.header(header::HOST, host.as_str());
                }
                request
            });
            async move {
                let status = match (pinned, named) {
                    (Some((connector, origin, Ok(request))), _) => tokio::time::timeout(
                        timeout,
                        crate::upstream_pool::send_raw(&connector, &origin, request),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|r| r.status()),
                    (None, Some(request)) => request.send().await.ok().map(|r| r.status()),
                    _ => None,
                };
                status.is_some_and(|s| s.is_success() || s.is_redirection())
            }
        });
        let results = wafi_common::future::join_all(probes).await;
        let mut seen = HashMap::with_capacity(upstreams.len());
        for ((upstream, _), ok) in upstreams.iter().zip(results) {
            let key = Arc::as_ptr(upstream) as usize;
            let (_, mut fails, mut passes) = counts
                .remove(&key)
                .unwrap_or_else(|| (upstream.clone(), 0, 0));
            if ok {
                (fails, passes) = (0, passes.saturating_add(1));
                if upstream.is_down() && passes >= check.passes {
                    upstream.set_down(false);
                    tracing::info!(site = %site.name, upstream = %upstream.label(), "upstream passes its health checks again");
                }
            } else {
                (fails, passes) = (fails.saturating_add(1), 0);
                if !upstream.is_down() && fails >= check.fails {
                    upstream.set_down(true);
                    tracing::warn!(site = %site.name, upstream = %upstream.label(), "upstream fails its health checks: out of rotation");
                }
            }
            seen.insert(key, (upstream.clone(), fails, passes));
        }
        counts = seen;
        // Per configured upstream: healthy while any of its addresses is.
        let mut up: HashMap<&str, bool> = HashMap::new();
        for (upstream, _) in &upstreams {
            *up.entry(upstream.base.as_str()).or_default() |= !upstream.is_down();
        }
        for (base, up) in up {
            gauge
                .with_label_values(&[site.name.as_str(), base])
                .set(i64::from(up));
        }
    }
}
