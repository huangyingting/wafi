//! Active health checks of proxy sites' upstreams.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use wafi_http::Body;
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::{HeaderValue, Version, header};

use crate::config::{HealthCheck, HealthProtocol};
use crate::grpc::GrpcClient;
use crate::sites::{ProxyRoute, Site, Upstream};
use crate::upstream_pool::Connector;

const AGENT: &str = "wafi-gateway-health-check";

/// Active health checks of one proxy site: every upstream of each route with
/// a check is probed each `interval_secs`; `fails` failures in a row take it
/// out of rotation, `passes` successes bring it back. When every upstream is
/// out, requests still try them (in rotation order): checks never take a site
/// down by themselves. Probes carry no credentials: health endpoints are
/// expected to be open. A gRPC site's check without a `path` or a `type` asks
/// gRPC's health protocol, and an upstream without that service passes it.
pub async fn health_checks(
    client: wafi_http::client::Client,
    connector: Connector,
    grpc: GrpcClient,
    site: Arc<Site>,
    gauge: wafi_common::metrics::IntGaugeVec,
) {
    let routes = site.routes.iter().filter_map(|route| {
        let check = route.health_check.as_ref()?;
        Some(route_checks(
            &client, &connector, &grpc, &site, route, check, &gauge,
        ))
    });
    wafi_common::future::join_all(routes).await;
}

/// The checks of one route's upstreams.
async fn route_checks(
    client: &wafi_http::client::Client,
    connector: &Connector,
    grpc: &GrpcClient,
    site: &Site,
    route: &ProxyRoute,
    check: &HealthCheck,
    gauge: &wafi_common::metrics::IntGaugeVec,
) {
    let protocol = check.protocol(site.grpc);
    // Chosen by default, the health protocol is not required of upstreams.
    let lenient = check.protocol.is_none();
    let mut noted = false;
    let question = health_request(&check.service);
    let timeout = Duration::from_millis(check.timeout_ms);
    // Failures and successes in a row, by upstream.
    let mut counts: HashMap<usize, (Arc<Upstream>, u32, u32)> = HashMap::new();
    // The site's first host; the default site's probes name the upstream's.
    let host = site.hosts.first().cloned();
    let mut tick = tokio::time::interval(Duration::from_secs(check.interval_secs));
    loop {
        tick.tick().await;
        // The upstreams now (discovery changes them), and the route's clients
        // (`upstream_tls`).
        let upstreams: Vec<_> = route.upstreams.load().to_vec();
        let tls = route.tls.as_ref().map(|t| t.current());
        let probes = upstreams.iter().map(|upstream| {
            let grpc = (protocol == HealthProtocol::Grpc).then(|| {
                (
                    tls.as_ref().map_or(grpc, |t| &t.grpc),
                    format!("{}/grpc.health.v1.Health/Check", upstream.base),
                    upstream.address(),
                    question.clone(),
                )
            });
            let http = grpc.is_none().then(|| {
                http_request(
                    check,
                    host.as_deref(),
                    upstream,
                    tls.as_ref().map_or(client, |t| &t.http),
                    tls.as_ref().map_or(connector, |t| &t.upstream),
                )
            });
            async move {
                let probe = async {
                    match (grpc, http) {
                        (Some((client, url, address, question)), _) => {
                            grpc_health(client, url, address, question, lenient).await
                        }
                        (None, Some(probe)) => probe.run(&check.expected_status).await,
                        (None, None) => Err("no probe".to_string()),
                    }
                };
                tokio::time::timeout(timeout, probe)
                    .await
                    .unwrap_or_else(|_| Err("timed out".to_string()))
            }
        });
        let results = wafi_common::future::join_all(probes).await;
        let mut seen = HashMap::with_capacity(upstreams.len());
        for (upstream, result) in upstreams.iter().zip(results) {
            let key = Arc::as_ptr(upstream) as usize;
            let (_, mut fails, mut passes) = counts
                .remove(&key)
                .unwrap_or_else(|| (upstream.clone(), 0, 0));
            match result {
                Ok(pass) => {
                    if pass == Pass::NoHealthService && !noted {
                        noted = true;
                        tracing::warn!(site = %site.name, upstream = %upstream.label(), "upstream has no gRPC health service and passes its checks (type = \"grpc\" requires one)");
                    }
                    (fails, passes) = (0, passes.saturating_add(1));
                    if upstream.is_down() && passes >= check.passes {
                        upstream.set_down(false);
                        tracing::info!(site = %site.name, upstream = %upstream.label(), "upstream passes its health checks again");
                    }
                }
                Err(reason) => {
                    (fails, passes) = (fails.saturating_add(1), 0);
                    if !upstream.is_down() && fails >= check.fails {
                        upstream.set_down(true);
                        tracing::warn!(site = %site.name, upstream = %upstream.label(), %reason, "upstream fails its health checks: out of rotation");
                    }
                }
            }
            seen.insert(key, (upstream.clone(), fails, passes));
        }
        counts = seen;
        // Per configured upstream: healthy while any of its addresses is, in
        // any route that checks it.
        let mut up: HashMap<&str, bool> =
            upstreams.iter().map(|u| (u.base.as_str(), false)).collect();
        for checked in site.routes.iter().filter(|r| r.health_check.is_some()) {
            for other in checked.upstreams.load().iter() {
                if let Some(up) = up.get_mut(other.base.as_str()) {
                    *up |= !other.is_down();
                }
            }
        }
        for (base, up) in up {
            gauge
                .with_label_values(&[site.name.as_str(), base])
                .set(i64::from(up));
        }
    }
}

/// How a probe passed.
#[derive(PartialEq)]
enum Pass {
    Healthy,
    /// Asked about its health by default, it has no gRPC health service.
    NoHealthService,
}

/// A GET of the check's path.
enum HttpProbe {
    /// An address found by discovery is probed itself, not whichever one its
    /// name resolves to.
    Pinned(
        Connector,
        Arc<crate::upstream_pool::Origin>,
        wafi_http_types::Result<wafi_http_types::Request<Body>>,
    ),
    Named(wafi_http::client::RequestBuilder),
}

fn http_request(
    check: &HealthCheck,
    host: Option<&str>,
    upstream: &Upstream,
    client: &wafi_http::client::Client,
    connector: &Connector,
) -> HttpProbe {
    // The HTTP client reaches neither a particular address nor a socket.
    let direct =
        |o: &Arc<crate::upstream_pool::Origin>| o.address().is_some() || o.unix_path().is_some();
    if let Some(origin) = upstream.origin.clone().filter(direct) {
        let path = format!("{}{}", origin.path, check.path());
        let request = wafi_http_types::Request::get(path)
            .header(header::HOST, host.unwrap_or(origin.authority.as_str()))
            .header(header::USER_AGENT, AGENT)
            .body(Body::empty());
        return HttpProbe::Pinned(connector.clone(), origin, request);
    }
    let mut request = client
        .get(format!("{}{}", upstream.base, check.path()))
        .header(header::USER_AGENT, AGENT);
    if let Some(host) = host {
        request = request.header(header::HOST, host);
    }
    HttpProbe::Named(request)
}

impl HttpProbe {
    /// A status of `expected` passes; without any, a 2xx or 3xx.
    async fn run(self, expected: &[u16]) -> Result<Pass, String> {
        let status = match self {
            Self::Pinned(connector, origin, request) => {
                let request = request.map_err(|e| e.to_string())?;
                crate::upstream_pool::send_raw(&connector, &origin, request)
                    .await
                    .map_err(|e| e.to_string())?
                    .status()
            }
            Self::Named(request) => request.send().await.map_err(|e| e.to_string())?.status(),
        };
        let passes = if expected.is_empty() {
            status.is_success() || status.is_redirection()
        } else {
            expected.contains(&status.as_u16())
        };
        if passes {
            Ok(Pass::Healthy)
        } else {
            Err(format!("status {status}"))
        }
    }
}

/// A gRPC message holding `HealthCheckRequest { service }`.
fn health_request(service: &str) -> Bytes {
    let mut message = Vec::new();
    if !service.is_empty() {
        // Field 1, length delimited.
        message.push(0x0a);
        let mut len = service.len();
        while len >= 0x80 {
            message.push((len & 0x7f) as u8 | 0x80);
            len >>= 7;
        }
        message.push(len as u8);
        message.extend_from_slice(service.as_bytes());
    }
    let mut frame = vec![0];
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    frame.into()
}

/// A gRPC message holding `HealthCheckResponse { status: SERVING }`.
const SERVING: [u8; 7] = [0, 0, 0, 0, 2, 0x08, 0x01];

/// `grpc.health.v1.Health/Check`: passes when the call succeeds and the
/// answer is `SERVING`, or, `lenient`, when there is no health service.
async fn grpc_health(
    client: &GrpcClient,
    url: String,
    address: Option<IpAddr>,
    question: Bytes,
    lenient: bool,
) -> Result<Pass, String> {
    let request = wafi_http_types::Request::post(url)
        .version(Version::HTTP_2)
        .header(header::CONTENT_TYPE, "application/grpc")
        .header(header::TE, "trailers")
        .header(header::USER_AGENT, AGENT)
        .body(Body::from(question))
        .map_err(|e| e.to_string())?;
    let response = client
        .request_at(request, address)
        .await
        .map_err(|e| e.to_string())?;
    let (head, mut body) = response.into_parts();
    if head.status != 200 {
        return Err(format!("status {}", head.status));
    }
    let mut status = head.headers.get("grpc-status").cloned();
    let mut answer = Vec::new();
    while let Some(frame) = body.frame().await {
        match frame.map_err(|e| e.to_string())?.into_data() {
            Ok(data) => {
                if answer.len() + data.len() > SERVING.len() {
                    return Err("unexpected answer".to_string());
                }
                answer.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers()
                    && let Some(value) = trailers.get("grpc-status")
                {
                    status = Some(value.clone());
                }
            }
        }
    }
    match status.as_ref().map(HeaderValue::as_bytes) {
        Some(b"0") if answer == SERVING => Ok(Pass::Healthy),
        Some(b"0") => Err("not SERVING".to_string()),
        // UNIMPLEMENTED.
        Some(b"12") if lenient => Ok(Pass::NoHealthService),
        Some(code) => Err(format!("grpc-status {}", String::from_utf8_lossy(code))),
        None => Err("no grpc-status".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_about_a_service_in_protobuf() {
        assert_eq!(&health_request("")[..], [0, 0, 0, 0, 0]);
        assert_eq!(&health_request("a.B")[..], b"\0\0\0\0\x05\x0a\x03a.B");
        let long = "x".repeat(200);
        let request = health_request(&long);
        assert_eq!(&request[..8], [0, 0, 0, 0, 203, 0x0a, 0xc8, 0x01]);
        assert_eq!(request.len(), 5 + 203);
    }
}
