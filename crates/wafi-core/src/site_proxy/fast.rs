//! The lean path of a bodyless request to one upstream with nothing of the
//! route's or site's features on it; anything else goes on to `handle_inner`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::{Request, Response};
use wafi_http_types::{HeaderValue, StatusCode};

use super::headers::{
    forwarded_prefix, is_websocket, origin_form, prepare_upstream_headers_in_place,
};
use super::{Held, carry_early_hints, handle_inner, latency_sample, shed, shed_503, status};
use crate::App;
use crate::sites::{RouteMatch, Site};

/// Lean reverse-proxy fast path for the common bodyless, single-attempt,
/// non-WAF HTTP forward case. Keeps the async future and stack frame tiny by
/// boxing `handle_inner` for cold features (bodies, retries, files, gRPC,
/// WebSockets, origin auth, custom request header rules, upstream TLS/auth,
/// tracing, cookie LB).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_fast(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ip: IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    enum Prepared {
        Ready {
            upstream: Arc<crate::sites::Upstream>,
            in_flight: crate::balance::InFlight,
            first_byte: Duration,
            idle_timeout: Option<Duration>,
            total_timeout: Option<Duration>,
            request: wafi_http_types::Request<Body>,
            timed: bool,
        },
        Immediate(Response),
        Slow(Request),
    }

    let prepared = {
        let path = req.uri().path();
        if let Some(shed) = shed(&app, &site, req.method(), path) {
            return shed_503(5, shed.text);
        }
        let can_fast = !policy.inspects_any()
            && !site.forward_client_cert
            && site.origin_auth.is_none()
            && site.rules.headers.request.is_empty()
            && app.tracer.is_none()
            && req
                .extensions()
                .get::<crate::trace::TraceContext>()
                .is_none()
            && !is_websocket(&req)
            && !crate::edge_guard::declares_body(req.headers(), req.body())
            && !policy
                .logins
                .judges_request(&site.name, req.method(), req.uri().path());
        if !can_fast {
            Prepared::Slow(req)
        } else {
            let Some(route) = site.route_at(route) else {
                site.inc_request_status(404, &app.metrics.site_requests);
                return status(StatusCode::NOT_FOUND, "not found");
            };
            let single_attempt = route.retries.on.is_empty()
                || route.retries.tries.unwrap_or(route.upstreams.len()).max(1) <= 1;
            if route.files.is_some()
                || !route.circuit.is_simple()
                || route.auth.is_some()
                || route.tls.is_some()
                || route.bulkhead.is_some()
                || route.has_upstream_bulkhead
                || !route.headers.request.is_empty()
                || route.balancer.is_cookie()
                || route.mirror.is_some()
                || !single_attempt
            {
                Prepared::Slow(req)
            } else {
                let pick = crate::balance::Pick {
                    ip,
                    headers: req.headers(),
                };
                match route.first_for(&pick) {
                    None => {
                        site.inc_request_status(502, &app.metrics.site_requests);
                        Prepared::Immediate(status(StatusCode::BAD_GATEWAY, "upstream unavailable"))
                    }
                    Some(upstream) => match upstream.origin.as_ref() {
                        None => {
                            site.inc_request_status(502, &app.metrics.site_requests);
                            Prepared::Immediate(status(StatusCode::BAD_GATEWAY, "bad upstream URL"))
                        }
                        Some(origin) => {
                            // Copy host onto a small stack buffer (DNS names <= 253 B)
                            // so `req.into_parts()` can mutate `parts.headers` in place
                            // without heap-allocating `ctx.host`.
                            let mut host_buf = [0u8; 256];
                            let mut host_owned: Option<String> = None;
                            let host_len = match crate::sites::request_host_cow(&req) {
                                Some(cow) if cow.len() <= host_buf.len() => {
                                    let len = cow.len();
                                    host_buf[..len].copy_from_slice(cow.as_bytes());
                                    len
                                }
                                Some(cow) => {
                                    host_owned = Some(cow.into_owned());
                                    0
                                }
                                None => 0,
                            };
                            let host = match host_owned.as_deref() {
                                Some(s) => s,
                                None => std::str::from_utf8(&host_buf[..host_len]).unwrap_or(""),
                            };
                            let (mut parts, _body) = req.into_parts();
                            prepare_upstream_headers_in_place(
                                &app,
                                &site,
                                &mut parts.headers,
                                ip,
                                peer,
                                peer_ip.as_ref(),
                                host,
                            );
                            let path_and_query =
                                parts.uri.path_and_query().map_or("/", |p| p.as_str());
                            let (target, stripped) = route.upstream_target(path_and_query);
                            forwarded_prefix(&mut parts.headers, stripped);
                            match origin_form(origin, &target, &parts.uri) {
                                None => {
                                    site.inc_request_status(502, &app.metrics.site_requests);
                                    Prepared::Immediate(status(
                                        StatusCode::BAD_GATEWAY,
                                        "bad upstream URL",
                                    ))
                                }
                                Some(uri) => {
                                    let mut request = wafi_http_types::Request::new(Body::empty());
                                    *request.method_mut() = parts.method;
                                    *request.uri_mut() = uri;
                                    *request.headers_mut() = parts.headers;
                                    carry_early_hints(&site, &parts.extensions, &mut request);
                                    let track_in_flight =
                                        route.balancer.tracks_in_flight(route.upstreams.len());
                                    let in_flight =
                                        crate::balance::InFlight::maybe(&upstream, track_in_flight);
                                    let first_byte = route
                                        .first_byte
                                        .unwrap_or(app.config.timeouts.first_byte());
                                    let first_byte = match route.total_timeout {
                                        Some(tot) => first_byte.min(tot),
                                        None => first_byte,
                                    };
                                    Prepared::Ready {
                                        upstream,
                                        in_flight,
                                        first_byte,
                                        idle_timeout: route.idle_timeout,
                                        total_timeout: route.total_timeout,
                                        request,
                                        timed: route.balancer.times_requests(route.upstreams.len()),
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    let (upstream, in_flight, first_byte, idle_timeout, total_timeout, request, timed) =
        match prepared {
            Prepared::Ready {
                upstream,
                in_flight,
                first_byte,
                idle_timeout,
                total_timeout,
                request,
                timed,
            } => (
                upstream,
                in_flight,
                first_byte,
                idle_timeout,
                total_timeout,
                request,
                timed,
            ),
            Prepared::Immediate(response) => return response,
            Prepared::Slow(req) => {
                return Box::pin(handle_slow_from_fast(
                    app, site, route, peer, peer_ip, ip, policy, req,
                ))
                .await;
            }
        };

    let Some(origin) = upstream.origin.as_ref() else {
        site.inc_request_status(502, &app.metrics.site_requests);
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    // As the other paths: once an upstream's open period has passed, one
    // request at a time probes it.
    let Some((observed_gen, _half_open)) = upstream.try_begin_attempt() else {
        site.inc_request_status(503, &app.metrics.site_requests);
        return shed_503(1, "upstream circuit recovering");
    };
    let req_start = total_timeout.map(|_| tokio::time::Instant::now());
    let sent_at = timed.then(Instant::now);
    match timeout(
        first_byte,
        crate::upstream_pool::send_raw_proxied(&app.upstream, origin, request),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let code = resp.status();
            // A simple circuit (the fast path's): 5xx answers do not count
            // and there is no slow start.
            let latency = sent_at.map(|at| latency_sample(code, at));
            upstream.record_success(observed_gen, latency, 0);
            let (response_parts, response_body) = resp.into_parts();
            let out_body = match response_body {
                crate::upstream_pool::ResponseBody::Complete(Some(bytes)) if !bytes.is_empty() => {
                    drop(in_flight);
                    Body::from(bytes)
                }
                crate::upstream_pool::ResponseBody::Complete(_) => {
                    drop(in_flight);
                    Body::empty()
                }
                crate::upstream_pool::ResponseBody::Streaming(mut stream) => {
                    let deadline = match (req_start, total_timeout) {
                        (Some(start), Some(tot)) => Some(start + tot),
                        _ => None,
                    };
                    stream.set_timeouts(idle_timeout, deadline);
                    Body::new(Held {
                        inner: *stream,
                        _held: in_flight,
                    })
                }
            };
            site.inc_request_status(code.as_u16(), &app.metrics.site_requests);
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = response_parts.headers;
            out
        }
        Ok(Err(e)) => {
            let reason = if e.is_connect() { "connect" } else { "error" };
            record_fast_failure(&app, &site, route, &upstream, reason);
            tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
            site.inc_request_status(502, &app.metrics.site_requests);
            status(StatusCode::BAD_GATEWAY, "upstream unavailable")
        }
        Err(_) => {
            record_fast_failure(&app, &site, route, &upstream, "timeout");
            site.inc_request_status(504, &app.metrics.site_requests);
            status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out")
        }
    }
}

/// A failure on the fast path, counted against the circuit's thresholds and
/// ejection cap; `reason` labels the trip it causes.
#[cold]
#[inline(never)]
fn record_fast_failure(
    app: &App,
    site: &Site,
    route: RouteMatch,
    upstream: &crate::sites::Upstream,
    reason: &str,
) {
    let Some(route) = site.route_at(route) else {
        return;
    };
    if upstream.record_failure(&route.circuit, &route.upstreams.load(), false) {
        app.metrics
            .upstream_circuit_trips
            .with_label_values(&[site.name.as_str(), upstream.base.as_str(), reason])
            .inc();
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn handle_slow_from_fast(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ip: IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    let ctx = crate::edge_guard::context_for_fast(&app, peer, ip, &site, &req);
    handle_inner(app, site, route, peer, peer_ip, ctx, Some(policy), req).await
}
