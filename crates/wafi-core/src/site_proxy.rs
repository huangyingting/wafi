//! Reverse proxy for `kind = "proxy"` sites (the Caddy `reverse_proxy`
//! replacement): per-site WAF and body limit, `X-Forwarded-*`, round-robin
//! with passive health, streaming in both directions, WebSocket upgrades.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderValue, StatusCode, header};

use crate::App;
use crate::reqlog::RequestRecord;
use crate::scope::ScopeKey;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::security::logins::LoginRequest;
use crate::sites::{RouteMatch, Site};
use crate::upload;
use crate::waf::{Mode, RequestHead};

mod body_checks;
mod grpc;
mod headers;
mod mirror;
mod response;
mod tap;
mod websocket;

pub(crate) use crate::waf::WafWireHeaders;
pub use body_checks::waf_offload;
pub(crate) use headers::{
    HOP_BY_HOP, canonical_cache_headers, strip_client_headers_for_dispatch, upstream_headers,
};
pub(crate) use mirror::Mirror;
pub(crate) use tap::{judge_tapped, refuse_tapped_size};

use body_checks::{
    ApiRefusal, BodyChecks, BodyPlan, api_verdicts, body_phase, decode_offloaded, read_graphql,
};
use grpc::grpc;
use headers::{
    add_credentials, client_span, forwarded_prefix, is_websocket, origin_form, prepare,
    prepare_upstream_headers_in_place, sign_origin,
};
use response::{
    ApiInspectedBody, LeakCheck, api_wants_response_inspection, check_response_leaks,
    inspect_api_response, inspect_response,
};
use websocket::{MessageInspection, decode_offload_cost, websocket};

fn status(code: StatusCode, text: &'static str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

fn shed_503(retry_after_secs: u64, text: &'static str) -> Response {
    let mut resp = status(StatusCode::SERVICE_UNAVAILABLE, text);
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

#[inline]
fn is_rss_shed_exempt(method: &wafi_http_types::Method, site: &Site, path: &str) -> bool {
    if !matches!(
        *method,
        wafi_http_types::Method::GET | wafi_http_types::Method::HEAD
    ) {
        return false;
    }
    matches!(
        path,
        "/health" | "/healthz" | "/livez" | "/ready" | "/readyz"
    ) || site
        .health_check
        .as_ref()
        .is_some_and(|hc| hc.path != "/" && hc.path == path)
}

/// Lets the upstream's 103 Early Hints reach the client, where the site
/// passes them on.
fn carry_early_hints(
    site: &Site,
    incoming: &wafi_http_types::Extensions,
    upstream: &mut wafi_http_types::Request<Body>,
) {
    if site.early_hints
        && let Some(hints) = incoming.get::<wafi_http::early_hints::EarlyHints>()
    {
        upstream.extensions_mut().insert(hints.clone());
    }
}

/// Centralized RSS hard-pressure admission guard invoked before `forward_auth`,
/// custom handlers, caching, filters, or upstream proxying.
#[inline]
pub(crate) fn check_rss_shed(app: &App, site: &Site, req: &Request) -> Option<Response> {
    if !app.rss_guard.is_overloaded() {
        return None;
    }
    if is_rss_shed_exempt(req.method(), site, req.uri().path()) {
        return None;
    }
    app.rss_guard.record_shed();
    app.metrics
        .bulkhead_rejected
        .with_label_values(&[site.name.as_str(), "rss_hard"])
        .inc();
    if crate::grpc::is_grpc(req.headers()) {
        return Some(crate::grpc::error(
            crate::grpc::code::RESOURCE_EXHAUSTED,
            "gateway under memory pressure",
        ));
    }
    Some(shed_503(5, "gateway under memory pressure"))
}

/// A body that holds something (a request in flight) until it ends.
struct Held<B, T> {
    inner: B,
    _held: T,
}

impl<B, T> wafi_http_types::body::Body for Held<B, T>
where
    B: wafi_http_types::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: Unpin,
{
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<wafi_http_types::body::Frame<Bytes>, wafi_http::Error>>>
    {
        std::pin::Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(wafi_http::Error::new)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> wafi_http_types::body::SizeHint {
        self.inner.size_hint()
    }
}

struct Logged {
    record: Option<Box<(RequestRecord, Instant)>>,
}

impl Logged {
    #[inline]
    fn disabled() -> Self {
        Self { record: None }
    }

    #[inline]
    fn enabled(record: RequestRecord) -> Self {
        Self {
            record: Some(Box::new((record, Instant::now()))),
        }
    }

    #[inline]
    fn set_waf(&mut self, tag: String) {
        if let Some(inner) = &mut self.record {
            inner.0.waf = Some(tag);
        }
    }

    #[inline]
    fn set_attempts(&mut self, attempts: u32) {
        if let Some(inner) = &mut self.record {
            inner.0.attempts = attempts;
        }
    }

    #[inline]
    fn finish(self, app: &App, site: &Site, status: u16, upstream: Option<&str>, outcome: &str) {
        if site.is_tap() {
            return self.finish_tap(app, outcome);
        }
        site.inc_request_status(status, &app.metrics.site_requests);
        if let Some(inner) = self.record {
            let (mut record, started) = *inner;
            record.status = status;
            record.node = upstream.map(str::to_string);
            record.outcome = outcome.to_string();
            record.duration_ms = started.elapsed().as_millis() as u64;
            app.reqlog.record(record);
        }
    }

    /// A mirrored request was answered 204 whatever the verdict: a refusal
    /// is logged as `tap:would_block:<reason>`, and it is not one of the
    /// site's served requests.
    #[cold]
    fn finish_tap(self, app: &App, outcome: &str) {
        let Some(inner) = self.record else { return };
        let (mut record, started) = *inner;
        record.status = 204;
        record.outcome = match outcome.strip_prefix("rejected:") {
            Some(reason) => format!("tap:would_block:{reason}"),
            None => outcome.to_string(),
        };
        record.duration_ms = started.elapsed().as_millis() as u64;
        app.reqlog.record(record);
    }
}

/// The request log line of a proxied request, built only when a log is kept.
fn request_log(app: &App, ctx: &mut RequestContext, req: &Request, path: &str) -> Logged {
    if !app.reqlog.enabled() {
        return Logged::disabled();
    }
    crate::edge_guard::ensure_request_id(ctx);
    Logged::enabled(RequestRecord {
        ts: wafi_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        ja4: ctx.ja4.as_deref().map(str::to_string),
        trace_id: ctx.trace_id.clone(),
        endpoint: format!("{}{}", ctx.host, crate::edge_guard::truncate_str(path, 200)),
        client_ip: ctx.ip.to_string(),
        key_id: req
            .extensions()
            .get::<crate::ext::Principal>()
            .map(|p| p.id.clone()),
        user_agent: req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| crate::edge_guard::truncate(s, 200)),
        ..Default::default()
    })
}

/// `forward_auth`: the site's authentication service decides. None lets
/// the request go on (with the identity headers the service returned).
pub async fn forward_auth(
    app: &Arc<App>,
    site: &Arc<Site>,
    peer: SocketAddr,
    host: &str,
    req: &mut Request,
) -> Option<Response> {
    use crate::forward_auth::{Decision, check, excluded, strip_identity};
    let auth = site.forward_auth.as_ref()?;
    // Resolve client IP / context before stripping any client-nominated
    // Connection headers so a custom `edge.client_ip_header` cannot be stripped
    // before `client_ip()` reads it.
    let ctx = crate::edge_guard::context(app, peer, req);
    let mark = app.security.policy.load().logins.leaks().cloned();
    strip_client_headers_for_dispatch(req, site, mark.as_ref(), |req| {
        req.extensions()
            .get::<crate::edge_guard::WafBodyPending>()
            .is_some()
            || req.extensions().get::<crate::waf::PendingHead>().is_some()
            || app.waf().is_some()
    });
    strip_identity(auth, req.headers_mut());
    let path = req.uri().path().to_string();
    if excluded(auth, &path) {
        return None;
    }
    let log = if app.reqlog.enabled() {
        Logged::enabled(RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{host}{}", crate::edge_guard::truncate_str(&path, 200)),
            client_ip: ctx.ip.to_string(),
            ..Default::default()
        })
    } else {
        Logged::disabled()
    };
    let grpc = crate::grpc::is_grpc(req.headers());
    let request = (req.method(), req.uri(), req.headers());
    match check(app, auth, request, host, ctx.ip).await {
        Ok(Decision::Allow(identity)) => {
            req.headers_mut().extend(identity);
            None
        }
        Ok(Decision::Deny(response)) => {
            log.finish(
                app,
                site,
                response.status().as_u16(),
                None,
                "forward_auth_denied",
            );
            if grpc {
                // A login redirect means the same to a gRPC client as a 401.
                let code = match response.status() {
                    s if s.is_redirection() => crate::grpc::code::UNAUTHENTICATED,
                    s => crate::grpc::status_for(s),
                };
                return Some(crate::grpc::error(
                    code,
                    "denied by the authentication service",
                ));
            }
            Some(response)
        }
        Err(e) => {
            tracing::warn!(site = %site.name, error = %format!("{e:#}"), "forward_auth failed");
            log.finish(app, site, 503, None, "forward_auth_unavailable");
            if grpc {
                return Some(crate::grpc::error(
                    crate::grpc::code::UNAVAILABLE,
                    "authentication unavailable",
                ));
            }
            Some(status(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication unavailable",
            ))
        }
    }
}

/// Proxy (or serve the files of) a request's route, as the edge guard
/// resolved it.
pub async fn handle(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    host: String,
    mut req: Request,
) -> Response {
    let mut ctx = crate::edge_guard::take_context(&app, peer, &mut req);
    ctx.host = host;
    handle_inner(app, site, route, peer, None, ctx, None, req).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_direct(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ctx: RequestContext,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    handle_inner(app, site, route, peer, peer_ip, ctx, Some(policy), req).await
}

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
        if app.rss_guard.is_overloaded() && !is_rss_shed_exempt(req.method(), &site, path) {
            app.rss_guard.record_shed();
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "rss_hard"])
                .inc();
            return shed_503(5, "gateway under memory pressure");
        }
        let can_fast = !policy.inspects_any()
            && app.config.circuit.is_simple()
            && !site.forward_client_cert
            && site.origin_auth.is_none()
            && site.rules.headers.request.is_empty()
            && app.tracer.is_none()
            && req
                .extensions()
                .get::<crate::trace::TraceContext>()
                .is_none()
            && !is_websocket(&req)
            && !crate::edge_guard::declares_body(req.headers(), req.body());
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
            if matches!(code.as_u16(), 502..=504) && app.config.circuit.consecutive_5xx > 0 {
                record_fast_failure(&app, &site, route, &upstream, "5xx");
            } else {
                let latency = sent_at.map(|at| latency_sample(code, at));
                upstream.record_success(observed_gen, latency, app.config.circuit.slow_start_ms);
            }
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

/// The latency (µs) an answer counts for: an error is no faster than a
/// second, or a server failing at once would draw the traffic.
fn latency_sample(code: StatusCode, sent_at: Instant) -> u64 {
    let elapsed = sent_at.elapsed().as_micros() as u64;
    if code.is_server_error() {
        elapsed.max(1_000_000)
    } else {
        elapsed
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
    let siblings = site.route_at(route).map_or(&[][..], |r| &r.upstreams[..]);
    if upstream.record_failure(&app.config.circuit, siblings, reason == "5xx") {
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

#[allow(clippy::too_many_arguments)]
async fn handle_inner(
    app: Arc<App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    mut ctx: RequestContext,
    policy: Option<Arc<crate::security::policy::Policy>>,
    mut req: Request,
) -> Response {
    let ip = ctx.ip;
    // The path and query borrowed, not copied (a `Uri` clone shares its
    // bytes).
    let uri = req.uri().clone();
    let path = uri.path();
    let mut log = request_log(&app, &mut ctx, &req, path);
    // The WAF's later phases (bodies, responses, messages) and deep
    // inspection name the scope too; a request from the fast path does not
    // carry it yet.
    if req.extensions().get::<ScopeKey>().is_none()
        && (app.waf().is_some() || policy.as_ref().is_none_or(|p| p.inspects_any()))
    {
        req.extensions_mut().insert(site.scope_of(route).clone());
    }
    let Some(route) = site.route_at(route) else {
        log.finish(&app, &site, 404, None, "no_route");
        return status(StatusCode::NOT_FOUND, "not found");
    };
    if app.rss_guard.is_overloaded() && !is_rss_shed_exempt(req.method(), &site, path) {
        app.rss_guard.record_shed();
        app.metrics
            .bulkhead_rejected
            .with_label_values(&[site.name.as_str(), "rss_hard"])
            .inc();
        log.finish(&app, &site, 503, None, "rss_shed");
        return shed_503(5, "gateway under memory pressure");
    }
    let waf = app.waf();
    let policy = policy.unwrap_or_else(|| app.security.policy.load_full());
    // The scope the router resolved: its profile's WAF mode, inspection.
    let scope = req.extensions().get::<ScopeKey>().cloned();
    let mode = if ctx.skip_waf {
        Mode::Off
    } else {
        policy.waf_mode(scope.as_ref())
    };
    if let Some(files) = &route.files {
        if req
            .extensions_mut()
            .remove::<crate::edge_guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != Mode::Off)
        {
            crate::edge_guard::ensure_request_id(&mut ctx);
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, (b"", None))).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                let head = (&parts.uri, &parts.headers);
                return crate::edge_guard::waf_refusal(&app, &ctx, head, &denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        return Box::pin(serve_files(&app, &site, files, &route.prefix, req, log)).await;
    }
    let api = policy.api(&site.name).cloned();
    if crate::grpc::is_grpc(req.headers()) {
        if !site.grpc {
            log.finish(&app, &site, 200, None, "rejected:grpc_not_enabled");
            return crate::grpc::error(
                crate::grpc::code::UNIMPLEMENTED,
                "gRPC is not enabled for this site",
            );
        }
        // gRPC-Web comes over any HTTP version.
        if req.method() != wafi_http_types::Method::POST
            || (req.version() != wafi_http_types::Version::HTTP_2
                && req
                    .extensions()
                    .get::<crate::grpc::web::Translated>()
                    .is_none())
        {
            log.finish(&app, &site, 200, None, "rejected:grpc_protocol");
            return crate::grpc::error(
                crate::grpc::code::INVALID_ARGUMENT,
                "gRPC requires HTTP/2 POST",
            );
        }
        crate::edge_guard::ensure_request_id(&mut ctx);
        let host = ctx.host.clone();
        // The WAF's body phase the edge guard left pending runs in `grpc`,
        // after the gRPC guard has read the first frames (`GRPC_FIELDS`).
        let waf = waf.as_ref().filter(|_| mode != Mode::Off);
        return Box::pin(grpc(
            &app,
            &site,
            api.as_ref(),
            route,
            (ip, peer),
            &host,
            &ctx,
            req,
            log,
            waf.map(|w| (w, mode)),
        ))
        .await;
    }
    let inspection = if policy.inspects_any() {
        scope.as_ref().and_then(|s| policy.inspection(s)).cloned()
    } else {
        None
    };
    if is_websocket(&req) {
        crate::edge_guard::ensure_request_id(&mut ctx);
        // RFC 6455 / RFC 9110 §7.8: WebSocket GET upgrades must not carry a
        // request body. Rejecting non-empty bodies prevents smuggling and
        // closes the deferred WAF Phase 2 (`WafBodyPending`) bypass.
        if crate::edge_guard::declares_body(req.headers(), req.body())
            || req.headers().contains_key(header::TRANSFER_ENCODING)
        {
            log.finish(&app, &site, 400, None, "rejected:upgrade_with_body");
            return status(
                StatusCode::BAD_REQUEST,
                "websocket upgrade request must not carry a body",
            );
        }
        if req
            .extensions_mut()
            .remove::<crate::edge_guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != Mode::Off)
        {
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, (b"", None))).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                let head = (&parts.uri, &parts.headers);
                return crate::edge_guard::waf_refusal(&app, &ctx, head, &denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        let inspect = inspection.as_ref().and_then(|i| i.websocket).map(|rules| {
            let mode = policy.waf_mode(scope.as_ref());
            let waf = app
                .waf()
                .filter(|_| rules.waf && !ctx.skip_waf && mode != Mode::Off);
            MessageInspection { rules, waf, mode }
        });
        let host = ctx.host.clone();
        return Box::pin(websocket(
            app,
            site.clone(),
            route,
            &mut ctx,
            peer,
            inspect,
            inspection,
            waf,
            mode,
            host,
            req,
            log,
        ))
        .await;
    }

    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|len| len > site.max_body_bytes) {
        log.finish(&app, &site, 413, None, "rejected:body_too_large");
        return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }

    // Start the total request deadline before route bulkhead queuing so queue
    // wait time counts against `total_ms` too.
    let req_start = tokio::time::Instant::now();
    // Acquire route/site concurrency bulkhead BEFORE buffering bodies so floods
    // against a slow site never consume memory or upstream connections.
    let mut route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:bulkhead");
                return shed_503(bh.retry_after_secs(), "upstream concurrency limit reached");
            }
        },
        None => None,
    };
    // HTTP/2 bodies need neither Content-Length nor Transfer-Encoding; the
    // body stream itself knows whether anything follows the headers.
    let has_body = crate::edge_guard::declares_body(req.headers(), req.body());
    // A declared login endpoint (`security::logins`): its credentials are
    // read before the request is forwarded.
    let login_endpoint = has_body
        .then(|| policy.logins.find(&site.name, req.method(), path).cloned())
        .flatten();
    // The responses of every matched operation are inspected, with a request
    // body or not.
    let api_matched = req.extensions().get::<crate::api::ApiOperation>().cloned();
    let BodyPlan {
        api_operation,
        graphql_guard,
        api_generic_body,
        content_type,
        multiple_content_types,
        invalid_content_type,
        antivirus,
    } = BodyPlan::new(
        &req,
        path,
        api.as_ref(),
        inspection.as_deref(),
        &policy,
        has_body,
    );
    let (mut parts, body) = req.into_parts();
    let mut body = Some(body);

    // Bodies are buffered when something must inspect them (and so can be
    // retried); otherwise they stream straight through, size-limited.
    let mut buffered: Option<Bytes> = (!has_body).then(Bytes::new);
    let mut waf_request_body: Option<Bytes> = None;
    let mut _mem_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let mut _waf_decoded_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let keep_waf_decoded = waf.is_some()
        && mode != Mode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    let api_violations: Vec<crate::api::ContractDeviation>;
    let mut graphql_refusal: Option<crate::api::GraphQlRefusal> = None;
    let inspect_body = mode != Mode::Off
        || antivirus.is_some()
        || api_operation.is_some()
        || api_generic_body
        || graphql_guard.is_some();
    // What the body of a login names, held until the application answers.
    let mut login: Option<LoginRequest> = None;
    if has_body
        && !inspect_body
        && let Some(endpoint) = &login_endpoint
        && let Some(unread) = body.take()
    {
        let wait = Duration::from_millis(app.config.edge.body_read_timeout_ms);
        let wait = route.total_timeout.map_or(wait, |tot| {
            wait.min(tot.saturating_sub(req_start.elapsed()))
        });
        let (request, read) = Box::pin(policy.logins.read_unchecked(
            &app,
            endpoint,
            &parts.headers,
            unread,
            site.max_body_bytes,
            wait,
        ))
        .await;
        login = request;
        match read {
            Ok((bytes, permit)) => {
                buffered = Some(bytes);
                _mem_permit = Some(permit);
            }
            Err(stream) => body = Some(stream),
        }
    }
    if has_body && inspect_body {
        use wafi_common::future::StreamExt;
        crate::edge_guard::ensure_request_id(&mut ctx);
        let initial_reserve = declared.unwrap_or(0);
        let Some(mut mem_permit) = app.body_budget.try_reserve(initial_reserve) else {
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "memory"])
                .inc();
            log.finish(&app, &site, 503, None, "rejected:memory_budget");
            return shed_503(1, "gateway body buffer capacity reached");
        };
        let body_timeout = {
            let base = Duration::from_millis(app.config.edge.body_read_timeout_ms);
            match route.total_timeout {
                Some(tot) => {
                    let rem = tot.saturating_sub(req_start.elapsed());
                    if rem.is_zero() {
                        log.finish(&app, &site, 504, None, "upstream_timeout");
                        return status(StatusCode::GATEWAY_TIMEOUT, "request timed out");
                    }
                    base.min(rem)
                }
                None => base,
            }
        };
        let mut data_stream = body.take().expect("unread").into_data_stream();
        let mut buf = bytes::BytesMut::with_capacity(declared.unwrap_or(0).min(64 * 1024));
        enum ReadErr {
            TooLarge,
            MemoryBudget,
            Io,
        }
        let read_res = timeout(body_timeout, async {
            while let Some(item) = data_stream.next().await {
                let chunk = item.map_err(|_| ReadErr::Io)?;
                let next_len = buf.len().saturating_add(chunk.len());
                if next_len > site.max_body_bytes {
                    return Err(ReadErr::TooLarge);
                }
                if next_len > mem_permit.reserved()
                    && !mem_permit.try_grow(next_len - mem_permit.reserved())
                {
                    return Err(ReadErr::MemoryBudget);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok::<_, ReadErr>(())
        })
        .await;
        match read_res {
            Ok(Ok(())) => {}
            Ok(Err(ReadErr::TooLarge)) => {
                log.finish(&app, &site, 413, None, "rejected:body_too_large");
                return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Ok(Err(ReadErr::MemoryBudget)) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:memory_budget");
                return shed_503(1, "gateway body buffer capacity reached");
            }
            Ok(Err(ReadErr::Io)) => {
                log.finish(&app, &site, 400, None, "rejected:body_read_error");
                return status(StatusCode::BAD_REQUEST, "failed to read request body");
            }
            Err(_) => {
                log.finish(&app, &site, 408, None, "rejected:body_timeout");
                return status(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body was not received in time",
                );
            }
        }
        let bytes = buf.freeze();
        mem_permit.shrink_to(bytes.len());
        _mem_permit = Some(mem_permit);
        // Everything below inspects the body as the upstream will read it.
        // Decoded bytes are reserved incrementally from `app.body_budget`
        // during decompression so compressed bodies cannot burst past the
        // gateway memory cap before the permit check runs.
        let mut _decoded_permit: Option<crate::bulkhead::MemoryPermit> = None;
        // A full decode queue sheds the request: the body could not be
        // inspected.
        let decoding =
            match decode_offloaded(&app, &site, &parts.headers, &bytes, &app.body_budget, ip).await
            {
                Ok(decoding) => decoding,
                Err(crate::compute::Busy(_)) => {
                    app.metrics
                        .bulkhead_rejected
                        .with_label_values(&[site.name.as_str(), "decode_pool"])
                        .inc();
                    log.finish(&app, &site, 503, None, "rejected:decode_busy");
                    return shed_503(1, "gateway busy");
                }
            };
        let inspected = match decoding {
            Ok((None, _)) => bytes.clone(),
            Ok((Some(decoded), dp)) => {
                _decoded_permit = dp;
                Bytes::from(decoded)
            }
            Err(crate::coding::CodingError::BudgetExceeded) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:memory_budget");
                return shed_503(1, "gateway body buffer capacity reached");
            }
            Err(e) => {
                let event = SecurityEvent::new(
                    &ctx,
                    parts.method.as_str(),
                    &parts.uri,
                    &parts.headers,
                    "block",
                    "content_coding",
                    e.status().as_u16(),
                );
                app.security
                    .refused(event.detail(e.message()), ip, false)
                    .await;
                log.finish(
                    &app,
                    &site,
                    e.status().as_u16(),
                    None,
                    "rejected:content_coding",
                );
                return (
                    e.status(),
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    e.message(),
                )
                    .into_response();
            }
        };
        // The GraphQL guard reads the request first, so that the WAF's rules
        // see its values (`GQL_ARGS`, `GQL_VARS`); its refusal is acted on
        // after the body checks, as before.
        let mut protocol_values = None;
        if let Some(gql) = graphql_guard {
            (protocol_values, graphql_refusal) = read_graphql(
                gql,
                &parts,
                content_type.as_deref(),
                multiple_content_types || invalid_content_type,
                &inspected,
            );
        }
        let checks = BodyChecks {
            app: &app,
            site: &site,
            parts: &parts,
            peer,
            ip,
            waf: waf.as_ref(),
            mode,
            content_type: content_type.as_deref(),
            multiple_content_types,
            antivirus,
            api_operation: api_operation.as_ref(),
            api_generic_body,
            body_read: true,
            protocol_values: protocol_values.as_ref(),
            graphql: graphql_guard.is_some(),
        };
        match Box::pin(checks.run(&mut ctx, log, &inspected)).await {
            Ok((kept, violations)) => {
                log = kept;
                api_violations = violations;
            }
            Err(refused) => return refused,
        }
        if let Some(endpoint) = &login_endpoint {
            login = policy
                .logins
                .read(endpoint, &parts.headers, Some(&inspected));
        }
        if keep_waf_decoded {
            waf_request_body = Some(inspected);
            _waf_decoded_permit = _decoded_permit;
        } else {
            drop(inspected);
            drop(_decoded_permit);
        }
        buffered = Some(bytes);
    } else {
        // No body was read: the same checks on an empty body (the WAF's
        // body phase only if the edge guard left it pending).
        // The GraphQL guard reads the request first, so that the WAF's rules
        // see its values (`GQL_ARGS`, `GQL_VARS`); its refusal is acted on
        // after the body checks, as before.
        let mut protocol_values = None;
        if let Some(gql) = graphql_guard {
            (protocol_values, graphql_refusal) = read_graphql(
                gql,
                &parts,
                content_type.as_deref(),
                multiple_content_types || invalid_content_type,
                b"",
            );
        }
        let checks = BodyChecks {
            app: &app,
            site: &site,
            parts: &parts,
            peer,
            ip,
            waf: waf.as_ref(),
            mode,
            content_type: content_type.as_deref(),
            multiple_content_types,
            antivirus: None,
            api_operation: api_operation.as_ref(),
            api_generic_body: false,
            body_read: false,
            protocol_values: protocol_values.as_ref(),
            graphql: graphql_guard.is_some(),
        };
        match Box::pin(checks.run(&mut ctx, log, &Bytes::new())).await {
            Ok((kept, violations)) => {
                log = kept;
                api_violations = violations;
            }
            Err(refused) => return refused,
        }
    }
    let first_blocking_api_violation = match api_verdicts(
        &app,
        &mut ctx,
        &parts,
        ip,
        api.as_ref(),
        graphql_guard,
        graphql_refusal,
        api_violations,
    )
    .await
    {
        Some(ApiRefusal::GraphQl(refusal)) => {
            log.finish(&app, &site, refusal.status, None, "rejected:api_graphql");
            return refusal.into_response();
        }
        Some(ApiRefusal::Contract(violation)) => Some(violation),
        None => None,
    };
    if let Some(violation) = first_blocking_api_violation {
        log.finish(&app, &site, violation.status, None, "rejected:api");
        return (
            StatusCode::from_u16(violation.status).unwrap_or(StatusCode::BAD_REQUEST),
            wafi_http::router::Json(wafi_common::json!({
                "error": if violation.kind.is_contract_free() {
                    violation.kind.refusal_text()
                } else {
                    "request body not in the API description"
                },
                "kind": violation.kind.as_str(),
                "detail": violation.reason,
            })),
        )
            .into_response();
    }
    let mut upload = None;
    let mut streaming = match (&buffered, body.take()) {
        (None, Some(body)) => {
            let (body, state) = upload::Upload::new(wafi_http_types::body::util::Limited::new(
                body,
                site.max_body_bytes,
            ));
            upload = Some(state);
            Some(Body::new(body))
        }
        _ => None,
    };

    // Pick upstream(s) BEFORE mutating `parts.headers` in place so LB policies
    // (cookie, header, ip_hash) always see the client's original headers.
    let tls = route.tls.as_ref().map(|t| t.current());
    let retries = &route.retries;
    let tries = retries.tries.unwrap_or(route.upstreams.len()).max(1);
    // Sent again after reaching an upstream: idempotent requests only,
    // unless allowed (nginx's proxy_next_upstream non_idempotent).
    let resend_allowed = retries.non_idempotent
        || matches!(
            parts.method,
            wafi_http_types::Method::GET
                | wafi_http_types::Method::HEAD
                | wafi_http_types::Method::OPTIONS
                | wafi_http_types::Method::PUT
                | wafi_http_types::Method::DELETE
                | wafi_http_types::Method::TRACE
        );
    let retry_on = |on: crate::config::RetryOn| retries.on.contains(&on);
    let may_retry = buffered.is_some()
        && tries > 1
        && !retries.on.is_empty()
        && (resend_allowed || retry_on(crate::config::RetryOn::ConnectFailure));
    let tries = if may_retry { tries } else { 1 };
    let _counted = may_retry.then(|| route.retry_budget.request());
    // Held while a retry is under way.
    let mut retry_permit: Option<crate::balance::Counted> = None;
    let mut may_spend_retry = || {
        retry_permit = None;
        retry_permit = route.retry_budget.retry();
        if retry_permit.is_none() {
            app.metrics
                .upstream_retries_refused
                .with_label_values(&[site.name.as_str()])
                .inc();
        }
        retry_permit.is_some()
    };
    enum Upstreams {
        One(Arc<crate::sites::Upstream>),
        Many(Vec<Arc<crate::sites::Upstream>>),
    }
    let upstreams = {
        let pick = crate::balance::Pick {
            ip,
            headers: &parts.headers,
        };
        if (!may_retry && !route.has_upstream_bulkhead) || route.upstreams.len() <= 1 {
            let Some(upstream) = route.first_for(&pick) else {
                log.finish(&app, &site, 502, None, "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
            };
            Upstreams::One(upstream)
        } else {
            let list = route.order_for(&pick);
            if list.is_empty() {
                log.finish(&app, &site, 502, None, "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
            }
            Upstreams::Many(list)
        }
    };

    let inspect_responses = waf.is_some()
        && mode != Mode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    let api_inspect_responses = api_wants_response_inspection(api.as_deref(), api_matched.as_ref());
    let leaks = inspection.as_ref().map_or(Mode::Off, |i| i.response_leaks);
    // Preserve client `parts.headers` whenever API security is enabled so BOLA
    // response provenance (`Cookie` session identity) and post-upstream
    // `SecurityEvent` logs see the original headers rather than an emptied map.
    let keep_original_headers = inspect_responses
        || leaks.is_on()
        || route.balancer.is_cookie()
        || api.is_some()
        || login.is_some();
    let mut headers = if keep_original_headers {
        upstream_headers(&app, &parts.headers, ip, &ctx.host, false)
    } else {
        prepare_upstream_headers_in_place(
            &app,
            &site,
            &mut parts.headers,
            ip,
            peer,
            peer_ip.as_ref(),
            &ctx.host,
        );
        std::mem::take(&mut parts.headers)
    };
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str());
    let (target, stripped) = route.upstream_target(path_and_query);
    forwarded_prefix(&mut headers, stripped);
    if !site.rules.headers.request.is_empty() || !route.headers.request.is_empty() {
        crate::edge_guard::ensure_request_id(&mut ctx);
    }
    prepare(&app, &site, route, &ctx, &ctx.host, &parts, &mut headers);
    // A login to an account or from an address under attack is challenged,
    // delayed or refused (`account.detection`).
    if let Some(login) = &login
        && let Some(detection) = policy.logins.detection()
    {
        crate::edge_guard::ensure_request_id(&mut ctx);
        if let Some(refused) = Box::pin(app.security.stuffing.guard(
            &app,
            detection,
            &site.name,
            login,
            &ctx,
            (&parts.method, &parts.uri, &parts.headers),
        ))
        .await
        {
            log.finish(
                &app,
                &site,
                refused.status().as_u16(),
                None,
                "rejected:login_detection",
            );
            return refused;
        }
    }
    // A declared login whose password is leaked is marked for the upstream
    // or refused, before anything is sent to it.
    if let Some(login) = &mut login
        && let Some(check) = policy.logins.leaks()
    {
        crate::edge_guard::ensure_request_id(&mut ctx);
        if let Some(refused) = Box::pin(login.check_leaked(
            &app,
            check,
            &site.name,
            &ctx,
            (&parts.method, &parts.uri, &parts.headers),
            &mut headers,
        ))
        .await
        {
            log.finish(
                &app,
                &site,
                refused.status().as_u16(),
                None,
                "rejected:leaked_password",
            );
            return refused;
        }
    }
    if inspect_responses || api_inspect_responses || leaks.is_on() {
        // Enforce after request header rules so site/route header rules cannot
        // re-enable upstream compression when a response inspection is active.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }

    let track_in_flight = route.balancer.tracks_in_flight(route.upstreams.len());
    let first_byte = route.first_byte.unwrap_or(app.config.timeouts.first_byte());
    let first_byte = match route.total_timeout {
        Some(tot) => first_byte.min(tot),
        None => first_byte,
    };
    if let Some(mirror) = &route.mirror {
        mirror.send(
            &app,
            &site,
            &parts.method,
            &target,
            &parts.uri,
            &headers,
            buffered.as_ref(),
            first_byte,
        );
    }
    let trace = parts
        .extensions
        .get::<crate::trace::TraceContext>()
        .cloned();
    let retried = |reason: &str| {
        app.metrics
            .upstream_retries
            .with_label_values(&[site.name.as_str(), reason])
            .inc();
    };
    let mut attempt = 0;
    let mut upstream_cursor = 0usize;
    'attempts: while attempt < tries {
        // Select an upstream (acquiring its per-upstream bulkhead if configured;
        // spilling over only to healthy peers with spare capacity BEFORE sending
        // anything, and limiting half-open recovery probes to one concurrent request).
        let (upstream, upstream_permit, observed_gen, _half_open_permit) = match &upstreams {
            Upstreams::One(u) => {
                let (observed_gen, half_open) = match u.try_begin_attempt() {
                    Some(pair) => pair,
                    None => {
                        log.finish(&app, &site, 503, Some(&u.base), "rejected:half_open");
                        return shed_503(1, "upstream circuit recovering");
                    }
                };
                let perm = match &u.bulkhead {
                    Some(ubh) => match ubh.acquire().await {
                        Ok(p) => Some(p),
                        Err(_) => {
                            app.metrics
                                .bulkhead_rejected
                                .with_label_values(&[site.name.as_str(), "upstream"])
                                .inc();
                            log.finish(
                                &app,
                                &site,
                                503,
                                Some(&u.base),
                                "rejected:upstream_bulkhead",
                            );
                            return shed_503(
                                ubh.retry_after_secs(),
                                "upstream concurrency limit reached",
                            );
                        }
                    },
                    None => None,
                };
                (u, perm, observed_gen, half_open)
            }
            Upstreams::Many(list) => {
                let any_healthy = list.iter().any(|u| u.healthy());
                let mut chosen = None;
                for offset in 0..list.len() {
                    let idx = (upstream_cursor + offset) % list.len();
                    let cand = &list[idx];
                    if any_healthy && !cand.healthy() {
                        continue;
                    }
                    let Some((observed_gen, half_open)) = cand.try_begin_attempt() else {
                        continue;
                    };
                    match &cand.bulkhead {
                        Some(ubh) => {
                            if let Ok(p) = ubh.try_acquire() {
                                upstream_cursor = idx + 1;
                                chosen = Some((cand, Some(p), observed_gen, half_open));
                                break;
                            }
                        }
                        None => {
                            upstream_cursor = idx + 1;
                            chosen = Some((cand, None, observed_gen, half_open));
                            break;
                        }
                    }
                }
                match chosen {
                    Some(tuple) => tuple,
                    None => {
                        // Every eligible peer's bulkhead is immediately full (or
                        // all peers are currently running their half-open probe):
                        // wait on the primary eligible peer or shed 503.
                        let cand_idx = (0..list.len())
                            .map(|off| (upstream_cursor + off) % list.len())
                            .find(|&idx| !any_healthy || list[idx].healthy())
                            .unwrap_or(upstream_cursor % list.len());
                        let cand = &list[cand_idx];
                        upstream_cursor = cand_idx + 1;
                        let Some((observed_gen, half_open)) = cand.try_begin_attempt() else {
                            log.finish(&app, &site, 503, Some(&cand.base), "rejected:half_open");
                            return shed_503(1, "upstream circuit recovering");
                        };
                        match &cand.bulkhead {
                            Some(ubh) => match ubh.acquire().await {
                                Ok(p) => (cand, Some(p), observed_gen, half_open),
                                Err(_) => {
                                    app.metrics
                                        .bulkhead_rejected
                                        .with_label_values(&[site.name.as_str(), "upstream"])
                                        .inc();
                                    log.finish(
                                        &app,
                                        &site,
                                        503,
                                        Some(&cand.base),
                                        "rejected:upstream_bulkhead",
                                    );
                                    return shed_503(
                                        ubh.retry_after_secs(),
                                        "upstream concurrency limit reached",
                                    );
                                }
                            },
                            None => (cand, None, observed_gen, half_open),
                        }
                    }
                }
            }
        };
        attempt += 1;
        let attempt_start = Instant::now();
        // The full URL only where it is used.
        let url = if route.auth.is_some() || trace.is_some() || upstream.origin.is_none() {
            format!("{}{}", upstream.base, target)
        } else {
            String::new()
        };
        // Sent once more to the same upstream when it asks for a DPoP
        // nonce (buffered bodies only).
        let mut nonce_retry = buffered.is_some() && route.auth.is_some();
        let (sent, in_flight) = loop {
            let body = match (&buffered, streaming.take()) {
                // Empty: no allocation (an empty body boxes nothing).
                (Some(bytes), _) if bytes.is_empty() => Body::empty(),
                (Some(bytes), _) => Body::from(bytes.clone()),
                (None, Some(stream)) => stream,
                (None, None) => break 'attempts, // a streamed body cannot be replayed
            };
            // The last attempt takes the headers; earlier ones copy them.
            let mut headers = if attempt >= tries && !nonce_retry {
                std::mem::take(&mut headers)
            } else {
                headers.clone()
            };
            // Boxed and skipped without credentials: a token fetch is a
            // large future, kept out of every request's state.
            if route.auth.is_some()
                && !Box::pin(add_credentials(
                    &app,
                    &site,
                    route,
                    (parts.method.as_str(), &url),
                    &mut headers,
                ))
                .await
            {
                log.finish(&app, &site, 503, None, "upstream_auth_unavailable");
                return status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream credentials unavailable",
                );
            }
            let span = client_span(
                &app,
                trace.as_ref(),
                parts.method.as_str(),
                &url,
                &mut headers,
            );
            let in_flight = crate::balance::InFlight::maybe(upstream, track_in_flight);
            let Some(origin) = upstream.origin.as_ref() else {
                log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            let Some(uri) = origin_form(origin, &target, &parts.uri) else {
                log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            sign_origin(
                &site,
                &mut headers,
                parts.method.as_str(),
                uri.path_and_query().map_or("/", |p| p.as_str()),
            );
            let mut request = wafi_http_types::Request::new(body);
            *request.method_mut() = parts.method.clone();
            *request.uri_mut() = uri;
            *request.headers_mut() = headers;
            carry_early_hints(&site, &parts.extensions, &mut request);
            if buffered.is_some()
                && attempt < tries
                && retry_on(crate::config::RetryOn::ConnectFailure)
            {
                // Another upstream comes next: fail over rather than wait
                // out `upstream_pool.connect_patience_ms` for this one.
                request
                    .extensions_mut()
                    .insert(wafi_http::client::h1::NoConnectPatience);
            }
            let connector = match &tls {
                Some(tls) => &tls.upstream,
                None => &app.upstream,
            };
            let wait = match route.total_timeout {
                Some(tot) => {
                    let rem = tot.saturating_sub(req_start.elapsed());
                    if rem.is_zero() {
                        log.finish(&app, &site, 504, Some(&upstream.base), "upstream_timeout");
                        return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                    }
                    first_byte.min(rem)
                }
                None => first_byte,
            };
            let send = crate::upstream_pool::send_raw_proxied(connector, origin, request);
            let sent = match &upload {
                None => timeout(wait, send)
                    .await
                    .map_err(|_| upload::Late::Upstream),
                // Boxed: kept out of every other request's state.
                Some(upload) => {
                    Box::pin(upload::within(
                        send,
                        upload,
                        first_byte,
                        Duration::from_millis(app.config.edge.body_read_timeout_ms),
                        route.total_timeout.map(|tot| req_start + tot),
                    ))
                    .await
                }
            };
            if let Some((tracer, span)) = span {
                let status = match &sent {
                    Ok(Ok(r)) => Some(r.status().as_u16()),
                    _ => None,
                };
                tracer.finish_client(span, status, attempt as u32 - 1);
            }
            if let (Ok(Ok(resp)), Some(credentials)) = (&sent, &route.auth)
                && credentials.answered(&url, resp.status(), resp.headers())
                && std::mem::take(&mut nonce_retry)
            {
                continue;
            }
            break (sent, in_flight);
        };
        let can_retry = buffered.is_some() && attempt < tries;
        match sent {
            Ok(Ok(resp)) => {
                let code = resp.status().as_u16();
                let listed = retry_on(crate::config::RetryOn::Status5xx) && code >= 500
                    || code == 502 && retry_on(crate::config::RetryOn::Status502)
                    || code == 503 && retry_on(crate::config::RetryOn::Status503)
                    || code == 504 && retry_on(crate::config::RetryOn::Status504);
                if can_retry && resend_allowed && listed && may_spend_retry() {
                    if matches!(code, 502..=504) {
                        let tripped = if app.config.circuit.consecutive_5xx > 0 {
                            upstream.record_failure(&app.config.circuit, &route.upstreams, true)
                        } else {
                            upstream.trip_within_ejection_cap(&app.config.circuit, &route.upstreams)
                        };
                        if tripped {
                            app.metrics
                                .upstream_circuit_trips
                                .with_label_values(&[
                                    site.name.as_str(),
                                    upstream.base.as_str(),
                                    "5xx",
                                ])
                                .inc();
                        }
                    }
                    retried(&code.to_string());
                    continue;
                }
                if matches!(code, 502..=504) && app.config.circuit.consecutive_5xx > 0 {
                    if upstream.record_failure(&app.config.circuit, &route.upstreams, true) {
                        app.metrics
                            .upstream_circuit_trips
                            .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "5xx"])
                            .inc();
                    }
                } else {
                    let waited = upload.as_ref().map_or(Duration::ZERO, |u| u.waited());
                    let latency = latency_sample(resp.status(), attempt_start + waited);
                    upstream.record_success(
                        observed_gen,
                        Some(latency),
                        app.config.circuit.slow_start_ms,
                    );
                    if let Some(p) = route_permit.as_mut() {
                        p.record_completion_excluding(waited);
                    }
                }
                let code = resp.status();
                let (response_parts, response_body) = resp.into_parts();
                if let Some(login) = &login {
                    crate::edge_guard::ensure_request_id(&mut ctx);
                    if let Some(signal) = login.answered(
                        &app,
                        &site.name,
                        &ctx,
                        (parts.method.as_str(), &parts.uri, &parts.headers),
                        code.as_u16(),
                        &response_parts.headers,
                    ) {
                        app.security.signal(ctx.ip, signal).await;
                    }
                    if let Some(detection) = policy.logins.detection() {
                        Box::pin(app.security.stuffing.answered(
                            &app,
                            detection,
                            &site.name,
                            login,
                            login.outcome(code.as_u16(), &response_parts.headers),
                            &ctx,
                            (&parts.method, &parts.uri, &parts.headers),
                        ))
                        .await;
                    }
                }
                let mut response_body = response_body;
                let total_deadline = route.total_timeout.map(|tot| req_start + tot);
                response_body.apply_stream_timeouts(route.idle_timeout, total_deadline);
                // Hop-by-hop and Connection-nominated response headers were
                // already omitted during `send_raw_proxied` parsing.
                let principal_id = parts
                    .extensions
                    .get::<crate::ext::Principal>()
                    .map(|p| p.id.as_str());
                let (kept_log, inspected_api_body, headers) = match Box::pin(inspect_api_response(
                    &app,
                    &site,
                    api.as_ref(),
                    &upstream.base,
                    &mut ctx,
                    log,
                    parts.method.as_str(),
                    &parts.uri,
                    path,
                    &parts.headers,
                    principal_id,
                    api_matched.as_ref(),
                    code,
                    response_parts.headers,
                    response_body,
                ))
                .await
                {
                    Ok(ok) => ok,
                    Err(refused) => return refused,
                };
                log = kept_log;
                let out_body = match (&waf, &inspection) {
                    (Some(waf), Some(insp))
                        if inspect_responses && insp.inspects_headers(&headers) =>
                    {
                        crate::edge_guard::ensure_request_id(&mut ctx);
                        let waf_req_headers = parts
                            .extensions
                            .get::<WafWireHeaders>()
                            .map(|h| &h.0)
                            .unwrap_or(&parts.headers);
                        let head = RequestHead {
                            method: parts.method.as_str(),
                            uri: path_and_query,
                            version: crate::edge_guard::http_version(parts.version),
                            headers: waf_req_headers,
                            authority: parts.uri.authority().map(|a| a.as_str()),
                            peer: SocketAddr::new(ip, peer.port()),
                            scope: parts.extensions.get::<ScopeKey>(),
                        };
                        let request_body = waf_request_body
                            .as_ref()
                            .or(buffered.as_ref())
                            .cloned()
                            .unwrap_or_default();
                        let inspected = Box::pin(inspect_response(
                            &app,
                            waf,
                            mode,
                            (
                                &ctx,
                                &head,
                                &request_body,
                                &parts.uri,
                                parts.extensions.get::<crate::waf::PendingHead>(),
                            ),
                            code.as_u16(),
                            &headers,
                            inspected_api_body.into_axum_body(),
                            insp.response_limit_bytes,
                        ))
                        .await;
                        match inspected {
                            Ok(body) => Body::new(Held {
                                inner: body,
                                _held: (in_flight, route_permit.take(), upstream_permit),
                            }),
                            Err(denial) => {
                                log.finish(
                                    &app,
                                    &site,
                                    denial.status,
                                    Some(&upstream.base),
                                    "rejected:waf_response",
                                );
                                return crate::refusal::mark(status(
                                    StatusCode::from_u16(denial.status)
                                        .unwrap_or(StatusCode::FORBIDDEN),
                                    "response blocked by security policy",
                                ));
                            }
                        }
                    }
                    _ => match inspected_api_body {
                        // Complete fast path: upstream already finished and
                        // returned its connection to the pool; skip both
                        // `StreamingBody` and `Held` boxing!
                        ApiInspectedBody::Upstream(
                            crate::upstream_pool::ResponseBody::Complete(Some(bytes)),
                        ) if !bytes.is_empty() => {
                            drop((in_flight, route_permit.take(), upstream_permit));
                            Body::from(bytes)
                        }
                        ApiInspectedBody::Upstream(
                            crate::upstream_pool::ResponseBody::Complete(_),
                        ) => {
                            drop((in_flight, route_permit.take(), upstream_permit));
                            Body::empty()
                        }
                        ApiInspectedBody::Upstream(
                            crate::upstream_pool::ResponseBody::Streaming(stream),
                        ) => Body::new(Held {
                            inner: *stream,
                            _held: (in_flight, route_permit.take(), upstream_permit),
                        }),
                        ApiInspectedBody::Reattached(body) => Body::new(Held {
                            inner: body,
                            _held: (in_flight, route_permit.take(), upstream_permit),
                        }),
                    },
                };
                let out_body = if leaks.is_on() {
                    crate::edge_guard::ensure_request_id(&mut ctx);
                    let check = LeakCheck {
                        app: app.clone(),
                        ctx: ctx.clone(),
                        method: parts.method.clone(),
                        uri: parts.uri.clone(),
                        headers: parts
                            .extensions
                            .get::<WafWireHeaders>()
                            .map_or(&parts.headers, |h| &h.0)
                            .clone(),
                        block: leaks.blocks(),
                        window: inspection.as_ref().map_or(0, |i| i.response_leak_bytes),
                    };
                    match Box::pin(check_response_leaks(
                        check,
                        code.as_u16(),
                        &headers,
                        out_body,
                    ))
                    .await
                    {
                        Ok(body) => body,
                        Err(denial) => {
                            log.finish(
                                &app,
                                &site,
                                denial.status,
                                Some(&upstream.base),
                                "rejected:response_leak",
                            );
                            return crate::refusal::mark(status(
                                StatusCode::from_u16(denial.status)
                                    .unwrap_or(StatusCode::FORBIDDEN),
                                "response blocked by security policy",
                            ));
                        }
                    }
                } else {
                    out_body
                };
                log.set_attempts(attempt as u32);
                log.finish(
                    &app,
                    &site,
                    code.as_u16(),
                    Some(&upstream.base),
                    "completed",
                );
                let mut out = Response::new(out_body);
                *out.status_mut() = code;
                *out.headers_mut() = headers;
                if route.balancer.is_cookie()
                    && let Some(cookie) = route.balancer.set_cookie(
                        upstream,
                        &parts.headers,
                        app.config.tls.is_some(),
                    )
                {
                    out.headers_mut().append(header::SET_COOKIE, cookie);
                }
                return out;
            }
            // The client's doing: nothing to hold against the upstream.
            Ok(Err(e)) if e.is_body() || upload.as_ref().is_some_and(|u| u.failed()) => {
                let (code, text, outcome) = upload.as_ref().and_then(|u| u.refusal()).unwrap_or((
                    StatusCode::BAD_GATEWAY,
                    "upstream closed the request",
                    "upstream_error",
                ));
                log.finish(&app, &site, code.as_u16(), Some(&upstream.base), outcome);
                return status(code, text);
            }
            Err(upload::Late::Client) => {
                let code = StatusCode::REQUEST_TIMEOUT;
                log.finish(
                    &app,
                    &site,
                    code.as_u16(),
                    Some(&upstream.base),
                    "rejected:body_timeout",
                );
                return status(code, "request body was not received in time");
            }
            Ok(Err(e)) => {
                if upstream.record_failure(&app.config.circuit, &route.upstreams, false) {
                    let reason = if e.is_connect() { "connect" } else { "error" };
                    app.metrics
                        .upstream_circuit_trips
                        .with_label_values(&[site.name.as_str(), upstream.base.as_str(), reason])
                        .inc();
                }
                tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
                // Not connected: nothing was sent, any method may go on.
                // Dropped after connecting: idempotent ones only.
                let again = can_retry
                    && retry_on(crate::config::RetryOn::ConnectFailure)
                    && (e.is_connect() || resend_allowed)
                    && may_spend_retry();
                if again {
                    retried("connect_failure");
                    continue;
                }
                break;
            }
            Err(upload::Late::Upstream) => {
                if upstream.record_failure(&app.config.circuit, &route.upstreams, false) {
                    app.metrics
                        .upstream_circuit_trips
                        .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "timeout"])
                        .inc();
                }
                if can_retry
                    && resend_allowed
                    && retry_on(crate::config::RetryOn::Timeout)
                    && may_spend_retry()
                {
                    retried("timeout");
                    continue;
                }
                log.finish(&app, &site, 504, Some(&upstream.base), "upstream_timeout");
                return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
            }
        }
    }
    log.finish(&app, &site, 502, None, "upstream_error");
    status(StatusCode::BAD_GATEWAY, "upstream unavailable")
}

/// A request for files: GET and HEAD only; the route's prefix is taken
/// off the path (a route for /static/ with root /srv/static serves
/// /static/app.js from /srv/static/app.js).
async fn serve_files(
    app: &App,
    site: &Site,
    files: &crate::sites::Files,
    prefix: &str,
    req: Request,
    log: Logged,
) -> Response {
    if !matches!(
        *req.method(),
        wafi_http_types::Method::GET | wafi_http_types::Method::HEAD
    ) {
        log.finish(app, site, 405, None, "rejected:method");
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        response.headers_mut().insert(
            header::ALLOW,
            wafi_http_types::HeaderValue::from_static("GET, HEAD"),
        );
        return response;
    }
    let (mut parts, body) = req.into_parts();
    if prefix != "/" {
        let normalized = crate::sites::encode_uri_path_bytes(
            &crate::security::policy::normalize_path(parts.uri.path()),
        );
        let p = prefix.trim_end_matches('/');
        let rest = site.path_case.strip_prefix(&normalized, p).unwrap_or("/");
        let rest = if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        };
        let target = match parts.uri.query() {
            Some(q) => format!("{rest}?{q}"),
            None => rest,
        };
        match target.parse() {
            Ok(uri) => parts.uri = uri,
            Err(_) => {
                log.finish(app, site, 400, None, "rejected:path");
                return status(StatusCode::BAD_REQUEST, "bad path");
            }
        }
    }
    drop(body);
    let response = files
        .serve(
            &parts.method,
            parts.uri.path(),
            parts.uri.query(),
            &parts.headers,
        )
        .await;
    log.finish(app, site, response.status().as_u16(), None, "file");
    response
}
