//! The edge guard: what every public request passes before its site sees
//! it. Host checks, the browser challenge, bans and policy rules, the
//! per-address budget, authentication (extensions), and the WAF on the
//! request line and headers. Refusals are audited and counted toward
//! automatic bans.

mod api_record;
mod challenges;
mod identity;
mod refusals;
mod reports;
mod selector;
mod verdict;
pub(crate) use api_record::discover_tapped;
use api_record::{capture_api_request_meta, consult_shared, record_post_response, watch_body};
pub(crate) use challenges::challenge_response;
use challenges::{CHALLENGE_REQUIRED, challenge_answer, challenge_required, solve_challenge};
pub(crate) use refusals::waf_refusal;
use refusals::{as_grpc, log_refused, refused};
pub use refusals::{denial_error, denial_response};
use reports::{client_side_https, reports_scripts, script_report, watch_scripts};
use selector::read_selector;
use verdict::cleared;
pub use verdict::waf_verdict;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use wafi_http::router::middleware::Next;
use wafi_http::router::{ConnectInfo, Request, State};
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderMap, HeaderValue, StatusCode, Version, header};

use crate::App;
use crate::ext::{
    AuthOutcome, ErrorInfo, Gateway, PRINCIPAL_HEADER, PRINCIPAL_NAME_HEADER, SiteHandler,
    render_error,
};
use crate::paths::PathCase;
use crate::scope::ScopeKey;
use crate::security::audit::SecurityEvent;
use crate::security::ja4::QuicJa4;
use crate::security::policy::{Facts, Policy, normalize_path};
use crate::security::{Decision, Denial, Notes, RequestContext, challenge, client_scripts};
use crate::sites::RouteMatch;
use crate::waf::{Mode, RequestHead};

/// The client's address: the peer, or behind trusted proxies the address
/// they report.
pub fn client_ip(app: &App, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    app.security.client_ip.resolve(peer, headers)
}

/// The request's identifier: the one given before the guard, or a new one.
fn given_request_id(req: &Request) -> String {
    req.extensions()
        .get::<crate::site_rules::RequestId>()
        .map_or_else(request_id, |id| id.0.to_string())
}

/// Lazily fetch an explicit `RequestId` extension without generating a random
/// ID on the fast path; callers populate via [`ensure_request_id`] before any
/// audit event, log record, rule expansion, or downstream handler reads it.
#[inline]
fn given_request_id_lazy(req: &Request) -> String {
    req.extensions()
        .get::<crate::site_rules::RequestId>()
        .map_or_else(String::new, |id| id.0.to_string())
}

/// Materialise a request ID on `ctx` if it was deferred on the direct path.
#[inline]
pub(crate) fn ensure_request_id(ctx: &mut RequestContext) {
    if ctx.request_id.is_empty() {
        ctx.request_id = request_id();
    }
}

fn trace_id(req: &Request) -> Option<String> {
    req.extensions()
        .get::<crate::trace::TraceContext>()
        .map(|t| t.trace_id())
}

pub fn request_id() -> String {
    use std::fmt::Write;
    let mut id = String::with_capacity(20);
    let _ = write!(id, "req_{:016x}", wafi_common::rand::u64(..));
    id
}

pub fn http_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

/// Marks a request the WAF matched in detect mode.
#[derive(Clone, Debug)]
pub struct WafDetected(pub String);

/// The verdict [`try_guard_fast`] reached for a bodyless request before
/// handing it to the full guard: the full guard uses it rather than
/// evaluating the same request again. Never reaches a handler (taken from
/// the extensions when read; a request without it evaluates as before).
#[derive(Clone)]
struct WafVerdictFromFastPath(crate::waf::Verdict);

/// [`context`], taken out of the request rather than copied.
pub fn take_context(app: &App, peer: SocketAddr, req: &mut Request) -> RequestContext {
    match req.extensions_mut().remove::<RequestContext>() {
        Some(ctx) => ctx,
        None => context(app, peer, req),
    }
}

/// The request context set by [`edge_guard`] (or a minimal one).
pub fn context(app: &App, peer: SocketAddr, req: &Request) -> RequestContext {
    req.extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| RequestContext {
            request_id: given_request_id(req),
            ip: client_ip(app, peer, req.headers()),
            trace_id: trace_id(req),
            ..Default::default()
        })
}

/// Runs before routing for every public request: origin check, bans and
/// policy rules, per-IP request budget, then WAF evaluation of the request
/// line and headers. Refusals are audited; blocks count toward auto-ban.
pub async fn edge_guard(
    State(gw): State<Arc<Gateway>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    guarded(gw, peer, req, |req| next.run(req)).await
}

/// What a request that passed the guard carries to its handler.
pub(crate) struct GuardPass {
    pub(crate) req: Request,
    pub(crate) site: Option<Arc<crate::sites::Site>>,
    pub(crate) route: RouteMatch,
    pub(crate) ctx: RequestContext,
    pub(crate) policy: Arc<crate::security::policy::Policy>,
    pub(crate) api: Option<Arc<crate::api::SiteApi>>,
}

/// The guard on a tap site's mirrored request ([`crate::tap`]): the same
/// checks, nothing enforced or counted (the context says so).
pub(crate) async fn guard_tap(
    gw: &Arc<Gateway>,
    peer: SocketAddr,
    req: Request,
) -> Result<GuardPass, Response> {
    Box::pin(guarded_inner(gw, peer, req, false)).await
}

/// [`edge_guard`] with the rest of the pipeline as a plain function: the
/// public router calls it with the dispatcher directly, without a
/// middleware layer (a boxed future and a service clone per request).
pub(crate) async fn guarded<F, Fut>(
    gw: Arc<Gateway>,
    peer: SocketAddr,
    req: Request,
    next: F,
) -> Response
where
    F: FnOnce(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    if let Some(site) = gw.app.tap.site(&gw.app.sites, &req) {
        return Box::pin(crate::tap::accept(gw, peer, site, req)).await;
    }
    let pass = match guarded_inner(&gw, peer, req, false).await {
        Ok(pass) => pass,
        Err(response) => return response,
    };
    let GuardPass {
        mut req,
        site,
        route,
        ctx,
        policy,
        api,
    } = pass;
    let ip = ctx.ip;
    let site_name = site
        .as_ref()
        .map_or_else(|| "default".to_string(), |s| s.name.clone());
    let path_case = site
        .as_ref()
        .map_or_else(PathCase::default, |s| s.path_case);
    let ja4 = ctx.ja4.clone();
    let scripts = reports_scripts(&policy, site.as_ref(), route, &req)
        .then(|| client_side_https(&gw.app, &req));
    if let Some(site) = site {
        req.extensions_mut().insert(site);
        req.extensions_mut().insert(route);
    }
    req.extensions_mut().insert(ctx);
    let track_api = api.filter(|a| a.config.discover || a.bola.is_some());
    let observe = !policy.behavior.is_empty();
    if track_api.is_none() && !observe && scripts.is_none() {
        return next(req).await;
    }
    let method = req.method().clone();
    let path = normalize_path(req.uri().path());
    let mut seen = track_api
        .as_ref()
        .map(|a| capture_api_request_meta(&req, a, ip, ja4.as_deref()));
    if let Some(meta) = &mut seen {
        watch_body(&mut req, meta);
    }
    if let Some(api) = &track_api {
        Box::pin(consult_shared(&gw.app, &site_name, api, seen.as_mut())).await;
    }
    let mut response = next(req).await;
    if let Some(https) = scripts {
        watch_scripts(&gw.app, &site_name, &method, &path, &mut response, https);
    }
    let resp_ct = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    record_post_response(
        &gw.app,
        ip,
        &site_name,
        &track_api,
        &seen,
        observe,
        &method,
        &path,
        path_case,
        response.status().as_u16(),
        resp_ct.as_deref(),
    );
    response
}

const X_WAFI_PRINCIPAL: wafi_http_types::header::HeaderName =
    wafi_http_types::header::HeaderName::from_static(PRINCIPAL_HEADER);
const X_WAFI_PRINCIPAL_NAME: wafi_http_types::header::HeaderName =
    wafi_http_types::header::HeaderName::from_static(PRINCIPAL_NAME_HEADER);

enum FastGuard {
    Pass {
        req: Request,
        site: Arc<crate::sites::Site>,
        route: RouteMatch,
        ip: IpAddr,
        policy: Arc<crate::security::policy::Policy>,
    },
    Slow(Request),
}

/// Build a [`RequestContext`] lazily when a request that passed
/// [`try_guard_fast`] later falls back to a slow/cold handler path.
pub(crate) fn context_for_fast(
    app: &App,
    peer: SocketAddr,
    ip: IpAddr,
    site: &crate::sites::Site,
    req: &Request,
) -> RequestContext {
    RequestContext {
        request_id: given_request_id_lazy(req),
        ip,
        geo: Default::default(),
        host: crate::sites::request_host(req).unwrap_or_default(),
        site: Some(site.name.clone()),
        skip_waf: false,
        ja4: connection_ja4(app, peer, req),
        h2: None,
        trace_id: trace_id(req),
        tap: false,
    }
}

/// The JA4 of the connection `req` came on.
fn connection_ja4(app: &App, peer: SocketAddr, req: &Request) -> Option<Arc<str>> {
    match req.extensions().get::<QuicJa4>() {
        Some(quic) => quic.0.clone(),
        None if app.config.tls.is_some() => app.security.ja4.get(&peer),
        None => None,
    }
}

/// Pure synchronous guard fast path: runs every applicable security check
/// without creating an async state machine or allocating `RequestContext`
/// strings (`host`, `site`, `request_id`). Returns `FastGuard::Slow(req)`
/// with zero side effects whenever any cold feature or refusal path applies.
fn try_guard_fast(gw: &Arc<Gateway>, peer: SocketAddr, mut req: Request) -> FastGuard {
    let app = &gw.app;
    if app.reqlog.enabled()
        || app.security.state.has_under_attack()
        || crate::grpc::is_grpc(req.headers())
        || req.uri().path() == challenge::PATH
        || req.uri().path() == client_scripts::REPORT_PATH
    {
        return FastGuard::Slow(req);
    }
    let policy = app.security.policy.load_full();
    if policy.checks_clients
        || policy.uses_h2
        || policy.uses_geo()
        || !policy.rules.is_empty()
        || policy.intel.is_some()
        || !policy.behavior.is_empty()
        || !app.security.patches.load().rules.is_empty()
    {
        return FastGuard::Slow(req);
    }
    if req.headers().get_all(header::HOST).iter().nth(1).is_some()
        || req
            .headers()
            .get_all(header::CONTENT_TYPE)
            .iter()
            .nth(1)
            .is_some()
    {
        return FastGuard::Slow(req);
    }
    let Some(site) = app
        .sites
        .find_ref(crate::sites::request_host_cow(&req).as_deref())
        .cloned()
    else {
        return FastGuard::Slow(req);
    };
    if site.client_certs.is_some()
        || site
            .forward_auth
            .as_ref()
            .is_some_and(|f| f.principal_header.is_some())
        || policy.api(&site.name).is_some()
        || gw.authenticator().is_some_and(|auth| auth.covers(&site))
        || site.rules.has_redirects()
        || (site.rules.cors.is_some() && crate::site_rules::is_preflight(&req))
    {
        return FastGuard::Slow(req);
    }
    // The route, resolved once: the WAF and the handler use it.
    let route = site.resolve(req.uri().path());
    if gw.handler(&site, route).is_some() || policy.client_scripts(site.scope_of(route)).is_some() {
        return FastGuard::Slow(req);
    }
    // A WAF-enabled site keeps the fast path for requests without a body,
    // which the WAF judges completely here (below); a body's phase belongs
    // to the handler, through the full guard.
    let waf = app
        .waf()
        .filter(|_| policy.waf_mode(Some(site.scope_of(route))) != Mode::Off);
    if waf.is_some() && declares_body(req.headers(), req.body()) {
        return FastGuard::Slow(req);
    }
    if !app.security.client_ip.origin_ok(req.headers()) {
        return FastGuard::Slow(req);
    }
    let ip = client_ip(app, peer, req.headers());
    if app.security.ban_decision(ip).is_some()
        || app
            .security
            .enforce_with_policy(&site.name, ip, None, req.headers(), &policy)
            .is_some()
        || app.ip_limiter.check_scaled(ip, 1.0).is_err()
    {
        return FastGuard::Slow(req);
    }

    // Sanitize headers as the full guard does before its WAF step (both
    // steps are idempotent, so the full guard redoing them changes nothing).
    req.headers_mut().remove(X_WAFI_PRINCIPAL);
    req.headers_mut().remove(X_WAFI_PRINCIPAL_NAME);
    if let Some(host) = req.uri().host() {
        let authority = match req.uri().port_u16() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        if let Ok(value) = HeaderValue::from_str(&authority) {
            req.headers_mut().insert(header::HOST, value);
        }
    }
    // The WAF on the request as the full guard would see it: phases 1 and 2,
    // the request having no body. A match (block or detect) needs the full
    // guard's refusal, logging and events: it goes there with the verdict,
    // which it uses instead of evaluating again.
    if let Some(waf) = waf {
        let head = RequestHead {
            method: req.method().as_str(),
            uri: req.uri().path_and_query().map_or("/", |p| p.as_str()),
            version: http_version(req.version()),
            headers: req.headers(),
            authority: req.uri().authority().map(|a| a.as_str()),
            peer: SocketAddr::new(ip, peer.port()),
            scope: Some(site.scope_of(route)),
        };
        // Kept for the response phases where they run, which then go on
        // with it.
        let keep = policy
            .inspection(site.scope_of(route))
            .is_some_and(|s| s.inspect_responses);
        let (verdict, kept) = waf.check_bodyless(&head, &[], keep);
        if let Some(kept) = kept {
            req.extensions_mut().insert(kept);
        }
        if let Some(verdict) = verdict {
            // The full guard takes this request's budget itself.
            app.ip_limiter.refund(ip);
            req.extensions_mut().insert(WafVerdictFromFastPath(verdict));
            return FastGuard::Slow(req);
        }
    }

    // All checks passed: commit counters.
    app.security.requests.add(1);
    FastGuard::Pass {
        req,
        site,
        route,
        ip,
        policy,
    }
}

/// Direct-pipeline version of [`guarded`]: runs the synchronous fast guard
/// without boxing or building an async state machine on the hot path, and
/// boxes the full guard/policy/WAF path only when a cold feature applies.
pub(crate) async fn guarded_direct(
    gw: Arc<Gateway>,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    req: Request,
) -> Response {
    if let Some(site) = gw.app.tap.site(&gw.app.sites, &req) {
        return Box::pin(crate::tap::accept(gw, peer, site, req)).await;
    }
    match try_guard_fast(&gw, peer, req) {
        FastGuard::Pass {
            req,
            site,
            route,
            ip,
            policy,
        } => {
            let logged = Answered::of(&req);
            let response =
                crate::sites::dispatch_fast(gw, peer, peer_ip, site, route, ip, policy, req).await;
            logged.finish(&response);
            response
        }
        FastGuard::Slow(req) => Box::pin(guarded_direct_slow(gw, peer, peer_ip, req)).await,
    }
}

#[cold]
#[inline(never)]
async fn guarded_direct_slow(
    gw: Arc<Gateway>,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    req: Request,
) -> Response {
    let pass = match guarded_inner(&gw, peer, req, true).await {
        Ok(pass) => pass,
        Err(response) => return response,
    };
    let GuardPass {
        mut req,
        site,
        route,
        ctx,
        policy,
        api,
    } = pass;
    let track_api = api.filter(|a| a.config.discover || a.bola.is_some());
    let observe = !policy.behavior.is_empty();
    let scripts = reports_scripts(&policy, site.as_ref(), route, &req)
        .then(|| client_side_https(&gw.app, &req));
    let logged = Answered::of(&req);
    // The dispatch's future is boxed apart from the guard's: a refusal, the
    // other way out of this one, then copies only the guard's into its box.
    if track_api.is_none() && !observe && scripts.is_none() {
        let response = Box::pin(crate::sites::dispatch_direct(
            gw, peer, peer_ip, site, route, ctx, policy, req,
        ))
        .await;
        logged.finish(&response);
        return response;
    }
    let ip = ctx.ip;
    let site_name = site
        .as_ref()
        .map_or_else(|| "default".to_string(), |s| s.name.clone());
    let path_case = site
        .as_ref()
        .map_or_else(PathCase::default, |s| s.path_case);
    let ja4 = ctx.ja4.clone();
    let method = req.method().clone();
    let path = normalize_path(req.uri().path());
    let mut seen = track_api
        .as_ref()
        .map(|a| capture_api_request_meta(&req, a, ip, ja4.as_deref()));
    if let Some(meta) = &mut seen {
        watch_body(&mut req, meta);
    }
    let app = gw.app.clone();
    if let Some(api) = &track_api {
        Box::pin(consult_shared(&app, &site_name, api, seen.as_mut())).await;
    }
    let mut response = Box::pin(crate::sites::dispatch_direct(
        gw, peer, peer_ip, site, route, ctx, policy, req,
    ))
    .await;
    if let Some(https) = scripts {
        watch_scripts(&app, &site_name, &method, &path, &mut response, https);
    }
    let resp_ct = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    record_post_response(
        &app,
        ip,
        &site_name,
        &track_api,
        &seen,
        observe,
        &method,
        &path,
        path_case,
        response.status().as_u16(),
        resp_ct.as_deref(),
    );
    logged.finish(&response);
    response
}

/// The WAF's transaction of a request on its way to a handler, to end with
/// the response ([`crate::waf::PendingHead::finish`]).
struct Answered(Option<(crate::waf::PendingHead, Version)>);

impl Answered {
    fn of(req: &Request) -> Self {
        let kept = req.extensions().get::<crate::waf::PendingHead>();
        Self(kept.map(|kept| (kept.clone(), req.version())))
    }

    fn finish(self, response: &Response) {
        if let Some((kept, version)) = self.0 {
            let status = response.status().as_u16();
            kept.finish(http_version(version), status, response.headers());
        }
    }
}

/// Takes a request from the address's budget, which shrinks under attack; or
/// the seconds to wait.
fn take_budget(app: &App, policy: &Policy, ip: IpAddr) -> Result<(), u64> {
    let under_attack =
        app.security.state.has_under_attack() && app.security.state.under_attack().is_some();
    let factor = if under_attack {
        policy.under_attack.budget_factor
    } else {
        1.0
    };
    app.ip_limiter.check_scaled(ip, factor)
}

fn over_budget_denial(retry_after: u64) -> Decision {
    Decision::Deny(Denial {
        status: 429,
        source: "ip_rate",
        rule: None,
        action: "rate_limit",
        retry_after: Some(retry_after),
    })
}

async fn guarded_inner(
    gw: &Arc<Gateway>,
    peer: SocketAddr,
    mut req: Request,
    lazy_id: bool,
) -> Result<GuardPass, Response> {
    let app = &gw.app;
    let grpc = crate::grpc::is_grpc(req.headers());
    // Only the gateway names the caller to upstreams. Client-nominated
    // `Connection` hop-by-hop headers are stripped at dispatch ingress
    // (`sites::dispatch*` / `site_proxy::forward_auth`) *after* IP resolution,
    // client consistency checks, policy evaluation, and WAF Phase 1 so the
    // guard and WAF always inspect the unmodified wire headers.
    req.headers_mut().remove(X_WAFI_PRINCIPAL);
    req.headers_mut().remove(X_WAFI_PRINCIPAL_NAME);
    // Routing, the WAF, the policy and the upstream must all see the same
    // host: one Host header (RFC 9112 §3.2), and for absolute-form targets
    // and HTTP/2 the target's authority, which takes precedence over Host
    // (RFC 9112 §3.2.2).
    if req.headers().get_all(header::HOST).iter().nth(1).is_some() {
        app.security.requests.add(1);
        return Err((StatusCode::BAD_REQUEST, "more than one Host header").into_response());
    }
    if req
        .headers()
        .get_all(header::CONTENT_TYPE)
        .iter()
        .nth(1)
        .is_some()
    {
        app.security.requests.add(1);
        return Err((StatusCode::BAD_REQUEST, "more than one Content-Type header").into_response());
    }
    if let Some(host) = req.uri().host() {
        // Without any userinfo the authority may carry.
        let authority = match req.uri().port_u16() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        if let Ok(value) = HeaderValue::from_str(&authority) {
            req.headers_mut().insert(header::HOST, value);
        }
    }
    let ip = client_ip(app, peer, req.headers());
    let host_cow = crate::sites::request_host_cow(&req);
    let site = app.sites.find_ref(host_cow.as_deref()).cloned();
    let host = host_cow.map(std::borrow::Cow::into_owned);
    // Mirrored traffic is judged, never refused or counted: no rate or
    // reputation counters, no challenge, and it does not feed the
    // under-attack trigger.
    let tap = site.as_ref().is_some_and(|s| s.is_tap());
    if !tap {
        app.security.requests.add(1);
    }
    // The route, resolved once (after the site's rewrites, before any
    // prefix is taken off): the policy, the WAF, authentication and the
    // handler all use it, through the request's `ScopeKey` and
    // `RouteMatch` (#175).
    let route = site
        .as_ref()
        .map_or(RouteMatch::default(), |s| s.resolve(req.uri().path()));
    if let Some(site) = &site {
        req.extensions_mut().insert(site.scope_of(route).clone());
    }
    // Refusals in the format of the route's handler (JSON for an API, text
    // for web sites).
    let handler = site.as_ref().and_then(|s| gw.handler(s, route)).cloned();
    let handler = handler.as_deref();
    let started = (app.reqlog.enabled() || handler.is_some()).then(Instant::now);
    let policy = app.security.policy.load_full();
    let request_id = if lazy_id && !app.reqlog.enabled() {
        given_request_id_lazy(&req)
    } else {
        given_request_id(&req)
    };
    let mut ctx = RequestContext {
        request_id,
        ip,
        geo: if policy.uses_geo() {
            policy.geo.lookup(ip)
        } else {
            Default::default()
        },
        host: host.unwrap_or_default(),
        site: site.as_ref().map(|s| s.name.clone()),
        skip_waf: false,
        // A mirrored request's connection is the mirror's, not the client's.
        ja4: if tap {
            None
        } else {
            connection_ja4(app, peer, &req)
        },
        h2: None,
        trace_id: trace_id(&req),
        tap,
    };

    // Client consistency (`[client_checks]`, rules on client_mismatch or
    // h2_fingerprint).
    let h2 = ((policy.uses_h2 || policy.checks_clients) && !tap)
        .then(|| {
            req.extensions()
                .get::<crate::edge::H2Fingerprint>()
                .map(|f| f.0.clone())
        })
        .flatten();
    let mismatch = if policy.checks_clients && !tap {
        // The TLS fingerprint is the client's own only when it connected
        // directly (not through a proxy).
        let own_ja4 = (ip == peer.ip().to_canonical())
            .then_some(ctx.ja4.as_deref())
            .flatten();
        let secure = app.config.tls.is_some()
            || req
                .headers()
                .get("x-forwarded-proto")
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
        crate::security::consistency::mismatch(req.headers(), own_ja4, secure, h2.as_deref())
    } else {
        None
    };
    ctx.h2 = h2.clone();
    if let Some(reason) = mismatch
        && policy.client_checks.as_ref().is_some_and(|c| c.signal)
        && app
            .security
            .state
            .hit_local(
                &format!("mm|{}", crate::security::ipset::client_key(ip)),
                600,
            )
            .count
            == 1
    {
        ensure_request_id(&mut ctx);
        let event = SecurityEvent::new(
            &ctx,
            req.method().as_str(),
            req.uri(),
            req.headers(),
            "detect",
            "consistency",
            0,
        );
        app.security.audit.record(event.detail(reason));
        let security = app.security.clone();
        tokio::spawn(async move { security.signal(ip, "client_mismatch").await });
    }

    // The gateway's own endpoints answer before the rules, so their requests
    // are charged to the address's budget here; over it they are refused
    // like any request.
    let origin_ok = app.security.client_ip.origin_ok(req.headers());
    let intel = policy
        .intel
        .as_ref()
        .filter(|_| req.uri().path() == crate::security::INTEL_PATH);
    let solving = req.uri().path() == challenge::PATH && origin_ok;
    let own = !tap && (intel.is_some() || solving) && app.security.state.banned(ip).is_none();
    let over_budget = if own {
        take_budget(app, &policy, ip).err()
    } else {
        None
    };
    let own = own && over_budget.is_none();

    // Threat intelligence for other deployments (`[intel]`); banned clients
    // go on to be refused like any request.
    if own && let Some(intel) = intel {
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if !wafi_common::util::bearer_matches(presented, &intel.token) {
            ensure_request_id(&mut ctx);
            // Guessing the token counts toward a ban.
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                "block",
                "intel",
                401,
            );
            app.security
                .refused(
                    event.detail("wrong or missing intelligence token"),
                    ip,
                    true,
                )
                .await;
            return Err((StatusCode::UNAUTHORIZED, "a bearer token is required").into_response());
        }
        let list = app.security.intel(intel.min_score, intel.include_bans);
        let body = format!(
            "# WaFi threat intelligence, {} networks\n{}\n",
            list.len(),
            list.join("\n")
        );
        return Err((
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response());
    }

    if own && solving {
        ensure_request_id(&mut ctx);
        return Err(Box::pin(solve_challenge(app, &ctx, req)).await);
    }

    // Reports of the scripts a page ran (`client_scripts`, #79), which
    // browsers send without credentials; banned clients go on to be refused.
    if req.uri().path() == client_scripts::REPORT_PATH
        && origin_ok
        && let Some(site) = &site
        && policy.client_scripts_on(&site.name)
        && app.security.state.banned(ip).is_none()
    {
        return Err(Box::pin(script_report(app, &policy, site, ip, req)).await);
    }

    let mut notes = Notes::new();
    let mut decision = if let Some(retry_after) = over_budget {
        over_budget_denial(retry_after)
    } else if origin_ok && policy.rules.is_empty() && app.security.patches.load().rules.is_empty() {
        // No rules: bans only, without the rules' machinery.
        app.security
            .ban_decision(ip)
            .unwrap_or(Decision::Pass { skip_waf: false })
    } else if origin_ok {
        let path = normalize_path(req.uri().path());
        let lookups = app.security.lookups();
        let facts = Facts {
            site: ctx.site.as_deref().unwrap_or_default(),
            ip,
            geo: &ctx.geo,
            host: &ctx.host,
            method: req.method().as_str(),
            path: &path,
            path_case: site
                .as_ref()
                .map_or_else(PathCase::default, |s| s.path_case),
            query: req.uri().query().unwrap_or(""),
            headers: req.headers(),
            ja4: ctx.ja4.as_deref(),
            lookups: &lookups,
            mismatch,
            h2: h2.as_deref(),
            tap,
        };
        // Boxed: a large future, kept out of every request's state.
        Box::pin(app.security.evaluate(&policy, &facts, &mut notes)).await
    } else {
        Decision::Deny(Denial {
            status: 403,
            source: "origin",
            rule: None,
            action: "block",
            retry_after: None,
        })
    };
    if !notes.is_empty() {
        ensure_request_id(&mut ctx);
        for (rule, action, source) in notes {
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                action,
                source,
                0,
            );
            app.security
                .audit
                .record(policy.with_category(event.rule(rule), ip));
        }
    }

    // Enforcement past the rules (allow rules exempt): throttles, flagged
    // networks, the under-attack mode, the reputation ladder.
    if let Decision::Pass { skip_waf: false } = decision
        && !tap
        && let Some(enforced) = app.security.enforce_with_policy(
            ctx.site.as_deref().unwrap_or_default(),
            ip,
            ctx.geo.asn,
            req.headers(),
            &policy,
        )
    {
        decision = enforced;
    }
    if let Decision::Pass { skip_waf } = decision {
        ctx.skip_waf = skip_waf;
        // Allow-listed sources are exempt from the per-IP budget too.
        if !skip_waf
            && !tap
            && let Err(retry_after) = take_budget(app, &policy, ip)
        {
            decision = over_budget_denial(retry_after);
        }
    }

    // Client certificates (`client_certs`): a connection that did not ask
    // for one (HTTP/2 reused for another name, HTTP/3) is sent to make one
    // that does (421, as nginx); `required` refuses requests without.
    if let (Decision::Pass { .. }, Some(mode)) =
        (&decision, site.as_ref().and_then(|s| s.client_certs))
    {
        let tls = req.extensions().get::<Arc<crate::edge::TlsInfo>>();
        let refusal = match tls {
            Some(tls) if tls.asked => (mode == crate::config::ClientCertMode::Required
                && tls.client_cert.is_none())
            .then_some((
                StatusCode::FORBIDDEN,
                "client_cert_required",
                "a client certificate is required",
            )),
            _ => Some((
                StatusCode::MISDIRECTED_REQUEST,
                "client_cert_misdirected",
                "this connection cannot be used for this host",
            )),
        };
        if let Some((status, reason, message)) = refusal {
            ensure_request_id(&mut ctx);
            let response = refused(
                &gw.app,
                handler,
                &ctx,
                &req,
                (status, message).into_response(),
                reason,
                None,
                None,
                started,
            );
            return Err(as_grpc(grpc, response, message));
        }
    }

    // CORS preflights are answered here: after bans, rules and budgets,
    // before authentication (browsers send them without credentials).
    if let (Decision::Pass { .. }, Some(cors)) =
        (&decision, site.as_ref().and_then(|s| s.rules.cors.as_ref()))
        && crate::site_rules::is_preflight(&req)
    {
        return Err(cors.preflight(req.headers()));
    }

    // gRPC only where the site takes it (refused clearly, not by the WAF
    // over its content type).
    if grpc
        && !tap
        && matches!(decision, Decision::Pass { .. })
        && site.as_ref().is_some_and(|s| !s.grpc)
    {
        ensure_request_id(&mut ctx);
        let _ = refused(
            &gw.app,
            handler,
            &ctx,
            &req,
            StatusCode::NOT_IMPLEMENTED.into_response(),
            "grpc_not_enabled",
            None,
            None,
            started,
        );
        return Err(crate::grpc::error(
            crate::grpc::code::UNIMPLEMENTED,
            "gRPC is not enabled for this site",
        ));
    }

    // Authentication, before the WAF: requests without valid credentials
    // are refused at the cost of a key lookup or a signature check.
    // A route whose handler requires it is authenticated (except its
    // public paths) whatever the site's own settings; others as the site
    // asks.
    let required = handler.filter(|h| h.requires_auth()).map(|h| {
        let uri = site.as_ref().and_then(|s| s.handler_uri(route, req.uri()));
        let normalized = normalize_path(uri.as_ref().unwrap_or(req.uri()).path());
        !h.public_paths().iter().any(|p| *p == normalized)
    });
    let auth = gw.authenticator().filter(|_| !tap).filter(|auth| {
        site.as_ref()
            .is_some_and(|s| required.unwrap_or_else(|| auth.covers(s)))
    });
    if let (Decision::Pass { .. }, Some(site), Some(auth)) = (&decision, &site, auth) {
        ensure_request_id(&mut ctx);
        let required = required.unwrap_or(false);
        match auth.authenticate(site, required, &ctx, &mut req).await {
            AuthOutcome::Skip => {}
            AuthOutcome::Allow(principal) => {
                req.extensions_mut().insert(principal);
            }
            AuthOutcome::Respond(response) => {
                return Err(refused(
                    &gw.app, handler, &ctx, &req, *response, "sign_in", None, None, started,
                ));
            }
            AuthOutcome::Deny(denial) => {
                let event = SecurityEvent::new(
                    &ctx,
                    req.method().as_str(),
                    req.uri(),
                    req.headers(),
                    "block",
                    "auth",
                    denial.status.as_u16(),
                )
                .detail(denial.code);
                app.security.refused(event, ip, denial.strike).await;
                let error = ErrorInfo {
                    status: denial.status,
                    category: denial.category,
                    code: denial.code,
                    message: denial.message,
                    retry_after: denial.retry_after,
                };
                let response = render_error(handler, &error);
                let response = refused(
                    &gw.app,
                    handler,
                    &ctx,
                    &req,
                    response,
                    denial.code,
                    None,
                    None,
                    started,
                );
                return Err(as_grpc(grpc, response, denial.message));
            }
        }
    }

    // A `forward_auth` service that names the caller is asked now, so that
    // what follows sees the principal.
    if let (Decision::Pass { .. }, Some(site)) = (&decision, &site)
        && !tap
        && let Some(auth) = &site.forward_auth
        && auth.principal_header.is_some()
        && site.kind_of(route).is_web()
        && !crate::forward_auth::excluded(auth, req.uri().path())
    {
        ensure_request_id(&mut ctx);
        // Shown what it would be shown at dispatch.
        let mut sent = req.headers().clone();
        let mark = app.security.policy.load().logins.leaks().cloned();
        crate::site_proxy::strip_client_headers(&mut sent, site, mark.as_ref());
        crate::forward_auth::strip_identity(auth, &mut sent);
        let request = (req.method(), req.uri(), &sent);
        use crate::forward_auth::Decision as Answer;
        // Boxed, as the other calls out below: the guard's own future stays
        // small for the requests that make none.
        match Box::pin(crate::forward_auth::check(
            app, auth, request, &ctx.host, ip,
        ))
        .await
        {
            Ok(Answer::Allow(identity, caller)) => {
                req.extensions_mut()
                    .insert(crate::forward_auth::Answered(identity));
                if let Some(caller) = caller
                    && req.extensions().get::<crate::ext::Principal>().is_none()
                {
                    let principal = identity::forwarded(req.headers_mut(), caller);
                    req.extensions_mut().insert(principal);
                }
            }
            Ok(Answer::Deny(response)) => {
                let message = "denied by the authentication service";
                // A login redirect means the same to a gRPC client as a 401.
                let response = if grpc && response.status().is_redirection() {
                    (StatusCode::UNAUTHORIZED, message).into_response()
                } else {
                    response
                };
                // The service's answer, not a refusal of the gateway's: it
                // reaches the client as it is, as from dispatch.
                let response = log_refused(
                    &gw.app,
                    handler,
                    &ctx,
                    &req,
                    response,
                    "forward_auth_denied",
                    None,
                    None,
                    started,
                );
                return Err(as_grpc(grpc, response, message));
            }
            Err(e) => {
                tracing::warn!(site = %site.name, error = %format!("{e:#}"), "forward_auth failed");
                let message = "authentication unavailable";
                let response = refused(
                    &gw.app,
                    handler,
                    &ctx,
                    &req,
                    (StatusCode::SERVICE_UNAVAILABLE, message).into_response(),
                    "forward_auth_unavailable",
                    None,
                    None,
                    started,
                );
                return Err(as_grpc(grpc, response, message));
            }
        }
    }
    if let (Decision::Pass { .. }, Some(site)) = (&decision, &site)
        && !tap
        && let Some(name) = site.client_cert_principal
        && req.extensions().get::<crate::ext::Principal>().is_none()
        && let Some(principal) = identity::certificate(&mut req, name)
    {
        req.extensions_mut().insert(principal);
    }

    // Unified Contract-Driven API evaluation (the policy's
    // `[sites.<name>.api]`): PathTrie routing,
    // Auth/BFLA/ClaimBinding, Parameter Location Conflict, typed params (#141),
    // Sequence prerequisites, and active BOLA block-window check.
    let api = site.as_ref().and_then(|s| policy.api(&s.name).cloned());
    if let (Decision::Pass { .. }, Some(api_ref)) = (&decision, api.as_ref()) {
        let path = normalize_path(req.uri().path());
        let query = req.uri().query().unwrap_or("").to_string();
        let (principal_id, principal_scopes, principal_auth, principal_claims) = req
            .extensions()
            .get::<crate::ext::Principal>()
            .map(|p| {
                (
                    Some(p.id.clone()),
                    p.scopes.clone(),
                    p.auth_method,
                    p.claims.clone(),
                )
            })
            .unwrap_or_default();
        // Never cap below the HTTP server's header framing limit and preserve
        // non-ASCII (`obs-text`) header values via lossy UTF-8 so attackers
        // cannot hide headers/cookies behind 32 dummy headers or 0x80..0xFF bytes.
        let mut req_headers: Vec<(String, String)> = Vec::with_capacity(req.headers().len());
        for (k, v) in req.headers() {
            req_headers.push((
                k.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            ));
        }
        let mut matched_op_for_bola: Option<Arc<crate::api::Operation>> = None;

        // The checks that need no contract (`api::generic`), then the
        // contract's.
        let trusted = site
            .as_ref()
            .map_or(&[][..], |s| &s.trusted_identity_headers[..]);
        let mut deviations = crate::api::generic::check_head(&query, &req_headers, trusted);
        let mut matched = None;
        if let Some(spec) = api_ref.current_spec() {
            // A dispatcher's action may be in the body, which decides which
            // operation the request is held to.
            let reading = match spec.selector(req.method().as_str(), &path) {
                Some(selector) => {
                    let limit = site.as_ref().map_or(0, |s| s.body_limit(route));
                    let budget = if tap {
                        &app.tap.bodies
                    } else {
                        &app.body_budget
                    };
                    let read = Box::pin(read_selector(
                        app,
                        &mut req,
                        selector,
                        (&query, &req_headers),
                        limit,
                        (budget, crate::tap::offload_ip(&ctx)),
                    ));
                    match read.await {
                        Ok(reading) => Some(reading),
                        Err((status, reason)) => {
                            ensure_request_id(&mut ctx);
                            let response = refused(
                                &gw.app,
                                handler,
                                &ctx,
                                &req,
                                (status, reason).into_response(),
                                "api",
                                None,
                                None,
                                started,
                            );
                            return Err(as_grpc(grpc, response, reason));
                        }
                    }
                }
                None => None,
            };
            let creq = crate::api::ContractRequest {
                method: req.method().as_str(),
                path: &path,
                query: &query,
                headers: &req_headers,
                principal_id: principal_id.as_deref(),
                principal_scopes: &principal_scopes,
                principal_auth,
                claims: &principal_claims,
                require_verified_principal: api_ref.config.require_verified_principal,
                verified_client_cert: identity::has_client_cert(&req),
            };
            let outcome = spec.evaluate_request_read(&creq, reading.as_ref());
            deviations.extend(outcome.deviations);
            matched = outcome.matched;
        }
        let limits = matched
            .as_ref()
            .map(|m| m.operation.limits.or(api_ref.config.resources));
        if let (Some(matched), Some(limits)) = (&matched, limits) {
            let name = site.as_ref().map_or("", |s| s.name.as_str());
            deviations.extend(
                crate::api::resources::check_request(
                    &app.security.state,
                    name,
                    &matched.operation,
                    limits,
                    &query,
                    (principal_id.as_deref(), ip),
                    tap,
                )
                .await,
            );
        }
        // Process ALL collected deviations without short-circuiting detect-only
        // items: block on the first `Mode::Block`, audit all `Detect`s,
        // and keep `ApiOperation` attached whenever the request is not refused.
        let mut blocking_dev: Option<crate::api::ContractDeviation> = None;
        for dev in deviations {
            let act = api_ref.config.action_for(dev.kind);
            if act == crate::api::Mode::Off {
                continue;
            }
            ensure_request_id(&mut ctx);
            let block = act == crate::api::Mode::Block;
            let source = if dev.signal == "bola_suspect" {
                "api_bola"
            } else {
                "api"
            };
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                if block { "block" } else { "detect" },
                source,
                if block { dev.status } else { 0 },
            )
            .rule(dev.kind.as_str())
            .detail(app.security.audit.violation_detail(&dev));
            app.security.refused(event, ip, false).await;
            if block && blocking_dev.is_none() {
                blocking_dev = Some(dev);
                break;
            }
        }
        if let Some(violation) = blocking_dev {
            let source = if violation.signal == "bola_suspect" {
                "api_bola"
            } else {
                "api"
            };
            let status = StatusCode::from_u16(violation.status).unwrap_or(StatusCode::BAD_REQUEST);
            let text = violation.kind.refusal_text();
            let body = wafi_http::router::Json(wafi_common::json!({
                "error": text,
                "kind": violation.kind.as_str(),
                "detail": violation.reason,
            }));
            let mut answer = (status, body).into_response();
            if let Some(secs) = violation.retry_after {
                answer
                    .headers_mut()
                    .insert(header::RETRY_AFTER, secs.into());
            }
            let response = refused(
                &gw.app, handler, &ctx, &req, answer, source, None, None, started,
            );
            return Err(as_grpc(grpc, response, text));
        }
        if let Some(matched) = matched {
            matched_op_for_bola = Some(Arc::clone(&matched.operation));
            req.extensions_mut().insert(crate::api::ApiOperation {
                operation: matched.operation,
                path_values: matched.path_values,
                query_values: matched.query_values,
                max_array_items: limits.and_then(|l| l.max_array_items),
            });
        }

        // Inline Sequence prerequisite check and active BOLA block check.
        if let Some(bola) = &api_ref.bola {
            let cookie_hdr = crate::api::collect_cookie_header(req.headers());
            let actor = crate::api::ActorIdentity::resolve(
                principal_id.as_deref(),
                cookie_hdr.as_deref(),
                &bola.config.session_cookies,
                ip,
                ctx.ja4.as_deref(),
            );
            let now = crate::security::state::now();

            if let Some(ref dup_cookie) = actor.duplicate_session_cookie {
                let act = api_ref
                    .config
                    .action_for(crate::api::DeviationKind::ParamLocationConflict);
                if act != crate::api::Mode::Off {
                    ensure_request_id(&mut ctx);
                    let block = act == crate::api::Mode::Block;
                    let reason = format!(
                        "BOLA cookie smuggling: conflicting duplicate session cookie {dup_cookie:?}"
                    );
                    let event = SecurityEvent::new(
                        &ctx,
                        req.method().as_str(),
                        req.uri(),
                        req.headers(),
                        if block { "block" } else { "detect" },
                        "api",
                        if block { 400 } else { 0 },
                    )
                    .rule("param_location_conflict")
                    .detail(reason.clone());
                    app.security.refused(event, ip, false).await;
                    if block {
                        let body = wafi_http::router::Json(wafi_common::json!({
                            "error": "API request violated contract",
                            "kind": "param_location_conflict",
                            "detail": reason,
                        }));
                        let response = refused(
                            &gw.app,
                            handler,
                            &ctx,
                            &req,
                            (StatusCode::BAD_REQUEST, body).into_response(),
                            "api",
                            None,
                            None,
                            started,
                        );
                        return Err(as_grpc(grpc, response, "API request violated contract"));
                    }
                }
            }

            // Sequences and block windows are learned from responses, which
            // mirrored traffic has none of.
            if let Some(op) = &matched_op_for_bola
                && !tap
                && !op.requires_ops.is_empty()
                && !bola.check_sequence(&actor, &op.requires_ops, now)
                && !Box::pin(app.security.visited_elsewhere(
                    ctx.site.as_deref().unwrap_or_default(),
                    &actor,
                    &bola.missing_prerequisites(&actor, &op.requires_ops, now),
                ))
                .await
            {
                let act = api_ref
                    .config
                    .action_for(crate::api::DeviationKind::SequenceViolation);
                if act != crate::api::Mode::Off {
                    ensure_request_id(&mut ctx);
                    let block = act == crate::api::Mode::Block;
                    let reason = format!(
                        "API sequence violation: {} {} requires prerequisite endpoint(s)",
                        op.method, op.template
                    );
                    let event = SecurityEvent::new(
                        &ctx,
                        req.method().as_str(),
                        req.uri(),
                        req.headers(),
                        if block { "block" } else { "detect" },
                        "api",
                        if block { 403 } else { 0 },
                    )
                    .rule("sequence_violation")
                    .detail(reason.clone());
                    app.security.refused(event, ip, false).await;
                    if block {
                        let body = wafi_http::router::Json(wafi_common::json!({
                            "error": "API sequence contract violated",
                            "kind": "sequence_violation",
                            "detail": reason,
                        }));
                        let response = refused(
                            &gw.app,
                            handler,
                            &ctx,
                            &req,
                            (StatusCode::FORBIDDEN, body).into_response(),
                            "api",
                            None,
                            None,
                            started,
                        );
                        return Err(as_grpc(grpc, response, "API sequence contract violated"));
                    }
                }
            }

            if !tap
                && let Some(access) = crate::api::extract_object_access(
                    req.method().as_str(),
                    &path,
                    &query,
                    &req_headers,
                    matched_op_for_bola.as_deref(),
                    principal_id.as_deref(),
                    &bola.config.id_query_params,
                )
                && let Some(blocked) = bola.check_blocked(&actor, &access, now)
            {
                ensure_request_id(&mut ctx);
                let event = SecurityEvent::new(
                    &ctx,
                    req.method().as_str(),
                    req.uri(),
                    req.headers(),
                    "block",
                    "api_bola",
                    403,
                )
                .rule("bola_suspect")
                .detail(blocked.reason.clone());
                app.security.refused(event, ip, false).await;
                let body = wafi_http::router::Json(wafi_common::json!({
                    "error": "API object traversal blocked",
                    "kind": "bola_anomaly",
                    "detail": blocked.reason,
                    "retry_after": blocked.retry_after,
                }));
                let response = refused(
                    &gw.app,
                    handler,
                    &ctx,
                    &req,
                    (StatusCode::FORBIDDEN, body).into_response(),
                    "api_bola",
                    None,
                    None,
                    started,
                );
                return Err(as_grpc(grpc, response, "API object traversal blocked"));
            }
        }
    }

    let mut waf_denial = None;
    // Taken whatever happens next, so it never travels on with the request.
    let fast_verdict = req.extensions_mut().remove::<WafVerdictFromFastPath>();
    // The scope the router resolved: its profile's WAF mode and preset.
    let scope = req.extensions().get::<ScopeKey>().cloned();
    let mode = match &site {
        Some(_) => policy.waf_mode(scope.as_ref()),
        None => Mode::Off,
    };
    if let (Decision::Pass { skip_waf: false }, Some(waf), true) =
        (&decision, app.waf(), mode != Mode::Off)
    {
        let uri = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let head = RequestHead {
            method: req.method().as_str(),
            uri,
            version: http_version(req.version()),
            headers: req.headers(),
            authority: req.uri().authority().map(|a| a.as_str()),
            peer: SocketAddr::new(ip, peer.port()),
            scope: scope.as_ref(),
        };
        // Requests without a body are evaluated completely here (CRS checks
        // query arguments in phase 2); bodies are inspected after
        // authentication by the handler.
        // A GraphQL request without a body (GET) waits too: its values go to
        // the body phase (`GQL_ARGS`, `GQL_VARS`, #151) once the site's
        // GraphQL guard has read them.
        let has_body = declares_body(req.headers(), req.body())
            || api
                .as_ref()
                .and_then(|a| a.graphql.as_ref())
                .is_some_and(|g| g.matches_path(req.uri().path()));
        // The API operation's declared field kinds (`api::kinds`), judged in
        // the body phase of a request without one.
        let kinds: Vec<(String, String)> = req
            .extensions()
            .get::<crate::api::ApiOperation>()
            .and_then(crate::api::ApiOperation::kinds_value)
            .into_iter()
            .collect();
        let mut pending = None;
        let verdict = if let Some(WafVerdictFromFastPath(verdict)) = fast_verdict {
            // Reached by the fast path on this very request (bodyless).
            Some(verdict)
        } else if has_body {
            let (verdict, head) = waf.check_head_keeping(&head);
            pending = Some(head);
            verdict
        } else {
            // Kept for the response phases, which then go on with it.
            let keep = scope
                .as_ref()
                .and_then(|s| policy.inspection(s))
                .is_some_and(|s| s.inspect_responses);
            let (verdict, kept) = waf.check_bodyless(&head, &kinds, keep);
            pending = kept;
            verdict
        };
        // A challenge the client passed is reported once, by the body phase.
        let verdict =
            verdict.filter(|v| !(has_body && v.challenge && cleared(app, &ctx, req.headers())));
        if let Some(verdict) = verdict {
            ensure_request_id(&mut ctx);
            let (tag, denial) = Box::pin(waf_verdict(
                app,
                &ctx,
                (mode, scope.as_ref()),
                &verdict,
                (req.method().as_str(), req.uri(), req.headers()),
                "waf",
            ))
            .await;
            match denial {
                Some(denial) => waf_denial = Some((tag, denial)),
                None => {
                    req.extensions_mut().insert(WafDetected(tag));
                }
            }
        }
        if has_body {
            // Only the head was inspected: the handler owes the body phase,
            // which goes on with phase 1 (`Waf::check_body_after`).
            req.extensions_mut().insert(WafBodyPending);
        }
        if let Some(pending) = pending {
            req.extensions_mut().insert(pending);
        }
    }

    let (denial, waf_tag) = match (decision, waf_denial) {
        (Decision::Challenge { rule }, _) => {
            ensure_request_id(&mut ctx);
            let head = (req.method(), req.uri(), req.headers());
            let response = challenge_response(app, &ctx, head, &rule, handler);
            return Err(as_grpc(
                grpc,
                response,
                "request blocked by security policy",
            ));
        }
        (Decision::Deny(denial), _) => {
            ensure_request_id(&mut ctx);
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                denial.action,
                denial.source,
                denial.status,
            );
            let event = match &denial.rule {
                Some(rule) => event.rule(rule.clone()),
                None => event,
            };
            let strike = denial.source == "rule" && denial.action == "block";
            let event = policy.with_category(event, ip);
            app.security.refused(event, ip, strike).await;
            (denial, None)
        }
        (Decision::Pass { .. }, Some((tag, denial))) => (denial, Some(tag)),
        (Decision::Pass { .. }, None) => {
            return Ok(GuardPass {
                req,
                site,
                route,
                ctx,
                policy,
                api,
            });
        }
    };
    ensure_request_id(&mut ctx);
    let reason = match (denial.source, denial.action) {
        ("waf", _) => "waf",
        ("ip_rate", _) => "ip_rate_limit",
        ("ban", _) => "banned",
        ("origin", _) => "origin",
        ("throttle", _) => "throttled",
        ("reputation", _) => "reputation",
        ("under_attack", _) => "under_attack",
        ("asn", _) => "asn_flag",
        (_, "rate_limit") => "rule_rate_limit",
        _ => "rule",
    };
    let response = waf_refusal(app, &ctx, (req.uri(), req.headers()), &denial, handler);
    let response = refused(
        &gw.app,
        handler,
        &ctx,
        &req,
        response,
        reason,
        denial.rule.clone(),
        waf_tag,
        started,
    );
    Err(as_grpc(grpc, response, denial_error(&denial).message))
}

/// Judge a request the gateway may answer without its body being read (a
/// redirect, a module's handler that reads none, the cache, a filter's
/// reply), where the guard left the WAF's body phase pending
/// ([`WafBodyPending`]: a body is declared, or the stream has not ended).
/// CRS checks the query in that phase. `body` is what was read of it; `Err`
/// is the refusal. The marker stays, for a reader of the body to come.
pub(crate) async fn judge_unread(
    app: &Arc<App>,
    handler: Option<&dyn SiteHandler>,
    ctx: &RequestContext,
    peer: SocketAddr,
    req: Request,
    body: &[u8],
) -> Result<Request, Response> {
    if req.extensions().get::<WafBodyPending>().is_none() {
        return Ok(req);
    }
    let policy = app.security.policy.load_full();
    let mode = policy.waf_mode(req.extensions().get::<ScopeKey>());
    let Some(waf) = app.waf().filter(|_| !ctx.skip_waf && mode != Mode::Off) else {
        return Ok(req);
    };
    let mut ctx = ctx.clone();
    ensure_request_id(&mut ctx);
    let (parts, rest) = req.into_parts();
    let denied = Box::pin(crate::site_proxy::body_phase(
        app,
        &ctx,
        &waf,
        mode,
        &parts,
        peer,
        (body, None),
    ))
    .await;
    let req = Request::from_parts(parts, rest);
    let Some((tag, denial)) = denied else {
        return Ok(req);
    };
    let response = waf_refusal(app, &ctx, (req.uri(), req.headers()), &denial, handler);
    let response = refused(
        app,
        handler,
        &ctx,
        &req,
        response,
        "waf",
        None,
        Some(tag),
        None,
    );
    let grpc = crate::grpc::is_grpc(req.headers());
    Err(as_grpc(grpc, response, denial_error(&denial).message))
}

/// Whether a request carries a body: a body stream not yet ended with the
/// headers (chunked, HTTP/2, HTTP/3), a `Transfer-Encoding` header, or any
/// `Content-Length` header that is non-zero or unparsable.
/// The edge guard, filters, and handlers must agree on this, or a request
/// could fall between their WAF/filter phases.
pub fn declares_body(headers: &HeaderMap, body: &wafi_http::Body) -> bool {
    if !wafi_http_types::body::Body::is_end_stream(body) {
        return true;
    }
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return true;
    }
    for len in headers.get_all(header::CONTENT_LENGTH) {
        let is_zero = len
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .is_some_and(|n| n == 0);
        if !is_zero {
            return true;
        }
    }
    false
}

/// Set by the edge guard when it inspected only the head of a request: the
/// body phase (where CRS checks arguments) is the handler's to run.
#[derive(Clone, Copy)]
pub struct WafBodyPending;

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    match s.char_indices().nth(max) {
        Some((idx, _)) => s[..idx].to_owned(),
        None => s.to_owned(),
    }
}

/// Borrowed prefix of `s` containing at most `max` Unicode scalar values.
/// Zero allocations and O(1) fast path when `s.len() <= max`.
#[inline]
pub fn truncate_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    match s.char_indices().nth(max) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}
