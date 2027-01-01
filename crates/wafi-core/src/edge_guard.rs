//! The edge guard: what every public request passes before its site sees
//! it. Host checks, the browser challenge, bans and policy rules, the
//! per-address budget, authentication (extensions), and the WAF on the
//! request line and headers. Refusals are audited and counted toward
//! automatic bans.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http::body::Body;
use wafi_http::router::middleware::Next;
use wafi_http::router::{ConnectInfo, Request, State};
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header,
};

use crate::App;
use crate::ext::{
    AuthOutcome, Category, ErrorInfo, Gateway, PRINCIPAL_HEADER, PRINCIPAL_NAME_HEADER,
    SiteHandler, render_error,
};
use crate::paths::PathCase;
use crate::reqlog::RequestRecord;
use crate::scope::ScopeKey;
use crate::security::audit::SecurityEvent;
use crate::security::policy::{Facts, normalize_path};
use crate::security::{
    Decision, Denial, Notes, RequestContext, challenge, client_scripts, is_browser_navigation,
};
use crate::sites::RouteMatch;
use crate::waf::{Mode, RequestHead, Verdict};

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

/// How a site renders a refusal of the security layer.
pub fn denial_error(denial: &Denial) -> ErrorInfo<'static> {
    let status = StatusCode::from_u16(denial.status).unwrap_or(StatusCode::FORBIDDEN);
    let (category, code, message) = match (denial.source, denial.action) {
        ("ip_rate", _) => (
            Category::RateLimited,
            "ip_rate_limit",
            "too many requests from this address",
        ),
        (_, "challenge") => (Category::Blocked, "challenge_required", CHALLENGE_REQUIRED),
        (_, "rate_limit") => (
            Category::RateLimited,
            "rate_limited",
            "too many requests; retry later",
        ),
        _ => (
            Category::Blocked,
            "blocked",
            "request blocked by security policy",
        ),
    };
    let retry_after = match denial.retry_after {
        Some(seconds) if denial.action == "rate_limit" || denial.source == "ban" => Some(seconds),
        _ => None,
    };
    ErrorInfo {
        status,
        category,
        code,
        message,
        retry_after,
    }
}

/// A refusal of the security layer, in the site's format.
pub fn denial_response(denial: &Denial, handler: Option<&dyn SiteHandler>) -> Response {
    if denial.action == "challenge" {
        return challenge_required(handler);
    }
    crate::refusal::mark(render_error(handler, &denial_error(denial)))
}

/// [`denial_response`], with the proof-of-work page for a page load the WAF
/// challenges.
pub(crate) fn waf_refusal(
    app: &App,
    ctx: &RequestContext,
    (uri, headers): (&Uri, &HeaderMap),
    denial: &Denial,
    handler: Option<&dyn SiteHandler>,
) -> Response {
    if denial.action == "challenge" {
        return challenge_answer(app, ctx, (uri, headers), handler);
    }
    denial_response(denial, handler)
}

/// Whether the request holds a clearance of the browser challenge.
fn cleared(app: &App, ctx: &RequestContext, headers: &HeaderMap) -> bool {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    crate::security::challenge::cookie_value(headers).is_some_and(|cookie| {
        app.security
            .challenger
            .cleared(cookie, ctx.ip, user_agent, crate::security::state::now())
    })
}

/// Count, log and audit a WAF verdict, under the mode and scope of the
/// request (its site and route, #175). Returns the request log tag and, in
/// block mode, the denial (already audited and, for a block, counted toward
/// auto-ban). A verdict of capabilities in `detect` only is recorded, never
/// refused. A `challenge` verdict is denied (action `challenge`) unless the
/// request holds a clearance.
pub async fn waf_verdict(
    app: &App,
    ctx: &RequestContext,
    (mode, scope): (Mode, Option<&ScopeKey>),
    verdict: &Verdict,
    request: (&str, &Uri, &HeaderMap),
    source: &'static str,
) -> (String, Option<Denial>) {
    let mode = if verdict.detect_only {
        mode.min(Mode::Detect)
    } else {
        mode
    };
    let (method, uri, headers) = request;
    let rules = verdict.rules.join(",");
    app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
    for rule in &verdict.rules {
        app.metrics
            .waf_rules
            .with_label_values(&[rule.as_str()])
            .inc();
    }
    let ip = ctx.ip;
    let shown = app.security.audit.redacted_path(uri.path());
    let path = truncate_str(&shown, 200);
    tracing::warn!(%ip, site = ?ctx.site, mode = mode.as_str(), rules = %rules, path = %path, request_id = %ctx.request_id, "WAF match");
    let block = mode == Mode::Block && !verdict.challenge;
    let passed = mode == Mode::Block && verdict.challenge && cleared(app, ctx, headers);
    let challenged = mode == Mode::Block && verdict.challenge && !passed;
    let site = scope
        .map(|s| &*s.site)
        .or(ctx.site.as_deref())
        .unwrap_or(ctx.host.as_str());
    for rule in &verdict.rules {
        let variables: Vec<&str> = verdict
            .variables
            .iter()
            .filter(|(r, _)| r == rule)
            .map(|(_, v)| v.as_str())
            .collect();
        app.security.rule_stats.record(
            "waf",
            rule,
            &crate::security::rule_stats::Hit {
                site,
                route: scope.and_then(|s| s.route.as_deref()),
                path: &shown,
                blocked: block,
                request_id: &ctx.request_id,
                variables: &variables,
            },
        );
    }
    let mut event = SecurityEvent::new(
        ctx,
        method,
        uri,
        headers,
        match (block, challenged) {
            (true, _) => "block",
            (_, true) => "challenge",
            _ => "detect",
        },
        source,
        match (block, challenged) {
            (true, _) => verdict.status,
            (_, true) => 403,
            _ => 0,
        },
    );
    if passed {
        event = event.detail("challenge passed");
    }
    event.waf_rules = verdict.rules.clone();
    if let Some(scope) = scope {
        event.route = scope.route.as_deref().map(str::to_string);
        event.site = Some(scope.site.to_string());
    }
    event.profile = Some(app.security.policy.load().profile_of(scope).to_string());
    app.security.refused(event, ip, block).await;
    if challenged {
        app.metrics.rejected.with_label_values(&["challenge"]).inc();
    }
    let denial = (block || challenged).then_some(Denial {
        status: if challenged { 403 } else { verdict.status },
        source: "waf",
        rule: None,
        action: if challenged { "challenge" } else { "block" },
        retry_after: None,
    });
    let tag = if challenged {
        "challenge"
    } else {
        mode.as_str()
    };
    (format!("{tag}:{rules}"), denial)
}

/// What a challenged request that is no page load is told.
const CHALLENGE_REQUIRED: &str =
    "browser challenge required: load a page of this site in a browser to pass it";

/// The refusal of a challenged script, API or XHR request: the site's error
/// format, or JSON.
fn challenge_required(handler: Option<&dyn SiteHandler>) -> Response {
    let info = ErrorInfo {
        status: StatusCode::FORBIDDEN,
        category: Category::Blocked,
        code: "challenge_required",
        message: CHALLENGE_REQUIRED,
        retry_after: None,
    };
    let mut response = match handler {
        Some(_) => render_error(handler, &info),
        None => (
            info.status,
            [(header::CONTENT_TYPE, "application/json")],
            format!(
                r#"{{"error":{{"code":"{}","message":"{}"}}}}"#,
                info.code, info.message
            ),
        )
            .into_response(),
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("x-wafi-challenge-required"),
        HeaderValue::from_static("pow"),
    );
    response
}

/// A challenge rule matched and the client holds no clearance: page loads get
/// the proof-of-work page, other requests a refusal naming the challenge.
pub(crate) fn challenge_response(
    app: &App,
    ctx: &RequestContext,
    (method, uri, headers): (&Method, &Uri, &HeaderMap),
    rule: &str,
    handler: Option<&dyn SiteHandler>,
) -> Response {
    // Challenges of enforcement (reputation, under attack, a flagged
    // network) and of the account checks carry their name as their source;
    // the rest are rules'.
    let source = match rule {
        "reputation" | "under_attack" | "asn" | "leaked_password" | "login_detection" => rule,
        _ => "rule",
    };
    let event = SecurityEvent::new(ctx, method.as_str(), uri, headers, "challenge", source, 403);
    let policy = app.security.policy.load();
    app.security
        .audit
        .record(policy.with_category(event.rule(rule), ctx.ip));
    app.metrics.rejected.with_label_values(&["challenge"]).inc();
    challenge_answer(app, ctx, (uri, headers), handler)
}

/// The proof-of-work page for a page load, a refusal naming the challenge
/// for anything else.
fn challenge_answer(
    app: &App,
    ctx: &RequestContext,
    (uri, headers): (&Uri, &HeaderMap),
    handler: Option<&dyn SiteHandler>,
) -> Response {
    let policy = app.security.policy.load();
    if !is_browser_navigation(headers) {
        return challenge_required(handler);
    }
    let score = policy.reputation.as_ref().map_or(0.0, |r| {
        app.security.reputation.current(ctx.ip, r.half_life_ms())
    });
    let difficulty = policy.challenge.difficulty_for(score);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = app.security.challenger.issue(
        ctx.ip,
        user_agent,
        difficulty,
        crate::security::state::now(),
    );
    let script_nonce = format!("{:016x}", wafi_common::rand::u64(..));
    let target = uri.path_and_query().map_or("/", |p| p.as_str());
    let html = challenge::page(
        &token,
        difficulty,
        challenge::safe_return(target),
        &script_nonce,
    );
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{script_nonce}'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    let mut response = (
        StatusCode::FORBIDDEN,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    response
}

#[derive(serde::Deserialize)]
struct Solution {
    token: String,
    nonce: String,
    #[serde(rename = "return", default)]
    return_to: String,
}

/// `POST /.wafi/challenge`: check the proof of work and issue a clearance.
async fn solve_challenge(app: &App, ctx: &RequestContext, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let user_agent = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = if parts.method == wafi_http_types::Method::POST {
        timeout(
            std::time::Duration::from_secs(10),
            wafi_http::body::to_bytes(body, 4096),
        )
        .await
        .ok()
        .and_then(Result::ok)
    } else {
        None
    };
    let solution = body.and_then(|b| wafi_common::form::from_bytes::<Solution>(&b).ok());
    let now = crate::security::state::now();
    let solved = solution.as_ref().is_some_and(|s| {
        app.security
            .challenger
            .verify_solution(&s.token, &s.nonce, ctx.ip, &user_agent, now)
    });
    if !solved {
        let event = SecurityEvent::new(
            ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            "block",
            "challenge",
            403,
        );
        app.security
            .refused(event.detail("invalid challenge solution"), ctx.ip, true)
            .await;
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "challenge failed; reload the page to try again",
        )
            .into_response();
    }
    let ttl = app.security.policy.load().challenge.ttl_secs;
    let cookie = app
        .security
        .challenger
        .clearance(ctx.ip, &user_agent, ttl, now);
    let secure = if app.config.tls.is_some() {
        "; Secure"
    } else {
        ""
    };
    let target = solution
        .as_ref()
        .map_or("/", |s| challenge::safe_return(&s.return_to));
    let mut response = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, target.to_string())],
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{}={cookie}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{secure}",
        challenge::COOKIE
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `POST /.wafi/csp-report` (`client_scripts`): rate-limited per address,
/// strictly parsed, and recorded for the site. A violation is kept only for
/// a page of this host whose response would have had the policy.
#[cold]
#[inline(never)]
async fn script_report(
    app: &App,
    policy: &crate::security::policy::Policy,
    site: &Arc<crate::sites::Site>,
    ip: IpAddr,
    req: Request,
) -> Response {
    if req.method() != wafi_http_types::Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response();
    }
    if let Err(wait) = app.security.client_scripts.admit(ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, wait.to_string())],
        )
            .into_response();
    }
    let host = crate::sites::request_host(&req).unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let (parts, body) = req.into_parts();
    let format = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(client_scripts::Format::of);
    let Some(format) = format.filter(|_| !parts.headers.contains_key(header::CONTENT_ENCODING))
    else {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    };
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > client_scripts::MAX_REPORT_BYTES) {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let read = wafi_http::body::to_bytes(body, client_scripts::MAX_REPORT_BYTES);
    let Ok(Ok(body)) = timeout(Duration::from_secs(10), read).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (violations, ignored) = match client_scripts::parse(format, &body) {
        Ok(parsed) => parsed,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    let total = violations.len();
    let violations: Vec<_> = violations
        .into_iter()
        .filter(|v| {
            v.host.eq_ignore_ascii_case(host)
                && policy
                    .client_scripts(site.scope_of(site.resolve(&v.page)))
                    .is_some_and(|c| c.matches(&normalize_path(&v.page), site.path_case))
        })
        .collect();
    let metric = &app.metrics.csp_reports;
    metric
        .with_label_values(&["recorded"])
        .inc_by(violations.len() as u64);
    metric
        .with_label_values(&["ignored"])
        .inc_by((ignored + total - violations.len()) as u64);
    app.security
        .client_scripts
        .record(&site.name, &violations, ip);
    StatusCode::NO_CONTENT.into_response()
}

/// Whether this request's HTML response gets the report-only policy
/// (`client_scripts`).
fn reports_scripts(
    policy: &crate::security::policy::Policy,
    site: Option<&Arc<crate::sites::Site>>,
    route: RouteMatch,
    req: &Request,
) -> bool {
    let Some(site) = site else { return false };
    policy
        .client_scripts(site.scope_of(route))
        .is_some_and(|c| {
            c.matches(&normalize_path(req.uri().path()), site.path_case) && c.sampled()
        })
}

/// What `client_scripts` does with a sampled page's response: compare its
/// security headers, then add the report-only policy.
fn watch_scripts(
    app: &App,
    site: &str,
    method: &wafi_http_types::Method,
    path: &str,
    response: &mut Response,
    https: bool,
) {
    if *method == wafi_http_types::Method::GET && response.status() == StatusCode::OK {
        app.security.client_scripts.headers.observe(
            site,
            path,
            response.headers(),
            crate::security::state::now(),
        );
    }
    client_scripts::add_headers(response.headers_mut(), https);
}

/// Whether the client's side of the request is HTTPS: TLS here, or a
/// terminator in front saying so.
fn client_side_https(app: &App, req: &Request) -> bool {
    app.config.tls.is_some()
        || req
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"))
}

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
    route: RouteMatch,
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
    let seen = track_api
        .as_ref()
        .map(|a| capture_api_request_meta(&req, a, ip, ja4.as_deref()));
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
        ja4: if app.config.tls.is_some() {
            app.security.ja4.get(&peer)
        } else {
            None
        },
        h2: None,
        trace_id: trace_id(req),
        tap: false,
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
            .enforce_with_policy(ip, None, req.headers(), &policy)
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
        let (verdict, kept) = if policy
            .inspection(site.scope_of(route))
            .is_some_and(|s| s.inspect_responses)
        {
            let (verdict, kept) = waf.check_body_keeping(&head);
            (verdict, Some(kept))
        } else {
            (waf.check_body(&head, b""), None)
        };
        if let Some(verdict) = verdict {
            // The full guard takes this request's budget itself.
            app.ip_limiter.refund(ip);
            req.extensions_mut().insert(WafVerdictFromFastPath(verdict));
            return FastGuard::Slow(req);
        }
        if let Some(kept) = kept {
            req.extensions_mut().insert(kept);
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
        } => crate::sites::dispatch_fast(gw, peer, peer_ip, site, route, ip, policy, req).await,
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
        req,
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
    if track_api.is_none() && !observe && scripts.is_none() {
        return crate::sites::dispatch_direct(gw, peer, peer_ip, site, route, ctx, policy, req)
            .await;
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
    let seen = track_api
        .as_ref()
        .map(|a| capture_api_request_meta(&req, a, ip, ja4.as_deref()));
    let app = gw.app.clone();
    let mut response =
        crate::sites::dispatch_direct(gw, peer, peer_ip, site, route, ctx, policy, req).await;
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
    response
}

struct ApiRequestMeta {
    query: String,
    content_type: Option<String>,
    notable_headers: Vec<String>,
    headers: Vec<(String, String)>,
    principal_id: Option<String>,
    actor: crate::api::ActorIdentity,
    matched_op: Option<Arc<crate::api::Operation>>,
    /// The object the request names, for BOLA.
    access: Option<crate::api::ObjectAccess>,
}

fn capture_api_request_meta(
    req: &Request,
    api: &crate::api::SiteApi,
    ip: IpAddr,
    ja4: Option<&str>,
) -> ApiRequestMeta {
    let query = req.uri().query().unwrap_or("").to_string();
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut notable_headers = Vec::new();
    let mut headers = Vec::new();
    for (k, v) in req.headers() {
        let kl = k.as_str().to_ascii_lowercase();
        let vs = String::from_utf8_lossy(v.as_bytes()).into_owned();
        if crate::api::is_notable_api_header(&kl) && notable_headers.len() < 16 {
            notable_headers.push(kl.clone());
        }
        headers.push((kl, vs));
    }
    let principal_id = req
        .extensions()
        .get::<crate::ext::Principal>()
        .map(|p| p.id.clone());
    let cookie_hdr = crate::api::collect_cookie_header(req.headers());
    let session_cookies: &[String] = api
        .bola
        .as_ref()
        .map_or(&[], |b| b.config.session_cookies.as_slice());
    let actor = crate::api::ActorIdentity::resolve(
        principal_id.as_deref(),
        cookie_hdr.as_deref(),
        session_cookies,
        ip,
        ja4,
    );
    let matched_op = req
        .extensions()
        .get::<crate::api::ApiOperation>()
        .map(|o| Arc::clone(&o.operation));
    let access = api.bola.as_ref().and_then(|bola| {
        let mut access = crate::api::extract_object_access(
            req.method().as_str(),
            &normalize_path(req.uri().path()),
            &query,
            &headers,
            matched_op.as_deref(),
            principal_id.as_deref(),
            &bola.config.id_query_params,
        )?;
        // Before the request is forwarded: its response names the object.
        access.unissued =
            Some(bola.is_unissued_object(&actor, &access, crate::security::state::now()));
        Some(access)
    });
    ApiRequestMeta {
        query,
        content_type,
        notable_headers,
        headers,
        principal_id,
        actor,
        matched_op,
        access,
    }
}

/// Feed a tap site's API inventory a request alone: no response, so status 0
/// (counted in no status class).
pub(crate) fn discover_tapped(api: &crate::api::SiteApi, req: &Request, ip: IpAddr) {
    if !api.config.discover {
        return;
    }
    let meta = capture_api_request_meta(req, api, ip, None);
    api.inventory.record_detailed(
        api.config.max_endpoints,
        req.method().as_str(),
        &normalize_path(req.uri().path()),
        &meta.query,
        meta.content_type.as_deref(),
        &meta.notable_headers,
        Some(ip),
        authenticated(api, &meta),
        0,
        crate::security::state::now(),
    );
}

/// One definition of "authenticated" (security/practices.md §1.2): when
/// `require_verified_principal` is enabled, never trust raw client headers.
fn authenticated(api: &crate::api::SiteApi, meta: &ApiRequestMeta) -> bool {
    if api.config.require_verified_principal {
        meta.principal_id.is_some()
    } else {
        meta.principal_id.is_some()
            || meta
                .headers
                .iter()
                .any(|(k, v)| (k == "authorization" || k == "x-api-key") && !v.trim().is_empty())
    }
}

#[allow(clippy::too_many_arguments)]
fn record_post_response(
    app: &App,
    ip: IpAddr,
    site_name: &str,
    track_api: &Option<Arc<crate::api::SiteApi>>,
    seen: &Option<ApiRequestMeta>,
    observe: bool,
    method: &wafi_http_types::Method,
    path: &str,
    path_case: PathCase,
    status: u16,
    response_content_type: Option<&str>,
) {
    if let (Some(api), Some(meta)) = (track_api, seen) {
        let now = crate::security::state::now();
        let authenticated = authenticated(api, meta);
        if api.config.discover
            && let Some(regression) = api.inventory.record_detailed(
                api.config.max_endpoints,
                method.as_str(),
                path,
                &meta.query,
                meta.content_type.as_deref(),
                &meta.notable_headers,
                Some(ip),
                authenticated,
                status,
                now,
            )
            && api.config.action_for(regression.kind) != crate::api::Mode::Off
        {
            let security = app.security.clone();
            let site_owned = site_name.to_string();
            let method_owned = method.as_str().to_string();
            let path_owned = path.to_string();
            tokio::spawn(async move {
                security
                    .record_api_deviation(
                        &site_owned,
                        ip,
                        &method_owned,
                        &path_owned,
                        status,
                        regression,
                    )
                    .await;
            });
        }
        // Zero-buffering response status & Content-Type contract check.
        if let Some(op) = &meta.matched_op {
            let resp_devs = op.check_response_contract(status, response_content_type, None);
            for dev in resp_devs {
                if api.config.action_for(dev.kind) != crate::api::Mode::Off {
                    let security = app.security.clone();
                    let site_owned = site_name.to_string();
                    let method_owned = method.as_str().to_string();
                    let path_owned = path.to_string();
                    tokio::spawn(async move {
                        security
                            .record_api_deviation(
                                &site_owned,
                                ip,
                                &method_owned,
                                &path_owned,
                                status,
                                dev,
                            )
                            .await;
                    });
                }
            }
        }
        if let Some(bola) = &api.bola {
            if let Some(op) = &meta.matched_op
                && (200..400).contains(&status)
            {
                bola.record_visit(&meta.actor, op.id, now);
            }
            if let Some(access) = meta.access.clone() {
                let security = app.security.clone();
                let api_owned = Arc::clone(api);
                let site_owned = site_name.to_string();
                let actor_owned = meta.actor.clone();
                let path_owned = path.to_string();
                tokio::spawn(async move {
                    security
                        .observe_bola(
                            &site_owned,
                            &api_owned,
                            actor_owned,
                            access,
                            status,
                            ip,
                            &path_owned,
                        )
                        .await;
                });
            }
        }
    }
    if observe
        && app
            .security
            .observes(method.as_str(), path, path_case, status)
    {
        let security = app.security.clone();
        let method = method.clone();
        let path = path.to_string();
        tokio::spawn(async move {
            security
                .observe(ip, method.as_str(), &path, path_case, status)
                .await
        });
    }
}

/// A request body held for the handler after the guard read it: the bytes as
/// sent, their budget released once the handler takes them.
struct HeldBody {
    data: Option<Bytes>,
    permit: Option<crate::bulkhead::MemoryPermit>,
}

impl wafi_http_types::body::Body for HeldBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<wafi_http_types::body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        this.permit = None;
        std::task::Poll::Ready(
            this.data
                .take()
                .map(|d| Ok(wafi_http_types::body::Frame::data(d))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> wafi_http_types::body::SizeHint {
        wafi_http_types::body::SizeHint::with_exact(
            self.data.as_ref().map_or(0, |d| d.len() as u64),
        )
    }
}

/// Read a dispatcher's action (`x-wafi-selector`), buffering the body under
/// the site's limit, the body budget and the read timeout where it is
/// needed; the request keeps the bytes as sent. `Err` is the refusal's
/// status and reason.
#[cold]
#[inline(never)]
async fn read_selector(
    app: &Arc<App>,
    req: &mut Request,
    selector: Arc<crate::api::Selector>,
    (query, headers): (&str, &[(String, String)]),
    limit: usize,
    (budget, ip): (&Arc<crate::bulkhead::MemoryBudget>, IpAddr),
) -> Result<crate::api::Reading, (StatusCode, &'static str)> {
    use wafi_common::future::StreamExt;
    if !selector.needs_body() || !declares_body(req.headers(), req.body()) {
        return Ok(selector.read(query, headers, b""));
    }
    if crate::grpc::is_grpc(req.headers()) {
        return Ok(crate::api::Reading::unreadable("a gRPC body"));
    }
    let busy = (StatusCode::SERVICE_UNAVAILABLE, "gateway busy");
    let too_large = (StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(too_large);
    }
    let mut permit = budget.try_reserve(declared.unwrap_or(0)).ok_or(busy)?;
    let mut stream = std::mem::take(req.body_mut()).into_data_stream();
    let mut buf = bytes::BytesMut::with_capacity(declared.unwrap_or(0).min(64 * 1024));
    let read = async {
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|_| (StatusCode::BAD_REQUEST, "failed to read request body"))?;
            let len = buf.len().saturating_add(chunk.len());
            if len > limit {
                return Err(too_large);
            }
            if len > permit.reserved() && !permit.try_grow(len - permit.reserved()) {
                return Err(busy);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(())
    };
    let timeout = Duration::from_millis(app.config.edge.body_read_timeout_ms);
    tokio::time::timeout(timeout, read).await.map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "request body was not received in time",
        )
    })??;
    let body = buf.freeze();
    permit.shrink_to(body.len());
    *req.body_mut() = Body::new(HeldBody {
        data: (!body.is_empty()).then(|| body.clone()),
        permit: Some(permit),
    });
    let (sent, query, headers_read) = (req.headers().clone(), query.to_owned(), headers.to_vec());
    let budget = budget.clone();
    let ratio = app.config.edge.max_decompression_ratio;
    let cost = if crate::coding::codings(&sent).is_empty() {
        body.len()
    } else {
        crate::coding::ratio_limit(body.len(), limit, ratio)
    };
    let pool = crate::compute::Offload::new(
        &app.compute.check,
        app.config.edge.waf_offload_bytes,
        app.compute.client_key(ip),
    );
    pool.run(cost, move || {
        match crate::coding::decoded_with_budget(&sent, &body, limit, ratio, Some(&budget)) {
            Ok((decoded, _permit)) => Ok(selector.read(&query, &headers_read, &decoded)),
            Err(crate::coding::CodingError::BudgetExceeded) => Err(()),
            Err(_) => Ok(crate::api::Reading::unreadable(
                "the body's content coding cannot be removed",
            )),
        }
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(busy)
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
        ja4: if app.config.tls.is_some() && !tap {
            app.security.ja4.get(&peer)
        } else {
            None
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

    // Threat intelligence for other deployments (`[intel]`); banned clients
    // go on to be refused like any request.
    if req.uri().path() == crate::security::INTEL_PATH
        && !tap
        && let Some(intel) = &policy.intel
        && app.security.state.banned(ip).is_none()
    {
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

    let origin_ok = app.security.client_ip.origin_ok(req.headers());
    if req.uri().path() == challenge::PATH
        && !tap
        && origin_ok
        && app.security.state.banned(ip).is_none()
    {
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
    let mut decision =
        if origin_ok && policy.rules.is_empty() && app.security.patches.load().rules.is_empty() {
            // No rules: bans only, without the rules' machinery.
            app.security
                .ban_decision(ip)
                .unwrap_or(Decision::Pass { skip_waf: false })
        } else if origin_ok {
            let path = normalize_path(req.uri().path());
            let lookups = app.security.lookups();
            let facts = Facts {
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
        && let Some(enforced) =
            app.security
                .enforce_with_policy(ip, ctx.geo.asn, req.headers(), &policy)
    {
        decision = enforced;
    }
    if let Decision::Pass { skip_waf } = decision {
        ctx.skip_waf = skip_waf;
        // Allow-listed sources are exempt from the per-IP budget too; under
        // attack the budget shrinks.
        let factor = if app.security.state.has_under_attack()
            && app.security.state.under_attack().is_some()
        {
            policy.under_attack.budget_factor
        } else {
            1.0
        };
        if !skip_waf
            && !tap
            && let Err(retry_after) = app.ip_limiter.check_scaled(ip, factor)
        {
            decision = Decision::Deny(Denial {
                status: 429,
                source: "ip_rate",
                rule: None,
                action: "rate_limit",
                retry_after: Some(retry_after),
            });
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
                gw,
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
            gw,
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
                    gw, handler, &ctx, &req, *response, "sign_in", None, None, started,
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
                    gw,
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
                    let limit = site.as_ref().map_or(0, |s| s.max_body_bytes);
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
                                gw,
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
            let response = refused(gw, handler, &ctx, &req, answer, source, None, None, started);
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
                            gw,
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
                            gw,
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
                    gw,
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
        } else if scope
            .as_ref()
            .and_then(|s| policy.inspection(s))
            .is_some_and(|s| s.inspect_responses)
        {
            // Kept for the response phases, which then go on with it.
            let (verdict, kept) = waf.check_body_keeping_with(&head, &kinds);
            pending = Some(kept);
            verdict
        } else {
            waf.check_body_with(&head, b"", &kinds)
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
        gw,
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

/// A refusal of a gRPC call in gRPC's form (HTTP 200, the status in
/// `grpc-status`), as gRPC clients expect; logged with its HTTP status.
fn as_grpc(grpc: bool, response: Response, message: &str) -> Response {
    if grpc {
        crate::grpc::refusal(response.status(), message)
    } else {
        response
    }
}

/// Count and log a request refused before its site served it.
#[allow(clippy::too_many_arguments)]
fn refused(
    gw: &Gateway,
    handler: Option<&dyn SiteHandler>,
    ctx: &RequestContext,
    req: &Request,
    response: Response,
    reason: &str,
    security: Option<String>,
    waf: Option<String>,
    started: Option<Instant>,
) -> Response {
    let app = &gw.app;
    if !ctx.tap {
        app.metrics.rejected.with_label_values(&[reason]).inc();
    }
    let record = RequestRecord {
        ts: wafi_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: truncate(req.uri().path(), 200),
        client_ip: ctx.ip.to_string(),
        user_agent: req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| truncate(s, 200)),
        waf,
        ja4: ctx.ja4.as_deref().map(str::to_string),
        trace_id: ctx.trace_id.clone(),
        status: if ctx.tap {
            204
        } else {
            response.status().as_u16()
        },
        outcome: if ctx.tap {
            format!("tap:would_block:{reason}")
        } else {
            format!("rejected:{reason}")
        },
        security,
        duration_ms: started.map_or(0, |s| s.elapsed().as_millis() as u64),
        ..Default::default()
    };
    if let Some(handler) = handler {
        handler.refused(&record);
    }
    app.reqlog.record(record);
    crate::refusal::mark(response)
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
