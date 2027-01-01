//! The browser challenge: the proof-of-work page, its solutions and the
//! refusal of requests that cannot pass it.

use crate::App;
use crate::ext::Category;
use crate::ext::ErrorInfo;
use crate::ext::SiteHandler;
use crate::ext::render_error;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::security::challenge;
use crate::security::is_browser_navigation;
use tokio::time::timeout;
use wafi_http::router::IntoResponse;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::HeaderMap;
use wafi_http_types::HeaderName;
use wafi_http_types::HeaderValue;
use wafi_http_types::Method;
use wafi_http_types::StatusCode;
use wafi_http_types::Uri;
use wafi_http_types::header;

/// What a challenged request that is no page load is told.
pub(super) const CHALLENGE_REQUIRED: &str =
    "browser challenge required: load a page of this site in a browser to pass it";

/// The refusal of a challenged script, API or XHR request: the site's error
/// format, or JSON.
pub(super) fn challenge_required(handler: Option<&dyn SiteHandler>) -> Response {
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
pub(super) fn challenge_answer(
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
        ctx.site.as_deref().unwrap_or_default(),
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
pub(super) struct Solution {
    pub(super) token: String,
    pub(super) nonce: String,
    #[serde(rename = "return", default)]
    pub(super) return_to: String,
}

/// `POST /.wafi/challenge`: check the proof of work and issue a clearance.
pub(super) async fn solve_challenge(app: &App, ctx: &RequestContext, req: Request) -> Response {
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
    let site = ctx.site.as_deref().unwrap_or_default();
    let solved = solution.as_ref().is_some_and(|s| {
        app.security
            .challenger
            .verify_solution(&s.token, &s.nonce, site, ctx.ip, &user_agent, now)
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
        .clearance(site, ctx.ip, &user_agent, ttl, now);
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
