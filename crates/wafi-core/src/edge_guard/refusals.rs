//! How the guard refuses a request, and logs that it did.

use super::CHALLENGE_REQUIRED;
use super::challenge_answer;
use super::challenge_required;
use super::truncate;
use crate::App;
use crate::ext::Category;
use crate::ext::ErrorInfo;
use crate::ext::SiteHandler;
use crate::ext::render_error;
use crate::reqlog::RequestRecord;
use crate::security::Denial;
use crate::security::RequestContext;
use std::time::Instant;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::HeaderMap;
use wafi_http_types::StatusCode;
use wafi_http_types::Uri;
use wafi_http_types::header;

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

/// A refusal of a gRPC call in gRPC's form (HTTP 200, the status in
/// `grpc-status`), as gRPC clients expect; logged with its HTTP status.
pub(super) fn as_grpc(grpc: bool, response: Response, message: &str) -> Response {
    if grpc {
        crate::grpc::refusal(response.status(), message)
    } else {
        response
    }
}

/// Count and log a request refused before its site served it, and mark the
/// response as the gateway's refusal (for the site's `refusal_page`).
#[allow(clippy::too_many_arguments)]
pub(super) fn refused(
    app: &App,
    handler: Option<&dyn SiteHandler>,
    ctx: &RequestContext,
    req: &Request,
    response: Response,
    reason: &str,
    security: Option<String>,
    waf: Option<String>,
    started: Option<Instant>,
) -> Response {
    let response = log_refused(
        app, handler, ctx, req, response, reason, security, waf, started,
    );
    crate::refusal::mark(response)
}

/// [`refused`] without the mark: for an answer that is not the gateway's.
#[allow(clippy::too_many_arguments)]
pub(super) fn log_refused(
    app: &App,
    handler: Option<&dyn SiteHandler>,
    ctx: &RequestContext,
    req: &Request,
    response: Response,
    reason: &str,
    security: Option<String>,
    waf: Option<String>,
    started: Option<Instant>,
) -> Response {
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
    response
}
