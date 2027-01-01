//! `client_scripts`: violation reports, and the policy on sampled pages.

use crate::App;
use crate::security::client_scripts;
use crate::security::policy::normalize_path;
use crate::sites::RouteMatch;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;
use wafi_http::router::IntoResponse;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::StatusCode;
use wafi_http_types::header;

/// `POST /.wafi/csp-report` (`client_scripts`): rate-limited per address,
/// strictly parsed, and recorded for the site. A violation is kept only for
/// a page of this host whose response would have had the policy.
#[cold]
#[inline(never)]
pub(super) async fn script_report(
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
pub(super) fn reports_scripts(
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
pub(super) fn watch_scripts(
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
pub(super) fn client_side_https(app: &App, req: &Request) -> bool {
    app.config.tls.is_some()
        || req
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"))
}
