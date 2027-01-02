//! Requests refused before anything is done for them: the RSS hard
//! watermark and overload's shedding by priority.

use wafi_http::router::{Request, Response};

use super::shed_503;
use crate::App;
use crate::sites::Site;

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
    ) || site.routes.iter().any(|r| {
        r.health_check
            .as_ref()
            .and_then(|hc| hc.path.as_deref())
            .is_some_and(|checked| checked != "/" && checked == path)
    })
}

/// Why a request is refused before anything is done for it: the RSS hard
/// watermark, or overload shedding its priority (health checks excepted).
#[inline(always)]
pub(super) fn shed(
    app: &App,
    site: &Site,
    method: &wafi_http_types::Method,
    path: &str,
) -> Option<Shed> {
    let rss = app.rss_guard.is_overloaded();
    if !rss && !app.overload.shedding() {
        return None;
    }
    shed_under_pressure(app, site, method, path, rss)
}

#[cold]
#[inline(never)]
fn shed_under_pressure(
    app: &App,
    site: &Site,
    method: &wafi_http_types::Method,
    path: &str,
    rss: bool,
) -> Option<Shed> {
    if is_rss_shed_exempt(method, site, path) {
        return None;
    }
    let (reason, shed) = if rss {
        app.rss_guard.record_shed();
        (
            "rss_hard",
            Shed {
                text: "gateway under memory pressure",
                log: "rss_shed",
            },
        )
    } else {
        let priority = site.route(path).map_or(site.priority, |r| r.priority);
        if !app.overload.sheds(priority) {
            return None;
        }
        app.overload.record(crate::overload::Done::Shed);
        (
            "overload",
            Shed {
                text: "gateway overloaded",
                log: "overload_shed",
            },
        )
    };
    app.metrics
        .bulkhead_rejected
        .with_label_values(&[site.name.as_str(), reason])
        .inc();
    Some(shed)
}

/// What a shed request is told, and its request log reason.
pub(super) struct Shed {
    pub(super) text: &'static str,
    pub(super) log: &'static str,
}

/// [`shed`], answered: before `forward_auth`, custom handlers, caching,
/// filters, or upstream proxying.
#[inline]
pub(crate) fn check_rss_shed(app: &App, site: &Site, req: &Request) -> Option<Response> {
    let Shed { text, .. } = shed(app, site, req.method(), req.uri().path())?;
    if crate::grpc::is_grpc(req.headers()) {
        return Some(crate::grpc::error(
            crate::grpc::code::RESOURCE_EXHAUSTED,
            text,
        ));
    }
    Some(shed_503(5, text))
}
