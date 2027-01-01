//! The health endpoint (`health_listen`, docs/gateway.md): what a DNS traffic
//! manager probes to take a gateway that cannot serve out of rotation. It
//! listens apart from the sites and the admin API, for the operator to open
//! to the probes alone, and says no more than healthy or not.

use std::sync::Arc;

use wafi_http::router::{IntoResponse, Response, Router, State, get};
use wafi_http_types::{StatusCode, header};

use crate::App;

/// `GET /health`: 200 `healthy` or 503 `unhealthy`.
pub fn router(app: Arc<App>) -> Router {
    Router::new().route("/health", get(probe)).with_state(app)
}

/// Whether to send this gateway traffic: it is not stopping, and every
/// proxy site with upstreams has one that is usable (up by its health checks,
/// its circuit not open). A reload that failed does not count: what was
/// loaded before still serves.
fn healthy(app: &App) -> bool {
    !*app.stopping.borrow()
        && app.sites.all().iter().all(|site| {
            let mut upstreams = site
                .routes
                .iter()
                .flat_map(|route| route.upstreams.load().to_vec())
                .peekable();
            upstreams.peek().is_none() || upstreams.any(|upstream| upstream.healthy())
        })
}

async fn probe(State(app): State<Arc<App>>) -> Response {
    let (status, body) = if healthy(&app) {
        (StatusCode::OK, "healthy\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unhealthy\n")
    };
    (status, [(header::CACHE_CONTROL, "no-store")], body).into_response()
}
