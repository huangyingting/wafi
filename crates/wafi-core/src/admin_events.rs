//! The console's security events and analytics (`security::analytics`).

use std::sync::Arc;

use wafi_common::json;
use wafi_http::router::{IntoResponse, Json, Query, Response, State};

use crate::ext::Gateway;
use crate::security::audit::SecurityEvent;

#[derive(serde::Deserialize)]
pub struct EventsQuery {
    #[serde(default = "default_events")]
    limit: usize,
    ip: Option<String>,
    source: Option<String>,
    action: Option<String>,
    site: Option<String>,
    /// A rule, among the event's own and the WAF's.
    rule: Option<String>,
    /// A path prefix.
    path: Option<String>,
    /// Unix seconds: only later events.
    since: Option<f64>,
    /// Unix seconds: only earlier events.
    until: Option<f64>,
    /// The sample of the last 24 hours instead of the latest events.
    #[serde(default)]
    sampled: bool,
}

fn default_events() -> usize {
    100
}

impl EventsQuery {
    fn keeps(&self, e: &SecurityEvent) -> bool {
        self.ip.as_deref().is_none_or(|ip| e.client_ip == ip)
            && self.source.as_deref().is_none_or(|s| e.source == s)
            && self.action.as_deref().is_none_or(|a| e.action == a)
            && self
                .site
                .as_deref()
                .is_none_or(|s| e.site.as_deref() == Some(s))
            && self
                .rule
                .as_deref()
                .is_none_or(|r| e.rule.as_deref() == Some(r) || e.waf_rules.iter().any(|w| w == r))
            && self.path.as_deref().is_none_or(|p| e.path.starts_with(p))
            && self.since.is_none_or(|t| e.ts > t)
            && self.until.is_none_or(|t| e.ts < t)
    }
}

/// This instance's security events, newest first: the latest, or the
/// sample of the last day.
pub async fn events(State(gw): State<Arc<Gateway>>, Query(q): Query<EventsQuery>) -> Response {
    let audit = &gw.app.security.audit;
    let limit = q.limit.min(1000);
    let list = if q.sampled {
        audit.sampled(limit, |e| q.keeps(e))
    } else {
        audit.recent(limit, |e| q.keeps(e))
    };
    Json(json!({"events": list})).into_response()
}

#[derive(serde::Deserialize)]
pub struct AnalyticsQuery {
    #[serde(default = "default_hours")]
    hours: u64,
    site: Option<String>,
}

fn default_hours() -> u64 {
    24
}

/// Counts of this instance's security events over the last hours.
pub async fn analytics(
    State(gw): State<Arc<Gateway>>,
    Query(q): Query<AnalyticsQuery>,
) -> Response {
    Json(gw.app.security.audit.analytics(q.hours, q.site.as_deref())).into_response()
}
