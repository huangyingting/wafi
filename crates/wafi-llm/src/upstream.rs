//! Where one attempt goes, and what its outcome says about that upstream: the
//! circuit that takes a failing one out of rotation (`[circuit]`) and the rest
//! an upstream asks for with `Retry-After`.

use std::sync::Arc;
use std::time::Duration;

use wafi_core::config::Circuit;
use wafi_http_types::HeaderMap;
use wafi_http_types::header;

use crate::nodes::InflightGuard;
use crate::routing::ProviderRuntime;
use crate::validate::Endpoint;

pub(crate) enum Upstream {
    Node(InflightGuard),
    /// A provider, and the model name sent to it.
    Provider(Arc<ProviderRuntime>, String),
}

impl Upstream {
    pub fn label(&self) -> String {
        match self {
            Upstream::Node(g) => g.node().id.clone(),
            Upstream::Provider(p, _) => format!("provider:{}", p.name),
        }
    }

    pub fn url(&self, endpoint: Endpoint) -> String {
        let suffix = endpoint.path();
        match self {
            Upstream::Node(g) => format!("{}/v1/{suffix}", g.node().base_url),
            Upstream::Provider(p, _) => format!("{}/{suffix}", p.base_url),
        }
    }

    /// An attempt failed: the circuit opens after `consecutive_failures` in a
    /// row.
    pub fn failed(&self, circuit: &Circuit) {
        let (threshold, open) = (
            circuit.consecutive_failures,
            Duration::from_millis(circuit.open_ms),
        );
        match self {
            Upstream::Node(g) => g.node().record_failure(threshold, open),
            Upstream::Provider(p, _) => p.record_failure(threshold, open),
        }
    }

    pub fn succeeded(&self) {
        match self {
            Upstream::Node(g) => g.node().record_success(),
            Upstream::Provider(p, _) => p.record_success(),
        }
    }

    /// Leave the upstream alone for `wait`, as it asked. A node is then taken
    /// only when no other is left; a provider's model is not asked at all.
    pub fn back_off(&self, wait: Duration) {
        match self {
            Upstream::Node(g) => g.node().trip(wait),
            Upstream::Provider(p, model) => p.back_off(model, wait),
        }
    }
}

/// How long a `429`, `503` or `529` answer's `Retry-After` asks to be left
/// alone (delay-seconds or an HTTP-date), at most `max`.
pub(crate) fn retry_after(status: u16, headers: &HeaderMap, max: Duration) -> Option<Duration> {
    if !matches!(status, 429 | 503 | 529) {
        return None;
    }
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?.trim();
    let wait = match value.parse::<u64>() {
        Ok(seconds) => Duration::from_secs(seconds),
        Err(_) => wafi_common::http_date::parse(value)?
            .duration_since(std::time::SystemTime::now())
            .unwrap_or_default(),
    };
    Some(wait.min(max)).filter(|w| !w.is_zero())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(status: u16, value: &str) -> Option<Duration> {
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, value.parse().unwrap());
        retry_after(status, &headers, Duration::from_secs(60))
    }

    #[test]
    fn retry_after_is_bounded() {
        assert_eq!(wait(429, "7"), Some(Duration::from_secs(7)));
        assert_eq!(wait(503, " 30 "), Some(Duration::from_secs(30)));
        assert_eq!(wait(529, "86400"), Some(Duration::from_secs(60)));
        assert_eq!(
            wait(429, "18446744073709551615"),
            Some(Duration::from_secs(60))
        );
        for ignored in ["0", "-1", "1.5", "soon", "99999999999999999999999", ""] {
            assert_eq!(wait(429, ignored), None, "{ignored}");
        }
        // A date, past and far ahead.
        assert_eq!(wait(429, "Sun, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(
            wait(429, "Fri, 31 Dec 2100 23:59:59 GMT"),
            Some(Duration::from_secs(60))
        );
        // Only where an upstream says it is busy.
        assert_eq!(wait(500, "7"), None);
        assert_eq!(
            retry_after(429, &HeaderMap::new(), Duration::from_secs(60)),
            None
        );
    }
}
