//! What the HTTP servers report: the counters and each connection's activity.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::Activity;
use super::activity::now_ms;
use crate::overload::{Done, Overload};

/// The counters connection code updates: HTTP/2 floods, and requests the
/// HTTP servers refused, by kind (`rejected_total{reason="http_<kind>"}`,
/// the same kinds for HTTP/1.1, /2 and /3).
#[derive(Clone)]
pub(crate) struct EdgeCounters {
    flooded: wafi_common::metrics::IntCounter,
    send_stall: wafi_common::metrics::IntCounter,
    stream_stall: wafi_common::metrics::IntCounter,
    refused: Arc<[(&'static str, wafi_common::metrics::IntCounter)]>,
    pub(super) overload: Arc<Overload>,
}

impl EdgeCounters {
    pub(crate) fn new(metrics: &crate::metrics::Metrics, overload: Arc<Overload>) -> Self {
        use wafi_http::error::{Kind, Limit};
        let kinds = [
            Kind::Malformed,
            Kind::LimitExceeded(Limit::Target),
            Kind::LimitExceeded(Limit::FieldSection),
            Kind::LimitExceeded(Limit::FieldCount),
            Kind::LimitExceeded(Limit::Body),
            Kind::LimitExceeded(Limit::Streams),
            Kind::LimitExceeded(Limit::Frame),
            Kind::Timeout,
            Kind::ProtocolViolation,
            Kind::Flood,
            Kind::Unsupported,
        ];
        Self {
            overload,
            flooded: metrics.connections_closed.with_label_values(&["h2_flood"]),
            send_stall: metrics
                .connections_closed
                .with_label_values(&["send_stall"]),
            stream_stall: metrics
                .connections_closed
                .with_label_values(&["stream_stall"]),
            refused: kinds
                .iter()
                .map(|kind| {
                    let reason = format!("http_{}", kind.as_str().replace(':', "_"));
                    (
                        kind.as_str(),
                        metrics.rejected.with_label_values(&[&reason]),
                    )
                })
                .collect(),
        }
    }

    /// Whether overload closes connections now (counted).
    #[inline]
    fn close_for_overload(&self) -> bool {
        let close = self.overload.close_connections();
        if close {
            self.overload.record(Done::Closed);
        }
        close
    }

    /// Count a request refused for `kind`.
    pub(crate) fn refused(&self, kind: wafi_http::error::Kind) {
        let name = kind.as_str();
        if let Some((_, counter)) = self.refused.iter().find(|(n, _)| *n == name) {
            counter.inc();
        }
    }
}

/// Hooks connecting `wafi_http::server::h1` directly to [`Activity`] without
/// any per-request `Tracked` wrapper box.
pub(super) struct EdgeH1Hooks {
    pub(super) activity: Arc<Activity>,
    pub(super) counters: EdgeCounters,
}

impl wafi_http::server::h1::ServerHooks for EdgeH1Hooks {
    fn on_refused(&self, kind: wafi_http::error::Kind) {
        tracing::debug!(
            kind = kind.as_str(),
            version = "HTTP/1.1",
            "request refused"
        );
        self.counters.refused(kind);
    }

    #[inline]
    fn on_request_start(&self) {
        self.activity.active.fetch_add(1, Ordering::AcqRel);
        self.activity.requests.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn on_request_end(&self) {
        self.activity.handed.store(0, Ordering::Relaxed);
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn on_write_start(&self) {
        self.activity.handed.store(now_ms(), Ordering::Relaxed);
    }

    #[inline]
    fn on_write_end(&self) {
        self.activity.handed.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn on_upgrade(&self) {
        self.activity.upgraded.store(true, Ordering::Release);
        self.activity.handed.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn close_connection(&self) -> bool {
        self.counters.close_for_overload()
    }
}

/// Hooks connecting `wafi_http::server::h2` directly to [`Activity`] and
/// HTTP/2 flood metrics.
pub(super) struct EdgeH2Hooks {
    pub(super) activity: Arc<Activity>,
    pub(super) counters: EdgeCounters,
}

impl wafi_http::server::h2::H2ServerHooks for EdgeH2Hooks {
    fn on_refused(&self, kind: wafi_http::error::Kind) {
        tracing::debug!(kind = kind.as_str(), version = "HTTP/2", "request refused");
        self.counters.refused(kind);
    }

    #[inline]
    fn on_stream_start(&self) {
        self.activity.active.fetch_add(1, Ordering::AcqRel);
        self.activity.requests.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn on_stream_end(&self) {
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }

    fn on_send_stall(&self, connection: bool) {
        if connection {
            self.counters.send_stall.inc();
        } else {
            self.counters.stream_stall.inc();
        }
    }

    #[inline]
    fn on_h2_flood(&self) {
        self.counters.flooded.inc();
    }

    #[inline]
    fn close_connection(&self) -> bool {
        self.counters.close_for_overload()
    }

    #[inline]
    fn refuse_stream(&self) -> bool {
        let refuse = self.counters.overload.refuse_streams();
        if refuse {
            self.counters.overload.record(Done::RefusedStream);
        }
        refuse
    }

    #[inline]
    fn on_h2_fingerprint(&self, fingerprint: &str) {
        let _ = self.activity.h2_fingerprint.set(Arc::from(fingerprint));
    }
}
