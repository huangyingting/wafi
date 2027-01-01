//! What the listeners' TLS reports: handshakes, ACME issuance, and how long
//! each served certificate still runs: a gauge, and a security event (so an
//! `alert_webhook` alert) when one nears expiry or keeps failing to renew.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ProtocolVersion;
use wafi_common::metrics::{Collector, IntCounter, IntCounterVec, IntGaugeVec, Opts};

use crate::App;
use crate::security::audit::{AuditLog, SecurityEvent};

/// A certificate this long from expiry is reported, or earlier for a
/// short-lived one: with a sixth of its lifetime left, which an ACME
/// certificate never has unless renewal failed.
const WARN_BEFORE: i64 = 14 * 86_400;
/// The certificates are looked at this often, and first this soon after the
/// start (ACME has had time to issue by then).
const LOOK_EVERY: Duration = Duration::from_secs(600);
const FIRST_LOOK: Duration = Duration::from_secs(60);
/// A certificate near expiry is reported again after this long.
const REPEAT_SECS: i64 = 86_400;
/// Certificates reported in one look at most (on-demand names are many).
const REPORTS_PER_LOOK: usize = 32;
/// Failed issuances in a row that make an event, and every how many more.
const FAILURES_FIRST: u32 = 3;
const FAILURES_AGAIN: u32 = 24;

/// A certificate the listeners serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    /// Its first configured name.
    pub name: String,
    /// `files`, `acme` or `on_demand` (whose gauge is the soonest of all:
    /// any client can ask for a name).
    pub source: &'static str,
    pub not_before: i64,
    pub not_after: i64,
}

/// What holds the certificates served.
pub trait Inventory: Send + Sync {
    fn served(&self) -> Vec<Served>;
}

/// Every listener's certificates, for the expiry gauge.
#[derive(Default)]
pub(crate) struct Inventories(Mutex<Vec<Arc<dyn Inventory>>>);

impl Inventory for Inventories {
    fn served(&self) -> Vec<Served> {
        let inventories = self.0.lock().unwrap();
        inventories.iter().flat_map(|i| i.served()).collect()
    }
}

/// Whether a certificate is close enough to expiry to report.
pub(crate) fn near_expiry(not_before: i64, not_after: i64, now: i64) -> bool {
    let lifetime = not_after.saturating_sub(not_before).max(0);
    now >= not_after.saturating_sub(WARN_BEFORE.min(lifetime / 6))
}

/// "expires in 3 days" or "expired 2 days ago".
pub(crate) fn expiry_phrase(not_after: i64, now: i64) -> String {
    let left = not_after.saturating_sub(now);
    let days = left.unsigned_abs() / 86_400;
    let plural = if days == 1 { "" } else { "s" };
    if left > 0 {
        format!("expires in {days} day{plural}")
    } else {
        format!("expired {days} day{plural} ago")
    }
}

fn record(audit: &AuditLog, action: &str, name: &str, detail: String) {
    tracing::warn!(certificate = name, "{detail}");
    audit.record(SecurityEvent {
        ts: wafi_common::util::unix_now(),
        action: action.into(),
        source: "certificate".into(),
        rule: Some(name.into()),
        detail: Some(detail),
        ..Default::default()
    });
}

/// The certificates due a report at `now`, remembered in `reported`.
fn due(served: &[Served], now: i64, reported: &mut HashMap<String, i64>) -> Vec<Served> {
    let mut out = Vec::new();
    let mut near = std::collections::HashSet::new();
    for certificate in served {
        if !near_expiry(certificate.not_before, certificate.not_after, now) {
            continue;
        }
        near.insert(certificate.name.as_str());
        let recently = reported
            .get(&certificate.name)
            .is_some_and(|at| now.saturating_sub(*at) < REPEAT_SECS);
        if !recently && out.len() < REPORTS_PER_LOOK {
            reported.insert(certificate.name.clone(), now);
            out.push(certificate.clone());
        }
    }
    // A renewed certificate is reported again when it nears expiry again.
    reported.retain(|name, _| near.contains(name.as_str()));
    out
}

/// The expiry gauge, computed when scraped.
struct Expiry {
    gauges: IntGaugeVec,
    inventory: Arc<dyn Inventory>,
    rendering: Mutex<()>,
}

impl Collector for Expiry {
    fn name(&self) -> &str {
        Collector::name(&self.gauges)
    }

    fn render(&self, name: &str, out: &mut String) {
        let _turn = self.rendering.lock().unwrap();
        let now = wafi_common::util::unix_now() as i64;
        let mut soonest: BTreeMap<(String, &'static str), i64> = BTreeMap::new();
        for certificate in self.inventory.served() {
            let label = match certificate.source {
                "on_demand" => String::new(),
                _ => certificate.name,
            };
            let left = certificate.not_after.saturating_sub(now);
            soonest
                .entry((label, certificate.source))
                .and_modify(|known| *known = (*known).min(left))
                .or_insert(left);
        }
        self.gauges.reset();
        for ((certificate, source), left) in soonest {
            self.gauges
                .with_label_values(&[certificate.as_str(), source])
                .set(left);
        }
        self.gauges.render(name, out);
    }
}

/// The gauge of seconds to expiry of `inventory`'s certificates.
pub(crate) fn expiry_gauge(inventory: Arc<dyn Inventory>) -> Box<dyn Collector> {
    let gauges = IntGaugeVec::new(
        Opts::new(
            "tls_certificate_expiry_seconds",
            "Seconds until a served certificate expires (negative: expired)",
        ),
        &["name", "source"],
    )
    .expect("a valid metric");
    Box::new(Expiry {
        gauges,
        inventory,
        rendering: Mutex::new(()),
    })
}

/// Show `inventory`'s certificates in the expiry gauge and report those near
/// expiry.
pub(crate) fn watch(app: &App, inventory: Arc<dyn Inventory>) {
    app.metrics
        .certificates
        .0
        .lock()
        .unwrap()
        .push(inventory.clone());
    let audit = app.security.audit.clone();
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        let mut reported = HashMap::new();
        tokio::time::sleep(FIRST_LOOK).await;
        loop {
            let now = wafi_common::util::unix_now() as i64;
            for certificate in due(&inventory.served(), now, &mut reported) {
                let detail = format!(
                    "certificate for {} ({}) {}",
                    certificate.name,
                    certificate.source,
                    expiry_phrase(certificate.not_after, now)
                );
                record(&audit, "expiring", &certificate.name, detail);
            }
            tokio::time::sleep(LOOK_EVERY).await;
        }
    });
}

/// Where the ACME manager reports what it issued and could not.
pub(crate) struct AcmeReport {
    audit: AuditLog,
    issued: IntCounter,
    failed: IntCounter,
}

impl AcmeReport {
    pub(crate) fn new(audit: AuditLog, outcomes: &IntCounterVec) -> Self {
        Self {
            audit,
            issued: outcomes.with_label_values(&["issued"]),
            failed: outcomes.with_label_values(&["failed"]),
        }
    }

    pub(crate) fn issuance(&self, ok: bool) {
        if ok {
            self.issued.inc();
        } else {
            self.failed.inc();
        }
    }

    /// `name`'s certificate failed to be issued `times` in a row.
    pub(crate) fn keeps_failing(&self, name: &str, times: u32) {
        if times == FAILURES_FIRST || times.is_multiple_of(FAILURES_AGAIN) {
            let detail = format!(
                "certificate for {name} failed to be issued {times} times in a row (the log says why)"
            );
            record(&self.audit, "renewal_failed", name, detail);
        }
    }
}

/// One listener's handshake counters.
#[derive(Clone)]
pub(crate) struct Handshakes {
    /// By version (1.2, 1.3), then resumed (no, yes, unknown).
    ok: [[IntCounter; 3]; 2],
    failed: IntCounter,
    timed_out: IntCounter,
    refused: IntCounter,
}

impl Handshakes {
    pub(crate) fn new(metrics: &crate::metrics::Metrics, listener: &str) -> Self {
        let vec = &metrics.tls_handshakes;
        let child = |result: &str, version: &str, resumed: &str| {
            vec.with_label_values(&[listener, result, version, resumed])
        };
        let resumed =
            |version| ["no", "yes", "unknown"].map(|resumed| child("ok", version, resumed));
        Self {
            ok: [resumed("1.2"), resumed("1.3")],
            failed: child("failed", "none", "unknown"),
            timed_out: child("timeout", "none", "unknown"),
            refused: child("refused", "none", "unknown"),
        }
    }

    pub(crate) fn ok(&self, version: Option<ProtocolVersion>, resumed: Option<bool>) {
        let version = usize::from(version != Some(ProtocolVersion::TLSv1_2));
        self.ok[version][resumed.map_or(2, usize::from)].inc();
    }

    /// A handshake rustls completed.
    pub(crate) fn completed(&self, tls: &rustls::CommonState) {
        let resumed = tls.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        self.ok(tls.protocol_version(), Some(resumed));
    }

    pub(crate) fn failed(&self) {
        self.failed.inc();
    }

    /// A handshake that ended with `error`: refused by policy (a banned
    /// fingerprint), or failed.
    pub(crate) fn error(&self, error: &io::Error) {
        match error.kind() {
            io::ErrorKind::PermissionDenied => self.refused.inc(),
            _ => self.failed(),
        }
    }

    pub(crate) fn timed_out(&self) {
        self.timed_out.inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn served(name: &str, source: &'static str, lifetime: i64, left: i64, now: i64) -> Served {
        Served {
            name: name.into(),
            source,
            not_before: now + left - lifetime,
            not_after: now + left,
        }
    }

    #[test]
    fn near_expiry_is_two_weeks_or_a_sixth_of_a_short_life() {
        let now = 1_000_000_000;
        let near = |lifetime, left| near_expiry(now + left - lifetime, now + left, now);
        assert!(!near(90 * DAY, 15 * DAY));
        assert!(near(90 * DAY, 14 * DAY));
        assert!(near(365 * DAY, 13 * DAY));
        // A 6-day certificate is not near expiry all its life.
        assert!(!near(6 * DAY, 2 * DAY));
        assert!(near(6 * DAY, DAY));
        assert!(near(90 * DAY, -DAY));
        assert_eq!(expiry_phrase(now + DAY + 5, now), "expires in 1 day");
        assert_eq!(expiry_phrase(now - 2 * DAY, now), "expired 2 days ago");
    }

    #[test]
    fn a_certificate_is_reported_once_a_day_and_anew_after_renewal() {
        let now = 1_000_000_000;
        let mut reported = HashMap::new();
        let old = [
            served("a", "files", 90 * DAY, DAY, now),
            served("b", "acme", 90 * DAY, 60 * DAY, now),
        ];
        let names = |served: Vec<Served>| served.into_iter().map(|s| s.name).collect::<Vec<_>>();
        assert_eq!(names(due(&old, now, &mut reported)), ["a"]);
        assert!(due(&old, now + 600, &mut reported).is_empty());
        assert_eq!(names(due(&old, now + DAY, &mut reported)), ["a"]);
        let renewed = [served("a", "files", 90 * DAY, 60 * DAY, now)];
        assert!(due(&renewed, now + DAY, &mut reported).is_empty());
        assert_eq!(names(due(&old, now + DAY + 1, &mut reported)), ["a"]);
        let many: Vec<_> = (0..100)
            .map(|i| served(&format!("n{i}"), "on_demand", 90 * DAY, DAY, now))
            .collect();
        assert_eq!(due(&many, now, &mut HashMap::new()).len(), REPORTS_PER_LOOK);
    }

    struct Fixed(Vec<Served>);

    impl Inventory for Fixed {
        fn served(&self) -> Vec<Served> {
            self.0.clone()
        }
    }

    #[test]
    fn the_gauge_has_a_series_a_certificate_and_one_for_all_on_demand() {
        let now = wafi_common::util::unix_now() as i64;
        let expiry = Expiry {
            gauges: IntGaugeVec::new(Opts::new("expiry", "help"), &["name", "source"]).unwrap(),
            inventory: Arc::new(Fixed(vec![
                served("a.example.com", "files", 90 * DAY, 30 * DAY, now),
                served("one.example.net", "on_demand", 90 * DAY, 50 * DAY, now),
                served("two.example.net", "on_demand", 90 * DAY, 2 * DAY, now),
            ])),
            rendering: Mutex::new(()),
        };
        let mut out = String::new();
        expiry.render("expiry", &mut out);
        let value = |labels: &str| -> i64 {
            let line = out.lines().find(|l| l.contains(labels)).expect(labels);
            line.rsplit(' ').next().unwrap().parse().unwrap()
        };
        let near = |value: i64, want: i64| (want - 5..=want).contains(&value);
        assert!(near(
            value(r#"name="a.example.com",source="files""#),
            30 * DAY
        ));
        assert!(near(value(r#"name="",source="on_demand""#), 2 * DAY));
        assert!(!out.contains("one.example.net"), "{out}");
    }

    #[test]
    fn a_renewal_that_keeps_failing_is_reported_now_and_then() {
        let audit = AuditLog::disabled(IntCounter::new("dropped", "help").unwrap());
        let outcomes = IntCounterVec::new(Opts::new("issuance", "help"), &["result"]).unwrap();
        let report = AcmeReport::new(audit.clone(), &outcomes);
        for times in 1..=48 {
            report.issuance(false);
            report.keeps_failing("a.example.com", times);
        }
        report.issuance(true);
        let events = audit.recent(100, |e| e.source == "certificate");
        let details: Vec<_> = events.iter().filter_map(|e| e.detail.as_deref()).collect();
        assert_eq!(events.len(), 3, "{details:?}");
        assert!(events.iter().all(|e| e.action == "renewal_failed"));
        assert_eq!(events[0].rule.as_deref(), Some("a.example.com"));
        assert_eq!(outcomes.with_label_values(&["failed"]).get(), 48);
        assert_eq!(outcomes.with_label_values(&["issued"]).get(), 1);
    }
}
