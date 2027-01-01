//! What responses and API checks report back: behaviour, BOLA, contract
//! deviations and flagged TLS fingerprints.

use super::Security;
use super::audit::SecurityEvent;
use super::ipset;
use super::shared;
use super::state;
use crate::paths::PathCase;
use crate::ratelimit::Rate;
use std::net::IpAddr;
use std::sync::Arc;

impl Security {
    /// Whether a response to this request counts for a behaviour detector
    /// (checked before spending anything on it).
    pub fn observes(&self, method: &str, path: &str, case: PathCase, status: u16) -> bool {
        self.policy
            .load()
            .behavior
            .iter()
            .any(|d| d.matches(method, path, case, status))
    }

    /// Count a response toward the behaviour detectors it matches; a
    /// detector that fires signals the client's reputation and is audited.
    pub async fn observe(&self, ip: IpAddr, method: &str, path: &str, case: PathCase, status: u16) {
        if self.client_ip.is_trusted(ip) {
            return;
        }
        let policy = self.policy.load_full();
        let key = ipset::client_key(ip);
        for detector in policy
            .behavior
            .iter()
            .filter(|d| d.matches(method, path, case, status))
        {
            let fired = match (detector.threshold, detector.distinct_paths) {
                (Some(threshold), _) => {
                    let hit = self
                        .state
                        .hit(&format!("bh|{}|{key}", detector.name), detector.window_secs)
                        .await;
                    (hit.count >= threshold)
                        .then(|| format!("{} in {}s", hit.count, detector.window_secs))
                }
                (None, Some(limit)) => {
                    // Case variants of one path are one path on a site
                    // that ignores case.
                    let n = self.distinct.add(
                        &detector.name,
                        key,
                        &case.fold(path),
                        detector.window_secs,
                        limit,
                        state::now(),
                    );
                    (n >= limit).then(|| format!("{n} distinct paths in {}s", detector.window_secs))
                }
                (None, None) => None,
            };
            let Some(detail) = fired else { continue };
            // Once per window for a client, however long it stays over.
            let once = Rate::new(1, detector.window_secs);
            if self
                .state
                .take_local(&format!("bh-fired|{}|{key}", detector.name), once)
                .is_err()
            {
                continue;
            }
            tracing::warn!(%ip, detector = %detector.name, %detail, "behaviour detector fired");
            self.metrics
                .enforcement
                .with_label_values(&["detect", "behavior"])
                .inc();
            self.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "detect".into(),
                source: "behavior".into(),
                rule: Some(detector.name.clone()),
                client_ip: ip.to_string(),
                method: method.to_string(),
                path: path.chars().take(200).collect(),
                status,
                detail: Some(detail),
                ..Default::default()
            });
            self.signal_points(ip, &detector.signal, detector.points)
                .await;
        }
    }

    /// Observe one completed API object access for contract-native BOLA / IDOR
    /// tracking (local 64B `MiniHll` + optional Redis HLL cross-instance sync),
    /// auditing alerts and signalling `bola_suspect` on the reputation ladder.
    #[allow(clippy::too_many_arguments)]
    pub async fn observe_bola(
        &self,
        site: &str,
        api: &Arc<crate::api::SiteApi>,
        actor: crate::api::ActorIdentity,
        access: crate::api::ObjectAccess,
        status: u16,
        ip: IpAddr,
        path: &str,
    ) {
        if self.client_ip.is_trusted(ip) {
            return;
        }
        let Some(bola) = &api.bola else {
            return;
        };
        let now = state::now();
        let cluster_distinct = if let Some(shared) = &self.state.shared {
            let rkey = bola.redis_key(site, &actor, &access, now);
            shared::attempt(
                shared,
                "bola_add",
                shared.bola_add(&rkey, access.cluster_id_hash, bola.config.window_secs),
            )
            .await
        } else {
            None
        };
        let Some(alert) = bola.observe(&actor, &access, status, cluster_distinct, now) else {
            return;
        };
        let detail = alert.detail();
        tracing::warn!(%ip, site, %detail, "API BOLA / IDOR detector fired");
        self.metrics
            .enforcement
            .with_label_values(&[alert.mode, "api_bola"])
            .inc();
        self.audit.record(SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: alert.mode.into(),
            source: "api_bola".into(),
            rule: Some(alert.signal.into()),
            client_ip: ip.to_string(),
            site: Some(site.to_string()),
            method: access.method.clone(),
            path: path.chars().take(200).collect(),
            status,
            detail: Some(detail),
            ..Default::default()
        });
        self.signal_points(ip, alert.signal, alert.points).await;
    }

    /// Subscribe to peer-announced API contract update notifications (Redis pub/sub).
    pub fn subscribe_api_contracts(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.api_contract_tx.subscribe()
    }

    /// Record an asynchronous post-response API contract deviation (such as
    /// `AuthPostureRegression` or `WriteOnlyDataExposure`).
    pub async fn record_api_deviation(
        &self,
        site: &str,
        ip: IpAddr,
        method: &str,
        path: &str,
        status: u16,
        dev: crate::api::ContractDeviation,
    ) {
        if self.client_ip.is_trusted(ip) {
            return;
        }
        tracing::warn!(
            %ip,
            site,
            kind = dev.kind.as_str(),
            reason = %dev.reason,
            "API contract post-response deviation"
        );
        self.metrics
            .enforcement
            .with_label_values(&["detect", "api"])
            .inc();
        self.audit.record(SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "detect".into(),
            source: "api".into(),
            rule: Some(dev.kind.as_str().into()),
            client_ip: ip.to_string(),
            site: Some(site.to_string()),
            method: method.to_string(),
            path: path.chars().take(200).collect(),
            status,
            detail: Some(dev.reason),
            ..Default::default()
        });
        self.signal(ip, dev.signal).await;
    }

    /// Whether a TLS client fingerprint is refused before the handshake
    /// (`ja4_deny`, JA4 bans). Refusals are counted, sampled into the audit
    /// log (five a minute per fingerprint) and signalled.
    pub fn refuse_ja4(self: &Arc<Self>, ja4: &str, ip: IpAddr) -> bool {
        let denied =
            self.policy.load().ja4_deny.contains(ja4) || self.state.ja4_banned(ja4).is_some();
        if !denied || self.client_ip.is_trusted(ip) {
            return false;
        }
        self.enforced("ja4_refused", "ja4");
        if self.state.hit_local(&format!("ja4log|{ja4}"), 60).count <= 5 {
            self.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "block".into(),
                source: "ja4".into(),
                client_ip: ip.to_string(),
                ja4: Some(ja4.to_string()),
                ..Default::default()
            });
        }
        let this = self.clone();
        tokio::spawn(async move { this.signal(ip, "ja4_refused").await });
        true
    }
}
