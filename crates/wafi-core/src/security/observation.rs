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

    /// Tell the instances sharing Redis that `actor` visited the
    /// prerequisite operation `op` (`x-wafi-requires`).
    pub(crate) fn share_visit(
        &self,
        site: &str,
        actor: &crate::api::ActorIdentity,
        op: u16,
        ttl: u64,
    ) {
        let Some(shared) = self.state.shared.clone() else {
            return;
        };
        let key = sequence_key(site, actor);
        tokio::spawn(async move {
            let op = op.to_string();
            shared::attempt(
                &shared,
                "sequence_add",
                shared.add_members(&key, &[&op], ttl),
            )
            .await;
        });
    }

    /// Whether other instances saw `actor` visit every one of `ops`.
    pub(crate) async fn visited_elsewhere(
        &self,
        site: &str,
        actor: &crate::api::ActorIdentity,
        ops: &[u16],
    ) -> bool {
        let Some(shared) = &self.state.shared else {
            return false;
        };
        let key = sequence_key(site, actor);
        let ops: Vec<String> = ops.iter().map(ToString::to_string).collect();
        let ops: Vec<&str> = ops.iter().map(String::as_str).collect();
        shared::attempt(shared, "sequence_has", shared.has_members(&key, &ops))
            .await
            .unwrap_or(false)
    }

    /// Tell the instances sharing Redis what object IDs `actor` was given
    /// (provenance), as the filter's bits.
    pub(crate) fn share_issued(
        &self,
        site: &str,
        actor: &crate::api::ActorIdentity,
        bits: Vec<u16>,
        ttl: u64,
    ) {
        let Some(shared) = self.state.shared.clone() else {
            return;
        };
        if bits.is_empty() {
            return;
        }
        let key = provenance_key(site, actor);
        tokio::spawn(async move {
            shared::attempt(&shared, "provenance_set", shared.set_bits(&key, &bits, ttl)).await;
        });
    }

    /// Before a request is forwarded: the object IDs it names that this
    /// instance did not issue its client may have been issued by another.
    pub(crate) async fn consult_provenance(
        &self,
        site: &str,
        bola: &crate::api::BolaTracker,
        actor: &crate::api::ActorIdentity,
        access: &mut crate::api::ObjectAccess,
    ) {
        let Some(shared) = &self.state.shared else {
            return;
        };
        let now = state::now();
        if !bola.asks_others(actor, access, now) {
            return;
        }
        let key = provenance_key(site, actor);
        if let Some(Some(bits)) =
            shared::attempt(shared, "provenance_get", shared.bytes(&key)).await
        {
            let issued = crate::api::ProvenanceBloom::from_bit_string(&bits);
            access.unissued = Some(bola.is_unissued_with(actor, access, Some(&issued), now));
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

    /// Record an API contract deviation of the upstream's answer (such as
    /// `AuthPostureRegression` or `WriteOnlyDataExposure`). It is the
    /// application's, so it gives the client no reputation signal.
    pub fn record_api_deviation(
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

/// The Redis key of an actor's visited prerequisites.
fn sequence_key(site: &str, actor: &crate::api::ActorIdentity) -> String {
    format!("seq:{site}:{:016x}", actor.cluster_hash)
}

/// The Redis key of an actor's issued object IDs.
fn provenance_key(site: &str, actor: &crate::api::ActorIdentity) -> String {
    format!("prov:{site}:{:016x}", actor.cluster_hash)
}
