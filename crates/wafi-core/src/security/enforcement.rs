//! Bans, escalation, reputation signals and what they enforce.

use super::Client;
use super::Decision;
use super::Denial;
use super::Security;
use super::audit::SecurityEvent;
use super::challenge;
use super::ipset;
use super::is_browser_navigation;
use super::policy::Policy;
use super::reputation;
use super::shared;
use super::state;
use crate::ratelimit::Rate;
use std::net::IpAddr;
use wafi_http_types::HeaderMap;

impl Security {
    /// Ban a client for a policy reason (a rule, automatic bans, the
    /// reputation ladder), then see whether its network has had enough.
    pub async fn ban(&self, ip: IpAddr, secs: u64, reason: &str) -> state::Ban {
        let ban = self.state.ban(ip, secs, reason).await;
        let source = reason.split(':').next().unwrap_or("policy");
        self.metrics
            .enforcement
            .with_label_values(&["ban", source])
            .inc();
        Box::pin(self.escalate(ip)).await;
        ban
    }

    /// Whether a network holds a trusted proxy (never banned as a whole).
    pub(super) fn protects(&self, net: wafi_common::cidr::IpNet) -> bool {
        self.client_ip
            .trusted
            .to_cidrs()
            .iter()
            .any(|t| net.contains(t) || t.contains(&net))
    }

    /// Bans spreading over a network or an autonomous system
    /// (`[reputation.escalation]`).
    pub(super) async fn escalate(&self, ip: IpAddr) {
        let policy = self.policy.load_full();
        let Some(esc) = policy
            .reputation
            .as_ref()
            .and_then(|r| r.escalation.as_ref())
        else {
            return;
        };
        let ip = ip.to_canonical();
        if esc.bans_per_prefix > 0 {
            let len = if ip.is_ipv4() {
                esc.prefix_v4
            } else {
                esc.prefix_v6
            };
            if let Ok(net) = wafi_common::cidr::IpNet::new(ip, len).map(|n| n.trunc())
                && !self.state.net_banned(net)
                && !self.protects(net)
            {
                let hit = self.state.hit(&format!("esc|{net}"), esc.window_secs).await;
                if hit.count >= esc.bans_per_prefix {
                    let reason = format!("escalation:{} bans in {net}", hit.count);
                    self.state.ban_net(net, esc.prefix_ban_secs, &reason).await;
                    self.metrics
                        .enforcement
                        .with_label_values(&["net_ban", "escalation"])
                        .inc();
                    tracing::warn!(%net, secs = esc.prefix_ban_secs, "network banned after repeated bans");
                    self.audit.record(SecurityEvent {
                        ts: wafi_common::util::unix_now(),
                        action: "ban".into(),
                        source: "escalation".into(),
                        client_ip: net.to_string(),
                        detail: Some(reason),
                        ..Default::default()
                    });
                }
            }
        }
        if esc.bans_per_asn > 0
            && let Some(asn) = policy.geo.lookup(ip).asn
            && self.state.asn_flag(asn).is_none()
        {
            let hit = self
                .state
                .hit(&format!("esc-asn|{asn}"), esc.window_secs)
                .await;
            if hit.count >= esc.bans_per_asn {
                let now = state::now();
                let reason = format!("escalation:{} bans in AS{asn}", hit.count);
                self.state
                    .flag_asn(state::AsnFlag {
                        asn,
                        until: now + esc.asn_secs,
                        created: now,
                        reason: reason.clone(),
                        action: esc.asn_action,
                        requests_per_minute: esc.asn_requests_per_minute,
                    })
                    .await;
                self.metrics
                    .enforcement
                    .with_label_values(&["asn_flag", "escalation"])
                    .inc();
                tracing::warn!(
                    asn,
                    secs = esc.asn_secs,
                    "network (AS) flagged after repeated bans"
                );
                self.audit.record(SecurityEvent {
                    ts: wafi_common::util::unix_now(),
                    action: "flag".into(),
                    source: "escalation".into(),
                    asn: Some(asn),
                    detail: Some(reason),
                    ..Default::default()
                });
            }
        }
    }

    /// Record a reputation signal for a client; when its score reaches a
    /// new step of the ladder, apply it. Boxed: it may go to Redis.
    pub fn signal<'a>(
        &'a self,
        ip: IpAddr,
        signal: &'a str,
    ) -> wafi_common::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            let points = match &self.policy.load().reputation {
                Some(rep) => rep.points(signal),
                None => return,
            };
            self.signal_points(ip, signal, points).await;
        })
    }

    /// [`signal`](Self::signal) with its points given (behaviour
    /// detectors carry theirs).
    pub fn signal_points<'a>(
        &'a self,
        ip: IpAddr,
        signal: &'a str,
        points: f64,
    ) -> wafi_common::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            let policy = self.policy.load_full();
            let Some(rep) = &policy.reputation else {
                return;
            };
            if points <= 0.0 || self.client_ip.is_trusted(ip) || self.state.banned(ip).is_some() {
                return;
            }
            self.metrics.signals.with_label_values(&[signal]).inc();
            let half = rep.half_life_ms();
            let (mut before, mut after) = self.reputation.add(ip, signal, points, half);
            if let Some(shared) = &self.state.shared {
                let now = reputation::now_ms();
                if let Some(value) = shared::attempt(
                    shared,
                    "reputation",
                    shared.add_score(ipset::client_key(ip), points, now, half),
                )
                .await
                {
                    self.reputation.set(ip, value, now);
                    (before, after) = (value - points, value);
                }
            }
            let reached = rep.step(after);
            if reached.is_none() || reached == rep.step(before) {
                return;
            }
            let step = reached.expect("checked").clone();
            self.apply_step(ip, &step, after).await;
        })
    }

    /// A client reached a step of the ladder.
    pub(super) async fn apply_step(&self, ip: IpAddr, step: &reputation::Step, score: f64) {
        let reason = format!("reputation:score {score:.0}");
        let action = match step.action {
            reputation::StepAction::Challenge => "challenge",
            reputation::StepAction::RateLimit => "rate_limit",
            reputation::StepAction::Throttle => "throttle",
            reputation::StepAction::Ban => "ban",
        };
        tracing::warn!(%ip, score, action, "client reached a reputation step");
        match step.action {
            reputation::StepAction::Ban => {
                self.ban(ip, step.secs, &reason).await;
            }
            reputation::StepAction::Throttle => {
                self.state
                    .throttle(
                        ip,
                        step.secs,
                        step.connections_per_second,
                        step.requests_per_second,
                        &reason,
                    )
                    .await;
                self.metrics
                    .enforcement
                    .with_label_values(&["throttle", "reputation"])
                    .inc();
            }
            // Applied to requests from the score (`enforce`); other
            // instances learn the score.
            _ => {
                if let Some(shared) = &self.state.shared {
                    shared::attempt(
                        shared,
                        "reputation",
                        shared.announce_score(ipset::client_key(ip), score, reputation::now_ms()),
                    )
                    .await;
                }
            }
        }
        self.audit.record(SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: action.into(),
            source: "reputation".into(),
            client_ip: ip.to_string(),
            detail: Some(reason),
            ..Default::default()
        });
    }

    pub(super) fn enforced(&self, action: &'static str, source: &'static str) {
        self.metrics
            .enforcement
            .with_label_values(&[action, source])
            .inc();
    }

    pub(super) fn limited(&self, source: &'static str, rule: String, retry_after: u64) -> Decision {
        self.enforced("rate_limit", source);
        self.deny(Denial {
            status: 429,
            source,
            rule: Some(rule),
            action: "rate_limit",
            retry_after: Some(retry_after),
        })
    }

    pub(super) fn challenged(&self, source: &'static str) -> Decision {
        self.enforced("challenge", source);
        self.metrics
            .decisions
            .with_label_values(&[source, "challenge"])
            .inc();
        Decision::Challenge {
            rule: source.to_string(),
        }
    }

    /// What enforcement says of a request the rules let pass: a throttled
    /// client's per-second budget, a flagged network, the under-attack
    /// mode, the client's step on the reputation ladder.
    pub fn enforce(&self, client: &Client<'_>) -> Option<Decision> {
        let policy = self.policy.load();
        self.enforce_inner(
            client.site,
            client.ip,
            client.asn,
            client.headers,
            Some(client.browser),
            &policy,
        )
    }

    /// Hot-path variant of [`enforce`](Self::enforce) that reuses an already
    /// loaded [`Policy`] and defers `is_browser_navigation` header lookups
    /// until dynamic enforcement is actually active.
    pub fn enforce_with_policy(
        &self,
        site: &str,
        ip: IpAddr,
        asn: Option<u32>,
        headers: &HeaderMap,
        policy: &Policy,
    ) -> Option<Decision> {
        self.enforce_inner(site, ip, asn, headers, None, policy)
    }

    pub(super) fn enforce_inner(
        &self,
        site: &str,
        ip: IpAddr,
        asn: Option<u32>,
        headers: &HeaderMap,
        browser: Option<bool>,
        policy: &Policy,
    ) -> Option<Decision> {
        let has_throttles = self.state.has_throttles();
        let has_asn = asn.is_some() && self.state.has_asn_flags();
        let has_ua = self.state.has_under_attack();
        if !has_throttles && !has_asn && !has_ua && policy.reputation.is_none() {
            return None;
        }
        if self.client_ip.is_trusted(ip) {
            return None;
        }
        let key = ipset::client_key(ip);
        if has_throttles && let Some(throttle) = self.state.throttled(ip) {
            let rate = Rate::new(u64::from(throttle.requests_per_second), 1);
            if let Err(retry_after) = self.state.take_local(&format!("thr|{key}"), rate) {
                return Some(self.limited("throttle", throttle.reason, retry_after));
            }
        }
        let is_browser = || browser.unwrap_or_else(|| is_browser_navigation(headers));
        let cleared = || {
            challenge::cookie_value(headers).is_some_and(|cookie| {
                let ua = headers
                    .get(wafi_http_types::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                self.challenger.cleared(cookie, site, ip, ua, state::now())
            })
        };
        if has_asn
            && let Some(asn) = asn
            && let Some(flag) = self.state.asn_flag(asn)
        {
            let challenge = flag.action == state::FlagAction::Challenge;
            if !(challenge && cleared()) {
                if challenge && is_browser() {
                    return Some(self.challenged("asn"));
                }
                let rate = Rate::new(u64::from(flag.requests_per_minute), 60);
                if let Err(retry_after) = self.state.take_local(&format!("asn|{key}"), rate) {
                    return Some(self.limited("asn", flag.reason, retry_after));
                }
            }
        }
        if has_ua && self.state.under_attack().is_some() && !cleared() {
            if is_browser() {
                return Some(self.challenged("under_attack"));
            }
            let rate = Rate::new(u64::from(policy.under_attack.api_requests_per_minute), 60);
            if let Err(retry_after) = self.state.take_local(&format!("ua|{key}"), rate) {
                return Some(self.limited("under_attack", "under attack".into(), retry_after));
            }
        }
        let rep = policy.reputation.as_ref()?;
        let mut score = self.reputation.current(ip, rep.half_life_ms());
        // A client first seen in a seeded list (threat intelligence) starts
        // with its points.
        if score == 0.0 && !rep.seed_ip_sets.is_empty() {
            for (name, points) in &rep.seed_ip_sets {
                if policy.ip_sets.get(name).is_some_and(|set| set.contains(ip)) {
                    let seed = format!("seed:{name}");
                    score = self
                        .reputation
                        .add(ip, &seed, *points, rep.half_life_ms())
                        .1;
                    break;
                }
            }
        }
        let step = rep.step(score)?;
        let rate_limit = |rpm: u32| {
            let rate = Rate::new(u64::from(rpm), 60);
            self.state
                .take_local(&format!("rep|{key}"), rate)
                .err()
                .map(|retry_after| {
                    self.limited("reputation", format!("score {score:.0}"), retry_after)
                })
        };
        match step.action {
            reputation::StepAction::Challenge if cleared() => None,
            reputation::StepAction::Challenge if is_browser() => {
                Some(self.challenged("reputation"))
            }
            reputation::StepAction::Challenge | reputation::StepAction::RateLimit => {
                rate_limit(step.requests_per_minute)
            }
            // Applied when reached (a throttle or a ban, shared); here only
            // if this instance learned the score but not the enforcement.
            reputation::StepAction::Throttle | reputation::StepAction::Ban => {
                rate_limit(step.requests_per_second.saturating_mul(60))
            }
        }
    }

    /// Threat intelligence: the networks of banned clients and of clients
    /// with a high score (never a trusted proxy's), sorted, one each.
    pub fn intel(&self, min_score: f64, include_bans: bool) -> Vec<String> {
        let mut nets: std::collections::BTreeSet<wafi_common::cidr::IpNet> =
            std::collections::BTreeSet::new();
        if include_bans {
            nets.extend(self.state.bans().iter().map(|b| b.network()));
        }
        let half = self
            .policy
            .load()
            .reputation
            .as_ref()
            .map_or(600_000, |r| r.half_life_ms());
        nets.extend(
            self.reputation
                .top(usize::MAX, half)
                .into_iter()
                .take_while(|c| c.score + 0.01 >= min_score)
                .map(|c| state::client_net(c.client)),
        );
        nets.into_iter()
            .filter(|net| !self.protects(*net))
            .map(|net| net.to_string())
            .collect()
    }
}
