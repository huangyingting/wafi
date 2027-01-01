//! Alerts to a webhook (`[[security.exporters]] kind = "alert_webhook"`).
//! Security events are counted by source, action and site; a count reaching
//! the threshold within the window makes one alert. Under-attack changes,
//! volumetric attacks, failed policy reloads, virtual-patch matches and
//! certificates near expiry or failing to renew are alerted at once. An alert
//! is not repeated within its cooldown, and alerts per minute are capped;
//! urgent ones held back are sent later, others are counted in the next alert.
//! An alert carries counts, client addresses, rule ids and request ids, never
//! paths, queries or headers. It is signed:
//! `x-wafi-signature: sha256=<hex of HMAC-SHA256(key, timestamp "." body)>`
//! with `x-wafi-timestamp` in Unix seconds.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use aws_lc_rs::hmac;
use tokio::sync::mpsc;
use wafi_common::json;
use wafi_common::json::Value;

use super::audit::SecurityEvent;

/// Alerts waiting to be delivered.
const OUTBOX: usize = 64;
/// Distinct aggregation keys; past them events are counted together.
const MAX_KEYS: usize = 1024;
const MAX_CLIENTS: usize = 256;
const MAX_RULES: usize = 32;
/// WAF rules of one event counted.
const RULES_PER_EVENT: usize = 8;
const SAMPLES: usize = 5;
const TOP: usize = 5;
const MIN_SECRET: usize = 16;
const ATTEMPTS: u32 = 3;
/// The ids of virtual patches written in SecLang.
const PATCH_RULES: std::ops::RangeInclusive<u64> = 9_100_000..=9_999_999;

/// How events become alerts.
#[derive(Clone, Debug)]
pub struct AlertOptions {
    /// Actions counted toward `threshold`.
    pub actions: Vec<String>,
    pub threshold: u64,
    pub window: Duration,
    pub cooldown: Duration,
    pub max_per_minute: u32,
}

impl AlertOptions {
    /// The options from the exporter's settings, defaults filled in.
    pub fn new(
        actions: Option<&[String]>,
        threshold: Option<u64>,
        window_secs: Option<u64>,
        cooldown_secs: Option<u64>,
        max_per_minute: Option<u32>,
    ) -> anyhow::Result<Self> {
        let threshold = threshold.unwrap_or(50);
        anyhow::ensure!(
            threshold >= 1,
            "alert_webhook: threshold must be at least 1"
        );
        let window_secs = window_secs.unwrap_or(60);
        anyhow::ensure!(
            (1..=3600).contains(&window_secs),
            "alert_webhook: window_secs must be 1 to 3600"
        );
        let cooldown_secs = cooldown_secs.unwrap_or(300);
        anyhow::ensure!(
            cooldown_secs <= 86_400,
            "alert_webhook: cooldown_secs must be at most 86400"
        );
        let max_per_minute = max_per_minute.unwrap_or(10);
        anyhow::ensure!(
            (1..=600).contains(&max_per_minute),
            "alert_webhook: max_per_minute must be 1 to 600"
        );
        Ok(Self {
            actions: actions.map_or_else(
                || ["block", "ban", "rate_limit"].map(String::from).to_vec(),
                <[String]>::to_vec,
            ),
            threshold,
            window: Duration::from_secs(window_secs),
            cooldown: Duration::from_secs(cooldown_secs),
            max_per_minute,
        })
    }
}

/// The signing key in `file`.
pub(crate) fn signing_key(file: &Path) -> anyhow::Result<hmac::Key> {
    let secret = wafi_common::util::read_secret(file)
        .with_context(|| format!("alert_webhook: secret_file {}", file.display()))?;
    anyhow::ensure!(
        secret.len() >= MIN_SECRET,
        "alert_webhook: secret_file must hold at least {MIN_SECRET} bytes"
    );
    Ok(hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()))
}

fn signature(key: &hmac::Key, timestamp: u64, body: &[u8]) -> String {
    let mut context = hmac::Context::with_key(key);
    context.update(format!("{timestamp}.").as_bytes());
    context.update(body);
    let mut out = String::from("sha256=");
    for byte in context.sign().as_ref() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    kind: &'static str,
    source: String,
    action: String,
    site: Option<String>,
    /// Virtual patches are told apart.
    rule: Option<String>,
}

struct Bucket {
    /// When the current window opened.
    since: Instant,
    /// The last event counted.
    seen: Instant,
    count: u64,
    first_ts: f64,
    last_ts: f64,
    clients: HashMap<String, u64>,
    /// Events of clients past `MAX_CLIENTS`.
    other_clients: u64,
    rules: HashMap<String, u64>,
    requests: Vec<String>,
    detail: Option<String>,
    /// Events of alerts held back by the cooldown or the rate limit.
    suppressed: u64,
    sent: Option<Instant>,
    /// An urgent alert waiting for the rate limit.
    limited: bool,
}

impl Bucket {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            seen: now,
            count: 0,
            first_ts: 0.0,
            last_ts: 0.0,
            clients: HashMap::new(),
            other_clients: 0,
            rules: HashMap::new(),
            requests: Vec::new(),
            detail: None,
            suppressed: 0,
            sent: None,
            limited: false,
        }
    }

    fn reset(&mut self) {
        self.count = 0;
        self.clients.clear();
        self.other_clients = 0;
        self.rules.clear();
        self.requests.clear();
        self.detail = None;
    }
}

fn patch_rule(id: &str) -> bool {
    id.parse::<u64>().is_ok_and(|n| PATCH_RULES.contains(&n))
}

/// What an event counts toward, if anything.
fn key_of(options: &AlertOptions, event: &SecurityEvent) -> Option<Key> {
    let key = |kind, rule: Option<String>| {
        Some(Key {
            kind,
            source: event.source.clone(),
            action: event.action.clone(),
            site: event.site.clone(),
            rule,
        })
    };
    match event.source.as_str() {
        "under_attack" => return key("under_attack", None),
        "volumetric_suspected" => return key("volumetric", None),
        "policy_reload" if event.action == "error" => return key("policy_reload_failed", None),
        "certificate" => return key("certificate", event.rule.clone()),
        "patch" => return key("virtual_patch", event.rule.clone()),
        _ => {}
    }
    if let Some(id) = event.waf_rules.iter().find(|id| patch_rule(id)) {
        return key("virtual_patch", Some(id.clone()));
    }
    if options.actions.contains(&event.action) {
        return key("events", None);
    }
    None
}

fn count(map: &mut HashMap<String, u64>, name: &str, cap: usize) -> bool {
    if let Some(n) = map.get_mut(name) {
        *n += 1;
    } else if map.len() < cap {
        map.insert(name.to_string(), 1);
    } else {
        return false;
    }
    true
}

fn top(map: &HashMap<String, u64>, field: &str) -> Value {
    let mut entries: Vec<(&String, &u64)> = map.iter().collect();
    entries.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    Value::Array(
        entries
            .into_iter()
            .take(TOP)
            .map(|(name, n)| {
                let mut entry = json!({"events": *n});
                entry[field] = Value::String(name.clone());
                entry
            })
            .collect(),
    )
}

/// Events counted into alerts.
pub(crate) struct Aggregator {
    options: AlertOptions,
    gateway: String,
    buckets: HashMap<Key, Bucket>,
    /// When the alerts of the last minute were made.
    recent: VecDeque<Instant>,
}

/// An alert to deliver, or one the rate limit held back.
pub(crate) enum Due {
    Alert(Vec<u8>),
    RateLimited,
}

impl Aggregator {
    pub(crate) fn new(options: AlertOptions, gateway: String) -> Self {
        Self {
            options,
            gateway,
            buckets: HashMap::new(),
            recent: VecDeque::new(),
        }
    }

    pub(crate) fn add(&mut self, event: &SecurityEvent, now: Instant) {
        let Some(mut key) = key_of(&self.options, event) else {
            return;
        };
        if self.buckets.len() >= MAX_KEYS && !self.buckets.contains_key(&key) {
            key = Key {
                kind: key.kind,
                source: "other".into(),
                action: "other".into(),
                site: None,
                rule: None,
            };
        }
        let kind = key.kind;
        let bucket = self.buckets.entry(key).or_insert_with(|| Bucket::new(now));
        if bucket.count == 0 {
            bucket.since = now;
            bucket.first_ts = event.ts;
        }
        bucket.seen = now;
        bucket.last_ts = event.ts;
        bucket.count += 1;
        if !event.client_ip.is_empty() && !count(&mut bucket.clients, &event.client_ip, MAX_CLIENTS)
        {
            bucket.other_clients += 1;
        }
        for rule in event
            .rule
            .iter()
            .chain(event.waf_rules.iter().take(RULES_PER_EVENT))
        {
            count(&mut bucket.rules, rule, MAX_RULES);
        }
        if bucket.requests.len() < SAMPLES && !event.request_id.is_empty() {
            bucket.requests.push(event.request_id.clone());
        }
        // The gateway's or an operator's own words; other events' details
        // may quote requests.
        if matches!(kind, "under_attack" | "volumetric" | "certificate") {
            bucket.detail.clone_from(&event.detail);
        }
    }

    /// The alerts to deliver now.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<Due> {
        while self
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.recent.pop_front();
        }
        let mut out = Vec::new();
        let options = &self.options;
        let mut buckets: Vec<(&Key, &mut Bucket)> = self.buckets.iter_mut().collect();
        // The rate limit's slots go to urgent alerts first.
        buckets.sort_by_key(|(key, _)| key.kind == "events");
        for (key, bucket) in buckets {
            if bucket.count == 0 {
                continue;
            }
            let urgent = key.kind != "events";
            if !urgent {
                if now.duration_since(bucket.since) < options.window {
                    continue;
                }
                if bucket.count < options.threshold {
                    bucket.reset();
                    continue;
                }
            }
            let cooling = bucket
                .sent
                .is_some_and(|t| now.duration_since(t) < options.cooldown);
            if cooling || self.recent.len() >= options.max_per_minute as usize {
                // An urgent alert stays pending; a window's count is noted.
                if !cooling && !(urgent && bucket.limited) {
                    out.push(Due::RateLimited);
                    bucket.limited = urgent;
                }
                if !urgent {
                    bucket.suppressed += bucket.count;
                    bucket.reset();
                }
                continue;
            }
            let mut alert = json!({
                "type": "wafi.alert",
                "id": format!("{:016x}", wafi_common::rand::u64(..)),
                "kind": key.kind,
                "gateway": self.gateway.clone(),
                "source": key.source.clone(),
                "action": key.action.clone(),
                "site": key.site.clone(),
                "events": bucket.count,
                "suppressed_events": bucket.suppressed,
                "first_seen": bucket.first_ts,
                "last_seen": bucket.last_ts,
                "distinct_clients": bucket.clients.len(),
                "events_of_other_clients": bucket.other_clients,
                "top_clients": top(&bucket.clients, "ip"),
                "top_rules": top(&bucket.rules, "rule"),
                "request_ids": bucket.requests.clone(),
            });
            if !urgent {
                alert["window_secs"] = json!(options.window.as_secs());
            }
            if let Some(detail) = &bucket.detail {
                alert["detail"] = Value::String(detail.clone());
            }
            out.push(Due::Alert(
                wafi_common::json::to_vec(&alert).unwrap_or_default(),
            ));
            self.recent.push_back(now);
            bucket.sent = Some(now);
            bucket.suppressed = 0;
            bucket.limited = false;
            bucket.reset();
        }
        let idle = self.options.window.max(self.options.cooldown) * 2;
        self.buckets
            .retain(|_, b| b.count > 0 || now.duration_since(b.seen) < idle);
        out
    }
}

/// Delivers alerts to one webhook.
pub(crate) struct Webhook {
    pub name: String,
    pub url: String,
    pub key: hmac::Key,
    pub client: wafi_http::client::Client,
    pub sent: wafi_common::metrics::IntCounterVec,
}

impl Webhook {
    async fn post(&self, body: Vec<u8>) -> anyhow::Result<()> {
        let timestamp = wafi_common::util::unix_now() as u64;
        let response = self
            .client
            .post(self.url.clone())
            .header("content-type", "application/json")
            .header("x-wafi-timestamp", timestamp.to_string())
            .header("x-wafi-signature", signature(&self.key, timestamp, &body))
            .body(body)
            .send()
            .await?;
        anyhow::ensure!(response.status().is_success(), "{}", response.status());
        Ok(())
    }

    fn counted(&self, result: &str) {
        self.sent
            .with_label_values(&[self.name.as_str(), result])
            .inc();
    }

    async fn deliver(self: Arc<Self>, mut rx: mpsc::Receiver<Vec<u8>>) {
        while let Some(body) = rx.recv().await {
            let mut delay = Duration::from_secs(1);
            for attempt in 1..=ATTEMPTS {
                match self.post(body.clone()).await {
                    Ok(()) => {
                        self.counted("ok");
                        break;
                    }
                    Err(e) if attempt == ATTEMPTS => {
                        tracing::warn!(exporter = %self.name, error = %format!("{e:#}"), "alert not delivered; dropping it");
                        self.counted("failed");
                    }
                    Err(_) => {
                        tokio::time::sleep(delay).await;
                        delay *= 4;
                    }
                }
            }
        }
    }

    /// Count the events from `rx` and post their alerts.
    pub(crate) async fn run(
        self,
        mut aggregator: Aggregator,
        mut rx: mpsc::Receiver<Arc<SecurityEvent>>,
    ) {
        let webhook = Arc::new(self);
        let (outbox, alerts) = mpsc::channel(OUTBOX);
        tokio::spawn(webhook.clone().deliver(alerts));
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                next = rx.recv() => match next {
                    Some(event) => aggregator.add(&event, Instant::now()),
                    None => return,
                },
                _ = tick.tick() => for due in aggregator.due(Instant::now()) {
                    match due {
                        Due::Alert(body) => {
                            if outbox.try_send(body).is_err() {
                                webhook.counted("dropped");
                            }
                        }
                        Due::RateLimited => webhook.counted("rate_limited"),
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(source: &str, action: &str, ip: &str) -> SecurityEvent {
        SecurityEvent {
            ts: 100.0,
            request_id: format!("r-{ip}"),
            action: action.into(),
            source: source.into(),
            client_ip: ip.into(),
            site: Some("shop".into()),
            path: "/login".into(),
            query: Some("password=hunter2".into()),
            detail: Some("secret detail".into()),
            ..Default::default()
        }
    }

    fn options(threshold: u64, cooldown: u64, max_per_minute: u32) -> AlertOptions {
        AlertOptions::new(
            None,
            Some(threshold),
            Some(10),
            Some(cooldown),
            Some(max_per_minute),
        )
        .unwrap()
    }

    fn alerts(due: Vec<Due>) -> Vec<Value> {
        due.into_iter()
            .filter_map(|d| match d {
                Due::Alert(body) => Some(wafi_common::json::from_slice(&body).unwrap()),
                Due::RateLimited => None,
            })
            .collect()
    }

    #[test]
    fn a_certificate_event_alerts_at_once_with_its_words() {
        let options = AlertOptions::new(None, None, None, None, None).unwrap();
        let mut aggregator = Aggregator::new(options, "gw".into());
        let start = Instant::now();
        for name in ["a.example.com", "b.example.com"] {
            let mut expiring = event("certificate", "expiring", "");
            expiring.rule = Some(name.into());
            expiring.detail = Some(format!("certificate for {name} (files) expires in 3 days"));
            aggregator.add(&expiring, start);
        }
        let due = aggregator.due(start);
        let mut details: Vec<String> = due
            .iter()
            .filter_map(|d| match d {
                Due::Alert(body) => {
                    let alert: Value = wafi_common::json::from_slice(body).unwrap();
                    assert_eq!(alert["kind"].as_str(), Some("certificate"));
                    alert["detail"].as_str().map(String::from)
                }
                Due::RateLimited => None,
            })
            .collect();
        details.sort();
        assert_eq!(details.len(), 2);
        assert!(details[0].starts_with("certificate for a.example.com"));
    }

    #[test]
    fn a_storm_makes_one_alert_per_window_with_counts_and_no_request_data() {
        let mut agg = Aggregator::new(options(3, 60, 10), "gw1".into());
        let t = Instant::now();
        for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.1"] {
            let mut e = event("waf", "block", ip);
            e.waf_rules = vec!["942100".into()];
            agg.add(&e, t);
        }
        // Not counted: not an alerted action.
        agg.add(&event("waf", "detect", "192.0.2.9"), t);
        assert!(alerts(agg.due(t + Duration::from_secs(5))).is_empty());
        let out = alerts(agg.due(t + Duration::from_secs(11)));
        assert_eq!(out.len(), 1);
        let alert = &out[0];
        assert_eq!(alert["kind"], "events");
        assert_eq!(alert["site"], "shop");
        assert_eq!(alert["events"], 3);
        assert_eq!(alert["top_clients"][0]["ip"], "192.0.2.1");
        assert_eq!(alert["top_clients"][0]["events"], 2);
        assert_eq!(alert["top_rules"][0]["rule"], "942100");
        assert_eq!(alert["gateway"], "gw1");
        let text = wafi_common::json::to_string(alert).unwrap();
        for leaked in ["/login", "hunter2", "secret detail"] {
            assert!(!text.contains(leaked), "{text}");
        }

        // In the cooldown: held, and counted in the next alert after it.
        let t = t + Duration::from_secs(20);
        for _ in 0..3 {
            agg.add(&event("waf", "block", "192.0.2.1"), t);
        }
        assert!(alerts(agg.due(t + Duration::from_secs(11))).is_empty());
        let t = t + Duration::from_secs(60);
        for _ in 0..3 {
            agg.add(&event("waf", "block", "192.0.2.1"), t);
        }
        let out = alerts(agg.due(t + Duration::from_secs(11)));
        assert_eq!(out[0]["suppressed_events"], 3);
    }

    #[test]
    fn under_threshold_counts_are_dropped_with_their_window() {
        let mut agg = Aggregator::new(options(3, 0, 10), "gw".into());
        let t = Instant::now();
        agg.add(&event("waf", "block", "192.0.2.1"), t);
        agg.add(&event("waf", "block", "192.0.2.1"), t);
        assert!(alerts(agg.due(t + Duration::from_secs(10))).is_empty());
        agg.add(
            &event("waf", "block", "192.0.2.1"),
            t + Duration::from_secs(11),
        );
        assert!(alerts(agg.due(t + Duration::from_secs(22))).is_empty());
    }

    #[test]
    fn urgent_events_alert_at_once_and_the_rate_is_capped() {
        let mut agg = Aggregator::new(options(1000, 300, 2), "gw".into());
        let t = Instant::now();
        let mut on = event("under_attack", "on", "");
        on.detail = Some("volumetric: 95% of the link".into());
        agg.add(&on, t);
        let out = alerts(agg.due(t));
        assert_eq!(out[0]["kind"], "under_attack");
        assert_eq!(out[0]["detail"], "volumetric: 95% of the link");

        // Virtual patches: a policy one, and SecLang ids, each its own.
        let mut patch = event("patch", "block", "192.0.2.3");
        patch.rule = Some("cve-1".into());
        agg.add(&patch, t);
        let mut seclang = event("waf", "block", "192.0.2.4");
        seclang.waf_rules = vec!["9100001".into()];
        agg.add(&seclang, t);
        let mut reload = event("policy_reload", "error", "");
        reload.site = None;
        agg.add(&reload, t);
        let due = agg.due(t);
        let limited = due.iter().filter(|d| matches!(d, Due::RateLimited)).count();
        let out = alerts(due);
        assert_eq!((out.len(), limited), (1, 2), "two a minute");
        assert!(
            !wafi_common::json::to_string(&out[0])
                .unwrap()
                .contains("secret detail")
        );
        assert!(agg.due(t).is_empty(), "held back is counted once");
        // Held, not lost.
        let out = alerts(agg.due(t + Duration::from_secs(61)));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn keys_and_clients_are_bounded() {
        let mut agg = Aggregator::new(options(1, 0, 600), "gw".into());
        let t = Instant::now();
        for i in 0..MAX_KEYS + 50 {
            let mut e = event("waf", "block", "192.0.2.1");
            e.site = Some(format!("s{i}"));
            agg.add(&e, t);
        }
        assert!(agg.buckets.len() <= MAX_KEYS + 1);
        let mut agg = Aggregator::new(options(1, 0, 600), "gw".into());
        for i in 0..MAX_CLIENTS + 10 {
            agg.add(&event("waf", "block", &format!("c{i}")), t);
        }
        let out = alerts(agg.due(t + Duration::from_secs(10)));
        assert_eq!(out[0]["distinct_clients"], MAX_CLIENTS);
        assert_eq!(out[0]["events_of_other_clients"], 10);
    }

    #[test]
    fn options_are_bounded_and_signatures_bind_the_time() {
        assert!(AlertOptions::new(None, Some(0), None, None, None).is_err());
        assert!(AlertOptions::new(None, None, Some(0), None, None).is_err());
        assert!(AlertOptions::new(None, None, None, Some(86_401), None).is_err());
        assert!(AlertOptions::new(None, None, None, None, Some(0)).is_err());
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"0123456789abcdef");
        assert_eq!(signature(&key, 7, b"{}").len(), 7 + 64);
        assert_ne!(signature(&key, 7, b"{}"), signature(&key, 8, b"{}"));
    }
}
