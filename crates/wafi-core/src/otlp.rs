//! Metrics and request logs exported over OTLP/HTTP (JSON), beside the
//! Prometheus endpoint and the request log file. Security events go over
//! OTLP through an `http` exporter with `format = "otlp"`
//! ([`crate::security::export`]).
//!
//! Metrics are read from the same text exposition `/metrics` serves, so the
//! two never differ. Log records wait in a bounded queue and are dropped
//! and counted when the collector is slow or down.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::ensure;
use serde::Deserialize;
use tokio::sync::mpsc;
use wafi_common::json;
use wafi_common::json::{Map, Value};

use crate::reqlog::RequestRecord;

const QUEUE: usize = 16_384;
const BATCH: usize = 512;
const FLUSH_EVERY: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Otlp {
    /// e.g. `http://collector:4318/v1/metrics`.
    pub metrics_endpoint: Option<String>,
    /// e.g. `http://collector:4318/v1/logs`; request log records.
    pub logs_endpoint: Option<String>,
    /// Sent with each export.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_interval")]
    pub metrics_interval_secs: u64,
    #[serde(default = "default_service_name")]
    pub service_name: String,
}

fn default_interval() -> u64 {
    60
}

fn default_service_name() -> String {
    "wafi-gateway".into()
}

impl Otlp {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.metrics_endpoint.is_some() || self.logs_endpoint.is_some(),
            "otlp: metrics_endpoint or logs_endpoint"
        );
        for url in self.metrics_endpoint.iter().chain(&self.logs_endpoint) {
            ensure!(
                url.starts_with("http://") || url.starts_with("https://"),
                "otlp endpoints must be http(s) URLs"
            );
        }
        ensure!(
            (1..=3600).contains(&self.metrics_interval_secs),
            "otlp.metrics_interval_secs: 1 to 3600"
        );
        for (name, value) in &self.headers {
            ensure!(
                wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok()
                    && wafi_http_types::HeaderValue::from_str(value).is_ok(),
                "otlp.headers: {name}"
            );
        }
        Ok(())
    }
}

pub struct Exporter {
    config: Otlp,
    logs: mpsc::Sender<RequestRecord>,
    receiver: Mutex<Option<mpsc::Receiver<RequestRecord>>>,
}

impl Exporter {
    pub fn new(config: &Otlp) -> Arc<Self> {
        let (logs, receiver) = mpsc::channel(QUEUE);
        Arc::new(Self {
            config: config.clone(),
            logs,
            receiver: Mutex::new(Some(receiver)),
        })
    }

    /// Where request records go, when logs are exported.
    pub fn log_sender(&self) -> Option<mpsc::Sender<RequestRecord>> {
        self.config
            .logs_endpoint
            .as_ref()
            .map(|_| self.logs.clone())
    }

    /// Export until the process ends.
    pub fn spawn(self: &Arc<Self>, app: &Arc<crate::App>) {
        let receiver = self
            .receiver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(receiver) = receiver else {
            return;
        };
        if let Some(url) = self.config.logs_endpoint.clone() {
            let this = self.clone();
            let client = app.client.clone();
            let dropped = app.metrics.log_dropped.clone();
            tokio::spawn(async move { this.run_logs(url, client, receiver, dropped).await });
        }
        if let Some(url) = self.config.metrics_endpoint.clone() {
            let this = self.clone();
            let app = Arc::downgrade(app);
            tokio::spawn(async move {
                let start = now_nanos();
                let mut tick =
                    tokio::time::interval(Duration::from_secs(this.config.metrics_interval_secs));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(app) = app.upgrade() else {
                        return;
                    };
                    let families = metrics_from_text(&app.metrics.render(), start, now_nanos());
                    let body = json!({"resourceMetrics": [{
                        "resource": resource(&this.config.service_name),
                        "scopeMetrics": [{"scope": scope(), "metrics": families}],
                    }]});
                    let body = body.to_string().into_bytes();
                    if let Err(e) = this.post(&app.client, &url, body).await {
                        tracing::warn!(error = %e, "OTLP metrics export failed");
                    }
                }
            });
        }
    }

    async fn run_logs(
        &self,
        url: String,
        client: wafi_http::client::Client,
        mut receiver: mpsc::Receiver<RequestRecord>,
        dropped: wafi_common::metrics::IntCounter,
    ) {
        let (prefix, suffix) = logs_envelope(&self.config.service_name);
        let mut batch: Vec<Value> = Vec::with_capacity(BATCH);
        let mut tick = tokio::time::interval(FLUSH_EVERY);
        loop {
            tokio::select! {
                record = receiver.recv() => match record {
                    Some(record) => {
                        batch.push(request_record(&record));
                        if batch.len() < BATCH {
                            continue;
                        }
                    }
                    None => return,
                },
                _ = tick.tick() => {}
            }
            if batch.is_empty() {
                continue;
            }
            let count = batch.len() as u64;
            let records = batch
                .drain(..)
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let body = format!("{prefix}{records}{suffix}").into_bytes();
            if let Err(e) = self.post(&client, &url, body).await {
                tracing::warn!(error = %e, records = count, "OTLP log export failed");
                dropped.inc_by(count);
            }
        }
    }

    async fn post(
        &self,
        client: &wafi_http::client::Client,
        url: &str,
        body: Vec<u8>,
    ) -> anyhow::Result<()> {
        let mut request = client
            .post(url)
            .header("content-type", "application/json")
            .timeout(TIMEOUT);
        for (k, v) in &self.config.headers {
            request = request.header(k, v);
        }
        let status = request.body(body).send().await?.status();
        ensure!(status.is_success(), "{status}");
        Ok(())
    }
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default()
}

fn resource(service: &str) -> Value {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    json!({"attributes": [
        {"key": "service.name", "value": {"stringValue": service}},
        {"key": "host.name", "value": {"stringValue": host.trim()}},
    ]})
}

fn scope() -> Value {
    json!({"name": "wafi-gateway", "version": env!("CARGO_PKG_VERSION")})
}

fn any_value(value: &Value) -> Value {
    match value {
        Value::Bool(b) => json!({"boolValue": b}),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({"intValue": n.to_string()}),
        Value::Number(n) => json!({"doubleValue": n.as_f64()}),
        Value::String(s) => json!({"stringValue": s}),
        other => json!({"stringValue": other.to_string()}),
    }
}

/// One OTLP log record; `fields` become attributes (nulls are left out).
pub(crate) fn log_record(ts: f64, severity: u8, body: &str, fields: &Value) -> Value {
    let nanos = (ts.max(0.0) * 1e9) as u64;
    let attributes: Vec<Value> = fields
        .as_object()
        .into_iter()
        .flat_map(Map::iter)
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| json!({"key": k, "value": any_value(v)}))
        .collect();
    json!({
        "timeUnixNano": nanos.to_string(),
        "severityNumber": severity,
        "body": {"stringValue": body},
        "attributes": attributes,
    })
}

/// What goes around a comma-separated list of log records.
pub(crate) fn logs_envelope(service: &str) -> (String, &'static str) {
    (
        format!(
            "{{\"resourceLogs\":[{{\"resource\":{},\"scopeLogs\":[{{\"scope\":{},\"logRecords\":[",
            resource(service),
            scope()
        ),
        "]}]}]}",
    )
}

fn request_record(record: &RequestRecord) -> Value {
    let fields = wafi_common::json::to_value(record).unwrap_or_default();
    // INFO, or WARN for refusals and server errors.
    let severity = if record.status >= 500 || record.security.is_some() {
        13
    } else {
        9
    };
    let mut entry = log_record(record.ts, severity, "request", &fields);
    if let Some(trace) = &record.trace_id {
        entry["traceId"] = Value::from(trace.as_str());
    }
    entry
}

/// A sample's labels, without `le`.
type Labels = Vec<(String, String)>;

#[derive(Default)]
struct Points {
    order: Vec<Labels>,
    by_labels: HashMap<Labels, Point>,
}

#[derive(Default)]
struct Point {
    value: String,
    buckets: Vec<(f64, u64)>,
    sum: f64,
    count: u64,
}

impl Points {
    fn at(&mut self, labels: Labels) -> &mut Point {
        if !self.by_labels.contains_key(&labels) {
            self.order.push(labels.clone());
        }
        self.by_labels.entry(labels).or_default()
    }
}

/// `{name="value",...}`, unescaped, and what follows it.
fn parse_labels(text: &str) -> Option<(Labels, &str)> {
    let mut labels = Vec::new();
    let mut rest = text.strip_prefix('{')?;
    loop {
        if let Some(after) = rest.strip_prefix('}') {
            return Some((labels, after));
        }
        let (name, after) = rest.split_once("=\"")?;
        let mut value = String::new();
        let mut chars = after.char_indices();
        let end = loop {
            let (i, c) = chars.next()?;
            match c {
                '"' => break i,
                '\\' => match chars.next()?.1 {
                    'n' => value.push('\n'),
                    other => value.push(other),
                },
                other => value.push(other),
            }
        };
        labels.push((name.to_string(), value));
        rest = &after[end + 1..];
        rest = rest.strip_prefix(',').unwrap_or(rest);
    }
}

fn number(text: &str) -> Value {
    if let Ok(v) = text.parse::<i64>() {
        json!({"asInt": v.to_string()})
    } else {
        json!({"asDouble": text.parse::<f64>().ok().filter(|v| v.is_finite()).unwrap_or(0.0)})
    }
}

fn attributes(labels: &Labels) -> Vec<Value> {
    labels
        .iter()
        .map(|(k, v)| json!({"key": k, "value": {"stringValue": v}}))
        .collect()
}

/// OTLP metrics from a Prometheus text exposition (cumulative).
pub(crate) fn metrics_from_text(text: &str, start: u64, now: u64) -> Vec<Value> {
    let mut families: Vec<(String, String, String, Points)> = Vec::new();
    let mut help: HashMap<&str, &str> = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            if let Some((name, h)) = rest.split_once(' ') {
                help.insert(name, h);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some((name, kind)) = rest.split_once(' ') {
                families.push((
                    name.to_string(),
                    kind.to_string(),
                    help.get(name).unwrap_or(&"").to_string(),
                    Points::default(),
                ));
            }
            continue;
        }
        let Some((name, kind, _, points)) = families.last_mut() else {
            continue;
        };
        let end = line.find(['{', ' ']).unwrap_or(line.len());
        let (sample, rest) = line.split_at(end);
        let (mut labels, rest) = if rest.starts_with('{') {
            match parse_labels(rest) {
                Some(parsed) => parsed,
                None => continue,
            }
        } else {
            (Vec::new(), rest)
        };
        let value = rest.trim();
        let Some(suffix) = sample.strip_prefix(name.as_str()) else {
            continue;
        };
        match (kind.as_str(), suffix) {
            ("histogram", "_bucket") => {
                let Some(at) = labels.iter().position(|(k, _)| k == "le") else {
                    continue;
                };
                let le = labels.remove(at).1;
                let bound = if le == "+Inf" {
                    f64::INFINITY
                } else {
                    match le.parse() {
                        Ok(b) => b,
                        Err(_) => continue,
                    }
                };
                points
                    .at(labels)
                    .buckets
                    .push((bound, value.parse().unwrap_or(0)));
            }
            ("histogram", "_sum") => points.at(labels).sum = value.parse().unwrap_or(0.0),
            ("histogram", "_count") => points.at(labels).count = value.parse().unwrap_or(0),
            (_, "") => points.at(labels).value = value.to_string(),
            _ => {}
        }
    }
    families
        .into_iter()
        .map(|(name, kind, help, mut points)| {
            let data: Vec<Value> = points
                .order
                .iter()
                .filter_map(|labels| {
                    let point = points.by_labels.remove(labels)?;
                    let mut out = if kind == "histogram" {
                        // Per bucket, where the exposition is cumulative.
                        let mut below = 0;
                        let counts: Vec<String> = point
                            .buckets
                            .iter()
                            .map(|&(_, c)| {
                                let here = c.saturating_sub(below);
                                below = c;
                                here.to_string()
                            })
                            .collect();
                        let bounds: Vec<f64> = point
                            .buckets
                            .iter()
                            .map(|&(b, _)| b)
                            .filter(|b| b.is_finite())
                            .collect();
                        json!({
                            "count": point.count.to_string(),
                            "sum": point.sum,
                            "bucketCounts": counts,
                            "explicitBounds": bounds,
                        })
                    } else {
                        number(&point.value)
                    };
                    out["attributes"] = Value::Array(attributes(labels));
                    out["startTimeUnixNano"] = Value::from(start.to_string());
                    out["timeUnixNano"] = Value::from(now.to_string());
                    Some(out)
                })
                .collect();
            let mut metric = json!({"name": name, "description": help});
            match kind.as_str() {
                "counter" => {
                    metric["sum"] = json!({"dataPoints": data, "aggregationTemporality": 2, "isMonotonic": true});
                }
                "histogram" => {
                    metric["histogram"] = json!({"dataPoints": data, "aggregationTemporality": 2});
                }
                _ => metric["gauge"] = json!({"dataPoints": data}),
            }
            metric
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_common::metrics::{HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry};

    #[test]
    fn metrics_follow_the_exposition() {
        let registry = Registry::with_prefix("t");
        let requests =
            IntCounterVec::new(Opts::new("requests_total", "Requests"), &["site"]).unwrap();
        let latency = HistogramVec::new(
            HistogramOpts::new("latency_seconds", "Latency").buckets(vec![0.1, 1.0]),
            &["site"],
        )
        .unwrap();
        registry.register(Box::new(requests.clone())).unwrap();
        registry.register(Box::new(latency.clone())).unwrap();
        requests.with_label_values(&["a\"b\\c"]).inc_by(3);
        for v in [0.05, 0.5, 0.7, 5.0] {
            latency.with_label_values(&["a"]).observe(v);
        }
        let out = metrics_from_text(&registry.render(), 1, 2);
        assert_eq!(out.len(), 2);
        let h = &out[0]["histogram"]["dataPoints"][0];
        assert_eq!(out[0]["name"], "t_latency_seconds");
        assert_eq!(h["count"], "4");
        assert_eq!(h["bucketCounts"], json!(["1", "2", "1"]));
        assert_eq!(h["explicitBounds"], json!([0.1, 1.0]));
        let c = &out[1]["sum"]["dataPoints"][0];
        assert_eq!(c["asInt"], "3");
        assert_eq!(c["attributes"][0]["value"]["stringValue"], "a\"b\\c");
        assert_eq!(out[1]["sum"]["isMonotonic"], true);
    }

    #[test]
    fn log_records_are_otlp_json() {
        let (prefix, suffix) = logs_envelope("svc");
        let record = log_record(1.5, 9, "request", &json!({"status": 200, "waf": null}));
        let body: Value =
            wafi_common::json::from_str(&format!("{prefix}{record}{suffix}")).unwrap();
        let entry = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(entry["timeUnixNano"], "1500000000");
        assert_eq!(entry["attributes"][0]["value"]["intValue"], "200");
        assert_eq!(entry["attributes"].as_array().unwrap().len(), 1);
    }
}
