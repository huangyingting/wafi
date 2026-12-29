//! API response sensitive-data detection & excessive data exposure (#82).
//!
//! Scans buffered `application/json` (and `*+json`) responses up to `max_bytes`
//! with the shared `wafi_core::security::detectors` PII & credential detectors:
//! - Reports exact normalized JSONPath field paths (e.g. `$.data[*].id_card`,
//!   `$.user.email`) so findings merge into the site's API `Inventory` and
//!   OpenAPI export (`x-wafi-sensitive-data`).
//! - Supports `log` (audit only), `redact` (JSON-preserving value redaction),
//!   and `block` (502 Bad Gateway + audit).
//! - Tracks per-operation JSON array record counts with an online EWMA /
//!   variance baseline to detect **Excessive Data Exposure** (`api:excessive_data`).
//! - Leaves streaming responses (SSE, chunked large downloads) untouched.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::ensure;
use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

use crate::security::detectors::{self, Class, Detector};

/// Action taken when sensitive data is found in a JSON API response.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveDataAction {
    #[default]
    Log,
    Redact,
    Block,
}

impl SensitiveDataAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

/// Configuration for `[sites.api.sensitive_data]` (Issue #82).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensitiveDataConfig {
    /// Fraction of eligible JSON responses inspected (`0.0..=1.0`, default `1.0`).
    #[serde(default = "default_sample")]
    pub sample: f64,
    /// Maximum JSON response size inspected in bytes (default 256 KiB).
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    /// Detector names or aliases (`"default"`, `"pii"`, `"secrets"`, `"all"`, or
    /// explicit detector names such as `"cn_resident_id"`, `"credit_card"`).
    #[serde(default = "default_detectors")]
    pub detectors: Vec<String>,
    /// Enforcement action (`log` | `redact` | `block`, default `log`).
    #[serde(default)]
    pub action: SensitiveDataAction,
    /// Enable per-operation JSON record-count EWMA baseline for Excessive Data
    /// Exposure (`api:excessive_data`, default `true`).
    #[serde(default = "default_true")]
    pub excessive_data: bool,
    /// Minimum normal response samples before excessive-data alerting activates.
    #[serde(default = "default_excessive_min_samples")]
    pub excessive_min_samples: u64,
    /// Standard-deviation multiplier (`mean + sigma * std`) for excessive rows.
    #[serde(default = "default_excessive_sigma")]
    pub excessive_sigma: f64,
    /// Minimum array record count before firing excessive-data alerts (avoids
    /// noise on tiny 1–10 item arrays).
    #[serde(default = "default_excessive_min_records")]
    pub excessive_min_records: usize,
    /// EWMA smoothing factor (`alpha` in `0.01..=0.5`, default `0.1`).
    #[serde(default = "default_ewma_alpha")]
    pub ewma_alpha: f64,
}

impl Default for SensitiveDataConfig {
    fn default() -> Self {
        Self {
            sample: default_sample(),
            max_bytes: default_max_bytes(),
            detectors: default_detectors(),
            action: SensitiveDataAction::Log,
            excessive_data: true,
            excessive_min_samples: default_excessive_min_samples(),
            excessive_sigma: default_excessive_sigma(),
            excessive_min_records: default_excessive_min_records(),
            ewma_alpha: default_ewma_alpha(),
        }
    }
}

fn default_sample() -> f64 {
    1.0
}
fn default_max_bytes() -> usize {
    262_144
}
fn default_detectors() -> Vec<String> {
    vec!["default".to_string()]
}
fn default_true() -> bool {
    true
}
fn default_excessive_min_samples() -> u64 {
    15
}
fn default_excessive_sigma() -> f64 {
    4.0
}
fn default_excessive_min_records() -> usize {
    50
}
fn default_ewma_alpha() -> f64 {
    0.1
}

/// One sensitive-data match inside a JSON response, with normalized JSONPath.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SensitiveFieldHit {
    /// Normalized JSONPath (`$.data[*].id_card`, `$.user.email`, …).
    pub path: String,
    /// Detector kind (`cn_resident_id`, `credit_card`, `aws_access_key`, …).
    pub kind: String,
    /// `"pii"` or `"secret"`.
    pub class: &'static str,
}

/// Outcome of scanning one JSON API response body.
#[derive(Clone, Debug)]
pub struct SensitiveScanResult {
    pub hits: Vec<SensitiveFieldHit>,
    /// Populated when `action == Redact` and at least one hit was redacted.
    pub redacted_body: Option<Vec<u8>>,
    /// Largest JSON array length observed in the response (for excessive-data
    /// exposure tracking).
    pub max_array_len: usize,
}

/// Alert emitted when a response returns abnormally many JSON records compared
/// to the operation's learned EWMA baseline (`api:excessive_data`).
#[derive(Clone, Debug, Serialize)]
pub struct ExcessiveDataAlert {
    pub signal: &'static str,
    pub method: String,
    pub path_template: String,
    pub actor: String,
    pub records: usize,
    pub baseline_mean: f64,
    pub threshold: usize,
}

impl ExcessiveDataAlert {
    pub fn detail(&self) -> String {
        format!(
            "signal={} actor={} endpoint={} {} returned {} records (baseline mean {:.1}, threshold {})",
            self.signal,
            self.actor,
            self.method,
            self.path_template,
            self.records,
            self.baseline_mean,
            self.threshold,
        )
    }
}

/// Online EWMA mean + EWMA variance tracker for JSON response array lengths.
#[derive(Clone, Debug, Default)]
struct EwmaBaseline {
    samples: u64,
    mean: f64,
    variance: f64,
}

impl EwmaBaseline {
    fn update(&mut self, value: f64, alpha: f64) {
        self.samples = self.samples.saturating_add(1);
        if self.samples == 1 {
            self.mean = value;
            self.variance = 0.0;
        } else {
            let diff = value - self.mean;
            self.mean += alpha * diff;
            self.variance = (1.0 - alpha) * (self.variance + alpha * diff * diff);
        }
    }

    fn threshold(&self, min_samples: u64, sigma: f64, min_records: usize) -> Option<usize> {
        if self.samples < min_samples {
            return None;
        }
        let std = self.variance.max(0.0).sqrt().max(1.0);
        let bound = (self.mean + sigma * std)
            .max(self.mean * 5.0)
            .max(min_records as f64)
            .ceil() as usize;
        Some(bound)
    }
}

/// Compiled per-site API sensitive-data scanner & excessive-data baseline.
pub struct SensitiveDataScanner {
    pub config: SensitiveDataConfig,
    detectors: Vec<Detector>,
    rng_state: AtomicU64,
    baselines: ShardedMap<String, EwmaBaseline>,
    scanned_total: AtomicU64,
    hits_total: AtomicU64,
    redactions_total: AtomicU64,
    blocks_total: AtomicU64,
    excessive_total: AtomicU64,
}

impl SensitiveDataScanner {
    pub fn compile(config: SensitiveDataConfig) -> anyhow::Result<Self> {
        ensure!(
            config.sample.is_finite() && (0.0..=1.0).contains(&config.sample),
            "api.sensitive_data.sample must be in 0.0..=1.0"
        );
        ensure!(
            config.max_bytes >= 64,
            "api.sensitive_data.max_bytes must be at least 64"
        );
        ensure!(
            config.excessive_sigma.is_finite() && config.excessive_sigma >= 1.0,
            "api.sensitive_data.excessive_sigma must be >= 1.0"
        );
        ensure!(
            config.ewma_alpha.is_finite() && (0.001..=1.0).contains(&config.ewma_alpha),
            "api.sensitive_data.ewma_alpha must be in 0.001..=1.0"
        );
        let detectors = detectors::by_names(&config.detectors)?;
        Ok(Self {
            config,
            detectors,
            rng_state: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
            baselines: ShardedMap::new(),
            scanned_total: AtomicU64::new(0),
            hits_total: AtomicU64::new(0),
            redactions_total: AtomicU64::new(0),
            blocks_total: AtomicU64::new(0),
            excessive_total: AtomicU64::new(0),
        })
    }

    /// Lock-free probabilistic sampling check (`sample = 1.0` always inspects;
    /// `sample = 0.0` never inspects).
    pub fn should_sample(&self) -> bool {
        if self.config.sample >= 1.0 {
            return true;
        }
        if self.config.sample <= 0.0 {
            return false;
        }
        // SplitMix64 step on an atomic counter: uniform, lock-free, fast.
        let mut x = self
            .rng_state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        let frac = (x >> 11) as f64 / ((1u64 << 53) as f64);
        frac < self.config.sample
    }

    /// Scan (and optionally redact) a buffered JSON response body.
    /// Returns `None` if `bytes` exceeds `max_bytes` or is not valid JSON.
    pub fn scan_json_bytes(&self, bytes: &[u8]) -> Option<SensitiveScanResult> {
        if bytes.is_empty() || bytes.len() > self.config.max_bytes {
            return None;
        }
        let mut value: Value = wafi_common::json::from_slice(bytes).ok()?;
        self.scanned_total.fetch_add(1, Ordering::Relaxed);

        let want_redact = self.config.action == SensitiveDataAction::Redact;
        let mut hits: Vec<SensitiveFieldHit> = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut path_buf = String::from("$");
        let mut max_array_len = 0usize;
        let mut nodes_left = 8_192usize;
        let mut any_redacted = false;

        walk_json(
            &self.detectors,
            &mut value,
            &mut path_buf,
            0,
            want_redact,
            &mut nodes_left,
            &mut max_array_len,
            &mut seen,
            &mut hits,
            &mut any_redacted,
        );

        if !hits.is_empty() {
            self.hits_total
                .fetch_add(hits.len() as u64, Ordering::Relaxed);
            match self.config.action {
                SensitiveDataAction::Redact if any_redacted => {
                    self.redactions_total.fetch_add(1, Ordering::Relaxed);
                }
                SensitiveDataAction::Block => {
                    self.blocks_total.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }

        let redacted_body = if want_redact && any_redacted {
            wafi_common::json::to_vec(&value).ok()
        } else {
            None
        };

        Some(SensitiveScanResult {
            hits,
            redacted_body,
            max_array_len,
        })
    }

    /// Check `records` (largest JSON array length in a response) against the
    /// operation's online EWMA baseline, updating the baseline on normal
    /// responses and returning an [`ExcessiveDataAlert`] on extreme spikes.
    pub fn observe_record_count(
        &self,
        method: &str,
        path_template: &str,
        actor: &str,
        records: usize,
    ) -> Option<ExcessiveDataAlert> {
        if !self.config.excessive_data {
            return None;
        }
        let key = format!("{} {}", method.to_ascii_uppercase(), path_template);
        if !self.baselines.contains_key(&key) && self.baselines.len() >= 4_096 {
            return None;
        }
        let mut base = self.baselines.entry(key).or_default();
        if let Some(threshold) = base.threshold(
            self.config.excessive_min_samples,
            self.config.excessive_sigma,
            self.config.excessive_min_records,
        ) && records >= threshold
        {
            let mean = (base.mean * 100.0).round() / 100.0;
            drop(base);
            self.excessive_total.fetch_add(1, Ordering::Relaxed);
            return Some(ExcessiveDataAlert {
                signal: "api:excessive_data",
                method: method.to_ascii_uppercase(),
                path_template: path_template.to_string(),
                actor: actor.to_string(),
                records,
                baseline_mean: mean,
                threshold,
            });
        }
        base.update(records as f64, self.config.ewma_alpha);
        None
    }

    /// Admin API summary snapshot.
    pub fn summary(&self) -> Value {
        json!({
            "action": self.config.action.as_str(),
            "sample": self.config.sample,
            "max_bytes": self.config.max_bytes,
            "detectors": self.detectors.len(),
            "excessive_data": self.config.excessive_data,
            "endpoints_baselined": self.baselines.len(),
            "scanned_total": self.scanned_total.load(Ordering::Relaxed),
            "hits_total": self.hits_total.load(Ordering::Relaxed),
            "redactions_total": self.redactions_total.load(Ordering::Relaxed),
            "blocks_total": self.blocks_total.load(Ordering::Relaxed),
            "excessive_total": self.excessive_total.load(Ordering::Relaxed),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_json(
    detectors: &[Detector],
    value: &mut Value,
    path: &mut String,
    depth: usize,
    want_redact: bool,
    nodes_left: &mut usize,
    max_array_len: &mut usize,
    seen: &mut BTreeSet<(String, String)>,
    hits: &mut Vec<SensitiveFieldHit>,
    any_redacted: &mut bool,
) {
    if depth >= 16 || *nodes_left == 0 {
        return;
    }
    *nodes_left -= 1;

    match value {
        Value::String(s) => {
            if s.is_empty() || s.len() > 16_384 {
                return;
            }
            let findings = detectors::scan(detectors, s);
            if !findings.is_empty() {
                for f in &findings {
                    let key = (path.clone(), f.kind.clone());
                    if seen.insert(key) {
                        hits.push(SensitiveFieldHit {
                            path: path.clone(),
                            kind: f.kind.clone(),
                            class: match f.class {
                                Class::Pii => "pii",
                                Class::Secret => "secret",
                            },
                        });
                    }
                }
                if want_redact {
                    *s = detectors::redact(s, &findings);
                    *any_redacted = true;
                }
            }
        }
        Value::Number(n) => {
            let text = n.to_string();
            // Only numbers >= 8 chars can match phone/PAN/national-ID detectors.
            if text.len() >= 8 {
                let findings = detectors::scan(detectors, &text);
                if !findings.is_empty() {
                    for f in &findings {
                        let key = (path.clone(), f.kind.clone());
                        if seen.insert(key) {
                            hits.push(SensitiveFieldHit {
                                path: path.clone(),
                                kind: f.kind.clone(),
                                class: match f.class {
                                    Class::Pii => "pii",
                                    Class::Secret => "secret",
                                },
                            });
                        }
                    }
                    if want_redact {
                        *value = Value::String(detectors::redact(&text, &findings));
                        *any_redacted = true;
                    }
                }
            }
        }
        Value::Object(map) => {
            let base_len = path.len();
            for (k, v) in map.iter_mut() {
                if *nodes_left == 0 {
                    break;
                }
                path.push('.');
                path.push_str(k);
                walk_json(
                    detectors,
                    v,
                    path,
                    depth + 1,
                    want_redact,
                    nodes_left,
                    max_array_len,
                    seen,
                    hits,
                    any_redacted,
                );
                path.truncate(base_len);
            }
        }
        Value::Array(arr) => {
            if arr.len() > *max_array_len {
                *max_array_len = arr.len();
            }
            let base_len = path.len();
            path.push_str("[*]");
            for item in arr.iter_mut() {
                if *nodes_left == 0 {
                    break;
                }
                walk_json(
                    detectors,
                    item,
                    path,
                    depth + 1,
                    want_redact,
                    nodes_left,
                    max_array_len,
                    seen,
                    hits,
                    any_redacted,
                );
            }
            path.truncate(base_len);
        }
        _ => {}
    }
}
