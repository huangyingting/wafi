//! API response sensitive-data detection & excessive data exposure (#82).
//!
//! Scans buffered `application/json` (and `*+json`) responses up to `max_bytes`
//! with the shared `wafi_core::security::detectors` PII & credential detectors:
//! - Reports exact normalized JSONPath field paths (e.g. `$.data[*].id_card`,
//!   `$.user.email`) so findings merge into the site's API `Inventory` and
//!   OpenAPI export (`x-wafi-sensitive-data`).
//! - `mode`: `detect` (audit only), `redact` (JSON-preserving value
//!   redaction) or `block` (502 Bad Gateway + audit); `off` builds nothing.
//! - Tracks per-operation JSON array record counts with an online EWMA /
//!   variance baseline to detect **Excessive Data Exposure** (`api:excessive_data`).
//! - Leaves streaming responses (SSE, chunked large downloads) untouched.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::ensure;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

use crate::security::detectors::{self, Class, Detector, Finding};

/// Maximum JSON nesting depth traversed by [`SensitiveDataScanner`], matching
/// `wafi_common::json`'s own parser depth limit so deeply nested payloads
/// within valid JSON cannot hide sensitive fields past a shallower cap.
const MAX_JSON_DEPTH: usize = 128;
/// Maximum byte length of a single sanitized JSONPath segment in hits/logs.
const MAX_PATH_SEGMENT_CHARS: usize = 64;
/// Maximum total byte length of a normalized JSONPath stored in hits/inventory.
const MAX_PATH_BYTES: usize = 256;

/// What finding sensitive data in a JSON API response does
/// (`[sites.<name>.api.sensitive_data] mode`): the protections' `off | detect |
/// block`, and `redact` (masked in the response).
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveDataMode {
    Off,
    #[default]
    Detect,
    Redact,
    Block,
}

impl SensitiveDataMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Detect => "detect",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

/// Configuration for `[sites.<name>.api.sensitive_data]` (Issue #82).
#[derive(Clone, Debug, Deserialize, PartialEq)]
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
    /// `off`, `detect` (default), `redact` or `block`.
    #[serde(default)]
    pub mode: SensitiveDataMode,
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
            mode: SensitiveDataMode::Detect,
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
    /// Populated when `action == Redact` and at least one hit was redacted
    /// (or shadowed duplicate keys carrying sensitive data were stripped).
    pub redacted_body: Option<Vec<u8>>,
    /// Largest JSON array length observed in the response (for excessive-data
    /// exposure tracking).
    pub max_array_len: usize,
    /// `true` if traversal hit the depth or node budget before finishing every
    /// JSON node; callers in `Block`/`Redact` modes must fail closed.
    pub truncated: bool,
}

/// Full outcome of scanning a JSON / NDJSON response body, distinguishing
/// malformed JSON (so `Block`/`Redact` can fail closed instead of failing open)
/// from clean or matched scans.
#[derive(Clone, Debug)]
pub enum ResponseScanOutcome {
    Empty,
    TooLarge,
    Scanned(SensitiveScanResult),
    MalformedJson { raw_hits: Vec<SensitiveFieldHit> },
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
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct EwmaBaseline {
    samples: u64,
    mean: f64,
    variance: f64,
    last_seen: u64,
}

impl EwmaBaseline {
    fn update(&mut self, value: f64, alpha: f64, now: u64) {
        self.samples = self.samples.saturating_add(1);
        self.last_seen = now;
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

/// Endpoints with a learned record-count baseline at most.
const MAX_BASELINES: usize = 4_096;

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

    /// Each endpoint's learned record count, for the state kept across
    /// restarts.
    pub(super) fn export_baselines(&self) -> std::collections::BTreeMap<String, EwmaBaseline> {
        self.baselines
            .iter()
            .map(|e| (e.key().clone(), e.clone()))
            .collect()
    }

    pub(super) fn import_baselines(
        &self,
        baselines: std::collections::BTreeMap<String, EwmaBaseline>,
    ) {
        for (key, baseline) in baselines.into_iter().take(MAX_BASELINES) {
            self.baselines.insert(key, baseline);
        }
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
    /// Returns `None` if `bytes` is empty, exceeds `max_bytes`, or is not valid JSON.
    pub fn scan_json_bytes(&self, bytes: &[u8]) -> Option<SensitiveScanResult> {
        match self.scan_response_bytes(None, bytes) {
            ResponseScanOutcome::Scanned(res) => Some(res),
            _ => None,
        }
    }

    /// Scan (and optionally redact) a buffered JSON or NDJSON response body,
    /// handling UTF-8 BOM, UTF-16LE/BE transcoding, lone UTF-16 surrogate
    /// escapes, duplicate JSON keys, and NDJSON streams, while returning
    /// [`ResponseScanOutcome::MalformedJson`] so `Block`/`Redact` callers fail
    /// closed rather than silently passing unparsed payloads.
    pub fn scan_response_bytes(
        &self,
        content_type: Option<&str>,
        bytes: &[u8],
    ) -> ResponseScanOutcome {
        if bytes.is_empty() {
            return ResponseScanOutcome::Empty;
        }
        if bytes.len() > self.config.max_bytes {
            return ResponseScanOutcome::TooLarge;
        }
        let max_utf8 = self.config.max_bytes.saturating_mul(4).max(4096);
        let Ok(normalized) = normalize_json_encoding(content_type, bytes, max_utf8) else {
            let raw_hits = self.scan_raw_lossy(bytes);
            return ResponseScanOutcome::MalformedJson { raw_hits };
        };
        let slice = normalized.as_ref();
        if slice.iter().all(|b| b.is_ascii_whitespace()) {
            return ResponseScanOutcome::Empty;
        }

        if content_type.is_some_and(is_ndjson_content_type) {
            return self.scan_ndjson_bytes(slice);
        }

        let want_redact = self.config.mode == SensitiveDataMode::Redact;
        let nodes_budget = (self.config.max_bytes / 2).max(65_536);
        match self.scan_single_json_doc(slice, want_redact, nodes_budget) {
            Ok(res) => {
                self.record_scan_counters(&res);
                ResponseScanOutcome::Scanned(res)
            }
            Err(()) => {
                let raw_hits = self.scan_raw_lossy(slice);
                ResponseScanOutcome::MalformedJson { raw_hits }
            }
        }
    }

    fn scan_ndjson_bytes(&self, slice: &[u8]) -> ResponseScanOutcome {
        let want_redact = self.config.mode == SensitiveDataMode::Redact;
        let mut nodes_left = (self.config.max_bytes / 2).max(65_536);
        let mut all_hits: Vec<SensitiveFieldHit> = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut max_array_len = 0usize;
        let mut line_count = 0usize;
        let mut any_redacted = false;
        let mut truncated = false;
        let mut out_lines: Vec<Vec<u8>> = Vec::new();
        let ends_with_newline = slice.ends_with(b"\n");

        for raw_line in slice.split(|&b| b == b'\n') {
            let trimmed = trim_ascii_ws(raw_line);
            if trimmed.is_empty() {
                if want_redact {
                    out_lines.push(Vec::new());
                }
                continue;
            }
            line_count += 1;
            let Ok((doc_res, used_nodes)) =
                self.scan_single_json_doc_inner(trimmed, want_redact, nodes_left)
            else {
                let raw_hits = self.scan_raw_lossy(slice);
                return ResponseScanOutcome::MalformedJson { raw_hits };
            };
            nodes_left = nodes_left.saturating_sub(used_nodes);
            if doc_res.truncated {
                truncated = true;
            }
            if doc_res.max_array_len > max_array_len {
                max_array_len = doc_res.max_array_len;
            }
            for h in doc_res.hits {
                if seen.insert((h.path.clone(), h.kind.clone())) {
                    all_hits.push(h);
                }
            }
            if want_redact {
                if let Some(red) = doc_res.redacted_body {
                    any_redacted = true;
                    out_lines.push(red);
                } else {
                    out_lines.push(trimmed.to_vec());
                }
            }
        }
        if line_count > max_array_len {
            max_array_len = line_count;
        }
        let redacted_body = if want_redact && any_redacted {
            let mut joined = Vec::with_capacity(slice.len());
            for (i, line) in out_lines.iter().enumerate() {
                if i > 0 {
                    joined.push(b'\n');
                }
                joined.extend_from_slice(line);
            }
            if ends_with_newline && !joined.ends_with(b"\n") {
                joined.push(b'\n');
            }
            Some(joined)
        } else {
            None
        };
        let res = SensitiveScanResult {
            hits: all_hits,
            redacted_body,
            max_array_len,
            truncated,
        };
        self.record_scan_counters(&res);
        ResponseScanOutcome::Scanned(res)
    }

    fn scan_single_json_doc(
        &self,
        slice: &[u8],
        want_redact: bool,
        nodes_budget: usize,
    ) -> Result<SensitiveScanResult, ()> {
        self.scan_single_json_doc_inner(slice, want_redact, nodes_budget)
            .map(|(res, _)| res)
    }

    fn scan_single_json_doc_inner(
        &self,
        slice: &[u8],
        want_redact: bool,
        nodes_budget: usize,
    ) -> Result<(SensitiveScanResult, usize), ()> {
        let sanitized_owned: Vec<u8>;
        let mut active = slice;
        let mut had_duplicates = false;

        let mut value: Value = match wafi_common::json::from_slice_unique(active) {
            Ok(v) => v,
            Err(err) if err.to_string().contains("duplicate object key") => {
                had_duplicates = true;
                wafi_common::json::from_slice(active).map_err(|_| ())?
            }
            Err(_) => {
                // Retry once after replacing unpaired UTF-16 surrogate escapes
                // (`\uD800`..`\uDFFF`) with `\uFFFD` so lenient client parsers
                // cannot smuggle PII behind a lone surrogate escape.
                let Some(rewritten) = replace_lone_surrogate_escapes(active) else {
                    return Err(());
                };
                sanitized_owned = rewritten;
                active = &sanitized_owned;
                match wafi_common::json::from_slice_unique(active) {
                    Ok(v) => v,
                    Err(err) if err.to_string().contains("duplicate object key") => {
                        had_duplicates = true;
                        wafi_common::json::from_slice(active).map_err(|_| ())?
                    }
                    Err(_) => return Err(()),
                }
            }
        };

        let mut hits: Vec<SensitiveFieldHit> = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut path_buf = String::from("$");
        let mut max_array_len = 0usize;
        let mut nodes_left = nodes_budget;
        let mut any_redacted = false;
        let mut truncated = false;

        if had_duplicates {
            let mut dup_nodes_left = nodes_budget;
            let mut dup_path = String::from("$");
            let mut dup_ctx = DuplicateScanCtx {
                detectors: &self.detectors,
                path: &mut dup_path,
                nodes_left: &mut dup_nodes_left,
                seen: &mut seen,
                hits: &mut hits,
                truncated: &mut truncated,
            };
            if wafi_common::json::from_slice_seed(
                active,
                DuplicateScanSeed {
                    ctx: &mut dup_ctx,
                    depth: 0,
                },
            )
            .is_err()
            {
                truncated = true;
            }
        }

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
            &mut truncated,
        );

        // If shadowed duplicate keys carried sensitive data, force re-serialization
        // of the deduplicated & redacted `Value` under `Redact` so the earlier
        // sensitive duplicate never remains on the wire.
        if want_redact && had_duplicates && !hits.is_empty() {
            any_redacted = true;
        }
        // If lone surrogates were sanitized AND hits were redacted, emit clean UTF-8 JSON.
        let redacted_body = if want_redact && any_redacted {
            wafi_common::json::to_vec(&value).ok()
        } else {
            None
        };
        let used = nodes_budget.saturating_sub(nodes_left);
        Ok((
            SensitiveScanResult {
                hits,
                redacted_body,
                max_array_len,
                truncated,
            },
            used,
        ))
    }

    fn record_scan_counters(&self, res: &SensitiveScanResult) {
        self.scanned_total.fetch_add(1, Ordering::Relaxed);
        if !res.hits.is_empty() {
            self.hits_total
                .fetch_add(res.hits.len() as u64, Ordering::Relaxed);
            match self.config.mode {
                SensitiveDataMode::Redact if res.redacted_body.is_some() => {
                    self.redactions_total.fetch_add(1, Ordering::Relaxed);
                }
                SensitiveDataMode::Block => {
                    self.blocks_total.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    fn scan_raw_lossy(&self, bytes: &[u8]) -> Vec<SensitiveFieldHit> {
        let text = String::from_utf8_lossy(bytes);
        let findings = detectors::scan(&self.detectors, &text);
        let mut seen = BTreeSet::new();
        let mut hits = Vec::new();
        for f in findings {
            if seen.insert(f.kind.clone()) {
                hits.push(SensitiveFieldHit {
                    path: "$".to_string(),
                    kind: f.kind,
                    class: match f.class {
                        Class::Pii => "pii",
                        Class::Secret => "secret",
                    },
                });
            }
        }
        hits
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
        let now = wafi_common::util::unix_now() as u64;
        // Both are the client's, and the baselines are kept.
        let method = &method[..method.floor_char_boundary(32)];
        let path_template = &path_template[..path_template.floor_char_boundary(512)];
        let key = format!("{} {}", method.to_ascii_uppercase(), path_template);
        if !self.baselines.contains_key(&key) && self.baselines.len() >= MAX_BASELINES {
            // Evict the lowest-sample / oldest baseline entry so scanner noise
            // on random paths cannot permanently lock out real API endpoints.
            let mut victim: Option<(String, u64, u64)> = None;
            for entry in self.baselines.iter() {
                let cand = (entry.samples, entry.last_seen);
                if victim.as_ref().is_none_or(|(_, s, ts)| cand < (*s, *ts)) {
                    victim = Some((entry.key().clone(), entry.samples, entry.last_seen));
                    if entry.samples <= 1 && entry.last_seen.saturating_add(60) <= now {
                        break;
                    }
                }
            }
            if let Some((vk, _, _)) = victim {
                self.baselines.remove(&vk);
            }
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
        base.update(records as f64, self.config.ewma_alpha, now);
        None
    }

    /// Admin API summary snapshot.
    pub fn summary(&self) -> Value {
        json!({
            "action": self.config.mode.as_str(),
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

fn trim_ascii_ws(mut b: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = b.split_first() {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = b.split_last() {
        if last.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

/// Whether `content_type` denotes newline-delimited JSON (NDJSON / JSON Lines).
pub fn is_ndjson_content_type(content_type: &str) -> bool {
    content_type.split(',').any(|part| {
        let e = part.split(';').next().unwrap_or(part).trim();
        e.eq_ignore_ascii_case("application/x-ndjson")
            || e.eq_ignore_ascii_case("application/ndjson")
            || e.eq_ignore_ascii_case("application/jsonl")
    })
}

/// Whether any `Content-Type` header value denotes a JSON or NDJSON response
/// that browsers or API clients parse as JSON.
pub fn is_json_content_type(content_type: &str) -> bool {
    content_type.split(',').any(|part| {
        let e = part.split(';').next().unwrap_or(part).trim();
        e.eq_ignore_ascii_case("application/json")
            || e.eq_ignore_ascii_case("text/json")
            || e.eq_ignore_ascii_case("application/x-json")
            || e.eq_ignore_ascii_case("application/x-ndjson")
            || e.eq_ignore_ascii_case("application/ndjson")
            || e.eq_ignore_ascii_case("application/jsonl")
            || (e.len() > 5 && e.as_bytes()[e.len() - 5..].eq_ignore_ascii_case(b"+json"))
    })
}

fn extract_charset(content_type: Option<&str>) -> Option<String> {
    let ct = content_type?;
    for part in ct.split(',').flat_map(|h| h.split(';').skip(1)) {
        if let Some((k, v)) = part.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Strip UTF-8 BOM and transcode UTF-16LE/BE payloads into UTF-8 bytes so
/// upstream encoding variations cannot bypass JSON parsing.
pub(crate) fn normalize_json_encoding<'a>(
    content_type: Option<&str>,
    bytes: &'a [u8],
    max_out: usize,
) -> Result<Cow<'a, [u8]>, ()> {
    // Reject UTF-32 BOMs so Block/Redact fail closed rather than misparsing.
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
    {
        return Err(());
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(Cow::Borrowed(rest));
    }
    let charset = extract_charset(content_type);
    let utf16_order: Option<(bool, &[u8])> = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        Some((true, rest))
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        Some((false, rest))
    } else {
        match charset.as_deref() {
            Some("utf-16le" | "utf16le") => Some((true, bytes)),
            Some("utf-16be" | "utf16be" | "utf-16" | "utf16") => Some((false, bytes)),
            Some("utf-8" | "utf8" | "us-ascii" | "ascii") | None => None,
            Some(_) => return Err(()),
        }
    };
    if let Some((little_endian, raw)) = utf16_order {
        if !raw.len().is_multiple_of(2) {
            return Err(());
        }
        let units = raw.as_chunks::<2>().0.iter().map(|c| {
            if little_endian {
                u16::from_le_bytes(*c)
            } else {
                u16::from_be_bytes(*c)
            }
        });
        let mut out = String::with_capacity(raw.len());
        for decoded in char::decode_utf16(units) {
            let ch = decoded.unwrap_or('\u{FFFD}');
            if out.len() + ch.len_utf8() > max_out {
                return Err(());
            }
            out.push(ch);
        }
        return Ok(Cow::Owned(out.into_bytes()));
    }
    Ok(Cow::Borrowed(bytes))
}

/// Replace unpaired UTF-16 surrogate escapes (`\uD800`..`\uDFFF`) inside JSON
/// string literals with `\uFFFD` so strict UTF-8 JSON parsing succeeds on
/// payloads that lenient browser/JS JSON parsers accept.
pub(crate) fn replace_lone_surrogate_escapes(bytes: &[u8]) -> Option<Vec<u8>> {
    let parse_hex4 = |s: &[u8]| -> Option<u16> {
        if s.len() < 4 {
            return None;
        }
        let mut v = 0u16;
        for &b in &s[..4] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
            v = (v << 4) | d;
        }
        Some(v)
    };
    let mut out: Option<Vec<u8>> = None;
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !in_str {
            if b == b'"' {
                in_str = true;
            }
            if let Some(buf) = out.as_mut() {
                buf.push(b);
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = false;
            if let Some(buf) = out.as_mut() {
                buf.push(b);
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'u'
                && i + 6 <= bytes.len()
                && let Some(code) = parse_hex4(&bytes[i + 2..i + 6])
                && (0xD800..=0xDFFF).contains(&code)
            {
                let valid_pair = (0xD800..=0xDBFF).contains(&code)
                    && i + 12 <= bytes.len()
                    && bytes[i + 6] == b'\\'
                    && bytes[i + 7] == b'u'
                    && parse_hex4(&bytes[i + 8..i + 12])
                        .is_some_and(|lo| (0xDC00..=0xDFFF).contains(&lo));
                if valid_pair {
                    if let Some(buf) = out.as_mut() {
                        buf.extend_from_slice(&bytes[i..i + 12]);
                    }
                    i += 12;
                    continue;
                }
                let buf = out.get_or_insert_with(|| {
                    let mut v = Vec::with_capacity(bytes.len());
                    v.extend_from_slice(&bytes[..i]);
                    v
                });
                buf.extend_from_slice(b"\\uFFFD");
                i += 6;
                continue;
            }
            if let Some(buf) = out.as_mut() {
                buf.push(b);
                buf.push(bytes[i + 1]);
            }
            i += 2;
            continue;
        }
        if let Some(buf) = out.as_mut() {
            buf.push(b);
        }
        i += 1;
    }
    out
}

/// Sanitize an object key before placing it in a JSONPath string stored in
/// audit logs, inventory, and OpenAPI exports: redact any detected PII/secret
/// inside the key itself, strip control characters, and bound segment length.
fn sanitize_path_segment(key: &str, key_findings: &[Finding]) -> String {
    let source = if key_findings.is_empty() {
        Cow::Borrowed(key)
    } else {
        Cow::Owned(detectors::redact(key, key_findings))
    };
    let mut cleaned = String::with_capacity(source.len().min(MAX_PATH_SEGMENT_CHARS));
    let mut chars = 0usize;
    for ch in source.chars() {
        if ch.is_control() {
            continue;
        }
        if chars >= MAX_PATH_SEGMENT_CHARS {
            cleaned.push_str("...");
            break;
        }
        cleaned.push(ch);
        chars += 1;
    }
    if cleaned.is_empty() {
        cleaned.push('_');
    }
    cleaned
}

fn push_path_segment(path: &mut String, seg: &str) {
    if path.len() >= MAX_PATH_BYTES {
        return;
    }
    path.push('.');
    let avail = MAX_PATH_BYTES.saturating_sub(path.len());
    if seg.len() <= avail {
        path.push_str(seg);
    } else {
        let mut end = avail;
        while end > 0 && !seg.is_char_boundary(end) {
            end -= 1;
        }
        path.push_str(&seg[..end]);
    }
}

fn record_findings(
    path: &str,
    findings: &[Finding],
    seen: &mut BTreeSet<(String, String)>,
    hits: &mut Vec<SensitiveFieldHit>,
) {
    for f in findings {
        let key = (path.to_string(), f.kind.clone());
        if seen.insert(key) {
            hits.push(SensitiveFieldHit {
                path: path.to_string(),
                kind: f.kind.clone(),
                class: match f.class {
                    Class::Pii => "pii",
                    Class::Secret => "secret",
                },
            });
        }
    }
}

/// Streaming visitor used only when duplicate JSON object keys are detected so
/// earlier values shadowed in `wafi_common::json::Map` are still scanned.
struct DuplicateScanCtx<'a> {
    detectors: &'a [Detector],
    path: &'a mut String,
    nodes_left: &'a mut usize,
    seen: &'a mut BTreeSet<(String, String)>,
    hits: &'a mut Vec<SensitiveFieldHit>,
    truncated: &'a mut bool,
}

struct DuplicateScanSeed<'a, 'b> {
    ctx: &'a mut DuplicateScanCtx<'b>,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for DuplicateScanSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateScanSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
        if *self.ctx.nodes_left == 0 {
            *self.ctx.truncated = true;
        } else {
            *self.ctx.nodes_left -= 1;
        }
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        if *self.ctx.nodes_left == 0 {
            *self.ctx.truncated = true;
        } else {
            *self.ctx.nodes_left -= 1;
        }
        Ok(())
    }

    fn visit_i64<E>(self, v: i64) -> Result<(), E> {
        self.scan_number_str(&v.to_string());
        Ok(())
    }

    fn visit_u64<E>(self, v: u64) -> Result<(), E> {
        self.scan_number_str(&v.to_string());
        Ok(())
    }

    fn visit_f64<E>(self, v: f64) -> Result<(), E> {
        self.scan_number_str(&v.to_string());
        Ok(())
    }

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        if self.depth >= MAX_JSON_DEPTH || *self.ctx.nodes_left == 0 {
            *self.ctx.truncated = true;
            return Ok(());
        }
        *self.ctx.nodes_left -= 1;
        if !v.is_empty() {
            let findings = detectors::scan(self.ctx.detectors, v);
            if !findings.is_empty() {
                record_findings(self.ctx.path, &findings, self.ctx.seen, self.ctx.hits);
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.depth >= MAX_JSON_DEPTH || *self.ctx.nodes_left == 0 {
            *self.ctx.truncated = true;
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        *self.ctx.nodes_left -= 1;
        let base_len = self.ctx.path.len();
        if self.ctx.path.len() + 3 <= MAX_PATH_BYTES {
            self.ctx.path.push_str("[*]");
        }
        while let Some(()) = seq.next_element_seed(DuplicateScanSeed {
            ctx: self.ctx,
            depth: self.depth + 1,
        })? {}
        self.ctx.path.truncate(base_len);
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.depth >= MAX_JSON_DEPTH || *self.ctx.nodes_left == 0 {
            *self.ctx.truncated = true;
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            return Ok(());
        }
        *self.ctx.nodes_left -= 1;
        let base_len = self.ctx.path.len();
        while let Some(k) = map.next_key::<String>()? {
            let key_findings = if k.is_empty() {
                Vec::new()
            } else {
                detectors::scan(self.ctx.detectors, &k)
            };
            let safe_seg = sanitize_path_segment(&k, &key_findings);
            push_path_segment(self.ctx.path, &safe_seg);
            if !key_findings.is_empty() {
                record_findings(self.ctx.path, &key_findings, self.ctx.seen, self.ctx.hits);
            }
            map.next_value_seed(DuplicateScanSeed {
                ctx: self.ctx,
                depth: self.depth + 1,
            })?;
            self.ctx.path.truncate(base_len);
        }
        Ok(())
    }
}

impl DuplicateScanSeed<'_, '_> {
    fn scan_number_str(self, text: &str) {
        if self.depth >= MAX_JSON_DEPTH || *self.ctx.nodes_left == 0 {
            *self.ctx.truncated = true;
            return;
        }
        *self.ctx.nodes_left -= 1;
        if text.len() >= 8 {
            let findings = detectors::scan(self.ctx.detectors, text);
            if !findings.is_empty() {
                record_findings(self.ctx.path, &findings, self.ctx.seen, self.ctx.hits);
            }
        }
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
    truncated: &mut bool,
) {
    if depth >= MAX_JSON_DEPTH || *nodes_left == 0 {
        *truncated = true;
        return;
    }
    *nodes_left -= 1;

    match value {
        Value::String(s) => {
            if s.is_empty() {
                return;
            }
            let findings = detectors::scan(detectors, s);
            if !findings.is_empty() {
                record_findings(path, &findings, seen, hits);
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
                    record_findings(path, &findings, seen, hits);
                    if want_redact {
                        *value = Value::String(detectors::redact(&text, &findings));
                        *any_redacted = true;
                    }
                }
            }
        }
        Value::Object(map) => {
            let base_len = path.len();
            let mut key_redactions: Vec<(String, String)> = Vec::new();
            for (k, v) in map.iter_mut() {
                if *nodes_left == 0 {
                    *truncated = true;
                    break;
                }
                let key_findings = if k.is_empty() {
                    Vec::new()
                } else {
                    detectors::scan(detectors, k)
                };
                let safe_seg = sanitize_path_segment(k, &key_findings);
                push_path_segment(path, &safe_seg);
                if !key_findings.is_empty() {
                    record_findings(path, &key_findings, seen, hits);
                    if want_redact {
                        key_redactions.push((k.clone(), detectors::redact(k, &key_findings)));
                    }
                }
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
                    truncated,
                );
                path.truncate(base_len);
            }
            if want_redact && !key_redactions.is_empty() {
                let old = std::mem::take(map);
                let mut rename_iter = key_redactions.into_iter().peekable();
                for (orig_k, v) in old {
                    let new_k = if rename_iter.peek().is_some_and(|(ok, _)| ok == &orig_k) {
                        rename_iter.next().unwrap().1
                    } else {
                        orig_k
                    };
                    map.insert(new_k, v);
                }
                *any_redacted = true;
            }
        }
        Value::Array(arr) => {
            if arr.len() > *max_array_len {
                *max_array_len = arr.len();
            }
            let base_len = path.len();
            if path.len() + 3 <= MAX_PATH_BYTES {
                path.push_str("[*]");
            }
            for item in arr.iter_mut() {
                if *nodes_left == 0 {
                    *truncated = true;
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
                    truncated,
                );
            }
            path.truncate(base_len);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_baseline_is_kept_under_a_short_name() {
        let scanner = SensitiveDataScanner::compile(SensitiveDataConfig {
            excessive_data: true,
            ..Default::default()
        })
        .unwrap();
        let long = "x".repeat(20_000);
        scanner.observe_record_count(&long, &format!("/{long}"), "a", 1);
        assert_eq!(scanner.baselines.len(), 1);
        assert!(
            scanner
                .baselines
                .iter()
                .all(|e| e.key().len() <= 32 + 1 + 512)
        );
    }
}
