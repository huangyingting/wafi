//! BOLA settings, their defaults and the compiled endpoint rules.

use super::super::Mode;
use anyhow::bail;
use anyhow::ensure;
use serde::Deserialize;

/// Configuration for contract-native BOLA / IDOR, Provenance, and Sequence
/// tracking (`[sites.<name>.api.bola]`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BolaConfig {
    /// `off`, `detect` (default) or `block`.
    #[serde(default)]
    pub mode: Mode,
    /// Tracking window in seconds (default 300s = 5m).
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    /// Fallback distinct-ID threshold before an endpoint has enough baseline
    /// history (default 25).
    #[serde(default = "default_distinct_ids")]
    pub distinct_ids: u64,
    /// Adjacent numeric ID steps (`1 <= |a - b| <= 2`) triggering early
    /// sequential-traversal detection (default 8).
    #[serde(default = "default_sequential_hits")]
    pub sequential_hits: u64,
    /// Minimum distinct IDs before evaluating the `401/403/404` probing ratio.
    #[serde(default = "default_probe_min_distinct")]
    pub probe_min_distinct: u64,
    /// `401/403/404` fraction (`0.0..=1.0`) triggering blind-probing detection.
    #[serde(default = "default_denied_ratio")]
    pub denied_ratio: f64,
    /// Enable per-endpoint online baseline outlier detection: tightens
    /// thresholds below `distinct_ids` on low-cardinality endpoints like
    /// `/users/{id}/cards` without ever exceeding the configured policy ceiling
    /// (configure high-cardinality catalog endpoints via `endpoints` or `x-wafi-bola`).
    #[serde(default = "default_true")]
    pub adaptive_baseline: bool,
    /// Minimum completed actor-windows before adaptive baseline activates.
    #[serde(default = "default_baseline_min_samples")]
    pub baseline_min_samples: u64,
    /// Standard-deviation multiplier (`mean + k * std`) for baseline outliers.
    #[serde(default = "default_baseline_sigma")]
    pub baseline_sigma: f64,
    /// Enable per-session Object Provenance Bloom tracking (records response-
    /// issued IDs and flags access to unissued IDs).
    #[serde(default)]
    pub provenance: bool,
    /// Reputation points awarded to `bola_suspect`.
    #[serde(default = "default_points")]
    pub points: f64,
    /// Maximum `(actor, resource)` tracking entries.
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// Maximum per-session provenance/sequence entries.
    #[serde(default = "default_max_entries")]
    pub max_sessions: usize,
    /// Cookie names hashed as actor identity when no verified `Principal` exists.
    #[serde(default)]
    pub session_cookies: Vec<String>,
    /// Optional additional query parameter names treated as object IDs when no
    /// OpenAPI contract specifies `ObjectSlot`s.
    #[serde(default)]
    pub id_query_params: Vec<String>,
    /// Allowlisted principal IDs, client IPs, or CIDRs (e.g. batch ETL jobs).
    #[serde(default)]
    pub allow_actors: Vec<String>,
    /// Optional per-endpoint overrides (`[[sites.<name>.api.bola.endpoints]]`).
    #[serde(default)]
    pub endpoints: Vec<BolaEndpointRule>,
}

impl Default for BolaConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Detect,
            window_secs: default_window_secs(),
            distinct_ids: default_distinct_ids(),
            sequential_hits: default_sequential_hits(),
            probe_min_distinct: default_probe_min_distinct(),
            denied_ratio: default_denied_ratio(),
            adaptive_baseline: true,
            baseline_min_samples: default_baseline_min_samples(),
            baseline_sigma: default_baseline_sigma(),
            provenance: false,
            points: default_points(),
            max_entries: default_max_entries(),
            max_sessions: default_max_entries(),
            session_cookies: Vec::new(),
            id_query_params: Vec::new(),
            allow_actors: Vec::new(),
            endpoints: Vec::new(),
        }
    }
}

/// Per-endpoint BOLA override (from TOML `[[sites.<name>.api.bola.endpoints]]` or
/// OpenAPI `x-wafi-bola` extension).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BolaEndpointRule {
    pub path: String,
    #[serde(default)]
    pub method: Vec<String>,
    pub distinct_ids: Option<u64>,
    pub sequential_hits: Option<u64>,
    pub probe_min_distinct: Option<u64>,
    pub denied_ratio: Option<f64>,
    pub points: Option<f64>,
    pub mode: Option<Mode>,
}

pub(super) fn default_true() -> bool {
    true
}

pub(super) fn default_window_secs() -> u64 {
    300
}

pub(super) fn default_distinct_ids() -> u64 {
    25
}

pub(super) fn default_sequential_hits() -> u64 {
    8
}

pub(super) fn default_probe_min_distinct() -> u64 {
    10
}

pub(super) fn default_denied_ratio() -> f64 {
    0.5
}

pub(super) fn default_baseline_min_samples() -> u64 {
    20
}

pub(super) fn default_baseline_sigma() -> f64 {
    4.0
}

pub(super) fn default_points() -> f64 {
    8.0
}

pub(super) fn default_max_entries() -> usize {
    50_000
}

#[derive(Clone, Debug)]
pub(super) enum EndpointPattern {
    Exact(String),
    Prefix(String),
}

#[derive(Clone, Debug)]
pub(super) struct CompiledEndpointRule {
    pub(super) pattern: EndpointPattern,
    pub(super) methods: Vec<String>,
    pub(super) distinct_ids: u64,
    pub(super) sequential_hits: u64,
    pub(super) probe_min_distinct: u64,
    pub(super) denied_ratio: f64,
    pub(super) points: f64,
    pub(super) mode: Mode,
}

impl CompiledEndpointRule {
    pub(super) fn matches(&self, method: &str, resource: &str) -> bool {
        let base_path = resource.split('?').next().unwrap_or(resource);
        let method_ok = self.methods.is_empty() || self.methods.iter().any(|m| m == method);
        let path_ok = match &self.pattern {
            EndpointPattern::Exact(e) => e == resource || e == base_path,
            EndpointPattern::Prefix(p) => resource.starts_with(p) || base_path.starts_with(p),
        };
        method_ok && path_ok
    }
}

pub(super) fn compile_endpoint_rule(
    ep: &BolaEndpointRule,
    base: &BolaConfig,
) -> anyhow::Result<CompiledEndpointRule> {
    if ep.path.is_empty() {
        bail!("api.bola.endpoints: path cannot be empty");
    }
    let distinct_ids = ep.distinct_ids.unwrap_or(base.distinct_ids);
    let sequential_hits = ep.sequential_hits.unwrap_or(base.sequential_hits);
    let probe_min_distinct = ep.probe_min_distinct.unwrap_or(base.probe_min_distinct);
    let denied_ratio = ep.denied_ratio.unwrap_or(base.denied_ratio);
    let points = ep.points.unwrap_or(base.points);
    ensure!(
        distinct_ids >= 2 && sequential_hits >= 2 && probe_min_distinct >= 2,
        "api.bola.endpoints {}: thresholds must be at least 2",
        ep.path
    );
    ensure!(
        denied_ratio.is_finite() && (0.0..=1.0).contains(&denied_ratio),
        "api.bola.endpoints {}: denied_ratio must be in 0.0..=1.0",
        ep.path
    );
    ensure!(
        points.is_finite() && points >= 0.0,
        "api.bola.endpoints {}: points must be 0 or more",
        ep.path
    );
    let pattern = match ep.path.strip_suffix('*') {
        Some(prefix) => EndpointPattern::Prefix(prefix.to_string()),
        None => EndpointPattern::Exact(ep.path.clone()),
    };
    Ok(CompiledEndpointRule {
        pattern,
        methods: ep.method.iter().map(|m| m.to_ascii_uppercase()).collect(),
        distinct_ids,
        sequential_hits,
        probe_min_distinct,
        denied_ratio,
        points,
        mode: ep.mode.unwrap_or(base.mode),
    })
}
