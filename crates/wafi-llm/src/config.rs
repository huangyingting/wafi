//! LLM API configuration: the top-level keys this module owns (models,
//! providers, pools, quotas and request limits).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::ensure;
use serde::Deserialize;

/// The top-level keys this module owns in the gateway configuration.
pub const CONFIG_KEYS: &[&str] = &[
    "backend_api_key_file",
    "node_table_file",
    "max_concurrent_requests",
    "max_attempts",
    "stream_coalesce_ms",
    "request_limits",
    "models",
    "providers",
    "pools",
    "load_aware_routing",
    "prefix_affinity",
    "llm_cache",
    "pool_health_check",
    "max_retry_after_secs",
];

/// `[llm_cache]`: exact-match answers, kept by this process.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// Answers and their bookkeeping kept at most.
    #[serde(default = "default_cache_bytes")]
    pub max_bytes: u64,
    /// A larger answer is not kept.
    #[serde(default = "default_cache_entry_bytes")]
    pub max_entry_bytes: u64,
    #[serde(default = "default_cache_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_cache_endpoints")]
    pub endpoints: Vec<CacheEndpoint>,
    /// Also keep answers to requests whose answer may differ next time (a
    /// temperature other than 0, or none given).
    #[serde(default)]
    pub nondeterministic: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CacheEndpoint {
    Chat,
    Completions,
    Responses,
    Embeddings,
}

fn default_cache_bytes() -> u64 {
    256 << 20
}

fn default_cache_entry_bytes() -> u64 {
    64 << 10
}

fn default_cache_ttl_secs() -> u64 {
    3600
}

fn default_cache_endpoints() -> Vec<CacheEndpoint> {
    use CacheEndpoint::{Chat, Completions, Embeddings, Responses};
    vec![Chat, Completions, Responses, Embeddings]
}

impl CacheConfig {
    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1 << 20..=64 << 30).contains(&self.max_bytes),
            "llm_cache.max_bytes must be from 1 MiB to 64 GiB"
        );
        ensure!(
            (1 << 10..=32 << 20).contains(&self.max_entry_bytes)
                && self.max_entry_bytes <= self.max_bytes / 4,
            "llm_cache.max_entry_bytes must be from 1 KiB to 32 MiB and at most a quarter of max_bytes"
        );
        ensure!(
            (1..=7 * 86_400).contains(&self.ttl_secs),
            "llm_cache.ttl_secs must be from 1 to 604800"
        );
        ensure!(
            !self.endpoints.is_empty(),
            "llm_cache.endpoints names no endpoint"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Shared secret presented to backends (vLLM `--api-key`).
    pub backend_api_key_file: Option<PathBuf>,
    /// Last node table from the orchestrator (`PUT /admin/v1/nodes`), so a
    /// restarted gateway serves immediately instead of waiting for the next
    /// push.
    pub node_table_file: Option<PathBuf>,
    /// Upper bound on concurrent proxied requests across all keys.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_requests: usize,
    /// Backends tried per request (only before any byte reaches the client).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    /// A streamed completion's events that arrive within this many
    /// milliseconds of its last write to the client wait for the window's
    /// end and go out together: one read, TLS record and write for several
    /// tokens. The first token, and one after a quieter spell, go at once;
    /// none waits longer than the window. 0 writes every read at once.
    #[serde(default = "default_stream_coalesce_ms")]
    pub stream_coalesce_ms: u64,
    #[serde(default)]
    pub request_limits: RequestLimits,
    /// Public model names and where requests for them go. Without models,
    /// every pool is exposed under its own name.
    #[serde(default)]
    pub models: Vec<ModelRoute>,
    /// External OpenAI-compatible endpoints usable as targets.
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// Backends defined in configuration (use without an orchestrator);
    /// merged with the orchestrator's nodes of the same pool.
    #[serde(default)]
    pub pools: Vec<StaticPool>,
    /// Choose nodes by their own queue and KV cache use (vLLM's
    /// `/metrics`), not only the gateway's in-flight counts. Absent: off.
    #[serde(default)]
    pub load_aware_routing: Option<LoadAwareRouting>,
    /// Send requests that start with the same prompt to the same node, for
    /// its prefix cache. Absent: off.
    #[serde(default)]
    pub prefix_affinity: Option<PrefixAffinity>,
    /// Answer a repeated request from this gateway's memory. Absent: off.
    #[serde(default)]
    pub llm_cache: Option<CacheConfig>,
    /// Probe pool nodes and prefer those that answer. Absent: off.
    #[serde(default)]
    pub pool_health_check: Option<PoolHealthCheck>,
    /// The longest an upstream's `Retry-After` is honoured for; 0: ignored.
    #[serde(default = "default_max_retry_after_secs")]
    pub max_retry_after_secs: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            backend_api_key_file: None,
            node_table_file: None,
            max_concurrent_requests: default_max_concurrent(),
            max_attempts: default_max_attempts(),
            stream_coalesce_ms: default_stream_coalesce_ms(),
            request_limits: RequestLimits::default(),
            models: Vec::new(),
            providers: Vec::new(),
            pools: Vec::new(),
            load_aware_routing: None,
            prefix_affinity: None,
            llm_cache: None,
            pool_health_check: None,
            max_retry_after_secs: default_max_retry_after_secs(),
        }
    }
}

impl LlmConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(self.max_attempts >= 1, "max_attempts must be at least 1");
        ensure!(
            self.stream_coalesce_ms <= MAX_STREAM_COALESCE_MS,
            "stream_coalesce_ms must be at most {MAX_STREAM_COALESCE_MS}"
        );
        let providers: HashSet<&str> = self.providers.iter().map(|p| p.name.as_str()).collect();
        ensure!(
            providers.len() == self.providers.len(),
            "duplicate provider names"
        );
        for provider in &self.providers {
            crate::nodes::validate_provider_base_url(&provider.base_url).map_err(|reason| {
                anyhow::anyhow!("provider {} invalid base_url: {reason}", provider.name)
            })?;
        }
        let pools: HashSet<&str> = self.pools.iter().map(|p| p.name.as_str()).collect();
        ensure!(pools.len() == self.pools.len(), "duplicate pool names");
        for pool in &self.pools {
            for url in &pool.backends {
                crate::nodes::validate_node_base_url(url).map_err(|reason| {
                    anyhow::anyhow!("pool {} invalid backend url: {reason}", pool.name)
                })?;
            }
        }
        if let Some(routing) = &self.load_aware_routing {
            ensure!(
                (100..=60_000).contains(&routing.interval_ms),
                "load_aware_routing.interval_ms must be from 100 to 60000"
            );
        }
        if let Some(affinity) = &self.prefix_affinity {
            ensure!(
                (64..=65_536).contains(&affinity.prefix_bytes),
                "prefix_affinity.prefix_bytes must be from 64 to 65536"
            );
            ensure!(
                affinity.load_factor > 1.0 && affinity.load_factor <= 10.0,
                "prefix_affinity.load_factor must be over 1 and at most 10"
            );
            ensure!(
                affinity.min_inflight >= 1,
                "prefix_affinity.min_inflight must be at least 1"
            );
        }
        if let Some(cache) = &self.llm_cache {
            cache.validate()?;
        }
        if let Some(check) = &self.pool_health_check {
            check.validate()?;
        }
        ensure!(
            self.max_retry_after_secs <= 3600,
            "max_retry_after_secs must be at most 3600"
        );
        let mut names = HashSet::new();
        for route in &self.models {
            ensure!(
                names.insert(route.name.as_str()),
                "duplicate model {}",
                route.name
            );
            ensure!(
                !route.targets.is_empty(),
                "model {} has no targets",
                route.name
            );
            for target in &route.targets {
                if let Some(price) = target.price {
                    ensure!(
                        [price.input_per_million, price.output_per_million]
                            .iter()
                            .all(|p| (0.0..=MAX_PRICE_PER_MILLION).contains(p)),
                        "model {}: prices must be from 0 to {MAX_PRICE_PER_MILLION} per million",
                        route.name
                    );
                }
                match (&target.pool, &target.provider) {
                    (Some(_), None) => {}
                    (None, Some(p)) => ensure!(
                        providers.contains(p.as_str()),
                        "model {} uses unknown provider {p}",
                        route.name
                    ),
                    _ => anyhow::bail!(
                        "each target of model {} needs exactly one of pool or provider",
                        route.name
                    ),
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Targets in order; the next one only when the previous cannot serve.
    #[default]
    Priority,
    /// Spread by weight; the others remain fallbacks.
    Weighted,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoute {
    /// Name clients send in `model` (or the Azure deployment name).
    pub name: String,
    #[serde(default)]
    pub strategy: Strategy,
    pub targets: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// A pool of WaFi nodes or static backends.
    pub pool: Option<String>,
    /// An external provider.
    pub provider: Option<String>,
    /// Model name sent upstream; defaults to the pool name, or the route name
    /// for providers.
    pub model: Option<String>,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// What this target charges, for cost accounting. Absent: not counted.
    #[serde(default)]
    pub price: Option<Price>,
}

/// Prices per million tokens, in whatever currency the operator counts in.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    pub input_per_million: f64,
    pub output_per_million: f64,
}

/// A price above this is a mistake.
const MAX_PRICE_PER_MILLION: f64 = 1_000_000.0;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub name: String,
    /// OpenAI-compatible base URL including the version path, e.g.
    /// https://x.openai.azure.com/openai/v1 or https://api.openai.com/v1.
    pub base_url: String,
    #[serde(default)]
    pub auth: ProviderAuth,
    /// Extra request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ProviderAuth {
    #[default]
    None,
    /// Key from a file, sent as `Authorization: Bearer` or in `header`
    /// (e.g. `api-key` for Azure OpenAI).
    ApiKey {
        key_file: PathBuf,
        #[serde(default = "default_auth_header")]
        header: String,
    },
    /// Entra token of the VM's managed identity for `resource`.
    ManagedIdentity {
        #[serde(default = "default_cognitive_resource")]
        resource: String,
        client_id: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPool {
    pub name: String,
    /// Backend base URLs (without `/v1`).
    pub backends: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LoadAwareRouting {
    /// How often each ready node's `/metrics` is read.
    pub interval_ms: u64,
}

impl Default for LoadAwareRouting {
    fn default() -> Self {
        Self { interval_ms: 1000 }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PrefixAffinity {
    /// How much of the prompt's start decides the node.
    pub prefix_bytes: usize,
    /// A node takes a request by its prefix while it has fewer in flight
    /// than this times the pool's mean...
    pub load_factor: f64,
    /// ...or fewer than this.
    pub min_inflight: u64,
}

impl Default for PrefixAffinity {
    fn default() -> Self {
        Self {
            prefix_bytes: 4096,
            load_factor: 1.25,
            min_inflight: 8,
        }
    }
}

/// `[pool_health_check]`: `GET <path>` on every ready pool node.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PoolHealthCheck {
    /// The node's health endpoint; any 2xx answer passes.
    pub path: String,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    /// Failed probes in a row that mark a node unhealthy.
    pub fails: u32,
    /// Successful probes in a row that bring it back.
    pub passes: u32,
}

impl Default for PoolHealthCheck {
    fn default() -> Self {
        Self {
            path: "/health".into(),
            interval_ms: 5000,
            timeout_ms: 2000,
            fails: 3,
            passes: 2,
        }
    }
}

impl PoolHealthCheck {
    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.path.starts_with('/')
                && self.path.bytes().all(|b| b.is_ascii_graphic() && b != b'#'),
            "pool_health_check.path must be an absolute path"
        );
        ensure!(
            (100..=60_000).contains(&self.interval_ms),
            "pool_health_check.interval_ms must be from 100 to 60000"
        );
        ensure!(
            (100..=60_000).contains(&self.timeout_ms),
            "pool_health_check.timeout_ms must be from 100 to 60000"
        );
        ensure!(
            (1..=100).contains(&self.fails) && (1..=100).contains(&self.passes),
            "pool_health_check.fails and passes must be from 1 to 100"
        );
        Ok(())
    }
}

/// Positive validation of request parameters that drive backend cost.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RequestLimits {
    pub max_output_tokens: u64,
    pub max_n: u64,
    pub max_messages: usize,
    pub max_logprobs: u64,
    pub max_stop_sequences: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_output_tokens: 16_384,
            max_n: 4,
            max_messages: 2_048,
            max_logprobs: 20,
            max_stop_sequences: 8,
        }
    }
}

fn default_weight() -> u32 {
    1
}

fn default_auth_header() -> String {
    "authorization".into()
}

fn default_cognitive_resource() -> String {
    "https://cognitiveservices.azure.com".into()
}

fn default_max_concurrent() -> usize {
    2048
}

fn default_max_attempts() -> usize {
    3
}

fn default_max_retry_after_secs() -> u64 {
    60
}

/// The longest coalescing window allowed: beyond it a stream stutters.
pub const MAX_STREAM_COALESCE_MS: u64 = 100;

fn default_stream_coalesce_ms() -> u64 {
    0
}
