//! What a route does with its upstreams: load balancing, retries,
//! timeouts, bulkheads, the cache, client certificates and tracing.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use super::default_true;
use super::upstream::Circuit;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LbPolicy {
    /// In turn, by weight (smooth weighted round robin, as nginx).
    #[default]
    RoundRobin,
    /// The fewest requests in flight relative to weight.
    LeastConn,
    /// At random, by weight.
    Random,
    /// The first healthy one, in the order listed (failover).
    First,
    /// By client address (consistent: rendezvous hashing).
    IpHash,
    /// By a request header's value (consistent); round robin without it.
    Header,
    /// Sticky sessions: a cookie names the upstream a client was given.
    Cookie,
    /// Of two at random, the one with the lower latency times requests in
    /// flight, by weight.
    LeastLatency,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancing {
    #[serde(default)]
    pub policy: LbPolicy,
    /// One per upstream, in order (default 1 each).
    #[serde(default)]
    pub weights: Vec<u32>,
    /// `header`: the header hashed.
    pub header: Option<String>,
    /// `cookie`: its name (default `wafi_upstream`).
    pub cookie: Option<String>,
    /// `cookie`: lifetime; a session cookie by default.
    pub cookie_max_age_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RetryOn {
    /// The upstream could not be reached (nothing was sent).
    ConnectFailure,
    /// No response headers within the first-byte timeout.
    Timeout,
    #[serde(rename = "5xx")]
    Status5xx,
    #[serde(rename = "502")]
    Status502,
    #[serde(rename = "503")]
    Status503,
    #[serde(rename = "504")]
    Status504,
}

/// Retries go to the next upstream (the same one when there is one), for
/// requests whose body can be sent again. Methods that are not idempotent
/// (POST, PATCH) are retried only when nothing was sent, unless
/// `non_idempotent` (as nginx's `proxy_next_upstream`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Retries {
    /// Attempts in all (default: one per upstream); 1 means no retries.
    pub tries: Option<usize>,
    #[serde(default = "default_retry_on")]
    pub on: Vec<RetryOn>,
    #[serde(default)]
    pub non_idempotent: bool,
    /// Retries in flight at once are at most this share (%) of the route's
    /// requests in flight (as Envoy's retry budget), so an upstream that
    /// fails does not get its load multiplied. 100 lifts the limit.
    #[serde(default = "default_budget_percent")]
    pub budget_percent: u8,
    /// Retries in flight always allowed, whatever the share.
    #[serde(default = "default_budget_min")]
    pub budget_min: u32,
}

impl Default for Retries {
    fn default() -> Self {
        Self {
            tries: None,
            on: default_retry_on(),
            non_idempotent: false,
            budget_percent: default_budget_percent(),
            budget_min: default_budget_min(),
        }
    }
}

fn default_budget_percent() -> u8 {
    20
}

fn default_budget_min() -> u32 {
    10
}

/// Copies of a route's requests sent to another upstream, whose answers are
/// discarded (nginx's `mirror`, Envoy's request mirroring).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Mirror {
    pub upstream: String,
    /// The share (%) of requests copied.
    #[serde(default = "default_mirror_percent")]
    pub percent: u8,
    /// Copies in flight at once; beyond it requests are not copied.
    #[serde(default = "default_mirror_in_flight")]
    pub max_in_flight: usize,
    /// Requests with larger bodies are not copied.
    #[serde(default = "default_mirror_body")]
    pub max_body_bytes: usize,
    /// Copy the client's credentials (`Authorization`, `Cookie`, API keys
    /// and what `forward_auth` adds) too.
    #[serde(default)]
    pub forward_credentials: bool,
}

fn default_mirror_percent() -> u8 {
    100
}

fn default_mirror_in_flight() -> usize {
    64
}

fn default_mirror_body() -> usize {
    64 << 10
}

fn default_retry_on() -> Vec<RetryOn> {
    vec![
        RetryOn::ConnectFailure,
        RetryOn::Timeout,
        RetryOn::Status502,
        RetryOn::Status503,
        RetryOn::Status504,
    ]
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RouteTimeouts {
    pub connect_ms: Option<u64>,
    /// Until the response headers.
    pub first_byte_ms: Option<u64>,
    /// Longest silence between response stream chunks (`Some(0)` disables).
    pub idle_ms: Option<u64>,
    /// Hard wall-clock deadline for the entire request/response (`Some(0)` disables).
    pub total_ms: Option<u64>,
    /// Maximum time allowed to write the upstream request body (`Some(0)` disables).
    pub write_ms: Option<u64>,
}

/// A site's or route's `circuit`: what it sets holds, the rest is the
/// site's, then `[circuit]`'s.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RouteCircuit {
    pub open_ms: Option<u64>,
    pub consecutive_failures: Option<u32>,
    pub consecutive_5xx: Option<u32>,
    pub max_ejection_percent: Option<u8>,
    pub slow_start_ms: Option<u64>,
}

impl RouteCircuit {
    pub fn over(&self, base: Circuit) -> Circuit {
        Circuit {
            open_ms: self.open_ms.unwrap_or(base.open_ms),
            consecutive_failures: self
                .consecutive_failures
                .unwrap_or(base.consecutive_failures),
            consecutive_5xx: self.consecutive_5xx.unwrap_or(base.consecutive_5xx),
            max_ejection_percent: self
                .max_ejection_percent
                .unwrap_or(base.max_ejection_percent),
            slow_start_ms: self.slow_start_ms.unwrap_or(base.slow_start_ms),
        }
    }
}

/// Concurrency bulkhead and optional adaptive concurrency limiter isolating
/// slow or overloaded upstreams from healthy sibling sites on the same gateway.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BulkheadConfig {
    /// Maximum concurrent in-flight requests allowed for this site/route
    /// (`0` = unlimited).
    pub max_in_flight: usize,
    /// Maximum concurrent in-flight requests allowed per individual upstream
    /// (`0` = unlimited).
    pub max_upstream_in_flight: usize,
    /// Wait up to this many milliseconds for a bulkhead slot before shedding
    /// with `503 Service Unavailable` (`0` = fail immediately).
    pub queue_timeout_ms: u64,
    /// Value emitted in `Retry-After` on `503` bulkhead shedding.
    pub retry_after_secs: u64,
    /// Enable Gradient2 / Little's Law adaptive concurrency limiting bounded
    /// by `[adaptive_min_limit, max_in_flight]` when `max_in_flight > 0`.
    pub adaptive: bool,
    /// Minimum concurrency floor when `adaptive = true`.
    pub adaptive_min_limit: usize,
}

impl Default for BulkheadConfig {
    fn default() -> Self {
        Self {
            max_in_flight: 0,
            max_upstream_in_flight: 0,
            queue_timeout_ms: 0,
            retry_after_secs: 1,
            adaptive: false,
            adaptive_min_limit: 4,
        }
    }
}

/// An in-memory HTTP cache (RFC 9111) for a proxy site.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    /// Memory for the site's entries (those least likely to be used again,
    /// approximately least recently used, go first).
    #[serde(default = "default_cache_bytes")]
    pub max_bytes: u64,
    /// Larger responses are not kept.
    #[serde(default = "default_cache_entry_bytes")]
    pub max_entry_bytes: usize,
    /// For 200 responses that say nothing of freshness (nginx's
    /// `proxy_cache_valid`); 0: only what the upstream allows.
    #[serde(default)]
    pub default_ttl_secs: u64,
    /// A stale response served when the upstream fails (beyond what its
    /// `stale-if-error` allows).
    #[serde(default)]
    pub stale_if_error_secs: u64,
    /// A stale response served at once while it is refreshed behind (beyond
    /// what its `stale-while-revalidate` allows).
    #[serde(default)]
    pub stale_while_revalidate_secs: u64,
    /// What tells two requests apart.
    #[serde(default)]
    pub key: CacheKey,
    /// Concurrent misses for one entry: one goes upstream, the others wait
    /// for its response (up to this long), as nginx's `proxy_cache_lock`.
    #[serde(default = "default_cache_lock")]
    pub lock_timeout_ms: u64,
    /// Honour clients' `Cache-Control: no-cache` (off, as nginx and
    /// Varnish: clients could otherwise send every request upstream).
    #[serde(default)]
    pub honor_client_no_cache: bool,
}

/// A cache key beyond, or short of, host, path and query.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct CacheKey {
    /// Query parameters left out of the key, and of the upstream's request
    /// (`utm_*`: names beginning so; `*`: all).
    pub ignore_query: Vec<String>,
    /// Request headers whose values are part of the key.
    pub headers: Vec<String>,
    /// Cookies whose values are part of the key.
    pub cookies: Vec<String>,
}

fn default_cache_bytes() -> u64 {
    256 << 20
}

fn default_cache_entry_bytes() -> usize {
    8 << 20
}

fn default_cache_lock() -> u64 {
    5_000
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientCertMode {
    Required,
    Optional,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientCerts {
    /// CA certificates (PEM) client certificates must chain to.
    pub ca_file: PathBuf,
    /// Revocation lists (PEM).
    #[serde(default)]
    pub crl_files: Vec<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tracing {
    /// OTLP/HTTP traces endpoint (`http://collector:4318/v1/traces`).
    pub endpoint: String,
    /// Sent with each export (an API key, say).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Share of new traces recorded (0 to 1).
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
    /// Continue the client's trace (`traceparent`), keeping its sampling
    /// decision; else every request starts a trace.
    #[serde(default = "default_true")]
    pub accept_incoming: bool,
}

fn default_service_name() -> String {
    "wafi-gateway".into()
}

fn default_sample_ratio() -> f64 {
    1.0
}
