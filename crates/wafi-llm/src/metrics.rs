//! Prometheus metrics of the LLM API, registered in the core's registry
//! (`wafi_gateway_*`).

use wafi_common::metrics::{
    Collector, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry,
};

/// Prompt-injection model latency (process-wide: models are shared across
/// policy reloads).
pub static GUARD_SECONDS: std::sync::LazyLock<Histogram> = std::sync::LazyLock::new(|| {
    Histogram::with_opts(
        HistogramOpts::new(
            "wafi_gateway_injection_model_seconds",
            "Prompt-injection model time to a verdict, queueing included",
        )
        .buckets(vec![0.01, 0.025, 0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2]),
    )
    .unwrap()
});

/// Texts per prompt-injection model batch.
pub static GUARD_BATCH: std::sync::LazyLock<Histogram> = std::sync::LazyLock::new(|| {
    Histogram::with_opts(
        HistogramOpts::new(
            "wafi_gateway_injection_model_batch_size",
            "Texts scored together by the prompt-injection model",
        )
        .buckets(vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0]),
    )
    .unwrap()
});

/// Prompt-injection model outcomes: injection, safe, cached, skipped,
/// timeout, overloaded (no verdict at once: the queue would outlast the
/// timeout), error.
pub static GUARD_RESULTS: std::sync::LazyLock<IntCounterVec> = std::sync::LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "wafi_gateway_injection_model_results_total",
            "Prompt-injection model verdicts by result",
        ),
        &["result"],
    )
    .unwrap()
});

pub struct LlmMetrics {
    pub requests: IntCounterVec,
    pub duration: HistogramVec,
    pub ttft: HistogramVec,
    pub tokens: IntCounterVec,
    /// Cost in millionths of the price table's currency unit.
    pub cost: IntCounterVec,
    pub inflight: IntGauge,
    pub cache_hits: IntCounterVec,
    pub cache_misses: IntCounterVec,
    pub cache_evictions: IntCounter,
    pub cache_bytes: IntGauge,
    pub upstream_attempts: IntCounterVec,
    pub node_inflight: IntGaugeVec,
    pub node_ready: IntGaugeVec,
    pub node_healthy: IntGaugeVec,
    pub node_probe_failures: IntCounterVec,
    pub table_version: IntGauge,
    pub node_waiting: IntGaugeVec,
    pub node_kv_cache: IntGaugeVec,
    pub node_scrape_failures: IntCounterVec,
    pub affinity: IntCounterVec,
}

impl LlmMetrics {
    /// Create and register them (`registry`: the core's; `shared`: for
    /// process-wide collectors).
    pub fn register(registry: &Registry, shared: &Registry) -> Self {
        let latency_buckets = vec![
            0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
        ];
        let requests = IntCounterVec::new(
            Opts::new(
                "requests_total",
                "Completed requests by model, status and outcome",
            ),
            &["model", "status", "outcome"],
        )
        .unwrap();
        let duration = HistogramVec::new(
            HistogramOpts::new("request_duration_seconds", "End-to-end request duration")
                .buckets(latency_buckets.clone()),
            &["model"],
        )
        .unwrap();
        let ttft = HistogramVec::new(
            HistogramOpts::new(
                "time_to_first_byte_seconds",
                "Time until the first response byte (first token for streams)",
            )
            .buckets(latency_buckets),
            &["model"],
        )
        .unwrap();
        let tokens = IntCounterVec::new(
            Opts::new("tokens_total", "Tokens by model and kind"),
            &["model", "kind"],
        )
        .unwrap();
        let inflight =
            IntGauge::new("inflight_requests", "Requests currently being proxied").unwrap();
        let cost = IntCounterVec::new(
            Opts::new(
                "cost_micros_total",
                "Cost by model, in millionths of the price table's currency unit",
            ),
            &["model"],
        )
        .unwrap();
        let cache_hits = IntCounterVec::new(
            Opts::new(
                "llm_cache_hits_total",
                "Answers served from the cache, by model",
            ),
            &["model"],
        )
        .unwrap();
        let cache_misses = IntCounterVec::new(
            Opts::new(
                "llm_cache_misses_total",
                "Cacheable requests not found in the cache, by model",
            ),
            &["model"],
        )
        .unwrap();
        let cache_evictions = IntCounter::new(
            "llm_cache_evictions_total",
            "Cached answers dropped to make room",
        )
        .unwrap();
        let cache_bytes =
            IntGauge::new("llm_cache_bytes", "Bytes held by the answer cache").unwrap();
        let upstream_attempts = IntCounterVec::new(
            Opts::new(
                "upstream_attempts_total",
                "Backend attempts by node and outcome",
            ),
            &["node", "outcome"],
        )
        .unwrap();
        let node_inflight = IntGaugeVec::new(
            Opts::new("node_inflight_requests", "In-flight requests per node"),
            &["node", "region", "model"],
        )
        .unwrap();
        let node_ready = IntGaugeVec::new(
            Opts::new("node_ready", "1 when the node accepts new requests"),
            &["node", "region", "model"],
        )
        .unwrap();
        let table_version =
            IntGauge::new("node_table_version", "Version of the node table in use").unwrap();
        let node_healthy = IntGaugeVec::new(
            Opts::new("node_healthy", "0 while the node fails its health checks"),
            &["node", "region", "model"],
        )
        .unwrap();
        let node_probe_failures = IntCounterVec::new(
            Opts::new(
                "node_probe_failures_total",
                "Health probes a node did not pass",
            ),
            &["node"],
        )
        .unwrap();
        let node_waiting = IntGaugeVec::new(
            Opts::new(
                "node_waiting_requests",
                "Requests queued on the node, from its last fresh scrape",
            ),
            &["node", "region", "model"],
        )
        .unwrap();
        let node_kv_cache = IntGaugeVec::new(
            Opts::new(
                "node_kv_cache_usage_permille",
                "The node's KV cache in use, in thousandths, from its last fresh scrape",
            ),
            &["node", "region", "model"],
        )
        .unwrap();
        let node_scrape_failures = IntCounterVec::new(
            Opts::new(
                "node_scrape_failures_total",
                "Scrapes of a node's /metrics that gave no load",
            ),
            &["node"],
        )
        .unwrap();
        let affinity = IntCounterVec::new(
            Opts::new(
                "prefix_affinity_total",
                "Requests placed by prompt prefix, by result",
            ),
            &["result"],
        )
        .unwrap();
        for collector in [
            Box::new(requests.clone()) as Box<dyn Collector>,
            Box::new(duration.clone()),
            Box::new(ttft.clone()),
            Box::new(tokens.clone()),
            Box::new(cost.clone()),
            Box::new(inflight.clone()),
            Box::new(cache_hits.clone()),
            Box::new(cache_misses.clone()),
            Box::new(cache_evictions.clone()),
            Box::new(cache_bytes.clone()),
            Box::new(upstream_attempts.clone()),
            Box::new(node_inflight.clone()),
            Box::new(node_ready.clone()),
            Box::new(node_healthy.clone()),
            Box::new(node_probe_failures.clone()),
            Box::new(table_version.clone()),
            Box::new(node_waiting.clone()),
            Box::new(node_kv_cache.clone()),
            Box::new(node_scrape_failures.clone()),
            Box::new(affinity.clone()),
        ] {
            registry.register(collector).unwrap();
        }
        // Several gateways in one process (tests) share the statics.
        let _ = shared.register(Box::new(GUARD_SECONDS.clone()));
        let _ = shared.register(Box::new(GUARD_RESULTS.clone()));
        let _ = shared.register(Box::new(GUARD_BATCH.clone()));
        Self {
            requests,
            duration,
            ttft,
            tokens,
            cost,
            inflight,
            cache_hits,
            cache_misses,
            cache_evictions,
            cache_bytes,
            upstream_attempts,
            node_inflight,
            node_ready,
            node_healthy,
            node_probe_failures,
            table_version,
            node_waiting,
            node_kv_cache,
            node_scrape_failures,
            affinity,
        }
    }

    /// Node gauges from the current table.
    pub fn refresh_nodes(
        &self,
        nodes: &crate::nodes::NodeRegistry,
        max_load_age: Option<std::time::Duration>,
    ) {
        self.node_inflight.reset();
        self.node_ready.reset();
        self.node_healthy.reset();
        self.node_waiting.reset();
        self.node_kv_cache.reset();
        for node in nodes.nodes() {
            let labels = [node.id.as_str(), node.region.as_str(), node.model.as_str()];
            self.node_inflight
                .with_label_values(&labels)
                .set(node.inflight() as i64);
            self.node_ready
                .with_label_values(&labels)
                .set(i64::from(node.is_ready()));
            self.node_healthy
                .with_label_values(&labels)
                .set(i64::from(node.is_healthy()));
            if let Some(load) = max_load_age.and_then(|age| node.load_within(age)) {
                self.node_waiting
                    .with_label_values(&labels)
                    .set(i64::from(load.waiting));
                self.node_kv_cache
                    .with_label_values(&labels)
                    .set(i64::from(load.kv_permille));
            }
        }
        self.table_version.set(nodes.version() as i64);
    }
}
