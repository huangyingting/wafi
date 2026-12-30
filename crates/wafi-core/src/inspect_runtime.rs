//! Where the inspection layer (`wafi-inspect`) meets this gateway's compute
//! scheduler (`wafi-runtime`): its placement by cost and its result cache
//! (docs/performance/architecture.md §10). `wafi-inspect` defines the
//! traits and depends on neither; these adapters implement them here, the
//! one crate that holds both.

use std::collections::HashMap;
use std::sync::Mutex;

use wafi_inspect::sched::{CacheKey, Placement, Placer, ResultCache};
use wafi_inspect::stage::{Cost, Findings};
use wafi_runtime::StageKey;

/// Placement by cost, with the gateway's rule: work of `edge.waf_offload_bytes`
/// or more runs on the compute pool, smaller work inline; 0 keeps
/// everything inline (as [`crate::compute::Offload`] decides for the WAF,
/// decoding and the body checks).
#[derive(Debug, Clone)]
pub struct RuntimePlacer {
    /// Per module (`waf`, `decode`, `check`, `inspect`, ...): the cost from
    /// which work goes to the pool; modules not listed use `default`.
    thresholds: HashMap<String, u64>,
    default: u64,
}

impl RuntimePlacer {
    /// The gateway's placer: every module at `edge.waf_offload_bytes`.
    pub fn new(edge: &crate::config::Edge) -> Self {
        Self {
            thresholds: HashMap::new(),
            default: edge.waf_offload_bytes as u64,
        }
    }

    /// A module with its own threshold (0: always inline).
    pub fn module(mut self, name: &str, threshold: u64) -> Self {
        self.thresholds.insert(name.to_string(), threshold);
        self
    }
}

impl Placer for RuntimePlacer {
    fn place(&self, module: &str, cost: Cost) -> Placement {
        let threshold = self.thresholds.get(module).copied().unwrap_or(self.default);
        if threshold == 0 || cost.0 < threshold {
            Placement::Inline
        } else {
            Placement::Pool
        }
    }
}

/// The shared result cache of `wafi-runtime`, as `wafi-inspect`'s: bounded
/// (S3-FIFO), keyed by the stage, its version, the configuration snapshot
/// and the whole value (so no collision can answer for another value),
/// values over its length limit never cached.
pub struct RuntimeCache {
    cache: wafi_runtime::ResultCache<Findings>,
    /// Stage ids to the small numbers `wafi-runtime` keys by, assigned in
    /// order of first use (no hash: two stages never share a number).
    stages: Mutex<HashMap<String, u32>>,
}

impl RuntimeCache {
    /// A cache of at most `capacity` bytes of entries.
    pub fn new(capacity: u64) -> Self {
        Self {
            cache: wafi_runtime::ResultCache::new(capacity),
            stages: Mutex::new(HashMap::new()),
        }
    }

    fn stage_number(&self, stage: &str) -> u32 {
        let mut stages = self.stages.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&n) = stages.get(stage) {
            return n;
        }
        let n = stages.len() as u32;
        stages.insert(stage.to_string(), n);
        n
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Drop every answer not of `snapshot` (after a configuration change).
    pub fn retain_snapshot(&self, snapshot: u64) {
        self.cache.retain_snapshot(snapshot);
    }
}

impl ResultCache for RuntimeCache {
    fn key(&self, stage: &str, version: u32, snapshot: u64, value: &[u8]) -> CacheKey {
        CacheKey {
            stage: u64::from(self.stage_number(stage)),
            version,
            snapshot,
            // The value itself is the key (`get`/`put` receive it): no hash.
            value_hash: 0,
            value_len: value.len(),
        }
    }

    fn get(&self, key: &CacheKey, value: &[u8]) -> Option<Findings> {
        self.cache.get(stage_key(key), key.snapshot, value)
    }

    fn put(&self, key: CacheKey, value: &[u8], findings: &Findings) {
        self.cache
            .insert(stage_key(&key), key.snapshot, value, findings.clone());
    }
}

fn stage_key(key: &CacheKey) -> StageKey {
    StageKey {
        stage: key.stage as u32,
        version: key.version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wafi_inspect::ir::{Config, Ir, Request, Value};
    use wafi_inspect::stage::{Evidence, Finding, Reads, Stage, StageCtx, Tier};
    use wafi_inspect::{Cascade, Outcome, VerdictPolicy};

    fn edge(offload: usize) -> crate::config::Edge {
        crate::config::Edge {
            waf_offload_bytes: offload,
            ..crate::config::Edge::default()
        }
    }

    #[test]
    fn placement_follows_the_offload_threshold() {
        let placer = RuntimePlacer::new(&edge(16 << 10));
        assert_eq!(placer.place("waf", Cost(100)), Placement::Inline);
        assert_eq!(placer.place("waf", Cost(16 << 10)), Placement::Pool);
        assert_eq!(placer.place("inspect", Cost(1 << 20)), Placement::Pool);
        // 0: everything inline, as the edge's own offload rule.
        let inline = RuntimePlacer::new(&edge(0));
        assert_eq!(inline.place("waf", Cost(u64::MAX)), Placement::Inline);
        let custom = RuntimePlacer::new(&edge(16 << 10)).module("decode", 1);
        assert_eq!(custom.place("decode", Cost(1)), Placement::Pool);
    }

    /// A per-value stage that finds `needle`, counting its calls.
    struct Needle {
        calls: AtomicUsize,
        version: u32,
    }

    impl Stage for Needle {
        fn id(&self) -> &str {
            "needle"
        }
        fn version(&self) -> u32 {
            self.version
        }
        fn reads(&self) -> Reads {
            Reads {
                values: true,
                ..Reads::default()
            }
        }
        fn cost(&self, _ir: &Ir<'_>) -> Cost {
            Cost(1)
        }
        fn per_value(&self) -> bool {
            true
        }
        fn inspect(&self, _ir: &Ir<'_>, _ctx: &StageCtx) -> Findings {
            Vec::new()
        }
        fn inspect_value(&self, value: Value<'_>, _ir: &Ir<'_>) -> Findings {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if value.text.contains("needle") {
                vec![Finding {
                    kind: "needle".into(),
                    tier: Tier::High,
                    evidence: Evidence::value(value.source, value.name),
                    confidence: 1.0,
                }]
            } else {
                Vec::new()
            }
        }
    }

    fn request(query: &str) -> Request {
        Request {
            method: "GET".into(),
            target: format!("/?{query}"),
            protocol: "HTTP/1.1".into(),
            ..Request::default()
        }
    }

    #[test]
    fn the_runtime_cache_serves_values_across_requests_and_snapshots() {
        let cache = Arc::new(RuntimeCache::new(1 << 20));
        let stage = Arc::new(Needle {
            calls: AtomicUsize::new(0),
            version: 1,
        });
        let cascade = Cascade::new(VerdictPolicy::default())
            .stage(stage.clone(), true)
            .placer(Arc::new(RuntimePlacer::new(&edge(16 << 10))))
            .cache(cache.clone());
        let config = Arc::new(Config {
            snapshot: 7,
            ..Config::default()
        });
        let first = request("a=needle&b=plain");
        let verdict = cascade.run(&Ir::new(config.clone(), &first));
        assert_eq!(verdict.outcome, Outcome::Block);
        assert_eq!(stage.calls.load(Ordering::Relaxed), 2);
        // The same values under other names: answered from the cache, and
        // the finding names this request's value.
        let second = request("x=needle&y=plain");
        let verdict = cascade.run(&Ir::new(config.clone(), &second));
        assert_eq!(verdict.outcome, Outcome::Block);
        assert_eq!(verdict.cache_hits, 2);
        assert_eq!(stage.calls.load(Ordering::Relaxed), 2);
        assert_eq!(verdict.findings[0].evidence.name.as_deref(), Some("x"));
        // A new snapshot never sees the old answers.
        let next = Arc::new(Config {
            snapshot: 8,
            ..Config::default()
        });
        let verdict = cascade.run(&Ir::new(next, &second));
        assert_eq!(verdict.cache_hits, 0);
        assert_eq!(stage.calls.load(Ordering::Relaxed), 4);
        cache.retain_snapshot(8);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn stages_never_share_cache_entries() {
        let cache = RuntimeCache::new(1 << 20);
        let a = cache.key("a", 1, 0, b"v");
        let b = cache.key("b", 1, 0, b"v");
        assert_ne!(a.stage, b.stage);
        cache.put(a, b"v", &Vec::new());
        assert!(cache.get(&a, b"v").is_some());
        assert!(cache.get(&b, b"v").is_none());
        // Another version of the same stage neither.
        let a2 = cache.key("a", 2, 0, b"v");
        assert!(cache.get(&a2, b"v").is_none());
    }
}
