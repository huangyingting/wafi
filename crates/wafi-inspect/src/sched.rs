//! Where the inspection layer meets the compute scheduler (`wafi-runtime`,
//! docs/performance/architecture.md §3). Small traits, so either side can
//! land first: `wafi-runtime` implements them, and until then the
//! defaults here run everything inline and cache nothing.

use std::hash::{BuildHasher, Hasher};
use std::sync::Mutex;

use crate::stage::{Cost, Findings};

/// Where work of a given cost runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// On the connection's own core, now.
    Inline,
    /// On the compute pool; the request waits for it without holding the core.
    Pool,
}

/// Decides [`Placement`] by cost, per module (`wafi-runtime`'s placer).
pub trait Placer: Send + Sync {
    fn place(&self, module: &str, cost: Cost) -> Placement;
}

/// Everything inline (no scheduler).
#[derive(Debug, Default, Clone, Copy)]
pub struct InlinePlacer;

impl Placer for InlinePlacer {
    fn place(&self, _module: &str, _cost: Cost) -> Placement {
        Placement::Inline
    }
}

/// The identity of a cached per-value result: which stage (and version),
/// which configuration snapshot, which value. The value enters as a keyed
/// hash (the cache owns the key, so an attacker cannot aim collisions),
/// together with its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub stage: u64,
    pub version: u32,
    pub snapshot: u64,
    pub value_hash: u64,
    pub value_len: usize,
}

/// A cache of per-value findings shared by stages and requests
/// (`wafi-runtime`'s result cache: bounded, S3-FIFO, snapshot-scoped).
pub trait ResultCache: Send + Sync {
    /// The key of `value` for `stage` (`version`) under `snapshot`.
    fn key(&self, stage: &str, version: u32, snapshot: u64, value: &[u8]) -> CacheKey;
    /// The findings kept for `value` under `key`. The value itself is passed
    /// too: a cache may key by the whole value (wafi-runtime's does), so a
    /// hash collision can never answer for another value.
    fn get(&self, key: &CacheKey, value: &[u8]) -> Option<Findings>;
    fn put(&self, key: CacheKey, value: &[u8], findings: &Findings);
}

/// Caches nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCache;

impl ResultCache for NoCache {
    fn key(&self, _stage: &str, version: u32, snapshot: u64, value: &[u8]) -> CacheKey {
        CacheKey {
            stage: 0,
            version,
            snapshot,
            value_hash: 0,
            value_len: value.len(),
        }
    }
    fn get(&self, _key: &CacheKey, _value: &[u8]) -> Option<Findings> {
        None
    }
    fn put(&self, _key: CacheKey, _value: &[u8], _findings: &Findings) {}
}

/// A small bounded cache for tests and for use before `wafi-runtime`'s:
/// keyed SipHash (a random key per cache), FIFO eviction past `capacity`.
#[derive(Debug)]
pub struct SimpleCache {
    hasher: std::collections::hash_map::RandomState,
    capacity: usize,
    inner: Mutex<(
        std::collections::HashMap<CacheKey, Findings>,
        std::collections::VecDeque<CacheKey>,
    )>,
}

impl SimpleCache {
    pub fn new(capacity: usize) -> Self {
        SimpleCache {
            hasher: Default::default(),
            capacity: capacity.max(1),
            inner: Mutex::default(),
        }
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.0.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ResultCache for SimpleCache {
    fn key(&self, stage: &str, version: u32, snapshot: u64, value: &[u8]) -> CacheKey {
        let mut s = self.hasher.build_hasher();
        s.write(stage.as_bytes());
        let stage = s.finish();
        let mut h = self.hasher.build_hasher();
        h.write(value);
        CacheKey {
            stage,
            version,
            snapshot,
            value_hash: h.finish(),
            value_len: value.len(),
        }
    }

    fn get(&self, key: &CacheKey, _value: &[u8]) -> Option<Findings> {
        self.inner.lock().ok()?.0.get(key).cloned()
    }

    fn put(&self, key: CacheKey, _value: &[u8], findings: &Findings) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let (map, order) = &mut *guard;
        if map.insert(key, findings.clone()).is_none() {
            order.push_back(key);
            while order.len() > self.capacity {
                if let Some(old) = order.pop_front() {
                    map.remove(&old);
                }
            }
        }
    }
}
