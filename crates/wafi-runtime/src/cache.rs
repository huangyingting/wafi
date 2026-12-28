//! A result cache shared by inspection stages.
//!
//! The WAF keeps a cross-request cache of values a rule found nothing in.
//! The coming stages (semantic analysers, schema checks, scorers) want the
//! same thing: a value seen before, with the same stage and configuration,
//! has the same answer. This is that cache for every stage:
//!
//! * **The key** is the stage ([`StageKey`]: an id and a version that
//!   changes with the stage's logic), the configuration snapshot the answer
//!   was computed under, and the value's normalised bytes, whole. A hit
//!   compares the bytes, so two values never share an answer by a hash
//!   collision. The map underneath (wafi-common's S3-FIFO `Cache`) places
//!   keys by a keyed hash seeded at random per cache, so requests cannot
//!   choose keys that collide.
//! * **Snapshots never mix.** A lookup under a new snapshot id cannot see
//!   an answer stored under an old one; [`ResultCache::retain_snapshot`]
//!   frees the old ones' room once a snapshot replaces them.
//! * **Bounded** by weight: each entry weighs its key's bytes plus a fixed
//!   overhead; values longer than [`ResultCache::max_value_len`] are not
//!   cached at all (rare, and expensive to keep).
//! * **No allocation on a lookup**: the key is assembled in a buffer kept
//!   per thread.

use std::cell::RefCell;
use std::time::Duration;

use wafi_common::cache::Cache;

/// A stage's identity in the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StageKey {
    /// Which stage.
    pub stage: u32,
    /// Its logic's version: bump it when the stage's answers change.
    pub version: u32,
}

/// Bytes of the key before the value: stage, version, snapshot.
const HEADER: usize = 16;

/// What an entry weighs beyond its key's bytes (its slot, value, queues).
const OVERHEAD: u64 = 64;

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Answers of stages for values, across requests.
pub struct ResultCache<V> {
    map: Cache<Vec<u8>, V>,
    max_value_len: usize,
    ttl: Option<Duration>,
}

impl<V: Clone> ResultCache<V> {
    /// A cache of at most `capacity` bytes of entries.
    pub fn new(capacity: u64) -> Self {
        Self {
            map: Cache::new(capacity),
            max_value_len: 4096,
            ttl: None,
        }
    }

    /// Values longer than `len` bytes are not cached (default 4096).
    pub fn max_value_len(mut self, len: usize) -> Self {
        self.max_value_len = len;
        self
    }

    /// Entries expire after `ttl` (default: kept until evicted).
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    fn with_key<R>(stage: StageKey, snapshot: u64, value: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
        SCRATCH.with(|scratch| {
            let mut key = scratch.borrow_mut();
            key.clear();
            key.extend_from_slice(&stage.stage.to_le_bytes());
            key.extend_from_slice(&stage.version.to_le_bytes());
            key.extend_from_slice(&snapshot.to_le_bytes());
            key.extend_from_slice(value);
            f(&key)
        })
    }

    /// The answer `stage` gave for `value` under `snapshot`, if kept.
    pub fn get(&self, stage: StageKey, snapshot: u64, value: &[u8]) -> Option<V> {
        if value.len() > self.max_value_len {
            return None;
        }
        Self::with_key(stage, snapshot, value, |key| self.map.get(key))
    }

    /// Keep `answer` for `value`.
    pub fn insert(&self, stage: StageKey, snapshot: u64, value: &[u8], answer: V) {
        if value.len() > self.max_value_len {
            return;
        }
        let key = Self::with_key(stage, snapshot, value, <[u8]>::to_vec);
        let weight = key.len() as u64 + OVERHEAD;
        self.map.insert(key, answer, weight, self.ttl);
    }

    /// The kept answer, or `compute`'s, kept.
    pub fn get_or_insert_with(
        &self,
        stage: StageKey,
        snapshot: u64,
        value: &[u8],
        compute: impl FnOnce() -> V,
    ) -> V {
        if let Some(answer) = self.get(stage, snapshot, value) {
            return answer;
        }
        let answer = compute();
        self.insert(stage, snapshot, value, answer.clone());
        answer
    }

    /// Drop every answer not of `snapshot` (after a configuration change).
    pub fn retain_snapshot(&self, snapshot: u64) {
        let want = snapshot.to_le_bytes();
        self.map
            .retain(|key, _| key.len() >= HEADER && key[8..16] == want);
    }

    /// Entries kept.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether none are kept.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Weight of the entries kept.
    pub fn weight(&self) -> u64 {
        self.map.weight()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SQL: StageKey = StageKey {
        stage: 1,
        version: 1,
    };

    #[test]
    fn answers_are_per_stage_version_snapshot_and_value() {
        let c = ResultCache::new(1 << 20);
        c.insert(SQL, 7, b"1 OR 1=1", true);
        assert_eq!(c.get(SQL, 7, b"1 OR 1=1"), Some(true));
        assert_eq!(c.get(SQL, 7, b"1 OR 1=2"), None);
        assert_eq!(c.get(SQL, 8, b"1 OR 1=1"), None, "another snapshot");
        assert_eq!(
            c.get(
                StageKey {
                    stage: 1,
                    version: 2
                },
                7,
                b"1 OR 1=1"
            ),
            None,
            "another version"
        );
        assert_eq!(
            c.get(
                StageKey {
                    stage: 2,
                    version: 1
                },
                7,
                b"1 OR 1=1"
            ),
            None,
            "another stage"
        );
    }

    #[test]
    fn a_new_snapshot_frees_the_old() {
        let c = ResultCache::new(1 << 20);
        for i in 0..100u32 {
            c.insert(SQL, 1, &i.to_le_bytes(), i);
            c.insert(SQL, 2, &i.to_le_bytes(), i + 1);
        }
        c.retain_snapshot(2);
        assert_eq!(c.len(), 100);
        assert_eq!(c.get(SQL, 1, &5u32.to_le_bytes()), None);
        assert_eq!(c.get(SQL, 2, &5u32.to_le_bytes()), Some(6));
    }

    #[test]
    fn long_values_are_not_kept_and_the_weight_is_bounded() {
        let c = ResultCache::new(64 * 1024).max_value_len(100);
        c.insert(SQL, 1, &[b'a'; 101], 1);
        assert!(c.is_empty());
        for i in 0..100_000u32 {
            c.insert(SQL, 1, &i.to_le_bytes(), i);
        }
        assert!(c.weight() <= 64 * 1024, "{}", c.weight());
    }

    #[test]
    fn get_or_insert_computes_once() {
        let c = ResultCache::new(1 << 20);
        let mut calls = 0;
        for _ in 0..3 {
            let v = c.get_or_insert_with(SQL, 1, b"x", || {
                calls += 1;
                42
            });
            assert_eq!(v, 42);
        }
        assert_eq!(calls, 1);
    }
}
