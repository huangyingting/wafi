//! `wafi_common::cache::Cache` against `moka` 0.12.16 (`sync::Cache` with a
//! weigher and per-entry expiry, as the response cache used it), and
//! against a model of what ours promises.
//!
//! Both evict approximately, by different policies (README.md): ours as
//! S3-FIFO per shard (crates/wafi-common/src/cache.rs), `moka` by TinyLFU.
//! Neither is an exact LRU, so the tests check the contract ours documents:
//! - where nothing is evicted (the capacity holds everything), random
//!   operations answer exactly as a map would, and as `moka` does;
//! - with evictions, one thread: a key answers its latest value or
//!   nothing, never a value removed, replaced or never set; a value just
//!   set (and not heavier than the capacity) is there; the weight stays
//!   within the capacity and equals the weights of the entries present;
//! - expiry: both drop entries past their lifetime;
//! - from many threads: never a value of another key, the weight over the
//!   capacity by no more than the insertions in flight, within it once
//!   quiet, and exact again where nothing is evicted;
//! - keys whose hashes all collide (chained in ours) change nothing.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use wafi_common::cache::Cache;
use wafi_compare::{self as compare, Rng, each, same};

#[derive(Clone, Debug)]
enum Op {
    Get(u16),
    Insert(u16, u32, u64),
    Retain(u16),
    Clear,
}

fn ops(rng: &mut Rng, keys: u16, max_weight: u64) -> Vec<Op> {
    (0..rng.usize(1..300))
        .map(|_| match rng.u8(..20) {
            0 => Op::Retain(rng.u16(1..5)),
            1 if rng.u8(..10) == 0 => Op::Clear,
            2..=9 => Op::Insert(rng.u16(..keys), rng.u32(..), rng.u64(0..=max_weight)),
            _ => Op::Get(rng.u16(..keys)),
        })
        .collect()
}

/// An exact LRU of weights, most recent last.
struct Model {
    capacity: u64,
    entries: VecDeque<(u16, u32, u64)>,
}

impl Model {
    fn weight(&self) -> u64 {
        self.entries.iter().map(|e| e.2).sum()
    }

    fn get(&mut self, k: u16) -> Option<u32> {
        let i = self.entries.iter().position(|e| e.0 == k)?;
        let e = self.entries.remove(i).unwrap();
        self.entries.push_back(e);
        Some(e.1)
    }

    fn insert(&mut self, k: u16, v: u32, w: u64) {
        self.entries.retain(|e| e.0 != k);
        if w > self.capacity {
            return;
        }
        while self.weight() + w > self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((k, v, w));
    }
}

/// Keep entries whose key is not a multiple of `m`.
fn kept(k: u16, m: u16) -> bool {
    !k.is_multiple_of(m)
}

/// The contract, one thread, under evictions: `model` holds what each key
/// may answer (its latest value and weight); the cache holds a subset.
fn contract<K: std::hash::Hash + Eq + Clone + std::fmt::Debug>(
    lru: &Cache<K, u32>,
    capacity: u64,
    ops: &[Op],
    key: impl Fn(u16) -> K,
) -> Result<(), String> {
    let mut model: std::collections::HashMap<u16, (u32, u64)> = Default::default();
    for (i, op) in ops.iter().enumerate() {
        match op {
            Op::Get(k) => {
                let got = lru.get(&key(*k));
                if let Some(v) = got {
                    same(&format!("get #{i} {k}"), Some(v), model.get(k).map(|e| e.0))?;
                }
            }
            Op::Insert(k, v, w) => {
                lru.insert(key(*k), *v, *w, None);
                if *w > capacity {
                    model.remove(k);
                    same(&format!("too heavy #{i} {k}"), lru.get(&key(*k)), None)?;
                } else {
                    model.insert(*k, (*v, *w));
                    same(&format!("just set #{i} {k}"), lru.get(&key(*k)), Some(*v))?;
                }
            }
            Op::Retain(m) => {
                lru.retain(|k, _| kept(k_of(k), *m));
                model.retain(|k, _| kept(*k, *m));
            }
            Op::Clear => {
                lru.clear();
                model.clear();
            }
        }
        if lru.weight() > capacity {
            return Err(format!("#{i}: weight {} over {capacity}", lru.weight()));
        }
    }
    // What is present now: answers a model's value, weighs what the map says.
    let (mut weight, mut len) = (0, 0);
    for (k, (v, w)) in &model {
        if let Some(got) = lru.get(&key(*k)) {
            same(&format!("end {k}"), got, *v)?;
            weight += w;
            len += 1;
        }
    }
    same("weight of what is present", lru.weight(), weight)?;
    same("len", lru.len(), len)
}

/// The u16 behind a test key.
fn k_of<K: std::fmt::Debug>(k: &K) -> u16 {
    let text = format!("{k:?}");
    text.trim_start_matches("Colliding(")
        .trim_end_matches(')')
        .parse()
        .unwrap()
}

#[test]
fn contract_on_one_thread() {
    each(
        "cache contract",
        3_000,
        |rng, _| (rng.u64(1..100), ops(rng, 40, 30)),
        |(capacity, ops)| contract(&Cache::new(*capacity), *capacity, ops, |k| k),
    );
}

/// Where the capacity holds everything, exactly a map (the model never
/// evicts at this capacity).
#[test]
fn exact_without_evictions() {
    each(
        "cache exact",
        2_000,
        |rng, _| ops(rng, 40, 30),
        |ops| {
            let capacity = 40 * 30;
            let lru: Cache<u16, u32> = Cache::new(capacity);
            let mut model = Model {
                capacity,
                entries: VecDeque::new(),
            };
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Get(k) => same(&format!("get #{i} {k}"), lru.get(k), model.get(*k))?,
                    Op::Insert(k, v, w) => {
                        lru.insert(*k, *v, *w, None);
                        model.insert(*k, *v, *w);
                    }
                    Op::Retain(m) => {
                        lru.retain(|k, _| kept(*k, *m));
                        model.entries.retain(|e| kept(e.0, *m));
                    }
                    Op::Clear => {
                        lru.clear();
                        model.entries.clear();
                    }
                }
                same("weight", lru.weight(), model.weight())?;
                same("len", lru.len(), model.entries.len())?;
            }
            Ok(())
        },
    );
}

/// Where the capacity holds everything, ours and moka answer the same.
#[test]
fn same_as_moka_without_evictions() {
    each(
        "lru moka",
        2_000,
        |rng, _| ops(rng, 50, 10),
        |ops| {
            let lru: Cache<u16, u32> = Cache::new(1 << 20);
            let moka: moka::sync::Cache<u16, u32> = moka::sync::Cache::builder()
                .max_capacity(1 << 20)
                .weigher(|_, _| 1)
                .support_invalidation_closures()
                .build();
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Get(k) => same(&format!("get #{i} {k}"), lru.get(k), moka.get(k))?,
                    Op::Insert(k, v, w) => {
                        lru.insert(*k, *v, *w, None);
                        moka.insert(*k, *v);
                    }
                    Op::Retain(m) => {
                        let m = *m;
                        lru.retain(|k, _| kept(*k, m));
                        moka.invalidate_entries_if(move |k, _| !kept(*k, m))
                            .unwrap();
                        moka.run_pending_tasks();
                    }
                    Op::Clear => {
                        lru.clear();
                        moka.invalidate_all();
                        moka.run_pending_tasks();
                    }
                }
            }
            Ok(())
        },
    );
}

/// Entries past their lifetime are gone from both.
#[test]
fn expiry_agrees_with_moka() {
    struct Expiry;
    impl moka::Expiry<u16, (u32, Duration)> for Expiry {
        fn expire_after_create(
            &self,
            _: &u16,
            v: &(u32, Duration),
            _: std::time::Instant,
        ) -> Option<Duration> {
            Some(v.1)
        }
    }
    let lru: Cache<u16, u32> = Cache::new(1000);
    let moka: moka::sync::Cache<u16, (u32, Duration)> =
        moka::sync::Cache::builder().expire_after(Expiry).build();
    let (short, long) = (Duration::from_millis(50), Duration::from_secs(60));
    for k in 0..20u16 {
        let ttl = if k % 2 == 0 { short } else { long };
        lru.insert(k, u32::from(k), 1, Some(ttl));
        moka.insert(k, (u32::from(k), ttl));
    }
    for k in 0..20u16 {
        assert_eq!(lru.get(&k), Some(u32::from(k)));
        assert_eq!(moka.get(&k).map(|v| v.0), Some(u32::from(k)));
    }
    std::thread::sleep(Duration::from_millis(150));
    for k in 0..20u16 {
        let want = (k % 2 == 1).then_some(u32::from(k));
        assert_eq!(lru.get(&k), want, "{k}");
        assert_eq!(moka.get(&k).map(|v| v.0), want, "{k}");
    }
}

/// Many threads at once: values always their key's; the weight over the
/// capacity by no more than the insertions in flight (8 threads, weights
/// under 5), within it once quiet; then, quiet, exact where nothing is
/// evicted.
#[test]
fn many_threads() {
    let lru: Cache<u32, u64> = Cache::new(500);
    std::thread::scope(|s| {
        for t in 0..8u64 {
            let lru = &lru;
            s.spawn(move || {
                let mut rng = compare::rng(&format!("lru thread {t}"));
                for _ in 0..compare::iterations(200_000) {
                    let k = rng.u32(..2000);
                    if rng.u8(..4) == 0 {
                        lru.insert(k, u64::from(k) << 32 | t, rng.u64(1..5), None);
                    } else if let Some(v) = lru.get(&k) {
                        assert_eq!(v >> 32, u64::from(k), "a value of another key");
                    }
                    assert!(lru.weight() <= 500 + 8 * 4, "{}", lru.weight());
                }
            });
        }
    });
    assert!(lru.weight() <= 500);
    lru.clear();
    for k in 0..160u32 {
        lru.insert(k, u64::from(k), 3, None);
    }
    for k in 0..160u32 {
        assert_eq!(lru.get(&k), Some(u64::from(k)), "{k}");
    }
    assert_eq!(lru.weight(), 480);
}

/// A key whose hashes all collide: chained entries behave as any others.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Colliding(u16);

impl Hash for Colliding {
    fn hash<H: Hasher>(&self, state: &mut H) {
        0u8.hash(state);
    }
}

#[test]
fn colliding_keys() {
    each(
        "cache collisions",
        1_000,
        |rng, _| (rng.u64(1..60), ops(rng, 30, 20)),
        |(capacity, ops)| contract(&Cache::new(*capacity), *capacity, ops, Colliding),
    );
    // And exactly a map where nothing is evicted.
    each(
        "cache collisions exact",
        1_000,
        |rng, _| ops(rng, 30, 20),
        |ops| {
            let capacity = 30 * 20;
            let lru: Cache<Colliding, u32> = Cache::new(capacity);
            let mut model = Model {
                capacity,
                entries: VecDeque::new(),
            };
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Get(k) => same(
                        &format!("get #{i} {k}"),
                        lru.get(&Colliding(*k)),
                        model.get(*k),
                    )?,
                    Op::Insert(k, v, w) => {
                        lru.insert(Colliding(*k), *v, *w, None);
                        model.insert(*k, *v, *w);
                    }
                    Op::Retain(m) => {
                        lru.retain(|k, _| kept(k.0, *m));
                        model.entries.retain(|e| kept(e.0, *m));
                    }
                    Op::Clear => {
                        lru.clear();
                        model.entries.clear();
                    }
                }
                same("len", lru.len(), model.entries.len())?;
            }
            Ok(())
        },
    );
}
