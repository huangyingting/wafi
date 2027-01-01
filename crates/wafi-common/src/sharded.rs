//! A hash map shared by threads, split into shards each behind its own
//! read-write lock, so threads working on different keys rarely wait on
//! each other: the gateway's per-client counters, buckets, bans and
//! caches.
//!
//! Keys are hashed by the keyed fast hash the cache and the WAF's
//! collections use ([`FastState`], seeded at random for each map, so keys
//! cannot be chosen to collide). A key is hashed once: the middle bits of the hash pick its shard, and
//! the whole hash is the key of the shard's table (a SwissTable keyed by
//! the hash itself, not hashing again), which points into a vector of
//! entries; entries whose hashes are equal are chained. Keys are stored
//! once, never cloned. A reference to an entry is the shard's lock guard
//! and the slot ([`Ref`], [`RefMut`]); holding one while writing to the
//! same shard deadlocks, as with any lock. Iteration holds one lock guard per
//! shard across all entries in that shard, so advancing within a shard never
//! re-acquires the lock and concurrent removals cannot skip entries mid-shard.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};
use std::ptr::NonNull;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::cache::FastState;

/// No entry.
const NONE: usize = usize::MAX;

struct Slot<K, V> {
    key: K,
    value: V,
    hash: u64,
    /// The next entry with the same hash.
    next: usize,
}

/// A hasher of `u64`s that are already hashes.
#[derive(Clone, Copy, Default)]
struct AlreadyHashed(u64);

impl std::hash::Hasher for AlreadyHashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 hashes are hashed")
    }

    fn write_u64(&mut self, h: u64) {
        self.0 = h;
    }
}

type Heads = HashMap<u64, usize, std::hash::BuildHasherDefault<AlreadyHashed>>;

struct Shard<K, V> {
    entries: Vec<Slot<K, V>>,
    /// The first entry of each hash.
    heads: Heads,
}

impl<K, V> Default for Shard<K, V> {
    fn default() -> Self {
        Shard {
            entries: Vec::new(),
            heads: Heads::default(),
        }
    }
}

impl<K: Eq, V> Shard<K, V> {
    fn find<Q>(&self, hash: u64, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut at = *self.heads.get(&hash)?;
        while at != NONE {
            let slot = &self.entries[at];
            if slot.key.borrow() == key {
                return Some(at);
            }
            at = slot.next;
        }
        None
    }

    fn insert(&mut self, hash: u64, key: K, value: V) -> Option<V> {
        if let Some(at) = self.find(hash, &key) {
            return Some(std::mem::replace(&mut self.entries[at].value, value));
        }
        self.push(hash, key, value);
        None
    }

    /// Adds an entry known to be absent; its slot.
    fn push(&mut self, hash: u64, key: K, value: V) -> usize {
        let at = self.entries.len();
        let next = self.heads.insert(hash, at).unwrap_or(NONE);
        self.entries.push(Slot {
            key,
            value,
            hash,
            next,
        });
        at
    }

    /// Points whatever points at slot `from` at slot `to` instead (`to`
    /// being `from`'s next when unlinking it).
    fn repoint(&mut self, hash: u64, from: usize, to: usize) {
        let head = self.heads.get_mut(&hash).expect("a chained hash");
        if *head == from {
            if to == NONE {
                self.heads.remove(&hash);
            } else {
                *head = to;
            }
            return;
        }
        let mut at = *head;
        while self.entries[at].next != from {
            at = self.entries[at].next;
        }
        self.entries[at].next = to;
    }

    /// Takes the entry at `at` out, the last one moving into its slot.
    fn take(&mut self, at: usize) -> (K, V) {
        let (hash, next) = (self.entries[at].hash, self.entries[at].next);
        self.repoint(hash, at, next);
        let last = self.entries.len() - 1;
        if at != last {
            let moved = self.entries[last].hash;
            self.repoint(moved, last, at);
        }
        let slot = self.entries.swap_remove(at);
        (slot.key, slot.value)
    }
}

/// A shard's lock, alone on its cache line(s), so threads working in
/// neighbouring shards do not contend.
#[repr(align(128))]
struct Padded<K, V>(RwLock<Shard<K, V>>);

impl<K, V> std::ops::Deref for Padded<K, V> {
    type Target = RwLock<Shard<K, V>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A sharded concurrent hash map.
pub struct ShardedMap<K, V, S = FastState> {
    shards: Box<[Padded<K, V>]>,
    hasher: S,
}

impl<K: Clone, V: Clone, S: Clone> Clone for ShardedMap<K, V, S> {
    fn clone(&self) -> Self {
        ShardedMap {
            shards: self
                .shards
                .iter()
                .map(|s| {
                    let s = s.read().unwrap_or_else(|e| e.into_inner());
                    Padded(RwLock::new(Shard {
                        entries: s
                            .entries
                            .iter()
                            .map(|e| Slot {
                                key: e.key.clone(),
                                value: e.value.clone(),
                                hash: e.hash,
                                next: e.next,
                            })
                            .collect(),
                        heads: s.heads.clone(),
                    }))
                })
                .collect(),
            hasher: self.hasher.clone(),
        }
    }
}

/// Four shards per CPU, rounded up to a power of two.
fn default_shards() -> usize {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    (cpus * 4).next_power_of_two()
}

impl<K: Hash + Eq, V> ShardedMap<K, V> {
    pub fn new() -> Self {
        Self::with_hasher(FastState::default())
    }
}

impl<K: Hash + Eq, V> Default for ShardedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

fn read<K, V>(shard: &RwLock<Shard<K, V>>) -> RwLockReadGuard<'_, Shard<K, V>> {
    shard.read().unwrap_or_else(|e| e.into_inner())
}

fn write<K, V>(shard: &RwLock<Shard<K, V>>) -> RwLockWriteGuard<'_, Shard<K, V>> {
    shard.write().unwrap_or_else(|e| e.into_inner())
}

impl<K: Hash + Eq, V, S: BuildHasher> ShardedMap<K, V, S> {
    pub fn with_hasher(hasher: S) -> Self {
        ShardedMap {
            shards: (0..default_shards())
                .map(|_| Padded(RwLock::default()))
                .collect(),
            hasher,
        }
    }

    /// `key`'s hash and shard (the hash's middle bits: the shard's table
    /// takes its low bits and the top ones for its tags).
    fn locate<Q: Hash + ?Sized>(&self, key: &Q) -> (u64, &RwLock<Shard<K, V>>) {
        let hash = self.hasher.hash_one(key);
        let shard = &self.shards[(hash >> 32) as usize & (self.shards.len() - 1)];
        (hash, shard)
    }

    /// Sets `key` to `value`; the value it had.
    pub fn insert(&self, key: K, value: V) -> Option<V> {
        let (hash, shard) = self.locate(&key);
        write(shard).insert(hash, key, value)
    }

    /// The entry of `key`, read-locked.
    pub fn get<Q>(&self, key: &Q) -> Option<Ref<'_, K, V>>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (hash, shard) = self.locate(key);
        let guard = read(shard);
        let at = guard.find(hash, key)?;
        Some(Ref {
            guard: ReadGuard::Owned(guard),
            at,
        })
    }

    /// The entry of `key`, write-locked.
    pub fn get_mut<Q>(&self, key: &Q) -> Option<RefMut<'_, K, V>>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (hash, shard) = self.locate(key);
        let guard = write(shard);
        let at = guard.find(hash, key)?;
        Some(RefMut {
            inner: WriteGuard::Owned { guard, at },
        })
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (hash, shard) = self.locate(key);
        read(shard).find(hash, key).is_some()
    }

    /// Takes `key`'s entry out.
    pub fn remove<Q>(&self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (hash, shard) = self.locate(key);
        let mut guard = write(shard);
        let at = guard.find(hash, key)?;
        Some(guard.take(at))
    }

    /// Takes `key`'s entry out if `remove` says so.
    pub fn remove_if<Q>(&self, key: &Q, remove: impl FnOnce(&K, &V) -> bool) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (hash, shard) = self.locate(key);
        let mut guard = write(shard);
        let at = guard.find(hash, key)?;
        let slot = &guard.entries[at];
        if remove(&slot.key, &slot.value) {
            Some(guard.take(at))
        } else {
            None
        }
    }

    /// [`remove_if`](Self::remove_if), the test seeing the value mutably.
    pub fn remove_if_mut<Q>(
        &self,
        key: &Q,
        remove: impl FnOnce(&K, &mut V) -> bool,
    ) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (hash, shard) = self.locate(key);
        let mut guard = write(shard);
        let at = guard.find(hash, key)?;
        let slot = &mut guard.entries[at];
        if remove(&slot.key, &mut slot.value) {
            Some(guard.take(at))
        } else {
            None
        }
    }

    /// `key`'s entry, write-locked, to read, insert or change.
    pub fn entry(&self, key: K) -> Entry<'_, K, V> {
        let (hash, shard) = self.locate(&key);
        let guard = write(shard);
        match guard.find(hash, &key) {
            Some(at) => Entry::Occupied(OccupiedEntry { guard, at }),
            None => Entry::Vacant(VacantEntry { guard, key, hash }),
        }
    }

    /// Keeps the entries `keep` says to (seeing each value mutably).
    pub fn retain(&self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        for shard in self.shards.iter() {
            let mut guard = write(shard);
            let mut at = 0;
            while at < guard.entries.len() {
                let slot = &mut guard.entries[at];
                if keep(&slot.key, &mut slot.value) {
                    at += 1;
                } else {
                    guard.take(at);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| read(s).entries.len()).sum()
    }

    /// Shows `visit` at most `limit` entries, so that a full map can choose
    /// one to drop without being read whole. `cursor` says where to start: a
    /// caller that adds one each time goes round every shard and entry. The
    /// number shown.
    pub fn sample(&self, cursor: usize, limit: usize, mut visit: impl FnMut(&K, &V)) -> usize {
        let shards = self.shards.len();
        let mut left = limit;
        for step in 0..shards {
            if left == 0 {
                break;
            }
            let shard = read(&self.shards[cursor.wrapping_add(step) % shards]);
            let len = shard.entries.len();
            let from = (cursor / shards).wrapping_mul(limit);
            for i in 0..len.min(left) {
                let slot = &shard.entries[from.wrapping_add(i) % len];
                visit(&slot.key, &slot.value);
            }
            left = left.saturating_sub(len);
        }
        limit - left
    }

    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(|s| read(s).entries.is_empty())
    }

    pub fn clear(&self) {
        for shard in self.shards.iter() {
            *write(shard) = Shard::default();
        }
    }

    /// Every entry, each shard read-locked while its entries are held.
    pub fn iter(&self) -> Iter<'_, K, V, S> {
        Iter {
            map: self,
            shard: 0,
            at: 0,
            guard: None,
        }
    }

    /// Every entry, each shard write-locked while its entries are held.
    pub fn iter_mut(&self) -> IterMut<'_, K, V, S> {
        IterMut {
            map: self,
            shard: 0,
            at: 0,
            len: 0,
            ptr: NonNull::dangling(),
            guard: None,
        }
    }
}

impl<K, V, S> IntoIterator for ShardedMap<K, V, S> {
    type Item = (K, V);
    type IntoIter = std::vec::IntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.shards
            .into_vec()
            .into_iter()
            .flat_map(|shard| {
                shard
                    .0
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                    .entries
                    .into_iter()
                    .map(|slot| (slot.key, slot.value))
            })
            .collect::<Vec<_>>()
            .into_iter()
    }
}

impl<K: Hash + Eq + std::fmt::Debug, V: std::fmt::Debug, S: BuildHasher> std::fmt::Debug
    for ShardedMap<K, V, S>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for entry in self.iter() {
            map.entry(entry.key(), entry.value());
        }
        map.finish()
    }
}

enum ReadGuard<'a, K, V> {
    Owned(RwLockReadGuard<'a, Shard<K, V>>),
    Shared(Arc<RwLockReadGuard<'a, Shard<K, V>>>),
}

impl<K, V> ReadGuard<'_, K, V> {
    fn shard(&self) -> &Shard<K, V> {
        match self {
            ReadGuard::Owned(guard) => guard,
            ReadGuard::Shared(guard) => guard,
        }
    }
}

/// An entry, its shard read-locked.
pub struct Ref<'a, K, V> {
    guard: ReadGuard<'a, K, V>,
    at: usize,
}

impl<K, V> Ref<'_, K, V> {
    pub fn key(&self) -> &K {
        &self.guard.shard().entries[self.at].key
    }

    pub fn value(&self) -> &V {
        &self.guard.shard().entries[self.at].value
    }

    pub fn pair(&self) -> (&K, &V) {
        let slot = &self.guard.shard().entries[self.at];
        (&slot.key, &slot.value)
    }
}

impl<K, V> std::ops::Deref for Ref<'_, K, V> {
    type Target = V;

    fn deref(&self) -> &V {
        self.value()
    }
}

enum WriteGuard<'a, K, V> {
    Owned {
        guard: RwLockWriteGuard<'a, Shard<K, V>>,
        at: usize,
    },
    /// Disjoint slot pointer yielded by [`IterMut`]. `_guard` keeps the shard
    /// write-locked and is never dereferenced while any `Shared` handle exists.
    Shared {
        _guard: Arc<RwLockWriteGuard<'a, Shard<K, V>>>,
        slot: NonNull<Slot<K, V>>,
    },
}

/// An entry, its shard write-locked.
pub struct RefMut<'a, K, V> {
    inner: WriteGuard<'a, K, V>,
}

impl<K, V> RefMut<'_, K, V> {
    fn slot(&self) -> &Slot<K, V> {
        match &self.inner {
            WriteGuard::Owned { guard, at } => &guard.entries[*at],
            // SAFETY: `_guard` exclusively locks the shard for `'a`, `slot`
            // points to a unique element in `entries[0..len]` yielded once by
            // `IterMut`, and no other reference to this slot exists.
            WriteGuard::Shared { slot, .. } => unsafe { slot.as_ref() },
        }
    }

    fn slot_mut(&mut self) -> &mut Slot<K, V> {
        match &mut self.inner {
            WriteGuard::Owned { guard, at } => &mut guard.entries[*at],
            // SAFETY: Same uniqueness and lock-lifetime invariant as `slot()`.
            WriteGuard::Shared { slot, .. } => unsafe { slot.as_mut() },
        }
    }

    pub fn key(&self) -> &K {
        &self.slot().key
    }

    pub fn value(&self) -> &V {
        &self.slot().value
    }

    pub fn value_mut(&mut self) -> &mut V {
        &mut self.slot_mut().value
    }

    pub fn pair_mut(&mut self) -> (&K, &mut V) {
        let slot = self.slot_mut();
        (&slot.key, &mut slot.value)
    }
}

impl<K, V> std::ops::Deref for RefMut<'_, K, V> {
    type Target = V;

    fn deref(&self) -> &V {
        self.value()
    }
}

impl<K, V> std::ops::DerefMut for RefMut<'_, K, V> {
    fn deref_mut(&mut self) -> &mut V {
        self.value_mut()
    }
}

/// A key's entry, its shard write-locked: there or not.
pub enum Entry<'a, K, V> {
    Occupied(OccupiedEntry<'a, K, V>),
    Vacant(VacantEntry<'a, K, V>),
}

pub struct OccupiedEntry<'a, K, V> {
    guard: RwLockWriteGuard<'a, Shard<K, V>>,
    at: usize,
}

pub struct VacantEntry<'a, K, V> {
    guard: RwLockWriteGuard<'a, Shard<K, V>>,
    key: K,
    hash: u64,
}

impl<'a, K: Eq, V> Entry<'a, K, V> {
    /// The value, `value` inserted first if there was none.
    pub fn or_insert(self, value: V) -> RefMut<'a, K, V> {
        self.or_insert_with(|| value)
    }

    /// The value, `make`'s inserted first if there was none.
    pub fn or_insert_with(self, make: impl FnOnce() -> V) -> RefMut<'a, K, V> {
        match self {
            Entry::Occupied(e) => e.into_ref(),
            Entry::Vacant(e) => e.insert(make()),
        }
    }

    /// The value, the default inserted first if there was none.
    pub fn or_default(self) -> RefMut<'a, K, V>
    where
        V: Default,
    {
        self.or_insert_with(V::default)
    }

    /// Changes the value if there is one.
    pub fn and_modify(mut self, change: impl FnOnce(&mut V)) -> Self {
        if let Entry::Occupied(e) = &mut self {
            change(e.get_mut());
        }
        self
    }

    pub fn key(&self) -> &K {
        match self {
            Entry::Occupied(e) => &e.guard.entries[e.at].key,
            Entry::Vacant(e) => &e.key,
        }
    }
}

impl<'a, K: Eq, V> OccupiedEntry<'a, K, V> {
    pub fn get(&self) -> &V {
        &self.guard.entries[self.at].value
    }

    pub fn get_mut(&mut self) -> &mut V {
        &mut self.guard.entries[self.at].value
    }

    pub fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }

    pub fn remove(mut self) -> V {
        self.guard.take(self.at).1
    }

    pub fn into_ref(self) -> RefMut<'a, K, V> {
        RefMut {
            inner: WriteGuard::Owned {
                guard: self.guard,
                at: self.at,
            },
        }
    }
}

impl<'a, K: Eq, V> VacantEntry<'a, K, V> {
    pub fn insert(mut self, value: V) -> RefMut<'a, K, V> {
        let at = self.guard.push(self.hash, self.key, value);
        RefMut {
            inner: WriteGuard::Owned {
                guard: self.guard,
                at,
            },
        }
    }

    pub fn key(&self) -> &K {
        &self.key
    }
}

/// The iterator [`ShardedMap::iter`] returns.
pub struct Iter<'a, K, V, S> {
    map: &'a ShardedMap<K, V, S>,
    shard: usize,
    at: usize,
    guard: Option<Arc<RwLockReadGuard<'a, Shard<K, V>>>>,
}

impl<'a, K, V, S> Iterator for Iter<'a, K, V, S> {
    type Item = Ref<'a, K, V>;

    fn next(&mut self) -> Option<Ref<'a, K, V>> {
        loop {
            if let Some(guard) = &self.guard {
                if self.at < guard.entries.len() {
                    let at = self.at;
                    self.at += 1;
                    return Some(Ref {
                        guard: ReadGuard::Shared(Arc::clone(guard)),
                        at,
                    });
                }
                self.guard = None;
                self.shard += 1;
                self.at = 0;
            }
            let shard = self.map.shards.get(self.shard)?;
            let guard = read(shard);
            if guard.entries.is_empty() {
                drop(guard);
                self.shard += 1;
                continue;
            }
            self.guard = Some(Arc::new(guard));
            self.at = 0;
        }
    }
}

/// The iterator [`ShardedMap::iter_mut`] returns.
pub struct IterMut<'a, K, V, S> {
    map: &'a ShardedMap<K, V, S>,
    shard: usize,
    at: usize,
    len: usize,
    ptr: NonNull<Slot<K, V>>,
    guard: Option<Arc<RwLockWriteGuard<'a, Shard<K, V>>>>,
}

impl<'a, K, V, S> Iterator for IterMut<'a, K, V, S> {
    type Item = RefMut<'a, K, V>;

    fn next(&mut self) -> Option<RefMut<'a, K, V>> {
        loop {
            if let Some(guard) = &self.guard {
                if self.at < self.len {
                    let at = self.at;
                    self.at += 1;
                    // SAFETY: `at < self.len`, `self.ptr` points into the
                    // `entries` buffer locked exclusively by `guard`, and each
                    // `at` is yielded at most once.
                    let slot = unsafe { NonNull::new_unchecked(self.ptr.as_ptr().add(at)) };
                    return Some(RefMut {
                        inner: WriteGuard::Shared {
                            _guard: Arc::clone(guard),
                            slot,
                        },
                    });
                }
                self.guard = None;
                self.shard += 1;
                self.at = 0;
                self.len = 0;
            }
            let shard = self.map.shards.get(self.shard)?;
            let mut guard = write(shard);
            let len = guard.entries.len();
            if len == 0 {
                drop(guard);
                self.shard += 1;
                continue;
            }
            // SAFETY: `len > 0` guarantees `entries.as_mut_ptr()` is non-null.
            self.ptr = unsafe { NonNull::new_unchecked(guard.entries.as_mut_ptr()) };
            self.len = len;
            self.at = 0;
            self.guard = Some(Arc::new(guard));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn samples_are_bounded_and_go_round_every_entry() {
        let m: ShardedMap<u32, u32> = ShardedMap::new();
        m.sample(7, 4, |_, _| panic!("empty"));
        for i in 0..3000 {
            m.insert(i, i);
        }
        let mut seen = std::collections::HashSet::new();
        for cursor in 0..20_000 {
            let mut n = 0;
            let shown = m.sample(cursor, 8, |k, _| {
                n += 1;
                seen.insert(*k);
            });
            assert_eq!((n, shown), (8, 8));
        }
        assert_eq!(seen.len(), 3000);
    }

    #[test]
    fn behaves_as_a_map() {
        let m: ShardedMap<String, u32> = ShardedMap::new();
        assert!(m.is_empty());
        for i in 0..1000 {
            assert_eq!(m.insert(i.to_string(), i), None);
        }
        assert_eq!(m.insert("7".into(), 70), Some(7));
        assert_eq!(m.len(), 1000);
        assert_eq!(*m.get("7").unwrap(), 70);
        assert_eq!(m.get("7").unwrap().key(), "7");
        *m.get_mut("8").unwrap() += 1;
        assert_eq!(*m.get("8").unwrap(), 9);
        assert!(m.contains_key("999") && !m.contains_key("1000"));
        *m.entry("new".into()).or_insert(1) += 1;
        *m.entry("new".into()).or_insert(100) += 1;
        assert_eq!(*m.get("new").unwrap(), 3);
        assert_eq!(*m.entry("d".into()).or_default(), 0);
        let e = m.entry("d".into()).and_modify(|v| *v = 5);
        assert_eq!(*e.or_insert(9), 5);
        assert_eq!(m.remove("5"), Some(("5".to_string(), 5)));
        assert_eq!(m.remove("5"), None);
        assert_eq!(m.remove_if("6", |_, v| *v == 0), None);
        assert_eq!(m.remove_if("6", |_, v| *v == 6), Some(("6".into(), 6)));
        assert_eq!(
            m.remove_if_mut("9", |_, v| {
                *v += 1;
                false
            }),
            None
        );
        assert_eq!(*m.get("9").unwrap(), 10);
        m.retain(|k, v| {
            *v += 1;
            k.len() < 3
        });
        assert!(m.iter().all(|e| e.key().len() < 3));
        // Every index still finds its entry after the removals.
        for e in m.iter() {
            assert_eq!(
                *m.get(e.key().as_str()).map(|r| *r).as_ref().unwrap(),
                *e.value()
            );
            drop(e);
        }
        let n = m.len();
        for mut e in m.iter_mut() {
            *e += 1;
        }
        assert_eq!(m.iter().count(), n);
        let mut all: Vec<(String, u32)> = m.into_iter().collect();
        all.sort();
        assert_eq!(all.len(), n);
    }

    /// Every key with one hash: one chain, repointed on every removal.
    #[test]
    fn colliding_keys_stay_found() {
        #[derive(Default)]
        struct Same;
        impl std::hash::Hasher for Same {
            fn finish(&self) -> u64 {
                42
            }
            fn write(&mut self, _: &[u8]) {}
        }
        let m: ShardedMap<u32, u32, std::hash::BuildHasherDefault<Same>> =
            ShardedMap::with_hasher(Default::default());
        let mut model = std::collections::BTreeMap::new();
        let mut x = 7u32;
        for _ in 0..5000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let k = (x >> 8) % 200;
            match x % 4 {
                0 => assert_eq!(m.remove(&k).map(|e| e.1), model.remove(&k)),
                1 => {
                    let keep = x % 8 < 4;
                    m.retain(|key, _| keep || key % 3 != 0);
                    model.retain(|key, _| keep || key % 3 != 0);
                }
                _ => assert_eq!(m.insert(k, x), model.insert(k, x)),
            }
            assert_eq!(m.len(), model.len());
        }
        for (k, v) in &model {
            assert_eq!(*m.get(k).unwrap(), *v);
        }
        for k in 0..200 {
            assert_eq!(m.contains_key(&k), model.contains_key(&k));
        }
    }

    #[test]
    fn threads_share_it() {
        let m: Arc<ShardedMap<u64, u64>> = Arc::new(ShardedMap::new());
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let m = m.clone();
                std::thread::spawn(move || {
                    for i in 0..2000 {
                        *m.entry(i % 100).or_insert(0) += 1;
                        // Removals of other keys, in the same shards.
                        if i % 7 == 0 {
                            m.insert(1000 + t, i);
                            m.remove(&(1000 + t));
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(m.len(), 100);
        assert_eq!(m.iter().map(|e| *e.value()).sum::<u64>(), 8 * 2000);
    }
}
