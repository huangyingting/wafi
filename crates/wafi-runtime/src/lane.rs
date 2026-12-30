//! Reserved lanes and batch gathering (docs/performance/architecture.md
//! §8.2).
//!
//! Some modules cannot share the pool's threads job by job:
//!
//! * **They batch across requests.** A model scores many texts in one
//!   forward pass far cheaper than one at a time, so a worker that frees up
//!   *gathers* what is waiting (up to a count and a cost) and runs it as one
//!   batch, then answers each item on its own.
//! * **Their capacity must not be taken.** The prompt-injection classifier
//!   promises a verdict within its timeout; a flood of WAF work on shared
//!   threads would delay it past the timeout and, with `fail_open`, let
//!   prompts through unchecked.
//!
//! A [`Lane`] is the pool's answer: threads the pool starts and accounts
//! for, reserved for one module (no other module's job ever runs on them),
//! each looping "gather a batch, run it". What a batch is, and the module's
//! own admission rules, stay with the module ([`LaneWork`]); the gathering
//! itself is shared:
//!
//! * [`round_robin_gather`]: up to `max_items` items and `max_cost` cost,
//!   keys served in turn by a ring that persists across batches (served
//!   keys move to the back; a key skipped only because its next item did
//!   not fit keeps its place), always at least one item. The classifier's
//!   rule, made generic.
//! * [`GatherQueue`]: a queue built on it for modules without rules of
//!   their own: priority classes, a fair share per key over queued and
//!   in-flight cost (the pool's [`over_share`] rule), a bound with room for
//!   keys within their share, deadlines and cancelled items pruned before
//!   gathering, and in-flight accounting per batch.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use wafi_common::metrics::{Histogram, IntCounter, IntGauge};

use crate::pool::Class;
pub use crate::pool::over_share;

/// The indices (ascending) of the items a batch takes from `items`: at most
/// `max_items`, and at most `max_cost` in total except that the first item is
/// always taken. Keys are served in turn through `ring`, which persists
/// across calls: keys no longer present leave it, newcomers join at the back
/// in the order of their first item, a served key moves to the back, and a
/// key skipped because its next item did not fit the remaining cost keeps
/// its place at the front. Within a key, items are taken in queue order.
pub fn round_robin_gather<I, K>(
    items: &VecDeque<I>,
    ring: &mut VecDeque<K>,
    key: impl Fn(&I) -> K,
    cost: impl Fn(&I) -> u64,
    max_items: usize,
    max_cost: u64,
) -> Vec<usize>
where
    K: Eq + Hash + Clone,
{
    if items.is_empty() || max_items == 0 {
        ring.clear();
        return Vec::new();
    }
    // Each item's key once (keys are cheap to clone: names behind an `Arc`,
    // hashes).
    let keys: Vec<K> = items.iter().map(&key).collect();
    let present: HashSet<&K> = keys.iter().collect();
    ring.retain(|k| present.contains(k));
    let mut in_ring: HashSet<K> = ring.iter().cloned().collect();
    for k in &keys {
        if !in_ring.contains(k) {
            in_ring.insert(k.clone());
            ring.push_back(k.clone());
        }
    }
    drop(in_ring);

    let mut picked = Vec::with_capacity(max_items.min(items.len()));
    let mut taken = vec![false; items.len()];
    let mut batch_cost = 0u64;
    while picked.len() < max_items {
        let ring_len = ring.len();
        let mut any = false;
        let mut skipped: Vec<K> = Vec::new();
        for _ in 0..ring_len {
            if picked.len() >= max_items {
                break;
            }
            let Some(k) = ring.pop_front() else {
                break;
            };
            let candidate = items.iter().enumerate().find(|&(i, item)| {
                !taken[i]
                    && keys[i] == k
                    && (picked.is_empty() || batch_cost.saturating_add(cost(item)) <= max_cost)
            });
            if let Some((i, item)) = candidate {
                taken[i] = true;
                batch_cost = batch_cost.saturating_add(cost(item));
                picked.push(i);
                ring.push_back(k);
                any = true;
            } else {
                skipped.push(k);
            }
        }
        // Keys skipped only because their next item did not fit keep their
        // turn for the next batch.
        for k in skipped.into_iter().rev() {
            ring.push_front(k);
        }
        if !any {
            break;
        }
    }
    picked.sort_unstable();
    picked
}

/// An item of a [`GatherQueue`].
pub trait GatherItem {
    /// Its fairness key.
    type Key: Eq + Hash + Clone;
    fn key(&self) -> &Self::Key;
    /// Its share of a batch's cost budget (bytes, tokens, windows).
    fn cost(&self) -> u64;
    /// Its priority class.
    fn class(&self) -> Class {
        Class::Interactive
    }
    /// Not run after this.
    fn deadline(&self) -> Option<Instant> {
        None
    }
    /// Whether nobody waits for it any more (pruned unrun).
    fn cancelled(&mut self) -> bool {
        false
    }
}

/// Why a [`GatherQueue`] refused an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The key holds more than its share while others wait.
    Throttled,
    /// The queue is full (the key is within its share but the bound with
    /// room, twice the limit, is reached; or it is alone and at the limit).
    Full,
}

/// The rules of a [`GatherQueue`].
#[derive(Clone, Copy, Debug)]
pub struct GatherLimits {
    /// Items queued at most; a key within its share while others hold work
    /// may still queue up to twice this.
    pub max_items: usize,
    /// Cost a key may always hold, queued and in flight, whatever its share.
    pub key_floor: u64,
}

/// A queue of items gathered into batches: priority classes, keys in turn,
/// a fair share per key over queued and in-flight cost, a bound, deadlines.
pub struct GatherQueue<I: GatherItem> {
    items: VecDeque<I>,
    rings: [VecDeque<I::Key>; 3],
    /// Cost per key of the batches running, by batch.
    in_flight: HashMap<u64, Vec<(I::Key, u64)>>,
    next_batch: u64,
    limits: GatherLimits,
}

impl<I: GatherItem> GatherQueue<I> {
    pub fn new(limits: GatherLimits) -> Self {
        Self {
            items: VecDeque::new(),
            rings: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            in_flight: HashMap::new(),
            next_batch: 0,
            limits,
        }
    }

    /// Items waiting.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The waiting items, in queue order (to join a waiting item, say).
    pub fn items_mut(&mut self) -> impl Iterator<Item = &mut I> {
        self.items.iter_mut()
    }

    /// Cost held per key, queued and in flight.
    pub fn held(&self) -> HashMap<I::Key, u64> {
        let mut held: HashMap<I::Key, u64> = HashMap::new();
        for item in &self.items {
            let c = held.entry(item.key().clone()).or_default();
            *c = c.saturating_add(item.cost());
        }
        for (key, cost) in self.in_flight.values().flatten() {
            let c = held.entry(key.clone()).or_default();
            *c = c.saturating_add(*cost);
        }
        held
    }

    /// Queue `item`, or say why not: the key's fair share first (a key past
    /// its share while others hold work is throttled, whatever the room),
    /// then the bound.
    pub fn push(&mut self, item: I) -> Result<(), (Refusal, I)> {
        let held = self.held();
        let mine = held.get(item.key()).copied().unwrap_or(0);
        let total = held.values().fold(0u64, |a, c| a.saturating_add(*c));
        let active = held.len() + usize::from(!held.contains_key(item.key()));
        if over_share(mine, total, active, item.cost(), self.limits.key_floor) {
            return Err((Refusal::Throttled, item));
        }
        let mine_items = self.items.iter().filter(|i| i.key() == item.key()).count();
        let max_items = self.limits.max_items;
        if self.items.len() >= max_items {
            let overflow_limit = max_items.saturating_mul(2);
            let within_overflow = active > 1
                && self.items.len() < overflow_limit
                && mine.saturating_add(item.cost()) <= self.limits.key_floor
                && (mine_items == 0 || (mine_items + 1).saturating_mul(active) <= max_items);
            if !within_overflow {
                return Err((Refusal::Full, item));
            }
        }
        self.items.push_back(item);
        Ok(())
    }

    /// Drop the items whose deadline passed or whose waiters left; they are
    /// returned so the caller can answer them.
    pub fn prune(&mut self, now: Instant) -> Vec<I> {
        let mut gone = Vec::new();
        let mut kept = VecDeque::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            if item.cancelled() || item.deadline().is_some_and(|d| now > d) {
                gone.push(item);
            } else {
                kept.push_back(item);
            }
        }
        self.items = kept;
        gone
    }

    /// The next batch, with its id for [`GatherQueue::finish`]: classes in
    /// order (interactive first), keys in turn within a class, at most
    /// `max_items` items and `max_cost` cost (the first item always).
    /// Empty when nothing waits.
    pub fn gather(&mut self, max_items: usize, max_cost: u64) -> (u64, Vec<I>) {
        let mut picked: Vec<usize> = Vec::new();
        let mut cost = 0u64;
        for class in Class::ALL {
            if picked.len() >= max_items {
                break;
            }
            // The class's items, by their index in the queue.
            let of_class: VecDeque<usize> = self
                .items
                .iter()
                .enumerate()
                .filter(|(_, item)| item.class() == class)
                .map(|(i, _)| i)
                .collect();
            if of_class.is_empty() {
                self.rings[class_index(class)].clear();
                continue;
            }
            let room = max_cost.saturating_sub(cost);
            let items = &self.items;
            let mut chosen = round_robin_gather(
                &of_class,
                &mut self.rings[class_index(class)],
                |&i| items[i].key().clone(),
                |&i| items[i].cost(),
                max_items - picked.len(),
                if picked.is_empty() { max_cost } else { room },
            );
            if !picked.is_empty() {
                // Later classes only fill the budget's rest: drop a first
                // item `round_robin_gather` takes regardless if it overflows.
                chosen.retain(|&j| {
                    let c = items[of_class[j]].cost();
                    if cost.saturating_add(c) <= max_cost {
                        cost = cost.saturating_add(c);
                        true
                    } else {
                        false
                    }
                });
            } else {
                cost = chosen
                    .iter()
                    .fold(0u64, |a, &j| a.saturating_add(items[of_class[j]].cost()));
            }
            picked.extend(chosen.into_iter().map(|j| of_class[j]));
        }
        picked.sort_unstable();
        let mut batch = Vec::with_capacity(picked.len());
        for &i in picked.iter().rev() {
            batch.extend(self.items.remove(i));
        }
        batch.reverse();
        let id = self.next_batch;
        self.next_batch = self.next_batch.wrapping_add(1);
        if !batch.is_empty() {
            self.in_flight.insert(
                id,
                batch
                    .iter()
                    .map(|item| (item.key().clone(), item.cost()))
                    .collect(),
            );
        }
        (id, batch)
    }

    /// Batch `id` finished: its cost no longer counts for its keys.
    pub fn finish(&mut self, id: u64) {
        self.in_flight.remove(&id);
    }
}

fn class_index(class: Class) -> usize {
    match class {
        Class::Interactive => 0,
        Class::Bulk => 1,
        Class::Background => 2,
    }
}

/// What a module runs on its [`Lane`]. The module owns its queue and its
/// admission rules; the lane owns the threads, waking them, and stopping.
pub trait LaneWork: Send + Sync + 'static {
    /// One batch of gathered work.
    type Batch: Send;
    /// Take the next batch from the module's queue, or `None` when nothing
    /// waits (the thread then sleeps until [`Lane::notify`]).
    fn take(&self) -> Option<Self::Batch>;
    /// Run a batch and answer its items.
    fn run(&self, batch: Self::Batch);
    /// Items in a batch, for the lane's metrics.
    fn batch_len(batch: &Self::Batch) -> usize;
}

/// A lane's threads and how many.
#[derive(Clone, Copy, Debug)]
pub struct LaneConfig {
    /// The module's metric label ("guard", ...).
    pub name: &'static str,
    /// Threads reserved for the module (at least 1).
    pub threads: usize,
}

/// The lane's metric children.
pub(crate) struct LaneMetrics {
    pub(crate) batches: IntCounter,
    pub(crate) items: IntCounter,
    pub(crate) run_seconds: Histogram,
    pub(crate) threads: IntGauge,
    pub(crate) panicked: IntCounter,
}

struct LaneInner<W: LaneWork> {
    work: W,
    /// Bumped by every notify; a thread that found nothing sleeps only
    /// while it is unchanged, so a notify between its look and its sleep is
    /// never lost.
    signal: Mutex<u64>,
    wake: Condvar,
    closed: AtomicBool,
    metrics: LaneMetrics,
}

/// Threads of the compute pool reserved for one module, each gathering and
/// running its batches ([`LaneWork`]). Dropping the lane lets the threads
/// finish what is queued, then stop.
pub struct Lane<W: LaneWork> {
    inner: Arc<LaneInner<W>>,
    threads: usize,
}

impl<W: LaneWork> Lane<W> {
    pub(crate) fn start(config: LaneConfig, work: W, metrics: LaneMetrics) -> Self {
        let threads = config.threads.max(1);
        metrics.threads.add(threads as i64);
        let inner = Arc::new(LaneInner {
            work,
            signal: Mutex::new(0),
            wake: Condvar::new(),
            closed: AtomicBool::new(false),
            metrics,
        });
        for i in 0..threads {
            let inner = Arc::clone(&inner);
            std::thread::Builder::new()
                .name(format!("wafi-lane-{}-{i}", config.name))
                .spawn(move || lane_worker(&inner))
                .expect("starting a lane thread");
        }
        Self { inner, threads }
    }

    /// Work was queued: wake a sleeping thread.
    pub fn notify(&self) {
        let mut signal = self.inner.signal.lock().unwrap_or_else(|e| e.into_inner());
        *signal = signal.wrapping_add(1);
        self.inner.wake.notify_one();
    }

    /// The module's work.
    pub fn work(&self) -> &W {
        &self.inner.work
    }

    /// Threads reserved.
    pub fn threads(&self) -> usize {
        self.threads
    }
}

impl<W: LaneWork> Drop for Lane<W> {
    fn drop(&mut self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        let mut signal = self.inner.signal.lock().unwrap_or_else(|e| e.into_inner());
        *signal = signal.wrapping_add(1);
        self.inner.wake.notify_all();
        drop(signal);
        self.inner.metrics.threads.sub(self.threads as i64);
    }
}

fn lane_worker<W: LaneWork>(inner: &LaneInner<W>) {
    loop {
        let seen = *inner.signal.lock().unwrap_or_else(|e| e.into_inner());
        match inner.work.take() {
            Some(batch) => {
                inner.metrics.batches.inc();
                inner.metrics.items.inc_by(W::batch_len(&batch) as u64);
                let started = Instant::now();
                // A panicking batch must not cost the module a thread; its
                // items' waiters see their answers dropped.
                if catch_unwind(AssertUnwindSafe(|| inner.work.run(batch))).is_err() {
                    inner.metrics.panicked.inc();
                }
                inner
                    .metrics
                    .run_seconds
                    .observe(started.elapsed().as_secs_f64());
            }
            None => {
                // Queued work is finished before a closed lane's threads stop.
                if inner.closed.load(Ordering::SeqCst) {
                    return;
                }
                let mut signal = inner.signal.lock().unwrap_or_else(|e| e.into_inner());
                while *signal == seen && !inner.closed.load(Ordering::SeqCst) {
                    signal = inner.wake.wait(signal).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Item {
        key: &'static str,
        cost: u64,
        class: Class,
        n: u32,
    }

    impl GatherItem for Item {
        type Key = &'static str;
        fn key(&self) -> &&'static str {
            &self.key
        }
        fn cost(&self) -> u64 {
            self.cost
        }
        fn class(&self) -> Class {
            self.class
        }
    }

    fn item(key: &'static str, cost: u64, n: u32) -> Item {
        Item {
            key,
            cost,
            class: Class::Interactive,
            n,
        }
    }

    #[test]
    fn gathers_keys_in_turn_within_count_and_cost() {
        // a has 3, b 1, c 1: one of each first, then a again.
        let items: VecDeque<(&str, u64)> =
            [("a", 1), ("a", 1), ("a", 1), ("b", 1), ("c", 1)].into();
        let mut ring = VecDeque::new();
        let picked = round_robin_gather(&items, &mut ring, |i| i.0, |i| i.1, 4, 100);
        assert_eq!(picked, [0, 1, 3, 4]);
        // The cost bound: the first item always, then what fits.
        let big: VecDeque<(&str, u64)> = [("a", 90), ("b", 20), ("c", 10)].into();
        let mut ring = VecDeque::new();
        assert_eq!(
            round_robin_gather(&big, &mut ring, |i| i.0, |i| i.1, 8, 100),
            [0, 2]
        );
        // b was skipped only for room: it keeps the front for next time.
        assert_eq!(ring.front(), Some(&"b"));
        assert!(round_robin_gather(&big, &mut ring, |i| i.0, |i| i.1, 0, 100).is_empty());
    }

    #[test]
    fn the_ring_persists_so_keys_past_the_batch_size_get_turns() {
        // Six keys, two items each, batches of four: every key is served
        // within two batches.
        let mut items: VecDeque<(String, u64)> = VecDeque::new();
        for round in 0..2 {
            for k in 0..6 {
                let _ = round;
                items.push_back((format!("k{k}"), 1));
            }
        }
        let mut ring = VecDeque::new();
        let mut served = HashSet::new();
        for _ in 0..2 {
            let picked = round_robin_gather(&items, &mut ring, |i| i.0.clone(), |i| i.1, 4, 100);
            for &i in picked.iter().rev() {
                served.insert(items[i].0.clone());
                items.remove(i);
            }
        }
        assert_eq!(served.len(), 6);
    }

    #[test]
    fn a_queue_throttles_past_the_share_and_bounds_with_room() {
        let mut q = GatherQueue::new(GatherLimits {
            max_items: 4,
            key_floor: 2,
        });
        // Alone: never over its share, but bound by max_items.
        for n in 0..4 {
            q.push(item("a", 1, n)).unwrap();
        }
        assert_eq!(q.push(item("a", 1, 4)).unwrap_err().0, Refusal::Full);
        // Another key gets in past the bound (within its share)...
        q.push(item("b", 1, 0)).unwrap();
        // ...and a past its share is throttled.
        assert_eq!(q.push(item("a", 1, 5)).unwrap_err().0, Refusal::Throttled);
        // In flight counts toward the share.
        let (id, batch) = q.gather(2, 100);
        assert_eq!(batch.len(), 2);
        assert_eq!(q.held()["a"] + q.held()["b"], 5);
        q.finish(id);
        assert_eq!(q.held().values().sum::<u64>(), 3);
    }

    #[test]
    fn two_keys_cannot_ratchet_past_floor_or_fill_overflow_band() {
        let mut q = GatherQueue::new(GatherLimits {
            max_items: 4,
            key_floor: 2,
        });
        // Two keys reach floor = 2 each (4 == max_items).
        q.push(item("a", 1, 0)).unwrap();
        q.push(item("b", 1, 1)).unwrap();
        q.push(item("a", 1, 2)).unwrap();
        q.push(item("b", 1, 3)).unwrap();
        // Neither can ratchet past floor with cost=1, nor enter the overflow band.
        assert_eq!(q.push(item("a", 1, 4)).unwrap_err().0, Refusal::Throttled);
        assert_eq!(q.push(item("b", 1, 5)).unwrap_err().0, Refusal::Throttled);
        // A fresh third key IS admitted into the overflow reserve.
        q.push(item("c", 1, 6)).unwrap();
        // Even with a large key_floor, existing keys that already hold >= max_items/active
        // cannot consume the overflow band reserved for new keys.
        let mut q2 = GatherQueue::new(GatherLimits {
            max_items: 4,
            key_floor: 100,
        });
        q2.push(item("a", 1, 0)).unwrap();
        q2.push(item("b", 1, 1)).unwrap();
        q2.push(item("a", 1, 2)).unwrap();
        q2.push(item("b", 1, 3)).unwrap();
        assert_eq!(q2.push(item("a", 1, 4)).unwrap_err().0, Refusal::Full);
        assert_eq!(q2.push(item("b", 1, 5)).unwrap_err().0, Refusal::Full);
        q2.push(item("c", 1, 6)).unwrap();
    }

    #[test]
    fn classes_go_first_and_deadlines_prune() {
        let mut q = GatherQueue::new(GatherLimits {
            max_items: 16,
            key_floor: 100,
        });
        q.push(Item {
            key: "a",
            cost: 1,
            class: Class::Bulk,
            n: 0,
        })
        .unwrap();
        q.push(item("b", 1, 1)).unwrap();
        let (_, batch) = q.gather(1, 100);
        assert_eq!(batch[0].n, 1, "interactive before bulk");
        let (_, batch) = q.gather(1, 100);
        assert_eq!(batch[0].n, 0);

        struct Late(Instant);
        impl GatherItem for Late {
            type Key = u8;
            fn key(&self) -> &u8 {
                &0
            }
            fn cost(&self) -> u64 {
                1
            }
            fn deadline(&self) -> Option<Instant> {
                Some(self.0)
            }
        }
        let mut late = GatherQueue::new(GatherLimits {
            max_items: 4,
            key_floor: 4,
        });
        let past = Instant::now();
        late.push(Late(past)).ok().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(late.prune(Instant::now()).len(), 1);
        assert!(late.is_empty());
    }

    /// A lane whose batches record the thread they ran on.
    struct Recorder {
        queue: Mutex<VecDeque<u32>>,
        ran: Mutex<Vec<(Vec<u32>, std::thread::ThreadId)>>,
        max: usize,
    }

    impl LaneWork for Recorder {
        type Batch = Vec<u32>;
        fn take(&self) -> Option<Vec<u32>> {
            let mut q = self.queue.lock().unwrap();
            if q.is_empty() {
                return None;
            }
            let n = q.len().min(self.max);
            Some(q.drain(..n).collect())
        }
        fn run(&self, batch: Vec<u32>) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            self.ran
                .lock()
                .unwrap()
                .push((batch, std::thread::current().id()));
        }
        fn batch_len(batch: &Vec<u32>) -> usize {
            batch.len()
        }
    }

    #[test]
    fn a_lane_gathers_what_waits_into_batches() {
        let pool = crate::ComputePool::new(crate::PoolConfig {
            threads: 1,
            ..Default::default()
        });
        let lane = pool.lane(
            LaneConfig {
                name: "rec",
                threads: 1,
            },
            Recorder {
                queue: Mutex::new(VecDeque::new()),
                ran: Mutex::new(Vec::new()),
                max: 4,
            },
        );
        // Ten items queued at once: batches of at most four, nothing lost.
        lane.work().queue.lock().unwrap().extend(0..10);
        lane.notify();
        for _ in 0..1_000 {
            if lane
                .work()
                .ran
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.0.len())
                .sum::<usize>()
                == 10
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let ran = lane.work().ran.lock().unwrap();
        assert!(ran.iter().all(|r| r.0.len() <= 4));
        assert_eq!(ran.iter().map(|r| r.0.len()).sum::<usize>(), 10);
        assert!(ran.len() < 10, "items were gathered, not run one by one");
    }

    #[test]
    fn a_dropped_lane_finishes_what_is_queued() {
        let pool = crate::ComputePool::new(crate::PoolConfig {
            threads: 1,
            ..Default::default()
        });
        let work = Arc::new(Mutex::new(Vec::new()));
        struct Drain(Arc<Mutex<Vec<u32>>>, Mutex<VecDeque<u32>>);
        impl LaneWork for Drain {
            type Batch = u32;
            fn take(&self) -> Option<u32> {
                self.1.lock().unwrap().pop_front()
            }
            fn run(&self, n: u32) {
                self.0.lock().unwrap().push(n);
            }
            fn batch_len(_: &u32) -> usize {
                1
            }
        }
        let lane = pool.lane(
            LaneConfig {
                name: "drain",
                threads: 2,
            },
            Drain(work.clone(), Mutex::new((0..50).collect())),
        );
        drop(lane);
        for _ in 0..1_000 {
            if work.lock().unwrap().len() == 50 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(work.lock().unwrap().len(), 50);
    }
}
