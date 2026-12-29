//! One compute pool for the gateway's CPU-heavy work.
//!
//! **Why one pool.** Before it, the WAF had a pool of its own
//! (`wafi-core/src/waf_pool.rs`), the prompt-injection classifier a queue of
//! its own with a fair share per API key, and decompression borrowed the
//! WAF's. Each estimated costs, shared, and refused in its own way, and
//! nothing decided between them. Here every module submits to one pool
//! through a [`Module`] handle, under one set of rules:
//!
//! * **Priority classes** ([`Class`]): `Interactive` work (a request is
//!   waiting) before `Bulk` (large or batch work) before `Background`.
//!   `Bulk` is not starved: after [`PoolConfig::bulk_every`] interactive
//!   jobs taken while bulk work waits, one bulk job goes next.
//! * **A fair share per key within a class.** Work carries a fairness key
//!   (a tenant, an API key, a client; [`ComputePool::key_of`] hashes a name
//!   with a keyed hash). Keys with queued work are served round robin, one
//!   job each. On admission, the classifier's rule generalised to cost: a
//!   key may always hold [`PoolConfig::key_floor_cost`]; past that, while
//!   other keys hold work in the class, it may hold at most an equal share
//!   of the class's queued and running cost ([`Rejected::Throttled`]). A key
//!   alone is never over its share.
//! * **Bounded admission.** At most [`PoolConfig::max_jobs`] jobs and
//!   [`PoolConfig::max_cost`] cost wait or run; past that a submission is
//!   [`Rejected::Overloaded`], except that a key within its fair share may
//!   still queue up to twice the bound. Otherwise a key that filled the
//!   queue alone would lock out every key arriving after it. Per key, at
//!   most [`PoolConfig::max_jobs_per_key`].
//! * **Deadlines and cancellation.** A job whose deadline passed while it
//!   waited is not run ([`Rejected::Expired`]); a job whose caller stopped
//!   waiting (its future dropped) is not run either.
//! * **Placement.** A [`Module`] has a cost threshold under which its work
//!   runs inline, on the calling core ([`Module::place`],
//!   [`Module::run_placed`]); a single-threaded runtime pays a handoff only
//!   for work worth it.
//! * **Metrics** per module and class: jobs, refusals by reason, queue and
//!   run time; jobs waiting and running per class ([`ComputePool::collectors`]).
//!
//! **Design.** The queues (classes, keys in turn) are one structure under
//! one mutex, so the global order that priorities and fair shares need
//! holds. Around it, everything a submission touches is kept off the
//! workers' path, because a submitter is an I/O core that must not wait:
//!
//! * **Admission without waiting.** The global bounds are checked on
//!   counts. The per-key rules are checked under the mutex when it is free
//!   (`try_lock`), so the answer is immediate. When it is busy the job goes
//!   into a lock-free inbox, which the next worker to take the mutex admits,
//!   answering refusals itself.
//! * **Counts written by one side only.** Submitters count jobs in, workers
//!   count them taken and out, each count on its own cache line, and shared
//!   values are differences read on demand. A submitter keeps a stale copy
//!   of the out counts, refreshed only when a bound appears reached, so it
//!   normally reads no line a worker writes.
//! * **Waking as needed.** A worker is woken only while more jobs wait than
//!   workers are already looking for work (the rule of Go's and tokio's
//!   schedulers). A burst wakes as many as it needs; a stream of small jobs
//!   wakes few. Sleepers list themselves and park, and a waker unparks one
//!   with no lock held across sleeping or waking. A condition variable
//!   serialised wake-ups on its mutex and was measured slower.
//! * **Gauges read, not kept.** The waiting and running gauges are set from
//!   the queues when metrics are scraped, not updated on every job.
//!
//! Measured against `waf_pool` (tools/compare `benches/runtime.rs`, 48-core
//! build VM, 24 threads each): the round trip of one job is 18.4 µs against
//! 20.8 µs, and 240 jobs of 20 µs take 343 µs against 374 µs. A burst of
//! 1,000 empty jobs takes 1.16 ms against 0.79 ms. That difference, 0.4 µs
//! a job, is the price of the global order; placement keeps work that small
//! inline.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use wafi_common::cache::FastState;
use wafi_common::metrics::{
    Collector, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGaugeVec, Opts,
};

/// A job's priority class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// A request is waiting for it.
    Interactive,
    /// Large or batch work: served after interactive work, never starved.
    Bulk,
    /// Work nobody waits on: served when nothing else waits.
    Background,
}

impl Class {
    pub(crate) const ALL: [Class; 3] = [Class::Interactive, Class::Bulk, Class::Background];

    fn index(self) -> usize {
        match self {
            Class::Interactive => 0,
            Class::Bulk => 1,
            Class::Background => 2,
        }
    }

    /// The class's metric label.
    pub fn label(self) -> &'static str {
        match self {
            Class::Interactive => "interactive",
            Class::Bulk => "bulk",
            Class::Background => "background",
        }
    }
}

/// Why a job did not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rejected {
    /// The pool's bounds were reached: shed the request (503, `Retry-After`).
    Overloaded,
    /// The key already holds more than its fair share while others wait.
    Throttled,
    /// Its deadline passed before a thread was free.
    Expired,
    /// The job panicked; treat it as work that did not happen.
    Panicked,
    /// The pool is shutting down.
    Shutdown,
}

impl Rejected {
    const ALL: [Rejected; 5] = [
        Rejected::Overloaded,
        Rejected::Throttled,
        Rejected::Expired,
        Rejected::Panicked,
        Rejected::Shutdown,
    ];

    fn index(self) -> usize {
        match self {
            Rejected::Overloaded => 0,
            Rejected::Throttled => 1,
            Rejected::Expired => 2,
            Rejected::Panicked => 3,
            Rejected::Shutdown => 4,
        }
    }

    /// The reason's metric label.
    pub fn label(self) -> &'static str {
        match self {
            Rejected::Overloaded => "overloaded",
            Rejected::Throttled => "throttled",
            Rejected::Expired => "expired",
            Rejected::Panicked => "panicked",
            Rejected::Shutdown => "shutdown",
        }
    }
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Rejected::Overloaded => "compute pool overloaded",
            Rejected::Throttled => "over its fair share of the compute pool",
            Rejected::Expired => "deadline passed before the job ran",
            Rejected::Panicked => "the job panicked",
            Rejected::Shutdown => "compute pool shutting down",
        })
    }
}

impl std::error::Error for Rejected {}

/// The pool's sizes and rules. Zero means the default of each field.
#[derive(Clone, Debug, Default)]
pub struct PoolConfig {
    /// Worker threads; 0: half the cores, at least one (as `waf_pool`).
    pub threads: usize,
    /// Jobs waiting or running at most; 0: 64 a thread (as `waf_pool`).
    pub max_jobs: usize,
    /// Cost waiting or running at most; 0: no bound but `max_jobs`.
    pub max_cost: u64,
    /// Jobs of one key (in one class) waiting or running at most; 0:
    /// `max_jobs`.
    pub max_jobs_per_key: usize,
    /// Cost a key may always hold in a class, whatever its share; 0: 1.
    pub key_floor_cost: u64,
    /// Interactive jobs taken while bulk work waits before one bulk job;
    /// 0: 8.
    pub bulk_every: u32,
    /// Thread name prefix; empty: "wafi-compute".
    pub name: String,
}

/// `PoolConfig` with its defaults applied.
#[derive(Clone, Debug)]
struct Limits {
    threads: usize,
    max_jobs: usize,
    max_cost: u64,
    max_jobs_per_key: usize,
    key_floor_cost: u64,
    bulk_every: u32,
}

impl Limits {
    fn of(config: &PoolConfig) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = if config.threads == 0 {
            (cores / 2).max(1)
        } else {
            config.threads
        };
        let max_jobs = if config.max_jobs == 0 {
            threads * 64
        } else {
            config.max_jobs
        };
        Self {
            threads,
            max_jobs,
            max_cost: if config.max_cost == 0 {
                u64::MAX
            } else {
                config.max_cost
            },
            max_jobs_per_key: if config.max_jobs_per_key == 0 {
                max_jobs
            } else {
                config.max_jobs_per_key
            },
            key_floor_cost: config.key_floor_cost.max(1),
            bulk_every: if config.bulk_every == 0 {
                8
            } else {
                config.bulk_every
            },
        }
    }
}

/// A module's name and placement threshold.
#[derive(Clone, Copy, Debug)]
pub struct ModuleConfig {
    /// The module's metric label ("waf", "guard", "decode", ...).
    pub name: &'static str,
    /// Work of lower cost runs inline on the calling core
    /// ([`Module::place`]); 0 sends everything to the pool.
    pub inline_below: u64,
}

/// Where a module's work runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// On the calling core: too small to pay a handoff.
    Inline,
    /// On the compute pool.
    Pool,
}

/// One unit of work and what the scheduler needs to know about it.
pub struct Job<F> {
    f: F,
    class: Class,
    key: u64,
    deadline: Option<Instant>,
    cost: u64,
}

impl<F> Job<F> {
    /// `f`, as interactive work of cost 1 under key 0, with no deadline.
    pub fn new(f: F) -> Self {
        Self {
            f,
            class: Class::Interactive,
            key: 0,
            deadline: None,
            cost: 1,
        }
    }

    /// Its priority class.
    pub fn class(mut self, class: Class) -> Self {
        self.class = class;
        self
    }

    /// Its fairness key ([`ComputePool::key_of`] makes one from a name).
    pub fn key(mut self, key: u64) -> Self {
        self.key = key;
        self
    }

    /// Not run after `deadline`.
    pub fn deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Not run once `timeout` has passed from now.
    pub fn timeout(self, timeout: Duration) -> Self {
        self.deadline(Instant::now() + timeout)
    }

    /// Its cost, in the module's units (bytes, values, windows); at least 1.
    pub fn cost(mut self, cost: u64) -> Self {
        self.cost = cost.max(1);
        self
    }
}

/// A queued job, type-erased: the closure and the channel of its result.
trait Task: Send {
    /// Whether the caller stopped waiting.
    fn cancelled(&self) -> bool;
    /// Run it and send its result (a panic sends `Panicked`).
    fn run(self: Box<Self>);
    /// Send `reason` instead of running it.
    fn reject(self: Box<Self>, reason: Rejected);
}

struct Pending<F, T> {
    f: F,
    done: oneshot::Sender<Result<T, Rejected>>,
}

impl<F, T> Task for Pending<F, T>
where
    F: FnOnce() -> T + Send,
    T: Send,
{
    fn cancelled(&self) -> bool {
        self.done.is_closed()
    }

    fn run(self: Box<Self>) {
        let Pending { f, done } = *self;
        let result = catch_unwind(AssertUnwindSafe(f)).map_err(|_| Rejected::Panicked);
        let _ = done.send(result);
    }

    fn reject(self: Box<Self>, reason: Rejected) {
        let _ = self.done.send(Err(reason));
    }
}

/// A job in the queue.
struct Queued {
    task: Box<dyn Task>,
    module: Arc<ModuleInner>,
    cost: u64,
    deadline: Option<Instant>,
    enqueued: Instant,
}

/// A key's work in one class.
#[derive(Default)]
struct KeyQueue {
    waiting: VecDeque<Queued>,
    /// Jobs and cost waiting or running.
    held_jobs: usize,
    held_cost: u64,
    in_ring: bool,
}

/// One class's keys.
struct ClassQueue {
    keys: HashMap<u64, KeyQueue, FastState>,
    /// Keys with waiting jobs, in turn.
    ring: VecDeque<u64>,
    waiting: usize,
    held_jobs: usize,
    held_cost: u64,
}

impl ClassQueue {
    fn new() -> Self {
        Self {
            keys: HashMap::with_hasher(FastState::default()),
            ring: VecDeque::new(),
            waiting: 0,
            held_jobs: 0,
            held_cost: 0,
        }
    }

    /// The next key's next job, round robin.
    fn pop(&mut self) -> Option<(u64, Queued)> {
        let key = self.ring.pop_front()?;
        let queue = self
            .keys
            .get_mut(&key)
            .expect("a key in the ring has a queue");
        let job = queue
            .waiting
            .pop_front()
            .expect("a key in the ring has work");
        if queue.waiting.is_empty() {
            queue.in_ring = false;
        } else {
            self.ring.push_back(key);
        }
        self.waiting -= 1;
        Some((key, job))
    }
}

/// Whether a key holding `mine` of `total` cost among `active` keys
/// (itself included) would be past its share by adding `cost`: past
/// `floor`, an equal share. A key alone is never past it. (The rule of
/// wafi-llm's classifier queue, in cost.)
pub fn over_share(mine: u64, total: u64, active: usize, cost: u64, floor: u64) -> bool {
    if active <= 1 {
        return false;
    }
    let after = mine.saturating_add(cost);
    if after <= floor {
        return false;
    }
    // Exact rational comparison `after > (total + cost) / active`: unlike
    // `div_ceil`, alternating equal keys adding `cost == 1` past `floor`
    // cannot ratchet past each other indefinitely.
    u128::from(after) * (active as u128) > u128::from(total.saturating_add(cost))
}

/// A submission waiting in the inbox for a worker to admit it.
struct Incoming {
    queued: Queued,
    class: usize,
    key: u64,
}

struct Sched {
    classes: [ClassQueue; 3],
    /// Pool-wide `(held_jobs, held_cost)` per key across all priority classes,
    /// so global `over_bounds` checks stay O(1) and cross-class accurate.
    key_totals: HashMap<u64, (usize, u64), FastState>,
    /// Submissions made while the lock was busy, admitted by the next
    /// worker to take it.
    inbox: mpsc::Receiver<Incoming>,
    /// Interactive jobs taken while bulk work waited, since the last bulk.
    since_bulk: u32,
}

/// A job a worker finished (or dropped): its share to give back.
struct Finished {
    class: usize,
    key: u64,
    cost: u64,
}

/// A refused job, answered once the lock is released.
struct Refused {
    task: Box<dyn Task>,
    module: Arc<ModuleInner>,
    class: usize,
    reason: Rejected,
}

impl Sched {
    /// Admit `job` to its key's queue, or say why not (the per-key rules:
    /// the key's bound, its fair share, and room past the global bounds
    /// only for a key not alone). The global counts already include it.
    fn admit(&mut self, shared: &Shared, job: Incoming) -> Result<(), (Rejected, Incoming)> {
        let limits = &shared.limits;
        let queue = &self.classes[job.class];
        let (mine_jobs, mine_cost, known) = queue
            .keys
            .get(&job.key)
            .map_or((0, 0, false), |k| (k.held_jobs, k.held_cost, true));
        let active = queue.keys.len() + usize::from(!known);
        let cost = job.queued.cost;
        if mine_jobs >= limits.max_jobs_per_key {
            return Err((Rejected::Overloaded, job));
        }
        let job_floor = limits
            .key_floor_cost
            .min((limits.max_jobs / 4).max(2) as u64);
        if over_share(
            mine_cost,
            queue.held_cost,
            active,
            cost,
            limits.key_floor_cost,
        ) || over_share(
            mine_jobs as u64,
            queue.held_jobs as u64,
            active,
            1,
            job_floor,
        ) {
            return Err((Rejected::Throttled, job));
        }
        // Past the global bounds, evaluate key totals across all priority
        // classes against the admitted scheduler snapshot (matching
        // `self.key_totals`), so unadmitted inbox bursts cannot create a
        // mismatch that rejects honest keys with `pool_active <= 1`.
        let admitted_jobs: usize = self.classes.iter().map(|c| c.held_jobs).sum();
        let admitted_cost: u64 = self
            .classes
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.held_cost));
        let over_jobs = admitted_jobs.saturating_add(1) > limits.max_jobs;
        let over_cost = admitted_cost.saturating_add(cost) > limits.max_cost;
        if over_jobs || over_cost {
            let (mine_pool_jobs, mine_pool_cost, pool_known) = self
                .key_totals
                .get(&job.key)
                .map_or((0, 0, false), |&(j, c)| (j, c, true));
            let pool_active = self.key_totals.len() + usize::from(!pool_known);
            let under_job_slice = !over_jobs
                || mine_pool_jobs == 0
                || ((mine_pool_jobs + 1).saturating_mul(pool_active) <= limits.max_jobs
                    && (mine_pool_jobs as u64) < job_floor);
            let after_pool_cost = mine_pool_cost.saturating_add(cost);
            let first_cost_cap = limits.key_floor_cost.min((limits.max_cost / 2).max(1));
            let under_cost_slice = !over_cost
                || (mine_pool_cost == 0 && cost <= first_cost_cap)
                || (u128::from(after_pool_cost) * (pool_active as u128)
                    <= u128::from(limits.max_cost)
                    && after_pool_cost <= limits.key_floor_cost);
            if pool_active <= 1 || !under_job_slice || !under_cost_slice {
                return Err((Rejected::Overloaded, job));
            }
        }
        let queue = &mut self.classes[job.class];
        queue.held_cost = queue.held_cost.saturating_add(cost);
        queue.held_jobs += 1;
        queue.waiting += 1;
        let entry = queue.keys.entry(job.key).or_default();
        entry.held_jobs += 1;
        entry.held_cost = entry.held_cost.saturating_add(cost);
        entry.waiting.push_back(job.queued);
        if !entry.in_ring {
            entry.in_ring = true;
            queue.ring.push_back(job.key);
        }
        let total = self.key_totals.entry(job.key).or_default();
        total.0 += 1;
        total.1 = total.1.saturating_add(cost);
        Ok(())
    }

    /// Admit what waits in the inbox; refusals go to `refused`. Returns how
    /// many inbox jobs were admitted.
    fn drain(&mut self, shared: &Shared, refused: &mut Vec<Refused>) -> usize {
        let mut admitted = 0usize;
        while let Ok(job) = self.inbox.try_recv() {
            let cost = job.queued.cost;
            shared.inbox_leave(cost);
            if let Err((reason, job)) = self.admit(shared, job) {
                shared.counts.taken(1);
                shared.counts.out(cost);
                refused.push(Refused {
                    task: job.queued.task,
                    module: job.queued.module,
                    class: job.class,
                    reason,
                });
            } else {
                admitted += 1;
            }
        }
        admitted
    }

    fn finish(&mut self, shared: &Shared, done: Finished) {
        shared.counts.out(done.cost);
        let class = &mut self.classes[done.class];
        class.held_cost = class.held_cost.saturating_sub(done.cost);
        class.held_jobs = class.held_jobs.saturating_sub(1);
        if let Some(queue) = class.keys.get_mut(&done.key) {
            queue.held_jobs = queue.held_jobs.saturating_sub(1);
            queue.held_cost = queue.held_cost.saturating_sub(done.cost);
            if queue.held_jobs == 0 {
                class.keys.remove(&done.key);
            }
        }
        if let Some((jobs, cost)) = self.key_totals.get_mut(&done.key) {
            *jobs = jobs.saturating_sub(1);
            *cost = cost.saturating_sub(done.cost);
            if *jobs == 0 {
                self.key_totals.remove(&done.key);
            }
        }
    }

    /// The next job: by class (with bulk's turn), then round robin by key.
    fn pick(&mut self, bulk_every: u32) -> Option<(usize, u64, Queued)> {
        let interactive = self.classes[0].waiting > 0;
        let bulk = self.classes[1].waiting > 0;
        let order = if interactive && bulk && self.since_bulk >= bulk_every {
            [1, 0, 2]
        } else {
            [0, 1, 2]
        };
        for class in order {
            if let Some((key, job)) = self.classes[class].pop() {
                match class {
                    0 if bulk => self.since_bulk += 1,
                    1 => self.since_bulk = 0,
                    _ => {}
                }
                return Some((class, key, job));
            }
        }
        None
    }

    /// Every waiting job, out of the queues and the inbox, preserving running
    /// jobs in `held_jobs`, `held_cost`, `keys`, and `key_totals` so workers
    /// finishing during shutdown never underflow accounting.
    fn take_all(&mut self, shared: &Shared) -> Vec<Queued> {
        let mut out = Vec::new();
        for class in &mut self.classes {
            let mut removed_jobs = 0usize;
            let mut removed_cost = 0u64;
            class.keys.retain(|key, queue| {
                let n = queue.waiting.len();
                if n > 0 {
                    let mut key_cost = 0u64;
                    for job in queue.waiting.drain(..) {
                        key_cost = key_cost.saturating_add(job.cost);
                        out.push(job);
                    }
                    queue.in_ring = false;
                    queue.held_jobs = queue.held_jobs.saturating_sub(n);
                    queue.held_cost = queue.held_cost.saturating_sub(key_cost);
                    removed_jobs += n;
                    removed_cost = removed_cost.saturating_add(key_cost);
                    if let Some((tot_jobs, tot_cost)) = self.key_totals.get_mut(key) {
                        *tot_jobs = tot_jobs.saturating_sub(n);
                        *tot_cost = tot_cost.saturating_sub(key_cost);
                        if *tot_jobs == 0 {
                            self.key_totals.remove(key);
                        }
                    }
                }
                queue.held_jobs > 0
            });
            class.ring.clear();
            class.waiting = 0;
            class.held_jobs = class.held_jobs.saturating_sub(removed_jobs);
            class.held_cost = class.held_cost.saturating_sub(removed_cost);
        }
        while let Ok(job) = self.inbox.try_recv() {
            shared.inbox_leave(job.queued.cost);
            out.push(job.queued);
        }
        out
    }
}

/// Metrics of the whole pool.
struct PoolMetrics {
    jobs: IntCounterVec,
    rejected: IntCounterVec,
    queue_seconds: HistogramVec,
    run_seconds: HistogramVec,
    waiting: IntGaugeVec,
    running: IntGaugeVec,
    lane_batches: IntCounterVec,
    lane_items: IntCounterVec,
    lane_run_seconds: HistogramVec,
    lane_threads: IntGaugeVec,
    lane_panicked: IntCounterVec,
}

impl PoolMetrics {
    fn new() -> Self {
        let buckets = vec![
            0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1,
            0.25, 0.5, 1.0,
        ];
        let jobs = IntCounterVec::new(
            Opts::new("compute_jobs_total", "Jobs submitted to the compute pool"),
            &["module", "class"],
        )
        .expect("metric");
        let rejected = IntCounterVec::new(
            Opts::new(
                "compute_rejected_total",
                "Compute pool jobs not run, by reason",
            ),
            &["module", "class", "reason"],
        )
        .expect("metric");
        let queue_seconds = HistogramVec::new(
            HistogramOpts::new(
                "compute_queue_seconds",
                "Time a compute job waited for a thread",
            )
            .buckets(buckets.clone()),
            &["module", "class"],
        )
        .expect("metric");
        let run_seconds = HistogramVec::new(
            HistogramOpts::new("compute_run_seconds", "Time a compute job ran")
                .buckets(buckets.clone()),
            &["module", "class"],
        )
        .expect("metric");
        let lane_batches = IntCounterVec::new(
            Opts::new(
                "compute_lane_batches_total",
                "Batches run on a module's reserved lane",
            ),
            &["module"],
        )
        .expect("metric");
        let lane_items = IntCounterVec::new(
            Opts::new(
                "compute_lane_items_total",
                "Items run in batches on a module's reserved lane",
            ),
            &["module"],
        )
        .expect("metric");
        let lane_run_seconds = HistogramVec::new(
            HistogramOpts::new(
                "compute_lane_run_seconds",
                "Time a batch ran on a module's reserved lane",
            )
            .buckets(buckets),
            &["module"],
        )
        .expect("metric");
        let lane_threads = IntGaugeVec::new(
            Opts::new(
                "compute_lane_threads",
                "Threads reserved for a module's lane",
            ),
            &["module"],
        )
        .expect("metric");
        let lane_panicked = IntCounterVec::new(
            Opts::new(
                "compute_lane_panicked_total",
                "Batches on a module's reserved lane that panicked",
            ),
            &["module"],
        )
        .expect("metric");
        let waiting = IntGaugeVec::new(
            Opts::new("compute_waiting", "Compute jobs waiting for a thread"),
            &["class"],
        )
        .expect("metric");
        let running = IntGaugeVec::new(
            Opts::new("compute_running", "Compute jobs running"),
            &["class"],
        )
        .expect("metric");
        Self {
            jobs,
            rejected,
            queue_seconds,
            run_seconds,
            waiting,
            running,
            lane_batches,
            lane_items,
            lane_run_seconds,
            lane_threads,
            lane_panicked,
        }
    }
}

/// A module's metric children, per class, looked up once.
struct ClassMetrics {
    jobs: IntCounter,
    rejected: [IntCounter; 5],
    queue_seconds: Histogram,
    run_seconds: Histogram,
}

struct ModuleInner {
    name: &'static str,
    inline_below: u64,
    shared: Arc<Shared>,
    metrics: [ClassMetrics; 3],
}

impl ModuleInner {
    fn rejected(&self, class: Class, reason: Rejected) {
        self.metrics[class.index()].rejected[reason.index()].inc();
    }
}

/// A value alone on its cache line.
#[repr(align(128))]
#[derive(Default)]
struct Line<T>(T);

/// The pool's counts, each written by one side only and on its own cache
/// line: submitters (the I/O cores) count jobs in, workers count them taken
/// and out. A count shared by both sides would move between their caches on
/// every job; this way each side's writes stay in its own, and the shared
/// values are differences read on demand.
#[derive(Default)]
struct Counts {
    /// Jobs and cost submitted (less those refused on submission).
    in_jobs: Line<AtomicUsize>,
    in_cost: Line<AtomicU64>,
    /// The submitters' copy of `out_jobs` and `out_cost` as last read.
    /// Stale copies are lower than the truth, so what they make held is
    /// higher: refreshed only when that reaches a bound, the check is then
    /// exact, and a submission otherwise reads no line the workers write.
    seen: Line<(AtomicUsize, AtomicU64)>,
    /// Jobs taken off the queues (to run, or refused by a worker).
    taken: Line<AtomicUsize>,
    /// Jobs and cost finished, dropped or refused by a worker.
    out_jobs: Line<AtomicUsize>,
    out_cost: Line<AtomicU64>,
}

impl Counts {
    /// Count a job in; the jobs and cost held with it, exact when either
    /// reaches `max_jobs` or `max_cost`, else at most those.
    fn enter(&self, cost: u64, max_jobs: usize, max_cost: u64) -> (usize, u64) {
        let jobs = self.in_jobs.0.fetch_add(1, Ordering::SeqCst) + 1;
        let in_cost = self
            .in_cost
            .0
            .fetch_add(cost, Ordering::SeqCst)
            .wrapping_add(cost);
        let (seen_jobs, seen_cost) = &self.seen.0;
        let held = |out_jobs: usize, out_cost: u64| {
            (
                jobs.saturating_sub(out_jobs),
                in_cost.saturating_sub(out_cost),
            )
        };
        let rough = held(
            seen_jobs.load(Ordering::Relaxed),
            seen_cost.load(Ordering::Relaxed),
        );
        if rough.0 < max_jobs && rough.1 < max_cost {
            return rough;
        }
        let out_jobs = self.out_jobs.0.load(Ordering::SeqCst);
        let out_cost = self.out_cost.0.load(Ordering::SeqCst);
        seen_jobs.fetch_max(out_jobs, Ordering::Relaxed);
        seen_cost.fetch_max(out_cost, Ordering::Relaxed);
        held(out_jobs, out_cost)
    }

    /// Take back a job refused on submission.
    fn leave(&self, cost: u64) {
        self.in_jobs.0.fetch_sub(1, Ordering::SeqCst);
        self.in_cost.0.fetch_sub(cost, Ordering::SeqCst);
    }

    /// Count `n` jobs taken off the queues; how many still wait.
    fn taken(&self, n: usize) -> usize {
        let taken = self.taken.0.fetch_add(n, Ordering::SeqCst) + n;
        let in_jobs = self.in_jobs.0.load(Ordering::SeqCst);
        in_jobs.saturating_sub(taken)
    }

    /// Count a taken job of `cost` out (finished, dropped or refused).
    fn out(&self, cost: u64) {
        self.out_jobs.0.fetch_add(1, Ordering::SeqCst);
        self.out_cost.0.fetch_add(cost, Ordering::SeqCst);
    }

    /// Jobs submitted and not yet taken.
    fn pending(&self) -> usize {
        // Taken first: what is taken was in before, so the difference read
        // this way is never negative.
        let taken = self.taken.0.load(Ordering::SeqCst);
        self.in_jobs.0.load(Ordering::SeqCst).saturating_sub(taken)
    }

    /// Jobs and cost waiting or running.
    fn held(&self) -> (usize, u64) {
        let out_jobs = self.out_jobs.0.load(Ordering::SeqCst);
        let out_cost = self.out_cost.0.load(Ordering::SeqCst);
        (
            self.in_jobs
                .0
                .load(Ordering::SeqCst)
                .saturating_sub(out_jobs),
            self.in_cost
                .0
                .load(Ordering::SeqCst)
                .saturating_sub(out_cost),
        )
    }
}

/// The waiting and running gauges, set from the scheduler's state when they
/// are read rather than on every job.
struct Refreshed {
    shared: std::sync::Weak<Shared>,
    gauge: IntGaugeVec,
}

impl Collector for Refreshed {
    fn name(&self) -> &str {
        Collector::name(&self.gauge)
    }

    fn render(&self, name: &str, out: &mut String) {
        if let Some(shared) = self.shared.upgrade() {
            let s = shared.lock();
            for (class, queue) in Class::ALL.iter().zip(&s.classes) {
                let waiting = shared.metrics.waiting.with_label_values(&[class.label()]);
                let running = shared.metrics.running.with_label_values(&[class.label()]);
                waiting.set(queue.waiting as i64);
                running.set(queue.held_jobs.saturating_sub(queue.waiting) as i64);
            }
        }
        self.gauge.render(name, out);
    }
}

struct Shared {
    sched: Mutex<Sched>,
    inbox: mpsc::Sender<Incoming>,
    inbox_jobs: Line<AtomicUsize>,
    inbox_cost: Line<AtomicU64>,
    counts: Counts,
    /// Sleeping workers: each lists itself and parks; a waker takes one off
    /// the list and unparks it. No lock is held while a thread sleeps or
    /// wakes (with a condition variable both the waker and the woken thread
    /// take its mutex, which serialised wake-ups: measured slower). `idle`
    /// mirrors the list's length for a lock-free look.
    sleepers: Mutex<Vec<std::thread::Thread>>,
    idle: AtomicUsize,
    /// Workers awake between jobs, looking for the next.
    searching: AtomicUsize,
    /// Workers unparked that have not yet started looking.
    waking: AtomicUsize,
    shutdown: AtomicBool,
    limits: Limits,
    hasher: FastState,
    metrics: PoolMetrics,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Sched> {
        // Every update completes before anything can panic under the lock,
        // so a poisoned lock holds consistent data.
        self.sched.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn inbox_try_enter(&self, cost: u64) -> bool {
        let max_jobs = (self.limits.max_jobs / 2).clamp(1, 256);
        let max_cost = (self.limits.max_cost / 2).max(1);
        let jobs = self.inbox_jobs.0.fetch_add(1, Ordering::SeqCst) + 1;
        let prev_cost = self.inbox_cost.0.fetch_add(cost, Ordering::SeqCst);
        let total_cost = prev_cost.saturating_add(cost);
        if jobs <= max_jobs && (total_cost <= max_cost || jobs == 1) {
            true
        } else {
            self.inbox_leave(cost);
            false
        }
    }

    fn inbox_leave(&self, cost: u64) {
        self.inbox_jobs.0.fetch_sub(1, Ordering::SeqCst);
        self.inbox_cost.0.fetch_sub(cost, Ordering::SeqCst);
    }

    /// Queue a job, or say why not. The global bounds are checked here on
    /// atomics. The per-key rules are checked under the scheduler's lock:
    /// right away when the lock is free, else via the bounded inbox (falling
    /// back to draining under the lock if the inbox or overflow reserve is
    /// saturated by unadmitted bursts).
    fn submit(&self, job: Incoming) -> Result<(), (Rejected, Box<dyn Task>)> {
        let limits = &self.limits;
        if self.shutdown.load(Ordering::Acquire) {
            return Err((Rejected::Shutdown, job.queued.task));
        }
        let cost = job.queued.cost;
        // Counted in (and so as pending) before it can be taken: a worker
        // counts a job out when it takes it, maybe before this thread goes
        // on.
        let (jobs, held_cost) = self.counts.enter(cost, limits.max_jobs, limits.max_cost);
        let mut refused = Vec::new();
        let mut drained_admitted = false;
        let admitted = if jobs > limits.max_jobs.saturating_mul(2)
            || held_cost > limits.max_cost.saturating_mul(2)
        {
            if self.inbox_jobs.0.load(Ordering::Acquire) > 0 {
                let mut s = self.lock();
                drained_admitted = s.drain(self, &mut refused) > 0;
                let (after_jobs, after_cost) = self.counts.held();
                if after_jobs > limits.max_jobs.saturating_mul(2)
                    || after_cost > limits.max_cost.saturating_mul(2)
                {
                    Err((Rejected::Overloaded, job))
                } else {
                    s.admit(self, job)
                }
            } else {
                Err((Rejected::Overloaded, job))
            }
        } else {
            match self.sched.try_lock() {
                Ok(mut s) => {
                    drained_admitted = s.drain(self, &mut refused) > 0;
                    s.admit(self, job)
                }
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    let mut s = e.into_inner();
                    drained_admitted = s.drain(self, &mut refused) > 0;
                    s.admit(self, job)
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if self.inbox_try_enter(cost) {
                        self.inbox.send(job).map_err(|mpsc::SendError(job)| {
                            self.inbox_leave(cost);
                            (Rejected::Shutdown, job)
                        })
                    } else {
                        let mut s = self.lock();
                        drained_admitted = s.drain(self, &mut refused) > 0;
                        s.admit(self, job)
                    }
                }
            }
        };
        for r in refused {
            r.module.rejected(Class::ALL[r.class], r.reason);
            r.task.reject(r.reason);
        }
        if let Err((reason, job)) = admitted {
            self.counts.leave(cost);
            if drained_admitted {
                if self.shutdown.load(Ordering::SeqCst) {
                    self.reject_all();
                }
                self.wake_one_if_needed();
            }
            return Err((reason, job.queued.task));
        }
        // A pool shutting down meanwhile may have drained the inbox before
        // this job reached it: answer what is left.
        if self.shutdown.load(Ordering::SeqCst) {
            self.reject_all();
        }
        self.wake_one_if_needed();
        Ok(())
    }

    /// Wake a sleeping worker while more jobs wait than workers are
    /// already looking for work (searching, or woken and not yet up): a
    /// burst wakes as many as it needs at once, a trickle of small jobs
    /// few (the rule of Go's and tokio's schedulers).
    fn wake_one_if_needed(&self) {
        // `idle` first: workers write it only when they sleep or wake.
        if self.idle.load(Ordering::SeqCst) == 0 {
            return;
        }
        let looking = self.searching.load(Ordering::SeqCst) + self.waking.load(Ordering::SeqCst);
        if self.counts.pending() <= looking {
            return;
        }
        let woken = {
            let mut sleepers = self.sleepers.lock().unwrap_or_else(|e| e.into_inner());
            let woken = sleepers.pop();
            if woken.is_some() {
                self.idle.fetch_sub(1, Ordering::SeqCst);
                self.waking.fetch_add(1, Ordering::SeqCst);
            }
            woken
        };
        if let Some(thread) = woken {
            thread.unpark();
        }
    }

    /// Answer every waiting job with `Shutdown`.
    fn reject_all(&self) {
        let waiting = self.lock().take_all(self);
        for job in waiting {
            job.task.reject(Rejected::Shutdown);
        }
    }
}

fn worker(shared: &Shared) {
    let mut finished: Option<Finished> = None;
    let mut refused = Vec::new();
    // A worker searches from waking (or finishing a job) until it takes a
    // job or sleeps.
    shared.searching.fetch_add(1, Ordering::SeqCst);
    loop {
        let picked = {
            let mut s = shared.lock();
            if let Some(done) = finished.take() {
                s.finish(shared, done);
            }
            let _ = s.drain(shared, &mut refused);
            s.pick(shared.limits.bulk_every)
        };
        for r in refused.drain(..) {
            r.module.rejected(Class::ALL[r.class], r.reason);
            r.task.reject(r.reason);
        }
        let Some((class, key, job)) = picked else {
            if shared.shutdown.load(Ordering::Acquire) {
                shared.searching.fetch_sub(1, Ordering::SeqCst);
                return;
            }
            // Sleep, unless work arrived meanwhile (`pending` is raised
            // before a submission looks for sleepers, `idle` before a
            // sleeper looks for work: one of them sees the other).
            let me = std::thread::current();
            {
                let mut sleepers = shared.sleepers.lock().unwrap_or_else(|e| e.into_inner());
                sleepers.push(me.clone());
                shared.idle.fetch_add(1, Ordering::SeqCst);
            }
            shared.searching.fetch_sub(1, Ordering::SeqCst);
            if shared.counts.pending() == 0 && !shared.shutdown.load(Ordering::SeqCst) {
                std::thread::park();
            }
            shared.searching.fetch_add(1, Ordering::SeqCst);
            // Still listed: not woken by a waker (work came in before it
            // slept, or a spurious wake-up): leave the list. Else a waker
            // took it off and counted it as waking.
            let listed = {
                let mut sleepers = shared.sleepers.lock().unwrap_or_else(|e| e.into_inner());
                let at = sleepers.iter().position(|t| t.id() == me.id());
                if let Some(at) = at {
                    sleepers.swap_remove(at);
                    shared.idle.fetch_sub(1, Ordering::SeqCst);
                }
                at.is_some()
            };
            if !listed {
                shared.waking.fetch_sub(1, Ordering::SeqCst);
            }
            continue;
        };
        // Took a job: no longer searching. If more wait, let another worker
        // look for the next while this one runs.
        shared.searching.fetch_sub(1, Ordering::SeqCst);
        if shared.counts.taken(1) > 0 {
            shared.wake_one_if_needed();
        }
        let class_tag = Class::ALL[class];
        let Queued {
            task,
            module,
            cost,
            deadline,
            enqueued,
        } = job;
        let started = Instant::now();
        let metrics = &module.metrics[class];
        if deadline.is_some_and(|d| started > d) {
            module.rejected(class_tag, Rejected::Expired);
            task.reject(Rejected::Expired);
        } else if task.cancelled() {
            // The caller stopped waiting: nobody would read the result.
        } else {
            metrics
                .queue_seconds
                .observe((started - enqueued).as_secs_f64());
            task.run();
            metrics.run_seconds.observe(started.elapsed().as_secs_f64());
        }
        finished = Some(Finished { class, key, cost });
        shared.searching.fetch_add(1, Ordering::SeqCst);
    }
}

/// The compute pool: worker threads and their queue. Dropping it stops the
/// threads after the jobs they are running; waiting jobs get
/// [`Rejected::Shutdown`].
pub struct ComputePool {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl ComputePool {
    /// Start a pool of `config`'s size.
    pub fn new(config: PoolConfig) -> Self {
        let limits = Limits::of(&config);
        let name = if config.name.is_empty() {
            "wafi-compute".to_string()
        } else {
            config.name.clone()
        };
        let (inbox, inbox_rx) = mpsc::channel();
        let shared = Arc::new(Shared {
            sched: Mutex::new(Sched {
                classes: [ClassQueue::new(), ClassQueue::new(), ClassQueue::new()],
                key_totals: HashMap::with_hasher(FastState::default()),
                inbox: inbox_rx,
                since_bulk: 0,
            }),
            inbox,
            inbox_jobs: Line::default(),
            inbox_cost: Line::default(),
            counts: Counts::default(),
            idle: AtomicUsize::new(0),
            searching: AtomicUsize::new(0),
            waking: AtomicUsize::new(0),
            sleepers: Mutex::new(Vec::new()),
            shutdown: AtomicBool::new(false),
            limits,
            hasher: FastState::default(),
            metrics: PoolMetrics::new(),
        });
        let threads = (0..shared.limits.threads)
            .map(|i| {
                let shared = Arc::clone(&shared);
                std::thread::Builder::new()
                    .name(format!("{name}-{i}"))
                    .spawn(move || worker(&shared))
                    .expect("starting a compute pool thread")
            })
            .collect();
        Self { shared, threads }
    }

    /// The handle a module submits work through.
    pub fn module(&self, config: ModuleConfig) -> Module {
        let m = &self.shared.metrics;
        let metrics = Class::ALL.map(|class| {
            let labels = [config.name, class.label()];
            ClassMetrics {
                jobs: m.jobs.with_label_values(&labels),
                rejected: Rejected::ALL.map(|r| {
                    m.rejected
                        .with_label_values(&[config.name, class.label(), r.label()])
                }),
                queue_seconds: m.queue_seconds.with_label_values(&labels),
                run_seconds: m.run_seconds.with_label_values(&labels),
            }
        });
        Module {
            inner: Arc::new(ModuleInner {
                name: config.name,
                inline_below: config.inline_below,
                shared: Arc::clone(&self.shared),
                metrics,
            }),
        }
    }

    /// Threads reserved for one module, gathering and running its batches
    /// (docs/performance-architecture.md §8.2): no other module's job runs
    /// on them, so its capacity cannot be taken by another module's flood.
    pub fn lane<W: crate::lane::LaneWork>(
        &self,
        config: crate::lane::LaneConfig,
        work: W,
    ) -> crate::lane::Lane<W> {
        let m = &self.shared.metrics;
        let labels = [config.name];
        crate::lane::Lane::start(
            config,
            work,
            crate::lane::LaneMetrics {
                batches: m.lane_batches.with_label_values(&labels),
                items: m.lane_items.with_label_values(&labels),
                run_seconds: m.lane_run_seconds.with_label_values(&labels),
                threads: m.lane_threads.with_label_values(&labels),
                panicked: m.lane_panicked.with_label_values(&labels),
            },
        )
    }

    /// How many worker threads run (lanes' reserved threads apart).
    pub fn threads(&self) -> usize {
        self.shared.limits.threads
    }

    /// A fairness key for `name` (a tenant, an API key, a client address):
    /// a keyed hash, so names cannot be chosen to collide.
    pub fn key_of(&self, name: &[u8]) -> u64 {
        self.shared.hasher.hash_bytes(name)
    }

    /// Jobs and cost waiting or running.
    pub fn held(&self) -> (usize, u64) {
        self.shared.counts.held()
    }

    /// The pool's metric families, to register with a registry.
    pub fn collectors(&self) -> Vec<Box<dyn Collector>> {
        let m = &self.shared.metrics;
        vec![
            Box::new(m.jobs.clone()),
            Box::new(m.rejected.clone()),
            Box::new(m.queue_seconds.clone()),
            Box::new(m.run_seconds.clone()),
            Box::new(Refreshed {
                shared: Arc::downgrade(&self.shared),
                gauge: m.waiting.clone(),
            }),
            Box::new(Refreshed {
                shared: Arc::downgrade(&self.shared),
                gauge: m.running.clone(),
            }),
            Box::new(m.lane_batches.clone()),
            Box::new(m.lane_items.clone()),
            Box::new(m.lane_run_seconds.clone()),
            Box::new(m.lane_threads.clone()),
            Box::new(m.lane_panicked.clone()),
        ]
    }
}

impl Drop for ComputePool {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.shared.reject_all();
        let sleepers = std::mem::take(
            &mut *self
                .shared
                .sleepers
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for thread in sleepers {
            self.shared.idle.fetch_sub(1, Ordering::SeqCst);
            self.shared.waking.fetch_add(1, Ordering::SeqCst);
            thread.unpark();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// A module's handle on the pool (cheap to clone).
#[derive(Clone)]
pub struct Module {
    inner: Arc<ModuleInner>,
}

impl Module {
    /// The module's name.
    pub fn name(&self) -> &'static str {
        self.inner.name
    }

    /// Where work of `cost` runs: inline under the module's threshold.
    pub fn place(&self, cost: u64) -> Place {
        if cost < self.inner.inline_below {
            Place::Inline
        } else {
            Place::Pool
        }
    }

    /// Run `job` on the pool and wait for its result without blocking the
    /// calling thread.
    pub async fn run<T, F>(&self, job: Job<F>) -> Result<T, Rejected>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let Job {
            f,
            class,
            key,
            deadline,
            cost,
        } = job;
        let metrics = &self.inner.metrics[class.index()];
        metrics.jobs.inc();
        let (done, result) = oneshot::channel();
        let task: Box<dyn Task> = Box::new(Pending { f, done });
        let job = Incoming {
            queued: Queued {
                task,
                module: Arc::clone(&self.inner),
                cost,
                deadline,
                enqueued: Instant::now(),
            },
            class: class.index(),
            key,
        };
        if let Err((reason, task)) = self.inner.shared.submit(job) {
            self.inner.rejected(class, reason);
            drop(task);
            return Err(reason);
        }
        match result.await {
            Ok(result) => {
                if let Err(Rejected::Panicked) = result {
                    self.inner.rejected(class, Rejected::Panicked);
                }
                result
            }
            // The pool dropped the job without an answer (shutdown).
            Err(_) => Err(Rejected::Shutdown),
        }
    }

    /// Run `job` where [`Module::place`] puts it: inline on the calling
    /// core under the module's threshold (a panic there is `Panicked`
    /// too), else on the pool.
    pub async fn run_placed<T, F>(&self, job: Job<F>) -> Result<T, Rejected>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        match self.place(job.cost) {
            Place::Inline => {
                self.inner.metrics[job.class.index()].jobs.inc();
                catch_unwind(AssertUnwindSafe(job.f)).map_err(|_| {
                    self.inner.rejected(job.class, Rejected::Panicked);
                    Rejected::Panicked
                })
            }
            Place::Pool => self.run(job).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn pool(threads: usize) -> ComputePool {
        ComputePool::new(PoolConfig {
            threads,
            ..PoolConfig::default()
        })
    }

    /// The pool's holdings once its workers have booked their last jobs
    /// (a worker books a finished job when it next takes the lock, just
    /// after the caller already has the result).
    fn idle(pool: &ComputePool) -> (usize, u64) {
        for _ in 0..2_000 {
            if pool.held() == (0, 0) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        pool.held()
    }

    fn module(pool: &ComputePool) -> Module {
        pool.module(ModuleConfig {
            name: "test",
            inline_below: 0,
        })
    }

    #[test]
    fn over_share_is_the_classifiers_rule() {
        assert!(!over_share(100, 100, 1, 50, 1), "alone: never over");
        // Two keys, 100 held in all, 90 by this one: share 55 after +10.
        assert!(over_share(90, 100, 2, 10, 1));
        assert!(!over_share(40, 100, 2, 10, 1));
        // The floor: up to it whatever the share.
        assert!(!over_share(90, 100, 2, 10, 100));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn jobs_run_off_the_calling_thread() {
        let pool = pool(2);
        let m = module(&pool);
        let caller = std::thread::current().id();
        let ran_on = m
            .run(Job::new(|| std::thread::current().id()))
            .await
            .unwrap();
        assert_ne!(ran_on, caller);
        assert_eq!(pool.threads(), 2);
        assert_eq!(idle(&pool), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_burst_wakes_every_thread_it_needs() {
        // Four jobs that each wait for the other three: they finish only if
        // four workers run at once (a pool that woke one at a time, or one
        // per finished job, would stall here).
        let pool = pool(4);
        let m = module(&pool);
        for _ in 0..20 {
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let jobs: Vec<_> = (0..4)
                .map(|_| {
                    let m = m.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        m.run(Job::new(move || {
                            barrier.wait();
                        }))
                        .await
                    })
                })
                .collect();
            let all = async {
                for j in jobs {
                    j.await.unwrap().unwrap();
                }
            };
            tokio::time::timeout(Duration::from_secs(10), all)
                .await
                .expect("four workers ran the burst together");
            settle().await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_panic_is_reported_and_the_pool_goes_on() {
        let pool = pool(1);
        let m = module(&pool);
        assert_eq!(
            m.run(Job::new(|| -> u8 { panic!("job panics") })).await,
            Err(Rejected::Panicked)
        );
        assert_eq!(m.run(Job::new(|| 7)).await, Ok(7));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn placement_runs_small_work_inline() {
        let pool = pool(1);
        let m = pool.module(ModuleConfig {
            name: "test",
            inline_below: 1_000,
        });
        assert_eq!(m.place(999), Place::Inline);
        assert_eq!(m.place(1_000), Place::Pool);
        let caller = std::thread::current().id();
        let small = m
            .run_placed(Job::new(|| std::thread::current().id()).cost(10))
            .await
            .unwrap();
        assert_eq!(small, caller);
        let large = m
            .run_placed(Job::new(|| std::thread::current().id()).cost(10_000))
            .await
            .unwrap();
        assert_ne!(large, caller);
    }

    /// A gate the pool's one thread blocks on, so jobs queue behind it.
    fn blocker(m: &Module) -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let m = m.clone();
        let handle = tokio::spawn(async move {
            m.run(Job::new(move || {
                let _ = gate.recv();
            }))
            .await
            .unwrap();
        });
        (open, handle)
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn interactive_goes_first_and_bulk_is_not_starved() {
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            bulk_every: 2,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        let push = |label: &'static str, class: Class| {
            let order = Arc::clone(&order);
            let m = m.clone();
            tokio::spawn(async move {
                m.run(Job::new(move || order.lock().unwrap().push(label)).class(class))
                    .await
                    .unwrap();
            })
        };
        handles.push(push("bg", Class::Background));
        settle().await;
        handles.push(push("b1", Class::Bulk));
        settle().await;
        for label in ["i1", "i2", "i3", "i4"] {
            handles.push(push(label, Class::Interactive));
            settle().await;
        }
        open.send(()).unwrap();
        blocked.await.unwrap();
        for h in handles {
            h.await.unwrap();
        }
        // Two interactive, then the waiting bulk job, then the rest;
        // background last.
        assert_eq!(*order.lock().unwrap(), ["i1", "i2", "b1", "i3", "i4", "bg"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn keys_are_served_in_turn() {
        // (A high floor: this test is about the order, not the shares.)
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            key_floor_cost: 100,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for (key, label) in [(1, "a1"), (1, "a2"), (1, "a3"), (2, "b1"), (2, "b2")] {
            let order = Arc::clone(&order);
            let m = m.clone();
            handles.push(tokio::spawn(async move {
                let _ = m
                    .run(Job::new(move || order.lock().unwrap().push(label)).key(key))
                    .await;
            }));
            settle().await;
        }
        open.send(()).unwrap();
        blocked.await.unwrap();
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), ["a1", "b1", "a2", "b2", "a3"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_key_past_its_share_is_throttled_while_others_wait() {
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            key_floor_cost: 2,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let ran = Arc::new(AtomicUsize::new(0));
        let mut flood = Vec::new();
        // Key 0 (the blocker's too) alone: never over its share.
        for _ in 0..6 {
            let m = m.clone();
            let ran = Arc::clone(&ran);
            flood.push(tokio::spawn(async move {
                m.run(Job::new(move || ran.fetch_add(1, Ordering::Relaxed)).key(0))
                    .await
            }));
            settle().await;
        }
        // Key 2 arrives; key 0 now holds far more than an equal share.
        let other = {
            let m = m.clone();
            tokio::spawn(async move { m.run(Job::new(|| 42).key(2)).await })
        };
        settle().await;
        let more = m.run(Job::new(|| 0).key(0)).await;
        assert_eq!(more, Err(Rejected::Throttled));
        open.send(()).unwrap();
        blocked.await.unwrap();
        assert_eq!(other.await.unwrap(), Ok(42));
        for f in flood {
            assert!(f.await.unwrap().is_ok());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn admission_is_bounded_but_leaves_room_for_other_keys() {
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            max_jobs: 4,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let mut waiting = Vec::new();
        // Key 0 (the blocker's) fills the queue alone.
        for _ in 0..3 {
            let m = m.clone();
            waiting.push(tokio::spawn(
                async move { m.run(Job::new(|| ()).key(0)).await },
            ));
            settle().await;
        }
        // Full, and key 0 is alone: overloaded.
        assert_eq!(
            m.run(Job::new(|| ()).key(0)).await,
            Err(Rejected::Overloaded)
        );
        // A new key within its share still gets in.
        let late = {
            let m = m.clone();
            tokio::spawn(async move { m.run(Job::new(|| 5).key(9)).await })
        };
        settle().await;
        assert_eq!(pool.held().0, 5);
        open.send(()).unwrap();
        blocked.await.unwrap();
        assert_eq!(late.await.unwrap(), Ok(5));
        for w in waiting {
            w.await.unwrap().unwrap();
        }
    }

    #[test]
    fn over_share_prevents_equal_key_ratchet() {
        // Two equal keys past `floor` adding `cost = 1`: exact rational check
        // refuses both (no alternating div_ceil ratchet).
        assert!(over_share(2, 4, 2, 1, 2));
        assert!(over_share(100, 200, 2, 1, 32));
        assert!(!over_share(99, 200, 2, 1, 32));
        // Below or equal to floor is always allowed.
        assert!(!over_share(1, 2, 2, 1, 2));
        // A key alone is never over its share.
        assert!(!over_share(1000, 1000, 1, 1, 2));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn two_colluding_tiny_cost_keys_cannot_exhaust_overflow_or_starve_third_key() {
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            max_jobs: 8,
            max_cost: 64 << 20,
            max_jobs_per_key: 16,
            key_floor_cost: 1 << 20,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let mut waiting = Vec::new();
        // Alternating tiny-cost jobs from two attacker keys (keys 1 and 2)
        // must stop once their fair share / nominal bounds are reached and
        // must not fill the 2*max_jobs overflow reserve.
        for i in 0..20 {
            let key = if i % 2 == 0 { 1 } else { 2 };
            let m = m.clone();
            waiting.push(tokio::spawn(async move {
                m.run(Job::new(|| ()).key(key).cost(64)).await
            }));
            settle().await;
        }
        // Overflow reserve must remain available for an honest third key (key 9).
        assert!(
            pool.held().0 < 16,
            "two keys must not exhaust 2*max_jobs overflow reserve (held={})",
            pool.held().0
        );
        let honest = {
            let m = m.clone();
            tokio::spawn(async move { m.run(Job::new(|| 99).key(9).cost(64)).await })
        };
        settle().await;
        open.send(()).unwrap();
        blocked.await.unwrap();
        assert_eq!(honest.await.unwrap(), Ok(99));
        let mut rejected = 0usize;
        for h in waiting {
            if h.await.unwrap().is_err() {
                rejected += 1;
            }
        }
        assert!(
            rejected > 0,
            "colluding keys must hit throttling/overload before filling overflow"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_jobs_do_not_run() {
        let pool = pool(1);
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let ran = Arc::new(AtomicUsize::new(0));
        let late = {
            let m = m.clone();
            let ran = Arc::clone(&ran);
            tokio::spawn(async move {
                m.run(
                    Job::new(move || ran.fetch_add(1, Ordering::Relaxed))
                        .timeout(Duration::from_millis(1)),
                )
                .await
            })
        };
        settle().await;
        std::thread::sleep(Duration::from_millis(5));
        open.send(()).unwrap();
        blocked.await.unwrap();
        assert_eq!(late.await.unwrap(), Err(Rejected::Expired));
        assert_eq!(ran.load(Ordering::Relaxed), 0);
        assert_eq!(idle(&pool), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_job_whose_caller_left_does_not_run() {
        let pool = pool(1);
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let ran = Arc::new(AtomicUsize::new(0));
        let abandoned = {
            let m = m.clone();
            let ran = Arc::clone(&ran);
            tokio::spawn(async move {
                m.run(Job::new(move || ran.fetch_add(1, Ordering::Relaxed)))
                    .await
            })
        };
        settle().await;
        abandoned.abort();
        let _ = abandoned.await;
        open.send(()).unwrap();
        blocked.await.unwrap();
        // A later job runs after the abandoned one was passed over.
        assert_eq!(m.run(Job::new(|| 1)).await, Ok(1));
        assert_eq!(ran.load(Ordering::Relaxed), 0);
        assert_eq!(idle(&pool), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_answers_waiting_jobs() {
        let pool = pool(1);
        let m = module(&pool);
        let (open, blocked) = blocker(&m);
        settle().await;
        let waiting = {
            let m = m.clone();
            tokio::spawn(async move { m.run(Job::new(|| 1)).await })
        };
        settle().await;
        // Drop the pool on another thread: it joins its worker, which is
        // blocked until the gate opens.
        let dropper = std::thread::spawn(move || drop(pool));
        settle().await;
        open.send(()).unwrap();
        blocked.await.unwrap();
        dropper.join().unwrap();
        assert_eq!(waiting.await.unwrap(), Err(Rejected::Shutdown));
        assert_eq!(m.run(Job::new(|| 1)).await, Err(Rejected::Shutdown));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn metrics_count_jobs_and_refusals() {
        let pool = pool(1);
        let m = module(&pool);
        m.run(Job::new(|| ())).await.unwrap();
        let _ = m.run(Job::new(|| panic!("no"))).await;
        let mut out = String::new();
        for c in pool.collectors() {
            c.render(c.name(), &mut out);
        }
        assert!(
            out.contains(r#"compute_jobs_total{class="interactive",module="test"} 2"#),
            "{out}"
        );
        assert!(
            out.contains(
                r#"compute_rejected_total{class="interactive",module="test",reason="panicked"} 1"#
            ),
            "{out}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn first_job_cannot_exhaust_cost_overflow_and_background_cannot_lock_out_interactive() {
        // 1. Finite max_cost: Key 2 with mine_cost == 0 submitting cost == max_cost
        //    must be rejected rather than swallowing the entire cost overflow band.
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            max_jobs: 32,
            max_cost: 64,
            key_floor_cost: 4,
            max_jobs_per_key: 32,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let k1_gate = {
            let m = m.clone();
            tokio::spawn(async move {
                m.run(
                    Job::new(move || {
                        let _ = gate.recv();
                    })
                    .key(1)
                    .cost(64),
                )
                .await
            })
        };
        settle().await;
        // Key 2 tries to grab an entire `max_cost` (64) on its first job.
        let huge = m.run(Job::new(|| 1).key(2).cost(64)).await;
        assert_eq!(huge, Err(Rejected::Overloaded));
        // Honest Key 3 with small cost <= key_floor_cost (4) is admitted into overflow.
        let honest = {
            let m = m.clone();
            tokio::spawn(async move { m.run(Job::new(|| 7).key(3).cost(4)).await })
        };
        settle().await;
        open.send(()).unwrap();
        assert_eq!(k1_gate.await.unwrap(), Ok(()));
        assert_eq!(honest.await.unwrap(), Ok(7));

        // 2. Background filling max_jobs must NOT lock out Interactive from a different key.
        let pool2 = ComputePool::new(PoolConfig {
            threads: 1,
            max_jobs: 4,
            max_jobs_per_key: 4,
            key_floor_cost: 4,
            ..PoolConfig::default()
        });
        let m2 = module(&pool2);
        let (open2, gate2) = std::sync::mpsc::channel::<()>();
        let bg0 = {
            let m = m2.clone();
            tokio::spawn(async move {
                m.run(
                    Job::new(move || {
                        let _ = gate2.recv();
                    })
                    .class(Class::Background)
                    .key(10),
                )
                .await
            })
        };
        settle().await;
        let mut bgs = Vec::new();
        for _ in 0..3 {
            let m = m2.clone();
            bgs.push(tokio::spawn(async move {
                m.run(Job::new(|| ()).class(Class::Background).key(10))
                    .await
            }));
        }
        settle().await;
        // Same key (10) jumping to Interactive while alone pool-wide is rejected.
        assert_eq!(
            m2.run(Job::new(|| 0).class(Class::Interactive).key(10))
                .await,
            Err(Rejected::Overloaded)
        );
        // Honest key (20) submitting Interactive while Interactive class is empty is admitted.
        let interactive = {
            let m = m2.clone();
            tokio::spawn(async move {
                m.run(Job::new(|| 42).class(Class::Interactive).key(20))
                    .await
            })
        };
        settle().await;
        open2.send(()).unwrap();
        assert_eq!(bg0.await.unwrap(), Ok(()));
        assert_eq!(interactive.await.unwrap(), Ok(42));
        for h in bgs {
            assert_eq!(h.await.unwrap(), Ok(()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbox_burst_cannot_reject_honest_key_or_exhaust_overflow_reserve() {
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            max_jobs: 4,
            max_jobs_per_key: 4,
            key_floor_cost: 2,
            ..PoolConfig::default()
        });
        let m = module(&pool);
        // Hold the scheduler lock while queueing an honest job followed by an
        // attacker burst into the inbox so `counts.held()` exceeds `max_jobs`
        // while `key_totals` is still empty.
        let (h_task, flood) = {
            let _guard = pool.shared.lock();
            let h_task = {
                let m = m.clone();
                tokio::spawn(async move { m.run(Job::new(|| 99).key(1)).await })
            };
            // Give `h_task` a moment to hit `WouldBlock` and land in the inbox first.
            std::thread::sleep(Duration::from_millis(10));
            let mut flood = Vec::new();
            for _ in 0..8 {
                let m = m.clone();
                flood.push(tokio::spawn(
                    async move { m.run(Job::new(|| 0).key(2)).await },
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
            (h_task, flood)
        };

        assert_eq!(
            h_task.await.unwrap(),
            Ok(99),
            "honest key must not be falsely rejected when inbox burst exceeds max_jobs"
        );
        for f in flood {
            let _ = f.await.unwrap();
        }
    }
}
