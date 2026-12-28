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
//! **Design.** One queue structure under one mutex, taken twice a job:
//! once to submit, and once by a worker to finish its previous job and take
//! its next (both in one critical section). That is as many acquisitions as
//! `waf_pool`'s channel. Per-thread stealing deques would scatter the
//! global order that priorities and fair shares need, and the jobs are
//! coarse: small work runs inline, by placement. Idle workers sleep on a
//! condition variable, one woken per submission.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use wafi_common::cache::FastState;
use wafi_common::metrics::{
    Collector, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts,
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
    const ALL: [Class; 3] = [Class::Interactive, Class::Bulk, Class::Background];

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
    held_cost: u64,
}

impl ClassQueue {
    fn new() -> Self {
        Self {
            keys: HashMap::with_hasher(FastState::default()),
            ring: VecDeque::new(),
            waiting: 0,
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
fn over_share(mine: u64, total: u64, active: usize, cost: u64, floor: u64) -> bool {
    if active <= 1 {
        return false;
    }
    let after = mine.saturating_add(cost);
    let share = total.saturating_add(cost).div_ceil(active as u64);
    after > floor.max(share)
}

struct Sched {
    classes: [ClassQueue; 3],
    /// Jobs and cost waiting or running, all classes.
    held_jobs: usize,
    held_cost: u64,
    /// Interactive jobs taken while bulk work waited, since the last bulk.
    since_bulk: u32,
    shutdown: bool,
}

/// A job a worker finished (or dropped): its share to give back.
struct Finished {
    class: usize,
    key: u64,
    cost: u64,
}

impl Sched {
    fn finish(&mut self, done: Finished) {
        self.held_jobs -= 1;
        self.held_cost -= done.cost;
        let class = &mut self.classes[done.class];
        class.held_cost -= done.cost;
        if let Some(queue) = class.keys.get_mut(&done.key) {
            queue.held_jobs -= 1;
            queue.held_cost -= done.cost;
            if queue.held_jobs == 0 {
                class.keys.remove(&done.key);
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
}

/// Metrics of the whole pool.
struct PoolMetrics {
    jobs: IntCounterVec,
    rejected: IntCounterVec,
    queue_seconds: HistogramVec,
    run_seconds: HistogramVec,
    waiting: IntGaugeVec,
    running: IntGaugeVec,
    waiting_by_class: [IntGauge; 3],
    running_by_class: [IntGauge; 3],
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
            HistogramOpts::new("compute_run_seconds", "Time a compute job ran").buckets(buckets),
            &["module", "class"],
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
        let waiting_by_class = Class::ALL.map(|c| waiting.with_label_values(&[c.label()]));
        let running_by_class = Class::ALL.map(|c| running.with_label_values(&[c.label()]));
        Self {
            jobs,
            rejected,
            queue_seconds,
            run_seconds,
            waiting,
            running,
            waiting_by_class,
            running_by_class,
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

struct Shared {
    sched: Mutex<Sched>,
    work: Condvar,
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

    /// Queue `task`, or say why not.
    fn submit(
        &self,
        module: &Arc<ModuleInner>,
        class: Class,
        key: u64,
        cost: u64,
        deadline: Option<Instant>,
        task: Box<dyn Task>,
    ) -> Result<(), (Rejected, Box<dyn Task>)> {
        let limits = &self.limits;
        let mut s = self.lock();
        if s.shutdown {
            return Err((Rejected::Shutdown, task));
        }
        let over_bounds =
            s.held_jobs >= limits.max_jobs || s.held_cost.saturating_add(cost) > limits.max_cost;
        let hard_full = s.held_jobs >= limits.max_jobs.saturating_mul(2)
            || s.held_cost.saturating_add(cost) > limits.max_cost.saturating_mul(2);
        let queue = &s.classes[class.index()];
        let (mine_jobs, mine_cost, known) = queue
            .keys
            .get(&key)
            .map_or((0, 0, false), |k| (k.held_jobs, k.held_cost, true));
        let active = queue.keys.len() + usize::from(!known);
        if mine_jobs >= limits.max_jobs_per_key {
            return Err((Rejected::Overloaded, task));
        }
        let over = over_share(
            mine_cost,
            queue.held_cost,
            active,
            cost,
            limits.key_floor_cost,
        );
        if over {
            return Err((Rejected::Throttled, task));
        }
        // Past the bounds, a key within its share may still queue, up to
        // twice them: a key that filled the queue alone must not lock out
        // the keys after it. A key alone gets no such room.
        if over_bounds && (active <= 1 || hard_full) {
            return Err((Rejected::Overloaded, task));
        }
        s.held_jobs += 1;
        s.held_cost = s.held_cost.saturating_add(cost);
        let queue = &mut s.classes[class.index()];
        queue.held_cost = queue.held_cost.saturating_add(cost);
        queue.waiting += 1;
        let entry = queue.keys.entry(key).or_default();
        entry.held_jobs += 1;
        entry.held_cost = entry.held_cost.saturating_add(cost);
        entry.waiting.push_back(Queued {
            task,
            module: Arc::clone(module),
            cost,
            deadline,
            enqueued: Instant::now(),
        });
        if !entry.in_ring {
            entry.in_ring = true;
            queue.ring.push_back(key);
        }
        drop(s);
        self.metrics.waiting_by_class[class.index()].inc();
        self.work.notify_one();
        Ok(())
    }
}

fn worker(shared: &Shared) {
    let mut finished: Option<Finished> = None;
    loop {
        let (class, key, job) = {
            let mut s = shared.lock();
            if let Some(done) = finished.take() {
                s.finish(done);
            }
            loop {
                if let Some(next) = s.pick(shared.limits.bulk_every) {
                    break next;
                }
                if s.shutdown {
                    return;
                }
                s = shared.work.wait(s).unwrap_or_else(|e| e.into_inner());
            }
        };
        shared.metrics.waiting_by_class[class].dec();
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
            shared.metrics.running_by_class[class].inc();
            task.run();
            shared.metrics.running_by_class[class].dec();
            metrics.run_seconds.observe(started.elapsed().as_secs_f64());
        }
        finished = Some(Finished { class, key, cost });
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
        let shared = Arc::new(Shared {
            sched: Mutex::new(Sched {
                classes: [ClassQueue::new(), ClassQueue::new(), ClassQueue::new()],
                held_jobs: 0,
                held_cost: 0,
                since_bulk: 0,
                shutdown: false,
            }),
            work: Condvar::new(),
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

    /// How many worker threads run.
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
        let s = self.shared.lock();
        (s.held_jobs, s.held_cost)
    }

    /// The pool's metric families, to register with a registry.
    pub fn collectors(&self) -> Vec<Box<dyn Collector>> {
        let m = &self.shared.metrics;
        vec![
            Box::new(m.jobs.clone()),
            Box::new(m.rejected.clone()),
            Box::new(m.queue_seconds.clone()),
            Box::new(m.run_seconds.clone()),
            Box::new(m.waiting.clone()),
            Box::new(m.running.clone()),
        ]
    }
}

impl Drop for ComputePool {
    fn drop(&mut self) {
        let waiting: Vec<Queued> = {
            let mut s = self.shared.lock();
            s.shutdown = true;
            let mut out = Vec::new();
            for class in &mut s.classes {
                for (_, queue) in class.keys.drain() {
                    out.extend(queue.waiting);
                }
                class.ring.clear();
                class.waiting = 0;
            }
            out
        };
        self.shared.work.notify_all();
        for job in waiting {
            job.task.reject(Rejected::Shutdown);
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
        if let Err((reason, task)) =
            self.inner
                .shared
                .submit(&self.inner, class, key, cost, deadline, task)
        {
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
}
