//! wafi-runtime's compute pool against what it replaces: wafi-core's
//! `waf_pool` (a bounded channel behind a mutex, no classes, no fairness)
//! and tokio's `spawn_blocking`: the round trip of one job from a
//! single-threaded runtime (the gateway's cores), and 1,000 jobs in flight
//! at once. Both pools have the same threads (half the cores). Also the
//! per-request arena against an allocation per value, and the result cache.

#[macro_use]
mod harness;

use harness::{Criterion, Throughput, black_box};
use wafi_runtime::{Arena, ComputePool, Job, ModuleConfig, PoolConfig, ResultCache, StageKey};

/// The pool `wafi-runtime` replaced (crates/wafi-core/src/waf_pool.rs as
/// it was at 189c2db), kept here as the bench's baseline.
mod waf_pool {
    // A small pool of threads for WAF inspections too long to run on a
    // connection's own thread.
    //
    // The gateway serves each core from one single-threaded runtime
    // (`edge.per_core_runtime`), so work done inline holds up every other
    // connection of that core until it ends. Most inspections take a fraction of
    // a millisecond and stay inline; a large body (a 64 KiB form, ~30 ms of CRS;
    // a 1 MiB body, ~65 ms) goes here instead, and the connection's task waits
    // for the result without blocking its core.
    //
    // The queue is bounded: when it is full the caller is told so (`Busy`) and
    // sheds the request, as the gateway's other overload limits do, rather than
    // queueing without end.

    use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
    use std::sync::{Arc, Mutex, OnceLock};

    type Job = Box<dyn FnOnce() + Send>;

    /// The pool's queue was full: the inspection did not run.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Busy;

    /// Jobs waiting for a thread, per thread, before the pool reports `Busy`.
    const QUEUE_PER_THREAD: usize = 64;

    struct Pool {
        jobs: SyncSender<Job>,
        threads: usize,
    }

    fn pool() -> &'static Pool {
        static POOL: OnceLock<Pool> = OnceLock::new();
        POOL.get_or_init(|| {
            // Half the cores (at least one): a burst of large bodies uses that
            // much CPU at most, and the cores' runtimes keep the rest.
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
            let threads = (cores / 2).max(1);
            let (jobs, queue) = sync_channel::<Job>(threads * QUEUE_PER_THREAD);
            let queue = Arc::new(Mutex::new(queue));
            for i in 0..threads {
                let queue = Arc::clone(&queue);
                std::thread::Builder::new()
                    .name(format!("wafi-waf-{i}"))
                    .spawn(move || work(&queue))
                    .expect("starting a WAF pool thread");
            }
            Pool { jobs, threads }
        })
    }

    fn work(queue: &Mutex<Receiver<Job>>) {
        loop {
            // The lock is held only while taking a job, not while running it.
            let job = match queue.lock() {
                Ok(queue) => queue.recv(),
                Err(poisoned) => poisoned.into_inner().recv(),
            };
            match job {
                // A job that panics drops its result sender (the caller sees
                // `Busy`); the thread goes on with the next job.
                Ok(job) => {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                }
                Err(_) => return,
            }
        }
    }

    /// How many threads the pool runs.
    pub fn threads() -> usize {
        pool().threads
    }

    /// Run `job` on the pool and wait for its result without blocking the
    /// calling thread. `Busy` when the queue is full. A job that panics yields
    /// `Busy` too: the caller treats it as an inspection that did not happen.
    pub async fn run<R, F>(job: F) -> Result<R, Busy>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        let (done, result) = tokio::sync::oneshot::channel();
        let job: Job = Box::new(move || {
            let _ = done.send(job());
        });
        match pool().jobs.try_send(job) {
            Ok(()) => result.await.map_err(|_| Busy),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => Err(Busy),
        }
    }
}

fn pool(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let blocking = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(waf_pool::threads())
        .build()
        .unwrap();
    let ours = ComputePool::new(PoolConfig::default());
    let module = ours.module(ModuleConfig {
        name: "bench",
        inline_below: 0,
    });
    assert_eq!(ours.threads(), waf_pool::threads());

    let mut g = c.benchmark_group("runtime::round trip/1 job");
    g.bench_function("ours", |b| {
        b.iter(|| {
            rt.block_on(module.run(Job::new(|| black_box(1u64))))
                .unwrap()
        })
    });
    g.bench_function("waf_pool", |b| {
        b.iter(|| rt.block_on(waf_pool::run(|| black_box(1u64))).unwrap())
    });
    g.bench_function("spawn_blocking", |b| {
        b.iter(|| {
            blocking
                .block_on(async { tokio::task::spawn_blocking(|| black_box(1u64)).await })
                .unwrap()
        })
    });
    g.finish();

    const N: u64 = 1_000;
    let mut g = c.benchmark_group("runtime::throughput/1000 jobs in flight");
    g.throughput(Throughput::Elements(N));
    g.bench_function("ours", |b| {
        b.iter(|| {
            rt.block_on(async {
                let tasks: Vec<_> = (0..N)
                    .map(|i| {
                        let m = module.clone();
                        tokio::spawn(async move { m.run(Job::new(move || i).key(i % 8)).await })
                    })
                    .collect();
                let mut sum = 0;
                for t in tasks {
                    // (waf_pool sheds past 64 a thread: so may ours.)
                    sum += t.await.unwrap().unwrap_or(0);
                }
                black_box(sum)
            })
        })
    });
    g.bench_function("waf_pool", |b| {
        b.iter(|| {
            rt.block_on(async {
                let tasks: Vec<_> = (0..N)
                    .map(|i| tokio::spawn(waf_pool::run(move || i)))
                    .collect();
                let mut sum = 0;
                for t in tasks {
                    sum += t.await.unwrap().unwrap_or(0);
                }
                black_box(sum)
            })
        })
    });
    g.bench_function("spawn_blocking", |b| {
        b.iter(|| {
            blocking.block_on(async {
                let tasks: Vec<_> = (0..N)
                    .map(|i| tokio::task::spawn_blocking(move || i))
                    .collect();
                let mut sum = 0;
                for t in tasks {
                    sum += t.await.unwrap();
                }
                black_box(sum)
            })
        })
    });
    g.finish();

    // Jobs of the size offloading is for (the WAF sends bodies of 16 KiB
    // and up, tens of microseconds to milliseconds of CRS): 20 µs each,
    // ten a pool thread at once.
    let jobs = 10 * module_threads(&ours);
    let spin = || {
        let until = std::time::Instant::now() + std::time::Duration::from_micros(20);
        while std::time::Instant::now() < until {
            std::hint::spin_loop();
        }
    };
    let mut g = c.benchmark_group("runtime::throughput/20 us jobs, 10 a thread in flight");
    g.throughput(Throughput::Elements(jobs as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            rt.block_on(async {
                let tasks: Vec<_> = (0..jobs)
                    .map(|i| {
                        let m = module.clone();
                        tokio::spawn(async move { m.run(Job::new(spin).key(i as u64 % 8)).await })
                    })
                    .collect();
                for t in tasks {
                    let _ = t.await.unwrap();
                }
            })
        })
    });
    g.bench_function("waf_pool", |b| {
        b.iter(|| {
            rt.block_on(async {
                let tasks: Vec<_> = (0..jobs)
                    .map(|_| tokio::spawn(waf_pool::run(spin)))
                    .collect();
                for t in tasks {
                    let _ = t.await.unwrap();
                }
            })
        })
    });
    g.finish();
}

fn module_threads(pool: &ComputePool) -> usize {
    pool.threads()
}

fn arena(c: &mut Criterion) {
    let values: Vec<Vec<u8>> = (0..100u8).map(|i| vec![i; 32]).collect();
    let mut g = c.benchmark_group("runtime::arena/100 values of 32 B");
    g.throughput(Throughput::Elements(100));
    let mut a = Arena::with_budget(1 << 20);
    g.bench_function("ours", |b| {
        b.iter(|| {
            a.reset();
            let mut last = None;
            for v in &values {
                last = Some(a.push(v).unwrap());
            }
            black_box(a.get(last.unwrap()).len())
        })
    });
    g.bench_function("Vec per value", |b| {
        b.iter(|| {
            let copies: Vec<Vec<u8>> = values.iter().map(|v| v.to_vec()).collect();
            black_box(copies.last().unwrap().len())
        })
    });
    g.finish();
}

fn cache(c: &mut Criterion) {
    const STAGE: StageKey = StageKey {
        stage: 1,
        version: 1,
    };
    let cache = ResultCache::new(16 << 20);
    let values: Vec<Vec<u8>> = (0..1_000u32)
        .map(|i| {
            format!("value-{i}-padding-to-sixty-four-bytes-of-a-typical-argument").into_bytes()
        })
        .collect();
    for (i, v) in values.iter().enumerate() {
        cache.insert(STAGE, 1, v, i as u32);
    }
    let mut g = c.benchmark_group("runtime::result cache/hit, 64 B");
    let mut i = 0;
    g.bench_function("ours", |b| {
        b.iter(|| {
            i = (i + 1) % values.len();
            black_box(cache.get(STAGE, 1, &values[i]))
        })
    });
    g.finish();
}

bench_group!(benches, pool, arena, cache);
bench_main!(benches);
