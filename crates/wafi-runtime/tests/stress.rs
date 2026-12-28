//! The compute pool under load: many submitters at once, one key flooding,
//! and bounds that hold however much is thrown at it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use wafi_runtime::{Class, ComputePool, Job, ModuleConfig, PoolConfig, Rejected};

/// The pool's holdings once its workers have booked their last jobs.
fn idle(pool: &ComputePool) -> (usize, u64) {
    for _ in 0..2_000 {
        if pool.held() == (0, 0) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    pool.held()
}

fn spin(micros: u64) {
    let until = Instant::now() + Duration::from_micros(micros);
    while Instant::now() < until {
        std::hint::spin_loop();
    }
}

/// 16 submitter threads, each with its own single-threaded runtime (as the
/// gateway's cores), 2,000 jobs each: every job answers exactly once and the
/// pool ends empty.
#[test]
fn many_submitters_every_job_answers_once() {
    let pool = Arc::new(ComputePool::new(PoolConfig {
        threads: 4,
        max_jobs: 100_000,
        // (Every job must run: no fair-share refusals in this test.)
        key_floor_cost: u64::MAX,
        ..PoolConfig::default()
    }));
    let module = pool.module(ModuleConfig {
        name: "stress",
        inline_below: 0,
    });
    let sum = Arc::new(AtomicU64::new(0));
    let handles: Vec<_> = (0..16u64)
        .map(|t| {
            let module = module.clone();
            let sum = Arc::clone(&sum);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let mut tasks = Vec::new();
                    for i in 0..2_000u64 {
                        let module = module.clone();
                        tasks.push(tokio::spawn(async move {
                            module.run(Job::new(move || i).key(t)).await
                        }));
                    }
                    for task in tasks {
                        let v = task.await.unwrap().expect("admitted under a high bound");
                        sum.fetch_add(v, Ordering::Relaxed);
                    }
                });
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sum.load(Ordering::Relaxed), 16 * (1_999 * 2_000 / 2));
    assert_eq!(idle(&pool), (0, 0));
}

/// One key floods with expensive jobs while others submit a few: the others
/// are all served, and promptly, while the flood is throttled.
#[test]
fn a_flooding_key_does_not_starve_the_others() {
    let pool = Arc::new(ComputePool::new(PoolConfig {
        threads: 2,
        max_jobs: 64,
        key_floor_cost: 4,
        ..PoolConfig::default()
    }));
    let module = pool.module(ModuleConfig {
        name: "flood",
        inline_below: 0,
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let throttled = Arc::new(AtomicUsize::new(0));
        let flood_done = Arc::new(AtomicUsize::new(0));
        let mut flood = Vec::new();
        for _ in 0..2_000 {
            let module = module.clone();
            let throttled = Arc::clone(&throttled);
            let flood_done = Arc::clone(&flood_done);
            flood.push(tokio::spawn(async move {
                match module.run(Job::new(|| spin(200)).key(666)).await {
                    Ok(()) => {
                        flood_done.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(Rejected::Throttled | Rejected::Overloaded) => {
                        throttled.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => panic!("{e}"),
                }
            }));
        }
        tokio::task::yield_now().await;
        // Ten other keys, a job each, while the flood holds the pool.
        let started = Instant::now();
        let mut others = Vec::new();
        for key in 1..=10u64 {
            let module = module.clone();
            others.push(tokio::spawn(async move {
                module.run(Job::new(move || key).key(key)).await
            }));
        }
        for (i, o) in others.into_iter().enumerate() {
            assert_eq!(o.await.unwrap(), Ok(i as u64 + 1));
        }
        let waited = started.elapsed();
        for f in flood {
            f.await.unwrap();
        }
        assert!(
            throttled.load(Ordering::Relaxed) > 0,
            "the flood was refused in part"
        );
        // Served in turn with the flood, not after it: well under the
        // ~200 ms the whole admitted flood takes on two threads.
        assert!(waited < Duration::from_millis(150), "{waited:?}");
    });
    assert_eq!(idle(&pool), (0, 0));
}

/// Whatever is submitted, what waits or runs stays within twice the bounds.
#[test]
fn admission_bounds_hold_under_any_load() {
    let pool = Arc::new(ComputePool::new(PoolConfig {
        threads: 1,
        max_jobs: 32,
        max_cost: 1_000,
        ..PoolConfig::default()
    }));
    let module = pool.module(ModuleConfig {
        name: "bounds",
        inline_below: 0,
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..5_000u64 {
            let module = module.clone();
            let pool = Arc::clone(&pool);
            let peak = Arc::clone(&peak);
            tasks.push(tokio::spawn(async move {
                let (jobs, cost) = pool.held();
                peak.fetch_max(jobs, Ordering::Relaxed);
                assert!(jobs <= 64 && cost <= 2_000, "{jobs} jobs, {cost} cost");
                let class = if i % 3 == 0 {
                    Class::Bulk
                } else {
                    Class::Interactive
                };
                let _ = module
                    .run(
                        Job::new(|| spin(20))
                            .key(i % 7)
                            .cost(10 + i % 50)
                            .class(class),
                    )
                    .await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert!(peak.load(Ordering::Relaxed) <= 64);
    });
    assert_eq!(idle(&pool), (0, 0));
}

/// The scheduler's work per job does not grow with the number of keys
/// waiting: 10,000 keys queued cost about what 100 do, per job.
#[test]
fn many_keys_stay_linear() {
    let per_job = |keys: u64| {
        let pool = ComputePool::new(PoolConfig {
            threads: 1,
            max_jobs: 1_000_000,
            key_floor_cost: u64::MAX,
            ..PoolConfig::default()
        });
        let module = pool.module(ModuleConfig {
            name: "keys",
            inline_below: 0,
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let started = Instant::now();
            let mut tasks = Vec::new();
            for k in 0..keys {
                let module = module.clone();
                tasks.push(tokio::spawn(async move {
                    module.run(Job::new(|| ()).key(k)).await
                }));
            }
            for t in tasks {
                t.await.unwrap().unwrap();
            }
            started.elapsed() / keys as u32
        })
    };
    let small = per_job(100);
    let large = per_job(10_000);
    assert!(
        large < small * 20 + Duration::from_micros(50),
        "{small:?} a job at 100 keys, {large:?} at 10,000"
    );
}
