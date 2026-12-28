//! wafi-runtime's compute pool against what it replaces: wafi-core's
//! `waf_pool` (a bounded channel behind a mutex, no classes, no fairness)
//! and tokio's `spawn_blocking`: the round trip of one job from a
//! single-threaded runtime (the gateway's cores), and 1,000 jobs in flight
//! at once. Both pools have the same threads (half the cores). Also the
//! per-request arena against an allocation per value, and the result cache.

#[macro_use]
mod harness;

use harness::{Criterion, Throughput, black_box};
use wafi_runtime::{
    Arena, ComputePool, Job, ModuleConfig, PoolConfig, ResultCache, StageKey,
};

fn pool(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let blocking = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(wafi_core::waf_pool::threads())
        .build()
        .unwrap();
    let ours = ComputePool::new(PoolConfig::default());
    let module = ours.module(ModuleConfig {
        name: "bench",
        inline_below: 0,
    });
    assert_eq!(ours.threads(), wafi_core::waf_pool::threads());

    let mut g = c.benchmark_group("runtime::round trip/1 job");
    g.bench_function("ours", |b| {
        b.iter(|| rt.block_on(module.run(Job::new(|| black_box(1u64)))).unwrap())
    });
    g.bench_function("waf_pool", |b| {
        b.iter(|| rt.block_on(wafi_core::waf_pool::run(|| black_box(1u64))).unwrap())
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
                    .map(|i| tokio::spawn(wafi_core::waf_pool::run(move || i)))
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
                    .map(|_| tokio::spawn(wafi_core::waf_pool::run(spin)))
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
        .map(|i| format!("value-{i}-padding-to-sixty-four-bytes-of-a-typical-argument").into_bytes())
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
