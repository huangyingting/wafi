//! wafi-common's `current` (a value replaced as a whole) and `sharded`
//! (a concurrent map) against arc-swap 1.9.5 and dashmap 6.2.1, which
//! they replaced: on one thread, and on eight at once (throughput: all
//! threads' operations together).

#[macro_use]
mod harness;

use std::sync::Arc;

use harness::{Criterion, Throughput, black_box};

const THREADS: usize = 8;
const OPS: u64 = 20_000;

/// `f(thread, op)` on `THREADS` threads, `OPS` times each.
fn par(f: impl Fn(usize, u64) + Sync) {
    std::thread::scope(|s| {
        for t in 0..THREADS {
            let f = &f;
            s.spawn(move || {
                for i in 0..OPS {
                    f(t, i);
                }
            });
        }
    });
}

struct Policy {
    limit: u64,
}

fn current(c: &mut Criterion) {
    let ours = wafi_common::current::Current::from_pointee(Policy { limit: 7 });
    let theirs = arc_swap::ArcSwap::from_pointee(Policy { limit: 7 });

    let mut g = c.benchmark_group("current/load, 1 thread");
    g.bench_function("ours", |b| b.iter(|| black_box(ours.load().limit)));
    g.bench_function("arc-swap", |b| b.iter(|| black_box(theirs.load().limit)));
    g.finish();

    let mut g = c.benchmark_group("current/load, 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| par(|_, _| {
            black_box(ours.load().limit);
        }))
    });
    g.bench_function("arc-swap", |b| {
        b.iter(|| par(|_, _| {
            black_box(theirs.load().limit);
        }))
    });
    g.finish();

    let mut g = c.benchmark_group("current/store");
    g.bench_function("ours", |b| {
        b.iter(|| ours.store(Arc::new(Policy { limit: 9 })))
    });
    g.bench_function("arc-swap", |b| {
        b.iter(|| theirs.store(Arc::new(Policy { limit: 9 })))
    });
    g.finish();
}

fn sharded(c: &mut Criterion) {
    const KEYS: u64 = 10_000;
    let ours: wafi_common::sharded::ShardedMap<u64, u64> = wafi_common::sharded::ShardedMap::new();
    let theirs: dashmap::DashMap<u64, u64> = dashmap::DashMap::new();
    let names: wafi_common::sharded::ShardedMap<String, u64> =
        wafi_common::sharded::ShardedMap::new();
    let their_names: dashmap::DashMap<String, u64> = dashmap::DashMap::new();
    for k in 0..KEYS {
        ours.insert(k, k);
        theirs.insert(k, k);
        names.insert(format!("client-{k}"), k);
        their_names.insert(format!("client-{k}"), k);
    }
    let key = |t: usize, i: u64| (i * 7919 + t as u64 * 104_729) % KEYS;

    let mut g = c.benchmark_group("sharded/get hit, 1 thread");
    let mut i = 0;
    g.bench_function("ours", |b| {
        b.iter(|| {
            i += 1;
            black_box(*ours.get(&key(0, i)).unwrap())
        })
    });
    g.bench_function("dashmap", |b| {
        b.iter(|| {
            i += 1;
            black_box(*theirs.get(&key(0, i)).unwrap())
        })
    });
    g.finish();

    let probe = "client-4242".to_string();
    let mut g = c.benchmark_group("sharded/get hit, String keys, 1 thread");
    g.bench_function("ours", |b| b.iter(|| black_box(*names.get(probe.as_str()).unwrap())));
    g.bench_function("dashmap", |b| {
        b.iter(|| black_box(*their_names.get(probe.as_str()).unwrap()))
    });
    g.finish();

    let mut g = c.benchmark_group("sharded/entry or_insert += 1, 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| par(|t, i| *ours.entry(key(t, i)).or_insert(0) += 1))
    });
    g.bench_function("dashmap", |b| {
        b.iter(|| par(|t, i| *theirs.entry(key(t, i)).or_insert(0) += 1))
    });
    g.finish();

    let mut g = c.benchmark_group("sharded/insert then remove, 1 thread");
    let mut n = KEYS;
    g.bench_function("ours", |b| {
        b.iter(|| {
            n += 1;
            ours.insert(n, n);
            black_box(ours.remove(&n))
        })
    });
    g.bench_function("dashmap", |b| {
        b.iter(|| {
            n += 1;
            theirs.insert(n, n);
            black_box(theirs.remove(&n))
        })
    });
    g.finish();
}

bench_group!(benches, current, sharded);
bench_main!(benches);
