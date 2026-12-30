//! `wafi_common::zstd` against the `zstd` crate 0.14.4 (libzstd 1.5.7)
//! decoding request bodies as crates/wafi-core/src/coding.rs does: a
//! `Read` drained 8 KiB at a time, window cap 8 MiB. Bodies of 1 KiB to
//! 4 MiB: JSON records (what APIs receive), log-like text, and bytes that
//! barely compress, each at level 3 (the usual default) and 19. Each group
//! has `ours` and `zstd`.

#[macro_use]
mod harness;

use std::io::Read;

use harness::{Criterion, Throughput, black_box};

/// JSON records with varying values.
fn json(n: usize) -> Vec<u8> {
    let mut out = String::from("[");
    let mut i = 0u64;
    while out.len() < n {
        let x = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        out.push_str(&format!(
            r#"{{"id":{i},"user":"user{}","email":"u{}@example.com","score":{}.{},"tags":["t{}","t{}"],"active":{}}},"#,
            x % 9973,
            x % 7919,
            x % 1000,
            x % 97,
            x % 13,
            x % 29,
            x % 2 == 0
        ));
        i += 1;
    }
    out.truncate(n);
    out.into_bytes()
}

/// Log lines: repeated structure, varying fields.
fn logs(n: usize) -> Vec<u8> {
    let mut out = String::new();
    let mut i = 0u64;
    while out.len() < n {
        let x = i.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push_str(&format!(
            "2026-12-28T10:{:02}:{:02}Z GET /api/v1/items/{} 200 {} \"Mozilla/5.0 (X11; Linux x86_64)\" rt={}ms\n",
            x % 60,
            (x >> 8) % 60,
            x % 100_000,
            x % 65536,
            x % 900
        ));
        i += 1;
    }
    out.truncate(n);
    out.into_bytes()
}

/// Bytes that barely compress (mostly raw and Huffman-only blocks).
fn noise(n: usize) -> Vec<u8> {
    let mut s = 0x1234_5678_9ABC_DEF1u64;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            // Skewed: Huffman literals still pay.
            (s % 64) as u8 + b' '
        })
        .collect()
}

fn drain(mut r: impl Read) -> usize {
    let mut buf = [0u8; 8192];
    let mut total = 0;
    loop {
        let n = r.read(&mut buf).unwrap();
        if n == 0 {
            return total;
        }
        total += n;
    }
}

fn decode(c: &mut Criterion) {
    // Compressing every body (4 MiB at level 19 too) dominates a filtered
    // run under callgrind: only the groups the filter picks are set up.
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let wanted = |group: &str| {
        filter.as_deref().is_none_or(|f| {
            ["ours", "zstd"]
                .iter()
                .any(|who| format!("{group}/{who}").contains(f))
        })
    };
    let kinds = [
        ("json", json as fn(usize) -> Vec<u8>),
        ("logs", logs),
        ("noise", noise),
    ];
    for (kind, make) in kinds {
        for n in [1 << 10, 16 << 10, 128 << 10, 1 << 20, 4 << 20] {
            let data = make(n);
            for level in [3, 19] {
                let group = format!("zstd::decode/{kind}/{n}/l{level}");
                if !wanted(&group) {
                    continue;
                }
                let z = zstd::stream::encode_all(&data[..], level).unwrap();
                let mut g = c.benchmark_group(group);
                g.throughput(Throughput::Bytes(n as u64));
                if n >= 1 << 20 {
                    g.sample_size(20);
                }
                g.bench_function("ours", |b| {
                    b.iter(|| {
                        drain(wafi_common::zstd::Decoder::new(
                            black_box(&z),
                            wafi_common::zstd::Limits::default(),
                        ))
                    })
                });
                g.bench_function("zstd", |b| {
                    b.iter(|| {
                        let mut d =
                            zstd::stream::read::Decoder::with_buffer(black_box(&z[..])).unwrap();
                        d.window_log_max(23).unwrap();
                        drain(d)
                    })
                });
                g.finish();
            }
        }
    }
}

bench_group!(benches, decode);
bench_main!(benches);
