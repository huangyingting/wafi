//! `wafi_common::find` against memchr 2.8.4: one byte in short and long
//! input (found early, late, not at all), two and three bytes, and byte
//! strings (a multipart boundary in a body, a short token in a header
//! value, a needle of common bytes in text).

#[macro_use]
mod harness;

use harness::{Criterion, Throughput, black_box};

fn text(len: usize) -> Vec<u8> {
    let words = b"the quick brown fox jumps over the lazy dog and some other words ";
    words.iter().cycle().take(len).copied().collect()
}

fn bytes(c: &mut Criterion) {
    for (name, len) in [("16 B", 16), ("64 B", 64), ("1 KiB", 1024), ("64 KiB", 65536)] {
        let hay = text(len);
        let mut g = c.benchmark_group(format!("find::byte absent/{name}"));
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_function("ours", |b| b.iter(|| wafi_common::find::byte(b'%', black_box(&hay))));
        g.bench_function("memchr", |b| b.iter(|| memchr::memchr(b'%', black_box(&hay))));
        g.finish();

        let mut g = c.benchmark_group(format!("find::byte_rev absent/{name}"));
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::find::byte_rev(b'%', black_box(&hay)))
        });
        g.bench_function("memchr", |b| b.iter(|| memchr::memrchr(b'%', black_box(&hay))));
        g.finish();

        let mut g = c.benchmark_group(format!("find::byte3 absent/{name}"));
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::find::byte3(b'%', b'<', b'\'', black_box(&hay)))
        });
        g.bench_function("memchr", |b| {
            b.iter(|| memchr::memchr3(b'%', b'<', b'\'', black_box(&hay)))
        });
        g.finish();
    }
    let hay = text(64);
    let mut g = c.benchmark_group("find::byte early/64 B");
    g.bench_function("ours", |b| b.iter(|| wafi_common::find::byte(b'q', black_box(&hay))));
    g.bench_function("memchr", |b| b.iter(|| memchr::memchr(b'q', black_box(&hay))));
    g.finish();
    // A byte that is not there, as the stand-in check's 0xEF in text.
    let hay = text(4096);
    let mut g = c.benchmark_group("find::byte_iter absent high byte/4 KiB");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::find::byte_iter(0xEF, black_box(&hay)).next())
    });
    g.bench_function("memchr", |b| b.iter(|| memchr::memchr_iter(0xEF, black_box(&hay)).next()));
    g.finish();
    let mut g = c.benchmark_group("find::byte_iter absent ASCII byte/4 KiB");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::find::byte_iter(b'~', black_box(&hay)).next())
    });
    g.bench_function("memchr", |b| b.iter(|| memchr::memchr_iter(b'~', black_box(&hay)).next()));
    g.finish();
    let mut g = c.benchmark_group("find::byte_iter spaces/4 KiB");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::find::byte_iter(b' ', black_box(&hay)).count())
    });
    g.bench_function("memchr", |b| b.iter(|| memchr::memchr_iter(b' ', black_box(&hay)).count()));
    g.finish();
}

fn strings(c: &mut Criterion) {
    let boundary = b"\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW";
    let mut body = text(64 * 1024);
    body.extend_from_slice(boundary);
    let ours = wafi_common::find::Finder::new(boundary);
    let theirs = memchr::memmem::Finder::new(boundary);
    let mut g = c.benchmark_group("find::sub multipart boundary/64 KiB");
    g.throughput(Throughput::Bytes(body.len() as u64));
    g.bench_function("ours", |b| b.iter(|| ours.find(black_box(&body))));
    g.bench_function("memchr", |b| b.iter(|| theirs.find(black_box(&body))));
    g.finish();

    for (name, hay, needle) in [
        ("token in a header value", text(120), &b"=?"[..]),
        ("common bytes in text", text(4096), &b"the lazy cat"[..]),
        ("rare bytes in text", text(4096), &b"<script>"[..]),
    ] {
        let mut g = c.benchmark_group(format!("find::sub {name}/{} B", hay.len()));
        g.throughput(Throughput::Bytes(hay.len() as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::find::sub(black_box(&hay), black_box(needle)))
        });
        g.bench_function("memchr", |b| {
            b.iter(|| memchr::memmem::find(black_box(&hay), black_box(needle)))
        });
        g.finish();
        let mut g = c.benchmark_group(format!("find::sub_rev {name}/{} B", hay.len()));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::find::sub_rev(black_box(&hay), black_box(needle)))
        });
        g.bench_function("memchr", |b| {
            b.iter(|| memchr::memmem::rfind(black_box(&hay), black_box(needle)))
        });
        g.finish();
    }
}

bench_group!(benches, bytes, strings);
bench_main!(benches);
