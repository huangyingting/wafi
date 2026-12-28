//! wafi-http-types' `Uri` against the `http` crate's (1.6.0) it replaces:
//! parsing request targets as wafi-http's servers do (origin-form from a
//! copied slice and from shared `Bytes`, absolute-form, authority-form) and
//! reading the parts back.

#[macro_use]
mod harness;

use bytes::Bytes;
use harness::{Criterion, black_box};

const TARGETS: &[(&str, &str)] = &[
    ("origin /", "/"),
    ("origin 30 B", "/api/v1/users?id=1&name=bob"),
    (
        "origin 200 B",
        "/catalog/products/electronics/phones/smartphones/android/flagship/2026?sort=price_desc&page=3&per_page=48&filter[brand]=acme&filter[color]=black&utm_source=newsletter&utm_campaign=winter",
    ),
    ("absolute", "https://example.com:8443/a/b?c=d"),
    ("authority", "example.com:443"),
];

fn parse(c: &mut Criterion) {
    for (name, t) in TARGETS {
        let mut g = c.benchmark_group(format!("http_uri::parse/{name}"));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_http_types::Uri::try_from(black_box(t.as_bytes())).is_ok())
        });
        g.bench_function("http", |b| {
            b.iter(|| http_orig::Uri::try_from(black_box(t.as_bytes())).is_ok())
        });
        g.finish();
        let shared = Bytes::from_static(t.as_bytes());
        let mut g = c.benchmark_group(format!("http_uri::parse shared/{name}"));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_http_types::Uri::from_maybe_shared(black_box(shared.clone())).is_ok())
        });
        g.bench_function("http", |b| {
            b.iter(|| http_orig::Uri::from_maybe_shared(black_box(shared.clone())).is_ok())
        });
        g.finish();
    }
}

fn accessors(c: &mut Criterion) {
    let t = TARGETS[2].1;
    let ours: wafi_http_types::Uri = t.parse().unwrap();
    let theirs: http_orig::Uri = t.parse().unwrap();
    let mut g = c.benchmark_group("http_uri::path+query+authority/origin 200 B");
    g.bench_function("ours", |b| {
        b.iter(|| {
            let u = black_box(&ours);
            u.path().len()
                + u.query().map_or(0, str::len)
                + u.authority().map_or(0, |a| a.as_str().len())
        })
    });
    g.bench_function("http", |b| {
        b.iter(|| {
            let u = black_box(&theirs);
            u.path().len()
                + u.query().map_or(0, str::len)
                + u.authority().map_or(0, |a| a.as_str().len())
        })
    });
    g.finish();
}

bench_group!(benches, parse, accessors);
bench_main!(benches);
