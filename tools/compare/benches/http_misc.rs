//! wafi-http-types' method, status and request/response types against the
//! `http` crate 1.6.0 they replace: parsing a method, a status code, and
//! building a request and a response with 10 header fields.

#[macro_use]
mod harness;

use harness::{Criterion, black_box};

const METHODS: [&[u8]; 4] = [b"GET", b"POST", b"OPTIONS", b"PROPFIND"];
const NAMES: [&str; 10] = [
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "content-type",
    "content-length",
    "cookie",
    "x-request-id",
    "x-forwarded-for",
];

fn method(c: &mut Criterion) {
    let mut g = c.benchmark_group("Method::from_bytes/GET POST OPTIONS PROPFIND");
    g.bench_function("ours", |b| {
        b.iter(|| {
            METHODS
                .iter()
                .map(|m| {
                    wafi_http_types::Method::from_bytes(black_box(m))
                        .map_or(0, |m| m.as_str().len())
                })
                .sum::<usize>()
        })
    });
    g.bench_function("http", |b| {
        b.iter(|| {
            METHODS
                .iter()
                .map(|m| ::http::Method::from_bytes(black_box(m)).map_or(0, |m| m.as_str().len()))
                .sum::<usize>()
        })
    });
    g.finish();
}

fn status(c: &mut Criterion) {
    let mut g = c.benchmark_group("StatusCode::from_u16 + as_str/100..600");
    g.bench_function("ours", |b| {
        b.iter(|| {
            (100..600u16)
                .map(|n| {
                    // The last digit, not the length: `as_str().len()` is
                    // always 3, and the lookup would be optimised away.
                    wafi_http_types::StatusCode::from_u16(black_box(n))
                        .map_or(0, |s| usize::from(s.as_str().as_bytes()[2]))
                })
                .sum::<usize>()
        })
    });
    g.bench_function("http", |b| {
        b.iter(|| {
            (100..600u16)
                .map(|n| {
                    ::http::StatusCode::from_u16(black_box(n))
                        .map_or(0, |s| usize::from(s.as_str().as_bytes()[2]))
                })
                .sum::<usize>()
        })
    });
    g.finish();
}

fn build(c: &mut Criterion) {
    let mut g = c.benchmark_group("Request::builder/10 headers");
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut r = wafi_http_types::Request::builder()
                .method("POST")
                .uri("/api/v1/items?x=1");
            for n in NAMES {
                r = r.header(black_box(n), black_box("value"));
            }
            r.body(()).map_or(0, |r| r.headers().len())
        })
    });
    g.bench_function("http", |b| {
        b.iter(|| {
            let mut r = ::http::Request::builder()
                .method("POST")
                .uri("/api/v1/items?x=1");
            for n in NAMES {
                r = r.header(black_box(n), black_box("value"));
            }
            r.body(()).map_or(0, |r| r.headers().len())
        })
    });
    g.finish();
    let mut g = c.benchmark_group("Response::builder/10 headers");
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut r = wafi_http_types::Response::builder().status(200);
            for n in NAMES {
                r = r.header(black_box(n), black_box("value"));
            }
            r.body(()).map_or(0, |r| r.headers().len())
        })
    });
    g.bench_function("http", |b| {
        b.iter(|| {
            let mut r = ::http::Response::builder().status(200);
            for n in NAMES {
                r = r.header(black_box(n), black_box("value"));
            }
            r.body(()).map_or(0, |r| r.headers().len())
        })
    });
    g.finish();
}

bench_group!(benches, method, status, build);
bench_main!(benches);
