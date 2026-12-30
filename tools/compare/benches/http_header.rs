//! `wafi-http-types` headers against the `http` crate 1.6.0 they replace,
//! on the gateway's patterns: a request's headers built into a map (names
//! known or parsed, values sliced out of one shared block), lookups of
//! standard and custom names (found and missing), iteration, a response's
//! headers inserted, and a clone.

#[macro_use]
mod harness;

use bytes::Bytes;
use harness::{Criterion, black_box};

/// A browser request's headers: (name, value, standard?).
const REQUEST: &[(&str, &str)] = &[
    ("host", "www.example.com"),
    ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("accept-language", "en-US,en;q=0.9"),
    ("accept-encoding", "gzip, deflate, br"),
    ("connection", "keep-alive"),
    ("cookie", "session=abc123; theme=dark"),
    ("cookie", "consent=yes"),
    ("referer", "https://www.example.com/start"),
    ("sec-ch-ua", "\"Chromium\";v=\"120\""),
    ("sec-fetch-mode", "navigate"),
    ("x-forwarded-for", "203.0.113.7"),
    ("x-request-id", "4f1c2a9e-77b0-4d0f-9f3c-0e2d1b3a4c5d"),
    ("upgrade-insecure-requests", "1"),
];

macro_rules! suite {
    ($c:ident, $label:literal, $krate:ident) => {{
        use $krate::header::{self, HeaderMap, HeaderName, HeaderValue};
        // The names as the HTTP parser hands them over: standard ones as
        // constants, the rest parsed.
        let names: Vec<HeaderName> = REQUEST
            .iter()
            .map(|(n, _)| HeaderName::from_bytes(n.as_bytes()).unwrap())
            .collect();
        let mut block = Vec::new();
        let mut spans = Vec::new();
        for (_, v) in REQUEST {
            spans.push((block.len(), v.len()));
            block.extend_from_slice(v.as_bytes());
        }
        let block = Bytes::from(block);
        let build = || {
            let mut map = HeaderMap::with_capacity(REQUEST.len() + 6);
            for (i, (name, _)) in REQUEST.iter().enumerate() {
                let name = match *name {
                    "host" => header::HOST,
                    "user-agent" => header::USER_AGENT,
                    "accept" => header::ACCEPT,
                    "accept-language" => header::ACCEPT_LANGUAGE,
                    "accept-encoding" => header::ACCEPT_ENCODING,
                    "connection" => header::CONNECTION,
                    "cookie" => header::COOKIE,
                    "referer" => header::REFERER,
                    "upgrade-insecure-requests" => header::UPGRADE_INSECURE_REQUESTS,
                    other => HeaderName::from_bytes(other.as_bytes()).unwrap(),
                };
                let (at, len) = spans[i];
                map.append(name, HeaderValue::from_maybe_shared(block.slice(at..at + len)).unwrap());
            }
            map
        };

        let mut g = $c.benchmark_group("http_header::build request map/14 headers");
        g.bench_function($label, |b| b.iter(|| black_box(build()).len()));
        g.finish();

        let map = build();
        let custom = HeaderName::from_static("x-forwarded-for");
        let mut g = $c.benchmark_group("http_header::lookups/8 (standard, custom, text, missing)");
        g.bench_function($label, |b| {
            b.iter(|| {
                let m = black_box(&map);
                let mut n = 0usize;
                n += m.get(header::HOST).map_or(0, |v| v.len());
                n += m.get(header::CONTENT_LENGTH).map_or(0, |v| v.len());
                n += m.get(&custom).map_or(0, |v| v.len());
                n += m.get("X-Request-Id").map_or(0, |v| v.len());
                n += usize::from(m.contains_key(header::AUTHORIZATION));
                n += usize::from(m.contains_key("x-not-there"));
                n += m.get_all(header::COOKIE).iter().count();
                n += m.get(header::USER_AGENT).map_or(0, |v| v.len());
                n
            })
        });
        g.finish();

        let mut g = $c.benchmark_group("http_header::iterate/14 headers");
        g.bench_function($label, |b| {
            b.iter(|| {
                black_box(&map)
                    .iter()
                    .map(|(k, v)| k.as_str().len() + v.len())
                    .sum::<usize>()
            })
        });
        g.finish();

        let mut g = $c.benchmark_group("http_header::response headers/7 inserts");
        g.bench_function($label, |b| {
            b.iter(|| {
                let mut m = HeaderMap::new();
                m.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
                m.insert(header::CONTENT_LENGTH, HeaderValue::from(1234u64));
                m.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                m.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
                m.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=63072000"));
                m.insert("x-wafi-request-id", HeaderValue::from_static("4f1c2a9e"));
                m.append(header::SET_COOKIE, HeaderValue::from_static("a=b"));
                black_box(m).len()
            })
        });
        g.finish();

        let mut g = $c.benchmark_group("http_header::clone/14 headers");
        g.bench_function($label, |b| b.iter(|| black_box(&map).clone().len()));
        g.finish();

        let mut g = $c.benchmark_group("http_header::parse names/14");
        g.bench_function($label, |b| {
            b.iter(|| {
                REQUEST
                    .iter()
                    .map(|(n, _)| HeaderName::from_bytes(black_box(n.as_bytes())).unwrap().as_str().len())
                    .sum::<usize>()
            })
        });
        g.finish();
        // Names never seen twice in a row (a hostile or very varied mix):
        // 1,024 distinct custom names in turn.
        let distinct: Vec<String> = (0..1024).map(|i| format!("x-varied-{i}")).collect();
        let mut g = $c.benchmark_group("http_header::parse distinct names/14");
        let mut at = 0usize;
        g.bench_function($label, |b| {
            b.iter(|| {
                let mut n = 0;
                for _ in 0..14 {
                    at = (at + 1) % distinct.len();
                    n += HeaderName::from_bytes(black_box(distinct[at].as_bytes())).unwrap().as_str().len();
                }
                n
            })
        });
        g.finish();
        drop(names);
    }};
}

fn headers(c: &mut Criterion) {
    suite!(c, "ours", wafi_http_types);
    suite!(c, "http", http);
    parsed_response(c);
}

/// nginx's answer for a static file, as the HTTP/1.1 client parses it:
/// names as on the wire, values packed in one block.
const RESPONSE: &[(&str, &str)] = &[
    ("Server", "nginx/1.24.0 (Ubuntu)"),
    ("Date", "Tue, 29 Dec 2026 07:00:00 GMT"),
    ("Content-Type", "text/plain"),
    ("Content-Length", "2"),
    ("Last-Modified", "Mon, 28 Dec 2026 10:00:00 GMT"),
    ("ETag", "\"6770cd20-2\""),
    ("Accept-Ranges", "bytes"),
];

/// A response's parsed fields built into a map: ours through the builder
/// with one check of the packed values; `http` by `append` and
/// `from_maybe_shared` per value, its fastest way.
fn parsed_response(c: &mut Criterion) {
    let packed: Vec<u8> = RESPONSE.iter().flat_map(|(_, v)| v.bytes()).collect();
    let mut g = c.benchmark_group("http_header::response from parsed fields/7");
    g.bench_function("ours", |b| {
        use wafi_http_types::header::{HeaderMapBuilder, HeaderName, HeaderValueBlock};
        b.iter(|| {
            let block = HeaderValueBlock::new(Bytes::copy_from_slice(black_box(&packed))).unwrap();
            let mut map = HeaderMapBuilder::with_capacity(RESPONSE.len() + 4);
            let mut at = 0;
            for (n, v) in RESPONSE {
                let name = HeaderName::from_bytes(black_box(n.as_bytes())).unwrap();
                map.append(name, block.value(at..at + v.len())).unwrap();
                at += v.len();
            }
            black_box(map.finish()).len()
        })
    });
    g.bench_function("http", |b| {
        use http::header::{HeaderMap, HeaderName, HeaderValue};
        b.iter(|| {
            let block = Bytes::copy_from_slice(black_box(&packed));
            let mut map = HeaderMap::with_capacity(RESPONSE.len() + 4);
            let mut at = 0;
            for (n, v) in RESPONSE {
                let name = HeaderName::from_bytes(black_box(n.as_bytes())).unwrap();
                let value = HeaderValue::from_maybe_shared(block.slice(at..at + v.len())).unwrap();
                map.append(name, value);
                at += v.len();
            }
            black_box(map).len()
        })
    });
    g.finish();
}

bench_group!(benches, headers);
bench_main!(benches);
