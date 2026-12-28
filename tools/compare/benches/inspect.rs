//! wafi-inspect's IR against wafi-modsec's own request extraction, on the
//! WAF head-to-head fixtures (scripts/bench/waf-compare/fixtures.json).
//! `ir` builds the IR and lists its values, which includes the transaction's
//! Content-Type routing (every header split, media types checked).
//! `modsec-tx` is today's extraction as the WAF runs it: a rule-less
//! transaction through the body phase, the baseline the IR must not exceed
//! (docs/performance-architecture.md §4). `modsec` is the bare request
//! model with no routing, for reference.

#[macro_use]
mod harness;

use std::sync::Arc;

use harness::{Criterion, black_box};
use wafi_common::json::Value as Json;
use wafi_inspect::{Config, Ir, Processor, Request};

struct Fixture {
    name: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn fixtures() -> Vec<Fixture> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/bench/waf-compare/fixtures.json");
    let text = std::fs::read_to_string(path).expect("fixtures");
    let Json::Array(list) = wafi_common::json::from_str::<Json>(&text).expect("JSON") else {
        panic!("an array")
    };
    let s = |v: Option<&Json>| match v {
        Some(Json::String(s)) => s.clone(),
        _ => String::new(),
    };
    list.iter()
        .map(|f| Fixture {
            name: s(f.get("name")),
            method: s(f.get("method")),
            uri: s(f.get("uri")),
            headers: match f.get("headers") {
                Some(Json::Array(hs)) => hs
                    .iter()
                    .filter_map(|h| match h {
                        Json::Array(p) if p.len() == 2 => Some((s(p.first()), s(p.get(1)))),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            },
            body: s(f.get("body")).into_bytes(),
        })
        .collect()
}

/// wafi-modsec's extraction, as its transaction drives it for this request.
fn modsec(f: &Fixture, processor: Processor) -> usize {
    let mut r = wafi_modsec::variables::RequestData::new();
    r.set_method(&f.method);
    r.set_protocol("HTTP/1.1");
    r.set_uri(&f.uri);
    for (n, v) in &f.headers {
        r.add_header(n, v);
    }
    if !f.body.is_empty() {
        r.append_body(&f.body);
        let ct = f
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        match processor {
            Processor::Multipart => {
                r.parse_multipart_body(&ct);
            }
            Processor::Json => {
                let _ = r.parse_json_body(false);
            }
            Processor::Xml => {
                let _ = r.parse_xml_body(wafi_modsec::parser::XmlArgsMode::Off);
            }
            _ => r.parse_form_body(),
        }
    }
    r.all_args().len() + r.cookies.iter().count() + f.headers.len()
}

/// wafi-modsec's whole extraction as the WAF runs it today: a transaction
/// with no rules up to the end of the request body phase (URI, headers,
/// Content-Type routing, the body processor).
fn modsec_tx(waf: &wafi_modsec::ModSecurity, f: &Fixture) -> usize {
    let mut tx = waf.new_transaction();
    tx.process_uri(&f.uri, &f.method, "HTTP/1.1").unwrap();
    for (n, v) in &f.headers {
        let _ = tx.add_request_header(n, v);
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(&f.body).unwrap();
    tx.process_request_body().unwrap();
    usize::from(tx.request_body_error().is_some())
}

fn inspect(c: &mut Criterion) {
    let config = Arc::new(Config::default());
    let waf = wafi_modsec::ModSecurity::from_string("SecRuleEngine On\nSecRequestBodyAccess On\n")
        .expect("rules");
    for f in fixtures() {
        let request = Request {
            method: f.method.clone(),
            target: f.uri.clone(),
            protocol: "HTTP/1.1".into(),
            headers: f.headers.clone(),
            body: bytes::Bytes::from(f.body.clone()),
            processor: Processor::Auto,
        };
        let processor = Ir::new(config.clone(), &request).processor();
        let mut g = c.benchmark_group(format!("inspect::values/{}", f.name));
        g.bench_function("ir", |b| {
            b.iter(|| {
                let ir = Ir::new(config.clone(), black_box(&request));
                ir.values().count()
            })
        });
        g.bench_function("modsec", |b| b.iter(|| modsec(black_box(&f), processor)));
        g.bench_function("modsec-tx", |b| b.iter(|| modsec_tx(&waf, black_box(&f))));
        g.finish();
        let mut g = c.benchmark_group(format!("inspect::values+profiles/{}", f.name));
        g.bench_function("ir", |b| {
            b.iter(|| {
                let ir = Ir::new(config.clone(), black_box(&request));
                ir.values().map(|v| v.profile().classes as usize).sum::<usize>()
            })
        });
        g.finish();
    }
}

bench_group!(benches, inspect);
bench_main!(benches);
