//! A response-inspected request through the gateway's WAF (wafi-core's
//! `Waf`, the full CRS with response bodies on): the request phases, then
//! the response phases. `replayed` checks the response as the gateway did
//! before #138, replaying phases 1 and 2 (the request body parsed again);
//! `kept` goes on with the request's transaction. Same verdicts (the unit
//! tests prove it); the difference is the replay's cost.

#[macro_use]
mod harness;

use std::net::SocketAddr;

use harness::{Criterion, black_box};
use wafi_core::waf::{RequestHead, Waf, WafConfig, WafMode};
use wafi_http_types::header::{HeaderMap, HeaderName, HeaderValue};

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

fn waf() -> Waf {
    let crs = concat!(env!("CARGO_MANIFEST_DIR"), "/../../third_party/coreruleset");
    let conf = std::env::temp_dir().join(format!("wafi-bench-waf-{}.conf", std::process::id()));
    std::fs::write(
        &conf,
        format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain text/html application/json\n\
             SecRule REQUEST_HEADERS:Content-Type \"^application/json\" \
             \"id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
             Include {crs}/crs-setup.conf.example\nInclude {crs}/rules/*.conf\n"
        ),
    )
    .unwrap();
    let waf = Waf::load(&WafConfig {
        mode: WafMode::Block,
        rules: vec![conf.clone()],
    })
    .unwrap()
    .unwrap();
    std::fs::remove_file(&conf).unwrap();
    waf
}

fn response(c: &mut Criterion) {
    let waf = waf();
    let peer: SocketAddr = "192.0.2.1:40000".parse().unwrap();
    let response_headers = headers(&[("content-type", "application/json")]);
    let response_body = br#"{"id":42,"status":"shipped","items":[{"sku":"A-1","qty":2}]}"#;
    let cases: [(&str, &str, HeaderMap, &[u8]); 2] = [
        (
            "GET",
            "/api/orders?page=2&sort=date",
            headers(&[
                ("host", "bench.test"),
                ("user-agent", "Mozilla/5.0 (X11; Linux x86_64)"),
                ("accept", "application/json"),
            ]),
            b"",
        ),
        (
            "POST",
            "/api/orders",
            headers(&[
                ("host", "bench.test"),
                ("user-agent", "Mozilla/5.0 (X11; Linux x86_64)"),
                ("content-type", "application/json"),
            ]),
            br#"{"customer":"Ann Lee","note":"leave at the door","items":[{"sku":"A-1","qty":2},{"sku":"B-7","qty":1}]}"#,
        ),
    ];
    for (method, uri, request_headers, body) in &cases {
        let head = RequestHead {
            method,
            uri,
            version: "HTTP/1.1",
            headers: request_headers,
            authority: None,
            peer,
        };
        let mut g = c.benchmark_group(format!("waf_response/{method}"));
        g.bench_function("replayed", |b| {
            b.iter(|| {
                assert!(waf.check_body(&head, body).is_none());
                waf.check_response(&head, body, 200, &response_headers, response_body, None)
            })
        });
        g.bench_function("kept", |b| {
            b.iter(|| {
                let pending = if body.is_empty() {
                    let (verdict, pending) = waf.check_body_keeping(&head);
                    assert!(verdict.is_none());
                    pending
                } else {
                    let (verdict, pending) = waf.check_head_keeping(&head);
                    assert!(verdict.is_none());
                    assert!(waf.check_body_after(&head, body, Some(&pending)).is_none());
                    pending
                };
                waf.check_response(
                    &head,
                    body,
                    200,
                    &response_headers,
                    black_box(response_body),
                    Some(&pending),
                )
            })
        });
        g.finish();
    }
}

bench_group!(benches, response);
bench_main!(benches);
