//! The `x-wafi-selector` readers (`api::Selector::read`): query, form,
//! header, JSON, XML-RPC and SOAP, with any Content-Type. Input: a byte
//! choosing the location, then the query, the Content-Type, the header's
//! value and the body, apart by NULs. No panic; the same reading twice; no
//! more than 8 values of at most 256 plain characters; a reading without a
//! problem holds every occurrence of the parameter or header.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wafi_core::api::{Spec, parse_openapi_text};
use wafi_fuzz::split;

const CONTRACT: &str = r##"
openapi: 3.1.0
paths:
  /qf: {post: {x-wafi-selector: {in: query-or-form, name: a, operations: {pub: {}, priv: {}}}}}
  /q: {post: {x-wafi-selector: {in: query, name: a, operations: {pub: {}, priv: {}}}}}
  /f: {post: {x-wafi-selector: {in: form, name: a, operations: {pub: {}, priv: {}}}}}
  /h: {post: {x-wafi-selector: {in: header, name: x-a, operations: {pub: {}, priv: {}}}}}
  /j: {post: {x-wafi-selector: {in: json, name: /a, operations: {pub: {}, priv: {}}}}}
  /x: {post: {x-wafi-selector: {in: xml-rpc, operations: {pub: {}, priv: {}}}}}
  /s: {post: {x-wafi-selector: {in: soap, operations: {pub: {}, priv: {}}}}}
"##;

const PATHS: [&str; 7] = ["/qf", "/q", "/f", "/h", "/j", "/x", "/s"];

/// The values of `a` in `wire`, read the plainest way.
fn plain(wire: &[u8]) -> Vec<Vec<u8>> {
    wire.split(|&b| b == b'&')
        .flat_map(|pair| pair.split(|&b| b == b';'))
        .map(|part| split(part, b'='))
        .filter(|(k, _)| *k == b"a")
        .filter(|(_, v)| !v.contains(&b'%') && !v.contains(&b'+'))
        .map(|(_, v)| v.to_vec())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    let spec = SPEC.get_or_init(|| Spec::compile(&parse_openapi_text(CONTRACT).unwrap()).unwrap());
    let [pick, rest @ ..] = data else {
        return;
    };
    let (query, rest) = split(rest, 0);
    let (content_type, rest) = split(rest, 0);
    let (header, body) = split(rest, 0);
    let query = String::from_utf8_lossy(query).into_owned();
    let content_type = String::from_utf8_lossy(content_type).into_owned();
    let header = String::from_utf8_lossy(header).into_owned();
    let path = PATHS[usize::from(*pick) % PATHS.len()];
    let mut headers = vec![("x-a".to_string(), header.clone())];
    if !content_type.is_empty() {
        headers.push(("content-type".to_string(), content_type.clone()));
    }
    let selector = spec.selector("POST", path).expect("a dispatcher");
    let reading = selector.read(&query, &headers, body);
    assert_eq!(reading, selector.read(&query, &headers, body));
    assert!(reading.values.len() <= 8, "{:?}", reading.values);
    for value in &reading.values {
        assert!(
            value.len() <= 256 && !value.chars().any(char::is_control),
            "{value:?}"
        );
    }
    if reading.problem.is_none() {
        let mut given = Vec::new();
        if matches!(path, "/q" | "/qf") {
            given.extend(plain(query.as_bytes()));
        }
        if matches!(path, "/f" | "/qf") && content_type == "application/x-www-form-urlencoded" {
            given.extend(plain(body));
        }
        if path == "/h" {
            let sent = header.trim();
            let sent = sent
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(sent);
            if !sent.is_empty() {
                given.push(sent.as_bytes().to_vec());
            }
        }
        for value in given {
            assert!(
                reading.values.iter().any(|v| v.as_bytes() == value),
                "{value:?} is sent but not among {:?}",
                reading.values
            );
        }
    }
});
