//! Contract-Driven API Security engine (`wafi_core::api`, Issues #149, #169):
//! fuzzes OpenAPI 3.x compilation, `PathTrie` routing, `Spec::evaluate_request`,
//! `Operation::check_body_contract`, `Operation::check_response_contract`,
//! `Inventory::record_detailed` + `reconcile_at`, `BolaTracker`, `MiniHll`,
//! `ProvenanceBloom`, and the checks without a contract (`api::generic`:
//! tokens in headers, cookies and the query; privileged properties in JSON
//! and form bodies) on arbitrary bytes.
//!
//! Asserts:
//! - No panics, hangs, or stack overflows on arbitrary specs, paths, queries,
//!   headers, cookies, or JSON bodies.
//! - Bounded `BolaTracker` entry/session caps are strictly upheld.
//! - `shadow_high_risk <= shadow` reconciliation invariant always holds.
//! - A dispatcher (`x-wafi-selector`) passes an anonymous request only as
//!   its public action, whatever the query, headers and body say.
#![no_main]

use std::collections::BTreeMap;
use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use wafi_core::api::{
    ActorIdentity, ApiConfig, BolaConfig, ContractRequest, Inventory, MiniHll, ProvenanceBloom,
    SiteApi, Spec, extract_object_access, generic, parse_openapi_text,
};

const FIXED_CONTRACT: &str = r##"{
  "openapi": "3.0.3",
  "info": {"title": "fuzz", "version": "1"},
  "paths": {
    "/v1/orders/{orderId}": {
      "put": {
        "parameters": [
          {"name": "orderId", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}},
          {"name": "tenant", "in": "query", "schema": {"type": "string", "format": "uuid"}},
          {"name": "x-req", "in": "header", "schema": {"type": "string"}},
          {"name": "region", "in": "cookie", "schema": {"type": "string", "enum": ["us", "eu"]}}
        ],
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "orderId": {"type": "integer"},
                  "role": {"type": "string", "readOnly": true}
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "ok",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "secret": {"type": "string", "writeOnly": true}
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}"##;

/// Every selector location; `pub` is the only action without authentication.
const DISPATCH_CONTRACT: &str = r##"
openapi: 3.1.0
components:
  securitySchemes:
    s: {type: apiKey, in: cookie, name: s}
security: [{s: []}]
paths:
  /qf: {post: {x-wafi-selector: {in: query-or-form, name: a, operations: {pub: {security: []}, priv: {}}}}}
  /q: {post: {x-wafi-selector: {in: query, name: a, operations: {pub: {security: []}, priv: {}}, default: {}}}}
  /f: {post: {x-wafi-selector: {in: form, name: a, operations: {pub: {security: []}, priv: {}}}}}
  /h: {post: {x-wafi-selector: {in: header, name: x-a, operations: {pub: {security: []}, priv: {}}}}}
  /j: {post: {x-wafi-selector: {in: json, name: /a, operations: {pub: {security: []}, priv: {}}}}}
  /x: {post: {x-wafi-selector: {in: xml-rpc, operations: {pub: {security: []}, priv: {}}}}}
  /s: {post: {x-wafi-selector: {in: soap, operations: {pub: {security: []}, priv: {}}}}}
"##;

fn dispatch(data: &[u8]) {
    static SPEC: std::sync::OnceLock<Spec> = std::sync::OnceLock::new();
    let spec = SPEC.get_or_init(|| {
        Spec::compile(&parse_openapi_text(DISPATCH_CONTRACT).unwrap()).unwrap()
    });
    let [pick, rest @ ..] = data else {
        return;
    };
    let mut parts = rest.splitn(3, |&b| b == 0);
    let query = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let header = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let body = parts.next().unwrap_or(b"");
    let path = ["/qf", "/q", "/f", "/h", "/j", "/x", "/s"][usize::from(pick & 7) % 7];
    let content_type = [
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=X",
        "application/json",
        "text/xml",
        "text/plain",
    ]
    .get(usize::from(pick >> 3) % 6);
    let mut headers = vec![("x-a".to_string(), header.clone())];
    if let Some(ct) = content_type {
        headers.push(("content-type".to_string(), ct.to_string()));
    }
    if pick & 0x80 != 0 {
        headers.push(("x_a".to_string(), header));
    }
    let claims = BTreeMap::new();
    let creq = ContractRequest {
        method: "POST",
        path,
        query: &query,
        headers: &headers,
        principal_id: None,
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: data[0] & 2 != 0,
    };
    let selector = spec.selector("POST", path).expect("a dispatcher");
    let reading = selector.read(&query, &headers, body);
    let outcome = spec.evaluate_request_read(&creq, Some(&reading));
    if outcome.deviations.is_empty() {
        let matched = outcome.matched.expect("passed means matched");
        assert_eq!(matched.operation.action.as_deref(), Some("pub"));
        let _ = matched
            .operation
            .check_body_contract(content_type.copied(), body, &[], &[]);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 16 * 1024 {
        return;
    }
    dispatch(data);

    // 1. Fuzz OpenAPI text parsing & Spec::compile on arbitrary bytes.
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(doc) = parse_openapi_text(text)
    {
        let _ = Spec::compile(&doc);
    }

    // 2. Fuzz request evaluation, body/response contracts, inventory, and BOLA
    //    using NUL-delimited parts from `data` against a compiled contract.
    let fixed_doc = parse_openapi_text(FIXED_CONTRACT).unwrap();
    let spec = Spec::compile(&fixed_doc).unwrap();
    let mut parts = data.split(|&b| b == 0);
    let path = String::from_utf8_lossy(parts.next().unwrap_or(b"/")).into_owned();
    let query = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let hdr_val = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let body = parts.next().unwrap_or(b"");

    let headers = vec![
        ("x-req".to_string(), hdr_val.clone()),
        ("cookie".to_string(), format!("region={hdr_val}; orderId={hdr_val}")),
    ];
    // The checks without a contract, on the same parts: the header value as
    // a bearer token, a cookie and an arbitrary header; the body as JSON,
    // as a form, and sniffed.
    let token_headers = vec![
        ("authorization".to_string(), format!("Bearer {hdr_val}")),
        ("cookie".to_string(), format!("s={hdr_val}")),
        (hdr_val.clone(), hdr_val.clone()),
    ];
    let _ = generic::check_head(&query, &token_headers, &[]);
    let _ = generic::carries_credentials([hdr_val.as_str()], &query);
    for ct in [
        Some("application/json"),
        Some("application/x-www-form-urlencoded"),
        None,
    ] {
        let _ = generic::check_body("POST", false, ct, body);
    }

    let claims = BTreeMap::new();
    let creq = ContractRequest {
        method: if data[0] & 1 == 0 { "PUT" } else { "GET" },
        path: &path,
        query: &query,
        headers: &headers,
        principal_id: Some("u-1"),
        principal_scopes: &[],
        principal_auth: None,
        claims: &claims,
        require_verified_principal: true,
        verified_client_cert: data[0] & 2 != 0,
    };
    let outcome = spec.evaluate_request(&creq);
    if let Some(matched) = outcome.matched {
        let _ = matched.operation.check_body_contract(
            Some("application/json"),
            body,
            &matched.path_values,
            &matched.query_values,
        );
        let _ = matched
            .operation
            .check_response_contract(200, Some("application/json"), Some(body));
    }

    // 3. Fuzz Inventory reconciliation invariants & BOLA / MiniHll / ProvenanceBloom.
    let inv = Inventory::new_at(1_700_000_000);
    let ip: IpAddr = "198.51.100.1".parse().unwrap();
    inv.record_detailed(
        16,
        "PUT",
        &path,
        &query,
        Some("application/json"),
        &["x-req".to_string()],
        Some(ip),
        data[0] & 2 != 0,
        200,
        1_700_000_010,
    );
    let rec = inv.reconcile_at(Some(&spec), &ApiConfig::default(), 1_700_000_020);
    assert!(
        rec["summary"]["shadow_high_risk"].as_u64().unwrap()
            <= rec["summary"]["shadow"].as_u64().unwrap()
    );

    let sa = SiteApi::with_spec(
        ApiConfig {
            bola: Some(BolaConfig {
                                provenance: true,
                max_entries: 8,
                max_sessions: 8,
                ..Default::default()
            }),
            ..Default::default()
        },
        Some(spec),
    )
    .unwrap();
    let bola = sa.bola.as_ref().unwrap();
    let actor = ActorIdentity::resolve(Some("u-1"), Some(&hdr_val), &["sid".into()], ip, None);
    let op = sa.current_spec().unwrap().find_operation("PUT", &path);
    if let Some(acc) =
        extract_object_access("PUT", &path, &query, &headers, op.as_deref(), Some("u-1"), &[])
    {
        let _ = bola.observe(&actor, &acc, 200, None, 1_700_000_010);
    }
    bola.record_issued_from_json(&actor, &["orderId".to_string()], body, 1_700_000_010);
    assert!(bola.len() <= 8);

    let mut hll = MiniHll::default();
    let mut bloom = ProvenanceBloom::default();
    for chunk in data.chunks(8) {
        hll.insert_bytes(chunk);
        bloom.insert_object("id", chunk);
        assert!(bloom.contains_object("id", chunk));
    }
});
