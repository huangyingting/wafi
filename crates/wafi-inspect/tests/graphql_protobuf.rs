//! Tests for pure-Rust iterative GraphQL & gRPC Protobuf deep protocol
//! security inspection (`wafi_inspect::{graphql, protobuf}`, Issue #151).

use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use wafi_inspect::graphql::{
    GraphQlConfig, GraphQlViolationKind, inspect_document, inspect_http_request,
};
use wafi_inspect::protobuf::{
    DescriptorSet, GrpcConfig, GrpcViolationKind, inspect_grpc_request,
    inspect_grpc_request_with_encoding, parse_grpc_path,
};

// ---- Helper: minimal Protobuf wire encoder for test fixtures & .pb FileDescriptorSet ----

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_varint(fnum: u32, val: u64, out: &mut Vec<u8>) {
    encode_varint(u64::from(fnum) << 3, out);
    encode_varint(val, out);
}

fn push_bytes(fnum: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_varint((u64::from(fnum) << 3) | 2, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn grpc_frame(compressed: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(compressed);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build a standard `google.protobuf.FileDescriptorSet` containing:
///   package `acme.v1`;
///   message `SearchReq { string query = 1; int32 limit = 2; repeated string tags = 3; Filter filter = 4; }`
///   message `Filter { string sql_filter = 1; }`
///   service `Catalog { rpc Search(SearchReq) returns (SearchReq); }`
fn sample_descriptor_set() -> Vec<u8> {
    let mut f_sql = Vec::new();
    push_bytes(1, b"sql_filter", &mut f_sql);
    push_varint(3, 1, &mut f_sql); // number = 1
    push_varint(4, 1, &mut f_sql); // LABEL_OPTIONAL = 1
    push_varint(5, 9, &mut f_sql); // TYPE_STRING = 9
    let mut msg_filter = Vec::new();
    push_bytes(1, b"Filter", &mut msg_filter);
    push_bytes(2, &f_sql, &mut msg_filter);

    let mut f_query = Vec::new();
    push_bytes(1, b"query", &mut f_query);
    push_varint(3, 1, &mut f_query);
    push_varint(4, 1, &mut f_query);
    push_varint(5, 9, &mut f_query); // TYPE_STRING

    let mut f_limit = Vec::new();
    push_bytes(1, b"limit", &mut f_limit);
    push_varint(3, 2, &mut f_limit);
    push_varint(4, 1, &mut f_limit);
    push_varint(5, 5, &mut f_limit); // TYPE_INT32

    let mut f_tags = Vec::new();
    push_bytes(1, b"tags", &mut f_tags);
    push_varint(3, 3, &mut f_tags);
    push_varint(4, 3, &mut f_tags); // LABEL_REPEATED = 3
    push_varint(5, 9, &mut f_tags); // TYPE_STRING

    let mut f_nested = Vec::new();
    push_bytes(1, b"filter", &mut f_nested);
    push_varint(3, 4, &mut f_nested);
    push_varint(4, 1, &mut f_nested);
    push_varint(5, 11, &mut f_nested); // TYPE_MESSAGE = 11
    push_bytes(6, b".acme.v1.Filter", &mut f_nested);

    let mut msg_req = Vec::new();
    push_bytes(1, b"SearchReq", &mut msg_req);
    push_bytes(2, &f_query, &mut msg_req);
    push_bytes(2, &f_limit, &mut msg_req);
    push_bytes(2, &f_tags, &mut msg_req);
    push_bytes(2, &f_nested, &mut msg_req);

    let mut method_search = Vec::new();
    push_bytes(1, b"Search", &mut method_search);
    push_bytes(2, b".acme.v1.SearchReq", &mut method_search);
    push_bytes(3, b".acme.v1.SearchReq", &mut method_search);

    let mut svc_catalog = Vec::new();
    push_bytes(1, b"Catalog", &mut svc_catalog);
    push_bytes(2, &method_search, &mut svc_catalog);

    let mut file_proto = Vec::new();
    push_bytes(1, b"catalog.proto", &mut file_proto);
    push_bytes(2, b"acme.v1", &mut file_proto);
    push_bytes(4, &msg_filter, &mut file_proto);
    push_bytes(4, &msg_req, &mut file_proto);
    push_bytes(6, &svc_catalog, &mut file_proto);

    let mut fds = Vec::new();
    push_bytes(1, &file_proto, &mut fds);
    fds
}

// ---- GraphQL Tests ----

#[test]
fn graphql_depth_complexity_alias_batch_introspection_and_cycles() {
    let cfg = GraphQlConfig {
        max_depth: 4,
        max_complexity: 100,
        max_aliases: 3,
        max_batch_size: 2,
        ..Default::default()
    };

    // 1. Valid query with `__typename` (Apollo compatible) and string argument projection.
    let ok_body = br#"{"operationName":"GetUser","query":"query GetUser($q: String) { user(filter: \"active\") { id __typename posts(first: 5) { title } } }","variables":{"q":"hello"}}"#;
    let rep = inspect_http_request("POST", "", Some("application/json"), ok_body, &cfg).unwrap();
    assert_eq!(rep.max_depth, 3);
    assert_eq!(rep.operations, vec!["GetUser"]);
    assert!(
        rep.values
            .iter()
            .any(|v| v.name == "GQL_ARG:user.filter" && v.value == "active")
    );
    assert!(
        rep.values
            .iter()
            .any(|v| v.name == "GQL_VAR:q" && v.value == "hello")
    );

    // 2. Depth bomb (> 4).
    let deep = "{ a { b { c { d { e } } } } }";
    assert_eq!(
        inspect_document(deep, None, None, &cfg).unwrap_err().kind,
        GraphQlViolationKind::DepthExceeded
    );

    // 3. Circular fragment bomb (`A -> B -> A`).
    let cyclic = "query { ...A } fragment A on Q { ...B } fragment B on Q { ...A }";
    assert_eq!(
        inspect_document(cyclic, None, None, &cfg).unwrap_err().kind,
        GraphQlViolationKind::CircularFragment
    );

    // 4. List-size complexity amplification (`first: 50` * `first: 10` > 100).
    let costly = "{ users(first: 50) { posts(first: 10) { id } } }";
    assert_eq!(
        inspect_document(costly, None, None, &cfg).unwrap_err().kind,
        GraphQlViolationKind::ComplexityExceeded
    );

    // 5. Alias overloading (> 3 aliases).
    let aliases = "{ a1: login a2: login a3: login a4: login }";
    assert_eq!(
        inspect_document(aliases, None, None, &cfg)
            .unwrap_err()
            .kind,
        GraphQlViolationKind::TooManyAliases
    );

    // 6. Introspection blocked even when aliased or inside a fragment!
    let aliased_intro = "{ s: __schema { types { name } } }";
    assert_eq!(
        inspect_document(aliased_intro, None, None, &cfg)
            .unwrap_err()
            .kind,
        GraphQlViolationKind::IntrospectionBlocked
    );
    let frag_intro = "{ ...F } fragment F on Query { __type(name: \"User\") { name } }";
    assert_eq!(
        inspect_document(frag_intro, None, None, &cfg)
            .unwrap_err()
            .kind,
        GraphQlViolationKind::IntrospectionBlocked
    );

    // 7. Batching limit (> 2 queries in array).
    let batch = br#"[{"query":"{ a }"},{"query":"{ b }"},{"query":"{ c }"}]"#;
    assert_eq!(
        inspect_http_request("POST", "", Some("application/json"), batch, &cfg)
            .unwrap_err()
            .kind,
        GraphQlViolationKind::BatchLimitExceeded
    );

    // 8. Persisted-query allowlist mode.
    let q = "{ viewer { id } }";
    let hash = wafi_common::hex::encode(wafi_common::sha256::Sha256::digest(q.as_bytes()));
    let mut pcfg = GraphQlConfig {
        allow_persisted_only: true,
        ..Default::default()
    };
    pcfg.persisted_hashes.insert(hash);
    assert!(
        inspect_http_request(
            "POST",
            "",
            Some("application/json"),
            br#"{"query":"{ viewer { id } }"}"#,
            &pcfg
        )
        .is_ok()
    );
    assert_eq!(
        inspect_http_request(
            "POST",
            "",
            Some("application/json"),
            br#"{"query":"{ other }"}"#,
            &pcfg
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::UnregisteredPersistedQuery
    );

    // 9. GET query-string GraphQL support.
    assert!(inspect_http_request("GET", "query=%7B%20health%20%7D", None, b"", &cfg).is_ok());

    // 10. 2 MiB stack safety on 2,000 nested braces (explicit iterative parser, zero recursion).
    let hostile = format!("{} x {}", "{ a ".repeat(2_000), "}".repeat(2_000));
    let h = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let err =
                inspect_document(&hostile, None, None, &GraphQlConfig::default()).unwrap_err();
            assert_eq!(err.kind, GraphQlViolationKind::DepthExceeded);
        })
        .unwrap();
    h.join().unwrap();
}

// ---- gRPC & Protobuf Tests ----

#[test]
fn protobuf_schema_aware_and_schemaless_wire_and_gzip_bomb_protection() {
    assert_eq!(
        parse_grpc_path("/acme.v1.Catalog/Search"),
        Some(("acme.v1.Catalog", "Search"))
    );
    assert!(parse_grpc_path("/bad/path/extra").is_none());

    let ds = DescriptorSet::from_bytes(&sample_descriptor_set()).expect("valid .pb");
    assert_eq!(ds.method_count(), 1);
    assert_eq!(ds.message_count(), 2);

    // Build valid SearchReq with nested Filter containing SQLi string!
    let mut nested_filter = Vec::new();
    push_bytes(
        1,
        b"' UNION SELECT password FROM users--",
        &mut nested_filter,
    );
    let mut req_msg = Vec::new();
    push_bytes(1, b"laptop", &mut req_msg);
    push_varint(2, 10, &mut req_msg);
    push_bytes(3, b"sale", &mut req_msg);
    push_bytes(4, &nested_filter, &mut req_msg);
    let frame = grpc_frame(0, &req_msg);

    let cfg = GrpcConfig::default();

    // 1. Schema-aware mode extracts exact schema field names (`GRPC_FIELD:query`, `GRPC_FIELD:filter:sql_filter`).
    let rep = inspect_grpc_request("/acme.v1.Catalog/Search", &frame, Some(&ds), &cfg).unwrap();
    assert!(
        rep.values
            .iter()
            .any(|v| v.name == "GRPC_FIELD:query" && v.value == "laptop")
    );
    assert!(rep.values.iter().any(|v| {
        v.name == "GRPC_FIELD:filter:sql_filter"
            && v.value == "' UNION SELECT password FROM users--"
    }));

    // 2. Zero-config schema-less mode STILL sniffs the nested UTF-8 string!
    let sl_rep = inspect_grpc_request("/acme.v1.Catalog/Search", &frame, None, &cfg).unwrap();
    assert!(
        sl_rep
            .values
            .iter()
            .any(|v| v.value == "' UNION SELECT password FROM users--"),
        "schema-less sniffer must extract nested UTF-8 payload: {:?}",
        sl_rep.values
    );

    // 3. Unknown method -> UNIMPLEMENTED (12).
    let unk_m =
        inspect_grpc_request("/acme.v1.Catalog/DropAll", &frame, Some(&ds), &cfg).unwrap_err();
    assert_eq!(unk_m.kind, GrpcViolationKind::UnknownMethod);
    assert_eq!(unk_m.kind.grpc_status(), 12);

    // 4. Unknown field (#99) -> INVALID_ARGUMENT (3).
    let mut bad_field = req_msg.clone();
    push_varint(99, 1, &mut bad_field);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &bad_field),
            Some(&ds),
            &cfg
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::UnknownField
    );

    // 5. Wire-type mismatch (field 2 `limit` is int32/wt=0, sent as string/wt=2) -> WireTypeMismatch!
    let mut bad_wt = Vec::new();
    push_bytes(2, b"not-an-int", &mut bad_wt);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &bad_wt),
            Some(&ds),
            &cfg
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::WireTypeMismatch
    );

    // 6. Gzip-encoded gRPC frame decoded cleanly AND gzip decompression bomb rejected (RESOURCE_EXHAUSTED 8)!
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&req_msg).unwrap();
    let gz_payload = enc.finish().unwrap();
    let gz_rep = inspect_grpc_request_with_encoding(
        "/acme.v1.Catalog/Search",
        Some("gzip"),
        &grpc_frame(1, &gz_payload),
        Some(&ds),
        &cfg,
    )
    .unwrap();
    assert!(
        gz_rep
            .values
            .iter()
            .any(|v| v.name == "GRPC_FIELD:filter:sql_filter")
    );

    let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::best());
    bomb_enc.write_all(&vec![b'A'; 500_000]).unwrap();
    let bomb_gz = bomb_enc.finish().unwrap();
    let bomb_err = inspect_grpc_request_with_encoding(
        "/acme.v1.Catalog/Search",
        Some("gzip"),
        &grpc_frame(1, &bomb_gz),
        Some(&ds),
        &cfg,
    )
    .unwrap_err();
    assert_eq!(bomb_err.kind, GrpcViolationKind::MessageTooLarge);
    assert_eq!(bomb_err.kind.grpc_status(), 8);

    // 7. 2 MiB stack safety on 64-deep nested Protobuf message!
    let mut deep_msg = b"leaf".to_vec();
    for _ in 0..64 {
        let mut wrap = Vec::new();
        push_bytes(1, &deep_msg, &mut wrap);
        deep_msg = wrap;
    }
    let deep_frame = grpc_frame(0, &deep_msg);
    let h = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let _ = inspect_grpc_request(
                "/acme.v1.Catalog/Search",
                &deep_frame,
                None,
                &GrpcConfig::default(),
            );
        })
        .unwrap();
    h.join().unwrap();
}
