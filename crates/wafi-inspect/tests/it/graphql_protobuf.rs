//! Tests for pure-Rust iterative GraphQL & gRPC Protobuf deep protocol
//! security inspection (`wafi_inspect::{graphql, protobuf}`, Issue #151).

use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use wafi_inspect::graphql::{
    GraphQlConfig, GraphQlViolationKind, inspect_document, inspect_http_request,
};
use wafi_inspect::protobuf::{
    DescriptorSet, GrpcConfig, GrpcViolationKind, inspect_grpc_json_frame, inspect_grpc_request,
    inspect_grpc_request_with_encoding, inspect_grpc_single_frame, parse_grpc_path,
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
            let err = inspect_grpc_request(
                "/acme.v1.Catalog/Search",
                &deep_frame,
                None,
                &GrpcConfig::default(),
            )
            .unwrap_err();
            assert_eq!(err.kind, GrpcViolationKind::DepthExceeded);
        })
        .unwrap();
    h.join().unwrap();
}

#[test]
fn graphql_and_protobuf_guards_resist_compression_limit_and_complexity_evasion() {
    let ds = DescriptorSet::from_bytes(&sample_descriptor_set()).expect("valid .pb");
    let gcfg = GrpcConfig::default();

    // Alert 2: compressed=1 requires explicit grpc-encoding: gzip; multi-member gzip bomb & trailing garbage rejected.
    let mut msg = Vec::new();
    push_bytes(1, b"ok", &mut msg);
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&msg).unwrap();
    let gz1 = enc.finish().unwrap();

    assert_eq!(
        inspect_grpc_request_with_encoding(
            "/acme.v1.Catalog/Search",
            None,
            &grpc_frame(1, &gz1),
            Some(&ds),
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::CompressedDisallowed
    );
    assert_eq!(
        inspect_grpc_request_with_encoding(
            "/acme.v1.Catalog/Search",
            Some("identity"),
            &grpc_frame(1, &gz1),
            Some(&ds),
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::CompressedDisallowed
    );
    // Multi-member gzip where second member holds SQLi payload is fully decompressed and inspected!
    let mut m2_msg = Vec::new();
    push_bytes(1, b"' OR 1=1--", &mut m2_msg);
    let mut enc2 = GzEncoder::new(Vec::new(), Compression::default());
    enc2.write_all(&m2_msg).unwrap();
    let mut multi_gz = gz1.clone();
    multi_gz.extend_from_slice(&enc2.finish().unwrap());
    let multi_rep = inspect_grpc_request_with_encoding(
        "/acme.v1.Catalog/Search",
        Some("gzip"),
        &grpc_frame(1, &multi_gz),
        Some(&ds),
        &gcfg,
    )
    .unwrap();
    assert!(multi_rep.values.iter().any(|v| v.value == "' OR 1=1--"));

    // Trailing non-gzip garbage after gzip member -> MalformedFrame.
    let mut bad_gz = gz1.clone();
    bad_gz.extend_from_slice(b"GARBAGE");
    assert_eq!(
        inspect_grpc_request_with_encoding(
            "/acme.v1.Catalog/Search",
            Some("gzip"),
            &grpc_frame(1, &bad_gz),
            Some(&ds),
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedFrame
    );

    // Alert 3/4: max_frames fails closed (FrameLimitExceeded, status 8) & truncated frames fail closed (MalformedFrame).
    let fcfg = GrpcConfig {
        max_frames: 2,
        ..Default::default()
    };
    let mut three_frames = Vec::new();
    for _ in 0..3 {
        three_frames.extend_from_slice(&grpc_frame(0, &msg));
    }
    let ferr = inspect_grpc_request("/acme.v1.Catalog/Search", &three_frames, Some(&ds), &fcfg)
        .unwrap_err();
    assert_eq!(ferr.kind, GrpcViolationKind::FrameLimitExceeded);
    assert_eq!(ferr.kind.grpc_status(), 8);

    // Truncated header & truncated payload fail closed.
    assert_eq!(
        inspect_grpc_request("/acme.v1.Catalog/Search", &[0, 0, 0], Some(&ds), &gcfg)
            .unwrap_err()
            .kind,
        GrpcViolationKind::MalformedFrame
    );
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &[0, 0, 0, 0, 10, b'a', b'b'],
            Some(&ds),
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedFrame
    );

    // Alert 8: UTF-8 strings with control bytes (\x0b/\x0c/\x00) and high-field-number submessages (>4096) extracted in schema-less mode.
    let mut ctrl_msg = Vec::new();
    push_bytes(1, b"\x0b' OR 1=1--\x0c", &mut ctrl_msg);
    let ctrl_rep = inspect_grpc_request(
        "/acme.v1.Catalog/Search",
        &grpc_frame(0, &ctrl_msg),
        None,
        &gcfg,
    )
    .unwrap();
    assert!(
        ctrl_rep
            .values
            .iter()
            .any(|v| v.value.contains("' OR 1=1--"))
    );

    let mut inner_hi = Vec::new();
    push_bytes(5000, b"' UNION SELECT secret--", &mut inner_hi);
    let mut outer_hi = Vec::new();
    push_bytes(5001, &inner_hi, &mut outer_hi);
    let hi_rep = inspect_grpc_request(
        "/acme.v1.Catalog/Search",
        &grpc_frame(0, &outer_hi),
        None,
        &gcfg,
    )
    .unwrap();
    assert!(
        hi_rep
            .values
            .iter()
            .any(|v| v.value == "' UNION SELECT secret--")
    );

    // Round 2 Alert 1: prepending reserved field #19000, balanced StartGroup/EndGroup (wt 3/4),
    // or a 5-byte over-32-bit varint tag inside a nested schema-less sub-message MUST recurse
    // and fail closed with MalformedProtobuf instead of hiding the nested payload.
    let mut inner_reserved = vec![0xc0, 0xa3, 0x09, 0x00]; // field #19000 = 0
    push_bytes(
        1,
        b"' UNION SELECT password FROM users--",
        &mut inner_reserved,
    );
    let mut outer_reserved = Vec::new();
    push_bytes(1, &inner_reserved, &mut outer_reserved);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &outer_reserved),
            None,
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );

    let mut inner_group = vec![0x9b, 0x06, 0x9c, 0x06]; // empty balanced group #99 (wt 3/4)
    push_bytes(1, b"' UNION SELECT password FROM users--", &mut inner_group);
    let mut outer_group = Vec::new();
    push_bytes(1, &inner_group, &mut outer_group);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &outer_group),
            None,
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );

    let mut inner_over32 = vec![0x8a, 0x80, 0x80, 0x80, 0x10]; // (1<<32)|0x0a -> fnum 1 wt 2 on 32-bit decoders
    let payload = b"' UNION SELECT password FROM users--";
    inner_over32.push(payload.len() as u8);
    inner_over32.extend_from_slice(payload);
    let mut outer_over32 = Vec::new();
    push_bytes(1, &inner_over32, &mut outer_over32);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &outer_over32),
            None,
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );

    // Alert 9: packed repeated scalar elements counted against max_repeated_items & malformed fixed32 length rejected.
    // Build a descriptor with a repeated int32 (field 5) and repeated fixed32 (field 6).
    let mut packed_ds_buf = Vec::new();
    {
        let mut req_fields = Vec::new();
        // repeated int32 nums = 5
        let mut f5 = Vec::new();
        push_bytes(1, b"nums", &mut f5);
        push_varint(3, 5, &mut f5);
        push_varint(4, 3, &mut f5); // REPEATED
        push_varint(5, 5, &mut f5); // TYPE_INT32
        push_bytes(2, &f5, &mut req_fields);
        // repeated fixed32 fx = 6
        let mut f6 = Vec::new();
        push_bytes(1, b"fx", &mut f6);
        push_varint(3, 6, &mut f6);
        push_varint(4, 3, &mut f6); // REPEATED
        push_varint(5, 7, &mut f6); // TYPE_FIXED32
        push_bytes(2, &f6, &mut req_fields);
        push_bytes(1, b"PackReq", &mut req_fields);

        let mut method = Vec::new();
        push_bytes(1, b"Pack", &mut method);
        push_bytes(2, b".acme.PackReq", &mut method);
        push_bytes(3, b".acme.PackReq", &mut method);
        let mut svc = Vec::new();
        push_bytes(1, b"Svc", &mut svc);
        push_bytes(2, &method, &mut svc);

        let mut file = Vec::new();
        push_bytes(1, b"pack.proto", &mut file);
        push_bytes(2, b"acme", &mut file);
        push_bytes(4, &req_fields, &mut file);
        push_bytes(6, &svc, &mut file);
        push_bytes(1, &file, &mut packed_ds_buf);
    }
    let packed_ds = DescriptorSet::from_bytes(&packed_ds_buf).unwrap();
    let pcfg = GrpcConfig {
        max_repeated_items: 5,
        ..Default::default()
    };
    let mut packed_6 = Vec::new();
    push_bytes(5, &[1, 2, 3, 4, 5, 6], &mut packed_6);
    assert_eq!(
        inspect_grpc_request(
            "/acme.Svc/Pack",
            &grpc_frame(0, &packed_6),
            Some(&packed_ds),
            &pcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::RepeatedLimitExceeded
    );
    let mut bad_fixed32 = Vec::new();
    push_bytes(6, &[1, 2, 3], &mut bad_fixed32);
    assert_eq!(
        inspect_grpc_request(
            "/acme.Svc/Pack",
            &grpc_frame(0, &bad_fixed32),
            Some(&packed_ds),
            &pcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );

    // Alert 10: overlong 10th-byte varint (>0x01), field 0, reserved 19000..=19999, >536_870_911 rejected.
    let bad_varint_10 = [
        0x08, // tag field=1 wt=0
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, // 10th byte = 0x02
    ];
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &bad_varint_10),
            None,
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );
    let mut reserved_tag = Vec::new();
    push_varint(19_000, 1, &mut reserved_tag);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &reserved_tag),
            None,
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );
    let mut field_zero = Vec::new();
    push_varint(0, 1, &mut field_zero);
    assert_eq!(
        inspect_grpc_request(
            "/acme.v1.Catalog/Search",
            &grpc_frame(0, &field_zero),
            None,
            &gcfg,
        )
        .unwrap_err()
        .kind,
        GrpcViolationKind::MalformedProtobuf
    );

    // Alert 7 (Protobuf): values >4096 chars are NOT truncated and >256 fields are NOT dropped.
    let mut long_payload = "A".repeat(4_500);
    long_payload.push_str("' OR 1=1--");
    let mut long_pb = Vec::new();
    push_bytes(1, long_payload.as_bytes(), &mut long_pb);
    let long_rep = inspect_grpc_request(
        "/acme.v1.Catalog/Search",
        &grpc_frame(0, &long_pb),
        Some(&ds),
        &gcfg,
    )
    .unwrap();
    assert!(
        long_rep
            .values
            .iter()
            .any(|v| v.value.ends_with("' OR 1=1--") && v.value.len() > 4_500)
    );

    let many_cfg = GrpcConfig {
        max_repeated_items: 400,
        ..Default::default()
    };
    let mut many_pb = Vec::new();
    for i in 0..300 {
        push_bytes(3, format!("tag{i}").as_bytes(), &mut many_pb);
    }
    push_bytes(3, b"tail_sqli_marker", &mut many_pb);
    let many_rep = inspect_grpc_request(
        "/acme.v1.Catalog/Search",
        &grpc_frame(0, &many_pb),
        Some(&ds),
        &many_cfg,
    )
    .unwrap();
    assert!(
        many_rep
            .values
            .iter()
            .any(|v| v.value == "tail_sqli_marker")
    );

    // ---- GraphQL Batch 6C regressions ----
    let qcfg = GraphQlConfig::default();

    // Alert 5: duplicate JSON keys, case-colliding keys, POST query-string fallback & conflicts, GET with body, form-urlencoded, application/graphql + ?variables.
    assert_eq!(
        inspect_http_request(
            "POST",
            "",
            Some("application/json"),
            br#"{"query":"{ ok }","query":"{ __schema { types { name } } }"}"#,
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::MalformedPayload
    );
    assert_eq!(
        inspect_http_request(
            "POST",
            "",
            Some("application/json"),
            br#"{"Query":"{ ok }"}"#,
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::MalformedPayload
    );
    assert_eq!(
        inspect_http_request(
            "GET",
            "query=%7B%20ok%20%7D",
            Some("application/json"),
            br#"{"query":"{ __schema { types { name } } }"}"#,
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::MalformedPayload
    );
    assert_eq!(
        inspect_http_request(
            "POST",
            "query=%7B%20__schema%20%7B%20types%20%7B%20name%20%7D%20%7D%20%7D",
            None,
            b"",
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::IntrospectionBlocked
    );
    assert_eq!(
        inspect_http_request(
            "POST",
            "query=%7B%20__schema%20%7B%20types%20%7B%20name%20%7D%20%7D%20%7D",
            Some("application/json"),
            br#"{"query":"{ ok }"}"#,
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::MalformedPayload
    );
    assert_eq!(
        inspect_http_request(
            "POST",
            "",
            Some("application/x-www-form-urlencoded"),
            b"query=%7B%20__schema%20%7B%20types%20%7B%20name%20%7D%20%7D%20%7D",
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::IntrospectionBlocked
    );
    let ag_rep = inspect_http_request(
        "POST",
        "variables=%7B%22q%22%3A%22%27%20OR%201%3D1--%22%7D",
        Some("application/graphql"),
        b"query($q: String) { search(q: $q) { id } }",
        &qcfg,
    )
    .unwrap();
    assert!(ag_rep.values.iter().any(|v| v.value == "' OR 1=1--"));

    // Alert 6: variable defaults (string extraction + integer complexity sizing), fragment $var multiplier, batch cumulative complexity & directives.
    let def_rep = inspect_document(
        r#"query($q: String = "' UNION SELECT 1--") { search(q: $q) { id } }"#,
        None,
        None,
        &qcfg,
    )
    .unwrap();
    assert!(
        def_rep
            .values
            .iter()
            .any(|v| v.name == "GQL_VAR_DEFAULT:q" && v.value == "' UNION SELECT 1--")
    );
    let def_comp = inspect_document(
        "query($n: Int = 500) { users(first: $n) { posts(first: $n) { id } } }",
        None,
        None,
        &qcfg,
    )
    .unwrap_err();
    assert_eq!(def_comp.kind, GraphQlViolationKind::ComplexityExceeded);

    let frag_vars: wafi_common::json::Value = wafi_common::json::from_str(r#"{"n": 500}"#).unwrap();
    let frag_comp = inspect_document(
        "fragment F on Query { users(first: $n) { posts(first: $n) { id } } } query($n: Int) { ...F }",
        None,
        Some(&frag_vars),
        &qcfg,
    )
    .unwrap_err();
    assert_eq!(frag_comp.kind, GraphQlViolationKind::ComplexityExceeded);

    // Batch cumulative complexity & directives enforced across entries.
    let batch_cfg = GraphQlConfig {
        max_complexity: 25,
        max_directives: 3,
        max_batch_size: 10,
        ..Default::default()
    };
    let batch_comp = inspect_http_request(
        "POST",
        "",
        Some("application/json"),
        br#"[{"query":"{ users(first: 10) { id } }"},{"query":"{ users(first: 10) { id } }"},{"query":"{ users(first: 10) { id } }"}]"#,
        &batch_cfg,
    )
    .unwrap_err();
    assert_eq!(batch_comp.kind, GraphQlViolationKind::ComplexityExceeded);

    let batch_dir = inspect_http_request(
        "POST",
        "",
        Some("application/json"),
        br#"[{"query":"{ a @skip(if: false) @include(if: true) }"},{"query":"{ b @skip(if: false) @include(if: true) }"}]"#,
        &batch_cfg,
    )
    .unwrap_err();
    assert_eq!(batch_dir.kind, GraphQlViolationKind::TooManyDirectives);

    // Alert 7 (GraphQL): >4096 char variable not truncated; deep variables (>=12) fail closed with DepthExceeded.
    let long_var_body = format!(
        r#"{{"query":"query($q: String){{ search(q: $q) }}","variables":{{"q":"{}' OR 1=1--"}}}}"#,
        "A".repeat(4_500)
    );
    let long_gql = inspect_http_request(
        "POST",
        "",
        Some("application/json"),
        long_var_body.as_bytes(),
        &qcfg,
    )
    .unwrap();
    assert!(
        long_gql
            .values
            .iter()
            .any(|v| v.value.ends_with("' OR 1=1--") && v.value.len() > 4_500)
    );

    let deep_vars = format!(
        r#"{{"query":"{{ ok }}","variables":{}"' OR 1=1--"{}}}"#,
        r#"{"a":"#.repeat(13),
        "}".repeat(13)
    );
    assert_eq!(
        inspect_http_request(
            "POST",
            "",
            Some("application/json"),
            deep_vars.as_bytes(),
            &qcfg,
        )
        .unwrap_err()
        .kind,
        GraphQlViolationKind::DepthExceeded
    );
}

/// Every way a GraphQL request is refused before or beside its document:
/// ambiguous envelopes, parameters given twice, batches past their limits,
/// operation kinds, fields and unregistered queries.
#[test]
fn graphql_requests_that_are_ambiguous_or_over_a_limit_are_refused() {
    use GraphQlViolationKind as K;
    let cfg = GraphQlConfig {
        max_bytes: 4096,
        max_aliases: 2,
        max_fields: 3,
        max_fragment_expansions: 2,
        allow_mutations: false,
        allow_subscriptions: false,
        deny_fields: ["passwordHash".to_string()].into(),
        ..Default::default()
    };
    let json = Some("application/json");
    let deep_variables = format!(
        r#"{{"query":"{{ a }}","variables":{}{}}}"#,
        "{\"a\":".repeat(100),
        "1".to_string() + &"}".repeat(100)
    );
    let refused = |query: &str, content_type, body: &[u8]| {
        inspect_http_request("POST", query, content_type, body, &cfg)
            .err()
            .map(|v| v.kind)
    };
    for (body, kind) in [
        (&br#"[]"#[..], K::MalformedPayload),
        (br#"[1]"#, K::MalformedPayload),
        (br#""{ a }""#, K::MalformedPayload),
        (br#"{}"#, K::MalformedPayload),
        (br#"{"query":1}"#, K::MalformedPayload),
        (
            br#"{"query":"{ a }","operationName":1}"#,
            K::MalformedPayload,
        ),
        (br#"{"query":"{ a }","variables":1}"#, K::MalformedPayload),
        (
            br#"{"query":"{ a }","variables":"[1]"}"#,
            K::MalformedPayload,
        ),
        (br#"{"query":"{ a }","extensions":1}"#, K::MalformedPayload),
        (br#"{"Query":"{ a }"}"#, K::MalformedPayload),
        // Aliases and fields add up over a batch.
        (
            br#"[{"query":"{ x: a y: a }"},{"query":"{ z: a }"}]"#,
            K::TooManyAliases,
        ),
        (
            br#"[{"query":"{ a b }"},{"query":"{ c d }"}]"#,
            K::TooManyFields,
        ),
        (br#"{"query":"mutation { drop }"}"#, K::OperationKindDenied),
        (
            br#"{"query":"subscription { feed }"}"#,
            K::OperationKindDenied,
        ),
        (br#"{"query":"{ user { passwordHash } }"}"#, K::FieldDenied),
        (br#"{"query":"{ a b c d }"}"#, K::TooManyFields),
        (
            br#"{"query":"{ ...F ...F ...F } fragment F on Q { a }"}"#,
            K::FragmentExpansionExceeded,
        ),
        (deep_variables.as_bytes(), K::DepthExceeded),
    ] {
        assert_eq!(
            refused("", json, body),
            Some(kind),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    // The same parameter from two places: which the server reads is anyone's
    // guess.
    for (content_type, body) in [
        (json, &br#"{"query":"{ a }"}"#[..]),
        (Some("application/graphql"), b"{ a }"),
        (Some("application/x-www-form-urlencoded"), b"query=%7Bb%7D"),
    ] {
        assert_eq!(
            refused("query=%7Ba%7D", content_type, body),
            Some(K::MalformedPayload),
            "{content_type:?}"
        );
    }
    for content_type in ["application/graphql", "application/x-www-form-urlencoded"] {
        assert_eq!(
            refused("", Some(content_type), b"\xff\xfe"),
            Some(K::MalformedPayload),
            "{content_type}"
        );
    }
    assert_eq!(refused("", json, &[b' '; 5000]), Some(K::OversizedBody));
    assert_eq!(
        inspect_document(&"a".repeat(5000), None, None, &cfg)
            .unwrap_err()
            .kind,
        K::OversizedBody
    );

    // Persisted queries only: by the text's hash, not by a claimed one.
    let allowed = "{ a }";
    let hash = wafi_common::hex::encode(wafi_common::sha256::Sha256::digest(allowed.as_bytes()));
    let cfg = GraphQlConfig {
        allow_persisted_only: true,
        persisted_hashes: [hash.clone()].into(),
        ..Default::default()
    };
    let apq = |query: Option<&str>, hash: Option<&str>| {
        let mut body = Vec::new();
        if let Some(q) = query {
            body.push(format!(r#""query":"{q}""#));
        }
        if let Some(h) = hash {
            body.push(format!(
                r#""extensions":{{"persistedQuery":{{"version":1,"sha256Hash":"{h}"}}}}"#
            ));
        }
        let body = format!("{{{}}}", body.join(","));
        inspect_http_request("POST", "", json, body.as_bytes(), &cfg)
            .err()
            .map(|v| v.kind)
    };
    let upper = hash.to_uppercase();
    let other = "0".repeat(64);
    assert_eq!(apq(Some(allowed), None), None);
    assert_eq!(apq(Some(allowed), Some(&upper)), None);
    assert_eq!(apq(None, Some(&upper)), None);
    for (query, claimed) in [
        (Some("{ secrets }"), None),
        (Some("{ secrets }"), Some(hash.as_str())),
        (Some(allowed), Some(other.as_str())),
        (None, Some(other.as_str())),
    ] {
        assert_eq!(
            apq(query, claimed),
            Some(K::UnregisteredPersistedQuery),
            "{query:?} {claimed:?}"
        );
    }
}

/// A `.pb` set: `p.S/Call` takes a message of packed and unpacked fields.
fn limits_descriptor_set() -> Vec<u8> {
    let field = |name: &str, number: u64, label: u64, kind: u64| {
        let mut f = Vec::new();
        push_bytes(1, name.as_bytes(), &mut f);
        push_varint(3, number, &mut f);
        push_varint(4, label, &mut f);
        push_varint(5, kind, &mut f);
        f
    };
    let mut message = Vec::new();
    push_bytes(1, b"M", &mut message);
    for f in [
        field("fixed", 1, 3, 7),  // repeated fixed32
        field("double", 2, 3, 1), // repeated double
        field("ints", 3, 3, 3),   // repeated int64
        field("blob", 4, 1, 12),  // bytes
        field("names", 6, 3, 9),  // repeated string
    ] {
        push_bytes(2, &f, &mut message);
    }
    let mut method = Vec::new();
    push_bytes(1, b"Call", &mut method);
    push_bytes(2, b".p.M", &mut method);
    push_bytes(3, b".p.M", &mut method);
    let mut service = Vec::new();
    push_bytes(1, b"S", &mut service);
    push_bytes(2, &method, &mut service);
    let mut file = Vec::new();
    push_bytes(2, b"p", &mut file);
    push_bytes(4, &message, &mut file);
    push_bytes(6, &service, &mut file);
    let mut set = Vec::new();
    push_bytes(1, &file, &mut set);
    set
}

#[test]
fn grpc_messages_are_held_to_every_limit() {
    use GrpcViolationKind as K;
    let ds = DescriptorSet::from_bytes(&limits_descriptor_set()).unwrap();
    let cfg = GrpcConfig {
        max_repeated_items: 3,
        max_string_bytes: 32,
        max_fields: 8,
        max_frames: 2,
        deny_methods: vec!["p.Admin/*".into()],
        ..Default::default()
    };
    let field = |number, data: &[u8]| {
        let mut out = Vec::new();
        push_bytes(number, data, &mut out);
        out
    };
    let call = |payload: &[u8]| {
        inspect_grpc_request("/p.S/Call", &grpc_frame(0, payload), Some(&ds), &cfg)
    };
    let kind = |payload: &[u8]| call(payload).err().map(|v| v.kind);

    // Within every limit; bytes that are text are judged as text.
    let mut ok = field(1, &[0; 12]);
    ok.extend(field(3, &[1, 2, 3]));
    ok.extend(field(4, b"<script>"));
    let report = call(&ok).unwrap();
    assert!(report.values.iter().any(|v| v.value == "<script>"));

    assert_eq!(kind(&field(1, &[0; 16])), Some(K::RepeatedLimitExceeded));
    assert_eq!(kind(&field(2, &[0; 32])), Some(K::RepeatedLimitExceeded));
    assert_eq!(kind(&field(3, &[1; 4])), Some(K::RepeatedLimitExceeded));
    // Packed runs of one field add up.
    let twice = [field(3, &[1, 2]), field(3, &[3, 4])].concat();
    assert_eq!(kind(&twice), Some(K::RepeatedLimitExceeded));
    assert_eq!(
        kind(&field(6, b"a").repeat(4)),
        Some(K::RepeatedLimitExceeded)
    );
    assert_eq!(kind(&field(1, &[0; 5])), Some(K::MalformedProtobuf));
    assert_eq!(kind(&field(2, &[0; 9])), Some(K::MalformedProtobuf));
    assert_eq!(kind(&field(3, &[0x80])), Some(K::MalformedProtobuf));
    assert_eq!(kind(&field(6, b"\xff")), Some(K::MalformedProtobuf));
    assert_eq!(kind(&[0x32, 9, b'a']), Some(K::MalformedProtobuf));
    assert_eq!(kind(&field(4, &[b'x'; 33])), Some(K::StringTooLarge));
    assert_eq!(kind(&field(4, b"").repeat(9)), Some(K::FieldBudgetExceeded));

    // The frame itself.
    let frames = |body: &[u8], cfg: &GrpcConfig, encoding| {
        inspect_grpc_request_with_encoding("/p.S/Call", encoding, body, Some(&ds), cfg)
            .err()
            .map(|v| v.kind)
    };
    let one = grpc_frame(0, b"");
    assert_eq!(
        frames(&one.repeat(3), &cfg, None),
        Some(K::FrameLimitExceeded)
    );
    assert_eq!(
        frames(&grpc_frame(2, b""), &cfg, None),
        Some(K::MalformedFrame)
    );
    let gzip = grpc_frame(1, b"\x1f\x8bnot gzip");
    assert!(frames(&gzip, &cfg, Some("gzip")).is_some(), "corrupt");
    assert!(frames(&gzip, &cfg, Some("br")).is_some(), "unknown coding");
    let strict = GrpcConfig {
        allow_compressed: false,
        ..cfg.clone()
    };
    assert_eq!(
        frames(&gzip, &strict, Some("gzip")),
        Some(K::CompressedDisallowed)
    );

    // The method.
    let path = |path: &str, cfg: &GrpcConfig| {
        inspect_grpc_request(path, &one, None, cfg)
            .err()
            .map(|v| v.kind)
    };
    assert_eq!(path("/p.Admin/Drop", &cfg), Some(K::MethodDenied));
    assert_eq!(path("p.S/Call", &cfg), Some(K::InvalidPath));
    let listed = GrpcConfig {
        allow_methods: vec!["p.S/Call".into()],
        ..Default::default()
    };
    assert_eq!(path("/p.S/Call", &listed), None);
    assert_eq!(path("/p.S/Other", &listed), Some(K::MethodDenied));
}

/// A message of the JSON codec is read for its strings, within the limits a
/// protobuf message has.
#[test]
fn grpc_json_messages_are_read_within_the_limits() {
    use GrpcViolationKind as K;
    let cfg = GrpcConfig {
        max_depth: 4,
        max_fields: 8,
        max_string_bytes: 16,
        max_repeated_items: 3,
        ..Default::default()
    };
    let read = |payload: &[u8]| {
        inspect_grpc_json_frame("/p.S/Call", None, 0, payload, None, &cfg, &mut 0, &mut 0)
    };
    let report = read(br#"{"a":{"b":"x","c":["y",1,null]},"d":"z"}"#).unwrap();
    let mut values: Vec<_> = report
        .values
        .iter()
        .map(|v| (v.name.as_str(), v.value.as_str()))
        .collect();
    values.sort();
    assert_eq!(
        values,
        [
            ("GRPC_FIELD:a:b", "x"),
            ("GRPC_FIELD:a:c", "y"),
            ("GRPC_FIELD:d", "z"),
        ]
    );
    assert!(read(b"").unwrap().values.is_empty());
    for (payload, kind) in [
        (&br#"{"a":"#[..], K::MalformedJson),
        (br#"{"a":1,"a":2}"#, K::MalformedJson),
        (br#"{"a":1} {}"#, K::MalformedJson),
        (br#"{"a":{"b":{"c":{"d":1}}}}"#, K::DepthExceeded),
        (
            br#"{"a":1,"b":1,"c":1,"d":1,"e":1,"f":1,"g":1,"h":1,"i":1}"#,
            K::FieldBudgetExceeded,
        ),
        (br#"["a","b","c","d"]"#, K::RepeatedLimitExceeded),
        (br#""seventeen bytes!!""#, K::StringTooLarge),
    ] {
        let refusal = read(payload).unwrap_err();
        assert_eq!(refusal.kind, kind, "{}", String::from_utf8_lossy(payload));
    }
    // A long key does not multiply into the names.
    let wide = GrpcConfig::default();
    let key = "k".repeat(100_000);
    let payload = format!(r#"{{"{key}":["a","b","c"]}}"#);
    let report = inspect_grpc_json_frame(
        "/p.S/Call",
        None,
        0,
        payload.as_bytes(),
        None,
        &wide,
        &mut 0,
        &mut 0,
    )
    .unwrap();
    assert!(report.values.iter().all(|v| v.name.len() < 300));
}

/// A guessed reading of a text value fails nothing, and reads through what
/// the strict reader refuses: groups and reserved field numbers.
#[test]
fn grpc_lenient_guesses_read_text_without_failing_the_message() {
    let cfg = |lenient_guesses| GrpcConfig {
        max_fields: 16,
        lenient_guesses,
        ..Default::default()
    };
    let read = |payload: &[u8], lenient| {
        inspect_grpc_single_frame(
            "/p.S/Call",
            None,
            0,
            payload,
            None,
            &cfg(lenient),
            &mut 0,
            &mut 0,
        )
    };
    let mut text = Vec::new();
    // A group (field 2), and field 19000, before a nested string.
    text.extend_from_slice(&[0x13, 0x14, 0xc2, 0xa3, 0x09, 0x01, b'a']);
    push_bytes(1, b"nested", &mut text);
    let mut payload = Vec::new();
    push_bytes(1, &text, &mut payload);
    assert!(std::str::from_utf8(&text).is_ok());
    assert!(read(&payload, false).is_err());
    let report = read(&payload, true).unwrap();
    assert!(report.values.iter().any(|v| v.value == "nested"));
    // More guessed fields than the limit fail only the strict reading.
    let mut many = Vec::new();
    for _ in 0..40 {
        push_bytes(1, b"ab", &mut many);
    }
    let mut payload = Vec::new();
    push_bytes(1, &many, &mut payload);
    assert!(read(&payload, false).is_err());
    assert_eq!(read(&payload, true).unwrap().fields_decoded, 1);
}
