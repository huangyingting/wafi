use super::super::{CompiledProtocolPolicy, ProtocolInspector, ProtocolMetrics};
use super::*;
use crate::config::{ProtocolPolicy, TcpProtocol};
use crate::metrics::Metrics;

enum V<'a> {
    S(&'a str),
    I(i32),
    D(Vec<(&'a str, V<'a>)>),
    A(Vec<V<'a>>),
    B(&'a [u8]),
    Js(&'a str),
}

fn doc(fields: &[(&str, V<'_>)]) -> Vec<u8> {
    let mut out = vec![0; 4];
    for (name, value) in fields {
        let (kind, bytes) = match value {
            V::S(s) => (STRING, bson_string(s)),
            V::Js(s) => (CODE, bson_string(s)),
            V::I(i) => (0x10, i.to_le_bytes().to_vec()),
            V::D(d) => (DOCUMENT, doc(d)),
            V::A(items) => {
                let named: Vec<(String, &V<'_>)> = items
                    .iter()
                    .enumerate()
                    .map(|(i, v)| (i.to_string(), v))
                    .collect();
                let mut array = vec![0; 4];
                for (i, v) in &named {
                    let one = doc(&[(i.as_str(), clone(v))]);
                    array.extend_from_slice(&one[4..one.len() - 1]);
                }
                array.push(0);
                let len = array.len() as i32;
                array[..4].copy_from_slice(&len.to_le_bytes());
                (ARRAY, array)
            }
            V::B(b) => {
                let mut v = (b.len() as i32).to_le_bytes().to_vec();
                v.push(0);
                v.extend_from_slice(b);
                (BINARY, v)
            }
        };
        push_element(&mut out, kind, name, &bytes);
    }
    out.push(0);
    let len = out.len() as i32;
    out[..4].copy_from_slice(&len.to_le_bytes());
    out
}

fn clone<'a>(v: &V<'a>) -> V<'a> {
    match v {
        V::S(s) => V::S(s),
        V::Js(s) => V::Js(s),
        V::I(i) => V::I(*i),
        V::B(b) => V::B(b),
        V::D(d) => V::D(d.iter().map(|(k, v)| (*k, clone(v))).collect()),
        V::A(a) => V::A(a.iter().map(clone).collect()),
    }
}

fn msg(request: i32, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [(HEADER + 5 + body.len()) as i32, request, 0, OP_MSG] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(&flags.to_le_bytes());
    out.push(0);
    out.extend_from_slice(body);
    out
}

fn reply(to: i32, ok: i32) -> Vec<u8> {
    let body = doc(&[("ok", V::I(ok))]);
    let mut out = msg(1, 0, &body);
    out[8..12].copy_from_slice(&to.to_le_bytes());
    out
}

fn inspector(raw: ProtocolPolicy) -> MongoInspector {
    MongoInspector::new(
        "127.0.0.1:1".parse().unwrap(),
        CompiledProtocolPolicy::compile("m", TcpProtocol::Mongodb, &raw),
        ProtocolMetrics::from_metrics(&Metrics::new()),
    )
}

fn command(fields: &[(&str, V<'_>)]) -> Vec<u8> {
    msg(7, 0, &doc(fields))
}

/// Whether the command reaches the server (else it is answered or closed).
fn forwarded(raw: &ProtocolPolicy, message: &[u8]) -> bool {
    let mut m = inspector(raw.clone());
    let action = m.on_client(message);
    if action.forward.is_empty() {
        assert!(action.close || !action.reply_to_client.is_empty());
        false
    } else {
        assert!(!action.close);
        assert_eq!(&action.forward[..], message);
        true
    }
}

#[test]
fn server_side_javascript_is_refused_unless_allowed() {
    let find = |filter| {
        command(&[
            ("find", V::S("c")),
            ("filter", filter),
            ("$db", V::S("app")),
        ])
    };
    let plain = find(V::D(vec![("n", V::D(vec![("$ne", V::I(1))]))]));
    let refused = [
        find(V::D(vec![("$where", V::S("sleep(1)"))])),
        find(V::D(vec![(
            "$or",
            V::A(vec![V::D(vec![("$where", V::Js("1"))])]),
        )])),
        find(V::D(vec![("x", V::Js("1"))])),
        command(&[("mapReduce", V::S("c")), ("$db", V::S("app"))]),
        command(&[
            ("aggregate", V::S("c")),
            (
                "pipeline",
                V::A(vec![V::D(vec![(
                    "$addFields",
                    V::D(vec![("y", V::D(vec![("$function", V::D(vec![]))]))]),
                )])]),
            ),
            ("$db", V::S("app")),
        ]),
    ];
    let strict = ProtocolPolicy::default();
    let scripts = ProtocolPolicy {
        allow_scripts: true,
        read_only: true,
        ..Default::default()
    };
    assert!(forwarded(&strict, &plain));
    for message in &refused[..3] {
        assert!(!forwarded(&strict, message));
        assert!(forwarded(&scripts, message));
    }
    for message in &refused {
        assert!(!forwarded(&strict, message));
    }
}

#[test]
fn read_only_blocked_commands_and_databases() {
    let ro = ProtocolPolicy {
        read_only: true,
        allowed_databases: vec!["app".into()],
        blocked_commands: vec!["listDatabases".into()],
        ..Default::default()
    };
    let on = |name: &str, db: &str| command(&[(name, V::I(1)), ("$db", V::S(db))]);
    assert!(forwarded(&ro, &on("find", "app")));
    assert!(forwarded(&ro, &on("hello", "admin")));
    for (name, db) in [
        ("insert", "app"),
        ("drop", "app"),
        ("find", "other"),
        ("listDatabases", "app"),
        ("createIndexes", "app"),
    ] {
        assert!(!forwarded(&ro, &on(name, db)), "{name} {db}");
    }
    let no_delete = ProtocolPolicy {
        blocked_commands: vec!["delete".into()],
        ..Default::default()
    };
    for name in ["delete", "bulkWrite", "applyOps"] {
        assert!(!forwarded(&no_delete, &on(name, "app")), "{name}");
    }
    assert!(forwarded(&no_delete, &on("insert", "app")));
    // A write inside a read.
    let out = command(&[
        ("aggregate", V::S("c")),
        ("pipeline", V::A(vec![V::D(vec![("$out", V::S("d"))])])),
        ("$db", V::S("app")),
    ]);
    assert!(!forwarded(&ro, &out));
    let explain = command(&[
        ("explain", V::D(vec![("delete", V::S("c"))])),
        ("$db", V::S("app")),
    ]);
    assert!(!forwarded(&ro, &explain));
    // Another database from a pipeline stage.
    let dbs = ProtocolPolicy {
        allowed_databases: vec!["app".into()],
        ..Default::default()
    };
    let lookup = command(&[
        ("aggregate", V::S("c")),
        (
            "pipeline",
            V::A(vec![V::D(vec![(
                "$merge",
                V::D(vec![(
                    "into",
                    V::D(vec![("db", V::S("other")), ("coll", V::S("c"))]),
                )]),
            )])]),
        ),
        ("$db", V::S("app")),
    ]);
    assert!(!forwarded(&dbs, &lookup));
}

#[test]
fn only_allowed_users_authenticate() {
    let users = ProtocolPolicy {
        allowed_users: vec!["app".into()],
        ..Default::default()
    };
    let start = |payload: &'static [u8]| {
        command(&[
            ("saslStart", V::I(1)),
            ("mechanism", V::S("SCRAM-SHA-256")),
            ("payload", V::B(payload)),
            ("$db", V::S("admin")),
        ])
    };
    let find = command(&[("find", V::S("c")), ("$db", V::S("app"))]);
    let mut m = inspector(users.clone());
    assert!(!m.on_client(&find).reply_to_client.is_empty());
    assert!(
        !m.on_client(&start(b"n,,n=root,r=x"))
            .reply_to_client
            .is_empty()
    );
    assert!(
        !m.on_client(&start(b"n,a=root,n=app,r=x"))
            .reply_to_client
            .is_empty()
    );
    assert!(!m.on_client(&start(b"n,,n=app,r=x")).forward.is_empty());
    assert!(!m.on_client(&find).forward.is_empty());
    // Speculative authentication in the handshake is the same.
    let hello = command(&[
        ("hello", V::I(1)),
        (
            "speculativeAuthenticate",
            V::D(vec![
                ("saslStart", V::I(1)),
                ("mechanism", V::S("SCRAM-SHA-1")),
                ("payload", V::B(b"n,,n=ro=2Cot,r=x")),
            ]),
        ),
        ("$db", V::S("admin")),
    ]);
    assert!(!forwarded(&users, &hello));
    assert_eq!(scram_user(b"n,,n=a=3Db,r=1").as_deref(), Some(&b"a=b"[..]));
    assert_eq!(plain_user(b"\0app\0pw").as_deref(), Some(&b"app"[..]));
    assert_eq!(plain_user(b"admin\0app\0pw"), None);
}

#[test]
fn failed_authentications_close_the_connection() {
    let mut m = inspector(ProtocolPolicy {
        max_auth_failures: 2,
        ..Default::default()
    });
    let step = command(&[("saslContinue", V::I(1)), ("$db", V::S("admin"))]);
    for closes in [false, true] {
        assert!(!m.on_client(&step).forward.is_empty());
        let r = reply(7, 0);
        let action = m.on_upstream(&r);
        assert_eq!(&action.forward[..], &r[..]);
        assert_eq!(action.close, closes);
    }
}

#[test]
fn a_servers_state_or_bad_message_is_not_the_clients_failure() {
    let mut m = inspector(ProtocolPolicy {
        max_auth_failures: 1,
        ..Default::default()
    });
    let step = command(&[("saslContinue", V::I(1)), ("$db", V::S("admin"))]);
    let answer = |code| {
        let body = doc(&[("ok", V::I(0)), ("code", V::I(code))]);
        let mut r = msg(1, 0, &body);
        r[8..12].copy_from_slice(&7i32.to_le_bytes());
        r
    };
    // ShutdownInProgress: the server, not the password.
    assert!(!m.on_client(&step).forward.is_empty());
    assert!(!m.on_upstream(&answer(91)).close);
    assert!(m.metrics.take_refusals().is_empty());
    // AuthenticationFailed.
    assert!(!m.on_client(&step).forward.is_empty());
    assert!(m.on_upstream(&answer(18)).close);
    assert!(m.metrics.take_refusals().iter().all(|r| r.scored));
    // A header shorter than a header.
    let mut m = inspector(ProtocolPolicy {
        read_only: true,
        ..Default::default()
    });
    let mut short = [0u8; HEADER];
    short[0] = 4;
    assert!(m.on_upstream(&short).close);
    let refused = m.metrics.take_refusals();
    assert!(
        matches!(&refused[..], [r] if r.reason == "bad_upstream_frame" && !r.scored),
        "{refused:?}"
    );
}

#[test]
fn compression_is_not_negotiated() {
    let hello = command(&[
        ("hello", V::I(1)),
        ("compression", V::A(vec![V::S("zstd")])),
        ("$db", V::S("admin")),
    ]);
    let mut m = inspector(ProtocolPolicy::default());
    let action = m.on_client(&hello);
    assert_eq!(
        &action.forward[..],
        &command(&[("hello", V::I(1)), ("$db", V::S("admin"))])[..]
    );
    // A compressed message cannot be read.
    let mut compressed = vec![25, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    compressed.extend_from_slice(&2012i32.to_le_bytes());
    compressed.resize(25, 0);
    assert!(m.on_client(&compressed).close);
}

#[test]
fn refusals_wait_for_the_server_message_to_end_and_reads_may_split() {
    let raw = ProtocolPolicy {
        read_only: true,
        ..Default::default()
    };
    let find = command(&[("find", V::S("c")), ("$db", V::S("app"))]);
    let drop = command(&[("drop", V::S("c")), ("$db", V::S("app"))]);
    let server = reply(7, 1);
    for split in 1..server.len() {
        let mut m = inspector(raw.clone());
        let mut sent = Vec::new();
        for byte in find.iter().chain(&drop) {
            sent.extend_from_slice(&m.on_client(&[*byte]).forward);
            if sent.len() == find.len() {
                break;
            }
        }
        let mut to_client = m.on_upstream(&server[..split]).forward.to_vec();
        let action = m.on_client(&drop);
        assert!(action.reply_to_client.is_empty(), "inside a server message");
        to_client.extend_from_slice(&m.on_upstream(&server[split..]).forward);
        assert_eq!(&to_client[..server.len()], &server[..]);
        assert_eq!(le_i32(&to_client[server.len() + 8..]), Ok(7));
    }
}

#[test]
fn malformed_and_oversized_messages_close() {
    let small = ProtocolPolicy {
        mongodb_max_message_bytes: 1024,
        ..Default::default()
    };
    let mut oversized = inspector(small);
    assert!(oversized.on_client(&msg(1, 0, &vec![0; 2000])[..16]).close);
    let dup = command(&[("find", V::S("c")), ("$db", V::S("a")), ("$db", V::S("b"))]);
    let truncated = {
        let mut m = command(&[("find", V::S("c"))]);
        m[21] = 200;
        m
    };
    let unknown_flag = msg(1, 1 << 3, &doc(&[("ping", V::I(1))]));
    let deep = {
        let mut d = doc(&[]);
        for _ in 0..150 {
            let mut outer = vec![0; 4];
            push_element(&mut outer, DOCUMENT, "a", &d);
            outer.push(0);
            let len = outer.len() as i32;
            outer[..4].copy_from_slice(&len.to_le_bytes());
            d = outer;
        }
        msg(1, 0, &d)
    };
    for message in [dup, truncated, unknown_flag, deep] {
        assert!(
            inspector(ProtocolPolicy::default())
                .on_client(&message)
                .close
        );
    }
}
