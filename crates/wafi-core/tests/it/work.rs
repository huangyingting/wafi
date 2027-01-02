//! The layer-4 inspectors' work stays linear in the bytes they read, however
//! the reads are cut (`wafi_common::work`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use wafi_common::work::{CountingAllocator, assert_linear};
use wafi_core::config::{ProtocolPolicy, TcpProtocol};
use wafi_core::l4_protocols::{
    CompiledProtocolPolicy, PreConnectOutcome, ProtocolInspector, ProtocolMetrics, pre_connect,
};
use wafi_core::metrics::Metrics;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// The smaller input of each shape; the larger is 16 times this, under the
/// inspectors' 1 MiB message limit.
const N: usize = 60 * 1024;
/// A small read, so that work repeated per read shows.
const PIECE: usize = 64;

fn policy(protocol: TcpProtocol) -> Arc<CompiledProtocolPolicy> {
    let mut raw = ProtocolPolicy {
        blocked_commands: vec!["FLUSHALL".into(), "DROP".into()],
        ..ProtocolPolicy::default()
    };
    if protocol == TcpProtocol::Mqtt {
        raw.mqtt_publish_topics = vec!["a/#".into()];
    }
    CompiledProtocolPolicy::compile("work", protocol, &raw)
}

/// A new inspector, as the pre-connect stage makes it from `hello`.
fn open(protocol: TcpProtocol, hello: &[u8]) -> Box<dyn ProtocolInspector> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut client, mut gateway) = tokio::io::duplex(64 * 1024);
        client.write_all(hello).await.unwrap();
        let outcome = pre_connect(
            &mut gateway,
            SocketAddr::from(([192, 0, 2, 1], 40000)),
            policy(protocol),
            ProtocolMetrics::from_metrics(&Metrics::new()),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        match outcome {
            PreConnectOutcome::Continue { inspector, .. } => inspector,
            PreConnectOutcome::Blocked(reason) => panic!("refused: {reason}"),
            PreConnectOutcome::Gone => panic!("the client is gone"),
        }
    })
}

#[derive(Clone, Copy)]
enum Side {
    Client,
    Server,
}

/// `data` from `side` through `inspector` in reads of `piece` bytes; nothing
/// may be refused, or what follows would not be measured.
fn send(inspector: &mut dyn ProtocolInspector, side: Side, data: &[u8], piece: usize) {
    for part in data.chunks(piece) {
        let action = match side {
            Side::Client => inspector.on_client(part),
            Side::Server => inspector.on_upstream(part),
        };
        assert!(
            !action.close && action.reply_to_client.is_empty(),
            "refused: {:?}",
            String::from_utf8_lossy(&action.reply_to_client)
        );
        std::hint::black_box(action.forward);
    }
}

/// [`assert_linear`] of one protocol's `side`, after the exchange `before`.
fn linear(
    what: &str,
    protocol: TcpProtocol,
    hello: &[u8],
    before: &[(Side, Vec<u8>)],
    side: Side,
    input: impl Fn(usize) -> Vec<u8>,
) {
    assert_linear(what, N, PIECE, input, |data, piece| {
        let mut inspector = open(protocol, hello);
        for (side, bytes) in before {
            send(&mut *inspector, *side, bytes, usize::MAX);
        }
        send(&mut *inspector, side, data, piece);
    });
}

/// `unit(i)` repeated until there are `n` bytes.
fn repeat(n: usize, unit: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0.. {
        if out.len() >= n {
            break;
        }
        out.extend(unit(i));
    }
    out
}

fn resp(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend(format!("${}\r\n", arg.len()).bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[test]
fn redis_client() {
    let redis = |what, input: fn(usize) -> Vec<u8>| {
        linear(what, TcpProtocol::Redis, b"", &[], Side::Client, input);
    };
    // Large values: the proxy bounds the commands awaiting a reply.
    redis("Redis pipelined commands", |n| {
        repeat(n, |_| resp(&[b"SET", b"key:0001", &[b'v'; 1024]]))
    });
    redis("a Redis bulk argument", |n| {
        resp(&[b"SET", b"k", &vec![b'v'; n]])
    });
    redis("a Redis command of many arguments", |n| {
        let mut args: Vec<&[u8]> = vec![b"DEL"];
        args.resize(n / 16, b"key:000001");
        resp(&args)
    });
    redis("a Redis inline command", |n| {
        [b"ECHO ".as_slice(), &vec![b'a'; n], b"\r\n"].concat()
    });
}

#[test]
fn redis_server() {
    let asked = [(Side::Client, resp(&[b"GET", b"k"]))];
    let redis = |what, input: fn(usize) -> Vec<u8>| {
        linear(what, TcpProtocol::Redis, b"", &asked, Side::Server, input);
    };
    redis("a Redis status line", |n| {
        [b"+".as_slice(), &vec![b'a'; n], b"\r\n"].concat()
    });
    redis("a Redis bulk reply", |n| {
        [
            format!("${n}\r\n").as_bytes(),
            &vec![b'a'; n],
            b"\r\n".as_slice(),
        ]
        .concat()
    });
    redis("a Redis array reply", |n| {
        let count = n / 10;
        let mut out = format!("*{count}\r\n").into_bytes();
        out.extend(b"$4\r\nabcd\r\n".repeat(count));
        out
    });
    redis("Redis replies", |n| b"+OK\r\n".repeat(n / 5));
}

/// A PostgreSQL message of `kind` with `body`.
fn pg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((4 + body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_startup() -> Vec<u8> {
    let params = b"user\0app\0database\0shop\0\0";
    let mut out = (8 + params.len() as u32).to_be_bytes().to_vec();
    out.extend(196_608u32.to_be_bytes());
    out.extend_from_slice(params);
    out
}

#[test]
fn postgres() {
    let ready = [(Side::Server, [pg(b'R', &[0; 4]), pg(b'Z', b"I")].concat())];
    let hello = pg_startup();
    let check = |what, side, input: fn(usize) -> Vec<u8>| {
        linear(what, TcpProtocol::Postgres, &hello, &ready, side, input);
    };
    check("a PostgreSQL query", Side::Client, |n| {
        let sql = format!("SELECT '{}'\0", "a".repeat(n));
        pg(b'Q', sql.as_bytes())
    });
    // Long statements: the proxy bounds the Parse frames awaiting an answer.
    check("PostgreSQL parsed statements", Side::Client, |n| {
        let parse = format!("\0SELECT '{}'\0\0\0", "a".repeat(256));
        repeat(n, |_| pg(b'P', parse.as_bytes()))
    });
    check("PostgreSQL copy data", Side::Client, |n| {
        repeat(n, |_| pg(b'd', b"0123456789\n"))
    });
    check("a PostgreSQL row", Side::Server, |n| {
        pg(b'D', &vec![b'a'; n])
    });
    check("PostgreSQL rows", Side::Server, |n| {
        repeat(n, |_| pg(b'D', b"\0\x01\0\0\0\x03abc"))
    });
}

fn mysql_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() as u32).to_le_bytes();
    let mut out = vec![len[0], len[1], len[2], seq];
    out.extend_from_slice(payload);
    out
}

/// A greeting, a login of `app` on `shop`, and the server's OK.
fn mysql_login() -> Vec<(Side, Vec<u8>)> {
    let mut greeting = b"\x0a8.0.36\0\x01\0\0\0aaaaaaaa\0".to_vec();
    greeting.extend(0xf7ffu16.to_le_bytes());
    greeting.extend([45, 2, 0]);
    greeting.extend(0x81ffu16.to_le_bytes());
    greeting.push(21);
    greeting.extend([0; 10]);
    greeting.extend_from_slice(b"bbbbbbbbbbbb\0mysql_native_password\0");
    // CONNECT_WITH_DB | PROTOCOL_41 | SECURE_CONNECTION
    let mut response = 0x0000_8209u32.to_le_bytes().to_vec();
    response.extend([0, 0, 0, 1, 45]);
    response.extend([0; 23]);
    response.extend_from_slice(b"app\0\x14aaaaaaaaaaaaaaaaaaaashop\0");
    vec![
        (Side::Server, mysql_packet(0, &greeting)),
        (Side::Client, mysql_packet(1, &response)),
        (Side::Server, mysql_packet(2, &[0, 0, 0, 2, 0, 0, 0])),
    ]
}

#[test]
fn mysql() {
    let login = mysql_login();
    linear(
        "a MySQL query",
        TcpProtocol::Mysql,
        b"",
        &login,
        Side::Client,
        |n| mysql_packet(0, format!("\x03SELECT '{}'", "a".repeat(n)).as_bytes()),
    );
    let mut asked = mysql_login();
    asked.push((Side::Client, mysql_packet(0, b"\x03SELECT * FROM t")));
    linear(
        "MySQL result rows",
        TcpProtocol::Mysql,
        b"",
        &asked,
        Side::Server,
        |n| {
            // The column count, one column, then rows.
            let mut out = mysql_packet(1, &[1]);
            out.extend(mysql_packet(
                2,
                b"\x03def\0\0\0\x01c\0\x0c\x2d\0\x10\0\0\0\xfd\0\0\0\0\0",
            ));
            out.extend(mysql_packet(3, &[0xfe, 0, 0, 2, 0]));
            out.extend(repeat(n, |i| mysql_packet((4 + i) as u8, b"\x03abc")));
            out
        },
    );
}

/// An MQTT control packet.
fn mqtt_packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    let mut len = body.len();
    loop {
        let byte = (len % 128) as u8;
        len /= 128;
        out.push(if len > 0 { byte | 0x80 } else { byte });
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

#[test]
fn mqtt() {
    let connected = [
        (
            Side::Client,
            mqtt_packet(0x10, b"\0\x04MQTT\x04\x02\0\x3c\0\x01c"),
        ),
        (Side::Server, mqtt_packet(0x20, &[0, 0])),
    ];
    for (side, who) in [(Side::Client, "client"), (Side::Server, "server")] {
        linear(
            &format!("MQTT publishes from the {who}"),
            TcpProtocol::Mqtt,
            b"",
            &connected,
            side,
            |n| repeat(n, |_| mqtt_packet(0x30, b"\0\x03a/bpayload")),
        );
        linear(
            &format!("a large MQTT publish from the {who}"),
            TcpProtocol::Mqtt,
            b"",
            &connected,
            side,
            |n| mqtt_packet(0x30, &[b"\0\x03a/b".as_slice(), &vec![b'p'; n]].concat()),
        );
    }
}

fn bson(elements: &[u8]) -> Vec<u8> {
    let mut out = (5 + elements.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(elements);
    out.push(0);
    out
}

fn bson_string(name: &str, value: &str) -> Vec<u8> {
    let mut out = vec![2];
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend((value.len() as u32 + 1).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    out.push(0);
    out
}

fn op_msg(request: u32, response_to: u32, document: &[u8]) -> Vec<u8> {
    let mut out = (21 + document.len() as u32).to_le_bytes().to_vec();
    for word in [request, response_to, 2013, 0] {
        out.extend(word.to_le_bytes());
    }
    out.push(0);
    out.extend_from_slice(document);
    out
}

#[test]
fn mongodb() {
    let command = |value: &str| {
        bson(
            &[
                bson_string("find", "c"),
                bson_string("comment", value),
                bson_string("$db", "shop"),
            ]
            .concat(),
        )
    };
    linear(
        "a MongoDB command",
        TcpProtocol::Mongodb,
        b"",
        &[],
        Side::Client,
        |n| op_msg(1, 0, &command(&"a".repeat(n))),
    );
    linear(
        "MongoDB commands",
        TcpProtocol::Mongodb,
        b"",
        &[],
        Side::Client,
        |n| repeat(n, |i| op_msg(i as u32, 0, &command("a"))),
    );
    linear(
        "a MongoDB reply",
        TcpProtocol::Mongodb,
        b"",
        &[],
        Side::Server,
        |n| op_msg(2, 1, &bson(&bson_string("data", &"a".repeat(n)))),
    );
}
