//! The MySQL protocol policy (`[tcp.protocol_policy]` on a `protocol =
//! "mysql"` listener) against a client that tries to get around it: an
//! unsafe multibyte character set (whose bytes can hide a quote from the
//! SQL checks), a native TLS upgrade the gateway could not inspect, a
//! database outside the allowed list by handshake, COM_INIT_DB or USE, a
//! command pipelined before authentication completes, administrative
//! opcodes, and blocked statements in other spellings or behind prepared
//! statements. Each is refused with a MySQL error packet and never reaches
//! the server.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::Gateway;
use wafi_core::tcp;

const PROTOCOL_41: u32 = 0x0200;
const SECURE_CONNECTION: u32 = 0x8000;
const CONNECT_WITH_DB: u32 = 0x0008;
const SSL: u32 = 0x0800;
const UTF8MB4: u8 = 45;
const GBK: u8 = 28;

fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = vec![
        (n & 0xff) as u8,
        ((n >> 8) & 0xff) as u8,
        ((n >> 16) & 0xff) as u8,
        seq,
    ];
    out.extend_from_slice(payload);
    out
}

fn handshake(flags: u32, charset: u8, user: &str, db: Option<&str>) -> Vec<u8> {
    let flags = flags | if db.is_some() { CONNECT_WITH_DB } else { 0 };
    let mut p = Vec::new();
    p.extend_from_slice(&flags.to_le_bytes());
    p.extend_from_slice(&16_777_216u32.to_le_bytes());
    p.push(charset);
    p.extend_from_slice(&[0u8; 23]);
    p.extend_from_slice(user.as_bytes());
    p.push(0);
    p.push(0); // no auth data
    if let Some(db) = db {
        p.extend_from_slice(db.as_bytes());
        p.push(0);
    }
    packet(1, &p)
}

async fn read_packet(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.ok()?;
    Some((hdr[3], body))
}

fn error_code(body: &[u8]) -> Option<u16> {
    (body.first() == Some(&0xff)).then(|| u16::from_le_bytes([body[1], body[2]]))
}

/// A MySQL server that greets, accepts any login, answers OK to every
/// command, and records each command packet's payload.
async fn server(seen: Arc<Mutex<Vec<Vec<u8>>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                if s.write_all(&packet(0, b"\x0a8.0.36-mock\0")).await.is_err() {
                    return;
                }
                if read_packet(&mut s).await.is_none() {
                    return;
                }
                let _ = s.write_all(&packet(2, &[0x00, 0, 0, 2, 0, 0, 0])).await;
                while let Some((seq, p)) = read_packet(&mut s).await {
                    seen.lock().unwrap().push(p);
                    let _ = s
                        .write_all(&packet(seq.wrapping_add(1), &[0x00, 0, 0, 2, 0, 0, 0]))
                        .await;
                }
            });
        }
    });
    addr
}

struct Proxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    _stop: watch::Sender<bool>,
}

async fn proxy() -> Proxy {
    proxy_with(
        "[tcp.protocol_policy]\nallowed_users = [\"svc\"]\nallowed_databases = [\"orders\"]\n\
         blocked_commands = [\"DROP\", \"TRUNCATE\", \"SHUTDOWN\", \"KILL\"]\n",
    )
    .await
}

/// A listener with `policy` (a `[tcp.protocol_policy]` table, or nothing).
async fn proxy_with(policy: &str) -> Proxy {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = server(seen.clone()).await;
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let text = format!(
        "listen = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\nadmin_token_file = \"/dev/null\"\n\
         [[tcp]]\nname = \"mysql\"\nlisten = \"{addr}\"\nprotocol = \"mysql\"\nupstreams = [\"{upstream}\"]\n\
         {policy}"
    );
    let config: Config = toml::from_str(&text).unwrap();
    config.validate().unwrap();
    let tcp_cfg = config.tcp[0].clone();
    let app = App::new(config, "t".into()).unwrap();
    let gw = Gateway::new(app, Vec::new()).unwrap();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(tcp::serve(gw, tcp_cfg, std_listener, None, stop_rx));
    Proxy {
        addr,
        seen,
        _stop: stop,
    }
}

impl Proxy {
    /// A client past the greeting that sent `hello`; what came back.
    async fn connect(&self, hello: &[u8]) -> (TcpStream, Option<Vec<u8>>) {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        read_packet(&mut s).await.expect("greeting");
        s.write_all(hello).await.unwrap();
        let reply = read_packet(&mut s).await.map(|(_, b)| b);
        (s, reply)
    }

    /// A logged-in client (svc, orders).
    async fn login(&self) -> TcpStream {
        let (s, reply) = self
            .connect(&handshake(
                PROTOCOL_41 | SECURE_CONNECTION,
                UTF8MB4,
                "svc",
                Some("orders"),
            ))
            .await;
        assert_eq!(
            reply.as_deref().and_then(|b| b.first()),
            Some(&0x00),
            "login refused"
        );
        s
    }

    fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

async fn command(s: &mut TcpStream, opcode: u8, arg: &[u8]) -> Option<Vec<u8>> {
    let mut p = vec![opcode];
    p.extend_from_slice(arg);
    s.write_all(&packet(0, &p)).await.ok()?;
    read_packet(s).await.map(|(_, b)| b)
}

#[tokio::test]
async fn handshakes_that_evade_inspection_are_refused() {
    let p = proxy().await;
    let ok_flags = PROTOCOL_41 | SECURE_CONNECTION;
    for (what, hello, code) in [
        (
            "an unsafe client character set (GBK)",
            handshake(ok_flags, GBK, "svc", Some("orders")),
            1115,
        ),
        (
            "an unsafe client character set (SJIS)",
            handshake(ok_flags, 13, "svc", Some("orders")),
            1115,
        ),
        (
            "a database outside the list",
            handshake(ok_flags, UTF8MB4, "svc", Some("secrets")),
            1044,
        ),
        (
            "a user outside the list",
            handshake(ok_flags, UTF8MB4, "root", Some("orders")),
            1045,
        ),
        (
            "no PROTOCOL_41",
            handshake(SECURE_CONNECTION, UTF8MB4, "svc", Some("orders")),
            1045,
        ),
        (
            "a native TLS upgrade (SSLRequest)",
            {
                let mut p = Vec::new();
                p.extend_from_slice(&(ok_flags | SSL).to_le_bytes());
                p.extend_from_slice(&16_777_216u32.to_le_bytes());
                p.push(UTF8MB4);
                p.extend_from_slice(&[0u8; 23]);
                packet(1, &p)
            },
            1045,
        ),
    ] {
        let (mut s, reply) = p.connect(&hello).await;
        assert_eq!(
            reply.as_deref().and_then(error_code),
            Some(code),
            "{what}: {reply:?}"
        );
        // The session is over.
        assert!(read_packet(&mut s).await.is_none(), "{what}: still open");
    }
    // A command pipelined behind the login, before the server answered it,
    // is not let through unchecked.
    let mut hello = handshake(ok_flags, UTF8MB4, "svc", Some("orders"));
    let mut drop = vec![0x03];
    drop.extend_from_slice(b"DROP TABLE orders");
    hello.extend_from_slice(&packet(0, &drop));
    let (_s, _) = p.connect(&hello).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        p.seen().iter().all(|c| !c.windows(4).any(|w| w == b"DROP")),
        "{:?}",
        p.seen()
    );
}

#[tokio::test]
async fn databases_outside_the_list_cannot_be_switched_to() {
    let p = proxy().await;
    let mut s = p.login().await;
    assert_eq!(
        command(&mut s, 0x02, b"orders")
            .await
            .as_deref()
            .and_then(|b| b.first()),
        Some(&0x00)
    );
    let reply = command(&mut s, 0x02, b"secrets").await;
    assert!(
        reply.as_deref().and_then(error_code).is_some(),
        "COM_INIT_DB secrets: {reply:?}"
    );
    for sql in [
        "USE secrets",
        "use `secrets`",
        "USE/**/secrets",
        "  USE secrets;",
    ] {
        let reply = command(&mut s, 0x03, sql.as_bytes()).await;
        assert!(
            reply.as_deref().and_then(error_code).is_some(),
            "{sql}: {reply:?}"
        );
    }
    let seen = p.seen();
    assert!(
        seen.iter()
            .all(|c| !String::from_utf8_lossy(c).contains("secrets")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn blocked_statements_in_other_spellings_never_reach_the_server() {
    let p = proxy().await;
    let mut s = p.login().await;
    let mut refused = Vec::new();
    for sql in [
        "drop table orders",
        "  \n\tDROP TABLE orders",
        "/* hi */ DROP TABLE orders",
        "-- hi\nDROP TABLE orders",
        "# hi\nDROP TABLE orders",
        "/*!50000 DROP TABLE orders */",
        "/*!DROP TABLE orders*/",
        "SELECT 1; DROP TABLE orders",
        "SELECT 1;DROP TABLE orders",
        "(DROP TABLE orders)",
        "TRUNCATE orders",
        "PREPARE s FROM 'DROP TABLE orders'",
        "SET NAMES gbk",
        "SET character_set_client = sjis",
        "SET sql_mode = 'NO_BACKSLASH_ESCAPES'",
    ] {
        let reply = command(&mut s, 0x03, sql.as_bytes()).await;
        if reply.as_deref().and_then(error_code).is_none() {
            refused.push(format!("not refused: {sql:?} -> {reply:?}"));
        }
    }
    // A prepared statement (COM_STMT_PREPARE) of a blocked command.
    let reply = command(&mut s, 0x16, b"DROP TABLE orders").await;
    if reply.as_deref().and_then(error_code).is_none() {
        refused.push(format!("not refused: COM_STMT_PREPARE DROP -> {reply:?}"));
    }
    // Administrative opcodes for blocked verbs.
    for (name, opcode, arg) in [
        ("COM_SHUTDOWN", 0x08u8, &[0u8][..]),
        ("COM_PROCESS_KILL", 0x0c, &1u32.to_le_bytes()[..]),
    ] {
        let reply = command(&mut s, opcode, arg).await;
        if reply.as_deref().and_then(error_code).is_none() {
            refused.push(format!("not refused: {name} -> {reply:?}"));
        }
    }
    // The session still serves allowed statements afterwards.
    assert_eq!(
        command(&mut s, 0x03, b"SELECT id FROM orders")
            .await
            .as_deref()
            .and_then(|b| b.first()),
        Some(&0x00)
    );
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    let seen = p.seen();
    for c in &seen {
        let text = String::from_utf8_lossy(c).to_ascii_uppercase();
        assert!(
            !text.contains("DROP")
                && !text.contains("TRUNCATE")
                && !text.contains("GBK")
                && !text.contains("SJIS"),
            "reached the server: {text:?}"
        );
        assert!(
            !matches!(c.first(), Some(0x08 | 0x0c)),
            "admin opcode reached the server: {c:?}"
        );
    }
}

/// A command packet whose fields do not parse (a statement ID cut short, a
/// ping with bytes after it, an empty packet) is refused by the gateway
/// with ER_MALFORMED_PACKET and the connection closed, whatever the
/// policy: the server never sees it (#185).
#[tokio::test]
async fn malformed_command_packets_are_refused_by_the_gateway() {
    for p in [proxy().await, proxy_with("").await] {
        for (name, payload) in [
            (
                "COM_STMT_CLOSE without its statement ID",
                &b"\x19\x01\0"[..],
            ),
            ("COM_STMT_RESET with bytes after it", b"\x1a\x01\0\0\0\0"),
            ("COM_STMT_FETCH without its row count", b"\x1c\x01\0\0\0"),
            ("COM_STMT_EXECUTE cut short", b"\x17\x01\0\0\0\0"),
            ("COM_STMT_SEND_LONG_DATA cut short", b"\x18\x01\0"),
            ("COM_SET_OPTION of no option", b"\x1b\x07\0"),
            ("COM_PING with bytes after it", b"\x0e\x00"),
            ("an empty command", b""),
        ] {
            let mut s = p.login().await;
            s.write_all(&packet(0, payload)).await.unwrap();
            let reply = read_packet(&mut s).await.map(|(_, b)| b);
            assert_eq!(
                reply.as_deref().and_then(error_code),
                Some(1835),
                "{name}: {reply:?}"
            );
            assert!(
                read_packet(&mut s).await.is_none(),
                "{name}: closed after it"
            );
            assert!(
                !p.seen().contains(&payload.to_vec()),
                "{name} reached the server"
            );
        }
        // Well-formed, they pass.
        let mut s = p.login().await;
        assert_eq!(
            command(&mut s, 0x0e, b"")
                .await
                .as_deref()
                .and_then(|b| b.first()),
            Some(&0x00)
        );
    }
}
