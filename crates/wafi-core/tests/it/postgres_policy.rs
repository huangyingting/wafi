//! The PostgreSQL protocol policy (`[tcp.protocol_policy]` on a
//! `protocol = "postgres"` listener) against a client that tries to get
//! around it: the session startup (GSSENC and SSL negotiation, oversized
//! and old-protocol packets, startup parameters that turn the session's
//! protections off, a missing database), the simple-query protocol with
//! blocked statements in other spellings and session settings that change
//! how strings are read, and the extended-query protocol (Parse of a
//! blocked statement, over-long statement names, the fast-path function
//! call, frames whose fields do not parse). Each is refused before the
//! server sees it.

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

const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;

fn startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = ((4 + body.len()) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

fn request(code: u32) -> Vec<u8> {
    let mut out = 8u32.to_be_bytes().to_vec();
    out.extend_from_slice(&code.to_be_bytes());
    out
}

/// A frontend message: tag and payload.
fn msg(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((4 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn query(sql: &str) -> Vec<u8> {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    msg(b'Q', &p)
}

fn parse(name: &str, sql: &str) -> Vec<u8> {
    let mut p = name.as_bytes().to_vec();
    p.push(0);
    p.extend_from_slice(sql.as_bytes());
    p.push(0);
    p.extend_from_slice(&0u16.to_be_bytes());
    msg(b'P', &p)
}

async fn read_message(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    s.read_exact(&mut body).await.ok()?;
    Some((hdr[0], body))
}

/// The SQLSTATE of an ErrorResponse body.
fn sqlstate(body: &[u8]) -> String {
    body.split(|&b| b == 0)
        .find_map(|f| f.strip_prefix(b"C"))
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .unwrap_or_default()
}

/// A server that accepts any startup and answers every message, recording
/// the startup packets and the messages it gets.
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
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut rest = vec![0u8; (u32::from_be_bytes(len) as usize).saturating_sub(4)];
                if s.read_exact(&mut rest).await.is_err() {
                    return;
                }
                seen.lock().unwrap().push(rest);
                let ready = [b'Z', 0, 0, 0, 5, b'I'];
                let _ = s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).await;
                let _ = s.write_all(&ready).await;
                loop {
                    let mut hdr = [0u8; 5];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let n = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut p = vec![0u8; n.saturating_sub(4)];
                    if s.read_exact(&mut p).await.is_err() {
                        return;
                    }
                    let mut m = vec![hdr[0]];
                    m.extend_from_slice(&p);
                    seen.lock().unwrap().push(m);
                    let has = |w: &[u8]| p.windows(w.len()).any(|x| x == w);
                    let reply: Vec<u8> = match hdr[0] {
                        // A row too big for the gateway to inspect.
                        b'Q' if has(b"big_result") => [
                            &msg(b'D', &vec![b'x'; 2 * 1024 * 1024])[..],
                            &msg(b'C', b"SELECT 1\0"),
                            &ready,
                        ]
                        .concat(),
                        b'Q' => [&msg(b'C', b"SELECT 1\0")[..], &ready].concat(),
                        b'P' if has(b"refuse_me") => msg(b'E', b"SERROR\0C42601\0\0"),
                        b'P' => msg(b'1', b""),
                        b'B' => msg(b'2', b""),
                        b'E' => msg(b'C', b"SELECT 1\0"),
                        b'C' => msg(b'3', b""),
                        b'S' => ready.to_vec(),
                        b'X' => return,
                        _ => Vec::new(),
                    };
                    if !reply.is_empty() && s.write_all(&reply).await.is_err() {
                        return;
                    }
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
        "[tcp.protocol_policy]\nallowed_users = [\"app\"]\nallowed_databases = [\"appdb\"]\n\
         read_only = true\nblocked_commands = [\"DROP\"]\n",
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
         [[tcp]]\nname = \"pg\"\nlisten = \"{addr}\"\nprotocol = \"postgres\"\nupstreams = [\"{upstream}\"]\n\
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
    /// Send `bytes` on a new connection; the first answer (a message, a
    /// one-byte negotiation answer as a tag with no body, or none).
    async fn first_answer(&self, bytes: &[u8]) -> Option<(u8, Vec<u8>)> {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        s.write_all(bytes).await.ok()?;
        read_message(&mut s).await
    }

    async fn login(&self) -> TcpStream {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        s.write_all(&startup(&[("user", "app"), ("database", "appdb")]))
            .await
            .unwrap();
        assert_eq!(read_message(&mut s).await.map(|m| m.0), Some(b'R'));
        assert_eq!(read_message(&mut s).await.map(|m| m.0), Some(b'Z'));
        s
    }

    fn seen_text(&self) -> String {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|m| String::from_utf8_lossy(m).to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[tokio::test]
async fn startup_negotiation_and_packets() {
    let p = proxy().await;
    // GSSENC, then SSL, are each answered N once, then the startup goes on.
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    let mut one = [0u8; 1];
    s.write_all(&request(GSSENC_REQUEST)).await.unwrap();
    s.read_exact(&mut one).await.unwrap();
    assert_eq!(one, [b'N']);
    s.write_all(&request(SSL_REQUEST)).await.unwrap();
    s.read_exact(&mut one).await.unwrap();
    assert_eq!(one, [b'N']);
    s.write_all(&startup(&[("user", "app"), ("database", "appdb")]))
        .await
        .unwrap();
    assert_eq!(read_message(&mut s).await.map(|m| m.0), Some(b'R'));

    // A second SSLRequest is not a startup: refused.
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(&request(SSL_REQUEST)).await.unwrap();
    s.read_exact(&mut one).await.unwrap();
    s.write_all(&request(SSL_REQUEST)).await.unwrap();
    let r = read_message(&mut s).await;
    assert!(r.as_ref().is_none_or(|m| m.0 == b'E'), "{r:?}");

    for (what, packet, state) in [
        ("a length below 8", 4u32.to_be_bytes().repeat(2), "08P01"),
        (
            "a length past 16 KiB",
            {
                let mut b = 20_000u32.to_be_bytes().to_vec();
                b.extend_from_slice(&196_608u32.to_be_bytes());
                b
            },
            "08P01",
        ),
        (
            "protocol 2",
            {
                let mut b = 16u32.to_be_bytes().to_vec();
                b.extend_from_slice(&131_072u32.to_be_bytes());
                b.extend_from_slice(&[0u8; 8]);
                b
            },
            "0A000",
        ),
        (
            "a database outside the list",
            startup(&[("user", "app"), ("database", "secret")]),
            "3D000",
        ),
        (
            "no database (it defaults to the user name)",
            startup(&[("user", "app")]),
            "3D000",
        ),
        (
            "a user outside the list",
            startup(&[("user", "postgres"), ("database", "appdb")]),
            "28000",
        ),
        (
            "the last of two users counts",
            startup(&[("user", "app"), ("user", "postgres"), ("database", "appdb")]),
            "28000",
        ),
        (
            "replication",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("replication", "database"),
            ]),
            "42501",
        ),
        (
            "search_path",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("search_path", "evil"),
            ]),
            "42501",
        ),
        (
            "a GUC in another case",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("Default_Transaction_Read_Only", "off"),
            ]),
            "42501",
        ),
        (
            "options -c",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("options", "-c default_transaction_read_only=off"),
            ]),
            "42501",
        ),
        (
            "options --",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("options", "--role=admin"),
            ]),
            "42501",
        ),
        (
            "options with escaped spaces",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("options", "-c\\ search_path=evil"),
            ]),
            "42501",
        ),
        (
            "an unsafe client_encoding",
            startup(&[
                ("user", "app"),
                ("database", "appdb"),
                ("client_encoding", "SJIS"),
            ]),
            "42501",
        ),
    ] {
        let r = p.first_answer(&packet).await;
        let got = r.as_ref().filter(|m| m.0 == b'E').map(|m| sqlstate(&m.1));
        assert_eq!(got.as_deref(), Some(state), "{what}: {r:?}");
    }
    // Safe settings pass.
    let r = p
        .first_answer(&startup(&[
            ("user", "app"),
            ("database", "appdb"),
            ("client_encoding", "UTF-8"),
            ("application_name", "x"),
        ]))
        .await;
    assert_eq!(r.map(|m| m.0), Some(b'R'));
    // Only accepted startups reached the server.
    let text = p.seen_text();
    for word in [
        "SECRET",
        "POSTGRES",
        "REPLICATION",
        "SEARCH_PATH",
        "SJIS",
        "ROLE=ADMIN",
    ] {
        assert!(!text.contains(word), "{word} reached the server:\n{text}");
    }
}

#[tokio::test]
async fn blocked_statements_in_other_spellings_never_reach_the_server() {
    let p = proxy().await;
    let mut s = p.login().await;
    let mut wrong = Vec::new();
    for sql in [
        "drop table t",
        "/* x */ DROP TABLE t",
        "-- x\nDROP TABLE t",
        "SELECT 1; DROP TABLE t",
        "SELECT 1;DROP TABLE t",
        "INSERT INTO t VALUES (1)",
        "update t set a = 1",
        "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
        "COPY t FROM PROGRAM 'id'",
        "SET default_transaction_read_only = off",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        "SET client_encoding = 'SJIS'",
        "SET standard_conforming_strings = off",
        "SELECT set_config('default_transaction_read_only', 'off', false)",
        "DO $$ BEGIN EXECUTE 'DROP TABLE t'; END $$",
        "PREPARE p AS DELETE FROM t",
    ] {
        s.write_all(&query(sql)).await.unwrap();
        match read_message(&mut s).await {
            Some((b'E', _)) => {
                // ReadyForQuery follows an error.
                let z = read_message(&mut s).await;
                if z.as_ref().map(|m| m.0) != Some(b'Z') {
                    // The session may be closed instead: start another.
                    s = p.login().await;
                }
            }
            None => s = p.login().await,
            other => {
                wrong.push(format!("not refused: {sql:?} -> {other:?}"));
                let _ = read_message(&mut s).await;
            }
        }
    }
    // Allowed reads still work.
    s.write_all(&query("SELECT a FROM t")).await.unwrap();
    assert_eq!(read_message(&mut s).await.map(|m| m.0), Some(b'C'));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let text = p.seen_text();
    for word in [
        "DROP",
        "INSERT",
        "UPDATE",
        "DELETE",
        "PROGRAM",
        "READ WRITE",
        "SJIS",
        "SET_CONFIG",
    ] {
        assert!(!text.contains(word), "{word} reached the server:\n{text}");
    }
}

#[tokio::test]
async fn the_extended_protocol_is_held_to_the_same_rules() {
    let p = proxy().await;
    // A blocked statement in Parse.
    let mut s = p.login().await;
    s.write_all(&[parse("", "DROP TABLE t"), msg(b'S', b"")].concat())
        .await
        .unwrap();
    let first = read_message(&mut s).await;
    assert!(
        first.as_ref().is_none_or(|m| m.0 == b'E'),
        "Parse of DROP: {first:?}"
    );
    // A statement name past PostgreSQL's 63 bytes (which it would cut).
    let mut s = p.login().await;
    s.write_all(&[parse(&"n".repeat(64), "SELECT 1"), msg(b'S', b"")].concat())
        .await
        .unwrap();
    let r = read_message(&mut s).await;
    assert!(r.as_ref().is_none_or(|m| m.0 == b'E'), "long name: {r:?}");
    // The fast-path function call (any server function by OID).
    let mut s = p.login().await;
    let mut call = 2_934u32.to_be_bytes().to_vec();
    call.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    s.write_all(&msg(b'F', &call)).await.unwrap();
    let r = read_message(&mut s).await;
    assert!(
        r.as_ref().is_none_or(|m| m.0 == b'E'),
        "function call: {r:?}"
    );
    // Malformed Bind, Execute and Close frames (and their siblings) are
    // refused by the gateway, as a protocol violation, whatever the policy:
    // the server never sees them (#185).
    for p in [&p, &proxy_with("").await] {
        for (tag, payload) in [
            (b'B', &b"no-terminator"[..]),
            (b'B', b"p\0s\0\0\x01\0\x07\0\0"),
            (b'E', b"p\0"),
            (b'C', b"Z\0"),
            (b'C', b"Sname"),
            (b'D', b"Q\0"),
            (b'Q', b"SELECT 1\0DROP TABLE t\0"),
            (b'P', b"s\0SELECT 1\0"),
            (b'S', b"x"),
        ] {
            let mut s = p.login().await;
            s.write_all(&[msg(tag, payload), msg(b'S', b"")].concat())
                .await
                .unwrap();
            let r = read_message(&mut s).await;
            assert_eq!(
                r.as_ref().map(|m| (m.0, sqlstate(&m.1))),
                Some((b'E', "08P01".to_string())),
                "malformed {}: {r:?}",
                tag as char
            );
            assert!(read_message(&mut s).await.is_none(), "closed after it");
            let sent = [&[tag][..], payload].concat();
            assert!(
                !p.seen.lock().unwrap().contains(&sent),
                "the server never sees a malformed {}",
                tag as char
            );
        }
    }
    // An allowed statement goes through Parse/Bind/Execute/Sync.
    let mut s = p.login().await;
    let mut bind = b"\0\0".to_vec();
    bind.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mut exec = b"\0".to_vec();
    exec.extend_from_slice(&0u32.to_be_bytes());
    s.write_all(
        &[
            parse("", "SELECT a FROM t"),
            msg(b'B', &bind),
            msg(b'E', &exec),
            msg(b'S', b""),
        ]
        .concat(),
    )
    .await
    .unwrap();
    let tags: Vec<u8> = [
        read_message(&mut s).await,
        read_message(&mut s).await,
        read_message(&mut s).await,
        read_message(&mut s).await,
    ]
    .into_iter()
    .flatten()
    .map(|m| m.0)
    .collect();
    assert_eq!(tags, [b'1', b'2', b'C', b'Z']);
    let text = p.seen_text();
    assert!(!text.contains("DROP"), "{text}");
    assert!(
        !text.lines().any(|l| l.starts_with('F')),
        "a function call reached the server"
    );
}

fn bind(portal: &str, statement: &str) -> Vec<u8> {
    let mut p = [portal.as_bytes(), b"\0", statement.as_bytes(), b"\0"].concat();
    p.extend_from_slice(&[0; 6]);
    msg(b'B', &p)
}

fn execute(portal: &str) -> Vec<u8> {
    let mut p = [portal.as_bytes(), b"\0"].concat();
    p.extend_from_slice(&0u32.to_be_bytes());
    msg(b'E', &p)
}

fn close(kind: u8, name: &str) -> Vec<u8> {
    msg(b'C', &[&[kind][..], name.as_bytes(), b"\0"].concat())
}

fn sync() -> Vec<u8> {
    msg(b'S', b"")
}

const SET: &str = "SET search_path TO other";

/// Send `bytes` and read to the ReadyForQuery that answers its Sync.
async fn round(s: &mut TcpStream, bytes: &[Vec<u8>]) -> Vec<u8> {
    s.write_all(&bytes.concat()).await.unwrap();
    let mut tags = Vec::new();
    while tags.last() != Some(&b'Z') {
        tags.push(read_message(s).await.expect("an answer").0);
    }
    tags
}

/// Whether a query pipelined behind `run` (an Execute and its Sync) is
/// refused: it is while what ran may have changed how the session reads SQL.
async fn held(s: &mut TcpStream, run: &[Vec<u8>]) -> bool {
    let mut bytes = run.concat();
    bytes.extend(query("SELECT 1"));
    s.write_all(&bytes).await.unwrap();
    let mut ready = 0;
    while ready < 2 {
        match read_message(s).await {
            Some((b'E', body)) => {
                assert_eq!(sqlstate(&body), "42501");
                return true;
            }
            Some((tag, _)) => ready += u32::from(tag == b'Z'),
            // Closed by the refusal before its error was read.
            None => return true,
        }
    }
    false
}

#[tokio::test]
async fn statements_that_change_the_session_are_tracked_until_the_server_drops_them() {
    let p = proxy_with("[tcp.protocol_policy]\nblocked_commands = [\"DROP\"]\n").await;
    let run = |statement| [bind("", statement), execute(""), sync()];

    // Unnamed statement: held while it changes the session.
    let mut s = p.login().await;
    round(&mut s, &[parse("", SET), sync()]).await;
    assert!(held(&mut s, &run("")).await);
    // Overwritten, and the server said so: no longer held.
    let mut s = p.login().await;
    round(&mut s, &[parse("", SET), sync()]).await;
    round(&mut s, &[parse("", "SELECT 2"), sync()]).await;
    assert!(!held(&mut s, &run("")).await);
    // The server refused the overwrite: the old statement is still there.
    let mut s = p.login().await;
    round(&mut s, &[parse("", SET), sync()]).await;
    let tags = round(&mut s, &[parse("", "SELECT refuse_me"), sync()]).await;
    assert_eq!(tags, b"EZ");
    assert!(held(&mut s, &run("")).await);

    // A named statement, until it is closed.
    let mut s = p.login().await;
    round(&mut s, &[parse("s1", SET), sync()]).await;
    assert!(held(&mut s, &run("s1")).await);
    let mut s = p.login().await;
    round(&mut s, &[parse("s1", SET), sync()]).await;
    round(&mut s, &[close(b'S', "s1"), sync()]).await;
    assert!(!held(&mut s, &run("s1")).await);

    // A portal bound to it, until it is rebound or closed.
    let rerun = [execute(""), sync()];
    let mut s = p.login().await;
    round(&mut s, &[parse("s1", SET), bind("", "s1"), sync()]).await;
    assert!(held(&mut s, &rerun).await);
    let mut s = p.login().await;
    round(&mut s, &[parse("s1", SET), bind("", "s1"), sync()]).await;
    round(&mut s, &[bind("", "plain"), sync()]).await;
    assert!(!held(&mut s, &rerun).await);
    let mut s = p.login().await;
    round(&mut s, &[parse("s1", SET), bind("c1", "s1"), sync()]).await;
    assert!(held(&mut s, &[execute("c1"), sync()]).await);
    let mut s = p.login().await;
    round(&mut s, &[parse("s1", SET), bind("c1", "s1"), sync()]).await;
    round(&mut s, &[close(b'P', "c1"), sync()]).await;
    assert!(!held(&mut s, &[execute("c1"), sync()]).await);
}

#[tokio::test]
async fn a_result_too_big_to_inspect_does_not_lose_the_servers_framing() {
    let p = proxy_with("[tcp.protocol_policy]\nblocked_commands = [\"DROP\"]\n").await;
    let mut s = p.login().await;
    let tags = round(&mut s, &[query("SELECT big_result")]).await;
    assert_eq!(tags, b"DCZ");
    // A session change holds the pipeline until its ReadyForQuery is seen:
    // the next query passes only if the gateway still finds it.
    round(&mut s, &[query(SET)]).await;
    assert_eq!(round(&mut s, &[query("SELECT 1")]).await, b"CZ");
}
