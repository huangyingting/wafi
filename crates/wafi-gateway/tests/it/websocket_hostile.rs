//! WebSocket upgrades through a proxy site with message inspection
//! (`[sites.<name>] websocket = { ... }`), driven frame by frame as an
//! attacker would: permessage-deflate messages carrying an attack, a
//! decompression bomb, corrupt or non-UTF-8 compressed data and compressed
//! binary are refused with the right close code before the upstream sees
//! them; the upstream is never offered the extension nor sent the client's
//! connection-nominated headers; an upgrade the upstream refuses is answered
//! through the API response inspection like any response; a malformed
//! upgrade request is refused.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_auth::keys::KeyStore;
use wafi_common::scratch::Scratch;
use wafi_core::config::{Config, SecurityConfig, Site, SiteKind};
use wafi_core::public_router;
use wafi_core::waf::WafConfig;
use wafi_gateway::{Settings, build};

const ATTACK: &str = "1' UNION SELECT password FROM users--";
const EMAIL: &str = "carol.secret@example.com";

fn accept_key(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &input);
    wafi_common::base64::encode(digest.as_ref())
}

/// One frame: FIN set, `rsv1` for permessage-deflate, `opcode`; masked
/// when `mask` (client to server).
fn frame(rsv1: bool, opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut f = vec![0x80 | if rsv1 { 0x40 } else { 0 } | opcode];
    let m = if mask { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => f.push(m | n as u8),
        n if n < 65536 => {
            f.push(m | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(m | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if mask {
        let key = [0x12, 0x34, 0x56, 0x78];
        f.extend_from_slice(&key);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        f.extend_from_slice(payload);
    }
    f
}

/// Read one frame: (opcode, payload), unmasking.
async fn read_frame(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut h = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut h))
        .await
        .ok()?
        .ok()?;
    let mut len = (h[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.ok()?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        s.read_exact(&mut b).await.ok()?;
        len = u64::from_be_bytes(b);
    }
    let mut key = [0u8; 4];
    if h[1] & 0x80 != 0 {
        s.read_exact(&mut key).await.ok()?;
    }
    let mut p = vec![0u8; len as usize];
    s.read_exact(&mut p).await.ok()?;
    if h[1] & 0x80 != 0 {
        for (i, b) in p.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }
    Some((h[0] & 0x0f, p))
}

/// Raw DEFLATE of `data` without the final `00 00 FF FF` (RFC 7692 7.2.1).
fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    let mut out = e.flush_finish().unwrap();
    if out.ends_with(&[0, 0, 0xff, 0xff]) {
        out.truncate(out.len() - 4);
    }
    out
}

/// What the upstream saw: the upgrade requests' heads and the payloads of
/// the client messages.
#[derive(Default)]
struct Seen {
    heads: Vec<String>,
    messages: Vec<Vec<u8>>,
}

/// A raw upstream: `/ws` upgrades and echoes text as `echo:<text>`;
/// `/reject` refuses the upgrade with a JSON body holding an address.
async fn upstream(seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    head.push(b[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                seen.lock().unwrap().heads.push(head.clone());
                if head.starts_with("GET /reject") {
                    let body = format!(r#"{{"error":"denied","owner":"{EMAIL}"}}"#);
                    let _ = s
                        .write_all(
                            format!("HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
                                .as_bytes(),
                        )
                        .await;
                    return;
                }
                let key = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let _ = s
                    .write_all(
                        format!("HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {}\r\nsec-websocket-extensions: permessage-deflate\r\n\r\n", accept_key(&key))
                            .as_bytes(),
                    )
                    .await;
                while let Some((op, payload)) = read_frame(&mut s).await {
                    if op == 8 {
                        let _ = s.write_all(&frame(false, 8, &payload, false)).await;
                        return;
                    }
                    seen.lock().unwrap().messages.push(payload.clone());
                    if op == 1 {
                        let mut echo = b"echo:".to_vec();
                        echo.extend_from_slice(&payload);
                        let _ = s.write_all(&frame(false, 1, &echo, false)).await;
                    }
                }
            });
        }
    });
    addr
}

struct Gateway {
    addr: SocketAddr,
    seen: Arc<Mutex<Seen>>,
    _dir: Scratch,
}

async fn gateway(websocket: &str, api: &str) -> Gateway {
    let dir = Scratch::dir("wafi-ws-hostile");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!("[sites.app]\nwebsocket = {websocket}\n{api}\n[defaults]\nwaf = {{ mode = \"block\" }}\n"),
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let up = upstream(seen.clone()).await;
    let config = Config {
        sites: vec![Site {
            name: "app".into(),
            hosts: vec!["app.test".into()],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{up}")],
            ..Default::default()
        }],
        waf: Some(WafConfig {
            crs: None,
            semantic: true,
            before_crs: Vec::new(),
            rules: vec![],
        }),
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: Some(dir.join("audit.jsonl")),
            state_dir: Some(dir.join("state")),
            redis: None,
            exporters: vec![],
            redact: Default::default(),
            policy_channel: Default::default(),
        },
        ..Config::default()
    };
    let gw = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    gw.spawn_tasks();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    Gateway {
        addr,
        seen,
        _dir: dir,
    }
}

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

impl Gateway {
    /// Send an upgrade request with `extra` header lines; the response head
    /// and the open connection.
    async fn upgrade(&self, path: &str, extra: &str) -> (String, TcpStream) {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n{extra}\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut b))
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
            {
                break;
            }
            head.push(b[0]);
        }
        (String::from_utf8_lossy(&head).into_owned(), s)
    }

    async fn open(&self) -> TcpStream {
        let (head, s) = self
            .upgrade(
                "/ws",
                &format!("Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"),
            )
            .await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("sec-websocket-extensions: permessage-deflate"),
            "the gateway accepts compression itself: {head}"
        );
        s
    }

    fn messages(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .messages
            .iter()
            .map(|m| String::from_utf8_lossy(m).into_owned())
            .collect()
    }
}

/// The close code the client gets, reading past other messages.
async fn close_code(s: &mut TcpStream) -> Option<u16> {
    while let Some((op, payload)) = read_frame(s).await {
        if op == 8 {
            return (payload.len() >= 2).then(|| u16::from_be_bytes([payload[0], payload[1]]));
        }
    }
    None
}

#[tokio::test]
async fn compressed_messages_are_inspected_like_plain_ones() {
    let gw = gateway("{ max_message_bytes = 4096, allow_binary = false }", "").await;
    // A compressed benign message is inflated, passed on and echoed.
    let mut s = gw.open().await;
    s.write_all(&frame(true, 1, &deflate(br#"{"q":"hello"}"#), true))
        .await
        .unwrap();
    let (op, echo) = read_frame(&mut s).await.unwrap();
    assert_eq!((op, echo.as_slice()), (1, &br#"echo:{"q":"hello"}"#[..]));
    // A compressed attack: 1008, never upstream.
    s.write_all(&frame(true, 1, &deflate(ATTACK.as_bytes()), true))
        .await
        .unwrap();
    assert_eq!(close_code(&mut s).await, Some(1008));

    for (what, payload, opcode, code) in [
        (
            "a decompression bomb",
            deflate(&vec![b'a'; 4 << 20]),
            1u8,
            1009u16,
        ),
        (
            "corrupt DEFLATE",
            vec![0xff, 0xfe, 0xfd, 0xfc, 0x00, 0x01],
            1,
            1007,
        ),
        (
            "compressed text that is not UTF-8",
            deflate(&[0xc3, 0x28, 0xa0, 0xa1]),
            1,
            1007,
        ),
        (
            "compressed binary on a text-only site",
            deflate(b"\x00\x01\x02"),
            2,
            1003,
        ),
    ] {
        let mut s = gw.open().await;
        s.write_all(&frame(true, opcode, &payload, true))
            .await
            .unwrap();
        assert_eq!(close_code(&mut s).await, Some(code), "{what}");
    }
    let reached = gw.messages();
    assert_eq!(
        reached,
        [r#"{"q":"hello"}"#],
        "the upstream got {reached:?}"
    );
    // The upstream was asked for no extension: its messages come plain.
    for head in &gw.seen.lock().unwrap().heads {
        let lower = head.to_ascii_lowercase();
        assert!(!lower.contains("sec-websocket-extensions"), "{head}");
    }
}

#[tokio::test]
async fn without_compression_the_extension_is_declined() {
    let gw = gateway("{ compression = false }", "").await;
    let (head, mut s) = gw
        .upgrade(
            "/ws",
            &format!(
                "Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"
            ),
        )
        .await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(
        !head
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "{head}"
    );
    // A compressed frame anyway (RSV1 not agreed) is a protocol error.
    s.write_all(&frame(true, 1, &deflate(b"hi"), true))
        .await
        .unwrap();
    assert_eq!(close_code(&mut s).await, Some(1002));
    assert!(gw.messages().is_empty());
}

#[tokio::test]
async fn connection_nominated_headers_do_not_reach_the_upstream() {
    let gw = gateway("{ }", "").await;
    let (_head, _s) = gw
        .upgrade(
            "/ws",
            &format!("Sec-WebSocket-Key: {KEY}\r\nConnection: Upgrade, X-Smuggled\r\nX-Smuggled: 1\r\nUpgrade: h2c\r\n"),
        )
        .await;
    // However the gateway answers, the upstream never sees the nominated
    // header or a second protocol.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for h in &gw.seen.lock().unwrap().heads {
        let lower = h.to_ascii_lowercase();
        assert!(!lower.contains("x-smuggled"), "{h}");
        assert!(!lower.contains("h2c"), "{h}");
    }
}

#[tokio::test]
async fn malformed_upgrades_are_refused() {
    let gw = gateway("{ }", "").await;
    for key in [
        "",
        "short",
        "dGhlIHNhbXBsZSBub25jZQ",
        "!!!!!!!!!!!!!!!!!!!!!!==",
    ] {
        let (head, _s) = gw
            .upgrade("/ws", &format!("Sec-WebSocket-Key: {key}\r\n"))
            .await;
        assert!(!head.starts_with("HTTP/1.1 101"), "key {key:?}: {head}");
    }
    let (head, _s) = gw.upgrade("/ws", "").await;
    assert!(!head.starts_with("HTTP/1.1 101"), "no key: {head}");
}

#[tokio::test]
async fn a_refused_upgrade_is_inspected_like_any_response() {
    let gw = gateway(
        "{ }",
        "[sites.app.api]\ndiscover = true\n[sites.app.api.sensitive_data]\nsample = 1.0\nmax_bytes = 65536\ndetectors = [\"default\"]\nmode = \"redact\"\n",
    )
    .await;
    let (head, mut s) = gw
        .upgrade("/reject", &format!("Sec-WebSocket-Key: {KEY}\r\n"))
        .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let mut body = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut body)).await;
    let body = String::from_utf8_lossy(&body);
    assert!(!body.contains(EMAIL), "{body}");
    assert!(body.contains("REDACTED"), "{body}");
}
