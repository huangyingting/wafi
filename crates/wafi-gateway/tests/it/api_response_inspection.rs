//! API response inspection (`[sites.<name>.api.sensitive_data]`) against an
//! upstream that does not play along: responses too large to inspect (by
//! `Content-Length` or as they stream), compressed despite the gateway
//! asking for identity, corrupt compression, malformed JSON, other
//! encodings and JSON media types, and bodies cut short. In `redact` and
//! `block` mode personal data never reaches the client: what cannot be
//! inspected is refused (502/503), never passed on unread. In `detect` mode
//! the response passes unchanged.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_auth::keys::KeyStore;
use wafi_common::scratch::Scratch;
use wafi_core::config::{Config, SecurityConfig, Site, SiteKind};
use wafi_core::public_router;
use wafi_gateway::{Settings, build};

const EMAIL: &str = "bob.builder@example.com";
const MAX_BYTES: usize = 4096;

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn gunzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(data), &mut out).ok()?;
    Some(out)
}

fn json_with_email(padding: usize) -> String {
    format!(
        r#"{{"data":[{{"id":1,"email":"{EMAIL}","note":"{}"}}]}}"#,
        "x".repeat(padding)
    )
}

/// What the upstream sends for a path: raw bytes after the request, then
/// it closes the connection.
fn scripted(path: &str) -> Vec<u8> {
    let head = |ct: &str, extra: &str, len: usize| {
        format!("HTTP/1.1 200 OK\r\ncontent-type: {ct}\r\n{extra}content-length: {len}\r\nconnection: close\r\n\r\n")
            .into_bytes()
    };
    let with = |mut h: Vec<u8>, body: &[u8]| {
        h.extend_from_slice(body);
        h
    };
    match path {
        "/small" => {
            let b = json_with_email(10);
            with(head("application/json", "", b.len()), b.as_bytes())
        }
        "/big" => {
            let b = json_with_email(MAX_BYTES * 2);
            with(head("application/json", "", b.len()), b.as_bytes())
        }
        "/big-chunked" => {
            let b = json_with_email(MAX_BYTES * 2);
            let mut out = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
            for piece in b.as_bytes().chunks(1000) {
                out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                out.extend_from_slice(piece);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        }
        "/gzip" => {
            let b = gzip(json_with_email(10).as_bytes());
            with(
                head("application/json", "content-encoding: gzip\r\n", b.len()),
                &b,
            )
        }
        "/gzip-bomb" => {
            // Small on the wire, far beyond the inspection limit inflated.
            let b = gzip(json_with_email(MAX_BYTES * 64).as_bytes());
            with(
                head("application/json", "content-encoding: gzip\r\n", b.len()),
                &b,
            )
        }
        "/bad-gzip" => {
            let mut b = vec![0x1f, 0x8b, 0x08, 0x00];
            b.extend_from_slice(format!("garbage {EMAIL}").as_bytes());
            with(
                head("application/json", "content-encoding: gzip\r\n", b.len()),
                &b,
            )
        }
        "/unknown-coding" => {
            let b = json_with_email(10);
            with(
                head(
                    "application/json",
                    "content-encoding: x-custom\r\n",
                    b.len(),
                ),
                b.as_bytes(),
            )
        }
        "/malformed" => {
            let b = format!(r#"{{"data":[{{"email":"{EMAIL}" "#);
            with(head("application/json", "", b.len()), b.as_bytes())
        }
        "/utf16" => {
            let mut b = vec![0xff, 0xfe];
            for u in json_with_email(10).encode_utf16() {
                b.extend_from_slice(&u.to_le_bytes());
            }
            with(head("application/json; charset=utf-16", "", b.len()), &b)
        }
        "/ndjson" => {
            let b = format!("{{\"a\":1}}\n{{\"email\":\"{EMAIL}\"}}\n");
            with(head("application/x-ndjson", "", b.len()), b.as_bytes())
        }
        "/vendor-json" => {
            let b = json_with_email(10);
            with(head("application/vnd.api+json", "", b.len()), b.as_bytes())
        }
        "/truncated" => {
            let b = json_with_email(10);
            let mut out = head("application/json", "", b.len() + 500);
            out.extend_from_slice(b.as_bytes());
            out
        }
        _ => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
    }
}

/// A raw HTTP/1.1 upstream answering each request with [`scripted`].
async fn upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&req);
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let _ = conn.write_all(&scripted(&path)).await;
                let _ = conn.shutdown().await;
            });
        }
    });
    addr
}

struct Gateway {
    url: String,
    _dir: Scratch,
    http: reqwest::Client,
}

async fn gateway(mode: &str) -> Gateway {
    let dir = wafi_common::scratch::Scratch::dir("wafi-api-response");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[sites.app.api]\ndiscover = true\n[sites.app.api.sensitive_data]\nsample = 1.0\n\
             max_bytes = {MAX_BYTES}\ndetectors = [\"default\"]\nmode = \"{mode}\"\n"
        ),
    )
    .unwrap();
    let up = upstream().await;
    let config = Config {
        sites: vec![Site {
            name: "app".into(),
            hosts: vec!["app.test".into()],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{up}")],
            ..Default::default()
        }],
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: Some(dir.join("audit.jsonl")),
            state_dir: Some(dir.join("state")),
            redis: None,
            exporters: vec![],
            policy_channel: Default::default(),
        },
        ..Config::default()
    };
    let gw = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    gw.spawn_tasks();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(Arc::clone(&gw));
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    Gateway {
        url: format!("http://{addr}"),
        _dir: dir,
        http: reqwest::Client::new(),
    }
}

impl Gateway {
    /// Status and the body as the client would read it (decompressed when
    /// the gateway passed a compressed body on, UTF-16 decoded too).
    async fn get(&self, path: &str) -> (u16, String) {
        let r = self
            .http
            .get(format!("{}{path}", self.url))
            .header("host", "app.test")
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let gzip = r
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"));
        let raw = r.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        let bytes = if gzip {
            gunzip(&raw).unwrap_or(raw)
        } else {
            raw
        };
        let utf16: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        (
            status,
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&bytes),
                String::from_utf16_lossy(&utf16)
            ),
        )
    }
}

const PATHS: &[&str] = &[
    "/small",
    "/big",
    "/big-chunked",
    "/gzip",
    "/gzip-bomb",
    "/bad-gzip",
    "/unknown-coding",
    "/malformed",
    "/utf16",
    "/ndjson",
    "/vendor-json",
    "/truncated",
];

#[tokio::test]
async fn enforcing_modes_never_pass_personal_data_on() {
    for mode in ["redact", "block"] {
        let gw = gateway(mode).await;
        let mut leaked = Vec::new();
        for path in PATHS {
            let (status, body) = gw.get(path).await;
            if body.contains(EMAIL) {
                leaked.push(format!("{mode} {path}: {status}"));
            }
        }
        assert!(
            leaked.is_empty(),
            "personal data reached the client:\n{}",
            leaked.join("\n")
        );
    }
}

#[tokio::test]
async fn what_cannot_be_inspected_is_refused() {
    let gw = gateway("redact").await;
    for path in [
        "/big",
        "/big-chunked",
        "/gzip-bomb",
        "/bad-gzip",
        "/malformed",
        "/truncated",
    ] {
        let (status, _) = gw.get(path).await;
        assert!(matches!(status, 502 | 503), "{path}: {status}");
    }
    // What can be inspected is redacted and served.
    for path in ["/small", "/gzip", "/vendor-json", "/ndjson"] {
        let (status, body) = gw.get(path).await;
        assert_eq!(status, 200, "{path}");
        assert!(body.contains("REDACTED"), "{path}: {body}");
    }
    let gw = gateway("block").await;
    for path in ["/small", "/gzip", "/big"] {
        assert_eq!(gw.get(path).await.0, 502, "{path}");
    }
}

#[tokio::test]
async fn detect_mode_changes_nothing() {
    let gw = gateway("detect").await;
    for path in ["/small", "/big", "/big-chunked", "/malformed"] {
        let (status, body) = gw.get(path).await;
        assert_eq!(status, 200, "{path}");
        assert!(
            body.contains(EMAIL),
            "{path}: the response was altered in detect mode"
        );
    }
}
