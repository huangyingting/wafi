//! API response inspection (`[sites.<name>.api.sensitive_data]`) against an
//! upstream that does not play along: responses too large to inspect (by
//! `Content-Length` or as they stream), compressed despite the gateway
//! asking for identity, corrupt compression, malformed JSON, other
//! encodings and JSON media types, and bodies cut short. In `redact` and
//! `block` mode personal data never reaches the client: what cannot be
//! inspected is refused (502/503), never passed on unread. In `detect` mode
//! the response passes unchanged. Then the checks an API description adds
//! (`writeOnly` properties, object provenance) and the record-count
//! baseline.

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
const PASSWORD: &str = "hunter2-hunter2";

const ACCOUNTS_API: &str = r#"
openapi: 3.0.3
info: {title: accounts, version: "1"}
paths:
  /account: &account
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  name: {type: string}
                  password: {type: string, writeOnly: true}
  /account-gzip: *account
  /account-latin1: *account
  /account-clean: *account
  /orders/{order_id}:
    get:
      parameters: [{name: order_id, in: path, required: true, schema: {type: integer}}]
"#;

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
        p if p == "/cors" || p.starts_with("/cors?") => {
            let b = br#"{"ok":true}"#;
            with(
                head(
                    "application/json",
                    "access-control-allow-origin: *\r\naccess-control-allow-credentials: true\r\n",
                    b.len(),
                ),
                b,
            )
        }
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
        "/gzip-large" => {
            // Under the inspection limit inflated, a few bytes on the wire.
            let b = gzip(json_with_email(3000).as_bytes());
            with(
                head("application/json", "content-encoding: gzip\r\n", b.len()),
                &b,
            )
        }
        "/deep" => {
            let b = format!(
                "{}{{\"email\":\"{EMAIL}\"}}{}",
                "[".repeat(200),
                "]".repeat(200)
            );
            with(head("application/json", "", b.len()), b.as_bytes())
        }
        p if p.starts_with("/rows?n=") => {
            let n: usize = p["/rows?n=".len()..].parse().unwrap();
            let b = format!("[{}]", vec![r#"{"n":1}"#; n].join(","));
            with(head("application/json", "", b.len()), b.as_bytes())
        }
        p @ ("/account" | "/account-gzip" | "/account-latin1" | "/account-clean") => {
            let b = match p {
                "/account-clean" => r#"{"name":"bob"}"#.to_string(),
                _ => format!(r#"{{"name":"bob","password":"{PASSWORD}"}}"#),
            };
            match p {
                "/account-gzip" => {
                    let b = gzip(b.as_bytes());
                    with(
                        head("application/json", "content-encoding: gzip\r\n", b.len()),
                        &b,
                    )
                }
                "/account-latin1" => with(
                    head("application/json; charset=iso-8859-1", "", b.len()),
                    b.as_bytes(),
                ),
                _ => with(head("application/json", "", b.len()), b.as_bytes()),
            }
        }
        p if p.starts_with("/orders/") => {
            let b = match &p["/orders/".len()..] {
                "101" => r#"[{"order_id":101},{"order_id":102}]"#.to_string(),
                id => format!(r#"{{"order_id":{id}}}"#),
            };
            with(head("application/json", "", b.len()), b.as_bytes())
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
    dir: Scratch,
    http: reqwest::Client,
}

async fn gateway(mode: &str) -> Gateway {
    gateway_with(
        &format!(
            "[sites.app.api]\ndiscover = true\n[sites.app.api.sensitive_data]\nsample = 1.0\n\
             max_bytes = {MAX_BYTES}\ndetectors = [\"default\"]\nmode = \"{mode}\"\n"
        ),
        None,
    )
    .await
}

/// A gateway with [`ACCOUNTS_API`] as the site's description, the API in
/// `mode`, and `extra` in the policy.
async fn described(mode: &str, extra: &str) -> Gateway {
    let file = Scratch::file("wafi-api-accounts", "yaml");
    std::fs::write(file.path(), ACCOUNTS_API).unwrap();
    let policy = format!(
        "[sites.app.api]\nmode = \"{mode}\"\nopenapi = \"{}\"\n{extra}",
        file.path().display()
    );
    gateway_with(&policy, None).await
}

async fn gateway_with(policy: &str, body_budget: Option<usize>) -> Gateway {
    let dir = wafi_common::scratch::Scratch::dir("wafi-api-response");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.toml"), policy).unwrap();
    let up = upstream().await;
    let mut config = Config {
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
            redact: Default::default(),
        },
        ..Config::default()
    };
    if let Some(bytes) = body_budget {
        config.edge.max_buffered_body_bytes = bytes;
    }
    let gw = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    gw.spawn_tasks();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(Arc::clone(&gw));
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    Gateway {
        url: format!("http://{addr}"),
        dir,
        http: reqwest::Client::new(),
    }
}

impl Gateway {
    /// Status, `Content-Type` and body as sent.
    async fn raw(&self, path: &str) -> (u16, String, Vec<u8>) {
        let r = self
            .http
            .get(format!("{}{path}", self.url))
            .header("host", "app.test")
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let content_type = r
            .headers()
            .get("content-type")
            .map_or_else(String::new, |v| v.to_str().unwrap().to_string());
        let body = r.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        (status, content_type, body)
    }

    /// Whether the audit log comes to hold `needle` (it is written in the
    /// background).
    async fn audited(&self, needle: &str) -> bool {
        let file = self.dir.join("audit.jsonl");
        for _ in 0..200 {
            if std::fs::read_to_string(&file).is_ok_and(|s| s.contains(needle)) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        false
    }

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

/// What `redact` and `block` refuse because they cannot read it, `detect`
/// passes on as it came.
#[tokio::test]
async fn detect_mode_passes_what_cannot_be_inspected() {
    let gw = gateway("detect").await;
    for path in [
        "/gzip-bomb",
        "/bad-gzip",
        "/unknown-coding",
        "/utf16",
        "/deep",
    ] {
        let (status, body) = gw.get(path).await;
        assert_eq!(status, 200, "{path}");
        assert!(body.contains(EMAIL), "{path}: altered in detect mode");
    }
    // Cut short by the upstream, it is never passed off as complete.
    let cut = gw
        .http
        .get(format!("{}/truncated", gw.url))
        .header("host", "app.test")
        .send()
        .await;
    if let Ok(response) = cut {
        assert!(response.bytes().await.is_err(), "a whole response");
    }
    assert_eq!(gateway("redact").await.get("/deep").await.0, 502);
}

#[tokio::test]
async fn detect_mode_records_what_it_sees() {
    let gw = gateway("detect").await;
    assert_eq!(gw.get("/small").await.0, 200);
    assert!(
        gw.audited("sensitive data observed in JSON response").await,
        "a detection is audited"
    );
    assert_eq!(gw.get("/malformed").await.0, 200);
    assert!(
        gw.audited("sensitive data observed in malformed JSON response")
            .await,
        "a detection in what does not parse is audited"
    );
}

/// A redacted body is UTF-8 whatever the upstream sent, and says so.
#[tokio::test]
async fn redacted_utf16_is_declared_utf8() {
    let gw = gateway("redact").await;
    let (status, content_type, body) = gw.raw("/utf16").await;
    assert_eq!(status, 200);
    assert_eq!(content_type, "application/json; charset=utf-8");
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains("REDACTED") && !body.contains(EMAIL), "{body}");
}

/// Inflating a compressed response counts against the body budget.
#[tokio::test]
async fn a_compressed_response_needs_the_budget_to_be_inspected() {
    for (mode, want) in [("redact", 503), ("detect", 200)] {
        let policy = format!(
            "[sites.app.api]\n[sites.app.api.sensitive_data]\nsample = 1.0\n\
             max_bytes = {MAX_BYTES}\nmode = \"{mode}\"\n"
        );
        let gw = gateway_with(&policy, Some(1024)).await;
        let (status, body) = gw.get("/gzip-large").await;
        assert_eq!(status, want, "{mode}");
        assert_eq!(body.contains(EMAIL), want == 200, "{mode}");
    }
}

/// Far more records than the operation has been returning is reported.
#[tokio::test]
async fn a_response_of_far_more_records_than_usual_is_reported() {
    let gw = gateway_with(
        "[sites.app.api]\n[sites.app.api.sensitive_data]\nsample = 1.0\n\
         excessive_min_samples = 3\nexcessive_min_records = 5\nmode = \"detect\"\n",
        None,
    )
    .await;
    for _ in 0..4 {
        assert_eq!(gw.get("/rows?n=2").await.0, 200);
    }
    assert_eq!(gw.get("/rows?n=100").await.0, 200);
    assert!(gw.audited("api:excessive_data").await);
}

/// A `writeOnly` property in a response is advisory unless the policy says
/// to block it, whatever the API's mode.
#[tokio::test]
async fn write_only_properties_leave_only_where_the_policy_allows() {
    const BLOCK: &str = "[sites.app.api.policy]\nwrite_only_data_exposure = \"block\"\n";
    let gw = described("block", BLOCK).await;
    for path in ["/account", "/account-gzip", "/account-latin1"] {
        let (status, body) = gw.get(path).await;
        assert_eq!(status, 502, "{path}");
        assert!(!body.contains(PASSWORD), "{path}");
    }
    assert_eq!(gw.get("/account-clean").await.0, 200);

    let gw = described("block", "").await;
    for path in ["/account", "/account-gzip", "/account-latin1"] {
        let (status, body) = gw.get(path).await;
        assert_eq!(status, 200, "{path}");
        assert!(body.contains(PASSWORD), "{path}: altered");
    }
}

/// Object ids a response gave the session are its own to ask for; another
/// one, once answered, gets the session blocked on the operation, though
/// that answer names it too.
#[tokio::test]
async fn object_ids_are_learned_from_responses() {
    for (provenance, after) in [(true, 403), (false, 200)] {
        let gw = described(
            "block",
            &format!("[sites.app.api.bola]\nmode = \"block\"\nprovenance = {provenance}\n"),
        )
        .await;
        for id in [101, 102, 101] {
            assert_eq!(gw.get(&format!("/orders/{id}")).await.0, 200, "{id}");
        }
        assert_eq!(gw.get("/orders/999").await.0, 200);
        // The verdict on an answered request is recorded after it.
        let mut status = 0;
        for _ in 0..100 {
            status = gw.get("/orders/102").await.0;
            if status == after {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(status, after, "provenance = {provenance}");
    }
}

const LIMITED_API: &str = r#"
openapi: 3.0.3
info: {title: limited, version: "1"}
paths:
  /orders/{id}:
    get:
      x-wafi-rate-limit: {requests: 2, window_secs: 600}
      parameters:
        - {name: id, in: path, required: true}
    post:
      parameters:
        - {name: id, in: path, required: true}
      requestBody: {content: {application/json: {}}}
  /cors:
    get:
      parameters:
        - {name: limit, in: query}
"#;

async fn limited(extra: &str) -> Gateway {
    let file = Scratch::file("wafi-api-limited", "yaml");
    std::fs::write(file.path(), LIMITED_API).unwrap();
    let policy = format!(
        "[sites.app.api]\nmode = \"block\"\nopenapi = \"{}\"\n{extra}",
        file.path().display()
    );
    gateway_with(&policy, None).await
}

/// Quotas per operation and consumer, page sizes and array lengths.
#[tokio::test]
async fn operations_have_quotas_and_size_limits() {
    let gw = limited("[sites.app.api.resources]\nmax_page_size = 10\nmax_array_items = 3\n").await;
    for _ in 0..2 {
        assert_eq!(gw.get("/orders/1").await.0, 200);
    }
    let over = gw
        .http
        .get(format!("{}/orders/2", gw.url))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(over.status().as_u16(), 429);
    assert!(over.headers().contains_key("retry-after"));
    assert!(gw.audited("rate_limit_exceeded").await);
    // Another operation has its own quota.
    assert_eq!(gw.get("/cors?limit=10").await.0, 200);
    assert_eq!(gw.get("/cors?limit=11").await.0, 400);
    assert_eq!(gw.get("/cors?limit=-1").await.0, 400);
    let post = |body: &'static str| {
        gw.http
            .post(format!("{}/orders/1", gw.url))
            .header("host", "app.test")
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    let long = post(r#"{"ids":[1,2,3,4]}"#).await.unwrap();
    assert_eq!(long.status().as_u16(), 400);
    assert!(gw.audited("resource_limit").await);
    let short = post(r#"{"ids":[1,2,3]}"#).await.unwrap();
    assert_ne!(short.status().as_u16(), 400);
}

/// A credentialed CORS grant to any origin and a missing required header
/// are recorded by default, and fixed when enforced.
#[tokio::test]
async fn response_headers_are_checked() {
    for enforce in [false, true] {
        let mut policy =
            "[sites.app.api.responses]\nrequire = { \"cache-control\" = \"no-store\" }\n"
                .to_string();
        if enforce {
            policy += "[sites.app.api.policy]\ncors_misconfiguration = \"block\"\nsecurity_headers = \"block\"\n";
        }
        let gw = limited(&policy).await;
        let r = gw
            .http
            .get(format!("{}/cors", gw.url))
            .header("host", "app.test")
            .header("origin", "https://evil.test")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let headers = r.headers();
        assert_eq!(
            headers.contains_key("access-control-allow-origin"),
            !enforce
        );
        assert_eq!(headers.contains_key("cache-control"), enforce);
        assert!(gw.audited("cors_misconfiguration").await);
        assert!(gw.audited("security_headers").await);
    }
}
