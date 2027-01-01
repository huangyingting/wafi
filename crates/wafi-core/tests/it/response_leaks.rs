//! `response_leaks` (#147): upstream responses scanned for server errors and
//! secrets, refused in `block`, recorded in `detect`, unread when off.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::App;

use crate::proxy_refusals::{Answer, Script, get, response, site, start, upstream};

const TRACE: &str = "Traceback (most recent call last):\n  File \"/app/views.py\", line 42, in login\n    cur.execute(q)\n";
const DOTENV: &str =
    "APP_ENV=production\nAPP_KEY=base64:abcdef123456\nDB_PASSWORD=Zq8-LEAKMARKER\n";

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    out.write_all(data).unwrap();
    out.finish().unwrap()
}

fn typed(content_type: &str, extra: &str, body: &[u8]) -> Script {
    Script::reply(response(content_type, extra, body.len(), body))
}

async fn leaky_upstream() -> SocketAddr {
    let (up, _) = upstream(|_, path| match path {
        "/clean" => Script::ok("nothing to see"),
        "/trace" => Script::ok(TRACE),
        "/env" => Script::ok(DOTENV),
        "/binary" => typed("application/octet-stream", "", TRACE.as_bytes()),
        "/events" => typed("text/event-stream", "", TRACE.as_bytes()),
        "/gzip" => typed(
            "text/html",
            "content-encoding: gzip\r\n",
            &gzip(TRACE.as_bytes()),
        ),
        "/bad-gzip" => typed("text/html", "content-encoding: gzip\r\n", TRACE.as_bytes()),
        _ => Script::ok("?"),
    })
    .await;
    up
}

/// An upstream that sends `first`, waits past the hold, then `second`, as a
/// chunked text body.
async fn slow_upstream(first: &'static str, second: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let head = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n";
                let chunk = |s: &str| format!("{:x}\r\n{s}\r\n", s.len());
                let _ = socket
                    .write_all(format!("{head}{}", chunk(first)).as_bytes())
                    .await;
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = socket
                    .write_all(format!("{}0\r\n\r\n", chunk(second)).as_bytes())
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

async fn gateway(upstream: SocketAddr, policy: &str) -> (SocketAddr, Arc<App>) {
    let dir = Scratch::dir("wafi-leaks");
    let policy_file = dir.join("policy.toml");
    std::fs::write(&policy_file, policy).unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\n[security]\npolicy_file = {:?}\n{}",
        policy_file.display().to_string(),
        site(&[upstream], "")
    );
    start(&cfg).await
}

fn recorded(app: &App) -> Vec<(String, String, u16)> {
    let events = app
        .security
        .audit
        .recent(100, |e| e.source == "response_leak");
    assert!(
        !format!("{events:?}").contains("LEAKMARKER"),
        "the leak is in the audit log"
    );
    events
        .into_iter()
        .map(|e| (e.action, e.rule.unwrap_or_default(), e.status))
        .collect()
}

fn passes(answer: &Answer, body: &str) {
    assert_eq!(answer.status, 200, "{}", answer.head);
    assert!(answer.contains(body), "{}", answer.head);
}

#[tokio::test]
async fn block_refuses_a_leak_and_passes_the_rest() {
    let up = leaky_upstream().await;
    let (gw, app) = gateway(up, "[sites.app]\nresponse_leaks = \"block\"\n").await;

    passes(&get(gw, "/clean").await, "nothing to see");
    for (path, secret) in [
        ("/trace", "views.py"),
        ("/env", "LEAKMARKER"),
        ("/gzip", "views.py"),
    ] {
        let answer = get(gw, path).await;
        assert_eq!(answer.status, 403, "{path}");
        assert!(!answer.contains(secret), "{path}");
    }
    // A compressed body that does not decompress cannot be scanned.
    let bad = get(gw, "/bad-gzip").await;
    assert_eq!(bad.status, 502);
    assert!(!bad.contains("views.py"));
    // Binary and event-stream types are not read.
    passes(&get(gw, "/binary").await, "views.py");
    passes(&get(gw, "/events").await, "views.py");

    let events = recorded(&app);
    assert!(
        events.contains(&("block".into(), "resp.stack_trace".into(), 403))
            && events.contains(&("block".into(), "resp.dotenv_leak".into(), 403)),
        "{events:?}"
    );
}

#[tokio::test]
async fn block_cuts_a_leak_that_comes_late() {
    let up = slow_upstream("all fine so far\n", TRACE).await;
    let (gw, app) = gateway(up, "[sites.app]\nresponse_leaks = \"block\"\n").await;
    let answer = get(gw, "/").await;
    // The head and the clean chunk are out: the body is cut before the leak.
    assert_eq!(answer.status, 200);
    assert!(answer.contains("all fine so far"));
    assert!(!answer.contains("views.py"));
    assert!(!answer.complete(), "{:?}", answer.head);
    assert_eq!(
        recorded(&app),
        [("block".to_string(), "resp.stack_trace".to_string(), 200)]
    );
}

#[tokio::test]
async fn detect_records_and_passes_and_off_reads_nothing() {
    let up = leaky_upstream().await;
    let (gw, app) = gateway(up, "[sites.app]\nresponse_leaks = \"detect\"\n").await;
    passes(&get(gw, "/trace").await, "views.py");
    passes(&get(gw, "/env").await, "LEAKMARKER");
    let gzipped = get(gw, "/gzip").await;
    assert_eq!(gzipped.status, 200);
    assert!(!gzipped.contains("views.py"), "sent as it was encoded");
    passes(&get(gw, "/bad-gzip").await, "views.py");
    let events = recorded(&app);
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(events.iter().all(|e| e.0 == "detect" && e.2 == 200));

    let late = slow_upstream("all fine so far\n", TRACE).await;
    let (gw, app) = gateway(late, "[sites.app]\nresponse_leaks = \"detect\"\n").await;
    let answer = get(gw, "/").await;
    assert!(answer.contains("views.py") && answer.complete());
    assert_eq!(recorded(&app).len(), 1);

    for policy in ["", "[sites.app]\nresponse_leaks = \"off\"\n"] {
        let (gw, app) = gateway(up, policy).await;
        passes(&get(gw, "/trace").await, "views.py");
        assert!(recorded(&app).is_empty());
    }
}

/// An upgrade the upstream answers with an ordinary response is scanned too.
#[tokio::test]
async fn a_refused_upgrade_is_scanned() {
    let up = leaky_upstream().await;
    let (gw, _) = gateway(up, "[sites.app]\nresponse_leaks = \"block\"\n").await;
    let mut stream = TcpStream::connect(gw).await.unwrap();
    let request = "GET /trace HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = vec![0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(8), stream.read(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let answer = String::from_utf8_lossy(&raw[..read]);
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(!answer.contains("views.py"), "{answer}");
}

#[tokio::test]
async fn the_window_bounds_the_scan_and_the_counters_count() {
    // The leak comes after 8 KiB, and after 70 KiB on `/far`.
    let (up, _) = upstream(|_, path| {
        let pad = if path == "/far" { 35_000 } else { 4096 };
        Script::ok(&format!("{}{TRACE}", "x ".repeat(pad)))
    })
    .await;
    let scoped = |mode: &str, bytes: usize| {
        format!("[sites.app]\nresponse_leaks = \"{mode}\"\nresponse_leak_bytes = {bytes}\n")
    };

    let (gw, app) = gateway(up, &scoped("block", 4096)).await;
    passes(&get(gw, "/").await, "views.py");
    assert!(recorded(&app).is_empty());

    let (gw, app) = gateway(up, "[sites.app]\nresponse_leaks = \"block\"\n").await;
    assert_eq!(get(gw, "/").await.status, 403);
    let counted = |rule: &str, action: &str| {
        app.metrics
            .response_leak_findings
            .with_label_values(&[rule, action])
            .get()
    };
    assert_eq!(counted("resp.stack_trace", "block"), 1);
    let scanned = app
        .metrics
        .response_leak_scans
        .with_label_values(&["scanned"]);
    assert_eq!(scanned.get(), 1);
    passes(&get(gw, "/far").await, "views.py");
    assert_eq!(scanned.get(), 2);

    // A window past what `block` holds is scanned as the body passes.
    let (gw, app) = gateway(up, &scoped("detect", 128 * 1024)).await;
    passes(&get(gw, "/far").await, "views.py");
    assert_eq!(recorded(&app).len(), 1);
    let (gw, app) = gateway(up, &scoped("block", 128 * 1024)).await;
    assert!(!get(gw, "/far").await.contains("views.py"));
    assert_eq!(recorded(&app).len(), 1);
}
