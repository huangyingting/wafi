//! Retry budgets and request mirroring of proxy routes, over real sockets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use wafi_core::config::Config;
use wafi_core::{App, public_router};

async fn gateway(toml_cfg: &str) -> SocketAddr {
    let full = format!("admin_token_file = \"unused\"\n{toml_cfg}");
    let config: Config = toml::from_str(&full).expect("valid config");
    config.validate().expect("config validates");
    let app = App::new(config, "test-admin".into()).expect("app builds");
    let gw = wafi_core::ext::Gateway::new(app, vec![]).expect("gateway builds");
    let router = public_router(gw);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    addr
}

/// Read one request (head and any `Content-Length` body).
async fn read_request(socket: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + length {
                return Some(String::from_utf8_lossy(&buf).into_owned());
            }
        }
    }
}

/// An upstream answering `status` after `delay`, reporting what it got.
async fn upstream(
    status: u16,
    delay: Duration,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    mpsc::UnboundedReceiver<String>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let (sender, receiver) = mpsc::unbounded_channel();
    let counted = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (hits, sender) = (counted.clone(), sender.clone());
            tokio::spawn(async move {
                let Some(request) = read_request(&mut socket).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = sender.send(request);
                tokio::time::sleep(delay).await;
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (addr, hits, receiver)
}

async fn send(gateway: SocketAddr, request: &str) -> u16 {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("a status line")
}

const GET: &str = "GET /a?x=1 HTTP/1.1\r\nHost: t.example\r\nAuthorization: Bearer s3cret\r\n\
                   Cookie: session=s3cret\r\nX-Keep: yes\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn a_spent_retry_budget_stops_retries() {
    for (budget, attempts) in [("budget_percent = 0, budget_min = 0", 1), ("tries = 2", 2)] {
        let (a, a_hits, _a) = upstream(503, Duration::ZERO).await;
        let (b, b_hits, _b) = upstream(503, Duration::ZERO).await;
        let gateway = gateway(&format!(
            r#"
            [[sites]]
            name = "t"
            hosts = ["t.example"]
            upstreams = ["http://{a}", "http://{b}"]
            retries = {{ on = ["503"], {budget} }}
            "#
        ))
        .await;
        assert_eq!(send(gateway, GET).await, 503, "{budget}");
        assert_eq!(
            a_hits.load(Ordering::SeqCst) + b_hits.load(Ordering::SeqCst),
            attempts,
            "{budget}"
        );
    }
}

#[tokio::test]
async fn mirrored_requests_carry_no_credentials_unless_asked() {
    for (setting, credentials) in [("", false), ("forward_credentials = true", true)] {
        let (primary, _, mut seen) = upstream(200, Duration::ZERO).await;
        // Slow: the request must not wait for its copy.
        let (shadow, _, mut copies) = upstream(200, Duration::from_secs(30)).await;
        let gateway = gateway(&format!(
            r#"
            [[sites]]
            name = "t"
            hosts = ["t.example"]
            upstreams = ["http://{primary}"]
            mirror = {{ upstream = "http://{shadow}", {setting} }}
            "#
        ))
        .await;
        let started = Instant::now();
        assert_eq!(send(gateway, GET).await, 200);
        assert!(started.elapsed() < Duration::from_secs(10));
        let original = seen.recv().await.unwrap().to_ascii_lowercase();
        assert!(original.contains("bearer s3cret"));
        let copy = tokio::time::timeout(Duration::from_secs(10), copies.recv())
            .await
            .expect("a copy")
            .unwrap()
            .to_ascii_lowercase();
        assert!(copy.starts_with("get /a?x=1 http/1.1"), "{copy}");
        assert!(copy.contains("x-keep: yes"), "{copy}");
        assert_eq!(copy.contains("s3cret"), credentials, "{copy}");
    }
}

#[tokio::test]
async fn bodies_over_the_limit_are_not_mirrored() {
    let (primary, _, _seen) = upstream(200, Duration::ZERO).await;
    let (shadow, shadow_hits, mut copies) = upstream(200, Duration::ZERO).await;
    let gateway = gateway(&format!(
        r#"
        [[sites]]
        name = "t"
        hosts = ["t.example"]
        upstreams = ["http://{primary}"]
        mirror = {{ upstream = "http://{shadow}", max_body_bytes = 8 }}
        "#
    ))
    .await;
    let post = |body: &str| {
        format!(
            "POST /p HTTP/1.1\r\nHost: t.example\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    assert_eq!(send(gateway, &post("far too long a body")).await, 200);
    assert_eq!(send(gateway, &post("short")).await, 200);
    let copy = tokio::time::timeout(Duration::from_secs(10), copies.recv())
        .await
        .expect("a copy")
        .unwrap();
    assert!(copy.ends_with("short"), "{copy}");
    assert_eq!(shadow_hits.load(Ordering::SeqCst), 1);
}
