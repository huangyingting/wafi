//! `[edge.overload]` end to end: under pressure, responses close their
//! connection, requests are shed by their site's or route's priority, and at
//! critical (here) new connections are dropped.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::Gateway;
use wafi_core::overload::{Level, Readings};

async fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });
    addr
}

/// The response head (lower case) to a GET, on a connection of its own that
/// asks to be kept; empty when the server drops the connection.
async fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n\r\n");
    if s.write_all(request.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&raw).to_ascii_lowercase()
}

fn status(head: &str) -> u16 {
    head.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn closes(head: &str) -> bool {
    head.contains("\r\nconnection: close\r\n")
}

#[tokio::test]
async fn pressure_closes_connections_sheds_by_priority_and_stops_accepting() {
    let up = upstream().await;
    let config: Config = toml::from_str(&format!(
        r#"
admin_token_file = "unused"

[edge]
requests_per_minute_per_ip = 100000

[edge.overload]
connections = {{ high = 50, critical = 90 }}
stop_accepting = "critical"
shed_normal = "critical"

[[sites]]
name = "app"
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://{up}"]

[[sites.routes]]
path = "/reports"
upstreams = ["http://{up}"]
priority = "low"

[[sites.routes]]
path = "/pay"
upstreams = ["http://{up}"]
priority = "high"
"#
    ))
    .unwrap();
    config.validate().unwrap();
    let app = App::new(config, "secret-admin-token".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let service = wafi_core::public_service(gw.clone());
    let served = app.clone();
    tokio::spawn(async move {
        let _ = wafi_core::edge::serve_public(served, service, listener, None, stopped).await;
    });
    let load = |connections| {
        app.overload.update(Readings {
            connections,
            ..Readings::default()
        })
    };

    for path in ["/", "/reports", "/pay"] {
        let head = get(addr, path).await;
        assert_eq!(status(&head), 200, "{head}");
        assert!(!closes(&head), "{head}");
    }

    assert_eq!(load(60.0), Level::High);
    let head = get(addr, "/reports/daily").await;
    assert_eq!(status(&head), 503, "{head}");
    assert!(head.contains("retry-after: 5"), "{head}");
    // A path that only looks like the high-priority route is not it.
    assert_eq!(status(&get(addr, "/pay/../reports").await), 503);
    for path in ["/", "/pay"] {
        let head = get(addr, path).await;
        assert_eq!(status(&head), 200, "{head}");
        assert!(closes(&head), "{head}");
    }

    assert_eq!(load(95.0), Level::Critical);
    assert_eq!(get(addr, "/pay").await, "", "a new connection is dropped");

    // Below critical: accepted again, normal priority still shed only there.
    assert_eq!(load(60.0), Level::High);
    assert_eq!(status(&get(addr, "/").await), 200);
    assert_eq!(load(0.0), Level::Normal);
    let head = get(addr, "/reports").await;
    assert_eq!(status(&head), 200, "{head}");
    assert!(!closes(&head), "{head}");
    assert_eq!(app.overload.snapshot().actions, Vec::<&str>::new());
}
