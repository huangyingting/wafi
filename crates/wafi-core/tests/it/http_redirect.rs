//! The plain-HTTP listener that redirects to HTTPS: the `Host` header is
//! the one client input that goes into the `Location`, so only a plain host
//! name is used and anything else is a 400; the path keeps the redirect on
//! that host; a banned address gets no answer at all.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wafi_core::App;
use wafi_core::config::Config;

async fn start(https_port: u16, app: Option<std::sync::Arc<App>>) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = std::future::pending::<()>();
    tokio::spawn(async move {
        match app {
            Some(app) => {
                wafi_core::edge::serve_redirect_with_app(app, listener, https_port, None, stop)
                    .await
            }
            None => wafi_core::edge::serve_redirect(listener, https_port, None, stop).await,
        }
    });
    addr
}

/// The raw response to `request`, or what was read before the
/// connection closed.
async fn send(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(request).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn location(response: &str) -> Option<&str> {
    response.lines().find_map(|l| {
        l.strip_prefix("location: ")
            .or_else(|| l.strip_prefix("Location: "))
    })
}

#[tokio::test]
async fn only_plain_host_names_reach_the_location() {
    let addr = start(443, None).await;
    let ok = send(
        addr,
        b"GET /a/b?c=1 HTTP/1.1\r\nHost: shop.example:80\r\n\r\n",
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 308"), "{ok}");
    assert_eq!(location(&ok), Some("https://shop.example/a/b?c=1"));
    for host in [
        "evil.example/x",
        "evil.example\\x",
        "a@evil.example",
        "evil.example?x",
        "evil.example#x",
        "evil example",
        "",
        "[::1]",
        "évil.example",
        "evil.example%2fx",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let response = send(addr, request.as_bytes()).await;
        assert!(location(&response).is_none(), "{host:?}: {response}");
        assert!(
            response.starts_with("HTTP/1.1 400") || response.is_empty(),
            "{host:?}: {response}"
        );
    }
    let response = send(addr, b"GET / HTTP/1.1\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 400"), "no Host: {response}");
}

#[tokio::test]
async fn the_path_cannot_move_the_redirect_off_the_host() {
    let addr = start(8443, None).await;
    for (path, expected) in [
        (
            "//evil.example/x",
            "https://shop.example:8443//evil.example/x",
        ),
        (
            "/\\evil.example",
            "https://shop.example:8443/\\evil.example",
        ),
        (
            "/%0d%0aSet-Cookie:x=1",
            "https://shop.example:8443/%0d%0aSet-Cookie:x=1",
        ),
    ] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: shop.example\r\n\r\n");
        let response = send(addr, request.as_bytes()).await;
        if let Some(loc) = location(&response) {
            assert_eq!(loc, expected, "{path}");
            assert!(
                loc.starts_with("https://shop.example:8443/"),
                "{path}: {loc}"
            );
        }
        // Encoded line breaks stay encoded: no header of their own.
        assert!(
            !response
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("set-cookie")),
            "{path}: {response}"
        );
    }
}

#[tokio::test]
async fn banned_addresses_get_no_answer() {
    let config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
    let app = App::new(config, "t".into()).unwrap();
    let addr = start(443, Some(app.clone())).await;
    let request = b"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n";
    assert!(send(addr, request).await.starts_with("HTTP/1.1 308"));
    app.security
        .state
        .ban("127.0.0.1".parse().unwrap(), 60, "test")
        .await;
    assert_eq!(
        send(addr, request).await,
        "",
        "a banned address was answered"
    );
}
