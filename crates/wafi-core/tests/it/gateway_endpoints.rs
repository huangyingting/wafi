//! The gateway's own endpoints on the public listener (the challenge, the
//! intelligence export) count toward the per-address request budget.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::config::Config;
use wafi_core::{App, public_router};

use crate::proxy_refusals::{Script, site, upstream};

/// A gateway allowing each address three requests a minute.
async fn gateway() -> (SocketAddr, Scratch) {
    let (up, _) = upstream(|_, _| Script::ok("from the upstream")).await;
    let dir = Scratch::dir("wafi-endpoints");
    let token = dir.join("intel.token");
    std::fs::write(&token, "a-long-enough-intelligence-token-0123456789").unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "[intel]\nexport_token_file = {:?}\n",
            token.display().to_string()
        ),
    )
    .unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\n[security]\npolicy_file = {:?}\n[edge]\nrequests_per_minute_per_ip = 3\n{}",
        policy.display().to_string(),
        site(&[up], "")
    );
    let config: Config = toml::from_str(&cfg).unwrap();
    config.validate().unwrap();
    let app = App::new(config, "test-admin".into()).unwrap();
    let gw = wafi_core::ext::Gateway::new(app, vec![]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move {
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    (addr, dir)
}

async fn status(addr: SocketAddr, request: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.ok();
    String::from_utf8_lossy(&raw[9..12]).parse().unwrap()
}

#[tokio::test]
async fn challenge_solutions_are_within_the_address_budget() {
    let (gw, _dir) = gateway().await;
    let wrong = "POST /.wafi/challenge HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\nConnection: close\r\n\r\ntoken=x&nonce=1";
    for _ in 0..3 {
        assert_eq!(status(gw, wrong).await, 403);
    }
    assert_eq!(status(gw, wrong).await, 429);
}

#[tokio::test]
async fn intelligence_requests_are_within_the_address_budget() {
    let (gw, _dir) = gateway().await;
    let wrong = "GET /.wafi/intel HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer no\r\nConnection: close\r\n\r\n";
    for _ in 0..3 {
        assert_eq!(status(gw, wrong).await, 401);
    }
    assert_eq!(status(gw, wrong).await, 429);
}
