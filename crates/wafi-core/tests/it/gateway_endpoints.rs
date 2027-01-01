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
    (serve(&cfg).await, dir)
}

async fn serve(cfg: &str) -> SocketAddr {
    let config: Config = toml::from_str(cfg).unwrap();
    config.validate().unwrap();
    let app = App::new(config, "test-admin".into()).unwrap();
    let gw = wafi_core::ext::Gateway::new(app, vec![]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move {
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    addr
}

/// The whole answer to a request written out.
async fn exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.ok();
    String::from_utf8_lossy(&raw).into_owned()
}

async fn status(addr: SocketAddr, request: &str) -> u16 {
    exchange(addr, request).await[9..12].parse().unwrap()
}

/// A clearance holds on the site whose challenge was solved, and no other.
#[tokio::test]
async fn a_clearance_holds_on_its_own_site_alone() {
    let (up, _) = upstream(|_, _| Script::ok("from the upstream")).await;
    let dir = Scratch::dir("wafi-clearance");
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        "[challenge]\ndifficulty = 1\n[[rules]]\nname = \"c\"\naction = \"challenge\"\nwhen = { path = [\"/\"] }\n",
    )
    .unwrap();
    let sites: String = ["a", "b"]
        .map(|name| {
            format!("[[sites]]\nname = \"{name}\"\nhosts = [\"{name}.test\"]\nupstreams = [\"http://{up}\"]\n")
        })
        .concat();
    let gw = serve(&format!(
        "admin_token_file = \"unused\"\n[security]\npolicy_file = {:?}\n{sites}",
        policy.display().to_string()
    ))
    .await;
    let get = |host: &str, cookie: &str| {
        format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: t\r\nAccept: text/html\r\n{cookie}Connection: close\r\n\r\n"
        )
    };
    let page = exchange(gw, &get("a.test", "")).await;
    assert!(page.starts_with("HTTP/1.1 403"), "{page}");
    let token = page
        .split("name=\"token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    let nonce = (0u64..)
        .find(|n| wafi_common::sha256::Sha256::digest(format!("{token}{n}").as_bytes())[0] < 128)
        .unwrap();
    let form = format!("token={token}&nonce={nonce}");
    let solved = exchange(
        gw,
        &format!(
            "POST /.wafi/challenge HTTP/1.1\r\nHost: a.test\r\nUser-Agent: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        ),
    )
    .await;
    let clearance = solved
        .split("set-cookie: ")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .unwrap();
    let cookie = format!("Cookie: {clearance}\r\n");
    let own = exchange(gw, &get("a.test", &cookie)).await;
    assert!(own.starts_with("HTTP/1.1 200"), "{own}");
    let other = exchange(gw, &get("b.test", &cookie)).await;
    assert!(other.starts_with("HTTP/1.1 403"), "{other}");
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
