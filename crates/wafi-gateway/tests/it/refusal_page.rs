//! A site's `refusal_page` and `error_page`: a browser gets them, naming the
//! request id, for a refusal or a 502 to 504 of the gateway's; API clients
//! and upstream responses are left as they are.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wafi_auth::keys::KeyStore;
use wafi_core::config::Config;
use wafi_core::public_router;
use wafi_gateway::{Settings, build};

/// Answers every request with `status` and its own body.
async fn upstream(status: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                let _ = socket.read(&mut buf).await;
                let body = format!("upstream {}", &status[..3]);
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

async fn get(addr: SocketAddr, path: &str, accept: &str) -> (u16, String, String) {
    get_from("web.test", addr, path, accept).await
}

async fn get_from(host: &str, addr: SocketAddr, path: &str, accept: &str) -> (u16, String, String) {
    let response = reqwest::Client::new()
        .get(format!("http://{addr}{path}"))
        .header("host", host)
        .header("accept", accept)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    (status, content_type, response.text().await.unwrap())
}

#[tokio::test]
async fn browsers_get_the_sites_page_for_refusals() {
    wafi_gateway::install();
    let up = upstream("403 Forbidden").await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-refusal-page");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("page.html"),
        "<h1>Refused ({{status}})</h1><p>Reference {{request_id}}</p>",
    )
    .unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        "[defaults]\nwaf = { mode = \"block\" }\n",
    )
    .unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

[waf]
semantic = true

[security]
policy_file = "{dir}/policy.toml"

[[sites]]
name = "web"
hosts = ["web.test"]
kind = "proxy"
upstreams = ["http://{up}"]
refusal_page = "{dir}/page.html"
"#,
        dir = dir.display(),
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let gw = build(Settings::from_config(config, KeyStore::from_entries(vec![])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });

    let attack = "/search?q=%27%20UNION%20SELECT%20password%20FROM%20users--";
    let (status, content_type, body) = get(addr, attack, "text/html,*/*;q=0.8").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(content_type, "text/html; charset=utf-8");
    let id = body
        .strip_prefix("<h1>Refused (403)</h1><p>Reference ")
        .and_then(|rest| rest.strip_suffix("</p>"))
        .unwrap_or_else(|| panic!("{body}"));
    let hex = id.strip_prefix("req_").unwrap_or_default();
    assert!(
        hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{id}"
    );

    let (status, content_type, body) = get(addr, attack, "application/json").await;
    assert_eq!(status, 403);
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    assert!(!body.contains("Reference"), "{body}");

    // The upstream's own 403 is not the gateway's refusal.
    let (status, _, body) = get(addr, "/page", "text/html").await;
    assert_eq!((status, body.as_str()), (403, "upstream 403"));
}

/// The gateway's own 502 (an upstream that cannot be reached) gets the
/// site's `error_page`; an upstream's own 502 is its answer.
#[tokio::test]
async fn browsers_get_the_sites_page_for_the_gateways_errors() {
    wafi_gateway::install();
    // Bound, then closed: nothing listens there.
    let gone = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let own = upstream("502 Bad Gateway").await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-error-page");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("page.html"),
        "<h1>Back soon ({{status}})</h1><p>{{request_id}}</p>",
    )
    .unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

[[sites]]
name = "down"
hosts = ["down.test"]
kind = "proxy"
upstreams = ["http://{gone}"]
error_page = "{dir}/page.html"

[[sites]]
name = "own"
hosts = ["own.test"]
kind = "proxy"
upstreams = ["http://{own}"]
error_page = "{dir}/page.html"
"#,
        dir = dir.display(),
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let gw = build(Settings::from_config(config, KeyStore::from_entries(vec![])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });

    let (status, content_type, body) = get_from("down.test", addr, "/", "text/html").await;
    assert_eq!(
        (status, content_type.as_str()),
        (502, "text/html; charset=utf-8")
    );
    assert!(
        body.starts_with("<h1>Back soon (502)</h1><p>req_"),
        "{body}"
    );
    let (status, content_type, body) = get_from("down.test", addr, "/", "*/*").await;
    assert_eq!(status, 502);
    assert!(
        content_type.starts_with("text/plain"),
        "{content_type}: {body}"
    );
    let (status, _, body) = get_from("own.test", addr, "/", "text/html").await;
    assert_eq!((status, body.as_str()), (502, "upstream 502"));
}

/// A `forward_auth` service's refusal is its answer, not the gateway's,
/// also where it is asked before dispatch (`principal_header`): the site's
/// `refusal_page` does not replace it.
#[tokio::test]
async fn forward_auth_refusals_reach_the_client_unchanged() {
    wafi_gateway::install();
    let auth = upstream("401 Unauthorized").await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-refusal-forward");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("page.html"), "<h1>Refused</h1>").unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

[[sites]]
name = "asked"
hosts = ["asked.test"]
kind = "proxy"
upstreams = ["http://{auth}"]
refusal_page = "{dir}/page.html"
forward_auth = {{ url = "http://{auth}/verify" }}

[[sites]]
name = "named"
hosts = ["named.test"]
kind = "proxy"
upstreams = ["http://{auth}"]
refusal_page = "{dir}/page.html"
forward_auth = {{ url = "http://{auth}/verify", principal_header = "Remote-User" }}
"#,
        dir = dir.display(),
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let gw = build(Settings::from_config(config, KeyStore::from_entries(vec![])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });

    for host in ["asked.test", "named.test"] {
        let (status, _, body) = get_from(host, addr, "/", "text/html").await;
        assert_eq!((status, body.as_str()), (401, "upstream 401"), "{host}");
    }
}
