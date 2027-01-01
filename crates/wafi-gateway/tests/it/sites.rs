//! Host-based sites: reverse proxy behaviour (headers, redirects, failover,
//! limits, WAF, streaming, WebSocket) and HTTP->HTTPS redirect.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use wafi_auth::keys::KeyStore;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::config::{Config, Edge, Site, SiteKind, SiteRoute};
use wafi_core::public_router;
use wafi_core::waf::{Mode, WafConfig};
use wafi_gateway::{Settings, build};
use wafi_http::router::IntoResponse;
use wafi_http_types::{HeaderMap, StatusCode};

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// Upstream app: echoes what it received; also redirects, streams, and
/// speaks WebSocket.
async fn upstream(name: &'static str) -> SocketAddr {
    let echo = move |method: wafi_http_types::Method,
                     uri: wafi_http_types::Uri,
                     headers: HeaderMap,
                     body: bytes::Bytes| async move {
        let h: wafi_common::json::Map = headers
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    Value::String(v.to_str().unwrap_or("").into()),
                )
            })
            .collect();
        wafi_http::router::Json(
            json!({"upstream": name, "method": method.as_str(), "uri": uri.to_string(), "headers": h,
            "body": String::from_utf8_lossy(&body)}),
        )
    };
    let redirect = || async { (StatusCode::FOUND, [("location", "/elsewhere")]) };
    let stream = || async {
        let s = futures_util::stream::unfold(0, |i| async move {
            if i == 3 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            Some((
                Ok::<_, std::io::Error>(bytes::Bytes::from(format!("data: {i}\n\n"))),
                i + 1,
            ))
        });
        (
            [("content-type", "text/event-stream")],
            wafi_http::Body::from_stream(s),
        )
    };
    let ws = |mut req: wafi_http::router::Request| async move {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            Message, handshake::derive_accept_key, protocol::Role,
        };
        let key = req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let accept = derive_accept_key(key.as_bytes());
        let on_upgrade = req
            .extensions_mut()
            .remove::<wafi_http::server::h1::OnUpgrade>();
        tokio::spawn(async move {
            let Some(u) = on_upgrade else { return };
            let Ok(io) = u.upgraded().await else { return };
            let mut socket =
                tokio_tungstenite::WebSocketStream::from_raw_socket(io, Role::Server, None).await;
            while let Some(Ok(msg)) = socket.next().await {
                if let Message::Text(t) = msg {
                    let _ = socket.send(Message::Text(format!("echo:{t}").into())).await;
                }
            }
        });
        wafi_http_types::Response::builder()
            .status(wafi_http_types::StatusCode::SWITCHING_PROTOCOLS)
            .header(wafi_http_types::header::CONNECTION, "upgrade")
            .header(wafi_http_types::header::UPGRADE, "websocket")
            .header("sec-websocket-accept", accept)
            .body(wafi_http::Body::empty())
            .unwrap()
    };
    serve(
        wafi_http::router::Router::new()
            .route("/redirect", wafi_http::router::get(redirect))
            .route("/stream", wafi_http::router::get(stream))
            .route("/ws", wafi_http::router::get(ws))
            .fallback(echo),
    )
    .await
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn waf() -> WafConfig {
    WafConfig {
        crs: Some(repo("third_party/coreruleset")),
        semantic: false,
        before_crs: Vec::new(),
        rules: vec![],
    }
}

/// A proxy site named after its host's first label.
fn proxy_site(host: &str, upstreams: Vec<String>, routes: Vec<SiteRoute>) -> Site {
    Site {
        name: host.split('.').next().unwrap_or_default().into(),
        hosts: vec![host.into()],
        kind: SiteKind::proxy(),
        upstreams,
        routes,
        max_body_bytes: Some(4096),
        ..Default::default()
    }
}

/// `config` with a security policy giving its sites their WAF modes (the
/// policy's, #175).
fn with_modes(mut config: Config, modes: &[(&str, Mode)]) -> Config {
    let dir = wafi_common::scratch::Scratch::dir("wafi-sites-policy");
    std::fs::create_dir_all(&dir).unwrap();
    let mut policy = String::from("[floor]\nmode = \"off\"\n");
    for (site, mode) in modes {
        policy.push_str(&format!(
            "[sites.{site}]\nwaf = {{ mode = \"{}\" }}\n",
            mode.as_str()
        ));
    }
    let path = dir.join("policy.toml");
    std::fs::write(&path, policy).unwrap();
    // Kept for the test process's life: the gateway reads it as it starts.
    std::mem::forget(dir);
    config.security.policy_file = Some(path);
    config
}

async fn gateway(config: Config) -> SocketAddr {
    let app = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    serve(public_router(app)).await
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn dispatches_by_host() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![
            Site {
                name: "llm".into(),
                hosts: vec!["llm.test".into()],
                kind: SiteKind::new("llm"),
                upstreams: vec![],
                routes: vec![],
                max_body_bytes: None,
                ..Default::default()
            },
            proxy_site("app.test", vec![format!("http://{up}")], vec![]),
        ],
        ..Config::default()
    })
    .await;
    let c = client();
    let llm = c
        .get(format!("http://{gw}/healthz"))
        .header("host", "llm.test")
        .send()
        .await
        .unwrap();
    assert_eq!(llm.text().await.unwrap(), "ok");
    let app: Value = c
        .get(format!("http://{gw}/healthz"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app["upstream"], "app", "same path goes to the proxy site");
    let unknown = c
        .get(format!("http://{gw}/"))
        .header("host", "evil.test")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 421);
}

#[tokio::test]
async fn proxies_requests_faithfully() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site("app.test", vec![format!("http://{up}")], vec![])],
        ..Config::default()
    })
    .await;
    let resp = client()
        .post(format!("http://{gw}/api/items?page=2&q=a%20b"))
        .header("host", "app.test")
        .header("x-forwarded-for", "6.6.6.6")
        .header("x-custom", "kept")
        .header("connection", "x-drop-me")
        .header("x-drop-me", "secret")
        .header("x-forwarded-port", "6666")
        .header("x-original-url", "/admin")
        .header("x-forwarded-client-cert", "Hash=forged")
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("strict-transport-security"));
    assert!(
        !resp.headers().contains_key("content-security-policy"),
        "proxied apps keep their own CSP"
    );
    let echo: Value = resp.json().await.unwrap();
    assert_eq!(echo["method"], "POST");
    assert_eq!(echo["uri"], "/api/items?page=2&q=a%20b");
    assert_eq!(echo["body"], "payload");
    let h = &echo["headers"];
    assert_eq!(h["host"], "app.test", "original Host is preserved");
    assert_eq!(
        h["x-forwarded-for"], "127.0.0.1",
        "client-supplied X-Forwarded-For is replaced"
    );
    assert_eq!(h["x-forwarded-host"], "app.test");
    assert_eq!(h["x-forwarded-proto"], "http");
    assert_eq!(h["x-custom"], "kept");
    assert!(
        h.get("x-drop-me").is_none(),
        "headers listed in Connection are hop-by-hop"
    );
    for forged in [
        "x-forwarded-port",
        "x-original-url",
        "x-forwarded-client-cert",
    ] {
        assert!(
            h.get(forged).is_none(),
            "{forged} from the client reached the upstream"
        );
    }

    let redirect = client()
        .get(format!("http://{gw}/redirect"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(
        redirect.status(),
        302,
        "upstream redirects are passed to the client, not followed"
    );
    assert_eq!(redirect.headers()["location"], "/elsewhere");
}

#[tokio::test]
async fn routes_by_path_and_fails_over() {
    let api = upstream("api").await;
    let web = upstream("web").await;
    let dead = wafi_http::testing::refusing_addr();
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{web}")],
            vec![SiteRoute {
                path: "/api/".into(),
                upstreams: vec![format!("http://{dead}"), format!("http://{api}")],
                ..Default::default()
            }],
        )],
        ..Config::default()
    })
    .await;
    let c = client();
    for _ in 0..6 {
        let v: Value = c
            .get(format!("http://{gw}/api/x"))
            .header("host", "app.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["upstream"], "api");
    }
    let v: Value = c
        .get(format!("http://{gw}/index"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["upstream"], "web");
}

#[tokio::test]
async fn strips_route_prefixes_when_asked() {
    let api = upstream("api").await;
    let web = upstream("web").await;
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{web}")],
            vec![
                SiteRoute {
                    path: "/api/".into(),
                    upstreams: vec![format!("http://{api}")],
                    strip_prefix: true,
                    ..Default::default()
                },
                // A path on the upstream: /v2/x -> /internal/v2/x.
                SiteRoute {
                    path: "/v2".into(),
                    upstreams: vec![format!("http://{api}/internal")],
                    ..Default::default()
                },
                SiteRoute {
                    path: "/sock/".into(),
                    upstreams: vec![format!("http://{api}")],
                    strip_prefix: true,
                    ..Default::default()
                },
            ],
        )],
        ..Config::default()
    })
    .await;
    let c = client();
    let get = |path: &str| {
        let c = c.clone();
        let url = format!("http://{gw}{path}");
        async move {
            c.get(url)
                .header("host", "app.test")
                .header("x-forwarded-prefix", "/evil")
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let v = get("/api/users/7?q=1").await;
    assert_eq!(v["upstream"], "api");
    assert_eq!(v["uri"], "/users/7?q=1");
    assert_eq!(v["headers"]["x-forwarded-prefix"], "/api");
    assert_eq!(get("/api/").await["uri"], "/");
    let v = get("/v2/x").await;
    assert_eq!(
        v["uri"], "/internal/v2/x",
        "the path is kept without strip_prefix"
    );
    assert!(
        v["headers"].get("x-forwarded-prefix").is_none(),
        "client-supplied X-Forwarded-Prefix is dropped"
    );
    assert_eq!(get("/apix").await["upstream"], "web");

    // WebSocket upgrades go to the stripped path too (/sock/ws -> /ws).
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{gw}/sock/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "app.test".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    ws.send(tokio_tungstenite::tungstenite::Message::Text("hi".into()))
        .await
        .unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap().as_str(), "echo:hi");
}

#[tokio::test]
async fn enforces_body_limit_and_site_waf() {
    let up = upstream("app").await;
    let gw = gateway(with_modes(
        Config {
            waf: Some(waf()),
            sites: vec![
                proxy_site("block.test", vec![format!("http://{up}")], vec![]),
                proxy_site("detect.test", vec![format!("http://{up}")], vec![]),
                proxy_site("off.test", vec![format!("http://{up}")], vec![]),
            ],
            ..Config::default()
        },
        &[
            ("block", Mode::Block),
            ("detect", Mode::Detect),
            ("off", Mode::Off),
        ],
    ))
    .await;
    let c = client();
    let attack = json!({"q": "1' UNION SELECT password FROM users--"});
    let post = |host: &'static str| {
        c.post(format!("http://{gw}/search"))
            .header("host", host)
            .json(&attack)
            .send()
    };
    assert_eq!(post("block.test").await.unwrap().status(), 403);
    assert_eq!(post("detect.test").await.unwrap().status(), 200);
    assert_eq!(post("off.test").await.unwrap().status(), 200);
    let scanner = c
        .get(format!("http://{gw}/"))
        .header("host", "block.test")
        .header("user-agent", "sqlmap/1.7")
        .send()
        .await
        .unwrap();
    assert_eq!(scanner.status(), 403);
    let big = c
        .post(format!("http://{gw}/upload"))
        .header("host", "off.test")
        .body(vec![b'x'; 10_000])
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);
}

#[tokio::test]
async fn waf_sees_the_connection_header_the_client_sent() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // `close` is a connection option, not a header the client nominates, and
    // client-nominated hop-by-hop headers (e.g. `Connection: keep-alive, close, x`
    // or `Connection: Transfer-Encoding, x`) must not be stripped before the
    // WAF sees the unmodified wire headers — including when Phase 2 inspects a
    // request body using `PendingHead`.
    let up = upstream("app").await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-connection");
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("connection.conf");
    std::fs::write(
        &rules,
        "SecRuleEngine On\n\
         SecRequestBodyVariable Always\n\
         SecRule REQUEST_HEADERS:Connection \"@rx \\b(?:keep-alive|close),\\s?(?:keep-alive|close)\\b\" \
         \"id:920210,phase:1,deny,status:403\"\n\
         SecRule REQUEST_METHOD \"@rx ^(?:GET|HEAD)$\" \
         \"id:920171,phase:1,deny,status:403,chain\"\n\
         SecRule &REQUEST_HEADERS:Transfer-Encoding \"@gt 0\" \"\"\n\
         SecRule REQUEST_HEADERS:X-Body-Phase1 \"@streq score\" \
         \"id:990001,phase:1,pass,setvar:tx.score=1\"\n\
         SecRule REQUEST_BODY \"@contains evil-payload\" \
         \"id:990002,phase:2,deny,status:403,chain\"\n\
         SecRule TX:score \"@eq 1\" \"\"\n",
    )
    .unwrap();
    let gw = gateway(with_modes(
        Config {
            waf: Some(WafConfig {
                crs: None,
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![rules],
            }),
            sites: vec![proxy_site(
                "block.test",
                vec![format!("http://{up}")],
                vec![],
            )],
            ..Config::default()
        },
        &[("block", Mode::Block)],
    ))
    .await;
    for (raw_req, label, want) in [
        (
            "GET / HTTP/1.1\r\nHost: block.test\r\nConnection: keep-alive, close\r\n\r\n",
            "keep-alive, close",
            "403",
        ),
        (
            "GET / HTTP/1.1\r\nHost: block.test\r\nConnection: keep-alive, close, x\r\nX: 1\r\n\r\n",
            "keep-alive, close, x",
            "403",
        ),
        (
            "GET / HTTP/1.1\r\nHost: block.test\r\nConnection: close, close\r\n\r\n",
            "close, close",
            "403",
        ),
        (
            "GET / HTTP/1.1\r\nHost: block.test\r\nTransfer-Encoding: chunked\r\nConnection: Transfer-Encoding, x\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
            "GET chunked + Connection: Transfer-Encoding, x",
            "403",
        ),
        (
            "POST / HTTP/1.1\r\nHost: block.test\r\nConnection: x-drop-me\r\nX-Drop-Me: 1\r\nX-Body-Phase1: score\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\nevil-payload",
            "POST Phase 1+2 PendingHead preserved across Connection stripping",
            "403",
        ),
        (
            "GET / HTTP/1.1\r\nHost: block.test\r\nConnection: close\r\n\r\n",
            "close",
            "200",
        ),
        (
            "GET / HTTP/1.1\r\nHost: block.test\r\nConnection: keep-alive\r\n\r\n",
            "keep-alive",
            "200",
        ),
    ] {
        let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut head = [0u8; 12];
        s.read_exact(&mut head).await.unwrap();
        let status = String::from_utf8_lossy(&head[9..12]).into_owned();
        assert_eq!(status, want, "{label}");
    }

    // Benign client-nominated hop-by-hop header must still be stripped before
    // reaching upstream.
    let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
    s.write_all(
        b"GET /echo HTTP/1.1\r\nHost: block.test\r\nConnection: close, x-hop-secret\r\nX-Hop-Secret: leak\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "{resp_str}");
    assert!(
        !resp_str.contains("x-hop-secret") && !resp_str.contains("leak"),
        "client-nominated Connection header reached upstream: {resp_str}"
    );
}

#[tokio::test]
async fn connection_header_cannot_strip_forwarded_client_ip_or_bypass_bans() {
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let up = upstream("app").await;
    let mut config = Config {
        sites: vec![proxy_site("ban.test", vec![format!("http://{up}")], vec![])],
        ..Config::default()
    };
    config.edge.trusted_proxies = vec!["127.0.0.1".into()];
    let app = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    let banned_ip: IpAddr = "203.0.113.77".parse().unwrap();
    app.app.security.ban(banned_ip, 300, "test ban").await;
    let gw = serve(public_router(app)).await;

    for (raw_req, label, want) in [
        (
            "GET / HTTP/1.1\r\nHost: ban.test\r\nX-Forwarded-For: 203.0.113.77\r\nConnection: close, X-Forwarded-For\r\n\r\n",
            "banned IP trying to strip X-Forwarded-For via Connection",
            "403",
        ),
        (
            "GET / HTTP/1.1\r\nHost: ban.test\r\nX-Forwarded-For: 198.51.100.42\r\nConnection: close, X-Forwarded-For\r\n\r\n",
            "unbanned IP still allowed",
            "200",
        ),
    ] {
        let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut head = [0u8; 12];
        s.read_exact(&mut head).await.unwrap();
        let status = String::from_utf8_lossy(&head[9..12]).into_owned();
        assert_eq!(status, want, "{label}");
    }
}

#[tokio::test]
async fn bodyless_requests_are_judged_once_on_the_fast_path() {
    // A WAF-enabled site serves bodyless requests on the edge's fast path,
    // the WAF judging them there; a request it flags goes on to the full
    // guard with the verdict, judged and charged against the client's budget
    // once.
    let up = upstream("app").await;
    let gw = gateway(with_modes(
        Config {
            waf: Some(waf()),
            edge: Edge {
                requests_per_minute_per_ip: 8,
                ..Edge::default()
            },
            sites: vec![
                proxy_site("block.test", vec![format!("http://{up}")], vec![]),
                proxy_site("detect.test", vec![format!("http://{up}")], vec![]),
            ],
            ..Config::default()
        },
        &[("block", Mode::Block), ("detect", Mode::Detect)],
    ))
    .await;
    let c = client();
    let get = |host: &'static str, ua: &'static str| {
        c.get(format!("http://{gw}/items?q=1"))
            .header("host", host)
            .header("user-agent", ua)
            .header("accept", "text/html")
            .send()
    };
    let browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0";
    assert_eq!(get("block.test", browser).await.unwrap().status(), 200);
    assert_eq!(get("block.test", "sqlmap/1.7").await.unwrap().status(), 403);
    assert_eq!(get("detect.test", browser).await.unwrap().status(), 200);
    // Five flagged requests on the detect site, served: with the three
    // above, eight of the budget of eight. Counted twice, the budget would
    // have run out before them.
    for _ in 0..5 {
        assert_eq!(
            get("detect.test", "sqlmap/1.7").await.unwrap().status(),
            200
        );
    }
    assert_eq!(get("detect.test", browser).await.unwrap().status(), 429);
}

/// A decompression bomb is refused once it decodes past a bounded multiple
/// of its size, not inflated to the site's whole body limit first (it was:
/// 16 MiB, about 9 ms of a core each, on the core's event loop).
#[tokio::test]
async fn a_decompression_bomb_is_refused_early() {
    use std::io::Write;
    let up = upstream("app").await;
    // Bodies are decoded for whatever inspects them: here a WAF with body
    // access and no rules that would refuse the request before its body
    // is read.
    let dir = wafi_common::scratch::Scratch::dir("wafi-bomb");
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("bodies.conf");
    std::fs::write(&rules, "SecRuleEngine On\nSecRequestBodyAccess On\n").unwrap();
    let waf = WafConfig {
        crs: None,
        semantic: false,
        before_crs: Vec::new(),
        rules: vec![rules],
    };
    let mut site = proxy_site("bomb.test", vec![format!("http://{up}")], vec![]);
    site.max_body_bytes = Some(16 << 20);
    let gw = gateway(with_modes(
        Config {
            waf: Some(waf),
            sites: vec![site],
            ..Config::default()
        },
        &[("bomb", Mode::Block)],
    ))
    .await;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b"a=").unwrap();
    // 8 MiB once decoded, under the site's 16 MiB limit: only the ratio
    // cap refuses it.
    e.write_all(&vec![b'b'; 8 << 20]).unwrap();
    let bomb = e.finish().unwrap();
    assert!(bomb.len() < 64 << 10);
    let started = std::time::Instant::now();
    let r = client()
        .post(format!("http://{gw}/form"))
        .header("host", "bomb.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-encoding", "gzip")
        .body(bomb)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    // Generous: decoding stops at the ratio cap, a few MiB, not 16 MiB.
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn compressed_bodies_are_inspected_decoded() {
    use std::io::Write;
    let up = upstream("app").await;
    // The CRS restricts Content-Encoding on requests (920450) because WAF
    // engines cannot read a compressed body; proxy sites' defaults lift
    // that because the gateway decodes the body for the WAF, which must
    // then still read it.
    let gw = gateway(with_modes(
        Config {
            waf: Some(waf()),
            sites: vec![
                proxy_site("block.test", vec![format!("http://{up}")], vec![]),
                proxy_site("off.test", vec![format!("http://{up}")], vec![]),
            ],
            ..Config::default()
        },
        &[("block", Mode::Block), ("off", Mode::Off)],
    ))
    .await;
    let gzip = |data: &[u8]| {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    };
    let c = client();
    let post = |host: &'static str, coding: &'static str, body: Vec<u8>| {
        c.post(format!("http://{gw}/search"))
            .header("host", host)
            .header("content-type", "application/json")
            .header("content-encoding", coding)
            .body(body)
            .send()
    };
    let attack = br#"{"q": "1' UNION SELECT password FROM users--"}"#;
    // Compressing an attack does not hide it from the WAF.
    let r = post("block.test", "gzip", gzip(attack)).await.unwrap();
    assert_eq!(r.status(), 403);
    // Harmless compressed bodies reach the upstream as they were sent.
    let harmless = gzip(br#"{"q": "shoes"}"#);
    let r = post("block.test", "gzip", harmless.clone()).await.unwrap();
    assert_eq!(r.status(), 200);
    let seen: Value = r.json().await.unwrap();
    assert_eq!(seen["headers"]["content-encoding"], "gzip");
    assert_eq!(
        seen["headers"]["content-length"],
        harmless.len().to_string()
    );
    // What cannot be decoded cannot be inspected: refused where the WAF is on.
    let r = post("block.test", "compress", attack.to_vec())
        .await
        .unwrap();
    assert_eq!(r.status(), 415);
    let r = post("block.test", "gzip", attack.to_vec()).await.unwrap();
    assert_eq!(r.status(), 400);
    // A body that expands past the site's limit (4 KiB) is too large.
    let r = post("block.test", "gzip", gzip(&[b'a'; 100_000]))
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    // Sites without inspection pass bodies through untouched.
    let r = post("off.test", "compress", attack.to_vec()).await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn streams_responses_incrementally() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site("app.test", vec![format!("http://{up}")], vec![])],
        ..Config::default()
    })
    .await;
    let resp = client()
        .get(format!("http://{gw}/stream"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut chunks = resp.bytes_stream();
    let first = chunks.next().await.unwrap().unwrap();
    assert_eq!(&first[..], b"data: 0\n\n");
    assert!(
        started.elapsed() < Duration::from_millis(600),
        "first event must not wait for the whole stream"
    );
    let mut rest = Vec::new();
    while let Some(c) = chunks.next().await {
        rest.extend_from_slice(&c.unwrap());
    }
    assert_eq!(String::from_utf8(rest).unwrap(), "data: 1\n\ndata: 2\n\n");
}

#[tokio::test]
async fn proxies_websockets() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site("app.test", vec![format!("http://{up}")], vec![])],
        ..Config::default()
    })
    .await;
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{gw}/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "app.test".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    for i in 0..3 {
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            format!("m{i}").into(),
        ))
        .await
        .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert_eq!(reply.into_text().unwrap().as_str(), format!("echo:m{i}"));
    }
    ws.close(None).await.unwrap();
}

/// Each route is checked its own way, and an `expected_status` is the only
/// one that passes.
#[tokio::test]
async fn routes_are_checked_with_their_own_health_checks() {
    let up = upstream("app").await;
    let mut site = proxy_site("app.test", vec![], vec![]);
    let route = |path: &str, check: &str| SiteRoute {
        path: path.into(),
        upstreams: vec![format!("http://{up}")],
        health_check: Some(toml::from_str(check).unwrap()),
        ..Default::default()
    };
    site.routes = vec![
        // The echo upstream answers 200 to any path.
        route("/a/", "path = \"/ok\"\ninterval_secs = 1\nfails = 1"),
        route(
            "/b/",
            "path = \"/ok\"\ninterval_secs = 1\nfails = 1\nexpected_status = [204]",
        ),
    ];
    let gw = build(Settings::new(
        Config {
            sites: vec![site],
            ..Config::default()
        },
        KeyStore::from_entries(vec![]),
    ))
    .unwrap();
    let app = gw.app.clone();
    for site in app.sites.all() {
        tokio::spawn(wafi_core::probes::health_checks(
            wafi_http::client::Client::new(),
            app.upstream.clone(),
            app.grpc.clone(),
            site,
            app.metrics.upstream_healthy.clone(),
        ));
    }
    let site = app.sites.all().into_iter().next().unwrap();
    let down = |prefix: &str| {
        let route = site.routes.iter().find(|r| r.prefix == prefix).unwrap();
        route.upstreams.load()[0].is_down()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !down("/b/") {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!down("/a/"));
}

/// `unix:` upstreams serve requests and WebSockets, and are health checked.
#[cfg(unix)]
#[tokio::test]
async fn proxies_to_unix_sockets() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = wafi_common::scratch::Scratch::dir("wafi-unix");
    std::fs::create_dir_all(&dir).unwrap();
    let (http, ws, dead) = (
        dir.join("h.sock"),
        dir.join("w.sock"),
        dir.join("dead.sock"),
    );
    let listener = tokio::net::UnixListener::bind(&http).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0; 8192];
                while let Ok(n @ 1..) = socket.read(&mut buf).await {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let body = text.lines().next().unwrap_or_default();
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if socket.write_all(answer.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let listener = tokio::net::UnixListener::bind(&ws).unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut socket = tokio_tungstenite::accept_async(socket).await.unwrap();
                while let Some(Ok(message)) = socket.next().await {
                    if message.is_text() {
                        let _ = socket.send(message).await;
                    }
                }
            });
        }
    });
    let route = |path: &str, socket: &std::path::Path| SiteRoute {
        path: path.into(),
        upstreams: vec![format!("unix:{}", socket.display())],
        ..Default::default()
    };
    let mut site = proxy_site(
        "app.test",
        vec![format!("unix:{}", http.display())],
        vec![route("/ws", &ws), route("/dead/", &dead)],
    );
    site.health_check = Some(toml::from_str("interval_secs = 1\nfails = 1").unwrap());
    let config = Config {
        sites: vec![site],
        ..Config::default()
    };
    config.validate().unwrap();
    let gw = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    let app = gw.app.clone();
    for site in app.sites.all() {
        tokio::spawn(wafi_core::probes::health_checks(
            wafi_http::client::Client::new(),
            app.upstream.clone(),
            app.grpc.clone(),
            site,
            app.metrics.upstream_healthy.clone(),
        ));
    }
    let gw = serve(public_router(gw)).await;

    let response = client()
        .get(format!("http://{gw}/a?b=1"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "GET /a?b=1 HTTP/1.1");

    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{gw}/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "app.test".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text("over".into()))
        .await
        .unwrap();
    let reply = socket.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap().as_str(), "over");

    let site = app.sites.all().into_iter().next().unwrap();
    let down = |prefix: &str| {
        let route = site.routes.iter().find(|r| r.prefix == prefix).unwrap();
        route.upstreams.load()[0].is_down()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !down("/dead/") {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!down("/"));
}

/// `max_upstream_in_flight` holds for WebSockets for as long as they are
/// open.
#[tokio::test]
async fn websockets_hold_a_place_under_the_upstream_limit() {
    let up = upstream("app").await;
    let mut site = proxy_site("app.test", vec![format!("http://{up}")], vec![]);
    site.bulkhead = Some(toml::from_str("max_upstream_in_flight = 1").unwrap());
    let gw = gateway(Config {
        sites: vec![site],
        ..Config::default()
    })
    .await;
    let connect = || async {
        let mut request =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                format!("ws://{gw}/ws"),
            )
            .unwrap();
        request
            .headers_mut()
            .insert("host", "app.test".parse().unwrap());
        tokio_tungstenite::connect_async(request).await
    };
    let (mut first, _) = connect().await.unwrap();
    let Err(tokio_tungstenite::tungstenite::Error::Http(refused)) = connect().await else {
        panic!("a second connection was let through");
    };
    assert_eq!(refused.status(), 503);
    assert!(refused.headers().contains_key("retry-after"));
    first.close(None).await.unwrap();
    drop(first);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while connect().await.is_err() {
        assert!(std::time::Instant::now() < deadline, "the place was kept");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn websocket_waf_sees_connection_nominated_headers_on_messages() {
    // H18-1: After an accepted 101 WebSocket upgrade, per-message WAF
    // inspection and WebSocket audit logging must receive the pre-strip
    // `WafWireHeaders` so a client cannot nominate a Phase-1 header or
    // `User-Agent` in `Connection: Upgrade, X-Ws-Flag, User-Agent` to hide
    // it from `relay_messages()` / `message_violation()` / `audit_message()`.
    let up = upstream("app").await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-ws-conn-hdr");
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("ws-conn.conf");
    std::fs::write(
        &rules,
        "SecRuleEngine On\n\
         SecRequestBodyVariable Always\n\
         SecRule REQUEST_HEADERS:X-Ws-Flag \"@streq armed\" \
         \"id:991801,phase:1,pass,setvar:tx.ws_armed=1\"\n\
         SecRule REQUEST_BODY \"@contains ws-evil\" \
         \"id:991802,phase:2,deny,status:403,chain\"\n\
         SecRule TX:ws_armed \"@eq 1\" \"\"\n",
    )
    .unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        "[defaults]\nwaf = { mode = \"block\" }\n\
         [sites.block]\n\
         websocket = { max_message_bytes = 1024, max_messages_per_minute = 5, allow_binary = false }\n",
    )
    .unwrap();
    let audit_log = dir.join("audit.jsonl");
    let gw = gateway(Config {
        waf: Some(WafConfig {
            crs: None,
            semantic: false,
            before_crs: Vec::new(),
            rules: vec![rules],
        }),
        security: wafi_core::config::SecurityConfig {
            policy_file: Some(policy),
            audit_log: Some(audit_log.clone()),
            ..Default::default()
        },
        sites: vec![proxy_site(
            "block.test",
            vec![format!("http://{up}")],
            vec![],
        )],
        ..Config::default()
    })
    .await;
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{gw}/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "block.test".parse().unwrap());
    request.headers_mut().insert(
        "connection",
        "Upgrade, X-Ws-Flag, User-Agent".parse().unwrap(),
    );
    request
        .headers_mut()
        .insert("x-ws-flag", "armed".parse().unwrap());
    request
        .headers_mut()
        .insert("user-agent", "ws-probe/1.0".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        "ws-evil".into(),
    ))
    .await
    .unwrap();
    let next = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("expected WAF to close WebSocket on ws-evil");
    match next {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_eq!(
                u16::from(frame.code),
                1008,
                "H18-1: expected WAF policy close 1008, got {frame:?}"
            );
        }
        Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
            panic!(
                "H18-1: WebSocket WAF bypassed via Connection-nominated header; upstream echoed {t:?}"
            );
        }
        other => panic!("unexpected WebSocket frame: {other:?}"),
    }
    // Wait briefly for the async audit writer to flush the WebSocket block event.
    let mut found_ua = false;
    for _ in 0..20 {
        if let Ok(text) = std::fs::read_to_string(&audit_log)
            && text.contains("\"source\":\"websocket\"")
            && text.contains("\"user_agent\":\"ws-probe/1.0\"")
        {
            found_ua = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        found_ua,
        "H18-1: WebSocket audit event lost Connection-nominated User-Agent: {:?}",
        std::fs::read_to_string(&audit_log)
    );
}

#[tokio::test]
async fn redirects_http_to_https() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(wafi_core::edge::serve_redirect(
        listener,
        443,
        None,
        std::future::pending(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = client()
        .get(format!("http://{addr}/a/b?c=d"))
        .header("host", "app.test:80")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 308);
    assert_eq!(resp.headers()["location"], "https://app.test/a/b?c=d");
    let bad = client()
        .get(format!("http://{addr}/"))
        .header("host", "evil\"host")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
}

#[tokio::test]
async fn http2_clients_keep_body_and_host_on_proxy_sites() {
    // HTTP/2 needs neither Content-Length nor Host; the body must still be
    // forwarded and upstreams must still see the site's name.
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site("app.test", vec![format!("http://{up}")], vec![])],
        ..Config::default()
    })
    .await;
    let stream = tokio::net::TcpStream::connect(gw).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    let body = http_body_util1::StreamBody::new(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>(hyper::body::Frame::data(bytes::Bytes::from_static(
            b"streamed ",
        ))),
        Ok(hyper::body::Frame::data(bytes::Bytes::from_static(b"body"))),
    ]));
    let request = hyper::Request::builder()
        .method("POST")
        .uri("http://app.test/echo")
        .body(body)
        .unwrap();
    assert!(request.headers().get("content-length").is_none());
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let bytes = http_body_util1::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let echo: Value = wafi_common::json::from_slice(&bytes).unwrap();
    assert_eq!(echo["body"], "streamed body");
    assert_eq!(echo["headers"]["host"], "app.test");
}

#[tokio::test]
async fn serves_static_files() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-static");
    let root = dir.join("www");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(root.join("app.js"), "console.log('wafi');").unwrap();
    std::fs::write(root.join("sub/page.html"), "<p>sub</p>").unwrap();
    std::fs::write(dir.join("secret.txt"), "TOP-SECRET").unwrap();
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![
            Site {
                name: "spa".into(),
                hosts: vec!["spa.test".into()],
                kind: SiteKind::static_files(),
                root: Some(root.clone()),
                spa: true,
                ..Default::default()
            },
            Site {
                name: "mix".into(),
                hosts: vec!["mix.test".into()],
                kind: SiteKind::proxy(),
                upstreams: vec![format!("http://{up}")],
                routes: vec![SiteRoute {
                    path: "/static/".into(),
                    root: Some(root.clone()),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Config::default()
    })
    .await;
    let get = |host: &'static str, path: &str| {
        client()
            .get(format!("http://{gw}{path}"))
            .header("host", host)
            .send()
    };
    let r = get("spa.test", "/").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "<h1>home</h1>");
    let r = get("spa.test", "/app.js").await.unwrap();
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert_eq!(
        get("spa.test", "/sub/page.html")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "<p>sub</p>"
    );
    // Single-page app: unknown paths get the index.
    assert_eq!(
        get("spa.test", "/orders/42")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "<h1>home</h1>"
    );
    // Nothing outside the root, however the path is spelled.
    for path in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/sub/..%2f..%2fsecret.txt",
        "/%2e%2e%5csecret.txt",
    ] {
        let body = get("spa.test", path).await.unwrap().text().await.unwrap();
        assert!(!body.contains("TOP-SECRET"), "{path} escaped the root");
    }
    let post = client()
        .post(format!("http://{gw}/"))
        .header("host", "spa.test")
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), 405);
    let range = client()
        .get(format!("http://{gw}/app.js"))
        .header("host", "spa.test")
        .header("range", "bytes=0-6")
        .send()
        .await
        .unwrap();
    assert_eq!(range.status(), 206);
    assert_eq!(range.text().await.unwrap(), "console");
    // A route of files next to proxied paths, prefix taken off.
    assert_eq!(
        get("mix.test", "/static/app.js")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "console.log('wafi');"
    );
    let proxied: Value = get("mix.test", "/api/x")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proxied["upstream"], "app");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn compresses_responses_when_asked() {
    use std::io::Read;
    let up = upstream("app").await;
    let mut compressed = proxy_site("zip.test", vec![format!("http://{up}")], vec![]);
    compressed.compress = true;
    let plain = proxy_site("plain.test", vec![format!("http://{up}")], vec![]);
    let gw = gateway(Config {
        sites: vec![compressed, plain],
        ..Config::default()
    })
    .await;
    let get = |host: &'static str, path: &'static str, encoding: Option<&'static str>| {
        let mut request = client()
            .get(format!("http://{gw}{path}"))
            .header("host", host);
        if let Some(e) = encoding {
            request = request.header("accept-encoding", e);
        }
        request.send()
    };
    let r = get("zip.test", "/echo", Some("gzip")).await.unwrap();
    assert_eq!(r.headers()["content-encoding"], "gzip");
    let mut json = String::new();
    flate2::read::GzDecoder::new(&r.bytes().await.unwrap()[..])
        .read_to_string(&mut json)
        .unwrap();
    assert_eq!(
        wafi_common::json::from_str::<Value>(&json).unwrap()["upstream"],
        "app"
    );
    let r = get("zip.test", "/echo", Some("br, zstd")).await.unwrap();
    assert!(matches!(
        r.headers()["content-encoding"].to_str().unwrap(),
        "br" | "zstd"
    ));
    // Not without asking, not on other sites, not event streams.
    assert!(
        !get("zip.test", "/echo", None)
            .await
            .unwrap()
            .headers()
            .contains_key("content-encoding")
    );
    assert!(
        !get("plain.test", "/echo", Some("gzip"))
            .await
            .unwrap()
            .headers()
            .contains_key("content-encoding")
    );
    let stream = get("zip.test", "/stream", Some("gzip")).await.unwrap();
    assert!(!stream.headers().contains_key("content-encoding"));
    assert!(stream.text().await.unwrap().contains("data: 2"));
}

#[tokio::test]
async fn health_checks_take_failing_upstreams_out() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let good = upstream("good").await;
    let healthy = Arc::new(AtomicBool::new(false));
    let flag = healthy.clone();
    let flaky = serve(
        wafi_http::router::Router::new()
            .route(
                "/health",
                wafi_http::router::get(move || {
                    let ok = flag.load(Ordering::SeqCst);
                    async move {
                        if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        }
                    }
                }),
            )
            .fallback(|| async { wafi_http::router::Json(json!({"upstream": "flaky"})) }),
    )
    .await;
    let mut site = proxy_site(
        "hc.test",
        vec![format!("http://{good}"), format!("http://{flaky}")],
        vec![],
    );
    site.health_check = Some(
        toml::from_str("path = \"/health\"\ninterval_secs = 1\nfails = 1\npasses = 1\n").unwrap(),
    );
    let gw = build(Settings::new(
        Config {
            sites: vec![site],
            ..Config::default()
        },
        KeyStore::from_entries(vec![]),
    ))
    .unwrap();
    let app = gw.app.clone();
    for site in app.sites.all() {
        tokio::spawn(wafi_core::probes::health_checks(
            wafi_http::client::Client::new(),
            app.upstream.clone(),
            app.grpc.clone(),
            site,
            app.metrics.upstream_healthy.clone(),
        ));
    }
    let gw = serve(public_router(gw)).await;
    let who = || async {
        let r: Value = client()
            .get(format!("http://{gw}/x"))
            .header("host", "hc.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["upstream"].as_str().unwrap().to_string()
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..6 {
        assert_eq!(who().await, "good", "a failing upstream got traffic");
    }
    healthy.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..6 {
        seen.insert(who().await);
    }
    assert!(
        seen.contains("flaky"),
        "a recovered upstream got no traffic: {seen:?}"
    );
}

#[tokio::test]
async fn forward_auth_guards_sites() {
    use std::sync::{Arc, Mutex};
    let up = upstream("app").await;
    // Auth service: the "session=good" cookie is alice; anything else goes
    // to the login page. Records what it was asked.
    let seen: Arc<Mutex<Vec<HeaderMap>>> = Arc::default();
    let auth = {
        let seen = seen.clone();
        serve(wafi_http::router::Router::new().route(
            "/verify",
            wafi_http::router::get(move |headers: HeaderMap| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(headers.clone());
                    let good = headers
                        .get("cookie")
                        .is_some_and(|c| c.to_str().unwrap().contains("session=good"));
                    if good {
                        (StatusCode::OK, [("remote-user", "alice")], "").into_response()
                    } else {
                        let back = headers["x-forwarded-uri"].to_str().unwrap().to_string();
                        (
                            StatusCode::FOUND,
                            [("location", format!("https://auth.test/login?rd={back}"))],
                            "please sign in",
                        )
                            .into_response()
                    }
                }
            }),
        ))
        .await
    };
    let site = |auth_url: String| Site {
        forward_auth: Some(wafi_core::config::ForwardAuth {
            url: auth_url,
            principal_header: None,
            scopes_header: None,
            copy_headers: vec!["Remote-User".into()],
            exclude_paths: vec!["/public/".into()],
            timeout_ms: 2000,
        }),
        ..proxy_site("app.test", vec![format!("http://{up}")], vec![])
    };
    let gw = gateway(Config {
        sites: vec![site(format!("http://{auth}/verify"))],
        ..Config::default()
    })
    .await;
    let c = client();
    let send = |method: reqwest::Method, path: &str, cookie: Option<&str>| {
        let mut r = c
            .request(method, format!("http://{gw}{path}"))
            .header("host", "app.test")
            .header("remote-user", "admin");
        if let Some(cookie) = cookie {
            r = r.header("cookie", cookie);
        }
        r.send()
    };

    // No session: the auth service's answer, and the upstream is not asked.
    let resp = send(reqwest::Method::POST, "/private/x?y=1", None)
        .await
        .unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(
        resp.headers()["location"],
        "https://auth.test/login?rd=/private/x?y=1"
    );
    assert_eq!(resp.text().await.unwrap(), "please sign in");
    {
        let asked = seen.lock().unwrap();
        let h = asked.last().unwrap();
        assert_eq!(h["x-forwarded-method"], "POST");
        assert_eq!(h["x-forwarded-host"], "app.test");
        assert_eq!(h["x-forwarded-for"], "127.0.0.1");
        assert!(
            h.get("remote-user").is_none(),
            "spoofed identity is not shown to the service"
        );
    }

    // Signed in: the upstream gets the identity from the service only.
    let v: Value = send(reqwest::Method::GET, "/private/x", Some("session=good"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["uri"], "/private/x");
    assert_eq!(v["headers"]["remote-user"], "alice");

    // Excluded paths need no session, and carry no client-made identity.
    let v: Value = send(reqwest::Method::GET, "/public/logo.png", None)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["uri"], "/public/logo.png");
    assert!(v["headers"].get("remote-user").is_none());
    for sneaky in [
        "/public/../private",
        "/public/..;/private",
        "/public/%2e%2e/private",
    ] {
        let resp = send(reqwest::Method::GET, sneaky, None).await.unwrap();
        assert_eq!(resp.status(), 302, "{sneaky}");
    }

    // The service down: closed, not open.
    let dead = wafi_http::testing::refusing_addr();
    let gw = gateway(Config {
        sites: vec![site(format!("http://{dead}/verify"))],
        ..Config::default()
    })
    .await;
    let resp = client()
        .get(format!("http://{gw}/private"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
}

#[tokio::test]
async fn rejects_forged_websocket_101_accept_and_framing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn raw_upstream(raw_response: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(raw_response).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        addr
    }

    // 1. Upstream returns 101 with wrong Sec-WebSocket-Accept -> 502 (no raw tunnel!)
    let bad_accept = raw_upstream(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
    )
    .await;
    // 2. Upstream returns 101 with Content-Length (RFC 9112 smuggling) -> 502!
    let framed_101 = raw_upstream(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nContent-Length: 5\r\n\r\n",
    )
    .await;

    let gw = gateway(Config {
        sites: vec![
            proxy_site(
                "bad-accept.test",
                vec![format!("http://{bad_accept}")],
                vec![],
            ),
            proxy_site("framed.test", vec![format!("http://{framed_101}")], vec![]),
        ],
        ..Config::default()
    })
    .await;

    for host in ["bad-accept.test", "framed.test"] {
        let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
        s.write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        resp.extend_from_slice(&buf[..n]);
        let head = String::from_utf8_lossy(&resp);
        assert!(
            head.starts_with("HTTP/1.1 502"),
            "host={host}: expected 502 on forged/framed 101, got: {head:?}"
        );
    }
}

/// With `discovery`, a request goes to the address its upstream's name has
/// in DNS, under the name (which only the test's DNS server knows).
#[tokio::test]
async fn discovered_addresses_are_dialled_under_their_name() {
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = dns.recv_from(&mut buf).await {
            let mut end = 12;
            while end < n && buf[end] != 0 {
                end += 1 + usize::from(buf[end]);
            }
            let a = buf[end + 2] == 1;
            let mut out = buf[..2].to_vec();
            out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
            out.extend_from_slice(&buf[12..end + 5]);
            if a {
                out.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
            }
            let _ = dns.send_to(&out, from).await;
        }
    });
    let backend = upstream("found").await;
    let name = "backend.wafi-test.internal";
    let mut site = proxy_site(
        "sd.test",
        vec![format!("http://{name}:{}", backend.port())],
        vec![],
    );
    site.discovery = Some(Default::default());
    let gw = build(Settings::new(
        Config {
            sites: vec![site],
            ..Config::default()
        },
        KeyStore::from_entries(vec![]),
    ))
    .unwrap();
    let resolver = wafi_core::dns::CachingResolver::with_resolver(
        wafi_core::dns::Resolver::new(vec![dns_addr]),
        Duration::from_secs(1),
        Duration::from_secs(60),
        Duration::from_secs(60),
        None,
    );
    let sites = gw.app.sites.all();
    let found = sites
        .iter()
        .flat_map(|s| s.routes.iter())
        .find_map(|r| r.upstreams.discovered())
        .unwrap();
    found.refresh(&resolver).await;
    let gw = serve(public_router(gw)).await;
    let r: Value = client()
        .get(format!("http://{gw}/x"))
        .header("host", "sd.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["upstream"], "found");
    assert_eq!(r["headers"]["x-forwarded-host"], "sd.test");
}
