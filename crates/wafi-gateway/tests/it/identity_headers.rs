//! Identity headers (`Remote-User`, `X-Forwarded-User`, Kong's, Azure's,
//! Google's, AWS's, Next.js's `X-Middleware-Subrequest`, ...) sent by a
//! client never reach an upstream, over HTTP/1.1, HTTP/2, HTTP/3 and
//! WebSocket upgrades; `forward_auth`'s own reach it, and a site's
//! `trusted_identity_headers` are kept.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wafi_auth::keys::KeyStore;
use wafi_common::json::Value;
use wafi_core::config::{Config, ForwardAuth, Site, SiteKind, Tls};
use wafi_core::ext::Gateway;
use wafi_core::identity_headers::{NAMES, PREFIXES};
use wafi_gateway::{Settings, build};
use wafi_http::router::IntoResponse;
use wafi_http_types::{HeaderMap, StatusCode};

/// What an upstream saw: header names and values.
type Seen = BTreeMap<String, String>;

fn seen(headers: &HeaderMap) -> Seen {
    headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

pub(crate) async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// The upstream: echoes the headers it got as JSON; on `/ws` it records
/// them and accepts the WebSocket upgrade.
async fn upstream(upgrades: Arc<Mutex<Vec<Seen>>>) -> SocketAddr {
    let echo = |headers: HeaderMap| async move {
        let h: wafi_common::json::Map = seen(&headers)
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        wafi_http::router::Json(Value::Object(h))
    };
    let ws = move |mut req: wafi_http::router::Request| {
        let upgrades = upgrades.clone();
        async move {
            use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
            upgrades.lock().unwrap().push(seen(req.headers()));
            let key = req
                .headers()
                .get("sec-websocket-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let on_upgrade = req
                .extensions_mut()
                .remove::<wafi_http::server::h1::OnUpgrade>();
            tokio::spawn(async move {
                let Some(u) = on_upgrade else { return };
                let Ok(io) = u.upgraded().await else { return };
                let _socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    io,
                    tokio_tungstenite::tungstenite::protocol::Role::Server,
                    None,
                )
                .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
            wafi_http_types::Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-accept", derive_accept_key(key.as_bytes()))
                .body(wafi_http::Body::empty())
                .unwrap()
        }
    };
    serve(
        wafi_http::router::Router::new()
            .route("/ws", wafi_http::router::get(ws))
            .fallback(echo),
    )
    .await
}

/// The authentication service: every request is alice's; records what it
/// was asked.
async fn auth_service(asked: Arc<Mutex<Vec<Seen>>>) -> SocketAddr {
    serve(wafi_http::router::Router::new().route(
        "/verify",
        wafi_http::router::get(move |headers: HeaderMap| {
            let asked = asked.clone();
            async move {
                asked.lock().unwrap().push(seen(&headers));
                (
                    StatusCode::OK,
                    [
                        ("remote-user", "alice"),
                        ("x-forwarded-email", "alice@example.com"),
                    ],
                    "",
                )
                    .into_response()
            }
        }),
    ))
    .await
}

/// Every identity header, as a client would forge it: each listed name,
/// and a name under each listed prefix, in the case clients write them,
/// and each also spelled with `_` for `-` (read as the same by CGI, WSGI
/// and Rack applications; never trusted).
fn forged() -> Vec<String> {
    let mut names: Vec<String> = NAMES.iter().map(|n| n.to_string()).collect();
    names.extend(PREFIXES.iter().map(|p| format!("{p}user")));
    let underscored: Vec<String> = names.iter().map(|n| n.replace('-', "_")).collect();
    names
        .into_iter()
        .map(|n| {
            n.split('-')
                .map(|w| {
                    let mut c = w.chars();
                    c.next()
                        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>()
                .join("-")
        })
        .chain(underscored)
        .collect()
}

const FORGED_VALUE: &str = "admin";

/// The sites: `plain` (no authentication), `auth` (`forward_auth` copying
/// `Remote-User` and `X-Forwarded-Email`), `trust` (behind another proxy
/// that sets `X-Forwarded-User` and `X-Forwarded-Email`), `named` (as
/// `auth`, its service naming the caller, so that it is asked before
/// dispatch, and `X-Forwarded-User` trusted).
fn sites(up: SocketAddr, auth: SocketAddr) -> Vec<Site> {
    let site = |name: &str| Site {
        name: name.into(),
        hosts: vec![format!("{name}.test")],
        kind: SiteKind::proxy(),
        upstreams: vec![format!("http://{up}")],
        ..Default::default()
    };
    let forward_auth = |principal_header: Option<&str>| {
        Some(ForwardAuth {
            url: format!("http://{auth}/verify"),
            principal_header: principal_header.map(str::to_string),
            scopes_header: None,
            copy_headers: vec!["Remote-User".into(), "X-Forwarded-Email".into()],
            exclude_paths: vec![],
            timeout_ms: 2000,
        })
    };
    vec![
        site("plain"),
        Site {
            forward_auth: forward_auth(None),
            ..site("auth")
        },
        Site {
            forward_auth: forward_auth(Some("Remote-User")),
            trusted_identity_headers: vec!["X-Forwarded-User".into()],
            ..site("named")
        },
        Site {
            trusted_identity_headers: vec!["X-Forwarded-User".into(), "x-forwarded-email".into()],
            ..site("trust")
        },
    ]
}

/// What `site`'s upstream must have seen of a request that carried every
/// forged identity header and `X-Custom: kept`.
fn check(site: &str, got: &Seen, how: &str) {
    assert_eq!(
        got.get("x-custom").map(String::as_str),
        Some("kept"),
        "{site} over {how}: {got:?}"
    );
    for name in forged() {
        let name = name.to_ascii_lowercase();
        let expected = match (site, name.as_str()) {
            ("auth" | "named", "remote-user") => Some("alice"),
            ("auth" | "named", "x-forwarded-email") => Some("alice@example.com"),
            ("trust", "x-forwarded-user" | "x-forwarded-email") | ("named", "x-forwarded-user") => {
                Some(FORGED_VALUE)
            }
            _ => None,
        };
        assert_eq!(
            got.get(&name).map(String::as_str),
            expected,
            "{name} at {site} over {how}"
        );
    }
}

/// The authentication service was not shown the forged identity either,
/// whenever it was asked: only what the site trusts.
fn check_asked(asked: &Mutex<Vec<Seen>>, times: usize) {
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), times);
    for got in asked.iter() {
        let named = got
            .get("x-forwarded-host")
            .is_some_and(|h| h == "named.test");
        for name in forged() {
            let name = name.to_ascii_lowercase();
            let expected = (named && name == "x-forwarded-user").then_some(FORGED_VALUE);
            assert_eq!(got.get(&name).map(String::as_str), expected, "{got:?}");
        }
    }
}

pub(crate) async fn gateway(config: Config) -> Arc<Gateway> {
    build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap()
}

/// The gateway's public listener (plain TCP: HTTP/1.1 and, by its preface,
/// HTTP/2).
pub(crate) async fn listen(gw: &Arc<Gateway>) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let (app, gw) = (gw.app.clone(), gw.clone());
    tokio::spawn(async move {
        wafi_core::edge::serve_public(app, wafi_core::public_service(gw), listener, None, stopped)
            .await
            .unwrap()
    });
    addr
}

#[tokio::test]
async fn identity_headers_from_clients_never_reach_upstreams() {
    let upgrades: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let asked: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let up = upstream(upgrades.clone()).await;
    let auth = auth_service(asked.clone()).await;
    let gw = gateway(Config {
        sites: sites(up, auth),
        ..Config::default()
    })
    .await;
    let addr = listen(&gw).await;
    let forged = forged();

    // HTTP/1.1.
    let client = reqwest::Client::new();
    for site in ["plain", "auth", "trust", "named"] {
        let mut request = client
            .get(format!("http://{addr}/page"))
            .header("host", format!("{site}.test"))
            .header("x-custom", "kept");
        for name in &forged {
            request = request.header(name.as_str(), FORGED_VALUE);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200, "{site}");
        let got: Seen = wafi_common::json::from_slice(&response.bytes().await.unwrap()).unwrap();
        check(site, &got, "HTTP/1.1");
    }
    // HTTP/2 (prior knowledge).
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    for site in ["plain", "auth", "trust", "named"] {
        let mut request =
            hyper::Request::get(format!("http://{site}.test/page")).header("x-custom", "kept");
        for name in &forged {
            request = request.header(name.as_str(), FORGED_VALUE);
        }
        let response = sender
            .send_request(
                request
                    .body(http_body_util1::Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{site}");
        let body = http_body_util1::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        let got: Seen = wafi_common::json::from_slice(&body).unwrap();
        check(site, &got, "HTTP/2");
    }

    // WebSocket upgrades.
    for site in ["plain", "auth", "trust", "named"] {
        let mut request =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                format!("ws://{addr}/ws"),
            )
            .unwrap();
        let headers = request.headers_mut();
        headers.insert("host", format!("{site}.test").parse().unwrap());
        headers.insert("x-custom", "kept".parse().unwrap());
        for name in &forged {
            headers.insert(
                http1::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                FORGED_VALUE.parse().unwrap(),
            );
        }
        let (_ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
        assert_eq!(response.status(), 101, "{site}");
        let got = upgrades.lock().unwrap().pop().unwrap();
        check(site, &got, "a WebSocket upgrade");
    }
    // `auth` and `named`, over each of the three.
    check_asked(&asked, 6);
}

/// An HTTP/3 client trusting `cert`.
pub(crate) async fn h3_client(
    cert: rustls::pki_types::CertificateDer<'static>,
    server: SocketAddr,
) -> h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(server, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        drop(endpoint);
    });
    send
}

#[tokio::test]
async fn identity_headers_from_clients_never_reach_upstreams_over_http3() {
    use bytes::Buf;
    let asked: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let up = upstream(Arc::default()).await;
    let auth = auth_service(asked.clone()).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-identity-h3");
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let gw = gateway(Config {
        sites: sites(up, auth),
        tls: Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        }),
        http3: true,
        ..Config::default()
    })
    .await;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let tls = wafi_core::edge::tls_config(&gw.app).unwrap().unwrap();
    tokio::spawn(wafi_core::http3::serve(
        gw.app.clone(),
        wafi_core::public_router(gw.clone()),
        socket,
        tls.config,
        stopped,
    ));
    let mut h3 = h3_client(generated.cert.der().clone(), udp).await;
    for site in ["plain", "auth", "trust", "named"] {
        let mut request =
            http1::Request::get(format!("https://{site}.test/page")).header("x-custom", "kept");
        for name in forged() {
            request = request.header(name.as_str(), FORGED_VALUE);
        }
        let mut stream = h3.send_request(request.body(()).unwrap()).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), 200, "{site}");
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let got: Seen = wafi_common::json::from_slice(&body).unwrap();
        check(site, &got, "HTTP/3");
    }
    check_asked(&asked, 2);
}

/// The trailers a client sends: every forged identity header and
/// `X-Custom`.
fn forged_trailers() -> http1::HeaderMap {
    let mut trailers = http1::HeaderMap::new();
    trailers.insert("x-custom", "kept".parse().unwrap());
    for name in forged() {
        trailers.insert(
            http1::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            FORGED_VALUE.parse().unwrap(),
        );
    }
    trailers
}

/// An h2c upstream answering as a gRPC server does, recording each
/// request's trailers.
async fn trailer_upstream(got: Arc<Mutex<Vec<Seen>>>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let got = got.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let got = got.clone();
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                        }
                        let trailers = body.trailers().await.unwrap().unwrap_or_default();
                        got.lock().unwrap().push(
                            trailers
                                .iter()
                                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
                                .collect(),
                        );
                        let response = http1::Response::builder()
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                    });
                }
            });
        }
    });
    addr
}

/// An HTTP/1.1 upstream recording each request's bytes as they arrived.
async fn raw_upstream(got: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let got = got.clone();
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    bytes.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
                    let done = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        if head.contains("transfer-encoding: chunked") {
                            body.ends_with("\r\n\r\n")
                        } else {
                            body.len() >= 5
                        }
                    });
                    if done || n == 0 {
                        got.lock().unwrap().push(text);
                        break;
                    }
                }
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

/// The body reached the upstream and no forged trailer did.
fn check_raw(got: &str, how: &str) {
    assert!(got.contains("hello"), "{how}: {got:?}");
    for name in forged() {
        let name = name.to_ascii_lowercase();
        assert!(!got.contains(&format!("\r\n{name}:")), "{name} over {how}");
    }
}

#[tokio::test]
async fn identity_trailers_from_clients_never_reach_upstreams() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let grpc: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let raw: Arc<Mutex<Vec<String>>> = Arc::default();
    let h2c = trailer_upstream(grpc.clone()).await;
    let h1 = raw_upstream(raw.clone()).await;
    let auth = auth_service(Arc::default()).await;
    let mut all: Vec<Site> = sites(h2c, auth)
        .into_iter()
        .map(|s| Site { grpc: true, ..s })
        .collect();
    all.push(Site {
        name: "raw".into(),
        hosts: vec!["raw.test".into()],
        kind: SiteKind::proxy(),
        upstreams: vec![format!("http://{h1}")],
        ..Default::default()
    });
    let dir = wafi_common::scratch::Scratch::dir("wafi-identity-trailers");
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let gw = gateway(Config {
        sites: all,
        tls: Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        }),
        http3: true,
        ..Config::default()
    })
    .await;
    let addr = listen(&gw).await;

    // HTTP/2 to an HTTP/2 upstream, which is sent trailers.
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    for site in ["plain", "auth", "trust"] {
        let request = http1::Request::post(format!("http://{site}.test/test.Echo/Unary"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        // An empty gRPC message, then the trailers.
        send.send_data(bytes::Bytes::from_static(&[0; 5]), false)
            .unwrap();
        send.send_trailers(forged_trailers()).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.headers()["grpc-status"], "0", "{site}");
        client = client.ready().await.unwrap();
        let got = grpc.lock().unwrap().pop().unwrap();
        assert_eq!(
            got.get("x-custom").map(String::as_str),
            Some("kept"),
            "{site}: {got:?}"
        );
        for name in forged() {
            let name = name.to_ascii_lowercase();
            let trusted = site == "trust"
                && matches!(name.as_str(), "x-forwarded-user" | "x-forwarded-email");
            assert_eq!(
                got.get(&name).map(String::as_str),
                trusted.then_some(FORGED_VALUE),
                "{name} at {site} in HTTP/2 trailers"
            );
        }
    }

    // HTTP/1.1 chunked trailers.
    let mut request = String::from(
        "POST /p HTTP/1.1\r\nhost: raw.test\r\ntransfer-encoding: chunked\r\n\
         connection: close\r\n\r\n5\r\nhello\r\n0\r\n",
    );
    for name in forged() {
        request.push_str(&format!("{name}: {FORGED_VALUE}\r\n"));
    }
    request.push_str("\r\n");
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = [0; 12];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200");
    check_raw(&raw.lock().unwrap().pop().unwrap(), "HTTP/1.1");

    // HTTP/3 trailers.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let tls = wafi_core::edge::tls_config(&gw.app).unwrap().unwrap();
    tokio::spawn(wafi_core::http3::serve(
        gw.app.clone(),
        wafi_core::public_router(gw.clone()),
        socket,
        tls.config,
        stopped,
    ));
    let mut h3 = h3_client(generated.cert.der().clone(), udp).await;
    let request = http1::Request::post("https://raw.test/p").body(()).unwrap();
    let mut stream = h3.send_request(request).await.unwrap();
    stream
        .send_data(bytes::Bytes::from_static(b"hello"))
        .await
        .unwrap();
    stream.send_trailers(forged_trailers()).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    check_raw(&raw.lock().unwrap().pop().unwrap(), "HTTP/3");
}

/// Headers only the gateway sets or removes for a backend, spelled with
/// `_`: CGI, WSGI, Rack and PHP applications read them as the gateway's
/// own.
const ALIASES: &[&str] = &[
    "X_Forwarded_For",
    "X_Real_IP",
    "X_Forwarded_Proto",
    "X-Forwarded_Host",
    "X_Forwarded_Prefix",
    "X_Forwarded_Port",
    "X_Forwarded_Scheme",
    "X_Forwarded_Ssl",
    "X_Forwarded_Server",
    "X_Url_Scheme",
    "Front_End_Https",
    "X_Original_URL",
    "X_Rewrite_URL",
    "Client_Cert",
    "Client_Cert_Chain",
    "X_Forwarded_Client_Cert",
    "X_SSL_Client_Cert",
    "X_Client_Cert",
    "SSL_Client_Cert",
    "X_WaFi_Principal",
    "X_WaFi_Principal_Name",
    // `forward_auth`'s `copy_headers`.
    "X_User_Role",
];

/// The same for what only an upstream is sent (the authentication service
/// sees the client's).
const UPSTREAM_ALIASES: &[&str] = &[
    // `upstream_auth`'s header.
    "X_Api_Key",
    // `origin_auth`'s header.
    "X_Origin_Proof",
    // Request header rules: one set, one removed.
    "X_Tenant",
    "X_Debug",
];

/// Headers with `_` that name nothing of the gateway's.
const KEPT: &str = "x_custom_name";

fn alias_sites(up: SocketAddr, auth: SocketAddr, dir: &std::path::Path) -> Vec<Site> {
    let secret = dir.join("secret");
    std::fs::write(&secret, "0123456789012345678901234567890123456789").unwrap();
    let key = dir.join("upstream.key");
    std::fs::write(&key, "upstream-key").unwrap();
    let site = |name: &str| Site {
        name: name.into(),
        hosts: vec![format!("{name}.test")],
        kind: SiteKind::proxy(),
        upstreams: vec![format!("http://{up}")],
        ..Default::default()
    };
    vec![Site {
        forward_auth: Some(ForwardAuth {
            url: format!("http://{auth}/verify"),
            principal_header: None,
            scopes_header: None,
            copy_headers: vec!["X-User-Role".into()],
            exclude_paths: vec!["/open".into()],
            timeout_ms: 2000,
        }),
        upstream_auth: Some(
            toml::from_str(&format!(
                "kind = \"api_key\"\nkey_file = {key:?}\nheader = \"X-Api-Key\""
            ))
            .unwrap(),
        ),
        origin_auth: Some(
            toml::from_str(&format!(
                "secret_file = {secret:?}\nheader = \"x-origin-proof\""
            ))
            .unwrap(),
        ),
        headers: toml::from_str("[request]\nset = { X-Tenant = \"a\" }\nremove = [\"X-Debug\"]")
            .unwrap(),
        ..site("all")
    }]
}

fn check_aliases(got: &Seen, how: &str) {
    for name in ALIASES.iter().chain(UPSTREAM_ALIASES) {
        let name = name.to_ascii_lowercase();
        assert_eq!(got.get(&name), None, "{name} over {how}");
    }
    assert_eq!(got.get(KEPT).map(String::as_str), Some("kept"), "{how}");
}

/// What the gateway itself sent under these names is the only value.
fn check_gateway_values(got: &Seen, how: &str) {
    assert_eq!(got["x-forwarded-for"], "127.0.0.1", "{how}");
    assert_eq!(got["x-api-key"], "upstream-key", "{how}");
    assert_eq!(got["x-tenant"], "a", "{how}");
    assert!(got["x-origin-proof"] != FORGED_VALUE, "{how}");
}

#[tokio::test]
async fn underscore_spellings_of_gateway_headers_never_reach_upstreams() {
    let upgrades: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let asked: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let up = upstream(upgrades.clone()).await;
    let auth = auth_service(asked.clone()).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-aliases");
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let gw = gateway(Config {
        sites: alias_sites(up, auth, &dir),
        tls: Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        }),
        http3: true,
        ..Config::default()
    })
    .await;
    let addr = listen(&gw).await;
    // The authentication service is asked with two headers of its own.
    let auth_only = ["X_Forwarded_Uri", "X_Forwarded_Method"];
    let forged: Vec<&str> = [ALIASES, UPSTREAM_ALIASES, &auth_only].concat();
    let check_asked = |how: &str| {
        for got in asked.lock().unwrap().drain(..) {
            for name in ALIASES.iter().chain(&auth_only) {
                let name = name.to_ascii_lowercase();
                assert_eq!(got.get(&name), None, "{name} asked over {how}");
            }
        }
    };

    let client = reqwest::Client::new();
    // `/open` is excluded from `forward_auth` and carries them no further.
    for path in ["/page", "/open"] {
        let mut request = client
            .get(format!("http://{addr}{path}"))
            .header("host", "all.test")
            .header(KEPT, "kept");
        for name in &forged {
            request = request.header(*name, FORGED_VALUE);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200, "{path}");
        let got: Seen = wafi_common::json::from_slice(&response.bytes().await.unwrap()).unwrap();
        check_aliases(&got, "HTTP/1.1");
        check_gateway_values(&got, "HTTP/1.1");
    }
    check_asked("HTTP/1.1");

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    let mut request = hyper::Request::get("http://all.test/page").header(KEPT, "kept");
    for name in &forged {
        request = request.header(*name, FORGED_VALUE);
    }
    let response = sender
        .send_request(
            request
                .body(http_body_util1::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = http_body_util1::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let got: Seen = wafi_common::json::from_slice(&body).unwrap();
    check_aliases(&got, "HTTP/2");
    check_gateway_values(&got, "HTTP/2");
    check_asked("HTTP/2");

    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{addr}/ws"
        ))
        .unwrap();
    let headers = request.headers_mut();
    headers.insert("host", "all.test".parse().unwrap());
    headers.insert(KEPT, "kept".parse().unwrap());
    for name in &forged {
        headers.insert(
            http1::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            FORGED_VALUE.parse().unwrap(),
        );
    }
    let (_ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    let got = upgrades.lock().unwrap().pop().unwrap();
    check_aliases(&got, "a WebSocket upgrade");
    check_gateway_values(&got, "a WebSocket upgrade");
    check_asked("a WebSocket upgrade");

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let tls = wafi_core::edge::tls_config(&gw.app).unwrap().unwrap();
    tokio::spawn(wafi_core::http3::serve(
        gw.app.clone(),
        wafi_core::public_router(gw.clone()),
        socket,
        tls.config,
        stopped,
    ));
    let mut h3 = h3_client(generated.cert.der().clone(), udp).await;
    let mut request = http1::Request::get("https://all.test/page").header(KEPT, "kept");
    for name in &forged {
        request = request.header(*name, FORGED_VALUE);
    }
    let mut stream = h3.send_request(request.body(()).unwrap()).await.unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        let length = bytes::Buf::remaining(&chunk);
        body.extend_from_slice(&bytes::Buf::copy_to_bytes(&mut chunk, length));
    }
    let got: Seen = wafi_common::json::from_slice(&body).unwrap();
    check_aliases(&got, "HTTP/3");
    check_gateway_values(&got, "HTTP/3");
    check_asked("HTTP/3");
}

/// A client's trailers cannot name what the gateway names either (HTTP/2,
/// whose trailers reach the upstream).
#[tokio::test]
async fn gateway_header_names_in_trailers_never_reach_upstreams() {
    let grpc: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let h2c = trailer_upstream(grpc.clone()).await;
    let auth = auth_service(Arc::default()).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-alias-trailers");
    std::fs::create_dir_all(&dir).unwrap();
    let sites = alias_sites(h2c, auth, &dir)
        .into_iter()
        .map(|s| Site { grpc: true, ..s })
        .collect();
    let gw = gateway(Config {
        sites,
        ..Config::default()
    })
    .await;
    let addr = listen(&gw).await;
    // Both spellings: trailers carry nothing the gateway set.
    let names: Vec<String> = [ALIASES, UPSTREAM_ALIASES]
        .concat()
        .iter()
        .flat_map(|n| [n.to_string(), n.replace('_', "-")])
        .collect();
    let mut trailers = http1::HeaderMap::new();
    trailers.insert(KEPT, "kept".parse().unwrap());
    for name in &names {
        trailers.insert(
            http1::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            FORGED_VALUE.parse().unwrap(),
        );
    }
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http1::Request::post("http://all.test/test.Echo/Unary")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    send.send_data(bytes::Bytes::from_static(&[0; 5]), false)
        .unwrap();
    send.send_trailers(trailers).unwrap();
    assert_eq!(response.await.unwrap().headers()["grpc-status"], "0");
    let got = grpc.lock().unwrap().pop().unwrap();
    assert_eq!(got.get(KEPT).map(String::as_str), Some("kept"), "{got:?}");
    for name in &names {
        let name = name.to_ascii_lowercase();
        assert_eq!(got.get(&name), None, "{name} in HTTP/2 trailers");
    }
}
