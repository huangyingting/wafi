//! Shutdown and reload drain (`[timeouts] shutdown_drain_ms`): clients
//! that have sent nothing are closed at once, connections waiting for a
//! request within the drain grace (a request then is answered); requests
//! in flight finish within the bound and are cut after it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Site, SiteKind, Timeouts, Tls};
use wafi_core::ext::Gateway;
use wafi_gateway::{Settings, build};

/// The gateway's public listener, served until `stop` turns true; the task
/// ends when the drain is over.
async fn listen(
    gw: &Arc<Gateway>,
) -> (
    SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (app, gw) = (gw.app.clone(), gw.clone());
    let served = tokio::spawn(async move {
        let tls = wafi_core::edge::tls_config(&app).unwrap();
        wafi_core::edge::serve_public(app, wafi_core::public_service(gw), listener, tls, stopped)
            .await
            .unwrap()
    });
    (addr, stop, served)
}

fn gateway(config: Config) -> Arc<Gateway> {
    build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap()
}

/// How long the listener takes to finish draining after `stop`.
async fn stop_and_time(
    stop: tokio::sync::watch::Sender<bool>,
    served: tokio::task::JoinHandle<()>,
) -> Duration {
    let started = Instant::now();
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(60), served)
        .await
        .expect("the drain never ended")
        .unwrap();
    started.elapsed()
}

#[tokio::test]
async fn connections_without_a_request_in_flight_close_within_the_grace() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-shutdown-idle");
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = generated.cert.pem();
    std::fs::write(dir.join("cert.pem"), &cert_pem).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let gw = gateway(Config {
        tls: Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        }),
        timeouts: Timeouts {
            shutdown_drain_ms: 20_000,
            ..Timeouts::default()
        },
        ..Config::default()
    });
    let (addr, stop, served) = listen(&gw).await;

    // Idle keep-alive connections after a request, over HTTP/1.1 and HTTP/2.
    let mut idle = Vec::new();
    for http2 in [false, true] {
        let mut client = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap())
            .resolve("localhost", addr)
            .pool_idle_timeout(Duration::from_secs(120));
        if !http2 {
            client = client.http1_only();
        }
        let client = client.build().unwrap();
        let response = client
            .get(format!("https://localhost:{}/healthz", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.version() == reqwest::Version::HTTP_2,
            http2,
            "the protocol asked for"
        );
        response.text().await.unwrap();
        idle.push(client);
    }
    // Silent connections (no TLS handshake begun: a flood's), and an
    // unfinished handshake (half a ClientHello).
    let mut silent = Vec::new();
    for _ in 0..10 {
        silent.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let mut half = tokio::net::TcpStream::connect(addr).await.unwrap();
    half.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    let stopping = tokio::spawn(stop_and_time(stop, served));
    // Clients that have sent nothing are closed at once.
    for mut conn in silent {
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_millis(500), conn.read(&mut buf))
            .await
            .expect("a silent connection left open while draining");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    }
    // An idle keep-alive connection may still send a request during the
    // drain grace (2 s): it is answered and told to close. (A client that
    // sends just as draining starts must not lose its request: a reload
    // under load did when idle connections closed at once.)
    tokio::time::sleep(Duration::from_millis(500).saturating_sub(started.elapsed())).await;
    let response = idle[0]
        .get(format!("https://localhost:{}/healthz", addr.port()))
        .send()
        .await
        .expect("a request on an idle connection during the drain grace");
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["connection"], "close");
    // A handshake under way gets the grace too, then is closed.
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(3), half.read(&mut buf))
        .await
        .expect("an unfinished handshake left open after the drain grace");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    let took = stopping.await.unwrap();
    eprintln!(
        "stopped in {took:?} with 2 idle keep-alive, 10 silent and 1 half-handshake connections"
    );
    assert!(
        took < Duration::from_millis(3_500),
        "{took:?} to stop with no request in flight (drain grace 2 s, bound 20 s)"
    );
}

/// An upstream answering `/slow/<ms>` after that many milliseconds, and
/// echoing WebSocket messages on `/ws`.
async fn slow_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws = |mut req: wafi_http::router::Request| async move {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, protocol::Role};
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
            let mut socket =
                tokio_tungstenite::WebSocketStream::from_raw_socket(io, Role::Server, None).await;
            while let Some(Ok(message)) = socket.next().await {
                if message.is_text() && socket.send(message).await.is_err() {
                    return;
                }
            }
        });
        wafi_http_types::Response::builder()
            .status(wafi_http_types::StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", derive_accept_key(key.as_bytes()))
            .body(wafi_http::Body::empty())
            .unwrap()
    };
    let router = wafi_http::router::Router::new()
        .route("/ws", wafi_http::router::get(ws))
        .fallback(|uri: wafi_http_types::Uri| async move {
            let ms: u64 = uri
                .path()
                .rsplit('/')
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            format!("slept {ms}")
        });
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

#[tokio::test]
async fn requests_in_flight_finish_within_the_bound_and_are_cut_after_it() {
    let up = slow_upstream().await;
    let gw = gateway(Config {
        sites: vec![Site {
            name: "app".into(),
            hosts: vec!["app.test".into()],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{up}")],
            ..Default::default()
        }],
        timeouts: Timeouts {
            shutdown_drain_ms: 2_000,
            ..Timeouts::default()
        },
        ..Config::default()
    });
    let (addr, stop, served) = listen(&gw).await;
    let client = reqwest::Client::new();
    let get = |ms: u64| {
        client
            .get(format!("http://{addr}/slow/{ms}"))
            .header("host", "app.test")
            .send()
    };
    let (within, beyond) = (tokio::spawn(get(1_000)), tokio::spawn(get(10_000)));
    // A WebSocket: a stream in flight, too.
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{addr}/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "app.test".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let websocket = tokio::spawn(async move {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        // Still relayed while the drain lasts...
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        ws.send(Message::Text("during".into())).await.unwrap();
        let echo = ws.next().await.unwrap().unwrap();
        assert_eq!(echo.into_text().unwrap().as_str(), "during");
        // ... and closed at its end.
        let started = Instant::now();
        loop {
            match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
                Ok(Some(Ok(Message::Close(_))) | Some(Err(_)) | None) => break,
                Ok(Some(Ok(_))) => continue,
                Err(_) => panic!("the WebSocket outlived the drain"),
            }
        }
        started.elapsed()
    });
    let took = stop_and_time(stop, served).await;
    eprintln!(
        "stopped in {took:?} with a 1 s and a 10 s request and a WebSocket in flight (bound 2 s)"
    );
    assert!(
        took >= Duration::from_millis(1_900) && took < Duration::from_secs(4),
        "{took:?}: the drain bound is 2 s"
    );
    // The request that ends within the bound is answered, and told to
    // close its connection.
    let response = within.await.unwrap().unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["connection"], "close");
    assert_eq!(response.text().await.unwrap(), "slept 1000");
    // The one that would end after it is cut.
    assert!(beyond.await.unwrap().is_err(), "cut at the drain bound");
    let closed_after = websocket.await.unwrap();
    assert!(closed_after < Duration::from_secs(2), "{closed_after:?}");
}
