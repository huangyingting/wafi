//! A client that goes away from a server-sent event stream relayed by the
//! proxy (issue #191): the stream writes once a minute, so the gateway
//! would notice the client only at the next event; it reads the client's
//! side meanwhile (HTTP/1.1), or sees the connection end (HTTP/2, HTTP/3),
//! and closes the upstream connection within a second.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Site, SiteKind, Tls};
use wafi_core::ext::Gateway;
use wafi_gateway::{Settings, build};

/// An upstream that answers every request with an event stream: one event,
/// then nothing for a minute. Each connection's end (the gateway closing
/// it) is sent on `closed`.
async fn upstream(closed: mpsc::UnboundedSender<Instant>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let closed = closed.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let event = b"data: one\n\n";
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                     cache-control: no-cache\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n",
                    event.len()
                );
                let _ = s.write_all(response.as_bytes()).await;
                let _ = s.write_all(event).await;
                let _ = s.write_all(b"\r\n").await;
                // The next event is a minute away; the gateway may only end
                // the connection.
                let _ = tokio::time::timeout(Duration::from_secs(60), s.read(&mut buf)).await;
                let _ = closed.send(Instant::now());
            });
        }
    });
    addr
}

fn config(up: SocketAddr) -> Config {
    Config {
        sites: vec![Site {
            name: "events".into(),
            hosts: vec!["events.test".into()],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{up}")],
            ..Default::default()
        }],
        ..Config::default()
    }
}

fn gateway(config: Config) -> Arc<Gateway> {
    build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap()
}

/// The gateway's public listener (plain TCP: HTTP/1.1 and HTTP/2).
fn listen(gw: &Arc<Gateway>) -> SocketAddr {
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

/// Wait for the upstream connection to end, `gone` after the client went.
async fn upstream_closed_within_a_second(
    closed: &mut mpsc::UnboundedReceiver<Instant>,
    gone: Instant,
    how: &str,
) {
    let at = tokio::time::timeout(Duration::from_secs(5), closed.recv())
        .await
        .unwrap_or_else(|_| panic!("{how}: the upstream connection outlived its client"))
        .unwrap();
    let after = at.saturating_duration_since(gone);
    assert!(
        after < Duration::from_secs(1),
        "{how}: the upstream connection closed {after:?} after its client"
    );
}

#[tokio::test]
async fn an_event_stream_ends_upstream_when_its_client_goes_away() {
    let (closed_tx, mut closed) = mpsc::unbounded_channel();
    let gw = gateway(config(upstream(closed_tx).await));
    let addr = listen(&gw);

    // HTTP/1.1: the client reads the first event and closes.
    for half_close in [false, true] {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /events HTTP/1.1\r\nHost: events.test\r\nAccept: text/event-stream\r\n\r\n",
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !got.windows(9).any(|w| w == b"data: one") {
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .expect("the first event")
                .unwrap();
            assert!(n > 0, "{}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
        }
        let gone = Instant::now();
        if half_close {
            s.shutdown().await.unwrap();
        } else {
            drop(s);
        }
        let how = if half_close {
            "HTTP/1.1, client shut its side"
        } else {
            "HTTP/1.1"
        };
        upstream_closed_within_a_second(&mut closed, gone, how).await;
    }

    // HTTP/2 (prior knowledge): the client's connection ends.
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    let driver = tokio::spawn(connection);
    let response = sender
        .send_request(
            hyper::Request::get("http://events.test/events")
                .body(http_body_util1::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let frame = tokio::time::timeout(
        Duration::from_secs(5),
        http_body_util1::BodyExt::frame(&mut body),
    )
    .await
    .expect("the first event")
    .unwrap()
    .unwrap();
    assert!(
        frame
            .data_ref()
            .is_some_and(|d| d.starts_with(b"data: one"))
    );
    let gone = Instant::now();
    drop(body);
    drop(sender);
    driver.abort();
    upstream_closed_within_a_second(&mut closed, gone, "HTTP/2").await;
}

#[tokio::test]
async fn an_event_stream_ends_upstream_when_its_http3_client_goes_away() {
    use bytes::Buf;
    let (closed_tx, mut closed) = mpsc::unbounded_channel();
    let dir = wafi_common::scratch::Scratch::dir("wafi-client-gone-h3");
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let gw = gateway(Config {
        tls: Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        }),
        http3: true,
        ..config(upstream(closed_tx).await)
    });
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

    let mut roots = rustls::RootCertStore::empty();
    roots.add(generated.cert.der().clone()).unwrap();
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
        endpoint.connect(udp, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut stream = send
        .send_request(
            http1::Request::get("https://events.test/events")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), 200);
    let mut chunk = tokio::time::timeout(Duration::from_secs(5), stream.recv_data())
        .await
        .expect("the first event")
        .unwrap()
        .unwrap();
    assert!(
        chunk
            .copy_to_bytes(chunk.remaining())
            .starts_with(b"data: one")
    );
    // The client's connection ends.
    let gone = Instant::now();
    conn.close(0u32.into(), b"gone");
    drop(stream);
    drop(send);
    drive.abort();
    upstream_closed_within_a_second(&mut closed, gone, "HTTP/3").await;
    endpoint.wait_idle().await;
}
