//! The server's timers against slow and silent clients: graceful drain of
//! HTTP/1.1 connections in every waiting state, and HTTP/2's initial
//! settings, drain grace and idle release.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, timeout};
use wafi_http::buf::ConnBuf;
use wafi_http::proto::h2::frame::{
    self, CONNECTION_PREFACE, DEFAULT_MAX_FRAME_SIZE, ErrorCode, FRAME_HEADER_LEN, Frame,
    FrameHeader,
};
use wafi_http::proto::h2::hpack;
use wafi_http::server::{h1, h2};
use wafi_http_types::body::util::Full;
use wafi_http_types::{Request, Response};

async fn h1_server(cfg: h1::ServerConfig, drain: watch::Receiver<bool>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let drain = drain.clone();
            tokio::spawn(h1::serve(
                tcp,
                ConnBuf::new(),
                cfg,
                drain,
                h1::NoopHooks,
                |_| async { Response::new(Full::new(Bytes::from_static(b"ok"))) },
            ));
        }
    });
    addr
}

/// What the server sends until it closes, which it must within `limit`.
async fn until_closed(stream: &mut TcpStream, limit: Duration) -> String {
    let mut out = Vec::new();
    timeout(limit, stream.read_to_end(&mut out))
        .await
        .expect("the server closes")
        .ok();
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

/// One request and its answer on a kept-alive connection.
async fn exchange(stream: &mut TcpStream) -> String {
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: t\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0; 1024];
    while !out.ends_with(b"ok") {
        let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "closed early");
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

#[tokio::test]
async fn http1_drain_closes_every_waiting_connection() {
    // With and without an idle timeout: different waits.
    for idle_timeout in [Some(Duration::from_secs(60)), None] {
        let cfg = h1::ServerConfig {
            header_read_timeout: Duration::from_secs(60),
            idle_timeout,
            drain_grace: Duration::from_millis(400),
            ..Default::default()
        };
        let (drain, drained) = watch::channel(false);
        let addr = h1_server(cfg, drained).await;
        // Never sent a byte; idle after a request; about to send another.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut idle = TcpStream::connect(addr).await.unwrap();
        let mut busy = TcpStream::connect(addr).await.unwrap();
        assert!(!exchange(&mut idle).await.contains("connection: close"));
        exchange(&mut busy).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started = Instant::now();
        drain.send(true).unwrap();
        // A request within the grace is served, and told to go.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let answer = exchange(&mut busy).await;
        assert!(answer.contains("connection: close"), "{idle_timeout:?}");
        for stream in [&mut silent, &mut idle, &mut busy] {
            assert_eq!(until_closed(stream, Duration::from_secs(5)).await, "");
        }
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(3),
            "{idle_timeout:?}: {took:?}"
        );
    }
}

#[tokio::test]
async fn http1_drain_does_not_wait_forever_for_half_a_request() {
    let cfg = h1::ServerConfig {
        header_read_timeout: Duration::from_millis(600),
        drain_grace: Duration::from_millis(100),
        ..Default::default()
    };
    let (drain, drained) = watch::channel(false);
    let addr = h1_server(cfg, drained).await;
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET / HT").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drain.send(true).unwrap();
    let answer = until_closed(&mut slow, Duration::from_secs(5)).await;
    assert!(answer.starts_with("http/1.1 408"), "{answer}");
}

struct H2<IO> {
    io: IO,
    encoder: hpack::Encoder,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> H2<IO> {
    async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.unwrap();
    }

    async fn hello(&mut self) {
        let mut out = CONNECTION_PREFACE.to_vec();
        frame::write_settings(&mut out, &[]);
        frame::write_settings_ack(&mut out);
        self.send(&out).await;
    }

    async fn get(&mut self, stream: u32) {
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":authority", b"t"),
            (b":path", b"/"),
        ];
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        let mut out = Vec::new();
        frame::write_headers_frame(&mut out, stream, &block, true, true);
        self.send(&out).await;
    }

    /// The next frame, or `None` once the server has closed.
    async fn frame(&mut self) -> Option<Frame> {
        let mut head = [0; FRAME_HEADER_LEN];
        timeout(Duration::from_secs(5), self.io.read_exact(&mut head))
            .await
            .expect("a frame or the end")
            .ok()?;
        let head = FrameHeader::parse(&head);
        let mut payload = vec![0; head.length as usize];
        self.io.read_exact(&mut payload).await.ok()?;
        Some(frame::parse_frame(head, payload.into(), DEFAULT_MAX_FRAME_SIZE).unwrap())
    }

    /// The error codes of the GOAWAYs sent until the server closes.
    async fn goaways(&mut self) -> Vec<(u32, ErrorCode)> {
        let mut out = Vec::new();
        while let Some(frame) = self.frame().await {
            if let Frame::GoAway {
                last_stream_id,
                error_code,
                ..
            } = frame
            {
                out.push((last_stream_id, error_code));
            }
        }
        out
    }

    /// Read to the end of `stream`'s response.
    async fn response(&mut self, stream: u32) {
        loop {
            match self.frame().await.expect("open") {
                Frame::Data {
                    stream_id,
                    end_stream: true,
                    ..
                } if stream_id == stream => return,
                Frame::GoAway { error_code, .. } => panic!("GOAWAY {error_code:?}"),
                _ => {}
            }
        }
    }
}

fn h2_server(
    config: h2::H2ServerConfig,
    stuck: bool,
) -> (
    H2<tokio::io::DuplexStream>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (drain, drained) = watch::channel(false);
    let task = tokio::spawn(h2::serve(
        server,
        &[],
        config,
        drained,
        h2::NoopH2Hooks,
        move |_: Request<h2::H2RecvBody>| async move {
            if stuck {
                std::future::pending::<()>().await;
            }
            Response::new(Full::new(Bytes::from_static(b"ok")))
        },
    ));
    let client = H2 {
        io: client,
        encoder: hpack::Encoder::new(),
    };
    (client, drain, task)
}

#[tokio::test]
async fn http2_closes_a_client_that_never_sends_its_settings() {
    let config = h2::H2ServerConfig {
        header_read_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let (mut client, _drain, task) = h2_server(config, false);
    client.send(CONNECTION_PREFACE).await;
    let goaways = client.goaways().await;
    assert_eq!(goaways, [(0, ErrorCode::ProtocolError)]);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .ok();
}

#[tokio::test]
async fn http2_drain_cuts_a_stream_that_outlives_its_grace() {
    let config = h2::H2ServerConfig {
        drain_grace: Duration::from_millis(500),
        ..Default::default()
    };
    let (mut client, drain, task) = h2_server(config, true);
    client.hello().await;
    client.get(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    drain.send(true).unwrap();
    let goaways = client.goaways().await;
    // The warning (any stream may still be on its way), then the last one
    // that will be served.
    assert_eq!(
        goaways,
        [(0x7fff_ffff, ErrorCode::NoError), (1, ErrorCode::NoError)]
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(400) && took < Duration::from_secs(4),
        "{took:?}"
    );
    timeout(Duration::from_secs(5), task)
        .await
        .expect("the connection ends")
        .unwrap()
        .ok();
}

#[tokio::test]
async fn http2_serves_again_after_releasing_an_idle_connections_state() {
    let (mut client, _drain, _task) = h2_server(h2::H2ServerConfig::default(), false);
    client.hello().await;
    client.get(1).await;
    client.response(1).await;
    // Past the second after which an idle connection gives up its buffers.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    client.get(3).await;
    client.response(3).await;
}

#[tokio::test]
async fn http1_request_and_age_caps_close_after_a_response() {
    let by_count = h1::ServerConfig {
        max_requests: 2,
        ..Default::default()
    };
    let by_age = h1::ServerConfig {
        max_age: Duration::from_millis(200),
        ..Default::default()
    };
    for (cfg, pause) in [
        (by_count, Duration::ZERO),
        (by_age, Duration::from_millis(300)),
    ] {
        let (_drain, drained) = watch::channel(false);
        let addr = h1_server(cfg, drained).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        assert!(!exchange(&mut stream).await.contains("connection: close"));
        tokio::time::sleep(pause).await;
        assert!(exchange(&mut stream).await.contains("connection: close"));
        assert_eq!(until_closed(&mut stream, Duration::from_secs(5)).await, "");
    }
}

/// What an overloaded server asks for, turned on by the test.
#[derive(Clone, Default)]
struct Asked {
    close: Arc<AtomicBool>,
    refuse: Arc<AtomicBool>,
}

impl h1::ServerHooks for Asked {
    fn close_connection(&self) -> bool {
        self.close.load(Ordering::Relaxed)
    }
}

impl h2::H2ServerHooks for Asked {
    fn close_connection(&self) -> bool {
        self.close.load(Ordering::Relaxed)
    }
    fn refuse_stream(&self) -> bool {
        self.refuse.load(Ordering::Relaxed)
    }
}

#[tokio::test]
async fn an_overloaded_http1_server_closes_after_the_next_response() {
    let asked = Asked::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hooks = asked.clone();
    let (_drain, drained) = watch::channel(false);
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = h1::serve(
            tcp,
            ConnBuf::new(),
            h1::ServerConfig::default(),
            drained,
            hooks,
            |_| async { Response::new(Full::new(Bytes::from_static(b"ok"))) },
        )
        .await;
    });
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(!exchange(&mut stream).await.contains("connection: close"));
    asked.close.store(true, Ordering::Relaxed);
    assert!(exchange(&mut stream).await.contains("connection: close"));
    assert_eq!(until_closed(&mut stream, Duration::from_secs(5)).await, "");
}

fn h2_overloaded(
    asked: Asked,
    max_concurrent_streams: u32,
) -> (H2<tokio::io::DuplexStream>, watch::Sender<bool>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (drain, drained) = watch::channel(false);
    let config = h2::H2ServerConfig {
        max_concurrent_streams,
        ..Default::default()
    };
    tokio::spawn(h2::serve(
        server,
        &[],
        config,
        drained,
        asked,
        |_: Request<h2::H2RecvBody>| async { Response::new(Full::new(Bytes::from_static(b"ok"))) },
    ));
    let client = H2 {
        io: client,
        encoder: hpack::Encoder::new(),
    };
    (client, drain)
}

/// Frames until `stream` is reset (its code) or answered (None), and the
/// GOAWAYs on the way.
async fn outcome(
    client: &mut H2<tokio::io::DuplexStream>,
    stream: u32,
) -> (Option<ErrorCode>, usize) {
    let mut goaways = 0;
    loop {
        match client.frame().await.expect("open") {
            Frame::Data {
                stream_id,
                end_stream: true,
                ..
            } if stream_id == stream => return (None, goaways),
            Frame::RstStream {
                stream_id,
                error_code,
            } if stream_id == stream => return (Some(error_code), goaways),
            Frame::GoAway { error_code, .. } => {
                assert_eq!(error_code, ErrorCode::NoError);
                goaways += 1;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn an_overloaded_http2_server_refuses_new_streams_then_asks_the_client_to_leave() {
    let asked = Asked::default();
    let (mut client, _drain) = h2_overloaded(asked.clone(), 2);
    client.hello().await;
    client.get(1).await;
    assert_eq!(outcome(&mut client, 1).await, (None, 0));
    asked.refuse.store(true, Ordering::Relaxed);
    for stream in [3, 5, 7] {
        client.get(stream).await;
        assert_eq!(
            outcome(&mut client, stream).await,
            (Some(ErrorCode::RefusedStream), 0)
        );
    }
    // The load gone, the connection serves again.
    asked.refuse.store(false, Ordering::Relaxed);
    client.get(9).await;
    assert_eq!(outcome(&mut client, 9).await, (None, 0));
    // One that keeps asking while refused is sent away (2 x 2 refusals).
    asked.refuse.store(true, Ordering::Relaxed);
    client.get(11).await;
    assert_eq!(
        outcome(&mut client, 11).await,
        (Some(ErrorCode::RefusedStream), 0)
    );
    let mut goaway = false;
    while let Some(frame) = client.frame().await {
        goaway |= matches!(frame, Frame::GoAway { .. });
        if goaway {
            break;
        }
    }
    assert!(goaway);
}

#[tokio::test]
async fn an_overloaded_http2_server_sends_goaway_with_the_next_request() {
    let asked = Asked::default();
    let (mut client, _drain) = h2_overloaded(asked.clone(), 100);
    client.hello().await;
    client.get(1).await;
    assert_eq!(outcome(&mut client, 1).await, (None, 0));
    asked.close.store(true, Ordering::Relaxed);
    client.get(3).await;
    let (reset, mut goaways) = outcome(&mut client, 3).await;
    assert_eq!(reset, None, "the request in flight is served");
    while goaways == 0 {
        if let Some(Frame::GoAway { .. }) = client.frame().await {
            goaways += 1;
        }
    }
}
