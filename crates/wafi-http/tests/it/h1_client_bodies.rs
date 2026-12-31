//! `wafi_http::client::h1` sending request bodies and reading answers from
//! an upstream that is early, slow, or wrong about its framing.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_http::client::h1::{ClientConfig, Origin, ProxyRoute, UpgradeOutcome, send, upgrade};
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::body::{Body, Frame, SizeHint};
use wafi_http_types::{Method, Request};

/// A request body of the given frames, its length declared or not.
struct Frames {
    frames: VecDeque<io::Result<Bytes>>,
    length: Option<u64>,
}

impl Frames {
    fn new(total: usize, length: Option<u64>) -> Self {
        let data = pattern(total);
        Frames {
            frames: data
                .chunks(7000)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect(),
            length,
        }
    }
}

impl Body for Frames {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        Poll::Ready(self.frames.pop_front().map(|f| f.map(Frame::data)))
    }

    fn size_hint(&self) -> SizeHint {
        self.length
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 23) as u8).collect()
}

fn client() -> ClientConfig {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    ClientConfig::new(tls, Duration::from_secs(2))
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

/// The head of `raw` and what follows it.
fn split(raw: &[u8]) -> Option<(String, &[u8])> {
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((
        String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase(),
        &raw[at + 4..],
    ))
}

/// Whether `raw` is a whole request, by its own framing.
fn whole(raw: &[u8]) -> bool {
    let Some((head, body)) = split(raw) else {
        return false;
    };
    if head.contains("transfer-encoding: chunked") {
        return body.ends_with(b"0\r\n\r\n");
    }
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .map_or(0, |n| n.parse::<usize>().unwrap());
    body.len() >= length
}

/// An upstream answering each whole request with `answer`, and what each
/// connection received.
async fn upstream(answer: &'static [u8]) -> (Origin, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = log.clone();
            let at = {
                let mut log = log.lock().unwrap();
                log.push(Vec::new());
                log.len() - 1
            };
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = vec![0; 16 * 1024];
                while let Ok(n @ 1..) = socket.read(&mut buf).await {
                    raw.extend_from_slice(&buf[..n]);
                    log.lock().unwrap()[at] = raw.clone();
                    if whole(&raw) {
                        raw.clear();
                        if socket.write_all(answer).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (origin(addr), seen)
}

fn origin(addr: SocketAddr) -> Origin {
    Origin::parse(&format!("http://{addr}")).unwrap()
}

fn post<B>(body: B) -> Request<B> {
    let mut req = Request::new(body);
    *req.method_mut() = Method::POST;
    *req.uri_mut() = "/upload".parse().unwrap();
    req
}

async fn answered<B>(client: &ClientConfig, origin: &Origin, body: B) -> Vec<u8>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let response = send(client, origin, post(body)).await.expect("sent");
    assert_eq!(response.status(), 200);
    response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

fn unchunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        body = &body[end + 2..];
        if size == 0 {
            assert_eq!(body, b"\r\n", "nothing after the last chunk");
            return out;
        }
        out.extend_from_slice(&body[..size]);
        assert_eq!(&body[size..size + 2], b"\r\n");
        body = &body[size + 2..];
    }
}

#[tokio::test]
async fn streamed_and_buffered_bodies_arrive_as_framed() {
    // With and without a write timeout: two write paths.
    for client in [
        client(),
        client().with_write_timeout(Some(Duration::from_secs(5))),
    ] {
        // Sizes on both sides of each way of writing a body.
        for size in [0, 100, 4096, 40_000, 200_000] {
            for length in [Some(size as u64), None] {
                let (origin, seen) = upstream(OK).await;
                let body = Frames::new(size, length);
                assert_eq!(answered(&client, &origin, body).await, b"ok");
                let raw = seen.lock().unwrap()[0].clone();
                let (head, sent) = split(&raw).unwrap();
                let chunked = head.contains("transfer-encoding: chunked");
                assert_eq!(head.contains("content-length"), !chunked, "one framing");
                if length.is_none() && size > 0 {
                    assert!(chunked, "{size}");
                }
                let sent = if chunked {
                    unchunk(sent)
                } else {
                    sent.to_vec()
                };
                assert_eq!(sent, pattern(size), "{size} {length:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_body_that_disagrees_with_its_length_never_reaches_the_wire_whole() {
    let client = client();
    // Past the 64 KiB a body is collected up to before it is sent.
    for (actual, declared) in [(100_000, 70_000), (70_000, 100_000)] {
        let (origin, seen) = upstream(OK).await;
        let body = Frames::new(actual, Some(declared));
        assert!(send(&client, &origin, post(body)).await.is_err(), "refused");
        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let raw = seen.lock().unwrap()[0].clone();
            let (_, sent) = split(&raw).unwrap();
            // Nothing past the declared length could be read as a request.
            assert!(sent.len() <= declared as usize, "{}", sent.len());
        }
        // The half-sent connection is not used again.
        let body = Frames::new(10, Some(10));
        assert_eq!(answered(&client, &origin, body).await, b"ok");
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn a_body_that_fails_ends_the_request_and_its_connection() {
    let client = client();
    let (origin, seen) = upstream(OK).await;
    let mut body = Frames::new(20_000, None);
    body.frames
        .push_back(Err(io::Error::other("client went away")));
    let error = send(&client, &origin, post(body))
        .await
        .err()
        .expect("failed");
    assert!(!error.is_connect(), "{error}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!whole(&seen.lock().unwrap()[0].clone()), "no last chunk");
    let body = Frames::new(10, Some(10));
    assert_eq!(answered(&client, &origin, body).await, b"ok");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// An upstream that reads nothing until the test ends.
async fn deaf_upstream() -> (Origin, Arc<Mutex<Vec<TcpStream>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = held.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            keep.lock().unwrap().push(socket);
        }
    });
    (origin(addr), held)
}

#[tokio::test]
async fn an_upstream_that_stops_reading_is_given_up_on() {
    let client = client().with_write_timeout(Some(Duration::from_millis(300)));
    for length in [Some(32 << 20), None] {
        let (origin, _held) = deaf_upstream().await;
        let body = Frames::new(32 << 20, length);
        let sent =
            tokio::time::timeout(Duration::from_secs(10), send(&client, &origin, post(body)));
        let error = sent.await.expect("bounded").err().expect("timed out");
        assert!(error.to_string().contains("write timeout"), "{error}");
    }
}

#[tokio::test]
async fn an_answer_that_stops_short_of_its_framing_is_an_error() {
    let cut: [&[u8]; 3] = [
        b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nshort",
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nshort\r\n",
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
    ];
    let client = client();
    for answer in cut {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0; 4096];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(answer).await;
            }
        });
        let mut request = Request::new(Frames::new(0, Some(0)));
        *request.uri_mut() = "/".parse().unwrap();
        let response = send(&client, &origin(addr), request).await.expect("a head");
        response
            .into_body()
            .collect()
            .await
            .expect_err("a truncated or broken body is not a whole one");
    }
}

/// An upstream that reads one head, writes `answer` and closes.
async fn once(answer: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0; 4096];
            while split(&raw).is_none() {
                match socket.read(&mut buf).await {
                    Ok(n @ 1..) => raw.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let _ = socket.write_all(&answer).await;
        }
    });
    addr
}

#[tokio::test]
async fn an_upgrade_the_upstream_does_not_complete_cleanly_is_not_one() {
    let mut headers = wafi_http_types::HeaderMap::new();
    headers.insert("upgrade", "websocket".parse().unwrap());
    headers.insert("connection", "upgrade".parse().unwrap());
    let client = client();
    const SWITCH: &str = "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\
                          connection: upgrade\r\n";
    for (answer, upgraded) in [
        (
            format!("HTTP/1.1 103 Early Hints\r\n\r\n{SWITCH}\r\n"),
            true,
        ),
        // A 101 that also frames a body would desynchronise the tunnel.
        (format!("{SWITCH}content-length: 5\r\n\r\nhello"), false),
        (format!("{SWITCH}transfer-encoding: chunked\r\n\r\n"), false),
        ("HTTP/1.1 101 Switch".to_string(), false),
        (String::new(), false),
    ] {
        let addr = once(answer.clone().into_bytes()).await;
        let outcome = upgrade(&client, &origin(addr), "/ws", &headers).await;
        assert_eq!(
            matches!(outcome, Ok(UpgradeOutcome::Upgraded { .. })),
            upgraded,
            "{answer:?}"
        );
        if !upgraded {
            assert!(outcome.is_err(), "{answer:?}");
        }
    }
}

#[tokio::test]
async fn a_forward_proxy_that_does_not_tunnel_is_a_connect_error() {
    let client = client();
    let oversized = format!("HTTP/1.1 200 OK\r\nx-pad: {}\r\n\r\n", "p".repeat(9000));
    for (answer, error) in [
        (
            "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_string(),
            "refused CONNECT",
        ),
        (
            "SSH-2.0-not-a-proxy\r\n\r\n".to_string(),
            "invalid CONNECT response",
        ),
        (oversized, "oversized CONNECT response"),
        (String::new(), "proxy closed"),
    ] {
        let proxy = once(answer.into_bytes()).await;
        let origin = Origin::parse("https://upstream.invalid/")
            .unwrap()
            .with_proxy(Arc::new(ProxyRoute {
                host: proxy.ip().to_string(),
                port: proxy.port(),
                authorization: None,
            }));
        let mut request = Request::new(Frames::new(0, Some(0)));
        *request.uri_mut() = "/".parse().unwrap();
        request
            .extensions_mut()
            .insert(wafi_http::client::h1::NoConnectPatience);
        let failed = send(&client, &origin, request)
            .await
            .err()
            .expect("no tunnel");
        assert!(failed.is_connect(), "{failed}");
        assert!(failed.to_string().contains(error), "{failed}");
    }
}

/// Reads `socket` until it holds a request head; false at its end.
async fn read_head(socket: &mut TcpStream) -> bool {
    let mut raw = Vec::new();
    let mut buf = [0; 1024];
    while split(&raw).is_none() {
        match socket.read(&mut buf).await {
            Ok(n @ 1..) => raw.extend_from_slice(&buf[..n]),
            _ => return false,
        }
    }
    true
}

/// An upstream that answers `answer` once it has a request's head, reading
/// no body: then closes (`hold`: keeps the connection open, still not
/// reading). `first` answers a whole bodyless request before that, on the
/// same connection.
async fn rejecting(
    first: Option<&'static [u8]>,
    answer: &'static [u8],
    hold: bool,
) -> (Origin, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            if let Some(first) = first {
                assert!(read_head(&mut socket).await);
                socket.write_all(first).await.unwrap();
            }
            if read_head(&mut socket).await {
                let _ = socket.write_all(answer).await;
            }
            if hold {
                held.push(socket);
            }
            // Otherwise dropped with the body unread: the peer is reset.
        }
    });
    (origin(addr), accepted)
}

const TOO_LARGE: &[u8] =
    b"HTTP/1.1 413 Content Too Large\r\ncontent-length: 7\r\nconnection: close\r\n\r\ntoo big";
const UNAUTHORIZED: &[u8] = b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 7\r\n\r\ntoo big";

/// Far past what the socket buffers take.
const BIG: usize = 32 << 20;

async fn status_and_body<B>(client: &ClientConfig, origin: &Origin, body: B) -> (u16, Vec<u8>)
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let response = tokio::time::timeout(Duration::from_secs(20), send(client, origin, post(body)))
        .await
        .expect("bounded")
        .expect("the upstream's answer");
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
}

#[tokio::test]
async fn an_answer_before_the_body_is_read_reaches_the_caller() {
    for client in [
        client(),
        client().with_write_timeout(Some(Duration::from_secs(5))),
    ] {
        for (answer, want) in [(TOO_LARGE, 413), (UNAUTHORIZED, 401)] {
            for length in [Some(BIG as u64), None] {
                let (origin, accepted) = rejecting(None, answer, false).await;
                let body = Frames::new(BIG, length);
                assert_eq!(
                    status_and_body(&client, &origin, body).await,
                    (want, b"too big".to_vec()),
                    "{length:?}"
                );
                // The half-written connection is not used again, even when
                // the answer did not say to close it.
                let body = Frames::new(BIG, length);
                assert_eq!(status_and_body(&client, &origin, body).await.0, want);
                assert_eq!(accepted.load(Ordering::SeqCst), 2);
            }
        }
    }
}

#[tokio::test]
async fn an_answer_before_the_body_on_a_reused_connection_reaches_the_caller() {
    let client = client();
    let (origin, accepted) = rejecting(Some(OK), TOO_LARGE, false).await;
    assert_eq!(
        answered(&client, &origin, Frames::new(0, Some(0))).await,
        b"ok"
    );
    let body = Frames::new(BIG, Some(BIG as u64));
    assert_eq!(status_and_body(&client, &origin, body).await.0, 413);
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "it was reused");
}

/// A `408` on a reused connection is what a server says as it closes an idle
/// one: not an answer to this request.
#[tokio::test]
async fn an_idle_timeout_notice_is_not_taken_for_the_answer() {
    const TIMEOUT: &[u8] =
        b"HTTP/1.1 408 Request Timeout\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    let client = client();
    let (origin, _) = rejecting(Some(OK), TIMEOUT, false).await;
    assert_eq!(
        answered(&client, &origin, Frames::new(0, Some(0))).await,
        b"ok"
    );
    let body = Frames::new(BIG, Some(BIG as u64));
    assert!(send(&client, &origin, post(body)).await.is_err());
}

#[tokio::test]
async fn an_answer_from_an_upstream_that_stops_reading_reaches_the_caller() {
    let client = client().with_write_timeout(Some(Duration::from_millis(500)));
    for length in [Some(BIG as u64), None] {
        let (origin, accepted) = rejecting(None, UNAUTHORIZED, true).await;
        let body = Frames::new(BIG, length);
        assert_eq!(status_and_body(&client, &origin, body).await.0, 401);
        let body = Frames::new(BIG, length);
        assert_eq!(status_and_body(&client, &origin, body).await.0, 401);
        assert_eq!(accepted.load(Ordering::SeqCst), 2, "not pooled");
    }
}
