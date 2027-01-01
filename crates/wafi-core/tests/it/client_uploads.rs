//! A client's upload that fails, stalls or is slow is not the upstream's
//! failure: the circuit stays closed and the next request reaches it.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use wafi_core::config::Config;
use wafi_core::{App, public_router};
use wafi_http_types::body::{Body, Frame};

struct Gateway {
    addr: SocketAddr,
    app: Arc<App>,
}

impl Gateway {
    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// The upstream was not held to have failed, and serves the next request.
    async fn assert_upstream_unharmed(&self, what: &str) {
        let trips: Vec<String> = self
            .app
            .metrics
            .render()
            .lines()
            .filter(|l| l.contains("upstream_circuit_trips_total{"))
            .map(str::to_string)
            .collect();
        assert!(trips.is_empty(), "{what}: {trips:?}");
        assert_eq!(get(self.addr).await, 200, "{what}");
    }
}

/// A gateway with the WAF off (so request bodies stream), proxying to
/// `upstream` with `config` added. The circuit trips on one failure.
async fn gateway(upstream: SocketAddr, config: &str) -> Gateway {
    let dir = wafi_common::scratch::Scratch::dir("wafi-uploads");
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        "[defaults]\nwaf = { mode = \"off\" }\n[floor]\nmode = \"off\"\n",
    )
    .unwrap();
    let full = format!(
        "admin_token_file = \"unused\"\n[security]\npolicy_file = {:?}\n{config}\n\
         [[sites]]\nname = \"t\"\nhosts = [\"t.example\", \"127.0.0.1\"]\nmax_body_bytes = 1000000\n\
         upstreams = [\"http://{upstream}\"]\n",
        policy.display().to_string(),
    );
    let config: Config = toml::from_str(&full).expect("valid config");
    config.validate().expect("config validates");
    let app = App::new(config, "test-admin".into()).expect("app builds");
    let gw = wafi_core::ext::Gateway::new(app.clone(), vec![]).expect("gateway builds");
    let router = public_router(gw);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _dir = dir;
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    Gateway { addr, app }
}

/// An upstream answering 200 once it has the whole request. With `patience`,
/// it closes a connection whose body has not all come by then.
async fn upstream(patience: Option<Duration>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let serve = async {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 16 * 1024];
                    loop {
                        if complete(&buf) {
                            let _ = socket
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                                      Connection: close\r\n\r\nok",
                                )
                                .await;
                            return;
                        }
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                };
                match patience {
                    Some(patience) => {
                        let _ = tokio::time::timeout(patience, serve).await;
                    }
                    None => serve.await,
                }
            });
        }
    });
    addr
}

/// Whether `buf` holds a whole request.
fn complete(buf: &[u8]) -> bool {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    if head.contains("transfer-encoding: chunked") {
        return buf.ends_with(b"0\r\n\r\n");
    }
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
        .unwrap_or(0);
    buf.len() >= end + 4 + length
}

fn head(length: usize) -> String {
    format!(
        "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/octet-stream\r\n\
         Content-Length: {length}\r\nConnection: close\r\n\r\n"
    )
}

/// The response's status, or 0 for a connection closed without one.
async fn status_of(stream: &mut TcpStream) -> u16 {
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut response))
        .await
        .expect("an answer or a close");
    String::from_utf8_lossy(&response)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

async fn get(gateway: SocketAddr) -> u16 {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    status_of(&mut stream).await
}

/// Small bodies are read before the upstream is dialled, large ones streamed
/// to it: both.
const LENGTHS: [usize; 2] = [1_000, 200_000];

#[tokio::test]
async fn an_aborted_upload_does_not_open_the_circuit() {
    for length in LENGTHS {
        let gateway = gateway(upstream(None).await, "").await;
        for _ in 0..3 {
            let mut stream = gateway.connect().await;
            stream.write_all(head(length).as_bytes()).await.unwrap();
            stream.write_all(b"partial").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            // Half-close: the gateway sees the body end early.
            stream.shutdown().await.unwrap();
            status_of(&mut stream).await;
        }
        gateway
            .assert_upstream_unharmed(&format!("aborted uploads of {length}"))
            .await;
    }
}

#[tokio::test]
async fn an_upload_over_the_limit_does_not_open_the_circuit() {
    let gateway = gateway(upstream(None).await, "").await;
    let mut stream = gateway.connect().await;
    stream
        .write_all(
            b"POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/octet-stream\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let data = vec![b'a'; 64 * 1024];
    for _ in 0..20 {
        let size = format!("{:x}\r\n", data.len());
        if stream.write_all(size.as_bytes()).await.is_err()
            || stream.write_all(&data).await.is_err()
            || stream.write_all(b"\r\n").await.is_err()
        {
            break;
        }
    }
    let code = status_of(&mut stream).await;
    assert!(matches!(code, 413 | 0), "{code}");
    gateway.assert_upstream_unharmed("over the limit").await;
}

#[tokio::test]
async fn a_slow_upload_is_not_a_first_byte_timeout() {
    for length in LENGTHS {
        let gateway = gateway(upstream(None).await, "[timeouts]\nfirst_byte_ms = 500\n").await;
        let mut stream = gateway.connect().await;
        stream.write_all(head(length).as_bytes()).await.unwrap();
        stream.write_all(&vec![b'a'; length / 2]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        stream
            .write_all(&vec![b'a'; length - length / 2])
            .await
            .unwrap();
        assert_eq!(status_of(&mut stream).await, 200, "{length}");
        gateway.assert_upstream_unharmed(&format!("{length}")).await;
    }
}

#[tokio::test]
async fn a_stalled_upload_ends_as_the_client_s_timeout() {
    for length in LENGTHS {
        let config = "[timeouts]\nfirst_byte_ms = 5000\n[edge]\nbody_read_timeout_ms = 400\n";
        let gateway = gateway(upstream(None).await, config).await;
        let mut stream = gateway.connect().await;
        stream.write_all(head(length).as_bytes()).await.unwrap();
        stream.write_all(b"partial").await.unwrap();
        let code = status_of(&mut stream).await;
        assert!(matches!(code, 408 | 400), "{length}: {code}");
        gateway.assert_upstream_unharmed(&format!("{length}")).await;
    }
}

/// An upstream with its own limit on how long a request may take to arrive
/// closes a slow client's connection: the client's pace, not a failure.
#[tokio::test]
async fn an_upstream_giving_up_on_a_slow_upload_is_not_a_failure() {
    let gateway = gateway(upstream(Some(Duration::from_millis(1_500))).await, "").await;
    let mut stream = gateway.connect().await;
    stream.write_all(head(200_000).as_bytes()).await.unwrap();
    for _ in 0..12 {
        if stream.write_all(&[b'a'; 512]).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    status_of(&mut stream).await;
    gateway.assert_upstream_unharmed("slow upload").await;
}

#[tokio::test]
async fn a_slow_upload_past_the_write_timeout_is_not_a_failure() {
    let gateway = gateway(upstream(None).await, "[timeouts]\nwrite_ms = 500\n").await;
    let mut stream = gateway.connect().await;
    stream.write_all(head(200_000).as_bytes()).await.unwrap();
    stream.write_all(b"partial").await.unwrap();
    status_of(&mut stream).await;
    gateway.assert_upstream_unharmed("slow upload").await;
}

/// The upstream is still to answer in time once it has the whole request.
#[tokio::test]
async fn a_silent_upstream_still_times_out_and_trips() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let gateway = gateway(addr, "[timeouts]\nfirst_byte_ms = 400\n").await;
    for length in LENGTHS {
        let mut stream = gateway.connect().await;
        stream.write_all(head(length).as_bytes()).await.unwrap();
        let _ = stream.write_all(&vec![b'a'; length]).await;
        let code = status_of(&mut stream).await;
        assert!(matches!(code, 502..=504), "{length}: {code}");
    }
}

/// A request body given piece by piece.
struct Pieces(mpsc::Receiver<std::io::Result<Bytes>>);

impl Body for Pieces {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        self.0.poll_recv(cx).map(|p| p.map(|p| p.map(Frame::data)))
    }
}

/// An HTTP/2 upload: the sender of its body and its status to come.
async fn h2_upload(
    gateway: &Gateway,
) -> (
    mpsc::Sender<std::io::Result<Bytes>>,
    tokio::task::JoinHandle<u16>,
) {
    let (send, pieces) = mpsc::channel(4);
    let request = wafi_http_types::Request::builder()
        .method("POST")
        .uri(format!("http://{}/u", gateway.addr))
        .body(Pieces(pieces))
        .unwrap();
    send.send(Ok(Bytes::from_static(b"partial"))).await.unwrap();
    let client = wafi_core::grpc::default_client(Duration::from_secs(5)).unwrap();
    let status = tokio::spawn(async move {
        client
            .request(request)
            .await
            .map_or(0, |r| r.status().as_u16())
    });
    (send, status)
}

#[tokio::test]
async fn http2_uploads_that_fail_stall_or_dawdle_are_the_client_s() {
    let config = "[timeouts]\nfirst_byte_ms = 500\n[edge]\nbody_read_timeout_ms = 2000\n";
    let gateway = gateway(upstream(None).await, config).await;

    // Reset by the client.
    let (send, status) = h2_upload(&gateway).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    send.send(Err(std::io::Error::other("gone"))).await.unwrap();
    status.await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    gateway.assert_upstream_unharmed("reset").await;

    // Slower than the first-byte time, but whole.
    let (send, status) = h2_upload(&gateway).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    send.send(Ok(Bytes::from_static(b"rest"))).await.unwrap();
    drop(send);
    assert_eq!(status.await.unwrap(), 200);
    gateway.assert_upstream_unharmed("slow").await;

    // Never finished.
    let (send, status) = h2_upload(&gateway).await;
    assert_eq!(status.await.unwrap(), 408);
    drop(send);
    gateway.assert_upstream_unharmed("stalled").await;
}
