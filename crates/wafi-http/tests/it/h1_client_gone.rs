//! A client that goes away while its HTTP/1.1 response is still being
//! produced (issue #191): the server reads the client's side while it waits
//! for the response body, so the end of the client's stream drops the body
//! (and with it the upstream a proxy relays it from) at once, instead of at
//! the next write, which for server-sent events may be a minute away. A
//! pipelined next request read meanwhile is kept and served after.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, watch};
use wafi_http::buf::ConnBuf;
use wafi_http::server::h1::{NoopHooks, ServerConfig, serve};
use wafi_http_types::body::{Frame, SizeHint};
use wafi_http_types::{HeaderValue, Response};

/// A body that sends `first` and then nothing more, ever (an event stream
/// between two events); dropping it counts in `dropped` and notifies.
struct Quiet {
    first: Option<Bytes>,
    exact: Option<u64>,
    dropped: Arc<(AtomicUsize, Notify)>,
}

impl wafi_http_types::body::Body for Quiet {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.first.take() {
            Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
            None => Poll::Pending,
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.exact
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        self.dropped.0.fetch_add(1, Ordering::SeqCst);
        self.dropped.1.notify_one();
    }
}

/// A server on one end of a pipe answering every request with a `Quiet`
/// body declaring `length` (none: chunked); the client's end.
fn quiet_server(length: Option<u64>, dropped: Arc<(AtomicUsize, Notify)>) -> DuplexStream {
    let (client, server_io) = tokio::io::duplex(1 << 16);
    let (drain_tx, drain_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _drain = drain_tx;
        let _ = serve(
            server_io,
            ConnBuf::new(),
            ServerConfig::default(),
            drain_rx,
            NoopHooks,
            move |_req| {
                let mut r = Response::new(Quiet {
                    first: Some(Bytes::from_static(b"data: one\n\n")),
                    exact: length,
                    dropped: dropped.clone(),
                });
                r.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("text/event-stream"),
                );
                async move { r }
            },
        )
        .await;
    });
    client
}

const GET: &[u8] = b"GET /events HTTP/1.1\r\nHost: a.test\r\n\r\n";

#[tokio::test]
async fn a_response_waiting_for_its_body_ends_when_the_client_goes_away() {
    // Chunked (no length), a Content-Length past the coalescing cap (the
    // head and the first event are written), and a small Content-Length
    // (the server waits for the whole body before writing anything).
    for (length, first_event) in [(None, true), (Some(1 << 20), true), (Some(100), false)] {
        for half_close in [false, true] {
            let dropped = Arc::new((AtomicUsize::new(0), Notify::new()));
            let mut client = quiet_server(length, dropped.clone());
            client.write_all(GET).await.unwrap();
            if first_event {
                let mut got = Vec::new();
                let mut buf = [0u8; 1024];
                while !got.windows(9).any(|w| w == b"data: one") {
                    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
                        .await
                        .expect("the first event")
                        .unwrap();
                    assert!(n > 0);
                    got.extend_from_slice(&buf[..n]);
                }
            } else {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(dropped.0.load(Ordering::SeqCst), 0, "still streaming");
            // The client goes away (or, as nginx reads it, shuts its side).
            if half_close {
                client.shutdown().await.unwrap();
            } else {
                drop(client);
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while dropped.0.load(Ordering::SeqCst) == 0 {
                    dropped.1.notified().await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("length {length:?}, half close {half_close}: the body outlived its client")
            });
        }
    }
}

/// A slow streamed body (three events, a little apart) with the next
/// request pipelined behind it: the request read ahead while the response
/// streams is kept and answered after it.
#[tokio::test]
async fn a_pipelined_request_read_ahead_is_served_after_the_stream() {
    /// `left` frames of `text`, each `delay` after the last.
    struct Slow {
        left: u8,
        text: &'static [u8],
        delay: Duration,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }
    impl wafi_http_types::body::Body for Slow {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.left == 0 {
                return Poll::Ready(None);
            }
            let delay = self.delay;
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.sleep = None;
            self.left -= 1;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(self.text)))))
        }
    }
    let (mut client, server_io) = tokio::io::duplex(1 << 16);
    let (_drain_tx, drain_rx) = watch::channel(false);
    let mut first = true;
    tokio::spawn(serve(
        server_io,
        ConnBuf::new(),
        ServerConfig::default(),
        drain_rx,
        NoopHooks,
        move |_req| {
            let streamed = std::mem::take(&mut first);
            async move {
                if streamed {
                    Response::new(Slow {
                        left: 3,
                        text: b"data: tick\n\n",
                        delay: Duration::from_millis(100),
                        sleep: None,
                    })
                } else {
                    let mut r = Response::new(Slow {
                        left: 1,
                        text: b"second",
                        delay: Duration::ZERO,
                        sleep: None,
                    });
                    r.headers_mut()
                        .insert("content-length", HeaderValue::from_static("6"));
                    r
                }
            }
        },
    ));
    client
        .write_all(b"GET /events HTTP/1.1\r\nHost: a.test\r\n\r\nGET /next HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while !out.ends_with(b"second") {
        let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("both responses")
            .unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&out));
        out.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.matches("data: tick").count(), 3, "{text}");
    assert!(text.find("data: tick").unwrap() < text.find("second").unwrap());
}
