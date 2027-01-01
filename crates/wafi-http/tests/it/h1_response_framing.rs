//! What the HTTP/1.1 server writes when a handler's response does not keep
//! its own framing (as an upstream response relayed by the proxy may not):
//! a body longer or shorter than its Content-Length, or than its declared
//! size, never puts extra bytes on the connection, and the connection is
//! closed instead of serving the next pipelined request on a desynchronised
//! stream; response trailers that would change framing or carry
//! credentials are dropped; HEAD, 204 and 304 responses carry no body.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use wafi_http::buf::ConnBuf;
use wafi_http::server::h1::{NoopHooks, ServerConfig, serve};
use wafi_http_types::body::{Frame, SizeHint};
use wafi_http_types::{HeaderMap, HeaderValue, Response, StatusCode};

/// A body of scripted frames with an optional exact size claim.
struct Scripted {
    frames: VecDeque<Frame<Bytes>>,
    exact: Option<u64>,
    /// Report the end once the last frame is taken, as a sized body does.
    reports_end: bool,
    polls: Arc<AtomicUsize>,
}

impl Scripted {
    fn data(parts: &[&str]) -> Self {
        Self {
            frames: parts
                .iter()
                .map(|p| Frame::data(Bytes::copy_from_slice(p.as_bytes())))
                .collect(),
            exact: None,
            reports_end: false,
            polls: Arc::default(),
        }
    }
}

impl wafi_http_types::body::Body for Scripted {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(self.frames.pop_front().map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.reports_end && self.frames.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact {
            Some(n) => SizeHint::with_exact(n),
            None => SizeHint::default(),
        }
    }
}

/// Serve one connection with `respond` for the first request (later
/// requests get a plain `200 second`); send `requests`, return everything
/// written until the server closed the connection or went quiet.
async fn exchange(
    requests: &str,
    respond: impl Fn() -> Response<Scripted> + Send + 'static,
) -> String {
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
            let resp = if std::mem::take(&mut first) {
                respond()
            } else {
                let mut r = Response::new(Scripted::data(&["second"]));
                r.headers_mut()
                    .insert("content-length", HeaderValue::from_static("6"));
                r
            };
            async move { resp }
        },
    ));
    client.write_all(requests.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_millis(500), client.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const TWO: &str =
    "GET /first HTTP/1.1\r\nHost: a.test\r\n\r\nGET /second HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn with_length(body: Scripted, length: &'static str) -> Response<Scripted> {
    let mut r = Response::new(body);
    r.headers_mut()
        .insert("content-length", HeaderValue::from_static(length));
    r
}

#[tokio::test]
async fn a_body_longer_than_its_length_is_cut_and_the_connection_closed() {
    for (what, make) in [
        (
            "one frame",
            Box::new(|| with_length(Scripted::data(&["helloEXTRA-INJECTED"]), "5"))
                as Box<dyn Fn() -> Response<Scripted> + Send>,
        ),
        (
            "streamed frames",
            Box::new(|| with_length(Scripted::data(&["hel", "lo", "EXTRA-INJECTED"]), "5")),
        ),
    ] {
        let out = exchange(TWO, make).await;
        assert!(
            !out.contains("EXTRA"),
            "{what}: extra bytes written: {out:?}"
        );
        assert!(
            !out.contains("second"),
            "{what}: the next request was served on a broken stream: {out:?}"
        );
    }
}

#[tokio::test]
async fn a_body_shorter_than_its_length_closes_the_connection() {
    for (what, make) in [
        (
            "one frame",
            Box::new(|| with_length(Scripted::data(&["hello"]), "50"))
                as Box<dyn Fn() -> Response<Scripted> + Send>,
        ),
        (
            "streamed frames",
            Box::new(|| with_length(Scripted::data(&["he", "llo"]), "50")),
        ),
    ] {
        let out = exchange(TWO, make).await;
        assert!(
            !out.contains("second"),
            "{what}: the next request was served on a broken stream: {out:?}"
        );
    }
}

#[tokio::test]
async fn a_lying_size_hint_does_not_set_the_framing() {
    // The declared size is a hint: what is written says the real length,
    // small or large (past the server's coalescing), longer or shorter.
    for (claim, parts) in [
        (5u64, vec!["hel".to_string(), "loEXTRA".to_string()]),
        (50, vec!["he".to_string(), "llo".to_string()]),
        (5, vec!["a".repeat(70_000), "b".repeat(70_000)]),
        (500_000, vec!["a".repeat(70_000), "b".repeat(70_000)]),
    ] {
        let total: usize = parts.iter().map(String::len).sum();
        let out = exchange(TWO, move || {
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            let mut b = Scripted::data(&refs);
            b.exact = Some(claim);
            Response::new(b)
        })
        .await;
        let head = out
            .split("\r\n\r\n")
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let consistent = head.contains("transfer-encoding: chunked")
            || head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .is_some_and(|cl| cl.trim().parse::<usize>().ok() == Some(total));
        // Either the framing tells the real length (and the next request is
        // served after it), or the connection is closed before the next.
        assert!(
            consistent || !out.contains("second"),
            "claim {claim}, {total} bytes: {}",
            &out[..out.len().min(300)]
        );
    }
}

#[tokio::test]
async fn framing_and_credential_trailers_are_dropped() {
    let out = exchange(
        "GET / HTTP/1.1\r\nHost: a.test\r\nTE: trailers\r\n\r\n",
        || {
            let mut trailers = HeaderMap::new();
            trailers.insert("x-checksum", HeaderValue::from_static("abc"));
            for (k, v) in [
                ("content-length", "999"),
                ("transfer-encoding", "chunked"),
                ("host", "evil.example"),
                ("set-cookie", "session=stolen"),
                ("authorization", "Bearer leaked"),
                ("connection", "close"),
            ] {
                trailers.insert(k, HeaderValue::from_static(v));
            }
            let mut frames = VecDeque::new();
            frames.push_back(Frame::data(Bytes::from_static(b"payload")));
            frames.push_back(Frame::trailers(trailers));
            Response::new(Scripted {
                frames,
                ..Scripted::data(&[])
            })
        },
    )
    .await;
    assert!(out.contains("transfer-encoding: chunked"), "{out}");
    let tail = out
        .split("payload")
        .nth(1)
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(tail.contains("x-checksum: abc"), "{out}");
    for word in [
        "999",
        "evil.example",
        "stolen",
        "leaked",
        "connection: close",
    ] {
        assert!(!tail.contains(word), "trailer {word} written: {out:?}");
    }
}

#[tokio::test]
async fn bodiless_responses_carry_no_body() {
    // HEAD: the body is not written, and the next response parses after it.
    let head =
        "HEAD /first HTTP/1.1\r\nHost: a.test\r\n\r\nGET /second HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let out = exchange(head, || {
        with_length(Scripted::data(&["SHOULD-NOT-APPEAR"]), "17")
    })
    .await;
    assert!(!out.contains("SHOULD-NOT-APPEAR"), "{out}");
    assert!(out.contains("second"), "{out}");
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
        let out = exchange(TWO, move || {
            let mut r = Response::new(Scripted::data(&["SHOULD-NOT-APPEAR"]));
            *r.status_mut() = status;
            r
        })
        .await;
        assert!(!out.contains("SHOULD-NOT-APPEAR"), "{status}: {out}");
        assert!(
            !out.to_ascii_lowercase().contains("transfer-encoding"),
            "{status}: {out}"
        );
    }
}

/// A body that says it has ended after its last frame is not polled again:
/// sized and gathered into one write, sized and streamed, or chunked with
/// trailers after the data.
#[tokio::test]
async fn a_body_that_reports_its_end_is_not_polled_again() {
    let big = "x".repeat(100_000);
    for (what, parts, exact, length, trailers) in [
        ("gathered", vec!["hel", "lo"], Some(5), Some("5"), false),
        ("streamed", vec![big.as_str()], None, Some("100000"), false),
        ("chunked", vec!["hel", "lo"], None, None, false),
        ("trailers", vec!["hello"], None, None, true),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let frames = parts.len() + usize::from(trailers);
        let (count, parts): (_, Vec<String>) =
            (polls.clone(), parts.iter().map(|p| p.to_string()).collect());
        let out = exchange(TWO, move || {
            let mut body = Scripted::data(&parts.iter().map(String::as_str).collect::<Vec<_>>());
            if trailers {
                let mut map = HeaderMap::new();
                map.insert("x-checksum", HeaderValue::from_static("abc"));
                body.frames.push_back(Frame::trailers(map));
            }
            body.exact = exact;
            body.reports_end = true;
            body.polls = count.clone();
            let mut response = Response::new(body);
            if let Some(length) = length {
                response
                    .headers_mut()
                    .insert("content-length", HeaderValue::from_static(length));
            }
            response
        })
        .await;
        assert_eq!(polls.load(Ordering::Relaxed), frames, "{what}");
        assert!(out.contains("second"), "{what}: {out:?}");
        assert_eq!(out.contains("x-checksum: abc"), trailers, "{what}: {out:?}");
        if length.is_none() {
            assert!(out.contains("0\r\n"), "{what}: {out:?}");
        }
    }
}
