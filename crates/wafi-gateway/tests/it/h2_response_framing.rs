//! What the HTTP/2 server sends for responses that do not keep their own
//! rules (as a relayed upstream response may not), checked with an
//! independent client (the `h2` crate): HEAD, 204 and 304 carry no DATA; a
//! body that fails before or during the response resets the stream instead
//! of ending it cleanly (a truncated body must not look complete);
//! connection-specific header fields from the handler never reach the wire
//! (an HTTP/2 client would treat them as a protocol error); trailers arrive
//! intact without the fields that would change framing.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use wafi_http::server::h2::{H2ServerConfig, NoopH2Hooks, serve};
use wafi_http_types::body::Frame;
use wafi_http_types::{HeaderMap, HeaderValue, Response, StatusCode};

enum Step {
    Data(&'static str),
    Trailers(HeaderMap),
    Fail,
    Wait,
}

/// A response body that plays `steps`: frames, a failure, or a pause.
struct Scripted {
    steps: VecDeque<Step>,
    sleeping: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl wafi_http_types::body::Body for Scripted {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        if let Some(sleep) = self.sleeping.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.sleeping = None;
        }
        match self.steps.pop_front() {
            None => Poll::Ready(None),
            Some(Step::Data(d)) => {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(d.as_bytes())))))
            }
            Some(Step::Trailers(t)) => Poll::Ready(Some(Ok(Frame::trailers(t)))),
            Some(Step::Fail) => Poll::Ready(Some(Err(std::io::Error::other("upstream broke")))),
            Some(Step::Wait) => {
                self.sleeping = Some(Box::pin(tokio::time::sleep(Duration::from_millis(30))));
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
}

type Make = fn() -> Response<Scripted>;

/// One request (`method`) to a server answering with `make()`: the status,
/// the response headers, the body read (or the error that ended it), and
/// the trailers.
async fn call(
    method: &str,
    make: Make,
) -> (
    u16,
    http1::HeaderMap,
    Result<Vec<u8>, String>,
    Option<http1::HeaderMap>,
) {
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let (_drain_tx, drain_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _keep = _drain_tx;
        let _ = serve(
            server_io,
            &[],
            H2ServerConfig::default(),
            drain_rx,
            NoopH2Hooks,
            move |_req| async move { make() },
        )
        .await;
    });
    let (client, connection) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http1::Request::builder()
        .method(method)
        .uri("https://a.test/x")
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let response = match response.await {
        Ok(r) => r,
        // Reset before any header: no response at all.
        Err(e) => return (0, http1::HeaderMap::new(), Err(e.to_string()), None),
    };
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut body = response.into_body();
    let mut data = Vec::new();
    let mut ended = Ok(());
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(c) => {
                let _ = body.flow_control().release_capacity(c.len());
                data.extend_from_slice(&c);
            }
            Err(e) => {
                ended = Err(e.to_string());
                break;
            }
        }
    }
    let trailers = if ended.is_ok() {
        match body.trailers().await {
            Ok(t) => t,
            Err(e) => {
                ended = Err(e.to_string());
                None
            }
        }
    } else {
        None
    };
    (status, headers, ended.map(|()| data), trailers)
}

fn response(status: u16, steps: Vec<Step>) -> Response<Scripted> {
    let mut r = Response::new(Scripted {
        steps: steps.into(),
        sleeping: None,
    });
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    r
}

#[tokio::test]
async fn bodiless_responses_send_no_data() {
    let (status, _, body, _) = call("HEAD", || response(200, vec![Step::Data("body")])).await;
    assert_eq!((status, body), (200, Ok(Vec::new())));
    for make in [(|| response(204, vec![Step::Data("body")])) as Make, || {
        response(304, vec![Step::Data("body")])
    }] {
        let (status, _, body, _) = call("GET", make).await;
        assert_eq!(body, Ok(Vec::new()), "{status}");
    }
}

#[tokio::test]
async fn a_failing_body_resets_the_stream() {
    for (what, make) in [
        ("at once", (|| response(200, vec![Step::Fail])) as Make),
        ("after the first data", || {
            response(200, vec![Step::Data("part"), Step::Fail])
        }),
        ("after a pause", || {
            response(200, vec![Step::Data("part"), Step::Wait, Step::Fail])
        }),
        ("after streamed data", || {
            response(
                200,
                vec![
                    Step::Data("a"),
                    Step::Wait,
                    Step::Data("b"),
                    Step::Wait,
                    Step::Fail,
                ],
            )
        }),
    ] {
        let (_, _, body, _) = call("GET", make).await;
        assert!(
            body.is_err(),
            "{what}: the truncated body looked complete: {body:?}"
        );
    }
    // The same without the failure ends cleanly.
    let (_, _, body, _) = call("GET", || {
        response(200, vec![Step::Data("a"), Step::Wait, Step::Data("b")])
    })
    .await;
    assert_eq!(body, Ok(b"ab".to_vec()));
}

#[tokio::test]
async fn connection_specific_fields_never_reach_the_wire() {
    let (status, headers, body, _) = call("GET", || {
        let mut r = response(200, vec![Step::Data("ok")]);
        let h = r.headers_mut();
        for (k, v) in [
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("proxy-connection", "keep-alive"),
            ("x-kept", "1"),
        ] {
            h.insert(k, HeaderValue::from_static(v));
        }
        r
    })
    .await;
    // The h2 client refuses a response carrying any of them; it got one.
    assert_eq!((status, body), (200, Ok(b"ok".to_vec())));
    assert_eq!(headers.get("x-kept").map(|v| v.as_bytes()), Some(&b"1"[..]));
}

#[tokio::test]
async fn trailers_arrive_without_framing_fields() {
    for make in [
        (|| {
            let mut t = HeaderMap::new();
            t.insert("grpc-status", HeaderValue::from_static("0"));
            t.insert("content-length", HeaderValue::from_static("99"));
            t.insert("connection", HeaderValue::from_static("close"));
            t.insert("transfer-encoding", HeaderValue::from_static("chunked"));
            response(200, vec![Step::Data("payload"), Step::Trailers(t)])
        }) as Make,
        // Streamed, then trailers.
        || {
            let mut t = HeaderMap::new();
            t.insert("grpc-status", HeaderValue::from_static("0"));
            t.insert("connection", HeaderValue::from_static("close"));
            response(
                200,
                vec![
                    Step::Data("pay"),
                    Step::Wait,
                    Step::Data("load"),
                    Step::Trailers(t),
                ],
            )
        },
        // Trailers only (a gRPC status-only response).
        || {
            let mut t = HeaderMap::new();
            t.insert("grpc-status", HeaderValue::from_static("0"));
            response(200, vec![Step::Trailers(t)])
        },
    ] {
        let (_, _, body, trailers) = call("GET", make).await;
        let body = body.expect("a clean end");
        assert!(body == b"payload" || body.is_empty(), "{body:?}");
        let trailers = trailers.expect("trailers");
        assert_eq!(
            trailers.get("grpc-status").map(|v| v.as_bytes()),
            Some(&b"0"[..])
        );
        for name in ["content-length", "connection", "transfer-encoding"] {
            assert!(!trailers.contains_key(name), "{name} in {trailers:?}");
        }
    }
}
