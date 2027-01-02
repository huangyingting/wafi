//! gRPC through proxy sites (`grpc = true`): HTTP/2 to the upstream (h2c
//! for `http://`, TLS with ALPN for `https://`), request and response
//! bodies streamed both ways, trailers (where gRPC puts its status)
//! forwarded, refusals in gRPC's own form.
//!
//! The edge guard checks a gRPC request as any other: bans, policy rules,
//! authentication, the WAF on its headers. Its messages are binary
//! (protobuf): `[sites.<name>.api.grpc]`'s guard reads them and gives their text
//! fields to the WAF (`api::protocols`); each is limited to the site's
//! `max_body_bytes`. With `grpc_web`, gRPC-Web is translated to all this
//! ([`web`]).

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use wafi_http::Body;
use wafi_http::client::h2::{H2Client, H2ClientConfig};
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::body::Frame;
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::{HeaderMap, HeaderValue, StatusCode, header};

use crate::upload::{Late, Upload};

mod bounds;
pub(crate) mod web;

pub use bounds::{Deadline, Limits};

/// gRPC status codes the gateway answers with.
pub mod code {
    pub const CANCELLED: u32 = 1;
    pub const INVALID_ARGUMENT: u32 = 3;
    pub const DEADLINE_EXCEEDED: u32 = 4;
    pub const NOT_FOUND: u32 = 5;
    pub const PERMISSION_DENIED: u32 = 7;
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    pub const UNIMPLEMENTED: u32 = 12;
    pub const INTERNAL: u32 = 13;
    pub const UNAVAILABLE: u32 = 14;
    pub const UNAUTHENTICATED: u32 = 16;
}

/// A gRPC request (not gRPC-Web, which [`web`] turns into one).
pub fn is_grpc(headers: &HeaderMap) -> bool {
    const PREFIX: &str = "application/grpc";
    if headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .nth(1)
        .is_some()
    {
        return false;
    }
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| {
            let t = t.trim().as_bytes();
            t.len() >= PREFIX.len()
                && t[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes())
                && matches!(t.get(PREFIX.len()), None | Some(b'+') | Some(b';'))
        })
}

/// A request whose messages are the JSON codec's: the content subtype,
/// which follows `+` or `;` (`application/grpc+json`, `application/grpc;json`,
/// as grpc-go reads it), is `json`.
pub fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|t| t.split_once(['+', ';']))
        .and_then(|(_, subtype)| subtype.split(';').next())
        .is_some_and(|codec| codec.trim().eq_ignore_ascii_case("json"))
}

/// The gRPC status for an HTTP refusal.
pub fn status_for(http: StatusCode) -> u32 {
    match http.as_u16() {
        400 | 411 | 431 => code::INVALID_ARGUMENT,
        401 => code::UNAUTHENTICATED,
        403 | 421 => code::PERMISSION_DENIED,
        404 => code::UNIMPLEMENTED,
        408 | 504 => code::DEADLINE_EXCEEDED,
        413 | 429 => code::RESOURCE_EXHAUSTED,
        502 | 503 => code::UNAVAILABLE,
        _ => code::INTERNAL,
    }
}

/// A trailers-only gRPC answer: HTTP 200, the status in the headers.
pub fn error(code: u32, message: &str) -> Response {
    let mut response = Response::new(Body::empty());
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    headers.insert("grpc-status", HeaderValue::from(code));
    // grpc-message is percent-encoded text.
    let encoded: String = message
        .bytes()
        .map(|b| {
            if (0x20..0x7f).contains(&b) && b != b'%' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    if let Ok(v) = HeaderValue::from_str(&encoded) {
        headers.insert("grpc-message", v);
    }
    response
}

/// A refusal turned into gRPC's form, its message kept.
pub fn refusal(status: StatusCode, message: &str) -> Response {
    error(status_for(status), message)
}

pub type GrpcClient = H2Client;

/// The HTTP/2 client for upstreams without `upstream_tls`: h2c for
/// `http://` (prior knowledge), TLS with ALPN for `https://` (the system's
/// roots). `connect`: `timeouts.connect_ms`.
pub fn default_client(connect: Duration) -> anyhow::Result<GrpcClient> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = wafi_http::verifier::platform()?;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(client_with(tls, connect))
}

/// An HTTP/2 client with its own TLS (`upstream_tls`); ALPN is set here.
pub fn client_with(tls: rustls::ClientConfig, connect: Duration) -> GrpcClient {
    H2Client::new(
        tls,
        H2ClientConfig {
            connect_timeout: connect,
            pool_idle_timeout: Duration::from_secs(90),
            ..Default::default()
        },
    )
}

/// Why a call got no response: its gRPC status and message, and whether the
/// upstream is to be held to have failed.
pub type Failure = (u32, String, bool);

/// Why the gateway cut a call's request stream short, as the call's status.
struct Cut {
    max_message: usize,
    oversized: Arc<AtomicBool>,
    /// Set for a gRPC-Web request that is not well formed.
    malformed: Option<Arc<AtomicBool>>,
    client_failed: Arc<AtomicBool>,
}

impl Cut {
    fn status(&self) -> Option<(u32, String)> {
        let set = |flag: &AtomicBool| flag.load(Ordering::Relaxed);
        if set(&self.oversized) {
            let message = format!("message over {} bytes", self.max_message);
            Some((code::RESOURCE_EXHAUSTED, message))
        } else if self.malformed.as_deref().is_some_and(set) {
            let message = "malformed gRPC-Web request".to_string();
            Some((code::INVALID_ARGUMENT, message))
        } else if set(&self.client_failed) {
            let message = "the request was not received whole".to_string();
            Some((code::CANCELLED, message))
        } else {
            None
        }
    }
}

/// Waiting on the client this long in all is what ends a call that fails.
const CLIENT_HELD_BACK: Duration = Duration::from_secs(1);

/// A wait that never runs out.
const NO_LIMIT: Duration = Duration::from_secs(365 * 24 * 3600);

/// Send `req` to `url` (the upstream's base and the request's path), at
/// `address` when discovery found it, and stream the answer back.
/// `max_message`: the largest message accepted from the client. The answer
/// is cut with `DEADLINE_EXCEEDED` when `limits` run out. A request stream
/// refused once the answer has begun (a message over the limit, or
/// `refused`, asked when the upstream's stream ends) ends it with that
/// status in trailers.
#[allow(clippy::too_many_arguments)]
pub async fn forward(
    client: &GrpcClient,
    url: &str,
    address: Option<IpAddr>,
    req: Request,
    mut headers: HeaderMap,
    max_message: usize,
    limits: Limits,
    refused: impl Fn() -> Option<(u32, String)> + Send + 'static,
) -> Result<Response, Failure> {
    // gRPC needs this hop-by-hop header on every hop.
    headers.insert(header::TE, HeaderValue::from_static("trailers"));
    headers.remove(header::HOST);
    let (parts, body) = req.into_parts();
    let malformed = parts
        .extensions
        .get::<web::Translated>()
        .map(|w| w.malformed.clone());
    let oversized = Arc::new(AtomicBool::new(false));
    let client_failed = Arc::new(AtomicBool::new(false));
    let (body, upload) = Upload::new(MessageLimit {
        inner: body,
        max: max_message,
        pending: 0,
        header: [0; 5],
        header_len: 0,
        oversized: oversized.clone(),
        failed: client_failed.clone(),
    });
    let body = Body::new(body);
    let cut = Cut {
        max_message,
        oversized,
        malformed,
        client_failed,
    };
    let mut upstream = wafi_http_types::Request::builder()
        .method(wafi_http_types::Method::POST)
        .uri(url)
        .version(wafi_http_types::Version::HTTP_2)
        .body(body)
        .map_err(|e| (code::INTERNAL, e.to_string(), false))?;
    *upstream.headers_mut() = headers;
    if limits.expired() {
        return Err((
            code::DEADLINE_EXCEEDED,
            "deadline exceeded".to_string(),
            false,
        ));
    }
    let response = crate::upload::within(
        client.request_at(upstream, address),
        &upload,
        limits.first_byte,
        limits.idle.unwrap_or(NO_LIMIT),
        limits.deadline.map(|d| d.at),
    )
    .await
    .map_err(|late| {
        let expired = limits.expired();
        let (message, failed) = match late {
            _ if expired && limits.deadline.is_some_and(|d| d.client) => {
                ("deadline exceeded", false)
            }
            Late::Client => ("the request stream was idle too long", false),
            Late::Upstream => ("the upstream did not answer in time", true),
        };
        (code::DEADLINE_EXCEEDED, message.to_string(), failed)
    })?
    .map_err(|e| {
        // The client's message, not the upstream, ended it: nothing to
        // hold against the upstream.
        if let Some((status, message)) = cut.status() {
            (status, message, false)
        } else {
            // A server ends a call whose messages are slow to come: not
            // a failure to hold against it.
            let keeping_up = upload.waited() < CLIENT_HELD_BACK;
            (
                code::UNAVAILABLE,
                format!("upstream unavailable: {e}"),
                keeping_up,
            )
        }
    })?;
    if !is_grpc(response.headers()) {
        let code = if response.status().is_success() {
            code::UNAVAILABLE
        } else {
            status_for(response.status())
        };
        return Err((
            code,
            "upstream returned a non-gRPC response".to_string(),
            code == code::UNAVAILABLE,
        ));
    }
    let (parts, body) = response.into_parts();
    let body = Body::new(body.map_err(wafi_http::Error::new));
    let ended_by = Box::new(move || refused().or_else(|| cut.status()));
    let body = Body::new(bounds::Bounded::new(body, upload, &limits, ended_by));
    let mut out = Response::from_parts(parts, body);
    // The client's protocol, not the upstream's.
    *out.version_mut() = wafi_http_types::Version::default();
    Ok(out)
}

/// A request body whose gRPC messages may not exceed `max` bytes (each
/// is prefixed by a flag byte and a 4-byte length).
struct MessageLimit {
    inner: Body,
    max: usize,
    /// Bytes of the current message still to come.
    pending: usize,
    /// The next message's prefix, as far as it has come.
    header: [u8; 5],
    header_len: usize,
    /// Set when a message was over the limit.
    oversized: Arc<AtomicBool>,
    /// Set when the client's body failed.
    failed: Arc<AtomicBool>,
}

impl MessageLimit {
    fn check(&mut self, mut data: &[u8]) -> Result<(), wafi_http::Error> {
        while !data.is_empty() {
            if self.pending > 0 {
                let n = self.pending.min(data.len());
                self.pending -= n;
                data = &data[n..];
                continue;
            }
            let n = (5 - self.header_len).min(data.len());
            self.header[self.header_len..self.header_len + n].copy_from_slice(&data[..n]);
            self.header_len += n;
            data = &data[n..];
            if self.header_len == 5 {
                let len = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                self.header_len = 0;
                if len > self.max {
                    self.oversized.store(true, Ordering::Relaxed);
                    return Err(wafi_http::Error::new(std::io::Error::other(format!(
                        "gRPC message of {len} bytes (limit {})",
                        self.max
                    ))));
                }
                self.pending = len;
            }
        }
        Ok(())
    }
}

impl wafi_http_types::body::Body for MessageLimit {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Err(e) = this.check(data)
                {
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.failed.store(true, Ordering::Relaxed);
                Poll::Ready(Some(Err(e)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    fn limits(first_byte: Duration) -> Limits {
        Limits {
            first_byte,
            idle: None,
            deadline: None,
        }
    }

    /// A request body given piece by piece.
    struct Held(tokio::sync::mpsc::Receiver<Bytes>);

    impl wafi_http_types::body::Body for Held {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
            self.0.poll_recv(cx).map(|p| p.map(|p| Ok(Frame::data(p))))
        }
    }

    /// An upstream that takes what it is sent and never answers.
    async fn silent_upstream() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/a.B/C", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 1024];
            // SETTINGS, so that the client starts sending.
            tokio::io::AsyncWriteExt::write_all(&mut socket, &[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            while tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .is_ok_and(|n| n > 0)
            {}
        });
        (url, task)
    }

    async fn code_of(url: &str, body: Body, limits: Limits) -> (u32, String, bool) {
        let client = default_client(Duration::from_secs(5)).unwrap();
        forward(
            &client,
            url,
            None,
            Request::new(body),
            HeaderMap::new(),
            1024,
            limits,
            || None,
        )
        .await
        .map(|r| r.status())
        .unwrap_err()
    }

    /// The upstream's silence after the request is its failure; the client's
    /// deadline running out is not.
    #[tokio::test]
    async fn an_upstream_that_does_not_answer_fails_unless_the_client_s_time_ran_out() {
        let first_byte = Duration::from_millis(200);
        let (url, upstream) = silent_upstream().await;
        let (code, message, failed) = code_of(&url, Body::empty(), limits(first_byte)).await;
        assert_eq!(code, code::DEADLINE_EXCEEDED, "{message}");
        assert!(failed, "{message}");
        upstream.abort();

        let (url, upstream) = silent_upstream().await;
        let mut headers = HeaderMap::new();
        headers.insert("grpc-timeout", "50m".parse().unwrap());
        let own = Limits::new(first_byte * 10, None, None, &headers, Instant::now());
        let (code, message, failed) = code_of(&url, Body::empty(), own).await;
        assert_eq!(code, code::DEADLINE_EXCEEDED, "{message}");
        assert!(!failed, "{message}");
        upstream.abort();
    }

    /// A client slow to send its messages is not counted in the upstream's
    /// time, and one silent past the idle time is not the upstream's failure.
    #[tokio::test]
    async fn the_client_s_time_is_not_the_upstream_s() {
        let first_byte = Duration::from_millis(200);
        let (url, upstream) = silent_upstream().await;
        let (send, pieces) = tokio::sync::mpsc::channel(1);
        let started = Instant::now();
        let sending = tokio::spawn(async move {
            for _ in 0..5 {
                send.send(Bytes::from_static(&[0, 0, 0, 0, 1, 1]))
                    .await
                    .unwrap();
                tokio::time::sleep(first_byte).await;
            }
        });
        // Whole after a second: then the upstream's own time runs.
        let (code, message, failed) =
            code_of(&url, Body::new(Held(pieces)), limits(first_byte * 2)).await;
        assert_eq!(code, code::DEADLINE_EXCEEDED, "{message}");
        assert!(failed, "{message}");
        assert!(started.elapsed() >= first_byte * 5, "{message}");
        sending.await.unwrap();
        upstream.abort();

        let (url, upstream) = silent_upstream().await;
        let (send, pieces) = tokio::sync::mpsc::channel(1);
        let idle = Limits {
            idle: Some(first_byte * 2),
            ..limits(first_byte)
        };
        let (code, message, failed) = code_of(&url, Body::new(Held(pieces)), idle).await;
        assert_eq!(code, code::DEADLINE_EXCEEDED, "{message}");
        assert!(!failed, "{message}");
        drop(send);
        upstream.abort();
    }

    #[test]
    fn recognises_grpc_and_maps_refusals() {
        let with = |t: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, t.parse().unwrap());
            is_grpc(&h)
        };
        assert!(with("application/grpc"));
        assert!(with("application/grpc+proto"));
        assert!(with("Application/GRPC; charset=utf-8"));
        assert!(!with("application/grpc-web"));
        assert!(!with("application/json"));
        for (content_type, json) in [
            ("application/grpc+json", true),
            ("Application/gRPC+JSON; charset=utf-8", true),
            ("application/grpc", false),
            ("application/grpc+proto", false),
            ("application/grpc+json+proto", false),
            ("application/grpc;format=+json", false),
            ("application/grpc;json", true),
            ("application/grpc;JSON; charset=utf-8", true),
            ("application/grpc;+json", false),
            ("application/grpc; charset=utf-8", false),
            ("application/grpc+proto;json", false),
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            assert_eq!(is_json(&h), json, "{content_type}");
        }
        let mut dup = HeaderMap::new();
        dup.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
        dup.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(!is_grpc(&dup));
        assert_eq!(status_for(StatusCode::FORBIDDEN), code::PERMISSION_DENIED);
        assert_eq!(
            status_for(StatusCode::TOO_MANY_REQUESTS),
            code::RESOURCE_EXHAUSTED
        );
        let answer = error(code::UNAVAILABLE, "down 100%");
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.headers()["grpc-status"], "14");
        assert_eq!(answer.headers()["grpc-message"], "down 100%25");
    }

    /// A client that resets its upload is not an upstream failure: the
    /// answer is not `UNAVAILABLE`, which opens the upstream's circuit.
    #[tokio::test]
    async fn a_failed_request_body_is_not_the_upstreams_fault() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/a.B/C", listener.local_addr().unwrap());
        let upstream = tokio::spawn(async move {
            // Reads and never answers.
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 1024];
            while tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .is_ok_and(|n| n > 0)
            {}
        });
        let pieces: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from_static(&[0, 0, 0, 0, 9, 1])),
            Err(std::io::Error::other("reset")),
        ];
        let req = Request::new(Body::from_stream(wafi_common::future::stream::iter(pieces)));
        let client = default_client(Duration::from_secs(5)).unwrap();
        let (code, message, _) = forward(
            &client,
            &url,
            None,
            req,
            HeaderMap::new(),
            1024,
            limits(Duration::from_secs(5)),
            || None,
        )
        .await
        .map(|r| r.status())
        .unwrap_err();
        assert_eq!(code, code::CANCELLED, "{message}");
        upstream.abort();
    }

    /// A server closing on a call whose messages are slow to come is not a
    /// failure of its own; closing on one it was just sent is.
    #[tokio::test]
    async fn a_server_giving_up_on_a_slow_client_is_not_its_failure() {
        for (patience, counted) in [(100, true), (1_500, false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/a.B/C", listener.local_addr().unwrap());
            let upstream = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let read = async {
                    let mut buf = [0; 1024];
                    while tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                        .await
                        .is_ok_and(|n| n > 0)
                    {}
                };
                let _ = tokio::time::timeout(Duration::from_millis(patience), read).await;
            });
            let (send, pieces) = tokio::sync::mpsc::channel(1);
            send.send(Bytes::from_static(&[0, 0, 0, 0, 9, 1]))
                .await
                .unwrap();
            let (code, message, upstream_failed) = forward(
                &default_client(Duration::from_secs(5)).unwrap(),
                &url,
                None,
                Request::new(Body::new(Held(pieces))),
                HeaderMap::new(),
                1024,
                limits(Duration::from_secs(20)),
                || None,
            )
            .await
            .map(|r| r.status())
            .unwrap_err();
            assert_eq!(code, code::UNAVAILABLE, "{message}");
            assert_eq!(upstream_failed, counted, "after {patience} ms: {message}");
            upstream.await.unwrap();
        }
    }

    #[test]
    fn limits_each_message() {
        let mut limit = MessageLimit {
            inner: Body::empty(),
            max: 4,
            pending: 0,
            header: [0; 5],
            header_len: 0,
            oversized: Arc::default(),
            failed: Arc::default(),
        };
        // Two messages of 4 bytes, the second split oddly.
        let ok = [0u8, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0];
        assert!(limit.check(&ok).is_ok());
        assert!(limit.check(&[0, 4, 9, 9]).is_ok());
        assert!(limit.check(&[9, 9]).is_ok());
        assert!(limit.check(&[0, 0, 0, 0, 5]).is_err(), "5 bytes is over");
    }

    #[tokio::test]
    async fn message_limit_streams_frames_and_rejects_oversized() {
        let oversized = Arc::new(AtomicBool::new(false));
        let ok_payload = Bytes::from_static(&[0, 0, 0, 0, 4, 1, 2, 3, 4]);
        let body = Body::new(MessageLimit {
            inner: Body::from(ok_payload.clone()),
            max: 4,
            pending: 0,
            header: [0; 5],
            header_len: 0,
            oversized: oversized.clone(),
            failed: Arc::default(),
        });
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, ok_payload);
        assert!(!oversized.load(Ordering::Relaxed));

        let bad_payload = Bytes::from_static(&[0, 0, 0, 0, 5, 1, 2, 3, 4, 5]);
        let body = Body::new(MessageLimit {
            inner: Body::from(bad_payload),
            max: 4,
            pending: 0,
            header: [0; 5],
            header_len: 0,
            oversized: oversized.clone(),
            failed: Arc::default(),
        });
        assert!(body.collect().await.is_err());
        assert!(oversized.load(Ordering::Relaxed));
    }
}
