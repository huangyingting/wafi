//! gRPC-Web (<https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md>)
//! at the gateway's edge, for sites with `grpc_web`: the request becomes a
//! gRPC one before the edge guard sees it, so every protection judges it
//! exactly as gRPC, and the answer becomes gRPC-Web on the way out.
//!
//! - `application/grpc-web-text` bodies are base64, decoded as they come.
//! - Invalid base64, a frame that is not a message, and a message cut short
//!   fail the request (before an upstream gets the message whole), in
//!   every protection mode. `Content-Encoding` is refused: the frames under
//!   it could not be read.
//! - The status the gRPC answer carries in trailers (or, trailers only, in
//!   headers) is sent as the body's last frame.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use wafi_common::base64;
use wafi_http::Body;
use wafi_http::router::{Request, Response};
use wafi_http_types::body::Frame;
use wafi_http_types::{HeaderMap, HeaderValue, Method, header};

use super::code;

const GRPC_WEB: &str = "application/grpc-web";

/// Marks a request translated from gRPC-Web: any HTTP version is taken.
#[derive(Clone)]
pub(crate) struct Translated {
    /// Set when the request's body was not well formed.
    pub(crate) malformed: Arc<AtomicBool>,
}

/// What the client speaks, to answer it in kind.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Answer {
    text: bool,
}

/// `value` as a gRPC-Web content type: whether it is base64 text, and its
/// `+codec` suffix.
fn parse(value: &str) -> Option<(bool, &str)> {
    let value = value.trim();
    let prefix = value.get(..GRPC_WEB.len())?;
    if !prefix.eq_ignore_ascii_case(GRPC_WEB) {
        return None;
    }
    let mut rest = &value[GRPC_WEB.len()..];
    let text = rest
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("-text"));
    if text {
        rest = &rest[5..];
    }
    let (suffix, _params) = rest.split_at(rest.find(';').unwrap_or(rest.len()));
    let suffix = suffix.trim_end();
    (suffix.is_empty() || suffix.starts_with('+')).then_some((text, suffix))
}

/// The one `Content-Type`, if there is one only.
fn content_type(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

/// A gRPC-Web request for a site that takes it, as gRPC, and how to answer
/// it; other requests as they are. `Err` is the answer to one that cannot
/// be translated.
pub(crate) fn translate(
    sites: &crate::sites::Sites,
    mut req: Request,
) -> Result<(Request, Option<Answer>), Box<Response>> {
    if !sites.grpc_web {
        return Ok((req, None));
    }
    let Some((text, suffix)) = content_type(req.headers()).and_then(parse) else {
        return Ok((req, None));
    };
    let taken = sites
        .find(crate::sites::request_host(&req).as_deref())
        .is_some_and(|site| site.grpc && site.grpc_web);
    if !taken {
        return Ok((req, None));
    }
    let suffix = suffix.to_ascii_lowercase();
    let accept = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .and_then(parse)
        .map(|(text, _)| text);
    let answer = Answer {
        text: accept.unwrap_or(text),
    };
    let refuse = |message| {
        Err(Box::new(
            answer.respond(super::error(code::INVALID_ARGUMENT, message)),
        ))
    };
    if req.method() != Method::POST {
        return refuse("gRPC-Web requires POST");
    }
    if req
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| v.as_bytes() != b"identity")
    {
        return refuse("gRPC-Web takes no Content-Encoding");
    }
    let Ok(grpc_type) = HeaderValue::from_str(&format!("application/grpc{suffix}")) else {
        return refuse("invalid Content-Type");
    };
    let headers = req.headers_mut();
    headers.insert(header::CONTENT_TYPE, grpc_type);
    // The body's length changes when decoded.
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::ACCEPT);
    headers.remove("x-grpc-web");
    let malformed = Arc::new(AtomicBool::new(false));
    req.extensions_mut().insert(Translated {
        malformed: malformed.clone(),
    });
    let (parts, body) = req.into_parts();
    let body = Body::new(Decoded {
        inner: body,
        text,
        quantum: Vec::new(),
        frames: Frames::default(),
        malformed,
        done: false,
    });
    Ok((Request::from_parts(parts, body), Some(answer)))
}

/// Message frames followed through a request body.
#[derive(Default)]
struct Frames {
    header: [u8; 5],
    header_len: usize,
    /// Bytes of the current message still to come.
    pending: usize,
}

impl Frames {
    /// False for a frame that is not a message (flag 0 or 1): trailers are
    /// not sent by clients.
    fn follow(&mut self, mut data: &[u8]) -> bool {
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
            if self.header[0] > 1 {
                return false;
            }
            if self.header_len == 5 {
                let [_, a, b, c, d] = self.header;
                self.pending = u32::from_be_bytes([a, b, c, d]) as usize;
                self.header_len = 0;
            }
        }
        true
    }

    fn cut_short(&self) -> bool {
        self.header_len > 0 || self.pending > 0
    }
}

/// A gRPC-Web request body as gRPC.
struct Decoded {
    inner: Body,
    text: bool,
    /// Base64 characters short of a group of four.
    quantum: Vec<u8>,
    frames: Frames,
    malformed: Arc<AtomicBool>,
    done: bool,
}

/// The whole groups of `pending` decoded and taken from it; padding may end
/// any group (a client encodes each write on its own).
fn decode_groups(pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    let whole = pending.len() / 4 * 4;
    let mut out = Vec::with_capacity(whole / 4 * 3);
    let mut rest = &pending[..whole];
    while !rest.is_empty() {
        let end = rest
            .as_chunks::<4>()
            .0
            .iter()
            .position(|group| group[3] == b'=')
            .map_or(rest.len(), |i| (i + 1) * 4);
        out.extend_from_slice(&base64::decode(&rest[..end]).ok()?);
        rest = &rest[end..];
    }
    pending.drain(..whole);
    Some(out)
}

impl Decoded {
    fn fail(&mut self, why: &'static str) -> wafi_http::Error {
        self.done = true;
        self.malformed.store(true, Ordering::Relaxed);
        wafi_http::Error::new(std::io::Error::other(format!("gRPC-Web request: {why}")))
    }
}

impl wafi_http_types::body::Body for Decoded {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            let frame = match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => frame,
                Poll::Ready(Some(Err(e))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => {
                    if !this.quantum.is_empty() || this.frames.cut_short() {
                        return Poll::Ready(Some(Err(this.fail("cut short"))));
                    }
                    this.done = true;
                    return Poll::Ready(None);
                }
            };
            // HTTP trailers are no part of gRPC-Web: nothing would read
            // them, so they are not passed on.
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let data = if this.text {
                this.quantum.extend_from_slice(&data);
                match decode_groups(&mut this.quantum) {
                    Some(out) => Bytes::from(out),
                    None => return Poll::Ready(Some(Err(this.fail("invalid base64")))),
                }
            } else {
                data
            };
            if !this.frames.follow(&data) {
                return Poll::Ready(Some(Err(this.fail("a frame that is not a message"))));
            }
            if !data.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

impl Answer {
    /// A gRPC answer in gRPC-Web's form; anything else as it is (the client
    /// reads its status from HTTP's).
    pub(crate) fn respond(self, response: Response) -> Response {
        if !super::is_grpc(response.headers()) {
            return response;
        }
        let (mut parts, body) = response.into_parts();
        let suffix = content_type(&parts.headers)
            .and_then(|t| t.trim().get("application/grpc".len()..))
            .and_then(|rest| rest.split(';').next())
            .map(str::trim)
            .unwrap_or_default();
        let text = if self.text { "-text" } else { "" };
        let value = HeaderValue::from_str(&format!("{GRPC_WEB}{text}{suffix}"))
            .unwrap_or_else(|_| HeaderValue::from_static(GRPC_WEB));
        parts.headers.insert(header::CONTENT_TYPE, value);
        parts.headers.remove(header::CONTENT_LENGTH);
        // A trailers-only answer: the status goes in the body, where a
        // browser reads it without CORS exposing headers.
        let mut status = HeaderMap::new();
        if parts.headers.contains_key("grpc-status") {
            for name in ["grpc-status", "grpc-message", "grpc-status-details-bin"] {
                if let Some(value) = parts.headers.remove(name) {
                    status.insert(name, value);
                }
            }
        }
        let body = Body::new(Encoded {
            inner: body,
            text: self.text,
            status,
            done: false,
        });
        Response::from_parts(parts, body)
    }
}

/// The frame that ends a gRPC-Web answer: the trailers as a header block.
fn trailer_frame(trailers: &HeaderMap) -> Vec<u8> {
    let mut frame = vec![0x80, 0, 0, 0, 0];
    for (name, value) in trailers {
        // A line break would start another trailer.
        if value.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
            continue;
        }
        frame.extend_from_slice(name.as_str().as_bytes());
        frame.push(b':');
        frame.extend_from_slice(value.as_bytes());
        frame.extend_from_slice(b"\r\n");
    }
    let len = u32::try_from(frame.len() - 5).unwrap_or(u32::MAX);
    frame[1..5].copy_from_slice(&len.to_be_bytes());
    frame
}

fn status_trailers(code: u32, message: &'static str) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from(code));
    trailers.insert("grpc-message", HeaderValue::from_static(message));
    trailers
}

/// A gRPC answer's body as gRPC-Web.
struct Encoded {
    inner: Body,
    text: bool,
    /// The status of a trailers-only answer, sent when the body ends.
    status: HeaderMap,
    done: bool,
}

impl Encoded {
    fn encode(&self, data: Bytes) -> Bytes {
        if self.text {
            Bytes::from(base64::encode(&data).into_bytes())
        } else {
            data
        }
    }

    /// The last frame: `trailers` with the status from the headers.
    fn end(&mut self, mut trailers: HeaderMap) -> Frame<Bytes> {
        self.done = true;
        for (name, value) in &std::mem::take(&mut self.status) {
            trailers.insert(name.clone(), value.clone());
        }
        if !trailers.contains_key("grpc-status") {
            trailers = status_trailers(code::INTERNAL, "the upstream ended without a status");
        }
        Frame::data(self.encode(Bytes::from(trailer_frame(&trailers))))
    }
}

impl wafi_http_types::body::Body for Encoded {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            return match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) if data.is_empty() => continue,
                    Ok(data) => Poll::Ready(Some(Ok(Frame::data(this.encode(data))))),
                    Err(frame) => {
                        let trailers = frame.into_trailers().unwrap_or_default();
                        Poll::Ready(Some(Ok(this.end(trailers))))
                    }
                },
                Poll::Ready(None) => Poll::Ready(Some(Ok(this.end(HeaderMap::new())))),
                Poll::Ready(Some(Err(_))) => {
                    let trailers = status_trailers(code::UNAVAILABLE, "the upstream stream failed");
                    Poll::Ready(Some(Ok(this.end(trailers))))
                }
            };
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_http_types::body::util::BodyExt;

    #[test]
    fn content_types() {
        assert_eq!(parse("application/grpc-web"), Some((false, "")));
        assert_eq!(parse("application/grpc-web+proto"), Some((false, "+proto")));
        assert_eq!(parse("Application/GRPC-Web-Text"), Some((true, "")));
        assert_eq!(
            parse("application/grpc-web-text+proto; charset=utf-8"),
            Some((true, "+proto"))
        );
        for other in [
            "application/grpc",
            "application/grpc-webx",
            "application/grpc-web-textual",
            "application/json",
        ] {
            assert_eq!(parse(other), None, "{other}");
        }
    }

    fn frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![flag];
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// The body `chunks` decode to, or the error.
    async fn decode(text: bool, chunks: &[&[u8]]) -> Result<Vec<u8>, String> {
        let pieces: Vec<Result<Bytes, std::io::Error>> = chunks
            .iter()
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let malformed = Arc::new(AtomicBool::new(false));
        let body = Body::new(Decoded {
            inner: Body::from_stream(wafi_common::future::stream::iter(pieces)),
            text,
            quantum: Vec::new(),
            frames: Frames::default(),
            malformed: malformed.clone(),
            done: false,
        });
        match body.collect().await {
            Ok(all) => Ok(all.to_bytes().to_vec()),
            Err(e) => {
                assert!(malformed.load(Ordering::Relaxed));
                Err(e.to_string())
            }
        }
    }

    #[tokio::test]
    async fn request_bodies_decode_or_fail() {
        let mut two = frame(0, b"hello");
        two.extend(frame(1, b"<script>"));
        assert_eq!(decode(false, &[&two]).await.unwrap(), two);
        let (a, b) = two.split_at(7);
        assert_eq!(decode(false, &[a, b]).await.unwrap(), two);

        // Each write encoded and padded on its own, split anywhere.
        let text = format!("{}{}", base64::encode(a), base64::encode(b));
        let text = text.as_bytes();
        for at in 0..=text.len() {
            let (x, y) = text.split_at(at);
            assert_eq!(decode(true, &[x, y]).await.unwrap(), two, "split at {at}");
        }

        for bad in [
            &b"!!!!"[..],
            b"AAAA=AAA",
            b"AA AA",
            b"AAA",
            // A header, then less than it names.
            base64::encode([0, 0, 0, 0, 9, 1]).as_bytes(),
        ] {
            assert!(decode(true, &[bad]).await.is_err(), "{bad:?}");
        }
        // Trailers and unknown flags are no client's frames.
        for flag in [2, 0x80, 0x81] {
            assert!(
                decode(false, &[&frame(flag, b"x")]).await.is_err(),
                "{flag}"
            );
        }
        assert!(decode(false, &[&two[..two.len() - 1]]).await.is_err());
        assert!(decode(false, &[&[0, 0]]).await.is_err());
        assert_eq!(decode(false, &[]).await.unwrap(), b"");
    }

    async fn collect(response: Response) -> (HeaderMap, Vec<u8>) {
        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        (parts.headers, body)
    }

    #[tokio::test]
    async fn answers_end_with_the_status_frame() {
        let trailers = |status: &str| {
            let mut frame_body = vec![0x80];
            let block = format!("grpc-status:{status}\r\n");
            frame_body.extend_from_slice(&(block.len() as u32).to_be_bytes());
            frame_body.extend_from_slice(block.as_bytes());
            frame_body
        };
        // Messages then trailers.
        let mut sent = HeaderMap::new();
        sent.insert("grpc-status", HeaderValue::from_static("0"));
        let frames = vec![
            Ok::<_, std::io::Error>(Frame::data(Bytes::from(frame(0, b"reply")))),
            Ok(Frame::trailers(sent)),
        ];
        let mut upstream = Response::new(Body::new(wafi_http_types::body::util::StreamBody::new(
            wafi_common::future::stream::iter(frames),
        )));
        upstream.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc+proto"),
        );
        let (headers, body) = collect(Answer { text: false }.respond(upstream)).await;
        assert_eq!(headers[header::CONTENT_TYPE], "application/grpc-web+proto");
        let mut expected = frame(0, b"reply");
        expected.extend(trailers("0"));
        assert_eq!(body, expected);

        // A refusal (trailers only), base64 for a text client.
        let refusal = super::super::error(code::PERMISSION_DENIED, "no");
        let (headers, body) = collect(Answer { text: true }.respond(refusal)).await;
        assert_eq!(headers[header::CONTENT_TYPE], "application/grpc-web-text");
        assert!(!headers.contains_key("grpc-status"));
        let frame = base64::decode(&body).unwrap();
        assert_eq!(frame[0], 0x80);
        let block = std::str::from_utf8(&frame[5..]).unwrap();
        assert!(block.contains("grpc-status:7\r\n"), "{block}");
        assert!(block.contains("grpc-message:no\r\n"), "{block}");

        // An upstream that ends without a status is not a success.
        let mut silent = Response::new(Body::empty());
        silent.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
        let (_, body) = collect(Answer { text: false }.respond(silent)).await;
        assert!(String::from_utf8_lossy(&body).contains("grpc-status:13"));

        // What is not gRPC is left as it is.
        let plain = Response::new(Body::from("too large"));
        let (_, body) = collect(Answer { text: false }.respond(plain)).await;
        assert_eq!(body, b"too large");
    }
}
