#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};
use wafi_http_types::body::Frame as BodyFrame;
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};

use wafi_http::body::{Body, Error as BodyError};
use wafi_http::proto::h2::frame::{
    self, CONNECTION_PREFACE, DEFAULT_MAX_FRAME_SIZE, ErrorCode, FRAME_HEADER_LEN, Frame,
    FrameHeader, MAX_WINDOW_SIZE, Setting, flags, frame_type,
};
use wafi_http::proto::h2::hpack;
use wafi_http::server::h2::{H2RecvBody, H2ServerConfig, H2ServerHooks, NoopH2Hooks, serve};

// ---------------------------------------------------------------------------
// Test Hooks & Raw Wire Helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingHooks {
    stream_starts: AtomicUsize,
    stream_ends: AtomicUsize,
    floods: AtomicUsize,
    connection_stalls: AtomicUsize,
    stream_stalls: AtomicUsize,
    fingerprints: Mutex<Vec<String>>,
}

#[derive(Clone, Default)]
struct SharedHooks(Arc<RecordingHooks>);

impl SharedHooks {
    fn new() -> Self {
        Self(Arc::new(RecordingHooks::default()))
    }

    fn starts(&self) -> usize {
        self.0.stream_starts.load(Ordering::SeqCst)
    }

    fn ends(&self) -> usize {
        self.0.stream_ends.load(Ordering::SeqCst)
    }

    fn floods(&self) -> usize {
        self.0.floods.load(Ordering::SeqCst)
    }

    fn connection_stalls(&self) -> usize {
        self.0.connection_stalls.load(Ordering::SeqCst)
    }

    fn stream_stalls(&self) -> usize {
        self.0.stream_stalls.load(Ordering::SeqCst)
    }

    fn fingerprints(&self) -> Vec<String> {
        self.0.fingerprints.lock().unwrap().clone()
    }
}

impl H2ServerHooks for SharedHooks {
    fn on_stream_start(&self) {
        self.0.stream_starts.fetch_add(1, Ordering::SeqCst);
    }

    fn on_stream_end(&self) {
        self.0.stream_ends.fetch_add(1, Ordering::SeqCst);
    }

    fn on_send_stall(&self, connection: bool) {
        if connection {
            self.0.connection_stalls.fetch_add(1, Ordering::SeqCst);
        } else {
            self.0.stream_stalls.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn on_h2_flood(&self) {
        self.0.floods.fetch_add(1, Ordering::SeqCst);
    }

    fn on_h2_fingerprint(&self, fingerprint: &str) {
        self.0
            .fingerprints
            .lock()
            .unwrap()
            .push(fingerprint.to_string());
    }
}

/// Raw test client speaking HTTP/2 frames over any `AsyncRead + AsyncWrite`.
struct RawH2Client<IO> {
    io: IO,
    enc: hpack::Encoder,
    dec: hpack::Decoder,
    max_frame_size: u32,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> RawH2Client<IO> {
    fn new(io: IO) -> Self {
        Self {
            io,
            enc: hpack::Encoder::new(),
            dec: hpack::Decoder::new(),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.unwrap();
        self.io.flush().await.unwrap();
    }

    async fn send_preface_and_settings(&mut self, settings: &[Setting]) {
        let mut buf = Vec::new();
        buf.extend_from_slice(CONNECTION_PREFACE);
        frame::write_settings(&mut buf, settings);
        self.send_raw(&buf).await;
    }

    async fn handshake(&mut self) -> Vec<Setting> {
        self.send_preface_and_settings(&[]).await;
        // Read server SETTINGS (and optional initial conn WINDOW_UPDATE), then ACK.
        let mut server_settings = None;
        let mut got_ack = false;
        while server_settings.is_none() || !got_ack {
            let f = self
                .read_frame()
                .await
                .expect("server frame during handshake");
            match f {
                Frame::Settings {
                    ack: false,
                    settings,
                } => {
                    server_settings = Some(settings);
                    let mut out = Vec::new();
                    frame::write_settings_ack(&mut out);
                    self.send_raw(&out).await;
                }
                Frame::Settings { ack: true, .. } => {
                    got_ack = true;
                }
                Frame::WindowUpdate { stream_id: 0, .. } => {}
                other => panic!("unexpected frame during handshake: {other:?}"),
            }
        }
        server_settings.unwrap()
    }

    async fn read_frame(&mut self) -> Option<Frame> {
        let mut hdr_bytes = [0u8; FRAME_HEADER_LEN];
        match tokio::time::timeout(Duration::from_secs(5), self.io.read_exact(&mut hdr_bytes)).await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => return None,
            Ok(Err(e)) => panic!("read_frame header io error: {e}"),
            Err(_) => panic!("timed out waiting for HTTP/2 frame"),
        }
        let hdr = FrameHeader::parse(&hdr_bytes);
        let mut payload = vec![0u8; hdr.length as usize];
        if hdr.length > 0 {
            tokio::time::timeout(Duration::from_secs(5), self.io.read_exact(&mut payload))
                .await
                .expect("timed out reading frame payload")
                .expect("read frame payload");
        }
        let f = frame::parse_frame(
            hdr,
            Bytes::from(payload),
            self.max_frame_size.max(hdr.length),
        )
        .expect("server emitted invalid HTTP/2 frame");
        Some(f)
    }

    async fn read_until_goaway(&mut self) -> (u32, ErrorCode) {
        for _ in 0..256 {
            match self.read_frame().await {
                Some(Frame::GoAway {
                    last_stream_id,
                    error_code,
                    ..
                }) => return (last_stream_id, error_code),
                Some(_) => continue,
                None => panic!("connection closed without GOAWAY"),
            }
        }
        panic!("did not receive GOAWAY within 256 frames");
    }

    async fn read_until_rst(&mut self, target_stream: u32) -> ErrorCode {
        for _ in 0..256 {
            match self.read_frame().await {
                Some(Frame::RstStream {
                    stream_id,
                    error_code,
                }) if stream_id == target_stream => return error_code,
                Some(Frame::GoAway { error_code, .. }) => {
                    panic!("expected RST_STREAM({target_stream}), got GOAWAY({error_code:?})")
                }
                Some(_) => continue,
                None => panic!("connection closed without RST_STREAM({target_stream})"),
            }
        }
        panic!("did not receive RST_STREAM({target_stream})");
    }

    fn encode_headers_block(&mut self, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = Vec::new();
        self.enc.encode(fields.iter().copied(), &mut block);
        block
    }

    async fn send_headers(&mut self, stream_id: u32, fields: &[(&[u8], &[u8])], end_stream: bool) {
        let block = self.encode_headers_block(fields);
        let mut out = Vec::new();
        frame::write_headers_frame(&mut out, stream_id, &block, end_stream, true);
        self.send_raw(&out).await;
    }

    async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) {
        let mut out = Vec::new();
        frame::write_data_frame(&mut out, stream_id, data, end_stream);
        self.send_raw(&out).await;
    }

    async fn send_rst(&mut self, stream_id: u32, code: ErrorCode) {
        let mut out = Vec::new();
        frame::write_rst_stream(&mut out, stream_id, code);
        self.send_raw(&out).await;
    }

    async fn send_window_update(&mut self, stream_id: u32, inc: u32) {
        let mut out = Vec::new();
        frame::write_window_update(&mut out, stream_id, inc);
        self.send_raw(&out).await;
    }

    async fn send_ping(&mut self, opaque: [u8; 8], ack: bool) {
        let mut out = Vec::new();
        frame::write_ping(&mut out, opaque, ack);
        self.send_raw(&out).await;
    }

    async fn read_complete_response(
        &mut self,
        target_stream: u32,
    ) -> (
        Vec<(String, String)>,
        Vec<u8>,
        Option<Vec<(String, String)>>,
    ) {
        let mut resp_headers: Option<Vec<(String, String)>> = None;
        let mut resp_trailers: Option<Vec<(String, String)>> = None;
        let mut body = Vec::new();

        loop {
            let f = self
                .read_frame()
                .await
                .expect("EOF before stream completed");
            match f {
                Frame::Headers {
                    stream_id,
                    end_stream,
                    end_headers,
                    header_block,
                    ..
                } if stream_id == target_stream => {
                    let mut full_block = header_block.to_vec();
                    let mut done_hdrs = end_headers;
                    while !done_hdrs {
                        match self.read_frame().await.expect("EOF in CONTINUATION") {
                            Frame::Continuation {
                                stream_id: csid,
                                end_headers: ceh,
                                header_block: cblk,
                            } if csid == target_stream => {
                                full_block.extend_from_slice(&cblk);
                                done_hdrs = ceh;
                            }
                            other => panic!("unexpected frame during CONTINUATION: {other:?}"),
                        }
                    }
                    let mut fields = Vec::new();
                    self.dec
                        .decode_fields(&full_block, 1_048_576, &mut fields)
                        .expect("server emitted invalid HPACK");
                    let pairs: Vec<(String, String)> = fields
                        .into_iter()
                        .map(|hf| {
                            (
                                String::from_utf8_lossy(&hf.name).into_owned(),
                                String::from_utf8_lossy(&hf.value).into_owned(),
                            )
                        })
                        .collect();
                    if resp_headers.is_none() {
                        resp_headers = Some(pairs);
                    } else {
                        resp_trailers = Some(pairs);
                    }
                    if end_stream {
                        break;
                    }
                }
                Frame::Data {
                    stream_id,
                    end_stream,
                    data,
                    ..
                } if stream_id == target_stream => {
                    body.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
                Frame::WindowUpdate { .. }
                | Frame::Settings { ack: true, .. }
                | Frame::Ping { .. } => {}
                Frame::RstStream {
                    stream_id,
                    error_code,
                } if stream_id == target_stream => {
                    panic!("unexpected RST_STREAM({stream_id}, {error_code:?})");
                }
                other => {
                    panic!("unexpected frame while waiting for stream {target_stream}: {other:?}")
                }
            }
        }

        (
            resp_headers.expect("missing response headers"),
            body,
            resp_trailers,
        )
    }
}

fn raw_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    FrameHeader {
        length: payload.len() as u32,
        frame_type,
        flags,
        stream_id,
    }
    .write(&mut out);
    out.extend_from_slice(payload);
    out
}

fn encode_raw_literal_fields(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, val) in fields {
        // Literal without indexing, new name (0x00)
        out.push(0x00);
        push_hpack_raw_str(&mut out, name);
        push_hpack_raw_str(&mut out, val);
    }
    out
}

fn push_hpack_raw_str(dst: &mut Vec<u8>, s: &[u8]) {
    let len = s.len();
    if len < 127 {
        dst.push(len as u8);
    } else {
        dst.push(127);
        let mut rem = len - 127;
        while rem >= 128 {
            dst.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        dst.push(rem as u8);
    }
    dst.extend_from_slice(s);
}

async fn echo_handler(req: Request<H2RecvBody>) -> Response<Body> {
    let method = req.method().clone();
    let uri = req.uri().to_string();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_default();
    let cookie = req
        .headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut body = req.into_body();
    let mut data = Vec::new();
    let mut req_trailers: Option<HeaderMap> = None;
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => match frame.into_data() {
                Ok(d) => data.extend_from_slice(&d),
                Err(frame) => {
                    if let Ok(tr) = frame.into_trailers() {
                        req_trailers = Some(tr);
                    }
                }
            },
            Err(e) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Body::from(format!("body-err:{e}")))
                    .unwrap();
            }
        }
    }

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header("x-method", method.as_str())
        .header("x-uri", uri)
        .header("x-authority", authority)
        .header("x-cookie", cookie)
        // Intentionally inject hop-by-hop headers to verify server strips them!
        .header("connection", "keep-alive")
        .header("keep-alive", "timeout=5")
        .header("proxy-connection", "keep-alive")
        .header("transfer-encoding", "chunked")
        .header("upgrade", "h2c")
        .header("te", "trailers");

    if let Some(tr) = req_trailers
        && let Some(v) = tr.get("x-req-trailer")
    {
        resp = resp.header("x-saw-trailer", v.clone());
    }

    let out_body = if data.is_empty() {
        Body::from("ok")
    } else {
        Body::from(data)
    };
    resp.body(out_body).unwrap()
}

fn spawn_server<F, Fut, B>(
    config: H2ServerConfig,
    prefix: Vec<u8>,
    hooks: SharedHooks,
    handler: F,
) -> (
    tokio::io::DuplexStream,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
)
where
    F: Fn(Request<H2RecvBody>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<B>> + Send + 'static,
    B: wafi_http_types::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (drain_tx, drain_rx) = watch::channel(false);
    let task =
        tokio::spawn(
            async move { serve(server_io, &prefix, config, drain_rx, hooks, handler).await },
        );
    (client_io, drain_tx, task)
}

// ---------------------------------------------------------------------------
// 1. Functional Tests: GET/POST, Multiplexing, Prefix Handoff, HEAD/204/304,
//    CONNECT, OPTIONS *, Hop-by-hop Stripping, Cookie Joining, TCP Loopback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn basic_get_post_multiplexing_and_hop_by_hop_stripping() {
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        hooks.clone(),
        echo_handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // Stream 1: GET with :authority and multiple Cookie fields
    client
        .send_headers(
            1,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com:8443"),
                (b":path", b"/v1/items?page=2"),
                (b"cookie", b"a=1"),
                (b"cookie", b"b=2"),
                (b"te", b"trailers"),
            ],
            true,
        )
        .await;

    let (hdrs, body, trailers) = client.read_complete_response(1).await;
    assert!(trailers.is_none());
    assert_eq!(body, b"ok");
    let hmap: HashMap<_, _> = hdrs.into_iter().collect();
    assert_eq!(hmap.get(":status").map(String::as_str), Some("200"));
    assert_eq!(hmap.get("x-method").map(String::as_str), Some("GET"));
    assert_eq!(
        hmap.get("x-uri").map(String::as_str),
        Some("https://api.example.com:8443/v1/items?page=2")
    );
    assert_eq!(
        hmap.get("x-authority").map(String::as_str),
        Some("api.example.com:8443")
    );
    assert_eq!(hmap.get("x-cookie").map(String::as_str), Some("a=1; b=2"));
    assert!(hmap.contains_key("date"));
    // Hop-by-hop headers MUST be stripped.
    for forbidden in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        assert!(
            !hmap.contains_key(forbidden),
            "hop-by-hop header {forbidden} leaked"
        );
    }

    // Stream 3: POST with body + Content-Length
    let payload = b"hello world from http/2 post!";
    let cl = payload.len().to_string();
    client
        .send_headers(
            3,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
                (b":path", b"/echo"),
                (b"content-length", cl.as_bytes()),
            ],
            false,
        )
        .await;
    client.send_data(3, payload, true).await;

    let (hdrs3, body3, _) = client.read_complete_response(3).await;
    assert_eq!(hdrs3[0], (":status".into(), "200".into()));
    assert_eq!(body3, payload);

    // Concurrent multiplexed streams (5, 7, 9, 11, 13, 15, 17, 19)
    let mut sent = HashMap::new();
    for i in 0..8u32 {
        let sid = 5 + i * 2;
        let msg = format!(
            "stream-{sid}-payload-{}",
            "x".repeat((i as usize + 1) * 100)
        );
        client
            .send_headers(
                sid,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"mux.test"),
                    (b":path", b"/mux"),
                ],
                false,
            )
            .await;
        sent.insert(sid, msg);
    }
    // Send DATA in reverse stream order to exercise out-of-order interleaving.
    for i in (0..8u32).rev() {
        let sid = 5 + i * 2;
        let msg = sent[&sid].as_bytes();
        client.send_data(sid, &msg[..10], false).await;
    }
    for i in 0..8u32 {
        let sid = 5 + i * 2;
        let msg = sent[&sid].as_bytes();
        client.send_data(sid, &msg[10..], true).await;
    }

    let mut received: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut completed = 0usize;
    while completed < 8 {
        match client.read_frame().await.expect("multiplex frame") {
            Frame::Headers {
                stream_id,
                end_stream,
                ..
            } => {
                received.entry(stream_id).or_default();
                if end_stream {
                    completed += 1;
                }
            }
            Frame::Data {
                stream_id,
                end_stream,
                data,
                ..
            } => {
                received
                    .entry(stream_id)
                    .or_default()
                    .extend_from_slice(&data);
                if end_stream {
                    completed += 1;
                }
            }
            Frame::WindowUpdate { .. } | Frame::Ping { .. } | Frame::Settings { .. } => {}
            other => panic!("unexpected mux frame: {other:?}"),
        }
    }
    for (sid, expected) in sent {
        assert_eq!(received[&sid], expected.as_bytes());
    }

    drop(client);
    server_task.await.unwrap().unwrap();
    assert_eq!(hooks.starts(), 10);
    assert_eq!(hooks.ends(), 10);
}

#[tokio::test]
async fn h2c_prefix_handoff_partial_full_and_with_settings() {
    // Case A: partial 7-byte prefix
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            CONNECTION_PREFACE[..7].to_vec(),
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        let mut rest = CONNECTION_PREFACE[7..].to_vec();
        frame::write_settings(&mut rest, &[]);
        client.send_raw(&rest).await;
        // Consume server preface + ACK
        let mut saw_settings = false;
        let mut saw_ack = false;
        while !saw_settings || !saw_ack {
            match client.read_frame().await.unwrap() {
                Frame::Settings { ack: false, .. } => {
                    saw_settings = true;
                    let mut out = Vec::new();
                    frame::write_settings_ack(&mut out);
                    client.send_raw(&out).await;
                }
                Frame::Settings { ack: true, .. } => saw_ack = true,
                Frame::WindowUpdate { stream_id: 0, .. } => {}
                other => panic!("unexpected: {other:?}"),
            }
        }
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"http"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/from-partial-prefix"),
                ],
                true,
            )
            .await;
        let (hdrs, body, _) = client.read_complete_response(1).await;
        assert_eq!(hdrs[0], (":status".into(), "200".into()));
        assert_eq!(body, b"ok");
        drop(client);
        task.await.unwrap().unwrap();
    }

    // Case B: full preface + initial SETTINGS already in prefix
    {
        let mut prefix = CONNECTION_PREFACE.to_vec();
        frame::write_settings(&mut prefix, &[Setting::MaxFrameSize(16_384)]);
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            prefix,
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        let mut saw_settings = false;
        let mut saw_ack = false;
        while !saw_settings || !saw_ack {
            match client.read_frame().await.unwrap() {
                Frame::Settings { ack: false, .. } => {
                    saw_settings = true;
                    let mut out = Vec::new();
                    frame::write_settings_ack(&mut out);
                    client.send_raw(&out).await;
                }
                Frame::Settings { ack: true, .. } => saw_ack = true,
                Frame::WindowUpdate { stream_id: 0, .. } => {}
                other => panic!("unexpected: {other:?}"),
            }
        }
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"http"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/from-full-prefix"),
                ],
                true,
            )
            .await;
        let (hdrs, body, _) = client.read_complete_response(1).await;
        assert_eq!(hdrs[0], (":status".into(), "200".into()));
        assert_eq!(body, b"ok");
        drop(client);
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn head_204_304_connect_and_options_star() {
    let handler = |req: Request<H2RecvBody>| async move {
        match (req.method(), req.uri().path()) {
            (&Method::HEAD, "/head") => Response::builder()
                .status(StatusCode::OK)
                .header("content-length", "12345")
                .body(Body::from("this body must not be sent"))
                .unwrap(),
            (_, "/204") => Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header("content-length", "99")
                .body(Body::from("ignored"))
                .unwrap(),
            (_, "/304") => Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::from("ignored"))
                .unwrap(),
            (&Method::CONNECT, _) => Response::builder()
                .status(StatusCode::OK)
                .header(
                    "x-connect-auth",
                    req.uri().authority().map_or("", |a| a.as_str()),
                )
                .body(Body::empty())
                .unwrap(),
            (&Method::OPTIONS, "*") => Response::builder()
                .status(StatusCode::OK)
                .header("allow", "GET, POST, OPTIONS")
                .header(
                    "x-options-host",
                    req.headers()
                        .get(wafi_http_types::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or(""),
                )
                .body(Body::empty())
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .unwrap(),
        }
    };

    let (io, _drain, task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // HEAD -> HEADERS(END_STREAM), zero DATA frames, preserves content-length
    client
        .send_headers(
            1,
            &[
                (b":method", b"HEAD"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/head"),
            ],
            true,
        )
        .await;
    match client.read_frame().await.unwrap() {
        Frame::Headers {
            stream_id: 1,
            end_stream: true,
            header_block,
            ..
        } => {
            let mut fields = Vec::new();
            client
                .dec
                .decode_fields(&header_block, 65536, &mut fields)
                .unwrap();
            assert!(
                fields
                    .iter()
                    .any(|f| f.name.as_ref() == b"content-length" && f.value.as_ref() == b"12345")
            );
        }
        other => panic!("expected HEAD HEADERS(END_STREAM), got {other:?}"),
    }

    // 204 -> HEADERS(END_STREAM), no content-length, no DATA
    client
        .send_headers(
            3,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/204"),
            ],
            true,
        )
        .await;
    match client.read_frame().await.unwrap() {
        Frame::Headers {
            stream_id: 3,
            end_stream: true,
            header_block,
            ..
        } => {
            let mut fields = Vec::new();
            client
                .dec
                .decode_fields(&header_block, 65536, &mut fields)
                .unwrap();
            assert!(
                fields
                    .iter()
                    .any(|f| f.name.as_ref() == b":status" && f.value.as_ref() == b"204")
            );
            assert!(!fields.iter().any(|f| f.name.as_ref() == b"content-length"));
        }
        other => panic!("expected 204 HEADERS(END_STREAM), got {other:?}"),
    }

    // 304 -> HEADERS(END_STREAM)
    client
        .send_headers(
            5,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/304"),
            ],
            true,
        )
        .await;
    let (hdrs5, body5, _) = client.read_complete_response(5).await;
    assert_eq!(hdrs5[0], (":status".into(), "304".into()));
    assert!(body5.is_empty());

    // Valid CONNECT (only :method and :authority)
    client
        .send_headers(
            7,
            &[
                (b":method", b"CONNECT"),
                (b":authority", b"tunnel.example.com:443"),
            ],
            true,
        )
        .await;
    let (hdrs7, _, _) = client.read_complete_response(7).await;
    let map7: HashMap<_, _> = hdrs7.into_iter().collect();
    assert_eq!(map7.get(":status").map(String::as_str), Some("200"));
    assert_eq!(
        map7.get("x-connect-auth").map(String::as_str),
        Some("tunnel.example.com:443")
    );

    // Invalid CONNECT (with :scheme or :path) -> RST_STREAM(PROTOCOL_ERROR)
    client
        .send_headers(
            9,
            &[
                (b":method", b"CONNECT"),
                (b":scheme", b"https"),
                (b":authority", b"tunnel.example.com:443"),
            ],
            true,
        )
        .await;
    assert_eq!(client.read_until_rst(9).await, ErrorCode::ProtocolError);

    // Valid OPTIONS *
    client
        .send_headers(
            11,
            &[
                (b":method", b"OPTIONS"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
                (b":path", b"*"),
            ],
            true,
        )
        .await;
    let (hdrs11, _, _) = client.read_complete_response(11).await;
    let map11: HashMap<_, _> = hdrs11.into_iter().collect();
    assert_eq!(map11.get(":status").map(String::as_str), Some("200"));
    assert_eq!(
        map11.get("x-options-host").map(String::as_str),
        Some("example.com"),
        "OPTIONS * must preserve :authority in Host header for site routing"
    );

    // Invalid GET * -> RST_STREAM(PROTOCOL_ERROR)
    client
        .send_headers(
            13,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"*"),
            ],
            true,
        )
        .await;
    assert_eq!(client.read_until_rst(13).await, ErrorCode::ProtocolError);

    drop(client);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_loopback_end_to_end() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_drain_tx, drain_rx) = watch::channel(false);

    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        stream.set_nodelay(true).unwrap();
        serve(
            stream,
            &[],
            H2ServerConfig::default(),
            drain_rx,
            NoopH2Hooks,
            echo_handler,
        )
        .await
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let mut client = RawH2Client::new(tcp);
    client.handshake().await;
    client
        .send_headers(
            1,
            &[
                (b":method", b"POST"),
                (b":scheme", b"http"),
                (b":authority", b"127.0.0.1"),
                (b":path", b"/tcp"),
            ],
            false,
        )
        .await;
    client.send_data(1, b"over real tcp!", true).await;
    let (hdrs, body, _) = client.read_complete_response(1).await;
    assert_eq!(hdrs[0], (":status".into(), "200".into()));
    assert_eq!(body, b"over real tcp!");

    drop(client);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_preface_and_first_frame_not_settings() {
    // 1. Invalid preface bytes -> immediate close without panic
    {
        let (mut io, _drain, task) = spawn_server(
            H2ServerConfig {
                header_read_timeout: Duration::from_millis(500),
                ..Default::default()
            },
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        io.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = io.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "server must close immediately on non-H2 preface");
        task.await.unwrap().unwrap();
    }

    // 2. First frame after preface is SETTINGS(ACK) instead of non-ACK SETTINGS -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        let mut wire = CONNECTION_PREFACE.to_vec();
        frame::write_settings_ack(&mut wire);
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // 3. First frame after preface is PING instead of SETTINGS -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        let mut wire = CONNECTION_PREFACE.to_vec();
        frame::write_ping(&mut wire, *b"12345678", false);
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 2. Large Streaming Bodies + Flow-Control Backpressure
// ---------------------------------------------------------------------------

#[tokio::test]
async fn large_streaming_request_and_response_with_small_windows() {
    let total_size: usize = 320 * 1024; // > 256 KiB
    let expected: Vec<u8> = (0..total_size)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();

    let cfg = H2ServerConfig {
        initial_window_size: 16_384,
        conn_window_size: 65_535,
        ..Default::default()
    };
    let hooks = SharedHooks::new();

    // Streaming echo handler that reads incrementally and pipes into a streaming response.
    let handler = |req: Request<H2RecvBody>| async move {
        let mut req_body = req.into_body();
        let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(2);
        tokio::spawn(async move {
            while let Some(frame_res) = req_body.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Ok(chunk) = frame.into_data()
                            && tx.send(Ok(BodyFrame::data(chunk))).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });
        Response::builder()
            .status(StatusCode::OK)
            .body(Body::from_frame_channel(rx))
            .unwrap()
    };

    let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), handler);
    let mut client = RawH2Client::new(io);

    // Client advertises small initial window (16 KiB) so server MUST block & wait for WINDOW_UPDATE!
    client
        .send_preface_and_settings(&[Setting::InitialWindowSize(16_384)])
        .await;
    // Complete handshake
    let mut saw_settings = false;
    let mut saw_ack = false;
    while !saw_settings || !saw_ack {
        match client.read_frame().await.unwrap() {
            Frame::Settings { ack: false, .. } => {
                saw_settings = true;
                let mut out = Vec::new();
                frame::write_settings_ack(&mut out);
                client.send_raw(&out).await;
            }
            Frame::Settings { ack: true, .. } => saw_ack = true,
            Frame::WindowUpdate { stream_id: 0, .. } => {}
            other => panic!("unexpected handshake frame: {other:?}"),
        }
    }

    client
        .send_headers(
            1,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"stream.test"),
                (b":path", b"/big"),
            ],
            false,
        )
        .await;

    let mut sent_offset: usize = 0;
    let mut peer_stream_win: usize = 16_384;
    let mut peer_conn_win: usize = 65_535;
    let mut resp_data = Vec::with_capacity(total_size);
    let mut resp_done = false;
    let mut client_recv_stream_consumed: u32 = 0;
    let mut client_recv_conn_consumed: u32 = 0;
    let mut saw_server_stream_wu = false;
    let mut saw_server_conn_wu = false;

    while !resp_done {
        // Send as much upload data as server's receive windows allow.
        while sent_offset < total_size && peer_stream_win > 0 && peer_conn_win > 0 {
            let chunk_len = (total_size - sent_offset)
                .min(peer_stream_win)
                .min(peer_conn_win)
                .min(8192);
            let is_end = sent_offset + chunk_len == total_size;
            client
                .send_data(1, &expected[sent_offset..sent_offset + chunk_len], is_end)
                .await;
            sent_offset += chunk_len;
            peer_stream_win -= chunk_len;
            peer_conn_win -= chunk_len;
        }

        // Read frames from server (DATA, HEADERS, WINDOW_UPDATE).
        match client
            .read_frame()
            .await
            .expect("frame during large stream")
        {
            Frame::WindowUpdate {
                stream_id: 0,
                increment,
            } => {
                saw_server_conn_wu = true;
                peer_conn_win += increment as usize;
            }
            Frame::WindowUpdate {
                stream_id: 1,
                increment,
            } => {
                saw_server_stream_wu = true;
                peer_stream_win += increment as usize;
            }
            Frame::Headers {
                stream_id: 1,
                end_stream,
                ..
            } => {
                if end_stream {
                    resp_done = true;
                }
            }
            Frame::Data {
                stream_id: 1,
                end_stream,
                data,
                ..
            } => {
                let len = data.len() as u32;
                resp_data.extend_from_slice(&data);
                client_recv_stream_consumed += len;
                client_recv_conn_consumed += len;

                // Delay WINDOW_UPDATE slightly once to guarantee server hits waiting state.
                if client_recv_stream_consumed >= 16_384 && !end_stream {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    client
                        .send_window_update(1, client_recv_stream_consumed)
                        .await;
                    client_recv_stream_consumed = 0;
                }
                if client_recv_conn_consumed >= 32_768 && !end_stream {
                    client
                        .send_window_update(0, client_recv_conn_consumed)
                        .await;
                    client_recv_conn_consumed = 0;
                }
                if end_stream {
                    resp_done = true;
                }
            }
            other => panic!("unexpected frame during large stream: {other:?}"),
        }
    }

    assert_eq!(sent_offset, total_size);
    assert_eq!(resp_data, expected);
    assert!(
        saw_server_stream_wu,
        "server must send stream WINDOW_UPDATE"
    );
    assert!(saw_server_conn_wu, "server must send conn WINDOW_UPDATE");
    assert_eq!(hooks.stream_stalls() + hooks.connection_stalls(), 0);

    drop(client);
    task.await.unwrap().unwrap();
    assert_eq!(hooks.starts(), hooks.ends());
}

// ---------------------------------------------------------------------------
// 3. Request & Response Trailers + Trailers-Only gRPC-Style Response
// ---------------------------------------------------------------------------

struct DataThenTrailersBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl wafi_http_types::body::Body for DataThenTrailersBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            return std::task::Poll::Ready(Some(Ok(BodyFrame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return std::task::Poll::Ready(Some(Ok(BodyFrame::trailers(t))));
        }
        std::task::Poll::Ready(None)
    }
}

#[tokio::test]
async fn request_response_trailers_and_grpc_trailers_only() {
    let handler = |req: Request<H2RecvBody>| async move {
        let path = req.uri().path().to_string();
        let mut body = req.into_body();
        let mut acc = Vec::new();
        let mut saw_req_tr = String::new();
        while let Some(Ok(frame)) = body.frame().await {
            match frame.into_data() {
                Ok(d) => acc.extend_from_slice(&d),
                Err(frame) => {
                    if let Ok(tr) = frame.into_trailers()
                        && let Some(v) = tr.get("x-req-checksum")
                    {
                        saw_req_tr = v.to_str().unwrap_or("").to_string();
                    }
                }
            }
        }

        let mut resp_tr = HeaderMap::new();
        if path == "/grpc-trailers-only" {
            resp_tr.insert("grpc-status", HeaderValue::from_static("13"));
            resp_tr.insert("grpc-message", HeaderValue::from_static("internal-err"));
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(DataThenTrailersBody {
                    data: None,
                    trailers: Some(resp_tr),
                })
                .unwrap()
        } else {
            resp_tr.insert("grpc-status", HeaderValue::from_static("0"));
            resp_tr.insert(
                "x-echo-trailer",
                HeaderValue::from_str(&saw_req_tr).unwrap(),
            );
            Response::builder()
                .status(StatusCode::OK)
                .body(DataThenTrailersBody {
                    data: Some(Bytes::from(acc)),
                    trailers: Some(resp_tr),
                })
                .unwrap()
        }
    };

    let (io, _drain, task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // 1. Request DATA + request trailers -> response DATA + response trailers
    client
        .send_headers(
            1,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"grpc.test"),
                (b":path", b"/echo-tr"),
            ],
            false,
        )
        .await;
    client.send_data(1, b"payload-with-trailers", false).await;
    client
        .send_headers(1, &[(b"x-req-checksum", b"sha256-deadbeef")], true)
        .await;

    let (hdrs, body, trailers) = client.read_complete_response(1).await;
    assert_eq!(hdrs[0], (":status".into(), "200".into()));
    assert_eq!(body, b"payload-with-trailers");
    let tr_map: HashMap<_, _> = trailers.expect("response trailers").into_iter().collect();
    assert_eq!(tr_map.get("grpc-status").map(String::as_str), Some("0"));
    assert_eq!(
        tr_map.get("x-echo-trailer").map(String::as_str),
        Some("sha256-deadbeef")
    );

    // 2. Trailers-only gRPC-style response (HEADERS + trailing HEADERS, zero DATA frames)
    client
        .send_headers(
            3,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"grpc.test"),
                (b":path", b"/grpc-trailers-only"),
            ],
            true,
        )
        .await;
    let (hdrs3, body3, trailers3) = client.read_complete_response(3).await;
    assert_eq!(hdrs3[0], (":status".into(), "200".into()));
    assert!(body3.is_empty());
    let tr3: HashMap<_, _> = trailers3.expect("gRPC trailers").into_iter().collect();
    assert_eq!(tr3.get("grpc-status").map(String::as_str), Some("13"));
    assert_eq!(
        tr3.get("grpc-message").map(String::as_str),
        Some("internal-err")
    );

    // 3. Invalid client trailers: missing END_STREAM -> RST_STREAM(PROTOCOL_ERROR)
    client
        .send_headers(
            5,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/bad-tr"),
            ],
            false,
        )
        .await;
    client.send_headers(5, &[(b"x-tr", b"1")], false).await;
    assert_eq!(client.read_until_rst(5).await, ErrorCode::ProtocolError);

    // 4. Invalid client trailers: pseudo-header in trailers -> RST_STREAM(PROTOCOL_ERROR)
    client
        .send_headers(
            7,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/bad-tr-pseudo"),
            ],
            false,
        )
        .await;
    let bad_tr = encode_raw_literal_fields(&[(b":status", b"200")]);
    let mut wire = Vec::new();
    frame::write_headers_frame(&mut wire, 7, &bad_tr, true, true);
    client.send_raw(&wire).await;
    assert_eq!(client.read_until_rst(7).await, ErrorCode::ProtocolError);

    drop(client);
    task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// 4. Rapid Reset (CVE-2023-44487)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rapid_reset_cve_2023_44487_triggers_goaway_enhance_your_calm() {
    let cfg = H2ServerConfig {
        max_rst_burst: 10.0,
        max_rst_per_sec: 0.0,
        ..Default::default()
    };
    let hooks = SharedHooks::new();

    // Slow handler to ensure server cancels spawned tasks on RST_STREAM.
    let handler = |_req: Request<H2RecvBody>| async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        Response::new(Body::from("never"))
    };

    let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), handler);
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // Send 15 HEADERS + RST_STREAM bursts (> burst 10).
    let mut batch = Vec::new();
    for i in 0..15u32 {
        let sid = 1 + i * 2;
        let block = client.encode_headers_block(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"h2.test"),
            (b":path", b"/rapid"),
        ]);
        frame::write_headers_frame(&mut batch, sid, &block, true, true);
        frame::write_rst_stream(&mut batch, sid, ErrorCode::Cancel);
    }
    client.send_raw(&batch).await;

    let (_, code) = client.read_until_goaway().await;
    assert_eq!(code, ErrorCode::EnhanceYourCalm);
    assert!(hooks.floods() >= 1, "on_h2_flood must be called");

    task.await.unwrap().unwrap();
    assert_eq!(hooks.starts(), hooks.ends(), "all streams cleaned up");
}

// ---------------------------------------------------------------------------
// 5. MadeYouReset (CVE-2025-8671)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn made_you_reset_cve_2025_8671_triggers_goaway_enhance_your_calm() {
    // Subtest A: Client induces server RST_STREAM via WINDOW_UPDATE(0) on open streams
    {
        let cfg = H2ServerConfig {
            max_rst_burst: 8.0,
            max_rst_per_sec: 0.0,
            ..Default::default()
        };
        let hooks = SharedHooks::new();
        let gate = Arc::new(Notify::new());
        let gate_h = gate.clone();
        let handler = move |_req: Request<H2RecvBody>| {
            let g = gate_h.clone();
            async move {
                g.notified().await;
                Response::new(Body::from("ok"))
            }
        };

        let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut batch = Vec::new();
        for i in 0..12u32 {
            let sid = 1 + i * 2;
            let block = client.encode_headers_block(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/myr"),
            ]);
            frame::write_headers_frame(&mut batch, sid, &block, true, true);
            // Zero-increment WINDOW_UPDATE causes server to emit RST_STREAM(PROTOCOL_ERROR)!
            batch.extend_from_slice(&raw_frame(
                frame_type::WINDOW_UPDATE,
                0,
                sid,
                &0u32.to_be_bytes(),
            ));
        }
        client.send_raw(&batch).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
        assert_eq!(hooks.starts(), hooks.ends());
    }

    // Subtest B: Client induces server RST_STREAM via invalid request headers
    {
        let cfg = H2ServerConfig {
            max_rst_burst: 6.0,
            max_rst_per_sec: 0.0,
            ..Default::default()
        };
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut batch = Vec::new();
        let bad_hdrs = encode_raw_literal_fields(&[(b":method", b"GET")]); // missing :scheme/:path
        for i in 0..10u32 {
            let sid = 1 + i * 2;
            frame::write_headers_frame(&mut batch, sid, &bad_hdrs, true, true);
        }
        client.send_raw(&batch).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 6. CONTINUATION Flood (CVE-2024-27316)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn continuation_flood_interleaving_and_timeout() {
    // Case A: Exceeding max_continuation_frames -> GOAWAY(ENHANCE_YOUR_CALM) + on_h2_flood
    {
        let cfg = H2ServerConfig {
            max_continuation_frames: 4,
            ..Default::default()
        };
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &[0x82], false, false); // :method GET, no END_HEADERS
        for _ in 0..5 {
            frame::write_continuation_frame(&mut wire, 1, &[0x87], false);
        }
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // Case B: Interleaved PING during CONTINUATION -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &[0x82], true, false);
        frame::write_ping(&mut wire, *b"INTERLEV", false);
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // Case C: CONTINUATION on wrong stream ID -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &[0x82], true, false);
        frame::write_continuation_frame(&mut wire, 3, &[0x87, 0x84], true);
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // Case D: Incomplete CONTINUATION timeout -> GOAWAY(ENHANCE_YOUR_CALM) + on_h2_flood
    {
        let cfg = H2ServerConfig {
            header_read_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &[0x82], true, false);
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // Case E: Valid CONTINUATION sequence within limit succeeds!
    {
        let cfg = H2ServerConfig {
            max_continuation_frames: 4,
            ..Default::default()
        };
        let (io, _drain, task) = spawn_server(cfg, vec![], SharedHooks::new(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &[0x82], true, false); // :method GET
        frame::write_continuation_frame(&mut wire, 1, &[0x87], false); // :scheme https
        // :path /, then :authority h2.test (literal, indexed name 1)
        frame::write_continuation_frame(&mut wire, 1, b"\x84\x01\x07h2.test", true);
        client.send_raw(&wire).await;

        let (hdrs, body, _) = client.read_complete_response(1).await;
        assert_eq!(hdrs[0], (":status".into(), "200".into()));
        assert_eq!(body, b"ok");
        drop(client);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 7. Control-Frame Floods: PING, SETTINGS, PRIORITY, Empty DATA
// ---------------------------------------------------------------------------

#[tokio::test]
async fn control_frame_floods_all_vectors() {
    let flood_cfg = H2ServerConfig {
        max_control_burst: 15.0,
        max_control_per_sec: 0.0,
        ..Default::default()
    };

    // A: PING flood
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for i in 0..20u64 {
            frame::write_ping(&mut wire, i.to_be_bytes(), false);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // B: Non-ACK SETTINGS flood
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for _ in 0..20 {
            frame::write_settings(&mut wire, &[]);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // C: PRIORITY flood
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for _ in 0..20 {
            wire.extend_from_slice(&raw_frame(frame_type::PRIORITY, 0, 1, &[0, 0, 0, 0, 16]));
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // D: Empty non-END_STREAM DATA flood
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_headers(
                1,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/empty-data-flood"),
                ],
                false,
            )
            .await;
        let mut wire = Vec::new();
        for _ in 0..20 {
            frame::write_data_frame(&mut wire, 1, &[], false);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // E1: Legitimate flow-control WINDOW_UPDATE (>= 1024) does NOT trip control flood
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for _ in 0..40 {
            frame::write_window_update(&mut wire, 0, 4096);
        }
        client.send_raw(&wire).await;
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/still-alive"),
                ],
                true,
            )
            .await;
        let (hdrs, body, _) = client.read_complete_response(1).await;
        assert_eq!(hdrs[0], (":status".into(), "200".into()));
        assert_eq!(body, b"ok");
        assert_eq!(hooks.floods(), 0);
        drop(client);
        task.await.unwrap().unwrap();
    }

    // E2: Unsolicited SETTINGS(ACK) flood -> GOAWAY(ENHANCE_YOUR_CALM)
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for _ in 0..25 {
            frame::write_settings_ack(&mut wire);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // E3: Unsolicited PING(ACK) flood -> GOAWAY(ENHANCE_YOUR_CALM)
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for i in 0..25u64 {
            frame::write_ping(&mut wire, i.to_be_bytes(), true);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // E4: Duplicate GOAWAY flood -> GOAWAY(ENHANCE_YOUR_CALM)
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for _ in 0..25 {
            frame::write_goaway(&mut wire, 0, ErrorCode::NoError, b"");
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // E5: Tiny 1-byte WINDOW_UPDATE and closed-stream WINDOW_UPDATE floods -> GOAWAY(ENHANCE_YOUR_CALM)
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        for _ in 0..25 {
            frame::write_window_update(&mut wire, 0, 1);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(flood_cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        // Open and close stream 1, then flood WINDOW_UPDATE on closed stream 1.
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/close-me"),
                ],
                true,
            )
            .await;
        let _ = client.read_complete_response(1).await;
        let mut wire = Vec::new();
        for _ in 0..25 {
            frame::write_window_update(&mut wire, 1, 4096);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 8. HPACK Bomb & Compression Errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hpack_bomb_and_compression_errors() {
    // A: Classic HPACK bomb (small wire block expanding far beyond max_header_list_size)
    {
        let cfg = H2ServerConfig {
            max_header_list_size: 4096,
            ..Default::default()
        };
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        // Build literal with incremental indexing (0x40), name="x-bomb", value=3500 'A's -> dyn index 62,
        // then reference index 62 (0x80 | 62 = 0xbe) 30 times -> > 100 KiB decoded from ~3.5 KiB wire!
        let mut bomb = vec![
            0x82, // :method GET
            0x87, // :scheme https
            0x84, // :path /
            0x40, // literal with incremental indexing, new name
        ];
        push_hpack_raw_str(&mut bomb, b"x-bomb");
        push_hpack_raw_str(&mut bomb, &vec![b'a'; 3500]);
        for _ in 0..30 {
            bomb.push(0x80 | 62);
        }

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &bomb, true, true);
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert!(
            matches!(
                code,
                ErrorCode::EnhanceYourCalm | ErrorCode::CompressionError
            ),
            "expected ENHANCE_YOUR_CALM or COMPRESSION_ERROR, got {code:?}"
        );
        task.await.unwrap().unwrap();
    }

    // B: Invalid HPACK index (index 0 -> 0x80) -> GOAWAY(COMPRESSION_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &[0x80], true, true);
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::CompressionError);
        task.await.unwrap().unwrap();
    }

    // C: Invalid HPACK Huffman (all zeros with H-bit set and invalid padding) -> GOAWAY(COMPRESSION_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        // Literal without indexing, new name, Huffman flag (0x80) with 4 bytes of 0xff (EOS!)
        let bad_huff = [0x00, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00];
        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, 1, &bad_huff, true, true);
        client.send_raw(&wire).await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::CompressionError);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 9. Pseudo-Header Smuggling & :authority / Host Consistency
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pseudo_header_smuggling_rejected() {
    type HeaderPair = (&'static [u8], &'static [u8]);
    let cases: Vec<(&str, Vec<HeaderPair>)> = vec![
        (
            "missing :method",
            vec![(b":scheme", b"https"), (b":path", b"/")],
        ),
        (
            "missing :scheme",
            vec![
                (b":method", b"GET"),
                (b":authority", b"h2.test"),
                (b":path", b"/"),
            ],
        ),
        (
            "missing :path",
            vec![(b":method", b"GET"), (b":scheme", b"https")],
        ),
        (
            "duplicate :method",
            vec![
                (b":method", b"GET"),
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/"),
            ],
        ),
        (
            "duplicate :path",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/a"),
                (b":path", b"/b"),
            ],
        ),
        (
            "pseudo after regular",
            vec![
                (b":method", b"GET"),
                (b"x-a", b"1"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/"),
            ],
        ),
        (
            ":status in request",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/"),
                (b":status", b"200"),
            ],
        ),
        (
            "unknown pseudo",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/"),
                (b":evil", b"1"),
            ],
        ),
        (
            "empty :path",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b""),
            ],
        ),
        (
            ":path no leading slash",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"relative"),
            ],
        ),
        (
            ":path with space",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/a b"),
            ],
        ),
        (
            ":path with CRLF",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/a\r\nX-Inj: 1"),
            ],
        ),
        (
            ":authority with userinfo @",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"admin@example.com"),
                (b":path", b"/"),
            ],
        ),
        (
            ":authority vs host mismatch",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"good.example.com"),
                (b":path", b"/"),
                (b"host", b"evil.example.com"),
            ],
        ),
        (
            "duplicate host headers",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":path", b"/"),
                (b"host", b"a.example"),
                (b"host", b"a.example"),
            ],
        ),
    ];

    let (io, _drain, task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        echo_handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    let mut sid = 1u32;
    for (label, fields) in cases {
        let block = encode_raw_literal_fields(&fields);
        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, sid, &block, true, true);
        client.send_raw(&wire).await;
        let code = client.read_until_rst(sid).await;
        assert_eq!(
            code,
            ErrorCode::ProtocolError,
            "case '{label}' must produce RST_STREAM(PROTOCOL_ERROR)"
        );
        sid += 2;
    }

    // Valid case-insensitive :authority + Host match still succeeds on same connection!
    client
        .send_headers(
            sid,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"Example.COM:443"),
                (b":path", b"/ok"),
                (b"host", b"example.com:443"),
            ],
            true,
        )
        .await;
    let (hdrs, body, _) = client.read_complete_response(sid).await;
    assert_eq!(hdrs[0], (":status".into(), "200".into()));
    assert_eq!(body, b"ok");

    drop(client);
    task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// 10. Forbidden Headers, Uppercase Names, CRLF/NUL/OWS Values
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forbidden_headers_and_invalid_names_values_rejected() {
    type HeaderPair = (&'static [u8], &'static [u8]);
    let bad_headers: Vec<(&str, HeaderPair)> = vec![
        ("connection", (b"connection", b"keep-alive")),
        ("transfer-encoding", (b"transfer-encoding", b"chunked")),
        ("upgrade", (b"upgrade", b"websocket")),
        ("keep-alive", (b"keep-alive", b"timeout=5")),
        ("proxy-connection", (b"proxy-connection", b"keep-alive")),
        ("te: gzip", (b"te", b"gzip")),
        ("uppercase name", (b"X-Upper", b"1")),
        ("space in name", (b"bad name", b"1")),
        ("CRLF in value", (b"x-val", b"a\r\nX-Injected: 1")),
        ("NUL in value", (b"x-val", b"a\0b")),
        ("DEL in value", (b"x-val", b"a\x7fb")),
        ("leading SP in value", (b"x-val", b" leading")),
        ("trailing SP in value", (b"x-val", b"trailing ")),
        ("leading HTAB in value", (b"x-val", b"\tleading")),
        ("trailing HTAB in value", (b"x-val", b"trailing\t")),
    ];

    let (io, _drain, task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        echo_handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    let mut sid = 1u32;
    for (label, (name, val)) in bad_headers {
        let block = encode_raw_literal_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"h2.test"),
            (b":path", b"/"),
            (name, val),
        ]);
        let mut wire = Vec::new();
        frame::write_headers_frame(&mut wire, sid, &block, true, true);
        client.send_raw(&wire).await;
        let code = client.read_until_rst(sid).await;
        assert_eq!(
            code,
            ErrorCode::ProtocolError,
            "bad header '{label}' must produce RST_STREAM(PROTOCOL_ERROR)"
        );
        sid += 2;
    }

    drop(client);
    task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// 11. Content-Length Mismatch (Underflow, Overflow, Conflicting Duplicates)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn content_length_validation_and_mismatch() {
    let body_errors = Arc::new(AtomicUsize::new(0));
    let body_errors_h = body_errors.clone();

    let handler = move |req: Request<H2RecvBody>| {
        let errs = body_errors_h.clone();
        async move {
            let mut body = req.into_body();
            while let Some(res) = body.frame().await {
                if res.is_err() {
                    errs.fetch_add(1, Ordering::SeqCst);
                    return Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Body::empty())
                        .unwrap();
                }
            }
            Response::new(Body::from("ok"))
        }
    };

    let (io, _drain, task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // 1. Underflow on empty HEADERS(END_STREAM) with content-length: 5
    client
        .send_headers(
            1,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/cl-empty-under"),
                (b"content-length", b"5"),
            ],
            true,
        )
        .await;
    assert_eq!(client.read_until_rst(1).await, ErrorCode::ProtocolError);

    // 2. Underflow on DATA(END_STREAM)
    client
        .send_headers(
            3,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/cl-under"),
                (b"content-length", b"10"),
            ],
            false,
        )
        .await;
    client.send_data(3, b"12345", true).await;
    assert_eq!(client.read_until_rst(3).await, ErrorCode::ProtocolError);

    // 3. Overflow on DATA
    client
        .send_headers(
            5,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/cl-over"),
                (b"content-length", b"5"),
            ],
            false,
        )
        .await;
    client.send_data(5, b"1234567890", true).await;
    assert_eq!(client.read_until_rst(5).await, ErrorCode::ProtocolError);

    // 4. Conflicting duplicate content-length
    let dup_block = encode_raw_literal_fields(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"h2.test"),
        (b":path", b"/cl-dup"),
        (b"content-length", b"5"),
        (b"content-length", b"10"),
    ]);
    let mut wire = Vec::new();
    frame::write_headers_frame(&mut wire, 7, &dup_block, false, true);
    client.send_raw(&wire).await;
    assert_eq!(client.read_until_rst(7).await, ErrorCode::ProtocolError);

    // 5. Non-numeric content-length
    client
        .send_headers(
            9,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/cl-bad"),
                (b"content-length", b"+5"),
            ],
            false,
        )
        .await;
    assert_eq!(client.read_until_rst(9).await, ErrorCode::ProtocolError);

    // 6. Underflow detected at trailing HEADERS(END_STREAM)
    client
        .send_headers(
            11,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/cl-trailer-under"),
                (b"content-length", b"10"),
            ],
            false,
        )
        .await;
    client.send_data(11, b"1234", false).await;
    client.send_headers(11, &[(b"x-tr", b"end")], true).await;
    assert_eq!(client.read_until_rst(11).await, ErrorCode::ProtocolError);

    drop(client);
    task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// 12. Stream State Violations & MAX_CONCURRENT_STREAMS Refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stream_state_violations() {
    // A: Even stream ID -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_headers(
                2,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/"),
                ],
                true,
            )
            .await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // B: Non-monotonic stream ID (5 then 3) -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_headers(
                5,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/"),
                ],
                true,
            )
            .await;
        let _ = client.read_complete_response(5).await;
        client
            .send_headers(
                3,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/"),
                ],
                true,
            )
            .await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // C: PUSH_PROMISE from client -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut payload = 2u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&[0x82, 0x87, 0x84]);
        let wire = raw_frame(frame_type::PUSH_PROMISE, flags::END_HEADERS, 1, &payload);
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // D: DATA on stream 0 -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_raw(&raw_frame(frame_type::DATA, 0, 0, b"nope"))
            .await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // E: DATA on idle stream (stream 99) -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client.send_data(99, b"idle", false).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // F: DATA on half-closed(remote) stream -> RST_STREAM(STREAM_CLOSED)
    {
        let gate = Arc::new(Notify::new());
        let gate_h = gate.clone();
        let handler = move |_req: Request<H2RecvBody>| {
            let g = gate_h.clone();
            async move {
                g.notified().await;
                Response::new(Body::from("ok"))
            }
        };
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/half-closed"),
                ],
                true,
            )
            .await;
        client.send_data(1, b"illegal-after-end-stream", true).await;
        assert_eq!(client.read_until_rst(1).await, ErrorCode::StreamClosed);

        gate.notify_waiters();
        drop(client);
        task.await.unwrap().unwrap();
    }

    // G: RST_STREAM on idle stream -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client.send_rst(99, ErrorCode::Cancel).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // H: MAX_CONCURRENT_STREAMS refusal + recently-closed in-flight DATA ignored cleanly
    {
        let cfg = H2ServerConfig {
            max_concurrent_streams: 2,
            ..Default::default()
        };
        let (gate_tx, gate_rx) = watch::channel(false);
        let handler = move |_req: Request<H2RecvBody>| {
            let mut rx = gate_rx.clone();
            async move {
                let _ = rx.wait_for(|&open| open).await;
                Response::new(Body::from("done"))
            }
        };
        let (io, _drain, task) = spawn_server(cfg, vec![], SharedHooks::new(), handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        // Open streams 1 and 3 (held open by gate).
        for sid in [1u32, 3] {
            client
                .send_headers(
                    sid,
                    &[
                        (b":method", b"GET"),
                        (b":scheme", b"https"),
                        (b":authority", b"h2.test"),
                        (b":path", b"/hold"),
                    ],
                    true,
                )
                .await;
        }
        // Stream 5 exceeds max_concurrent_streams=2 -> RST_STREAM(REFUSED_STREAM)!
        client
            .send_headers(
                5,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/refused"),
                ],
                false,
            )
            .await;
        assert_eq!(client.read_until_rst(5).await, ErrorCode::RefusedStream);

        // In-flight DATA arriving for server-refused stream 5 MUST NOT break the connection!
        client.send_data(5, b"in-flight-after-refusal", true).await;

        // Release streams 1 & 3 and confirm both finish cleanly.
        let _ = gate_tx.send(true);
        let mut done_streams = 0;
        while done_streams < 2 {
            match client.read_frame().await.unwrap() {
                Frame::Data {
                    stream_id: 1 | 3,
                    end_stream: true,
                    ..
                } => done_streams += 1,
                Frame::Headers { .. } | Frame::WindowUpdate { .. } => {}
                other => panic!("unexpected frame: {other:?}"),
            }
        }

        // Stream 7 now succeeds!
        client
            .send_headers(
                7,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/after-release"),
                ],
                true,
            )
            .await;
        let (hdrs7, body7, _) = client.read_complete_response(7).await;
        assert_eq!(hdrs7[0], (":status".into(), "200".into()));
        assert_eq!(body7, b"done");

        drop(client);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 13. Flow Control Attacks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn flow_control_attacks_and_overflows() {
    // A: Exceeding stream receive window -> RST_STREAM(FLOW_CONTROL_ERROR)
    {
        let cfg = H2ServerConfig {
            initial_window_size: 1024,
            conn_window_size: 65_535,
            ..Default::default()
        };
        // Handler keeps req (and H2RecvBody) alive without polling it so server
        // won't replenish the stream receive window.
        let (gate_tx, gate_rx) = watch::channel(false);
        let handler = move |req: Request<H2RecvBody>| {
            let mut rx = gate_rx.clone();
            async move {
                let _keep = req;
                let _ = rx.wait_for(|&open| open).await;
                Response::new(Body::empty())
            }
        };
        let (io, _drain, task) = spawn_server(cfg, vec![], SharedHooks::new(), handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        client
            .send_headers(
                1,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/fc"),
                ],
                false,
            )
            .await;
        client.send_data(1, &[b'x'; 1025], false).await;
        assert_eq!(client.read_until_rst(1).await, ErrorCode::FlowControlError);
        let _ = gate_tx.send(true);
        drop(client);
        task.await.unwrap().unwrap();
    }

    // B: Exceeding connection receive window (including PADDED bytes!) -> GOAWAY(FLOW_CONTROL_ERROR)
    {
        let cfg = H2ServerConfig {
            initial_window_size: 65_535,
            conn_window_size: 65_535,
            ..Default::default()
        };
        let (gate_tx, gate_rx) = watch::channel(false);
        let handler = move |req: Request<H2RecvBody>| {
            let mut rx = gate_rx.clone();
            async move {
                let _keep = req;
                let _ = rx.wait_for(|&open| open).await;
                Response::new(Body::empty())
            }
        };
        let (io, _drain, task) = spawn_server(cfg, vec![], SharedHooks::new(), handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;

        // Open 4 streams sending 16,380 bytes each = 65,520 bytes (leaving 15 bytes of conn window).
        for i in 0..4u32 {
            let sid = 1 + i * 2;
            client
                .send_headers(
                    sid,
                    &[
                        (b":method", b"POST"),
                        (b":scheme", b"https"),
                        (b":authority", b"h2.test"),
                        (b":path", b"/conn-fc"),
                    ],
                    false,
                )
                .await;
            client.send_data(sid, &vec![b'a'; 16_380], false).await;
        }
        // Stream 9 sends a PADDED DATA frame with 10 data bytes + 1 pad-length byte + 20 pad bytes
        // = 31 flow-controlled bytes > remaining 15 bytes of conn window (even though data=10 <= 15!).
        client
            .send_headers(
                9,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/conn-fc-padded"),
                ],
                false,
            )
            .await;
        let mut padded_payload = Vec::with_capacity(31);
        padded_payload.push(20u8); // pad_len = 20
        padded_payload.extend_from_slice(&[b'z'; 10]); // data = 10
        padded_payload.extend_from_slice(&[0u8; 20]); // padding = 20
        client
            .send_raw(&raw_frame(
                frame_type::DATA,
                flags::PADDED,
                9,
                &padded_payload,
            ))
            .await;

        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::FlowControlError);
        let _ = gate_tx.send(true);
        task.await.unwrap().unwrap();
    }

    // C: WINDOW_UPDATE(0) on stream 0 -> GOAWAY(PROTOCOL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_raw(&raw_frame(
                frame_type::WINDOW_UPDATE,
                0,
                0,
                &0u32.to_be_bytes(),
            ))
            .await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::ProtocolError);
        task.await.unwrap().unwrap();
    }

    // D: Connection WINDOW_UPDATE overflow > 2^31 - 1 -> GOAWAY(FLOW_CONTROL_ERROR)
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        // Initial conn send window is 65,535; adding MAX_WINDOW_SIZE overflows 2^31 - 1!
        client.send_window_update(0, MAX_WINDOW_SIZE).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::FlowControlError);
        task.await.unwrap().unwrap();
    }

    // E: Stream WINDOW_UPDATE overflow > 2^31 - 1 -> RST_STREAM(FLOW_CONTROL_ERROR)
    {
        let gate = Arc::new(Notify::new());
        let gate_h = gate.clone();
        let handler = move |_req: Request<H2RecvBody>| {
            let g = gate_h.clone();
            async move {
                g.notified().await;
                Response::new(Body::empty())
            }
        };
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/wu-ovf"),
                ],
                true,
            )
            .await;
        client.send_window_update(1, MAX_WINDOW_SIZE).await;
        assert_eq!(client.read_until_rst(1).await, ErrorCode::FlowControlError);
        gate.notify_waiters();
        drop(client);
        task.await.unwrap().unwrap();
    }

    // F: SETTINGS_INITIAL_WINDOW_SIZE overflow > 2^31 - 1 on open stream -> GOAWAY(FLOW_CONTROL_ERROR)
    {
        let gate = Arc::new(Notify::new());
        let gate_h = gate.clone();
        let handler = move |_req: Request<H2RecvBody>| {
            let g = gate_h.clone();
            async move {
                g.notified().await;
                Response::new(Body::empty())
            }
        };
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/settings-win-ovf"),
                ],
                true,
            )
            .await;
        // Stream 1 send window is 65,535. Bump it to exact MAX_WINDOW_SIZE.
        client.send_window_update(1, MAX_WINDOW_SIZE - 65_535).await;
        // Now increase SETTINGS_INITIAL_WINDOW_SIZE by +1 -> delta +1 overflows stream 1!
        let mut wire = Vec::new();
        frame::write_settings(&mut wire, &[Setting::InitialWindowSize(65_536)]);
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::FlowControlError);
        gate.notify_waiters();
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 14. Akamai H2 Fingerprint Extraction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn akamai_h2_fingerprint_with_and_without_window_update() {
    // A: With connection WINDOW_UPDATE before first HEADERS (including GREASE/unknown setting ID)
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            hooks.clone(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);

        let raw_settings: Vec<u8> = [
            (1u16, 65_536u32),
            (2, 0),
            (4, 6_291_456),
            (6, 262_144),
            (8, 1), // unknown/extension setting preserved in fingerprint!
        ]
        .iter()
        .flat_map(|(id, v)| id.to_be_bytes().into_iter().chain(v.to_be_bytes()))
        .collect();

        let mut wire = CONNECTION_PREFACE.to_vec();
        wire.extend_from_slice(&raw_frame(frame_type::SETTINGS, 0, 0, &raw_settings));
        frame::write_window_update(&mut wire, 0, 15_663_105);
        client.send_raw(&wire).await;

        // Read handshake frames
        let mut saw_ack = false;
        while !saw_ack {
            match client.read_frame().await.unwrap() {
                Frame::Settings { ack: false, .. } => {
                    let mut out = Vec::new();
                    frame::write_settings_ack(&mut out);
                    client.send_raw(&out).await;
                }
                Frame::Settings { ack: true, .. } => saw_ack = true,
                Frame::WindowUpdate { stream_id: 0, .. } => {}
                other => panic!("unexpected: {other:?}"),
            }
        }

        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/fp"),
                ],
                true,
            )
            .await;
        let _ = client.read_complete_response(1).await;

        assert_eq!(
            hooks.fingerprints(),
            vec!["1:65536;2:0;4:6291456;6:262144;8:1|15663105".to_string()]
        );

        drop(client);
        task.await.unwrap().unwrap();
    }

    // B: Without connection WINDOW_UPDATE before first HEADERS -> "|00"
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            hooks.clone(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client
            .send_preface_and_settings(&[
                Setting::HeaderTableSize(65_536),
                Setting::EnablePush(false),
            ])
            .await;
        let mut saw_ack = false;
        while !saw_ack {
            match client.read_frame().await.unwrap() {
                Frame::Settings { ack: false, .. } => {
                    let mut out = Vec::new();
                    frame::write_settings_ack(&mut out);
                    client.send_raw(&out).await;
                }
                Frame::Settings { ack: true, .. } => saw_ack = true,
                Frame::WindowUpdate { stream_id: 0, .. } => {}
                other => panic!("unexpected: {other:?}"),
            }
        }
        client
            .send_headers(
                1,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/fp-no-wu"),
                ],
                true,
            )
            .await;
        let _ = client.read_complete_response(1).await;
        // Second request must NOT emit a duplicate fingerprint.
        client
            .send_headers(
                3,
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/fp-second"),
                ],
                true,
            )
            .await;
        let _ = client.read_complete_response(3).await;

        assert_eq!(hooks.fingerprints(), vec!["1:65536;2:0|00".to_string()]);

        drop(client);
        task.await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 15. 2-Phase Graceful GOAWAY Drain & Keepalive PING
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_phase_graceful_goaway_drain() {
    let gate = Arc::new(Notify::new());
    let started = Arc::new(Notify::new());
    let gate_h = gate.clone();
    let started_h = started.clone();

    let handler = move |req: Request<H2RecvBody>| {
        let g = gate_h.clone();
        let s = started_h.clone();
        let path = req.uri().path().to_string();
        async move {
            s.notify_one();
            g.notified().await;
            Response::new(Body::from(format!("finished:{path}")))
        }
    };

    let cfg = H2ServerConfig {
        drain_grace: Duration::from_secs(5),
        ..Default::default()
    };
    let hooks = SharedHooks::new();
    let (io, drain_tx, task) = spawn_server(cfg, vec![], hooks.clone(), handler);
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // Start in-flight stream 1.
    client
        .send_headers(
            1,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/inflight-1"),
            ],
            true,
        )
        .await;
    started.notified().await;

    // Trigger graceful drain!
    drain_tx.send(true).unwrap();

    // Expect Phase 1 GOAWAY(0x7fff_ffff, NO_ERROR) + PING(ack=false).
    let mut saw_phase1_goaway = false;
    let mut drain_ping_opaque = None;
    while !saw_phase1_goaway || drain_ping_opaque.is_none() {
        match client.read_frame().await.unwrap() {
            Frame::GoAway {
                last_stream_id,
                error_code: ErrorCode::NoError,
                ..
            } => {
                assert_eq!(last_stream_id, MAX_WINDOW_SIZE);
                saw_phase1_goaway = true;
            }
            Frame::Ping {
                ack: false,
                opaque_data,
            } => {
                drain_ping_opaque = Some(opaque_data);
            }
            other => panic!("unexpected frame during drain phase 1: {other:?}"),
        }
    }

    // Stream 3 arrives BEFORE client ACKs drain PING -> still accepted in Phase 1!
    client
        .send_headers(
            3,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/inflight-3"),
            ],
            true,
        )
        .await;
    started.notified().await;

    // ACK the drain PING -> server advances immediately to Phase 2 GOAWAY(last_stream_id = 3).
    client.send_ping(drain_ping_opaque.unwrap(), true).await;
    match client.read_frame().await.unwrap() {
        Frame::GoAway {
            last_stream_id,
            error_code: ErrorCode::NoError,
            ..
        } => {
            assert_eq!(last_stream_id, 3);
        }
        other => panic!("expected Phase 2 GOAWAY(3), got {other:?}"),
    }

    // Stream 5 (> last_stream_id 3) MUST be refused with RST_STREAM(REFUSED_STREAM)!
    client
        .send_headers(
            5,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/rejected-5"),
            ],
            true,
        )
        .await;
    assert_eq!(client.read_until_rst(5).await, ErrorCode::RefusedStream);

    // Release in-flight streams 1 and 3 -> both finish cleanly!
    gate.notify_waiters();
    let mut responses: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut finished = 0usize;
    while finished < 2 {
        match client.read_frame().await.unwrap() {
            Frame::Headers {
                stream_id,
                end_stream,
                ..
            } => {
                responses.entry(stream_id).or_default();
                if end_stream {
                    finished += 1;
                }
            }
            Frame::Data {
                stream_id,
                end_stream,
                data,
                ..
            } => {
                responses
                    .entry(stream_id)
                    .or_default()
                    .extend_from_slice(&data);
                if end_stream {
                    finished += 1;
                }
            }
            other => panic!("unexpected frame finishing drain: {other:?}"),
        }
    }
    assert_eq!(responses[&1], b"finished:/inflight-1");
    assert_eq!(responses[&3], b"finished:/inflight-3");

    // Server closes cleanly once in-flight streams finish!
    assert!(client.read_frame().await.is_none());
    task.await.unwrap().unwrap();
    assert_eq!(hooks.starts(), 2);
    assert_eq!(hooks.ends(), 2);
}

#[tokio::test]
async fn keepalive_ping_alive_and_timeout() {
    let cfg = H2ServerConfig {
        keepalive_interval: Some(Duration::from_millis(50)),
        keepalive_timeout: Duration::from_millis(80),
        ..Default::default()
    };
    let (io, _drain, task) = spawn_server(cfg, vec![], SharedHooks::new(), echo_handler);
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    // 1. Server sends first keepalive PING -> client ACKs it, connection stays alive!
    let opaque = match client.read_frame().await.unwrap() {
        Frame::Ping {
            ack: false,
            opaque_data,
        } => opaque_data,
        other => panic!("expected keepalive PING, got {other:?}"),
    };
    client.send_ping(opaque, true).await;

    // Request still succeeds after keepalive ACK.
    client
        .send_headers(
            1,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/after-keepalive"),
            ],
            true,
        )
        .await;
    let (hdrs, _, _) = client.read_complete_response(1).await;
    assert_eq!(hdrs[0], (":status".into(), "200".into()));

    // 2. Ignore the NEXT keepalive PING -> server sends GOAWAY(NO_ERROR) and closes!
    match client.read_frame().await.unwrap() {
        Frame::Ping { ack: false, .. } => {}
        other => panic!("expected second keepalive PING, got {other:?}"),
    }
    let (_, code) = client.read_until_goaway().await;
    assert_eq!(code, ErrorCode::NoError);
    task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// 16. Deterministic Randomized Adversarial Wire-Fuzzing
// ---------------------------------------------------------------------------

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() as usize) % bound
        }
    }
}

#[tokio::test]
async fn deterministic_wire_fuzzing_zero_panics() {
    let mut rng = XorShift64(0xCAFE_BABE_DEAD_BEEF);
    let fuzz_cfg = H2ServerConfig {
        max_concurrent_streams: 8,
        initial_window_size: 4096,
        conn_window_size: 65_535,
        max_frame_size: 16_384,
        max_header_list_size: 2048,
        max_continuation_frames: 4,
        max_rst_burst: 8.0,
        max_rst_per_sec: 0.0,
        max_control_burst: 16.0,
        max_control_per_sec: 0.0,
        keepalive_interval: None,
        header_read_timeout: Duration::from_millis(60),
        drain_grace: Duration::from_millis(60),
        ..Default::default()
    };

    for trial in 0..300usize {
        let hooks = SharedHooks::new();
        let (client_io, _drain, server_task) =
            spawn_server(fuzz_cfg, vec![], hooks.clone(), echo_handler);

        // Construct adversarial wire payload.
        let mut wire = Vec::with_capacity(512);
        if trial % 15 == 0 {
            // Mutated/truncated preface
            let cut = rng.next_usize(CONNECTION_PREFACE.len());
            wire.extend_from_slice(&CONNECTION_PREFACE[..cut]);
            let garbage_len = rng.next_usize(40);
            for _ in 0..garbage_len {
                wire.push(rng.next_u8());
            }
        } else {
            wire.extend_from_slice(CONNECTION_PREFACE);
            if trial % 10 != 1 {
                // Valid initial SETTINGS so fuzzing explores deep frame & HPACK paths!
                frame::write_settings(&mut wire, &[]);
            }
            let num_frames = 1 + rng.next_usize(14);
            for _ in 0..num_frames {
                let kind = match rng.next_usize(12) {
                    0..=9 => rng.next_usize(10) as u8,
                    10 => rng.next_u8(), // unknown extension frame type
                    _ => frame_type::HEADERS,
                };
                let f = rng.next_u8();
                let sid = match rng.next_usize(6) {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    3 => (1 + 2 * rng.next_usize(8)) as u32,
                    4 => 0x7fff_ffff,
                    _ => rng.next() as u32 & 0x7fff_ffff,
                };
                let plen = match rng.next_usize(10) {
                    0 => 0,
                    1 => 4,
                    2 => 5,
                    3 => 6,
                    4 => 8,
                    5 => 1 + rng.next_usize(32),
                    6 => 32 + rng.next_usize(160),
                    7 => 200 + rng.next_usize(300),
                    // Occasionally send a bogus > max_frame_size length header (without sending 16 MiB!).
                    8 => {
                        let bogus_len = 16_385 + (rng.next() as u32 % 1_000_000);
                        FrameHeader {
                            length: bogus_len,
                            frame_type: kind,
                            flags: f,
                            stream_id: sid,
                        }
                        .write(&mut wire);
                        wire.extend_from_slice(&[0u8; 16]);
                        break;
                    }
                    _ => rng.next_usize(64),
                };
                let mut payload = vec![0u8; plen];
                for b in &mut payload {
                    *b = rng.next_u8();
                }
                // Occasionally sprinkle valid HPACK static indices into HEADERS/CONTINUATION.
                if (kind == frame_type::HEADERS || kind == frame_type::CONTINUATION)
                    && payload.len() >= 3
                    && rng.next_usize(3) == 0
                {
                    payload[0] = 0x82;
                    payload[1] = 0x87;
                    payload[2] = 0x84;
                }
                wire.extend_from_slice(&raw_frame(kind, f, sid, &payload));
            }
            // Occasionally truncate mid-frame to test EOF handling.
            if trial % 7 == 0 && wire.len() > 30 {
                let trunc = 24 + rng.next_usize(wire.len() - 24);
                wire.truncate(trunc);
            }
        }

        // Write in fragmented chunks while draining server output so duplex never stalls.
        let chunk_sz = [1usize, 3, 7, 19, 64, 256][trial % 6];
        let writer = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(client_io);
            let drain_rd = tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                while let Ok(n) = rd.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
            for chunk in wire.chunks(chunk_sz) {
                if wr.write_all(chunk).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), drain_rd).await;
        });

        let res = tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .unwrap_or_else(|_| panic!("fuzz trial {trial} hung!"));
        let _ = res.unwrap_or_else(|e| panic!("fuzz trial {trial} panicked: {e}"));
        let _ = writer.await;

        assert_eq!(
            hooks.starts(),
            hooks.ends(),
            "fuzz trial {trial}: unbalanced stream hooks"
        );
    }
}

#[tokio::test]
async fn server_rejects_rfc9110_forbidden_request_trailers() {
    let forbidden: &[(&[u8], &[u8])] = &[
        (b"content-length", b"0"),
        (b"host", b"evil.test"),
        (b"authorization", b"Bearer evil"),
        (b"cookie", b"sid=evil"),
        (b"set-cookie", b"a=b"),
        (b"content-type", b"text/plain"),
        (b"te", b"trailers"),
        (b"cache-control", b"no-store"),
    ];

    let (io, _drain, task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        echo_handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;

    for (idx, &(name, val)) in forbidden.iter().enumerate() {
        let sid = (idx as u32) * 2 + 1;
        client
            .send_headers(
                sid,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/trailers"),
                ],
                false,
            )
            .await;
        client.send_data(sid, b"ok", false).await;
        client.send_headers(sid, &[(name, val)], true).await;
        assert_eq!(
            client.read_until_rst(sid).await,
            ErrorCode::ProtocolError,
            "forbidden trailer {:?} must fail with PROTOCOL_ERROR",
            String::from_utf8_lossy(name)
        );
    }

    drop(client);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn h2_tiny_data_flood_and_oversized_settings_rejected() {
    // 1. 1-byte non-END_STREAM DATA frame flood must trip control_bucket -> ENHANCE_YOUR_CALM.
    {
        let cfg = H2ServerConfig {
            max_control_burst: 20.0,
            max_control_per_sec: 0.0,
            ..Default::default()
        };
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(cfg, vec![], hooks.clone(), echo_handler);
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        client
            .send_headers(
                1,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"h2.test"),
                    (b":path", b"/tiny"),
                ],
                false,
            )
            .await;
        let mut wire = Vec::new();
        for _ in 0..30 {
            frame::write_data_frame(&mut wire, 1, b"a", false);
        }
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }

    // 2. Single SETTINGS frame with > MAX_SETTINGS_ENTRIES (64) -> ENHANCE_YOUR_CALM.
    {
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            SharedHooks::new(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut payload = Vec::with_capacity(65 * 6);
        for _ in 0..65 {
            payload.extend_from_slice(&4u16.to_be_bytes());
            payload.extend_from_slice(&65_535u32.to_be_bytes());
        }
        client
            .send_raw(&raw_frame(frame_type::SETTINGS, 0, 0, &payload))
            .await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        task.await.unwrap().unwrap();
    }

    // 3. Single SETTINGS frame repeating SETTINGS_INITIAL_WINDOW_SIZE > 4 times -> ENHANCE_YOUR_CALM.
    {
        let hooks = SharedHooks::new();
        let (io, _drain, task) = spawn_server(
            H2ServerConfig::default(),
            vec![],
            hooks.clone(),
            echo_handler,
        );
        let mut client = RawH2Client::new(io);
        client.handshake().await;
        let mut wire = Vec::new();
        frame::write_settings(
            &mut wire,
            &[
                Setting::InitialWindowSize(65_535),
                Setting::InitialWindowSize(65_534),
                Setting::InitialWindowSize(65_535),
                Setting::InitialWindowSize(65_534),
                Setting::InitialWindowSize(65_535),
            ],
        );
        client.send_raw(&wire).await;
        let (_, code) = client.read_until_goaway().await;
        assert_eq!(code, ErrorCode::EnhanceYourCalm);
        assert!(hooks.floods() >= 1);
        task.await.unwrap().unwrap();
    }
}

/// An idle connection gives back its stream state (stream map, queues,
/// header scratch, the streams' channels) a second after its last stream,
/// and makes it again for the next: requests before and after the release
/// are served alike, a body's flow-control messages included, and the HPACK
/// dynamic table (which the client's encoder indexes into) is kept.
#[tokio::test]
async fn an_idle_connection_releases_stream_state_and_serves_on() {
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        hooks.clone(),
        echo_handler,
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;
    idle_exchange(&mut client, 1).await;
    // Past IDLE_RELEASE_AFTER (1 s): the state is released.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    idle_exchange(&mut client, 5).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    idle_exchange(&mut client, 9).await;
    assert_eq!(hooks.starts(), 6);
    assert_eq!(hooks.ends(), 6);
    drop(client);
    let _ = server_task.await;
}

/// A GET on stream `get`, then a POST of 10 KB on `get + 2` echoed back, both
/// answered (the client grants no window: three exchanges fit in 64 KiB).
async fn idle_exchange(client: &mut RawH2Client<tokio::io::DuplexStream>, get: u32) {
    let post = get + 2;
    client
        .send_headers(
            get,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"idle.example"),
                (b":path", b"/again"),
                (b"x-repeated", b"indexed after the first request"),
            ],
            true,
        )
        .await;
    let (hdrs, body, _) = client.read_complete_response(get).await;
    let hmap: HashMap<_, _> = hdrs.into_iter().collect();
    assert_eq!(hmap.get(":status").map(String::as_str), Some("200"));
    assert_eq!(body, b"ok");
    let payload = vec![b'p'; 10_000];
    client
        .send_headers(
            post,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"idle.example"),
                (b":path", b"/echo"),
                (b"x-repeated", b"indexed after the first request"),
            ],
            false,
        )
        .await;
    for chunk in payload.chunks(16_000) {
        client.send_data(post, chunk, false).await;
    }
    client.send_data(post, b"", true).await;
    let (_, body, _) = client.read_complete_response(post).await;
    assert_eq!(body.len(), payload.len());
}

/// Streams are driven inside the connection's task: a handler waiting on
/// something holds up no other stream nor the answers to control frames
/// (PING, SETTINGS), a panicking one resets only its own stream
/// (INTERNAL_ERROR), and a client reset drops (cancels) the handler.
#[tokio::test]
async fn stream_drivers_interleave_contain_panics_and_cancel_on_reset() {
    struct SetOnDrop(Arc<AtomicUsize>);
    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let release = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicUsize::new(0));
    let (r, d) = (release.clone(), dropped.clone());
    let handler = move |req: Request<H2RecvBody>| {
        let (release, dropped) = (r.clone(), d.clone());
        async move {
            match req.uri().path() {
                "/wait" => release.notified().await,
                "/panic" => panic!("handler panics"),
                "/hang" => {
                    let _guard = SetOnDrop(dropped);
                    std::future::pending::<()>().await;
                }
                _ => {}
            }
            Response::new(Body::from("ok"))
        }
    };
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) =
        spawn_server(H2ServerConfig::default(), vec![], hooks.clone(), handler);
    let mut client = RawH2Client::new(io);
    client.handshake().await;
    let get = |path: &'static [u8]| {
        [
            (&b":method"[..], &b"GET"[..]),
            (b":scheme", b"https"),
            (b":authority", b"drivers.example"),
            (b":path", path),
        ]
    };
    client.send_headers(1, &get(b"/wait"), true).await;
    client.send_headers(3, &get(b"/panic"), true).await;
    assert_eq!(client.read_until_rst(3).await, ErrorCode::InternalError);
    client.send_headers(5, &get(b"/now"), true).await;
    let (_, body, _) = client.read_complete_response(5).await;
    assert_eq!(body, b"ok");
    // Control frames are answered while stream 1's handler is pending.
    client.send_ping(*b"pendping", false).await;
    let mut settings = Vec::new();
    frame::write_settings(&mut settings, &[Setting::InitialWindowSize(70_000)]);
    client.send_raw(&settings).await;
    client.send_window_update(0, 1 << 20).await;
    let (mut pong, mut settings_ack) = (false, false);
    while !(pong && settings_ack) {
        match client.read_frame().await.expect("connection open") {
            Frame::Ping {
                ack: true,
                opaque_data,
            } => {
                assert_eq!(&opaque_data, b"pendping");
                pong = true;
            }
            Frame::Settings { ack: true, .. } => settings_ack = true,
            Frame::WindowUpdate { .. } => {}
            other => panic!("unexpected frame while a handler is pending: {other:?}"),
        }
    }
    // Stream 1 still waits; released, it answers on the same connection.
    release.notify_one();
    let (_, body, _) = client.read_complete_response(1).await;
    assert_eq!(body, b"ok");

    client.send_headers(7, &get(b"/hang"), true).await;
    for _ in 0..100 {
        if hooks.starts() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    client.send_rst(7, ErrorCode::Cancel).await;
    for _ in 0..100 {
        if dropped.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 1, "reset drops the handler");
    client.send_headers(9, &get(b"/again"), true).await;
    let (_, body, _) = client.read_complete_response(9).await;
    assert_eq!(body, b"ok");
    assert_eq!(hooks.starts(), 5);
    assert_eq!(hooks.ends(), 5);
    drop(client);
    let _ = server_task.await;
}

/// Preface, a 1-byte stream window and two requests, in one write.
async fn two_requests_with_a_tiny_window(client: &mut RawH2Client<tokio::io::DuplexStream>) {
    let mut out = CONNECTION_PREFACE.to_vec();
    frame::write_settings(&mut out, &[Setting::InitialWindowSize(1)]);
    for sid in [1, 3] {
        let block = client.encode_headers_block(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"window.example"),
            (b":path", b"/"),
        ]);
        frame::write_headers_frame(&mut out, sid, &block, true, true);
    }
    client.send_raw(&out).await;
}

/// A stall clock short enough to test.
fn stall_config(min_send_rate: u32) -> H2ServerConfig {
    H2ServerConfig {
        send_timeout: Duration::from_millis(400),
        min_send_rate,
        ..H2ServerConfig::default()
    }
}

fn large_handler(
    len: usize,
) -> impl Fn(Request<H2RecvBody>) -> std::future::Ready<Response<Body>> + Clone {
    move |_req| std::future::ready(Response::new(Body::from(vec![b'a'; len])))
}

fn get_headers(path: &'static [u8]) -> [(&'static [u8], &'static [u8]); 4] {
    [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"stall.test"),
        (b":path", path),
    ]
}

/// The next stream reset, passing other frames by.
async fn next_reset(client: &mut RawH2Client<tokio::io::DuplexStream>) -> (u32, ErrorCode) {
    loop {
        if let Frame::RstStream {
            stream_id,
            error_code,
        } = client.read_frame().await.expect("a reset before EOF")
        {
            return (stream_id, error_code);
        }
    }
}

#[tokio::test]
async fn every_window_starved_stream_is_ended_at_the_send_timeout() {
    // Regression: the fairness break could leave a stream just as it used up
    // its window, and nothing judged it again.
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) =
        spawn_server(stall_config(0), vec![], hooks.clone(), echo_handler);
    let mut client = RawH2Client::new(io);
    two_requests_with_a_tiny_window(&mut client).await;
    let mut reset = vec![next_reset(&mut client).await, next_reset(&mut client).await];
    reset.sort_by_key(|r| r.0);
    assert_eq!(reset, vec![(1, ErrorCode::Cancel), (3, ErrorCode::Cancel)]);
    assert_eq!(hooks.stream_stalls(), 2);
    assert_eq!(hooks.connection_stalls(), 0);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn a_window_opened_a_byte_at_a_time_ends_the_stream() {
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        stall_config(10_000),
        vec![],
        hooks.clone(),
        large_handler(100_000),
    );
    let mut client = RawH2Client::new(io);
    client
        .send_preface_and_settings(&[Setting::InitialWindowSize(0)])
        .await;
    client.send_headers(1, &get_headers(b"/"), true).await;
    // A byte of credit every 40 ms: progress, but not at the rate asked.
    let reset = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            client.send_window_update(1, 1).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            while let Ok(frame) =
                tokio::time::timeout(Duration::from_millis(5), client.read_frame()).await
            {
                if let Frame::RstStream { error_code, .. } = frame.expect("frame before EOF") {
                    return error_code;
                }
            }
        }
    })
    .await
    .expect("a trickled stream was not ended");
    assert_eq!(reset, ErrorCode::Cancel);
    assert_eq!(hooks.stream_stalls(), 1);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn a_window_opened_above_the_rate_is_served_whole() {
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        stall_config(1_000),
        vec![],
        hooks.clone(),
        large_handler(3_000),
    );
    let mut client = RawH2Client::new(io);
    client
        .send_preface_and_settings(&[Setting::InitialWindowSize(0)])
        .await;
    client.send_headers(1, &get_headers(b"/"), true).await;
    // 200 bytes every 60 ms (over 3 000 a second) for longer than one period.
    let mut body = Vec::new();
    loop {
        client.send_window_update(1, 200).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut ended = false;
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(5), client.read_frame()).await
        {
            match frame {
                Frame::Data {
                    data, end_stream, ..
                } => {
                    body.extend_from_slice(&data);
                    ended |= end_stream;
                }
                Frame::RstStream { error_code, .. } => panic!("reset: {error_code:?}"),
                _ => {}
            }
        }
        if ended {
            break;
        }
    }
    assert_eq!(body.len(), 3_000);
    assert_eq!(hooks.stream_stalls() + hooks.connection_stalls(), 0);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn a_connection_window_left_closed_ends_the_connection() {
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        stall_config(240),
        vec![],
        hooks.clone(),
        large_handler(200_000),
    );
    let mut client = RawH2Client::new(io);
    // Wide stream windows, the connection window never replenished.
    client
        .send_preface_and_settings(&[Setting::InitialWindowSize(1_000_000)])
        .await;
    client.send_headers(1, &get_headers(b"/"), true).await;
    let mut code = None;
    let mut body = 0;
    while let Some(frame) = client.read_frame().await {
        match frame {
            Frame::Data { data, .. } => body += data.len(),
            Frame::GoAway { error_code, .. } => code = Some(error_code),
            _ => {}
        }
    }
    assert_eq!(body, 65_535);
    assert_eq!(code, Some(ErrorCode::NoError));
    assert_eq!(hooks.connection_stalls(), 1);
    server_task.await.unwrap().unwrap();
    assert_eq!(hooks.starts(), hooks.ends());
}

#[tokio::test]
async fn a_socket_left_unread_ends_the_connection() {
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        stall_config(240),
        vec![],
        hooks.clone(),
        large_handler(1_000_000),
    );
    let mut client = RawH2Client::new(io);
    let mut out = CONNECTION_PREFACE.to_vec();
    frame::write_settings(&mut out, &[Setting::InitialWindowSize(MAX_WINDOW_SIZE)]);
    frame::write_window_update(&mut out, 0, MAX_WINDOW_SIZE - 65_535);
    let block = client.encode_headers_block(&get_headers(b"/"));
    frame::write_headers_frame(&mut out, 1, &block, true, true);
    client.send_raw(&out).await;
    // Nothing is read: the socket fills and stays full.
    tokio::time::timeout(Duration::from_secs(8), server_task)
        .await
        .expect("an unread connection was kept")
        .unwrap()
        .unwrap();
    assert_eq!(hooks.connection_stalls(), 1);
    assert_eq!(hooks.starts(), hooks.ends());
}

#[tokio::test]
async fn a_response_waiting_on_its_handler_is_not_judged() {
    // Server-sent events: long quiet spells between chunks, each taken.
    let hooks = SharedHooks::new();
    let (io, _drain, server_task) = spawn_server(
        stall_config(1_000_000),
        vec![],
        hooks.clone(),
        |_req: Request<H2RecvBody>| async {
            let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(1);
            tokio::spawn(async move {
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let chunk = Bytes::from_static(b"data: tick\n\n");
                    if tx.send(Ok(BodyFrame::data(chunk))).await.is_err() {
                        return;
                    }
                }
            });
            Response::new(Body::from_frame_channel(rx))
        },
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;
    client.send_headers(1, &get_headers(b"/events"), true).await;
    let (_, body, _) = client.read_complete_response(1).await;
    assert_eq!(body.len(), 3 * b"data: tick\n\n".len());
    assert_eq!(hooks.stream_stalls() + hooks.connection_stalls(), 0);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn half_closed_client_with_no_window_does_not_hold_the_connection() {
    let hooks = SharedHooks::new();
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let gate = release.clone();
    let (io, _drain, server_task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        hooks.clone(),
        move |_req: Request<H2RecvBody>| {
            let gate = gate.clone();
            async move {
                gate.acquire().await.unwrap().forget();
                Response::new(Body::from("ok"))
            }
        },
    );
    let mut client = RawH2Client::new(io);
    two_requests_with_a_tiny_window(&mut client).await;
    client.io.shutdown().await.unwrap();
    // Both responses become ready together, after the server has seen EOF.
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.add_permits(2);
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("connection held by a stream that can never be written")
        .unwrap()
        .unwrap();
    assert_eq!(hooks.ends(), 2);
}

/// Reads to EOF, acknowledging the drain PING: the streams answered whole
/// and each GOAWAY's last stream and code.
async fn until_goaway_and_eof(
    client: &mut RawH2Client<tokio::io::DuplexStream>,
) -> (Vec<u32>, Vec<(u32, ErrorCode)>) {
    let (mut answered, mut goaways) = (Vec::new(), Vec::new());
    while let Some(frame) = client.read_frame().await {
        match frame {
            Frame::Data {
                stream_id,
                end_stream: true,
                ..
            }
            | Frame::Headers {
                stream_id,
                end_stream: true,
                ..
            } => answered.push(stream_id),
            Frame::GoAway {
                last_stream_id,
                error_code,
                ..
            } => goaways.push((last_stream_id, error_code)),
            Frame::Ping {
                ack: false,
                opaque_data,
            } => client.send_ping(opaque_data, true).await,
            Frame::RstStream { stream_id, .. } => panic!("stream {stream_id} reset"),
            _ => {}
        }
    }
    answered.sort_unstable();
    (answered, goaways)
}

#[tokio::test]
async fn the_request_cap_closes_gracefully_after_its_last_request() {
    let config = H2ServerConfig {
        max_requests: 2,
        ..H2ServerConfig::default()
    };
    let (io, _drain, server_task) =
        spawn_server(config, vec![], SharedHooks::new(), large_handler(10));
    let mut client = RawH2Client::new(io);
    client.handshake().await;
    client.send_headers(1, &get_headers(b"/"), true).await;
    client.send_headers(3, &get_headers(b"/"), true).await;
    let (answered, goaways) = until_goaway_and_eof(&mut client).await;
    assert_eq!(answered, [1, 3]);
    assert_eq!(goaways.len(), 2);
    assert_eq!(goaways[1], (3, ErrorCode::NoError));
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn the_age_cap_lets_requests_in_flight_finish() {
    let config = H2ServerConfig {
        max_age: Duration::from_millis(200),
        // A process drain would end them after this; a cap does not.
        drain_grace: Duration::from_millis(100),
        ..H2ServerConfig::default()
    };
    let (io, _drain, server_task) = spawn_server(
        config,
        vec![],
        SharedHooks::new(),
        |_req: Request<H2RecvBody>| async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            Response::new(Body::from("late"))
        },
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;
    client.send_headers(1, &get_headers(b"/"), true).await;
    let (answered, goaways) = until_goaway_and_eof(&mut client).await;
    assert_eq!(answered, [1]);
    assert_eq!(goaways.last(), Some(&(1, ErrorCode::NoError)));
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn early_hints_go_ahead_of_the_response() {
    let config = H2ServerConfig {
        early_hints: true,
        ..H2ServerConfig::default()
    };
    let (io, _drain, server_task) = spawn_server(
        config,
        vec![],
        SharedHooks::new(),
        |req: Request<H2RecvBody>| async move {
            let hints = req.extensions().get::<wafi_http::early_hints::EarlyHints>();
            let mut interim = HeaderMap::new();
            interim.insert("link", HeaderValue::from_static("</a.css>; rel=preload"));
            interim.insert("x-private", HeaderValue::from_static("1"));
            hints.expect("offered").send(&interim);
            tokio::time::sleep(Duration::from_millis(100)).await;
            Response::new(Body::from("done"))
        },
    );
    let mut client = RawH2Client::new(io);
    client.handshake().await;
    client.send_headers(1, &get_headers(b"/"), true).await;
    let mut heads = Vec::new();
    let mut body = Vec::new();
    loop {
        match client.read_frame().await.expect("response") {
            Frame::Headers {
                header_block,
                end_stream,
                ..
            } => {
                let mut fields = Vec::new();
                client
                    .dec
                    .decode_fields(&header_block, 65_536, &mut fields)
                    .unwrap();
                heads.push(
                    fields
                        .iter()
                        .map(|f| {
                            (
                                String::from_utf8_lossy(&f.name).into_owned(),
                                String::from_utf8_lossy(&f.value).into_owned(),
                            )
                        })
                        .filter(|(name, _)| name != "date")
                        .collect::<Vec<_>>(),
                );
                assert!(!end_stream);
            }
            Frame::Data {
                data, end_stream, ..
            } => {
                body.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
            _ => {}
        }
    }
    assert_eq!(heads.len(), 2);
    assert_eq!(
        heads[0],
        [
            (":status".to_string(), "103".to_string()),
            ("link".to_string(), "</a.css>; rel=preload".to_string()),
        ]
    );
    assert_eq!(heads[1][0], (":status".to_string(), "200".to_string()));
    assert_eq!(body, b"done");
    drop(client);
    let _ = server_task.await;
}

/// DATA frames' streams in order, until streams 1 and 3 have both ended,
/// replenishing the connection window.
async fn data_order(client: &mut RawH2Client<tokio::io::DuplexStream>) -> Vec<u32> {
    let mut order = Vec::new();
    let mut ended = 0;
    while ended < 2 {
        if let Frame::Data {
            stream_id,
            data,
            end_stream,
            ..
        } = client.read_frame().await.expect("response")
        {
            order.push(stream_id);
            ended += usize::from(end_stream);
            if !data.is_empty() {
                client.send_window_update(0, data.len() as u32).await;
            }
        }
    }
    order
}

/// Requests on streams 1 and 3 in one write, after `first`, each with its
/// `priority` header; the response streams' DATA order.
async fn prioritised(first: &[u8], one: &'static str, three: &'static str) -> Vec<u32> {
    let (io, _drain, server_task) = spawn_server(
        H2ServerConfig::default(),
        vec![],
        SharedHooks::new(),
        |req: Request<H2RecvBody>| {
            let override_with = (req.uri().path() == "/origin").then_some("u=0");
            let mut response = Response::new(Body::from(vec![b'x'; 60_000]));
            if let Some(value) = override_with {
                response
                    .headers_mut()
                    .insert("priority", HeaderValue::from_static(value));
            }
            std::future::ready(response)
        },
    );
    let mut client = RawH2Client::new(io);
    client
        .send_preface_and_settings(&[Setting::InitialWindowSize(1_000_000)])
        .await;
    let mut out = first.to_vec();
    for (sid, priority) in [(1, one), (3, three)] {
        let (path, priority) = match priority.strip_prefix("origin:") {
            Some(p) => (&b"/origin"[..], p),
            None => (&b"/"[..], priority),
        };
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"p.test"),
            (b":path", path),
        ];
        if !priority.is_empty() {
            fields.push((b"priority", priority.as_bytes()));
        }
        let block = client.encode_headers_block(&fields);
        frame::write_headers_frame(&mut out, sid, &block, true, true);
    }
    client.send_raw(&out).await;
    let order = data_order(&mut client).await;
    drop(client);
    let _ = server_task.await;
    order
}

fn sequential(order: &[u32], first: u32) -> bool {
    let split = order
        .iter()
        .position(|&s| s != first)
        .unwrap_or(order.len());
    order[split..].iter().all(|&s| s != first)
}

#[tokio::test]
async fn the_more_urgent_stream_is_written_first() {
    let order = prioritised(b"", "u=5", "u=1").await;
    assert!(order[0] == 3 && sequential(&order, 3), "{order:?}");
}

#[tokio::test]
async fn incremental_streams_of_one_urgency_take_turns() {
    let order = prioritised(b"", "u=2, i", "u=2, i").await;
    assert_eq!(&order[..4], [1, 3, 1, 3], "{order:?}");
}

#[tokio::test]
async fn a_priority_update_ahead_of_its_stream_applies() {
    // PRIORITY_UPDATE: stream 3, "u=0".
    let update = [0, 0, 7, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 3, b'u', b'=', b'0'];
    let order = prioritised(&update, "", "").await;
    assert!(order[0] == 3 && sequential(&order, 3), "{order:?}");
}

#[tokio::test]
async fn the_origins_priority_overrides_the_clients() {
    let order = prioritised(b"", "u=1", "origin:u=6").await;
    assert!(order[0] == 3 && sequential(&order, 3), "{order:?}");
}
