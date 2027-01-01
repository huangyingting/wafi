#![forbid(unsafe_code)]
//! HTTP/2 request bodies a handler is not reading: a client that keeps
//! sending DATA within its flow-control window while the handler waits must
//! not make the server queue chunks without bound. Past the per-stream and
//! per-connection chunk caps the connection ends with GOAWAY
//! ENHANCE_YOUR_CALM; a handler that reads gets every chunk, however many.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;
use wafi_http::body::Body;
use wafi_http::proto::h2::frame::{
    self, CONNECTION_PREFACE, ErrorCode, FRAME_HEADER_LEN, Frame, FrameHeader,
};
use wafi_http::proto::h2::hpack;
use wafi_http::server::h2::{H2RecvBody, H2ServerConfig, H2ServerHooks, serve};
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::{Request, Response};

/// Per-stream and per-connection caps of queued DATA chunks
/// (`MAX_QUEUED_DATA_CHUNKS_PER_STREAM`, `..._PER_CONN` in src/server/h2.rs).
const PER_STREAM: usize = 2048;
const PER_CONN: usize = 8192;
/// DATA frames at least this long are not metered as control frames.
const CHUNK: usize = 64;

#[derive(Clone, Default)]
struct Floods(Arc<AtomicUsize>);

impl H2ServerHooks for Floods {
    fn on_h2_flood(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Client {
    io: DuplexStream,
    enc: hpack::Encoder,
}

impl Client {
    async fn start(handler_reads: bool, hooks: Floods) -> Self {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (_drain_tx, drain_rx) = watch::channel(false);
        let handler = move |req: Request<H2RecvBody>| async move {
            let mut body = req.into_body();
            if handler_reads {
                let mut n = 0usize;
                while let Some(Ok(f)) = body.frame().await {
                    n += f.into_data().map(|d| d.len()).unwrap_or(0);
                }
                return Response::new(Body::from(n.to_string()));
            }
            // Holds the body without reading it.
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(body);
            Response::new(Body::empty())
        };
        tokio::spawn(async move {
            let _keep = _drain_tx;
            serve(
                server_io,
                &[],
                H2ServerConfig::default(),
                drain_rx,
                hooks,
                handler,
            )
            .await
        });
        let mut c = Self {
            io: client_io,
            enc: hpack::Encoder::new(),
        };
        let mut out = CONNECTION_PREFACE.to_vec();
        frame::write_settings(&mut out, &[]);
        frame::write_settings_ack(&mut out);
        c.io.write_all(&out).await.unwrap();
        c
    }

    async fn post(&mut self, stream_id: u32) {
        let mut block = Vec::new();
        self.enc.encode(
            [
                (&b":method"[..], &b"POST"[..]),
                (b":scheme", b"https"),
                (b":authority", b"h2.test"),
                (b":path", b"/upload"),
            ],
            &mut block,
        );
        let mut out = Vec::new();
        frame::write_headers_frame(&mut out, stream_id, &block, false, true);
        self.io.write_all(&out).await.unwrap();
    }

    async fn data(&mut self, stream_id: u32, frames: usize, end: bool) {
        let mut out = Vec::with_capacity(frames * (CHUNK + 9));
        for i in 0..frames {
            frame::write_data_frame(&mut out, stream_id, &[b'x'; CHUNK], end && i + 1 == frames);
        }
        self.io.write_all(&out).await.unwrap();
    }

    /// Frames until a GOAWAY (its code), or None when the server sent
    /// none before `wait` passed.
    async fn goaway(&mut self, wait: Duration) -> Option<ErrorCode> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            match tokio::time::timeout_at(deadline, self.io.read_exact(&mut hdr)).await {
                Ok(Ok(_)) => {}
                _ => return None,
            }
            let h = FrameHeader::parse(&hdr);
            let mut payload = vec![0u8; h.length as usize];
            self.io.read_exact(&mut payload).await.ok()?;
            if let Ok(Frame::GoAway { error_code, .. }) =
                frame::parse_frame(h, Bytes::from(payload), 1 << 24)
            {
                return Some(error_code);
            }
        }
    }
}

#[tokio::test]
async fn an_unread_stream_cannot_queue_chunks_without_bound() {
    let floods = Floods::default();
    let mut c = Client::start(false, floods.clone()).await;
    c.post(1).await;
    // Within the stream's window (1 MiB) but past the chunk cap.
    c.data(1, PER_STREAM + 16, false).await;
    assert_eq!(
        c.goaway(Duration::from_secs(5)).await,
        Some(ErrorCode::EnhanceYourCalm)
    );
    assert!(floods.0.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn unread_streams_together_cannot_pass_the_connection_cap() {
    let floods = Floods::default();
    let mut c = Client::start(false, floods.clone()).await;
    // Each stream stays under its own cap; together they pass the
    // connection's (and stay within the 4 MiB connection window).
    let per = PER_STREAM - 100;
    let streams = PER_CONN / per + 1;
    for s in 0..streams as u32 {
        c.post(2 * s + 1).await;
        c.data(2 * s + 1, per, false).await;
    }
    assert_eq!(
        c.goaway(Duration::from_secs(5)).await,
        Some(ErrorCode::EnhanceYourCalm)
    );
    assert!(floods.0.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn a_reading_handler_takes_any_number_of_chunks() {
    let floods = Floods::default();
    let mut c = Client::start(true, floods.clone()).await;
    c.post(1).await;
    // Far more chunks than the cap, sent in batches the handler drains;
    // window updates keep the client going.
    let total = PER_STREAM * 3;
    let mut sent = 0;
    while sent < total {
        let batch = 512.min(total - sent);
        c.data(1, batch, sent + batch == total).await;
        sent += batch;
        // Give the handler a moment, and the server its window updates.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(c.goaway(Duration::from_millis(500)).await, None);
    assert_eq!(floods.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unread_stream_under_the_cap_is_left_alone() {
    let floods = Floods::default();
    let mut c = Client::start(false, floods.clone()).await;
    c.post(1).await;
    c.data(1, PER_STREAM - 16, false).await;
    assert_eq!(c.goaway(Duration::from_millis(500)).await, None);
    assert_eq!(floods.0.load(Ordering::SeqCst), 0);
}
