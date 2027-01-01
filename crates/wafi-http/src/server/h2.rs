//! High-performance, security-hardened RFC 9113 HTTP/2 server.
//!
//! Security & RFC 9113 defenses:
//! - `#![forbid(unsafe_code)]`; zero panics on untrusted wire bytes.
//! - Exact 24-byte connection preface + mandatory initial non-ACK `SETTINGS`.
//! - Rapid Reset (CVE-2023-44487) AND MadeYouReset (CVE-2025-8671) token bucket
//!   metering both client-sent `RST_STREAM` and server-emitted `RST_STREAM`
//!   caused by client stream errors.
//! - CONTINUATION flood (CVE-2024-27316): frame count cap, total encoded byte
//!   cap, strict non-interleaving enforcement, and incomplete-block timeout.
//! - Control-frame flood metering (non-ACK `PING`, non-ACK `SETTINGS`,
//!   `PRIORITY`, empty non-`END_STREAM` `DATA`, unknown extension frames).
//! - HPACK bomb and compression-error defense via bounded `hpack::Decoder`,
//!   always terminating with connection-level `GOAWAY` if HPACK state desyncs.
//! - Strict RFC 9113 §8.3.1 pseudo-header, `:authority`/`host` consistency,
//!   hop-by-hop header, and `Content-Length` validation.
//! - Connection + per-stream receive/send flow control with backpressure and
//!   batched `WINDOW_UPDATE` replenishment.
//! - Akamai-style H2 fingerprint extraction (`SETTINGS|WINDOW_UPDATE`).
//! - 2-phase graceful `GOAWAY` drain and keepalive `PING` health checking.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, watch};
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{HeaderMap, Request, Response, StatusCode};

use crate::buf::ConnBuf;
use crate::headers::KnownHeader;
use crate::priority::Priority;
use crate::proto::h2::frame::{
    CONNECTION_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ErrorCode,
    MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE,
};
use crate::proto::h2::hpack::{self, HeaderField};
use crate::semantics::is_valid_field_value as is_valid_header_value;
use crate::server::h1::cached_date_value;

mod body;
mod conn;
mod frames;
mod limits;
mod send;
mod stall;

pub use body::H2RecvBody;
use body::RecvBodyItem;
use conn::Connection;
use send::drive_handler;
use stall::StallClock;

/// Soft write-buffer high-water mark before pausing new DATA framing.
const WRITE_BUF_HIGH_WATER: usize = 64 * 1024;
/// Hard write-buffer cap before pausing socket reads (prevents unbounded growth
/// if a peer stops reading control responses).
const WRITE_BUF_HARD_CAP: usize = 256 * 1024;
/// Maximum in-flight response body chunks queued per stream handler task.
const RESPONSE_CHUNK_PERMITS: usize = 4;
/// Maximum number of recently closed stream IDs tracked for RFC 9113 §5.1.
const RECENTLY_CLOSED_CAP: usize = 1024;
/// Maximum client `SETTINGS` payload length recorded for H2 fingerprinting
/// (matches `crates/wafi-core/src/edge.rs`).
const FINGERPRINT_MAX_SETTINGS_LEN: usize = 120;
/// Maximum HPACK encoder dynamic table size our server will allocate even if a
/// peer advertises a huge `SETTINGS_HEADER_TABLE_SIZE`.
const MAX_SERVER_ENCODER_TABLE_SIZE: usize = 65_536;
/// How long a connection stays idle (no stream, nothing to send) before it
/// gives back what streams use (`Connection::release_idle_state`): a client
/// sending request after request never waits that long, so it keeps them.
const IDLE_RELEASE_AFTER: Duration = Duration::from_secs(1);
/// Timeout for flushing a terminal `GOAWAY` frame before closing the socket.
const GOAWAY_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// The final deadline of a drain that only stops new streams (a connection
/// cap): those in flight run on.
const NO_DRAIN_DEADLINE: Duration = Duration::from_secs(365 * 24 * 3600);
/// Opaque payload for the 2-phase graceful drain `PING`.
const DRAIN_PING_OPAQUE: [u8; 8] = *b"WAFIDRN1";
/// Non-`END_STREAM` `DATA` frames smaller than this threshold are metered
/// against `control_bucket` to stop 1-byte `DATA` heap amplification floods.
const MIN_UNMETERED_DATA_FRAME_BYTES: usize = 64;
/// Maximum unread `DATA` frame chunks queued per stream before terminating the
/// connection with `ENHANCE_YOUR_CALM`.
const MAX_QUEUED_DATA_CHUNKS_PER_STREAM: usize = 2048;
/// Maximum unread `DATA` frame chunks queued across all streams on a connection.
const MAX_QUEUED_DATA_CHUNKS_PER_CONN: usize = 8192;
/// Maximum `SETTINGS_INITIAL_WINDOW_SIZE` entries accepted within a single
/// `SETTINGS` frame.
const MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME: usize = 4;

// ---------------------------------------------------------------------------
// Public Configuration & Lifecycle Hooks
// ---------------------------------------------------------------------------

/// Configuration for the RFC 9113 HTTP/2 server.
#[derive(Clone, Copy, Debug)]
pub struct H2ServerConfig {
    pub max_concurrent_streams: u32,
    pub initial_window_size: u32,
    pub conn_window_size: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: usize,
    /// The most regular fields in a request head (`crate::limits::Limits::max_fields`).
    pub max_fields: usize,
    pub header_table_size: usize,
    pub max_continuation_frames: usize,
    pub max_rst_burst: f64,
    pub max_rst_per_sec: f64,
    pub max_control_burst: f64,
    pub max_control_per_sec: f64,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_timeout: Duration,
    pub header_read_timeout: Duration,
    pub drain_grace: Duration,
    /// How long a response may be held back by its client without the
    /// progress `min_send_rate` asks before its stream (or, when the socket
    /// or connection window is the cause, the connection) is ended.
    pub send_timeout: Duration,
    /// Response bytes a second the client must take while it holds a
    /// response back, over each `send_timeout`; 0: any progress will do.
    pub min_send_rate: u32,
    /// Requests accepted before a graceful GOAWAY; 0: no cap.
    pub max_requests: u64,
    /// How long after its preface a connection takes new requests before a
    /// graceful GOAWAY; zero: no cap. Streams in flight run on.
    pub max_age: Duration,
    /// Offer requests [`crate::early_hints::EarlyHints`].
    pub early_hints: bool,
}

impl Default for H2ServerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 128,
            initial_window_size: 1_048_576,
            conn_window_size: 4_194_304,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: 65_536,
            max_fields: crate::proto::h1::DEFAULT_MAX_HEADERS,
            header_table_size: hpack::DEFAULT_HEADER_TABLE_SIZE,
            max_continuation_frames: 8,
            max_rst_burst: 100.0,
            max_rst_per_sec: 50.0,
            max_control_burst: 500.0,
            max_control_per_sec: 50.0,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_timeout: Duration::from_secs(20),
            header_read_timeout: Duration::from_secs(15),
            drain_grace: Duration::from_secs(30),
            send_timeout: Duration::from_secs(60),
            min_send_rate: 240,
            max_requests: 0,
            max_age: Duration::ZERO,
            early_hints: false,
        }
    }
}

impl H2ServerConfig {
    /// The HTTP/2 server's settings from the limits every version shares
    /// (`crate::limits`); HTTP/2's own (windows, frame size, reset and
    /// control-frame budgets) keep their defaults.
    pub fn from_limits(limits: &crate::limits::Limits) -> Self {
        Self {
            max_concurrent_streams: limits.max_concurrent_streams,
            max_header_list_size: limits.max_field_section_size,
            max_fields: limits.max_fields,
            header_read_timeout: limits.header_read_timeout,
            send_timeout: limits.send_timeout,
            max_requests: limits.max_requests_per_connection,
            max_age: limits.max_connection_age,
            early_hints: limits.early_hints,
            ..Self::default()
        }
    }

    #[inline]
    fn effective_max_frame_size(&self) -> u32 {
        self.max_frame_size
            .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE)
    }

    #[inline]
    fn effective_initial_window_size(&self) -> u32 {
        self.initial_window_size.min(MAX_WINDOW_SIZE)
    }

    #[inline]
    fn effective_conn_window_size(&self) -> u32 {
        self.conn_window_size
            .clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE)
    }

    #[inline]
    fn max_encoded_header_block_bytes(&self) -> usize {
        self.max_header_list_size.saturating_mul(2).max(65_536)
    }
}

/// Connection and stream observability/security hooks invoked inline by the
/// HTTP/2 connection task.
pub trait H2ServerHooks: Send + Sync + 'static {
    fn on_stream_start(&self) {}
    fn on_stream_end(&self) {}
    /// A response its client held back was ended: the connection, or one
    /// stream.
    fn on_send_stall(&self, _connection: bool) {}
    fn on_h2_flood(&self) {}
    /// A request or the connection refused (`crate::error::Kind`).
    fn on_refused(&self, _kind: crate::error::Kind) {}
    fn on_h2_fingerprint(&self, _fingerprint: &str) {}
    /// Asked for each new request: true ends the connection gracefully
    /// (GOAWAY) once its streams finish (an overloaded server).
    fn close_connection(&self) -> bool {
        false
    }
    /// Asked for each new request: true refuses its stream with
    /// REFUSED_STREAM, which the client may retry.
    fn refuse_stream(&self) -> bool {
        false
    }
}

/// Default no-op implementation of [`H2ServerHooks`].
#[derive(Clone, Copy, Default)]
pub struct NoopH2Hooks;

impl H2ServerHooks for NoopH2Hooks {}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

/// Serve HTTP/2 requests over `io`, starting from any already-sniffed `prefix`
/// bytes (e.g. from cleartext h2c protocol detection).
// Not an `async fn`: one would copy its arguments (the stream, the handler)
// from the future's captures into locals of its own, and then into the
// connection, keeping each copy for the connection's lifetime
// (rust-lang/rust#62958). The connection is made here and the future holds
// only it; `prefix` is copied here too, so the future does not borrow it.
#[allow(clippy::manual_async_fn)]
pub fn serve<IO, S, F, Fut, B>(
    io: IO,
    prefix: &[u8],
    config: H2ServerConfig,
    drain: watch::Receiver<bool>,
    hooks: S,
    handler: F,
) -> impl Future<Output = io::Result<()>> + use<IO, S, F, Fut, B>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: H2ServerHooks,
    F: Fn(Request<H2RecvBody>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut read_buf = ConnBuf::new_large();
    if !prefix.is_empty() {
        read_buf.extend_from_slice(prefix);
    }
    let preface_deadline = tokio::time::Instant::now() + config.header_read_timeout;
    let mut conn = Connection::new(
        io,
        read_buf,
        config,
        drain,
        hooks,
        handler,
        drive_handler::<F, Fut, B>,
    );
    async move {
        // 1. Validate exact 24-byte client connection preface within header_read_timeout.
        loop {
            let filled = conn.read_buf.filled();
            let check_len = filled.len().min(CONNECTION_PREFACE.len());
            if filled[..check_len] != CONNECTION_PREFACE[..check_len] {
                let _ = conn.io.shutdown().await;
                return Ok(());
            }
            if filled.len() >= CONNECTION_PREFACE.len() {
                conn.read_buf.consume(CONNECTION_PREFACE.len());
                break;
            }
            let need = CONNECTION_PREFACE.len() - filled.len();
            let read = conn.read_buf.read_more(&mut conn.io, need);
            match tokio::time::timeout_at(preface_deadline, read).await {
                Ok(Ok(0)) => {
                    let _ = conn.io.shutdown().await;
                    return Ok(());
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    let _ = conn.io.shutdown().await;
                    return Ok(());
                }
            }
        }

        // 2. Enqueue the Server Connection Preface; the clocks start now, as
        //    when the connection state was made after the client's preface.
        let now = Instant::now();
        conn.initial_settings_deadline = now + conn.config.header_read_timeout;
        conn.last_read_at = now;
        conn.enqueue_server_preface();

        // 3. Drive the connection event loop until clean shutdown or terminal error.
        let run_res = conn.run().await;

        // 4. Flush any terminal GOAWAY frame and close the socket cleanly.
        conn.finish_shutdown(run_res).await
    }
}

// ---------------------------------------------------------------------------
// Stream & Handler Event Structures
// ---------------------------------------------------------------------------

struct ResponseHead {
    status: StatusCode,
    headers: HeaderMap,
}

enum StreamEvent {
    /// Complete response whose entire body (if any) and optional trailers were
    /// already synchronously available — enables single-write coalescing.
    CompleteResponse {
        stream_id: u32,
        head: ResponseHead,
        data: Bytes,
        trailers: Option<HeaderMap>,
    },
    /// Streaming response head (optionally accompanied by a ready first chunk),
    /// with the permits the driver takes for each further chunk.
    ResponseHead {
        stream_id: u32,
        head: ResponseHead,
        first_data: Option<Bytes>,
        send_sem: Arc<Semaphore>,
    },
    ResponseData {
        stream_id: u32,
        data: Bytes,
    },
    ResponseTrailers {
        stream_id: u32,
        trailers: HeaderMap,
    },
    ResponseEnd {
        stream_id: u32,
    },
    ResponseError {
        stream_id: u32,
    },
    /// A 103 ahead of the response, with its `Link` fields.
    EarlyHints {
        stream_id: u32,
        links: HeaderMap,
    },
}

struct PendingHeaderBlock {
    stream_id: u32,
    end_stream: bool,
    is_trailers: bool,
    /// True if this is an in-flight trailer block for a stream the server
    /// recently reset (must still decode HPACK to avoid dynamic table desync).
    discard_after_decode: bool,
    buf: Vec<u8>,
    continuation_count: usize,
    started_at: Instant,
    max_encoded_bytes: usize,
}

struct StreamState {
    remote_end_stream: bool,
    local_end_stream: bool,
    recv_window: i64,
    recv_consumed: u32,
    send_window: i64,
    expected_content_length: Option<u64>,
    received_data_bytes: u64,
    body_tx: Option<mpsc::UnboundedSender<RecvBodyItem>>,
    /// Request body chunks queued and unread (a streamed request body only).
    queued_chunks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    recv_body_dropped: bool,
    pending_head: Option<ResponseHead>,
    headers_sent: bool,
    pending_data: ChunkQueue,
    pending_trailers: Option<HeaderMap>,
    body_finished: bool,
    queued_for_write: bool,
    /// Runs while the stream's own send window holds its response back.
    stall: Option<StallClock>,
    /// The response's chunk permits (a streamed response only).
    send_sem: Option<Arc<Semaphore>>,
    /// The slot of the stream's driver while it runs (`Connection::drivers`).
    driver: Option<usize>,
    priority: Priority,
}

/// A stream's response chunks waiting to be framed, each with whether it
/// releases a permit. The first is held inline: a response of one chunk
/// (most) allocates no queue.
#[derive(Default)]
struct ChunkQueue {
    /// `None` only when the queue is empty.
    first: Option<(Bytes, bool)>,
    rest: VecDeque<(Bytes, bool)>,
}

impl ChunkQueue {
    #[inline]
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    #[inline]
    fn push_back(&mut self, chunk: (Bytes, bool)) {
        if self.first.is_none() {
            self.first = Some(chunk);
        } else {
            self.rest.push_back(chunk);
        }
    }

    #[inline]
    fn push_front(&mut self, chunk: (Bytes, bool)) {
        if let Some(old) = self.first.replace(chunk) {
            self.rest.push_front(old);
        }
    }

    #[inline]
    fn pop_front(&mut self) -> Option<(Bytes, bool)> {
        let chunk = self.first.take();
        self.first = self.rest.pop_front();
        chunk
    }
}

impl StreamState {
    #[inline]
    fn has_pending_write(&self) -> bool {
        if self.local_end_stream {
            return false;
        }
        (!self.headers_sent && self.pending_head.is_some())
            || !self.pending_data.is_empty()
            || (self.headers_sent && self.body_finished)
    }
}

enum DrainState {
    None,
    Phase1 {
        phase2_deadline: Instant,
        final_deadline: Instant,
    },
    Phase2 {
        last_stream_id: u32,
        final_deadline: Instant,
    },
}

#[derive(Clone, Copy, Debug)]
struct TerminalGoAway {
    last_stream_id: u32,
    error_code: ErrorCode,
    debug_data: &'static [u8],
}

// ---------------------------------------------------------------------------
// Strict RFC 9113 §8.3.1 Request & Trailer Validation
// ---------------------------------------------------------------------------

/// The request rules every version shares (`crate::semantics`), plus
/// HTTP/2's framing rule: a HEADERS frame that ends the stream carries no
/// body, so a non-zero `Content-Length` is malformed (RFC 9113 §8.1.1).
fn validate_request_headers(
    fields: &[HeaderField],
    end_stream: bool,
) -> Result<crate::semantics::RequestHead, ()> {
    let head = crate::semantics::request_from_fields(
        fields.iter().map(|f| (f.name.as_ref(), f.value.as_ref())),
    )
    .map_err(|_| ())?;
    if end_stream && head.content_length.is_some_and(|n| n != 0) {
        return Err(());
    }
    Ok(head)
}

/// Trailer fields by the rule every version shares (`crate::semantics`).
fn validate_trailers(fields: &[HeaderField]) -> Result<HeaderMap, ()> {
    crate::semantics::trailers_from_fields(
        fields.iter().map(|f| (f.name.as_ref(), f.value.as_ref())),
    )
    .map_err(|_| ())
}

// ---------------------------------------------------------------------------
// Response Header & Trailer Encoding
// ---------------------------------------------------------------------------

#[inline]
fn is_hop_by_hop_response_header(known: KnownHeader) -> bool {
    matches!(
        known,
        KnownHeader::Connection
            | KnownHeader::KeepAlive
            | KnownHeader::ProxyConnection
            | KnownHeader::TransferEncoding
            | KnownHeader::Upgrade
            | KnownHeader::Te
    )
}

fn encode_response_headers(
    encoder: &mut hpack::Encoder,
    status: StatusCode,
    headers: &HeaderMap,
    dst: &mut Vec<u8>,
) {
    encoder.encode_response_status(status.as_u16(), dst);

    let is_204 = status == StatusCode::NO_CONTENT;
    let mut has_date = false;

    for (name, val) in headers {
        let nb = name.as_str().as_bytes();
        let vb = val.as_bytes();
        let known = KnownHeader::from_bytes(nb);
        if is_hop_by_hop_response_header(known) {
            continue;
        }
        if is_204 && known == KnownHeader::ContentLength {
            continue;
        }
        if !is_valid_header_value(vb) {
            continue;
        }
        if known == KnownHeader::Date {
            has_date = true;
        }
        encoder.encode_header(nb, vb, dst);
    }

    if !has_date {
        let date_val = cached_date_value();
        encoder.encode_header(b"date", date_val.as_bytes(), dst);
    }
}

fn encode_response_trailers(encoder: &mut hpack::Encoder, trailers: &HeaderMap, dst: &mut Vec<u8>) {
    for (name, val) in trailers {
        let nb = name.as_str().as_bytes();
        let vb = val.as_bytes();
        if nb.is_empty() || nb[0] == b':' {
            continue;
        }
        let known = KnownHeader::from_bytes(nb);
        if is_hop_by_hop_response_header(known) || crate::headers::is_forbidden_trailer(nb) {
            continue;
        }
        if !is_valid_header_value(vb) {
            continue;
        }
        encoder.encode_header(nb, vb, dst);
    }
}
