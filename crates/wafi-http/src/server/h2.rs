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

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, watch};
use wafi_http_types::body::{Body as HttpBody, Frame as BodyFrame, SizeHint};
use wafi_http_types::{HeaderMap, Method, Request, Response, StatusCode, Version};

use crate::body::Error as BodyError;
use crate::buf::{ConnBuf, PooledBuf};
use crate::headers::KnownHeader;
use crate::proto::h2::frame::{
    self, CONNECTION_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ErrorCode,
    FRAME_HEADER_LEN, Frame, FrameError, FrameHeader, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, Setting,
    flags, frame_type,
};
use crate::proto::h2::hpack::{self, HeaderField, HpackError};
use crate::semantics::is_valid_field_value as is_valid_header_value;
use crate::server::h1::cached_date_value;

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
    fn on_stream_waiting(&self, _stream_id: u32, _waiting: bool) {}
    fn on_h2_flood(&self) {}
    /// A request or the connection refused (`crate::error::Kind`).
    fn on_refused(&self, _kind: crate::error::Kind) {}
    fn on_h2_fingerprint(&self, _fingerprint: &str) {}
}

/// Default no-op implementation of [`H2ServerHooks`].
#[derive(Clone, Copy, Default)]
pub struct NoopH2Hooks;

impl H2ServerHooks for NoopH2Hooks {}

// ---------------------------------------------------------------------------
// Streaming Request Body (`H2RecvBody`)
// ---------------------------------------------------------------------------

enum RecvBodyItem {
    Data(Bytes),
    Trailers(Box<HeaderMap>),
    Error(BodyError),
}

enum ConnCmd {
    ReleaseRecvWindow { stream_id: u32, amount: u32 },
    RecvBodyDropped { stream_id: u32, unread_bytes: u32 },
}

struct StreamRecvBody {
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<RecvBodyItem>,
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    remaining_cl: Option<u64>,
    done: bool,
}

impl Drop for StreamRecvBody {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Close the channel before draining so the connection task sees
        // `send()` fail immediately and cannot enqueue another DATA chunk
        // after we finish accounting for unread bytes/chunks.
        self.rx.close();
        let mut unread: u32 = 0;
        let mut unread_chunks: usize = 0;
        while let Ok(item) = self.rx.try_recv() {
            if let RecvBodyItem::Data(b) = item {
                unread = unread.saturating_add(b.len().min(u32::MAX as usize) as u32);
                unread_chunks += 1;
            }
        }
        if unread_chunks > 0 {
            self.stream_queued_chunks
                .fetch_sub(unread_chunks, std::sync::atomic::Ordering::Relaxed);
            self.conn_queued_chunks
                .fetch_sub(unread_chunks, std::sync::atomic::Ordering::Relaxed);
        }
        let _ = self.cmd_tx.send(ConnCmd::RecvBodyDropped {
            stream_id: self.stream_id,
            unread_bytes: unread,
        });
    }
}

enum RecvBodyRepr {
    Empty,
    Stream(StreamRecvBody),
}

/// Incoming HTTP/2 request body yielding `DATA` chunks and optional trailing
/// `HEADERS` while providing receive flow-control backpressure to the
/// connection task.
pub struct H2RecvBody {
    repr: RecvBodyRepr,
}

impl H2RecvBody {
    #[inline]
    fn empty() -> Self {
        Self {
            repr: RecvBodyRepr::Empty,
        }
    }

    #[inline]
    fn streaming(
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<RecvBodyItem>,
        cmd_tx: mpsc::UnboundedSender<ConnCmd>,
        stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        content_length: Option<u64>,
    ) -> Self {
        Self {
            repr: RecvBodyRepr::Stream(StreamRecvBody {
                stream_id,
                rx,
                cmd_tx,
                stream_queued_chunks,
                conn_queued_chunks,
                remaining_cl: content_length,
                done: false,
            }),
        }
    }
}

impl fmt::Debug for H2RecvBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.repr {
            RecvBodyRepr::Empty => f.write_str("H2RecvBody::Empty"),
            RecvBodyRepr::Stream(s) => f
                .debug_struct("H2RecvBody::Stream")
                .field("stream_id", &s.stream_id)
                .field("done", &s.done)
                .field("remaining_cl", &s.remaining_cl)
                .finish(),
        }
    }
}

impl HttpBody for H2RecvBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().repr {
            RecvBodyRepr::Empty => Poll::Ready(None),
            RecvBodyRepr::Stream(s) => {
                if s.done {
                    return Poll::Ready(None);
                }
                match s.rx.poll_recv(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(None) => {
                        s.done = true;
                        Poll::Ready(None)
                    }
                    Poll::Ready(Some(RecvBodyItem::Data(bytes))) => {
                        s.stream_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        s.conn_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        let len = bytes.len().min(u32::MAX as usize) as u32;
                        if len > 0 {
                            let _ = s.cmd_tx.send(ConnCmd::ReleaseRecvWindow {
                                stream_id: s.stream_id,
                                amount: len,
                            });
                            if let Some(rem) = &mut s.remaining_cl {
                                *rem = rem.saturating_sub(bytes.len() as u64);
                            }
                        }
                        Poll::Ready(Some(Ok(BodyFrame::data(bytes))))
                    }
                    Poll::Ready(Some(RecvBodyItem::Trailers(trailers))) => {
                        s.done = true;
                        Poll::Ready(Some(Ok(BodyFrame::trailers(*trailers))))
                    }
                    Poll::Ready(Some(RecvBodyItem::Error(err))) => {
                        s.done = true;
                        Poll::Ready(Some(Err(err)))
                    }
                }
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match &self.repr {
            RecvBodyRepr::Empty => true,
            RecvBodyRepr::Stream(s) => s.done,
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match &self.repr {
            RecvBodyRepr::Empty => SizeHint::with_exact(0),
            RecvBodyRepr::Stream(s) => {
                if s.done {
                    SizeHint::with_exact(0)
                } else if let Some(rem) = s.remaining_cl {
                    SizeHint::with_exact(rem)
                } else {
                    SizeHint::new()
                }
            }
        }
    }
}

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
// Security Meters & Fingerprinting
// ---------------------------------------------------------------------------

struct TokenBucket {
    tokens: f64,
    burst: f64,
    per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(burst: f64, per_sec: f64) -> Self {
        let burst = if burst.is_finite() && burst > 0.0 {
            burst
        } else {
            0.0
        };
        let per_sec = if per_sec.is_finite() && per_sec > 0.0 {
            per_sec
        } else {
            0.0
        };
        Self {
            tokens: burst,
            burst,
            per_sec,
            last: Instant::now(),
        }
    }

    #[inline]
    fn take(&mut self) -> bool {
        self.take_n(1.0)
    }

    #[inline]
    fn take_n(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        if self.per_sec > 0.0 {
            self.tokens = (self.tokens + elapsed * self.per_sec).min(self.burst);
        }
        if self.tokens < cost {
            return false;
        }
        self.tokens -= cost;
        true
    }
}

/// Akamai-style H2 fingerprint extractor matching `crates/wafi-core/src/edge.rs`:
/// `SETTINGS|WINDOW_UPDATE` (e.g. `1:65536;2:0;4:6291456|15663105`, or `...|00`
/// if the first `HEADERS` arrives without a prior connection `WINDOW_UPDATE`).
#[derive(Default)]
struct H2FingerprintExtractor {
    settings: Option<String>,
    window: Option<u32>,
    done: bool,
}

impl H2FingerprintExtractor {
    fn on_settings_payload(&mut self, raw_payload: &[u8], hooks: &impl H2ServerHooks) {
        if self.done || self.settings.is_some() || raw_payload.len() > FINGERPRINT_MAX_SETTINGS_LEN
        {
            return;
        }
        let mut out = String::with_capacity(raw_payload.len() * 2);
        for (idx, chunk) in raw_payload.as_chunks::<6>().0.iter().enumerate() {
            if idx > 0 {
                out.push(';');
            }
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{id}:{val}");
        }
        self.settings = Some(out);
        if self.window.is_some() {
            self.finish(hooks);
        }
    }

    fn on_conn_window_update(&mut self, increment: u32, hooks: &impl H2ServerHooks) {
        if self.done || self.window.is_some() {
            return;
        }
        self.window = Some(increment);
        if self.settings.is_some() {
            self.finish(hooks);
        }
    }

    fn on_first_headers(&mut self, hooks: &impl H2ServerHooks) {
        if !self.done {
            self.finish(hooks);
        }
    }

    fn finish(&mut self, hooks: &impl H2ServerHooks) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(settings) = self.settings.take() {
            let fp = match self.window {
                Some(w) => format!("{settings}|{w}"),
                None => format!("{settings}|00"),
            };
            hooks.on_h2_fingerprint(&fp);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedReason {
    /// Server sent `RST_STREAM` on a stream that never had an open request body
    /// (e.g. refused stream or invalid initial headers).
    ServerReset,
    /// Server sent `RST_STREAM` while client was still sending request body/trailers.
    ServerResetReceiving,
    /// Client sent `RST_STREAM`.
    ClientReset,
    /// Client sent `END_STREAM` and the stream completed cleanly.
    RemoteEnded,
}

/// Bounded ring + map of recently closed stream IDs.
struct RecentlyClosed {
    order: VecDeque<u32>,
    reasons: HashMap<u32, ClosedReason>,
}

impl RecentlyClosed {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            reasons: HashMap::new(),
        }
    }

    fn insert(&mut self, stream_id: u32, reason: ClosedReason) {
        if let Some(existing) = self.reasons.get_mut(&stream_id) {
            *existing = reason;
            return;
        }
        if self.order.len() >= RECENTLY_CLOSED_CAP
            && let Some(oldest) = self.order.pop_front()
        {
            self.reasons.remove(&oldest);
        }
        self.order.push_back(stream_id);
        self.reasons.insert(stream_id, reason);
    }

    #[inline]
    fn get(&self, stream_id: u32) -> Option<ClosedReason> {
        self.reasons.get(&stream_id).copied()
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
    waiting_hook_active: bool,
    /// The response's chunk permits (a streamed response only).
    send_sem: Option<Arc<Semaphore>>,
    /// The slot of the stream's driver while it runs (`Connection::drivers`).
    driver: Option<usize>,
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
    fn set_waiting(&mut self, stream_id: u32, waiting: bool, hooks: &impl H2ServerHooks) {
        if self.waiting_hook_active != waiting {
            self.waiting_hook_active = waiting;
            hooks.on_stream_waiting(stream_id, waiting);
        }
    }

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
// Core HTTP/2 Connection State Machine
// ---------------------------------------------------------------------------

/// What request bodies send the connection.
struct Chans {
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    cmd_rx: mpsc::UnboundedReceiver<ConnCmd>,
}

impl Chans {
    fn new() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        Self { cmd_tx, cmd_rx }
    }

    /// No request body holds a sender, and nothing waits to be read:
    /// dropping the channel loses nothing.
    fn unused(&self) -> bool {
        self.cmd_tx.strong_count() == 1 && self.cmd_rx.is_empty()
    }
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the connection shares with its stream drivers (`DriverSlot`). A
/// driver runs only while the connection polls it, so its events are read
/// right after and need no wake-up; a driver woken by what it waits on (the
/// upstream, a request body, its chunk permits) is queued in `ready` and
/// wakes the connection.
#[derive(Default)]
struct DriverShared {
    events: std::sync::Mutex<Vec<StreamEvent>>,
    ready: std::sync::Mutex<Vec<usize>>,
    conn_waker: std::sync::Mutex<Option<Waker>>,
}

impl DriverShared {
    #[inline]
    fn send(&self, ev: StreamEvent) {
        lock(&self.events).push(ev);
    }

    fn register(&self, waker: &Waker) {
        let mut w = lock(&self.conn_waker);
        if !w.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *w = Some(waker.clone());
        }
    }
}

/// The waker of one driver slot.
struct DriverWaker {
    slot: usize,
    queued: std::sync::atomic::AtomicBool,
    shared: Arc<DriverShared>,
}

impl std::task::Wake for DriverWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, std::sync::atomic::Ordering::AcqRel) {
            lock(&self.shared.ready).push(self.slot);
            if let Some(w) = lock(&self.shared.conn_waker).as_ref() {
                w.wake_by_ref();
            }
        }
    }
}

/// A stream's handler and response body, driven inside the connection's
/// task (no task, join handle or channel per stream). Slots are reused: the
/// future is set in place in its box.
struct DriverSlot<D> {
    fut: Pin<Box<Option<D>>>,
    stream_id: u32,
    wake: Arc<DriverWaker>,
    waker: Waker,
}

impl<D> DriverSlot<D> {
    /// Drops the slot's future. A panic in its drop is contained (the slot
    /// holds `None` after it all the same).
    fn clear(&mut self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.fut.as_mut().set(None);
        }));
    }
}

/// Makes a stream's driver future (`drive_handler`).
type MakeDriver<F, D> = fn(u32, bool, Request<H2RecvBody>, F, Arc<DriverShared>) -> D;

struct Connection<IO, S, F, Fut, B, D>
where
    S: H2ServerHooks,
{
    io: IO,
    read_buf: ConnBuf,
    write_buf: PooledBuf,
    write_pos: usize,
    needs_flush: bool,
    /// Stream IDs currently blocked waiting on a pending socket write.
    socket_write_waiting: Vec<u32>,
    /// Stream IDs that contributed response bytes currently queued in `write_buf`.
    streams_in_write_buf: Vec<u32>,

    config: H2ServerConfig,
    hooks: S,
    handler: F,
    _marker: std::marker::PhantomData<fn() -> (Fut, B)>,

    hpack_decoder: hpack::Decoder,
    hpack_encoder: hpack::Encoder,
    decoded_fields: Vec<HeaderField>,
    hpack_encode_buf: Vec<u8>,

    /// True until the mandatory client initial non-ACK `SETTINGS` is received.
    awaiting_initial_settings: bool,
    initial_settings_deadline: Instant,
    /// True until client acknowledges our server `SETTINGS`.
    awaiting_settings_ack: bool,

    effective_max_frame_size: u32,
    stream_recv_window_target: u32,
    conn_recv_window_target: u32,
    conn_recv_window: i64,
    conn_recv_consumed: u32,
    conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,

    conn_send_window: i64,
    peer_initial_window_size: u32,
    peer_max_frame_size: u32,

    max_client_stream_id: u32,
    active_streams: HashMap<u32, StreamState>,
    recently_closed: RecentlyClosed,
    write_queue: VecDeque<u32>,

    pending_headers: Option<PendingHeaderBlock>,
    rst_bucket: TokenBucket,
    control_bucket: TokenBucket,
    fingerprint: H2FingerprintExtractor,

    /// The request bodies' channel to the connection, made for the first
    /// streamed body and dropped once the connection is idle with no sender
    /// left (the channel allocates its first block of 32 messages when made).
    chans: Option<Chans>,
    /// The streams' drivers, polled by this task; `free_drivers` are the
    /// empty slots. Given back when idle with every slot empty.
    make_driver: MakeDriver<F, D>,
    drivers: Vec<DriverSlot<D>>,
    free_drivers: Vec<usize>,
    driver_shared: Option<Arc<DriverShared>>,
    ready_scratch: Vec<usize>,
    event_scratch: Vec<StreamEvent>,
    /// When the connection went idle with stream state still held; the
    /// state is released `IDLE_RELEASE_AFTER` later. `None` while streams are
    /// open, and once released until the next stream.
    idle_since: Option<Instant>,
    idle_released: bool,

    drain_fut: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    drain_state: DrainState,

    last_read_at: Instant,
    keepalive_seq: u32,
    pending_keepalive: Option<([u8; 8], Instant)>,

    read_eof: bool,
    peer_goaway_received: bool,
    terminal_goaway: Option<TerminalGoAway>,
    done: bool,
}

impl<IO, S, F, Fut, B, D> Drop for Connection<IO, S, F, Fut, B, D>
where
    S: H2ServerHooks,
{
    fn drop(&mut self) {
        self.socket_write_waiting.clear();
        // The drivers (handlers) are dropped with the connection.
        for (sid, mut st) in self.active_streams.drain() {
            if st.waiting_hook_active {
                st.waiting_hook_active = false;
                self.hooks.on_stream_waiting(sid, false);
            }
            self.hooks.on_stream_end();
        }
    }
}

impl<IO, S, F, Fut, B, D> Connection<IO, S, F, Fut, B, D>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: H2ServerHooks,
    F: Fn(Request<H2RecvBody>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    D: Future<Output = ()> + Send + 'static,
{
    fn new(
        io: IO,
        read_buf: ConnBuf,
        config: H2ServerConfig,
        mut drain: watch::Receiver<bool>,
        hooks: S,
        handler: F,
        make_driver: MakeDriver<F, D>,
    ) -> Self {
        let now = Instant::now();
        let effective_max_frame_size = config.effective_max_frame_size();
        let stream_recv_window_target = config.effective_initial_window_size();
        let conn_recv_window_target = config.effective_conn_window_size();

        // Allow RFC default 4096 until client ACKs our SETTINGS if config < 4096.
        let initial_decoder_limit = config
            .header_table_size
            .max(hpack::DEFAULT_HEADER_TABLE_SIZE);

        let already_draining = *drain.borrow();
        let drain_fut = if already_draining {
            None
        } else {
            Some(
                Box::pin(async move { drain.wait_for(|v| *v).await.is_ok() })
                    as Pin<Box<dyn Future<Output = bool> + Send>>,
            )
        };

        let mut conn = Self {
            io,
            read_buf,
            // Taken with the server's preface: nothing is held for a
            // client that sends no preface.
            write_buf: PooledBuf::unallocated(),
            write_pos: 0,
            needs_flush: false,
            socket_write_waiting: Vec::new(),
            streams_in_write_buf: Vec::new(),

            config,
            hooks,
            handler,
            _marker: std::marker::PhantomData,

            hpack_decoder: hpack::Decoder::with_max_size(initial_decoder_limit),
            hpack_encoder: hpack::Encoder::with_max_size(hpack::DEFAULT_HEADER_TABLE_SIZE),
            decoded_fields: Vec::new(),
            hpack_encode_buf: Vec::new(),

            awaiting_initial_settings: true,
            initial_settings_deadline: now + config.header_read_timeout,
            awaiting_settings_ack: true,

            effective_max_frame_size,
            stream_recv_window_target,
            conn_recv_window_target,
            conn_recv_window: conn_recv_window_target as i64,
            conn_recv_consumed: 0,
            conn_queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),

            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,

            max_client_stream_id: 0,
            active_streams: HashMap::new(),
            recently_closed: RecentlyClosed::new(),
            write_queue: VecDeque::new(),

            pending_headers: None,
            rst_bucket: TokenBucket::new(config.max_rst_burst, config.max_rst_per_sec),
            control_bucket: TokenBucket::new(config.max_control_burst, config.max_control_per_sec),
            fingerprint: H2FingerprintExtractor::default(),

            chans: None,
            make_driver,
            drivers: Vec::new(),
            free_drivers: Vec::new(),
            driver_shared: None,
            ready_scratch: Vec::new(),
            event_scratch: Vec::new(),
            idle_since: None,
            idle_released: false,

            drain_fut,
            drain_state: DrainState::None,

            last_read_at: now,
            keepalive_seq: 0,
            pending_keepalive: None,

            read_eof: false,
            peer_goaway_received: false,
            terminal_goaway: None,
            done: false,
        };

        if already_draining {
            conn.start_drain_phase1();
        }
        conn
    }

    fn enqueue_server_preface(&mut self) {
        self.write_buf.ensure_large();
        let header_table_size = self.config.header_table_size.min(u32::MAX as usize) as u32;
        let max_header_list_size = self.config.max_header_list_size.min(u32::MAX as usize) as u32;
        let settings = [
            Setting::HeaderTableSize(header_table_size),
            Setting::EnablePush(false),
            Setting::MaxConcurrentStreams(self.config.max_concurrent_streams),
            Setting::InitialWindowSize(self.stream_recv_window_target),
            Setting::MaxFrameSize(self.effective_max_frame_size),
            Setting::MaxHeaderListSize(max_header_list_size),
        ];
        frame::write_settings(&mut self.write_buf, &settings);

        if self.conn_recv_window_target > DEFAULT_INITIAL_WINDOW_SIZE {
            let inc = self.conn_recv_window_target - DEFAULT_INITIAL_WINDOW_SIZE;
            frame::write_window_update(&mut self.write_buf, 0, inc);
        }
    }

    /// Once idle for `IDLE_RELEASE_AFTER` (no stream open, nothing to send),
    /// give back what only open streams use: the stream map and queues,
    /// header-block scratch, and the streams' channels once nothing holds a
    /// sender. They are made again for the next stream. The HPACK tables keep
    /// their entries (RFC 7541).
    fn release_idle_state(&mut self) {
        if self.chans.as_ref().is_some_and(Chans::unused) {
            self.chans = None;
        }
        if self.free_drivers.len() == self.drivers.len() {
            self.drivers = Vec::new();
            self.free_drivers = Vec::new();
            self.driver_shared = None;
            self.ready_scratch = Vec::new();
            self.event_scratch = Vec::new();
        }
        self.active_streams.shrink_to(0);
        self.write_queue.shrink_to(0);
        self.socket_write_waiting.shrink_to(0);
        self.streams_in_write_buf.shrink_to(0);
        if self.pending_headers.is_none() {
            self.decoded_fields.clear();
            self.decoded_fields.shrink_to(0);
        }
        self.hpack_encode_buf.clear();
        self.hpack_encode_buf.shrink_to(0);
    }

    async fn run(&mut self) -> io::Result<()> {
        let mut timer = Box::pin(tokio::time::sleep(Duration::from_secs(3600)));
        let mut armed_deadline: Option<Instant> = None;

        std::future::poll_fn(|cx| {
            // Every frame is written while the connection is polled: between
            // polls, with nothing left to send and no stream open, the write
            // buffer goes back to the thread's pool, so an idle connection
            // holds none (a busy one keeps it warm).
            self.write_buf.ensure_large();
            let polled = self.poll_loop(cx, &mut timer, &mut armed_deadline);
            if polled.is_pending() && self.write_buf.is_empty() && self.active_streams.is_empty() {
                self.write_buf.release();
            }
            polled
        })
        .await
    }

    fn poll_loop(
        &mut self,
        cx: &mut Context<'_>,
        timer: &mut Pin<Box<tokio::time::Sleep>>,
        armed_deadline: &mut Option<Instant>,
    ) -> Poll<io::Result<()>> {
        // Bound consecutive iterations per poll so a single chatty H2 peer
        // cannot starve other connections sharing a single-threaded worker.
        const MAX_POLL_ITERS: usize = 32;
        let mut iters = 0usize;
        loop {
            let mut progressed = false;

            // 1. Check graceful drain trigger.
            if let Some(fut) = &mut self.drain_fut
                && let Poll::Ready(should_drain) = fut.as_mut().poll(cx)
            {
                self.drain_fut = None;
                if should_drain {
                    self.start_drain_phase1();
                    progressed = true;
                }
            }

            // 2. Drain window-release / dropped-body commands from H2RecvBody.
            while let Some(chans) = &mut self.chans
                && let Poll::Ready(Some(cmd)) = chans.cmd_rx.poll_recv(cx)
            {
                self.handle_conn_cmd(cmd);
                progressed = true;
            }

            // 3. Process already-buffered incoming frames BEFORE reading more.
            if self.process_buffered_frames() {
                progressed = true;
            }
            if self.terminal_goaway.is_some() || self.done {
                return Poll::Ready(Ok(()));
            }

            // 4. Read more bytes from socket if we haven't hit EOF and write_buf
            //    isn't past our hard memory cap.
            if !self.read_eof && self.pending_write_bytes() < WRITE_BUF_HARD_CAP {
                let min_spare = self.desired_read_spare();
                // An idle connection gives its read buffer back while it
                // waits; one serving streams keeps it (it reads again soon).
                let read = if self.active_streams.is_empty() {
                    self.read_buf
                        .poll_read_more_lazy(cx, &mut self.io, min_spare)
                } else {
                    self.read_buf.poll_read_more(cx, &mut self.io, min_spare)
                };
                match read {
                    Poll::Ready(Ok(0)) => {
                        self.read_eof = true;
                        self.on_read_eof();
                        progressed = true;
                    }
                    Poll::Ready(Ok(_)) => {
                        self.last_read_at = Instant::now();
                        // Must keep looping until poll_read_more returns Pending
                        // (registering the read waker) or hits EOF/cap.
                        progressed = true;
                        let _ = self.process_buffered_frames();
                        if self.terminal_goaway.is_some() || self.done {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }

            // 5. Poll the stream drivers that are ready and take their
            //    response events.
            if self.driver_shared.is_some() && self.poll_drivers(cx) {
                progressed = true;
            }

            // 6. Frame queued stream responses into write_buf.
            if self.flush_stream_writes() {
                progressed = true;
            }

            // 7. Drive non-blocking socket writes & flush.
            match self.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(wrote_any)) => {
                    if wrote_any {
                        progressed = true;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }

            // 8. Check clean termination conditions.
            if self.should_exit_cleanly() {
                self.done = true;
                return Poll::Ready(Ok(()));
            }

            // 9. Handle timers (initial settings, continuation timeout, drain,
            //    keepalive, idle release).
            if self.idle_since.is_none()
                && !self.idle_released
                && self.active_streams.is_empty()
                && self.pending_headers.is_none()
                && self.write_buf.is_empty()
            {
                self.idle_since = Some(Instant::now());
            }
            if let Some(deadline) = self.next_deadline() {
                let now = Instant::now();
                if now >= deadline {
                    self.handle_expired_timers(now);
                    if self.terminal_goaway.is_some() || self.done {
                        return Poll::Ready(Ok(()));
                    }
                    progressed = true;
                } else {
                    if *armed_deadline != Some(deadline) {
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                        *armed_deadline = Some(deadline);
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        *armed_deadline = None;
                        self.handle_expired_timers(Instant::now().max(deadline));
                        if self.terminal_goaway.is_some() || self.done {
                            return Poll::Ready(Ok(()));
                        }
                        progressed = true;
                    }
                }
            }

            if !progressed {
                return Poll::Pending;
            }
            iters += 1;
            if iters >= MAX_POLL_ITERS {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }

    async fn finish_shutdown(&mut self, run_res: io::Result<()>) -> io::Result<()> {
        self.write_buf.ensure_large();
        // Abort active handlers before flushing terminal GOAWAY.
        if self.terminal_goaway.is_some() || run_res.is_err() {
            self.abort_all_active_streams();
        }

        if let Some(goaway) = self.terminal_goaway.take() {
            frame::write_goaway(
                &mut self.write_buf,
                goaway.last_stream_id,
                goaway.error_code,
                goaway.debug_data,
            );
            let flush_fut = async {
                if self.write_pos < self.write_buf.len() {
                    self.io.write_all(&self.write_buf[self.write_pos..]).await?;
                    self.write_buf.clear();
                    self.write_pos = 0;
                }
                self.io.flush().await
            };
            let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, flush_fut).await;
            let _ = self.io.shutdown().await;
            return Ok(());
        }

        match run_res {
            Ok(()) => {
                if self.write_pos < self.write_buf.len() {
                    let _ = tokio::time::timeout(
                        GOAWAY_FLUSH_TIMEOUT,
                        self.io.write_all(&self.write_buf[self.write_pos..]),
                    )
                    .await;
                    self.write_buf.clear();
                    self.write_pos = 0;
                }
                let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, self.io.flush()).await;
                let _ = self.io.shutdown().await;
                Ok(())
            }
            Err(e) => {
                let _ = self.io.shutdown().await;
                Err(e)
            }
        }
    }

    fn desired_read_spare(&self) -> usize {
        let filled = self.read_buf.filled();
        if let Some(hdr) = FrameHeader::parse_slice(filled) {
            let need = FRAME_HEADER_LEN.saturating_add(hdr.length as usize);
            let cap = FRAME_HEADER_LEN.saturating_add(self.effective_max_frame_size as usize);
            if need <= cap && need > filled.len() {
                return (need - filled.len()).max(4096);
            }
        }
        16 * 1024
    }

    #[inline]
    fn pending_write_bytes(&self) -> usize {
        self.write_buf.len().saturating_sub(self.write_pos)
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut wrote_any = false;
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    self.clear_socket_write_waiting();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes to HTTP/2 transport",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                    self.needs_flush = true;
                    wrote_any = true;
                }
                Poll::Ready(Err(e)) => {
                    self.clear_socket_write_waiting();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    self.mark_socket_write_waiting();
                    return if wrote_any {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }

        if self.write_pos > 0 {
            self.write_buf.clear();
            self.write_pos = 0;
            self.streams_in_write_buf.clear();
            self.clear_socket_write_waiting();
        }

        if self.needs_flush {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    return Poll::Ready(Ok(true));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    return if wrote_any {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }

        Poll::Ready(Ok(wrote_any))
    }

    fn mark_socket_write_waiting(&mut self) {
        for &sid in &self.streams_in_write_buf {
            if let Some(st) = self.active_streams.get_mut(&sid)
                && !st.waiting_hook_active
            {
                st.set_waiting(sid, true, &self.hooks);
                self.socket_write_waiting.push(sid);
            }
        }
    }

    fn clear_socket_write_waiting(&mut self) {
        for sid in self.socket_write_waiting.drain(..) {
            if let Some(st) = self.active_streams.get_mut(&sid) {
                // Only clear if not also blocked on flow-control window.
                let fc_blocked = !st.pending_data.is_empty()
                    && (self.conn_send_window <= 0 || st.send_window <= 0);
                if !fc_blocked {
                    st.set_waiting(sid, false, &self.hooks);
                }
            }
        }
    }

    fn should_exit_cleanly(&self) -> bool {
        if self.write_pos < self.write_buf.len() || self.needs_flush {
            return false;
        }
        if !self.active_streams.is_empty() {
            return false;
        }
        if self.read_eof {
            return true;
        }
        if matches!(self.drain_state, DrainState::Phase2 { .. }) {
            return true;
        }
        if self.peer_goaway_received {
            return true;
        }
        false
    }

    fn on_read_eof(&mut self) {
        // Incomplete header block on EOF is discarded.
        self.pending_headers = None;
        // Signal UnexpectedEof to any streams still awaiting request body, and
        // abort any streams permanently starved of peer send window (since no
        // further WINDOW_UPDATE or SETTINGS can ever arrive after EOF).
        let mut to_close_clean = Vec::new();
        let mut to_abort_starved = Vec::new();
        for (&sid, st) in &mut self.active_streams {
            if !st.remote_end_stream {
                st.remote_end_stream = true;
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client closed connection before request body completed",
                    ))));
                }
                if st.local_end_stream {
                    to_close_clean.push(sid);
                    continue;
                }
            }
            if !st.local_end_stream
                && !st.pending_data.is_empty()
                && (self.conn_send_window <= 0 || st.send_window <= 0)
            {
                to_abort_starved.push(sid);
            }
        }
        for sid in to_close_clean {
            self.close_stream(sid, ClosedReason::RemoteEnded, false);
        }
        for sid in to_abort_starved {
            self.close_stream(sid, ClosedReason::ClientReset, true);
        }
    }

    // -----------------------------------------------------------------------
    // Timers: Preface Settings, CONTINUATION Timeout, Drain, Keepalive
    // -----------------------------------------------------------------------

    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };

        if self.awaiting_initial_settings && !self.read_eof {
            consider(self.initial_settings_deadline);
        }
        if let Some(pending) = &self.pending_headers {
            consider(pending.started_at + self.config.header_read_timeout);
        }
        match self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 {
                phase2_deadline,
                final_deadline,
            } => {
                consider(phase2_deadline);
                consider(final_deadline);
            }
            DrainState::Phase2 { final_deadline, .. } => {
                consider(final_deadline);
            }
        }
        if !self.read_eof {
            if let Some((_, dl)) = self.pending_keepalive {
                consider(dl);
            } else if let Some(interval) = self.config.keepalive_interval {
                consider(self.last_read_at + interval);
            }
        }
        if let Some(since) = self.idle_since {
            consider(since + IDLE_RELEASE_AFTER);
        }
        earliest
    }

    fn handle_expired_timers(&mut self, now: Instant) {
        if let Some(since) = self.idle_since
            && now >= since + IDLE_RELEASE_AFTER
        {
            self.idle_since = None;
            if self.active_streams.is_empty() && self.pending_headers.is_none() {
                self.release_idle_state();
                self.idle_released = true;
            }
        }

        if self.awaiting_initial_settings && !self.read_eof && now >= self.initial_settings_deadline
        {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"initial settings timeout");
            return;
        }

        if let Some(pending) = &self.pending_headers
            && now >= pending.started_at + self.config.header_read_timeout
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"header block timeout");
            return;
        }

        match self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 {
                phase2_deadline,
                final_deadline,
            } => {
                if now >= final_deadline {
                    self.abort_all_active_streams();
                    self.done = true;
                    return;
                }
                if now >= phase2_deadline {
                    self.advance_drain_phase2(final_deadline);
                }
            }
            DrainState::Phase2 { final_deadline, .. } => {
                if now >= final_deadline {
                    self.abort_all_active_streams();
                    self.done = true;
                    return;
                }
            }
        }

        if !self.read_eof {
            if let Some((_, dl)) = self.pending_keepalive {
                if now >= dl {
                    self.set_terminal_goaway(ErrorCode::NoError, b"keepalive timeout");
                }
            } else if let Some(interval) = self.config.keepalive_interval
                && now >= self.last_read_at + interval
            {
                self.keepalive_seq = self.keepalive_seq.wrapping_add(1);
                let seq = self.keepalive_seq.to_be_bytes();
                let opaque = [b'W', b'K', b'A', b'L', seq[0], seq[1], seq[2], seq[3]];
                frame::write_ping(&mut self.write_buf, opaque, false);
                self.pending_keepalive = Some((opaque, now + self.config.keepalive_timeout));
            }
        }
    }

    fn start_drain_phase1(&mut self) {
        if !matches!(self.drain_state, DrainState::None) {
            return;
        }
        let now = Instant::now();
        let phase2_wait = (self.config.drain_grace / 4).min(Duration::from_secs(1));
        let phase2_deadline = now + phase2_wait;
        let final_deadline = now + self.config.drain_grace;

        frame::write_goaway(
            &mut self.write_buf,
            MAX_WINDOW_SIZE,
            ErrorCode::NoError,
            b"",
        );
        frame::write_ping(&mut self.write_buf, DRAIN_PING_OPAQUE, false);

        self.drain_state = DrainState::Phase1 {
            phase2_deadline,
            final_deadline,
        };
    }

    fn advance_drain_phase2(&mut self, final_deadline: Instant) {
        if !matches!(self.drain_state, DrainState::Phase1 { .. }) {
            return;
        }
        let last_stream_id = self.max_client_stream_id;
        frame::write_goaway(&mut self.write_buf, last_stream_id, ErrorCode::NoError, b"");
        self.drain_state = DrainState::Phase2 {
            last_stream_id,
            final_deadline,
        };
    }

    // -----------------------------------------------------------------------
    // Incoming Frame Parsing & Dispatch
    // -----------------------------------------------------------------------

    fn process_buffered_frames(&mut self) -> bool {
        let mut any = false;
        while self.terminal_goaway.is_none() && !self.done {
            let filled = self.read_buf.filled();
            let Some(hdr) = FrameHeader::parse_slice(filled) else {
                break;
            };

            // Fast early rejections on 9-byte header BEFORE buffering payload!
            if hdr.length > self.effective_max_frame_size {
                self.set_terminal_goaway(ErrorCode::FrameSizeError, b"frame exceeds max size");
                return true;
            }

            if self.awaiting_initial_settings
                && (hdr.frame_type != frame_type::SETTINGS
                    || (hdr.flags & flags::ACK) != 0
                    || hdr.stream_id != 0)
            {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"first frame must be non-ACK SETTINGS",
                );
                return true;
            }

            if let Some(pending) = &self.pending_headers {
                if hdr.frame_type != frame_type::CONTINUATION || hdr.stream_id != pending.stream_id
                {
                    self.set_terminal_goaway(
                        ErrorCode::ProtocolError,
                        b"interleaved frame during CONTINUATION",
                    );
                    return true;
                }
                if pending.continuation_count + 1 > self.config.max_continuation_frames
                    || pending.buf.len().saturating_add(hdr.length as usize)
                        > pending.max_encoded_bytes
                {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"CONTINUATION flood limit exceeded",
                    );
                    return true;
                }
            } else if hdr.frame_type == frame_type::CONTINUATION {
                self.set_terminal_goaway(ErrorCode::ProtocolError, b"unexpected CONTINUATION");
                return true;
            }

            let total_len = FRAME_HEADER_LEN + hdr.length as usize;
            if filled.len() < total_len {
                break;
            }

            let payload = Bytes::copy_from_slice(&filled[FRAME_HEADER_LEN..total_len]);
            self.read_buf.consume(total_len);
            any = true;

            // Capture raw client SETTINGS payload for exact Akamai fingerprinting
            // (preserving unknown/GREASE setting IDs before parse_frame filters them).
            let raw_settings_for_fp = if hdr.frame_type == frame_type::SETTINGS
                && (hdr.flags & flags::ACK) == 0
                && hdr.stream_id == 0
                && !self.fingerprint.done
                && self.fingerprint.settings.is_none()
            {
                Some(payload.clone())
            } else {
                None
            };

            let parsed = frame::parse_frame(hdr, payload, self.effective_max_frame_size);
            match parsed {
                Ok(frame) => {
                    if let Some(raw_fp) = raw_settings_for_fp {
                        self.fingerprint.on_settings_payload(&raw_fp, &self.hooks);
                    }
                    self.handle_frame(frame);
                }
                Err(FrameError::Connection(code)) => {
                    self.set_terminal_goaway(code, b"frame error");
                    return true;
                }
                Err(FrameError::Stream { stream_id, code }) => {
                    // RFC 9113 §5.1: WINDOW_UPDATE on an idle stream is a connection error.
                    if hdr.frame_type == frame_type::WINDOW_UPDATE
                        && self.is_idle_client_stream(stream_id)
                    {
                        self.set_terminal_goaway(
                            ErrorCode::ProtocolError,
                            b"WINDOW_UPDATE on idle stream",
                        );
                        return true;
                    }
                    self.send_client_error_rst_stream(stream_id, code);
                }
            }
        }
        any
    }

    fn handle_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Settings { ack, settings } => self.handle_settings(ack, settings),
            Frame::Ping { ack, opaque_data } => self.handle_ping(ack, opaque_data),
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.handle_window_update(stream_id, increment),
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                priority: _,
                header_block,
            } => self.handle_headers(stream_id, end_stream, end_headers, header_block),
            Frame::Continuation {
                stream_id,
                end_headers,
                header_block,
            } => self.handle_continuation(stream_id, end_headers, header_block),
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_controlled_len,
            } => self.handle_data(stream_id, end_stream, data, flow_controlled_len),
            Frame::RstStream {
                stream_id,
                error_code: _,
            } => self.handle_rst_stream(stream_id),
            Frame::Priority { .. } => {
                if !self.control_bucket.take() {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"control frame flood (PRIORITY)",
                    );
                }
            }
            Frame::PushPromise { .. } => {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"client cannot send PUSH_PROMISE",
                );
            }
            Frame::GoAway { .. } => {
                if self.peer_goaway_received {
                    if !self.control_bucket.take() {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"control frame flood (GOAWAY)",
                        );
                    }
                } else {
                    self.peer_goaway_received = true;
                }
            }
            Frame::Unknown { .. } => {
                if !self.control_bucket.take() {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"control frame flood (unknown)",
                    );
                }
            }
        }
    }

    fn handle_settings(&mut self, ack: bool, settings: Vec<Setting>) {
        if ack {
            if self.awaiting_settings_ack {
                self.awaiting_settings_ack = false;
                self.hpack_decoder
                    .set_allowed_max_size(self.config.header_table_size);
            } else if !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (unsolicited SETTINGS ACK)",
                );
            }
            return;
        }

        let is_initial = self.awaiting_initial_settings;
        if is_initial {
            self.awaiting_initial_settings = false;
        } else if !self.control_bucket.take_n(settings.len().max(1) as f64) {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (SETTINGS)",
            );
            return;
        }

        let mut window_increased = false;
        let mut initial_window_updates = 0usize;
        for setting in settings {
            match setting {
                Setting::HeaderTableSize(size) => {
                    let effective = (size as usize)
                        .min(self.config.header_table_size)
                        .min(MAX_SERVER_ENCODER_TABLE_SIZE);
                    self.hpack_encoder.update_max_size(effective);
                }
                Setting::EnablePush(_) | Setting::MaxConcurrentStreams(_) => {}
                Setting::InitialWindowSize(new_init) => {
                    initial_window_updates += 1;
                    if initial_window_updates > MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"SETTINGS_INITIAL_WINDOW_SIZE flood",
                        );
                        return;
                    }
                    let delta = (new_init as i64) - (self.peer_initial_window_size as i64);
                    self.peer_initial_window_size = new_init;
                    for st in self.active_streams.values_mut() {
                        let updated = st.send_window + delta;
                        if updated > MAX_WINDOW_SIZE as i64 {
                            self.set_terminal_goaway(
                                ErrorCode::FlowControlError,
                                b"SETTINGS_INITIAL_WINDOW_SIZE overflow",
                            );
                            return;
                        }
                        st.send_window = updated;
                    }
                    if delta > 0 {
                        window_increased = true;
                    }
                }
                Setting::MaxFrameSize(v) => {
                    self.peer_max_frame_size = v;
                }
                Setting::MaxHeaderListSize(_) => {}
            }
        }

        frame::write_settings_ack(&mut self.write_buf);
        if window_increased {
            self.enqueue_all_writable();
        }
    }

    fn handle_ping(&mut self, ack: bool, opaque_data: [u8; 8]) {
        if ack {
            let mut matched = false;
            if let Some((expected, _)) = self.pending_keepalive
                && expected == opaque_data
            {
                self.pending_keepalive = None;
                matched = true;
            }
            if opaque_data == DRAIN_PING_OPAQUE
                && let DrainState::Phase1 { final_deadline, .. } = self.drain_state
            {
                self.advance_drain_phase2(final_deadline);
                matched = true;
            }
            if !matched && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (unsolicited PING ACK)",
                );
            }
            return;
        }

        if !self.control_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"control frame flood (PING)");
            return;
        }
        frame::write_ping(&mut self.write_buf, opaque_data, true);
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.fingerprint
                .on_conn_window_update(increment, &self.hooks);
            if increment < 1024 && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (tiny WINDOW_UPDATE)",
                );
                return;
            }
            let updated = self.conn_send_window + (increment as i64);
            if updated > MAX_WINDOW_SIZE as i64 {
                self.set_terminal_goaway(
                    ErrorCode::FlowControlError,
                    b"connection WINDOW_UPDATE overflow",
                );
                return;
            }
            let was_blocked = self.conn_send_window <= 0;
            self.conn_send_window = updated;
            if was_blocked && self.conn_send_window > 0 {
                self.enqueue_all_writable();
            }
            return;
        }

        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"WINDOW_UPDATE on idle stream");
            return;
        }

        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            if increment < 1024 && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (tiny stream WINDOW_UPDATE)",
                );
                return;
            }
            let updated = st.send_window + (increment as i64);
            if updated > MAX_WINDOW_SIZE as i64 {
                self.send_client_error_rst_stream(stream_id, ErrorCode::FlowControlError);
                return;
            }
            st.send_window = updated;
            if st.send_window > 0 && self.conn_send_window > 0 && st.has_pending_write() {
                self.enqueue_write(stream_id);
            }
        } else if !self.control_bucket.take() {
            // Closed-stream WINDOW_UPDATE flood.
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (closed-stream WINDOW_UPDATE)",
            );
        }
    }

    fn handle_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        header_block: Bytes,
    ) {
        self.fingerprint.on_first_headers(&self.hooks);

        // Client stream IDs MUST be odd (RFC 9113 §5.1.1).
        if stream_id == 0 || (stream_id & 1) == 0 {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"invalid client stream ID");
            return;
        }

        let (is_trailers, discard_after_decode) = if self.active_streams.contains_key(&stream_id) {
            (true, false)
        } else if stream_id <= self.max_client_stream_id {
            if self.recently_closed.get(stream_id) == Some(ClosedReason::ServerResetReceiving)
                && end_stream
            {
                (true, true)
            } else {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"non-monotonic or closed stream HEADERS",
                );
                return;
            }
        } else {
            (false, false)
        };

        let max_encoded = self.config.max_encoded_header_block_bytes();
        if header_block.len() > max_encoded {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"header block too large");
            return;
        }

        if end_headers {
            self.finish_header_block(
                stream_id,
                end_stream,
                is_trailers,
                discard_after_decode,
                &header_block,
            );
        } else {
            let mut buf = Vec::with_capacity(header_block.len().min(max_encoded));
            buf.extend_from_slice(&header_block);
            self.pending_headers = Some(PendingHeaderBlock {
                stream_id,
                end_stream,
                is_trailers,
                discard_after_decode,
                buf,
                continuation_count: 0,
                started_at: Instant::now(),
                max_encoded_bytes: max_encoded,
            });
        }
    }

    fn handle_continuation(&mut self, stream_id: u32, end_headers: bool, header_block: Bytes) {
        let Some(mut pending) = self.pending_headers.take() else {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"unexpected CONTINUATION");
            return;
        };
        if pending.stream_id != stream_id {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"CONTINUATION stream mismatch");
            return;
        }
        pending.continuation_count += 1;
        if pending.continuation_count > self.config.max_continuation_frames
            || pending.buf.len().saturating_add(header_block.len()) > pending.max_encoded_bytes
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"CONTINUATION flood limit exceeded",
            );
            return;
        }
        pending.buf.extend_from_slice(&header_block);

        if end_headers {
            self.finish_header_block(
                pending.stream_id,
                pending.end_stream,
                pending.is_trailers,
                pending.discard_after_decode,
                &Bytes::from(std::mem::take(&mut pending.buf)),
            );
        } else {
            self.pending_headers = Some(pending);
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_trailers: bool,
        discard_after_decode: bool,
        block: &Bytes,
    ) {
        // ALWAYS HPACK-decode first so the dynamic table remains synchronized
        // with the peer even if the stream is refused or reset.
        self.decoded_fields.clear();
        // Plain literals are sliced from the block, not copied (the fields
        // are cleared once the request head or trailers are built).
        if let Err(err) = self.hpack_decoder.decode_fields_shared(
            block,
            self.config.max_header_list_size,
            &mut self.decoded_fields,
        ) {
            match err {
                HpackError::HeaderListTooLarge => {
                    self.hooks.on_h2_flood();
                    self.hooks.on_refused(crate::error::Kind::LimitExceeded(
                        crate::error::Limit::FieldSection,
                    ));
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"HPACK header list too large",
                    );
                }
                _ => {
                    self.hooks.on_refused(crate::error::Kind::ProtocolViolation);
                    self.set_terminal_goaway(
                        ErrorCode::CompressionError,
                        b"HPACK compression error",
                    );
                }
            }
            return;
        }

        if !discard_after_decode {
            if is_trailers {
                self.handle_decoded_trailers(stream_id, end_stream);
            } else {
                self.handle_decoded_request(stream_id, end_stream);
            }
        }
        // The fields slice the block: drop them now, not with the next block.
        self.decoded_fields.clear();
    }

    fn handle_decoded_trailers(&mut self, stream_id: u32, end_stream: bool) {
        let Some(st) = self.active_streams.get(&stream_id) else {
            return;
        };

        if st.remote_end_stream {
            self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            return;
        }

        if !end_stream {
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        let trailers = match validate_trailers(&self.decoded_fields) {
            Ok(map) => map,
            Err(()) => {
                self.hooks.on_refused(crate::error::Kind::Malformed);
                self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
                return;
            }
        };

        // Verify Content-Length at END_STREAM.
        if let Some(expected) = st.expected_content_length
            && st.received_data_bytes != expected
        {
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        let mut finished_both = false;
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            st.remote_end_stream = true;
            if let Some(tx) = st.body_tx.take()
                && !st.recv_body_dropped
            {
                let _ = tx.send(RecvBodyItem::Trailers(Box::new(trailers)));
            }
            finished_both = st.local_end_stream;
        }
        if finished_both {
            self.close_stream(stream_id, ClosedReason::RemoteEnded, false);
        }
    }

    fn handle_decoded_request(&mut self, stream_id: u32, end_stream: bool) {
        // Track highest seen stream ID for monotonicity enforcement.
        if stream_id > self.max_client_stream_id {
            self.max_client_stream_id = stream_id;
        }

        // Reject streams above GOAWAY Phase 2 last_stream_id.
        if let DrainState::Phase2 { last_stream_id, .. } = self.drain_state
            && stream_id > last_stream_id
        {
            self.send_client_error_rst_stream(stream_id, ErrorCode::RefusedStream);
            return;
        }

        // Enforce SETTINGS_MAX_CONCURRENT_STREAMS.
        if self.active_streams.len() >= self.config.max_concurrent_streams as usize {
            self.send_client_error_rst_stream_with_reason(
                stream_id,
                ErrorCode::RefusedStream,
                if end_stream {
                    ClosedReason::ServerReset
                } else {
                    ClosedReason::ServerResetReceiving
                },
            );
            return;
        }

        // The field-count limit every version shares (crate::limits).
        let regular = self
            .decoded_fields
            .iter()
            .filter(|f| f.name.first() != Some(&b':'))
            .count();
        let validated = match (regular <= self.config.max_fields)
            .then(|| validate_request_headers(&self.decoded_fields, end_stream))
        {
            Some(Ok(v)) => v,
            refused => {
                self.hooks.on_refused(if refused.is_none() {
                    crate::error::Kind::LimitExceeded(crate::error::Limit::FieldCount)
                } else {
                    crate::error::Kind::Malformed
                });
                self.send_client_error_rst_stream_with_reason(
                    stream_id,
                    ErrorCode::ProtocolError,
                    if end_stream {
                        ClosedReason::ServerReset
                    } else {
                        ClosedReason::ServerResetReceiving
                    },
                );
                return;
            }
        };

        let is_head = validated.method == Method::HEAD;
        let (body, body_tx, queued_chunks) = if end_stream {
            (H2RecvBody::empty(), None, None)
        } else {
            let (tx, rx) = mpsc::unbounded_channel();
            let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            (
                H2RecvBody::streaming(
                    stream_id,
                    rx,
                    self.chans.get_or_insert_with(Chans::new).cmd_tx.clone(),
                    queued.clone(),
                    self.conn_queued_chunks.clone(),
                    validated.content_length,
                ),
                Some(tx),
                Some(queued),
            )
        };

        let mut req = Request::new(body);
        *req.method_mut() = validated.method;
        *req.uri_mut() = validated.uri;
        *req.version_mut() = Version::HTTP_2;
        *req.headers_mut() = validated.headers;

        self.idle_since = None;
        self.idle_released = false;
        let shared = self
            .driver_shared
            .get_or_insert_with(|| Arc::new(DriverShared::default()))
            .clone();
        let fut = (self.make_driver)(stream_id, is_head, req, self.handler.clone(), shared);
        let slot = self.free_drivers.pop().unwrap_or_else(|| {
            let shared = self.driver_shared.clone().unwrap_or_default();
            let wake = Arc::new(DriverWaker {
                slot: self.drivers.len(),
                queued: std::sync::atomic::AtomicBool::new(false),
                shared,
            });
            self.drivers.push(DriverSlot {
                fut: Box::pin(None),
                stream_id: 0,
                waker: Waker::from(wake.clone()),
                wake,
            });
            self.drivers.len() - 1
        });
        let d = &mut self.drivers[slot];
        d.fut.as_mut().set(Some(fut));
        d.stream_id = stream_id;
        // Polled first later in this turn (`poll_drivers`): no wake-up.
        if !d
            .wake
            .queued
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            lock(&d.wake.shared.ready).push(slot);
        }

        self.hooks.on_stream_start();
        self.active_streams.insert(
            stream_id,
            StreamState {
                remote_end_stream: end_stream,
                local_end_stream: false,
                recv_window: self.stream_recv_window_target as i64,
                recv_consumed: 0,
                send_window: self.peer_initial_window_size as i64,
                expected_content_length: validated.content_length,
                received_data_bytes: 0,
                body_tx,
                queued_chunks,
                recv_body_dropped: false,
                pending_head: None,
                headers_sent: false,
                pending_data: ChunkQueue::default(),
                pending_trailers: None,
                body_finished: false,
                queued_for_write: false,
                waiting_hook_active: false,
                send_sem: None,
                driver: Some(slot),
            },
        );
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        flow_controlled_len: u32,
    ) {
        // Meter empty or tiny non-END_STREAM DATA frames against control-frame
        // flood budget to stop 1-byte DATA heap amplification floods.
        if data.len() < MIN_UNMETERED_DATA_FRAME_BYTES && !end_stream && !self.control_bucket.take()
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (tiny DATA)",
            );
            return;
        }

        // DATA on idle stream is a connection PROTOCOL_ERROR (RFC 9113 §5.1).
        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"DATA on idle stream");
            return;
        }

        // Connection-level flow-control accounting applies to EVERY DATA frame,
        // even for closed or recently-reset streams.
        self.conn_recv_window -= flow_controlled_len as i64;
        if self.conn_recv_window < 0 {
            self.set_terminal_goaway(
                ErrorCode::FlowControlError,
                b"connection receive window exceeded",
            );
            return;
        }

        if !self.active_streams.contains_key(&stream_id) {
            // Stream is closed: immediately replenish connection window for discarded bytes.
            self.credit_conn_recv_consumed(flow_controlled_len);
            if self.recently_closed.get(stream_id) != Some(ClosedReason::ServerResetReceiving)
                && self.recently_closed.get(stream_id) != Some(ClosedReason::ServerReset)
            {
                self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            }
            return;
        }

        let pad_bytes = flow_controlled_len.saturating_sub(data.len() as u32);
        let data_len = data.len() as u32;

        // Check stream state & flow-control window.
        let (is_half_closed_remote, stream_underflow, cl_violation) = {
            let st = self.active_streams.get_mut(&stream_id).unwrap();
            if st.remote_end_stream {
                (true, false, false)
            } else {
                st.recv_window -= flow_controlled_len as i64;
                if st.recv_window < 0 {
                    (false, true, false)
                } else {
                    let next_total = st.received_data_bytes.checked_add(data.len() as u64);
                    let cl_bad = match (next_total, st.expected_content_length) {
                        (None, _) => true,
                        (Some(t), Some(cl)) if t > cl || (end_stream && t != cl) => true,
                        (Some(t), _) => {
                            st.received_data_bytes = t;
                            false
                        }
                    };
                    (false, false, cl_bad)
                }
            }
        };

        if is_half_closed_remote {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            return;
        }

        if stream_underflow {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::FlowControlError);
            return;
        }

        if cl_violation {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        // Padding bytes are never queued in H2RecvBody, so release immediately.
        if pad_bytes > 0 {
            self.credit_conn_recv_consumed(pad_bytes);
            if !end_stream {
                self.credit_stream_recv_consumed(stream_id, pad_bytes);
            }
        }

        let mut close_cleanly = false;
        let mut reset_early_no_error = false;
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            if st.recv_body_dropped {
                // Handler already dropped H2RecvBody: release connection window
                // immediately so other streams aren't starved.
                if data_len > 0 {
                    self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                }
                if st.local_end_stream
                    && !end_stream
                    && st.recv_window < (self.stream_recv_window_target as i64 / 2)
                {
                    reset_early_no_error = true;
                }
            } else if !data.is_empty() {
                if let (Some(tx), Some(queued)) = (&st.body_tx, &st.queued_chunks) {
                    let stream_q = queued.load(std::sync::atomic::Ordering::Relaxed);
                    let conn_q = self
                        .conn_queued_chunks
                        .load(std::sync::atomic::Ordering::Relaxed);
                    if stream_q >= MAX_QUEUED_DATA_CHUNKS_PER_STREAM
                        || conn_q >= MAX_QUEUED_DATA_CHUNKS_PER_CONN
                    {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"DATA chunk queue limit exceeded",
                        );
                        return;
                    }
                    queued.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.conn_queued_chunks
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if tx.send(RecvBodyItem::Data(data)).is_err() {
                        queued.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        self.conn_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        st.recv_body_dropped = true;
                        st.body_tx = None;
                        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                    }
                } else {
                    self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                }
            }

            if end_stream {
                st.remote_end_stream = true;
                st.body_tx = None;
                if st.local_end_stream {
                    close_cleanly = true;
                }
            }
        }

        self.maybe_flush_conn_window_update();

        if reset_early_no_error {
            frame::write_rst_stream(&mut self.write_buf, stream_id, ErrorCode::NoError);
            self.close_stream(stream_id, ClosedReason::ServerResetReceiving, false);
        } else if close_cleanly {
            self.close_stream(stream_id, ClosedReason::RemoteEnded, false);
        }
    }

    fn handle_rst_stream(&mut self, stream_id: u32) {
        // RFC 9113 §6.4: RST_STREAM on an idle stream is a connection PROTOCOL_ERROR.
        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"RST_STREAM on idle stream");
            return;
        }

        // CVE-2023-44487 Rapid Reset defense.
        if !self.rst_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"rapid reset flood detected");
            return;
        }

        if self.active_streams.contains_key(&stream_id) {
            self.close_stream(stream_id, ClosedReason::ClientReset, true);
        }
    }

    // -----------------------------------------------------------------------
    // Receive Flow-Control Replenishment
    // -----------------------------------------------------------------------

    fn handle_conn_cmd(&mut self, cmd: ConnCmd) {
        match cmd {
            ConnCmd::ReleaseRecvWindow { stream_id, amount } => {
                if amount == 0 {
                    return;
                }
                self.credit_conn_recv_consumed(amount);
                self.credit_stream_recv_consumed(stream_id, amount);
            }
            ConnCmd::RecvBodyDropped {
                stream_id,
                unread_bytes,
            } => {
                if unread_bytes > 0 {
                    self.credit_conn_recv_consumed(unread_bytes);
                }
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    st.recv_body_dropped = true;
                    st.body_tx = None;
                }
            }
        }
    }

    #[inline]
    fn credit_conn_recv_consumed(&mut self, amount: u32) {
        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(amount);
        self.maybe_flush_conn_window_update();
    }

    #[inline]
    fn maybe_flush_conn_window_update(&mut self) {
        let threshold = (self.conn_recv_window_target / 2).max(1);
        if self.conn_recv_consumed >= threshold {
            let max_add = (MAX_WINDOW_SIZE as i64) - self.conn_recv_window;
            let inc = (self.conn_recv_consumed as i64).min(max_add).max(0) as u32;
            if inc > 0 {
                frame::write_window_update(&mut self.write_buf, 0, inc);
                self.conn_recv_window += inc as i64;
                self.conn_recv_consumed -= inc;
            }
        }
    }

    #[inline]
    fn credit_stream_recv_consumed(&mut self, stream_id: u32, amount: u32) {
        let threshold = (self.stream_recv_window_target / 2).max(1);
        let Some(st) = self.active_streams.get_mut(&stream_id) else {
            return;
        };
        if st.remote_end_stream || st.recv_body_dropped {
            return;
        }
        st.recv_consumed = st.recv_consumed.saturating_add(amount);
        if st.recv_consumed >= threshold {
            let max_add = (MAX_WINDOW_SIZE as i64) - st.recv_window;
            let inc = (st.recv_consumed as i64).min(max_add).max(0) as u32;
            if inc > 0 {
                frame::write_window_update(&mut self.write_buf, stream_id, inc);
                st.recv_window += inc as i64;
                st.recv_consumed -= inc;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Handler Response Events & Fair Multiplexed Outgoing Framing
    // -----------------------------------------------------------------------

    /// Polls the drivers woken since the last turn (and new streams'), then
    /// handles the events they gave. True if there were any.
    fn poll_drivers(&mut self, cx: &mut Context<'_>) -> bool {
        let mut ready = std::mem::take(&mut self.ready_scratch);
        if let Some(shared) = &self.driver_shared {
            shared.register(cx.waker());
            std::mem::swap(&mut *lock(&shared.ready), &mut ready);
        }
        for &slot in &ready {
            let Some(d) = self.drivers.get_mut(slot) else {
                continue;
            };
            // Cleared first: a wake during the poll queues it again.
            d.wake
                .queued
                .store(false, std::sync::atomic::Ordering::Release);
            let Some(fut) = d.fut.as_mut().as_pin_mut() else {
                continue;
            };
            let mut dcx = Context::from_waker(&d.waker);
            // A panicking handler resets its stream, not the connection.
            let polled =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.poll(&mut dcx)));
            if matches!(polled, Ok(Poll::Pending)) {
                continue;
            }
            let stream_id = d.stream_id;
            d.clear();
            self.free_drivers.push(slot);
            if let Some(st) = self.active_streams.get_mut(&stream_id)
                && st.driver == Some(slot)
            {
                st.driver = None;
            }
            if polled.is_err()
                && let Some(shared) = &self.driver_shared
            {
                shared.send(StreamEvent::ResponseError { stream_id });
            }
        }
        ready.clear();
        self.ready_scratch = ready;

        let mut events = std::mem::take(&mut self.event_scratch);
        if let Some(shared) = &self.driver_shared {
            std::mem::swap(&mut *lock(&shared.events), &mut events);
        }
        let any = !events.is_empty();
        for ev in events.drain(..) {
            self.handle_stream_event(ev);
        }
        self.event_scratch = events;
        any
    }

    /// Drops a stream's driver if it still runs (the handler is cancelled).
    fn abort_driver(&mut self, slot: Option<usize>) {
        if let Some(slot) = slot
            && let Some(d) = self.drivers.get_mut(slot)
            && d.fut.is_some()
        {
            d.clear();
            self.free_drivers.push(slot);
        }
    }

    fn handle_stream_event(&mut self, ev: StreamEvent) {
        match ev {
            StreamEvent::CompleteResponse {
                stream_id,
                head,
                data,
                trailers,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_head = Some(head);
                    if !data.is_empty() {
                        st.pending_data.push_back((data, false));
                    }
                    st.pending_trailers = trailers;
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseHead {
                stream_id,
                head,
                first_data,
                send_sem,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    st.send_sem = Some(send_sem);
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_head = Some(head);
                    if let Some(chunk) = first_data
                        && !chunk.is_empty()
                    {
                        st.pending_data.push_back((chunk, false));
                    }
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseData { stream_id, data } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream || data.is_empty() {
                        if let Some(sem) = &st.send_sem {
                            sem.add_permits(1);
                        }
                        return;
                    }
                    st.pending_data.push_back((data, true));
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseTrailers {
                stream_id,
                trailers,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_trailers = Some(trailers);
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseEnd { stream_id } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseError { stream_id } => {
                if self.active_streams.contains_key(&stream_id) {
                    frame::write_rst_stream(
                        &mut self.write_buf,
                        stream_id,
                        ErrorCode::InternalError,
                    );
                    let reason = if self
                        .active_streams
                        .get(&stream_id)
                        .is_some_and(|s| !s.remote_end_stream)
                    {
                        ClosedReason::ServerResetReceiving
                    } else {
                        ClosedReason::ServerReset
                    };
                    self.close_stream(stream_id, reason, false);
                }
            }
        }
    }

    #[inline]
    fn enqueue_write(&mut self, stream_id: u32) {
        if let Some(st) = self.active_streams.get_mut(&stream_id)
            && !st.queued_for_write
        {
            st.queued_for_write = true;
            self.write_queue.push_back(stream_id);
        }
    }

    fn enqueue_all_writable(&mut self) {
        let mut to_enqueue = Vec::new();
        for (&sid, st) in &self.active_streams {
            if !st.queued_for_write
                && st.has_pending_write()
                && (st.pending_data.is_empty()
                    || (!st.headers_sent && st.pending_head.is_some())
                    || (self.conn_send_window > 0 && st.send_window > 0))
            {
                to_enqueue.push(sid);
            }
        }
        for sid in to_enqueue {
            self.enqueue_write(sid);
        }
    }

    fn flush_stream_writes(&mut self) -> bool {
        let mut wrote_any = false;
        let max_frame = self.peer_max_frame_size as usize;

        while self.pending_write_bytes() < WRITE_BUF_HIGH_WATER {
            let Some(sid) = self.write_queue.pop_front() else {
                break;
            };
            let Some(st) = self.active_streams.get_mut(&sid) else {
                continue;
            };
            st.queued_for_write = false;
            if st.local_end_stream {
                continue;
            }

            let mut stream_wrote = false;

            // 1. Write response HEADERS (coalesced with END_STREAM if empty body).
            if !st.headers_sent
                && let Some(head) = st.pending_head.take()
            {
                let end_stream_on_headers =
                    st.body_finished && st.pending_data.is_empty() && st.pending_trailers.is_none();

                self.hpack_encode_buf.clear();
                encode_response_headers(
                    &mut self.hpack_encoder,
                    head.status,
                    &head.headers,
                    &mut self.hpack_encode_buf,
                );
                frame::write_headers_sequence(
                    &mut self.write_buf,
                    sid,
                    &self.hpack_encode_buf,
                    end_stream_on_headers,
                    self.peer_max_frame_size,
                );
                st.headers_sent = true;
                stream_wrote = true;
                wrote_any = true;
                if end_stream_on_headers {
                    st.local_end_stream = true;
                }
            }

            // 2. Write response DATA frames subject to connection + stream windows.
            let mut frames_written_this_turn = 0usize;
            while st.headers_sent
                && !st.local_end_stream
                && !st.pending_data.is_empty()
                && self.write_buf.len().saturating_sub(self.write_pos) < WRITE_BUF_HIGH_WATER
            {
                let avail = self.conn_send_window.min(st.send_window);
                if avail <= 0 {
                    break;
                }
                st.set_waiting(sid, false, &self.hooks);

                let max_send = (avail as usize).min(max_frame).max(1);
                let (chunk, releases_permit) = st.pending_data.pop_front().unwrap();
                let send_bytes = if chunk.len() <= max_send {
                    if releases_permit && let Some(sem) = &st.send_sem {
                        sem.add_permits(1);
                    }
                    chunk
                } else {
                    let mut rest = chunk;
                    let head_part = rest.split_to(max_send);
                    st.pending_data.push_front((rest, releases_permit));
                    head_part
                };

                let is_last =
                    st.pending_data.is_empty() && st.body_finished && st.pending_trailers.is_none();

                frame::write_data_frame(&mut self.write_buf, sid, &send_bytes, is_last);
                self.conn_send_window -= send_bytes.len() as i64;
                st.send_window -= send_bytes.len() as i64;
                stream_wrote = true;
                wrote_any = true;
                frames_written_this_turn += 1;

                if is_last {
                    st.local_end_stream = true;
                    break;
                }

                // Yield to other runnable streams after 1 frame for fair multiplexing.
                if !self.write_queue.is_empty() && frames_written_this_turn >= 1 {
                    break;
                }
            }

            // Judged after the loop, which the fairness break may leave with
            // the window just used up: nothing else would visit the stream.
            let window_starved = st.headers_sent
                && !st.local_end_stream
                && !st.pending_data.is_empty()
                && self.conn_send_window.min(st.send_window) <= 0;
            if window_starved && !self.read_eof {
                st.set_waiting(sid, true, &self.hooks);
            }

            // 3. Write trailers or empty END_STREAM DATA when body finished.
            if st.headers_sent
                && !st.local_end_stream
                && st.pending_data.is_empty()
                && st.body_finished
            {
                st.set_waiting(sid, false, &self.hooks);
                if let Some(trailers) = st.pending_trailers.take() {
                    self.hpack_encode_buf.clear();
                    encode_response_trailers(
                        &mut self.hpack_encoder,
                        &trailers,
                        &mut self.hpack_encode_buf,
                    );
                    if !self.hpack_encode_buf.is_empty() {
                        frame::write_headers_sequence(
                            &mut self.write_buf,
                            sid,
                            &self.hpack_encode_buf,
                            true,
                            self.peer_max_frame_size,
                        );
                    } else {
                        frame::write_data_frame(&mut self.write_buf, sid, &[], true);
                    }
                } else {
                    frame::write_data_frame(&mut self.write_buf, sid, &[], true);
                }
                st.local_end_stream = true;
                stream_wrote = true;
                wrote_any = true;
            }

            if window_starved && self.read_eof {
                self.close_stream(sid, ClosedReason::ClientReset, true);
                continue;
            }

            let both_ended = st.local_end_stream && st.remote_end_stream;
            let reset_dropped_upload = st.local_end_stream
                && !st.remote_end_stream
                && st.recv_body_dropped
                && st.recv_window < (self.stream_recv_window_target as i64 / 2);
            let re_enqueue = !st.local_end_stream
                && st.has_pending_write()
                && (st.pending_data.is_empty()
                    || (self.conn_send_window > 0 && st.send_window > 0));

            if stream_wrote
                && !both_ended
                && !reset_dropped_upload
                && !self.streams_in_write_buf.contains(&sid)
            {
                self.streams_in_write_buf.push(sid);
            }

            if both_ended {
                self.close_stream(sid, ClosedReason::RemoteEnded, false);
            } else if reset_dropped_upload {
                frame::write_rst_stream(&mut self.write_buf, sid, ErrorCode::NoError);
                self.close_stream(sid, ClosedReason::ServerResetReceiving, false);
            } else if re_enqueue {
                self.enqueue_write(sid);
            }
        }

        wrote_any
    }

    // -----------------------------------------------------------------------
    // Stream Error / Reset / Connection Error Helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn is_idle_client_stream(&self, stream_id: u32) -> bool {
        stream_id == 0 || (stream_id & 1) == 0 || stream_id > self.max_client_stream_id
    }

    fn send_client_error_rst_stream(&mut self, stream_id: u32, code: ErrorCode) {
        let reason = if self
            .active_streams
            .get(&stream_id)
            .is_some_and(|s| !s.remote_end_stream)
        {
            ClosedReason::ServerResetReceiving
        } else {
            ClosedReason::ServerReset
        };
        self.send_client_error_rst_stream_with_reason(stream_id, code, reason);
    }

    fn send_client_error_rst_stream_with_reason(
        &mut self,
        stream_id: u32,
        code: ErrorCode,
        reason: ClosedReason,
    ) {
        // CVE-2025-8671 MadeYouReset defense: meter every server-emitted
        // RST_STREAM caused by client stream errors!
        if !self.rst_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"stream reset flood detected (MadeYouReset)",
            );
            return;
        }

        frame::write_rst_stream(&mut self.write_buf, stream_id, code);
        if self.active_streams.contains_key(&stream_id) {
            self.close_stream(stream_id, reason, true);
        } else {
            self.recently_closed.insert(stream_id, reason);
        }
    }

    fn close_stream(&mut self, stream_id: u32, reason: ClosedReason, notify_body_error: bool) {
        if let Some(mut st) = self.active_streams.remove(&stream_id) {
            if notify_body_error {
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("HTTP/2 stream {stream_id} reset"),
                    ))));
                }
                self.abort_driver(st.driver.take());
            }
            st.set_waiting(stream_id, false, &self.hooks);
            self.hooks.on_stream_end();
        }
        // Only server-reset reasons are ever queried on late client frames;
        // skipping cleanly ended / client-reset streams avoids HashMap churn
        // on every normal HTTP/2 request.
        if matches!(
            reason,
            ClosedReason::ServerReset | ClosedReason::ServerResetReceiving
        ) {
            self.recently_closed.insert(stream_id, reason);
        }
    }

    fn abort_all_active_streams(&mut self) {
        self.clear_socket_write_waiting();
        let mut streams = std::mem::take(&mut self.active_streams);
        for (sid, mut st) in streams.drain() {
            if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/2 connection closed",
                ))));
            }
            self.abort_driver(st.driver.take());
            if st.waiting_hook_active {
                st.waiting_hook_active = false;
                self.hooks.on_stream_waiting(sid, false);
            }
            self.hooks.on_stream_end();
        }
        self.active_streams = streams;
    }

    fn set_terminal_goaway(&mut self, error_code: ErrorCode, debug_data: &'static [u8]) {
        if self.terminal_goaway.is_none() {
            let last_stream_id = match self.drain_state {
                DrainState::Phase2 { last_stream_id, .. } => last_stream_id,
                _ => self.max_client_stream_id,
            };
            self.terminal_goaway = Some(TerminalGoAway {
                last_stream_id,
                error_code,
                debug_data,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Spawned Handler Driver (Coalescing Fast Path + Bounded Streaming)
// ---------------------------------------------------------------------------

async fn drive_handler<F, Fut, B>(
    stream_id: u32,
    is_head: bool,
    req: Request<H2RecvBody>,
    handler: F,
    events: Arc<DriverShared>,
) where
    F: Fn(Request<H2RecvBody>) -> Fut,
    Fut: Future<Output = Response<B>>,
    B: HttpBody<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let response = handler(req).await;
    let (parts, body) = response.into_parts();
    let head = ResponseHead {
        status: parts.status,
        headers: parts.headers,
    };

    // HEAD, 204, 304 never transmit a message body.
    if is_head || matches!(head.status.as_u16(), 204 | 304) {
        events.send(StreamEvent::CompleteResponse {
            stream_id,
            head,
            data: Bytes::new(),
            trailers: None,
        });
        return;
    }

    let mut body = std::pin::pin!(body);
    // Made with the first streamed head: a complete response needs none.
    let mut send_sem: Option<Arc<Semaphore>> = None;

    if body.is_end_stream() {
        events.send(StreamEvent::CompleteResponse {
            stream_id,
            head,
            data: Bytes::new(),
            trailers: None,
        });
        return;
    }

    // Synchronous single-poll probe: if the response body is already ready
    // (e.g. `Body::from(...)` / `Full`), coalesce HEADERS + DATA(END_STREAM)
    // without blocking streaming/full-duplex bodies!
    let mut first_data: Option<Bytes> = None;
    match poll_frame_now(body.as_mut()) {
        Poll::Ready(None) => {
            events.send(StreamEvent::CompleteResponse {
                stream_id,
                head,
                data: Bytes::new(),
                trailers: None,
            });
            return;
        }
        Poll::Ready(Some(Err(_))) => {
            events.send(StreamEvent::ResponseError { stream_id });
            return;
        }
        Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
            Ok(data) => {
                if body.is_end_stream() {
                    events.send(StreamEvent::CompleteResponse {
                        stream_id,
                        head,
                        data,
                        trailers: None,
                    });
                    return;
                }
                // Check if the stream ends or yields trailers immediately next.
                match poll_frame_now(body.as_mut()) {
                    Poll::Ready(None) => {
                        events.send(StreamEvent::CompleteResponse {
                            stream_id,
                            head,
                            data,
                            trailers: None,
                        });
                        return;
                    }
                    Poll::Ready(Some(Err(_))) => {
                        events.send(StreamEvent::ResponseError { stream_id });
                        return;
                    }
                    Poll::Ready(Some(Ok(frame2))) => match frame2.into_trailers() {
                        Ok(tr) => {
                            events.send(StreamEvent::CompleteResponse {
                                stream_id,
                                head,
                                data,
                                trailers: Some(tr),
                            });
                            return;
                        }
                        Err(frame2) => {
                            events.send(StreamEvent::ResponseHead {
                                stream_id,
                                head,
                                first_data: Some(data),
                                send_sem: new_send_sem(&mut send_sem),
                            });
                            if let Ok(d2) = frame2.into_data()
                                && !d2.is_empty()
                            {
                                let Ok(permit) = new_send_sem(&mut send_sem).acquire_owned().await
                                else {
                                    return;
                                };
                                permit.forget();
                                events.send(StreamEvent::ResponseData {
                                    stream_id,
                                    data: d2,
                                });
                            }
                        }
                    },
                    Poll::Pending => {
                        first_data = Some(data);
                        events.send(StreamEvent::ResponseHead {
                            stream_id,
                            head,
                            first_data: first_data.take(),
                            send_sem: new_send_sem(&mut send_sem),
                        });
                    }
                }
            }
            Err(frame) => {
                if let Ok(tr) = frame.into_trailers() {
                    // Trailers-only response (e.g. gRPC status-only response).
                    events.send(StreamEvent::CompleteResponse {
                        stream_id,
                        head,
                        data: Bytes::new(),
                        trailers: Some(tr),
                    });
                    return;
                }
                events.send(StreamEvent::ResponseHead {
                    stream_id,
                    head,
                    first_data: None,
                    send_sem: new_send_sem(&mut send_sem),
                });
            }
        },
        Poll::Pending => {
            events.send(StreamEvent::ResponseHead {
                stream_id,
                head,
                first_data: first_data.take(),
                send_sem: new_send_sem(&mut send_sem),
            });
        }
    }

    // Stream remaining frames with bounded per-stream backpressure.
    let send_sem = new_send_sem(&mut send_sem);
    loop {
        let next = std::future::poll_fn(|cx| match body.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
            Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(()))),
        })
        .await;
        match next {
            None => {
                events.send(StreamEvent::ResponseEnd { stream_id });
                return;
            }
            Some(Err(())) => {
                events.send(StreamEvent::ResponseError { stream_id });
                return;
            }
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    let Ok(permit) = send_sem.acquire().await else {
                        return;
                    };
                    permit.forget();
                    events.send(StreamEvent::ResponseData { stream_id, data });
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        events.send(StreamEvent::ResponseTrailers {
                            stream_id,
                            trailers,
                        });
                        return;
                    }
                }
            },
        }
    }
}

/// The streamed response's chunk permits, made on first use.
fn new_send_sem(sem: &mut Option<Arc<Semaphore>>) -> Arc<Semaphore> {
    sem.get_or_insert_with(|| Arc::new(Semaphore::new(RESPONSE_CHUNK_PERMITS)))
        .clone()
}

/// Performs a single non-blocking `poll_frame` using a no-op waker, erasing
/// `B::Error` so it never lives across an `.await` boundary.
#[inline]
fn poll_frame_now<B: HttpBody>(body: Pin<&mut B>) -> Poll<Option<Result<BodyFrame<B::Data>, ()>>> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match body.poll_frame(&mut cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
        Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(()))),
    }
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
