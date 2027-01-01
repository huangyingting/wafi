//! HTTP/3 server (RFC 9114) over quinn's QUIC connections.
//!
//! [`serve_connection`] runs one QUIC connection: it opens WaFi's control
//! stream (SETTINGS first), reads the peer's control, QPACK encoder and
//! decoder streams, and turns each request stream into an
//! `wafi_http_types::Request<Body>` for `handler`, writing the response back as
//! HEADERS, DATA and trailing HEADERS frames. The codecs are
//! `crate::proto::h3`; the field rules every HTTP version shares are
//! `crate::semantics`.
//!
//! Errors follow RFC 9114 §8 and RFC 9204 §6:
//! * connection errors close the QUIC connection with the code: a frame
//!   out of place (H3_FRAME_UNEXPECTED), a bad frame (H3_FRAME_ERROR), a
//!   control frame too long to hold (H3_EXCESSIVE_LOAD), push and GOAWAY
//!   IDs out of order (H3_ID_ERROR), bad or repeated settings
//!   (H3_SETTINGS_ERROR), a control stream not starting with SETTINGS
//!   (H3_MISSING_SETTINGS), a second control/encoder/decoder stream or a
//!   client push stream (H3_STREAM_CREATION_ERROR), a critical stream
//!   closed (H3_CLOSED_CRITICAL_STREAM), and QPACK's errors;
//! * a malformed request (pseudo-fields, connection-specific fields, `TE`,
//!   `Host`, `Content-Length`: `crate::semantics`) is a stream error,
//!   H3_MESSAGE_ERROR, and never reaches the handler; so is a body that
//!   disagrees with `Content-Length`, or malformed trailers, found while
//!   the handler runs: both directions are reset (`StreamAbort`);
//! * a header section over the limit is answered 431.
//!
//! Every read is bounded: control frames past `MAX_CONTROL_PAYLOAD` are
//! refused before they are read, unknown frames and DATA are streamed, a
//! HEADERS frame is held only up to the field-section limit.

use crate::early_hints::EarlyHints;
use crate::priority::{PRIORITY, Priority};
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use tokio::sync::{mpsc, watch};
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::{HeaderMap, Method, Request, Response, StatusCode};

use crate::Body;
use crate::proto::h3::code::*;
use crate::proto::h3::frame::{self, Header, MAX_CONTROL_PAYLOAD, stream_type, ty};
use crate::proto::h3::qpack::{self, decoder::DecodeError};
use crate::proto::h3::{Error, varint};
use crate::semantics;

const DEFAULT_MAX_RST_BURST: f64 = 100.0;
const DEFAULT_MAX_RST_PER_SEC: f64 = 50.0;
const DEFAULT_MAX_CONTROL_BURST: f64 = 500.0;
const DEFAULT_MAX_CONTROL_PER_SEC: f64 = 50.0;
const MIN_UNMETERED_DATA_FRAME_BYTES: u64 = 128;
const GOAWAY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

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

/// The limits of one connection, read anew for each request (the caller
/// may tighten them under load): the struct every version shares.
pub use crate::limits::Limits;

/// The source of a connection's limits.
pub type LimitsFn = Arc<dyn Fn() -> Limits + Send + Sync>;

/// Told each refused request's kind (for metrics), as h1's and h2's
/// `on_refused` hooks are.
pub type RefusedFn = Arc<dyn Fn(crate::error::Kind) + Send + Sync>;

/// Why a connection ended other than by a clean close.
#[derive(Debug)]
pub enum ConnectionError {
    /// WaFi closed it with this HTTP/3 error.
    Protocol(Error),
    /// QUIC reported it (the peer closed, a timeout, a reset).
    Quic(quinn::ConnectionError),
    /// Opening or writing the control stream failed.
    Write(String),
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "HTTP/3 protocol error: {e}"),
            Self::Quic(e) => write!(f, "QUIC: {e}"),
            Self::Write(e) => write!(f, "control stream: {e}"),
        }
    }
}

impl std::error::Error for ConnectionError {}

/// State the connection's streams share.
struct Shared {
    conn: quinn::Connection,
    on_refused: RefusedFn,
    peer_control: AtomicBool,
    peer_encoder: AtomicBool,
    peer_decoder: AtomicBool,
    /// The highest MAX_PUSH_ID the client sent, and its last GOAWAY.
    max_push_id: Mutex<Option<u64>>,
    peer_goaway: Mutex<Option<u64>>,
    /// Per-connection Rapid-Reset / MadeYouReset stream-error rate limiter.
    rst_bucket: Mutex<TokenBucket>,
    /// Per-connection control-frame / QPACK-instruction / unknown-stream rate limiter.
    control_bucket: Mutex<TokenBucket>,
    /// The first error that closed the connection.
    error: Mutex<Option<Error>>,
}

impl Shared {
    /// Close the connection with `e` (the first error wins).
    fn fail(&self, e: Error) {
        let mut slot = self.error.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_none() {
            *slot = Some(e);
            tracing::debug!(error = %e, "closing HTTP/3 connection");
            self.conn.close(code(e.code), e.reason.as_bytes());
        }
    }

    fn charge_rst(&self) -> bool {
        let ok = self
            .rst_bucket
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if !ok {
            self.fail(Error::new(H3_EXCESSIVE_LOAD, "excessive stream resets"));
        }
        ok
    }

    fn charge_control(&self, cost: f64) -> bool {
        let ok = self
            .control_bucket
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take_n(cost);
        if !ok {
            self.fail(Error::new(
                H3_EXCESSIVE_LOAD,
                "excessive control or stream activity",
            ));
        }
        ok
    }
}

#[inline]
fn code(c: u64) -> quinn::VarInt {
    quinn::VarInt::from_u64(c).unwrap_or(quinn::VarInt::MAX)
}

/// A stream error the body reader found after the handler started (a body
/// that disagrees with `Content-Length`, malformed trailers: RFC 9114
/// §4.1.2), for the request task to reset the response side too, whatever
/// the handler is doing, as HTTP/2's RST_STREAM ends both directions.
struct StreamAbort {
    code: AtomicU64,
    notify: tokio::sync::Notify,
}

impl StreamAbort {
    /// Stop reading with `code`, and have the request task reset the
    /// response side with it.
    fn raise(&self, shared: &Shared, recv: &mut quinn::RecvStream, code: u64) {
        if code == H3_MESSAGE_ERROR {
            (shared.on_refused)(crate::error::Kind::Malformed);
        }
        shared.charge_rst();
        let _ = recv.stop(self::code(code));
        self.code.store(code, Ordering::Release);
        self.notify.notify_one();
    }
}

/// Counts a request as in flight until dropped.
struct InFlight(Arc<AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serve HTTP/3 on an established QUIC connection until it closes, the
/// client goes idle, or `drain` turns true (GOAWAY, then the requests in
/// flight finish).
pub async fn serve_connection<F, Fut, B>(
    conn: quinn::Connection,
    limits: LimitsFn,
    drain: watch::Receiver<bool>,
    handler: F,
) -> Result<(), ConnectionError>
where
    F: Fn(Request<Body>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: std::fmt::Display + Send,
{
    serve_connection_with(
        conn,
        limits,
        drain,
        handler,
        Arc::new(|_| {}),
        Arc::new(Pressure::default),
    )
    .await
}

/// What the server asks of a connection, when overloaded or for its own
/// reasons.
#[derive(Clone, Copy, Debug, Default)]
pub struct Pressure {
    /// End it gracefully (GOAWAY) once its requests finish; with `refuse`,
    /// say so at once.
    pub close: bool,
    /// Refuse new requests (H3_REQUEST_REJECTED, which may be retried).
    pub refuse: bool,
}

/// Asked for each new request.
pub type PressureFn = Arc<dyn Fn() -> Pressure + Send + Sync>;

/// [`serve_connection`], telling `on_refused` the kind of each request it
/// refuses, and doing what `pressure` asks.
pub async fn serve_connection_with<F, Fut, B>(
    conn: quinn::Connection,
    limits: LimitsFn,
    drain: watch::Receiver<bool>,
    handler: F,
    on_refused: RefusedFn,
    pressure: PressureFn,
) -> Result<(), ConnectionError>
where
    F: Fn(Request<Body>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: std::fmt::Display + Send,
{
    let shared = Arc::new(Shared {
        conn: conn.clone(),
        on_refused,
        peer_control: AtomicBool::new(false),
        peer_encoder: AtomicBool::new(false),
        peer_decoder: AtomicBool::new(false),
        max_push_id: Mutex::new(None),
        peer_goaway: Mutex::new(None),
        rst_bucket: Mutex::new(TokenBucket::new(
            DEFAULT_MAX_RST_BURST,
            DEFAULT_MAX_RST_PER_SEC,
        )),
        control_bucket: Mutex::new(TokenBucket::new(
            DEFAULT_MAX_CONTROL_BURST,
            DEFAULT_MAX_CONTROL_PER_SEC,
        )),
        error: Mutex::new(None),
    });
    let first = limits();
    // Our control stream: its type, then SETTINGS. QPACK's table capacity
    // and blocked streams stay at their default, 0. Both open and write are
    // time-bounded so a peer advertising zero uni-stream or flow-control
    // credit cannot pin the connection task indefinitely.
    let mut control = match tokio::time::timeout(first.header_read_timeout, conn.open_uni()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(ConnectionError::Write(e.to_string())),
        Err(_) => {
            conn.close(code(H3_NO_ERROR), b"control stream open timed out");
            return Err(ConnectionError::Write(
                "control stream open timed out".into(),
            ));
        }
    };
    let mut out = Vec::with_capacity(16);
    varint::encode(stream_type::CONTROL, &mut out);
    frame::encode_settings(
        &[(
            frame::setting::MAX_FIELD_SECTION_SIZE,
            first.max_field_section_size as u64,
        )],
        &mut out,
    );
    match tokio::time::timeout(first.header_read_timeout, control.write_all(&out)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(ConnectionError::Write(e.to_string())),
        Err(_) => {
            conn.close(code(H3_NO_ERROR), b"control stream write timed out");
            return Err(ConnectionError::Write(
                "control stream write timed out".into(),
            ));
        }
    }

    // The client's unidirectional streams.
    let uni = {
        let shared = shared.clone();
        let header_timeout = first.header_read_timeout;
        tokio::spawn(async move {
            while let Ok(recv) = shared.conn.accept_uni().await {
                let shared = shared.clone();
                tokio::spawn(uni_stream(shared, recv, header_timeout));
            }
        })
    };
    let _abort_uni = AbortOnDrop(uni);

    let active = Arc::new(AtomicUsize::new(0));
    let mut idle_since = tokio::time::Instant::now();
    let age_deadline =
        (!first.max_connection_age.is_zero()).then(|| idle_since + first.max_connection_age);
    let mut requests: u64 = 0;
    // Requests refused because the server is overloaded.
    let mut shed: u32 = 0;
    // A GOAWAY for a cap rather than a drain.
    let mut capped = false;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut draining = drain;
    let mut goaway: Option<u64> = None;
    // The ID after the last request stream accepted.
    let next_id = AtomicU64::new(0);
    loop {
        tokio::select! {
            accepted = conn.accept_bi() => {
                let (mut send, mut recv) = match accepted {
                    Ok(s) => s,
                    Err(e) => return finished(&shared, e),
                };
                let id = u64::from(send.id());
                if let Some(limit) = goaway && id >= limit {
                    shared.charge_control(1.0);
                    let _ = send.reset(code(H3_REQUEST_REJECTED));
                    let _ = recv.stop(code(H3_REQUEST_REJECTED));
                    continue;
                }
                next_id.fetch_max(id + 4, Ordering::Relaxed);
                let asked = pressure();
                if asked.refuse {
                    let _ = send.reset(code(H3_REQUEST_REJECTED));
                    let _ = recv.stop(code(H3_REQUEST_REJECTED));
                    shed = shed.saturating_add(1);
                    // A connection that keeps asking is told to go away.
                    if (asked.close || shed >= first.max_concurrent_streams.saturating_mul(2))
                        && goaway.is_none()
                    {
                        capped = true;
                        goaway = Some(send_goaway(&mut control, &next_id).await);
                    }
                    continue;
                }
                active.fetch_add(1, Ordering::AcqRel);
                let in_flight = InFlight(active.clone());
                let (shared, handler, limits) = (shared.clone(), handler.clone(), limits());
                tokio::spawn(async move {
                    let _in_flight = in_flight;
                    request(shared, send, recv, limits, handler).await;
                });
                requests += 1;
                if (requests == first.max_requests_per_connection || asked.close)
                    && goaway.is_none()
                {
                    capped = true;
                    goaway = Some(send_goaway(&mut control, &next_id).await);
                }
            }
            changed = draining.changed(), if goaway.is_none() || capped => {
                if changed.is_err() || *draining.borrow() {
                    capped = false;
                    if goaway.is_none() {
                        goaway = Some(send_goaway(&mut control, &next_id).await);
                    }
                }
            }
            _ = tick.tick() => {
                if goaway.is_none()
                    && age_deadline.is_some_and(|at| tokio::time::Instant::now() >= at)
                {
                    capped = true;
                    goaway = Some(send_goaway(&mut control, &next_id).await);
                }
                if active.load(Ordering::Acquire) > 0 {
                    idle_since = tokio::time::Instant::now();
                    continue;
                }
                // After a cap, a moment for the last responses to be
                // acknowledged: closing discards what is in flight.
                if goaway.is_some() && (!capped || idle_since.elapsed() >= Duration::from_secs(1)) {
                    conn.close(code(H3_NO_ERROR), b"going away");
                    return Ok(());
                }
                if idle_since.elapsed() > limits().idle_timeout {
                    conn.close(code(H3_NO_ERROR), b"idle");
                    return Ok(());
                }
            }
        }
    }
}

/// Says on the control stream that requests from the next one on are refused;
/// returns that ID.
async fn send_goaway(control: &mut quinn::SendStream, next_id: &AtomicU64) -> u64 {
    let id = next_id.load(Ordering::Relaxed);
    let mut out = Vec::with_capacity(10);
    frame::encode_id(ty::GOAWAY, id, &mut out);
    let _ = tokio::time::timeout(GOAWAY_WRITE_TIMEOUT, control.write_all(&out)).await;
    id
}

/// How the connection ended, once `accept_bi` fails.
fn finished(shared: &Shared, e: quinn::ConnectionError) -> Result<(), ConnectionError> {
    if let Some(err) = *shared.error.lock().unwrap_or_else(|p| p.into_inner()) {
        return Err(ConnectionError::Protocol(err));
    }
    match e {
        quinn::ConnectionError::ApplicationClosed(_) | quinn::ConnectionError::LocallyClosed => {
            Ok(())
        }
        e => Err(ConnectionError::Quic(e)),
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// ---------------------------------------------------------------------------
// Reading frames from a stream
// ---------------------------------------------------------------------------

/// How a read ended other than with the bytes asked for.
#[derive(Debug)]
enum ReadEnd {
    /// The stream ended (FIN) inside a unit.
    Cut,
    /// The peer reset the stream, or the connection went away.
    Gone,
}

/// A receive stream with the bytes read but not yet consumed.
struct Reader {
    recv: quinn::RecvStream,
    buf: BytesMut,
    fin: bool,
}

impl Reader {
    fn new(recv: quinn::RecvStream) -> Self {
        Self {
            recv,
            buf: BytesMut::new(),
            fin: false,
        }
    }

    /// Read more; `Ok(false)` at the end of the stream.
    async fn fill(&mut self) -> Result<bool, ReadEnd> {
        if self.fin {
            return Ok(false);
        }
        match self.recv.read_chunk(64 * 1024, true).await {
            Ok(Some(chunk)) => {
                self.buf.extend_from_slice(&chunk.bytes);
                Ok(true)
            }
            Ok(None) => {
                self.fin = true;
                Ok(false)
            }
            Err(_) => Err(ReadEnd::Gone),
        }
    }

    /// Non-blocking check for whether the receive stream is already at EOF
    /// (e.g. a `GET` whose `HEADERS` and QUIC `FIN` arrived together). Never
    /// blocks waiting for the peer.
    async fn try_peek_eof(&mut self) -> Result<bool, ReadEnd> {
        if !self.buf.is_empty() {
            return Ok(false);
        }
        if self.fin {
            return Ok(true);
        }
        let mut fut = pin!(self.recv.read_chunk(64 * 1024, true));
        match std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await {
            Poll::Ready(Ok(Some(chunk))) => {
                self.buf.extend_from_slice(&chunk.bytes);
                Ok(false)
            }
            Poll::Ready(Ok(None)) => {
                self.fin = true;
                Ok(true)
            }
            Poll::Ready(Err(_)) => Err(ReadEnd::Gone),
            Poll::Pending => Ok(false),
        }
    }

    /// A varint; `Ok(None)` if the stream ends cleanly before it.
    async fn varint(&mut self) -> Result<Option<u64>, ReadEnd> {
        loop {
            if let Some((v, n)) = varint::decode(&self.buf) {
                self.buf.advance(n);
                return Ok(Some(v));
            }
            if !self.fill().await? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(ReadEnd::Cut)
                };
            }
        }
    }

    /// A frame header; `Ok(None)` if the stream ends cleanly before it.
    async fn header(&mut self) -> Result<Option<Header>, ReadEnd> {
        loop {
            if let Some(h) = frame::decode_header(&self.buf) {
                self.buf.advance(h.header_len);
                return Ok(Some(h));
            }
            if !self.fill().await? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(ReadEnd::Cut)
                };
            }
        }
    }

    /// Exactly `len` bytes.
    async fn exact(&mut self, len: usize) -> Result<Bytes, ReadEnd> {
        while self.buf.len() < len {
            if !self.fill().await? {
                return Err(ReadEnd::Cut);
            }
        }
        Ok(self.buf.split_to(len).freeze())
    }

    /// Up to `left` bytes of a payload being streamed, at least one.
    async fn some(&mut self, left: u64) -> Result<Bytes, ReadEnd> {
        if self.buf.is_empty() && !self.fill().await? {
            return Err(ReadEnd::Cut);
        }
        let n = self
            .buf
            .len()
            .min(usize::try_from(left).unwrap_or(usize::MAX));
        Ok(self.buf.split_to(n).freeze())
    }

    /// Discard `len` bytes without holding them.
    async fn skip(&mut self, mut len: u64) -> Result<(), ReadEnd> {
        while len > 0 {
            let got = self.some(len).await?;
            len -= got.len() as u64;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Unidirectional streams
// ---------------------------------------------------------------------------

async fn uni_stream(shared: Arc<Shared>, recv: quinn::RecvStream, header_timeout: Duration) {
    let mut r = Reader::new(recv);
    let Ok(Ok(Some(kind))) = tokio::time::timeout(header_timeout, r.varint()).await else {
        shared.charge_control(1.0);
        let _ = r.recv.stop(code(H3_STREAM_CREATION_ERROR));
        return;
    };
    let once = |flag: &AtomicBool, what| {
        if flag.swap(true, Ordering::AcqRel) {
            shared.fail(Error::new(H3_STREAM_CREATION_ERROR, what));
            false
        } else {
            true
        }
    };
    let result = match kind {
        stream_type::CONTROL => {
            if !once(&shared.peer_control, "second control stream") {
                return;
            }
            control_stream(&shared, &mut r).await
        }
        stream_type::QPACK_ENCODER => {
            if !once(&shared.peer_encoder, "second QPACK encoder stream") {
                return;
            }
            instruction_stream(&shared, &mut r, |b| {
                qpack::instructions::encoder_instruction(b, 0)
            })
            .await
        }
        stream_type::QPACK_DECODER => {
            if !once(&shared.peer_decoder, "second QPACK decoder stream") {
                return;
            }
            instruction_stream(&shared, &mut r, qpack::instructions::decoder_instruction).await
        }
        stream_type::PUSH => Err(Error::new(
            H3_STREAM_CREATION_ERROR,
            "client opened a push stream",
        )),
        // Reserved and unknown stream types are read no further (§6.2.3),
        // but metered against `control_bucket` to stop uni-stream floods.
        _ => {
            shared.charge_control(1.0);
            let _ = r.recv.stop(code(H3_STREAM_CREATION_ERROR));
            return;
        }
    };
    if let Err(e) = result {
        shared.fail(e);
    }
}

/// The client's control stream: SETTINGS first, then GOAWAY, MAX_PUSH_ID,
/// CANCEL_PUSH and unknown frames; it must stay open.
async fn control_stream(shared: &Shared, r: &mut Reader) -> Result<(), Error> {
    let closed = Error::new(H3_CLOSED_CRITICAL_STREAM, "control stream closed");
    let mut first = true;
    loop {
        let h = match r.header().await {
            Ok(Some(h)) => h,
            Ok(None) | Err(_) => return Err(closed),
        };
        if first {
            first = false;
            if h.ty != ty::SETTINGS {
                return Err(Error::new(
                    H3_MISSING_SETTINGS,
                    "control stream did not start with SETTINGS",
                ));
            }
            let payload = control_payload(r, h.len).await?;
            frame::decode_settings(&payload)?;
            continue;
        }
        if !shared.charge_control(1.0) {
            return Err(Error::new(H3_EXCESSIVE_LOAD, "excessive control frames"));
        }
        match h.ty {
            ty::SETTINGS => return Err(Error::new(H3_FRAME_UNEXPECTED, "second SETTINGS frame")),
            ty::DATA | ty::HEADERS | ty::PUSH_PROMISE => {
                return Err(Error::new(
                    H3_FRAME_UNEXPECTED,
                    "frame not allowed on the control stream",
                ));
            }
            t if frame::is_h2_only(t) => {
                return Err(Error::new(H3_FRAME_UNEXPECTED, "HTTP/2 frame type"));
            }
            ty::GOAWAY | ty::MAX_PUSH_ID | ty::CANCEL_PUSH => {
                let payload = control_payload(r, h.len).await?;
                let id = frame::decode_id(&payload)?;
                let lock = |m: &Mutex<Option<u64>>| *m.lock().unwrap_or_else(|p| p.into_inner());
                match h.ty {
                    ty::GOAWAY => {
                        let mut g = shared.peer_goaway.lock().unwrap_or_else(|p| p.into_inner());
                        if g.is_some_and(|prev| id > prev) {
                            return Err(Error::new(H3_ID_ERROR, "GOAWAY ID went up"));
                        }
                        *g = Some(id);
                    }
                    ty::MAX_PUSH_ID => {
                        let mut m = shared.max_push_id.lock().unwrap_or_else(|p| p.into_inner());
                        if m.is_some_and(|prev| id < prev) {
                            return Err(Error::new(H3_ID_ERROR, "MAX_PUSH_ID went down"));
                        }
                        *m = Some(id);
                    }
                    _ => {
                        // CANCEL_PUSH: only for push IDs the client allowed
                        // (WaFi never pushes, so nothing to cancel).
                        if lock(&shared.max_push_id).is_none_or(|max| id > max) {
                            return Err(Error::new(
                                H3_ID_ERROR,
                                "CANCEL_PUSH for a push ID not allowed",
                            ));
                        }
                    }
                }
            }
            _ => r.skip(h.len).await.map_err(|_| closed)?,
        }
    }
}

/// A control frame's payload, refused before reading if it is longer than
/// any such frame needs.
async fn control_payload(r: &mut Reader, len: u64) -> Result<Bytes, Error> {
    if len > MAX_CONTROL_PAYLOAD {
        return Err(Error::new(H3_EXCESSIVE_LOAD, "control frame too long"));
    }
    r.exact(len as usize).await.map_err(|e| match e {
        ReadEnd::Cut | ReadEnd::Gone => {
            Error::new(H3_CLOSED_CRITICAL_STREAM, "control stream closed")
        }
    })
}

/// A QPACK encoder or decoder stream: instructions until the connection
/// ends; closing it is an error (RFC 9204 §4.2).
async fn instruction_stream(
    shared: &Shared,
    r: &mut Reader,
    parse: impl Fn(&[u8]) -> Result<Option<usize>, Error>,
) -> Result<(), Error> {
    let closed = Error::new(H3_CLOSED_CRITICAL_STREAM, "QPACK stream closed");
    loop {
        match parse(&r.buf)? {
            Some(n) => {
                r.buf.advance(n);
                if !shared.charge_control(1.0) {
                    return Err(Error::new(
                        H3_EXCESSIVE_LOAD,
                        "excessive QPACK instructions",
                    ));
                }
            }
            None => {
                if !r.fill().await.map_err(|_| closed)? {
                    return Err(closed);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Request streams
// ---------------------------------------------------------------------------

/// How a request stream must end, if not with a response.
enum StreamEnd {
    /// A connection error.
    Connection(Error),
    /// Reset the stream with this code.
    Reset(u64),
    /// Answer with this status, then stop reading.
    Respond(StatusCode, &'static str),
}

/// A frame on a request stream that is never allowed there: a connection
/// error (§7.2.3–§7.2.7).
fn request_stream_frame_check(t: u64) -> Result<(), StreamEnd> {
    let unexpected = |reason| {
        Err(StreamEnd::Connection(Error::new(
            H3_FRAME_UNEXPECTED,
            reason,
        )))
    };
    match t {
        ty::SETTINGS | ty::GOAWAY | ty::MAX_PUSH_ID | ty::CANCEL_PUSH => {
            unexpected("control frame on a request stream")
        }
        ty::PUSH_PROMISE => unexpected("PUSH_PROMISE from a client"),
        t if frame::is_h2_only(t) => unexpected("HTTP/2 frame type"),
        _ => Ok(()),
    }
}

/// Read HEADERS (skipping unknown frames) and decode it, bounded by `max`.
async fn read_field_section(
    shared: &Shared,
    r: &mut Reader,
    max: usize,
) -> Result<Option<Vec<qpack::Field>>, StreamEnd> {
    loop {
        let h = match r.header().await {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(None),
            Err(_) => return Err(StreamEnd::Reset(H3_REQUEST_INCOMPLETE)),
        };
        request_stream_frame_check(h.ty)?;
        match h.ty {
            ty::DATA => {
                return Err(StreamEnd::Connection(Error::new(
                    H3_FRAME_UNEXPECTED,
                    "DATA before HEADERS",
                )));
            }
            ty::HEADERS => {
                // A field section encodes in no more bytes than it counts
                // against the limit, so a longer frame is over it.
                if h.len > max as u64 {
                    return Err(StreamEnd::Respond(
                        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        "request header fields too large",
                    ));
                }
                let block = r
                    .exact(h.len as usize)
                    .await
                    .map_err(|_| StreamEnd::Reset(H3_REQUEST_INCOMPLETE))?;
                return match qpack::decoder::decode(&block, max) {
                    Ok(fields) => Ok(Some(fields)),
                    Err(DecodeError::TooLarge) => Err(StreamEnd::Respond(
                        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        "request header fields too large",
                    )),
                    Err(DecodeError::Failed(reason)) => Err(StreamEnd::Connection(Error::new(
                        QPACK_DECOMPRESSION_FAILED,
                        reason,
                    ))),
                };
            }
            _ => {
                if !shared.charge_control(1.0) {
                    return Err(StreamEnd::Connection(Error::new(
                        H3_EXCESSIVE_LOAD,
                        "excessive unknown frames",
                    )));
                }
                r.skip(h.len)
                    .await
                    .map_err(|_| StreamEnd::Reset(H3_REQUEST_INCOMPLETE))?;
            }
        }
    }
}

/// The next piece of a request body.
enum BodyEvent {
    Data(Bytes),
    /// Trailers (validated, then dropped: handlers see bodies only, as over
    /// HTTP/1.1 and HTTP/2 here).
    Trailers,
    End,
}

/// Reads a request body frame by frame, streaming DATA payloads.
struct BodyReader {
    shared: Arc<Shared>,
    r: Reader,
    /// Bytes left in the DATA frame being read.
    data_left: u64,
    trailers_seen: bool,
    max: usize,
}

impl BodyReader {
    async fn next(&mut self) -> Result<BodyEvent, StreamEnd> {
        loop {
            if self.data_left > 0 {
                let chunk = self
                    .r
                    .some(self.data_left)
                    .await
                    .map_err(|_| StreamEnd::Reset(H3_REQUEST_INCOMPLETE))?;
                self.data_left -= chunk.len() as u64;
                return Ok(BodyEvent::Data(chunk));
            }
            let h = match self.r.header().await {
                Ok(Some(h)) => h,
                Ok(None) => return Ok(BodyEvent::End),
                Err(_) => return Err(StreamEnd::Reset(H3_REQUEST_INCOMPLETE)),
            };
            request_stream_frame_check(h.ty)?;
            match h.ty {
                ty::DATA | ty::HEADERS if self.trailers_seen => {
                    return Err(StreamEnd::Connection(Error::new(
                        H3_FRAME_UNEXPECTED,
                        "frame after the trailers",
                    )));
                }
                ty::DATA => {
                    if h.len < MIN_UNMETERED_DATA_FRAME_BYTES && !self.shared.charge_control(1.0) {
                        return Err(StreamEnd::Connection(Error::new(
                            H3_EXCESSIVE_LOAD,
                            "excessive small DATA frames",
                        )));
                    }
                    self.data_left = h.len;
                }
                ty::HEADERS => {
                    self.trailers_seen = true;
                    if h.len > self.max as u64 {
                        return Err(StreamEnd::Reset(H3_EXCESSIVE_LOAD));
                    }
                    let block = self
                        .r
                        .exact(h.len as usize)
                        .await
                        .map_err(|_| StreamEnd::Reset(H3_REQUEST_INCOMPLETE))?;
                    let fields = match qpack::decoder::decode(&block, self.max) {
                        Ok(f) => f,
                        Err(DecodeError::TooLarge) => {
                            return Err(StreamEnd::Reset(H3_EXCESSIVE_LOAD));
                        }
                        Err(DecodeError::Failed(reason)) => {
                            return Err(StreamEnd::Connection(Error::new(
                                QPACK_DECOMPRESSION_FAILED,
                                reason,
                            )));
                        }
                    };
                    semantics::trailers_from_fields(
                        fields.iter().map(|f| (&f.name[..], &f.value[..])),
                    )
                    .map_err(|_| StreamEnd::Reset(H3_MESSAGE_ERROR))?;
                    return Ok(BodyEvent::Trailers);
                }
                _ => {
                    if !self.shared.charge_control(1.0) {
                        return Err(StreamEnd::Connection(Error::new(
                            H3_EXCESSIVE_LOAD,
                            "excessive unknown frames",
                        )));
                    }
                    self.r
                        .skip(h.len)
                        .await
                        .map_err(|_| StreamEnd::Reset(H3_REQUEST_INCOMPLETE))?;
                }
            }
        }
    }
}

/// End a request stream other than with a response from the handler.
async fn end_stream(
    shared: &Shared,
    send: &mut quinn::SendStream,
    end: StreamEnd,
    limits: &Limits,
) {
    match end {
        StreamEnd::Connection(e) => shared.fail(e),
        StreamEnd::Reset(c) => {
            shared.charge_rst();
            let _ = send.reset(code(c));
        }
        StreamEnd::Respond(status, msg) => {
            let _ = send_error(send, status, msg, limits.send_timeout).await;
        }
    }
}

async fn request<F, Fut, B>(
    shared: Arc<Shared>,
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
    limits: Limits,
    handler: F,
) where
    F: Fn(Request<Body>) -> Fut,
    Fut: Future<Output = Response<B>>,
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let mut r = Reader::new(recv);
    let max = limits.max_field_section_size;
    let fields = match tokio::time::timeout(
        limits.header_read_timeout,
        read_field_section(&shared, &mut r, max),
    )
    .await
    {
        Ok(Ok(Some(fields))) => fields,
        Ok(Ok(None)) => {
            (shared.on_refused)(crate::error::Kind::Malformed);
            shared.charge_rst();
            let _ = send.reset(code(H3_REQUEST_INCOMPLETE));
            return;
        }
        Ok(Err(end)) => {
            (shared.on_refused)(match &end {
                StreamEnd::Respond(..) => {
                    crate::error::Kind::LimitExceeded(crate::error::Limit::FieldSection)
                }
                StreamEnd::Connection(_) => crate::error::Kind::ProtocolViolation,
                StreamEnd::Reset(_) => crate::error::Kind::Malformed,
            });
            let stop = !matches!(end, StreamEnd::Connection(_));
            end_stream(&shared, &mut send, end, &limits).await;
            if stop {
                let _ = r.recv.stop(code(H3_REQUEST_REJECTED));
            }
            return;
        }
        Err(_) => {
            shared.charge_rst();
            let _ = send.reset(code(H3_REQUEST_INCOMPLETE));
            let _ = r.recv.stop(code(H3_REQUEST_INCOMPLETE));
            return;
        }
    };
    // The field-count limit every version shares (crate::limits): 431, as
    // for a field section over its size.
    if fields
        .iter()
        .filter(|f| f.name.first() != Some(&b':'))
        .count()
        > limits.max_fields
    {
        let kind = crate::error::Kind::LimitExceeded(crate::error::Limit::FieldCount);
        tracing::debug!(kind = kind.as_str(), "HTTP/3 request refused");
        (shared.on_refused)(kind);
        let respond = StreamEnd::Respond(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request header fields too large",
        );
        end_stream(&shared, &mut send, respond, &limits).await;
        let _ = r.recv.stop(code(H3_REQUEST_REJECTED));
        return;
    }
    let head =
        match semantics::request_from_fields(fields.iter().map(|f| (&f.name[..], &f.value[..]))) {
            Ok(head) => head,
            Err(semantics::Malformed(reason)) => {
                let kind = crate::error::Kind::Malformed;
                tracing::debug!(kind = kind.as_str(), reason, "HTTP/3 request refused");
                (shared.on_refused)(kind);
                shared.charge_rst();
                let _ = send.reset(code(H3_MESSAGE_ERROR));
                let _ = r.recv.stop(code(H3_MESSAGE_ERROR));
                return;
            }
        };
    let declared = head.content_length;
    // Check non-blockingly whether the stream already ended right after its
    // headers (`GET` with FIN in the same packet). Never block before invoking
    // `handler` so phase-1 rejections (WAF, auth, rate-limit, 404) run
    // immediately and streaming/full-duplex requests cannot be stalled.
    let eof_now = match r.try_peek_eof().await {
        Ok(eof) => eof,
        Err(_) => {
            (shared.on_refused)(crate::error::Kind::Timeout);
            shared.charge_rst();
            let _ = send.reset(code(H3_REQUEST_INCOMPLETE));
            return;
        }
    };
    // The body reader's stream error, if the request has a body.
    let (body, abort) = if eof_now {
        // No body, but a non-zero Content-Length: malformed (§4.1.2), a
        // stream error as HTTP/2's RST_STREAM.
        if declared.is_some_and(|n| n > 0) {
            (shared.on_refused)(crate::error::Kind::Malformed);
            shared.charge_rst();
            let _ = send.reset(code(H3_MESSAGE_ERROR));
            return;
        }
        (Body::empty(), None)
    } else {
        let mut body_reader = BodyReader {
            shared: shared.clone(),
            r,
            data_left: 0,
            trailers_seen: false,
            max,
        };
        let abort = Arc::new(StreamAbort {
            code: AtomicU64::new(H3_NO_ERROR),
            notify: tokio::sync::Notify::new(),
        });
        let task_abort = abort.clone();
        let deadline = tokio::time::Instant::now() + limits.body_read_total;
        let read_idle = limits.body_read_idle;
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        tokio::spawn(async move {
            let abort = task_abort;
            let io = std::io::Error::new;
            let mut received: u64 = 0;
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    let _ = tx
                        .send(Err(io(
                            std::io::ErrorKind::TimedOut,
                            "request body timed out",
                        )))
                        .await;
                    let _ = body_reader.r.recv.stop(code(H3_REQUEST_INCOMPLETE));
                    return;
                }
                let ev = tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        let _ = body_reader.r.recv.stop(code(H3_NO_ERROR));
                        return;
                    }
                    res = tokio::time::timeout(read_idle.min(rem), body_reader.next()) => res,
                };
                match ev {
                    Ok(Ok(BodyEvent::Data(chunk))) => {
                        received = received.saturating_add(chunk.len() as u64);
                        if declared.is_some_and(|n| received > n) {
                            abort.raise(
                                &body_reader.shared,
                                &mut body_reader.r.recv,
                                H3_MESSAGE_ERROR,
                            );
                            let _ = tx
                                .send(Err(io(
                                    std::io::ErrorKind::InvalidData,
                                    "request body exceeds Content-Length",
                                )))
                                .await;
                            return;
                        }
                        if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                            let _ = body_reader.r.recv.stop(code(H3_NO_ERROR));
                            return;
                        }
                    }
                    Ok(Ok(BodyEvent::Trailers)) => {}
                    Ok(Ok(BodyEvent::End)) => {
                        if declared.is_some_and(|n| received != n) {
                            abort.raise(
                                &body_reader.shared,
                                &mut body_reader.r.recv,
                                H3_MESSAGE_ERROR,
                            );
                            let _ = tx
                                .send(Err(io(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "request body shorter than Content-Length",
                                )))
                                .await;
                        }
                        return;
                    }
                    Ok(Err(end)) => {
                        match end {
                            StreamEnd::Connection(e) => body_reader.shared.fail(e),
                            StreamEnd::Reset(c) => {
                                abort.raise(&body_reader.shared, &mut body_reader.r.recv, c);
                            }
                            StreamEnd::Respond(_, _) => {}
                        }
                        let _ = tx
                            .send(Err(std::io::Error::other("request stream failed")))
                            .await;
                        return;
                    }
                    Err(_) => {
                        let _ = tx
                            .send(Err(io(
                                std::io::ErrorKind::TimedOut,
                                "request body read idle timeout",
                            )))
                            .await;
                        let _ = body_reader.r.recv.stop(code(H3_REQUEST_INCOMPLETE));
                        return;
                    }
                }
            }
        });
        (Body::from_channel(rx), Some(abort))
    };
    let is_head = head.method == Method::HEAD;
    let mut req = Request::new(body);
    *req.method_mut() = head.method;
    *req.uri_mut() = head.uri;
    *req.version_mut() = wafi_http_types::Version::HTTP_3;
    *req.headers_mut() = head.headers;
    let priority = req
        .headers()
        .get(&PRIORITY)
        .map(|v| Priority::default().merge(v.as_bytes()));
    if let Some(priority) = priority {
        prioritize(&send, priority);
    }
    let mut hints = limits.early_hints.then(|| {
        let (tx, rx) = mpsc::unbounded_channel();
        req.extensions_mut().insert(EarlyHints::new(move |links| {
            let _ = tx.send(links);
        }));
        rx
    });
    let stopped = send.stopped();
    tokio::pin!(stopped);
    let answer = handler(req);
    tokio::pin!(answer);
    let response = loop {
        tokio::select! {
            biased;
            _ = &mut stopped => {
                shared.charge_rst();
                let _ = send.reset(code(H3_REQUEST_CANCELLED));
                return;
            }
            code = aborted(abort.as_deref()) => {
                let _ = send.reset(code);
                return;
            }
            Some(links) = next_hint(&mut hints) => {
                if send_hint(&mut send, &links, limits.send_timeout).await.is_err() {
                    let _ = send.reset(code(H3_INTERNAL_ERROR));
                    return;
                }
            }
            resp = &mut answer => break resp,
        }
    };
    // Hints that came with the last poll of the handler still go first.
    while let Some(Ok(links)) = hints.as_mut().map(mpsc::UnboundedReceiver::try_recv) {
        if send_hint(&mut send, &links, limits.send_timeout)
            .await
            .is_err()
        {
            let _ = send.reset(code(H3_INTERNAL_ERROR));
            return;
        }
    }
    // While the response is produced, a client that stops the stream or
    // loses the connection ends it (and its upstream) at once, not at the
    // next write, which for server-sent events may be a minute away (#191).
    if let Some(value) = response.headers().get(&PRIORITY) {
        prioritize(&send, priority.unwrap_or_default().merge(value.as_bytes()));
    }
    let stopped = send.stopped();
    let sent = tokio::select! {
        biased;
        code = aborted(abort.as_deref()) => Err(Some(code)),
        sent = send_response(&mut send, response, is_head, limits.send_timeout) => Ok(sent),
        stop = stopped => match stop {
            // Finished and acknowledged: sent.
            Ok(None) => Ok(Ok(())),
            Ok(Some(_)) => {
                shared.charge_rst();
                Err(Some(code(H3_REQUEST_CANCELLED)))
            }
            // The connection is gone: nothing to reset.
            Err(_) => Err(None),
        },
    };
    match sent {
        Err(Some(code)) => {
            let _ = send.reset(code);
        }
        Err(None) => {}
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "HTTP/3 response not sent");
            shared.charge_rst();
            let _ = send.reset(code(H3_INTERNAL_ERROR));
        }
        Ok(Ok(())) => {}
    }
}

/// QUIC sends higher priorities first, streams of one priority in turn
/// (incremental or not).
fn prioritize(send: &quinn::SendStream, priority: Priority) {
    let _ = send.set_priority(3 - i32::from(priority.urgency));
}

/// The next 103 a handler sends, never if it was offered none.
async fn next_hint(hints: &mut Option<mpsc::UnboundedReceiver<HeaderMap>>) -> Option<HeaderMap> {
    match hints {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn send_hint(
    send: &mut quinn::SendStream,
    links: &HeaderMap,
    timeout: Duration,
) -> Result<(), String> {
    let mut out = Vec::new();
    encode_headers_frame(Some(StatusCode::EARLY_HINTS), links, false, &mut out);
    write(send, &mut [Bytes::from(out)], timeout).await
}

/// The body reader's stream error, to reset the response side with (the
/// request side is already stopped, the reset counted); never, without a
/// body.
async fn aborted(abort: Option<&StreamAbort>) -> quinn::VarInt {
    match abort {
        Some(a) => {
            a.notify.notified().await;
            code(a.code.load(Ordering::Acquire))
        }
        None => std::future::pending().await,
    }
}

/// Encode a header section (`:status` first) without connection-specific
/// fields.
fn encode_headers_frame(
    status: Option<StatusCode>,
    headers: &HeaderMap,
    trailers: bool,
    out: &mut Vec<u8>,
) {
    let mut block = Vec::with_capacity(64 + headers.len() * 16);
    let status_str = status.map(|s| s.as_u16().to_string());
    let pseudo = status_str
        .as_deref()
        .map(|s| (&b":status"[..], s.as_bytes()));
    let fields = headers.iter().filter_map(|(n, v)| {
        let name = n.as_str().as_bytes();
        if semantics::is_connection_specific(name)
            || (trailers && crate::headers::is_forbidden_trailer(name))
        {
            None
        } else {
            Some((name, v.as_bytes()))
        }
    });
    qpack::encoder::encode(pseudo.into_iter().chain(fields), &mut block);
    frame::encode_header(ty::HEADERS, block.len() as u64, out);
    out.extend_from_slice(&block);
}

async fn write(
    send: &mut quinn::SendStream,
    bufs: &mut [Bytes],
    timeout: Duration,
) -> Result<(), String> {
    match tokio::time::timeout(timeout, send.write_all_chunks(bufs)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("write timed out".into()),
    }
}

async fn send_response<B>(
    send: &mut quinn::SendStream,
    response: Response<B>,
    is_head: bool,
    timeout: Duration,
) -> Result<(), String>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let (parts, mut body) = response.into_parts();
    let mut out = Vec::new();
    encode_headers_frame(Some(parts.status), &parts.headers, false, &mut out);
    write(send, &mut [Bytes::from(out)], timeout).await?;
    // HEAD, 204 and 304 never carry content (RFC 9110 §6.4.1), as in the
    // HTTP/1.1 and HTTP/2 servers.
    if !is_head && !matches!(parts.status.as_u16(), 204 | 304) {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| e.to_string())?;
            match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    let mut head = Vec::with_capacity(10);
                    frame::encode_header(ty::DATA, data.len() as u64, &mut head);
                    write(send, &mut [Bytes::from(head), data], timeout).await?;
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let mut out = Vec::new();
                        encode_headers_frame(None, &trailers, true, &mut out);
                        // A section with no fields left is not sent.
                        if out.len() > 4 {
                            write(send, &mut [Bytes::from(out)], timeout).await?;
                        }
                    }
                }
            }
        }
    }
    send.finish().map_err(|e| e.to_string())
}

/// Answer with `status` and a short text body.
async fn send_error(
    send: &mut quinn::SendStream,
    status: StatusCode,
    msg: &'static str,
    timeout: Duration,
) -> Result<(), String> {
    let mut headers = HeaderMap::new();
    headers.insert(
        wafi_http_types::header::CONTENT_TYPE,
        wafi_http_types::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        wafi_http_types::header::CONTENT_LENGTH,
        wafi_http_types::HeaderValue::from(msg.len()),
    );
    let mut out = Vec::new();
    encode_headers_frame(Some(status), &headers, false, &mut out);
    frame::encode_header(ty::DATA, msg.len() as u64, &mut out);
    out.extend_from_slice(msg.as_bytes());
    write(send, &mut [Bytes::from(out)], timeout).await?;
    send.finish().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_headers_drop_connection_specific_fields() {
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            wafi_http_types::HeaderValue::from_static("close"),
        );
        h.insert("x-kept", wafi_http_types::HeaderValue::from_static("1"));
        let mut out = Vec::new();
        encode_headers_frame(Some(StatusCode::OK), &h, false, &mut out);
        let fh = frame::decode_header(&out).unwrap();
        assert_eq!(fh.ty, ty::HEADERS);
        let fields =
            qpack::decoder::decode(&Bytes::copy_from_slice(&out[fh.header_len..]), 4096).unwrap();
        let names: Vec<_> = fields.iter().map(|f| f.name.clone()).collect();
        assert_eq!(
            names,
            vec![
                Bytes::from_static(b":status"),
                Bytes::from_static(b"x-kept")
            ]
        );
        assert_eq!(&fields[0].value[..], b"200");
    }

    #[test]
    fn trailers_drop_forbidden_fields() {
        let mut h = HeaderMap::new();
        h.insert(
            "content-length",
            wafi_http_types::HeaderValue::from_static("5"),
        );
        h.insert(
            "x-checksum",
            wafi_http_types::HeaderValue::from_static("abc"),
        );
        let mut out = Vec::new();
        encode_headers_frame(None, &h, true, &mut out);
        let fh = frame::decode_header(&out).unwrap();
        let fields =
            qpack::decoder::decode(&Bytes::copy_from_slice(&out[fh.header_len..]), 4096).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(&fields[0].name[..], b"x-checksum");
    }
}
