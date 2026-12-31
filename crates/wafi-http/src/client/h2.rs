//! High-performance, security-hardened multiplexed RFC 9113 HTTP/2 client.
//!
//! Design & security highlights:
//! - `#![forbid(unsafe_code)]` with zero panics on untrusted server bytes.
//! - Single-task connection driver polling reads, writes, request bodies,
//!   flow-control updates, and keepalive timers directly with write coalescing
//!   and zero per-stream spawned tasks or locks.
//! - Full bidirectional streaming and trailers support for gRPC (`te: trailers`,
//!   trailers-only responses, DATA + trailing `HEADERS`, 1xx informational skip,
//!   immediate `RST_STREAM(CANCEL)` on request body errors such as `MessageLimit`).
//! - Connection pooling per `(is_https, host, port)` with singleflight dial
//!   coalescing, `SETTINGS_MAX_CONCURRENT_STREAMS` enforcement, `GOAWAY`
//!   draining, and TLS config isolation per [`H2Client`] instance.
//! - Strict RFC 9113 defenses against malicious upstreams: initial `SETTINGS`
//!   verification, `PUSH_PROMISE` rejection (`ENABLE_PUSH = 0`), even/idle
//!   stream rejection, CVE-2024-27316 `CONTINUATION` flood and HPACK bomb
//!   protection, strict pseudo/regular header and `Content-Length` validation,
//!   exact flow-control accounting, and control-frame flood limits.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::body::Error as BodyError;
use crate::proto::h2::frame::ErrorCode;

mod body;
mod conn;
mod driver;
mod frames;
mod pool;
mod target;

pub use body::H2ClientBody;
pub use conn::{H2Connection, connect_io};
pub use pool::H2Client;

/// Maximum client stream ID allowed before retiring a connection for new streams.
const MAX_CLIENT_STREAM_ID: u32 = 0x7fff_fff0;

/// Soft high-water mark for coalescing outbound DATA frames before yielding to socket writes.
const WRITE_HIGH_WATER: usize = 64 * 1024;

/// Hard cap on queued outbound bytes (protects against PING/SETTINGS flood by non-reading peer).
const MAX_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Cap our HPACK encoder dynamic table size against peers advertising huge `HEADER_TABLE_SIZE`.
const MAX_ENCODER_TABLE_SIZE: usize = 64 * 1024;

/// Maximum remembered locally-reset stream IDs so in-flight frames after `RST_STREAM(CANCEL)`
/// do not tear down healthy multiplexed streams.
const MAX_REMEMBERED_RESETS: usize = 512;

/// Maximum consecutive 1xx informational responses permitted on a single stream.
const MAX_INFO_RESPONSES: usize = 16;

/// Maximum consecutive empty DATA frames (without `END_STREAM`) allowed before aborting.
const MAX_CONSECUTIVE_EMPTY_DATA: usize = 64;

/// Non-`END_STREAM` `DATA` frames smaller than this threshold are counted toward
/// `MAX_CONSECUTIVE_TINY_DATA` to stop 1-byte `DATA` memory amplification.
const MIN_UNMETERED_DATA_FRAME_BYTES: usize = 64;

/// Maximum consecutive tiny (< 64 byte) non-`END_STREAM` DATA frames allowed.
const MAX_CONSECUTIVE_TINY_DATA: usize = 512;

/// Maximum unread `DATA` frame chunks queued per response stream / connection.
const MAX_QUEUED_DATA_CHUNKS_PER_STREAM: usize = 2048;
const MAX_QUEUED_DATA_CHUNKS_PER_CONN: usize = 8192;

/// Maximum `SETTINGS_INITIAL_WINDOW_SIZE` entries accepted within a single `SETTINGS` frame.
const MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME: usize = 4;

/// Maximum consecutive non-productive control frames (PING/SETTINGS/PRIORITY/Unknown) allowed.
const MAX_CONSECUTIVE_CONTROL_FRAMES: usize = 256;

/// Maximum concurrent HTTP/2 connections cached per origin in the pool.
/// Prevents an upstream advertising `SETTINGS_MAX_CONCURRENT_STREAMS = 0`
/// from causing unbounded TCP/TLS dialing.
const MAX_CONNS_PER_POOL_KEY: usize = 32;

/// Maximum poll iterations per driver tick to preserve Tokio cooperative fairness.
const MAX_POLL_ITERS: usize = 32;

/// Maximum time spent attempting to flush a terminal `GOAWAY` frame before closing.
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// Public Configuration & Error Types
// ---------------------------------------------------------------------------

/// Configuration parameters for [`H2Client`] and [`connect_io`].
#[derive(Clone, Copy, Debug)]
pub struct H2ClientConfig {
    pub connect_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub initial_window_size: u32,
    pub conn_window_size: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: usize,
    pub max_continuation_frames: usize,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_timeout: Duration,
}

impl Default for H2ClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            pool_idle_timeout: Duration::from_secs(90),
            initial_window_size: 1_048_576,
            conn_window_size: 4_194_304,
            max_frame_size: 16_384,
            max_header_list_size: 65_536,
            max_continuation_frames: 8,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_timeout: Duration::from_secs(20),
        }
    }
}

/// Errors returned by [`H2Client`] and [`H2Connection`].
#[derive(Debug)]
pub enum H2ClientError {
    InvalidUri(String),
    Connect(io::Error),
    Tls(io::Error),
    AlpnNotH2,
    Protocol(ErrorCode),
    StreamReset(ErrorCode),
    BodyError(BodyError),
    HeaderListTooLarge,
    GoAway(ErrorCode),
    ConnectionClosed,
    Timeout,
}

impl fmt::Display for H2ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(msg) => write!(f, "invalid HTTP/2 URI: {msg}"),
            Self::Connect(e) => write!(f, "HTTP/2 TCP connect error: {e}"),
            Self::Tls(e) => write!(f, "HTTP/2 TLS handshake error: {e}"),
            Self::AlpnNotH2 => f.write_str("TLS server did not negotiate ALPN h2"),
            Self::Protocol(code) => write!(f, "HTTP/2 protocol error: {code}"),
            Self::StreamReset(code) => write!(f, "HTTP/2 stream reset by peer: {code}"),
            Self::BodyError(e) => write!(f, "HTTP/2 request body error: {e}"),
            Self::HeaderListTooLarge => f.write_str("HTTP/2 response header list too large"),
            Self::GoAway(code) => write!(f, "HTTP/2 connection received GOAWAY: {code}"),
            Self::ConnectionClosed => f.write_str("HTTP/2 connection closed"),
            Self::Timeout => f.write_str("HTTP/2 operation timed out"),
        }
    }
}

impl std::error::Error for H2ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) | Self::Tls(e) => Some(e),
            Self::BodyError(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Connection State & Permit Accounting
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum FatalReason {
    Protocol(ErrorCode),
    HeaderListTooLarge,
    GoAway(ErrorCode),
    Timeout,
    Closed,
}

impl FatalReason {
    fn to_client_error(self) -> H2ClientError {
        match self {
            Self::Protocol(code) => H2ClientError::Protocol(code),
            Self::HeaderListTooLarge => H2ClientError::HeaderListTooLarge,
            Self::GoAway(code) => H2ClientError::GoAway(code),
            Self::Timeout => H2ClientError::Timeout,
            Self::Closed => H2ClientError::ConnectionClosed,
        }
    }
}

struct ConnShared {
    closed: AtomicBool,
    draining: AtomicBool,
    active_streams: AtomicUsize,
    max_concurrent_streams: AtomicU32,
    next_stream_id: AtomicU32,
    idle_since: Mutex<Option<Instant>>,
    fatal: Mutex<Option<FatalReason>>,
}

impl ConnShared {
    fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            max_concurrent_streams: AtomicU32::new(u32::MAX),
            next_stream_id: AtomicU32::new(1),
            idle_since: Mutex::new(Some(Instant::now())),
            fatal: Mutex::new(None),
        }
    }

    fn set_fatal(&self, reason: FatalReason) {
        if let Ok(mut guard) = self.fatal.lock()
            && guard.is_none()
        {
            *guard = Some(reason);
        }
    }

    fn fatal_error(&self) -> H2ClientError {
        self.fatal
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(FatalReason::to_client_error)
            .unwrap_or(H2ClientError::ConnectionClosed)
    }

    fn mark_draining(&self, goaway_code: Option<ErrorCode>) {
        self.draining.store(true, Ordering::Release);
        if let Some(code) = goaway_code {
            self.set_fatal(FatalReason::GoAway(code));
        }
    }

    fn mark_closed(&self, reason: FatalReason) {
        self.set_fatal(reason);
        self.draining.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
    }

    fn is_idle_expired(&self, idle_timeout: Duration) -> bool {
        if self.active_streams.load(Ordering::Acquire) > 0 {
            return false;
        }
        self.idle_since
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|since| since.elapsed() >= idle_timeout)
    }

    fn mark_active(&self) {
        if let Ok(mut guard) = self.idle_since.lock() {
            *guard = None;
        }
    }

    fn mark_maybe_idle(&self) {
        if self.active_streams.load(Ordering::Acquire) == 0
            && let Ok(mut guard) = self.idle_since.lock()
            && guard.is_none()
        {
            *guard = Some(Instant::now());
        }
    }
}

/// RAII token tracking one reserved/active stream slot on a connection.
struct StreamPermit {
    shared: Arc<ConnShared>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let prev = self.shared.active_streams.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.shared.mark_maybe_idle();
        }
    }
}
