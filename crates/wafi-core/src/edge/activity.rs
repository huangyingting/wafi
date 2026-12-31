//! What each connection is doing, and closing those that only hold a slot.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wafi_common::sharded::ShardedMap;

use super::{ConnInfo, ConnectionGuard, TlsInfo};

/// A connection stream that releases its limiter slot (and forgets its
/// TLS fingerprint) when closed.
pub struct GuardedStream<S> {
    pub(super) inner: S,
    pub(super) tls: Option<Arc<TlsInfo>>,
    pub(super) _guard: ConnectionGuard,
    pub(super) _fd: crate::bulkhead::FdPermit,
    pub(super) _ja4: Option<crate::security::ja4::Ja4Guard>,
    pub(super) activity: Registration,
}

impl<S: ConnInfo> GuardedStream<S> {
    pub(super) fn alpn(&self) -> Option<&[u8]> {
        self.inner.alpn()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GuardedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let activity = &this.activity.activity;
        // A connection closed by the watcher reads as ended: HTTP/1 and
        // HTTP/2 shut down, a spliced WebSocket stops.
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &result {
            Poll::Pending => {
                activity.waker.register(cx.waker());
                if activity.closed.load(Ordering::SeqCst) {
                    return Poll::Ready(Ok(()));
                }
            }
            Poll::Ready(_) if buf.filled().len() > before => {
                let now = now_ms();
                if activity.last_io.load(Ordering::Relaxed) != now {
                    activity.last_io.store(now, Ordering::Relaxed);
                }
            }
            _ => {}
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuardedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let activity = &this.activity.activity;
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        match &result {
            Poll::Pending => {
                activity.waker.register(cx.waker());
                if activity.closed.load(Ordering::SeqCst) {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
            Poll::Ready(Ok(n)) if *n > 0 => {
                let now = now_ms();
                if activity.last_io.load(Ordering::Relaxed) != now {
                    activity.last_io.store(now, Ordering::Relaxed);
                }
            }
            _ => {}
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let activity = &this.activity.activity;
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        match &result {
            Poll::Pending => {
                activity.waker.register(cx.waker());
                if activity.closed.load(Ordering::SeqCst) {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
            Poll::Ready(Ok(n)) if *n > 0 => {
                let now = now_ms();
                if activity.last_io.load(Ordering::Relaxed) != now {
                    activity.last_io.store(now, Ordering::Relaxed);
                }
            }
            _ => {}
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Milliseconds on a monotonic clock. Uses `CLOCK_MONOTONIC_COARSE` on Linux
/// (~3ns vDSO load, ~4ms resolution — more than enough for second-scale idle
/// and stall timers).
#[inline]
pub(super) fn now_ms() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid out-pointer for `clock_gettime`.
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts);
        }
        (ts.tv_sec as u64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec as u64) / 1_000_000)
            .saturating_add(1)
    }
    #[cfg(not(target_os = "linux"))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
            + 1
    }
}

/// What one connection is doing, for the watcher.
pub struct Activity {
    /// Requests whose responses have not finished.
    pub(super) active: AtomicUsize,
    /// Requests started on the connection.
    pub(super) requests: AtomicU64,
    /// When the last request finished (or the connection opened).
    pub(super) idle_since: AtomicU64,
    /// Last byte read or written.
    last_io: AtomicU64,
    /// Upgraded to a WebSocket: judged by traffic, not by requests.
    pub(super) upgraded: AtomicBool,
    /// Per HTTP/2 stream waiting on client flow control or socket write:
    /// timestamp (ms) when the stall began.
    pub(super) h2_waiting: Mutex<HashMap<u32, u64>>,
    /// The same for the HTTP/1 response (one at a time).
    pub(super) handed: AtomicU64,
    closed: AtomicBool,
    waker: wafi_common::future::AtomicWaker,
    /// The HTTP/2 client's fingerprint: its first SETTINGS and connection
    /// WINDOW_UPDATE (the first fields of Akamai's HTTP/2 fingerprint).
    pub h2_fingerprint: std::sync::OnceLock<Arc<str>>,
}

impl Activity {
    fn new() -> Self {
        let now = now_ms();
        Self {
            active: AtomicUsize::new(0),
            requests: AtomicU64::new(0),
            idle_since: AtomicU64::new(now),
            last_io: AtomicU64::new(now),
            upgraded: AtomicBool::new(false),
            h2_waiting: Mutex::new(HashMap::new()),
            handed: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            waker: wafi_common::future::AtomicWaker::new(),
            h2_fingerprint: std::sync::OnceLock::new(),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.waker.wake();
    }
}

/// Every open connection's activity, by peer address (set at accept time,
/// read by the request middleware).
#[derive(Clone, Default)]
pub struct Connections(Arc<ShardedMap<SocketAddr, Arc<Activity>>>);

impl Connections {
    pub(super) fn register(&self, peer: SocketAddr) -> Registration {
        let activity = Arc::new(Activity::new());
        self.0.insert(peer, activity.clone());
        Registration {
            connections: self.clone(),
            peer,
            activity,
        }
    }

    pub fn get(&self, peer: &SocketAddr) -> Option<Arc<Activity>> {
        self.0.get(peer).map(|a| a.clone())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Connections upgraded to WebSocket and still open: once upgraded, a
    /// connection is relayed by a task of its own, outside its listener's.
    pub(super) fn upgraded(&self) -> usize {
        self.0
            .iter()
            .filter(|e| {
                let a = e.value();
                a.upgraded.load(Ordering::Acquire) && !a.closed.load(Ordering::Acquire)
            })
            .count()
    }

    /// Close every upgraded connection (the end of a drain): it reads as
    /// ended, and its relay stops.
    pub(super) fn close_upgraded(&self) -> usize {
        let mut closed = 0;
        for entry in self.0.iter() {
            let a = entry.value();
            if a.upgraded.load(Ordering::Acquire) && !a.closed.load(Ordering::Acquire) {
                a.close();
                closed += 1;
            }
        }
        closed
    }

    /// Close the connections that only hold a slot; returns how many, by
    /// reason.
    pub(super) fn sweep(&self, limits: &Sweep, load: f64) -> [usize; 3] {
        let now = now_ms();
        // Nearly full: idle connections go first, so new clients get in.
        let idle_limit = if load >= 0.8 {
            limits.idle_ms.min(PRESSURE_IDLE_MS)
        } else {
            limits.idle_ms
        };
        let stalled = |since: u64| since != 0 && now.saturating_sub(since) > limits.send_ms;
        let mut closed = [0; 3];
        for entry in self.0.iter() {
            let a = entry.value();
            if a.closed.load(Ordering::Acquire) {
                continue;
            }
            let reason = if a.upgraded.load(Ordering::Acquire) {
                (now.saturating_sub(a.last_io.load(Ordering::Relaxed)) > limits.websocket_idle_ms)
                    .then_some(2)
            } else if a.active.load(Ordering::Acquire) == 0 {
                (now.saturating_sub(a.idle_since.load(Ordering::Relaxed)) > idle_limit).then_some(0)
            } else if stalled(a.handed.load(Ordering::Relaxed)) {
                Some(1)
            } else {
                a.h2_waiting
                    .lock()
                    .unwrap()
                    .values()
                    .any(|&since| stalled(since))
                    .then_some(1)
            };
            if let Some(reason) = reason {
                a.close();
                closed[reason] += 1;
            }
        }
        closed
    }
}

/// Idle limit while the listener is at 80% of its connection cap or more.
const PRESSURE_IDLE_MS: u64 = 5_000;

pub(super) struct Sweep {
    pub(super) idle_ms: u64,
    pub(super) send_ms: u64,
    pub(super) websocket_idle_ms: u64,
}

/// Removes a connection from [`Connections`] when it closes.
pub(super) struct Registration {
    connections: Connections,
    peer: SocketAddr,
    pub(super) activity: Arc<Activity>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.connections
            .0
            .remove_if(&self.peer, |_, a| Arc::ptr_eq(a, &self.activity));
    }
}

/// The HTTP/2 fingerprint of a request's connection (request extension).
#[derive(Clone, Debug)]
pub struct H2Fingerprint(pub Arc<str>);
