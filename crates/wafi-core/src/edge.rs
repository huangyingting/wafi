//! Public listener: TLS termination (ACME or PEM files) and connection-level
//! protections — global and per-IP connection caps, TLS handshake and header
//! read timeouts, HTTP/2 stream limits, and closing connections that only
//! hold a slot: idle ones (no request in flight; sooner when the listener is
//! nearly full), ones whose client stopped taking a response, and silent
//! WebSockets.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use wafi_common::sharded::ShardedMap;

use crate::App;
use crate::config::{Edge, Tls};

/// Minimal stream acceptor abstraction replacing `axum-server`.
pub trait Accept<I, S> {
    type Stream;
    type Service;
    type Future: Future<Output = io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future;
}

/// Identity acceptor for plain TCP connections.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultAcceptor;

impl<I, S> Accept<I, S> for DefaultAcceptor {
    type Stream = I;
    type Service = S;
    type Future = std::future::Ready<io::Result<(I, S)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        std::future::ready(Ok((stream, service)))
    }
}

/// The TLS side of a connection, for its requests.
#[derive(Debug, Default)]
pub struct TlsInfo {
    /// The name the client asked for (SNI).
    pub server_name: Option<String>,
    /// The handshake asked for a client certificate (a site with
    /// `client_certs`).
    pub asked: bool,
    /// The certificate the client presented, verified.
    pub client_cert: Option<ClientCert>,
}

/// A verified client certificate, leaf first.
#[derive(Debug)]
pub struct ClientCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub subject: String,
}

impl ClientCert {
    fn new(chain: &[CertificateDer<'_>]) -> Option<Self> {
        let leaf = chain.first()?;
        let subject = crate::x509::parse(leaf)
            .map(|c| c.subject().to_string())
            .unwrap_or_default();
        Some(Self {
            chain: chain.iter().map(|c| c.clone().into_owned()).collect(),
            subject,
        })
    }

    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440): DER as byte
    /// sequences (`:base64:`).
    pub fn rfc9440(
        &self,
    ) -> (
        wafi_http_types::HeaderValue,
        Option<wafi_http_types::HeaderValue>,
    ) {
        let item = |c: &CertificateDer| format!(":{}:", wafi_common::base64::encode(c));
        let leaf = wafi_http_types::HeaderValue::from_str(&item(&self.chain[0])).expect("base64");
        let chain = (self.chain.len() > 1).then(|| {
            let list: Vec<String> = self.chain[1..].iter().map(item).collect();
            wafi_http_types::HeaderValue::from_str(&list.join(", ")).expect("base64")
        });
        (leaf, chain)
    }
}

/// Connections that may carry TLS details.
pub trait ConnInfo {
    fn tls_info(&self) -> Option<Arc<TlsInfo>> {
        None
    }
    fn alpn(&self) -> Option<&[u8]> {
        None
    }
}

impl ConnInfo for TcpStream {}

/// A TLS connection, with what the handshake established.
pub struct TlsConn {
    inner: TlsIo,
    info: Arc<TlsInfo>,
}

impl TlsConn {
    /// Whether the kernel does this connection's TLS (`edge.ktls`).
    pub fn is_kernel(&self) -> bool {
        matches!(self.inner, TlsIo::Kernel { .. })
    }
}

/// Who does the connection's TLS: rustls (its unbuffered API, with buffers
/// an idle connection gives back), or the kernel (`edge.ktls`).
// Rustls is the usual case: boxing it would add an allocation to every
// connection to shrink the rare others.
#[allow(clippy::large_enum_variant)]
enum TlsIo {
    Rustls(crate::tls_stream::TlsStream),
    /// rustls's buffered stream: a kTLS handshake the kernel could not take.
    Buffered(Box<tokio_rustls::server::TlsStream<crate::ktls::CorkStream>>),
    Kernel {
        stream: crate::ktls::KtlsStream,
        alpn: Option<Box<[u8]>>,
    },
}

impl ConnInfo for TlsConn {
    fn tls_info(&self) -> Option<Arc<TlsInfo>> {
        Some(self.info.clone())
    }
    fn alpn(&self) -> Option<&[u8]> {
        match &self.inner {
            TlsIo::Rustls(tls) => tls.connection().alpn_protocol(),
            TlsIo::Buffered(tls) => tls.get_ref().1.alpn_protocol(),
            TlsIo::Kernel { alpn, .. } => alpn.as_deref(),
        }
    }
}

/// `$call` on whichever stream does the connection's TLS.
macro_rules! tls_io {
    ($self:expr, $s:ident => $call:expr) => {
        match &mut $self.get_mut().inner {
            TlsIo::Rustls($s) => {
                let $s = Pin::new($s);
                $call
            }
            TlsIo::Buffered($s) => {
                let $s = Pin::new(&mut **$s);
                $call
            }
            TlsIo::Kernel { stream: $s, .. } => {
                let $s = Pin::new($s);
                $call
            }
        }
    };
}

impl AsyncRead for TlsConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        tls_io!(self, s => s.poll_read(cx, buf))
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tls_io!(self, s => s.poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tls_io!(self, s => s.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tls_io!(self, s => s.poll_shutdown(cx))
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        tls_io!(self, s => s.poll_write_vectored(cx, bufs))
    }
    fn is_write_vectored(&self) -> bool {
        match &self.inner {
            TlsIo::Rustls(tls) => tls.is_write_vectored(),
            TlsIo::Buffered(tls) => tls.is_write_vectored(),
            TlsIo::Kernel { stream, .. } => stream.is_write_vectored(),
        }
    }
}

/// Hand a finished handshake to the kernel when it can take it (TLS 1.3, a
/// cipher it knows, the `tls` module present); otherwise the connection
/// stays with rustls, its reads no longer corked.
async fn hand_over(
    mut tls: tokio_rustls::server::TlsStream<crate::ktls::CorkStream>,
) -> io::Result<TlsIo> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncWriteExt;
    let (io, conn) = tls.get_ref();
    let can = crate::ktls::supported(conn)
        && io.at_record_boundary()
        && {
            match crate::ktls::attach(io.get_ref().as_raw_fd()) {
                Ok(()) => true,
                Err(e) => {
                    static WARNED: std::sync::Once = std::sync::Once::new();
                    WARNED.call_once(|| {
                    tracing::warn!(error = %e, "kernel TLS unavailable (modprobe tls); staying with rustls")
                });
                    false
                }
            }
        };
    if !can {
        tls.get_mut().0.uncork();
        return Ok(TlsIo::Buffered(Box::new(tls)));
    }
    let alpn = conn.alpn_protocol().map(Box::<[u8]>::from);
    // The records rustls still holds (session tickets) go out under its
    // keys and sequence numbers first.
    tls.flush().await?;
    let (io, mut conn) = tls.into_inner();
    let mut plaintext = Vec::new();
    if let Err(e) = conn.reader().read_to_end(&mut plaintext)
        && e.kind() != io::ErrorKind::WouldBlock
    {
        return Err(e);
    }
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(|e| io::Error::other(format!("kernel TLS: {e}")))?;
    let stream = crate::ktls::into_kernel(io.into_inner(), secrets, plaintext)?;
    Ok(TlsIo::Kernel { stream, alpn })
}

pub struct ConnectionLimiter {
    max_total: usize,
    max_per_ip: usize,
    total: AtomicUsize,
    per_ip: ShardedMap<IpAddr, usize>,
    /// Trusted proxies carry many clients' connections: no per-IP cap.
    exempt: crate::security::ipset::IpSet,
    rejected: wafi_common::metrics::IntCounter,
}

impl ConnectionLimiter {
    pub fn new(
        max_total: usize,
        max_per_ip: usize,
        exempt: crate::security::ipset::IpSet,
        rejected: wafi_common::metrics::IntCounter,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            total: AtomicUsize::new(0),
            per_ip: ShardedMap::new(),
            exempt,
            rejected,
        })
    }

    /// Share of the connection cap in use.
    pub(crate) fn load(&self) -> f64 {
        self.total.load(Ordering::Relaxed) as f64 / self.max_total.max(1) as f64
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        if self.total.fetch_add(1, Ordering::AcqRel) >= self.max_total {
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
        }
        if self.exempt.contains(ip) {
            return Some(ConnectionGuard {
                limiter: self.clone(),
                ip: None,
            });
        }
        let mut count = self.per_ip.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            drop(count);
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
        }
        *count += 1;
        Some(ConnectionGuard {
            limiter: self.clone(),
            ip: Some(ip),
        })
    }
}

pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    /// None for exempt (trusted proxy) connections.
    ip: Option<IpAddr>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.total.fetch_sub(1, Ordering::AcqRel);
        if let Some(ip) = &self.ip {
            self.limiter.per_ip.remove_if_mut(ip, |_, count| {
                *count -= 1;
                *count == 0
            });
        }
    }
}

/// A connection stream that releases its limiter slot (and forgets its
/// TLS fingerprint) when closed.
pub struct GuardedStream<S> {
    inner: S,
    tls: Option<Arc<TlsInfo>>,
    _guard: ConnectionGuard,
    _fd: crate::bulkhead::FdPermit,
    _ja4: Option<crate::security::ja4::Ja4Guard>,
    activity: Registration,
}

impl<S: ConnInfo> GuardedStream<S> {
    fn alpn(&self) -> Option<&[u8]> {
        self.inner.alpn()
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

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
fn now_ms() -> u64 {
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
    active: AtomicUsize,
    /// Requests started on the connection.
    requests: AtomicU64,
    /// When the last request finished (or the connection opened).
    idle_since: AtomicU64,
    /// Last byte read or written.
    last_io: AtomicU64,
    /// Upgraded to a WebSocket: judged by traffic, not by requests.
    upgraded: AtomicBool,
    /// Per HTTP/2 stream waiting on client flow control or socket write:
    /// timestamp (ms) when the stall began.
    h2_waiting: Mutex<HashMap<u32, u64>>,
    /// The same for the HTTP/1 response (one at a time).
    handed: AtomicU64,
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
    fn register(&self, peer: SocketAddr) -> Registration {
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
    fn upgraded(&self) -> usize {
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
    fn close_upgraded(&self) -> usize {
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
    fn sweep(&self, limits: &Sweep, load: f64) -> [usize; 3] {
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

struct Sweep {
    idle_ms: u64,
    send_ms: u64,
    websocket_idle_ms: u64,
}

/// Removes a connection from [`Connections`] when it closes.
struct Registration {
    connections: Connections,
    peer: SocketAddr,
    activity: Arc<Activity>,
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

/// Whether a TLS client fingerprint (from an address) is refused.
type RefuseJa4 = Arc<dyn Fn(&str, IpAddr) -> bool + Send + Sync>;

/// Admission control and handshake timeout around an inner (TLS) acceptor.
#[derive(Clone)]
pub struct EdgeAcceptor<A> {
    inner: A,
    limiter: Arc<ConnectionLimiter>,
    fd_budget: Arc<crate::bulkhead::FdBudget>,
    fd_rejected: wafi_common::metrics::IntCounter,
    handshake_timeout: Duration,
    /// TLS listeners record each connection's JA4 fingerprint here.
    ja4: Option<crate::security::ja4::Ja4Registry>,
    connections: Connections,
    /// Peers refused before the TLS handshake (banned addresses).
    refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    /// TLS client fingerprints refused before the handshake (`ja4_deny`,
    /// JA4 bans).
    refuse_ja4: RefuseJa4,
}

impl<A, S> Accept<TcpStream, S> for EdgeAcceptor<A>
where
    A: Accept<TcpStream, S> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + ConnInfo,
    S: Send + 'static,
{
    type Stream = GuardedStream<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let limiter = self.limiter.clone();
        let fd_budget = self.fd_budget.clone();
        let fd_rejected = self.fd_rejected.clone();
        let inner = self.inner.clone();
        let handshake_timeout = self.handshake_timeout;
        let ja4 = self.ja4.clone();
        let connections = self.connections.clone();
        let refuse = self.refuse.clone();
        let refuse_ja4 = self.refuse_ja4.clone();
        Box::pin(async move {
            let peer = stream.peer_addr()?;
            // A banned client gets nothing, not even a TLS handshake (an
            // ECDSA signature per connection is what a handshake flood
            // costs the gateway).
            if refuse(peer.ip().to_canonical()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "banned"));
            }
            let Some(fd_permit) = fd_budget.try_acquire(1) else {
                fd_rejected.inc();
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "file descriptor budget reached",
                ));
            };
            let guard = limiter
                .try_acquire(crate::security::ipset::client_key(peer.ip()))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "connection limit reached")
                })?;
            crate::upstream_pool::configure_tcp_socket(
                &stream,
                crate::upstream_pool::PoolPolicy::default(),
            );
            let handshake = async {
                // Fingerprint the ClientHello before the TLS library reads it.
                let fingerprint = match &ja4 {
                    Some(registry) => match crate::security::ja4::peek_strict(&stream).await {
                        // A refused client gets no ServerHello (and costs no
                        // signature).
                        Ok(Some(fp)) if refuse_ja4(&fp, peer.ip().to_canonical()) => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "JA4 fingerprint refused",
                            ));
                        }
                        Ok(Some(fp)) => Some(registry.insert(peer, fp)),
                        Ok(None) => None,
                        Err(reason) => {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                        }
                    },
                    None => None,
                };
                let (stream, service) = inner.accept(stream, service).await?;
                Ok::<_, io::Error>((stream, service, fingerprint))
            };
            let (stream, service, fingerprint) = tokio::time::timeout(handshake_timeout, handshake)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                })??;
            Ok((
                GuardedStream {
                    tls: stream.tls_info(),
                    inner: stream,
                    _guard: guard,
                    _fd: fd_permit,
                    _ja4: fingerprint,
                    activity: connections.register(peer),
                },
                service,
            ))
        })
    }
}

/// The limits every HTTP version enforces (`wafi_http::limits`), from the
/// edge configuration, in one place: HTTP/1.1, HTTP/2 and HTTP/3 take their
/// numbers from here. `loaded` (the listener nearly full) shortens the idle
/// waits, as HTTP/3 reads its limits per request.
pub(crate) fn edge_limits(edge: &Edge, loaded: bool) -> wafi_http::limits::Limits {
    let idle_ms = edge.idle_timeout_ms;
    wafi_http::limits::Limits {
        max_field_section_size: edge.max_header_bytes.max(8192),
        max_fields: 100,
        max_concurrent_streams: edge.http2_max_concurrent_streams,
        header_read_timeout: Duration::from_millis(edge.header_read_timeout_ms),
        idle_timeout: Duration::from_millis(if loaded { idle_ms.min(5_000) } else { idle_ms }),
        body_read_idle: Duration::from_millis(if loaded {
            idle_ms.clamp(1_000, 5_000)
        } else {
            idle_ms.max(1_000)
        }),
        body_read_total: Duration::from_millis(edge.body_read_timeout_ms.max(1_000)),
        send_timeout: Duration::from_millis(edge.send_timeout_ms.max(1_000)),
    }
}

/// `drain`: how long streams in flight may go on once the listener stops
/// (`[timeouts] shutdown_drain_ms`); a connection without any closes after
/// the GOAWAY round trip (at most a second).
fn h2_server_config(edge: &Edge, drain: Duration) -> wafi_http::server::h2::H2ServerConfig {
    wafi_http::server::h2::H2ServerConfig {
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_timeout: Duration::from_secs(20),
        drain_grace: drain,
        ..wafi_http::server::h2::H2ServerConfig::from_limits(&edge_limits(edge, false))
    }
}

/// When draining: how long a connection waiting for a request (idle
/// keep-alive, or just accepted) may still send one, answered with
/// `Connection: close`, before it is closed (the bound if shorter).
/// Closing it at once races with a request the client is sending at that
/// moment: a reload under load lost requests so. Envoy and HAProxy give
/// such connections a grace too; nginx closes them at once and leaves the
/// retry to the client.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// [`DRAIN_GRACE`], within `[timeouts] shutdown_drain_ms`.
fn drain_grace(timeouts: &crate::config::Timeouts) -> Duration {
    DRAIN_GRACE.min(timeouts.shutdown_drain())
}

fn h1_server_config(edge: &Edge, drain_grace: Duration) -> wafi_http::server::h1::ServerConfig {
    wafi_http::server::h1::ServerConfig {
        // `Connections::sweep` already enforces idle timeouts >= 2s every 1s
        // without arming a Tokio timer-wheel entry on every keep-alive request.
        // Keep the per-read timer only for sub-2s timeouts (typically tests).
        idle_timeout: (edge.idle_timeout_ms < 2000)
            .then(|| Duration::from_millis(edge.idle_timeout_ms)),
        drain_grace,
        ..wafi_http::server::h1::ServerConfig::from_limits(&edge_limits(edge, false))
    }
}

/// The counters connection code updates: HTTP/2 floods, and requests the
/// HTTP servers refused, by kind (`rejected_total{reason="http_<kind>"}`,
/// the same kinds for HTTP/1.1, /2 and /3).
#[derive(Clone)]
pub(crate) struct EdgeCounters {
    flooded: wafi_common::metrics::IntCounter,
    refused: Arc<[(&'static str, wafi_common::metrics::IntCounter)]>,
}

impl EdgeCounters {
    pub(crate) fn new(metrics: &crate::metrics::Metrics) -> Self {
        use wafi_http::error::{Kind, Limit};
        let kinds = [
            Kind::Malformed,
            Kind::LimitExceeded(Limit::Target),
            Kind::LimitExceeded(Limit::FieldSection),
            Kind::LimitExceeded(Limit::FieldCount),
            Kind::LimitExceeded(Limit::Body),
            Kind::LimitExceeded(Limit::Streams),
            Kind::LimitExceeded(Limit::Frame),
            Kind::Timeout,
            Kind::ProtocolViolation,
            Kind::Flood,
            Kind::Unsupported,
        ];
        Self {
            flooded: metrics.connections_closed.with_label_values(&["h2_flood"]),
            refused: kinds
                .iter()
                .map(|kind| {
                    let reason = format!("http_{}", kind.as_str().replace(':', "_"));
                    (
                        kind.as_str(),
                        metrics.rejected.with_label_values(&[&reason]),
                    )
                })
                .collect(),
        }
    }

    /// Count a request refused for `kind`.
    pub(crate) fn refused(&self, kind: wafi_http::error::Kind) {
        let name = kind.as_str();
        if let Some((_, counter)) = self.refused.iter().find(|(n, _)| *n == name) {
            counter.inc();
        }
    }
}

/// Hooks connecting `wafi_http::server::h1` directly to [`Activity`] without
/// any per-request `Tracked` wrapper box.
struct EdgeH1Hooks {
    activity: Arc<Activity>,
    counters: EdgeCounters,
}

impl wafi_http::server::h1::ServerHooks for EdgeH1Hooks {
    fn on_refused(&self, kind: wafi_http::error::Kind) {
        tracing::debug!(
            kind = kind.as_str(),
            version = "HTTP/1.1",
            "request refused"
        );
        self.counters.refused(kind);
    }

    #[inline]
    fn on_request_start(&self) {
        self.activity.active.fetch_add(1, Ordering::AcqRel);
        self.activity.requests.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn on_request_end(&self) {
        self.activity.handed.store(0, Ordering::Relaxed);
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn on_write_start(&self) {
        self.activity.handed.store(now_ms(), Ordering::Relaxed);
    }

    #[inline]
    fn on_write_end(&self) {
        self.activity.handed.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn on_upgrade(&self) {
        self.activity.upgraded.store(true, Ordering::Release);
        self.activity.handed.store(0, Ordering::Relaxed);
    }
}

/// Hooks connecting `wafi_http::server::h2` directly to [`Activity`] and
/// HTTP/2 flood metrics.
struct EdgeH2Hooks {
    activity: Arc<Activity>,
    counters: EdgeCounters,
}

impl wafi_http::server::h2::H2ServerHooks for EdgeH2Hooks {
    fn on_refused(&self, kind: wafi_http::error::Kind) {
        tracing::debug!(kind = kind.as_str(), version = "HTTP/2", "request refused");
        self.counters.refused(kind);
    }

    #[inline]
    fn on_stream_start(&self) {
        self.activity.active.fetch_add(1, Ordering::AcqRel);
        self.activity.requests.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn on_stream_end(&self) {
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn on_stream_waiting(&self, stream_id: u32, waiting: bool) {
        let mut map = self.activity.h2_waiting.lock().unwrap();
        if waiting {
            map.insert(stream_id, now_ms());
        } else {
            map.remove(&stream_id);
        }
    }

    #[inline]
    fn on_h2_flood(&self) {
        self.counters.flooded.inc();
    }

    #[inline]
    fn on_h2_fingerprint(&self, fingerprint: &str) {
        let _ = self.activity.h2_fingerprint.set(Arc::from(fingerprint));
    }
}

/// The public listeners' crypto: aws-lc-rs, key exchange limited to
/// X25519MLKEM768 (post-quantum), X25519 and P-256.
///
/// rustls ranks P-384 above X25519 and picks by rank, not by the key shares
/// a client sent; most clients send an X25519 share but list P-384 too
/// (OpenSSL, curl, Python, many SDKs), and each got a HelloRetryRequest: a
/// round trip more and the costliest curve, for every connection. Without
/// P-384 and P-521, the X25519 share is used at once; P-256 is mandatory
/// for TLS 1.3 clients (RFC 8446 §9.1), so nobody is left out.
pub fn server_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    // The same suites, AES-128-GCM ahead of AES-256-GCM in each family: the
    // order matters only when the server chooses (`edge.tls_prefer_aes128`).
    {
        use rustls::CipherSuite as S;
        let aes128 = |s: &rustls::SupportedCipherSuite| {
            matches!(
                s.suite(),
                S::TLS13_AES_128_GCM_SHA256
                    | S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    | S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            )
        };
        // Stable: within the AES-128 suites and within the others, the
        // provider's own order stays.
        provider.cipher_suites.sort_by_key(|s| !aes128(s));
    }
    Arc::new(provider)
}

/// Lifetime for cached TLS 1.2 session IDs, matching rustls `Ticketer`'s
/// 12-hour ticket rotation window so session IDs cannot live indefinitely.
const TLS12_SESSION_CACHE_TTL_SECS: u64 = 12 * 3600;

/// Wraps `ServerSessionMemoryCache` with a monotonic TTL so TLS 1.2 session
/// IDs expire instead of persisting for the lifetime of the server process.
#[derive(Debug)]
struct ExpiringSessionCache {
    inner: Arc<rustls::server::ServerSessionMemoryCache>,
    epoch: std::time::Instant,
    ttl_secs: u64,
}

impl ExpiringSessionCache {
    fn new(size: usize, ttl_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: rustls::server::ServerSessionMemoryCache::new(size),
            epoch: std::time::Instant::now(),
            ttl_secs,
        })
    }

    fn unwrap_if_fresh(&self, mut value: Vec<u8>) -> Option<Vec<u8>> {
        if value.len() < 8 {
            return None;
        }
        let split = value.len() - 8;
        let ts = u64::from_le_bytes(value[split..].try_into().ok()?);
        if self.epoch.elapsed().as_secs().saturating_sub(ts) >= self.ttl_secs {
            return None;
        }
        value.truncate(split);
        Some(value)
    }
}

impl rustls::server::StoresServerSessions for ExpiringSessionCache {
    fn put(&self, key: Vec<u8>, mut value: Vec<u8>) -> bool {
        let now = self.epoch.elapsed().as_secs();
        value.extend_from_slice(&now.to_le_bytes());
        self.inner.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let raw = self.inner.get(key)?;
        match self.unwrap_if_fresh(raw) {
            Some(v) => Some(v),
            None => {
                let _ = self.inner.take(key);
                None
            }
        }
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.unwrap_if_fresh(self.inner.take(key)?)
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

fn rustls_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    clients: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    edge: &crate::config::Edge,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let has_client_auth = clients.is_some();
    let provider = server_provider();
    // Safe defaults: TLS 1.2 and 1.3 with AEAD suites only.
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?;
    let builder = match clients {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(resolver);
    // `acme-tls/1` is only ever negotiated by ACME validation servers
    // (TLS-ALPN-01); ordinary clients offer h2/http1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];
    // Never allow session resumption on mTLS configs: rustls restores
    // `peer_certificates` from the resumed session without re-running
    // `ClientCertVerifier` or checking `not_after`, and re-mints tickets on
    // every resumed handshake, letting an expired or revoked client
    // certificate stay authorized indefinitely.
    if has_client_auth {
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    } else {
        // Session resumption: without it a returning client paid for a full
        // handshake (rustls's default keeps 256 sessions; at 512 returning
        // clients 11.8% resumed, against nginx's 99%). Tickets keep no state;
        // the bounded-TTL cache serves TLS 1.2. No early data (0-RTT can be replayed).
        if edge.tls_session_tickets {
            config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
            config.send_tls13_tickets = edge.tls_tickets_per_connection;
        }
        config.session_storage = if edge.tls_session_cache > 0 {
            ExpiringSessionCache::new(edge.tls_session_cache, TLS12_SESSION_CACHE_TTL_SECS)
        } else {
            Arc::new(rustls::server::NoServerSessionStorage {})
        };
    }
    // Server order (AES-128-GCM first, from `server_provider`) instead of
    // the client's; TlsAcceptor keeps the client's order for a client that
    // puts ChaCha20 first (`client_order`).
    config.ignore_client_order = edge.tls_prefer_aes128;
    Ok(Arc::new(config))
}

/// Whether the client's first cipher suite is ChaCha20-Poly1305: a device
/// without AES instructions, whose own order the server keeps
/// (`edge.tls_prefer_aes128`).
fn prefers_chacha(hello: &rustls::server::ClientHello<'_>) -> bool {
    use rustls::CipherSuite as S;
    matches!(
        hello.cipher_suites().first(),
        Some(
            S::TLS13_CHACHA20_POLY1305_SHA256
                | S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
    )
}

/// The config a handshake goes on with: `config`, or for a client that
/// puts ChaCha20 first, `config` choosing in the client's order.
fn suite_order_for(
    config: Arc<rustls::ServerConfig>,
    chacha_first: bool,
) -> Arc<rustls::ServerConfig> {
    if !config.ignore_client_order || !chacha_first {
        return config;
    }
    let mut config = (*config).clone();
    config.ignore_client_order = false;
    Arc::new(config)
}

/// Plain-HTTP listener that redirects every request to HTTPS, and answers
/// HTTP-01 challenges.
pub async fn serve_redirect(
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    serve_redirect_inner(listener, https_port, acme, None, stop).await
}

/// Plain-HTTP redirect listener enforcing the gateway's [`Edge`] connection
/// limits, IP ban list, and idle/header timeouts.
pub async fn serve_redirect_with_app(
    app: Arc<App>,
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    serve_redirect_inner(listener, https_port, acme, Some(app), stop).await
}

async fn serve_redirect_inner(
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    app: Option<Arc<App>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    use bytes::Bytes;
    use wafi_http_types::body::util::Full;
    use wafi_http_types::{Response, StatusCode, header};

    let listener = tokio::net::TcpListener::from_std(listener)?;
    tracing::info!(listen = %listener.local_addr()?, "redirecting HTTP to HTTPS");
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    let (cfg, limiter) = match &app {
        Some(app) => {
            let edge = &app.config.edge;
            let limiter = ConnectionLimiter::new(
                edge.max_connections,
                edge.max_connections_per_ip,
                crate::security::ipset::IpSet::parse(
                    edge.trusted_proxies.iter().map(String::as_str),
                )?,
                app.metrics.connections_rejected.clone(),
            );
            let mut cfg = h1_server_config(edge, drain_grace(&app.config.timeouts));
            // Redirect listener uses NoopHooks without Connections::sweep, so
            // it must enforce an explicit per-connection idle timeout.
            cfg.idle_timeout = Some(Duration::from_millis(edge.idle_timeout_ms.max(1000)));
            (cfg, limiter)
        }
        None => {
            let edge = Edge::default();
            let rejected = wafi_common::metrics::IntCounter::new(
                "wafi_redirect_connections_rejected_total",
                "Rejected plain-HTTP redirect connections",
            )?;
            let limiter = ConnectionLimiter::new(
                edge.max_connections,
                edge.max_connections_per_ip,
                crate::security::ipset::IpSet::default(),
                rejected,
            );
            let mut cfg = h1_server_config(&edge, DRAIN_GRACE);
            cfg.idle_timeout = Some(Duration::from_millis(edge.idle_timeout_ms.max(1000)));
            (cfg, limiter)
        }
    };
    tokio::pin!(stop);

    loop {
        tokio::select! {
            _ = &mut stop => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((tcp, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let ip = peer.ip().to_canonical();
                if let Some(app) = &app
                    && !app.security.client_ip.is_trusted(ip)
                    && app.security.state.banned(ip).is_some()
                {
                    app.metrics
                        .connections_closed
                        .with_label_values(&["banned"])
                        .inc();
                    drop(tcp);
                    continue;
                }
                let fd_permit = if let Some(app) = &app {
                    match app.fd_budget.try_acquire(1) {
                        Some(p) => Some(p),
                        None => {
                            app.metrics
                                .fd_rejected
                                .with_label_values(&["http_redirect"])
                                .inc();
                            drop(tcp);
                            continue;
                        }
                    }
                } else {
                    None
                };
                let Some(permit) = limiter.try_acquire(ip) else {
                    drop(tcp);
                    continue;
                };
                crate::upstream_pool::configure_tcp_socket(
                    &tcp,
                    crate::upstream_pool::PoolPolicy::default(),
                );
                let acme = acme.clone();
                let drain = drain_rx.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _fd_permit = fd_permit;
                    let _ = wafi_http::server::h1::serve(
                        tcp,
                        wafi_http::buf::ConnBuf::new(),
                        cfg,
                        drain,
                        wafi_http::server::h1::NoopHooks,
                        move |req| {
                            let acme = acme.clone();
                            async move {
                                if let (Some(acme), Some(token)) =
                                    (&acme, crate::acme::http01_token(req.uri().path()))
                                    && let Some(answer) = acme.http01(token)
                                {
                                    return Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/plain")
                                        .body(Full::new(Bytes::from(answer)))
                                        .unwrap();
                                }
                                let host = req
                                    .headers()
                                    .get(header::HOST)
                                    .and_then(|h| h.to_str().ok())
                                    .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name).to_string());
                                let Some(host) = host.filter(|h| {
                                    !h.is_empty()
                                        && h.chars()
                                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                                }) else {
                                    return Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .header(header::CONNECTION, "close")
                                        .body(Full::new(Bytes::from_static(b"missing or invalid Host")))
                                        .unwrap();
                                };
                                let port = if https_port == 443 {
                                    String::new()
                                } else {
                                    format!(":{https_port}")
                                };
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map(|p| p.as_str())
                                    .filter(|p| {
                                        p.starts_with('/')
                                            && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
                                    })
                                    .unwrap_or("/");
                                Response::builder()
                                    .status(StatusCode::PERMANENT_REDIRECT)
                                    .header(header::LOCATION, format!("https://{host}{port}{path}"))
                                    .header(header::CONNECTION, "close")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            }
                        },
                    )
                    .await;
                });
            }
        }
    }
    drop(listener);
    let _ = drain_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

/// Serves one certificate for every connection.
#[derive(Debug)]
struct FixedCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCert {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn file_resolver(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<Arc<dyn rustls::server::ResolvesServerCert>> {
    let certs = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("reading {}", cert_file.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_file)
        .with_context(|| format!("reading {}", key_file.display()))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
    Ok(Arc::new(FixedCert(Arc::new(certified))))
}

/// Validate a certificate/key pair (used by `wafi-gateway check`).
pub fn check_certificate_files(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<()> {
    file_resolver(cert_file, key_file).map(|_| ())
}

/// The public listeners' TLS: the rustls configuration and, with ACME, the
/// certificate manager (on-demand certificates, HTTP-01 answers).
#[derive(Clone)]
pub struct TlsSetup {
    pub config: Arc<rustls::ServerConfig>,
    pub acme: Option<Arc<crate::acme::Acme>>,
    /// For the names of sites with `client_certs`: a configuration that
    /// asks for (and verifies) client certificates.
    pub client_auth: Option<ClientAuthSetup>,
}

#[derive(Clone)]
pub struct ClientAuthSetup {
    pub config: Arc<rustls::ServerConfig>,
    /// Names whose handshake asks for a certificate.
    hosts: std::collections::HashSet<String>,
    /// Every site name (others go to the default site).
    known: std::collections::HashSet<String>,
    /// The default site asks for one.
    default: bool,
}

impl ClientAuthSetup {
    fn asks(&self, name: Option<&str>) -> bool {
        match name {
            Some(name) if self.known.contains(name) => self.hosts.contains(name),
            _ => self.default,
        }
    }
}

/// Client certificates must chain to `[client_certs]` CAs (and not be
/// revoked); clients without one are let through the handshake, and sites
/// decide (`required` or `optional`), as nginx's `ssl_verify_client`.
fn client_verifier(
    certs: &crate::config::ClientCerts,
) -> anyhow::Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&certs.ca_file)
        .with_context(|| format!("client_certs: {}", certs.ca_file.display()))?
    {
        roots.add(cert?)?;
    }
    anyhow::ensure!(
        !roots.is_empty(),
        "client_certs: no CA in {}",
        certs.ca_file.display()
    );
    let mut crls = Vec::new();
    for file in &certs.crl_files {
        for crl in rustls::pki_types::CertificateRevocationListDer::pem_file_iter(file)
            .with_context(|| format!("client_certs: {}", file.display()))?
        {
            crls.push(crl?);
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .with_crls(crls)
            .allow_unauthenticated()
            .build()?,
    )
}

fn client_auth(
    app: &App,
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Option<ClientAuthSetup>> {
    let Some(certs) = &app.config.client_certs else {
        return Ok(None);
    };
    let sites = &app.config.sites;
    Ok(Some(ClientAuthSetup {
        config: rustls_config(resolver, Some(client_verifier(certs)?), &app.config.edge)?,
        hosts: sites
            .iter()
            .filter(|s| s.client_certs.is_some())
            .flat_map(|s| s.hosts.iter().cloned())
            .collect(),
        known: sites.iter().flat_map(|s| s.hosts.iter().cloned()).collect(),
        default: sites
            .iter()
            .any(|s| s.hosts.is_empty() && s.client_certs.is_some()),
    }))
}

/// The TLS of the public listeners (certificate files or ACME, whose
/// issuance and renewal start here), or None for plain HTTP. Built once:
/// HTTP/3 uses it too.
pub fn tls_config(app: &App) -> anyhow::Result<Option<TlsSetup>> {
    Ok(match &app.config.tls {
        None => None,
        Some(Tls::Files {
            cert_file,
            key_file,
        }) => {
            tracing::info!(cert = %cert_file.display(), "TLS with certificate files");
            let resolver = file_resolver(cert_file, key_file)?;
            Some(TlsSetup {
                config: rustls_config(resolver.clone(), None, &app.config.edge)?,
                acme: None,
                client_auth: client_auth(app, resolver)?,
            })
        }
        Some(
            tls @ Tls::Acme {
                domains, on_demand, ..
            },
        ) => {
            let groups = crate::acme::domain_groups(&app.config, domains);
            anyhow::ensure!(
                !groups.is_empty() || on_demand.is_some(),
                "ACME needs [tls] domains, sites with hosts, or on_demand"
            );
            let acme = crate::acme::Acme::new(tls, groups, app.client.clone(), app.imds.clone())?;
            acme.spawn();
            tracing::info!("TLS with automatic certificates");
            Some(TlsSetup {
                config: rustls_config(acme.clone(), None, &app.config.edge)?,
                client_auth: client_auth(app, acme.clone())?,
                acme: Some(acme),
            })
        }
    })
}

/// TLS handshakes that read the ClientHello first: a name without a
/// certificate gets one on demand (when ACME allows it) before the
/// handshake goes on.
#[derive(Clone)]
pub struct TlsAcceptor {
    config: Arc<rustls::ServerConfig>,
    acme: Option<Arc<crate::acme::Acme>>,
    client_auth: Option<ClientAuthSetup>,
    /// How long a handshake waits for an on-demand certificate; issuance
    /// goes on after that, for the client's next attempt.
    wait: Duration,
    /// Hand finished TLS 1.3 handshakes to the kernel (`edge.ktls`).
    ktls: bool,
}

/// `config` with its traffic secrets extractable, for kernel TLS.
fn with_secret_extraction(config: &Arc<rustls::ServerConfig>) -> Arc<rustls::ServerConfig> {
    let mut config = (**config).clone();
    config.enable_secret_extraction = true;
    Arc::new(config)
}

/// What the handshake's configuration depends on in a ClientHello.
struct HelloFacts {
    /// The server name, lowercase (as rustls keeps it).
    name: Option<String>,
    /// An ACME validation server's (TLS-ALPN-01).
    acme_validation: bool,
    chacha_first: bool,
}

impl HelloFacts {
    fn of(hello: &rustls::server::ClientHello<'_>) -> Self {
        Self {
            name: hello.server_name().map(str::to_ascii_lowercase),
            acme_validation: hello
                .alpn()
                .is_some_and(|mut protocols| protocols.any(|p| p == crate::acme::ACME_TLS_ALPN)),
            chacha_first: prefers_chacha(hello),
        }
    }
}

impl TlsAcceptor {
    /// The configuration for a ClientHello, and whether it asks for a
    /// client certificate. A name without a certificate gets one on demand
    /// (when ACME allows it) first.
    async fn config_for(&self, hello: &HelloFacts) -> (Arc<rustls::ServerConfig>, bool) {
        if let Some(acme) = self.acme.as_ref().filter(|a| a.on_demand())
            && let (Some(name), false) = (&hello.name, hello.acme_validation)
            && acme.lookup(name).is_none()
        {
            let (acme, name) = (acme.clone(), name.clone());
            let task = tokio::spawn(async move { acme.ensure(&name).await });
            let _ = tokio::time::timeout(self.wait, task).await;
        }
        // Sites with client certificates get a handshake that asks for
        // one; the others are spared the browser's certificate prompt.
        let (config, asked) = match &self.client_auth {
            Some(auth) if auth.asks(hello.name.as_deref()) => (auth.config.clone(), true),
            _ => (self.config.clone(), false),
        };
        (suite_order_for(config, hello.chacha_first), asked)
    }

    /// The handshake on rustls's unbuffered API (`tls_stream`).
    async fn handshake(&self, mut stream: TcpStream) -> io::Result<(TlsIo, TlsInfo)> {
        let (accepted, received) = crate::tls_stream::read_client_hello(&mut stream).await?;
        let hello = HelloFacts::of(&accepted.client_hello());
        drop(accepted);
        let (config, asked) = self.config_for(&hello).await;
        let mut tls = crate::tls_stream::TlsStream::new(stream, config, received)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        tls.handshake().await?;
        let info = TlsInfo {
            server_name: hello.name,
            asked,
            client_cert: tls
                .connection()
                .peer_certificates()
                .and_then(ClientCert::new),
        };
        Ok((TlsIo::Rustls(tls), info))
    }

    /// The handshake on rustls's buffered stream, for the kernel to take
    /// over (`edge.ktls`).
    async fn kernel_handshake(&self, stream: TcpStream) -> io::Result<(TlsIo, TlsInfo)> {
        // The handshake reads one record at a time (nothing of the first
        // request is read before the hand-over).
        let stream = crate::ktls::CorkStream::new(stream, true);
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await?;
        let hello = HelloFacts::of(&start.client_hello());
        let (config, asked) = self.config_for(&hello).await;
        let tls = start.into_stream(config).await?;
        let connection = tls.get_ref().1;
        let info = TlsInfo {
            server_name: connection.server_name().map(str::to_string),
            asked,
            client_cert: connection.peer_certificates().and_then(ClientCert::new),
        };
        Ok((hand_over(tls).await?, info))
    }
}

impl<S: Send + 'static> Accept<TcpStream, S> for TlsAcceptor {
    type Stream = TlsConn;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let acceptor = self.clone();
        Box::pin(async move {
            let (inner, info) = if acceptor.ktls {
                acceptor.kernel_handshake(stream).await?
            } else {
                acceptor.handshake(stream).await?
            };
            Ok((
                TlsConn {
                    inner,
                    info: Arc::new(info),
                },
                service,
            ))
        })
    }
}

/// Serve the public service on `listener` until `stop` turns true, then
/// drain: no new connections; a client that has sent nothing is closed at
/// once; a connection waiting for a request (idle keep-alive, a handshake
/// under way, just accepted) may still send one within [`DRAIN_GRACE`],
/// answered with `Connection: close`; requests and streams in flight get
/// `[timeouts] shutdown_drain_ms` (30 s) to finish, then their connections
/// are closed.
pub async fn serve_public(
    app: Arc<App>,
    service: impl Into<crate::PublicService>,
    listener: std::net::TcpListener,
    tls: Option<TlsSetup>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_public_group(app, service, vec![listener], tls, stop).await
}

/// [`serve_public`] on a group of sockets bound to the same address
/// ([`crate::handoff::listener_group`]): with per-core runtimes each core
/// accepts from a socket of its own.
pub async fn serve_public_group(
    app: Arc<App>,
    service: impl Into<crate::PublicService>,
    listeners: Vec<std::net::TcpListener>,
    tls: Option<TlsSetup>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    anyhow::ensure!(!listeners.is_empty(), "no listening socket");
    let service = service.into();
    let edge = app.config.edge.clone();
    let limiter = ConnectionLimiter::new(
        edge.max_connections,
        edge.max_connections_per_ip,
        crate::security::ipset::IpSet::parse(edge.trusted_proxies.iter().map(String::as_str))?,
        app.metrics.connections_rejected.clone(),
    );
    let handshake_timeout = Duration::from_millis(edge.tls_handshake_timeout_ms);
    let refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync> = {
        let app = app.clone();
        let banned = app
            .metrics
            .connections_closed
            .with_label_values(&["banned"]);
        Arc::new(move |ip| {
            // Behind a trusted proxy the client is only known from headers.
            let refused =
                !app.security.client_ip.is_trusted(ip) && app.security.state.banned(ip).is_some();
            if refused {
                banned.inc();
            }
            refused
        })
    };
    {
        let (connections, limiter) = (app.connections.clone(), limiter.clone());
        let closed_metric = app.metrics.connections_closed.clone();
        let limits = Sweep {
            idle_ms: edge.idle_timeout_ms,
            send_ms: edge.send_timeout_ms,
            websocket_idle_ms: edge.websocket_idle_timeout_ms,
        };
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let load =
                    limiter.total.load(Ordering::Relaxed) as f64 / limiter.max_total.max(1) as f64;
                let closed = connections.sweep(&limits, load);
                for (reason, n) in ["idle", "send_stall", "websocket_idle"].iter().zip(closed) {
                    if n > 0 {
                        closed_metric.with_label_values(&[reason]).inc_by(n as u64);
                    }
                }
            }
        });
    }
    let refuse_ja4: RefuseJa4 = {
        let security = app.security.clone();
        Arc::new(move |ja4, ip| security.refuse_ja4(ja4, ip))
    };
    let h2 = h2_server_config(&edge, app.config.timeouts.shutdown_drain());
    let h1 = h1_server_config(&edge, drain_grace(&app.config.timeouts));
    let listen = listeners[0].local_addr()?;
    let counters = EdgeCounters::new(&app.metrics);
    macro_rules! edge_acceptor {
        ($inner:expr, $ja4:expr) => {
            EdgeAcceptor {
                inner: $inner,
                limiter,
                fd_budget: app.fd_budget.clone(),
                fd_rejected: app.metrics.fd_rejected.with_label_values(&["public"]),
                handshake_timeout,
                ja4: $ja4,
                connections: app.connections.clone(),
                refuse,
                refuse_ja4,
            }
        };
    }
    let header_timeout = Duration::from_millis(edge.header_read_timeout_ms);
    match tls {
        None => {
            tracing::warn!(%listen, "serving plain HTTP; configure [tls] for production");
            let acceptor = edge_acceptor!(DefaultAcceptor, None);
            accept_loops(
                app,
                service.clone(),
                listeners,
                acceptor,
                h1,
                h2,
                counters,
                header_timeout,
                stop,
            )
            .await
        }
        Some(tls) => {
            tracing::info!(%listen, "serving HTTPS");
            let acceptor = edge_acceptor!(
                TlsAcceptor {
                    config: if edge.ktls {
                        with_secret_extraction(&tls.config)
                    } else {
                        tls.config
                    },
                    acme: tls.acme,
                    client_auth: tls.client_auth.map(|mut auth| {
                        if edge.ktls {
                            auth.config = with_secret_extraction(&auth.config);
                        }
                        auth
                    }),
                    wait: handshake_timeout.saturating_sub(Duration::from_secs(2)),
                    ktls: edge.ktls,
                },
                Some(app.security.ja4.clone())
            );
            accept_loops(
                app,
                service.clone(),
                listeners,
                acceptor,
                h1,
                h2,
                counters,
                header_timeout,
                stop,
            )
            .await
        }
    }
}

/// The accept loop on this runtime, or (`edge.per_core_runtime`) one per
/// core, each on a single-threaded runtime of its own thread, taking
/// connections from a socket of its own when `listeners` is a SO_REUSEPORT
/// group, else all from the one socket: a connection and the tasks it
/// spawns (its upstream connections) stay on one core, as with nginx's
/// workers.
#[allow(clippy::too_many_arguments)]
async fn accept_loops<A>(
    app: Arc<App>,
    service: crate::PublicService,
    listeners: Vec<std::net::TcpListener>,
    acceptor: EdgeAcceptor<A>,
    h1: wafi_http::server::h1::ServerConfig,
    h2: wafi_http::server::h2::H2ServerConfig,
    counters: EdgeCounters,
    header_timeout: Duration,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()>
where
    A: Accept<TcpStream, ()> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + ConnInfo + 'static,
{
    // The connection's TLS details go with each request only where a site
    // reads them (client certificates).
    let tls_details = app
        .config
        .sites
        .iter()
        .any(|s| s.client_certs.is_some() || s.forward_client_cert);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut listeners = listeners.into_iter();
    let first = listeners.next().expect("serve_public_group checks");
    let mut own: Vec<std::net::TcpListener> = listeners.collect();
    let drain = app.config.timeouts.shutdown_drain();
    if !app.config.edge.per_core_runtime || cores <= 1 {
        // (The others, if any, close: one loop takes every connection.)
        drop(own);
        let listener = tokio::net::TcpListener::from_std(first)?;
        return accept_loop(
            service,
            tls_details,
            listener,
            acceptor,
            h1,
            h2,
            counters,
            header_timeout,
            drain,
            stop,
        )
        .await;
    }
    // A socket a core where there is a group (SO_REUSEPORT: the kernel
    // spreads connections over the cores' accept queues); otherwise every
    // core takes from the one socket.
    own.insert(0, first);
    tracing::info!(
        threads = cores,
        sockets = own.len(),
        "serving on one runtime per core"
    );
    let mut finished = Vec::with_capacity(cores);
    for i in 0..cores {
        let listener = own[i % own.len()].try_clone()?;
        let (service, acceptor, counters, stop) = (
            service.clone(),
            acceptor.clone(),
            counters.clone(),
            stop.clone(),
        );
        let (done, wait) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name(format!("wafi-edge-{i}"))
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(anyhow::Error::from)
                    .and_then(|runtime| {
                        runtime.block_on(async move {
                            let listener = tokio::net::TcpListener::from_std(listener)?;
                            accept_loop(
                                service,
                                tls_details,
                                listener,
                                acceptor,
                                h1,
                                h2,
                                counters,
                                header_timeout,
                                drain,
                                stop,
                            )
                            .await
                        })
                    });
                let _ = done.send(result);
            })?;
        finished.push(wait);
    }
    for wait in finished {
        wait.await
            .map_err(|_| anyhow::anyhow!("an edge thread ended abruptly"))??;
    }
    Ok(())
}

/// Whether the client of the TCP socket `fd` has sent nothing at all
/// (Linux `TCP_INFO`; elsewhere, or on a kernel before 4.1, assumed not).
#[cfg(target_os = "linux")]
fn sent_nothing(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: `tcp_info` is plain integers, for which zero is valid.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: getsockopt(2) TCP_INFO into a buffer of `len` bytes, on a
    // socket the caller's accept future still owns.
    let ok = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    } == 0;
    let filled = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_received) + 8;
    ok && len as usize >= filled && info.tcpi_bytes_received == 0
}

#[cfg(not(target_os = "linux"))]
fn sent_nothing(_fd: std::os::fd::RawFd) -> bool {
    false
}

/// Resolves once the flag is true (never, if its sender is gone).
pub(crate) async fn until_set(mut flag: tokio::sync::watch::Receiver<bool>) {
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Pre-format and promote the canonical peer IP once per TCP connection so
/// per-request `X-Forwarded-For` / `X-Real-IP` insertion clones a shared
/// refcounted `HeaderValue` with zero formatting or heap allocation.
fn peer_ip_header(peer: SocketAddr) -> Option<wafi_http_types::HeaderValue> {
    let mut buf = [0u8; 64];
    let len = {
        use std::io::Write;
        let mut cursor = std::io::Cursor::new(&mut buf[..]);
        let _ = write!(cursor, "{}", peer.ip().to_canonical());
        cursor.position() as usize
    };
    let val = wafi_http_types::HeaderValue::from_bytes(&buf[..len]).ok()?;
    let _promoted = val.clone();
    Some(val)
}

#[allow(clippy::too_many_arguments)]
/// Serve HTTP/1.1 on `stream`: the server's future itself. Not an `async fn`
/// (nor an `async` block around the future): either keeps room for what it
/// moves into the server future besides the server future, on every
/// connection.
fn serve_h1<S>(
    stream: GuardedStream<S>,
    read_buf: wafi_http::buf::ConnBuf,
    counters: EdgeCounters,
    peer: SocketAddr,
    tls: Option<Arc<TlsInfo>>,
    public: crate::PublicService,
    cfg: wafi_http::server::h1::ServerConfig,
    drain: tokio::sync::watch::Receiver<bool>,
) -> impl Future<Output = std::io::Result<()>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let hooks = EdgeH1Hooks {
        activity: stream.activity.activity.clone(),
        counters,
    };
    let peer_ip = peer_ip_header(peer);
    wafi_http::server::h1::serve(stream, read_buf, cfg, drain, hooks, move |req| {
        let public = public.clone();
        let tls = tls.clone();
        let peer_ip = peer_ip.clone();
        // Boxed: a keep-alive connection waiting for its next request then
        // keeps no room for one in flight (about 3.5 KiB).
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let body = match body {
                wafi_http::server::h1::ServerBody::Empty => wafi_http::Body::empty(),
                wafi_http::server::h1::ServerBody::Full(Some(b)) => wafi_http::Body::from(b),
                wafi_http::server::h1::ServerBody::Full(None) => wafi_http::Body::empty(),
                stream => wafi_http::Body::new(stream),
            };
            let mut req = wafi_http_types::Request::from_parts(parts, body);
            if let Some(tls) = tls {
                req.extensions_mut().insert(tls);
            }
            match &public {
                crate::PublicService::Direct(gw) => {
                    crate::serve_request_direct(gw.clone(), peer, peer_ip, req).await
                }
                crate::PublicService::Router(router) => {
                    req.extensions_mut()
                        .insert(wafi_http::router::ConnectInfo(peer));
                    router.call(req).await
                }
            }
        })
    })
}

/// Serve HTTP/2 on `stream`: the server's future itself, for the reason
/// given at [`serve_h1`].
#[allow(clippy::too_many_arguments)]
fn serve_h2<S>(
    stream: GuardedStream<S>,
    prefix: &[u8],
    counters: EdgeCounters,
    peer: SocketAddr,
    tls: Option<Arc<TlsInfo>>,
    public: crate::PublicService,
    cfg: wafi_http::server::h2::H2ServerConfig,
    drain: tokio::sync::watch::Receiver<bool>,
) -> impl Future<Output = std::io::Result<()>> + use<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = stream.activity.activity.clone();
    let served = activity.clone();
    let hooks = EdgeH2Hooks { activity, counters };
    let peer_ip = peer_ip_header(peer);
    wafi_http::server::h2::serve(stream, prefix, cfg, drain, hooks, move |req| {
        let public = public.clone();
        let tls = tls.clone();
        let served = served.clone();
        let peer_ip = peer_ip.clone();
        async move {
            let (parts, body) = req.into_parts();
            let body = if wafi_http_types::body::Body::is_end_stream(&body) {
                wafi_http::Body::empty()
            } else {
                wafi_http::Body::new(body)
            };
            let mut req = wafi_http_types::Request::from_parts(parts, body);
            if let Some(tls) = tls {
                req.extensions_mut().insert(tls);
            }
            if let Some(fingerprint) = served.h2_fingerprint.get() {
                req.extensions_mut()
                    .insert(H2Fingerprint(fingerprint.clone()));
            }
            match &public {
                crate::PublicService::Direct(gw) => {
                    crate::serve_request_direct(gw.clone(), peer, peer_ip, req).await
                }
                crate::PublicService::Router(router) => {
                    req.extensions_mut()
                        .insert(wafi_http::router::ConnectInfo(peer));
                    router.call(req).await
                }
            }
        }
    })
}

/// Sniff cleartext or non-ALPN connections for HTTP/2 prior knowledge
/// (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`). HTTP/1.1 requests mismatch on byte 0
/// or 1 and pass the already-buffered bytes straight to `wafi_http::server::h1`
/// with zero extra reads or copies.
async fn sniff_h2_or_h1<S: AsyncRead + Unpin>(
    stream: &mut S,
    header_timeout: Duration,
    drain_grace: Duration,
    drain: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<(bool, wafi_http::buf::ConnBuf)> {
    let mut buf = wafi_http::buf::ConnBuf::new();
    let mut deadline: Option<tokio::time::Instant> = None;

    loop {
        let filled = buf.filled();
        let cmp = filled.len().min(H2_PREFACE.len());
        if filled[..cmp] != H2_PREFACE[..cmp] {
            return Some((false, buf));
        }
        if filled.len() >= H2_PREFACE.len() {
            return Some((true, buf));
        }
        if !filled.is_empty() && deadline.is_none() {
            deadline = Some(tokio::time::Instant::now() + header_timeout);
        }

        let read_res = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, buf.read_more(stream, 4096)).await {
                Ok(r) => r,
                Err(_) => return None,
            },
            // Nothing read yet: draining leaves the drain grace for the
            // first bytes.
            None => {
                if *drain.borrow_and_update() {
                    deadline = Some(tokio::time::Instant::now() + drain_grace);
                    continue;
                }
                tokio::select! {
                    biased;
                    r = buf.read_more(stream, 4096) => r,
                    changed = drain.changed() => {
                        if changed.is_err() {
                            return None;
                        }
                        continue;
                    }
                }
            }
        };

        match read_res {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// A connection's serving future, boxed: the task awaiting it keeps room
/// for a pointer, whatever the protocol.
type Serving = Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;

/// A connection ALPN named no protocol for, once its first bytes told
/// HTTP/2's preface from HTTP/1.1: the stream, whether it is HTTP/2, the
/// bytes read, and the drain signal back.
type Sniffed<S> = (
    GuardedStream<S>,
    bool,
    wafi_http::buf::ConnBuf,
    tokio::sync::watch::Receiver<bool>,
);

/// What an accepted connection does next.
enum Next<S> {
    Serve(Serving),
    /// ALPN named no protocol: read the first bytes. The stream comes back
    /// to be served instead of being served by the sniffing future, which
    /// would keep room for it as long.
    Sniff(Pin<Box<dyn Future<Output = Option<Sniffed<S>>> + Send>>),
}

/// What each of a listener's connections needs from it, shared: a
/// connection's task holds one reference instead of a copy of each.
struct ConnSetup<A> {
    acceptor: EdgeAcceptor<A>,
    public: crate::PublicService,
    tls_details: bool,
    h1: wafi_http::server::h1::ServerConfig,
    h2: wafi_http::server::h2::H2ServerConfig,
    counters: EdgeCounters,
    header_timeout: Duration,
}

impl<A> ConnSetup<A>
where
    A: Accept<TcpStream, ()> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + ConnInfo + 'static,
{
    /// Serve a connection ALPN named the protocol of, or sniff it.
    fn next(
        &self,
        mut stream: GuardedStream<A::Stream>,
        peer: SocketAddr,
        mut drain: tokio::sync::watch::Receiver<bool>,
    ) -> Next<A::Stream> {
        let tls = stream.tls.clone().filter(|_| self.tls_details);
        let (public, counters) = (self.public.clone(), self.counters.clone());
        match stream.alpn() {
            Some(b"http/1.1") => Next::Serve(Box::pin(serve_h1(
                stream,
                wafi_http::buf::ConnBuf::new(),
                counters,
                peer,
                tls,
                public,
                self.h1,
                drain,
            ))),
            Some(b"h2") => Next::Serve(Box::pin(serve_h2(
                stream,
                &[],
                counters,
                peer,
                tls,
                public,
                self.h2,
                drain,
            ))),
            _ => {
                let (header_timeout, drain_grace) = (self.header_timeout, self.h1.drain_grace);
                // (An async block, not an `async fn`, which would keep a
                // second copy of the stream: see
                // `wafi_http::server::h1::serve`.)
                Next::Sniff(Box::pin(async move {
                    let (is_h2, buf) =
                        sniff_h2_or_h1(&mut stream, header_timeout, drain_grace, &mut drain)
                            .await?;
                    Some((stream, is_h2, buf, drain))
                }))
            }
        }
    }

    /// Serve a sniffed connection.
    fn sniffed(
        &self,
        (stream, is_h2, buf, drain): Sniffed<A::Stream>,
        peer: SocketAddr,
    ) -> Serving {
        let tls = stream.tls.clone().filter(|_| self.tls_details);
        let (public, counters) = (self.public.clone(), self.counters.clone());
        if is_h2 {
            // (The bytes read are copied: the buffer goes back here.)
            Box::pin(serve_h2(
                stream,
                buf.filled(),
                counters,
                peer,
                tls,
                public,
                self.h2,
                drain,
            ))
        } else {
            Box::pin(serve_h1(
                stream, buf, counters, peer, tls, public, self.h1, drain,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop<A>(
    public: crate::PublicService,
    tls_details: bool,
    listener: tokio::net::TcpListener,
    acceptor: EdgeAcceptor<A>,
    h1: wafi_http::server::h1::ServerConfig,
    h2: wafi_http::server::h2::H2ServerConfig,
    counters: EdgeCounters,
    header_timeout: Duration,
    drain_time: Duration,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()>
where
    A: Accept<TcpStream, ()> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + ConnInfo + 'static,
{
    let setup = Arc::new(ConnSetup {
        acceptor,
        public,
        tls_details,
        h1,
        h2,
        counters,
        header_timeout,
    });
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    let stopped = until_set(stop);
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        // Out of descriptors, say: back off instead of spinning.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let setup = setup.clone();
                let drain = drain_rx.clone();
                connections.spawn(async move {
                    // Only boxed futures and references are kept across the
                    // awaits here: a binding of the stream would keep room
                    // for it in the task as long as the connection lasts,
                    // besides the stream in the serving future.
                    // Draining: a client that has sent nothing yet (a
                    // flood's half-open connection) is closed at once; a
                    // handshake under way gets the drain grace.
                    let accepted = {
                        let fd = std::os::fd::AsRawFd::as_raw_fd(&tcp);
                        let mut accept = setup.acceptor.accept(tcp, ());
                        let waiting = tokio::select! {
                            biased;
                            accepted = &mut accept => Some(accepted.map(|(stream, _)| stream)),
                            () = until_set(drain.clone()) => None,
                        };
                        match waiting {
                            Some(accepted) => accepted,
                            None if sent_nothing(fd) => return,
                            None => match tokio::time::timeout(setup.h1.drain_grace, accept).await {
                                Ok(accepted) => accepted.map(|(stream, _)| stream),
                                Err(_) => return,
                            },
                        }
                    };
                    let next = match accepted {
                        Ok(stream) => setup.next(stream, peer, drain),
                        Err(e) => {
                            tracing::debug!(%peer, error = %e, "connection refused or handshake failed");
                            return;
                        }
                    };
                    let serving = match next {
                        Next::Serve(serving) => serving,
                        Next::Sniff(sniffing) => match sniffing.await {
                            Some(sniffed) => setup.sniffed(sniffed, peer),
                            None => return,
                        },
                    };
                    let _ = serving.await;
                });
            }
        }
    }
    // Stop accepting (the listener closes here; a successor holds its own
    // copy of the socket), then drain.
    drop(listener);
    let _ = drain_tx.send(true);
    let open = connections.len();
    tracing::info!(open, "listener stopped; draining connections");
    let deadline = tokio::time::Instant::now() + drain_time;
    if tokio::time::timeout_at(deadline, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(
            left = connections.len(),
            "drain time over; closing the remaining connections"
        );
        connections.abort_all();
    }
    // WebSocket connections, relayed by tasks of their own, get the same
    // time (on a runtime of its own per core, they would end with it).
    let registry = &setup.acceptor.connections;
    while registry.upgraded() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let left = registry.close_upgraded();
    if left > 0 {
        tracing::warn!(
            left,
            "drain time over; closing the remaining WebSocket connections"
        );
        // Their relays see the end and stop.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kTLS acceptor on loopback, and a blocking rustls client (its own
    /// thread) that sends `first` in the same flight as its Finished, then
    /// runs `client` on the stream. Returns the server's side.
    async fn ktls_connection(
        versions: &'static [&'static rustls::SupportedProtocolVersion],
        first: &'static [u8],
        client: impl FnOnce(&mut rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>)
        + Send
        + 'static,
    ) -> (TlsConn, std::thread::JoinHandle<()>) {
        use std::io::Write;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            key,
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .unwrap();
        let config = rustls_config(
            Arc::new(FixedCert(Arc::new(certified))),
            None,
            &crate::config::Edge::default(),
        )
        .unwrap();
        let acceptor = TlsAcceptor {
            config: with_secret_extraction(&config),
            acme: None,
            client_auth: None,
            wait: Duration::from_secs(1),
            ktls: true,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let thread = std::thread::spawn(move || {
            let sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn = rustls::ClientConnection::new(
                Arc::new(client_config),
                "a.test".try_into().unwrap(),
            )
            .unwrap();
            // Written before the handshake ends: goes out with the Finished.
            conn.writer().write_all(first).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, sock);
            // The client's Finished and `first` leave together.
            while stream.conn.is_handshaking() {
                stream.conn.complete_io(&mut stream.sock).unwrap();
            }
            stream.conn.complete_io(&mut stream.sock).unwrap();
            client(&mut stream);
        });
        let (tcp, _) = listener.accept().await.unwrap();
        let (conn, ()) = Accept::<TcpStream, ()>::accept(&acceptor, tcp, ())
            .await
            .unwrap();
        (conn, thread)
    }

    static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    /// Whether this kernel can do TLS (the `tls` module loaded).
    fn kernel_tls_available() -> bool {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let _server = probe.accept().unwrap();
        crate::ktls::attach(std::os::fd::AsRawFd::as_raw_fd(&client)).is_ok()
    }

    #[tokio::test]
    async fn kernel_tls_carries_data_both_ways_from_the_first_flight() {
        use std::io::{Read, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let available = kernel_tls_available();
        let request: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let sent = request.clone();
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"first", move |stream| {
            stream.write_all(&sent).unwrap();
            stream.flush().unwrap();
            let mut answer = vec![0u8; 200_000];
            stream.read_exact(&mut answer).unwrap();
            assert!(answer.iter().enumerate().all(|(i, &b)| b == (i % 13) as u8));
        })
        .await;
        assert_eq!(
            conn.is_kernel(),
            available,
            "kernel TLS used when available"
        );
        let mut got = vec![0u8; 5 + request.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(
            &got[..5],
            b"first",
            "the first flight's data survives the hand-over"
        );
        assert_eq!(&got[5..], &request[..]);
        let answer: Vec<u8> = (0..200_000u32).map(|i| (i % 13) as u8).collect();
        conn.write_all(&answer).await.unwrap();
        conn.flush().await.unwrap();
        client.join().unwrap();
    }

    #[tokio::test]
    async fn kernel_tls_close_notify_both_ways() {
        use std::io::Read;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The server's close_notify reads as a clean end at the client.
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"x", |stream| {
            let mut rest = Vec::new();
            stream
                .read_to_end(&mut rest)
                .expect("a clean close_notify, not a truncation");
            assert_eq!(rest, b"bye");
        })
        .await;
        let mut first = [0u8; 1];
        conn.read_exact(&mut first).await.unwrap();
        conn.write_all(b"bye").await.unwrap();
        conn.shutdown().await.unwrap();
        client.join().unwrap();
        // The client's close_notify reads as the end of the stream.
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"x", |stream| {
            stream.conn.send_close_notify();
            stream.conn.complete_io(&mut stream.sock).unwrap();
        })
        .await;
        let mut all = Vec::new();
        conn.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"x");
        client.join().unwrap();
    }

    /// A returning client resumes its session instead of a full handshake,
    /// with tickets (TLS 1.3) and with the session cache (TLS 1.2); neither
    /// when both are off.
    /// `edge.tls_tickets_per_connection` tickets reach the client, and
    /// with `edge.tls_prefer_aes128` the server chooses AES-128-GCM for a
    /// client that lists AES-256-GCM first, but keeps the order of one that
    /// lists ChaCha20 first.
    #[test]
    fn tickets_and_suite_preference_follow_the_settings() {
        use rustls::CipherSuite as S;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![cert.cert.der().clone()],
                key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();

        /// A client session store counting the TLS 1.3 tickets it is given.
        #[derive(Debug)]
        struct Counting(
            Arc<rustls::client::ClientSessionMemoryCache>,
            Arc<AtomicUsize>,
        );
        impl rustls::client::ClientSessionStore for Counting {
            fn set_kx_hint(
                &self,
                n: rustls::pki_types::ServerName<'static>,
                g: rustls::NamedGroup,
            ) {
                self.0.set_kx_hint(n, g)
            }
            fn kx_hint(&self, n: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
                self.0.kx_hint(n)
            }
            fn set_tls12_session(
                &self,
                n: rustls::pki_types::ServerName<'static>,
                v: rustls::client::Tls12ClientSessionValue,
            ) {
                self.0.set_tls12_session(n, v)
            }
            fn tls12_session(
                &self,
                n: &rustls::pki_types::ServerName<'_>,
            ) -> Option<rustls::client::Tls12ClientSessionValue> {
                self.0.tls12_session(n)
            }
            fn remove_tls12_session(&self, n: &rustls::pki_types::ServerName<'static>) {
                self.0.remove_tls12_session(n)
            }
            fn insert_tls13_ticket(
                &self,
                n: rustls::pki_types::ServerName<'static>,
                v: rustls::client::Tls13ClientSessionValue,
            ) {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.insert_tls13_ticket(n, v)
            }
            fn take_tls13_ticket(
                &self,
                n: &rustls::pki_types::ServerName<'static>,
            ) -> Option<rustls::client::Tls13ClientSessionValue> {
                self.0.take_tls13_ticket(n)
            }
        }

        // One handshake through rustls's Acceptor and `suite_order_for`,
        // as TlsAcceptor does: the suite chosen and the tickets received.
        let handshake = |edge: &crate::config::Edge,
                         client_suites: &[rustls::SupportedCipherSuite]| {
            let server = rustls_config(Arc::new(FixedCert(certified.clone())), None, edge).unwrap();
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.cipher_suites = client_suites.to_vec();
            let tickets = Arc::new(AtomicUsize::new(0));
            let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            client.resumption = rustls::client::Resumption::store(Arc::new(Counting(
                Arc::new(rustls::client::ClientSessionMemoryCache::new(32)),
                tickets.clone(),
            )));
            let mut c =
                rustls::ClientConnection::new(Arc::new(client), "a.test".try_into().unwrap())
                    .unwrap();
            let mut acceptor = rustls::server::Acceptor::default();
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            acceptor.read_tls(&mut buf.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let config = suite_order_for(server, prefers_chacha(&accepted.client_hello()));
            let mut s = accepted.into_connection(config).unwrap();
            for _ in 0..16 {
                let mut buf = Vec::new();
                s.write_tls(&mut buf).unwrap();
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets().unwrap();
                let mut buf = Vec::new();
                c.write_tls(&mut buf).unwrap();
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets().unwrap();
                if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() {
                    break;
                }
            }
            (
                c.negotiated_cipher_suite().unwrap().suite(),
                tickets.load(Ordering::Relaxed),
            )
        };
        use rustls::crypto::aws_lc_rs::cipher_suite::{
            TLS13_AES_128_GCM_SHA256 as A128, TLS13_AES_256_GCM_SHA384 as A256,
            TLS13_CHACHA20_POLY1305_SHA256 as CHACHA,
        };
        let openssl_order = [A256, CHACHA, A128];
        let chacha_first = [CHACHA, A256, A128];

        // Defaults: AES-128 preferred, two tickets.
        let mut edge = crate::config::Edge::default();
        assert_eq!(
            handshake(&edge, &openssl_order),
            (S::TLS13_AES_128_GCM_SHA256, 2)
        );
        edge.tls_prefer_aes128 = false;
        edge.tls_tickets_per_connection = 1;
        assert_eq!(
            handshake(&edge, &openssl_order),
            (S::TLS13_AES_256_GCM_SHA384, 1)
        );
        edge.tls_prefer_aes128 = true;
        assert_eq!(
            handshake(&edge, &chacha_first).0,
            S::TLS13_CHACHA20_POLY1305_SHA256
        );
        // A client offering no AES-128 still gets what it offers.
        assert_eq!(handshake(&edge, &[A256]).0, S::TLS13_AES_256_GCM_SHA384);
    }

    #[test]
    fn returning_clients_resume_their_sessions() {
        use rustls::HandshakeKind;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![cert.cert.der().clone()],
                key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        // Two handshakes with one client config (and its session store):
        // how the second went.
        let second = |edge: &crate::config::Edge,
                      version: &'static rustls::SupportedProtocolVersion| {
            let server = rustls_config(Arc::new(FixedCert(certified.clone())), None, edge).unwrap();
            let client = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
            );
            let mut kind = None;
            for _ in 0..2 {
                let mut c =
                    rustls::ClientConnection::new(client.clone(), "a.test".try_into().unwrap())
                        .unwrap();
                let mut s = rustls::ServerConnection::new(server.clone()).unwrap();
                for _ in 0..16 {
                    let mut buf = Vec::new();
                    c.write_tls(&mut buf).unwrap();
                    s.read_tls(&mut buf.as_slice()).unwrap();
                    s.process_new_packets().unwrap();
                    let mut buf = Vec::new();
                    s.write_tls(&mut buf).unwrap();
                    c.read_tls(&mut buf.as_slice()).unwrap();
                    c.process_new_packets().unwrap();
                    if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() {
                        break;
                    }
                }
                kind = c.handshake_kind();
            }
            kind
        };
        let on = crate::config::Edge::default();
        assert_eq!(
            second(&on, &rustls::version::TLS13),
            Some(HandshakeKind::Resumed)
        );
        assert_eq!(
            second(&on, &rustls::version::TLS12),
            Some(HandshakeKind::Resumed)
        );
        let off = crate::config::Edge {
            tls_session_tickets: false,
            tls_session_cache: 0,
            ..crate::config::Edge::default()
        };
        assert_eq!(
            second(&off, &rustls::version::TLS13),
            Some(HandshakeKind::Full)
        );
    }

    #[test]
    fn mtls_never_resumes_sessions() {
        use rustls::HandshakeKind;
        use rustls::pki_types::PrivateKeyDer;

        let server_cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let server_key =
            PrivateKeyDer::from_pem_slice(server_cert.signing_key.serialize_pem().as_bytes())
                .unwrap();
        let server_certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![server_cert.cert.der().clone()],
                server_key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let client_cert = rcgen::generate_simple_self_signed(vec!["c.test".to_string()]).unwrap();
        let client_key =
            PrivateKeyDer::from_pem_slice(client_cert.signing_key.serialize_pem().as_bytes())
                .unwrap();

        let mut server_roots = rustls::RootCertStore::empty();
        server_roots.add(server_cert.cert.der().clone()).unwrap();
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(client_cert.cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();

        let on = crate::config::Edge::default();
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let server = rustls_config(
                Arc::new(FixedCert(server_certified.clone())),
                Some(verifier.clone()),
                &on,
            )
            .unwrap();
            let client = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(server_roots.clone())
                .with_client_auth_cert(vec![client_cert.cert.der().clone()], client_key.clone_key())
                .unwrap(),
            );
            let mut kind = None;
            for _ in 0..2 {
                let mut c =
                    rustls::ClientConnection::new(client.clone(), "a.test".try_into().unwrap())
                        .unwrap();
                let mut s = rustls::ServerConnection::new(server.clone()).unwrap();
                for _ in 0..16 {
                    let mut buf = Vec::new();
                    c.write_tls(&mut buf).unwrap();
                    s.read_tls(&mut buf.as_slice()).unwrap();
                    s.process_new_packets().unwrap();
                    let mut buf = Vec::new();
                    s.write_tls(&mut buf).unwrap();
                    c.read_tls(&mut buf.as_slice()).unwrap();
                    c.process_new_packets().unwrap();
                    if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() {
                        break;
                    }
                }
                kind = c.handshake_kind();
            }
            assert_eq!(
                kind,
                Some(HandshakeKind::Full),
                "mTLS must never resume sessions ({version:?})"
            );
        }
    }

    #[test]
    fn expiring_session_cache_enforces_ttl() {
        use rustls::server::StoresServerSessions;

        let fresh = ExpiringSessionCache::new(8, 3600);
        assert!(fresh.can_cache());
        assert!(fresh.put(b"k1".to_vec(), b"payload".to_vec()));
        assert_eq!(fresh.get(b"k1"), Some(b"payload".to_vec()));
        assert_eq!(fresh.take(b"k1"), Some(b"payload".to_vec()));
        assert_eq!(fresh.get(b"k1"), None);

        let expired = ExpiringSessionCache::new(8, 0);
        assert!(expired.put(b"k2".to_vec(), b"stale".to_vec()));
        assert_eq!(expired.get(b"k2"), None);
        assert_eq!(expired.take(b"k2"), None);
    }

    #[tokio::test]
    async fn kernel_tls_refuses_a_key_update() {
        use std::io::Write;
        use tokio::io::AsyncReadExt;
        if !kernel_tls_available() {
            wafi_common::test_env::missing("no kernel TLS here (modprobe tls)");
            return;
        }
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"x", |stream| {
            stream.conn.refresh_traffic_keys().unwrap();
            let _ = stream.write_all(b"after the update");
            let _ = stream.flush();
        })
        .await;
        // Under load the client's update can arrive before the hand-over,
        // which then (rightly) stays with rustls: nothing to test this time.
        if !conn.is_kernel() {
            eprintln!("the key update came before the kernel hand-over: skipped");
            client.join().unwrap();
            return;
        }
        let mut buf = [0u8; 64];
        let mut outcome = Ok(0);
        for _ in 0..4 {
            outcome = conn.read(&mut buf).await;
            if !matches!(outcome, Ok(n) if n > 0) {
                break;
            }
        }
        assert!(
            outcome.is_err(),
            "a key update ends the connection: {outcome:?}"
        );
        client.join().unwrap();
    }

    #[tokio::test]
    async fn tls12_clients_stay_with_rustls() {
        use std::io::Read;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut conn, client) = ktls_connection(TLS12_ONLY, b"hello", |stream| {
            let mut answer = [0u8; 5];
            stream.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"world");
        })
        .await;
        assert!(!conn.is_kernel());
        let mut got = [0u8; 5];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        conn.write_all(b"world").await.unwrap();
        conn.flush().await.unwrap();
        client.join().unwrap();
    }

    #[test]
    fn x25519_shares_are_taken_without_a_retry() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            key,
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .unwrap();
        let server_config = rustls_config(
            Arc::new(FixedCert(Arc::new(certified))),
            None,
            &crate::config::Edge::default(),
        )
        .unwrap();
        // As OpenSSL 3.0: an X25519 share, P-384 listed too.
        let handshake = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut client = rustls::ClientConnection::new(
                Arc::new(client_config),
                "a.test".try_into().unwrap(),
            )
            .unwrap();
            let mut server = rustls::ServerConnection::new(server_config.clone()).unwrap();
            while client.is_handshaking() || server.is_handshaking() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets().unwrap();
                let mut buf = Vec::new();
                server.write_tls(&mut buf).unwrap();
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            (
                server.negotiated_key_exchange_group().unwrap().name(),
                server.handshake_kind(),
            )
        };
        assert_eq!(
            handshake(vec![kx_group::X25519, kx_group::SECP384R1]),
            (
                rustls::NamedGroup::X25519,
                Some(rustls::HandshakeKind::Full)
            )
        );
        // Post-quantum clients get the hybrid; P-384-only clients get P-256.
        assert_eq!(
            handshake(vec![kx_group::X25519MLKEM768, kx_group::X25519]).0,
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            handshake(vec![kx_group::SECP384R1, kx_group::SECP256R1]),
            (
                rustls::NamedGroup::secp256r1,
                Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
            )
        );
    }

    #[tokio::test]
    async fn redirect_listener_closes_connection_after_308() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = serve_redirect(std_listener, 443, None, async move {
                let _ = stop_rx.await;
            })
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /hello?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .expect("redirect listener must close the connection cleanly")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 308"), "got: {text}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "redirect response must include Connection: close: {text}"
        );
        assert!(
            text.contains("location: https://example.com/hello?x=1")
                || text.contains("Location: https://example.com/hello?x=1"),
            "missing HTTPS redirect Location: {text}"
        );

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }
}
