//! Public listener: TLS termination (ACME or PEM files) and connection-level
//! protections — global and per-IP connection caps, TLS handshake and header
//! read timeouts, HTTP/2 stream limits, and closing connections that only
//! hold a slot: idle ones (no request in flight; sooner when the listener is
//! nearly full), ones whose client stopped taking a response, and silent
//! WebSockets.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::App;

#[allow(unsafe_code)]
mod activity;
mod certificates;
mod client_certs;
mod hooks;
mod limits;
mod observe;
mod redirect;
mod tls;

pub use activity::{Activity, Connections, GuardedStream, H2Fingerprint};
pub(crate) use certificates::{Certificates, configured as certificate_files};
pub use client_certs::check_client_certs;
pub(crate) use hooks::EdgeCounters;
pub(crate) use limits::Full;
pub(crate) use limits::edge_limits;
pub use limits::{ConnectionGuard, ConnectionLimiter, EdgeAcceptor};
pub(crate) use observe::{AcmeReport, Handshakes};
pub(crate) use observe::{Inventories, expiry_gauge, watch as watch_certificates};
pub use observe::{Inventory, Served};
pub use redirect::{serve_redirect, serve_redirect_with_app};
pub(crate) use tls::rustls_config as listener_config;
pub use tls::{
    ClientAuthSetup, ClientCert, TlsAcceptor, TlsConn, TlsInfo, TlsSetup, server_provider,
    tls_config,
};

use activity::Sweep;
use hooks::{EdgeH1Hooks, EdgeH2Hooks};
use limits::{RefuseJa4, drain_grace, h1_server_config, h2_server_config};
use tls::with_secret_extraction;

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

/// Serve the public service on `listener` until `stop` turns true, then
/// drain: no new connections; a client that has sent nothing is closed at
/// once; a connection waiting for a request (idle keep-alive, a handshake
/// under way, just accepted) may still send one within [`DRAIN_GRACE`](limits::DRAIN_GRACE),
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
    let trusted =
        crate::security::ipset::IpSet::parse(edge.trusted_proxies.iter().map(String::as_str))?;
    // With the PROXY protocol the address counted is the client's, which is
    // limited even inside a trusted range.
    let proxy_protocol = edge
        .accept_proxy_protocol
        .then(|| Arc::new(trusted.clone()));
    let limiter = ConnectionLimiter::new(
        edge.max_connections,
        edge.max_connections_per_ip,
        if proxy_protocol.is_some() {
            Default::default()
        } else {
            trusted
        },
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
            if app.overload.stop_accepting() {
                app.overload
                    .record(crate::overload::Done::RefusedConnection);
                return true;
            }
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
        let overload = app.overload.clone();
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
                let mut limits = limits;
                if let Some(short) = overload.short_timeout() {
                    limits.idle_ms = limits.idle_ms.min(short.as_millis() as u64);
                }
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
    let mut h2 = h2_server_config(&edge, app.config.timeouts.shutdown_drain());
    h2.early_hints = app.config.sites.iter().any(|s| s.early_hints);
    let h1 = h1_server_config(&edge, drain_grace(&app.config.timeouts));
    let listen = listeners[0].local_addr()?;
    let counters = EdgeCounters::new(&app.metrics, app.overload.clone());
    macro_rules! edge_acceptor {
        ($inner:expr, $ja4:expr, $handshakes:expr) => {
            EdgeAcceptor {
                inner: $inner,
                limiter,
                fd_budget: app.fd_budget.clone(),
                fd_rejected: app.metrics.fd_rejected.with_label_values(&["public"]),
                handshake_timeout,
                ja4: $ja4,
                handshakes: $handshakes,
                connections: app.connections.clone(),
                proxy_protocol,
                refuse,
                refuse_ja4,
            }
        };
    }
    let header_timeout = Duration::from_millis(edge.header_read_timeout_ms);
    match tls {
        None => {
            tracing::warn!(%listen, "serving plain HTTP; configure [tls] for production");
            let acceptor = edge_acceptor!(DefaultAcceptor, None, None);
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
                    files: tls.files,
                },
                Some(app.security.ja4.clone()),
                Some(Handshakes::new(&app.metrics, "https"))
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
#[allow(unsafe_code)]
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

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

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
        let (h1, h2, header_timeout) = self.settings();
        match stream.alpn() {
            Some(b"http/1.1") => Next::Serve(Box::pin(serve_h1(
                stream,
                wafi_http::buf::ConnBuf::new(),
                counters,
                peer,
                tls,
                public,
                h1,
                drain,
            ))),
            Some(b"h2") => Next::Serve(Box::pin(serve_h2(
                stream,
                &[],
                counters,
                peer,
                tls,
                public,
                h2,
                drain,
            ))),
            _ => {
                let drain_grace = self.h1.drain_grace;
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
        let (h1, h2, _) = self.settings();
        if is_h2 {
            // (The bytes read are copied: the buffer goes back here.)
            Box::pin(serve_h2(
                stream,
                buf.filled(),
                counters,
                peer,
                tls,
                public,
                h2,
                drain,
            ))
        } else {
            Box::pin(serve_h1(
                stream, buf, counters, peer, tls, public, h1, drain,
            ))
        }
    }

    /// A new connection's server settings and time for its first bytes, the
    /// timeouts shortened while overload says so.
    fn settings(
        &self,
    ) -> (
        wafi_http::server::h1::ServerConfig,
        wafi_http::server::h2::H2ServerConfig,
        Duration,
    ) {
        let (mut h1, mut h2, mut header) = (self.h1, self.h2, self.header_timeout);
        if let Some(short) = self.counters.overload.short_timeout() {
            header = header.min(short);
            h1.header_read_timeout = h1.header_read_timeout.min(short);
            h1.idle_timeout = h1.idle_timeout.map(|idle| idle.min(short));
            h2.header_read_timeout = h2.header_read_timeout.min(short);
        }
        (h1, h2, header)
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
                    let (next, peer) = match accepted {
                        Ok(stream) => {
                            let peer = stream.peer;
                            (setup.next(stream, peer, drain), peer)
                        }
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
