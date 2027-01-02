//! Connection caps and admission before the handshake, and the limits the
//! HTTP servers get.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use wafi_common::sharded::ShardedMap;

use super::{Accept, ConnInfo, Connections, GuardedStream};
use crate::config::Edge;
use crate::proxy_proto::ProxyHeader;

/// The cap that refused a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Full {
    /// All the listener's connections are in use, by whoever holds them.
    Listener,
    /// The address holds as many as one address may.
    Address,
}

pub struct ConnectionLimiter {
    pub(super) max_total: usize,
    max_per_ip: usize,
    pub(super) total: AtomicUsize,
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

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Result<ConnectionGuard, Full> {
        if self.total.fetch_add(1, Ordering::AcqRel) >= self.max_total {
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            // The address's own cap, where it is at it too: its doing.
            let own = !self.exempt.contains(ip)
                && self
                    .per_ip
                    .get(&ip)
                    .is_some_and(|count| *count >= self.max_per_ip);
            return Err(if own { Full::Address } else { Full::Listener });
        }
        if self.exempt.contains(ip) {
            return Ok(ConnectionGuard {
                limiter: self.clone(),
                ip: None,
            });
        }
        let mut count = self.per_ip.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            drop(count);
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return Err(Full::Address);
        }
        *count += 1;
        Ok(ConnectionGuard {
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

/// Whether a TLS client fingerprint (from an address) is refused.
pub(super) type RefuseJa4 = Arc<dyn Fn(&str, IpAddr) -> bool + Send + Sync>;

/// The client a trusted proxy's connection is for, as the PROXY protocol
/// header it starts with says (`edge.accept_proxy_protocol`).
pub(super) async fn proxied_client(
    stream: &mut TcpStream,
    peer: SocketAddr,
    deadline: tokio::time::Instant,
) -> io::Result<SocketAddr> {
    let header = tokio::time::timeout_at(deadline, crate::proxy_proto::read_header(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no PROXY protocol header"))?
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:#}")))?;
    Ok(match header {
        ProxyHeader::Proxied { client, .. } => {
            SocketAddr::new(client.ip().to_canonical(), client.port())
        }
        // The proxy's own connection (a health check).
        ProxyHeader::Local => peer,
    })
}

/// Admission control and handshake timeout around an inner (TLS) acceptor.
#[derive(Clone)]
pub struct EdgeAcceptor<A> {
    pub(super) inner: A,
    pub(super) limiter: Arc<ConnectionLimiter>,
    pub(super) fd_budget: Arc<crate::bulkhead::FdBudget>,
    pub(super) fd_rejected: wafi_common::metrics::IntCounter,
    pub(super) handshake_timeout: Duration,
    /// TLS listeners record each connection's JA4 fingerprint here.
    pub(super) ja4: Option<crate::security::ja4::Ja4Registry>,
    /// TLS listeners count their handshakes.
    pub(super) handshakes: Option<super::observe::Handshakes>,
    pub(super) connections: Connections,
    /// The proxies whose PROXY protocol header gives the client's address;
    /// others are refused (`edge.accept_proxy_protocol`).
    pub(super) proxy_protocol: Option<Arc<crate::security::ipset::IpSet>>,
    /// Peers refused before the TLS handshake (banned addresses).
    pub(super) refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    /// TLS client fingerprints refused before the handshake (`ja4_deny`,
    /// JA4 bans).
    pub(super) refuse_ja4: RefuseJa4,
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
        let handshakes = self.handshakes.clone();
        let connections = self.connections.clone();
        let refuse = self.refuse.clone();
        let refuse_ja4 = self.refuse_ja4.clone();
        let proxy_protocol = self.proxy_protocol.clone();
        Box::pin(async move {
            let mut stream = stream;
            let mut peer = stream.peer_addr()?;
            let deadline = tokio::time::Instant::now() + handshake_timeout;
            if let Some(trusted) = &proxy_protocol
                && !trusted.contains(peer.ip().to_canonical())
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "not a trusted proxy (edge.accept_proxy_protocol)",
                ));
            }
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
            if proxy_protocol.is_some() {
                let proxy = peer;
                peer = proxied_client(&mut stream, proxy, deadline).await?;
                if peer != proxy && refuse(peer.ip()) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "banned"));
                }
            }
            let guard = limiter
                .try_acquire(crate::security::ipset::client_key(peer.ip()))
                .map_err(|_| {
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
            let outcome = tokio::time::timeout_at(deadline, handshake).await;
            if let Some(handshakes) = &handshakes {
                match &outcome {
                    Ok(Ok((stream, ..))) => {
                        let tls = stream.tls_info();
                        handshakes.ok(
                            tls.as_ref().and_then(|t| t.version),
                            tls.as_ref().map(|t| t.resumed),
                        );
                    }
                    Ok(Err(e)) => handshakes.error(e),
                    Err(_) => handshakes.timed_out(),
                }
            }
            let (stream, service, fingerprint) = outcome.map_err(|_| {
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
                    peer,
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
        send_timeout: Duration::from_millis(edge.send_timeout_ms.max(1_000)),
        max_requests_per_connection: edge.max_requests_per_connection,
        max_connection_age: Duration::from_millis(edge.max_connection_age_ms),
        // A site setting, filled in by the listeners.
        early_hints: false,
    }
}

/// `drain`: how long streams in flight may go on once the listener stops
/// (`[timeouts] shutdown_drain_ms`); a connection without any closes after
/// the GOAWAY round trip (at most a second).
pub(super) fn h2_server_config(
    edge: &Edge,
    drain: Duration,
) -> wafi_http::server::h2::H2ServerConfig {
    wafi_http::server::h2::H2ServerConfig {
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_timeout: Duration::from_secs(20),
        drain_grace: drain,
        min_send_rate: edge.min_send_rate,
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
pub(super) const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// [`DRAIN_GRACE`], within `[timeouts] shutdown_drain_ms`.
pub(super) fn drain_grace(timeouts: &crate::config::Timeouts) -> Duration {
    DRAIN_GRACE.min(timeouts.shutdown_drain())
}

pub(super) fn h1_server_config(
    edge: &Edge,
    drain_grace: Duration,
) -> wafi_http::server::h1::ServerConfig {
    wafi_http::server::h1::ServerConfig {
        // `Connections::sweep` already enforces idle timeouts >= 2s every 1s
        // without arming a Tokio timer-wheel entry on every keep-alive request.
        // Keep the per-read timer only for sub-2s timeouts (typically tests).
        idle_timeout: (edge.idle_timeout_ms < 2000)
            .then(|| Duration::from_millis(edge.idle_timeout_ms)),
        drain_grace,
        linger_time: Duration::from_millis(edge.lingering_close_ms),
        ..wafi_http::server::h1::ServerConfig::from_limits(&edge_limits(edge, false))
    }
}
