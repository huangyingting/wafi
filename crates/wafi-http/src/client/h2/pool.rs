//! The pooled client ([`H2Client`]): connections by origin, and dialling them.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{Request, Response};

use crate::proto::h2::frame::ErrorCode;

use super::body::H2ClientBody;
use super::conn::{H2Connection, connect_io};
use super::target::parse_client_uri;
use super::{H2ClientConfig, H2ClientError, MAX_CONNS_PER_POOL_KEY, StreamPermit};

// ---------------------------------------------------------------------------
// Pooled Multiplexed Client (`H2Client`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct PoolKey {
    pub(super) is_https: bool,
    pub(super) host: String,
    pub(super) port: u16,
    /// Dialled instead of resolving `host` ([`H2Client::request_at`]).
    pub(super) address: Option<IpAddr>,
}

#[derive(Clone)]
enum DialState {
    InProgress,
    Ready(H2Connection),
    Failed(Arc<String>),
}

struct PoolEntry {
    conns: Vec<H2Connection>,
    dialing: Option<watch::Receiver<DialState>>,
}

struct H2ClientInner {
    tls: TlsConnector,
    config: H2ClientConfig,
    pool: Mutex<HashMap<PoolKey, PoolEntry>>,
    resolver: Option<Arc<dyn crate::client::h1::Resolve>>,
}

/// Pooled, multiplexed RFC 9113 HTTP/2 client supporting both `h2c` (`http://`)
/// and TLS with mandatory ALPN `h2` (`https://`).
///
/// Each `H2Client` owns its own connection pool and TLS configuration,
/// providing natural certificate/TLS isolation on reload.
#[derive(Clone)]
pub struct H2Client {
    inner: Arc<H2ClientInner>,
}

impl H2Client {
    /// Creates a new [`H2Client`] with its own connection pool and TLS config.
    ///
    /// Forces `alpn_protocols = vec![b"h2".to_vec()]` on the provided TLS
    /// configuration so HTTPS connections always negotiate HTTP/2.
    pub fn new(mut tls: rustls::ClientConfig, config: H2ClientConfig) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            inner: Arc::new(H2ClientInner {
                tls: TlsConnector::from(Arc::new(tls)),
                config,
                pool: Mutex::new(HashMap::new()),
                resolver: None,
            }),
        }
    }

    /// Creates a new [`H2Client`] whose dialer resolves and validates every
    /// target host/IP through `resolver` before opening a TCP connection.
    pub fn with_dns_resolver(
        mut tls: rustls::ClientConfig,
        config: H2ClientConfig,
        resolver: Arc<dyn crate::client::h1::Resolve>,
    ) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            inner: Arc::new(H2ClientInner {
                tls: TlsConnector::from(Arc::new(tls)),
                config,
                pool: Mutex::new(HashMap::new()),
                resolver: Some(resolver),
            }),
        }
    }

    /// Low-level constructor attaching an HTTP/2 client connection directly to
    /// an existing `AsyncRead + AsyncWrite` stream.
    pub fn connect_io<IO>(io: IO, config: H2ClientConfig) -> H2Connection
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        connect_io(io, config)
    }

    /// Sends an HTTP/2 request, reusing an existing multiplexed connection from
    /// the pool when available or establishing a new one transparently.
    pub async fn request<B>(&self, req: Request<B>) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.request_at(req, None).await
    }

    /// [`request`](Self::request) on a connection to `address`, the server
    /// still named by the URI (TLS name and `:authority`), as
    /// [`Origin::at`](crate::client::h1::Origin::at) does for HTTP/1.1.
    /// Connections are pooled per address, and a resolver is still asked
    /// about it.
    pub async fn request_at<B>(
        &self,
        req: Request<B>,
        address: Option<IpAddr>,
    ) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (mut key, connect_host, target) = parse_client_uri(req.uri())?;
        key.address = address;
        let (conn, permit) = self.acquire_connection(&key, &connect_host).await?;
        conn.send_with_permit(req, target, permit).await
    }

    /// Drops the connections (idle ones close) and entries nothing uses any
    /// more, such as those of addresses that have gone.
    fn forget_unused(&self) {
        let idle_timeout = self.inner.config.pool_idle_timeout;
        let mut pool = self
            .inner
            .pool
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, entry| {
            entry
                .conns
                .retain(|c| c.is_usable() && !c.shared.is_idle_expired(idle_timeout));
            entry.dialing.is_some() || !entry.conns.is_empty()
        });
    }

    async fn acquire_connection(
        &self,
        key: &PoolKey,
        connect_host: &str,
    ) -> Result<(H2Connection, StreamPermit), H2ClientError> {
        let idle_timeout = self.inner.config.pool_idle_timeout;

        loop {
            enum Action {
                Use(H2Connection, StreamPermit),
                WaitDial(watch::Receiver<DialState>),
                Dial(watch::Sender<DialState>),
            }

            let action = {
                let mut pool = self
                    .inner
                    .pool
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let entry = pool.entry(key.clone()).or_insert_with(|| PoolEntry {
                    conns: Vec::new(),
                    dialing: None,
                });

                // Evict closed, draining, stream-ID-exhausted, or idle-expired connections.
                entry
                    .conns
                    .retain(|c| c.is_usable() && !c.shared.is_idle_expired(idle_timeout));

                // Prefer the live connection with the fewest active streams that still has capacity.
                let mut picked = None;
                let mut best_idx = None;
                let mut best_load = usize::MAX;
                for (i, c) in entry.conns.iter().enumerate() {
                    let load = c.active_streams();
                    if load < best_load {
                        best_load = load;
                        best_idx = Some(i);
                    }
                }
                if let Some(i) = best_idx
                    && let Some(permit) = entry.conns[i].try_reserve_for_pool(idle_timeout)
                {
                    picked = Some((entry.conns[i].clone(), permit));
                }
                if picked.is_none() {
                    for c in &entry.conns {
                        if let Some(permit) = c.try_reserve_for_pool(idle_timeout) {
                            picked = Some((c.clone(), permit));
                            break;
                        }
                    }
                }

                if let Some((conn, permit)) = picked {
                    Action::Use(conn, permit)
                } else if let Some(rx) = entry.dialing.clone() {
                    Action::WaitDial(rx)
                } else if entry.conns.len() >= MAX_CONNS_PER_POOL_KEY {
                    return Err(H2ClientError::Protocol(ErrorCode::EnhanceYourCalm));
                } else {
                    let (tx, rx) = watch::channel(DialState::InProgress);
                    entry.dialing = Some(rx);
                    Action::Dial(tx)
                }
            };

            match action {
                Action::Use(conn, permit) => return Ok((conn, permit)),
                Action::WaitDial(mut rx) => loop {
                    let state = rx.borrow().clone();
                    match state {
                        DialState::InProgress => {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                        DialState::Ready(conn) => {
                            if let Some(permit) = conn.try_reserve_for_pool(idle_timeout) {
                                return Ok((conn, permit));
                            }
                            break;
                        }
                        DialState::Failed(reason) => {
                            return Err(H2ClientError::Connect(io::Error::other(reason.as_str())));
                        }
                    }
                },
                Action::Dial(tx) => {
                    // A new connection is rare: the time to tidy.
                    self.forget_unused();
                    let mut guard = DialGuard {
                        inner: self.inner.clone(),
                        key: key.clone(),
                        tx: Some(tx),
                        completed: false,
                    };
                    let conn = match self.dial_connection(key, connect_host).await {
                        Ok(conn) => conn,
                        Err(err) => {
                            guard.finish_failed(err.to_string());
                            return Err(err);
                        }
                    };
                    // Reserve our own slot before publishing so the dialer always gets a slot.
                    conn.shared.active_streams.fetch_add(1, Ordering::AcqRel);
                    conn.shared.mark_active();
                    let permit = StreamPermit {
                        shared: conn.shared.clone(),
                    };
                    guard.finish_ready(conn.clone());
                    return Ok((conn, permit));
                }
            }
        }
    }

    async fn dial_connection(
        &self,
        key: &PoolKey,
        connect_host: &str,
    ) -> Result<H2Connection, H2ClientError> {
        let cfg = self.inner.config;
        let is_https = key.is_https;
        let port = key.port;
        let tls = self.inner.tls.clone();
        let resolver = self.inner.resolver.clone();
        let host_owned = connect_host.to_string();
        let dialled = key
            .address
            .map_or_else(|| host_owned.clone(), |address| address.to_string());

        let fut = async move {
            let tcp = if let Some(resolver) = resolver {
                let ips = resolver
                    .resolve(&dialled)
                    .await
                    .map_err(H2ClientError::Connect)?;
                let mut last_err = None;
                let mut connected = None;
                for ip in ips {
                    match TcpStream::connect(std::net::SocketAddr::new(ip, port)).await {
                        Ok(s) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                match connected {
                    Some(s) => s,
                    None => {
                        return Err(H2ClientError::Connect(last_err.unwrap_or_else(|| {
                            io::Error::other("DNS resolver returned no addresses")
                        })));
                    }
                }
            } else {
                TcpStream::connect((dialled.as_str(), port))
                    .await
                    .map_err(H2ClientError::Connect)?
            };
            let _ = tcp.set_nodelay(true);

            if is_https {
                let server_name = ServerName::try_from(host_owned.clone()).map_err(|_| {
                    H2ClientError::InvalidUri(format!("invalid TLS host: {host_owned}"))
                })?;
                let tls_stream = tls
                    .connect(server_name, tcp)
                    .await
                    .map_err(H2ClientError::Tls)?;
                let negotiated = tls_stream.get_ref().1.alpn_protocol();
                if negotiated != Some(b"h2".as_slice()) {
                    return Err(H2ClientError::AlpnNotH2);
                }
                Ok(H2Connection::spawn(tls_stream, cfg, true))
            } else {
                Ok(H2Connection::spawn(tcp, cfg, false))
            }
        };

        tokio::time::timeout(cfg.connect_timeout, fut)
            .await
            .map_err(|_| H2ClientError::Timeout)?
    }
}

/// Ensures singleflight `dialing` state is always cleaned up on error or task cancellation.
struct DialGuard {
    inner: Arc<H2ClientInner>,
    key: PoolKey,
    tx: Option<watch::Sender<DialState>>,
    completed: bool,
}

impl DialGuard {
    fn finish_ready(&mut self, conn: H2Connection) {
        self.completed = true;
        {
            let mut pool = self
                .inner
                .pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = pool.get_mut(&self.key) {
                entry.dialing = None;
                entry.conns.push(conn.clone());
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(DialState::Ready(conn));
        }
    }

    fn finish_failed(&mut self, reason: String) {
        self.completed = true;
        {
            let mut pool = self
                .inner
                .pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = pool.get_mut(&self.key) {
                entry.dialing = None;
                if entry.conns.is_empty() {
                    pool.remove(&self.key);
                }
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(DialState::Failed(Arc::new(reason)));
        }
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut pool = self
                    .inner
                    .pool
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(entry) = pool.get_mut(&self.key) {
                    entry.dialing = None;
                    if entry.conns.is_empty() {
                        pool.remove(&self.key);
                    }
                }
            }
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(DialState::Failed(Arc::new(
                    "upstream dial cancelled".to_string(),
                )));
            }
        }
    }
}
