//! Inline, direct-drive HTTP/1.1 upstream client with a per-thread lock-free
//! idle connection pool (zero per-connection tasks, zero channels).
//!
//! Replaces `hyper::client::conn::http1`, `hyper_util::client::legacy::Client`,
//! and `hyper_rustls::HttpsConnector` for HTTP/1.1 upstreams (both default
//! and custom `upstream_tls` mTLS/CA routes).

#![forbid(unsafe_code)]

use crate::early_hints::EarlyHints;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::header::{self, HeaderName, HeaderValue};
use wafi_http_types::uri::Authority;
use wafi_http_types::{Method, Request, Response, StatusCode, Uri};

use crate::buf::write_all_slices;
use crate::proto::h1::{BodyFraming, ChunkDecoder, HeadReader, Limits, ParseStatus};
use crate::simd::is_valid_header_value;

mod body;
mod conn;
mod upgrade;

pub use body::{ResponseBody, StreamingBody};
pub use conn::UpstreamStream;
pub use upgrade::{UpgradeOutcome, UpgradedStream, upgrade};

use body::StreamBodyState;
use conn::{PoolKey, UpstreamConn, checkin, checkout};

/// Default idle lifetime of an upstream connection in the per-thread pool.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Default maximum idle connections retained per `(origin, client)` per thread.
const DEFAULT_MAX_IDLE: usize = 1024;
/// Default maximum wall-clock lifetime of a pooled upstream connection so
/// deployments / DNS rotations never pin sockets indefinitely.
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(300);
/// Default TCP keepalive idle time on upstream sockets.
const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);
/// Default Linux `TCP_USER_TIMEOUT` so unacknowledged packets on a blackholed
/// upstream reap the socket in 30 s instead of ~15 min.
const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum response body size read into a single contiguous buffer if already
/// completely present in `ConnBuf` after reading the response head.
const INLINE_BODY_CAP: usize = 64 * 1024;

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ORIGIN_ID: AtomicU64 = AtomicU64::new(1);

/// Connection-pool hygiene and TCP socket liveness settings for HTTP/1.1
/// upstreams.
#[derive(Clone, Copy, Debug)]
pub struct PoolPolicy {
    pub idle_timeout: Duration,
    pub max_idle_per_origin: usize,
    pub max_conn_lifetime: Option<Duration>,
    pub tcp_keepalive: Option<Duration>,
    pub tcp_user_timeout: Option<Duration>,
    /// How long a request may wait for an upstream it cannot reach: a dial
    /// that fails transiently (refused, reset, timed out: nothing was sent)
    /// is tried again with backoff until this much time has passed since the
    /// first try. Zero tries once (fail at once).
    pub connect_patience: Duration,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_idle_per_origin: DEFAULT_MAX_IDLE,
            max_conn_lifetime: Some(DEFAULT_MAX_LIFETIME),
            tcp_keepalive: Some(DEFAULT_TCP_KEEPALIVE),
            tcp_user_timeout: Some(DEFAULT_TCP_USER_TIMEOUT),
            connect_patience: Duration::ZERO,
        }
    }
}

/// Apply TCP_NODELAY, TCP keepalive, and (on Linux) TCP_USER_TIMEOUT to an
/// upstream socket without `unsafe`.
pub fn configure_tcp_socket(tcp: &TcpStream, policy: PoolPolicy) {
    let _ = tcp.set_nodelay(true);
    let sock = socket2::SockRef::from(tcp);
    if let Some(idle) = policy.tcp_keepalive
        && !idle.is_zero()
    {
        let interval = Duration::from_secs(15)
            .min(idle)
            .max(Duration::from_secs(1));
        let ka = socket2::TcpKeepalive::new()
            .with_time(idle)
            .with_interval(interval);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        let ka = ka.with_retries(3);
        let _ = sock.set_tcp_keepalive(&ka);
    }
    #[cfg(target_os = "linux")]
    if let Some(ut) = policy.tcp_user_timeout
        && !ut.is_zero()
    {
        let _ = sock.set_tcp_user_timeout(Some(ut));
    }
}

/// Configuration for dialing HTTP/1.1 upstreams (plain TCP or TLS).
/// Each instance gets a unique `id` so reloaded `upstream_tls` certificates
/// never reuse connections from an older certificate generation.
#[derive(Clone)]
pub struct ClientConfig {
    id: u64,
    tls: TlsConnector,
    connect_timeout: Duration,
    write_timeout: Option<Duration>,
    pool: PoolPolicy,
    limits: Limits,
    /// Addresses dialled for a host instead of resolving it (the URL's
    /// port is kept), e.g. addresses already checked against SSRF.
    resolve: Arc<Vec<(String, Vec<IpAddr>)>>,
    /// The local address connections are made from.
    local_address: Option<IpAddr>,
    /// Resolves hosts, IP literals among them, instead of the system
    /// resolver, e.g. to refuse addresses an outbound call must not reach.
    resolver: Option<Arc<dyn Resolve>>,
}

/// What [`Resolve::resolve`] returns.
pub type Resolving = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;

/// A resolver of host names for [`ClientConfig::with_resolver`].
pub trait Resolve: Send + Sync + 'static {
    /// The addresses of `host` (a name or an IP literal); an error
    /// refuses the connection.
    fn resolve(&self, host: &str) -> Resolving;
}

impl ClientConfig {
    /// Build a client config with the given `rustls::ClientConfig` (with
    /// `alpn_protocols` enforced to `http/1.1`).
    pub fn new(mut tls: rustls::ClientConfig, connect_timeout: Duration) -> Self {
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            tls: TlsConnector::from(Arc::new(tls)),
            connect_timeout,
            write_timeout: None,
            pool: PoolPolicy::default(),
            limits: Limits {
                max_header_bytes: 64 * 1024,
                max_headers: 128,
            },
            resolve: Arc::default(),
            local_address: None,
            resolver: None,
        }
    }

    /// Build the default upstream client using the platform root certificates
    /// and `aws-lc-rs`.
    pub fn default_platform(connect_timeout: Duration) -> Result<Self, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = crate::verifier::platform()?;
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Self::new(tls, connect_timeout))
    }

    pub fn with_pool_policy(mut self, pool: PoolPolicy) -> Self {
        self.pool = pool;
        self
    }

    pub fn with_write_timeout(mut self, write_timeout: Option<Duration>) -> Self {
        self.write_timeout = write_timeout.filter(|d| !d.is_zero());
        self
    }

    /// Dial `host` at `addrs` instead of resolving it. A new pool identity:
    /// connections made otherwise are never reused for it.
    pub fn with_resolve(mut self, host: &str, addrs: Vec<IpAddr>) -> Self {
        let mut resolve = (*self.resolve).clone();
        resolve.retain(|(h, _)| !h.eq_ignore_ascii_case(host));
        resolve.push((host.to_ascii_lowercase(), addrs));
        self.resolve = Arc::new(resolve);
        self.id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// Resolve host names with `resolver`. A new pool identity, as for
    /// `with_resolve`.
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolve>) -> Self {
        self.resolver = Some(resolver);
        self.id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// Connect from `address`. A new pool identity, as for `with_resolve`.
    pub fn with_local_address(mut self, address: IpAddr) -> Self {
        self.local_address = Some(address);
        self.id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn pool_policy(&self) -> PoolPolicy {
        self.pool
    }
}

/// An upstream's parsed base origin: scheme, host, port, authority, and path prefix.
#[derive(Clone, Debug)]
pub struct Origin {
    id: u64,
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub authority: Authority,
    /// The base URL's path without a trailing slash (`""` for none).
    pub path: String,
    /// The forward proxy the origin is reached through, if any.
    proxy: Option<Arc<ProxyRoute>>,
    /// The address connections go to, instead of resolving `host` (which
    /// still names the server for TLS); not used through a proxy.
    dial: Option<IpAddr>,
    /// The Unix domain socket connections go to, instead of TCP.
    unix: Option<Arc<Path>>,
}

/// An HTTP forward proxy: `https` origins are tunnelled through it with
/// `CONNECT`, `http` ones are sent to it in absolute form.
#[derive(Debug)]
pub struct ProxyRoute {
    /// The proxy's host (IPv6 in brackets) and port.
    pub host: String,
    pub port: u16,
    /// `Proxy-Authorization`, from credentials in the proxy URL.
    pub authorization: Option<HeaderValue>,
}

impl Origin {
    pub fn parse(base: &str) -> Option<Self> {
        let uri: Uri = base.parse().ok()?;
        let https = match uri.scheme_str()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let raw_authority = uri.authority()?;
        let host = raw_authority.host().to_string();
        if host.is_empty() {
            return None;
        }
        // Strip any embedded `userinfo@` so credentials are never transmitted
        // in the HTTP `Host` header or plain-HTTP proxy request-target.
        let clean_authority = match raw_authority.port_u16() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let authority: wafi_http_types::uri::Authority = clean_authority.parse().ok()?;
        let port = raw_authority
            .port_u16()
            .unwrap_or(if https { 443 } else { 80 });
        Some(Self {
            id: NEXT_ORIGIN_ID.fetch_add(1, Ordering::Relaxed),
            https,
            host,
            port,
            authority,
            path: uri.path().trim_end_matches('/').to_string(),
            proxy: None,
            dial: None,
            unix: None,
        })
    }

    /// A server speaking plain HTTP/1.1 on the Unix domain socket at `path`
    /// (absolute), named `localhost`. For servers the operator configured:
    /// [`parse`](Self::parse) never makes one from a URL.
    pub fn unix(path: &str) -> Option<Self> {
        // `sun_path` holds 108 bytes with the terminating NUL.
        let fits = path.len() < 108 && !path.as_bytes().contains(&0);
        if !cfg!(unix) || !path.starts_with('/') || !fits {
            return None;
        }
        Some(Self {
            id: NEXT_ORIGIN_ID.fetch_add(1, Ordering::Relaxed),
            https: false,
            host: "localhost".to_string(),
            port: 0,
            authority: "localhost".parse().ok()?,
            path: String::new(),
            proxy: None,
            dial: None,
            unix: Some(Path::new(path).into()),
        })
    }

    /// The socket it is reached at ([`unix`](Self::unix)).
    pub fn unix_path(&self) -> Option<&Path> {
        self.unix.as_deref()
    }

    /// The same origin at one of its addresses, with a pool identity of its
    /// own. The client's resolver policy is still applied to the address.
    pub fn at(mut self, address: IpAddr) -> Self {
        self.dial = Some(address);
        self.id = NEXT_ORIGIN_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// The address it is pinned to ([`at`](Self::at)).
    pub fn address(&self) -> Option<IpAddr> {
        self.dial
    }

    /// The same origin reached through `proxy`, with a pool identity of its
    /// own.
    pub fn with_proxy(mut self, proxy: Arc<ProxyRoute>) -> Self {
        self.proxy = Some(proxy);
        self.id = NEXT_ORIGIN_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// `host:port`, as `CONNECT` names it.
    fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Extract the hostname without IPv6 brackets for `TcpStream::connect`
    /// and `ServerName::try_from`.
    fn connect_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }
}

/// Why an upstream request got no response.
#[derive(Debug)]
pub enum Error {
    /// Failed to establish a TCP/TLS connection (nothing was sent).
    Connect(io::Error),
    /// The connection or HTTP protocol failed after sending (or while sending).
    Failed(Box<dyn std::error::Error + Send + Sync>),
    /// The request body failed, or the exchange ended while its sender was
    /// holding it back: not a failure of the server's.
    Body(Box<dyn std::error::Error + Send + Sync>),
}

impl Error {
    pub fn is_connect(&self) -> bool {
        matches!(self, Self::Connect(_))
    }

    /// Whether the request body's sender, not the server, is at fault.
    pub fn is_body(&self) -> bool {
        matches!(self, Self::Body(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "connect: {e}"),
            Self::Failed(e) => e.fmt(f),
            Self::Body(e) => write!(f, "request body: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Send an HTTP/1.1 request to `origin` inline on the current task, reusing
/// an idle connection from this thread's pool when available.
pub async fn send<B>(
    client: &ClientConfig,
    origin: &Origin,
    req: Request<B>,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    send_inner(client, origin, req, false).await
}

/// Like [`send`], but omits RFC 9110 §7.6.1 hop-by-hop response headers (and
/// headers nominated by `Connection`) while constructing the response
/// `HeaderMap`, avoiding a second post-parse `strip_hop_by_hop` pass on proxy
/// responses.
pub async fn send_proxied<B>(
    client: &ClientConfig,
    origin: &Origin,
    req: Request<B>,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    send_inner(client, origin, req, true).await
}

async fn send_inner<B>(
    client: &ClientConfig,
    origin: &Origin,
    req: Request<B>,
    strip_hop_by_hop: bool,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (parts, mut body) = req.into_parts();
    // Determine if the body is known-empty or can be taken inline without
    // losing replayability on a stale keep-alive connection.
    let mut replay_body: Option<Bytes> =
        if body.is_end_stream() || body.size_hint().exact() == Some(0) {
            Some(Bytes::new())
        } else {
            None
        };

    // If the body has a small exact size <= 64 KiB and is not yet marked empty,
    // collect it once (keeping single-frame `Bytes` zero-copy without a `Vec`).
    if replay_body.is_none()
        && let Some(exact) = body.size_hint().exact()
        && exact <= INLINE_BODY_CAP as u64
    {
        let mut single: Option<Bytes> = None;
        let mut multi: Option<Vec<u8>> = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| Error::Body(e.into()))?;
            if let Ok(data) = frame.into_data() {
                if data.is_empty() {
                    continue;
                }
                if let Some(buf) = multi.as_mut() {
                    buf.extend_from_slice(&data);
                } else if let Some(first) = single.take() {
                    let mut buf =
                        Vec::with_capacity((exact as usize).max(first.len() + data.len()));
                    buf.extend_from_slice(&first);
                    buf.extend_from_slice(&data);
                    multi = Some(buf);
                } else {
                    single = Some(data);
                }
            }
        }
        replay_body = Some(match (multi, single) {
            (Some(buf), _) => Bytes::from(buf),
            (None, Some(b)) => b,
            (None, None) => Bytes::new(),
        });
    }

    let pool_key = PoolKey::new(client.id, origin);
    let is_head = parts.method == Method::HEAD;

    // 1. Try a checked-out idle connection first.
    if let Some(mut conn) = checkout(&pool_key, client.pool) {
        match send_on_conn(
            &mut conn,
            origin,
            &parts,
            replay_body.as_deref(),
            if replay_body.is_none() {
                Some(&mut body)
            } else {
                None
            },
            client.limits,
            client.write_timeout,
            is_head,
            strip_hop_by_hop,
            true,
        )
        .await
        {
            Ok(resp) => return Ok(finish_response(conn, pool_key, client.pool, resp)),
            Err(SendConnError::Retryable(_))
                if replay_body.is_some() && parts.method.is_idempotent() =>
            {
                // Idle connection was closed by upstream right as we used it;
                // transparently redial once for idempotent methods (RFC 9110 §9.2.2).
                drop(conn);
            }
            Err(e) => return Err(e.into_error()),
        }
    }

    // 2. Cold path: dial a fresh connection (boxed so TCP/DNS/TLS connect and
    //    duplicate `send_on_conn` state stay off every keep-alive stack frame).
    Box::pin(dial_and_send(
        client,
        origin,
        pool_key,
        parts,
        replay_body,
        body,
        is_head,
        strip_hop_by_hop,
    ))
    .await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn dial_and_send<B>(
    client: &ClientConfig,
    origin: &Origin,
    pool_key: PoolKey,
    parts: wafi_http_types::request::Parts,
    replay_body: Option<Bytes>,
    mut body: B,
    is_head: bool,
    strip_hop_by_hop: bool,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let patient = parts.extensions.get::<NoConnectPatience>().is_none();
    let mut conn = connect_patiently(client, origin, patient).await?;
    let resp = send_on_conn(
        &mut conn,
        origin,
        &parts,
        replay_body.as_deref(),
        if replay_body.is_none() {
            Some(&mut body)
        } else {
            None
        },
        client.limits,
        client.write_timeout,
        is_head,
        strip_hop_by_hop,
        false,
    )
    .await
    .map_err(SendConnError::into_error)?;
    Ok(finish_response(conn, pool_key, client.pool, resp))
}

/// A request extension: dial once, without waiting out
/// [`PoolPolicy::connect_patience`], because the caller has another upstream
/// to try next (failing over beats waiting for this one).
#[derive(Clone, Copy, Debug)]
pub struct NoConnectPatience;

/// A dial failure worth trying again: the upstream refused, reset or did
/// not answer the connection (a restart, a blip). Others (DNS refusals of
/// the resolver policy, TLS and certificate errors) are not.
fn transient_connect(origin: &Origin, e: &Error) -> bool {
    let Error::Connect(e) = e else { return false };
    match e.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::TimedOut => true,
        // A restarting server's socket is not there yet, or its backlog is
        // full.
        io::ErrorKind::NotFound | io::ErrorKind::WouldBlock => origin.unix.is_some(),
        _ => false,
    }
}

/// [`UpstreamConn::connect`], tried again after a transient failure with
/// backoff (25 ms doubling to 1 s, with jitter so waiting requests do not
/// dial in step) until `connect_patience` has passed since the first try.
/// Nothing reached the upstream, so any request may wait this way.
async fn connect_patiently(
    client: &ClientConfig,
    origin: &Origin,
    patient: bool,
) -> Result<UpstreamConn, Error> {
    let patience = if patient {
        client.pool.connect_patience
    } else {
        Duration::ZERO
    };
    let start = tokio::time::Instant::now();
    let mut last = match UpstreamConn::connect(client, origin).await {
        Err(e) if !patience.is_zero() && transient_connect(origin, &e) => e,
        done => return done,
    };
    let deadline = start + patience;
    let mut backoff = Duration::from_millis(25);
    loop {
        // Up to a quarter less, so waiters spread out.
        let jitter = backoff.mul_f64(0.25 * wafi_common::rand::f64());
        let pause = backoff - jitter;
        if tokio::time::Instant::now() + pause >= deadline {
            return Err(last);
        }
        tokio::time::sleep(pause).await;
        backoff = (backoff * 2).min(Duration::from_secs(1));
        match UpstreamConn::connect(client, origin).await {
            Err(e) if transient_connect(origin, &e) => last = e,
            done => return done,
        }
    }
}

#[cold]
#[inline(never)]
async fn write_streaming_body<B>(
    conn: &mut UpstreamConn,
    stream: &mut B,
    streaming_len: Option<u64>,
    pace: &SenderPace,
) -> Result<(), SendConnError>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    conn.io
        .write_all(&conn.write_buf)
        .await
        .map_err(SendConnError::Retryable)?;
    // The head is out; a body may take long to come: hold no buffer for it.
    conn.write_buf.release();
    let use_chunked = streaming_len.is_none();
    let mut written: u64 = 0;
    while let Some(frame) = pace.waiting_for(stream.frame()).await {
        let frame = frame.map_err(|e| SendConnError::Body(e.into()))?;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            if let Some(expected) = streaming_len {
                written = written.saturating_add(data.len() as u64);
                if written > expected {
                    return Err(SendConnError::Body(
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "request body exceeded declared Content-Length",
                        )
                        .into(),
                    ));
                }
            }
            if use_chunked {
                // Size line, data and CRLF in one vectored write (was three
                // writes), the size line formatted on the stack.
                let mut line = [0u8; 18];
                let len = {
                    use std::io::Write;
                    let mut cursor = std::io::Cursor::new(&mut line[..]);
                    let _ = write!(cursor, "{:x}\r\n", data.len());
                    cursor.position() as usize
                };
                write_all_slices(&mut conn.io, &line[..len], &[&data[..], &b"\r\n"[..]])
                    .await
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
            } else {
                conn.io
                    .write_all(&data)
                    .await
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
            }
        }
    }
    if let Some(expected) = streaming_len
        && written != expected
    {
        return Err(SendConnError::Body(
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "request body ended before declared Content-Length",
            )
            .into(),
        ));
    }
    if use_chunked {
        conn.io
            .write_all(b"0\r\n\r\n")
            .await
            .map_err(|e| SendConnError::Fatal(e.into()))?;
    }
    Ok(())
}

struct ParsedUpstreamResponse {
    status: StatusCode,
    headers: wafi_http_types::HeaderMap,
    framing: BodyFraming,
    keep_alive: bool,
}

enum SendConnError {
    Retryable(io::Error),
    Fatal(Box<dyn std::error::Error + Send + Sync>),
    /// The request body itself failed or disagreed with its length.
    Body(Box<dyn std::error::Error + Send + Sync>),
}

/// A body's sender kept waiting this long in all is what ends an exchange
/// that fails: servers bound how long a request may take to arrive.
const SENDER_HELD_BACK: Duration = Duration::from_secs(1);

/// How a streamed request body's sender kept up.
#[derive(Default)]
struct SenderPace {
    /// Waiting for the sender now.
    waiting: AtomicBool,
    waited_us: AtomicU64,
}

impl SenderPace {
    async fn waiting_for<T>(&self, next: impl Future<Output = T>) -> T {
        self.waiting.store(true, Ordering::Relaxed);
        let from = tokio::time::Instant::now();
        let next = next.await;
        self.waiting.store(false, Ordering::Relaxed);
        let waited = u64::try_from(from.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.waited_us.fetch_add(waited, Ordering::Relaxed);
        next
    }

    /// `e`, as the sender's when it held the exchange back.
    fn attribute(&self, e: SendConnError) -> SendConnError {
        let waited = Duration::from_micros(self.waited_us.load(Ordering::Relaxed));
        if self.waiting.load(Ordering::Relaxed) || waited >= SENDER_HELD_BACK {
            SendConnError::Body(e.into_boxed())
        } else {
            e
        }
    }
}

impl SendConnError {
    fn into_error(self) -> Error {
        match self {
            Self::Body(e) => Error::Body(e),
            e => Error::Failed(e.into_boxed()),
        }
    }

    fn into_boxed(self) -> Box<dyn std::error::Error + Send + Sync> {
        match self {
            Self::Retryable(e) => e.into(),
            Self::Fatal(e) | Self::Body(e) => e,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_on_conn<B>(
    conn: &mut UpstreamConn,
    origin: &Origin,
    parts: &wafi_http_types::request::Parts,
    buffered_body: Option<&[u8]>,
    mut streaming_body: Option<&mut B>,
    limits: Limits,
    write_timeout: Option<Duration>,
    is_head: bool,
    strip_hop_by_hop: bool,
    reused: bool,
) -> Result<ParsedUpstreamResponse, SendConnError>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    conn.write_buf.ensure();
    conn.write_buf.clear();
    let streaming_len = if let Some(b) = buffered_body {
        Some(b.len() as u64)
    } else if let Some(stream) = streaming_body.as_ref() {
        stream.size_hint().exact()
    } else {
        Some(0)
    };

    write_request_head(&mut conn.write_buf, origin, parts, streaming_len)
        .map_err(SendConnError::Fatal)?;

    let pace = SenderPace::default();
    let written: Result<(), SendConnError> = async {
        // Fast path: coalesce tiny buffered bodies (<= 2 KiB) into `write_buf`, or
        // send larger bodies zero-copy via `poll_write_vectored` in a single write.
        if let Some(body) = buffered_body {
            if let Some(wt) = write_timeout {
                Box::pin(write_buffered_with_timeout(conn, body, wt)).await?;
            } else if body.is_empty() {
                conn.io
                    .write_all(&conn.write_buf)
                    .await
                    .map_err(SendConnError::Retryable)?;
            } else if body.len() > 2048 && conn.io.is_write_vectored() {
                write_all_slices(&mut conn.io, &conn.write_buf, &[body])
                    .await
                    .map_err(SendConnError::Retryable)?;
            } else if body.len() <= 32 * 1024 {
                conn.write_buf.extend_from_slice(body);
                conn.io
                    .write_all(&conn.write_buf)
                    .await
                    .map_err(SendConnError::Retryable)?;
            } else {
                conn.io
                    .write_all(&conn.write_buf)
                    .await
                    .map_err(SendConnError::Retryable)?;
                conn.io
                    .write_all(body)
                    .await
                    .map_err(SendConnError::Retryable)?;
            }
        } else if let Some(stream) = streaming_body.as_mut() {
            if let Some(wt) = write_timeout {
                tokio::time::timeout(
                    wt,
                    Box::pin(write_streaming_body(conn, stream, streaming_len, &pace)),
                )
                .await
                .map_err(|_| {
                    SendConnError::Fatal(
                        io::Error::new(io::ErrorKind::TimedOut, "upstream request write timeout")
                            .into(),
                    )
                })??;
            } else {
                Box::pin(write_streaming_body(conn, stream, streaming_len, &pace)).await?;
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = written {
        // An upstream that refuses a request need not read its body (a 413
        // or 401, then a close): what it answered is the response.
        if !matches!(e, SendConnError::Body(_))
            && let Some(answer) = Box::pin(early_response(
                conn,
                reused,
                is_head,
                limits,
                strip_hop_by_hop,
            ))
            .await
        {
            return Ok(answer);
        }
        return Err(pace.attribute(e));
    }

    // The request is out: while the upstream thinks, the connection holds
    // no buffer (the read buffer is released in `read_more_lazy`).
    conn.write_buf.release();
    let extensions = Some(&parts.extensions);
    read_response_head(conn, is_head, limits, strip_hop_by_hop, extensions)
        .await
        .map_err(|e| pace.attribute(e))
}

/// The final response's head, skipping `1xx` interim responses (`101` is
/// refused: no upgrade was asked for). A `103` goes to the request's
/// [`EarlyHints`], if it carries one.
async fn read_response_head(
    conn: &mut UpstreamConn,
    is_head: bool,
    limits: Limits,
    strip_hop_by_hop: bool,
    extensions: Option<&wafi_http_types::Extensions>,
) -> Result<ParsedUpstreamResponse, SendConnError> {
    let mut first_read = true;
    let mut interim = 0;
    let mut reader = HeadReader::default();
    loop {
        if !conn.read_buf.is_empty() {
            match reader.response(
                conn.read_buf.filled(),
                is_head,
                &mut conn.parsed_headers,
                limits,
            ) {
                Ok(ParseStatus::Complete(head)) => {
                    if (100..200).contains(&head.status) && head.status != 101 {
                        interim += 1;
                        if interim > MAX_INTERIM_RESPONSES {
                            return Err(SendConnError::Fatal(
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "too many interim responses",
                                )
                                .into(),
                            ));
                        }
                        if head.status == 103
                            && let Some(hints) = extensions.and_then(|e| e.get::<EarlyHints>())
                            && let Ok(fields) =
                                conn.parsed_headers.to_header_map(conn.read_buf.filled())
                        {
                            hints.send(&fields);
                        }
                        // Read on to the final response.
                        conn.read_buf.consume(head.head_len);
                        continue;
                    }
                    if head.status == 101 {
                        return Err(SendConnError::Fatal(
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected 101 Switching Protocols on non-upgrade request",
                            )
                            .into(),
                        ));
                    }
                    let status = StatusCode::from_u16(head.status)
                        .map_err(|e| SendConnError::Fatal(e.into()))?;
                    let header_map = if strip_hop_by_hop {
                        conn.parsed_headers
                            .to_header_map_stripped(conn.read_buf.filled())
                    } else {
                        conn.parsed_headers.to_header_map(conn.read_buf.filled())
                    }
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
                    conn.read_buf.consume(head.head_len);
                    return Ok(ParsedUpstreamResponse {
                        status,
                        headers: header_map,
                        framing: head.framing,
                        keep_alive: head.keep_alive,
                    });
                }
                Ok(ParseStatus::Incomplete) => {}
                Err(e) => return Err(SendConnError::Fatal(e.into())),
            }
        }
        let n = conn
            .read_buf
            .read_more_lazy(&mut conn.io, 4096)
            .await
            .map_err(|e| {
                if first_read {
                    SendConnError::Retryable(e)
                } else {
                    SendConnError::Fatal(e.into())
                }
            })?;
        if n == 0 {
            let e = io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed connection before response",
            );
            return Err(if first_read {
                SendConnError::Retryable(e)
            } else {
                SendConnError::Fatal(e.into())
            });
        }
        first_read = false;
    }
}

/// How long to look for an answer sent before the upstream stopped taking
/// the request: it is already here.
const EARLY_ANSWER_WAIT: Duration = Duration::from_millis(100);
/// The most `1xx` responses an upstream may send before its answer.
const MAX_INTERIM_RESPONSES: usize = 32;

/// The response an upstream sent before the request was all written. Its
/// connection is not used again.
#[cold]
#[inline(never)]
async fn early_response(
    conn: &mut UpstreamConn,
    reused: bool,
    is_head: bool,
    limits: Limits,
    strip_hop_by_hop: bool,
) -> Option<ParsedUpstreamResponse> {
    conn.write_buf.release();
    let read = read_response_head(conn, is_head, limits, strip_hop_by_hop, None);
    let mut answer = tokio::time::timeout(EARLY_ANSWER_WAIT, read)
        .await
        .ok()?
        .ok()?;
    // On a reused connection a `408` is the server closing it for idleness.
    if reused && answer.status == StatusCode::REQUEST_TIMEOUT {
        return None;
    }
    answer.keep_alive = false;
    Some(answer)
}

#[cold]
#[inline(never)]
async fn write_buffered_with_timeout(
    conn: &mut UpstreamConn,
    body: &[u8],
    write_timeout: Duration,
) -> Result<(), SendConnError> {
    let write_fut = async {
        if body.is_empty() {
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)
        } else if body.len() > 2048 && conn.io.is_write_vectored() {
            write_all_slices(&mut conn.io, &conn.write_buf, &[body])
                .await
                .map_err(SendConnError::Retryable)
        } else if body.len() <= 32 * 1024 {
            conn.write_buf.extend_from_slice(body);
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)
        } else {
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)?;
            conn.io
                .write_all(body)
                .await
                .map_err(SendConnError::Retryable)
        }
    };
    tokio::time::timeout(write_timeout, write_fut)
        .await
        .map_err(|_| {
            SendConnError::Fatal(
                io::Error::new(io::ErrorKind::TimedOut, "upstream request write timeout").into(),
            )
        })?
}

fn finish_response(
    mut conn: UpstreamConn,
    pool_key: PoolKey,
    pool_policy: PoolPolicy,
    parsed: ParsedUpstreamResponse,
) -> Response<ResponseBody> {
    let body = match parsed.framing {
        BodyFraming::Empty => {
            if parsed.keep_alive {
                checkin(pool_key, conn, pool_policy);
            }
            ResponseBody::Complete(None)
        }
        BodyFraming::Fixed(len) => {
            let avail = conn.read_buf.len() as u64;
            if avail >= len && len <= INLINE_BODY_CAP as u64 {
                // Fast path: the entire response body already arrived in the
                // first read with the headers! Return the connection to the
                // thread-local pool immediately (zero `Box<StreamingBody>`).
                let n = len as usize;
                let data = Bytes::copy_from_slice(&conn.read_buf.filled()[..n]);
                conn.read_buf.consume(n);
                if parsed.keep_alive {
                    checkin(pool_key, conn, pool_policy);
                }
                ResponseBody::Complete(Some(data))
            } else {
                ResponseBody::Streaming(Box::new(StreamingBody::new(
                    conn,
                    parsed.keep_alive.then_some(pool_key),
                    pool_policy,
                    StreamBodyState::Fixed(len),
                )))
            }
        }
        BodyFraming::Chunked => ResponseBody::Streaming(Box::new(StreamingBody::new(
            conn,
            parsed.keep_alive.then_some(pool_key),
            pool_policy,
            StreamBodyState::Chunked(ChunkDecoder::new()),
        ))),
        BodyFraming::UntilEof => ResponseBody::Streaming(Box::new(StreamingBody::new(
            conn,
            None,
            pool_policy,
            StreamBodyState::UntilEof,
        ))),
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = parsed.status;
    *resp.headers_mut() = parsed.headers;
    resp
}

/// Serialize an HTTP/1.1 request head into `out` with defensive validation
/// against CRLF/CTL injection.
fn write_request_head(
    out: &mut Vec<u8>,
    origin: &Origin,
    parts: &wafi_http_types::request::Parts,
    body_len: Option<u64>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let method = parts.method.as_str().as_bytes();
    if method.is_empty()
        || !method
            .iter()
            .all(|&b| crate::headers::TCHAR_LUT[b as usize])
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP method").into());
    }
    let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    // Through a forward proxy, a plain-HTTP request names its origin.
    let absolute;
    let target = match &origin.proxy {
        Some(_) if !origin.https => {
            absolute = format!("http://{}{path}", origin.authority);
            absolute.as_bytes()
        }
        _ => path.as_bytes(),
    };
    if !target.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP request target").into(),
        );
    }

    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(target);
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_host = false;
    let mut saw_cl = false;
    for (name, val) in &parts.headers {
        let vb = val.as_bytes();
        if !is_valid_header_value(vb) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid header value (CTL/CRLF)",
            )
            .into());
        }
        if *name == header::HOST {
            has_host = true;
        } else if *name == header::CONTENT_LENGTH {
            // Always emit our authoritative framing below so wire length
            // matches the exact body bytes written (anti-smuggling).
            saw_cl = true;
            continue;
        } else if *name == header::TRANSFER_ENCODING {
            // We control wire Transfer-Encoding ourselves to prevent CL+TE smuggling!
            continue;
        }
        let nb = name.as_str().as_bytes();
        out.extend_from_slice(nb);
        out.extend_from_slice(b": ");
        out.extend_from_slice(vb);
        out.extend_from_slice(b"\r\n");
    }

    if !has_host {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(origin.authority.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(ProxyRoute {
        authorization: Some(auth),
        ..
    }) = origin.proxy.as_deref()
        && !origin.https
    {
        out.extend_from_slice(b"proxy-authorization: ");
        out.extend_from_slice(auth.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    match body_len {
        Some(0) => {
            if saw_cl || matches!(parts.method, Method::POST | Method::PUT | Method::PATCH) {
                out.extend_from_slice(b"content-length: 0\r\n");
            }
        }
        Some(n) => {
            use std::io::Write;
            let _ = write!(out, "content-length: {n}\r\n");
        }
        None => {
            out.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
    }

    out.extend_from_slice(b"\r\n");
    Ok(())
}

/// Format a `HeaderName` / `HeaderValue` pair safely into an HTTP/1.1 buffer.
#[inline]
pub fn write_header(out: &mut Vec<u8>, name: &HeaderName, value: &HeaderValue) -> bool {
    let vb = value.as_bytes();
    if !is_valid_header_value(vb) {
        return false;
    }
    out.extend_from_slice(name.as_str().as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(vb);
    out.extend_from_slice(b"\r\n");
    true
}

/// Strip standard hop-by-hop headers AND any headers nominated by the
/// `Connection` header (RFC 9110 §7.6.1).
pub fn strip_hop_by_hop(headers: &mut wafi_http_types::HeaderMap) {
    // Collect any Connection-nominated header names first.
    let mut extra: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if !t.is_empty()
                    && let Ok(name) = HeaderName::from_bytes(t.as_bytes())
                {
                    extra.push(name);
                }
            }
        }
    }
    for name in extra {
        headers.remove(&name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        HeaderName::from_static("proxy-connection"),
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(&name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{refusing_addr, reserve_addr};
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket};

    fn test_client(policy: PoolPolicy) -> ClientConfig {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        ClientConfig::new(tls, Duration::from_secs(2)).with_pool_policy(policy)
    }

    /// Answers "ok" on the reserved address from `after` on (the upstream
    /// coming back).
    fn serve_ok_after(reserved: TcpSocket, after: Duration) {
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let listener = reserved.listen(16).unwrap();
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if tcp.read(&mut buf).await.unwrap_or(0) > 0 {
                        let _ = tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
        });
    }

    #[tokio::test]
    async fn a_request_waits_for_a_restarting_upstream_within_its_patience() {
        let get = || {
            Request::builder()
                .uri("/")
                .body(crate::Body::empty())
                .unwrap()
        };
        // Without patience: refused at once, as before.
        let addr = refusing_addr();
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let client = test_client(PoolPolicy::default());
        let started = std::time::Instant::now();
        let Err(e) = send(&client, &origin, get()).await else {
            panic!("a closed port answered");
        };
        assert!(e.is_connect(), "{e}");
        assert!(started.elapsed() < Duration::from_millis(500));

        // With patience: the upstream comes back 300 ms later and answers.
        let (reserved, addr) = reserve_addr();
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let client = test_client(PoolPolicy {
            connect_patience: Duration::from_secs(3),
            ..PoolPolicy::default()
        });
        serve_ok_after(reserved, Duration::from_millis(300));
        let resp = send(&client, &origin, get()).await.unwrap();
        assert_eq!(resp.status(), 200);

        // A dead upstream still fails, once the patience is spent.
        let addr = refusing_addr();
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let client = test_client(PoolPolicy {
            connect_patience: Duration::from_millis(400),
            ..PoolPolicy::default()
        });
        let started = std::time::Instant::now();
        let Err(e) = send(&client, &origin, get()).await else {
            panic!("a closed port answered");
        };
        assert!(e.is_connect(), "{e}");
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(200) && waited < Duration::from_millis(1_500),
            "{waited:?}"
        );
    }

    #[test]
    fn only_transient_dial_failures_are_waited_out() {
        let tcp = Origin::parse("http://u.test").unwrap();
        let connect = |kind| Error::Connect(io::Error::new(kind, "x"));
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::TimedOut,
        ] {
            assert!(transient_connect(&tcp, &connect(kind)), "{kind:?}");
        }
        for kind in [
            io::ErrorKind::InvalidInput,
            io::ErrorKind::InvalidData,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(!transient_connect(&tcp, &connect(kind)), "{kind:?}");
        }
        assert!(!transient_connect(&tcp, &Error::Failed("sent".into())));
        // A socket that is not there yet is a restart too.
        let missing = connect(io::ErrorKind::NotFound);
        let unix = Origin::unix("/run/x.sock").unwrap();
        assert!(!transient_connect(&tcp, &missing) && transient_connect(&unix, &missing));
    }

    #[tokio::test]
    async fn streaming_body_idle_timeout_aborts_and_closes_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let n_conn = count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if tcp.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if n_conn == 0 {
                        // Send headers + first chunk, then stall forever.
                        let _ = tcp
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                            )
                            .await;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else {
                        let _ = tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
        });

        let client = test_client(PoolPolicy::default());
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let req = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let mut resp = send(&client, &origin, req).await.unwrap();
        resp.body_mut()
            .apply_stream_timeouts(Some(Duration::from_millis(80)), None);

        let mut body = resp.into_body();
        // First chunk arrives immediately.
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first[..], b"hello");

        // Next read stalls and must fail with TimedOut around 80 ms.
        let start = Instant::now();
        let err = body.frame().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));

        // Subsequent request must open a fresh connection (broken one was NOT pooled).
        let req2 = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let resp2 = send(&client, &origin, req2).await.unwrap();
        let bytes = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"ok");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn streaming_body_total_timeout_defeats_trickle_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            // Trickle 1 byte every 20 ms forever (defeats a 200 ms idle timeout).
            for _ in 0..100 {
                if tcp.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let client = test_client(PoolPolicy::default());
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let req = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let mut resp = send(&client, &origin, req).await.unwrap();
        resp.body_mut().apply_stream_timeouts(
            Some(Duration::from_millis(500)),
            Some(tokio::time::Instant::now() + Duration::from_millis(120)),
        );

        let start = Instant::now();
        let res = resp.into_body().collect().await;
        let err = res.expect_err("trickle stream must trip total timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn pool_max_conn_lifetime_rotates_old_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while tcp.read(&mut buf).await.unwrap_or(0) > 0 {
                        if tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let policy = PoolPolicy {
            max_conn_lifetime: Some(Duration::from_millis(60)),
            ..PoolPolicy::default()
        };
        let client = test_client(policy);
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();

        for _ in 0..2 {
            let req = Request::builder()
                .uri("/")
                .body(crate::Body::empty())
                .unwrap();
            let resp = send(&client, &origin, req).await.unwrap();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], b"ok");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(80)).await;
        let req = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let resp = send(&client, &origin, req).await.unwrap();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"ok");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "connection past max_conn_lifetime must be rotated"
        );
    }
}
