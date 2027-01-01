//! An upstream connection: its transport, dialling (directly or through a
//! forward proxy), and the per-thread pool of idle ones.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;

use super::{ClientConfig, Error, Origin, PoolPolicy, ProxyRoute, configure_tcp_socket};
use crate::buf::{ConnBuf, PooledBuf};
use crate::headers::ParsedHeaders;

/// Raw upstream transport: plain TCP, TLS 1.2/1.3, or a Unix domain socket.
pub enum UpstreamStream {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl UpstreamStream {
    /// Non-blocking liveness probe for idle upstream connections:
    /// returns `false` if the peer has already sent FIN/RST, TLS close_notify,
    /// or unsolicited plaintext bytes (including bytes already buffered inside
    /// `rustls`), which must never be reused.
    fn is_cleanly_idle(&mut self) -> bool {
        let mut probe = [0u8; 1];
        match self {
            Self::Tcp(tcp) => {
                matches!(tcp.try_read(&mut probe), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            }
            #[cfg(unix)]
            Self::Unix(unix) => {
                matches!(unix.try_read(&mut probe), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            }
            Self::Tls(tls) => {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let mut read_buf = ReadBuf::new(&mut probe);
                matches!(
                    Pin::new(tls.as_mut()).poll_read(&mut cx, &mut read_buf),
                    Poll::Pending
                )
            }
        }
    }
}

impl AsyncRead for UpstreamStream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
        }
    }
}

/// One upstream HTTP/1.1 connection carrying its own warm unzeroed read and
/// write buffers and reusable parsed header slots.
pub(super) struct UpstreamConn {
    pub(super) io: UpstreamStream,
    pub(super) read_buf: ConnBuf,
    pub(super) write_buf: PooledBuf,
    pub(super) parsed_headers: ParsedHeaders,
    created_at: Instant,
}

impl UpstreamConn {
    pub(super) async fn connect(client: &ClientConfig, origin: &Origin) -> Result<Self, Error> {
        #[cfg(unix)]
        if let Some(path) = origin.unix_path() {
            let socket = tokio::time::timeout(client.connect_timeout, UnixStream::connect(path))
                .await
                .map_err(|_| {
                    Error::Connect(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))
                })?
                .map_err(Error::Connect)?;
            return Ok(Self::over(UpstreamStream::Unix(socket)));
        }
        let host = origin.connect_host();
        let pinned = origin.dial.map(|ip| ip.to_string());
        let dial_host = pinned.as_deref().unwrap_or(host);
        let timed_out = |what| Error::Connect(io::Error::new(io::ErrorKind::TimedOut, what));
        let tcp = match &origin.proxy {
            None if client.resolve.is_empty()
                && client.local_address.is_none()
                && client.resolver.is_none() =>
            {
                tokio::time::timeout(
                    client.connect_timeout,
                    TcpStream::connect((dial_host, origin.port)),
                )
                .await
            }
            None => {
                tokio::time::timeout(client.connect_timeout, dial(client, dial_host, origin.port))
                    .await
            }
            Some(proxy) => {
                let proxy_host = proxy
                    .host
                    .strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(&proxy.host);
                tokio::time::timeout(client.connect_timeout, async {
                    let mut tcp = dial(client, proxy_host, proxy.port).await?;
                    if origin.https {
                        tunnel(&mut tcp, origin, proxy).await?;
                    }
                    Ok(tcp)
                })
                .await
            }
        }
        .map_err(|_| timed_out("connect timeout"))?
        .map_err(Error::Connect)?;
        configure_tcp_socket(&tcp, client.pool);
        let io = if origin.https {
            let server_name = ServerName::try_from(host.to_string()).map_err(|_| {
                Error::Connect(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TLS server name: {host}"),
                ))
            })?;
            let tls =
                tokio::time::timeout(client.connect_timeout, client.tls.connect(server_name, tcp))
                    .await
                    .map_err(|_| {
                        Error::Connect(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TLS handshake timeout",
                        ))
                    })?
                    .map_err(Error::Connect)?;
            UpstreamStream::Tls(Box::new(tls))
        } else {
            UpstreamStream::Tcp(tcp)
        };
        Ok(Self::over(io))
    }

    /// A connection over `io`. (Buffers are taken when the first request is
    /// written and its answer read: a connection waiting for a slow request
    /// body holds none.)
    fn over(io: UpstreamStream) -> Self {
        Self {
            io,
            read_buf: ConnBuf::new_large_unallocated(),
            write_buf: PooledBuf::unallocated(),
            parsed_headers: ParsedHeaders::with_capacity(24),
            created_at: Instant::now(),
        }
    }
}

/// Connect to `host:port`: the client's addresses for the host if it has
/// some, else the resolver's, in turn; from its local address if set.
async fn dial(client: &ClientConfig, host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = match client
        .resolve
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(host))
    {
        Some((_, ips)) => ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect(),
        None => match &client.resolver {
            Some(resolver) => resolver
                .resolve(host)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
            None => tokio::net::lookup_host((host, port)).await?.collect(),
        },
    };
    let mut last = None;
    for addr in addrs {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }?;
        if let Some(local) = client.local_address {
            if local.is_ipv4() != addr.is_ipv4() {
                continue;
            }
            socket.bind(SocketAddr::new(local, 0))?;
        }
        match socket.connect(addr).await {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address for {host}"),
        )
    }))
}

/// Open a `CONNECT` tunnel to `origin` through the proxy `tcp` is
/// connected to.
async fn tunnel(tcp: &mut TcpStream, origin: &Origin, proxy: &ProxyRoute) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let target = origin.host_port();
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n").into_bytes();
    if let Some(auth) = &proxy.authorization {
        request.extend_from_slice(b"proxy-authorization: ");
        request.extend_from_slice(auth.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    tcp.write_all(&request).await?;
    // The proxy's answer, to the blank line (nothing follows it before the
    // TLS handshake, which we start).
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8 * 1024 || tcp.read(&mut byte).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy closed or sent an oversized CONNECT response",
            ));
        }
        head.push(byte[0]);
    }
    let status = head
        .strip_prefix(b"HTTP/1.")
        .and_then(|rest| rest.get(2..5))
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(200..=299) => Ok(()),
        Some(code) => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("proxy refused CONNECT to {target}: {code}"),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid CONNECT response",
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct PoolKey {
    client_id: u64,
    origin_id: u64,
}

impl PoolKey {
    #[inline]
    pub(super) fn new(client_id: u64, origin: &Origin) -> Self {
        Self {
            client_id,
            origin_id: origin.id,
        }
    }
}

struct IdleEntry {
    conn: UpstreamConn,
    since: Instant,
    expires_at: Instant,
}

thread_local! {
    static IDLE: RefCell<Vec<(PoolKey, VecDeque<IdleEntry>)>> = const { RefCell::new(Vec::new()) };
    static CHECKIN_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) fn checkout(key: &PoolKey, policy: PoolPolicy) -> Option<UpstreamConn> {
    if policy.max_idle_per_origin == 0 {
        return None;
    }
    IDLE.try_with(|lists| {
        let mut lists = lists.borrow_mut();
        let list = &mut lists.iter_mut().find(|(k, _)| k == key)?.1;
        let now = Instant::now();
        while let Some(mut idle) = list.pop_back() {
            if now.duration_since(idle.since) >= policy.idle_timeout {
                list.clear();
                return None;
            }
            if now >= idle.expires_at
                || policy
                    .max_conn_lifetime
                    .is_some_and(|max| now.duration_since(idle.conn.created_at) >= max)
            {
                continue;
            }
            if idle.conn.read_buf.is_empty() && idle.conn.io.is_cleanly_idle() {
                return Some(idle.conn);
            }
        }
        None
    })
    .ok()
    .flatten()
}

pub(super) fn checkin(key: PoolKey, mut conn: UpstreamConn, policy: PoolPolicy) {
    // Security invariant: never pool a connection with leftover unread bytes.
    if !conn.read_buf.is_empty() || policy.max_idle_per_origin == 0 {
        return;
    }
    // An idle connection keeps no buffers: they go back to the thread's pool
    // and the next request takes them again.
    conn.read_buf.release();
    conn.write_buf.release();
    let now = Instant::now();
    if policy
        .max_conn_lifetime
        .is_some_and(|max| now.duration_since(conn.created_at) >= max)
    {
        return;
    }
    let idle_deadline = now + policy.idle_timeout;
    let expires_at = match policy.max_conn_lifetime {
        Some(max) => idle_deadline.min(conn.created_at + max),
        None => idle_deadline,
    };
    let should_sweep = CHECKIN_COUNT
        .try_with(|c| {
            let n = c.get().wrapping_add(1);
            c.set(n);
            n % 32 == 0
        })
        .unwrap_or(false);
    let _ = IDLE.try_with(|lists| {
        let mut lists = lists.borrow_mut();
        if should_sweep && lists.len() > 1 {
            lists.retain_mut(|(k, list)| {
                list.retain(|idle| now < idle.expires_at);
                !list.is_empty() || *k == key
            });
        }
        let idx = match lists.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                lists.push((key, VecDeque::new()));
                lists.len() - 1
            }
        };
        let list = &mut lists[idx].1;
        while list
            .front()
            .is_some_and(|idle| now.duration_since(idle.since) >= policy.idle_timeout)
        {
            list.pop_front();
        }
        if list.len() < policy.max_idle_per_origin {
            list.push_back(IdleEntry {
                conn,
                since: now,
                expires_at,
            });
        }
    });
}
