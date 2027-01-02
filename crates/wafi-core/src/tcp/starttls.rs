//! TLS as PostgreSQL and MySQL negotiate it inside their own protocols, on
//! both sides of a `[[tcp]]` listener: `tls = "terminate"` accepts the
//! client's SSLRequest, `upstream_tls` sends one to the server, and the
//! inspector reads the decrypted stream.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Context as _, ensure};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::Io;
use crate::ext::StreamSession;
use crate::l4_protocols::{ProtocolInspector, mysql_err_packet, pg_error_response};

const PG_SSL_REQUEST: u32 = 80_877_103;
const PG_GSSENC_REQUEST: u32 = 80_877_104;
const PG_CANCEL_REQUEST: u32 = 80_877_102;
/// A startup packet is at most this long (as the inspector holds it).
const PG_MAX_STARTUP: usize = 16_384;

const MYSQL_PROTOCOL_41: u32 = 0x0200;
const MYSQL_SSL: u32 = 0x0800;
const MYSQL_SECURE_CONNECTION: u32 = 0x8000;
/// The greeting and the authentication packets are small.
const MYSQL_MAX_AUTH_PACKET: usize = 64 * 1024;
/// Exchanges of one authentication (method switch, key exchange, result).
const MYSQL_MAX_AUTH_ROUNDS: usize = 8;

/// A stream that first hands out bytes already read from it.
pub(super) struct Prefixed<S> {
    first: Bytes,
    then: S,
}

impl<S> Prefixed<S> {
    pub(super) fn new(first: impl Into<Bytes>, then: S) -> Self {
        Self {
            first: first.into(),
            then,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.first.is_empty() {
            let n = self.first.len().min(buf.remaining());
            buf.put_slice(&self.first.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.then).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.then).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.then).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.then).poll_shutdown(cx)
    }
}

/// How a client of a terminating PostgreSQL listener began.
pub(super) enum PgOpening {
    /// The TLS handshake comes next: asked for with SSLRequest, or begun at
    /// once (`sslnegotiation=direct`).
    Tls,
    /// A cancel request, in the clear as libpq before 17 sends it.
    Cancel(Vec<u8>),
    /// A startup in the clear, which has been refused.
    Plain,
}

/// Reads what a PostgreSQL client sends before TLS. Only the request itself is
/// read, so bytes a machine in the middle adds after it reach the TLS
/// handshake and fail it.
pub(super) async fn postgres_client(tcp: &mut TcpStream) -> io::Result<PgOpening> {
    let mut asked_gss = false;
    loop {
        let mut first = [0u8; 1];
        if tcp.peek(&mut first).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        // A TLS handshake record.
        if first[0] == 0x16 {
            return Ok(PgOpening::Tls);
        }
        let mut head = [0u8; 8];
        tcp.read_exact(&mut head).await?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        match (
            len,
            u32::from_be_bytes([head[4], head[5], head[6], head[7]]),
        ) {
            (8, PG_SSL_REQUEST) => {
                tcp.write_all(b"S").await?;
                return Ok(PgOpening::Tls);
            }
            (8, PG_GSSENC_REQUEST) if !asked_gss => {
                asked_gss = true;
                tcp.write_all(b"N").await?;
            }
            // A process id and a secret key of 4 to 256 bytes.
            (16..=268, PG_CANCEL_REQUEST) => {
                let mut request = head.to_vec();
                request.resize(len, 0);
                tcp.read_exact(&mut request[8..]).await?;
                return Ok(PgOpening::Cancel(request));
            }
            _ => {
                // The rest is read so that closing does not reset the
                // connection before the client has the error.
                let mut rest = vec![0; len.clamp(8, PG_MAX_STARTUP) - 8];
                tcp.read_exact(&mut rest).await?;
                let error =
                    pg_error_response("FATAL", "28000", "this server requires an SSL connection");
                tcp.write_all(&error).await?;
                return Ok(PgOpening::Plain);
            }
        }
    }
}

/// Asks a PostgreSQL server for TLS; its handshake comes next.
pub(super) async fn postgres_upstream(tcp: &mut TcpStream) -> anyhow::Result<()> {
    let mut request = [0u8; 8];
    request[..4].copy_from_slice(&8u32.to_be_bytes());
    request[4..].copy_from_slice(&PG_SSL_REQUEST.to_be_bytes());
    tcp.write_all(&request).await?;
    // One byte and no more: anything after it is the handshake's.
    let answer = tcp.read_u8().await?;
    ensure!(answer == b'S', "the PostgreSQL server offers no TLS");
    Ok(())
}

/// One MySQL packet, its four-byte header included.
async fn mysql_packet(io: &mut (impl AsyncRead + Unpin + ?Sized)) -> io::Result<Vec<u8>> {
    let mut packet = vec![0u8; 4];
    io.read_exact(&mut packet).await?;
    let len = u32::from_le_bytes([packet[0], packet[1], packet[2], 0]) as usize;
    if len > MYSQL_MAX_AUTH_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "authentication packet too large",
        ));
    }
    packet.resize(4 + len, 0);
    io.read_exact(&mut packet[4..]).await?;
    Ok(packet)
}

/// Where the low capability flags of a version 10 greeting are.
fn greeting_flags(packet: &[u8]) -> Option<usize> {
    if packet.get(4) != Some(&10) {
        return None;
    }
    let version = packet.get(5..)?.iter().position(|&b| b == 0)?;
    // The version's NUL, the connection id, the first scramble, a filler.
    let at = 5 + version + 1 + 4 + 8 + 1;
    (packet.len() >= at + 2).then_some(at)
}

/// Whether a server's greeting offers TLS.
fn offers_tls(greeting: &[u8]) -> bool {
    greeting_flags(greeting).is_some_and(|at| u32::from(greeting[at + 1]) << 8 & MYSQL_SSL != 0)
}

/// An SSLRequest, sequence 1, that begins as the login `login` will: its
/// flags, largest packet, character set and the 23 bytes after (where MariaDB
/// clients say more). MariaDB takes the session's flags from this packet.
fn ssl_request(login: &[u8; 32]) -> Vec<u8> {
    let mut request = vec![32, 0, 0, 1];
    request.extend_from_slice(login);
    request[5] |= (MYSQL_SSL >> 8) as u8;
    request
}

/// TLS to a health check's upstream: the greeting, then a request of the
/// gateway's own. The greeting is returned, to be read again from the TLS
/// stream.
pub(super) async fn mysql_probe(tcp: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let greeting = mysql_packet(tcp).await?;
    ensure!(offers_tls(&greeting), "the MySQL server offers no TLS");
    let mut login = [0u8; 32];
    let flags = 1 | MYSQL_PROTOCOL_41 | MYSQL_SECURE_CONNECTION;
    login[..4].copy_from_slice(&flags.to_le_bytes());
    login[4..8].copy_from_slice(&(1u32 << 24).to_le_bytes());
    // utf8mb4.
    login[8] = 45;
    tcp.write_all(&ssl_request(&login)).await?;
    Ok(greeting)
}

/// The listener's side of a MySQL login that TLS changes.
pub(super) struct MysqlLogin<'a> {
    /// The client's TLS, when the listener terminates it.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub require_client_cert: bool,
    /// TLS to the server, begun once the client's login says how, and the
    /// name its certificate is for.
    pub upstream_tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    pub inspector: &'a mut dyn ProtocolInspector,
    pub sessions: &'a mut [Box<dyn StreamSession>],
}

/// The connection after the login.
pub(super) enum MysqlClient {
    /// The client's and the server's streams.
    Relay(Box<dyn Io>, Box<dyn Io>),
    /// The connection ends here, with this outcome.
    Closed(&'static str),
    /// [`Closed`](Self::Closed) by what the server sent, which the client is
    /// not to blame for.
    Unscored(&'static str),
}

impl MysqlLogin<'_> {
    /// Sends `packet`, through the plugins, to the client or the server.
    async fn send(
        &mut self,
        to_client: bool,
        packet: &[u8],
        peer: &mut Box<dyn Io>,
    ) -> anyhow::Result<bool> {
        let mut data = Bytes::copy_from_slice(packet);
        if to_client {
            for session in self.sessions.iter_mut().rev() {
                let out = session.upstream(data, false).await?;
                if out.close {
                    return Ok(false);
                }
                data = out.data;
            }
        } else {
            for session in self.sessions.iter_mut() {
                let out = session.downstream(data, false).await?;
                if out.close {
                    return Ok(false);
                }
                data = out.data;
            }
        }
        peer.write_all(&data).await?;
        peer.flush().await?;
        Ok(true)
    }

    /// Passes the login on, the client's TLS begun where it asks: the server
    /// speaks first, and the packets after an SSLRequest are numbered one
    /// higher than without, so the two sides' numbers are translated when only
    /// one of them has TLS. The inspector sees the server's numbering.
    pub(super) async fn run(
        mut self,
        mut client: Box<dyn Io>,
        mut upstream: Box<dyn Io>,
    ) -> anyhow::Result<MysqlClient> {
        let greeting = mysql_packet(&mut upstream).await?;
        ensure!(
            self.upstream_tls.is_none() || offers_tls(&greeting),
            "the MySQL server offers no TLS"
        );
        let action = self.inspector.on_upstream(&greeting);
        let mut greeting = action.forward.to_vec();
        if let Some(at) = greeting_flags(&greeting) {
            // CLIENT_SSL, in the second byte of the low flags.
            let ssl = (MYSQL_SSL >> 8) as u8;
            match self.tls {
                Some(_) => greeting[at + 1] |= ssl,
                None => greeting[at + 1] &= !ssl,
            }
        }
        // The client has said nothing yet.
        if !self.send(true, &greeting, &mut client).await? || action.close {
            return Ok(MysqlClient::Unscored("protocol_blocked"));
        }
        // An error instead of a greeting (the server refuses the host).
        if greeting_flags(&greeting).is_none() {
            return Ok(MysqlClient::Closed("completed"));
        }

        let first = match self.tls.clone() {
            None => 1u8,
            Some(config) => {
                let request = mysql_packet(&mut client).await?;
                let asks = request.len() == 36
                    && request[3] == 1
                    && u32::from(request[5]) << 8 & MYSQL_SSL != 0;
                if !asks {
                    let refusal = mysql_err_packet(
                        request[3].wrapping_add(1),
                        3159,
                        b"HY000",
                        "Connections using insecure transport are prohibited: use TLS",
                    );
                    client.write_all(&refusal).await?;
                    return Ok(MysqlClient::Closed("tls_required"));
                }
                let stream = tokio_rustls::TlsAcceptor::from(config)
                    .accept(client)
                    .await
                    .context("TLS handshake")?;
                if self.require_client_cert && stream.get_ref().1.peer_certificates().is_none() {
                    return Ok(MysqlClient::Closed("no_client_cert"));
                }
                client = Box::new(stream);
                2
            }
        };
        // What the client's numbers are above the server's.
        let upstream_tls = self.upstream_tls.take();
        let shift = first.wrapping_sub(if upstream_tls.is_some() { 2 } else { 1 });

        let mut packet = mysql_packet(&mut client).await?;
        let flags = packet
            .get(4..8)
            .map(|f| u32::from_le_bytes([f[0], f[1], f[2], f[3]]));
        // Only the 4.1 login has the flags this changes.
        if packet[3] != first
            || packet.len() < 36
            || flags.is_none_or(|f| f & MYSQL_PROTOCOL_41 == 0)
        {
            return Ok(MysqlClient::Closed("protocol_blocked"));
        }
        // The client's TLS is not the server's: the inspector sees the login
        // without the flag, and the server gets it as its own side is.
        packet[5] &= !((MYSQL_SSL >> 8) as u8);
        let mut login = true;

        for _ in 0..MYSQL_MAX_AUTH_ROUNDS {
            packet[3] = packet[3].wrapping_sub(shift);
            let action = self.inspector.on_client(&packet);
            if !action.reply_to_client.is_empty() {
                let mut reply = action.reply_to_client.to_vec();
                reply[3] = reply[3].wrapping_add(shift);
                self.send(true, &reply, &mut client).await?;
            }
            if action.close {
                return Ok(MysqlClient::Closed("protocol_blocked"));
            }
            let mut forward = action.forward.to_vec();
            if std::mem::take(&mut login)
                && let Some((config, name)) = upstream_tls.clone()
                && let Some(start) = forward.get(4..36).and_then(|s| s.try_into().ok())
            {
                upstream.write_all(&ssl_request(&start)).await?;
                upstream = Box::new(
                    tokio_rustls::TlsConnector::from(config)
                        .connect(name, upstream)
                        .await
                        .context("TLS to the upstream")?,
                );
                forward[5] |= (MYSQL_SSL >> 8) as u8;
            }
            if !self.send(false, &forward, &mut upstream).await? {
                return Ok(MysqlClient::Closed("completed"));
            }

            loop {
                let answer = mysql_packet(&mut upstream).await?;
                let action = self.inspector.on_upstream(&answer);
                let mut forward = action.forward.to_vec();
                if forward.len() >= 4 {
                    forward[3] = forward[3].wrapping_add(shift);
                }
                if !self.send(true, &forward, &mut client).await? || action.close {
                    return Ok(MysqlClient::Closed("protocol_blocked"));
                }
                match answer.get(4..) {
                    // The result: the session (or its end) is the relay's.
                    Some([0x00 | 0xff, ..]) => {
                        return Ok(MysqlClient::Relay(client, upstream));
                    }
                    // The password was cached: the OK follows.
                    Some([0x01, 0x03]) => continue,
                    // Another method, or more of this one: the client's turn.
                    Some([0x01 | 0xfe, ..]) => break,
                    // Not a reply to a login.
                    _ => return Ok(MysqlClient::Unscored("protocol_blocked")),
                }
            }
            packet = mysql_packet(&mut client).await?;
        }
        // The server asked for more than any login method takes.
        Ok(MysqlClient::Unscored("protocol_blocked"))
    }
}
