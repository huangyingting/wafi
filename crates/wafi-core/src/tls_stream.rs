//! Server TLS on rustls's unbuffered API, with buffers that an idle
//! connection gives back.
//!
//! rustls's buffered `ServerConnection` keeps its receive buffer (4 KiB once
//! a record has arrived) for as long as the connection lasts, idle or not;
//! nginx frees OpenSSL's buffers on an idle connection
//! (`SSL_MODE_RELEASE_BUFFERS`). Here the buffers are ours: bytes received
//! go into a buffer from the thread's pool that goes back once every record
//! in it is processed and the socket has nothing more, and the records to
//! send into one that goes back once they are sent. An idle connection then
//! holds rustls's state and no buffer (issue #120).
//!
//! The TLS protocol and all of its cryptography stay rustls's: this moves
//! bytes between the socket and rustls, and keeps rustls's limits (64 KiB
//! for a handshake message, one record otherwise). The ClientHello is read by
//! rustls's `Acceptor` first, for the gateway to pick a configuration by it
//! (as `LazyConfigAcceptor` does); the connection then processes the same
//! bytes from the start, so both read the one ClientHello the same way.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::BufMut;
use rustls::server::{Accepted, Acceptor, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The largest handshake message rustls takes (its `MAX_HANDSHAKE_SIZE`):
/// what may be buffered while the handshake goes on.
const MAX_HANDSHAKE_BYTES: usize = 0xffff;
/// The largest record TLS allows on the wire (2^14 bytes of plaintext, 2048
/// of expansion, the 5-byte header; rustls's `MAX_WIRE_SIZE`): what may be
/// buffered once the handshake is done, as rustls's own reader.
const MAX_RECORD_BYTES: usize = 16384 + 2048 + 5;
/// The most plaintext one record carries.
const MAX_FRAGMENT: usize = 16384;
/// Room made for each read from the socket at least (as rustls's reader).
const READ_SIZE: usize = 4096;
/// Encrypted bytes a writer may have waiting before a write waits for the
/// socket (rustls's default buffer limit).
const SEND_LIMIT: usize = 64 * 1024;
/// A send buffer's first size: a full record and its overhead.
const SEND_BUF: usize = MAX_FRAGMENT + 512;
/// Send buffers kept for reuse a thread, and the largest kept.
const MAX_POOLED_SEND_BUFS: usize = 64;
const MAX_POOLED_SEND_CAP: usize = SEND_LIMIT + 4 * 1024;
/// The largest slice a vectored write copies to gather it with others into
/// a record; larger ones are encrypted where they are.
const GATHER_MAX: usize = 4096;
/// Bytes a record may add to its plaintext (header, content type, nonce,
/// tag), rounded up: room asked for ahead of an encryption.
const RECORD_OVERHEAD: usize = 64;

thread_local! {
    /// Send buffers given back, initialised (`len() == capacity()`): records
    /// are written into them without zeroing them first.
    static SEND_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    /// Where a vectored write gathers small slices into one record.
    static GATHER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn take_send_buf() -> Vec<u8> {
    SEND_POOL
        .try_with(|pool| pool.borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_else(|| vec![0; SEND_BUF])
}

fn put_send_buf(buf: Vec<u8>) {
    if buf.len() > MAX_POOLED_SEND_CAP {
        return;
    }
    let _ = SEND_POOL.try_with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < MAX_POOLED_SEND_BUFS {
            pool.push(buf);
        }
    });
}

/// Read what the socket has into `buf`'s spare room, at most `room` bytes.
fn poll_read_into(
    io: &TcpStream,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    room: usize,
) -> Poll<io::Result<usize>> {
    loop {
        ready!(io.poll_read_ready(cx))?;
        if buf.capacity() == 0 {
            *buf = wafi_http::buf::take_buf();
        }
        let want = room.min(READ_SIZE);
        if buf.capacity() - buf.len() < want {
            buf.reserve(want);
        }
        match io.try_read_buf(&mut buf.limit(room)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result),
        }
    }
}

/// Shift any unsent bytes in `outgoing[sent..filled]` to index 0 so partial
/// TCP writes cannot leave an ever-growing prefix behind.
fn compact_outgoing(outgoing: &mut [u8], sent: &mut usize, filled: &mut usize) {
    if *sent > 0 {
        outgoing.copy_within(*sent..*filled, 0);
        *filled -= *sent;
        *sent = 0;
    }
}

/// Encode what rustls has to send after `outgoing[..filled]`; false if it
/// was encoded already.
fn encode<D>(
    data: &mut rustls::unbuffered::EncodeTlsData<'_, D>,
    outgoing: &mut Vec<u8>,
    sent: &mut usize,
    filled: &mut usize,
) -> bool {
    if outgoing.is_empty() {
        *outgoing = take_send_buf();
    } else {
        compact_outgoing(outgoing, sent, filled);
    }
    loop {
        match data.encode(&mut outgoing[*filled..]) {
            Ok(n) => {
                *filled += n;
                return true;
            }
            Err(EncodeError::InsufficientSize(e)) => outgoing.resize(*filled + e.required_size, 0),
            Err(EncodeError::AlreadyEncoded) => return false,
        }
    }
}

/// Hand a buffer of received bytes back to the thread's pool.
fn release(buf: &mut Vec<u8>) {
    if buf.capacity() != 0 {
        wafi_http::buf::put_buf(std::mem::take(buf));
    }
}

/// Read the ClientHello with rustls's `Acceptor`. Returns what it made of
/// it and every byte read, for [`TlsStream::new`] to process again. An
/// invalid ClientHello gets rustls's alert.
pub async fn read_client_hello(io: &mut TcpStream) -> io::Result<(Accepted, Vec<u8>)> {
    let mut acceptor = Acceptor::default();
    let mut received = Vec::new();
    let mut fed = 0;
    loop {
        // (The acceptor refuses more than a 64 KiB message itself.)
        let room = (MAX_HANDSHAKE_BYTES + MAX_RECORD_BYTES).saturating_sub(received.len());
        if room == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ClientHello too large",
            ));
        }
        let n = std::future::poll_fn(|cx| poll_read_into(io, cx, &mut received, room)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tls handshake eof",
            ));
        }
        while fed < received.len() {
            match acceptor.read_tls(&mut &received[fed..])? {
                0 => break,
                n => fed += n,
            }
        }
        match acceptor.accept() {
            Ok(None) => {}
            Ok(Some(accepted)) => return Ok((accepted, received)),
            Err((e, mut alert)) => {
                // Best effort, as tokio-rustls: the socket has room for an
                // alert this early.
                let _ = alert.write_all(&mut SocketWriter(io));
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        }
    }
}

/// A handshake on one configuration: the stream, and the server name the
/// client asked for.
pub async fn accept(
    mut io: TcpStream,
    config: Arc<rustls::ServerConfig>,
) -> io::Result<(TlsStream, Option<String>)> {
    let (accepted, received) = read_client_hello(&mut io).await?;
    let name = accepted.client_hello().server_name().map(str::to_string);
    drop(accepted);
    let mut tls = TlsStream::new(io, config, received)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    tls.handshake().await?;
    Ok((tls, name))
}

/// `std::io::Write` on a socket that would not block.
struct SocketWriter<'a>(&'a TcpStream);

impl io::Write for SocketWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A server TLS connection after [`read_client_hello`].
pub struct TlsStream {
    io: TcpStream,
    conn: UnbufferedServerConnection,
    /// Bytes received and not processed yet: `incoming[read_at..]`.
    incoming: Vec<u8>,
    read_at: usize,
    /// Records to send: `outgoing[sent..filled]`. The buffer is initialised
    /// up to its `len()`.
    outgoing: Vec<u8>,
    sent: usize,
    filled: usize,
    /// Plaintext the reader had no room for yet: `plaintext[taken..]`.
    plaintext: Vec<u8>,
    taken: usize,
    /// rustls holds decrypted records the reader has not taken: a read
    /// processes records even when no byte is waiting.
    unread: bool,
    /// The peer's close_notify arrived: reading has ended.
    read_closed: bool,
    /// Our close_notify is queued: writing has ended.
    write_closed: bool,
    /// An error to report on the next read (data came before it).
    error: Option<io::Error>,
    /// rustls failed: the connection is over (rustls must not see the
    /// records again).
    failed: Option<rustls::Error>,
}

/// What the caller of [`TlsStream::drive`] wants done with the records.
enum Want<'a, 'b> {
    /// Finish the handshake.
    Handshake,
    /// Plaintext, into this buffer, filled up to the given length when the
    /// read began.
    Read(&'a mut ReadBuf<'b>, usize),
    /// These bytes encrypted.
    Write(&'a [u8]),
    /// A close_notify queued.
    CloseNotify,
}

/// Where [`TlsStream::drive`] stopped.
enum Driven {
    /// Every whole record is processed: more bytes are needed.
    NeedRead,
    /// The handshake is done, or the close_notify queued.
    Done,
    /// Plaintext was delivered: the reader's buffer is full, or every
    /// byte received is processed.
    Delivered,
    /// The bytes were encrypted.
    Wrote,
    /// The peer closed (its close_notify).
    Closed,
}

/// The outcome of one state rustls returned.
enum Outcome {
    Again,
    NeedRead,
    /// rustls would encrypt: the handshake may be done.
    Writable,
    Full,
    Wrote,
    PeerClosed,
    Closed,
    Done,
    Failed(rustls::Error),
    Unexpected(&'static str),
}

impl TlsStream {
    /// A connection on `config` that processes `received`, the bytes
    /// [`read_client_hello`] read, from the start.
    pub fn new(
        io: TcpStream,
        config: Arc<rustls::ServerConfig>,
        received: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            io,
            conn: UnbufferedServerConnection::new(config)?,
            incoming: received,
            read_at: 0,
            outgoing: Vec::new(),
            sent: 0,
            filled: 0,
            plaintext: Vec::new(),
            taken: 0,
            unread: false,
            read_closed: false,
            write_closed: false,
            error: None,
            failed: None,
        })
    }

    /// The connection's TLS state (negotiated protocol, peer certificates).
    pub fn connection(&self) -> &rustls::CommonState {
        &self.conn
    }

    /// Whether the connection holds a buffer (tests: an idle one holds none).
    #[cfg(test)]
    pub(crate) fn holds_buffers(&self) -> bool {
        self.incoming.capacity() != 0
            || self.outgoing.capacity() != 0
            || self.plaintext.capacity() != 0
    }

    /// Finish the handshake.
    pub async fn handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.drive(Want::Handshake) {
                Err(e) => {
                    let _ = self.poll_send(cx);
                    return Poll::Ready(Err(e));
                }
                Ok(Driven::Done) => {
                    // The last flight (and the session tickets) out first.
                    ready!(self.poll_send(cx))?;
                    if self.incoming.is_empty() {
                        release(&mut self.incoming);
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok(Driven::NeedRead) => {
                    // Ours goes out before waiting for the peer's.
                    ready!(self.poll_send(cx))?;
                    if ready!(self.poll_receive(cx))? == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "tls handshake eof",
                        )));
                    }
                }
                Ok(_) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected TLS state in the handshake",
                    )));
                }
            }
        }
    }

    /// Process the records received until `want` is met or more bytes are
    /// needed. What rustls has to send goes into `outgoing`.
    fn drive(&mut self, mut want: Want<'_, '_>) -> io::Result<Driven> {
        if let Some(e) = &self.failed {
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.clone()));
        }
        loop {
            let Self {
                conn,
                incoming,
                read_at,
                outgoing,
                sent,
                filled,
                plaintext,
                taken,
                unread,
                read_closed,
                ..
            } = self;
            let UnbufferedStatus { mut discard, state } =
                conn.process_tls_records(&mut incoming[*read_at..]);
            let outcome = match state {
                Err(e) => Outcome::Failed(e),
                Ok(ConnectionState::ReadTraffic(mut traffic)) => match &mut want {
                    // Application data: the handshake is done. It stays
                    // with rustls for the first read.
                    Want::Handshake => {
                        *unread = true;
                        Outcome::Writable
                    }
                    Want::Read(buf, start) => {
                        let mut outcome = Outcome::Again;
                        while let Some(len) = traffic.peek_len() {
                            // A record that does not fit waits in rustls for
                            // the next read, unless this one has nothing yet.
                            let delivered = buf.filled().len() > *start;
                            if buf.remaining() == 0 || (delivered && buf.remaining() < len.get()) {
                                *unread = true;
                                outcome = Outcome::Full;
                                break;
                            }
                            match traffic.next_record() {
                                Some(Ok(record)) => {
                                    discard += record.discard;
                                    let n = record.payload.len().min(buf.remaining());
                                    buf.put_slice(&record.payload[..n]);
                                    if n < record.payload.len() {
                                        // Kept for the next read.
                                        plaintext.extend_from_slice(&record.payload[n..]);
                                        outcome = Outcome::Full;
                                        break;
                                    }
                                }
                                Some(Err(e)) => {
                                    outcome = Outcome::Failed(e);
                                    break;
                                }
                                None => break,
                            }
                        }
                        if matches!(outcome, Outcome::Again) {
                            *unread = false;
                            // Nothing more received: done, without asking
                            // rustls again.
                            if *read_at + discard == incoming.len() {
                                outcome = Outcome::Full;
                            }
                        }
                        outcome
                    }
                    // A writer needs rustls past the plaintext: kept for the
                    // reader.
                    Want::Write(_) | Want::CloseNotify => {
                        *unread = false;
                        let mut outcome = Outcome::Again;
                        while let Some(record) = traffic.next_record() {
                            match record {
                                Ok(record) => {
                                    discard += record.discard;
                                    plaintext.extend_from_slice(record.payload);
                                }
                                Err(e) => {
                                    outcome = Outcome::Failed(e);
                                    break;
                                }
                            }
                        }
                        outcome
                    }
                },
                Ok(ConnectionState::EncodeTlsData(mut data)) => {
                    if encode(&mut data, outgoing, sent, filled) {
                        Outcome::Again
                    } else {
                        Outcome::Unexpected("TLS record encoded twice")
                    }
                }
                // The records are in `outgoing`, sent in order before
                // anything encrypted after them.
                Ok(ConnectionState::TransmitTlsData(data)) => {
                    data.done();
                    Outcome::Again
                }
                Ok(ConnectionState::BlockedHandshake) => Outcome::NeedRead,
                Ok(ConnectionState::WriteTraffic(mut traffic)) => match &want {
                    Want::Write(data) => {
                        if outgoing.is_empty() {
                            *outgoing = take_send_buf();
                        } else {
                            compact_outgoing(outgoing, sent, filled);
                        }
                        let records = data.len().div_ceil(MAX_FRAGMENT).max(1);
                        let need = *filled + data.len() + records * RECORD_OVERHEAD;
                        if outgoing.len() < need {
                            outgoing.resize(need, 0);
                        }
                        loop {
                            match traffic.encrypt(data, &mut outgoing[*filled..]) {
                                Ok(n) => {
                                    *filled += n;
                                    break Outcome::Wrote;
                                }
                                Err(EncryptError::InsufficientSize(e)) => {
                                    outgoing.resize(*filled + e.required_size, 0);
                                }
                                Err(EncryptError::EncryptExhausted) => {
                                    break Outcome::Unexpected("TLS encryption limit reached");
                                }
                            }
                        }
                    }
                    Want::CloseNotify => {
                        if outgoing.is_empty() {
                            *outgoing = take_send_buf();
                        } else {
                            compact_outgoing(outgoing, sent, filled);
                        }
                        loop {
                            match traffic.queue_close_notify(&mut outgoing[*filled..]) {
                                Ok(n) => {
                                    *filled += n;
                                    break Outcome::Done;
                                }
                                Err(EncryptError::InsufficientSize(e)) => {
                                    outgoing.resize(*filled + e.required_size, 0);
                                }
                                Err(EncryptError::EncryptExhausted) => break Outcome::Done,
                            }
                        }
                    }
                    Want::Handshake | Want::Read(..) => Outcome::Writable,
                },
                Ok(ConnectionState::PeerClosed) => {
                    *read_closed = true;
                    Outcome::PeerClosed
                }
                Ok(ConnectionState::Closed) => {
                    *read_closed = true;
                    Outcome::Closed
                }
                // Early data (not enabled) and states of later versions.
                Ok(_) => Outcome::Unexpected("unexpected TLS state"),
            };
            *read_at += discard;
            if *read_at == incoming.len() {
                incoming.clear();
                *read_at = 0;
            }
            if *taken == plaintext.len() && !plaintext.is_empty() {
                *plaintext = Vec::new();
                *taken = 0;
            }
            let writing = matches!(want, Want::Write(_) | Want::CloseNotify);
            match (outcome, &want) {
                (Outcome::Again, _) => {}
                // A writer goes on past the peer's close_notify (TLS allows
                // a half-closed connection).
                (Outcome::PeerClosed, _) if writing => {}
                (Outcome::NeedRead, _) => return Ok(Driven::NeedRead),
                (Outcome::Writable, Want::Handshake) if !self.conn.is_handshaking() => {
                    return Ok(Driven::Done);
                }
                (Outcome::Writable, _) => return Ok(Driven::NeedRead),
                (Outcome::Full, _) => return Ok(Driven::Delivered),
                (Outcome::Wrote, _) => return Ok(Driven::Wrote),
                (Outcome::Done, _) | (Outcome::Closed, Want::CloseNotify) => {
                    return Ok(Driven::Done);
                }
                (Outcome::PeerClosed | Outcome::Closed, Want::Handshake) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tls handshake eof",
                    ));
                }
                (Outcome::Closed, Want::Write(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TLS connection closed",
                    ));
                }
                (Outcome::PeerClosed | Outcome::Closed, _) => return Ok(Driven::Closed),
                (Outcome::Failed(e), _) => return Err(self.fail(e)),
                (Outcome::Unexpected(what), _) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, what));
                }
            }
        }
    }

    /// The connection failed: queue the alert rustls has for the peer, and
    /// let go of what was received.
    fn fail(&mut self, e: rustls::Error) -> io::Error {
        // Only ask rustls for an alert when `sendable_tls` actually holds one,
        // and pass `incoming[read_at..]` rather than `&mut []`: some rustls
        // deframe errors return without queuing an alert while `hs_deframer`
        // still tracks offsets into `incoming[read_at..]`, so passing `&mut []`
        // would slice out of bounds inside rustls.
        let Self {
            conn,
            incoming,
            read_at,
            outgoing,
            sent,
            filled,
            ..
        } = self;
        if conn.wants_write()
            && let Ok(ConnectionState::EncodeTlsData(mut data)) =
                conn.process_tls_records(&mut incoming[*read_at..]).state
        {
            encode(&mut data, outgoing, sent, filled);
        }
        self.incoming.clear();
        self.read_at = 0;
        release(&mut self.incoming);
        self.failed = Some(e.clone());
        io::Error::new(io::ErrorKind::InvalidData, e)
    }

    /// Read from the socket into `incoming`, within rustls's limits. Holds
    /// no buffer while it waits, unless part of a record is in it.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let unprocessed = self.incoming.len() - self.read_at;
        let limit = if self.conn.is_handshaking() {
            MAX_HANDSHAKE_BYTES
        } else {
            MAX_RECORD_BYTES
        };
        if unprocessed >= limit {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message buffer full",
            )));
        }
        if self.read_at != 0 {
            self.incoming.copy_within(self.read_at.., 0);
            self.incoming.truncate(unprocessed);
            self.read_at = 0;
        }
        let polled = poll_read_into(&self.io, cx, &mut self.incoming, limit - unprocessed);
        if self.incoming.is_empty() {
            // Waiting, at the end, or failed: nothing to keep.
            release(&mut self.incoming);
        }
        polled
    }

    /// Send what `outgoing` holds; give the buffer back once it is sent.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.filled {
            match Pin::new(&mut self.io).poll_write(cx, &self.outgoing[self.sent..self.filled]) {
                Poll::Ready(Ok(0)) => {
                    compact_outgoing(&mut self.outgoing, &mut self.sent, &mut self.filled);
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => self.sent += n,
                Poll::Ready(Err(e)) => {
                    compact_outgoing(&mut self.outgoing, &mut self.sent, &mut self.filled);
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    compact_outgoing(&mut self.outgoing, &mut self.sent, &mut self.filled);
                    return Poll::Pending;
                }
            }
        }
        self.sent = 0;
        self.filled = 0;
        if !self.outgoing.is_empty() {
            put_send_buf(std::mem::take(&mut self.outgoing));
        }
        Poll::Ready(Ok(()))
    }

    /// Send what is waiting without waiting for the socket: a reader's
    /// answer to the peer (a KeyUpdate, an alert) goes out as it reads.
    fn send_now(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.sent < self.filled
            && let Poll::Ready(Err(e)) = self.poll_send(cx)
        {
            return Err(e);
        }
        Ok(())
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.error.take() {
            return Poll::Ready(Err(e));
        }
        let start = buf.filled().len();
        if this.taken < this.plaintext.len() {
            let n = (this.plaintext.len() - this.taken).min(buf.remaining());
            buf.put_slice(&this.plaintext[this.taken..this.taken + n]);
            this.taken += n;
            if this.taken == this.plaintext.len() {
                this.plaintext = Vec::new();
                this.taken = 0;
            }
        }
        loop {
            if buf.remaining() == 0 || this.read_closed {
                return Poll::Ready(Ok(()));
            }
            let delivered = buf.filled().len() > start;
            // Nothing received and nothing decrypted waiting: straight to
            // the socket.
            let idle = this.read_at == this.incoming.len() && !this.unread;
            match if idle {
                Ok(Driven::NeedRead)
            } else {
                this.drive(Want::Read(buf, start))
            } {
                Err(e) => {
                    let _ = this.poll_send(cx);
                    if delivered || buf.filled().len() > start {
                        this.error = Some(e);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Ok(Driven::NeedRead) if buf.filled().len() == start => {}
                Ok(driven) => {
                    if matches!(driven, Driven::Closed) {
                        // rustls processes nothing after the close_notify.
                        this.incoming.clear();
                        this.read_at = 0;
                        release(&mut this.incoming);
                    }
                    this.send_now(cx)?;
                    return Poll::Ready(Ok(()));
                }
            }
            this.send_now(cx)?;
            match ready!(this.poll_receive(cx)) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                Ok(_) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl TlsStream {
    /// How much plaintext a write may take now, once there is room: none
    /// while 64 KiB of records wait for the socket.
    fn poll_write_room(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS connection closed for writing",
            )));
        }
        if self.filled - self.sent >= SEND_LIMIT {
            ready!(self.poll_send(cx))?;
        }
        Poll::Ready(Ok(SEND_LIMIT - (self.filled - self.sent)))
    }

    /// Encrypt `data` into records waiting to be sent.
    fn encrypt(&mut self, data: &[u8]) -> io::Result<()> {
        match self.drive(Want::Write(data))? {
            Driven::Wrote => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected TLS state for a write",
            )),
        }
    }

    /// The records out at once, as tokio-rustls: a full socket leaves the
    /// rest for the next write or the flush.
    fn written(&mut self, cx: &mut Context<'_>, n: io::Result<usize>) -> Poll<io::Result<usize>> {
        match n {
            Ok(n) => {
                self.send_now(cx)?;
                Poll::Ready(Ok(n))
            }
            Err(e) => {
                let _ = self.poll_send(cx);
                Poll::Ready(Err(e))
            }
        }
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let room = ready!(this.poll_write_room(cx))?;
        let n = buf.len().min(room);
        let encrypted = this.encrypt(&buf[..n]).map(|()| n);
        this.written(cx, encrypted)
    }

    /// Small slices (a response's head and a small body) are gathered into
    /// one record, as rustls's own vectored write does; large ones are
    /// encrypted where they are. Every record goes out in one send.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|b| b.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let room = ready!(this.poll_write_room(cx))?;
        let encrypted = GATHER.with(|gather| {
            let mut gather = gather.borrow_mut();
            gather.clear();
            let mut taken = 0;
            for b in bufs {
                let left = room - taken;
                if left == 0 {
                    break;
                }
                if b.len() >= GATHER_MAX {
                    if !gather.is_empty() {
                        this.encrypt(&gather)?;
                        gather.clear();
                    }
                    let n = b.len().min(left);
                    this.encrypt(&b[..n])?;
                    taken += n;
                    continue;
                }
                let mut b: &[u8] = b;
                while !b.is_empty() && taken < room {
                    let n = b.len().min(MAX_FRAGMENT - gather.len()).min(room - taken);
                    gather.extend_from_slice(&b[..n]);
                    b = &b[n..];
                    taken += n;
                    if gather.len() == MAX_FRAGMENT {
                        this.encrypt(&gather)?;
                        gather.clear();
                    }
                }
            }
            if !gather.is_empty() {
                this.encrypt(&gather)?;
            }
            Ok(taken)
        });
        this.written(cx, encrypted)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            this.write_closed = true;
            // A connection that failed has its alert queued instead.
            let _ = this.drive(Want::CloseNotify);
        }
        ready!(this.poll_send(cx))?;
        Poll::Ready(match ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            result => result,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Mutex;
    use std::time::Duration;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    static TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    struct Keys {
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    fn keys() -> Keys {
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        Keys {
            cert: cert.cert.der().clone(),
            key: PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes())
                .unwrap(),
        }
    }

    fn server_config(keys: &Keys, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![keys.cert.clone()], keys.key.clone_key())
        .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    fn client_config(
        keys: &Keys,
        versions: &[&'static rustls::SupportedProtocolVersion],
        alpn: &[&[u8]],
    ) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(keys.cert.clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        config
    }

    /// The server's side of the next connection, its handshake done.
    async fn accept(
        listener: &TcpListener,
        config: Arc<rustls::ServerConfig>,
    ) -> io::Result<TlsStream> {
        let (tcp, _) = listener.accept().await?;
        Ok(super::accept(tcp, config).await?.0)
    }

    /// A client of `addr` (tokio-rustls).
    async fn connect(
        addr: std::net::SocketAddr,
        config: rustls::ClientConfig,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(addr).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("a.test".try_into().unwrap(), tcp)
            .await
            .unwrap()
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Whatever the record sizes and read sizes, both ways, on TLS 1.2 and
    /// 1.3: the bytes arrive whole and in order, and an idle connection
    /// holds no buffer.
    #[tokio::test]
    async fn carries_every_size_both_ways() {
        let keys = keys();
        for versions in [TLS13, TLS12] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = server_config(&keys, &[]);
            let client = client_config(&keys, versions, &[]);
            let sizes = [1usize, 7, 100, 4095, 16384, 16385, 70_000, 1 << 20];
            let client = tokio::spawn(async move {
                let mut tls = connect(addr, client).await;
                for (i, &len) in sizes.iter().enumerate() {
                    let data = pattern(len, i as u8);
                    tls.write_all(&data).await.unwrap();
                    let mut back = vec![0; len];
                    tls.read_exact(&mut back).await.unwrap();
                    assert!(back == data, "{len} bytes came back changed");
                }
                tls.shutdown().await.unwrap();
            });
            let mut tls = accept(&listener, config).await.unwrap();
            // Odd read sizes: records split over reads, and reads over records.
            for (i, &len) in sizes.iter().enumerate() {
                let mut got = Vec::with_capacity(len);
                let mut chunk = vec![0; [5usize, 1000, 65536][i % 3]];
                while got.len() < len {
                    let n = tls.read(&mut chunk).await.unwrap();
                    assert_ne!(n, 0, "early end");
                    got.extend_from_slice(&chunk[..n]);
                }
                assert!(got == pattern(len, i as u8));
                tls.write_all(&got).await.unwrap();
                tls.flush().await.unwrap();
            }
            // The peer's close_notify: the end of the stream, not an error.
            let mut rest = Vec::new();
            assert_eq!(tls.read_to_end(&mut rest).await.unwrap(), 0);
            client.await.unwrap();
            assert!(!tls.holds_buffers());
        }
    }

    /// A connection waiting for its peer gives its buffers back, and goes on
    /// when the peer sends again.
    #[tokio::test]
    async fn idle_connection_holds_no_buffer() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client = client_config(&keys, TLS13, &[]);
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let client = tokio::spawn(async move {
            let mut tls = connect(addr, client).await;
            tls.write_all(b"one").await.unwrap();
            let mut back = [0; 3];
            tls.read_exact(&mut back).await.unwrap();
            wait.await.unwrap();
            tls.write_all(b"two").await.unwrap();
            tls.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"owt");
        });
        let mut tls = accept(&listener, config).await.unwrap();
        let mut buf = [0; 3];
        tls.read_exact(&mut buf).await.unwrap();
        tls.write_all(b"eno").await.unwrap();
        // Nothing to read: the read waits, holding nothing.
        let mut one = [0; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), tls.read(&mut one))
                .await
                .is_err()
        );
        assert!(!tls.holds_buffers());
        go.send(()).unwrap();
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"two");
        tls.write_all(b"owt").await.unwrap();
        client.await.unwrap();
    }

    /// Slices written together arrive whole and in order: small ones
    /// gathered into records, large ones encrypted where they are.
    #[tokio::test]
    async fn vectored_writes() {
        let keys = keys();
        let sets: Vec<Vec<Vec<u8>>> = vec![
            vec![pattern(300, 1), pattern(40_000, 2), pattern(5, 3)],
            (0..50).map(|i| pattern(1000 + i, i as u8)).collect(),
            vec![
                pattern(10, 4),
                pattern(5000, 5),
                pattern(3, 6),
                pattern(200_000, 7),
            ],
        ];
        for slices in sets {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = server_config(&keys, &[]);
            let client = client_config(&keys, TLS13, &[]);
            let expected = slices.concat();
            let total = expected.len();
            let client = tokio::spawn(async move {
                let mut tls = connect(addr, client).await;
                let mut got = vec![0; expected.len()];
                tls.read_exact(&mut got).await.unwrap();
                assert!(got == expected);
            });
            let mut tls = accept(&listener, config).await.unwrap();
            let mut written = 0;
            while written < total {
                // (What is left of the slices after `written` bytes.)
                let mut rest = Vec::new();
                let mut skip = written;
                for s in &slices {
                    if skip >= s.len() {
                        skip -= s.len();
                    } else {
                        rest.push(io::IoSlice::new(&s[skip..]));
                        skip = 0;
                    }
                }
                written += tls.write_vectored(&rest).await.unwrap();
            }
            tls.flush().await.unwrap();
            client.await.unwrap();
        }
    }

    /// The peer's KeyUpdate: rustls answers it, and the connection carries
    /// on both ways.
    #[tokio::test]
    async fn key_update_from_the_peer() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client = client_config(&keys, TLS13, &[]);
        let client = tokio::spawn(async move {
            let mut tls = connect(addr, client).await;
            for round in 0..3u8 {
                tls.get_mut().1.refresh_traffic_keys().unwrap();
                tls.write_all(&[round; 10]).await.unwrap();
                let mut back = [0; 10];
                tls.read_exact(&mut back).await.unwrap();
                assert_eq!(back, [round + 100; 10]);
            }
        });
        let mut tls = accept(&listener, config).await.unwrap();
        for round in 0..3u8 {
            let mut buf = [0; 10];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [round; 10]);
            tls.write_all(&[round + 100; 10]).await.unwrap();
        }
        client.await.unwrap();
    }

    /// A blocking rustls client on its own thread: handshake, then `then`
    /// with the raw socket and the connection.
    fn raw_client(
        addr: std::net::SocketAddr,
        config: rustls::ClientConfig,
        then: impl FnOnce(&mut std::net::TcpStream, &mut rustls::ClientConnection) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn =
                rustls::ClientConnection::new(Arc::new(config), "a.test".try_into().unwrap())
                    .unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut sock).unwrap();
            }
            then(&mut sock, &mut conn);
        })
    }

    /// A forged record after the handshake: the read fails (rustls's
    /// error), and the peer is told why (an alert record).
    #[tokio::test]
    async fn forged_record_fails_the_read_with_an_alert() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let alerted = Arc::new(Mutex::new(Vec::new()));
        let seen = alerted.clone();
        let client = raw_client(addr, client_config(&keys, TLS13, &[]), move |sock, _| {
            let mut forged = vec![0x17, 0x03, 0x03, 0x00, 0x20];
            forged.extend_from_slice(&[0x5a; 0x20]);
            sock.write_all(&forged).unwrap();
            let mut answer = Vec::new();
            let _ = sock.read_to_end(&mut answer);
            *seen.lock().unwrap() = answer;
        });
        // The forged record may arrive with the client's Finished and be
        // refused while the handshake completes; otherwise the read
        // refuses it. Either way the peer gets the alert.
        let e = match accept(&listener, config).await {
            Err(e) => e,
            Ok(mut tls) => {
                let mut buf = [0; 16];
                let e = tls.read(&mut buf).await.unwrap_err();
                let _ = tls.shutdown().await;
                e
            }
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
        // The session tickets, then the alert: records, the last one an
        // encrypted alert (TLS 1.3 hides it as application data).
        let answer = alerted.lock().unwrap().clone();
        assert!(answer.len() >= 5 && answer[0] == 0x17, "{answer:?}");
    }

    /// A record longer than TLS allows: refused without buffering it.
    #[tokio::test]
    async fn oversized_record_is_refused() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client = raw_client(addr, client_config(&keys, TLS13, &[]), |sock, _| {
            let mut huge = vec![0x17, 0x03, 0x03, 0xff, 0xff];
            huge.resize(5 + 0xffff, 0);
            let _ = sock.write_all(&huge);
            let mut rest = Vec::new();
            let _ = sock.read_to_end(&mut rest);
        });
        // Refused while the handshake completes (when the record arrives
        // with the client's Finished) or by the read, without buffering it.
        let e = match accept(&listener, config).await {
            Err(e) => e,
            Ok(mut tls) => {
                let mut buf = [0; 16];
                let e = tls.read(&mut buf).await.unwrap_err();
                assert!(tls.incoming.capacity() <= 64 * 1024);
                e
            }
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
    }

    /// The end of the socket without the peer's close_notify: an error
    /// (a truncation), as rustls's own reader.
    #[tokio::test]
    async fn end_without_close_notify_is_an_error() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client = raw_client(addr, client_config(&keys, TLS13, &[]), |sock, conn| {
            conn.writer().write_all(b"partial").unwrap();
            conn.complete_io(sock).unwrap();
            sock.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let mut tls = accept(&listener, config).await.unwrap();
        let mut got = Vec::new();
        let e = tls.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(got, b"partial");
        tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
    }

    /// A ClientHello sent a byte at a time, and data sent with the client's
    /// Finished: both read whole.
    #[tokio::test]
    async fn trickled_hello_and_data_with_finished() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client_config = client_config(&keys, TLS13, &[]);
        let client = std::thread::spawn(move || {
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_nodelay(true).unwrap();
            let mut conn = rustls::ClientConnection::new(
                Arc::new(client_config),
                "a.test".try_into().unwrap(),
            )
            .unwrap();
            let mut hello = Vec::new();
            conn.write_tls(&mut hello).unwrap();
            for b in hello {
                sock.write_all(&[b]).unwrap();
                std::thread::sleep(Duration::from_micros(200));
            }
            // Written before the handshake ends: goes out with the Finished.
            conn.writer().write_all(b"early").unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut sock).unwrap();
            }
            conn.complete_io(&mut sock).unwrap();
            let mut back = [0; 4];
            let mut stream = rustls::Stream::new(&mut conn, &mut sock);
            stream.read_exact(&mut back).unwrap();
            assert_eq!(&back, b"done");
        });
        let mut tls = accept(&listener, config).await.unwrap();
        let mut buf = [0; 5];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"early");
        tls.write_all(b"done").await.unwrap();
        tls.flush().await.unwrap();
        tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
    }

    /// Records arriving a byte at a time, several in one segment, and a
    /// KeyUpdate between them: the plaintext arrives whole and in order.
    #[tokio::test]
    async fn records_split_and_joined_anyhow() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let expected: Vec<u8> = (0..20)
            .flat_map(|i| pattern(100 + i * 997, i as u8))
            .collect();
        let sent = expected.clone();
        let client = raw_client(addr, client_config(&keys, TLS13, &[]), move |sock, conn| {
            sock.set_nodelay(true).unwrap();
            let mut wire = Vec::new();
            for (i, chunk) in sent.chunks(4000).enumerate() {
                if i == 3 {
                    conn.refresh_traffic_keys().unwrap();
                }
                conn.writer().write_all(chunk).unwrap();
                while conn.wants_write() {
                    conn.write_tls(&mut wire).unwrap();
                }
            }
            // The first records a byte at a time, the rest at once.
            let (slow, fast) = wire.split_at(3000);
            for b in slow {
                sock.write_all(&[*b]).unwrap();
            }
            sock.write_all(fast).unwrap();
            let mut back = [0; 2];
            let mut stream = rustls::Stream::new(conn, sock);
            stream.read_exact(&mut back).unwrap();
            assert_eq!(&back, b"ok");
        });
        let mut tls = accept(&listener, config).await.unwrap();
        let mut got = vec![0; expected.len()];
        tls.read_exact(&mut got).await.unwrap();
        assert!(got == expected);
        tls.write_all(b"ok").await.unwrap();
        tls.flush().await.unwrap();
        tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
    }

    /// Not TLS at all: refused at the ClientHello, with rustls's alert.
    #[tokio::test]
    async fn not_tls_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                .unwrap();
            let mut answer = Vec::new();
            let _ = sock.read_to_end(&mut answer);
            answer
        });
        let (mut tcp, _) = listener.accept().await.unwrap();
        let e = read_client_hello(&mut tcp).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        drop(tcp);
        let answer = tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
        // An alert record (plaintext this early).
        assert_eq!(answer.first(), Some(&0x15), "{answer:?}");
    }

    /// A writer whose peer does not read: writes wait for the socket once
    /// 64 KiB are waiting, instead of buffering without end.
    #[tokio::test]
    async fn writes_wait_for_a_peer_that_does_not_read() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client = client_config(&keys, TLS13, &[]);
        let (done, wait) = tokio::sync::oneshot::channel::<()>();
        let client = tokio::spawn(async move {
            let _tls = connect(addr, client).await;
            let _ = wait.await;
        });
        let mut tls = accept(&listener, config).await.unwrap();
        let chunk = vec![7u8; 1 << 20];
        let mut written = 0usize;
        let stalled = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                written += tls.write(&chunk).await.unwrap();
            }
        })
        .await
        .is_err();
        assert!(
            stalled,
            "wrote {written} bytes to a peer that reads nothing"
        );
        assert!(tls.filled - tls.sent <= SEND_LIMIT + 4096);
        done.send(()).unwrap();
        client.await.unwrap();
    }

    /// The stream under a server, noting whether it held a buffer each
    /// time a read waited.
    struct Probe {
        inner: TlsStream,
        waits: Arc<Mutex<Vec<bool>>>,
    }

    impl AsyncRead for Probe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
            if polled.is_pending() {
                let held = self.inner.holds_buffers();
                self.waits.lock().unwrap().push(held);
            }
            polled
        }
    }

    impl AsyncWrite for Probe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
        }
        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// HTTP/1.1 and HTTP/2 servers on the stream: a keep-alive connection
    /// waiting for its next request holds no TLS buffer, and serves the
    /// next request when it comes.
    #[tokio::test]
    async fn idle_http_connections_hold_no_buffer() {
        use wafi_http_types::{Request, Response};
        let keys = keys();
        for h2 in [false, true] {
            let alpn: &[&[u8]] = if h2 { &[b"h2"] } else { &[b"http/1.1"] };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = server_config(&keys, alpn);
            let client = client_config(&keys, TLS13, alpn);
            let waits = Arc::new(Mutex::new(Vec::new()));
            let (_drain_tx, drain) = tokio::sync::watch::channel(false);
            let server = {
                let waits = waits.clone();
                tokio::spawn(async move {
                    let inner = accept(&listener, config).await.unwrap();
                    let io = Probe { inner, waits };
                    if h2 {
                        let _ = wafi_http::server::h2::serve(
                            io,
                            &[],
                            wafi_http::server::h2::H2ServerConfig::default(),
                            drain,
                            wafi_http::server::h2::NoopH2Hooks,
                            |_req| async { Response::new(wafi_http::Body::from("hello")) },
                        )
                        .await;
                    } else {
                        let _ = wafi_http::server::h1::serve(
                            io,
                            wafi_http::buf::ConnBuf::new(),
                            wafi_http::server::h1::ServerConfig::default(),
                            drain,
                            wafi_http::server::h1::NoopHooks,
                            |_req| async { Response::new(wafi_http::Body::from("hello")) },
                        )
                        .await;
                    }
                })
            };
            let tls = connect(addr, client).await;
            // After each response, once the server waits: no buffer held.
            let idle = |round: usize| {
                let waits = waits.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let waits = waits.lock().unwrap();
                    assert_eq!(
                        waits.last(),
                        Some(&false),
                        "h2 {h2}, round {round}: {waits:?}"
                    );
                }
            };
            if h2 {
                let conn = wafi_http::client::h2::connect_io(
                    tls,
                    wafi_http::client::h2::H2ClientConfig::default(),
                );
                for round in 0..2 {
                    let response = conn
                        .request(
                            Request::builder()
                                .uri("https://a.test/")
                                .body(wafi_http::Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(response.status(), 200);
                    let body = wafi_http_types::body::util::BodyExt::collect(response.into_body())
                        .await
                        .unwrap()
                        .to_bytes();
                    assert_eq!(&body[..], b"hello");
                    idle(round).await;
                }
            } else {
                let mut tls = tls;
                for round in 0..2 {
                    tls.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                        .await
                        .unwrap();
                    let mut response = Vec::new();
                    let mut chunk = [0; 1024];
                    while !response.ends_with(b"hello") {
                        let n = tls.read(&mut chunk).await.unwrap();
                        assert_ne!(n, 0);
                        response.extend_from_slice(&chunk[..n]);
                    }
                    assert!(response.starts_with(b"HTTP/1.1 200"));
                    idle(round).await;
                }
            }
            server.abort();
        }
    }

    /// TLS 1.3 session tickets go out after the handshake: a second
    /// connection resumes.
    #[tokio::test]
    async fn sessions_resume() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = (*server_config(&keys, &[])).clone();
        config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
        let config = Arc::new(config);
        let client = Arc::new(client_config(&keys, TLS13, &[]));
        for round in 0..2 {
            let client = client.clone();
            let task = tokio::spawn(async move {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let mut tls = tokio_rustls::TlsConnector::from(client)
                    .connect("a.test".try_into().unwrap(), tcp)
                    .await
                    .unwrap();
                tls.write_all(b"x").await.unwrap();
                let mut back = [0; 1];
                tls.read_exact(&mut back).await.unwrap();
                tls.get_ref().1.handshake_kind()
            });
            let mut tls = accept(&listener, config.clone()).await.unwrap();
            let mut buf = [0; 1];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"y").await.unwrap();
            let kind = task.await.unwrap();
            let expected = if round == 0 {
                rustls::HandshakeKind::Full
            } else {
                rustls::HandshakeKind::Resumed
            };
            assert_eq!(kind, Some(expected));
        }
    }

    /// Pass-40 Alert #1: Partial TCP writes under a slow reader must compact
    /// `outgoing` instead of accumulating already-sent ciphertext without bound.
    #[tokio::test]
    async fn partial_writes_keep_outgoing_buffer_bounded() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);
        let client = client_config(&keys, TLS13, &[]);
        let total = 2 * 1024 * 1024usize;
        let reader = tokio::spawn(async move {
            let mut tls = connect(addr, client).await;
            let mut buf = [0u8; 2048];
            let mut got = 0usize;
            while got < total {
                let n = tls.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                got += n;
                if got.is_multiple_of(32 * 1024) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        let mut tls = accept(&listener, config).await.unwrap();
        let chunk = vec![0x5au8; 8192];
        let mut written = 0usize;
        let mut peak_len = 0usize;
        while written < total {
            let take = (total - written).min(chunk.len());
            let n = tls.write(&chunk[..take]).await.unwrap();
            written += n;
            peak_len = peak_len.max(tls.outgoing.len());
        }
        tls.flush().await.unwrap();
        reader.await.unwrap();
        assert!(
            peak_len <= SEND_LIMIT + 4096,
            "outgoing buffer grew past SEND_LIMIT on partial writes: {peak_len} bytes"
        );
    }

    /// Pass-40 Alert #2: An oversized handshake record appended immediately
    /// after a valid TLS 1.2 ClientHello triggers a rustls deframe error with
    /// no queued alert and active `hs_deframer`; `TlsStream::fail` must return
    /// `Err` cleanly without panicking.
    #[tokio::test]
    async fn oversized_handshake_after_client_hello_errors_without_panic() {
        let keys = keys();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config(&keys, &[]);

        // Capture a real TLS 1.2 ClientHello from rustls, then append a 9-byte
        // plaintext Handshake record claiming payload length 65,536 (> 65,535).
        let mut ch_conn = rustls::ClientConnection::new(
            Arc::new(client_config(&keys, &[&rustls::version::TLS12], &[])),
            "a.test".try_into().unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        ch_conn.write_tls(&mut wire).unwrap();
        wire.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x01, 0x00, 0x00]);

        let attacker = tokio::spawn(async move {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(&wire).await.unwrap();
            let mut drain = [0u8; 256];
            let _ = tcp.read(&mut drain).await;
        });

        let (mut server_tcp, _) = listener.accept().await.unwrap();
        let (_, received) = read_client_hello(&mut server_tcp).await.unwrap();
        let mut tls = TlsStream::new(server_tcp, config, received).unwrap();
        let err = tls
            .handshake()
            .await
            .expect_err("oversized handshake record must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        attacker.await.unwrap();
    }
}
