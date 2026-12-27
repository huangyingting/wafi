//! Kernel TLS (`edge.ktls`): once rustls has finished a TLS 1.3 handshake, the
//! connection's traffic keys go to the kernel (`TCP_ULP` "tls", then
//! `SOL_TLS` `TLS_TX` and `TLS_RX`) and the socket carries plaintext from then
//! on: the kernel encrypts what is written and decrypts what is read, record
//! by record. The gateway then reads and writes the socket directly, and
//! large bodies can leave through `sendfile`/`splice` without a copy through
//! user space.
//!
//! The hand-over must lose nothing. During the handshake the socket is read
//! one TLS record at a time ([`CorkStream`]), so rustls never reads past the
//! client's Finished into the first request; the records rustls still had to
//! send (session tickets) are flushed first; and the sequence numbers rustls
//! reached go to the kernel with the keys.
//!
//! What the kernel then hands up besides application data is a record of
//! another type, told by a control message: a `close_notify` alert reads as
//! the end of the stream; any other alert, and post-handshake handshake
//! messages (a client's KeyUpdate: the kernel cannot derive the next keys
//! without rustls, which has let go of the connection), end the connection
//! with an error. Writing ends with a `close_notify` sent as an alert record.
//!
//! Only TLS 1.3 with AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 goes to
//! the kernel; anything else, or a kernel without the `tls` module, stays
//! with rustls in user space.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;

// <linux/tls.h> and <linux/tcp.h>.
const SOL_TLS: libc::c_int = 282;
const TCP_ULP: libc::c_int = 31;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
const TLS_RX_EXPECT_NO_PAD: libc::c_int = 4;
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
const TLS_GET_RECORD_TYPE: libc::c_int = 2;
const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

#[repr(C)]
struct CryptoInfo {
    version: u16,
    cipher_type: u16,
}

#[repr(C)]
struct AesGcm128 {
    info: CryptoInfo,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct AesGcm256 {
    info: CryptoInfo,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct Chacha20Poly1305 {
    info: CryptoInfo,
    iv: [u8; 12],
    key: [u8; 32],
    rec_seq: [u8; 8],
}

/// A socket option set to a plain value.
fn set_option<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` points to a live `T` of the size passed; the kernel
    // copies it before returning.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (value as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether the negotiated session can go to the kernel.
pub fn supported(conn: &rustls::ServerConnection) -> bool {
    use rustls::CipherSuite::*;
    conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
        && conn.negotiated_cipher_suite().is_some_and(|s| {
            matches!(
                s.suite(),
                TLS13_AES_128_GCM_SHA256
                    | TLS13_AES_256_GCM_SHA384
                    | TLS13_CHACHA20_POLY1305_SHA256
            )
        })
}

/// Attach the kernel's TLS layer to `fd` (no keys yet: until they are set
/// the socket goes on as plain TCP). Fails without the `tls` module.
pub fn attach(fd: RawFd) -> io::Result<()> {
    let name = b"tls";
    // SAFETY: `name` is a live buffer of the length passed.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            TCP_ULP,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Give one direction's keys and sequence number to the kernel.
fn install(
    fd: RawFd,
    direction: libc::c_int,
    seq: u64,
    secrets: &rustls::ConnectionTrafficSecrets,
) -> io::Result<()> {
    use rustls::ConnectionTrafficSecrets as S;
    let rec_seq = seq.to_be_bytes();
    match secrets {
        S::Aes128Gcm { key, iv } => {
            let (salt, explicit) = iv.as_ref().split_at(4);
            set_option(
                fd,
                SOL_TLS,
                direction,
                &AesGcm128 {
                    info: CryptoInfo {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv: explicit.try_into().map_err(invalid)?,
                    key: key.as_ref().try_into().map_err(invalid)?,
                    salt: salt.try_into().map_err(invalid)?,
                    rec_seq,
                },
            )
        }
        S::Aes256Gcm { key, iv } => {
            let (salt, explicit) = iv.as_ref().split_at(4);
            set_option(
                fd,
                SOL_TLS,
                direction,
                &AesGcm256 {
                    info: CryptoInfo {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv: explicit.try_into().map_err(invalid)?,
                    key: key.as_ref().try_into().map_err(invalid)?,
                    salt: salt.try_into().map_err(invalid)?,
                    rec_seq,
                },
            )
        }
        S::Chacha20Poly1305 { key, iv } => set_option(
            fd,
            SOL_TLS,
            direction,
            &Chacha20Poly1305 {
                info: CryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: iv.as_ref().try_into().map_err(invalid)?,
                key: key.as_ref().try_into().map_err(invalid)?,
                rec_seq,
            },
        ),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cipher the kernel does not take",
        )),
    }
}

fn invalid<E>(_: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "key material of the wrong size")
}

/// Hand an established TLS 1.3 session to the kernel. `socket` already has
/// the TLS layer attached ([`attach`]); `secrets` are rustls's, with the
/// sequence numbers it reached; `plaintext` is what rustls had decrypted and
/// not yet handed up (read first).
pub fn into_kernel(
    socket: TcpStream,
    secrets: rustls::ExtractedSecrets,
    plaintext: Vec<u8>,
) -> io::Result<KtlsStream> {
    let fd = socket.as_raw_fd();
    install(fd, TLS_TX, secrets.tx.0, &secrets.tx.1)?;
    install(fd, TLS_RX, secrets.rx.0, &secrets.rx.1)?;
    // TLS 1.3 records from mainstream clients carry no padding: the kernel
    // then decrypts in place (Linux 6.0+; harmless to refuse).
    let _ = set_option(fd, SOL_TLS, TLS_RX_EXPECT_NO_PAD, &1u32);
    Ok(KtlsStream {
        socket,
        pending: plaintext,
        pending_at: 0,
        eof: false,
        closing: CloseState::Open,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseState {
    Open,
    /// The close_notify is out; the write side shuts next.
    NotifySent,
    Shut,
}

/// A connection whose TLS records the kernel encrypts and decrypts.
pub struct KtlsStream {
    socket: TcpStream,
    /// Plaintext rustls decrypted before the hand-over, read first.
    pending: Vec<u8>,
    pending_at: usize,
    eof: bool,
    closing: CloseState,
}

impl KtlsStream {
    /// One `recvmsg`: the plaintext of the next record (or of as much of it
    /// as fits) and the record's content type.
    fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, u8)> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // Room for one cmsghdr carrying one byte, 8-aligned.
        let mut control = [0u64; 4];
        // SAFETY: `msg` points to `iov` and `control`, both live and of the
        // sizes given, for the duration of the call; zeroed is a valid
        // `msghdr`.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: as above; the kernel writes at most the lengths given.
        let n = unsafe { libc::recvmsg(self.socket.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut kind = CONTENT_APPLICATION_DATA;
        // SAFETY: CMSG_FIRSTHDR/CMSG_DATA walk the control buffer the kernel
        // filled, within `msg_controllen`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null()
                && (*cmsg).cmsg_level == SOL_TLS
                && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE
            {
                kind = *libc::CMSG_DATA(cmsg);
            }
        }
        Ok((n as usize, kind))
    }

    /// Send a record of another content type (an alert).
    fn send_record(&self, kind: u8, payload: &[u8]) -> io::Result<usize> {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut _,
            iov_len: payload.len(),
        };
        let mut control = [0u64; 4];
        // SAFETY: as in `recv`; the control buffer holds one cmsghdr with one
        // byte of data, built with the CMSG macros inside its bounds.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(1) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = SOL_TLS;
            (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
            (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(cmsg) = kind;
            let n = libc::sendmsg(self.socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    /// The socket, for `sendfile`/`splice` (the kernel encrypts what goes
    /// through it).
    pub fn socket(&self) -> &TcpStream {
        &self.socket
    }
}

impl AsyncRead for KtlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_at < this.pending.len() {
            let take = buf.remaining().min(this.pending.len() - this.pending_at);
            buf.put_slice(&this.pending[this.pending_at..this.pending_at + take]);
            this.pending_at += take;
            if this.pending_at == this.pending.len() {
                this.pending = Vec::new();
                this.pending_at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            ready!(this.socket.poll_read_ready(cx))?;
            let unfilled = buf.initialize_unfilled();
            match this
                .socket
                .try_io(Interest::READABLE, || this.recv_in(unfilled))
            {
                Ok((n, CONTENT_APPLICATION_DATA)) => {
                    buf.advance(n);
                    if n == 0 {
                        this.eof = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok((n, kind)) => {
                    // Not data: the bytes stay out of `buf` (not advanced).
                    let record = &buf.initialize_unfilled()[..n];
                    match (kind, record) {
                        // close_notify (warning or fatal level).
                        (CONTENT_ALERT, [_, 0]) => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        (CONTENT_ALERT, _) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "TLS alert from the client",
                            )));
                        }
                        (CONTENT_HANDSHAKE, _) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "post-handshake TLS message (key update) over kernel TLS",
                            )));
                        }
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected TLS record type",
                            )));
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl KtlsStream {
    fn recv_in(&self, buf: &mut [u8]) -> io::Result<(usize, u8)> {
        self.recv(buf)
    }
}

impl AsyncWrite for KtlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.closing {
                CloseState::Open => {
                    ready!(this.socket.poll_write_ready(cx))?;
                    // close_notify: level warning (1), description 0.
                    match this.socket.try_io(Interest::WRITABLE, || {
                        this.send_record(CONTENT_ALERT, &[1, 0])
                    }) {
                        Ok(_) => this.closing = CloseState::NotifySent,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        // A peer already gone: nothing left to notify.
                        Err(_) => this.closing = CloseState::NotifySent,
                    }
                }
                CloseState::NotifySent => {
                    ready!(Pin::new(&mut this.socket).poll_shutdown(cx))?;
                    this.closing = CloseState::Shut;
                }
                CloseState::Shut => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// The socket during a handshake that may end in kernel TLS: while corked,
/// a read returns at most the rest of the current TLS record (its 5-byte
/// header first, then its body), so rustls never holds bytes of a record
/// past the one that completes the handshake. Uncorked, reads pass through.
pub struct CorkStream {
    inner: TcpStream,
    corked: bool,
    header: [u8; 5],
    /// Bytes of the current record's header read so far (5 = complete).
    header_len: usize,
    /// Bytes of the current record's body still to read.
    body_left: usize,
}

impl CorkStream {
    pub fn new(inner: TcpStream, corked: bool) -> Self {
        Self {
            inner,
            corked,
            header: [0; 5],
            header_len: 0,
            body_left: 0,
        }
    }

    /// Reads pass through from now on (the connection stays with rustls).
    pub fn uncork(&mut self) {
        self.corked = false;
    }

    /// Whether the last read ended exactly at a record boundary.
    pub fn at_record_boundary(&self) -> bool {
        self.header_len == 0 && self.body_left == 0
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.inner
    }

    pub fn into_inner(self) -> TcpStream {
        self.inner
    }
}

impl AsyncRead for CorkStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.corked {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if this.header_len < 5 {
            let start = this.header_len;
            let want = (5 - start).min(buf.remaining());
            let mut header = ReadBuf::new(&mut this.header[start..start + want]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut header))?;
            let n = header.filled().len();
            buf.put_slice(&this.header[start..start + n]);
            this.header_len += n;
            if this.header_len == 5 {
                this.body_left = u16::from_be_bytes([this.header[3], this.header[4]]) as usize;
                if this.body_left == 0 {
                    this.header_len = 0;
                }
            }
            return Poll::Ready(Ok(()));
        }
        let limit = this.body_left.min(buf.remaining());
        let mut body = ReadBuf::new(buf.initialize_unfilled_to(limit));
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut body))?;
        let n = body.filled().len();
        buf.advance(n);
        this.body_left -= n;
        if this.body_left == 0 && n > 0 {
            this.header_len = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for CorkStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
