//! WebSocket messages over an upgraded connection (RFC 6455), for the
//! gateway's WebSocket relay, replacing tokio-tungstenite.
//!
//! Each side of the relay is one [`WebSocket`]: towards the client in the
//! server role (the client's frames must be masked; ours are not), towards
//! the upstream in the client role (ours are masked, the upstream's must
//! not be). Messages are reassembled from fragments, text is checked to be
//! UTF-8, and frames and messages over the configured sizes are refused
//! with [`Error::Capacity`]. Control frames are passed on as messages, not
//! answered: the relay forwards pings, pongs and closes to the other side.
//!
//! A [`WebSocket`] splits into a [`Receiver`] and a [`Sender`]
//! ([`WebSocket::split`]), so a relay can read one side while it writes the
//! other: writing a whole message to a peer that is writing one back, with
//! nothing read meanwhile, blocks both once the socket buffers are full.
//!
//! The one extension understood is permessage-deflate (RFC 7692), and only
//! on the receiving side and only when the caller negotiated it
//! ([`WebSocket::accept_compressed`]): a data message whose first frame has
//! RSV1 set comes out as [`Message::Compressed`], its payload still
//! compressed, for the caller to inflate within its own limits. Without
//! that, a frame with a reserved bit set is an error. [`WebSocket::recv`]
//! is cancel-safe: what it has read stays in the connection's buffer.

use std::fmt;
use std::io;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

/// A message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Bytes),
    Ping(Bytes),
    Pong(Bytes),
    /// A close, with its code and reason if it has one.
    Close(Option<(u16, String)>),
    /// A permessage-deflate message as received (RSV1 set), not yet
    /// inflated: a text message when `text`. Only from a receiver told to
    /// accept compressed messages; never sent.
    Compressed {
        text: bool,
        data: Bytes,
    },
}

/// Which end of the connection this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Accepted from a client: incoming frames are masked.
    Server,
    /// Connected to a server: outgoing frames are masked.
    Client,
}

/// Size limits for what is received.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// A whole message, fragments joined.
    pub max_message: usize,
    /// One frame's payload.
    pub max_frame: usize,
}

impl Default for Limits {
    /// As tungstenite's defaults: 64 MiB messages, 16 MiB frames.
    fn default() -> Self {
        Self {
            max_message: 64 << 20,
            max_frame: 16 << 20,
        }
    }
}

/// Why a connection failed.
#[derive(Debug)]
pub enum Error {
    /// A frame or message over the limits.
    Capacity,
    /// The peer broke the protocol.
    Protocol(&'static str),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity => f.write_str("message or frame too big"),
            Self::Protocol(what) => write!(f, "WebSocket protocol error: {what}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

const CONTINUATION: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`, given SHA-1 (the
/// caller's: wafi-http has none of its own).
pub fn accept_key(key: &[u8], sha1: impl Fn(&[u8]) -> [u8; 20]) -> String {
    let mut input = key.to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    wafi_common::codec::base64::encode(sha1(&input))
}

/// A fragmented message being received.
struct Partial {
    opcode: u8,
    data: Vec<u8>,
    /// The end of the last whole character checked (text only).
    valid: usize,
    /// Its first frame had RSV1 set (permessage-deflate).
    compressed: bool,
}

/// What receiving keeps between calls: the bytes read and not yet framed,
/// a fragmented message so far.
struct ReadState {
    role: Role,
    limits: Limits,
    buf: BytesMut,
    partial: Option<Partial>,
    /// A close was received: the stream has ended.
    closed: bool,
    /// RSV1 on a data message's first frame means permessage-deflate.
    compressed_ok: bool,
    /// Of a text frame still arriving: the payload bytes checked as UTF-8
    /// so far, and a character they cut short (so that invalid text fails
    /// as its bytes arrive, not once the frame is whole).
    scanned: usize,
    carry: Vec<u8>,
}

/// One side of a WebSocket connection.
pub struct WebSocket<S> {
    io: S,
    read: ReadState,
}

/// The receiving half of a split [`WebSocket`].
pub struct Receiver<R> {
    io: R,
    read: ReadState,
}

/// The sending half of a split [`WebSocket`].
pub struct Sender<W> {
    io: W,
    role: Role,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    pub fn new(io: S, role: Role, limits: Limits) -> Self {
        Self {
            io,
            read: ReadState {
                role,
                limits,
                buf: BytesMut::with_capacity(4096),
                partial: None,
                closed: false,
                compressed_ok: false,
                scanned: 0,
                carry: Vec::new(),
            },
        }
    }

    /// Accept permessage-deflate messages (the caller negotiated the
    /// extension): they come out as [`Message::Compressed`].
    pub fn accept_compressed(mut self) -> Self {
        self.read.compressed_ok = true;
        self
    }

    /// The next message; `None` once the peer has closed (after its close
    /// message) or the connection ended.
    pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
        self.read.recv(&mut self.io).await
    }

    /// Send a message, whole, in one frame.
    pub async fn send(&mut self, message: Message) -> Result<(), Error> {
        write_message(&mut self.io, self.read.role, message).await
    }

    /// Send a close (if `None`, without a code) and shut the writing side.
    pub async fn close(&mut self, frame: Option<(u16, String)>) -> Result<(), Error> {
        self.send(Message::Close(frame)).await?;
        self.io.shutdown().await?;
        Ok(())
    }

    /// Receiving and sending apart, each usable while the other waits;
    /// what was already read stays with the receiver.
    pub fn split(self) -> (Receiver<ReadHalf<S>>, Sender<WriteHalf<S>>) {
        let role = self.read.role;
        let (r, w) = tokio::io::split(self.io);
        (
            Receiver {
                io: r,
                read: self.read,
            },
            Sender { io: w, role },
        )
    }
}

impl<R: AsyncRead + Unpin> Receiver<R> {
    /// As [`WebSocket::recv`].
    pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
        self.read.recv(&mut self.io).await
    }
}

impl<W: AsyncWrite + Unpin> Sender<W> {
    /// As [`WebSocket::send`].
    pub async fn send(&mut self, message: Message) -> Result<(), Error> {
        write_message(&mut self.io, self.role, message).await
    }

    /// As [`WebSocket::close`].
    pub async fn close(&mut self, frame: Option<(u16, String)>) -> Result<(), Error> {
        self.send(Message::Close(frame)).await?;
        self.io.shutdown().await?;
        Ok(())
    }
}

impl ReadState {
    async fn recv<R: AsyncRead + Unpin>(&mut self, io: &mut R) -> Option<Result<Message, Error>> {
        if self.closed {
            return None;
        }
        loop {
            match self.parse() {
                Ok(Some(message)) => {
                    if matches!(message, Message::Close(_)) {
                        self.closed = true;
                    }
                    return Some(Ok(message));
                }
                Ok(None) => {}
                Err(e) => {
                    self.closed = true;
                    return Some(Err(e));
                }
            }
            // Room for a good read (`read_buf` would otherwise read into
            // what little is left).
            if self.buf.capacity() - self.buf.len() < 4096 {
                self.buf.reserve(16 * 1024);
            }
            match io.read_buf(&mut self.buf).await {
                Ok(0) => {
                    self.closed = true;
                    return if self.buf.is_empty() && self.partial.is_none() {
                        None
                    } else {
                        Some(Err(Error::Protocol("connection closed in a frame")))
                    };
                }
                Ok(_) => {}
                Err(e) => {
                    self.closed = true;
                    return Some(Err(e.into()));
                }
            }
        }
    }

    /// A message from the frames in the buffer, if they make a whole one.
    fn parse(&mut self) -> Result<Option<Message>, Error> {
        loop {
            let Some((fin, rsv1, opcode, payload)) = self.frame()? else {
                return Ok(None);
            };
            match opcode {
                CLOSE | PING | PONG => return control(opcode, payload).map(Some),
                CONTINUATION => {
                    let Some(partial) = self.partial.as_mut() else {
                        return Err(Error::Protocol("a continuation frame without a message"));
                    };
                    if rsv1 {
                        return Err(Error::Protocol("RSV1 on a continuation frame"));
                    }
                    if partial
                        .data
                        .len()
                        .checked_add(payload.len())
                        .is_none_or(|n| n > self.limits.max_message)
                    {
                        return Err(Error::Capacity);
                    }
                    partial.data.extend_from_slice(&payload);
                    if partial.opcode == TEXT && !partial.compressed {
                        check_text(&partial.data, &mut partial.valid)?;
                    }
                    if fin {
                        let partial = self.partial.take().expect("checked above");
                        if partial.compressed {
                            return Ok(Some(Message::Compressed {
                                text: partial.opcode == TEXT,
                                data: Bytes::from(partial.data),
                            }));
                        }
                        return whole_message(partial.opcode, partial.data, partial.valid)
                            .map(Some);
                    }
                }
                TEXT | BINARY => {
                    if self.partial.is_some() {
                        return Err(Error::Protocol("a new message inside a fragmented one"));
                    }
                    if payload.len() > self.limits.max_message {
                        return Err(Error::Capacity);
                    }
                    if fin {
                        if rsv1 {
                            return Ok(Some(Message::Compressed {
                                text: opcode == TEXT,
                                data: payload,
                            }));
                        }
                        return data_message(opcode, payload).map(Some);
                    }
                    let mut data = Vec::with_capacity(
                        payload.len().saturating_mul(2).min(self.limits.max_message),
                    );
                    data.extend_from_slice(&payload);
                    let mut valid = 0;
                    if opcode == TEXT && !rsv1 {
                        check_text(&data, &mut valid)?;
                    }
                    self.partial = Some(Partial {
                        opcode,
                        data,
                        valid,
                        compressed: rsv1,
                    });
                }
                _ => unreachable!("opcodes are checked in the header"),
            }
        }
    }

    /// The next whole frame in the buffer (unmasked), if there is one: FIN,
    /// RSV1, the opcode and the payload.
    fn frame(&mut self) -> Result<Option<(bool, bool, u8, Bytes)>, Error> {
        let b = &self.buf[..];
        if b.len() < 2 {
            return Ok(None);
        }
        let (fin, rsv, opcode) = (b[0] & 0x80 != 0, b[0] & 0x70, b[0] & 0x0F);
        let masked = b[1] & 0x80 != 0;
        // The opcode and the length are judged once the header is whole,
        // the rest once the frame is, as tungstenite does.
        let (len, mut at) = match b[1] & 0x7F {
            126 if b.len() >= 4 => (u64::from(u16::from_be_bytes([b[2], b[3]])), 4),
            127 if b.len() >= 10 => (
                u64::from_be_bytes(b[2..10].try_into().expect("8 bytes")),
                10,
            ),
            126 | 127 => return Ok(None),
            n => (u64::from(n), 2),
        };
        let mask = if masked {
            if b.len() < at + 4 {
                return Ok(None);
            }
            let mask: [u8; 4] = b[at..at + 4].try_into().expect("4 bytes");
            at += 4;
            Some(mask)
        } else {
            None
        };
        if !matches!(opcode, CONTINUATION | TEXT | BINARY | CLOSE | PING | PONG) {
            return Err(Error::Protocol("an unknown opcode"));
        }
        // RSV1 is permessage-deflate's, and only where it was negotiated
        // (the data frame checks above); RSV2 and RSV3 are never ours.
        let rsv1 = rsv & 0x40 != 0;
        if rsv & 0x30 != 0 || (rsv1 && !self.compressed_ok) {
            return Err(Error::Protocol("a reserved bit set without an extension"));
        }
        if rsv1 && opcode >= 8 {
            return Err(Error::Protocol("RSV1 on a control frame"));
        }
        match (self.role, masked) {
            (Role::Server, false) => {
                return Err(Error::Protocol("an unmasked frame from a client"));
            }
            (Role::Client, true) => return Err(Error::Protocol("a masked frame from a server")),
            _ => {}
        }
        if len >> 63 != 0 {
            return Err(Error::Protocol("a frame length with its top bit set"));
        }
        if opcode >= 8 && (len > 125 || !fin) {
            return Err(Error::Protocol(
                "a control frame that is long or fragmented",
            ));
        }
        if len > self.limits.max_frame as u64 {
            return Err(Error::Capacity);
        }
        let len = len as usize;
        let needed = at.checked_add(len).ok_or(Error::Capacity)?;
        if b.len() < needed {
            let text = match opcode {
                TEXT => !rsv1,
                CONTINUATION => self
                    .partial
                    .as_ref()
                    .is_some_and(|p| p.opcode == TEXT && !p.compressed),
                _ => false,
            };
            if text && b.len() > at + self.scanned {
                if self.scanned == 0 {
                    // Where the message's earlier fragments left off.
                    self.carry.clear();
                    if opcode == CONTINUATION
                        && let Some(p) = &self.partial
                    {
                        self.carry.extend_from_slice(&p.data[p.valid..]);
                    }
                }
                let mut chunk = std::mem::take(&mut self.carry);
                let start = chunk.len();
                chunk.extend_from_slice(&b[at + self.scanned..]);
                if let Some(mask) = mask {
                    for (i, byte) in (self.scanned..).zip(&mut chunk[start..]) {
                        *byte ^= mask[i % 4];
                    }
                }
                self.scanned = b.len() - at;
                let mut valid = 0;
                check_text(&chunk, &mut valid)?;
                chunk.drain(..valid);
                self.carry = chunk;
            }
            // Grow incrementally in bounded chunks rather than reserving the
            // full declared frame length from a tiny unverified header.
            const MAX_PREALLOC_STEP: usize = 64 * 1024;
            self.buf.reserve((needed - b.len()).min(MAX_PREALLOC_STEP));
            return Ok(None);
        }
        self.scanned = 0;
        self.buf.advance(at);
        let mut payload = self.buf.split_to(len);
        if let Some(mask) = mask {
            apply_mask(&mut payload, mask);
        }
        Ok(Some((fin, rsv1, opcode, payload.freeze())))
    }
}

/// Send a message, whole, in one frame (masked in the client role).
async fn write_message<W: AsyncWrite + Unpin>(
    io: &mut W,
    role: Role,
    message: Message,
) -> Result<(), Error> {
    let (opcode, payload): (u8, Bytes) = match message {
        Message::Text(text) => (TEXT, Bytes::from(text)),
        Message::Binary(data) => (BINARY, data),
        Message::Ping(data) => (PING, data),
        Message::Pong(data) => (PONG, data),
        Message::Close(None) => (CLOSE, Bytes::new()),
        Message::Close(Some((code, reason))) => {
            let mut data = code.to_be_bytes().to_vec();
            // (A control frame's payload is 125 bytes at most.)
            let mut cut = reason.len().min(123);
            while !reason.is_char_boundary(cut) {
                cut -= 1;
            }
            data.extend_from_slice(&reason.as_bytes()[..cut]);
            (CLOSE, Bytes::from(data))
        }
        Message::Compressed { .. } => {
            return Err(Error::Protocol("a compressed message is not sent as such"));
        }
    };
    let mut frame = Vec::with_capacity(payload.len().min(64 * 1024) + 14);
    frame.push(0x80 | opcode);
    let mask_bit = if role == Role::Client { 0x80 } else { 0 };
    match payload.len() {
        n @ 0..=125 => frame.push(mask_bit | n as u8),
        n @ 126..=0xFFFF => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if role == Role::Client {
        let mut mask = [0u8; 4];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut mask)
            .map_err(|_| Error::Protocol("failed to generate WebSocket masking key"))?;
        frame.extend_from_slice(&mask);
        let start = frame.len();
        frame.extend_from_slice(&payload);
        apply_mask(&mut frame[start..], mask);
        io.write_all(&frame).await?;
    } else if payload.len() > 64 * 1024 {
        io.write_all(&frame).await?;
        io.write_all(&payload).await?;
    } else {
        frame.extend_from_slice(&payload);
        io.write_all(&frame).await?;
    }
    io.flush().await?;
    Ok(())
}

/// XOR with the masking key, eight bytes at a time.
fn apply_mask(data: &mut [u8], mask: [u8; 4]) {
    let wide = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (chunks, rest) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ wide).to_ne_bytes();
    }
    for (i, b) in rest.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
}

/// A text message's fragments so far, checked from `valid` (the end of
/// the last whole character checked): an invalid sequence fails at once,
/// as tungstenite fails it; one cut by the fragment's end waits for the
/// next.
fn check_text(data: &[u8], valid: &mut usize) -> Result<(), Error> {
    match std::str::from_utf8(&data[*valid..]) {
        Ok(_) => *valid = data.len(),
        Err(e) if e.error_len().is_none() => *valid += e.valid_up_to(),
        Err(_) => return Err(Error::Protocol("a text message that is not UTF-8")),
    }
    Ok(())
}

/// A message reassembled from fragments; its text was checked as it came
/// ([`check_text`]), `valid` bytes of it whole characters.
#[allow(unsafe_code)]
fn whole_message(opcode: u8, data: Vec<u8>, valid: usize) -> Result<Message, Error> {
    if opcode != TEXT {
        return Ok(Message::Binary(Bytes::from(data)));
    }
    // A character cut by the message's end.
    if valid != data.len() {
        return Err(Error::Protocol("a text message that is not UTF-8"));
    }
    debug_assert!(std::str::from_utf8(&data).is_ok());
    // SAFETY: `check_text` ran on every fragment as it was appended and
    // found the bytes up to `valid` UTF-8; `valid` is the whole message.
    Ok(Message::Text(unsafe { String::from_utf8_unchecked(data) }))
}

fn data_message(opcode: u8, data: Bytes) -> Result<Message, Error> {
    if opcode == TEXT {
        String::from_utf8(data.to_vec())
            .map(Message::Text)
            .map_err(|_| Error::Protocol("a text message that is not UTF-8"))
    } else {
        Ok(Message::Binary(data))
    }
}

fn control(opcode: u8, payload: Bytes) -> Result<Message, Error> {
    match opcode {
        PING => Ok(Message::Ping(payload)),
        PONG => Ok(Message::Pong(payload)),
        _ => {
            if payload.is_empty() {
                return Ok(Message::Close(None));
            }
            if payload.len() == 1 {
                return Err(Error::Protocol("a close frame of one byte"));
            }
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            // RFC 6455, section 7.4, and the IANA codes up to 1013 (as
            // tungstenite takes them).
            if !matches!(code, 1000..=1003 | 1007..=1013 | 3000..=4999) {
                return Err(Error::Protocol("an invalid close code"));
            }
            let reason = std::str::from_utf8(&payload[2..])
                .map_err(|_| Error::Protocol("a close reason that is not UTF-8"))?;
            Ok(Message::Close(Some((code, reason.to_string()))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame as a client writes it (masked when `mask`).
    fn frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
        let bit = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n @ 0..=125 => out.push(bit | n as u8),
            n @ 126..=0xFFFF => {
                out.push(bit | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(bit | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mut data = payload.to_vec();
        if let Some(m) = mask {
            out.extend_from_slice(&m);
            apply_mask(&mut data, m);
        }
        out.extend_from_slice(&data);
        out
    }

    async fn read_all(bytes: Vec<u8>, role: Role, limits: Limits) -> Vec<Result<Message, String>> {
        let (mut a, b) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            // Dribbled in small pieces, to exercise partial frames.
            for piece in bytes.chunks(3) {
                a.write_all(piece).await.unwrap();
            }
        });
        let mut ws = WebSocket::new(b, role, limits);
        let mut out = Vec::new();
        while let Some(m) = ws.recv().await {
            let err = m.is_err();
            out.push(m.map_err(|e| e.to_string()));
            if err {
                break;
            }
        }
        out
    }

    #[test]
    fn accept_key_of_rfc_6455() {
        // RFC 6455, section 1.3 (SHA-1 from a test vector table).
        let sha1 = |_: &[u8]| {
            let hex = "b37a4f2cc0624f1690f64606cf385945b2bec4ea";
            let mut out = [0u8; 20];
            for i in 0..20 {
                out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        };
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ==", sha1),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn messages_fragments_and_controls() {
        let m = Some([1, 2, 3, 4]);
        let long = vec![b'x'; 70_000];
        let mut bytes = frame(true, TEXT, "héllo".as_bytes(), m);
        bytes.extend(frame(false, TEXT, b"ab", m));
        bytes.extend(frame(true, PING, b"p", m));
        bytes.extend(frame(true, CONTINUATION, b"cd", m));
        bytes.extend(frame(true, BINARY, &long, m));
        bytes.extend(frame(true, CLOSE, &[0x03, 0xE8, b'b', b'y', b'e'], m));
        let got = read_all(bytes, Role::Server, Limits::default()).await;
        assert_eq!(
            got,
            vec![
                Ok(Message::Text("héllo".into())),
                Ok(Message::Ping(Bytes::from_static(b"p"))),
                Ok(Message::Text("abcd".into())),
                Ok(Message::Binary(Bytes::from(long))),
                Ok(Message::Close(Some((1000, "bye".into())))),
            ]
        );
    }

    #[tokio::test]
    async fn refusals() {
        let m = Some([9, 8, 7, 6]);
        let limits = Limits {
            max_message: 10,
            max_frame: 8,
        };
        for (bytes, role, want) in [
            (frame(true, TEXT, b"a", None), Role::Server, "unmasked"),
            (
                frame(true, TEXT, b"a", m),
                Role::Client,
                "masked frame from a server",
            ),
            (frame(true, TEXT, &[0xff], m), Role::Server, "not UTF-8"),
            (frame(true, 3, b"a", m), Role::Server, "unknown opcode"),
            (frame(false, PING, b"a", m), Role::Server, "control frame"),
            (
                frame(true, CONTINUATION, b"a", m),
                Role::Server,
                "continuation",
            ),
            (
                frame(true, CLOSE, &[3, 0xEE], m),
                Role::Server,
                "close code",
            ),
            (frame(true, CLOSE, &[3], m), Role::Server, "one byte"),
            (
                frame(true, BINARY, b"123456789", m),
                Role::Server,
                "too big",
            ),
            (
                [
                    frame(false, BINARY, b"123456", m),
                    frame(true, CONTINUATION, b"12345", m),
                ]
                .concat(),
                Role::Server,
                "too big",
            ),
            (
                [frame(false, TEXT, b"a", m), frame(true, TEXT, b"b", m)].concat(),
                Role::Server,
                "inside a fragmented",
            ),
            (
                [0xC1, 0x81, 1, 2, 3, 4, b'a'].to_vec(),
                Role::Server,
                "reserved bit",
            ),
            (
                frame(true, TEXT, b"abc", m)[..5].to_vec(),
                Role::Server,
                "closed in a frame",
            ),
        ] {
            let got = read_all(bytes, role, limits).await;
            let last = got.last().cloned().unwrap();
            assert!(
                last.as_ref().is_err_and(|e| e.contains(want)),
                "{want}: {got:?}"
            );
        }
    }

    #[tokio::test]
    async fn round_trip_both_roles() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut client = WebSocket::new(a, Role::Client, Limits::default());
        let mut server = WebSocket::new(b, Role::Server, Limits::default());
        let big = Bytes::from(vec![7u8; 100_000]);
        for message in [
            Message::Text("hi".into()),
            Message::Binary(big.clone()),
            Message::Ping(Bytes::from_static(b"x")),
            Message::Close(Some((1001, "away".into()))),
        ] {
            client.send(message.clone()).await.unwrap();
            assert_eq!(server.recv().await.unwrap().unwrap(), message);
        }
        assert!(server.recv().await.is_none());
        server.send(Message::Text("back".into())).await.unwrap();
        assert_eq!(
            client.recv().await.unwrap().unwrap(),
            Message::Text("back".into())
        );
    }

    #[tokio::test]
    async fn header_violations_reject_without_payload_wait_or_huge_reserve() {
        // Send ONLY the 14-byte header (no payload bytes) declaring a huge
        // 64-bit length paired with header violations: must fail immediately on
        // header inspection rather than waiting for payload or reserving huge
        // memory.
        let cases: &[(&str, [u8; 14], Role)] = &[
            (
                "oversized control frame",
                [
                    0x89, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 1, 2, 3, 4,
                ],
                Role::Server,
            ),
            (
                "fragmented control frame",
                [0x09, 0xFE, 0x00, 0x01, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0],
                Role::Server,
            ),
            (
                "reserved bit with huge length",
                [
                    0xC2, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 1, 2, 3, 4,
                ],
                Role::Server,
            ),
            (
                "unmasked client frame with huge length",
                [
                    0x82, 0x7F, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0,
                ],
                Role::Server,
            ),
        ];
        for (label, hdr, role) in cases {
            let got = read_all(hdr.to_vec(), *role, Limits::default()).await;
            let err = got.last().unwrap().as_ref().unwrap_err();
            assert!(
                !err.contains("closed in a frame"),
                "{label}: rejected too late ({err})"
            );
        }
    }

    #[tokio::test]
    async fn invalid_text_fails_as_its_bytes_arrive() {
        let mask = Some([1, 2, 3, 4]);
        let mut surrogate = "\u{3ba}\u{1f79}".as_bytes().to_vec();
        surrogate.extend_from_slice(b"\xED\xA0\x80tail");
        // The frames, and how many of their bytes arrive: the header and the
        // payload up to the first invalid byte.
        let cases: Vec<(&str, Vec<u8>, usize)> = vec![
            (
                "in a frame",
                frame(true, TEXT, b"hello \xFF world", mask),
                6 + 7,
            ),
            (
                "a character cut by a fragment, broken in the next",
                [
                    frame(false, TEXT, b"ab\xCE", mask),
                    frame(true, CONTINUATION, b"Aok", mask),
                ]
                .concat(),
                9 + 6 + 1,
            ),
            (
                "a surrogate",
                frame(true, TEXT, &surrogate, mask),
                6 + 5 + 2,
            ),
        ];
        for (label, bytes, sent) in cases {
            let (mut a, b) = tokio::io::duplex(1 << 16);
            // Byte by byte, and the rest of the frame never comes.
            for byte in &bytes[..sent] {
                a.write_all(std::slice::from_ref(byte)).await.unwrap();
            }
            let mut ws = WebSocket::new(b, Role::Server, Limits::default());
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), ws.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: waited for the frame's end"));
            let err = got.unwrap().unwrap_err().to_string();
            assert!(err.contains("not UTF-8"), "{label}: {err}");
        }
        // Valid text cut anywhere passes whole.
        let text = "a\u{3ba}\u{1f79}\u{3c3}\u{3bc}\u{3b5}\u{1f600}z";
        let bytes = [
            frame(false, TEXT, &text.as_bytes()[..2], mask),
            frame(true, CONTINUATION, &text.as_bytes()[2..], mask),
        ]
        .concat();
        let (mut a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            for byte in bytes {
                a.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut ws = WebSocket::new(b, Role::Server, Limits::default());
        match ws.recv().await {
            Some(Ok(Message::Text(got))) => assert_eq!(got, text),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn client_mask_key_uses_csprng() {
        let mut keys = std::collections::HashSet::new();
        for _ in 0..16 {
            let (a, mut b) = tokio::io::duplex(256);
            let mut client = WebSocket::new(a, Role::Client, Limits::default());
            client.send(Message::Text("x".into())).await.unwrap();
            let mut wire = [0u8; 7];
            b.read_exact(&mut wire).await.unwrap();
            keys.insert([wire[2], wire[3], wire[4], wire[5]]);
        }
        assert!(keys.len() >= 14, "expected distinct CSPRNG mask keys");
    }
}
