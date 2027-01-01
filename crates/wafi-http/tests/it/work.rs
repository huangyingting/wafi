//! The work of the decoders fed as bytes arrive stays linear in them, however
//! the reads cut them (`wafi_common::work`).

use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use wafi_common::work::{CountingAllocator, assert_linear};
use wafi_http::proto::h1::{ChunkDecoder, ChunkStep};
use wafi_http::ws::{Limits, Message, Role, WebSocket};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const PIECE: usize = 64;

/// `data`, at most `piece` bytes per read.
struct Pieces {
    data: std::io::Cursor<Vec<u8>>,
    piece: usize,
}

impl AsyncRead for Pieces {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let at = self.data.position() as usize;
        let n = (self.data.get_ref().len() - at)
            .min(self.piece)
            .min(buf.remaining());
        buf.put_slice(&self.data.get_ref()[at..at + n]);
        self.data.set_position((at + n) as u64);
        Poll::Ready(Ok(()))
    }
}

/// A client's frame: `first` (FIN and opcode), masked with zeros.
fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    match payload.len() {
        n @ 0..=125 => out.push(0x80 | n as u8),
        n @ 126..=0xffff => {
            out.push(0x80 | 126);
            out.extend((n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend((n as u64).to_be_bytes());
        }
    }
    out.extend([0; 4]);
    out.extend_from_slice(payload);
    out
}

/// Reads every message of `data` as a server.
fn receive(data: &[u8], piece: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let reads = Pieces {
            data: std::io::Cursor::new(data.to_vec()),
            piece,
        };
        let limits = Limits {
            max_message: 4 << 20,
            max_frame: 4 << 20,
        };
        let mut ws = WebSocket::new(
            tokio::io::join(reads, tokio::io::sink()),
            Role::Server,
            limits,
        );
        let mut messages = 0;
        loop {
            match ws.recv().await {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(message)) => {
                    messages += 1;
                    black_box(message);
                }
                Some(Err(error)) => panic!("refused: {error}"),
            }
        }
        assert!(messages > 0);
    });
}

/// `units` of `unit` until there are `n` bytes, then a close frame.
fn closed(n: usize, unit: &[u8]) -> Vec<u8> {
    let mut out = unit.repeat(n / unit.len() + 1);
    out.extend(frame(0x88, &1000u16.to_be_bytes()));
    out
}

#[test]
fn websocket_frames() {
    let small = |n| closed(n, &frame(0x82, b"0123456789abcdef"));
    let large = |n: usize| closed(1, &frame(0x82, &vec![b'x'; n]));
    // One message of many fragments.
    let fragmented = |n: usize| {
        let mut out = frame(0x02, b"start");
        out.extend(frame(0x00, b"0123456789abcdef").repeat(n / 22));
        out.extend(frame(0x80, b"end"));
        out.extend(frame(0x88, &1000u16.to_be_bytes()));
        out
    };
    let empty_fragments = |n: usize| {
        let mut out = frame(0x02, b"start");
        out.extend(frame(0x00, b"").repeat(n / 6));
        out.extend(frame(0x80, b"end"));
        out.extend(frame(0x88, &1000u16.to_be_bytes()));
        out
    };
    assert_linear("small messages", 64 * 1024, PIECE, small, receive);
    assert_linear("a large message", 64 * 1024, PIECE, large, receive);
    assert_linear(
        "a fragmented message",
        64 * 1024,
        PIECE,
        fragmented,
        receive,
    );
    assert_linear(
        "empty fragments",
        16 * 1024,
        PIECE,
        empty_fragments,
        receive,
    );
}

/// The server's use of the decoder: a buffer the reads append to, decoded as
/// far as it goes.
fn decode(data: &[u8], piece: usize) {
    let mut decoder = ChunkDecoder::new();
    let (mut buffer, mut at) = (Vec::new(), 0);
    for part in data.chunks(piece) {
        buffer.extend_from_slice(part);
        loop {
            match decoder.decode(&buffer[at..]).expect("valid chunks") {
                ChunkStep::NeedMore => break,
                ChunkStep::Data {
                    start,
                    end,
                    consumed,
                } => {
                    black_box(&buffer[at + start..at + end]);
                    at += consumed;
                }
                ChunkStep::Done { .. } => return,
            }
        }
    }
    panic!("the last chunk was not seen");
}

#[test]
fn chunked_bodies() {
    let small = |n: usize| {
        let mut out = b"4\r\nabcd\r\n".repeat(n / 9);
        out.extend_from_slice(b"0\r\n\r\n");
        out
    };
    let large = |n: usize| {
        let mut out = format!("{n:x}\r\n").into_bytes();
        out.extend(vec![b'x'; n]);
        out.extend_from_slice(b"\r\n0\r\n\r\n");
        out
    };
    assert_linear("small chunks", 64 * 1024, PIECE, small, decode);
    assert_linear("a large chunk", 64 * 1024, PIECE, large, decode);
}
