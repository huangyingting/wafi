//! WebSocket frames (wafi_http::ws) as a server reads them from a client
//! (with permessage-deflate accepted and without), and as a client reads
//! them from a server: any byte stream ends in messages, an error or the
//! end, without a panic, under small limits (so the limit paths are
//! reached). The bytes arrive in pieces of a size the first byte picks, so
//! that frames are read while they are still arriving.
#![no_main]

use std::pin::Pin;
use std::task::{Context, Poll};

use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, ReadBuf};
use wafi_http::ws::{Limits, Role, WebSocket};

/// `data`, `piece` bytes per read.
struct Pieces<'a> {
    data: &'a [u8],
    piece: usize,
}

impl AsyncRead for Pieces<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = self.piece.min(self.data.len()).min(buf.remaining());
        let (head, rest) = self.data.split_at(n);
        buf.put_slice(head);
        self.data = rest;
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, data)) = data.split_first() else {
        return;
    };
    let piece = usize::from(first % 32) + 1;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for (role, compressed) in [
        (Role::Server, false),
        (Role::Server, true),
        (Role::Client, false),
    ] {
        runtime.block_on(async {
            let io = tokio::io::join(Pieces { data, piece }, tokio::io::sink());
            let limits = Limits {
                max_message: 4096,
                max_frame: 1024,
            };
            let mut ws = WebSocket::new(io, role, limits);
            if compressed {
                ws = ws.accept_compressed();
            }
            for _ in 0..=data.len() / 2 + 1 {
                match ws.recv().await {
                    None | Some(Err(_)) => return,
                    Some(Ok(_)) => {}
                }
            }
            panic!("more messages than a frame header's worth of input");
        });
    }
});
