//! The streaming request body ([`H2RecvBody`]) a handler reads, fed by the
//! connection.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::sync::mpsc;
use wafi_http_types::HeaderMap;
use wafi_http_types::body::{Body as HttpBody, Frame as BodyFrame, SizeHint};

use crate::body::Error as BodyError;

// ---------------------------------------------------------------------------
// Streaming Request Body (`H2RecvBody`)
// ---------------------------------------------------------------------------

pub(super) enum RecvBodyItem {
    Data(Bytes),
    Trailers(Box<HeaderMap>),
    Error(BodyError),
}

pub(super) enum ConnCmd {
    ReleaseRecvWindow { stream_id: u32, amount: u32 },
    RecvBodyDropped { stream_id: u32, unread_bytes: u32 },
}

struct StreamRecvBody {
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<RecvBodyItem>,
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    remaining_cl: Option<u64>,
    done: bool,
}

impl Drop for StreamRecvBody {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Close the channel before draining so the connection task sees
        // `send()` fail immediately and cannot enqueue another DATA chunk
        // after we finish accounting for unread bytes/chunks.
        self.rx.close();
        let mut unread: u32 = 0;
        let mut unread_chunks: usize = 0;
        while let Ok(item) = self.rx.try_recv() {
            if let RecvBodyItem::Data(b) = item {
                unread = unread.saturating_add(b.len().min(u32::MAX as usize) as u32);
                unread_chunks += 1;
            }
        }
        if unread_chunks > 0 {
            self.stream_queued_chunks
                .fetch_sub(unread_chunks, std::sync::atomic::Ordering::Relaxed);
            self.conn_queued_chunks
                .fetch_sub(unread_chunks, std::sync::atomic::Ordering::Relaxed);
        }
        let _ = self.cmd_tx.send(ConnCmd::RecvBodyDropped {
            stream_id: self.stream_id,
            unread_bytes: unread,
        });
    }
}

enum RecvBodyRepr {
    Empty,
    Stream(StreamRecvBody),
}

/// Incoming HTTP/2 request body yielding `DATA` chunks and optional trailing
/// `HEADERS` while providing receive flow-control backpressure to the
/// connection task.
pub struct H2RecvBody {
    repr: RecvBodyRepr,
}

impl H2RecvBody {
    #[inline]
    pub(super) fn empty() -> Self {
        Self {
            repr: RecvBodyRepr::Empty,
        }
    }

    #[inline]
    pub(super) fn streaming(
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<RecvBodyItem>,
        cmd_tx: mpsc::UnboundedSender<ConnCmd>,
        stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        content_length: Option<u64>,
    ) -> Self {
        Self {
            repr: RecvBodyRepr::Stream(StreamRecvBody {
                stream_id,
                rx,
                cmd_tx,
                stream_queued_chunks,
                conn_queued_chunks,
                remaining_cl: content_length,
                done: false,
            }),
        }
    }
}

impl fmt::Debug for H2RecvBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.repr {
            RecvBodyRepr::Empty => f.write_str("H2RecvBody::Empty"),
            RecvBodyRepr::Stream(s) => f
                .debug_struct("H2RecvBody::Stream")
                .field("stream_id", &s.stream_id)
                .field("done", &s.done)
                .field("remaining_cl", &s.remaining_cl)
                .finish(),
        }
    }
}

impl HttpBody for H2RecvBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().repr {
            RecvBodyRepr::Empty => Poll::Ready(None),
            RecvBodyRepr::Stream(s) => {
                if s.done {
                    return Poll::Ready(None);
                }
                match s.rx.poll_recv(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(None) => {
                        s.done = true;
                        Poll::Ready(None)
                    }
                    Poll::Ready(Some(RecvBodyItem::Data(bytes))) => {
                        s.stream_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        s.conn_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        let len = bytes.len().min(u32::MAX as usize) as u32;
                        if len > 0 {
                            let _ = s.cmd_tx.send(ConnCmd::ReleaseRecvWindow {
                                stream_id: s.stream_id,
                                amount: len,
                            });
                            if let Some(rem) = &mut s.remaining_cl {
                                *rem = rem.saturating_sub(bytes.len() as u64);
                            }
                        }
                        Poll::Ready(Some(Ok(BodyFrame::data(bytes))))
                    }
                    Poll::Ready(Some(RecvBodyItem::Trailers(trailers))) => {
                        s.done = true;
                        Poll::Ready(Some(Ok(BodyFrame::trailers(*trailers))))
                    }
                    Poll::Ready(Some(RecvBodyItem::Error(err))) => {
                        s.done = true;
                        Poll::Ready(Some(Err(err)))
                    }
                }
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match &self.repr {
            RecvBodyRepr::Empty => true,
            RecvBodyRepr::Stream(s) => s.done,
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match &self.repr {
            RecvBodyRepr::Empty => SizeHint::with_exact(0),
            RecvBodyRepr::Stream(s) => {
                if s.done {
                    SizeHint::with_exact(0)
                } else if let Some(rem) = s.remaining_cl {
                    SizeHint::with_exact(rem)
                } else {
                    SizeHint::new()
                }
            }
        }
    }
}
