//! The response body ([`H2ClientBody`]) a caller reads, fed by the driver.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::sync::mpsc;
use wafi_http_types::HeaderMap;
use wafi_http_types::body::{Body as HttpBody, Frame as BodyFrame, SizeHint};

use crate::body::Error as BodyError;

// ---------------------------------------------------------------------------
// Response Body (`H2ClientBody`)
// ---------------------------------------------------------------------------

pub(super) enum BodyEvent {
    Data { data: Bytes, end_stream: bool },
    Trailers(Box<HeaderMap>),
    Error(BodyError),
}

pub(super) enum CtrlMsg {
    Consumed { stream_id: u32, amount: u32 },
    CancelStream { stream_id: u32, dropped_bytes: u32 },
}

/// Streaming HTTP/2 response body delivering DATA frames and trailing HEADERS.
///
/// Replenishes receive flow-control windows with backpressure as data is
/// consumed and sends `RST_STREAM(CANCEL)` cleanly if dropped before EOF.
pub struct H2ClientBody {
    stream_id: u32,
    rx: Option<mpsc::UnboundedReceiver<BodyEvent>>,
    ctrl_tx: Option<mpsc::UnboundedSender<CtrlMsg>>,
    stream_queued_chunks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    conn_queued_chunks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    remaining_cl: Option<u64>,
    finished: bool,
}

impl H2ClientBody {
    pub(super) fn empty() -> Self {
        Self {
            stream_id: 0,
            rx: None,
            ctrl_tx: None,
            stream_queued_chunks: None,
            conn_queued_chunks: None,
            remaining_cl: Some(0),
            finished: true,
        }
    }

    pub(super) fn streaming(
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<BodyEvent>,
        ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
        stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        expected_cl: Option<u64>,
    ) -> Self {
        Self {
            stream_id,
            rx: Some(rx),
            ctrl_tx: Some(ctrl_tx),
            stream_queued_chunks: Some(stream_queued_chunks),
            conn_queued_chunks: Some(conn_queued_chunks),
            remaining_cl: expected_cl,
            finished: false,
        }
    }
}

impl fmt::Debug for H2ClientBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2ClientBody")
            .field("stream_id", &self.stream_id)
            .field("finished", &self.finished)
            .finish()
    }
}

impl Drop for H2ClientBody {
    fn drop(&mut self) {
        let mut dropped_bytes = 0u32;
        let mut dropped_chunks = 0usize;
        if let Some(mut rx) = self.rx.take() {
            rx.close();
            while let Ok(ev) = rx.try_recv() {
                if let BodyEvent::Data { data, .. } = ev {
                    dropped_bytes =
                        dropped_bytes.saturating_add(data.len().min(u32::MAX as usize) as u32);
                    dropped_chunks += 1;
                }
            }
        }
        if dropped_chunks > 0 {
            if let Some(c) = &self.stream_queued_chunks {
                c.fetch_sub(dropped_chunks, Ordering::Relaxed);
            }
            if let Some(c) = &self.conn_queued_chunks {
                c.fetch_sub(dropped_chunks, Ordering::Relaxed);
            }
        }
        if (!self.finished || dropped_bytes > 0)
            && let Some(ctrl_tx) = self.ctrl_tx.take()
        {
            let _ = ctrl_tx.send(CtrlMsg::CancelStream {
                stream_id: self.stream_id,
                dropped_bytes,
            });
        }
    }
}

impl HttpBody for H2ClientBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        let Some(rx) = self.rx.as_mut() else {
            self.finished = true;
            return Poll::Ready(None);
        };

        match rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.finished = true;
                self.rx = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(BodyEvent::Data { data, end_stream })) => {
                if let Some(c) = &self.stream_queued_chunks {
                    c.fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(c) = &self.conn_queued_chunks {
                    c.fetch_sub(1, Ordering::Relaxed);
                }
                let len = data.len();
                if let Some(rem) = self.remaining_cl.as_mut() {
                    *rem = rem.saturating_sub(len as u64);
                }
                if len > 0
                    && let Some(ctrl_tx) = self.ctrl_tx.as_ref()
                {
                    let _ = ctrl_tx.send(CtrlMsg::Consumed {
                        stream_id: self.stream_id,
                        amount: len.min(u32::MAX as usize) as u32,
                    });
                }
                if end_stream {
                    self.finished = true;
                    self.rx = None;
                }
                Poll::Ready(Some(Ok(BodyFrame::data(data))))
            }
            Poll::Ready(Some(BodyEvent::Trailers(trailers))) => {
                self.finished = true;
                self.rx = None;
                Poll::Ready(Some(Ok(BodyFrame::trailers(*trailers))))
            }
            Poll::Ready(Some(BodyEvent::Error(err))) => {
                self.finished = true;
                self.rx = None;
                Poll::Ready(Some(Err(err)))
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.finished
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        if self.finished {
            SizeHint::with_exact(0)
        } else if let Some(rem) = self.remaining_cl {
            SizeHint::with_exact(rem)
        } else {
            SizeHint::default()
        }
    }
}
