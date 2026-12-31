//! A response's body: complete in memory, or streamed from the connection,
//! which goes back to the pool once it is read cleanly to its end.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use wafi_http_types::body::{Body as HttpBody, Frame, SizeHint};

use super::PoolPolicy;
use super::conn::{PoolKey, UpstreamConn, checkin};
use crate::proto::h1::{ChunkDecoder, ChunkStep};

/// Response body returned by [`send`]: either an already-complete in-memory
/// payload (zero-box fast path; connection already returned to the pool!) or
/// a streaming body that drives `UpstreamConn` inline and returns it to the
/// thread-local pool once cleanly drained.
pub enum ResponseBody {
    Complete(Option<Bytes>),
    Streaming(Box<StreamingBody>),
}

impl ResponseBody {
    /// True when the response body was already completely received with the
    /// response head (or is empty) and the upstream connection has already
    /// finished serving this request.
    #[inline]
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete(_))
    }

    /// Take the complete bytes if this body is already in memory.
    #[inline]
    pub fn take_complete(self) -> Result<Bytes, Self> {
        match self {
            Self::Complete(bytes) => Ok(bytes.unwrap_or_default()),
            other => Err(other),
        }
    }

    /// Attach lazy idle-read and total-duration timeouts to a streaming
    /// response body. No-op (zero allocation, zero timer) when the response
    /// body is already `Complete`.
    #[inline]
    pub fn apply_stream_timeouts(
        &mut self,
        idle_timeout: Option<Duration>,
        total_deadline: Option<tokio::time::Instant>,
    ) {
        if let Self::Streaming(stream) = self {
            stream.set_timeouts(idle_timeout, total_deadline);
        }
    }
}

impl HttpBody for ResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Complete(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            Self::Streaming(stream) => Pin::new(stream.as_mut()).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Complete(opt) => opt.as_ref().is_none_or(|b| b.is_empty()),
            Self::Streaming(s) => s.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Complete(opt) => {
                let len = opt.as_ref().map_or(0, |b| b.len()) as u64;
                SizeHint::with_exact(len)
            }
            Self::Streaming(s) => s.size_hint(),
        }
    }
}

/// Streaming response body that owns the `UpstreamConn` while bytes remain on
/// the wire, returning it to the per-thread idle pool on clean completion and
/// closing it if dropped early or timed out.
pub struct StreamingBody {
    conn: Option<UpstreamConn>,
    pool_key: Option<PoolKey>,
    pool_policy: PoolPolicy,
    state: StreamBodyState,
    idle_timeout: Option<Duration>,
    total_deadline: Option<tokio::time::Instant>,
    /// Lazily created only when a socket read returns `Poll::Pending` while at
    /// least one timeout is active.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// True once `timer` is armed for the current pending wait; cleared on
    /// receiving any new bytes from the upstream socket.
    timer_armed: bool,
}

pub(super) enum StreamBodyState {
    Fixed(u64),
    Chunked(ChunkDecoder),
    UntilEof,
    Done,
}

impl StreamingBody {
    pub(super) fn new(
        conn: UpstreamConn,
        pool_key: Option<PoolKey>,
        pool_policy: PoolPolicy,
        state: StreamBodyState,
    ) -> Self {
        Self {
            conn: Some(conn),
            pool_key,
            pool_policy,
            state,
            idle_timeout: None,
            total_deadline: None,
            timer: None,
            timer_armed: false,
        }
    }

    pub fn set_timeouts(
        &mut self,
        idle_timeout: Option<Duration>,
        total_deadline: Option<tokio::time::Instant>,
    ) {
        self.idle_timeout = idle_timeout.filter(|d| !d.is_zero());
        self.total_deadline = total_deadline;
        self.timer_armed = false;
    }

    fn finish(&mut self, clean: bool) {
        self.state = StreamBodyState::Done;
        self.timer = None;
        self.timer_armed = false;
        if let Some(conn) = self.conn.take()
            && clean
            && let Some(key) = self.pool_key.take()
        {
            checkin(key, conn, self.pool_policy);
        }
    }

    /// Enforce `idle_timeout` / `total_deadline` when a socket read yields
    /// `Poll::Pending`, registering the Tokio timer waker cleanly.
    fn poll_pending_timeout(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.idle_timeout.is_none() && self.total_deadline.is_none() {
            return Poll::Pending;
        }
        if !self.timer_armed {
            let now = tokio::time::Instant::now();
            let deadline = match (self.idle_timeout, self.total_deadline) {
                (Some(idle), Some(tot)) => (now + idle).min(tot),
                (Some(idle), None) => now + idle,
                (None, Some(tot)) => tot,
                (None, None) => return Poll::Pending,
            };
            if deadline <= now {
                let msg = if self.total_deadline.is_some_and(|t| now >= t) {
                    "upstream response total timeout"
                } else {
                    "upstream response idle timeout"
                };
                self.finish(false);
                return Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, msg))));
            }
            if let Some(sleep) = self.timer.as_mut() {
                sleep.as_mut().reset(deadline);
            } else {
                self.timer = Some(Box::pin(tokio::time::sleep_until(deadline)));
            }
            self.timer_armed = true;
        }
        match self.timer.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                let now = tokio::time::Instant::now();
                let msg = if self.total_deadline.is_some_and(|t| now >= t) {
                    "upstream response total timeout"
                } else {
                    "upstream response idle timeout"
                };
                self.finish(false);
                Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, msg))))
            }
        }
    }
}

impl HttpBody for StreamingBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        loop {
            if let Some(total) = this.total_deadline
                && !matches!(this.state, StreamBodyState::Done)
                && tokio::time::Instant::now() >= total
            {
                this.finish(false);
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream response total timeout",
                ))));
            }
            match &mut this.state {
                StreamBodyState::Done => return Poll::Ready(None),
                StreamBodyState::Fixed(remaining) => {
                    if *remaining == 0 {
                        this.finish(true);
                        return Poll::Ready(None);
                    }
                    let Some(conn) = this.conn.as_mut() else {
                        this.state = StreamBodyState::Done;
                        return Poll::Ready(None);
                    };
                    if !conn.read_buf.is_empty() {
                        let take = (conn.read_buf.len() as u64).min(*remaining) as usize;
                        let chunk = Bytes::copy_from_slice(&conn.read_buf.filled()[..take]);
                        conn.read_buf.consume(take);
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            this.finish(true);
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    // Read directly from the upstream socket into `conn.read_buf` without stack zeroing.
                    let want = (*remaining).min(16 * 1024) as usize;
                    match conn
                        .read_buf
                        .poll_read_more_lazy(cx, &mut conn.io, want.max(4096))
                    {
                        Poll::Pending => return this.poll_pending_timeout(cx),
                        Poll::Ready(Err(e)) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(e)));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "upstream closed before Content-Length reached",
                            ))));
                        }
                        Poll::Ready(Ok(_)) => {
                            this.timer_armed = false;
                            // Loop around to emit from `conn.read_buf`.
                        }
                    }
                }
                StreamBodyState::Chunked(decoder) => {
                    let Some(conn) = this.conn.as_mut() else {
                        this.state = StreamBodyState::Done;
                        return Poll::Ready(None);
                    };
                    match decoder.decode(conn.read_buf.filled()) {
                        Ok(ChunkStep::Data {
                            start,
                            end,
                            consumed,
                        }) => {
                            let chunk = if end > start {
                                Some(Bytes::copy_from_slice(&conn.read_buf.filled()[start..end]))
                            } else {
                                None
                            };
                            conn.read_buf.consume(consumed);
                            if let Some(chunk) = chunk {
                                return Poll::Ready(Some(Ok(Frame::data(chunk))));
                            }
                            // Consumed framing metadata; continue decoding.
                        }
                        Ok(ChunkStep::Done { consumed }) => {
                            conn.read_buf.consume(consumed);
                            this.finish(true);
                            return Poll::Ready(None);
                        }
                        Ok(ChunkStep::NeedMore) => {
                            match conn.read_buf.poll_read_more_lazy(cx, &mut conn.io, 8192) {
                                Poll::Pending => return this.poll_pending_timeout(cx),
                                Poll::Ready(Err(e)) => {
                                    this.finish(false);
                                    return Poll::Ready(Some(Err(e)));
                                }
                                Poll::Ready(Ok(0)) => {
                                    this.finish(false);
                                    return Poll::Ready(Some(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "upstream closed mid-chunked body",
                                    ))));
                                }
                                Poll::Ready(Ok(_)) => {
                                    this.timer_armed = false;
                                }
                            }
                        }
                        Err(e) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid chunked upstream response: {e}"),
                            ))));
                        }
                    }
                }
                StreamBodyState::UntilEof => {
                    let Some(conn) = this.conn.as_mut() else {
                        this.state = StreamBodyState::Done;
                        return Poll::Ready(None);
                    };
                    if !conn.read_buf.is_empty() {
                        let chunk = Bytes::copy_from_slice(conn.read_buf.filled());
                        conn.read_buf.clear();
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    match conn
                        .read_buf
                        .poll_read_more_lazy(cx, &mut conn.io, 16 * 1024)
                    {
                        Poll::Pending => return this.poll_pending_timeout(cx),
                        Poll::Ready(Err(e)) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(e)));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.finish(false);
                            return Poll::Ready(None);
                        }
                        Poll::Ready(Ok(_)) => {
                            this.timer_armed = false;
                        }
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, StreamBodyState::Done)
    }

    fn size_hint(&self) -> SizeHint {
        match self.state {
            StreamBodyState::Fixed(rem) => SizeHint::with_exact(rem),
            StreamBodyState::Done => SizeHint::with_exact(0),
            StreamBodyState::Chunked(_) | StreamBodyState::UntilEof => SizeHint::new(),
        }
    }
}
