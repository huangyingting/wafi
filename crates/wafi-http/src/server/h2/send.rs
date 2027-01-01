//! Handler responses: the drivers' events, the fair multiplexed write of
//! frames, stream errors and resets, and the handler driver.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use wafi_http_types::body::{Body as HttpBody, Frame as BodyFrame};
use wafi_http_types::{Request, Response};

use crate::body::Error as BodyError;
use crate::priority::{PRIORITY, Priority};
use crate::proto::h2::frame::{self, ErrorCode};

use super::body::{H2RecvBody, RecvBodyItem};
use super::conn::{Connection, DriverShared, lock};
use super::limits::ClosedReason;
use super::{
    DrainState, H2ServerHooks, RESPONSE_CHUNK_PERMITS, ResponseHead, StallClock, StreamEvent,
    TerminalGoAway, WRITE_BUF_HIGH_WATER, encode_response_headers, encode_response_trailers,
};

impl<IO, S, F, Fut, B, D> Connection<IO, S, F, Fut, B, D>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: H2ServerHooks,
    F: Fn(Request<H2RecvBody>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    D: Future<Output = ()> + Send + 'static,
{
    // -----------------------------------------------------------------------
    // Handler Response Events & Fair Multiplexed Outgoing Framing
    // -----------------------------------------------------------------------

    /// Polls the drivers woken since the last turn (and new streams'), then
    /// handles the events they gave. True if there were any.
    pub(super) fn poll_drivers(&mut self, cx: &mut Context<'_>) -> bool {
        let mut ready = std::mem::take(&mut self.ready_scratch);
        if let Some(shared) = &self.driver_shared {
            shared.register(cx.waker());
            std::mem::swap(&mut *lock(&shared.ready), &mut ready);
        }
        for &slot in &ready {
            let Some(d) = self.drivers.get_mut(slot) else {
                continue;
            };
            // Cleared first: a wake during the poll queues it again.
            d.wake
                .queued
                .store(false, std::sync::atomic::Ordering::Release);
            let Some(fut) = d.fut.as_mut().as_pin_mut() else {
                continue;
            };
            let mut dcx = Context::from_waker(&d.waker);
            // A panicking handler resets its stream, not the connection.
            let polled =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.poll(&mut dcx)));
            if matches!(polled, Ok(Poll::Pending)) {
                continue;
            }
            let stream_id = d.stream_id;
            d.clear();
            self.free_drivers.push(slot);
            if let Some(st) = self.active_streams.get_mut(&stream_id)
                && st.driver == Some(slot)
            {
                st.driver = None;
            }
            if polled.is_err()
                && let Some(shared) = &self.driver_shared
            {
                shared.send(StreamEvent::ResponseError { stream_id });
            }
        }
        ready.clear();
        self.ready_scratch = ready;

        let mut events = std::mem::take(&mut self.event_scratch);
        if let Some(shared) = &self.driver_shared {
            std::mem::swap(&mut *lock(&shared.events), &mut events);
        }
        let any = !events.is_empty();
        for ev in events.drain(..) {
            self.handle_stream_event(ev);
        }
        self.event_scratch = events;
        any
    }

    /// Drops a stream's driver if it still runs (the handler is cancelled).
    fn abort_driver(&mut self, slot: Option<usize>) {
        if let Some(slot) = slot
            && let Some(d) = self.drivers.get_mut(slot)
            && d.fut.is_some()
        {
            d.clear();
            self.free_drivers.push(slot);
        }
    }

    fn handle_stream_event(&mut self, ev: StreamEvent) {
        match ev {
            StreamEvent::CompleteResponse {
                stream_id,
                head,
                data,
                trailers,
            } => {
                self.apply_response_priority(stream_id, &head);
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_head = Some(head);
                    if !data.is_empty() {
                        st.pending_data.push_back((data, false));
                    }
                    st.pending_trailers = trailers;
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseHead {
                stream_id,
                head,
                first_data,
                send_sem,
            } => {
                self.apply_response_priority(stream_id, &head);
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    st.send_sem = Some(send_sem);
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_head = Some(head);
                    if let Some(chunk) = first_data
                        && !chunk.is_empty()
                    {
                        st.pending_data.push_back((chunk, false));
                    }
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseData { stream_id, data } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream || data.is_empty() {
                        if let Some(sem) = &st.send_sem {
                            sem.add_permits(1);
                        }
                        return;
                    }
                    st.pending_data.push_back((data, true));
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseTrailers {
                stream_id,
                trailers,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_trailers = Some(trailers);
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseEnd { stream_id } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::EarlyHints { stream_id, links } => {
                // Only ahead of the response.
                if self.active_streams.get(&stream_id).is_some_and(|st| {
                    !st.headers_sent && st.pending_head.is_none() && !st.local_end_stream
                }) {
                    self.hpack_encode_buf.clear();
                    self.hpack_encoder
                        .encode_response_status(103, &mut self.hpack_encode_buf);
                    for (name, value) in &links {
                        self.hpack_encoder.encode_header(
                            name.as_str().as_bytes(),
                            value.as_bytes(),
                            &mut self.hpack_encode_buf,
                        );
                    }
                    frame::write_headers_sequence(
                        &mut self.write_buf,
                        stream_id,
                        &self.hpack_encode_buf,
                        false,
                        self.peer_max_frame_size,
                    );
                }
            }
            StreamEvent::ResponseError { stream_id } => {
                if self.active_streams.contains_key(&stream_id) {
                    frame::write_rst_stream(
                        &mut self.write_buf,
                        stream_id,
                        ErrorCode::InternalError,
                    );
                    let reason = if self
                        .active_streams
                        .get(&stream_id)
                        .is_some_and(|s| !s.remote_end_stream)
                    {
                        ClosedReason::ServerResetReceiving
                    } else {
                        ClosedReason::ServerReset
                    };
                    self.close_stream(stream_id, reason, false);
                }
            }
        }
    }

    #[inline]
    pub(super) fn enqueue_write(&mut self, stream_id: u32) {
        if let Some(st) = self.active_streams.get_mut(&stream_id)
            && !st.queued_for_write
        {
            st.queued_for_write = true;
            self.write_queue.push_back(stream_id);
        }
    }

    pub(super) fn enqueue_all_writable(&mut self) {
        let mut to_enqueue = Vec::new();
        for (&sid, st) in &self.active_streams {
            if !st.queued_for_write
                && st.has_pending_write()
                && (st.pending_data.is_empty()
                    || (!st.headers_sent && st.pending_head.is_some())
                    || (self.conn_send_window > 0 && st.send_window > 0))
            {
                to_enqueue.push(sid);
            }
        }
        for sid in to_enqueue {
            self.enqueue_write(sid);
        }
    }

    /// The next queued stream to write. Round-robin, unless a priority was
    /// signalled (RFC 9218): response heads first, then the most urgent;
    /// at one urgency the non-incremental one of the lowest stream alone, the
    /// incremental ones in turn.
    fn next_to_write(&mut self) -> Option<u32> {
        if !self.prioritized {
            return self.write_queue.pop_front();
        }
        let key = |sid: u32| match self.active_streams.get(&sid) {
            Some(st) => {
                let head_waits = !st.headers_sent && st.pending_head.is_some();
                let p = st.priority;
                let order = if p.incremental { 0 } else { sid };
                (!head_waits, p.urgency, p.incremental, order)
            }
            None => (false, 0, false, 0),
        };
        let best = self
            .write_queue
            .iter()
            .enumerate()
            .min_by_key(|&(_, &sid)| key(sid))?
            .0;
        self.write_queue.remove(best)
    }

    /// The origin's `priority` response header over the client's.
    fn apply_response_priority(&mut self, stream_id: u32, head: &ResponseHead) {
        if let Some(value) = head.headers.get(&PRIORITY)
            && let Some(st) = self.active_streams.get_mut(&stream_id)
        {
            st.priority = st.priority.merge(value.as_bytes());
            self.prioritized |= st.priority != Priority::default();
        }
    }

    pub(super) fn flush_stream_writes(&mut self) -> bool {
        let mut wrote_any = false;
        let max_frame = self.peer_max_frame_size as usize;

        while self.pending_write_bytes() < WRITE_BUF_HIGH_WATER {
            let Some(sid) = self.next_to_write() else {
                break;
            };
            let Some(st) = self.active_streams.get_mut(&sid) else {
                continue;
            };
            st.queued_for_write = false;
            if st.local_end_stream {
                continue;
            }

            // 1. Write response HEADERS (coalesced with END_STREAM if empty body).
            let mut head_only = false;
            if !st.headers_sent
                && let Some(head) = st.pending_head.take()
            {
                let end_stream_on_headers =
                    st.body_finished && st.pending_data.is_empty() && st.pending_trailers.is_none();

                self.hpack_encode_buf.clear();
                encode_response_headers(
                    &mut self.hpack_encoder,
                    head.status,
                    &head.headers,
                    &mut self.hpack_encode_buf,
                );
                frame::write_headers_sequence(
                    &mut self.write_buf,
                    sid,
                    &self.hpack_encode_buf,
                    end_stream_on_headers,
                    self.peer_max_frame_size,
                );
                st.headers_sent = true;
                wrote_any = true;
                // Its data waits its turn by priority.
                head_only = self.prioritized && !self.write_queue.is_empty();
                if end_stream_on_headers {
                    st.local_end_stream = true;
                }
            }

            // 2. Write response DATA frames subject to connection + stream windows.
            let mut frames_written_this_turn = 0usize;
            while !head_only
                && st.headers_sent
                && !st.local_end_stream
                && !st.pending_data.is_empty()
                && self.write_buf.len().saturating_sub(self.write_pos) < WRITE_BUF_HIGH_WATER
            {
                let avail = self.conn_send_window.min(st.send_window);
                if avail <= 0 {
                    break;
                }
                let max_send = (avail as usize).min(max_frame).max(1);
                let (chunk, releases_permit) = st.pending_data.pop_front().unwrap();
                let send_bytes = if chunk.len() <= max_send {
                    if releases_permit && let Some(sem) = &st.send_sem {
                        sem.add_permits(1);
                    }
                    chunk
                } else {
                    let mut rest = chunk;
                    let head_part = rest.split_to(max_send);
                    st.pending_data.push_front((rest, releases_permit));
                    head_part
                };

                let is_last =
                    st.pending_data.is_empty() && st.body_finished && st.pending_trailers.is_none();

                frame::write_data_frame(&mut self.write_buf, sid, &send_bytes, is_last);
                self.conn_send_window -= send_bytes.len() as i64;
                st.send_window -= send_bytes.len() as i64;
                if let Some(clock) = &mut st.stall {
                    clock.sent += send_bytes.len() as u64;
                }
                if let Some(clock) = &mut self.window_stall {
                    clock.sent += send_bytes.len() as u64;
                }
                wrote_any = true;
                frames_written_this_turn += 1;

                if is_last {
                    st.local_end_stream = true;
                    break;
                }

                // Yield to other runnable streams after 1 frame for fair multiplexing.
                if !self.write_queue.is_empty() && frames_written_this_turn >= 1 {
                    break;
                }
            }

            // Judged after the loop, which the fairness break may leave with
            // the window just used up: nothing else would visit the stream.
            let window_starved = st.headers_sent
                && !st.local_end_stream
                && !st.pending_data.is_empty()
                && self.conn_send_window.min(st.send_window) <= 0;
            if st.pending_data.is_empty() {
                st.stall = None;
            } else if window_starved && !self.read_eof {
                if st.send_window <= 0 {
                    StallClock::hold(&mut st.stall, &mut self.stall_deadline, &self.config);
                }
                if self.conn_send_window <= 0 {
                    StallClock::hold(
                        &mut self.window_stall,
                        &mut self.stall_deadline,
                        &self.config,
                    );
                }
            }

            // 3. Write trailers or empty END_STREAM DATA when body finished.
            if st.headers_sent
                && !st.local_end_stream
                && st.pending_data.is_empty()
                && st.body_finished
            {
                if let Some(trailers) = st.pending_trailers.take() {
                    self.hpack_encode_buf.clear();
                    encode_response_trailers(
                        &mut self.hpack_encoder,
                        &trailers,
                        &mut self.hpack_encode_buf,
                    );
                    if !self.hpack_encode_buf.is_empty() {
                        frame::write_headers_sequence(
                            &mut self.write_buf,
                            sid,
                            &self.hpack_encode_buf,
                            true,
                            self.peer_max_frame_size,
                        );
                    } else {
                        frame::write_data_frame(&mut self.write_buf, sid, &[], true);
                    }
                } else {
                    frame::write_data_frame(&mut self.write_buf, sid, &[], true);
                }
                st.local_end_stream = true;
                wrote_any = true;
            }

            if window_starved && self.read_eof {
                self.close_stream(sid, ClosedReason::ClientReset, true);
                continue;
            }

            let both_ended = st.local_end_stream && st.remote_end_stream;
            let reset_dropped_upload = st.local_end_stream
                && !st.remote_end_stream
                && st.recv_body_dropped
                && st.recv_window < (self.stream_recv_window_target as i64 / 2);
            let re_enqueue = !st.local_end_stream
                && st.has_pending_write()
                && (st.pending_data.is_empty()
                    || (self.conn_send_window > 0 && st.send_window > 0));

            if both_ended {
                self.close_stream(sid, ClosedReason::RemoteEnded, false);
            } else if reset_dropped_upload {
                frame::write_rst_stream(&mut self.write_buf, sid, ErrorCode::NoError);
                self.close_stream(sid, ClosedReason::ServerResetReceiving, false);
            } else if re_enqueue {
                self.enqueue_write(sid);
            }
        }

        wrote_any
    }

    // -----------------------------------------------------------------------
    // Stream Error / Reset / Connection Error Helpers
    // -----------------------------------------------------------------------

    #[inline]
    pub(super) fn is_idle_client_stream(&self, stream_id: u32) -> bool {
        stream_id == 0 || (stream_id & 1) == 0 || stream_id > self.max_client_stream_id
    }

    pub(super) fn send_client_error_rst_stream(&mut self, stream_id: u32, code: ErrorCode) {
        let reason = if self
            .active_streams
            .get(&stream_id)
            .is_some_and(|s| !s.remote_end_stream)
        {
            ClosedReason::ServerResetReceiving
        } else {
            ClosedReason::ServerReset
        };
        self.send_client_error_rst_stream_with_reason(stream_id, code, reason);
    }

    pub(super) fn send_client_error_rst_stream_with_reason(
        &mut self,
        stream_id: u32,
        code: ErrorCode,
        reason: ClosedReason,
    ) {
        // CVE-2025-8671 MadeYouReset defense: meter every server-emitted
        // RST_STREAM caused by client stream errors!
        if !self.rst_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"stream reset flood detected (MadeYouReset)",
            );
            return;
        }

        frame::write_rst_stream(&mut self.write_buf, stream_id, code);
        if self.active_streams.contains_key(&stream_id) {
            self.close_stream(stream_id, reason, true);
        } else {
            self.recently_closed.insert(stream_id, reason);
        }
    }

    pub(super) fn close_stream(
        &mut self,
        stream_id: u32,
        reason: ClosedReason,
        notify_body_error: bool,
    ) {
        if let Some(mut st) = self.active_streams.remove(&stream_id) {
            if notify_body_error {
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("HTTP/2 stream {stream_id} reset"),
                    ))));
                }
                self.abort_driver(st.driver.take());
            }
            self.hooks.on_stream_end();
        }
        // Only server-reset reasons are ever queried on late client frames;
        // skipping cleanly ended / client-reset streams avoids HashMap churn
        // on every normal HTTP/2 request.
        if matches!(
            reason,
            ClosedReason::ServerReset | ClosedReason::ServerResetReceiving
        ) {
            self.recently_closed.insert(stream_id, reason);
        }
    }

    pub(super) fn abort_all_active_streams(&mut self) {
        let mut streams = std::mem::take(&mut self.active_streams);
        for (_, mut st) in streams.drain() {
            if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/2 connection closed",
                ))));
            }
            self.abort_driver(st.driver.take());
            self.hooks.on_stream_end();
        }
        self.active_streams = streams;
    }

    pub(super) fn set_terminal_goaway(&mut self, error_code: ErrorCode, debug_data: &'static [u8]) {
        if self.terminal_goaway.is_none() {
            let last_stream_id = match self.drain_state {
                DrainState::Phase2 { last_stream_id, .. } => last_stream_id,
                _ => self.max_client_stream_id,
            };
            self.terminal_goaway = Some(TerminalGoAway {
                last_stream_id,
                error_code,
                debug_data,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Spawned Handler Driver (Coalescing Fast Path + Bounded Streaming)
// ---------------------------------------------------------------------------

pub(super) async fn drive_handler<F, Fut, B>(
    stream_id: u32,
    is_head: bool,
    req: Request<H2RecvBody>,
    handler: F,
    events: Arc<DriverShared>,
) where
    F: Fn(Request<H2RecvBody>) -> Fut,
    Fut: Future<Output = Response<B>>,
    B: HttpBody<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let response = handler(req).await;
    let (parts, body) = response.into_parts();
    let head = ResponseHead {
        status: parts.status,
        headers: parts.headers,
    };

    // HEAD, 204, 304 never transmit a message body.
    if is_head || matches!(head.status.as_u16(), 204 | 304) {
        events.send(StreamEvent::CompleteResponse {
            stream_id,
            head,
            data: Bytes::new(),
            trailers: None,
        });
        return;
    }

    let mut body = std::pin::pin!(body);
    // Made with the first streamed head: a complete response needs none.
    let mut send_sem: Option<Arc<Semaphore>> = None;

    if body.is_end_stream() {
        events.send(StreamEvent::CompleteResponse {
            stream_id,
            head,
            data: Bytes::new(),
            trailers: None,
        });
        return;
    }

    // Synchronous single-poll probe: if the response body is already ready
    // (e.g. `Body::from(...)` / `Full`), coalesce HEADERS + DATA(END_STREAM)
    // without blocking streaming/full-duplex bodies!
    let mut first_data: Option<Bytes> = None;
    match poll_frame_now(body.as_mut()) {
        Poll::Ready(None) => {
            events.send(StreamEvent::CompleteResponse {
                stream_id,
                head,
                data: Bytes::new(),
                trailers: None,
            });
            return;
        }
        Poll::Ready(Some(Err(_))) => {
            events.send(StreamEvent::ResponseError { stream_id });
            return;
        }
        Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
            Ok(data) => {
                if body.is_end_stream() {
                    events.send(StreamEvent::CompleteResponse {
                        stream_id,
                        head,
                        data,
                        trailers: None,
                    });
                    return;
                }
                // Check if the stream ends or yields trailers immediately next.
                match poll_frame_now(body.as_mut()) {
                    Poll::Ready(None) => {
                        events.send(StreamEvent::CompleteResponse {
                            stream_id,
                            head,
                            data,
                            trailers: None,
                        });
                        return;
                    }
                    Poll::Ready(Some(Err(_))) => {
                        events.send(StreamEvent::ResponseError { stream_id });
                        return;
                    }
                    Poll::Ready(Some(Ok(frame2))) => match frame2.into_trailers() {
                        Ok(tr) => {
                            events.send(StreamEvent::CompleteResponse {
                                stream_id,
                                head,
                                data,
                                trailers: Some(tr),
                            });
                            return;
                        }
                        Err(frame2) => {
                            events.send(StreamEvent::ResponseHead {
                                stream_id,
                                head,
                                first_data: Some(data),
                                send_sem: new_send_sem(&mut send_sem),
                            });
                            if let Ok(d2) = frame2.into_data()
                                && !d2.is_empty()
                            {
                                let Ok(permit) = new_send_sem(&mut send_sem).acquire_owned().await
                                else {
                                    return;
                                };
                                permit.forget();
                                events.send(StreamEvent::ResponseData {
                                    stream_id,
                                    data: d2,
                                });
                            }
                        }
                    },
                    Poll::Pending => {
                        first_data = Some(data);
                        events.send(StreamEvent::ResponseHead {
                            stream_id,
                            head,
                            first_data: first_data.take(),
                            send_sem: new_send_sem(&mut send_sem),
                        });
                    }
                }
            }
            Err(frame) => {
                if let Ok(tr) = frame.into_trailers() {
                    // Trailers-only response (e.g. gRPC status-only response).
                    events.send(StreamEvent::CompleteResponse {
                        stream_id,
                        head,
                        data: Bytes::new(),
                        trailers: Some(tr),
                    });
                    return;
                }
                events.send(StreamEvent::ResponseHead {
                    stream_id,
                    head,
                    first_data: None,
                    send_sem: new_send_sem(&mut send_sem),
                });
            }
        },
        Poll::Pending => {
            events.send(StreamEvent::ResponseHead {
                stream_id,
                head,
                first_data: first_data.take(),
                send_sem: new_send_sem(&mut send_sem),
            });
        }
    }

    // Stream remaining frames with bounded per-stream backpressure.
    let send_sem = new_send_sem(&mut send_sem);
    loop {
        let next = std::future::poll_fn(|cx| match body.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
            Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(()))),
        })
        .await;
        match next {
            None => {
                events.send(StreamEvent::ResponseEnd { stream_id });
                return;
            }
            Some(Err(())) => {
                events.send(StreamEvent::ResponseError { stream_id });
                return;
            }
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    let Ok(permit) = send_sem.acquire().await else {
                        return;
                    };
                    permit.forget();
                    events.send(StreamEvent::ResponseData { stream_id, data });
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        events.send(StreamEvent::ResponseTrailers {
                            stream_id,
                            trailers,
                        });
                        return;
                    }
                }
            },
        }
    }
}

/// The streamed response's chunk permits, made on first use.
fn new_send_sem(sem: &mut Option<Arc<Semaphore>>) -> Arc<Semaphore> {
    sem.get_or_insert_with(|| Arc::new(Semaphore::new(RESPONSE_CHUNK_PERMITS)))
        .clone()
}

/// Performs a single non-blocking `poll_frame` using a no-op waker, erasing
/// `B::Error` so it never lives across an `.await` boundary.
#[inline]
fn poll_frame_now<B: HttpBody>(body: Pin<&mut B>) -> Poll<Option<Result<BodyFrame<B::Data>, ()>>> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match body.poll_frame(&mut cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
        Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(()))),
    }
}
