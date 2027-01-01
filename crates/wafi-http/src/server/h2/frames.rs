//! Incoming frames: parsing and dispatch, SETTINGS, PING, WINDOW_UPDATE,
//! HEADERS and CONTINUATION, DATA, RST_STREAM, and the receive flow-control
//! credit.

use crate::early_hints::EarlyHints;
use crate::priority::{PRIORITY, Priority};
use std::future::Future;
use std::sync::Arc;
use std::task::Waker;
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{Method, Request, Response, Version};

use crate::proto::h2::frame::{
    self, ErrorCode, FRAME_HEADER_LEN, Frame, FrameError, FrameHeader, MAX_WINDOW_SIZE, Setting,
    flags, frame_type,
};
use crate::proto::h2::hpack::HpackError;

use super::body::{ConnCmd, H2RecvBody, RecvBodyItem};
use super::conn::{Chans, Connection, DriverShared, DriverSlot, DriverWaker, lock};
use super::limits::ClosedReason;
use super::{
    ChunkQueue, DRAIN_PING_OPAQUE, DrainState, H2ServerHooks,
    MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME, MAX_QUEUED_DATA_CHUNKS_PER_CONN,
    MAX_QUEUED_DATA_CHUNKS_PER_STREAM, MAX_SERVER_ENCODER_TABLE_SIZE,
    MIN_UNMETERED_DATA_FRAME_BYTES, PendingHeaderBlock, StreamEvent, StreamState,
    validate_request_headers, validate_trailers,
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
    // Incoming Frame Parsing & Dispatch
    // -----------------------------------------------------------------------

    pub(super) fn process_buffered_frames(&mut self) -> bool {
        let mut any = false;
        while self.terminal_goaway.is_none() && !self.done {
            let filled = self.read_buf.filled();
            let Some(hdr) = FrameHeader::parse_slice(filled) else {
                break;
            };

            // Fast early rejections on 9-byte header BEFORE buffering payload!
            if hdr.length > self.effective_max_frame_size {
                self.set_terminal_goaway(ErrorCode::FrameSizeError, b"frame exceeds max size");
                return true;
            }

            if self.awaiting_initial_settings
                && (hdr.frame_type != frame_type::SETTINGS
                    || (hdr.flags & flags::ACK) != 0
                    || hdr.stream_id != 0)
            {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"first frame must be non-ACK SETTINGS",
                );
                return true;
            }

            if let Some(pending) = &self.pending_headers {
                if hdr.frame_type != frame_type::CONTINUATION || hdr.stream_id != pending.stream_id
                {
                    self.set_terminal_goaway(
                        ErrorCode::ProtocolError,
                        b"interleaved frame during CONTINUATION",
                    );
                    return true;
                }
                if pending.continuation_count + 1 > self.config.max_continuation_frames
                    || pending.buf.len().saturating_add(hdr.length as usize)
                        > pending.max_encoded_bytes
                {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"CONTINUATION flood limit exceeded",
                    );
                    return true;
                }
            } else if hdr.frame_type == frame_type::CONTINUATION {
                self.set_terminal_goaway(ErrorCode::ProtocolError, b"unexpected CONTINUATION");
                return true;
            }

            let total_len = FRAME_HEADER_LEN + hdr.length as usize;
            if filled.len() < total_len {
                break;
            }

            let payload = Bytes::copy_from_slice(&filled[FRAME_HEADER_LEN..total_len]);
            self.read_buf.consume(total_len);
            any = true;

            // Capture raw client SETTINGS payload for exact Akamai fingerprinting
            // (preserving unknown/GREASE setting IDs before parse_frame filters them).
            let raw_settings_for_fp = if hdr.frame_type == frame_type::SETTINGS
                && (hdr.flags & flags::ACK) == 0
                && hdr.stream_id == 0
                && !self.fingerprint.done
                && self.fingerprint.settings.is_none()
            {
                Some(payload.clone())
            } else {
                None
            };

            let parsed = frame::parse_frame(hdr, payload, self.effective_max_frame_size);
            match parsed {
                Ok(frame) => {
                    if let Some(raw_fp) = raw_settings_for_fp {
                        self.fingerprint.on_settings_payload(&raw_fp, &self.hooks);
                    }
                    self.handle_frame(frame);
                }
                Err(FrameError::Connection(code)) => {
                    self.set_terminal_goaway(code, b"frame error");
                    return true;
                }
                Err(FrameError::Stream { stream_id, code }) => {
                    // RFC 9113 §5.1: WINDOW_UPDATE on an idle stream is a connection error.
                    if hdr.frame_type == frame_type::WINDOW_UPDATE
                        && self.is_idle_client_stream(stream_id)
                    {
                        self.set_terminal_goaway(
                            ErrorCode::ProtocolError,
                            b"WINDOW_UPDATE on idle stream",
                        );
                        return true;
                    }
                    self.send_client_error_rst_stream(stream_id, code);
                }
            }
        }
        any
    }

    fn handle_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Settings { ack, settings } => self.handle_settings(ack, settings),
            Frame::Ping { ack, opaque_data } => self.handle_ping(ack, opaque_data),
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.handle_window_update(stream_id, increment),
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                priority: _,
                header_block,
            } => self.handle_headers(stream_id, end_stream, end_headers, header_block),
            Frame::Continuation {
                stream_id,
                end_headers,
                header_block,
            } => self.handle_continuation(stream_id, end_headers, header_block),
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_controlled_len,
            } => self.handle_data(stream_id, end_stream, data, flow_controlled_len),
            Frame::RstStream {
                stream_id,
                error_code: _,
            } => self.handle_rst_stream(stream_id),
            Frame::Priority { .. } => {
                if !self.control_bucket.take() {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"control frame flood (PRIORITY)",
                    );
                }
            }
            Frame::PushPromise { .. } => {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"client cannot send PUSH_PROMISE",
                );
            }
            Frame::GoAway { .. } => {
                if self.peer_goaway_received {
                    if !self.control_bucket.take() {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"control frame flood (GOAWAY)",
                        );
                    }
                } else {
                    self.peer_goaway_received = true;
                }
            }
            Frame::PriorityUpdate {
                prioritized_stream_id,
                value,
            } => self.handle_priority_update(prioritized_stream_id, &value),
            Frame::Unknown { .. } => {
                if !self.control_bucket.take() {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"control frame flood (unknown)",
                    );
                }
            }
        }
    }

    fn handle_settings(&mut self, ack: bool, settings: Vec<Setting>) {
        if ack {
            if self.awaiting_settings_ack {
                self.awaiting_settings_ack = false;
                self.hpack_decoder
                    .set_allowed_max_size(self.config.header_table_size);
            } else if !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (unsolicited SETTINGS ACK)",
                );
            }
            return;
        }

        let is_initial = self.awaiting_initial_settings;
        if is_initial {
            self.awaiting_initial_settings = false;
        } else if !self.control_bucket.take_n(settings.len().max(1) as f64) {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (SETTINGS)",
            );
            return;
        }

        let mut window_increased = false;
        let mut initial_window_updates = 0usize;
        for setting in settings {
            match setting {
                Setting::HeaderTableSize(size) => {
                    let effective = (size as usize)
                        .min(self.config.header_table_size)
                        .min(MAX_SERVER_ENCODER_TABLE_SIZE);
                    self.hpack_encoder.update_max_size(effective);
                }
                Setting::EnablePush(_) | Setting::MaxConcurrentStreams(_) => {}
                Setting::InitialWindowSize(new_init) => {
                    initial_window_updates += 1;
                    if initial_window_updates > MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"SETTINGS_INITIAL_WINDOW_SIZE flood",
                        );
                        return;
                    }
                    let delta = (new_init as i64) - (self.peer_initial_window_size as i64);
                    self.peer_initial_window_size = new_init;
                    for st in self.active_streams.values_mut() {
                        let updated = st.send_window + delta;
                        if updated > MAX_WINDOW_SIZE as i64 {
                            self.set_terminal_goaway(
                                ErrorCode::FlowControlError,
                                b"SETTINGS_INITIAL_WINDOW_SIZE overflow",
                            );
                            return;
                        }
                        st.send_window = updated;
                    }
                    if delta > 0 {
                        window_increased = true;
                    }
                }
                Setting::MaxFrameSize(v) => {
                    self.peer_max_frame_size = v;
                }
                Setting::MaxHeaderListSize(_) => {}
            }
        }

        frame::write_settings_ack(&mut self.write_buf);
        if window_increased {
            self.enqueue_all_writable();
        }
    }

    fn handle_ping(&mut self, ack: bool, opaque_data: [u8; 8]) {
        if ack {
            let mut matched = false;
            if let Some((expected, _)) = self.pending_keepalive
                && expected == opaque_data
            {
                self.pending_keepalive = None;
                matched = true;
            }
            if opaque_data == DRAIN_PING_OPAQUE
                && let DrainState::Phase1 { final_deadline, .. } = self.drain_state
            {
                self.advance_drain_phase2(final_deadline);
                matched = true;
            }
            if !matched && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (unsolicited PING ACK)",
                );
            }
            return;
        }

        if !self.control_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"control frame flood (PING)");
            return;
        }
        frame::write_ping(&mut self.write_buf, opaque_data, true);
    }

    fn handle_priority_update(&mut self, stream_id: u32, value: &[u8]) {
        if !self.control_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (PRIORITY_UPDATE)",
            );
            return;
        }
        // Request streams only (server push is not offered).
        if stream_id % 2 == 0 {
            self.set_terminal_goaway(
                ErrorCode::ProtocolError,
                b"PRIORITY_UPDATE on a push stream",
            );
            return;
        }
        let priority = Priority::default().merge(value);
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            st.priority = priority;
        } else if stream_id > self.max_client_stream_id
            && (self.early_priorities.contains_key(&stream_id)
                || self.early_priorities.len() < self.config.max_concurrent_streams as usize)
        {
            self.early_priorities.insert(stream_id, priority);
        } else {
            return;
        }
        self.prioritized |= priority != Priority::default();
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.fingerprint
                .on_conn_window_update(increment, &self.hooks);
            if increment < 1024 && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (tiny WINDOW_UPDATE)",
                );
                return;
            }
            let updated = self.conn_send_window + (increment as i64);
            if updated > MAX_WINDOW_SIZE as i64 {
                self.set_terminal_goaway(
                    ErrorCode::FlowControlError,
                    b"connection WINDOW_UPDATE overflow",
                );
                return;
            }
            let was_blocked = self.conn_send_window <= 0;
            self.conn_send_window = updated;
            if was_blocked && self.conn_send_window > 0 {
                self.enqueue_all_writable();
            }
            return;
        }

        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"WINDOW_UPDATE on idle stream");
            return;
        }

        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            if increment < 1024 && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (tiny stream WINDOW_UPDATE)",
                );
                return;
            }
            let updated = st.send_window + (increment as i64);
            if updated > MAX_WINDOW_SIZE as i64 {
                self.send_client_error_rst_stream(stream_id, ErrorCode::FlowControlError);
                return;
            }
            st.send_window = updated;
            if st.send_window > 0 && self.conn_send_window > 0 && st.has_pending_write() {
                self.enqueue_write(stream_id);
            }
        } else if !self.control_bucket.take() {
            // Closed-stream WINDOW_UPDATE flood.
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (closed-stream WINDOW_UPDATE)",
            );
        }
    }

    fn handle_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        header_block: Bytes,
    ) {
        self.fingerprint.on_first_headers(&self.hooks);

        // Client stream IDs MUST be odd (RFC 9113 §5.1.1).
        if stream_id == 0 || (stream_id & 1) == 0 {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"invalid client stream ID");
            return;
        }

        let (is_trailers, discard_after_decode) = if self.active_streams.contains_key(&stream_id) {
            (true, false)
        } else if stream_id <= self.max_client_stream_id {
            if self.recently_closed.get(stream_id) == Some(ClosedReason::ServerResetReceiving)
                && end_stream
            {
                (true, true)
            } else {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"non-monotonic or closed stream HEADERS",
                );
                return;
            }
        } else {
            (false, false)
        };

        let max_encoded = self.config.max_encoded_header_block_bytes();
        if header_block.len() > max_encoded {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"header block too large");
            return;
        }

        if end_headers {
            self.finish_header_block(
                stream_id,
                end_stream,
                is_trailers,
                discard_after_decode,
                &header_block,
            );
        } else {
            let mut buf = Vec::with_capacity(header_block.len().min(max_encoded));
            buf.extend_from_slice(&header_block);
            self.pending_headers = Some(PendingHeaderBlock {
                stream_id,
                end_stream,
                is_trailers,
                discard_after_decode,
                buf,
                continuation_count: 0,
                started_at: Instant::now(),
                max_encoded_bytes: max_encoded,
            });
        }
    }

    fn handle_continuation(&mut self, stream_id: u32, end_headers: bool, header_block: Bytes) {
        let Some(mut pending) = self.pending_headers.take() else {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"unexpected CONTINUATION");
            return;
        };
        if pending.stream_id != stream_id {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"CONTINUATION stream mismatch");
            return;
        }
        pending.continuation_count += 1;
        if pending.continuation_count > self.config.max_continuation_frames
            || pending.buf.len().saturating_add(header_block.len()) > pending.max_encoded_bytes
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"CONTINUATION flood limit exceeded",
            );
            return;
        }
        pending.buf.extend_from_slice(&header_block);

        if end_headers {
            self.finish_header_block(
                pending.stream_id,
                pending.end_stream,
                pending.is_trailers,
                pending.discard_after_decode,
                &Bytes::from(std::mem::take(&mut pending.buf)),
            );
        } else {
            self.pending_headers = Some(pending);
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_trailers: bool,
        discard_after_decode: bool,
        block: &Bytes,
    ) {
        // ALWAYS HPACK-decode first so the dynamic table remains synchronized
        // with the peer even if the stream is refused or reset.
        self.decoded_fields.clear();
        // Plain literals are sliced from the block, not copied (the fields
        // are cleared once the request head or trailers are built).
        if let Err(err) = self.hpack_decoder.decode_fields_shared(
            block,
            self.config.max_header_list_size,
            &mut self.decoded_fields,
        ) {
            match err {
                HpackError::HeaderListTooLarge => {
                    self.hooks.on_h2_flood();
                    self.hooks.on_refused(crate::error::Kind::LimitExceeded(
                        crate::error::Limit::FieldSection,
                    ));
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"HPACK header list too large",
                    );
                }
                _ => {
                    self.hooks.on_refused(crate::error::Kind::ProtocolViolation);
                    self.set_terminal_goaway(
                        ErrorCode::CompressionError,
                        b"HPACK compression error",
                    );
                }
            }
            return;
        }

        if !discard_after_decode {
            if is_trailers {
                self.handle_decoded_trailers(stream_id, end_stream);
            } else {
                self.handle_decoded_request(stream_id, end_stream);
            }
        }
        // The fields slice the block: drop them now, not with the next block.
        self.decoded_fields.clear();
    }

    fn handle_decoded_trailers(&mut self, stream_id: u32, end_stream: bool) {
        let Some(st) = self.active_streams.get(&stream_id) else {
            return;
        };

        if st.remote_end_stream {
            self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            return;
        }

        if !end_stream {
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        let trailers = match validate_trailers(&self.decoded_fields) {
            Ok(map) => map,
            Err(()) => {
                self.hooks.on_refused(crate::error::Kind::Malformed);
                self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
                return;
            }
        };

        // Verify Content-Length at END_STREAM.
        if let Some(expected) = st.expected_content_length
            && st.received_data_bytes != expected
        {
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        let mut finished_both = false;
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            st.remote_end_stream = true;
            if let Some(tx) = st.body_tx.take()
                && !st.recv_body_dropped
            {
                let _ = tx.send(RecvBodyItem::Trailers(Box::new(trailers)));
            }
            finished_both = st.local_end_stream;
        }
        if finished_both {
            self.close_stream(stream_id, ClosedReason::RemoteEnded, false);
        }
    }

    fn handle_decoded_request(&mut self, stream_id: u32, end_stream: bool) {
        // Track highest seen stream ID for monotonicity enforcement.
        if stream_id > self.max_client_stream_id {
            self.max_client_stream_id = stream_id;
        }

        // Reject streams above GOAWAY Phase 2 last_stream_id.
        if let DrainState::Phase2 { last_stream_id, .. } = self.drain_state
            && stream_id > last_stream_id
        {
            self.send_client_error_rst_stream(stream_id, ErrorCode::RefusedStream);
            return;
        }

        // Enforce SETTINGS_MAX_CONCURRENT_STREAMS.
        if self.active_streams.len() >= self.config.max_concurrent_streams as usize {
            self.send_client_error_rst_stream_with_reason(
                stream_id,
                ErrorCode::RefusedStream,
                if end_stream {
                    ClosedReason::ServerReset
                } else {
                    ClosedReason::ServerResetReceiving
                },
            );
            return;
        }

        // The field-count limit every version shares (crate::limits).
        let regular = self
            .decoded_fields
            .iter()
            .filter(|f| f.name.first() != Some(&b':'))
            .count();
        let validated = match (regular <= self.config.max_fields)
            .then(|| validate_request_headers(&self.decoded_fields, end_stream))
        {
            Some(Ok(v)) => v,
            refused => {
                self.hooks.on_refused(if refused.is_none() {
                    crate::error::Kind::LimitExceeded(crate::error::Limit::FieldCount)
                } else {
                    crate::error::Kind::Malformed
                });
                self.send_client_error_rst_stream_with_reason(
                    stream_id,
                    ErrorCode::ProtocolError,
                    if end_stream {
                        ClosedReason::ServerReset
                    } else {
                        ClosedReason::ServerResetReceiving
                    },
                );
                return;
            }
        };

        if self.hooks.refuse_stream() {
            self.refuse_for_overload(stream_id, end_stream);
            return;
        }

        let is_head = validated.method == Method::HEAD;
        let (body, body_tx, queued_chunks) = if end_stream {
            (H2RecvBody::empty(), None, None)
        } else {
            let (tx, rx) = mpsc::unbounded_channel();
            let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            (
                H2RecvBody::streaming(
                    stream_id,
                    rx,
                    self.chans.get_or_insert_with(Chans::new).cmd_tx.clone(),
                    queued.clone(),
                    self.conn_queued_chunks.clone(),
                    validated.content_length,
                ),
                Some(tx),
                Some(queued),
            )
        };

        let mut req = Request::new(body);
        *req.method_mut() = validated.method;
        *req.uri_mut() = validated.uri;
        *req.version_mut() = Version::HTTP_2;
        let req_priority = validated.headers.get(&PRIORITY).cloned();
        *req.headers_mut() = validated.headers;

        self.idle_since = None;
        self.idle_released = false;
        let shared = self
            .driver_shared
            .get_or_insert_with(|| Arc::new(DriverShared::default()))
            .clone();
        if self.config.early_hints {
            let events = shared.clone();
            req.extensions_mut().insert(EarlyHints::new(move |links| {
                events.send_and_wake(StreamEvent::EarlyHints { stream_id, links });
            }));
        }
        let fut = (self.make_driver)(stream_id, is_head, req, self.handler.clone(), shared);
        let slot = self.free_drivers.pop().unwrap_or_else(|| {
            let shared = self.driver_shared.clone().unwrap_or_default();
            let wake = Arc::new(DriverWaker {
                slot: self.drivers.len(),
                queued: std::sync::atomic::AtomicBool::new(false),
                shared,
            });
            self.drivers.push(DriverSlot {
                fut: Box::pin(None),
                stream_id: 0,
                waker: Waker::from(wake.clone()),
                wake,
            });
            self.drivers.len() - 1
        });
        let d = &mut self.drivers[slot];
        d.fut.as_mut().set(Some(fut));
        d.stream_id = stream_id;
        // Polled first later in this turn (`poll_drivers`): no wake-up.
        if !d
            .wake
            .queued
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            lock(&d.wake.shared.ready).push(slot);
        }

        let mut priority = (!self.early_priorities.is_empty())
            .then(|| self.early_priorities.remove(&stream_id))
            .flatten()
            .unwrap_or_default();
        if let Some(value) = req_priority {
            priority = priority.merge(value.as_bytes());
        }
        self.prioritized |= priority != Priority::default();
        self.hooks.on_stream_start();
        self.active_streams.insert(
            stream_id,
            StreamState {
                remote_end_stream: end_stream,
                local_end_stream: false,
                recv_window: self.stream_recv_window_target as i64,
                recv_consumed: 0,
                send_window: self.peer_initial_window_size as i64,
                expected_content_length: validated.content_length,
                received_data_bytes: 0,
                body_tx,
                queued_chunks,
                recv_body_dropped: false,
                pending_head: None,
                headers_sent: false,
                pending_data: ChunkQueue::default(),
                pending_trailers: None,
                body_finished: false,
                queued_for_write: false,
                stall: None,
                send_sem: None,
                driver: Some(slot),
                priority,
            },
        );
        self.requests += 1;
        if self.requests == self.config.max_requests
            || (matches!(self.drain_state, DrainState::None) && self.hooks.close_connection())
        {
            self.close_for_cap();
        }
    }

    /// REFUSED_STREAM for a new request of an overloaded server: not the
    /// client's error, so not metered against it, but a connection that keeps
    /// opening streams is asked to go away (then further ones are metered).
    fn refuse_for_overload(&mut self, stream_id: u32, end_stream: bool) {
        frame::write_rst_stream(&mut self.write_buf, stream_id, ErrorCode::RefusedStream);
        self.recently_closed.insert(
            stream_id,
            if end_stream {
                ClosedReason::ServerReset
            } else {
                ClosedReason::ServerResetReceiving
            },
        );
        self.shed_streams = self.shed_streams.saturating_add(1);
        if self.shed_streams >= self.config.max_concurrent_streams.saturating_mul(2) {
            self.close_for_cap();
        }
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        flow_controlled_len: u32,
    ) {
        // Meter empty or tiny non-END_STREAM DATA frames against control-frame
        // flood budget to stop 1-byte DATA heap amplification floods.
        if data.len() < MIN_UNMETERED_DATA_FRAME_BYTES && !end_stream && !self.control_bucket.take()
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (tiny DATA)",
            );
            return;
        }

        // DATA on idle stream is a connection PROTOCOL_ERROR (RFC 9113 §5.1).
        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"DATA on idle stream");
            return;
        }

        // Connection-level flow-control accounting applies to EVERY DATA frame,
        // even for closed or recently-reset streams.
        self.conn_recv_window -= flow_controlled_len as i64;
        if self.conn_recv_window < 0 {
            self.set_terminal_goaway(
                ErrorCode::FlowControlError,
                b"connection receive window exceeded",
            );
            return;
        }

        if !self.active_streams.contains_key(&stream_id) {
            // Stream is closed: immediately replenish connection window for discarded bytes.
            self.credit_conn_recv_consumed(flow_controlled_len);
            if self.recently_closed.get(stream_id) != Some(ClosedReason::ServerResetReceiving)
                && self.recently_closed.get(stream_id) != Some(ClosedReason::ServerReset)
            {
                self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            }
            return;
        }

        let pad_bytes = flow_controlled_len.saturating_sub(data.len() as u32);
        let data_len = data.len() as u32;

        // Check stream state & flow-control window.
        let (is_half_closed_remote, stream_underflow, cl_violation) = {
            let st = self.active_streams.get_mut(&stream_id).unwrap();
            if st.remote_end_stream {
                (true, false, false)
            } else {
                st.recv_window -= flow_controlled_len as i64;
                if st.recv_window < 0 {
                    (false, true, false)
                } else {
                    let next_total = st.received_data_bytes.checked_add(data.len() as u64);
                    let cl_bad = match (next_total, st.expected_content_length) {
                        (None, _) => true,
                        (Some(t), Some(cl)) if t > cl || (end_stream && t != cl) => true,
                        (Some(t), _) => {
                            st.received_data_bytes = t;
                            false
                        }
                    };
                    (false, false, cl_bad)
                }
            }
        };

        if is_half_closed_remote {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            return;
        }

        if stream_underflow {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::FlowControlError);
            return;
        }

        if cl_violation {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        // Padding bytes are never queued in H2RecvBody, so release immediately.
        if pad_bytes > 0 {
            self.credit_conn_recv_consumed(pad_bytes);
            if !end_stream {
                self.credit_stream_recv_consumed(stream_id, pad_bytes);
            }
        }

        let mut close_cleanly = false;
        let mut reset_early_no_error = false;
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            if st.recv_body_dropped {
                // Handler already dropped H2RecvBody: release connection window
                // immediately so other streams aren't starved.
                if data_len > 0 {
                    self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                }
                if st.local_end_stream
                    && !end_stream
                    && st.recv_window < (self.stream_recv_window_target as i64 / 2)
                {
                    reset_early_no_error = true;
                }
            } else if !data.is_empty() {
                if let (Some(tx), Some(queued)) = (&st.body_tx, &st.queued_chunks) {
                    let stream_q = queued.load(std::sync::atomic::Ordering::Relaxed);
                    let conn_q = self
                        .conn_queued_chunks
                        .load(std::sync::atomic::Ordering::Relaxed);
                    if stream_q >= MAX_QUEUED_DATA_CHUNKS_PER_STREAM
                        || conn_q >= MAX_QUEUED_DATA_CHUNKS_PER_CONN
                    {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"DATA chunk queue limit exceeded",
                        );
                        return;
                    }
                    queued.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.conn_queued_chunks
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if tx.send(RecvBodyItem::Data(data)).is_err() {
                        queued.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        self.conn_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        st.recv_body_dropped = true;
                        st.body_tx = None;
                        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                    }
                } else {
                    self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                }
            }

            if end_stream {
                st.remote_end_stream = true;
                st.body_tx = None;
                if st.local_end_stream {
                    close_cleanly = true;
                }
            }
        }

        self.maybe_flush_conn_window_update();

        if reset_early_no_error {
            frame::write_rst_stream(&mut self.write_buf, stream_id, ErrorCode::NoError);
            self.close_stream(stream_id, ClosedReason::ServerResetReceiving, false);
        } else if close_cleanly {
            self.close_stream(stream_id, ClosedReason::RemoteEnded, false);
        }
    }

    fn handle_rst_stream(&mut self, stream_id: u32) {
        // RFC 9113 §6.4: RST_STREAM on an idle stream is a connection PROTOCOL_ERROR.
        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"RST_STREAM on idle stream");
            return;
        }

        // CVE-2023-44487 Rapid Reset defense.
        if !self.rst_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"rapid reset flood detected");
            return;
        }

        if self.active_streams.contains_key(&stream_id) {
            self.close_stream(stream_id, ClosedReason::ClientReset, true);
        }
    }

    // -----------------------------------------------------------------------
    // Receive Flow-Control Replenishment
    // -----------------------------------------------------------------------

    pub(super) fn handle_conn_cmd(&mut self, cmd: ConnCmd) {
        match cmd {
            ConnCmd::ReleaseRecvWindow { stream_id, amount } => {
                if amount == 0 {
                    return;
                }
                self.credit_conn_recv_consumed(amount);
                self.credit_stream_recv_consumed(stream_id, amount);
            }
            ConnCmd::RecvBodyDropped {
                stream_id,
                unread_bytes,
            } => {
                if unread_bytes > 0 {
                    self.credit_conn_recv_consumed(unread_bytes);
                }
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    st.recv_body_dropped = true;
                    st.body_tx = None;
                }
            }
        }
    }

    #[inline]
    fn credit_conn_recv_consumed(&mut self, amount: u32) {
        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(amount);
        self.maybe_flush_conn_window_update();
    }

    #[inline]
    fn maybe_flush_conn_window_update(&mut self) {
        let threshold = (self.conn_recv_window_target / 2).max(1);
        if self.conn_recv_consumed >= threshold {
            let max_add = (MAX_WINDOW_SIZE as i64) - self.conn_recv_window;
            let inc = (self.conn_recv_consumed as i64).min(max_add).max(0) as u32;
            if inc > 0 {
                frame::write_window_update(&mut self.write_buf, 0, inc);
                self.conn_recv_window += inc as i64;
                self.conn_recv_consumed -= inc;
            }
        }
    }

    #[inline]
    fn credit_stream_recv_consumed(&mut self, stream_id: u32, amount: u32) {
        let threshold = (self.stream_recv_window_target / 2).max(1);
        let Some(st) = self.active_streams.get_mut(&stream_id) else {
            return;
        };
        if st.remote_end_stream || st.recv_body_dropped {
            return;
        }
        st.recv_consumed = st.recv_consumed.saturating_add(amount);
        if st.recv_consumed >= threshold {
            let max_add = (MAX_WINDOW_SIZE as i64) - st.recv_window;
            let inc = (st.recv_consumed as i64).min(max_add).max(0) as u32;
            if inc > 0 {
                frame::write_window_update(&mut self.write_buf, stream_id, inc);
                st.recv_window += inc as i64;
                st.recv_consumed -= inc;
            }
        }
    }
}
