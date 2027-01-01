//! The driver's incoming frames: reads, SETTINGS, HEADERS and CONTINUATION,
//! DATA, RST_STREAM, WINDOW_UPDATE and GOAWAY.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use wafi_http_types::{Response, StatusCode, Version};

use crate::body::Error as BodyError;
use crate::proto::h2::frame::{
    ErrorCode, FRAME_HEADER_LEN, Frame, FrameError, FrameHeader, MAX_WINDOW_SIZE, Setting,
    parse_frame, write_ping, write_settings_ack,
};
use crate::proto::h2::hpack::HpackError;

use super::body::{BodyEvent, H2ClientBody};
use super::driver::{ConnFailure, ConnectionDriver, ContinuationState, ReadOutcome, StreamLookup};
use super::target::{validate_response_headers, validate_response_trailers};
use super::{
    H2ClientError, MAX_CONSECUTIVE_CONTROL_FRAMES, MAX_CONSECUTIVE_EMPTY_DATA,
    MAX_CONSECUTIVE_TINY_DATA, MAX_ENCODER_TABLE_SIZE, MAX_INFO_RESPONSES,
    MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME, MAX_QUEUED_DATA_CHUNKS_PER_CONN,
    MAX_QUEUED_DATA_CHUNKS_PER_STREAM, MIN_UNMETERED_DATA_FRAME_BYTES,
};

impl<IO> ConnectionDriver<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    pub(super) fn poll_reads(&mut self, cx: &mut Context<'_>) -> Result<ReadOutcome, ConnFailure> {
        let mut total_read = 0usize;
        const READ_BUDGET: usize = 64 * 1024;

        loop {
            if total_read >= READ_BUDGET {
                return Ok(ReadOutcome::Progressed);
            }
            let mut rb = ReadBuf::new(&mut self.io_read_scratch[..]);
            match Pin::new(&mut self.io).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    return Ok(if total_read > 0 {
                        ReadOutcome::Progressed
                    } else {
                        ReadOutcome::Pending
                    });
                }
                Poll::Ready(Err(_)) => return Err(ConnFailure::Closed),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        // Peer closed transport cleanly (EOF).
                        if !self.read_buf.is_empty()
                            || !self.streams.is_empty()
                            || !self.pending_streams.is_empty()
                            || self.continuation.is_some()
                        {
                            return Err(ConnFailure::Closed);
                        }
                        return Ok(ReadOutcome::CleanEof);
                    }
                    self.read_buf.extend_from_slice(filled);
                    total_read += filled.len();
                    self.last_read_activity = Instant::now();
                    self.process_buffered_frames()?;
                }
            }
        }
    }

    fn process_buffered_frames(&mut self) -> Result<(), ConnFailure> {
        while let Some(hdr) = FrameHeader::parse_slice(&self.read_buf) {
            // Reject oversized frame BEFORE waiting for or allocating its payload.
            if hdr.length > self.local_max_frame_size {
                return Err(ConnFailure::Protocol(ErrorCode::FrameSizeError));
            }
            let total_len = FRAME_HEADER_LEN + hdr.length as usize;
            if self.read_buf.len() < total_len {
                break;
            }
            let raw = self.read_buf.split_to(total_len).freeze();
            let payload = raw.slice(FRAME_HEADER_LEN..);

            let frame = match parse_frame(hdr, payload, self.local_max_frame_size) {
                Ok(f) => f,
                Err(FrameError::Connection(code)) => return Err(ConnFailure::Protocol(code)),
                Err(FrameError::Stream { stream_id, code }) => {
                    if !self.server_settings_received || self.continuation.is_some() {
                        return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
                    }
                    if stream_id == 0
                        || stream_id.is_multiple_of(2)
                        || stream_id > self.last_allocated_stream_id
                    {
                        return Err(ConnFailure::Protocol(code));
                    }
                    self.fail_stream_protocol(stream_id, code);
                    continue;
                }
            };

            self.handle_frame(frame)?;
        }

        if self.read_buf.is_empty() && self.read_buf.capacity() > 256 * 1024 {
            self.read_buf = BytesMut::with_capacity(16_384);
        }
        Ok(())
    }

    fn handle_frame(&mut self, frame: Frame) -> Result<(), ConnFailure> {
        // 1. RFC 9113 §3.5: Server's first frame MUST be a non-ACK SETTINGS frame.
        if !self.server_settings_received {
            match frame {
                Frame::Settings {
                    ack: false,
                    settings,
                } => {
                    self.server_settings_received = true;
                    return self.apply_peer_settings(&settings);
                }
                _ => return Err(ConnFailure::Protocol(ErrorCode::ProtocolError)),
            }
        }

        // 2. RFC 9113 §6.10: Strict CONTINUATION sequence enforcement (CVE-2024-27316).
        if self.continuation.is_some() {
            return self.handle_continuation_frame(frame);
        }

        match frame {
            Frame::Settings { ack, settings } => {
                if ack {
                    if self.awaiting_settings_ack {
                        self.awaiting_settings_ack = false;
                    } else {
                        self.consecutive_control_frames += 1;
                        if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                            return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                        }
                    }
                } else {
                    self.consecutive_control_frames += settings.len().max(1);
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    self.apply_peer_settings(&settings)?;
                }
                Ok(())
            }
            Frame::PushPromise { .. } => {
                // Client explicitly sent SETTINGS_ENABLE_PUSH = 0.
                Err(ConnFailure::Protocol(ErrorCode::ProtocolError))
            }
            Frame::Continuation { .. } => {
                // Unsolicited CONTINUATION outside a HEADERS block.
                Err(ConnFailure::Protocol(ErrorCode::ProtocolError))
            }
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                header_block,
                ..
            } => {
                self.consecutive_control_frames = 0;
                self.consecutive_empty_data = 0;
                self.handle_headers_start(stream_id, end_stream, end_headers, header_block)
            }
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_controlled_len,
            } => {
                if !data.is_empty() {
                    self.consecutive_control_frames = 0;
                }
                self.handle_data(stream_id, end_stream, data, flow_controlled_len)
            }
            Frame::RstStream {
                stream_id,
                error_code,
            } => self.handle_rst_stream(stream_id, error_code),
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.handle_window_update(stream_id, increment),
            Frame::Ping { ack, opaque_data } => {
                if ack {
                    if let Some((expected, _)) = self.pending_keepalive
                        && expected == opaque_data
                    {
                        self.pending_keepalive = None;
                        if let Some(interval) =
                            self.config.keepalive_interval.filter(|d| !d.is_zero())
                            && let Some(timer) = self.keepalive_timer.as_mut()
                        {
                            timer.as_mut().reset(tokio::time::Instant::now() + interval);
                        }
                    } else {
                        self.consecutive_control_frames += 1;
                        if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                            return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                        }
                    }
                } else {
                    self.consecutive_control_frames += 1;
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    write_ping(&mut self.write_buf, opaque_data, true);
                    self.needs_flush = true;
                }
                Ok(())
            }
            Frame::GoAway {
                last_stream_id,
                error_code,
                ..
            } => {
                if self.goaway_received {
                    self.consecutive_control_frames += 1;
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                }
                self.handle_goaway(last_stream_id, error_code);
                Ok(())
            }
            // RFC 9218 §7.1: a server sends none.
            Frame::PriorityUpdate { .. } => Err(ConnFailure::Protocol(ErrorCode::ProtocolError)),
            Frame::Priority { .. } | Frame::Unknown { .. } => {
                self.consecutive_control_frames += 1;
                if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                    return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                }
                Ok(())
            }
        }
    }

    fn apply_peer_settings(&mut self, settings: &[Setting]) -> Result<(), ConnFailure> {
        let mut initial_window_updates = 0usize;
        for &setting in settings {
            match setting {
                Setting::HeaderTableSize(val) => {
                    let capped = (val as usize).min(MAX_ENCODER_TABLE_SIZE);
                    self.hpack_encoder.update_max_size(capped);
                }
                Setting::EnablePush(_) => {}
                Setting::MaxConcurrentStreams(val) => {
                    self.peer_max_concurrent_streams = val;
                    self.shared
                        .max_concurrent_streams
                        .store(val, Ordering::Release);
                }
                Setting::InitialWindowSize(new_val) => {
                    initial_window_updates += 1;
                    if initial_window_updates > MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    let delta = (new_val as i64) - (self.peer_initial_window_size as i64);
                    self.peer_initial_window_size = new_val;
                    for st in self.streams.values_mut() {
                        let updated = st.send_window.checked_add(delta);
                        match updated {
                            Some(w) if w <= MAX_WINDOW_SIZE as i64 => st.send_window = w,
                            _ => return Err(ConnFailure::Protocol(ErrorCode::FlowControlError)),
                        }
                    }
                }
                Setting::MaxFrameSize(val) => {
                    self.peer_max_frame_size = val;
                }
                Setting::MaxHeaderListSize(_) => {}
            }
        }
        write_settings_ack(&mut self.write_buf);
        self.needs_flush = true;
        Ok(())
    }

    fn validate_server_stream_id(&self, stream_id: u32) -> Result<StreamLookup, ConnFailure> {
        if stream_id == 0
            || stream_id.is_multiple_of(2)
            || stream_id > self.last_allocated_stream_id
        {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        }
        if self.streams.contains_key(&stream_id) {
            return Ok(StreamLookup::Active);
        }
        if self.locally_reset.contains(stream_id) {
            return Ok(StreamLookup::LocallyReset);
        }
        Ok(StreamLookup::Closed)
    }

    fn handle_headers_start(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        header_block: Bytes,
    ) -> Result<(), ConnFailure> {
        let lookup = self.validate_server_stream_id(stream_id)?;
        let is_locally_reset = match lookup {
            StreamLookup::Active => false,
            StreamLookup::LocallyReset => true,
            StreamLookup::Closed => return Err(ConnFailure::Protocol(ErrorCode::StreamClosed)),
        };

        let raw_cap = self.config.max_header_list_size.saturating_add(64);
        if header_block.len() > raw_cap {
            return Err(ConnFailure::HeaderListTooLarge);
        }

        if end_headers {
            self.finish_header_block(stream_id, end_stream, is_locally_reset, &header_block)
        } else {
            let mut block = BytesMut::with_capacity(header_block.len());
            block.extend_from_slice(&header_block);
            self.continuation = Some(ContinuationState {
                stream_id,
                end_stream,
                is_locally_reset,
                frames_received: 0,
                block,
            });
            Ok(())
        }
    }

    fn handle_continuation_frame(&mut self, frame: Frame) -> Result<(), ConnFailure> {
        let Some(mut state) = self.continuation.take() else {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        };
        let Frame::Continuation {
            stream_id,
            end_headers,
            header_block,
        } = frame
        else {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        };
        if stream_id != state.stream_id {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        }

        state.frames_received += 1;
        if state.frames_received > self.config.max_continuation_frames {
            return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
        }

        let raw_cap = self.config.max_header_list_size.saturating_add(64);
        if state.block.len().saturating_add(header_block.len()) > raw_cap {
            return Err(ConnFailure::HeaderListTooLarge);
        }
        state.block.extend_from_slice(&header_block);

        if end_headers {
            let block = state.block.freeze();
            self.finish_header_block(
                state.stream_id,
                state.end_stream,
                state.is_locally_reset,
                &block,
            )
        } else {
            self.continuation = Some(state);
            Ok(())
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_locally_reset: bool,
        block: &[u8],
    ) -> Result<(), ConnFailure> {
        // Always decode HPACK to keep dynamic table synchronized across streams.
        self.decoded_headers.clear();
        if let Err(err) = self.hpack_decoder.decode(
            block,
            self.config.max_header_list_size,
            &mut self.decoded_headers,
        ) {
            return match err {
                HpackError::HeaderListTooLarge => Err(ConnFailure::HeaderListTooLarge),
                _ => Err(ConnFailure::Protocol(ErrorCode::CompressionError)),
            };
        }

        if is_locally_reset {
            return Ok(());
        }

        let Some(st) = self.streams.get(&stream_id) else {
            return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
        };
        if st.recv_eof {
            return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
        }

        if !st.final_headers_received {
            let validated = match validate_response_headers(&self.decoded_headers) {
                Ok(v) => v,
                Err(code) => {
                    self.fail_stream_protocol(stream_id, code);
                    return Ok(());
                }
            };

            // 1xx informational response handling (RFC 9113 §8.1 / §8.6).
            if validated.status.is_informational() {
                if validated.status == StatusCode::SWITCHING_PROTOCOLS || end_stream {
                    self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                    return Ok(());
                }
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.info_responses_received += 1;
                    if st.info_responses_received > MAX_INFO_RESPONSES {
                        self.fail_stream_protocol(stream_id, ErrorCode::EnhanceYourCalm);
                    }
                }
                return Ok(());
            }

            let no_body_expected = st.is_head
                || validated.status == StatusCode::NO_CONTENT
                || validated.status == StatusCode::NOT_MODIFIED;
            let expected_cl = if no_body_expected {
                Some(0)
            } else {
                validated.content_length
            };

            // If END_STREAM is set on initial HEADERS, non-zero Content-Length is an underflow.
            if end_stream
                && let Some(expected) = expected_cl
                && expected != 0
            {
                self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                return Ok(());
            }

            let stream_queued_chunks = self
                .streams
                .get(&stream_id)
                .map(|st| st.queued_chunks.clone())
                .unwrap_or_else(|| Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let (body, body_tx) = if end_stream {
                (H2ClientBody::empty(), None)
            } else {
                let (tx, rx) = mpsc::unbounded_channel();
                (
                    H2ClientBody::streaming(
                        stream_id,
                        rx,
                        self.ctrl_tx.clone(),
                        stream_queued_chunks,
                        self.conn_queued_chunks.clone(),
                        if no_body_expected {
                            Some(0)
                        } else {
                            validated.content_length
                        },
                    ),
                    Some(tx),
                )
            };

            let mut resp = Response::new(body);
            *resp.status_mut() = validated.status;
            *resp.version_mut() = Version::HTTP_2;
            *resp.headers_mut() = validated.headers;

            let mut should_remove = false;
            if let Some(st) = self.streams.get_mut(&stream_id) {
                st.final_headers_received = true;
                st.expected_content_length = expected_cl;
                st.recv_eof = end_stream;
                st.body_tx = body_tx;
                if let Some(tx) = st.resp_tx.take()
                    && tx.send(Ok(resp)).is_err()
                    && !end_stream
                {
                    // Caller dropped request future right as headers arrived.
                    self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
                    return Ok(());
                }
                should_remove = st.recv_eof && st.send_closed;
            }
            if should_remove {
                self.streams.remove(&stream_id);
            }
            Ok(())
        } else {
            // Trailing HEADERS frame: MUST have END_STREAM set (RFC 9113 §8.1).
            if !end_stream {
                self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                return Ok(());
            }
            let trailers = match validate_response_trailers(&self.decoded_headers) {
                Ok(t) => t,
                Err(code) => {
                    self.fail_stream_protocol(stream_id, code);
                    return Ok(());
                }
            };

            // Verify Content-Length exact match on END_STREAM.
            if let Some(st) = self.streams.get(&stream_id)
                && let Some(expected) = st.expected_content_length
                && st.recv_bytes != expected
            {
                self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                return Ok(());
            }

            let mut should_remove = false;
            if let Some(st) = self.streams.get_mut(&stream_id) {
                st.recv_eof = true;
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(BodyEvent::Trailers(Box::new(trailers)));
                }
                should_remove = st.send_closed;
            }
            if should_remove {
                self.streams.remove(&stream_id);
            }
            Ok(())
        }
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        flow_controlled_len: u32,
    ) -> Result<(), ConnFailure> {
        let lookup = self.validate_server_stream_id(stream_id)?;

        // Connection-level receive flow control ALWAYS applies to DATA frames (RFC 9113 §6.9).
        if (flow_controlled_len as i64) > self.conn_recv_window {
            return Err(ConnFailure::Protocol(ErrorCode::FlowControlError));
        }
        self.conn_recv_window -= flow_controlled_len as i64;

        match lookup {
            StreamLookup::Closed => {
                return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
            }
            StreamLookup::LocallyReset => {
                self.account_conn_unacked(flow_controlled_len);
                return Ok(());
            }
            StreamLookup::Active => {}
        }

        // Track empty / tiny non-final DATA floods (CVE-2019-9518 & 1-byte amplification).
        if data.is_empty() && !end_stream {
            self.consecutive_empty_data += 1;
            if self.consecutive_empty_data > MAX_CONSECUTIVE_EMPTY_DATA {
                return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
            }
        } else {
            self.consecutive_empty_data = 0;
        }
        if data.len() < MIN_UNMETERED_DATA_FRAME_BYTES && !end_stream {
            self.consecutive_tiny_data += 1;
            if self.consecutive_tiny_data > MAX_CONSECUTIVE_TINY_DATA {
                return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
            }
        } else {
            self.consecutive_tiny_data = 0;
        }

        let data_len = data.len() as u32;
        let pad_bytes = flow_controlled_len.saturating_sub(data_len);

        // Validate stream state and per-stream flow control.
        let stream_check = {
            let Some(st) = self.streams.get_mut(&stream_id) else {
                return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
            };
            if st.recv_eof {
                Err((ErrorCode::StreamClosed, true))
            } else if !st.final_headers_received {
                Err((ErrorCode::ProtocolError, false))
            } else if (flow_controlled_len as i64) > st.recv_window {
                Err((ErrorCode::FlowControlError, false))
            } else {
                st.recv_window -= flow_controlled_len as i64;
                if pad_bytes > 0 && !end_stream {
                    st.recv_unacked = st.recv_unacked.saturating_add(pad_bytes);
                }
                let new_recv = st.recv_bytes.checked_add(data_len as u64);
                match (new_recv, st.expected_content_length) {
                    (None, _) => Err((ErrorCode::ProtocolError, false)),
                    (Some(n), Some(expected)) if n > expected => {
                        Err((ErrorCode::ProtocolError, false))
                    }
                    (Some(n), Some(expected)) if end_stream && n != expected => {
                        Err((ErrorCode::ProtocolError, false))
                    }
                    (Some(n), _) => {
                        st.recv_bytes = n;
                        Ok(())
                    }
                }
            }
        };

        if let Err((code, is_conn_err)) = stream_check {
            self.account_conn_unacked(flow_controlled_len);
            if is_conn_err {
                return Err(ConnFailure::Protocol(code));
            }
            self.fail_stream_protocol(stream_id, code);
            return Ok(());
        }

        if pad_bytes > 0 {
            self.account_conn_unacked(pad_bytes);
            if !end_stream {
                self.maybe_flush_stream_window(stream_id);
            }
        }

        let mut should_remove = false;
        let mut rejected_bytes = 0u32;
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if !data.is_empty() {
                if let Some(tx) = st.body_tx.as_ref() {
                    let stream_q = st.queued_chunks.load(Ordering::Relaxed);
                    let conn_q = self.conn_queued_chunks.load(Ordering::Relaxed);
                    if stream_q >= MAX_QUEUED_DATA_CHUNKS_PER_STREAM
                        || conn_q >= MAX_QUEUED_DATA_CHUNKS_PER_CONN
                    {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    st.queued_chunks.fetch_add(1, Ordering::Relaxed);
                    self.conn_queued_chunks.fetch_add(1, Ordering::Relaxed);
                    if tx.send(BodyEvent::Data { data, end_stream }).is_err() {
                        st.queued_chunks.fetch_sub(1, Ordering::Relaxed);
                        self.conn_queued_chunks.fetch_sub(1, Ordering::Relaxed);
                        rejected_bytes = data_len;
                    }
                } else {
                    rejected_bytes = data_len;
                }
            }
            if end_stream {
                st.recv_eof = true;
                st.body_tx = None;
                should_remove = st.send_closed;
            }
        }

        if rejected_bytes > 0 {
            self.account_conn_unacked(rejected_bytes);
            if !end_stream {
                self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
                return Ok(());
            }
        }

        if should_remove {
            self.streams.remove(&stream_id);
        }

        Ok(())
    }

    fn handle_rst_stream(
        &mut self,
        stream_id: u32,
        error_code: ErrorCode,
    ) -> Result<(), ConnFailure> {
        if stream_id == 0
            || stream_id.is_multiple_of(2)
            || stream_id > self.last_allocated_stream_id
        {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        }
        if let Some(mut st) = self.streams.remove(&stream_id) {
            self.consecutive_control_frames = 0;
            if let Some(tx) = st.resp_tx.take() {
                let _ = tx.send(Err(H2ClientError::StreamReset(error_code)));
            } else if !st.recv_eof
                && let Some(tx) = st.body_tx.take()
            {
                let _ = tx.send(BodyEvent::Error(BodyError::new(
                    H2ClientError::StreamReset(error_code),
                )));
            }
        } else {
            self.consecutive_control_frames += 1;
            if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
            }
        }
        Ok(())
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), ConnFailure> {
        if stream_id == 0 {
            if increment < 1024 {
                self.consecutive_control_frames += 1;
                if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                    return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                }
            }
            let next = self.conn_send_window.checked_add(increment as i64);
            match next {
                Some(w) if w <= MAX_WINDOW_SIZE as i64 => {
                    self.conn_send_window = w;
                    Ok(())
                }
                _ => Err(ConnFailure::Protocol(ErrorCode::FlowControlError)),
            }
        } else {
            if stream_id.is_multiple_of(2) || stream_id > self.last_allocated_stream_id {
                return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
            }
            if let Some(st) = self.streams.get_mut(&stream_id) {
                if increment < 1024 {
                    self.consecutive_control_frames += 1;
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                }
                let next = st.send_window.checked_add(increment as i64);
                match next {
                    Some(w) if w <= MAX_WINDOW_SIZE as i64 => {
                        st.send_window = w;
                    }
                    _ => {
                        self.fail_stream_protocol(stream_id, ErrorCode::FlowControlError);
                    }
                }
            } else {
                self.consecutive_control_frames += 1;
                if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                    return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                }
            }
            Ok(())
        }
    }

    fn handle_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode) {
        self.goaway_received = true;
        self.goaway_code = error_code;
        self.shared.mark_draining(Some(error_code));

        while let Some(cmd) = self.pending_streams.pop_front() {
            let _ = cmd.resp_tx.send(Err(H2ClientError::GoAway(error_code)));
        }

        // Streams with ID > last_stream_id were never processed by the peer and must fail.
        let affected: Vec<u32> = self
            .streams
            .range((last_stream_id.saturating_add(1))..)
            .map(|(&id, _)| id)
            .collect();
        for id in affected {
            if let Some(mut st) = self.streams.remove(&id) {
                if let Some(tx) = st.resp_tx.take() {
                    let _ = tx.send(Err(H2ClientError::GoAway(error_code)));
                } else if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(BodyEvent::Error(BodyError::new(H2ClientError::GoAway(
                        error_code,
                    ))));
                }
            }
        }
    }
}
