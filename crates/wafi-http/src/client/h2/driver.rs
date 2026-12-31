//! The connection driver: stream state, flow-control windows, request
//! bodies, writes and timers, polled as a future.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{HeaderMap, Response};

use crate::body::{Body, Error as BodyError};
use crate::proto::h2::frame::{
    CONNECTION_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ErrorCode,
    MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, Setting, write_data_frame, write_goaway,
    write_headers_sequence, write_ping, write_rst_stream, write_settings, write_window_update,
};
use crate::proto::h2::hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder};

use super::body::{BodyEvent, CtrlMsg, H2ClientBody};
use super::conn::NewStreamCmd;
use super::target::sanitize_request_headers;
use super::{
    ConnShared, FatalReason, H2ClientConfig, H2ClientError, MAX_CLIENT_STREAM_ID, MAX_POLL_ITERS,
    MAX_REMEMBERED_RESETS, MAX_WRITE_BUF_BYTES, SHUTDOWN_FLUSH_TIMEOUT, StreamPermit,
    WRITE_HIGH_WATER,
};

// ---------------------------------------------------------------------------
// Connection Driver State Machine
// ---------------------------------------------------------------------------

pub(super) struct ContinuationState {
    pub(super) stream_id: u32,
    pub(super) end_stream: bool,
    pub(super) is_locally_reset: bool,
    pub(super) frames_received: usize,
    pub(super) block: BytesMut,
}

pub(super) struct StreamState {
    pub(super) is_head: bool,
    pub(super) final_headers_received: bool,
    pub(super) info_responses_received: usize,
    pub(super) recv_eof: bool,
    pub(super) send_closed: bool,
    send_eof_pending: bool,
    pub(super) send_window: i64,
    pub(super) recv_window: i64,
    pub(super) recv_unacked: u32,
    pub(super) expected_content_length: Option<u64>,
    pub(super) recv_bytes: u64,
    pub(super) resp_tx: Option<oneshot::Sender<Result<Response<H2ClientBody>, H2ClientError>>>,
    pub(super) body_tx: Option<mpsc::UnboundedSender<BodyEvent>>,
    pub(super) queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    req_body: Option<Body>,
    send_buf: Bytes,
    send_trailers: Option<HeaderMap>,
    _permit: StreamPermit,
}

pub(super) enum ConnFailure {
    Protocol(ErrorCode),
    HeaderListTooLarge,
    Timeout,
    Closed,
}

impl ConnFailure {
    fn goaway_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Protocol(code) => Some(*code),
            Self::HeaderListTooLarge => Some(ErrorCode::EnhanceYourCalm),
            Self::Timeout => Some(ErrorCode::NoError),
            Self::Closed => None,
        }
    }

    fn fatal_reason(&self) -> FatalReason {
        match self {
            Self::Protocol(code) => FatalReason::Protocol(*code),
            Self::HeaderListTooLarge => FatalReason::HeaderListTooLarge,
            Self::Timeout => FatalReason::Timeout,
            Self::Closed => FatalReason::Closed,
        }
    }
}

enum DriverMode {
    Running,
    FlushingShutdown {
        deadline: Pin<Box<tokio::time::Sleep>>,
    },
}

pub(super) struct LocallyResetTracker {
    order: VecDeque<u32>,
    set: HashSet<u32>,
}

impl LocallyResetTracker {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    fn insert(&mut self, stream_id: u32) {
        if self.set.insert(stream_id) {
            if self.order.len() >= MAX_REMEMBERED_RESETS
                && let Some(old) = self.order.pop_front()
            {
                self.set.remove(&old);
            }
            self.order.push_back(stream_id);
        }
    }

    #[inline]
    pub(super) fn contains(&self, stream_id: u32) -> bool {
        self.set.contains(&stream_id)
    }
}

pub(super) struct ConnectionDriver<IO> {
    pub(super) io: IO,
    pub(super) config: H2ClientConfig,
    local_initial_window_size: u32,
    local_conn_window_target: u32,
    pub(super) local_max_frame_size: u32,

    cmd_rx: mpsc::UnboundedReceiver<NewStreamCmd>,
    cmd_closed: bool,
    pub(super) ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
    ctrl_rx: mpsc::UnboundedReceiver<CtrlMsg>,
    pub(super) shared: Arc<ConnShared>,

    pub(super) read_buf: BytesMut,
    pub(super) io_read_scratch: Box<[u8; 16_384]>,
    pub(super) write_buf: Vec<u8>,
    write_pos: usize,
    pub(super) needs_flush: bool,

    pub(super) hpack_encoder: HpackEncoder,
    pub(super) hpack_decoder: HpackDecoder,
    header_scratch: Vec<u8>,
    pub(super) decoded_headers: Vec<(Bytes, Bytes)>,

    pub(super) server_settings_received: bool,
    pub(super) awaiting_settings_ack: bool,
    pub(super) goaway_received: bool,
    pub(super) goaway_code: ErrorCode,
    pub(super) peer_initial_window_size: u32,
    pub(super) peer_max_frame_size: u32,
    pub(super) peer_max_concurrent_streams: u32,

    pub(super) conn_send_window: i64,
    pub(super) conn_recv_window: i64,
    conn_recv_unacked: u32,
    pub(super) conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,

    next_stream_id: u32,
    pub(super) last_allocated_stream_id: u32,
    rr_cursor: u32,

    pub(super) streams: BTreeMap<u32, StreamState>,
    pub(super) pending_streams: VecDeque<NewStreamCmd>,
    pub(super) locally_reset: LocallyResetTracker,
    pub(super) continuation: Option<ContinuationState>,

    pub(super) consecutive_empty_data: usize,
    pub(super) consecutive_tiny_data: usize,
    pub(super) consecutive_control_frames: usize,

    pub(super) last_read_activity: Instant,
    ping_seq: u64,
    pub(super) pending_keepalive: Option<([u8; 8], Instant)>,
    pub(super) keepalive_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    idle_since: Option<Instant>,
    idle_timer: Option<Pin<Box<tokio::time::Sleep>>>,

    mode: DriverMode,
}

impl<IO> ConnectionDriver<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    pub(super) fn new(
        io: IO,
        config: H2ClientConfig,
        cmd_rx: mpsc::UnboundedReceiver<NewStreamCmd>,
        ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
        ctrl_rx: mpsc::UnboundedReceiver<CtrlMsg>,
        shared: Arc<ConnShared>,
    ) -> Self {
        let local_initial_window_size = config.initial_window_size.min(MAX_WINDOW_SIZE);
        let local_max_frame_size = config
            .max_frame_size
            .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        let clamped_conn_window = config.conn_window_size.min(MAX_WINDOW_SIZE);
        let local_conn_window_target = clamped_conn_window.max(DEFAULT_INITIAL_WINDOW_SIZE);

        let mut write_buf = Vec::with_capacity(4096);
        // RFC 9113 §3.4 client connection preface + initial SETTINGS (+ conn WINDOW_UPDATE).
        write_buf.extend_from_slice(CONNECTION_PREFACE);
        let settings = [
            Setting::EnablePush(false),
            Setting::InitialWindowSize(local_initial_window_size),
            Setting::MaxFrameSize(local_max_frame_size),
            Setting::MaxHeaderListSize(config.max_header_list_size.min(u32::MAX as usize) as u32),
        ];
        write_settings(&mut write_buf, &settings);
        if clamped_conn_window > DEFAULT_INITIAL_WINDOW_SIZE {
            write_window_update(
                &mut write_buf,
                0,
                clamped_conn_window - DEFAULT_INITIAL_WINDOW_SIZE,
            );
        }

        let now = Instant::now();
        let keepalive_timer = config
            .keepalive_interval
            .filter(|d| !d.is_zero())
            .map(|interval| Box::pin(tokio::time::sleep(interval)));
        let idle_timer = if !config.pool_idle_timeout.is_zero() {
            Some(Box::pin(tokio::time::sleep(config.pool_idle_timeout)))
        } else {
            None
        };

        Self {
            io,
            config,
            local_initial_window_size,
            local_conn_window_target,
            local_max_frame_size,
            cmd_rx,
            cmd_closed: false,
            ctrl_tx,
            ctrl_rx,
            shared,
            read_buf: BytesMut::with_capacity(16_384),
            io_read_scratch: Box::new([0u8; 16_384]),
            write_buf,
            write_pos: 0,
            needs_flush: true,
            hpack_encoder: HpackEncoder::new(),
            hpack_decoder: HpackDecoder::new(),
            header_scratch: Vec::with_capacity(512),
            decoded_headers: Vec::with_capacity(32),
            server_settings_received: false,
            awaiting_settings_ack: true,
            goaway_received: false,
            goaway_code: ErrorCode::NoError,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_max_concurrent_streams: u32::MAX,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            conn_recv_window: local_conn_window_target as i64,
            conn_recv_unacked: 0,
            conn_queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            next_stream_id: 1,
            last_allocated_stream_id: 0,
            rr_cursor: 0,
            streams: BTreeMap::new(),
            pending_streams: VecDeque::new(),
            locally_reset: LocallyResetTracker::new(),
            continuation: None,
            consecutive_empty_data: 0,
            consecutive_tiny_data: 0,
            consecutive_control_frames: 0,
            last_read_activity: now,
            ping_seq: 1,
            pending_keepalive: None,
            keepalive_timer,
            idle_since: Some(now),
            idle_timer,
            mode: DriverMode::Running,
        }
    }

    #[inline]
    fn conn_window_threshold(&self) -> u32 {
        (self.local_conn_window_target / 2).max(1)
    }

    #[inline]
    fn stream_window_threshold(&self) -> u32 {
        (self.local_initial_window_size / 2).max(1)
    }

    fn maybe_flush_conn_window(&mut self) {
        if self.conn_recv_unacked >= self.conn_window_threshold() {
            let max_add = (MAX_WINDOW_SIZE as i64 - self.conn_recv_window).max(0) as u32;
            let inc = self.conn_recv_unacked.min(max_add);
            if inc > 0 {
                write_window_update(&mut self.write_buf, 0, inc);
                self.conn_recv_window += inc as i64;
                self.conn_recv_unacked -= inc;
                self.needs_flush = true;
            }
        }
    }

    pub(super) fn maybe_flush_stream_window(&mut self, stream_id: u32) {
        let threshold = self.stream_window_threshold();
        if let Some(st) = self.streams.get_mut(&stream_id)
            && !st.recv_eof
            && st.recv_unacked >= threshold
        {
            let max_add = (MAX_WINDOW_SIZE as i64 - st.recv_window).max(0) as u32;
            let inc = st.recv_unacked.min(max_add);
            if inc > 0 {
                write_window_update(&mut self.write_buf, stream_id, inc);
                st.recv_window += inc as i64;
                st.recv_unacked -= inc;
                self.needs_flush = true;
            }
        }
    }

    pub(super) fn account_conn_unacked(&mut self, amount: u32) {
        if amount == 0 {
            return;
        }
        self.conn_recv_unacked = self.conn_recv_unacked.saturating_add(amount);
        self.maybe_flush_conn_window();
    }

    pub(super) fn cancel_stream_locally(&mut self, stream_id: u32, code: ErrorCode) {
        if let Some(st) = self.streams.remove(&stream_id)
            && (!st.recv_eof || !st.send_closed)
        {
            write_rst_stream(&mut self.write_buf, stream_id, code);
            self.locally_reset.insert(stream_id);
            self.needs_flush = true;
        }
    }

    pub(super) fn fail_stream_protocol(&mut self, stream_id: u32, code: ErrorCode) {
        if let Some(mut st) = self.streams.remove(&stream_id) {
            write_rst_stream(&mut self.write_buf, stream_id, code);
            self.locally_reset.insert(stream_id);
            self.needs_flush = true;
            if let Some(tx) = st.resp_tx.take() {
                let _ = tx.send(Err(H2ClientError::Protocol(code)));
            } else if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(BodyEvent::Error(BodyError::new(H2ClientError::Protocol(
                    code,
                ))));
            }
        }
    }

    fn enter_failure_shutdown(&mut self, failure: ConnFailure) {
        let reason = failure.fatal_reason();
        self.shared.mark_closed(reason);

        // Fail all queued pending streams.
        while let Some(cmd) = self.pending_streams.pop_front() {
            let _ = cmd.resp_tx.send(Err(reason.to_client_error()));
        }

        // Fail all active streams.
        let active: Vec<(u32, StreamState)> =
            std::mem::take(&mut self.streams).into_iter().collect();
        for (_, mut st) in active {
            if let Some(tx) = st.resp_tx.take() {
                let _ = tx.send(Err(reason.to_client_error()));
            } else if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(BodyEvent::Error(BodyError::new(reason.to_client_error())));
            }
        }

        if let Some(code) = failure.goaway_code() {
            write_goaway(&mut self.write_buf, 0, code, &[]);
            self.needs_flush = true;
            self.mode = DriverMode::FlushingShutdown {
                deadline: Box::pin(tokio::time::sleep(SHUTDOWN_FLUSH_TIMEOUT)),
            };
        } else {
            self.write_buf.clear();
            self.write_pos = 0;
            self.needs_flush = false;
            self.mode = DriverMode::FlushingShutdown {
                deadline: Box::pin(tokio::time::sleep(Duration::ZERO)),
            };
        }
    }

    fn drain_ctrl(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        while let Poll::Ready(Some(msg)) = self.ctrl_rx.poll_recv(cx) {
            progressed = true;
            match msg {
                CtrlMsg::Consumed { stream_id, amount } => {
                    self.account_conn_unacked(amount);
                    if let Some(st) = self.streams.get_mut(&stream_id)
                        && !st.recv_eof
                    {
                        st.recv_unacked = st.recv_unacked.saturating_add(amount);
                        self.maybe_flush_stream_window(stream_id);
                    }
                }
                CtrlMsg::CancelStream {
                    stream_id,
                    dropped_bytes,
                } => {
                    self.account_conn_unacked(dropped_bytes);
                    self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
                }
            }
        }
        progressed
    }

    fn poll_cancelled_waiters(&mut self, cx: &mut Context<'_>) -> bool {
        let mut had = false;
        let mut cancelled = Vec::new();
        for (&stream_id, st) in self.streams.iter_mut() {
            if let Some(ref mut tx) = st.resp_tx
                && tx.poll_closed(cx).is_ready()
            {
                cancelled.push(stream_id);
            }
        }
        if !cancelled.is_empty() {
            had = true;
            for stream_id in cancelled {
                self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
            }
        }
        // Also prune cancelled queued requests waiting behind peer concurrency
        // limits so they immediately release their `StreamPermit` and request body.
        let before = self.pending_streams.len();
        self.pending_streams
            .retain_mut(|cmd| cmd.resp_tx.poll_closed(cx).is_pending());
        if self.pending_streams.len() != before {
            had = true;
        }
        had
    }

    fn drain_new_streams(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        if !self.cmd_closed {
            loop {
                match self.cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(cmd)) => {
                        progressed = true;
                        if self.goaway_received {
                            let _ = cmd
                                .resp_tx
                                .send(Err(H2ClientError::GoAway(self.goaway_code)));
                        } else {
                            self.pending_streams.push_back(cmd);
                        }
                    }
                    Poll::Ready(None) => {
                        self.cmd_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }

        while !self.pending_streams.is_empty()
            && (self.streams.len() as u32) < self.peer_max_concurrent_streams
        {
            if self.goaway_received {
                if let Some(cmd) = self.pending_streams.pop_front() {
                    let _ = cmd
                        .resp_tx
                        .send(Err(H2ClientError::GoAway(self.goaway_code)));
                }
                continue;
            }
            if self.next_stream_id >= MAX_CLIENT_STREAM_ID {
                self.shared.mark_draining(None);
                while let Some(cmd) = self.pending_streams.pop_front() {
                    let _ = cmd.resp_tx.send(Err(H2ClientError::ConnectionClosed));
                }
                break;
            }

            let Some(cmd) = self.pending_streams.pop_front() else {
                break;
            };
            progressed = true;

            let stream_id = self.next_stream_id;
            self.next_stream_id = self.next_stream_id.saturating_add(2);
            self.last_allocated_stream_id = stream_id;
            self.shared
                .next_stream_id
                .store(self.next_stream_id, Ordering::Release);
            if self.next_stream_id >= MAX_CLIENT_STREAM_ID {
                self.shared.mark_draining(None);
            }

            self.header_scratch.clear();
            self.hpack_encoder.encode_header(
                b":method",
                cmd.method.as_bytes(),
                &mut self.header_scratch,
            );
            self.hpack_encoder.encode_header(
                b":scheme",
                cmd.scheme.as_bytes(),
                &mut self.header_scratch,
            );
            self.hpack_encoder.encode_header(
                b":authority",
                cmd.authority.as_bytes(),
                &mut self.header_scratch,
            );
            self.hpack_encoder.encode_header(
                b":path",
                cmd.path.as_bytes(),
                &mut self.header_scratch,
            );
            for (name, val) in &cmd.headers {
                self.hpack_encoder
                    .encode_header(name, val, &mut self.header_scratch);
            }

            let has_body = cmd.req_body.is_some();
            write_headers_sequence(
                &mut self.write_buf,
                stream_id,
                &self.header_scratch,
                !has_body,
                self.peer_max_frame_size,
            );
            self.needs_flush = true;
            self.idle_since = None;

            let state = StreamState {
                is_head: cmd.is_head,
                final_headers_received: false,
                info_responses_received: 0,
                recv_eof: false,
                send_closed: !has_body,
                send_eof_pending: false,
                send_window: self.peer_initial_window_size as i64,
                recv_window: self.local_initial_window_size as i64,
                recv_unacked: 0,
                expected_content_length: None,
                recv_bytes: 0,
                resp_tx: Some(cmd.resp_tx),
                body_tx: None,
                queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                req_body: cmd.req_body,
                send_buf: Bytes::new(),
                send_trailers: None,
                _permit: cmd._permit,
            };
            self.streams.insert(stream_id, state);
        }

        progressed
    }

    fn poll_request_bodies_and_write_data(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        let mut body_errors: Vec<(u32, BodyError)> = Vec::new();

        // 1. Poll active request bodies whose single-chunk buffer is currently empty.
        for (&stream_id, st) in self.streams.iter_mut() {
            if st.send_closed
                || !st.send_buf.is_empty()
                || st.send_trailers.is_some()
                || st.send_eof_pending
            {
                continue;
            }
            let Some(body) = st.req_body.as_mut() else {
                continue;
            };
            loop {
                match Pin::new(&mut *body).poll_frame(cx) {
                    Poll::Pending => break,
                    Poll::Ready(None) => {
                        st.req_body = None;
                        st.send_eof_pending = true;
                        progressed = true;
                        break;
                    }
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) => {
                            if data.is_empty() {
                                continue;
                            }
                            progressed = true;
                            st.send_buf = data;
                            if body.is_end_stream() {
                                st.req_body = None;
                                st.send_eof_pending = true;
                            }
                            break;
                        }
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                progressed = true;
                                st.send_trailers = Some(trailers);
                                st.req_body = None;
                                break;
                            }
                        }
                    },
                    Poll::Ready(Some(Err(err))) => {
                        progressed = true;
                        st.req_body = None;
                        body_errors.push((stream_id, err));
                        break;
                    }
                }
            }
        }

        // Immediately RST_STREAM(CANCEL) any stream whose request body errored (e.g., MessageLimit).
        for (stream_id, err) in body_errors {
            if let Some(mut st) = self.streams.remove(&stream_id) {
                write_rst_stream(&mut self.write_buf, stream_id, ErrorCode::Cancel);
                self.locally_reset.insert(stream_id);
                self.needs_flush = true;
                if let Some(tx) = st.resp_tx.take() {
                    let _ = tx.send(Err(H2ClientError::BodyError(err)));
                } else if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(BodyEvent::Error(err));
                }
            }
        }

        // 2. Round-robin emit outbound DATA / trailing HEADERS / empty DATA(END_STREAM).
        let mut completed_streams: Vec<u32> = Vec::new();
        while self.write_buf.len().saturating_sub(self.write_pos) < WRITE_HIGH_WATER {
            let mut wrote_in_round = false;

            // Gather candidate stream IDs in round-robin order without allocation when empty.
            if self.streams.is_empty() {
                break;
            }
            let ids: Vec<u32> = self
                .streams
                .range((self.rr_cursor.saturating_add(1))..)
                .map(|(&id, _)| id)
                .chain(self.streams.range(..=self.rr_cursor).map(|(&id, _)| id))
                .collect();

            for stream_id in ids {
                if self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_HIGH_WATER {
                    break;
                }
                let Some(st) = self.streams.get_mut(&stream_id) else {
                    continue;
                };
                if st.send_closed {
                    continue;
                }

                if !st.send_buf.is_empty() {
                    let avail = self.conn_send_window.min(st.send_window);
                    if avail <= 0 {
                        continue;
                    }
                    let max_chunk = (self.peer_max_frame_size as usize).max(1);
                    let take = st.send_buf.len().min(avail as usize).min(max_chunk);
                    let chunk = st.send_buf.split_to(take);
                    self.conn_send_window -= take as i64;
                    st.send_window -= take as i64;

                    let is_final =
                        st.send_buf.is_empty() && st.send_eof_pending && st.send_trailers.is_none();
                    write_data_frame(&mut self.write_buf, stream_id, &chunk, is_final);
                    self.needs_flush = true;
                    if is_final {
                        st.send_closed = true;
                        st.send_eof_pending = false;
                        if st.recv_eof {
                            completed_streams.push(stream_id);
                        }
                    }
                    self.rr_cursor = stream_id;
                    wrote_in_round = true;
                    progressed = true;
                } else if let Some(trailers) = st.send_trailers.take() {
                    let sanitized = sanitize_request_headers(&trailers);
                    self.header_scratch.clear();
                    for (name, val) in &sanitized {
                        if crate::headers::is_forbidden_trailer(name) {
                            continue;
                        }
                        self.hpack_encoder
                            .encode_header(name, val, &mut self.header_scratch);
                    }
                    if !self.header_scratch.is_empty() {
                        write_headers_sequence(
                            &mut self.write_buf,
                            stream_id,
                            &self.header_scratch,
                            true,
                            self.peer_max_frame_size,
                        );
                    } else {
                        write_data_frame(&mut self.write_buf, stream_id, &[], true);
                    }
                    self.needs_flush = true;
                    st.send_closed = true;
                    st.send_eof_pending = false;
                    if st.recv_eof {
                        completed_streams.push(stream_id);
                    }
                    self.rr_cursor = stream_id;
                    wrote_in_round = true;
                    progressed = true;
                } else if st.send_eof_pending {
                    write_data_frame(&mut self.write_buf, stream_id, &[], true);
                    self.needs_flush = true;
                    st.send_closed = true;
                    st.send_eof_pending = false;
                    if st.recv_eof {
                        completed_streams.push(stream_id);
                    }
                    self.rr_cursor = stream_id;
                    wrote_in_round = true;
                    progressed = true;
                }
            }

            if !wrote_in_round {
                break;
            }
        }

        for id in completed_streams {
            self.streams.remove(&id);
        }

        progressed
    }

    fn poll_flush_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => {
                    if self.write_pos >= 65_536 && self.write_pos * 2 >= self.write_buf.len() {
                        self.write_buf.drain(..self.write_pos);
                        self.write_pos = 0;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }

        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
            if self.write_buf.capacity() > 256 * 1024 {
                self.write_buf.shrink_to(65_536);
            }
        }

        if self.needs_flush {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                }
            }
        }

        Poll::Ready(Ok(()))
    }

    fn poll_timers(&mut self, cx: &mut Context<'_>) -> Result<bool, ConnFailure> {
        // 1. Keepalive PING + timeout.
        if let Some(interval) = self.config.keepalive_interval.filter(|d| !d.is_zero())
            && let Some(timer) = self.keepalive_timer.as_mut()
        {
            while timer.as_mut().poll(cx).is_ready() {
                if let Some((_, deadline)) = self.pending_keepalive {
                    if Instant::now() >= deadline {
                        return Err(ConnFailure::Timeout);
                    }
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::from_std(deadline));
                } else {
                    let elapsed = self.last_read_activity.elapsed();
                    if elapsed >= interval {
                        let seq = self.ping_seq;
                        self.ping_seq = self.ping_seq.wrapping_add(1);
                        let opaque = seq.to_be_bytes();
                        write_ping(&mut self.write_buf, opaque, false);
                        self.needs_flush = true;
                        let deadline = Instant::now() + self.config.keepalive_timeout;
                        self.pending_keepalive = Some((opaque, deadline));
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                    } else {
                        let next_wake = self.last_read_activity + interval;
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(next_wake));
                    }
                }
            }
        }

        // 2. Pool idle timeout when no streams are active.
        if self.streams.is_empty() && self.pending_streams.is_empty() {
            let now = Instant::now();
            let since = *self.idle_since.get_or_insert(now);
            let idle_timeout = self.config.pool_idle_timeout;
            if !idle_timeout.is_zero() {
                if since.elapsed() >= idle_timeout {
                    return Ok(true);
                }
                if let Some(timer) = self.idle_timer.as_mut() {
                    while timer.as_mut().poll(cx).is_ready() {
                        if since.elapsed() >= idle_timeout {
                            return Ok(true);
                        }
                        let deadline = since + idle_timeout;
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                    }
                }
            }
        } else {
            self.idle_since = None;
        }

        Ok(false)
    }
}

pub(super) enum StreamLookup {
    Active,
    LocallyReset,
    Closed,
}

pub(super) enum ReadOutcome {
    Pending,
    Progressed,
    CleanEof,
}

impl<IO> Future for ConnectionDriver<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();

        for iter in 0..MAX_POLL_ITERS {
            if matches!(this.mode, DriverMode::FlushingShutdown { .. }) {
                match this.poll_flush_writes(cx) {
                    Poll::Ready(Ok(())) => {
                        let _ = Pin::new(&mut this.io).poll_shutdown(cx);
                        return Poll::Ready(());
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {
                        if let DriverMode::FlushingShutdown { deadline } = &mut this.mode
                            && deadline.as_mut().poll(cx).is_ready()
                        {
                            return Poll::Ready(());
                        }
                        return Poll::Pending;
                    }
                }
            }

            let mut progressed = false;

            if this.drain_ctrl(cx) {
                progressed = true;
            }
            if this.poll_cancelled_waiters(cx) {
                progressed = true;
            }
            if this.drain_new_streams(cx) {
                progressed = true;
            }

            match this.poll_reads(cx) {
                Ok(ReadOutcome::Progressed) => {
                    progressed = true;
                }
                Ok(ReadOutcome::Pending) => {}
                Ok(ReadOutcome::CleanEof) => {
                    this.shared.mark_closed(FatalReason::Closed);
                    return Poll::Ready(());
                }
                Err(failure) => {
                    this.enter_failure_shutdown(failure);
                    continue;
                }
            }

            if this.poll_request_bodies_and_write_data(cx) {
                progressed = true;
            }

            // Protect against slow-reading peer causing unbounded control-frame write buildup.
            if this.write_buf.len().saturating_sub(this.write_pos) > MAX_WRITE_BUF_BYTES {
                this.enter_failure_shutdown(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                continue;
            }

            match this.poll_timers(cx) {
                Ok(true) => {
                    // Graceful idle shutdown.
                    this.shared.mark_closed(FatalReason::Closed);
                    write_goaway(&mut this.write_buf, 0, ErrorCode::NoError, &[]);
                    this.needs_flush = true;
                    this.mode = DriverMode::FlushingShutdown {
                        deadline: Box::pin(tokio::time::sleep(SHUTDOWN_FLUSH_TIMEOUT)),
                    };
                    continue;
                }
                Ok(false) => {}
                Err(failure) => {
                    this.enter_failure_shutdown(failure);
                    continue;
                }
            }

            // Flush any pending outbound frames.
            if this.write_pos < this.write_buf.len() || this.needs_flush {
                match this.poll_flush_writes(cx) {
                    Poll::Ready(Ok(())) => {
                        progressed = true;
                    }
                    Poll::Ready(Err(_)) => {
                        this.enter_failure_shutdown(ConnFailure::Closed);
                        continue;
                    }
                    Poll::Pending => {}
                }
            }

            // Clean exit once draining/dropped and all remaining streams + writes finished.
            if this.streams.is_empty()
                && this.pending_streams.is_empty()
                && (this.goaway_received || this.cmd_closed)
                && this.write_pos >= this.write_buf.len()
                && !this.needs_flush
            {
                let reason = if this.goaway_received {
                    FatalReason::GoAway(this.goaway_code)
                } else {
                    FatalReason::Closed
                };
                this.shared.mark_closed(reason);
                return Poll::Ready(());
            }

            if !progressed {
                return Poll::Pending;
            }
            if iter + 1 == MAX_POLL_ITERS {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    }
}
