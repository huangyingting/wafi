//! The connection's state machine: the drivers' shared state, the I/O loop,
//! timers and the graceful drain.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{Request, Response};

use crate::body::Error as BodyError;
use crate::buf::{ConnBuf, PooledBuf};
use crate::priority::Priority;
use crate::proto::h2::frame::{
    self, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ErrorCode, FRAME_HEADER_LEN,
    FrameHeader, MAX_WINDOW_SIZE, Setting,
};
use crate::proto::h2::hpack::{self, HeaderField};

use super::body::{ConnCmd, H2RecvBody, RecvBodyItem};
use super::limits::{ClosedReason, H2FingerprintExtractor, RecentlyClosed, TokenBucket};
use super::{
    DRAIN_PING_OPAQUE, DrainState, GOAWAY_FLUSH_TIMEOUT, H2ServerConfig, H2ServerHooks,
    IDLE_RELEASE_AFTER, NO_DRAIN_DEADLINE, PendingHeaderBlock, StallClock, StreamEvent,
    StreamState, TerminalGoAway, WRITE_BUF_HARD_CAP,
};

// ---------------------------------------------------------------------------
// Core HTTP/2 Connection State Machine
// ---------------------------------------------------------------------------

/// What request bodies send the connection.
pub(super) struct Chans {
    pub(super) cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    cmd_rx: mpsc::UnboundedReceiver<ConnCmd>,
}

impl Chans {
    pub(super) fn new() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        Self { cmd_tx, cmd_rx }
    }

    /// No request body holds a sender, and nothing waits to be read:
    /// dropping the channel loses nothing.
    fn unused(&self) -> bool {
        self.cmd_tx.strong_count() == 1 && self.cmd_rx.is_empty()
    }
}

pub(super) fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the connection shares with its stream drivers (`DriverSlot`). A
/// driver runs only while the connection polls it, so its events are read
/// right after and need no wake-up; a driver woken by what it waits on (the
/// upstream, a request body, its chunk permits) is queued in `ready` and
/// wakes the connection.
#[derive(Default)]
pub(super) struct DriverShared {
    pub(super) events: std::sync::Mutex<Vec<StreamEvent>>,
    pub(super) ready: std::sync::Mutex<Vec<usize>>,
    conn_waker: std::sync::Mutex<Option<Waker>>,
}

impl DriverShared {
    #[inline]
    pub(super) fn send(&self, ev: StreamEvent) {
        lock(&self.events).push(ev);
    }

    /// Queues an event from outside the connection's own poll (the upstream
    /// client's task) and wakes the connection.
    pub(super) fn send_and_wake(&self, ev: StreamEvent) {
        self.send(ev);
        if let Some(w) = lock(&self.conn_waker).as_ref() {
            w.wake_by_ref();
        }
    }

    pub(super) fn register(&self, waker: &Waker) {
        let mut w = lock(&self.conn_waker);
        if !w.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *w = Some(waker.clone());
        }
    }
}

/// The waker of one driver slot.
pub(super) struct DriverWaker {
    pub(super) slot: usize,
    pub(super) queued: std::sync::atomic::AtomicBool,
    pub(super) shared: Arc<DriverShared>,
}

impl std::task::Wake for DriverWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, std::sync::atomic::Ordering::AcqRel) {
            lock(&self.shared.ready).push(self.slot);
            if let Some(w) = lock(&self.shared.conn_waker).as_ref() {
                w.wake_by_ref();
            }
        }
    }
}

/// A stream's handler and response body, driven inside the connection's
/// task (no task, join handle or channel per stream). Slots are reused: the
/// future is set in place in its box.
pub(super) struct DriverSlot<D> {
    pub(super) fut: Pin<Box<Option<D>>>,
    pub(super) stream_id: u32,
    pub(super) wake: Arc<DriverWaker>,
    pub(super) waker: Waker,
}

impl<D> DriverSlot<D> {
    /// Drops the slot's future. A panic in its drop is contained (the slot
    /// holds `None` after it all the same).
    pub(super) fn clear(&mut self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.fut.as_mut().set(None);
        }));
    }
}

/// Makes a stream's driver future (`drive_handler`).
type MakeDriver<F, D> = fn(u32, bool, Request<H2RecvBody>, F, Arc<DriverShared>) -> D;

pub(super) struct Connection<IO, S, F, Fut, B, D>
where
    S: H2ServerHooks,
{
    pub(super) io: IO,
    pub(super) read_buf: ConnBuf,
    pub(super) write_buf: PooledBuf,
    pub(super) write_pos: usize,
    pub(super) needs_flush: bool,
    /// Runs while the socket takes no more of what is to be sent.
    pub(super) socket_stall: Option<StallClock>,
    /// Runs while the connection's send window holds responses back.
    pub(super) window_stall: Option<StallClock>,
    /// When the earliest stall clock is to be judged.
    pub(super) stall_deadline: Option<Instant>,

    pub(super) config: H2ServerConfig,
    pub(super) hooks: S,
    pub(super) handler: F,
    _marker: std::marker::PhantomData<fn() -> (Fut, B)>,

    pub(super) hpack_decoder: hpack::Decoder,
    pub(super) hpack_encoder: hpack::Encoder,
    pub(super) decoded_fields: Vec<HeaderField>,
    pub(super) hpack_encode_buf: Vec<u8>,

    /// True until the mandatory client initial non-ACK `SETTINGS` is received.
    pub(super) awaiting_initial_settings: bool,
    pub(super) initial_settings_deadline: Instant,
    /// True until client acknowledges our server `SETTINGS`.
    pub(super) awaiting_settings_ack: bool,

    pub(super) effective_max_frame_size: u32,
    pub(super) stream_recv_window_target: u32,
    pub(super) conn_recv_window_target: u32,
    pub(super) conn_recv_window: i64,
    pub(super) conn_recv_consumed: u32,
    pub(super) conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,

    pub(super) conn_send_window: i64,
    pub(super) peer_initial_window_size: u32,
    pub(super) peer_max_frame_size: u32,

    pub(super) max_client_stream_id: u32,
    /// Requests accepted, against `max_requests`.
    pub(super) requests: u64,
    /// Streams refused because the server is overloaded.
    pub(super) shed_streams: u32,
    /// When the connection's age cap closes it.
    age_deadline: Option<Instant>,
    pub(super) active_streams: HashMap<u32, StreamState>,
    pub(super) recently_closed: RecentlyClosed,
    pub(super) write_queue: VecDeque<u32>,
    /// Some priority other than the default was signalled: write by it
    /// rather than round-robin.
    pub(super) prioritized: bool,
    /// PRIORITY_UPDATE for streams not yet opened (bounded).
    pub(super) early_priorities: HashMap<u32, Priority>,

    pub(super) pending_headers: Option<PendingHeaderBlock>,
    pub(super) rst_bucket: TokenBucket,
    pub(super) control_bucket: TokenBucket,
    pub(super) fingerprint: H2FingerprintExtractor,

    /// The request bodies' channel to the connection, made for the first
    /// streamed body and dropped once the connection is idle with no sender
    /// left (the channel allocates its first block of 32 messages when made).
    pub(super) chans: Option<Chans>,
    /// The streams' drivers, polled by this task; `free_drivers` are the
    /// empty slots. Given back when idle with every slot empty.
    pub(super) make_driver: MakeDriver<F, D>,
    pub(super) drivers: Vec<DriverSlot<D>>,
    pub(super) free_drivers: Vec<usize>,
    pub(super) driver_shared: Option<Arc<DriverShared>>,
    pub(super) ready_scratch: Vec<usize>,
    pub(super) event_scratch: Vec<StreamEvent>,
    /// When the connection went idle with stream state still held; the
    /// state is released `IDLE_RELEASE_AFTER` later. `None` while streams are
    /// open, and once released until the next stream.
    pub(super) idle_since: Option<Instant>,
    pub(super) idle_released: bool,

    drain_fut: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    pub(super) drain_state: DrainState,

    pub(super) last_read_at: Instant,
    keepalive_seq: u32,
    pub(super) pending_keepalive: Option<([u8; 8], Instant)>,

    pub(super) read_eof: bool,
    pub(super) peer_goaway_received: bool,
    pub(super) terminal_goaway: Option<TerminalGoAway>,
    pub(super) done: bool,
}

impl<IO, S, F, Fut, B, D> Drop for Connection<IO, S, F, Fut, B, D>
where
    S: H2ServerHooks,
{
    fn drop(&mut self) {
        // The drivers (handlers) are dropped with the connection.
        for _ in self.active_streams.drain() {
            self.hooks.on_stream_end();
        }
    }
}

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
    pub(super) fn new(
        io: IO,
        read_buf: ConnBuf,
        config: H2ServerConfig,
        mut drain: watch::Receiver<bool>,
        hooks: S,
        handler: F,
        make_driver: MakeDriver<F, D>,
    ) -> Self {
        let now = Instant::now();
        let effective_max_frame_size = config.effective_max_frame_size();
        let stream_recv_window_target = config.effective_initial_window_size();
        let conn_recv_window_target = config.effective_conn_window_size();

        // Allow RFC default 4096 until client ACKs our SETTINGS if config < 4096.
        let initial_decoder_limit = config
            .header_table_size
            .max(hpack::DEFAULT_HEADER_TABLE_SIZE);

        let already_draining = *drain.borrow();
        let drain_fut = if already_draining {
            None
        } else {
            Some(
                Box::pin(async move { drain.wait_for(|v| *v).await.is_ok() })
                    as Pin<Box<dyn Future<Output = bool> + Send>>,
            )
        };

        let mut conn = Self {
            io,
            read_buf,
            // Taken with the server's preface: nothing is held for a
            // client that sends no preface.
            write_buf: PooledBuf::unallocated(),
            write_pos: 0,
            needs_flush: false,
            socket_stall: None,
            window_stall: None,
            stall_deadline: None,

            config,
            hooks,
            handler,
            _marker: std::marker::PhantomData,

            hpack_decoder: hpack::Decoder::with_max_size(initial_decoder_limit),
            hpack_encoder: hpack::Encoder::with_max_size(hpack::DEFAULT_HEADER_TABLE_SIZE),
            decoded_fields: Vec::new(),
            hpack_encode_buf: Vec::new(),

            awaiting_initial_settings: true,
            initial_settings_deadline: now + config.header_read_timeout,
            awaiting_settings_ack: true,

            effective_max_frame_size,
            stream_recv_window_target,
            conn_recv_window_target,
            conn_recv_window: conn_recv_window_target as i64,
            conn_recv_consumed: 0,
            conn_queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),

            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,

            max_client_stream_id: 0,
            requests: 0,
            shed_streams: 0,
            age_deadline: (!config.max_age.is_zero()).then(|| now + config.max_age),
            active_streams: HashMap::new(),
            recently_closed: RecentlyClosed::new(),
            write_queue: VecDeque::new(),
            prioritized: false,
            early_priorities: HashMap::new(),

            pending_headers: None,
            rst_bucket: TokenBucket::new(config.max_rst_burst, config.max_rst_per_sec),
            control_bucket: TokenBucket::new(config.max_control_burst, config.max_control_per_sec),
            fingerprint: H2FingerprintExtractor::default(),

            chans: None,
            make_driver,
            drivers: Vec::new(),
            free_drivers: Vec::new(),
            driver_shared: None,
            ready_scratch: Vec::new(),
            event_scratch: Vec::new(),
            idle_since: None,
            idle_released: false,

            drain_fut,
            drain_state: DrainState::None,

            last_read_at: now,
            keepalive_seq: 0,
            pending_keepalive: None,

            read_eof: false,
            peer_goaway_received: false,
            terminal_goaway: None,
            done: false,
        };

        if already_draining {
            conn.start_drain_phase1(config.drain_grace);
        }
        conn
    }

    pub(super) fn enqueue_server_preface(&mut self) {
        self.write_buf.ensure_large();
        let header_table_size = self.config.header_table_size.min(u32::MAX as usize) as u32;
        let max_header_list_size = self.config.max_header_list_size.min(u32::MAX as usize) as u32;
        let settings = [
            Setting::HeaderTableSize(header_table_size),
            Setting::EnablePush(false),
            Setting::MaxConcurrentStreams(self.config.max_concurrent_streams),
            Setting::InitialWindowSize(self.stream_recv_window_target),
            Setting::MaxFrameSize(self.effective_max_frame_size),
            Setting::MaxHeaderListSize(max_header_list_size),
        ];
        frame::write_settings(&mut self.write_buf, &settings);

        if self.conn_recv_window_target > DEFAULT_INITIAL_WINDOW_SIZE {
            let inc = self.conn_recv_window_target - DEFAULT_INITIAL_WINDOW_SIZE;
            frame::write_window_update(&mut self.write_buf, 0, inc);
        }
    }

    /// Once idle for `IDLE_RELEASE_AFTER` (no stream open, nothing to send),
    /// give back what only open streams use: the stream map and queues,
    /// header-block scratch, and the streams' channels once nothing holds a
    /// sender. They are made again for the next stream. The HPACK tables keep
    /// their entries (RFC 7541).
    fn release_idle_state(&mut self) {
        if self.chans.as_ref().is_some_and(Chans::unused) {
            self.chans = None;
        }
        if self.free_drivers.len() == self.drivers.len() {
            self.drivers = Vec::new();
            self.free_drivers = Vec::new();
            self.driver_shared = None;
            self.ready_scratch = Vec::new();
            self.event_scratch = Vec::new();
        }
        self.active_streams.shrink_to(0);
        self.write_queue.shrink_to(0);
        if self.pending_headers.is_none() {
            self.decoded_fields.clear();
            self.decoded_fields.shrink_to(0);
        }
        self.hpack_encode_buf.clear();
        self.hpack_encode_buf.shrink_to(0);
    }

    pub(super) async fn run(&mut self) -> io::Result<()> {
        let mut timer = Box::pin(tokio::time::sleep(Duration::from_secs(3600)));
        let mut armed_deadline: Option<Instant> = None;

        std::future::poll_fn(|cx| {
            // Every frame is written while the connection is polled: between
            // polls, with nothing left to send and no stream open, the write
            // buffer goes back to the thread's pool, so an idle connection
            // holds none (a busy one keeps it warm).
            self.write_buf.ensure_large();
            let polled = self.poll_loop(cx, &mut timer, &mut armed_deadline);
            if polled.is_pending() && self.write_buf.is_empty() && self.active_streams.is_empty() {
                self.write_buf.release();
            }
            polled
        })
        .await
    }

    fn poll_loop(
        &mut self,
        cx: &mut Context<'_>,
        timer: &mut Pin<Box<tokio::time::Sleep>>,
        armed_deadline: &mut Option<Instant>,
    ) -> Poll<io::Result<()>> {
        // Bound consecutive iterations per poll so a single chatty H2 peer
        // cannot starve other connections sharing a single-threaded worker.
        const MAX_POLL_ITERS: usize = 32;
        let mut iters = 0usize;
        loop {
            let mut progressed = false;

            // 1. Check graceful drain trigger.
            if let Some(fut) = &mut self.drain_fut
                && let Poll::Ready(should_drain) = fut.as_mut().poll(cx)
            {
                self.drain_fut = None;
                if should_drain {
                    self.start_drain_phase1(self.config.drain_grace);
                    progressed = true;
                }
            }

            // 2. Drain window-release / dropped-body commands from H2RecvBody.
            while let Some(chans) = &mut self.chans
                && let Poll::Ready(Some(cmd)) = chans.cmd_rx.poll_recv(cx)
            {
                self.handle_conn_cmd(cmd);
                progressed = true;
            }

            // 3. Process already-buffered incoming frames BEFORE reading more.
            if self.process_buffered_frames() {
                progressed = true;
            }
            if self.terminal_goaway.is_some() || self.done {
                return Poll::Ready(Ok(()));
            }

            // 4. Read more bytes from socket if we haven't hit EOF and write_buf
            //    isn't past our hard memory cap.
            if !self.read_eof && self.pending_write_bytes() < WRITE_BUF_HARD_CAP {
                let min_spare = self.desired_read_spare();
                // An idle connection gives its read buffer back while it
                // waits; one serving streams keeps it (it reads again soon).
                let read = if self.active_streams.is_empty() {
                    self.read_buf
                        .poll_read_more_lazy(cx, &mut self.io, min_spare)
                } else {
                    self.read_buf.poll_read_more(cx, &mut self.io, min_spare)
                };
                match read {
                    Poll::Ready(Ok(0)) => {
                        self.read_eof = true;
                        self.on_read_eof();
                        progressed = true;
                    }
                    Poll::Ready(Ok(_)) => {
                        self.last_read_at = Instant::now();
                        // Must keep looping until poll_read_more returns Pending
                        // (registering the read waker) or hits EOF/cap.
                        progressed = true;
                        let _ = self.process_buffered_frames();
                        if self.terminal_goaway.is_some() || self.done {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }

            // 5. Poll the stream drivers that are ready and take their
            //    response events.
            if self.driver_shared.is_some() && self.poll_drivers(cx) {
                progressed = true;
            }

            // 6. Frame queued stream responses into write_buf.
            if self.flush_stream_writes() {
                progressed = true;
            }

            // 7. Drive non-blocking socket writes & flush.
            match self.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(wrote_any)) => {
                    if wrote_any {
                        progressed = true;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }

            // 8. Check clean termination conditions.
            if self.should_exit_cleanly() {
                self.done = true;
                return Poll::Ready(Ok(()));
            }

            // 9. Handle timers (initial settings, continuation timeout, drain,
            //    keepalive, idle release).
            if self.idle_since.is_none()
                && !self.idle_released
                && self.active_streams.is_empty()
                && self.pending_headers.is_none()
                && self.write_buf.is_empty()
            {
                self.idle_since = Some(Instant::now());
            }
            if let Some(deadline) = self.next_deadline() {
                let now = Instant::now();
                if now >= deadline {
                    self.handle_expired_timers(now);
                    if self.terminal_goaway.is_some() || self.done {
                        return Poll::Ready(Ok(()));
                    }
                    progressed = true;
                } else {
                    if *armed_deadline != Some(deadline) {
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                        *armed_deadline = Some(deadline);
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        *armed_deadline = None;
                        self.handle_expired_timers(Instant::now().max(deadline));
                        if self.terminal_goaway.is_some() || self.done {
                            return Poll::Ready(Ok(()));
                        }
                        progressed = true;
                    }
                }
            }

            if !progressed {
                return Poll::Pending;
            }
            iters += 1;
            if iters >= MAX_POLL_ITERS {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }

    pub(super) async fn finish_shutdown(&mut self, run_res: io::Result<()>) -> io::Result<()> {
        self.write_buf.ensure_large();
        // Abort active handlers before flushing terminal GOAWAY.
        if self.terminal_goaway.is_some() || run_res.is_err() {
            self.abort_all_active_streams();
        }

        if let Some(goaway) = self.terminal_goaway.take() {
            frame::write_goaway(
                &mut self.write_buf,
                goaway.last_stream_id,
                goaway.error_code,
                goaway.debug_data,
            );
            let flush_fut = async {
                if self.write_pos < self.write_buf.len() {
                    self.io.write_all(&self.write_buf[self.write_pos..]).await?;
                    self.write_buf.clear();
                    self.write_pos = 0;
                }
                self.io.flush().await
            };
            let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, flush_fut).await;
            self.shutdown_io().await;
            return Ok(());
        }

        match run_res {
            Ok(()) => {
                if self.write_pos < self.write_buf.len() {
                    let _ = tokio::time::timeout(
                        GOAWAY_FLUSH_TIMEOUT,
                        self.io.write_all(&self.write_buf[self.write_pos..]),
                    )
                    .await;
                    self.write_buf.clear();
                    self.write_pos = 0;
                }
                let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, self.io.flush()).await;
                self.shutdown_io().await;
                Ok(())
            }
            Err(e) => {
                self.shutdown_io().await;
                Err(e)
            }
        }
    }

    /// Shuts the transport down, not waiting on a peer that reads nothing
    /// (TLS writes its close there).
    async fn shutdown_io(&mut self) {
        let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, self.io.shutdown()).await;
    }

    fn desired_read_spare(&self) -> usize {
        let filled = self.read_buf.filled();
        if let Some(hdr) = FrameHeader::parse_slice(filled) {
            let need = FRAME_HEADER_LEN.saturating_add(hdr.length as usize);
            let cap = FRAME_HEADER_LEN.saturating_add(self.effective_max_frame_size as usize);
            if need <= cap && need > filled.len() {
                return (need - filled.len()).max(4096);
            }
        }
        16 * 1024
    }

    #[inline]
    pub(super) fn pending_write_bytes(&self) -> usize {
        self.write_buf.len().saturating_sub(self.write_pos)
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut wrote_any = false;
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes to HTTP/2 transport",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                    self.needs_flush = true;
                    wrote_any = true;
                    if let Some(clock) = &mut self.socket_stall {
                        clock.sent += n as u64;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.hold_socket_stall();
                    return if wrote_any {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }

        if self.write_pos > 0 {
            self.write_buf.clear();
            self.write_pos = 0;
        }

        if self.needs_flush {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    self.socket_stall = None;
                    return Poll::Ready(Ok(true));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.hold_socket_stall();
                    return if wrote_any {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }

        Poll::Ready(Ok(wrote_any))
    }

    fn hold_socket_stall(&mut self) {
        StallClock::hold(
            &mut self.socket_stall,
            &mut self.stall_deadline,
            &self.config,
        );
    }

    fn should_exit_cleanly(&self) -> bool {
        if self.write_pos < self.write_buf.len() || self.needs_flush {
            return false;
        }
        if !self.active_streams.is_empty() {
            return false;
        }
        if self.read_eof {
            return true;
        }
        if matches!(self.drain_state, DrainState::Phase2 { .. }) {
            return true;
        }
        if self.peer_goaway_received {
            return true;
        }
        false
    }

    fn on_read_eof(&mut self) {
        // Incomplete header block on EOF is discarded.
        self.pending_headers = None;
        // Signal UnexpectedEof to any streams still awaiting request body, and
        // abort any streams permanently starved of peer send window (since no
        // further WINDOW_UPDATE or SETTINGS can ever arrive after EOF).
        let mut to_close_clean = Vec::new();
        let mut to_abort_starved = Vec::new();
        for (&sid, st) in &mut self.active_streams {
            if !st.remote_end_stream {
                st.remote_end_stream = true;
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client closed connection before request body completed",
                    ))));
                }
                if st.local_end_stream {
                    to_close_clean.push(sid);
                    continue;
                }
            }
            if !st.local_end_stream
                && !st.pending_data.is_empty()
                && (self.conn_send_window <= 0 || st.send_window <= 0)
            {
                to_abort_starved.push(sid);
            }
        }
        for sid in to_close_clean {
            self.close_stream(sid, ClosedReason::RemoteEnded, false);
        }
        for sid in to_abort_starved {
            self.close_stream(sid, ClosedReason::ClientReset, true);
        }
    }

    // -----------------------------------------------------------------------
    // Timers: Preface Settings, CONTINUATION Timeout, Drain, Keepalive
    // -----------------------------------------------------------------------

    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };

        if self.awaiting_initial_settings && !self.read_eof {
            consider(self.initial_settings_deadline);
        }
        if let Some(pending) = &self.pending_headers {
            consider(pending.started_at + self.config.header_read_timeout);
        }
        match self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 {
                phase2_deadline,
                final_deadline,
            } => {
                consider(phase2_deadline);
                consider(final_deadline);
            }
            DrainState::Phase2 { final_deadline, .. } => {
                consider(final_deadline);
            }
        }
        if !self.read_eof {
            if let Some((_, dl)) = self.pending_keepalive {
                consider(dl);
            } else if let Some(interval) = self.config.keepalive_interval {
                consider(self.last_read_at + interval);
            }
        }
        if let Some(since) = self.idle_since {
            consider(since + IDLE_RELEASE_AFTER);
        }
        if let Some(deadline) = self.stall_deadline {
            consider(deadline);
        }
        if let Some(deadline) = self.age_deadline {
            consider(deadline);
        }
        earliest
    }

    fn handle_expired_timers(&mut self, now: Instant) {
        if let Some(since) = self.idle_since
            && now >= since + IDLE_RELEASE_AFTER
        {
            self.idle_since = None;
            if self.active_streams.is_empty() && self.pending_headers.is_none() {
                self.release_idle_state();
                self.idle_released = true;
            }
        }

        if self.awaiting_initial_settings && !self.read_eof && now >= self.initial_settings_deadline
        {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"initial settings timeout");
            return;
        }

        if let Some(pending) = &self.pending_headers
            && now >= pending.started_at + self.config.header_read_timeout
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"header block timeout");
            return;
        }

        if self.age_deadline.is_some_and(|deadline| now >= deadline) {
            self.close_for_cap();
        }

        match self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 {
                phase2_deadline,
                final_deadline,
            } => {
                if now >= final_deadline {
                    self.abort_all_active_streams();
                    self.done = true;
                    return;
                }
                if now >= phase2_deadline {
                    self.advance_drain_phase2(final_deadline);
                }
            }
            DrainState::Phase2 { final_deadline, .. } => {
                if now >= final_deadline {
                    self.abort_all_active_streams();
                    self.done = true;
                    return;
                }
            }
        }

        if self.stall_deadline.is_some_and(|deadline| now >= deadline) {
            self.judge_stalls(now);
            if self.terminal_goaway.is_some() || self.done {
                return;
            }
        }

        if !self.read_eof {
            if let Some((_, dl)) = self.pending_keepalive {
                if now >= dl {
                    self.set_terminal_goaway(ErrorCode::NoError, b"keepalive timeout");
                }
            } else if let Some(interval) = self.config.keepalive_interval
                && now >= self.last_read_at + interval
            {
                self.keepalive_seq = self.keepalive_seq.wrapping_add(1);
                let seq = self.keepalive_seq.to_be_bytes();
                let opaque = [b'W', b'K', b'A', b'L', seq[0], seq[1], seq[2], seq[3]];
                frame::write_ping(&mut self.write_buf, opaque, false);
                self.pending_keepalive = Some((opaque, now + self.config.keepalive_timeout));
            }
        }
    }

    /// A graceful GOAWAY for a connection cap: no new streams, those in
    /// flight run to their end.
    pub(super) fn close_for_cap(&mut self) {
        self.age_deadline = None;
        self.start_drain_phase1(NO_DRAIN_DEADLINE);
    }

    fn start_drain_phase1(&mut self, grace: Duration) {
        let now = Instant::now();
        match &mut self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 { final_deadline, .. }
            | DrainState::Phase2 { final_deadline, .. } => {
                // The process draining tightens a cap's open-ended drain.
                *final_deadline = (*final_deadline).min(now + grace);
                return;
            }
        }
        let phase2_wait = (grace / 4).min(Duration::from_secs(1));
        let phase2_deadline = now + phase2_wait;
        let final_deadline = now + grace;

        frame::write_goaway(
            &mut self.write_buf,
            MAX_WINDOW_SIZE,
            ErrorCode::NoError,
            b"",
        );
        frame::write_ping(&mut self.write_buf, DRAIN_PING_OPAQUE, false);

        self.drain_state = DrainState::Phase1 {
            phase2_deadline,
            final_deadline,
        };
    }

    pub(super) fn advance_drain_phase2(&mut self, final_deadline: Instant) {
        if !matches!(self.drain_state, DrainState::Phase1 { .. }) {
            return;
        }
        let last_stream_id = self.max_client_stream_id;
        frame::write_goaway(&mut self.write_buf, last_stream_id, ErrorCode::NoError, b"");
        self.drain_state = DrainState::Phase2 {
            last_stream_id,
            final_deadline,
        };
    }
}
