//! Clients that hold a response back. While a response waits on its client
//! (the stream's or the connection's flow-control window, or the socket), the
//! client must take `min_send_rate` bytes a second, judged over each
//! `send_timeout`: a zero window, a window opened a byte at a time and a
//! socket left unread all fail it. A response waiting on its handler or
//! upstream (an event stream, say) is never judged.

use std::future::Future;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{Request, Response};

use crate::proto::h2::frame::{self, ErrorCode};

use super::body::H2RecvBody;
use super::conn::Connection;
use super::limits::ClosedReason;
use super::{H2ServerConfig, H2ServerHooks};

/// Since when a client has held something back, and what it took since.
#[derive(Clone, Copy)]
pub(super) struct StallClock {
    since: Instant,
    pub(super) sent: u64,
}

impl StallClock {
    /// Starts `clock` unless it runs, and the connection's deadline with it:
    /// a clock started later expires later, so the earliest stays.
    pub(super) fn hold(
        clock: &mut Option<StallClock>,
        deadline: &mut Option<Instant>,
        config: &H2ServerConfig,
    ) {
        if clock.is_none() {
            let since = Instant::now();
            *clock = Some(StallClock { since, sent: 0 });
            deadline.get_or_insert(since + config.stall_period());
        }
    }

    /// True if its period is over with too little taken while still held
    /// back. A clock no longer held back stops; one that took enough starts
    /// its next period.
    fn stalled(
        clock: &mut Option<StallClock>,
        held: bool,
        now: Instant,
        config: &H2ServerConfig,
    ) -> bool {
        let Some(c) = clock else {
            return false;
        };
        if now < c.since + config.stall_period() {
            return false;
        }
        if !held {
            *clock = None;
            return false;
        }
        if c.sent < config.stall_bytes() {
            return true;
        }
        *c = StallClock {
            since: now,
            sent: 0,
        };
        false
    }
}

impl H2ServerConfig {
    fn stall_period(&self) -> Duration {
        self.send_timeout.max(Duration::from_millis(1))
    }

    /// What a client holding a response back must take in one period.
    fn stall_bytes(&self) -> u64 {
        let millis = self.stall_period().as_millis();
        let bytes = u128::from(self.min_send_rate).saturating_mul(millis) / 1000;
        u64::try_from(bytes).unwrap_or(u64::MAX).max(1)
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
    /// Ends what has been held back too long: the connection when its
    /// socket or window is the cause, else the stream.
    pub(super) fn judge_stalls(&mut self, now: Instant) {
        let unsent = self.write_pos < self.write_buf.len() || self.needs_flush;
        if StallClock::stalled(&mut self.socket_stall, unsent, now, &self.config) {
            // Nothing more can be told to the peer.
            self.hooks.on_send_stall(true);
            self.abort_all_active_streams();
            self.done = true;
            return;
        }
        let window_held = self.conn_send_window <= 0
            && self
                .active_streams
                .values()
                .any(|st| !st.pending_data.is_empty());
        if StallClock::stalled(&mut self.window_stall, window_held, now, &self.config) {
            self.hooks.on_send_stall(true);
            self.set_terminal_goaway(ErrorCode::NoError, b"send timeout");
            return;
        }
        let mut stalled = Vec::new();
        for (&sid, st) in &mut self.active_streams {
            let held = st.send_window <= 0 && !st.pending_data.is_empty();
            if StallClock::stalled(&mut st.stall, held, now, &self.config) {
                stalled.push((sid, st.remote_end_stream));
            }
        }
        for (sid, remote_ended) in stalled {
            self.hooks.on_send_stall(false);
            frame::write_rst_stream(&mut self.write_buf, sid, ErrorCode::Cancel);
            let reason = if remote_ended {
                ClosedReason::ServerReset
            } else {
                ClosedReason::ServerResetReceiving
            };
            self.close_stream(sid, reason, true);
        }
        self.stall_deadline = self
            .active_streams
            .values()
            .filter_map(|st| st.stall)
            .chain(self.socket_stall)
            .chain(self.window_stall)
            .map(|c| c.since + self.config.stall_period())
            .min();
    }
}
