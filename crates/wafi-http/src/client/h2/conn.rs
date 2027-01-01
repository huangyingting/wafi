//! The multiplexed connection handle ([`H2Connection`]) streams are opened on.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use wafi_http_types::body::Body as HttpBody;
use wafi_http_types::{Method, Request, Response};

use crate::body::Body;

use super::body::H2ClientBody;
use super::driver::ConnectionDriver;
use super::target::{
    RequestTarget, extract_conn_request_target, parse_content_length, sanitize_request_headers,
};
use super::{ConnShared, H2ClientConfig, H2ClientError, MAX_CLIENT_STREAM_ID, StreamPermit};

// ---------------------------------------------------------------------------
// Low-Level Multiplexed Connection Handle (`H2Connection`)
// ---------------------------------------------------------------------------

pub(super) struct NewStreamCmd {
    pub(super) method: String,
    pub(super) scheme: String,
    pub(super) authority: String,
    pub(super) path: String,
    pub(super) headers: Vec<(Bytes, Bytes)>,
    pub(super) req_body: Option<Body>,
    pub(super) is_head: bool,
    pub(super) resp_tx: oneshot::Sender<Result<Response<H2ClientBody>, H2ClientError>>,
    pub(super) _permit: StreamPermit,
}

/// Handle to a single live multiplexed HTTP/2 connection.
///
/// Cloning is cheap (`Arc`-backed) and multiple callers can send concurrent
/// requests over the same underlying connection.
#[derive(Clone)]
pub struct H2Connection {
    cmd_tx: mpsc::UnboundedSender<NewStreamCmd>,
    pub(super) shared: Arc<ConnShared>,
    default_https: bool,
}

/// Creates a multiplexed HTTP/2 client connection over any `AsyncRead + AsyncWrite`
/// transport (useful for deterministic testing with `tokio::io::duplex` or custom
/// transports).
pub fn connect_io<IO>(io: IO, config: H2ClientConfig) -> H2Connection
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    H2Connection::spawn(io, config, false)
}

impl H2Connection {
    /// Creates a multiplexed HTTP/2 client connection over an arbitrary transport.
    pub fn connect_io<IO>(io: IO, config: H2ClientConfig) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::spawn(io, config, false)
    }

    pub(super) fn spawn<IO>(io: IO, config: H2ClientConfig, default_https: bool) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(ConnShared::new());
        let driver = ConnectionDriver::new(io, config, cmd_rx, ctrl_tx, ctrl_rx, shared.clone());
        tokio::spawn(driver);
        Self {
            cmd_tx,
            shared,
            default_https,
        }
    }

    /// Returns `true` if the connection has permanently closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns `true` if the connection can still accept new streams.
    #[inline]
    pub fn is_usable(&self) -> bool {
        !self.shared.closed.load(Ordering::Acquire)
            && !self.shared.draining.load(Ordering::Acquire)
            && self.shared.next_stream_id.load(Ordering::Acquire) < MAX_CLIENT_STREAM_ID
    }

    /// Returns the number of currently active or reserved streams on this connection.
    #[inline]
    pub fn active_streams(&self) -> usize {
        self.shared.active_streams.load(Ordering::Acquire)
    }

    /// Attempts to reserve a concurrency slot for pooling without exceeding
    /// the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` or stream ID ceiling.
    pub(super) fn try_reserve_for_pool(&self, idle_timeout: Duration) -> Option<StreamPermit> {
        if !self.is_usable() || self.shared.is_idle_expired(idle_timeout) {
            return None;
        }
        loop {
            let cur = self.shared.active_streams.load(Ordering::Acquire);
            let max = self.shared.max_concurrent_streams.load(Ordering::Acquire) as usize;
            if cur >= max || !self.is_usable() {
                return None;
            }
            if self
                .shared
                .active_streams
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.shared.mark_active();
                return Some(StreamPermit {
                    shared: self.shared.clone(),
                });
            }
        }
    }

    /// Sends an HTTP/2 request over this connection and returns the response once
    /// final response headers arrive.
    pub async fn request<B>(&self, req: Request<B>) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.shared.closed.load(Ordering::Acquire)
            || self.shared.draining.load(Ordering::Acquire)
        {
            return Err(self.shared.fatal_error());
        }
        self.shared.active_streams.fetch_add(1, Ordering::AcqRel);
        self.shared.mark_active();
        let permit = StreamPermit {
            shared: self.shared.clone(),
        };
        let target = extract_conn_request_target(req.uri(), req.headers(), self.default_https)?;
        self.send_with_permit(req, target, permit).await
    }

    pub(super) async fn send_with_permit<B>(
        &self,
        req: Request<B>,
        target: RequestTarget,
        permit: StreamPermit,
    ) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (parts, body) = req.into_parts();
        let is_head = parts.method == Method::HEAD;
        let method = parts.method.as_str().to_string();
        let exact_body_len = if body.is_end_stream() {
            Some(0u64)
        } else {
            body.size_hint().exact()
        };
        let mut headers = sanitize_request_headers(&parts.headers);
        // RFC 9113 §8.1.1: never forward unverified, duplicate, malformed, or
        // mismatched `content-length` headers alongside streamed DATA frames.
        let cl_valid = match exact_body_len {
            None => false,
            Some(expected) => {
                let mut seen_cl = false;
                let mut all_match = true;
                for (name, val) in &headers {
                    if name.as_ref() == b"content-length" {
                        seen_cl = true;
                        if parse_content_length(val) != Some(expected) {
                            all_match = false;
                            break;
                        }
                    }
                }
                !seen_cl || all_match
            }
        };
        if !cl_valid {
            headers.retain(|(name, _)| name.as_ref() != b"content-length");
        }
        let req_body = if body.is_end_stream() {
            None
        } else {
            Some(Body::new(body))
        };

        let (resp_tx, resp_rx) = oneshot::channel();
        let cmd = NewStreamCmd {
            method,
            scheme: target.scheme,
            authority: target.authority,
            path: target.path,
            headers,
            req_body,
            is_head,
            resp_tx,
            _permit: permit,
        };

        if self.cmd_tx.send(cmd).is_err() {
            return Err(self.shared.fatal_error());
        }

        match resp_rx.await {
            Ok(res) => res,
            Err(_) => Err(self.shared.fatal_error()),
        }
    }
}
