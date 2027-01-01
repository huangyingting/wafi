//! A request body streamed to an upstream, and the wait for its answer.
//! What the client does (fails, stalls, sends too much, is slow) is not the
//! upstream's failure, and the time spent waiting on the client is not the
//! upstream's time to answer.

use std::error::Error as StdError;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use wafi_http_types::StatusCode;
use wafi_http_types::body::util::LengthLimitError;
use wafi_http_types::body::{Body as HttpBody, Frame, SizeHint};

type BoxError = Box<dyn StdError + Send + Sync>;

/// What the body's reader and the wait for the answer share.
pub(crate) struct UploadState {
    /// The client is to send: it was last asked for more and had none.
    client_turn: AtomicBool,
    /// Frames (and the end) the client has given.
    given: AtomicU64,
    failed: AtomicBool,
    too_large: AtomicBool,
    timed_out: AtomicBool,
    /// Time spent waiting on the client, and since when it is waited on
    /// (microseconds after `base`, plus one; 0: not waiting).
    waited_us: AtomicU64,
    since_us: AtomicU64,
    base: Instant,
}

impl UploadState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            client_turn: AtomicBool::new(false),
            given: AtomicU64::new(0),
            failed: AtomicBool::new(false),
            too_large: AtomicBool::new(false),
            timed_out: AtomicBool::new(false),
            waited_us: AtomicU64::new(0),
            since_us: AtomicU64::new(0),
            base: Instant::now(),
        })
    }

    fn now_us(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_micros()).unwrap_or(u64::MAX - 1)
    }

    fn waiting(&self) {
        if !self.client_turn.swap(true, Ordering::Relaxed) {
            self.since_us.store(self.now_us() + 1, Ordering::Relaxed);
        }
    }

    fn gave(&self) {
        self.given.fetch_add(1, Ordering::Relaxed);
        if self.client_turn.swap(false, Ordering::Relaxed) {
            let since = self.since_us.swap(0, Ordering::Relaxed).saturating_sub(1);
            let waited = self.now_us().saturating_sub(since);
            self.waited_us.fetch_add(waited, Ordering::Relaxed);
        }
    }

    fn failed_with(&self, error: &BoxError) {
        self.failed.store(true, Ordering::Relaxed);
        let mut cause: Option<&(dyn StdError + 'static)> = Some(error.as_ref());
        while let Some(e) = cause {
            if e.is::<LengthLimitError>() {
                self.too_large.store(true, Ordering::Relaxed);
            }
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
            {
                self.timed_out.store(true, Ordering::Relaxed);
            }
            cause = e.source();
        }
    }

    /// Whether the client's body failed.
    pub(crate) fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    /// How long the client has been waited on.
    pub(crate) fn waited(&self) -> Duration {
        let mut us = self.waited_us.load(Ordering::Relaxed);
        let since = self.since_us.load(Ordering::Relaxed);
        if since != 0 {
            us = us.saturating_add(self.now_us().saturating_sub(since - 1));
        }
        Duration::from_micros(us)
    }

    /// The answer to the client of an exchange it ended, and its log outcome;
    /// `None` when the upstream closed on a client that was keeping up.
    pub(crate) fn refusal(&self) -> Option<(StatusCode, &'static str, &'static str)> {
        if self.too_large.load(Ordering::Relaxed) {
            Some((
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
                "rejected:body_too_large",
            ))
        } else if self.timed_out.load(Ordering::Relaxed)
            || (!self.failed() && self.client_turn.load(Ordering::Relaxed))
        {
            Some((
                StatusCode::REQUEST_TIMEOUT,
                "request body was not received in time",
                "rejected:body_timeout",
            ))
        } else if self.failed() {
            Some((
                StatusCode::BAD_REQUEST,
                "failed to read request body",
                "rejected:body_read_error",
            ))
        } else {
            None
        }
    }
}

/// The client's body, telling [`within`] whose turn it is.
pub(crate) struct Upload<B> {
    inner: B,
    state: Arc<UploadState>,
}

impl<B> Upload<B> {
    pub(crate) fn new(inner: B) -> (Self, Arc<UploadState>) {
        let state = UploadState::new();
        (
            Self {
                inner,
                state: state.clone(),
            },
            state,
        )
    }
}

impl<B> HttpBody for Upload<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, wafi_http::Error>>> {
        let next = Pin::new(&mut self.inner).poll_frame(cx);
        match next {
            Poll::Pending => {
                self.state.waiting();
                Poll::Pending
            }
            Poll::Ready(frame) => {
                self.state.gave();
                Poll::Ready(frame.map(|frame| {
                    frame.map_err(|e| {
                        let e = e.into();
                        self.state.failed_with(&e);
                        wafi_http::Error::new(e)
                    })
                }))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Who did not keep up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Late {
    Upstream,
    Client,
}

/// `answer`, which sends `upload` as it goes: the upstream has `upstream` to
/// take each piece and then to answer, the client `client` to give the next,
/// and both together until `deadline`.
pub(crate) async fn within<F: Future>(
    answer: F,
    upload: &UploadState,
    upstream: Duration,
    client: Duration,
    deadline: Option<Instant>,
) -> Result<F::Output, Late> {
    let until = |wait: Duration| {
        let at = Instant::now() + wait;
        deadline.map_or(at, |deadline| at.min(deadline))
    };
    let mut answer = std::pin::pin!(answer);
    let mut timer = std::pin::pin!(tokio::time::sleep_until(until(upstream)));
    let mut seen = (false, 0);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = answer.as_mut().poll(cx) {
            return Poll::Ready(Ok(out));
        }
        let turn = (
            upload.client_turn.load(Ordering::Relaxed),
            upload.given.load(Ordering::Relaxed),
        );
        if turn != seen {
            seen = turn;
            timer
                .as_mut()
                .reset(until(if turn.0 { client } else { upstream }));
        }
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) if turn.0 => Poll::Ready(Err(Late::Client)),
            Poll::Ready(()) => Poll::Ready(Err(Late::Upstream)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}
