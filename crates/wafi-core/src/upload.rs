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
    /// When the client last gave a frame, or its end (microseconds after
    /// `base`; 0: nothing yet).
    gave_us: AtomicU64,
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
            gave_us: AtomicU64::new(0),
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

    // Only the body's reader calls these two; `client_turn` publishes the
    // time that goes with it.
    fn waiting(&self) {
        if !self.client_turn.load(Ordering::Relaxed) {
            self.since_us.store(self.now_us() + 1, Ordering::Relaxed);
            self.client_turn.store(true, Ordering::Release);
        }
    }

    fn gave(&self) {
        let now = self.now_us();
        self.gave_us.store(now, Ordering::Relaxed);
        if self.client_turn.load(Ordering::Relaxed) {
            let since = self.since_us.swap(0, Ordering::Relaxed).saturating_sub(1);
            self.waited_us
                .fetch_add(now.saturating_sub(since), Ordering::Relaxed);
        }
        self.client_turn.store(false, Ordering::Release);
    }

    /// When the client last gave a frame (the start of the upload before it
    /// has).
    pub(crate) fn last_gave(&self) -> Instant {
        self.base + Duration::from_micros(self.gave_us.load(Ordering::Relaxed))
    }

    /// When the side whose turn it is has had its time, and which side: the
    /// client from when it was found with nothing to give, the upstream from
    /// the last piece it was given.
    fn due(&self, upstream: Duration, client: Duration) -> (Instant, Late) {
        let since = if self.client_turn.load(Ordering::Acquire) {
            self.since_us.load(Ordering::Relaxed)
        } else {
            0
        };
        match since {
            0 => (self.last_gave() + upstream, Late::Upstream),
            since => (
                self.base + Duration::from_micros(since - 1) + client,
                Late::Client,
            ),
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
    let due = || {
        let (at, late) = upload.due(upstream, client);
        (deadline.map_or(at, |deadline| at.min(deadline)), late)
    };
    // The body may be read elsewhere (an HTTP/2 connection's task), which
    // wakes nobody here when the turn passes: look again at least this often.
    let step = upstream.min(client);
    let mut answer = std::pin::pin!(answer);
    let mut timer = std::pin::pin!(tokio::time::sleep_until(due().0.min(Instant::now() + step)));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = answer.as_mut().poll(cx) {
            return Poll::Ready(Ok(out));
        }
        loop {
            let (at, late) = due();
            let now = Instant::now();
            if now >= at {
                return Poll::Ready(Err(late));
            }
            let wake = at.min(now + step);
            if wake < timer.deadline() || timer.is_elapsed() {
                timer.as_mut().reset(wake);
            }
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    })
    .await
}
