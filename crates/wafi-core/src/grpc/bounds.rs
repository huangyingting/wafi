//! How long a gRPC call may take: the route's timeouts and the client's
//! `grpc-timeout`, and the response ended with a status when they run out.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, Sleep};
use wafi_http::Body;
use wafi_http_types::body::{Body as HttpBody, Frame};
use wafi_http_types::{HeaderMap, header};

use crate::upload::UploadState;

/// How long a call may take.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The upstream's time to take each piece of the request and to answer;
    /// time spent waiting on the client is not counted.
    pub first_byte: Duration,
    /// Silence in both directions that ends the call.
    pub idle: Option<Duration>,
    /// When the whole call ends.
    pub deadline: Option<Deadline>,
}

#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    pub at: Instant,
    /// Set by the client's `grpc-timeout`: running out of it says nothing
    /// about the upstream.
    pub client: bool,
}

impl Limits {
    /// A route's limits for a call that started at `start`, shortened by the
    /// request's `grpc-timeout`.
    pub fn new(
        first_byte: Duration,
        idle: Option<Duration>,
        total: Option<Duration>,
        headers: &HeaderMap,
        start: Instant,
    ) -> Self {
        let deadline = |client, wait: Option<Duration>| {
            wait.and_then(|wait| start.checked_add(wait))
                .map(|at| Deadline { at, client })
        };
        Self {
            first_byte,
            idle,
            deadline: [
                deadline(false, total),
                deadline(true, client_timeout(headers)),
            ]
            .into_iter()
            .flatten()
            .min_by_key(|deadline| deadline.at),
        }
    }

    pub fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d.at)
    }

    /// `wait`, no longer than the call has left.
    pub fn bound(&self, wait: Duration) -> Duration {
        self.deadline.map_or(wait, |d| {
            wait.min(d.at.saturating_duration_since(Instant::now()))
        })
    }
}

/// `grpc-timeout` (gRPC over HTTP/2): one to eight digits and a unit. A
/// repeated or malformed one bounds nothing; the route's limits still do.
fn client_timeout(headers: &HeaderMap) -> Option<Duration> {
    let mut values = headers.get_all("grpc-timeout").iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let (&unit, digits) = value.as_bytes().split_last()?;
    if !(1..=8).contains(&digits.len()) {
        return None;
    }
    let n = digits.iter().try_fold(0u64, |n, b| {
        b.is_ascii_digit().then(|| n * 10 + u64::from(b - b'0'))
    })?;
    Some(match unit {
        b'H' => Duration::from_secs(n * 3600),
        b'M' => Duration::from_secs(n * 60),
        b'S' => Duration::from_secs(n),
        b'm' => Duration::from_millis(n),
        b'u' => Duration::from_micros(n),
        b'n' => Duration::from_nanos(n),
        _ => return None,
    })
}

/// The response of a call, ended with `DEADLINE_EXCEEDED` trailers (and the
/// upstream's stream reset) when its deadline passes or nothing has moved
/// either way for the idle time, and with the gateway's status when it
/// refused the request stream under way.
pub(super) struct Bounded {
    /// None once the call is over.
    inner: Option<Body>,
    upload: Arc<UploadState>,
    idle: Option<Duration>,
    deadline: Option<Instant>,
    /// When the upstream last sent something.
    answered: Instant,
    timer: Option<Pin<Box<Sleep>>>,
    /// The status the gateway refused the request stream with, if it did.
    refused: Box<dyn Fn() -> Option<(u32, String)> + Send>,
}

impl Bounded {
    pub(super) fn new(
        inner: Body,
        upload: Arc<UploadState>,
        limits: &Limits,
        refused: Box<dyn Fn() -> Option<(u32, String)> + Send>,
    ) -> Self {
        Self {
            inner: Some(inner),
            upload,
            idle: limits.idle,
            deadline: limits.deadline.map(|d| d.at),
            answered: Instant::now(),
            timer: None,
            refused,
        }
    }

    /// When the call must end if nothing more happens, and why.
    fn due(&self) -> Option<(Instant, &'static str)> {
        let idle = self.idle.and_then(|idle| {
            let moved = self.answered.max(self.upload.last_gave());
            moved
                .checked_add(idle)
                .map(|at| (at, "the stream was idle too long"))
        });
        let deadline = self.deadline.map(|at| (at, "deadline exceeded"));
        [idle, deadline].into_iter().flatten().min_by_key(|d| d.0)
    }

    fn cut(&mut self, status: u32, message: &str) -> Frame<Bytes> {
        // Dropping the upstream's body resets its stream.
        self.inner = None;
        // The trailers of a trailers-only answer are its headers.
        let mut trailers = std::mem::take(super::error(status, message).headers_mut());
        trailers.remove(header::CONTENT_TYPE);
        Frame::trailers(trailers)
    }
}

impl HttpBody for Bounded {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, wafi_http::Error>>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(None);
        };
        // The deadline holds however much the upstream still has to say.
        if !inner.is_end_stream() && this.deadline.is_some_and(|at| Instant::now() >= at) {
            let status = super::code::DEADLINE_EXCEEDED;
            return Poll::Ready(Some(Ok(this.cut(status, "deadline exceeded"))));
        }
        match Pin::new(inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) if !frame.is_trailers() => {
                this.answered = Instant::now();
                Poll::Ready(Some(Ok(frame)))
            }
            // The upstream's stream ends. Where the gateway ended the
            // request's, the call's status is the gateway's.
            Poll::Ready(end) => {
                if let Some((status, message)) = (this.refused)() {
                    return Poll::Ready(Some(Ok(this.cut(status, &message))));
                }
                // Nothing follows trailers or a failure.
                this.inner = None;
                Poll::Ready(end.map(|r| r.map_err(wafi_http::Error::new)))
            }
            Poll::Pending => loop {
                let Some((at, message)) = this.due() else {
                    return Poll::Pending;
                };
                if Instant::now() >= at {
                    let status = super::code::DEADLINE_EXCEEDED;
                    return Poll::Ready(Some(Ok(this.cut(status, message))));
                }
                let timer = this
                    .timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
                if timer.deadline() != at {
                    timer.as_mut().reset(at);
                }
                if timer.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_timeout_is_parsed_strictly() {
        let parse = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append("grpc-timeout", value.parse().unwrap());
            }
            client_timeout(&headers)
        };
        for (value, expected) in [
            ("1H", Duration::from_secs(3600)),
            ("2M", Duration::from_secs(120)),
            ("3S", Duration::from_secs(3)),
            ("4m", Duration::from_millis(4)),
            ("5u", Duration::from_micros(5)),
            ("6n", Duration::from_nanos(6)),
            ("99999999H", Duration::from_secs(99_999_999 * 3600)),
        ] {
            assert_eq!(parse(&[value]), Some(expected), "{value}");
        }
        for value in ["", "S", "1", "1s", "-1S", "1.5S", "123456789S", "1 S"] {
            assert_eq!(parse(&[value]), None, "{value:?}");
        }
        assert_eq!(parse(&["1S", "2S"]), None);
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn the_shorter_of_the_route_s_and_the_client_s_deadline_holds() {
        let start = Instant::now();
        let mut headers = HeaderMap::new();
        headers.insert("grpc-timeout", "5S".parse().unwrap());
        let limits = |total| Limits::new(Duration::from_secs(1), None, total, &headers, start);
        let deadline = limits(Some(Duration::from_secs(9))).deadline.unwrap();
        assert!(deadline.client && deadline.at == start + Duration::from_secs(5));
        let deadline = limits(Some(Duration::from_secs(2))).deadline.unwrap();
        assert!(!deadline.client && deadline.at == start + Duration::from_secs(2));
        assert!(limits(None).deadline.unwrap().client);
        let none = Limits::new(Duration::from_secs(1), None, None, &HeaderMap::new(), start);
        assert!(none.deadline.is_none() && !none.expired());
        assert_eq!(none.bound(Duration::from_secs(7)), Duration::from_secs(7));
    }
}
