//! A body cut off past a number of data bytes.

use std::error::Error;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{Body, Frame, SizeHint};
use bytes::Buf;
use pin_project_lite::pin_project;

pin_project! {
    /// A body that fails with [`LengthLimitError`] once a data frame would
    /// take it past `limit` bytes (that frame is not passed on).
    #[derive(Clone, Copy, Debug)]
    pub struct Limited<B> {
        remaining: usize,
        #[pin]
        inner: B,
    }
}

impl<B> Limited<B> {
    /// `inner`, limited to `limit` bytes of data.
    pub fn new(inner: B, limit: usize) -> Self {
        Limited {
            remaining: limit,
            inner,
        }
    }
}

impl<B> Body for Limited<B>
where
    B: Body,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    type Data = B::Data;
    type Error = Box<dyn Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let frame = match this.inner.poll_frame(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(Some(Ok(frame))) => frame,
        };
        if let Some(data) = frame.data_ref() {
            let len = data.remaining();
            if len > *this.remaining {
                *this.remaining = 0;
                return Poll::Ready(Some(Err(LengthLimitError.into())));
            }
            *this.remaining -= len;
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    /// The inner body's hint, its upper bound capped at what is left (exact
    /// when the inner body has at least that much).
    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        let Ok(left) = u64::try_from(self.remaining) else {
            return hint;
        };
        if hint.lower() >= left {
            hint.set_exact(left);
        } else {
            hint.set_upper(hint.upper().map_or(left, |upper| upper.min(left)));
        }
        hint
    }
}

/// The error of a [`Limited`] body that went past its limit.
#[derive(Debug)]
#[non_exhaustive]
pub struct LengthLimitError;

impl fmt::Display for LengthLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("length limit exceeded")
    }
}

impl Error for LengthLimitError {}
