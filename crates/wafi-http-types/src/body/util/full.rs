//! A body of one data chunk.

use std::borrow::Cow;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{Body, Frame, SizeHint};
use bytes::{Buf, Bytes};

/// A body holding one chunk, given whole on the first poll. An empty chunk
/// makes an empty body (no frame at all).
#[derive(Clone, Copy, Debug)]
pub struct Full<D> {
    data: Option<D>,
}

impl<D: Buf> Full<D> {
    /// A body of `data`.
    pub fn new(data: D) -> Self {
        Full {
            data: data.has_remaining().then_some(data),
        }
    }
}

impl<D> Full<D> {
    /// The chunk, if not yet polled (and not empty).
    pub fn into_inner(self) -> Option<D> {
        self.data
    }
}

impl<D> Unpin for Full<D> {}

impl<D: Buf> Body for Full<D> {
    type Data = D;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, Infallible>>> {
        Poll::Ready(self.data.take().map(|data| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let len = self.data.as_ref().map_or(0, Buf::remaining);
        SizeHint::with_exact(u64::try_from(len).expect("a length fits in u64"))
    }
}

impl<D: Buf> Default for Full<D> {
    fn default() -> Self {
        Full { data: None }
    }
}

impl<D: Buf + From<Bytes>> From<Bytes> for Full<D> {
    fn from(bytes: Bytes) -> Self {
        Full::new(D::from(bytes))
    }
}

impl<D: Buf + From<Vec<u8>>> From<Vec<u8>> for Full<D> {
    fn from(vec: Vec<u8>) -> Self {
        Full::new(D::from(vec))
    }
}

impl<D: Buf + From<&'static [u8]>> From<&'static [u8]> for Full<D> {
    fn from(slice: &'static [u8]) -> Self {
        Full::new(D::from(slice))
    }
}

impl<D, B> From<Cow<'static, B>> for Full<D>
where
    D: Buf + From<&'static B> + From<B::Owned>,
    B: ToOwned + ?Sized,
{
    fn from(cow: Cow<'static, B>) -> Self {
        Full::new(match cow {
            Cow::Borrowed(borrowed) => D::from(borrowed),
            Cow::Owned(owned) => D::from(owned),
        })
    }
}

impl<D: Buf + From<String>> From<String> for Full<D> {
    fn from(s: String) -> Self {
        Full::new(D::from(s))
    }
}

impl<D: Buf + From<&'static str>> From<&'static str> for Full<D> {
    fn from(s: &'static str) -> Self {
        Full::new(D::from(s))
    }
}
