//! `BodyExt::fuse`: a body that stays over once it is over.

use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{Body, Frame, SizeHint};

/// A body that drops its inner body once that ends (or fails), and from
/// then on reports the end.
#[derive(Debug)]
pub struct Fuse<B> {
    inner: Option<B>,
}

impl<B: Body> Fuse<B> {
    /// `body`, fused (dropped at once if it is already over).
    pub fn new(body: B) -> Self {
        Fuse {
            inner: (!body.is_end_stream()).then_some(body),
        }
    }
}

impl<B: Body + Unpin> Body for Fuse<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let slot = &mut self.get_mut().inner;
        let Some(inner) = slot.as_mut() else {
            return Poll::Ready(None);
        };
        let poll = Pin::new(&mut *inner).poll_frame(cx);
        let over = match &poll {
            Poll::Pending => false,
            Poll::Ready(Some(Ok(_))) => inner.is_end_stream(),
            Poll::Ready(Some(Err(_)) | None) => true,
        };
        if over {
            *slot = None;
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), B::size_hint)
    }
}
