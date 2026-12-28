//! `BodyExt::inspect_frame`.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

pin_project! {
    /// A body that shows its frames to a function as they pass.
    #[derive(Clone, Copy)]
    pub struct InspectFrame<B, F> {
        #[pin]
        inner: B,
        f: F,
    }
}

impl<B, F> InspectFrame<B, F> {
    pub(crate) fn new(inner: B, f: F) -> Self {
        InspectFrame { inner, f }
    }

    /// The inner body.
    pub fn get_ref(&self) -> &B {
        &self.inner
    }

    /// The inner body, mutably.
    pub fn get_mut(&mut self) -> &mut B {
        &mut self.inner
    }

    /// The inner body, pinned.
    pub fn get_pin_mut(self: Pin<&mut Self>) -> Pin<&mut B> {
        self.project().inner
    }

    /// The inner body, unwrapped.
    pub fn into_inner(self) -> B {
        self.inner
    }
}

impl<B, F> Body for InspectFrame<B, F>
where
    B: Body,
    F: FnMut(&Frame<B::Data>),
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Some(Ok(frame))) => {
                (this.f)(&frame);
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

impl<B: fmt::Debug, F> fmt::Debug for InspectFrame<B, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectFrame")
            .field("inner", &self.inner)
            .field("f", &std::any::type_name::<F>())
            .finish()
    }
}
