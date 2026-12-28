//! `BodyExt::frame`: the next frame as a future.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::Body;

/// The future of `BodyExt::frame`.
#[must_use = "futures don't do anything unless polled"]
#[derive(Debug)]
pub struct Frame<'a, T: ?Sized>(pub(crate) &'a mut T);

impl<T: Body + Unpin + ?Sized> Future for Frame<'_, T> {
    type Output = Option<Result<crate::body::Frame<T::Data>, T::Error>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.0).poll_frame(cx)
    }
}
