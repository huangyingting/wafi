//! Boxed bodies: one type for any body with given data and error types.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{Body, Frame, SizeHint};
use bytes::Buf;

use crate::body::util::BodyExt as _;

/// Any `Send + Sync` body, boxed.
pub struct BoxBody<D, E> {
    inner: Pin<Box<dyn Body<Data = D, Error = E> + Send + Sync + 'static>>,
}

/// Any `Send` body, boxed.
pub struct UnsyncBoxBody<D, E> {
    inner: Pin<Box<dyn Body<Data = D, Error = E> + Send + 'static>>,
}

impl<D, E> BoxBody<D, E> {
    /// `body`, boxed.
    pub fn new<B>(body: B) -> Self
    where
        B: Body<Data = D, Error = E> + Send + Sync + 'static,
        D: Buf,
    {
        BoxBody {
            inner: Box::pin(body),
        }
    }
}

impl<D, E> UnsyncBoxBody<D, E> {
    /// `body`, boxed.
    pub fn new<B>(body: B) -> Self
    where
        B: Body<Data = D, Error = E> + Send + 'static,
        D: Buf,
    {
        UnsyncBoxBody {
            inner: Box::pin(body),
        }
    }
}

impl<D, E> fmt::Debug for BoxBody<D, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxBody").finish()
    }
}

impl<D, E> fmt::Debug for UnsyncBoxBody<D, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnsyncBoxBody").finish()
    }
}

impl<D: Buf, E> Body for BoxBody<D, E> {
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, E>>> {
        self.inner.as_mut().poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<D: Buf, E> Body for UnsyncBoxBody<D, E> {
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, E>>> {
        self.inner.as_mut().poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<D: Buf + 'static, E> Default for BoxBody<D, E> {
    fn default() -> Self {
        BoxBody::new(crate::body::util::Empty::new().map_err(|never| match never {}))
    }
}

impl<D: Buf + 'static, E> Default for UnsyncBoxBody<D, E> {
    fn default() -> Self {
        UnsyncBoxBody::new(crate::body::util::Empty::new().map_err(|never| match never {}))
    }
}
