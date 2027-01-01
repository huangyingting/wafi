//! The HTTP body trait of WaFi: [`Body`], its [`Frame`]s and [`SizeHint`],
//! with the ready-made bodies and combinators in [`util`].
//!
//! It replaced the `http-body` crate (1.x), whose `Frame::trailers` carries
//! the `http` crate's `HeaderMap` (issue #136); first as the crate
//! `wafi-http-body`, now a module of the message model. The API is
//! `http-body`'s and the behaviour the same, checked against the original
//! in `tests/it/body_differential.rs`.

mod frame;
mod size_hint;
pub mod util;

use std::convert::Infallible;
use std::ops::DerefMut;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};

pub use self::frame::Frame;
pub use self::size_hint::SizeHint;

/// A body: a stream of [`Frame`]s (data chunks, then possibly trailers),
/// polled one at a time.
pub trait Body {
    /// The type of the data chunks.
    type Data: Buf;

    /// The error a frame may come with.
    type Error;

    /// The next frame: `Ready(None)` once the body is over.
    #[allow(clippy::type_complexity)]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>>;

    /// Whether the body is known to be over (a `false` proves nothing):
    /// lets a sender end a stream without waiting for one more poll.
    fn is_end_stream(&self) -> bool {
        false
    }

    /// Bounds on the data left.
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

impl<T: Body + Unpin + ?Sized> Body for &mut T {
    type Data = T::Data;
    type Error = T::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut **self).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        (**self).is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        (**self).size_hint()
    }
}

impl<P> Body for Pin<P>
where
    P: DerefMut + Unpin,
    P::Target: Body,
{
    type Data = <P::Target as Body>::Data;
    type Error = <P::Target as Body>::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::get_mut(self).as_mut().poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.as_ref().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.as_ref().size_hint()
    }
}

impl<T: Body + Unpin + ?Sized> Body for Box<T> {
    type Data = T::Data;
    type Error = T::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut **self).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        (**self).is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        (**self).size_hint()
    }
}

impl<B: Body> Body for crate::Request<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // SAFETY: a pin projection to the body field. A pinned request is
        // never moved, and `body_mut` returns the field in place, so the
        // body stays pinned for as long as the request does.
        #[allow(unsafe_code)]
        let body = unsafe { self.map_unchecked_mut(crate::Request::body_mut) };
        body.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body().size_hint()
    }
}

impl<B: Body> Body for crate::Response<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // SAFETY: as for `Request`: the body field projected in place.
        #[allow(unsafe_code)]
        let body = unsafe { self.map_unchecked_mut(crate::Response::body_mut) };
        body.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body().size_hint()
    }
}

/// A string is a body of one data frame (none when empty).
impl Body for String {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.is_empty() {
            return Poll::Ready(None);
        }
        let text = std::mem::take(&mut *self);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(text.into_bytes())))))
    }

    fn is_end_stream(&self) -> bool {
        self.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    #[allow(clippy::type_complexity)]
    fn poll<B: Body + Unpin>(b: &mut B) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        Pin::new(b).poll_frame(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn a_string_is_one_frame() {
        let mut s = String::from("hello");
        assert!(!s.is_end_stream());
        assert_eq!(s.size_hint().exact(), Some(5));
        let Poll::Ready(Some(Ok(frame))) = poll(&mut s) else {
            panic!("a frame")
        };
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"hello"));
        assert!(s.is_end_stream());
        assert_eq!(s.size_hint().exact(), Some(0));
        assert!(matches!(poll(&mut s), Poll::Ready(None)));
        let mut empty = String::new();
        assert!(matches!(poll(&mut empty), Poll::Ready(None)));
    }

    #[test]
    fn references_boxes_and_pins_forward() {
        let mut s = String::from("ab");
        {
            let mut r = &mut s;
            assert_eq!(r.size_hint().exact(), Some(2));
            assert!(matches!(poll(&mut r), Poll::Ready(Some(Ok(_)))));
        }
        assert!(s.is_end_stream());
        let mut b: Box<String> = Box::new("c".into());
        assert!(matches!(poll(&mut b), Poll::Ready(Some(Ok(_)))));
        assert!(b.is_end_stream());
        let mut p = Box::pin(String::from("d"));
        assert_eq!(p.size_hint().exact(), Some(1));
        assert!(matches!(poll(&mut p), Poll::Ready(Some(Ok(_)))));
        assert!(p.is_end_stream());
    }

    #[test]
    fn requests_and_responses_forward_to_their_body() {
        let req = crate::Request::new(String::from("xyz"));
        assert_eq!(req.size_hint().exact(), Some(3));
        let mut req = Box::pin(req);
        assert!(matches!(poll(&mut req), Poll::Ready(Some(Ok(_)))));
        assert!(req.is_end_stream());
        let mut resp = Box::pin(crate::Response::new(String::new()));
        assert!(resp.is_end_stream());
        assert!(matches!(poll(&mut resp), Poll::Ready(None)));
    }

    #[test]
    fn a_body_can_be_a_trait_object() {
        fn takes(_: &dyn Body<Data = Bytes, Error = Infallible>) {}
        takes(&String::new());
    }
}
