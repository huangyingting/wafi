//! `BodyExt::collect`: the whole body.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use crate::body::Body;
use pin_project_lite::pin_project;

use crate::body::util::Collected;

pin_project! {
    /// The future of `BodyExt::collect`.
    pub struct Collect<T>
    where
        T: Body,
        T: ?Sized,
    {
        pub(crate) collected: Option<Collected<T::Data>>,
        #[pin]
        pub(crate) body: T,
    }
}

impl<T: Body + ?Sized> Future for Collect<T> {
    type Output = Result<Collected<T::Data>, T::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        loop {
            match ready!(this.body.as_mut().poll_frame(cx)) {
                Some(frame) => this
                    .collected
                    .as_mut()
                    .expect("polled after complete")
                    .push_frame(frame?),
                None => {
                    return Poll::Ready(Ok(this.collected.take().expect("polled after complete")));
                }
            }
        }
    }
}
