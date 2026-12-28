//! `BodyExt::with_trailers`.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use crate::HeaderMap;
use crate::body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

pin_project! {
    /// A body followed by trailers from a future: merged into the body's
    /// own trailers if it has some, sent as the last frame either way.
    pub struct WithTrailers<T, F> {
        #[pin]
        state: State<T, F>,
    }
}

impl<T, F> WithTrailers<T, F> {
    pub(crate) fn new(body: T, trailers: F) -> Self {
        WithTrailers {
            state: State::Body {
                body,
                trailers: Some(trailers),
            },
        }
    }
}

pin_project! {
    #[project = StateProj]
    enum State<T, F> {
        Body {
            #[pin]
            body: T,
            trailers: Option<F>,
        },
        Trailers {
            #[pin]
            trailers: F,
            from_body: Option<HeaderMap>,
        },
        Done,
    }
}

impl<T, F> Body for WithTrailers<T, F>
where
    T: Body,
    F: Future<Output = Option<Result<HeaderMap, T::Error>>>,
{
    type Data = T::Data;
    type Error = T::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<T::Data>, T::Error>>> {
        loop {
            let mut this = self.as_mut().project();
            let next = match this.state.as_mut().project() {
                StateProj::Body { body, trailers } => {
                    let from_body = match ready!(body.poll_frame(cx)?) {
                        // Data passes; the body's trailers wait for ours.
                        Some(frame) => match frame.into_trailers() {
                            Ok(own) => Some(own),
                            Err(frame) => return Poll::Ready(Some(Ok(frame))),
                        },
                        None => None,
                    };
                    State::Trailers {
                        trailers: trailers.take().expect("trailers polled once"),
                        from_body,
                    }
                }
                StateProj::Trailers {
                    trailers,
                    from_body,
                } => {
                    let ours = ready!(trailers.poll(cx)?);
                    let merged = match (from_body.take(), ours) {
                        (None, None) => return Poll::Ready(None),
                        (Some(map), None) | (None, Some(map)) => map,
                        (Some(mut theirs), Some(ours)) => {
                            theirs.extend(ours);
                            theirs
                        }
                    };
                    this.state.set(State::Done);
                    return Poll::Ready(Some(Ok(Frame::trailers(merged))));
                }
                StateProj::Done => return Poll::Ready(None),
            };
            this.state.set(next);
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.state {
            State::Body { body, .. } => body.size_hint(),
            State::Trailers { .. } | State::Done => SizeHint::default(),
        }
    }
}
