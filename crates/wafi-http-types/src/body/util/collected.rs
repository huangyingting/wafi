//! A whole body, gathered by `BodyExt::collect`.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::HeaderMap;
use crate::body::{Body, Frame};
use bytes::{Buf, Bytes};

use crate::body::util::buf_list::BufList;

/// The data and trailers of a body that has ended. It is a body itself,
/// which gives its data back frame by frame, then the trailers.
#[derive(Debug)]
pub struct Collected<B> {
    bufs: BufList<B>,
    trailers: Option<HeaderMap>,
}

impl<B> Default for Collected<B> {
    fn default() -> Self {
        Collected {
            bufs: BufList::default(),
            trailers: None,
        }
    }
}

impl<B> Unpin for Collected<B> {}

impl<B: Buf> Collected<B> {
    /// The trailers, if the body had any.
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    /// All the data as one `Buf`, without copying.
    pub fn aggregate(self) -> impl Buf {
        self.bufs
    }

    /// All the data in one `Bytes` (no copy when it came in one buffer).
    pub fn to_bytes(mut self) -> Bytes {
        let len = self.bufs.remaining();
        self.bufs.copy_to_bytes(len)
    }

    /// Adds a frame: data is queued (empty chunks dropped), trailers are
    /// merged into those already seen.
    pub(crate) fn push_frame(&mut self, frame: Frame<B>) {
        match frame.into_data() {
            Ok(data) => {
                if data.has_remaining() {
                    self.bufs.push(data);
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    match &mut self.trailers {
                        Some(seen) => seen.extend(trailers),
                        None => self.trailers = Some(trailers),
                    }
                }
            }
        }
    }
}

impl<B: Buf> Body for Collected<B> {
    type Data = B;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B>, Infallible>>> {
        if let Some(data) = self.bufs.pop() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(self.trailers.take().map(|t| Ok(Frame::trailers(t))))
    }
}
