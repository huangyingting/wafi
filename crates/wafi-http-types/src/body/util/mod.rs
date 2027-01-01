//! Helpers around the body trait ([`crate::body::Body`]): ready-made bodies
//! ([`Full`], [`Empty`], [`StreamBody`], [`Limited`]), the [`BodyExt`]
//! combinators, and [`Collected`] for reading a body whole.
//!
//! It replaced the `http-body-util` crate (0.1), tied to the `http` crate's
//! `HeaderMap` through `http-body`'s frames (issue #136); first as the crate
//! `wafi-http-body-util`, now a module of the message model. The API is the
//! original's and the behaviour the same, checked against it in
//! `tests/it/body_differential.rs`. Left out: the `channel` feature's
//! `Channel` and the `Either` body, which nothing in WaFi uses.

mod buf_list;
mod collected;
pub mod combinators;
mod empty;
mod full;
mod limited;
mod stream;

use std::future::Future;

use crate::HeaderMap;
use crate::body::Body;

pub use crate::body::util::collected::Collected;
pub use crate::body::util::empty::Empty;
pub use crate::body::util::full::Full;
pub use crate::body::util::limited::{LengthLimitError, Limited};
pub use crate::body::util::stream::{BodyDataStream, BodyStream, StreamBody};

use crate::body::util::combinators::{BoxBody, MapErr, MapFrame, UnsyncBoxBody};

/// Combinators of every [`Body`].
pub trait BodyExt: Body {
    /// The next frame, as a future.
    fn frame(&mut self) -> combinators::Frame<'_, Self>
    where
        Self: Unpin,
    {
        combinators::Frame(self)
    }

    /// Each frame mapped by `f`.
    fn map_frame<F, B>(self, f: F) -> MapFrame<Self, F>
    where
        Self: Sized,
        F: FnMut(crate::body::Frame<Self::Data>) -> crate::body::Frame<B>,
        B: bytes::Buf,
    {
        MapFrame::new(self, f)
    }

    /// Each frame shown to `f` as it passes.
    fn inspect_frame<F>(self, f: F) -> combinators::InspectFrame<Self, F>
    where
        Self: Sized,
        F: FnMut(&crate::body::Frame<Self::Data>),
    {
        combinators::InspectFrame::new(self, f)
    }

    /// Errors mapped by `f`.
    fn map_err<F, E>(self, f: F) -> MapErr<Self, F>
    where
        Self: Sized,
        F: FnMut(Self::Error) -> E,
    {
        MapErr::new(self, f)
    }

    /// Errors shown to `f` as they pass.
    fn inspect_err<F>(self, f: F) -> combinators::InspectErr<Self, F>
    where
        Self: Sized,
        F: FnMut(&Self::Error),
    {
        combinators::InspectErr::new(self, f)
    }

    /// The body boxed (`Send + Sync`).
    fn boxed(self) -> BoxBody<Self::Data, Self::Error>
    where
        Self: Sized + Send + Sync + 'static,
    {
        BoxBody::new(self)
    }

    /// The body boxed (`Send` only).
    fn boxed_unsync(self) -> UnsyncBoxBody<Self::Data, Self::Error>
    where
        Self: Sized + Send + 'static,
    {
        UnsyncBoxBody::new(self)
    }

    /// The whole body: its data and trailers.
    fn collect(self) -> combinators::Collect<Self>
    where
        Self: Sized,
    {
        combinators::Collect {
            body: self,
            collected: Some(Collected::default()),
        }
    }

    /// The body followed by the trailers `trailers` resolves to.
    fn with_trailers<F>(self, trailers: F) -> combinators::WithTrailers<Self, F>
    where
        Self: Sized,
        F: Future<Output = Option<Result<HeaderMap, Self::Error>>>,
    {
        combinators::WithTrailers::new(self, trailers)
    }

    /// The body as a stream of frames.
    fn into_stream(self) -> BodyStream<Self>
    where
        Self: Sized,
    {
        BodyStream::new(self)
    }

    /// The body as a stream of data chunks.
    fn into_data_stream(self) -> BodyDataStream<Self>
    where
        Self: Sized,
    {
        BodyDataStream::new(self)
    }

    /// The body, fused: over for good once it ends or fails.
    fn fuse(self) -> combinators::Fuse<Self>
    where
        Self: Sized,
    {
        combinators::Fuse::new(self)
    }
}

impl<T: ?Sized + Body> BodyExt for T {}
