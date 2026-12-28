//! Helpers around WaFi's body trait ([`http_body::Body`]): ready-made bodies
//! ([`Full`], [`Empty`], [`StreamBody`], [`Limited`]), the [`BodyExt`]
//! combinators, and [`Collected`] for reading a body whole.
//!
//! It replaces the `http-body-util` crate (0.1), which is tied to the
//! `http` crate's `HeaderMap` through `http-body`'s frames (issue #136).
//! The API is the original's, so the workspace depends on this crate under
//! the name `http-body-util` and call sites do not change; behaviour is the
//! same, checked against the original in `tests/`. Left out: the
//! `channel` feature's `Channel` and the `Either` body, which nothing in
//! WaFi uses.

mod collected;
pub mod combinators;
mod empty;
mod full;
mod limited;
mod stream;
mod util;

use std::future::Future;

use http::HeaderMap;
use http_body::Body;

pub use crate::collected::Collected;
pub use crate::empty::Empty;
pub use crate::full::Full;
pub use crate::limited::{LengthLimitError, Limited};
pub use crate::stream::{BodyDataStream, BodyStream, StreamBody};

use crate::combinators::{BoxBody, MapErr, MapFrame, UnsyncBoxBody};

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
        F: FnMut(http_body::Frame<Self::Data>) -> http_body::Frame<B>,
        B: bytes::Buf,
    {
        MapFrame::new(self, f)
    }

    /// Each frame shown to `f` as it passes.
    fn inspect_frame<F>(self, f: F) -> combinators::InspectFrame<Self, F>
    where
        Self: Sized,
        F: FnMut(&http_body::Frame<Self::Data>),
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
