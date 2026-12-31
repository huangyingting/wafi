//! Behaviour of every body and combinator, polled by hand with a no-op
//! waker (each test body is ready at once, or says Pending first).

use std::convert::Infallible;
use std::future::Future;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use futures_core::Stream;
use wafi_http_types::body::util::combinators::{BoxBody, UnsyncBoxBody};
use wafi_http_types::body::util::{
    BodyExt, Collected, Empty, Full, LengthLimitError, Limited, StreamBody,
};
use wafi_http_types::body::{Body, Frame, SizeHint};
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue};

/// Polls `fut` until it is ready (the test bodies never need a real wake).
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("never ready");
}

#[allow(clippy::type_complexity)]
fn poll<B: Body + Unpin>(b: &mut B) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
    Pin::new(b).poll_frame(&mut Context::from_waker(Waker::noop()))
}

fn hint(h: SizeHint) -> (u64, Option<u64>) {
    (h.lower(), h.upper())
}

fn trailers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        map.append(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    map
}

fn pairs(map: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    map.iter()
        .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
        .collect()
}

/// A stream of the given items, saying Pending once before each.
struct Items<T> {
    items: std::collections::VecDeque<T>,
    pending: bool,
}

impl<T> Items<T> {
    fn new(items: Vec<T>) -> Self {
        Items {
            items: items.into(),
            pending: false,
        }
    }
}

impl<T: Unpin> Stream for Items<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        if !self.pending {
            self.pending = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending = false;
        Poll::Ready(self.items.pop_front())
    }
}

type Item = Result<Frame<Bytes>, &'static str>;

fn data(s: &'static str) -> Item {
    Ok(Frame::data(Bytes::from_static(s.as_bytes())))
}

#[test]
fn full() {
    let mut body = Full::new(Bytes::from_static(b"hello"));
    assert!(!body.is_end_stream());
    assert_eq!(hint(body.size_hint()), (5, Some(5)));
    let Poll::Ready(Some(Ok(frame))) = poll(&mut body) else {
        panic!("one frame")
    };
    assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"hello"));
    assert!(body.is_end_stream());
    assert_eq!(hint(body.size_hint()), (0, Some(0)));
    assert!(matches!(poll(&mut body), Poll::Ready(None)));

    let mut empty = Full::new(Bytes::new());
    assert!(empty.is_end_stream());
    assert!(matches!(poll(&mut empty), Poll::Ready(None)));
    assert!(Full::new(Bytes::new()).into_inner().is_none());
    assert_eq!(
        Full::<Bytes>::from("abc").into_inner(),
        Some(Bytes::from_static(b"abc"))
    );
    assert_eq!(
        Full::<Bytes>::from(vec![1u8, 2]).size_hint().exact(),
        Some(2)
    );
    assert_eq!(
        Full::<Bytes>::from(String::from("xy")).size_hint().exact(),
        Some(2)
    );
    assert_eq!(
        Full::<Bytes>::from(std::borrow::Cow::Borrowed(&b"q"[..]))
            .size_hint()
            .exact(),
        Some(1)
    );
    assert!(Full::<Bytes>::default().is_end_stream());
}

#[test]
fn empty() {
    let mut body = Empty::<Bytes>::new();
    assert!(body.is_end_stream());
    assert_eq!(hint(body.size_hint()), (0, Some(0)));
    assert!(matches!(poll(&mut body), Poll::Ready(None)));
    assert_eq!(format!("{body:?}"), "Empty");
}

#[test]
fn limited_passes_up_to_the_limit_exactly() {
    let body = StreamBody::new(Items::new(vec![data("abc"), data("de")]));
    let got = block_on(Limited::new(body, 5).collect()).unwrap();
    assert_eq!(got.to_bytes(), Bytes::from_static(b"abcde"));
}

#[test]
fn limited_refuses_the_frame_that_goes_past() {
    let body = StreamBody::new(Items::new(vec![data("abc"), data("def"), data("g")]));
    let mut body = Limited::new(body, 5);
    let mut seen = Vec::new();
    let err = loop {
        match block_on(body.frame()) {
            Some(Ok(frame)) => seen.push(frame.into_data().unwrap()),
            Some(Err(err)) => break err,
            None => panic!("ended without the error"),
        }
    };
    assert_eq!(seen, [Bytes::from_static(b"abc")]);
    assert!(err.downcast_ref::<LengthLimitError>().is_some());
    assert_eq!(err.to_string(), "length limit exceeded");
    // Nothing left: any further data fails too, an empty chunk passes.
    let next = block_on(body.frame()).unwrap();
    assert!(next.is_err());
}

#[test]
fn limited_lets_trailers_through_and_counts_only_data() {
    let items: Vec<Item> = vec![data("ab"), Ok(Frame::trailers(trailers(&[("x-t", "1")])))];
    let got = block_on(Limited::new(StreamBody::new(Items::new(items)), 2).collect()).unwrap();
    assert_eq!(
        pairs(got.trailers().unwrap()),
        [("x-t".into(), b"1".to_vec())]
    );
    assert_eq!(got.to_bytes(), Bytes::from_static(b"ab"));
}

#[test]
fn limited_passes_inner_errors_boxed() {
    let items: Vec<Item> = vec![Err("boom")];
    let mut body = Limited::new(StreamBody::new(Items::new(items)), 10);
    let err = block_on(body.frame()).unwrap().unwrap_err();
    assert_eq!(err.to_string(), "boom");
}

#[test]
fn limited_size_hint() {
    // Inner exact and larger than the limit: exactly the limit.
    let body = Limited::new(Full::new(Bytes::from_static(b"0123456789")), 4);
    assert_eq!(hint(body.size_hint()), (4, Some(4)));
    // Inner exact and smaller: the inner hint.
    let body = Limited::new(Full::new(Bytes::from_static(b"01")), 4);
    assert_eq!(hint(body.size_hint()), (2, Some(2)));
    // Inner unknown: at most the limit.
    let body = Limited::new(StreamBody::new(Items::<Item>::new(vec![])), 7);
    assert_eq!(hint(body.size_hint()), (0, Some(7)));
    assert!(!body.is_end_stream());
    assert!(Limited::new(Empty::<Bytes>::new(), 3).is_end_stream());
}

#[test]
fn collect_with_trailers_and_empty_chunks() {
    let items: Vec<Item> = vec![
        data("he"),
        data(""),
        data("llo"),
        Ok(Frame::trailers(trailers(&[("x-a", "1")]))),
        Ok(Frame::trailers(trailers(&[("x-b", "2")]))),
    ];
    let got: Collected<Bytes> = block_on(StreamBody::new(Items::new(items)).collect()).unwrap();
    assert_eq!(
        pairs(got.trailers().unwrap()),
        [("x-a".into(), b"1".to_vec()), ("x-b".into(), b"2".to_vec())]
    );
    // A collected body gives its chunks back, then the trailers.
    let mut again = got;
    let mut chunks = Vec::new();
    let mut trailer_frames = 0;
    while let Poll::Ready(Some(Ok(frame))) = poll(&mut again) {
        match frame.into_data() {
            Ok(d) => chunks.push(d),
            Err(f) => {
                assert!(f.is_trailers());
                trailer_frames += 1;
            }
        }
    }
    assert_eq!(
        chunks,
        [Bytes::from_static(b"he"), Bytes::from_static(b"llo")]
    );
    assert_eq!(trailer_frames, 1);
}

#[test]
fn collect_aggregate_and_to_bytes() {
    let items: Vec<Item> = vec![data("a"), data("bc")];
    let got = block_on(StreamBody::new(Items::new(items)).collect()).unwrap();
    let mut agg = got.aggregate();
    assert_eq!(agg.remaining(), 3);
    assert_eq!(agg.copy_to_bytes(3), Bytes::from_static(b"abc"));
    let none = block_on(Empty::<Bytes>::new().collect()).unwrap();
    assert!(none.trailers().is_none());
    assert_eq!(none.to_bytes(), Bytes::new());
}

#[test]
fn stream_body_passes_errors_and_collect_stops_at_them() {
    let items: Vec<Item> = vec![data("a"), Err("bad"), data("b")];
    let mut body = StreamBody::new(Items::new(items));
    assert!(block_on(body.frame()).unwrap().is_ok());
    assert_eq!(block_on(body.frame()).unwrap().unwrap_err(), "bad");
    assert!(block_on(body.frame()).unwrap().is_ok());
    assert!(block_on(body.frame()).is_none());
    let items: Vec<Item> = vec![data("a"), Err("bad")];
    assert_eq!(
        block_on(StreamBody::new(Items::new(items)).collect()).unwrap_err(),
        "bad"
    );
}

#[test]
fn data_stream_skips_trailers() {
    let items: Vec<Item> = vec![
        data("a"),
        Ok(Frame::trailers(trailers(&[("x", "y")]))),
        data("b"),
    ];
    let mut stream = StreamBody::new(Items::new(items)).into_data_stream();
    let mut got = Vec::new();
    while let Some(item) = block_on(std::future::poll_fn(|cx| {
        Pin::new(&mut stream).poll_next(cx)
    })) {
        got.push(item.unwrap());
    }
    assert_eq!(got, [Bytes::from_static(b"a"), Bytes::from_static(b"b")]);
}

#[test]
fn frames_stream() {
    let items: Vec<Item> = vec![data("a"), Ok(Frame::trailers(HeaderMap::new()))];
    let mut stream = StreamBody::new(Items::new(items)).into_stream();
    let mut kinds = Vec::new();
    while let Some(item) = block_on(std::future::poll_fn(|cx| {
        Pin::new(&mut stream).poll_next(cx)
    })) {
        kinds.push(item.unwrap().is_data());
    }
    assert_eq!(kinds, [true, false]);
}

#[test]
fn map_err_map_frame_and_inspect() {
    let items: Vec<Item> = vec![data("ab"), Err("e")];
    let mut seen_frames = 0;
    let mut seen_errors = Vec::new();
    let mut out = Vec::new();
    {
        let body = StreamBody::new(Items::new(items))
            .inspect_frame(|_| seen_frames += 1)
            .inspect_err(|e| seen_errors.push(*e))
            .map_frame(|f| f.map_data(|d| Bytes::from(d.to_ascii_uppercase())))
            .map_err(|e| format!("mapped {e}"));
        let mut body = pin!(body);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            match body.as_mut().poll_frame(&mut cx) {
                Poll::Pending => continue,
                Poll::Ready(None) => break,
                Poll::Ready(Some(r)) => out.push(r.map(|f| f.into_data().unwrap())),
            }
        }
    }
    assert_eq!(
        out,
        [Ok(Bytes::from_static(b"AB")), Err("mapped e".to_string())]
    );
    assert_eq!((seen_frames, seen_errors), (1, vec!["e"]));
}

#[test]
fn combinators_forward_hints() {
    let body = Full::new(Bytes::from_static(b"abc")).map_err(|n: Infallible| match n {});
    assert_eq!(hint(body.size_hint()), (3, Some(3)));
    assert!(!body.is_end_stream());
    let body = Full::new(Bytes::from_static(b"abc")).inspect_err(|_| {});
    assert_eq!(hint(body.size_hint()), (3, Some(3)));
    // map_frame has no hint of its own (it may change the data).
    let body = Full::new(Bytes::from_static(b"abc")).map_frame(|f| f);
    assert_eq!(hint(body.size_hint()), (0, None));
    assert!(Empty::<Bytes>::new().map_frame(|f| f).is_end_stream());
}

#[test]
fn boxed_bodies() {
    let mut b: BoxBody<Bytes, Infallible> = Full::new(Bytes::from_static(b"x")).boxed();
    assert_eq!(b.size_hint().exact(), Some(1));
    assert!(matches!(poll(&mut b), Poll::Ready(Some(Ok(_)))));
    assert!(b.is_end_stream());
    let mut u: UnsyncBoxBody<Bytes, Infallible> =
        Full::new(Bytes::from_static(b"y")).boxed_unsync();
    assert!(matches!(poll(&mut u), Poll::Ready(Some(Ok(_)))));
    let mut d = BoxBody::<Bytes, std::io::Error>::default();
    assert!(d.is_end_stream());
    assert!(matches!(poll(&mut d), Poll::Ready(None)));
    assert_eq!(format!("{d:?}"), "BoxBody");
    assert!(UnsyncBoxBody::<Bytes, Infallible>::default().is_end_stream());
}

#[test]
fn fuse_stops_after_the_end_and_after_an_error() {
    let mut f = Full::new(Bytes::from_static(b"a")).fuse();
    assert!(!f.is_end_stream());
    assert_eq!(f.size_hint().exact(), Some(1));
    assert!(matches!(poll(&mut f), Poll::Ready(Some(Ok(_)))));
    assert!(f.is_end_stream());
    assert_eq!(f.size_hint().exact(), Some(0));
    assert!(matches!(poll(&mut f), Poll::Ready(None)));
    assert!(Empty::<Bytes>::new().fuse().is_end_stream());

    let items: Vec<Item> = vec![Err("x"), data("never")];
    let mut f = StreamBody::new(Items::new(items)).fuse();
    assert!(matches!(poll(&mut f), Poll::Pending));
    assert!(!f.is_end_stream());
    assert!(matches!(poll(&mut f), Poll::Ready(Some(Err("x")))));
    assert!(f.is_end_stream());
    assert!(matches!(poll(&mut f), Poll::Ready(None)));
}

#[test]
fn with_trailers() {
    // A body without trailers gets ours.
    let body = Full::new(Bytes::from_static(b"a"))
        .map_err(|n: Infallible| -> &'static str { match n {} })
        .with_trailers(async { Some(Ok(trailers(&[("x-ours", "1")]))) });
    let got = block_on(body.collect()).unwrap();
    assert_eq!(
        pairs(got.trailers().unwrap()),
        [("x-ours".into(), b"1".to_vec())]
    );
    assert_eq!(got.to_bytes(), Bytes::from_static(b"a"));

    // A body with trailers: merged, ours last.
    let items: Vec<Item> = vec![
        data("b"),
        Ok(Frame::trailers(trailers(&[("x-theirs", "2")]))),
    ];
    let body = StreamBody::new(Items::new(items))
        .with_trailers(async { Some(Ok(trailers(&[("x-ours", "1")]))) });
    let got = block_on(body.collect()).unwrap();
    assert_eq!(
        pairs(got.trailers().unwrap()),
        [
            ("x-theirs".into(), b"2".to_vec()),
            ("x-ours".into(), b"1".to_vec())
        ]
    );

    // No trailers on either side: the body just ends.
    let mut body = pin!(
        Empty::<Bytes>::new()
            .map_err(|n: Infallible| -> &'static str { match n {} })
            .with_trailers(async { None })
    );
    assert_eq!(hint(body.size_hint()), (0, Some(0)));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        body.as_mut().poll_frame(&mut cx),
        Poll::Ready(None)
    ));
    assert_eq!(hint(body.size_hint()), (0, None));

    // The trailers future failing fails the body.
    let body = Empty::<Bytes>::new()
        .map_err(|n: Infallible| -> &'static str { match n {} })
        .with_trailers(async { Some(Err("no trailers")) });
    assert_eq!(block_on(body.collect()).unwrap_err(), "no trailers");
}

#[test]
fn frame_future_on_references() {
    let mut body = Full::new(Bytes::from_static(b"z"));
    let r = &mut body;
    assert!(block_on(r.frame()).unwrap().is_ok());
    assert!(block_on(body.frame()).is_none());
}
