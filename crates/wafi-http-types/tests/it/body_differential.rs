//! Differential test: the same frame sequences through these crates and
//! through the originals they replace (`http-body` 1.x, `http-body-util`
//! 0.1), every observable compared: frames, errors, the end, `size_hint`
//! and `is_end_stream` before each poll, collected data and trailers.

use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;

/// One item of a body under test.
#[derive(Clone, Debug)]
enum Spec {
    Data(Vec<u8>),
    Trailers(Vec<(&'static str, &'static str)>),
    Err(String),
}

/// What a caller can see.
#[derive(Debug, PartialEq)]
enum Seen {
    Hint(u64, Option<u64>, bool),
    Data(Vec<u8>),
    Trailers(Vec<(String, Vec<u8>)>),
    Err(String),
    End,
    Collected(Vec<u8>, Option<Vec<(String, Vec<u8>)>>),
}

const NAMES: [&str; 4] = ["x-a", "x-b", "grpc-status", "x-a"];
const VALUES: [&str; 3] = ["0", "one", "2"];

/// A deterministic generator (no dependency).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

fn specs(rng: &mut Lcg) -> Vec<Spec> {
    let len = rng.next(7) as usize;
    (0..len)
        .map(|i| match rng.next(10) {
            0 => Spec::Err(format!("error {i}")),
            1 | 2 => Spec::Trailers(
                (0..1 + rng.next(3))
                    .map(|_| {
                        (
                            NAMES[rng.next(NAMES.len() as u64) as usize],
                            VALUES[rng.next(VALUES.len() as u64) as usize],
                        )
                    })
                    .collect(),
            ),
            _ => Spec::Data(
                (0..rng.next(9))
                    .map(|j| b'a' + (i as u8 + j as u8) % 26)
                    .collect(),
            ),
        })
        .collect()
}

/// A stream ready at once with the given items (shared by both sides:
/// both crates use `futures_core::Stream`).
struct Ready<T>(std::collections::VecDeque<T>);

impl<T: Unpin> futures_core::Stream for Ready<T> {
    type Item = T;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<T>> {
        Poll::Ready(self.0.pop_front())
    }
}

/// The trailers as name/value pairs, sorted by name (keeping each name's
/// values in order) so a map's iteration order does not matter.
fn sorted(mut v: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

macro_rules! side {
    ($name:ident, $http:ident, $body:ident, $util:ident) => {
        mod $name {
            use super::*;
            use $body::{Body, Frame};
            use $util::BodyExt;

            type Item = Result<Frame<Bytes>, String>;

            fn map(pairs: &[(&'static str, &'static str)]) -> $http::HeaderMap {
                let mut m = $http::HeaderMap::new();
                for (k, v) in pairs {
                    m.append(
                        $http::HeaderName::from_static(k),
                        $http::HeaderValue::from_static(v),
                    );
                }
                m
            }

            fn pairs(m: &$http::HeaderMap) -> Vec<(String, Vec<u8>)> {
                sorted(
                    m.iter()
                        .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
                        .collect(),
                )
            }

            fn items(specs: &[Spec]) -> Ready<Item> {
                Ready(
                    specs
                        .iter()
                        .map(|s| match s {
                            Spec::Data(d) => Ok(Frame::data(Bytes::from(d.clone()))),
                            Spec::Trailers(t) => Ok(Frame::trailers(map(t))),
                            Spec::Err(e) => Err(e.clone()),
                        })
                        .collect(),
                )
            }

            /// Every frame of `body`, with the hints before each poll.
            fn drain<B>(body: B, out: &mut Vec<Seen>)
            where
                B: Body<Data = Bytes>,
                B::Error: std::fmt::Display,
            {
                let mut body = pin!(body);
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..64 {
                    let h = body.size_hint();
                    out.push(Seen::Hint(h.lower(), h.upper(), body.is_end_stream()));
                    match body.as_mut().poll_frame(&mut cx) {
                        Poll::Pending => panic!("ready bodies only"),
                        Poll::Ready(None) => {
                            out.push(Seen::End);
                            return;
                        }
                        Poll::Ready(Some(Err(e))) => out.push(Seen::Err(e.to_string())),
                        Poll::Ready(Some(Ok(f))) => match f.into_data() {
                            Ok(d) => out.push(Seen::Data(d.to_vec())),
                            Err(f) => out.push(Seen::Trailers(pairs(&f.into_trailers().unwrap()))),
                        },
                    }
                }
            }

            fn collect<B>(body: B, out: &mut Vec<Seen>)
            where
                B: Body<Data = Bytes>,
                B::Error: std::fmt::Display,
            {
                let mut fut = pin!(body.collect());
                let mut cx = Context::from_waker(Waker::noop());
                match fut.as_mut().poll(&mut cx) {
                    Poll::Pending => panic!("ready bodies only"),
                    Poll::Ready(Err(e)) => out.push(Seen::Err(e.to_string())),
                    Poll::Ready(Ok(c)) => {
                        let t = c.trailers().map(pairs);
                        out.push(Seen::Collected(c.to_bytes().to_vec(), t));
                    }
                }
            }

            pub fn run(
                specs: &[Spec],
                limit: usize,
                extra: &[(&'static str, &'static str)],
            ) -> Vec<Seen> {
                let mut out = Vec::new();
                drain($util::StreamBody::new(items(specs)), &mut out);
                drain(
                    $util::Limited::new($util::StreamBody::new(items(specs)), limit),
                    &mut out,
                );
                collect($util::StreamBody::new(items(specs)), &mut out);
                collect(
                    $util::Limited::new($util::StreamBody::new(items(specs)), limit),
                    &mut out,
                );
                let extra_map = map(extra);
                let trailers = async move { Some(Ok::<_, String>(extra_map)) };
                drain(
                    $util::StreamBody::new(items(specs)).with_trailers(trailers),
                    &mut out,
                );
                drain($util::StreamBody::new(items(specs)).fuse(), &mut out);
                let whole: Vec<u8> = specs
                    .iter()
                    .filter_map(|s| match s {
                        Spec::Data(d) => Some(d.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                drain($util::Full::new(Bytes::from(whole.clone())), &mut out);
                drain(
                    $util::Limited::new($util::Full::new(Bytes::from(whole.clone())), limit),
                    &mut out,
                );
                drain($util::Full::new(Bytes::from(whole)).fuse(), &mut out);
                drain($util::Empty::<Bytes>::new(), &mut out);
                drain(
                    $util::Limited::new($util::Empty::<Bytes>::new(), limit),
                    &mut out,
                );
                drain(String::from_utf8(vec![b'q'; limit % 5]).unwrap(), &mut out);
                out
            }
        }
    };
}

/// Our side under the same three names the originals have.
mod ours_body {
    pub use wafi_http_types::body::*;
}
mod ours_util {
    pub use wafi_http_types::body::util::*;
}

side!(ours, wafi_http_types, ours_body, ours_util);
side!(orig, http_orig, http_body_orig, http_body_util_orig);

#[test]
fn the_same_as_the_originals() {
    let mut rng = Lcg(0x5eed);
    for case in 0..4000 {
        let specs = specs(&mut rng);
        let limit = rng.next(24) as usize;
        let extra: Vec<(&'static str, &'static str)> = (0..rng.next(3))
            .map(|_| {
                (
                    NAMES[rng.next(NAMES.len() as u64) as usize],
                    VALUES[rng.next(VALUES.len() as u64) as usize],
                )
            })
            .collect();
        assert_eq!(
            ours::run(&specs, limit, &extra),
            orig::run(&specs, limit, &extra),
            "case {case}: {specs:?}, limit {limit}, extra {extra:?}"
        );
    }
}

#[test]
fn size_hint_arithmetic_is_the_same() {
    let mut rng = Lcg(7);
    for _ in 0..10_000 {
        let (a, b, c) = (rng.next(1 << 20), rng.next(1 << 20), rng.next(4));
        let mut ours = wafi_http_types::body::SizeHint::new();
        let mut orig = http_body_orig::SizeHint::new();
        if c > 0 {
            ours.set_upper(a + b);
            orig.set_upper(a + b);
        }
        ours.set_lower(a);
        orig.set_lower(a);
        let o2 = wafi_http_types::body::SizeHint::with_exact(b);
        let r2 = http_body_orig::SizeHint::with_exact(b);
        let (o, r) = (ours + o2, orig + r2);
        assert_eq!(
            (o.lower(), o.upper(), o.exact()),
            (r.lower(), r.upper(), r.exact())
        );
    }
}
