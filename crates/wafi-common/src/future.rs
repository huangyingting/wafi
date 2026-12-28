//! Futures and streams: what the gateway needs of them, written here.
//!
//! - [`BoxFuture`], a boxed `Send` future;
//! - [`join_all`], every future of a set run to its end, their outputs in
//!   order;
//! - [`stream`]: streams of an iterator ([`stream::iter`]), of one future
//!   ([`stream::once`]), of a state and an async step
//!   ([`stream::unfold`]), and of a poll function ([`stream::poll_fn`]);
//! - [`StreamExt`]: the next item of a stream (`next().await`), its
//!   items mapped, and one stream after another;
//! - [`AtomicWaker`], a waker one task registers and any thread wakes.
//!
//! The [`Stream`] trait is `futures-core`'s, which the HTTP bodies take.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

pub use futures_core::Stream;

/// A boxed future that can move between threads.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Every future in `futures` run (together) to its end: their outputs, in
/// the order given.
pub fn join_all<I>(futures: I) -> JoinAll<I::Item>
where
    I: IntoIterator,
    I::Item: Future,
{
    JoinAll {
        slots: futures
            .into_iter()
            .map(|f| Slot::Pending(Box::pin(f)))
            .collect(),
    }
}

/// The future [`join_all`] returns.
#[must_use = "futures do nothing unless polled"]
pub struct JoinAll<F: Future> {
    slots: Vec<Slot<F>>,
}

enum Slot<F: Future> {
    Pending(Pin<Box<F>>),
    Done(Option<F::Output>),
}

// The futures are boxed (pinned where they are); nothing else is pinned.
impl<F: Future> Unpin for JoinAll<F> {}

impl<F: Future> Future for JoinAll<F> {
    type Output = Vec<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut all_done = true;
        for slot in &mut this.slots {
            if let Slot::Pending(f) = slot {
                match f.as_mut().poll(cx) {
                    Poll::Ready(output) => *slot = Slot::Done(Some(output)),
                    Poll::Pending => all_done = false,
                }
            }
        }
        if !all_done {
            return Poll::Pending;
        }
        Poll::Ready(
            this.slots
                .iter_mut()
                .map(|slot| match slot {
                    Slot::Done(output) => output.take().expect("polled after completion"),
                    Slot::Pending(_) => unreachable!("every future is done"),
                })
                .collect(),
        )
    }
}

/// What streams can do: their next item, their items mapped.
pub trait StreamExt: Stream {
    /// The next item (`None` at the end).
    fn next(&mut self) -> Next<'_, Self>
    where
        Self: Unpin,
    {
        Next(self)
    }

    /// This stream's items, then `next`'s.
    fn chain<B: Stream<Item = Self::Item>>(self, next: B) -> stream::Chain<Self, B>
    where
        Self: Sized,
    {
        stream::Chain {
            first: Some(Box::pin(self)),
            second: Box::pin(next),
        }
    }

    /// The items, each through `f`.
    fn map<T, F: FnMut(Self::Item) -> T>(self, f: F) -> stream::Map<Self, F>
    where
        Self: Sized,
    {
        stream::Map {
            stream: Box::pin(self),
            f,
        }
    }
}

impl<S: Stream + ?Sized> StreamExt for S {}

/// The future [`StreamExt::next`] returns.
#[must_use = "futures do nothing unless polled"]
pub struct Next<'a, S: ?Sized>(&'a mut S);

impl<S: Stream + Unpin + ?Sized> Future for Next<'_, S> {
    type Output = Option<S::Item>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.0).poll_next(cx)
    }
}

/// Streams made of iterators, futures and functions.
pub mod stream {
    use super::*;

    /// The items of `items`, each ready at once.
    pub fn iter<I: IntoIterator>(items: I) -> Iter<I::IntoIter> {
        Iter(items.into_iter())
    }

    /// The stream [`iter`] returns.
    #[must_use = "streams do nothing unless polled"]
    pub struct Iter<I>(I);

    // Nothing is pinned: the iterator is only called.
    impl<I> Unpin for Iter<I> {}

    impl<I: Iterator> Stream for Iter<I> {
        type Item = I::Item;

        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<I::Item>> {
            Poll::Ready(self.get_mut().0.next())
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }

    /// One item: `future`'s output.
    pub fn once<F: Future>(future: F) -> Once<F> {
        Once(Some(Box::pin(future)))
    }

    /// The stream [`once`] returns.
    #[must_use = "streams do nothing unless polled"]
    pub struct Once<F>(Option<Pin<Box<F>>>);

    impl<F: Future> Stream for Once<F> {
        type Item = F::Output;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<F::Output>> {
            let this = self.get_mut();
            let Some(future) = this.0.as_mut() else {
                return Poll::Ready(None);
            };
            let output = std::task::ready!(future.as_mut().poll(cx));
            this.0 = None;
            Poll::Ready(Some(output))
        }
    }

    /// Items made by `step` from a state: each call takes the state and
    /// gives an item and the next state, or `None` to end.
    pub fn unfold<T, F, Fut, Item>(state: T, step: F) -> Unfold<T, F, Fut>
    where
        F: FnMut(T) -> Fut,
        Fut: Future<Output = Option<(Item, T)>>,
    {
        Unfold {
            state: Some(state),
            step,
            pending: None,
        }
    }

    /// The stream [`unfold`] returns.
    #[must_use = "streams do nothing unless polled"]
    pub struct Unfold<T, F, Fut> {
        state: Option<T>,
        step: F,
        pending: Option<Pin<Box<Fut>>>,
    }

    // The step's future is boxed; the state and the function are moved,
    // never pinned.
    impl<T, F, Fut> Unpin for Unfold<T, F, Fut> {}

    impl<T, F, Fut, Item> Stream for Unfold<T, F, Fut>
    where
        F: FnMut(T) -> Fut,
        Fut: Future<Output = Option<(Item, T)>>,
    {
        type Item = Item;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Item>> {
            let this = self.get_mut();
            if let Some(state) = this.state.take() {
                this.pending = Some(Box::pin((this.step)(state)));
            }
            let Some(pending) = this.pending.as_mut() else {
                return Poll::Ready(None);
            };
            let step = std::task::ready!(pending.as_mut().poll(cx));
            this.pending = None;
            Poll::Ready(step.map(|(item, next)| {
                this.state = Some(next);
                item
            }))
        }
    }

    /// Items from a poll function.
    pub fn poll_fn<T, F>(f: F) -> PollFn<F>
    where
        F: FnMut(&mut Context<'_>) -> Poll<Option<T>>,
    {
        PollFn(f)
    }

    /// The stream [`poll_fn`] returns.
    #[must_use = "streams do nothing unless polled"]
    pub struct PollFn<F>(F);

    impl<F> Unpin for PollFn<F> {}

    impl<T, F> Stream for PollFn<F>
    where
        F: FnMut(&mut Context<'_>) -> Poll<Option<T>>,
    {
        type Item = T;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
            (self.get_mut().0)(cx)
        }
    }

    /// The stream [`StreamExt::chain`] returns.
    #[must_use = "streams do nothing unless polled"]
    pub struct Chain<A, B> {
        pub(super) first: Option<Pin<Box<A>>>,
        pub(super) second: Pin<Box<B>>,
    }

    impl<A, B> Unpin for Chain<A, B> {}

    impl<A: Stream, B: Stream<Item = A::Item>> Stream for Chain<A, B> {
        type Item = A::Item;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<A::Item>> {
            let this = self.get_mut();
            if let Some(first) = this.first.as_mut() {
                match std::task::ready!(first.as_mut().poll_next(cx)) {
                    Some(item) => return Poll::Ready(Some(item)),
                    None => this.first = None,
                }
            }
            this.second.as_mut().poll_next(cx)
        }
    }

    /// The stream [`StreamExt::map`] returns.
    #[must_use = "streams do nothing unless polled"]
    pub struct Map<S, F> {
        pub(super) stream: Pin<Box<S>>,
        pub(super) f: F,
    }

    impl<S, F> Unpin for Map<S, F> {}

    impl<S: Stream, T, F: FnMut(S::Item) -> T> Stream for Map<S, F> {
        type Item = T;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
            let this = self.get_mut();
            this.stream
                .as_mut()
                .poll_next(cx)
                .map(|item| item.map(&mut this.f))
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            self.stream.size_hint()
        }
    }
}

/// A waker one task registers (again on each poll) and any thread wakes:
/// a wake with nothing registered is not lost, the next registration is
/// woken at once.
#[derive(Default)]
pub struct AtomicWaker {
    slot: Mutex<WakerSlot>,
}

#[derive(Default)]
struct WakerSlot {
    waker: Option<Waker>,
    /// Woken while nothing was registered.
    woken: bool,
}

impl AtomicWaker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Wakes `waker` on the next [`wake`](Self::wake) (or now, if one came
    /// since the last registration).
    pub fn register(&self, waker: &Waker) {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if std::mem::take(&mut slot.woken) {
            drop(slot);
            waker.wake_by_ref();
            return;
        }
        match &slot.waker {
            Some(old) if old.will_wake(waker) => {}
            _ => slot.waker = Some(waker.clone()),
        }
    }

    /// Wakes the registered task, if any (it must register again to be
    /// woken again).
    pub fn wake(&self) {
        let waker = {
            let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            let waker = slot.waker.take();
            if waker.is_none() {
                slot.woken = true;
            }
            waker
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A waker counting its wakes.
    fn counting() -> (Waker, Arc<AtomicUsize>) {
        struct Count(Arc<AtomicUsize>);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let n = Arc::new(AtomicUsize::new(0));
        (Waker::from(Arc::new(Count(n.clone()))), n)
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        let (waker, _) = counting();
        let mut cx = Context::from_waker(&waker);
        let mut f = std::pin::pin!(f);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn join_all_keeps_order() {
        let outputs = block_on(join_all((0..5).map(|i| async move {
            // Some wait a round.
            if i % 2 == 0 {
                let mut yielded = false;
                std::future::poll_fn(|cx| {
                    if std::mem::replace(&mut yielded, true) {
                        Poll::Ready(())
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
            }
            i * 10
        })));
        assert_eq!(outputs, [0, 10, 20, 30, 40]);
        assert!(block_on(join_all(Vec::<std::future::Ready<u8>>::new())).is_empty());
    }

    #[test]
    fn streams_give_their_items() {
        let collect = |mut s: Pin<Box<dyn Stream<Item = u32>>>| {
            block_on(async move {
                let mut out = Vec::new();
                while let Some(x) = s.next().await {
                    out.push(x);
                }
                out
            })
        };
        assert_eq!(collect(Box::pin(stream::iter([1, 2, 3]))), [1, 2, 3]);
        assert_eq!(collect(Box::pin(stream::once(async { 7 }))), [7]);
        assert_eq!(
            collect(Box::pin(stream::unfold(0, |n| async move {
                (n < 3).then_some((n * 2, n + 1))
            }))),
            [0, 2, 4]
        );
        let mut left = 2;
        assert_eq!(
            collect(Box::pin(stream::poll_fn(move |_| {
                left -= 1;
                Poll::Ready((left >= 0).then_some(left as u32))
            }))),
            [1, 0]
        );
        assert_eq!(
            collect(Box::pin(stream::iter([1, 2]).map(|x| x + 1))),
            [2, 3]
        );
    }

    #[test]
    fn a_wake_is_never_lost() {
        let w = AtomicWaker::new();
        let (waker, n) = counting();
        // Woken before anything registered: the registration is woken.
        w.wake();
        w.register(&waker);
        assert_eq!(n.load(Ordering::SeqCst), 1);
        // Registered, then woken once; a second wake has no one to wake but
        // is kept for the next registration.
        w.register(&waker);
        w.wake();
        assert_eq!(n.load(Ordering::SeqCst), 2);
        w.wake();
        w.register(&waker);
        assert_eq!(n.load(Ordering::SeqCst), 3);
        // Across threads.
        let w = Arc::new(w);
        w.register(&waker);
        let t = {
            let w = w.clone();
            std::thread::spawn(move || w.wake())
        };
        t.join().unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 4);
    }
}
