//! Per-request memory for analysis data, freed at once and bounded.
//!
//! An inspection allocates many small things per request: decoded values,
//! normalised copies, argument names. With the global allocator that is a
//! call each, and freeing each at the end of the request is another
//! (allocation is 6–10% of a WAF request on the flame graphs,
//! docs/performance/flamegraphs/README.md). Here a request's bytes go into one growing
//! buffer ([`Arena`]), addressed by [`Span`]s (offsets, so growing never
//! invalidates them), and are dropped together by [`Arena::reset`]. Typed
//! values go into a [`TypedArena`], a vector reused the same way. Both count
//! against one [`Budget`]: a request may use so much memory for analysis and
//! no more, and over it is an answer ([`OverBudget`]), not an allocation
//! failure.
//!
//! Arenas are reused across requests through an [`ArenaPool`] per thread,
//! so their capacity survives the request. One that grew past
//! [`ArenaPool::KEEP_BYTES`] is dropped instead of kept, so a single huge
//! request does not pin its memory.
//!
//! No `unsafe`: offsets instead of references cost one bounds check per
//! read, which measured cheaper than the allocations they replace.

use std::cell::RefCell;
use std::fmt;
use std::ops::{Deref, DerefMut};

/// A request's memory bound, shared by its arenas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    limit: usize,
    used: usize,
}

impl Budget {
    /// At most `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    /// Take `bytes` from the budget, or say it would go over.
    pub fn charge(&mut self, bytes: usize) -> Result<(), OverBudget> {
        let after = self.used.saturating_add(bytes);
        if after > self.limit {
            return Err(OverBudget {
                limit: self.limit,
                wanted: after,
            });
        }
        self.used = after;
        Ok(())
    }

    /// Bytes charged so far.
    pub fn used(&self) -> usize {
        self.used
    }

    /// The bound.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Back to nothing used.
    pub fn reset(&mut self) {
        self.used = 0;
    }
}

/// An allocation would take a request past its memory budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverBudget {
    /// The budget's bound.
    pub limit: usize,
    /// What the request would have used with the allocation.
    pub wanted: usize,
}

impl fmt::Display for OverBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "request analysis memory over budget ({} > {} bytes)",
            self.wanted, self.limit
        )
    }
}

impl std::error::Error for OverBudget {}

/// Bytes in an [`Arena`]: where they start and how many.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Span {
    start: u32,
    len: u32,
}

impl Span {
    /// How many bytes.
    pub fn len(self) -> usize {
        self.len as usize
    }

    /// Whether it holds none.
    pub fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// A request's bytes, in one buffer, freed together.
#[derive(Debug)]
pub struct Arena {
    bytes: Vec<u8>,
    budget: Budget,
}

impl Arena {
    /// An empty arena whose request may use `limit` bytes.
    pub fn with_budget(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            budget: Budget::new(limit.min(u32::MAX as usize)),
        }
    }

    /// Copy `data` in.
    pub fn push(&mut self, data: &[u8]) -> Result<Span, OverBudget> {
        self.budget.charge(data.len())?;
        let start = self.bytes.len() as u32;
        self.bytes.extend_from_slice(data);
        Ok(Span {
            start,
            len: data.len() as u32,
        })
    }

    /// Build a value piece by piece (a decoder's output), as one span.
    pub fn writer(&mut self) -> Writer<'_> {
        let start = self.bytes.len();
        Writer { arena: self, start }
    }

    /// The bytes of `span`.
    ///
    /// # Panics
    /// If `span` is not of this arena since its last reset.
    pub fn get(&self, span: Span) -> &[u8] {
        let start = span.start as usize;
        &self.bytes[start..start + span.len as usize]
    }

    /// The request's budget (shared with its typed arenas).
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// The budget, to charge typed arenas against.
    pub fn budget_mut(&mut self) -> &mut Budget {
        &mut self.budget
    }

    /// Bytes held.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether it holds no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Capacity kept for reuse.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Drop every span (they must not be read again) and the budget's use;
    /// keep the capacity.
    pub fn reset(&mut self) {
        self.bytes.clear();
        self.budget.reset();
    }
}

/// Appends to an [`Arena`] as one span; [`Writer::finish`] gives it.
/// Dropped unfinished, what it wrote is discarded.
pub struct Writer<'a> {
    arena: &'a mut Arena,
    start: usize,
}

impl Writer<'_> {
    /// Append `data`.
    pub fn write(&mut self, data: &[u8]) -> Result<(), OverBudget> {
        self.arena.budget.charge(data.len())?;
        self.arena.bytes.extend_from_slice(data);
        Ok(())
    }

    /// Append one byte.
    pub fn push(&mut self, byte: u8) -> Result<(), OverBudget> {
        self.arena.budget.charge(1)?;
        self.arena.bytes.push(byte);
        Ok(())
    }

    /// The bytes written so far.
    pub fn written(&self) -> &[u8] {
        &self.arena.bytes[self.start..]
    }

    /// The span of what was written.
    pub fn finish(self) -> Span {
        let span = Span {
            start: self.start as u32,
            len: (self.arena.bytes.len() - self.start) as u32,
        };
        std::mem::forget(self);
        span
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        let discarded = self.arena.bytes.len() - self.start;
        self.arena.bytes.truncate(self.start);
        self.arena.budget.used -= discarded;
    }
}

/// Values of one type for a request, reused across requests.
#[derive(Debug)]
pub struct TypedArena<T> {
    items: Vec<T>,
}

impl<T> Default for TypedArena<T> {
    fn default() -> Self {
        Self { items: Vec::new() }
    }
}

impl<T> TypedArena<T> {
    /// Store `value`, charged to `budget` at its size; its index.
    pub fn push(&mut self, budget: &mut Budget, value: T) -> Result<usize, OverBudget> {
        budget.charge(std::mem::size_of::<T>().max(1))?;
        self.items.push(value);
        Ok(self.items.len() - 1)
    }

    /// The value at `index`.
    pub fn get(&self, index: usize) -> Option<&T> {
        self.items.get(index)
    }

    /// The value at `index`, to change.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.items.get_mut(index)
    }

    /// Every value, in order.
    pub fn as_slice(&self) -> &[T] {
        &self.items
    }

    /// How many values.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Drop the values, keep the capacity (the budget is reset with the
    /// request's [`Arena`]).
    pub fn reset(&mut self) {
        self.items.clear();
    }
}

/// A request's texts, in one `String`, freed together: an [`Arena`] whose
/// spans read back as `&str` without a UTF-8 check.
#[derive(Debug)]
pub struct TextArena {
    text: String,
    budget: Budget,
}

impl TextArena {
    /// An empty arena whose request may use `limit` bytes.
    pub fn with_budget(limit: usize) -> Self {
        Self {
            text: String::new(),
            budget: Budget::new(limit.min(u32::MAX as usize)),
        }
    }

    /// Copy `text` in.
    pub fn push(&mut self, text: &str) -> Result<Span, OverBudget> {
        self.budget.charge(text.len())?;
        let start = self.text.len() as u32;
        self.text.push_str(text);
        Ok(Span {
            start,
            len: text.len() as u32,
        })
    }

    /// `parts` one after the other, as one span: all of them or, over the
    /// budget, nothing.
    pub fn concat(&mut self, parts: &[&str]) -> Result<Span, OverBudget> {
        let len = parts
            .iter()
            .fold(0usize, |n, part| n.saturating_add(part.len()));
        self.budget.charge(len)?;
        let start = self.text.len() as u32;
        self.text.reserve(len);
        for part in parts {
            self.text.push_str(part);
        }
        Ok(Span {
            start,
            len: len as u32,
        })
    }

    /// Append `other`'s texts, as one copy, and empty it: a span of
    /// `other` is [`Moved::span`] of it here. Over the budget nothing moves
    /// and `other` is left as it was.
    pub fn take_from(&mut self, other: &mut TextArena) -> Result<Moved, OverBudget> {
        self.budget.charge(other.text.len())?;
        let by = self.text.len() as u32;
        self.text.push_str(&other.text);
        other.reset();
        Ok(Moved { by })
    }

    /// The text of `span`.
    ///
    /// # Panics
    /// If `span` is not of this arena since its last reset.
    pub fn get(&self, span: Span) -> &str {
        let start = span.start as usize;
        &self.text[start..start + span.len as usize]
    }

    /// The request's budget.
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Bytes held.
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// Whether it holds no text.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Capacity kept for reuse.
    pub fn capacity(&self) -> usize {
        self.text.capacity()
    }

    /// Drop every span (they must not be read again) and the budget's use;
    /// keep the capacity.
    pub fn reset(&mut self) {
        self.text.clear();
        self.budget.reset();
    }
}

/// Arenas kept per thread for the next request.
pub struct ArenaPool;

thread_local! {
    static FREE: RefCell<Vec<Arena>> = const { RefCell::new(Vec::new()) };
    static FREE_TEXT: RefCell<Vec<TextArena>> = const { RefCell::new(Vec::new()) };
}

impl ArenaPool {
    /// An arena grown past this is not kept for reuse.
    pub const KEEP_BYTES: usize = 1 << 20;
    /// Arenas kept per thread at most.
    pub const KEEP_COUNT: usize = 8;
    /// A [`TextArena`] grown past this is not kept for reuse: a request's
    /// match texts take a few KiB, and a thread's idle pool stays under
    /// half a MiB.
    pub const KEEP_TEXT_BYTES: usize = 64 << 10;

    /// An arena for one request, with a budget of `limit` bytes; back to
    /// this thread's pool when dropped.
    pub fn take(limit: usize) -> PooledArena {
        let mut arena = FREE
            .with(|free| free.borrow_mut().pop())
            .unwrap_or_else(|| Arena::with_budget(limit));
        arena.budget = Budget::new(limit.min(u32::MAX as usize));
        PooledArena(Some(arena))
    }

    /// Arenas waiting on this thread.
    pub fn kept() -> usize {
        FREE.with(|free| free.borrow().len())
    }

    /// A [`TextArena`] for one request, with a budget of `limit` bytes;
    /// back to this thread's pool when dropped.
    pub fn take_text(limit: usize) -> PooledText {
        let mut arena = FREE_TEXT
            .try_with(|free| free.borrow_mut().pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| TextArena::with_budget(limit));
        arena.budget = Budget::new(limit.min(u32::MAX as usize));
        PooledText(Some(arena))
    }

    /// Text arenas waiting on this thread.
    pub fn kept_text() -> usize {
        FREE_TEXT.with(|free| free.borrow().len())
    }
}

/// An [`Arena`] from an [`ArenaPool`]; reset and returned when dropped.
pub struct PooledArena(Option<Arena>);

impl Deref for PooledArena {
    type Target = Arena;
    fn deref(&self) -> &Arena {
        self.0.as_ref().expect("present until dropped")
    }
}

impl DerefMut for PooledArena {
    fn deref_mut(&mut self) -> &mut Arena {
        self.0.as_mut().expect("present until dropped")
    }
}

impl Drop for PooledArena {
    fn drop(&mut self) {
        let Some(mut arena) = self.0.take() else {
            return;
        };
        if arena.capacity() > ArenaPool::KEEP_BYTES {
            return;
        }
        arena.reset();
        FREE.with(|free| {
            let mut free = free.borrow_mut();
            if free.len() < ArenaPool::KEEP_COUNT {
                free.push(arena);
            }
        });
    }
}

/// Where [`TextArena::take_from`] put another arena's texts.
#[derive(Clone, Copy, Debug)]
pub struct Moved {
    by: u32,
}

impl Moved {
    /// A span of the arena taken from, where it is now.
    pub fn span(self, span: Span) -> Span {
        Span {
            start: span.start + self.by,
            len: span.len,
        }
    }
}

/// A [`TextArena`] from an [`ArenaPool`]; reset and returned when dropped.
#[derive(Debug)]
pub struct PooledText(Option<TextArena>);

impl Deref for PooledText {
    type Target = TextArena;
    fn deref(&self) -> &TextArena {
        self.0.as_ref().expect("present until dropped")
    }
}

impl DerefMut for PooledText {
    fn deref_mut(&mut self) -> &mut TextArena {
        self.0.as_mut().expect("present until dropped")
    }
}

impl Drop for PooledText {
    fn drop(&mut self) {
        let Some(mut arena) = self.0.take() else {
            return;
        };
        if arena.capacity() > ArenaPool::KEEP_TEXT_BYTES {
            return;
        }
        arena.reset();
        // A thread being torn down keeps nothing.
        let _ = FREE_TEXT.try_with(|free| {
            let mut free = free.borrow_mut();
            if free.len() < ArenaPool::KEEP_COUNT {
                free.push(arena);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_survive_growth() {
        let mut a = Arena::with_budget(1 << 20);
        let one = a.push(b"union select").unwrap();
        let many: Vec<Span> = (0..1000).map(|i| a.push(&[i as u8; 37]).unwrap()).collect();
        assert_eq!(a.get(one), b"union select");
        assert_eq!(a.get(many[999]), &[(999 % 256) as u8; 37][..]);
        assert_eq!(a.budget().used(), 12 + 37_000);
    }

    #[test]
    fn the_budget_bounds_a_request() {
        let mut a = Arena::with_budget(10);
        assert!(a.push(b"12345").is_ok());
        assert_eq!(
            a.push(b"123456"),
            Err(OverBudget {
                limit: 10,
                wanted: 11
            })
        );
        // Nothing of the refused value was kept.
        assert_eq!(a.len(), 5);
        let mut typed = TypedArena::<u64>::default();
        assert!(
            typed.push(a.budget_mut(), 1).is_err(),
            "8 more bytes: 13 > 10"
        );
        a.reset();
        assert_eq!(a.budget().used(), 0);
        assert!(typed.push(a.budget_mut(), 1).is_ok());
    }

    #[test]
    fn a_writer_builds_one_span_or_nothing() {
        let mut a = Arena::with_budget(100);
        let mut w = a.writer();
        w.write(b"%27").unwrap();
        w.push(b'x').unwrap();
        assert_eq!(w.written(), b"%27x");
        let span = w.finish();
        assert_eq!(a.get(span), b"%27x");
        {
            let mut w = a.writer();
            w.write(b"abandoned").unwrap();
        }
        assert_eq!(a.len(), 4);
        assert_eq!(a.budget().used(), 4);
    }

    #[test]
    fn pooled_arenas_are_reused_and_large_ones_dropped() {
        let before = ArenaPool::kept();
        {
            let mut a = ArenaPool::take(1 << 16);
            a.push(&[1; 1000]).unwrap();
        }
        assert_eq!(ArenaPool::kept(), before + 1);
        {
            let a = ArenaPool::take(1 << 16);
            assert!(a.is_empty(), "reset before reuse");
            assert!(a.capacity() >= 1000, "capacity kept");
            assert_eq!(a.budget().used(), 0);
        }
        let kept = ArenaPool::kept();
        {
            let mut a = ArenaPool::take(4 << 20);
            a.push(&vec![0; 2 << 20]).unwrap();
        }
        // Grown past KEEP_BYTES: the one taken (if any was reused) is gone.
        assert!(ArenaPool::kept() <= kept);
    }

    #[test]
    fn texts_concat_whole_or_not_at_all_and_are_pooled() {
        let mut a = TextArena::with_budget(16);
        let name = a.concat(&["ARGS", ":", "id"]).unwrap();
        let value = a.push("1 or 1=1").unwrap();
        assert_eq!((a.get(name), a.get(value)), ("ARGS:id", "1 or 1=1"));
        // 15 used: one more byte is over, and nothing of it is kept.
        assert_eq!(
            a.concat(&["a", "b"]),
            Err(OverBudget {
                limit: 16,
                wanted: 17
            })
        );
        assert_eq!(a.len(), 15);
        assert_eq!(a.budget().used(), 15);

        let before = ArenaPool::kept_text();
        {
            let mut t = ArenaPool::take_text(1 << 10);
            t.push("x").unwrap();
        }
        assert_eq!(ArenaPool::kept_text(), before + 1);
        let t = ArenaPool::take_text(8);
        assert!(t.is_empty(), "reset before reuse");
        assert_eq!(t.budget().limit(), 8, "the new request's budget");
        drop(t);

        // One grown past KEEP_TEXT_BYTES is freed, not kept.
        let kept = ArenaPool::kept_text();
        {
            let mut t = ArenaPool::take_text(1 << 20);
            t.push(&"x".repeat(ArenaPool::KEEP_TEXT_BYTES + 1)).unwrap();
        }
        assert!(ArenaPool::kept_text() < kept);
    }

    #[test]
    fn texts_taken_from_another_arena_keep_their_spans() {
        let mut a = TextArena::with_budget(12);
        let mut b = TextArena::with_budget(100);
        let first = a.push("ARGS:").unwrap();
        let (x, y) = (b.push("id").unwrap(), b.push("=1").unwrap());
        let moved = a.take_from(&mut b).unwrap();
        assert!(b.is_empty());
        assert_eq!(a.get(first), "ARGS:");
        assert_eq!((a.get(moved.span(x)), a.get(moved.span(y))), ("id", "=1"));
        // 9 of 12 used: four more bytes are over, and stay where they were.
        let z = b.push("long").unwrap();
        assert!(a.take_from(&mut b).is_err());
        assert_eq!((a.len(), b.get(z)), (9, "long"));
    }

    #[test]
    fn many_small_values_stay_linear() {
        // A body of n values costs n pushes, whatever n.
        let mut a = Arena::with_budget(usize::MAX);
        for n in [1_000usize, 100_000] {
            a.reset();
            let t = std::time::Instant::now();
            for i in 0..n {
                a.push(&(i as u32).to_le_bytes()).unwrap();
            }
            assert_eq!(a.len(), 4 * n);
            assert!(t.elapsed() < std::time::Duration::from_secs(2));
        }
    }
}
