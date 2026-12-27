//! A value that is read often and replaced as a whole (a policy, a key
//! table, TLS clients): readers take the current one and keep using it
//! while a writer puts a new one in place.
//!
//! [`Current`] always holds a value, [`CurrentOption`] may hold none.
//! Reads must not make every core write to one cache line (a lock or a
//! shared reference count would, on every request). So each value carries
//! a generation, bumped by every store, and each thread keeps its own
//! handle to the value it last read (counted by that thread alone, so not
//! atomically) with that generation: a read loads the generation (a
//! shared line, only read) and, while it is unchanged, clones the
//! thread's own handle. The first read after a store takes the lock once
//! to fetch the new value. No lock is held while a value is used, so
//! reads nest; a read stays on its thread ([`Loaded`] is not `Send`:
//! [`Current::load_full`] gives an `Arc` to keep across `.await`).
//!
//! A thread's handle keeps the value it last read alive until it reads
//! again (or exits).

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Handle = Rc<dyn Any>;

thread_local! {
    /// This thread's handles, by cell id: (generation, `Arc<V>`).
    static HANDLES: RefCell<Vec<Option<(u64, Handle)>>> = const { RefCell::new(Vec::new()) };
}

/// A value, its generation, and its id among cells.
struct Cell<V> {
    id: usize,
    generation: AtomicU64,
    /// The value, with the generation it was stored at.
    value: Mutex<(u64, V)>,
}

impl<V: Clone + Send + Sync + 'static> Cell<V> {
    fn new(value: V) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        Cell {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(0),
            value: Mutex::new((0, value)),
        }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, (u64, V)> {
        self.value.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn load(&self) -> Rc<V> {
        let generation = self.generation.load(Ordering::Acquire);
        let cached = HANDLES.try_with(|handles| {
            let handles = handles.borrow();
            match handles.get(self.id) {
                Some(Some((g, handle))) if *g == generation => handle.clone().downcast::<V>().ok(),
                _ => None,
            }
        });
        if let Ok(Some(value)) = cached {
            return value;
        }
        self.refresh()
    }

    /// The current value from the cell, cached for this thread.
    #[cold]
    fn refresh(&self) -> Rc<V> {
        let (generation, value) = {
            let current = self.locked();
            (current.0, Rc::new(current.1.clone()))
        };
        let handle: Handle = value.clone();
        // (No cache while the thread's storage is being torn down.)
        let _ = HANDLES.try_with(|handles| {
            let mut handles = handles.borrow_mut();
            if handles.len() <= self.id {
                handles.resize_with(self.id + 1, || None);
            }
            handles[self.id] = Some((generation, handle));
        });
        value
    }

    fn swap(&self, value: V) -> V {
        let mut current = self.locked();
        let generation = current.0 + 1;
        let old = std::mem::replace(&mut *current, (generation, value));
        // Readers see the new generation only once the value is in.
        self.generation.store(generation, Ordering::Release);
        old.1
    }
}

impl<V> Drop for Cell<V> {
    fn drop(&mut self) {
        // This thread's handle goes now; other threads' on their next
        // read of a cell with the same id (never: ids are not reused) or
        // when they exit.
        let _ = HANDLES.try_with(|handles| {
            if let Some(slot) = handles.borrow_mut().get_mut(self.id) {
                *slot = None;
            }
        });
    }
}

/// A loaded value: derefs to it (a handle of this thread's, so cheap to
/// take and free to keep on this thread).
pub struct Loaded<V>(Rc<V>);

impl<V> std::ops::Deref for Loaded<V> {
    type Target = V;

    fn deref(&self) -> &V {
        &self.0
    }
}

impl<V: std::fmt::Debug> std::fmt::Debug for Loaded<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (*self.0).fmt(f)
    }
}

/// The current `T`.
pub struct Current<T>(Cell<Arc<T>>);

impl<T: Send + Sync + 'static> Current<T> {
    pub fn new(value: Arc<T>) -> Self {
        Current(Cell::new(value))
    }

    pub fn from_pointee(value: T) -> Self {
        Self::new(Arc::new(value))
    }

    /// The current value (derefs to its `Arc`, and through it to `T`).
    pub fn load(&self) -> Loaded<Arc<T>> {
        Loaded(self.0.load())
    }

    /// The current value, as its own `Arc`.
    pub fn load_full(&self) -> Arc<T> {
        (*self.0.load()).clone()
    }

    /// Makes `value` the current one.
    pub fn store(&self, value: Arc<T>) {
        drop(self.0.swap(value));
    }

    /// Makes `value` the current one; the one it replaced.
    pub fn swap(&self, value: Arc<T>) -> Arc<T> {
        self.0.swap(value)
    }
}

impl<T: Default + Send + Sync + 'static> Default for Current<T> {
    fn default() -> Self {
        Self::from_pointee(T::default())
    }
}

impl<T: std::fmt::Debug + Send + Sync + 'static> std::fmt::Debug for Current<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Current").field(&*self.load()).finish()
    }
}

/// The current `T`, if there is one.
pub struct CurrentOption<T>(Cell<Option<Arc<T>>>);

impl<T: Send + Sync + 'static> CurrentOption<T> {
    pub fn new(value: Option<Arc<T>>) -> Self {
        CurrentOption(Cell::new(value))
    }

    pub fn empty() -> Self {
        Self::new(None)
    }

    pub fn from_pointee(value: impl Into<Option<T>>) -> Self {
        Self::new(value.into().map(Arc::new))
    }

    /// The current value, if any (derefs to `Option<Arc<T>>`).
    pub fn load(&self) -> Loaded<Option<Arc<T>>> {
        Loaded(self.0.load())
    }

    /// The current value, if any, as its own `Arc`.
    pub fn load_full(&self) -> Option<Arc<T>> {
        (*self.0.load()).clone()
    }

    /// Makes `value` the current one (or none).
    pub fn store(&self, value: Option<Arc<T>>) {
        drop(self.0.swap(value));
    }

    /// Makes `value` the current one; the one it replaced.
    pub fn swap(&self, value: Option<Arc<T>>) -> Option<Arc<T>> {
        self.0.swap(value)
    }
}

impl<T: Send + Sync + 'static> Default for CurrentOption<T> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T: std::fmt::Debug + Send + Sync + 'static> std::fmt::Debug for CurrentOption<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CurrentOption").field(&*self.load()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_keep_what_they_loaded() {
        let c = Current::from_pointee(1);
        let before = c.load();
        c.store(Arc::new(2));
        // Reads nest, and a held read does not block a store.
        let again = c.load();
        assert_eq!(
            (**before, **again, **c.load(), *c.load_full()),
            (1, 2, 2, 2)
        );
        assert_eq!(*c.swap(Arc::new(3)), 2);
        assert_eq!(**c.load(), 3);

        let o = CurrentOption::<u8>::empty();
        assert!(o.load().is_none());
        o.store(Some(Arc::new(7)));
        assert_eq!(o.load_full().as_deref(), Some(&7));
        assert_eq!(o.load().as_deref(), Some(&7));
        assert_eq!(o.swap(None).as_deref(), Some(&7));
        assert!(o.load().is_none());
    }

    #[test]
    fn cells_do_not_mix() {
        let a = Current::from_pointee("a");
        let b = Current::from_pointee(2u32);
        for _ in 0..3 {
            assert_eq!((**a.load(), **b.load()), ("a", 2));
        }
        drop(a);
        let c = Current::from_pointee(3u64);
        assert_eq!((**b.load(), **c.load()), (2, 3));
    }

    #[test]
    fn every_thread_sees_a_store() {
        let c = Arc::new(Current::from_pointee(0u64));
        let readers: Vec<_> = (0..8)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || {
                    let mut last = 0;
                    while last < 10_000 {
                        let now = **c.load();
                        assert!(now >= last, "values only go forward");
                        last = now;
                    }
                })
            })
            .collect();
        for i in 1..=10_000 {
            c.store(Arc::new(i));
        }
        for r in readers {
            r.join().unwrap();
        }
    }
}
