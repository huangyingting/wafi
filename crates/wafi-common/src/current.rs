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
//! again (or exits). When a cell is dropped after having been loaded, a
//! global retirement epoch is bumped so other threads reclaim its cached
//! handle on their next load of any cell, and the cell's slot id is
//! recycled for future cells.

use std::any::Any;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

type Handle = Rc<dyn Any>;

struct SlotEntry {
    uid: u64,
    generation: u64,
    handle: Handle,
}

struct ThreadCache {
    retire_epoch: u64,
    slots: Vec<Option<SlotEntry>>,
}

struct SlotAlloc {
    next_uid: u64,
    retire_epoch: u64,
    live_uids: Vec<u64>,
    free: BinaryHeap<Reverse<usize>>,
}

static RETIRE_EPOCH: AtomicU64 = AtomicU64::new(0);
static ALLOC: Mutex<SlotAlloc> = Mutex::new(SlotAlloc {
    next_uid: 1,
    retire_epoch: 0,
    live_uids: Vec::new(),
    free: BinaryHeap::new(),
});

fn alloc_lock() -> std::sync::MutexGuard<'static, SlotAlloc> {
    ALLOC.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    /// This thread's cached handles, indexed by recycled cell slot id.
    static HANDLES: RefCell<ThreadCache> = const {
        RefCell::new(ThreadCache {
            retire_epoch: 0,
            slots: Vec::new(),
        })
    };
}

/// Evict any cached handles on this thread whose owning cell has been dropped,
/// dropping the handles only after both `ALLOC` and `HANDLES` are released so
/// nested `Current` destructors can never re-enter `HANDLES.borrow_mut()`.
#[cold]
fn sweep_retired() {
    let stale = HANDLES.try_with(|cache| {
        let mut cache = cache.borrow_mut();
        let alloc = alloc_lock();
        let synced_epoch = alloc.retire_epoch;
        let mut stale = Vec::new();
        for (id, slot) in cache.slots.iter_mut().enumerate() {
            if let Some(entry) = slot
                && alloc.live_uids.get(id).copied().unwrap_or(0) != entry.uid
                && let Some(removed) = slot.take()
            {
                stale.push(removed.handle);
            }
        }
        while matches!(cache.slots.last(), Some(None)) {
            cache.slots.pop();
        }
        cache.retire_epoch = synced_epoch;
        drop(alloc);
        stale
    });
    drop(stale);
}

/// A value, its generation, its recycled slot id, and its unique cell id.
struct Cell<V> {
    id: usize,
    uid: u64,
    ever_loaded: AtomicBool,
    generation: AtomicU64,
    /// The value, with the generation it was stored at.
    value: Mutex<(u64, V)>,
}

impl<V: Clone + Send + Sync + 'static> Cell<V> {
    fn new(value: V) -> Self {
        let (id, uid) = {
            let mut alloc = alloc_lock();
            let uid = alloc.next_uid;
            alloc.next_uid = uid.checked_add(1).expect("Current cell uid overflow");
            let id = if let Some(Reverse(id)) = alloc.free.pop() {
                alloc.live_uids[id] = uid;
                id
            } else {
                let id = alloc.live_uids.len();
                alloc.live_uids.push(uid);
                id
            };
            (id, uid)
        };
        Cell {
            id,
            uid,
            ever_loaded: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            value: Mutex::new((0, value)),
        }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, (u64, V)> {
        self.value.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn load(&self) -> Rc<V> {
        let generation = self.generation.load(Ordering::Acquire);
        let retire_epoch = RETIRE_EPOCH.load(Ordering::Acquire);
        let cached = HANDLES.try_with(|cache| {
            let cache = cache.borrow();
            if cache.retire_epoch != retire_epoch {
                return Err(());
            }
            Ok(match cache.slots.get(self.id) {
                Some(Some(entry)) if entry.uid == self.uid && entry.generation == generation => {
                    entry.handle.clone().downcast::<V>().ok()
                }
                _ => None,
            })
        });
        match cached {
            Ok(Ok(Some(value))) => return value,
            Ok(Err(())) => {
                sweep_retired();
                let retry = HANDLES.try_with(|cache| {
                    let cache = cache.borrow();
                    match cache.slots.get(self.id) {
                        Some(Some(entry))
                            if entry.uid == self.uid && entry.generation == generation =>
                        {
                            entry.handle.clone().downcast::<V>().ok()
                        }
                        _ => None,
                    }
                });
                if let Ok(Some(value)) = retry {
                    return value;
                }
            }
            _ => {}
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
        self.ever_loaded.store(true, Ordering::Release);
        let handle: Handle = value.clone();
        // Extract the previous handle and drop it only after `HANDLES`'s
        // `RefMut` borrow ends so nested `Current` drops cannot re-enter it.
        let displaced = HANDLES.try_with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache.slots.len() <= self.id {
                cache.slots.resize_with(self.id + 1, || None);
            }
            cache.slots[self.id].replace(SlotEntry {
                uid: self.uid,
                generation,
                handle,
            })
        });
        drop(displaced);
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
        let was_loaded = self.ever_loaded.load(Ordering::Acquire);
        {
            let mut alloc = alloc_lock();
            alloc.live_uids[self.id] = 0;
            alloc.free.push(Reverse(self.id));
            if was_loaded {
                alloc.retire_epoch = alloc.retire_epoch.wrapping_add(1);
                RETIRE_EPOCH.store(alloc.retire_epoch, Ordering::Release);
            }
        }
        if was_loaded {
            // Clear this thread's handle and drop it only after `HANDLES`'s
            // `RefMut` borrow ends so nested `Current` drops never panic.
            let displaced = HANDLES.try_with(|cache| {
                let mut cache = cache.borrow_mut();
                let removed = cache.slots.get_mut(self.id).and_then(|slot| {
                    if slot.as_ref().is_some_and(|e| e.uid == self.uid) {
                        slot.take()
                    } else {
                        None
                    }
                });
                while matches!(cache.slots.last(), Some(None)) {
                    cache.slots.pop();
                }
                removed
            });
            drop(displaced);
        }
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
