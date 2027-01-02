//! What rules concluded of a value, kept across requests.
//!
//! Real traffic sends the same values request after request: a browser's
//! User-Agent, Accept and Accept-Language, a client's cookie names. A rule
//! whose verdict depends on nothing but the value (its operand has no macro,
//! its operator reads no state and writes none: [`ruleset`]'s
//! `cacheable_verdict`) reaches the same verdict for the same bytes every
//! time. This cache, one per thread (the gateway runs a runtime a core), keeps
//! for each value, by its full bytes, the rules known not to match it, so that
//! those rules pass over it without transforming it again.
//!
//! Only "did not match" is kept: a match records its captures and matched
//! data, and is evaluated afresh. The cache belongs to one ruleset (its
//! generation; a reload is a new one), is bounded in values and bytes, and
//! keeps values up to [`MAX_VALUE`] bytes.
//!
//! [`ruleset`]: super::ruleset

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use wafi_common::cache::FastState;

/// The longest value kept.
pub(crate) const MAX_VALUE: usize = 4 << 10;
/// The values and bytes (values and their bits) a cache holds before it is
/// emptied, at the start of a phase.
const MAX_ENTRIES: usize = 4 << 10;
const MAX_BYTES: usize = 1 << 20;
/// What a phase may add past those, after which values go uncached until
/// the next phase empties the cache.
const HARD_ENTRIES: usize = 2 * MAX_ENTRIES;
const HARD_BYTES: usize = 2 * MAX_BYTES;
/// The rulesets a thread keeps caches for (sites with rules of their own).
const RULESETS: usize = 4;

thread_local! {
    static CACHES: RefCell<Vec<CrossCache>> = const { RefCell::new(Vec::new()) };
}

/// Rulesets dropped so far.
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// A ruleset is gone: every thread owes [`forget_dropped`] a clearing.
pub(crate) fn ruleset_dropped() {
    DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Called as a phase starts. A thread keeps verdicts and regex search caches
/// of the rulesets it ran, megabytes that a dropped one would leave behind
/// on every thread; after a drop they all go, and those still in use are
/// made again.
pub(crate) fn forget_dropped() {
    thread_local!(static SEEN: Cell<u64> = const { Cell::new(0) });
    let dropped = DROPPED.load(Ordering::Relaxed);
    if SEEN.get() != dropped {
        SEEN.set(dropped);
        clear_thread();
        crate::line_regex::clear_thread();
    }
}

/// Forget every verdict this thread kept, of every ruleset.
pub(crate) fn clear_thread() {
    let _ = CACHES.try_with(|caches| caches.borrow_mut().clear());
}

/// The rules known not to match each value, of one ruleset.
pub(crate) struct CrossCache {
    /// The ruleset's generation.
    generation: u64,
    /// Words of bits a value has: a bit for each rule slot.
    words: usize,
    index: HashMap<Box<str>, u32, FastState>,
    /// Value `i`'s bits are `bits[i * words..(i + 1) * words]`.
    bits: Vec<u64>,
    bytes: usize,
}

impl CrossCache {
    /// This thread's cache for the ruleset of `generation`, whose rules have
    /// `slots` slots, taken: an empty one if it has none, or held one too
    /// large.
    pub(crate) fn take(generation: u64, slots: u32) -> Self {
        let words = (slots as usize).div_ceil(64);
        let held = CACHES
            .try_with(|caches| {
                let mut caches = caches.borrow_mut();
                let at = caches.iter().position(|c| c.generation == generation)?;
                Some(caches.swap_remove(at))
            })
            .ok()
            .flatten();
        match held {
            Some(cache)
                if cache.words == words
                    && cache.index.len() < MAX_ENTRIES
                    && cache.bytes < MAX_BYTES =>
            {
                cache
            }
            _ => Self {
                generation,
                words,
                index: HashMap::default(),
                bits: Vec::new(),
                bytes: 0,
            },
        }
    }

    /// Keep this cache for the thread's next phase of its ruleset.
    pub(crate) fn give_back(self) {
        let _ = CACHES.try_with(|caches| {
            let mut caches = caches.borrow_mut();
            if caches.len() >= RULESETS {
                caches.remove(0);
            }
            caches.push(self);
        });
    }

    /// The entry of `value`, made if it has none; `None` for a value too
    /// long to keep or a cache that is full.
    pub(crate) fn entry(&mut self, value: &str) -> Option<u32> {
        if value.len() > MAX_VALUE {
            return None;
        }
        if let Some(&entry) = self.index.get(value) {
            return Some(entry);
        }
        let size = value.len() + self.words * 8;
        if self.index.len() >= HARD_ENTRIES || self.bytes + size > HARD_BYTES {
            return None;
        }
        let entry = self.index.len() as u32;
        self.index.insert(value.into(), entry);
        self.bits.resize(self.bits.len() + self.words, 0);
        self.bytes += size;
        Some(entry)
    }

    /// Whether the rule in `slot` is known not to match the value of `entry`.
    #[inline]
    pub(crate) fn misses(&self, entry: u32, slot: u32) -> bool {
        let word = entry as usize * self.words + slot as usize / 64;
        self.bits[word] & (1 << (slot % 64)) != 0
    }

    /// The words of bits of every value.
    #[inline]
    pub(crate) fn words(&self) -> usize {
        self.words
    }

    /// The bits of the value of `entry`: bit `s` for the rule in slot `s`
    /// known not to match it.
    #[inline]
    pub(crate) fn bits(&self, entry: u32) -> &[u64] {
        let at = entry as usize * self.words;
        &self.bits[at..at + self.words]
    }

    /// Note that the rule in `slot` does not match the value of `entry`.
    #[inline]
    pub(crate) fn note_miss(&mut self, entry: u32, slot: u32) {
        let word = entry as usize * self.words + slot as usize / 64;
        self.bits[word] |= 1 << (slot % 64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_told_apart_by_their_bytes_and_bounded() {
        let mut cache = CrossCache::take(u64::MAX - 1, 70);
        let a = cache.entry("Mozilla/5.0").unwrap();
        let b = cache.entry("Mozilla/5.1").unwrap();
        assert_ne!(a, b);
        assert_eq!(cache.entry("Mozilla/5.0"), Some(a));
        cache.note_miss(a, 69);
        assert!(cache.misses(a, 69));
        assert!(!cache.misses(a, 5));
        assert!(!cache.misses(b, 69));
        assert_eq!(cache.entry(&"x".repeat(MAX_VALUE + 1)), None);
        cache.give_back();
        // The same ruleset finds what was noted; another starts empty.
        let mut again = CrossCache::take(u64::MAX - 1, 70);
        let a = again.entry("Mozilla/5.0").unwrap();
        assert!(again.misses(a, 69));
        again.give_back();
        let mut other = CrossCache::take(u64::MAX - 2, 70);
        let a = other.entry("Mozilla/5.0").unwrap();
        assert!(!other.misses(a, 69));
        // A full cache keeps no more values.
        for i in 0..HARD_ENTRIES {
            other.entry(&i.to_string());
        }
        assert_eq!(other.entry("one more"), None);
        other.give_back();
        // ... and is emptied when next taken.
        let emptied = CrossCache::take(u64::MAX - 2, 70);
        assert!(emptied.index.is_empty());
    }

    #[test]
    fn a_dropped_ruleset_leaves_no_cache_on_the_thread() {
        let load = |patterns: usize| {
            let rules: String = (0..patterns)
                .map(|i| {
                    format!(
                        "SecRule REQUEST_HEADERS:User-Agent \"@rx agent-{i}-[0-9]+\" \
                         \"id:{},phase:1,pass,nolog\"\n",
                        i + 1
                    )
                })
                .collect();
            crate::engine::ModSecurity::from_string(&rules).unwrap()
        };
        // Every pattern matches, so that every rule searches.
        let agent: String = (0..6).map(|i| format!("agent-{i}-1 ")).collect();
        let run = |engine: &crate::engine::ModSecurity| {
            let mut tx = engine.new_transaction();
            tx.add_request_header("User-Agent", &agent).unwrap();
            tx.process_request_headers().unwrap();
        };
        let old = load(6);
        run(&old);
        assert!(crate::line_regex::thread_caches() >= 6);
        let new = load(1);
        drop(old);
        run(&new);
        // The one search cache of the rule set in use.
        assert_eq!(crate::line_regex::thread_caches(), 1);
        assert_eq!(CACHES.with(|caches| caches.borrow().len()), 1);
    }
}
