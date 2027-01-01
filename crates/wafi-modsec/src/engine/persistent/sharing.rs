//! Bookkeeping for a copy of the records shared between processes. Rules
//! still read and write the local records; what they change is kept here
//! until whoever shares the store ([`CollectionStore::take_outgoing`]) has
//! applied it to the shared record and handed that back
//! ([`CollectionStore::delivered`]). No transaction waits on it.
//!
//! Each batch of changes carries a number that only grows, so the shared
//! side can apply a batch it is sent again (its reply was lost) just once.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::engine::transaction::leading_int;

use super::{
    Change, CollectionStore, Persistent, Record, RecordKey, Variable, MAX_VALUE, MAX_VARIABLES,
};

/// The most records waiting to be sent or read.
const MAX_QUEUED: usize = 10_000;

/// A variable's changes that the shared record has not seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pending {
    /// The changes to its value, as one.
    pub write: Option<Change>,
    /// `expirevar`: when it goes.
    pub expire: Option<Instant>,
}

impl Pending {
    fn then(&mut self, change: Change, now: Instant) {
        if self.expire.is_some_and(|at| at <= now) {
            *self = Pending {
                write: Some(Change::Delete),
                expire: None,
            };
        }
        self.write = Some(match (self.write.take(), change) {
            (None, Change::Add(d)) => Change::Add(d),
            (Some(Change::Add(a)), Change::Add(d)) => Change::Add(a.saturating_add(d)),
            (Some(Change::Set(v)), Change::Add(d)) => {
                Change::Set(leading_int(&v).saturating_add(d).to_string())
            }
            (Some(Change::Delete), Change::Add(d)) => Change::Set(d.to_string()),
            (_, change) => change,
        });
        if self.write == Some(Change::Delete) {
            self.expire = None;
        }
    }
}

/// A variable of a shared record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedVariable {
    /// Its name, lower case.
    pub name: String,
    /// `None` while only an expiry was set.
    pub value: Option<String>,
    /// Until `expirevar` removes it.
    pub expires_in: Option<Duration>,
}

/// One record to apply to its shared copy and read back.
#[derive(Debug)]
pub struct Outgoing {
    /// The record's collection.
    pub collection: Persistent,
    /// Its `SecWebAppId`.
    pub web_app: Arc<str>,
    /// Its key.
    pub key: String,
    /// The batch's number; 0 with no changes (only a read).
    pub seq: u64,
    /// The changes, by variable.
    pub changes: Vec<(String, Pending)>,
    record: Arc<Mutex<Record>>,
}

/// A record's state with respect to its shared copy.
#[derive(Debug, Default)]
pub(super) struct RecordSharing {
    /// Changes since the last batch was taken.
    pending: HashMap<String, Pending>,
    /// The batch sent and not yet confirmed.
    unconfirmed: Option<(u64, Vec<(String, Pending)>)>,
    queued: bool,
    /// When it was last taken to be sent or read.
    asked: Option<Instant>,
}

#[derive(Debug)]
pub(super) struct Sharing {
    /// How old a record's copy may be when read before it is fetched again.
    refresh: Duration,
    instance: u64,
    seq: AtomicU64,
    queue: Mutex<VecDeque<(RecordKey, Arc<Mutex<Record>>)>>,
}

impl Sharing {
    fn queue(&self, key: &RecordKey, record: &Arc<Mutex<Record>>, state: &mut RecordSharing) {
        if state.queued {
            return;
        }
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.len() < MAX_QUEUED {
            queue.push_back((key.clone(), Arc::clone(record)));
            state.queued = true;
        }
    }

    /// Note a change just made to `name` in `guard`, the record `key`.
    pub(super) fn changed(
        &self,
        key: &RecordKey,
        record: &Arc<Mutex<Record>>,
        guard: &mut Record,
        name: &str,
        change: Option<Change>,
        expire: Option<Instant>,
    ) {
        let now = Instant::now();
        let state = guard.sharing.get_or_insert_default();
        if state.pending.len() < MAX_VARIABLES || state.pending.contains_key(name) {
            let pending = state.pending.entry(name.to_string()).or_default();
            if let Some(change) = change {
                pending.then(change, now);
            }
            if expire.is_some() {
                pending.expire = expire;
            }
        }
        self.queue(key, record, state);
    }

    /// Have a record just read fetched again, if its copy is old.
    pub(super) fn read(&self, key: &RecordKey, record: &Arc<Mutex<Record>>, guard: &mut Record) {
        let now = Instant::now();
        let state = guard.sharing.get_or_insert_default();
        if state
            .asked
            .is_none_or(|at| now.duration_since(at) >= self.refresh)
        {
            self.queue(key, record, state);
        }
    }
}

/// Apply what the shared record has not seen to its copy of `variables`.
fn reapply(variables: &mut HashMap<String, Variable>, name: &str, pending: &Pending, now: Instant) {
    match &pending.write {
        Some(Change::Delete) => {
            variables.remove(name);
        }
        Some(change) => {
            let variable = variables.entry(name.to_string()).or_default();
            variable.value = Some(match change {
                Change::Set(value) => value.clone(),
                Change::Add(d) => {
                    let current = variable
                        .value
                        .as_deref()
                        .filter(|_| variable.live(now))
                        .map_or(0, leading_int);
                    current.saturating_add(*d).to_string()
                }
                Change::Delete => return,
            });
        }
        None => {}
    }
    if pending.expire.is_some() {
        variables.entry(name.to_string()).or_default().expires = pending.expire;
    }
}

impl CollectionStore {
    /// Start noting changes for a shared copy. A record read whose copy is
    /// older than `refresh` is fetched again. Later calls change nothing.
    pub fn enable_sharing(&self, refresh: Duration) {
        self.sharing.get_or_init(|| Sharing {
            refresh,
            instance: wafi_common::rand::u64(..),
            seq: AtomicU64::new(1),
            queue: Mutex::default(),
        });
    }

    /// Tells this store's batches from another's.
    pub fn instance(&self) -> u64 {
        self.sharing.get().map_or(0, |s| s.instance)
    }

    /// Up to `max` records with changes to send or a read to make.
    pub fn take_outgoing(&self, max: usize) -> Vec<Outgoing> {
        let Some(sharing) = self.sharing.get() else {
            return Vec::new();
        };
        let taken: Vec<_> = {
            let mut queue = sharing.queue.lock().unwrap_or_else(PoisonError::into_inner);
            let n = max.min(queue.len());
            queue.drain(..n).collect()
        };
        let now = Instant::now();
        taken
            .into_iter()
            .filter_map(|(key, record)| {
                let mut guard = record.lock().ok()?;
                let state = guard.sharing.get_or_insert_default();
                state.queued = false;
                state.asked = Some(now);
                if state.unconfirmed.is_none() && !state.pending.is_empty() {
                    let seq = sharing.seq.fetch_add(1, Ordering::Relaxed);
                    state.unconfirmed = Some((seq, state.pending.drain().collect()));
                }
                let (seq, changes) = state.unconfirmed.clone().unwrap_or_default();
                drop(guard);
                Some(Outgoing {
                    collection: key.collection,
                    web_app: key.web_app,
                    key: key.key,
                    seq,
                    changes,
                    record,
                })
            })
            .collect()
    }

    /// `out` was applied: `variables` are the shared record's now.
    pub fn delivered(&self, out: Outgoing, variables: Vec<SharedVariable>) {
        let Some(sharing) = self.sharing.get() else {
            return;
        };
        let now = Instant::now();
        let Ok(mut guard) = out.record.lock() else {
            return;
        };
        let record = &mut *guard;
        let state = record.sharing.get_or_insert_default();
        if state
            .unconfirmed
            .as_ref()
            .is_some_and(|(seq, _)| *seq == out.seq)
        {
            state.unconfirmed = None;
        }
        if !variables.is_empty() {
            record.written = now;
        }
        record.variables = variables
            .into_iter()
            .take(MAX_VARIABLES)
            .map(|v| {
                let mut value = v.value;
                if let Some(value) = &mut value {
                    value.truncate(value.floor_char_boundary(MAX_VALUE));
                }
                let expires = v.expires_in.and_then(|d| now.checked_add(d));
                (v.name, Variable { value, expires })
            })
            .collect();
        for (name, pending) in &state.pending {
            reapply(&mut record.variables, name, pending, now);
        }
        if !state.pending.is_empty() {
            let key = RecordKey {
                collection: out.collection,
                web_app: out.web_app,
                key: out.key,
            };
            sharing.queue(&key, &out.record, state);
        }
    }

    /// `out` could not be applied: its changes are sent again later. The
    /// local record counts on meanwhile.
    pub fn undelivered(&self, out: Outgoing) {
        let Some(sharing) = self.sharing.get() else {
            return;
        };
        if out.seq == 0 {
            return;
        }
        let Ok(mut guard) = out.record.lock() else {
            return;
        };
        let key = RecordKey {
            collection: out.collection,
            web_app: out.web_app,
            key: out.key,
        };
        let state = guard.sharing.get_or_insert_default();
        sharing.queue(&key, &out.record, state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> Arc<str> {
        Arc::from("default")
    }

    fn add(store: &CollectionStore, name: &str, n: i64) {
        store.apply(Persistent::Ip, &app(), "k", name, Change::Add(n));
    }

    fn var(name: &str, value: &str) -> SharedVariable {
        SharedVariable {
            name: name.into(),
            value: Some(value.into()),
            expires_in: None,
        }
    }

    #[test]
    fn nothing_is_noted_unless_shared() {
        let store = CollectionStore::default();
        add(&store, "hits", 1);
        assert!(store.take_outgoing(10).is_empty());
        assert!(store.load(Persistent::Ip, &app(), "other").is_empty());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn changes_are_combined_and_kept_until_delivered() {
        let store = CollectionStore::default();
        store.enable_sharing(Duration::from_secs(60));
        add(&store, "hits", 2);
        add(&store, "hits", 3);
        let mut out = store.take_outgoing(10);
        assert_eq!(out.len(), 1);
        let first = out.pop().unwrap();
        assert_eq!(first.changes[0].1.write, Some(Change::Add(5)));
        let seq = first.seq;
        store.undelivered(first);
        // Sent again unchanged; what came since waits for the next batch.
        add(&store, "hits", 1);
        let again = store.take_outgoing(10).pop().unwrap();
        assert_eq!(
            (again.seq, &again.changes[0].1.write),
            (seq, &Some(Change::Add(5)))
        );
        // Another instance added 10: the reply has it, ours on top.
        store.delivered(again, vec![var("hits", "15")]);
        assert_eq!(
            store.load(Persistent::Ip, &app(), "k"),
            vec![("hits".into(), "16".into())]
        );
        let next = store.take_outgoing(10).pop().unwrap();
        assert!(next.seq > seq);
        assert_eq!(next.changes[0].1.write, Some(Change::Add(1)));
    }

    #[test]
    fn a_record_read_is_fetched_and_takes_the_shared_value() {
        let store = CollectionStore::default();
        store.enable_sharing(Duration::from_secs(60));
        assert!(store.load(Persistent::Ip, &app(), "new").is_empty());
        let out = store.take_outgoing(10).pop().unwrap();
        assert_eq!((out.seq, out.changes.len()), (0, 0));
        store.delivered(out, vec![var("block", "1")]);
        assert_eq!(
            store.load(Persistent::Ip, &app(), "new"),
            vec![("block".into(), "1".into())]
        );
        // Fresh enough: not asked again.
        assert!(store.take_outgoing(10).is_empty());
    }

    #[test]
    fn set_delete_and_expiry_combine() {
        let now = Instant::now();
        let mut p = Pending::default();
        p.then(Change::Set("7".into()), now);
        p.then(Change::Add(1), now);
        assert_eq!(p.write, Some(Change::Set("8".into())));
        p.expire = Some(now + Duration::from_secs(9));
        p.then(Change::Delete, now);
        assert_eq!((p.write.clone(), p.expire), (Some(Change::Delete), None));
        p.then(Change::Add(4), now);
        assert_eq!(p.write, Some(Change::Set("4".into())));
        // Past its expiry a count starts over.
        p.expire = Some(now);
        p.then(Change::Add(2), now);
        assert_eq!(p.write, Some(Change::Set("2".into())));
    }

    #[test]
    fn the_queue_and_a_records_changes_are_bounded() {
        let store = CollectionStore::new(100_000, Duration::from_secs(60));
        store.enable_sharing(Duration::from_secs(60));
        for i in 0..MAX_QUEUED + 10 {
            store.apply(Persistent::Ip, &app(), &i.to_string(), "a", Change::Add(1));
        }
        assert_eq!(store.take_outgoing(usize::MAX).len(), MAX_QUEUED);
        for i in 0..MAX_VARIABLES + 10 {
            let name = i.to_string();
            store.apply(Persistent::Ip, &app(), "k", &name, Change::Set("1".into()));
            store.apply(Persistent::Ip, &app(), "k", &name, Change::Delete);
        }
        let out = store.take_outgoing(1).pop().unwrap();
        assert_eq!(out.changes.len(), MAX_VARIABLES);
    }
}
