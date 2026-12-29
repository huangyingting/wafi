//! The ordered, multi-valued collection the request model fills (and the
//! WAF engine's TX and other collections use). The `Collection` and
//! `MutableCollection` traits, which name the engine's key regexes, stay in
//! wafi-modsec (`variables/collection.rs`).

use std::cell::RefCell;

use wafi_common::ordered::OrderedMap;

/// What a key selector is to [`HashMapCollection::iter_regex`]: wafi-modsec
/// implements it for its key regexes.
pub trait KeyMatch {
    /// Whether `key` is selected.
    fn is_match(&self, key: &str) -> bool;
}

/// A keyed collection that iterates in insertion order.
///
/// Order is part of the result, not an implementation detail: a rule over a
/// collection reports the first variable that matched, which becomes
/// `MATCHED_VAR`, the captures and the audit log's matched data. A
/// `std::collections::HashMap` iterates in an order seeded per map, so the
/// same rules and the same request gave different answers from run to run
/// (zentinelproxy/zentinel-modsec#53). Insertion order is the order the
/// request carried its headers and arguments in, and the order `setvar`
/// created TX variables in.
///
/// The name is kept for API compatibility.
#[derive(Debug, Clone, Default)]
pub struct HashMapCollection {
    data: OrderedMap<MemberValues>,
    /// How many keys PHP might file under another name
    /// ([`may_have_php_name`](crate::model::may_have_php_name)), counted
    /// as keys come and go: with none, the search for such names that rules
    /// selecting arguments make is skipped, rather than reading every key
    /// again for each rule.
    php_keys: usize,
}

/// The emptied maps of the collections dropped on this thread, kept with
/// their memory for the collections of the requests after: a request fills
/// a dozen collections, each of which grew its entries from nothing.
const SPARE_MAPS: usize = 32;
/// The most entries a kept map has room for: a larger one is freed, so one
/// huge request does not hold memory for the thread's life.
const SPARE_ENTRIES: usize = 64;

thread_local! {
    static SPARE: RefCell<Vec<OrderedMap<MemberValues>>> = const { RefCell::new(Vec::new()) };
}

/// Most keys have one value. Allocate a list when another value arrives.
#[derive(Clone)]
enum MemberValues {
    One(String),
    Many(Vec<String>),
}

impl MemberValues {
    fn as_slice(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }

    fn push(&mut self, value: String) {
        match self {
            Self::One(first) => *self = Self::Many(vec![std::mem::take(first), value]),
            Self::Many(values) => values.push(value),
        }
    }
}

impl std::fmt::Debug for MemberValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl Drop for HashMapCollection {
    fn drop(&mut self) {
        let capacity = self.data.capacity();
        if capacity == 0 || capacity > SPARE_ENTRIES {
            return;
        }
        let mut data = std::mem::take(&mut self.data);
        data.clear();
        let _ = SPARE.try_with(|spare| {
            let mut spare = spare.borrow_mut();
            if spare.len() < SPARE_MAPS {
                spare.push(data);
            }
        });
    }
}

impl HashMapCollection {
    /// Before a key is added: a collection that has no room yet takes a
    /// kept map ([`SPARE_MAPS`]).
    #[inline]
    fn make_room(&mut self) {
        if self.data.capacity() == 0 {
            self.take_spare();
        }
    }

    #[cold]
    fn take_spare(&mut self) {
        if let Ok(Some(data)) = SPARE.try_with(|spare| spare.borrow_mut().pop()) {
            self.data = data;
        }
    }

    /// Create a new empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a value to a key.
    pub fn add(&mut self, key: String, value: String) {
        self.make_room();
        let mut value = Some(value);
        let new_php_key = crate::model::may_have_php_name(&key);
        let (values, had) = self
            .data
            .get_or_insert_with(key, || MemberValues::One(value.take().expect("once")));
        if had {
            values.push(value.take().expect("unused"));
        } else {
            self.php_keys += usize::from(new_php_key);
        }
    }

    /// [`add`](Self::add) with the key borrowed: copied only when the key
    /// is new.
    pub fn add_ref(&mut self, key: &str, value: String) {
        match self.data.get_mut(key) {
            Some(values) => values.push(value),
            None => {
                self.make_room();
                self.php_keys += usize::from(crate::model::may_have_php_name(key));
                self.data.insert(key.to_owned(), MemberValues::One(value));
            }
        }
    }

    /// [`MutableCollection::set`] with the key borrowed: copied only when
    /// the key is new.
    pub fn set_ref(&mut self, key: &str, value: String) {
        match self.data.get_mut(key) {
            Some(values) => *values = MemberValues::One(value),
            None => {
                self.make_room();
                self.php_keys += usize::from(crate::model::may_have_php_name(key));
                self.data.insert(key.to_owned(), MemberValues::One(value));
            }
        }
    }

    /// The value of `key`, if it has exactly one, to change in place.
    pub fn single_mut(&mut self, key: &str) -> Option<&mut String> {
        match self.data.get_mut(key)? {
            MemberValues::One(value) => Some(value),
            MemberValues::Many(_) => None,
        }
    }

    /// Clear all data.
    pub fn clear(&mut self) {
        self.data.clear();
        self.php_keys = 0;
    }

    /// Whether some key might be filed by PHP under another name.
    #[inline]
    pub fn has_php_keys(&self) -> bool {
        self.php_keys > 0
    }

    /// Every `(key, value)` pair in insertion order, read in place.
    ///
    /// What [`Collection::all`] returns, without collecting it.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.data
            .iter()
            .flat_map(|(k, vs)| vs.as_slice().iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// The values stored under `key`, in the order they were added. Empty
    /// when the key is absent, where [`Collection::get`] returns `None`.
    pub fn values(&self, key: &str) -> &[String] {
        self.data.get(key).map_or(&[], MemberValues::as_slice)
    }

    /// The key and values at `position` in insertion order.
    pub fn entry_at(&self, position: usize) -> Option<(&str, &[String])> {
        self.data
            .get_index(position)
            .map(|(key, values)| (key.as_str(), values.as_slice()))
    }

    /// Where `key` sits in insertion order, with its values.
    pub fn find(&self, key: &str) -> Option<(usize, &[String])> {
        self.data
            .get_full(key)
            .map(|(position, values)| (position, values.as_slice()))
    }

    /// Every key with its values, in insertion order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.data
            .iter()
            .map(|(key, values)| (key.as_str(), values.as_slice()))
    }

    /// How many keys are stored.
    pub fn keys(&self) -> usize {
        self.data.len()
    }

    /// The `(key, value)` pairs whose key matches `pattern`, in insertion
    /// order, read in place.
    ///
    /// What [`Collection::get_regex`] returns, without collecting it.
    pub fn iter_regex<'a, 'r, P: KeyMatch + ?Sized>(
        &'a self,
        pattern: &'r P,
    ) -> impl Iterator<Item = (&'a str, &'a str)> + 'r
    where
        'a: 'r,
    {
        self.data
            .iter()
            .filter(move |(k, _)| pattern.is_match(k))
            .flat_map(|(k, vs)| vs.as_slice().iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// The first value of a key as a number, or 0 when it is missing or not
    /// numeric.
    pub fn numeric(&self, key: &str) -> i64 {
        self.data
            .get(key)
            .and_then(|v| v.as_slice().first())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

impl HashMapCollection {
    /// Replace the values of `key` with `value` (`MutableCollection::set`).
    pub fn set(&mut self, key: String, value: String) {
        self.make_room();
        let php_key = crate::model::may_have_php_name(&key);
        if self.data.insert(key, MemberValues::One(value)).is_none() {
            self.php_keys += usize::from(php_key);
        }
    }

    /// Remove `key` and its values (`MutableCollection::delete`).
    pub fn delete(&mut self, key: &str) {
        // `shift_remove`, not `swap_remove`: the latter moves the last key
        // into the gap and so reorders what is left.
        if self.data.shift_remove(key).is_some() {
            self.php_keys -= usize::from(crate::model::may_have_php_name(key));
        }
    }

    /// [`delete`](Self::delete), giving back the key and its first value
    /// for the caller to write over.
    pub fn remove(&mut self, key: &str) -> Option<(String, String)> {
        let (key, values) = self.data.shift_remove_entry(key)?;
        self.php_keys -= usize::from(crate::model::may_have_php_name(&key));
        let value = match values {
            MemberValues::One(value) => value,
            MemberValues::Many(mut values) => values.swap_remove(0),
        };
        Some((key, value))
    }

    /// Every `(key, value)` pair in insertion order (`Collection::all`).
    pub fn all(&self) -> Vec<(&str, &str)> {
        self.iter().collect()
    }

    /// The values of `key`, or `None` when it is absent (`Collection::get`).
    pub fn get(&self, key: &str) -> Option<Vec<&str>> {
        self.data
            .get(key)
            .map(|vs| vs.as_slice().iter().map(|s| s.as_str()).collect())
    }

    /// How many values are stored, over every key (`Collection::count`).
    pub fn count(&self) -> usize {
        self.data.values().map(|v| v.as_slice().len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HashMapCollection {
        let mut c = HashMapCollection::new();
        c.add("b".to_string(), "1".to_string());
        c.add("a".to_string(), "2".to_string());
        c.add("b".to_string(), "3".to_string());
        c.add("ab".to_string(), "".to_string());
        c
    }

    #[test]
    fn a_kept_map_comes_back_empty() {
        // A collection dropped on this thread leaves its map for the next;
        // what the next one reads is its own alone.
        let mut first = sample();
        first.add("user.id".into(), "1".into());
        drop(first);
        let mut next = HashMapCollection::new();
        next.add("c".into(), "4".into());
        assert_eq!(next.all(), [("c", "4")]);
        assert_eq!((next.keys(), next.count()), (1, 1));
        assert!(!next.has_php_keys());
        assert!(next.values("b").is_empty() && next.find("user.id").is_none());
        // One past the size kept is freed, not kept.
        let mut large = HashMapCollection::new();
        for n in 0..=SPARE_ENTRIES {
            large.add(n.to_string(), String::new());
        }
        drop(large);
        let kept = SPARE.with(|spare| spare.borrow().iter().map(|map| map.capacity()).max());
        assert!(kept.unwrap_or(0) <= SPARE_ENTRIES);
    }

    #[test]
    fn keys_php_renames_are_counted_as_they_come_and_go() {
        // The count lets the PHP-name search be skipped: it must never miss
        // a key PHP renames, however keys are added, replaced and removed.
        let mut c = sample();
        assert!(!c.has_php_keys());
        c.add("user.id".into(), "1".into());
        c.add("user.id".into(), "2".into());
        c.set_ref("a b", "x".into());
        c.set("a b".into(), "y".into());
        c.set("arr[".into(), "z".into());
        assert_eq!(c.php_keys, 3);
        c.delete("user.id");
        c.delete("user.id");
        c.delete("a b");
        assert!(c.has_php_keys());
        c.delete("arr[");
        assert!(!c.has_php_keys());
        c.add("x\0y".into(), "1".into());
        assert!(c.has_php_keys());
        c.clear();
        assert!(!c.has_php_keys());
    }
}
