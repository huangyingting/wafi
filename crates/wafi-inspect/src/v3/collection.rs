//! The ordered, multi-valued collection the v3 request model fills: keys in
//! the order they first arrived, each key's values together in arrival
//! order (wafi-modsec's `HashMapCollection` order, which ModSecurity's
//! `MATCHED_VAR` depends on). Exact keys; no case folding. The same
//! structure as wafi-modsec's: an `OrderedMap` (hashes kept, a scan up to
//! eight keys, a table past that) of one value or a list.

use wafi_common::ordered::OrderedMap;

#[derive(Debug, Clone, Default)]
pub struct HashMapCollection {
    data: OrderedMap<MemberValues>,
}

/// Most keys have one value; a list is allocated when another arrives.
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

impl HashMapCollection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `value` under `key`.
    pub fn add(&mut self, key: String, value: String) {
        let mut value = Some(value);
        let (values, had) = self
            .data
            .get_or_insert_with(key, || MemberValues::One(value.take().expect("once")));
        if had {
            values.push(value.take().expect("unused"));
        }
    }

    /// Every `(key, value)` in collection order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.data
            .iter()
            .flat_map(|(k, vs)| vs.as_slice().iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// What `iter` yields, collected.
    pub fn all(&self) -> Vec<(&str, &str)> {
        self.iter().collect()
    }

    /// The values of `key` (empty when absent).
    pub fn values(&self, key: &str) -> &[String] {
        self.data.get(key).map_or(&[], MemberValues::as_slice)
    }

    /// The values of `key`, `None` when absent.
    pub fn get(&self, key: &str) -> Option<Vec<&str>> {
        self.data
            .get(key)
            .map(|vs| vs.as_slice().iter().map(String::as_str).collect())
    }

    /// Number of values.
    pub fn count(&self) -> usize {
        self.data.values().map(|v| v.as_slice().len()).sum()
    }

    /// Number of values.
    pub fn len(&self) -> usize {
        self.count()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Every value's position, `(key entry, value index)`, in collection
    /// order.
    pub(crate) fn positions(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.data
            .values()
            .enumerate()
            .flat_map(|(e, vs)| (0..vs.as_slice().len()).map(move |i| (e as u32, i as u32)))
    }

    /// The key and value at a position from [`positions`](Self::positions).
    pub(crate) fn at(&self, entry: usize, index: usize) -> (&str, &str) {
        let (k, vs) = self.data.get_index(entry).expect("a position");
        (k.as_str(), vs.as_slice()[index].as_str())
    }
}
