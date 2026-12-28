//! The ordered, multi-valued collection the v3 request model fills: keys in
//! the order they first arrived, each key's values together in arrival
//! order (wafi-modsec's `HashMapCollection` order, which ModSecurity's
//! `MATCHED_VAR` depends on). Exact keys; no case folding.

use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct HashMapCollection {
    entries: Vec<(String, Vec<String>)>,
    index: HashMap<String, usize>,
}

impl HashMapCollection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `value` under `key`.
    pub fn add(&mut self, key: String, value: String) {
        match self.index.get(&key) {
            Some(&at) => self.entries[at].1.push(value),
            None => {
                self.index.insert(key.clone(), self.entries.len());
                self.entries.push((key, vec![value]));
            }
        }
    }

    /// Every `(key, value)` in collection order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// What `iter` yields, collected.
    pub fn all(&self) -> Vec<(&str, &str)> {
        self.iter().collect()
    }

    /// The values of `key` (empty when absent).
    pub fn values(&self, key: &str) -> &[String] {
        self.index.get(key).map_or(&[], |&at| &self.entries[at].1)
    }

    /// The values of `key`, `None` when absent.
    pub fn get(&self, key: &str) -> Option<Vec<&str>> {
        self.index
            .get(key)
            .map(|&at| self.entries[at].1.iter().map(String::as_str).collect())
    }

    /// Number of values.
    pub fn count(&self) -> usize {
        self.entries.iter().map(|(_, vs)| vs.len()).sum()
    }

    /// Number of values.
    pub fn len(&self) -> usize {
        self.count()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
