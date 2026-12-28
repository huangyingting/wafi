//! The `Collection` and `MutableCollection` traits and their implementation
//! for the request model's `HashMapCollection`, which moved to wafi-inspect
//! (`model/collection.rs`) with the parsers.

use super::KeyRegex;
pub use wafi_inspect::model::HashMapCollection;
use wafi_inspect::model::KeyMatch;

impl KeyMatch for KeyRegex {
    fn is_match(&self, key: &str) -> bool {
        KeyRegex::is_match(self, key)
    }
}

/// A collection of key-value pairs.
pub trait Collection: Send + Sync {
    /// Get all key-value pairs.
    fn all(&self) -> Vec<(&str, &str)>;

    /// Get values by key.
    fn get(&self, key: &str) -> Option<Vec<&str>>;

    /// Get values matching a regex pattern.
    fn get_regex(&self, pattern: &KeyRegex) -> Vec<(&str, &str)>;

    /// Count items.
    fn count(&self) -> usize;

    /// Count items with specific key.
    fn count_key(&self, key: &str) -> usize;
}

/// A mutable collection (TX, SESSION, etc.).
pub trait MutableCollection: Collection {
    /// Set a value.
    fn set(&mut self, key: String, value: String);

    /// Delete a key.
    fn delete(&mut self, key: &str);

    /// Increment a numeric value.
    fn increment(&mut self, key: &str, amount: i64);

    /// Decrement a numeric value.
    fn decrement(&mut self, key: &str, amount: i64);
}

impl Collection for HashMapCollection {
    fn all(&self) -> Vec<(&str, &str)> {
        HashMapCollection::all(self)
    }

    fn get(&self, key: &str) -> Option<Vec<&str>> {
        HashMapCollection::get(self, key)
    }

    fn get_regex(&self, pattern: &KeyRegex) -> Vec<(&str, &str)> {
        self.iter_regex(pattern).collect()
    }

    fn count(&self) -> usize {
        HashMapCollection::count(self)
    }

    fn count_key(&self, key: &str) -> usize {
        self.values(key).len()
    }
}

impl MutableCollection for HashMapCollection {
    fn set(&mut self, key: String, value: String) {
        HashMapCollection::set(self, key, value);
    }

    fn delete(&mut self, key: &str) {
        HashMapCollection::delete(self, key);
    }

    fn increment(&mut self, key: &str, amount: i64) {
        // Saturating, so that an operand a request supplies (`=+%{tx.1}`) can
        // neither overflow nor carry a score round to the other end of the
        // range, where a threshold comparison would stop matching.
        let sum = self.numeric(key).saturating_add(amount);
        HashMapCollection::set(self, key.to_string(), sum.to_string());
    }

    fn decrement(&mut self, key: &str, amount: i64) {
        // Subtracted directly rather than added negated: `i64::MIN` has no
        // negation.
        let difference = self.numeric(key).saturating_sub(amount);
        HashMapCollection::set(self, key.to_string(), difference.to_string());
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
    fn repeated_keys_keep_their_order_when_appended_replaced_and_cloned() {
        let mut c = sample();
        c.set("b".into(), "new".into());
        c.add("b".into(), "again".into());
        let original = c.clone();
        c.delete("b");
        c.add("b".into(), "last".into());
        assert_eq!(
            original.all(),
            [("b", "new"), ("b", "again"), ("a", "2"), ("ab", "")]
        );
        assert_eq!(c.all(), [("a", "2"), ("ab", ""), ("b", "last")]);
    }

    #[test]
    fn iter_reads_what_all_collects_in_insertion_order() {
        let c = sample();
        let pairs: Vec<_> = c.iter().collect();
        assert_eq!(pairs, [("b", "1"), ("b", "3"), ("a", "2"), ("ab", "")]);
        assert_eq!(pairs, c.all());
        assert_eq!(HashMapCollection::new().iter().count(), 0);
    }

    #[test]
    fn values_reads_what_get_collects() {
        let c = sample();
        assert_eq!(c.values("b"), ["1", "3"]);
        assert_eq!(c.get("b"), Some(vec!["1", "3"]));
        assert_eq!(c.values("ab"), [""]);
        // Keys are case-sensitive, and a missing key has no values.
        assert!(c.values("B").is_empty());
        assert_eq!(c.get("B"), None);
    }

    #[test]
    fn iter_regex_reads_what_get_regex_collects() {
        let c = sample();
        let pattern = KeyRegex::new("^a");
        let pairs: Vec<_> = c.iter_regex(&pattern).collect();
        assert_eq!(pairs, [("a", "2"), ("ab", "")]);
        assert_eq!(pairs, c.get_regex(&pattern));
        let none = KeyRegex::new("^z");
        assert_eq!(c.iter_regex(&none).count(), 0);
    }
}
