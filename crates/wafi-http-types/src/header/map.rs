//! `HeaderMap`: header names to one or more values each, in the order the
//! names were first added (a value appended to a present name goes after
//! that name's other values), as `http` 1.x behaves, including the order
//! after a removal (the last name takes the removed one's place).
//!
//! A request's few headers are found by a scan comparing each name's tag
//! (a standard name's index, or "custom"; text only for custom names),
//! which beats hashing at the sizes requests have; past `INDEX_AT` names a
//! keyed hash index is kept beside it, so hostile maps of thousands of
//! names or values stay linear. A name's further values are kept apart,
//! allocated only when a second value comes.

use std::collections::HashMap;
use std::error::Error;
use std::iter::FusedIterator;
use std::marker::PhantomData;
use std::{fmt, mem, ops, slice, vec};

use super::name::{CUSTOM, HeaderName, InvalidHeaderName, standard_any_case};
use super::value::HeaderValue;

/// The most names a map holds (what `http`'s map reaches before its index
/// would outgrow 2^15 slots).
const MAX_KEYS: usize = 24_576;

/// Past this many names a hash index is kept.
const INDEX_AT: usize = 32;

#[derive(Clone)]
struct Bucket<T> {
    key: HeaderName,
    value: T,
    extra: Extra<T>,
}

/// A name's values after its first: none for most names, so a pointer
/// that is null until a second value comes (cheaper to make, clone and
/// drop than an empty `Vec`).
#[derive(Clone)]
#[allow(clippy::box_collection)] // one word while empty, not three
struct Extra<T>(Option<Box<Vec<T>>>);

impl<T> Extra<T> {
    #[inline]
    const fn new() -> Self {
        Extra(None)
    }

    #[inline]
    fn push(&mut self, value: T) {
        self.0.get_or_insert_with(Box::default).push(value);
    }

    #[inline]
    fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |v| v.len())
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn iter(&self) -> slice::Iter<'_, T> {
        self.0.as_deref().map_or(&[][..], |v| &v[..]).iter()
    }

    #[inline]
    fn iter_mut(&mut self) -> slice::IterMut<'_, T> {
        match &mut self.0 {
            Some(v) => v.iter_mut(),
            None => [].iter_mut(),
        }
    }

    fn retain_mut(&mut self, f: impl FnMut(&mut T) -> bool) {
        if let Some(v) = &mut self.0 {
            v.retain_mut(f);
        }
    }

    /// Removes and returns the first.
    fn remove_first(&mut self) -> T {
        self.0.as_mut().expect("not empty").remove(0)
    }

    #[inline]
    fn clear(&mut self) {
        self.0 = None;
    }

    #[inline]
    fn into_vec(self) -> Vec<T> {
        self.0.map_or_else(Vec::new, |v| *v)
    }
}

/// A multimap of header names to values.
#[derive(Clone)]
pub struct HeaderMap<T = HeaderValue> {
    entries: Vec<Bucket<T>>,
    // Boxed: a pointer in every map instead of a `HashMap` (six words) that
    // only maps of more than `INDEX_AT` names use.
    #[allow(clippy::box_collection)]
    index: Option<Box<HashMap<HeaderName, usize>>>,
    /// The number of values.
    len: usize,
}

/// The map would hold more names than it may.
pub struct MaxSizeReached {
    _priv: (),
}

impl MaxSizeReached {
    const fn new() -> MaxSizeReached {
        MaxSizeReached { _priv: () }
    }
}

mod sealed {
    use super::{HeaderMap, HeaderName, InvalidHeaderName};

    /// How a key is looked up (`AsHeaderName`).
    pub trait AsName {
        fn find<T>(&self, map: &HeaderMap<T>) -> Option<usize>;
        fn to_name(&self) -> Result<HeaderName, InvalidHeaderName>;
        fn text(&self) -> &str;
    }

    /// How a key becomes a name to insert (`IntoHeaderName`).
    pub trait IntoName {
        fn into_name(self) -> HeaderName;
    }
}

/// A key a map can be read by: a `HeaderName` or text (any case).
pub trait AsHeaderName: sealed::AsName {}

/// A key a map can insert under: a `HeaderName` or a static string (any
/// case; panics if it is not a valid name).
pub trait IntoHeaderName: sealed::IntoName {}

impl sealed::AsName for HeaderName {
    #[inline]
    fn find<T>(&self, map: &HeaderMap<T>) -> Option<usize> {
        map.find(self)
    }
    fn to_name(&self) -> Result<HeaderName, InvalidHeaderName> {
        Ok(self.clone())
    }
    fn text(&self) -> &str {
        self.as_str()
    }
}
impl AsHeaderName for HeaderName {}

impl sealed::AsName for &HeaderName {
    #[inline]
    fn find<T>(&self, map: &HeaderMap<T>) -> Option<usize> {
        map.find(self)
    }
    fn to_name(&self) -> Result<HeaderName, InvalidHeaderName> {
        Ok((*self).clone())
    }
    fn text(&self) -> &str {
        self.as_str()
    }
}
impl AsHeaderName for &HeaderName {}

impl sealed::AsName for &str {
    #[inline]
    fn find<T>(&self, map: &HeaderMap<T>) -> Option<usize> {
        map.find_text(self.as_bytes())
    }
    fn to_name(&self) -> Result<HeaderName, InvalidHeaderName> {
        HeaderName::from_bytes(self.as_bytes())
    }
    fn text(&self) -> &str {
        self
    }
}
impl AsHeaderName for &str {}

impl sealed::AsName for String {
    #[inline]
    fn find<T>(&self, map: &HeaderMap<T>) -> Option<usize> {
        map.find_text(self.as_bytes())
    }
    fn to_name(&self) -> Result<HeaderName, InvalidHeaderName> {
        HeaderName::from_bytes(self.as_bytes())
    }
    fn text(&self) -> &str {
        self
    }
}
impl AsHeaderName for String {}

impl sealed::AsName for &String {
    #[inline]
    fn find<T>(&self, map: &HeaderMap<T>) -> Option<usize> {
        map.find_text(self.as_bytes())
    }
    fn to_name(&self) -> Result<HeaderName, InvalidHeaderName> {
        HeaderName::from_bytes(self.as_bytes())
    }
    fn text(&self) -> &str {
        self
    }
}
impl AsHeaderName for &String {}

impl sealed::IntoName for HeaderName {
    #[inline]
    fn into_name(self) -> HeaderName {
        self
    }
}
impl IntoHeaderName for HeaderName {}

impl sealed::IntoName for &HeaderName {
    #[inline]
    fn into_name(self) -> HeaderName {
        self.clone()
    }
}
impl IntoHeaderName for &HeaderName {}

impl sealed::IntoName for &'static str {
    #[inline]
    fn into_name(self) -> HeaderName {
        HeaderName::from_static_any_case(self).expect("static str is invalid name")
    }
}
impl IntoHeaderName for &'static str {}

impl HeaderMap {
    /// An empty map (no allocation).
    pub fn new() -> Self {
        HeaderMap::default()
    }
}

impl<T> Default for HeaderMap<T> {
    fn default() -> Self {
        HeaderMap {
            entries: Vec::new(),
            index: None,
            len: 0,
        }
    }
}

impl<T> HeaderMap<T> {
    /// An empty map with room for `capacity` names.
    ///
    /// # Panics
    ///
    /// If `capacity` is more than the map may hold.
    pub fn with_capacity(capacity: usize) -> HeaderMap<T> {
        Self::try_with_capacity(capacity).expect("size overflows MAX_SIZE")
    }

    /// An empty map with room for `capacity` names, or an error if that is
    /// more than a map may hold.
    pub fn try_with_capacity(capacity: usize) -> Result<HeaderMap<T>, MaxSizeReached> {
        if capacity > MAX_KEYS {
            return Err(MaxSizeReached::new());
        }
        Ok(HeaderMap {
            entries: Vec::with_capacity(capacity),
            index: None,
            len: 0,
        })
    }

    /// The number of values (a name with three values counts three).
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// The number of distinct names.
    #[inline]
    pub fn keys_len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes everything, keeping the allocation.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.index = None;
        self.len = 0;
    }

    /// How many names fit without reallocating.
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    /// Makes room for `additional` more names.
    ///
    /// # Panics
    ///
    /// If that would be more than the map may hold.
    pub fn reserve(&mut self, additional: usize) {
        self.try_reserve(additional)
            .expect("size overflows MAX_SIZE")
    }

    /// Makes room for `additional` more names, or an error if that would be
    /// more than the map may hold.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), MaxSizeReached> {
        if self.entries.len().saturating_add(additional) > MAX_KEYS {
            return Err(MaxSizeReached::new());
        }
        self.entries.reserve(additional);
        Ok(())
    }

    /// The first value of `key`.
    #[inline]
    pub fn get<K: AsHeaderName>(&self, key: K) -> Option<&T> {
        key.find(self).map(|i| &self.entries[i].value)
    }

    /// The first value of `key`, mutably.
    #[inline]
    pub fn get_mut<K: AsHeaderName>(&mut self, key: K) -> Option<&mut T> {
        key.find(self).map(move |i| &mut self.entries[i].value)
    }

    /// Every value of `key`, in order.
    #[inline]
    pub fn get_all<K: AsHeaderName>(&self, key: K) -> GetAll<'_, T> {
        GetAll {
            bucket: key.find(self).map(|i| &self.entries[i]),
        }
    }

    /// Whether `key` has a value.
    #[inline]
    pub fn contains_key<K: AsHeaderName>(&self, key: K) -> bool {
        key.find(self).is_some()
    }

    /// Every (name, value) pair: each name's values together, names in
    /// order.
    pub fn iter(&self) -> Iter<'_, T> {
        Iter {
            entries: self.entries.iter(),
            key: None,
            extra: [].iter(),
        }
    }

    /// Every (name, value) pair, the values mutably.
    pub fn iter_mut(&mut self) -> IterMut<'_, T> {
        IterMut {
            entries: self.entries.iter_mut(),
            current: None,
        }
    }

    /// Each name once, in order.
    pub fn keys(&self) -> Keys<'_, T> {
        Keys {
            inner: self.entries.iter(),
        }
    }

    /// Every value.
    pub fn values(&self) -> Values<'_, T> {
        Values { inner: self.iter() }
    }

    /// Every value, mutably.
    pub fn values_mut(&mut self) -> ValuesMut<'_, T> {
        ValuesMut {
            inner: self.iter_mut(),
        }
    }

    /// Empties the map, yielding each name with its first value and `None`
    /// with each further value.
    pub fn drain(&mut self) -> Drain<'_, T> {
        let entries = mem::take(&mut self.entries);
        self.clear();
        Drain {
            inner: IntoIter::new(entries),
            _map: PhantomData,
        }
    }

    /// The entry for `key`, to read or insert in place.
    ///
    /// # Panics
    ///
    /// If `key` is a static string that is not a valid name.
    pub fn entry<K: IntoHeaderName>(&mut self, key: K) -> Entry<'_, T> {
        self.entry_for(key.into_name())
    }

    /// The entry for `key`, or an error if it is not a valid name.
    pub fn try_entry<K: AsHeaderName>(
        &mut self,
        key: K,
    ) -> Result<Entry<'_, T>, InvalidHeaderName> {
        Ok(self.entry_for(key.to_name()?))
    }

    fn entry_for(&mut self, key: HeaderName) -> Entry<'_, T> {
        self.room_for_one().expect("size overflows MAX_SIZE");
        match self.find(&key) {
            Some(index) => Entry::Occupied(OccupiedEntry { map: self, index }),
            None => Entry::Vacant(VacantEntry { map: self, key }),
        }
    }

    /// Sets `key` to `val` alone, returning its previous first value (the
    /// name itself is kept).
    ///
    /// # Panics
    ///
    /// If the map is full.
    pub fn insert<K: IntoHeaderName>(&mut self, key: K, val: T) -> Option<T> {
        self.try_insert(key, val).expect("size overflows MAX_SIZE")
    }

    /// As `insert`, or an error if the map is full.
    pub fn try_insert<K: IntoHeaderName>(
        &mut self,
        key: K,
        val: T,
    ) -> Result<Option<T>, MaxSizeReached> {
        self.room_for_one()?;
        let key = key.into_name();
        match self.find(&key) {
            Some(i) => Ok(Some(self.replace(i, val))),
            None => {
                self.push(key, val)?;
                Ok(None)
            }
        }
    }

    /// Adds `value` after `key`'s other values; true if `key` had any.
    ///
    /// # Panics
    ///
    /// If the map is full.
    pub fn append<K: IntoHeaderName>(&mut self, key: K, value: T) -> bool {
        self.try_append(key, value)
            .expect("size overflows MAX_SIZE")
    }

    /// As `append`, or an error if the map is full.
    pub fn try_append<K: IntoHeaderName>(
        &mut self,
        key: K,
        value: T,
    ) -> Result<bool, MaxSizeReached> {
        self.room_for_one()?;
        let key = key.into_name();
        match self.find(&key) {
            Some(i) => {
                self.entries[i].extra.push(value);
                self.len += 1;
                Ok(true)
            }
            None => {
                self.push(key, value)?;
                Ok(false)
            }
        }
    }

    /// Removes `key`, returning its first value.
    pub fn remove<K: AsHeaderName>(&mut self, key: K) -> Option<T> {
        let i = key.find(self)?;
        Some(self.remove_at(i).value)
    }

    /// Keeps only the values for which `f` is true (called on every value,
    /// in order).
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&HeaderName, &mut T) -> bool,
    {
        let mut i = 0;
        while i < self.entries.len() {
            let Bucket { key, value, extra } = &mut self.entries[i];
            let keep_head = f(key, value);
            let before = extra.len();
            extra.retain_mut(|v| f(key, v));
            let dropped = before - extra.len();
            self.len -= dropped;
            if keep_head {
                i += 1;
            } else if !extra.is_empty() {
                // The next value takes the first's place.
                *value = extra.remove_first();
                self.len -= 1;
                i += 1;
            } else {
                // The last name moves here; look at it next.
                self.remove_at(i);
            }
        }
    }

    // ===== internals =====

    /// A full map takes nothing more, not even a value for a name it has
    /// (as in `http`, which makes room before it looks).
    #[inline]
    fn room_for_one(&self) -> Result<(), MaxSizeReached> {
        if self.entries.len() >= MAX_KEYS {
            return Err(MaxSizeReached::new());
        }
        Ok(())
    }

    /// The entry index of `name`.
    #[inline]
    fn find(&self, name: &HeaderName) -> Option<usize> {
        if let Some(index) = &self.index {
            return index.get(name).copied();
        }
        match name.tag() {
            CUSTOM => self.entries.iter().position(|b| b.key == *name),
            t => self.entries.iter().position(|b| b.key.tag() == t),
        }
    }

    /// The entry index of the name `text` spells, in any case.
    fn find_text(&self, text: &[u8]) -> Option<usize> {
        if let Some(index) = &self.index {
            let name = HeaderName::from_bytes(text).ok()?;
            return index.get(&name).copied();
        }
        match standard_any_case(text) {
            Some(t) => self.entries.iter().position(|b| b.key.tag() == t),
            None => self
                .entries
                .iter()
                .position(|b| b.key.tag() == CUSTOM && b.key.eq_ignore_case(text)),
        }
    }

    /// Appends a new name (not present) with one value.
    fn push(&mut self, key: HeaderName, value: T) -> Result<usize, MaxSizeReached> {
        if self.entries.len() >= MAX_KEYS {
            return Err(MaxSizeReached::new());
        }
        let at = self.entries.len();
        if let Some(index) = &mut self.index {
            index.insert(key.clone(), at);
        }
        self.entries.push(Bucket {
            key,
            value,
            extra: Extra::new(),
        });
        self.len += 1;
        if self.index.is_none() && self.entries.len() > INDEX_AT {
            let mut index = HashMap::with_capacity(self.entries.len() * 2);
            for (i, b) in self.entries.iter().enumerate() {
                index.insert(b.key.clone(), i);
            }
            self.index = Some(Box::new(index));
        }
        Ok(at)
    }

    /// Replaces entry `i`'s values with `value`, returning the first.
    fn replace(&mut self, i: usize, value: T) -> T {
        let b = &mut self.entries[i];
        self.len -= b.extra.len();
        b.extra.clear();
        mem::replace(&mut b.value, value)
    }

    /// Removes entry `i`; the last entry takes its place.
    fn remove_at(&mut self, i: usize) -> Bucket<T> {
        let b = self.entries.swap_remove(i);
        self.len -= 1 + b.extra.len();
        if let Some(index) = &mut self.index {
            index.remove(&b.key);
            if let Some(moved) = self.entries.get(i) {
                index.insert(moved.key.clone(), i);
            }
        }
        b
    }
}

// ===== Iterators =====

/// The (name, value) pairs of a map.
pub struct Iter<'a, T> {
    entries: slice::Iter<'a, Bucket<T>>,
    /// The current name, while it has further values to yield.
    key: Option<&'a HeaderName>,
    extra: slice::Iter<'a, T>,
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (&'a HeaderName, &'a T);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(key) = self.key {
            if let Some(v) = self.extra.next() {
                return Some((key, v));
            }
            self.key = None;
        }
        let b = self.entries.next()?;
        if !b.extra.is_empty() {
            self.key = Some(&b.key);
            self.extra = b.extra.iter();
        }
        Some((&b.key, &b.value))
    }

    /// At least one item for each name to come (as `http`: no upper bound).
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.entries.len() + self.extra.len(), None)
    }
}

impl<T> FusedIterator for Iter<'_, T> {}

impl<T> Clone for Iter<'_, T> {
    fn clone(&self) -> Self {
        Iter {
            entries: self.entries.clone(),
            key: self.key,
            extra: self.extra.clone(),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Iter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// The (name, value) pairs of a map, the values mutably.
pub struct IterMut<'a, T> {
    entries: slice::IterMut<'a, Bucket<T>>,
    current: Option<(&'a HeaderName, slice::IterMut<'a, T>)>,
}

impl<'a, T> Iterator for IterMut<'a, T> {
    type Item = (&'a HeaderName, &'a mut T);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some((key, extra)) = &mut self.current
            && let Some(v) = extra.next()
        {
            return Some((*key, v));
        }
        let Bucket { key, value, extra } = self.entries.next()?;
        let key: &'a HeaderName = key;
        self.current = Some((key, extra.iter_mut()));
        Some((key, value))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let extra = self.current.as_ref().map_or(0, |(_, e)| e.len());
        (self.entries.len() + extra, None)
    }
}

impl<T> FusedIterator for IterMut<'_, T> {}

impl<T> fmt::Debug for IterMut<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IterMut").finish_non_exhaustive()
    }
}

/// The names of a map, each once.
pub struct Keys<'a, T> {
    inner: slice::Iter<'a, Bucket<T>>,
}

impl<'a, T> Iterator for Keys<'a, T> {
    type Item = &'a HeaderName;

    #[inline]
    fn next(&mut self) -> Option<&'a HeaderName> {
        self.inner.next().map(|b| &b.key)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }

    fn nth(&mut self, n: usize) -> Option<&'a HeaderName> {
        self.inner.nth(n).map(|b| &b.key)
    }

    fn count(self) -> usize {
        self.inner.count()
    }

    fn last(self) -> Option<&'a HeaderName> {
        self.inner.last().map(|b| &b.key)
    }
}

impl<T> ExactSizeIterator for Keys<'_, T> {}
impl<T> FusedIterator for Keys<'_, T> {}

impl<T> fmt::Debug for Keys<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.inner.clone().map(|b| &b.key))
            .finish()
    }
}

/// The values of a map.
pub struct Values<'a, T> {
    inner: Iter<'a, T>,
}

impl<'a, T> Iterator for Values<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        self.inner.next().map(|(_, v)| v)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> FusedIterator for Values<'_, T> {}

impl<T: fmt::Debug> fmt::Debug for Values<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.inner.clone().map(|(_, v)| v))
            .finish()
    }
}

/// The values of a map, mutably.
pub struct ValuesMut<'a, T> {
    inner: IterMut<'a, T>,
}

impl<'a, T> Iterator for ValuesMut<'a, T> {
    type Item = &'a mut T;

    #[inline]
    fn next(&mut self) -> Option<&'a mut T> {
        self.inner.next().map(|(_, v)| v)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> FusedIterator for ValuesMut<'_, T> {}

impl<T> fmt::Debug for ValuesMut<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValuesMut").finish_non_exhaustive()
    }
}

/// A map's contents by value: each name with its first value, `None` with
/// each further value.
pub struct IntoIter<T> {
    entries: vec::IntoIter<Bucket<T>>,
    extra: vec::IntoIter<T>,
    remaining: usize,
}

impl<T> IntoIter<T> {
    fn new(entries: Vec<Bucket<T>>) -> Self {
        let remaining = entries.iter().map(|b| 1 + b.extra.len()).sum();
        IntoIter {
            entries: entries.into_iter(),
            extra: Vec::new().into_iter(),
            remaining,
        }
    }
}

impl<T> Iterator for IntoIter<T> {
    type Item = (Option<HeaderName>, T);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(v) = self.extra.next() {
            self.remaining -= 1;
            return Some((None, v));
        }
        let b = self.entries.next()?;
        self.extra = b.extra.into_vec().into_iter();
        self.remaining -= 1;
        Some((Some(b.key), b.value))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T> ExactSizeIterator for IntoIter<T> {}
impl<T> FusedIterator for IntoIter<T> {}

impl<T> fmt::Debug for IntoIter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntoIter").finish_non_exhaustive()
    }
}

/// A drained map's contents (see `HeaderMap::drain`).
pub struct Drain<'a, T> {
    inner: IntoIter<T>,
    _map: PhantomData<&'a mut HeaderMap<T>>,
}

impl<T> Iterator for Drain<'_, T> {
    type Item = (Option<HeaderName>, T);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> ExactSizeIterator for Drain<'_, T> {}
impl<T> FusedIterator for Drain<'_, T> {}

impl<T> fmt::Debug for Drain<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Drain").finish_non_exhaustive()
    }
}

/// Every value of one name (`HeaderMap::get_all`).
pub struct GetAll<'a, T> {
    bucket: Option<&'a Bucket<T>>,
}

impl<'a, T: 'a> GetAll<'a, T> {
    /// The values, in order.
    pub fn iter(&self) -> ValueIter<'a, T> {
        ValueIter::of(self.bucket)
    }
}

impl<T: PartialEq> PartialEq for GetAll<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<'a, T> IntoIterator for GetAll<'a, T> {
    type Item = &'a T;
    type IntoIter = ValueIter<'a, T>;

    fn into_iter(self) -> ValueIter<'a, T> {
        ValueIter::of(self.bucket)
    }
}

impl<'a, 'b: 'a, T> IntoIterator for &'b GetAll<'a, T> {
    type Item = &'a T;
    type IntoIter = ValueIter<'a, T>;

    fn into_iter(self) -> ValueIter<'a, T> {
        ValueIter::of(self.bucket)
    }
}

impl<T: fmt::Debug> fmt::Debug for GetAll<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetAll")
            .field("values", &self.iter())
            .finish()
    }
}

/// The values of one name.
pub struct ValueIter<'a, T> {
    first: Option<&'a T>,
    rest: slice::Iter<'a, T>,
}

impl<'a, T> ValueIter<'a, T> {
    fn of(bucket: Option<&'a Bucket<T>>) -> Self {
        match bucket {
            Some(b) => ValueIter {
                first: Some(&b.value),
                rest: b.extra.iter(),
            },
            None => ValueIter {
                first: None,
                rest: [].iter(),
            },
        }
    }
}

impl<'a, T: 'a> Iterator for ValueIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        match self.first.take() {
            Some(v) => Some(v),
            None => self.rest.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = usize::from(self.first.is_some()) + self.rest.len();
        (n, Some(n))
    }
}

impl<'a, T: 'a> DoubleEndedIterator for ValueIter<'a, T> {
    #[inline]
    fn next_back(&mut self) -> Option<&'a T> {
        match self.rest.next_back() {
            Some(v) => Some(v),
            None => self.first.take(),
        }
    }
}

impl<T> ExactSizeIterator for ValueIter<'_, T> {}
impl<T> FusedIterator for ValueIter<'_, T> {}

impl<T> Clone for ValueIter<'_, T> {
    fn clone(&self) -> Self {
        ValueIter {
            first: self.first,
            rest: self.rest.clone(),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for ValueIter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// The values of one name, mutably.
pub struct ValueIterMut<'a, T> {
    first: Option<&'a mut T>,
    rest: slice::IterMut<'a, T>,
}

impl<'a, T: 'a> Iterator for ValueIterMut<'a, T> {
    type Item = &'a mut T;

    #[inline]
    fn next(&mut self) -> Option<&'a mut T> {
        match self.first.take() {
            Some(v) => Some(v),
            None => self.rest.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = usize::from(self.first.is_some()) + self.rest.len();
        (n, Some(n))
    }
}

impl<'a, T: 'a> DoubleEndedIterator for ValueIterMut<'a, T> {
    #[inline]
    fn next_back(&mut self) -> Option<&'a mut T> {
        match self.rest.next_back() {
            Some(v) => Some(v),
            None => self.first.take(),
        }
    }
}

impl<T> ExactSizeIterator for ValueIterMut<'_, T> {}
impl<T> FusedIterator for ValueIterMut<'_, T> {}

impl<T> fmt::Debug for ValueIterMut<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValueIterMut").finish_non_exhaustive()
    }
}

/// The values one name had (`OccupiedEntry::insert_mult`,
/// `remove_entry_mult`).
pub struct ValueDrain<'a, T> {
    first: Option<T>,
    rest: vec::IntoIter<T>,
    _map: PhantomData<&'a mut T>,
}

impl<T> Iterator for ValueDrain<'_, T> {
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        match self.first.take() {
            Some(v) => Some(v),
            None => self.rest.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = usize::from(self.first.is_some()) + self.rest.len();
        (n, Some(n))
    }
}

impl<T> ExactSizeIterator for ValueDrain<'_, T> {}
impl<T> FusedIterator for ValueDrain<'_, T> {}

impl<T> fmt::Debug for ValueDrain<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValueDrain").finish_non_exhaustive()
    }
}

// ===== Entry =====

/// A name's place in a map, present or not (`HeaderMap::entry`).
pub enum Entry<'a, T: 'a> {
    /// The name is present.
    Occupied(OccupiedEntry<'a, T>),
    /// The name is absent.
    Vacant(VacantEntry<'a, T>),
}

/// An absent name's place.
pub struct VacantEntry<'a, T> {
    map: &'a mut HeaderMap<T>,
    key: HeaderName,
}

/// A present name's place.
pub struct OccupiedEntry<'a, T> {
    map: &'a mut HeaderMap<T>,
    index: usize,
}

impl<'a, T> Entry<'a, T> {
    /// The first value, inserting `default` if absent.
    ///
    /// # Panics
    ///
    /// If the map is full.
    pub fn or_insert(self, default: T) -> &'a mut T {
        self.or_try_insert(default)
            .expect("size overflows MAX_SIZE")
    }

    /// As `or_insert`, or an error if the map is full.
    pub fn or_try_insert(self, default: T) -> Result<&'a mut T, MaxSizeReached> {
        match self {
            Entry::Occupied(e) => Ok(e.into_mut()),
            Entry::Vacant(e) => e.try_insert(default),
        }
    }

    /// The first value, inserting `default()` if absent.
    ///
    /// # Panics
    ///
    /// If the map is full.
    pub fn or_insert_with<F: FnOnce() -> T>(self, default: F) -> &'a mut T {
        self.or_try_insert_with(default)
            .expect("size overflows MAX_SIZE")
    }

    /// As `or_insert_with`, or an error if the map is full.
    pub fn or_try_insert_with<F: FnOnce() -> T>(
        self,
        default: F,
    ) -> Result<&'a mut T, MaxSizeReached> {
        match self {
            Entry::Occupied(e) => Ok(e.into_mut()),
            Entry::Vacant(e) => e.try_insert(default()),
        }
    }

    /// The name.
    pub fn key(&self) -> &HeaderName {
        match self {
            Entry::Occupied(e) => e.key(),
            Entry::Vacant(e) => e.key(),
        }
    }
}

impl<'a, T> VacantEntry<'a, T> {
    /// The name.
    pub fn key(&self) -> &HeaderName {
        &self.key
    }

    /// Takes the name back.
    pub fn into_key(self) -> HeaderName {
        self.key
    }

    /// Inserts `value`, returning it in place.
    ///
    /// # Panics
    ///
    /// If the map is full.
    pub fn insert(self, value: T) -> &'a mut T {
        self.try_insert(value).expect("size overflows MAX_SIZE")
    }

    /// As `insert`, or an error if the map is full.
    pub fn try_insert(self, value: T) -> Result<&'a mut T, MaxSizeReached> {
        let at = self.map.push(self.key, value)?;
        Ok(&mut self.map.entries[at].value)
    }

    /// Inserts `value`, returning the now occupied entry.
    ///
    /// # Panics
    ///
    /// If the map is full.
    pub fn insert_entry(self, value: T) -> OccupiedEntry<'a, T> {
        self.try_insert_entry(value)
            .expect("size overflows MAX_SIZE")
    }

    /// As `insert_entry`, or an error if the map is full.
    pub fn try_insert_entry(self, value: T) -> Result<OccupiedEntry<'a, T>, MaxSizeReached> {
        let index = self.map.push(self.key, value)?;
        Ok(OccupiedEntry {
            map: self.map,
            index,
        })
    }
}

impl<'a, T> OccupiedEntry<'a, T> {
    /// The name.
    pub fn key(&self) -> &HeaderName {
        &self.map.entries[self.index].key
    }

    /// The first value.
    pub fn get(&self) -> &T {
        &self.map.entries[self.index].value
    }

    /// The first value, mutably.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.map.entries[self.index].value
    }

    /// The first value, for the map's lifetime.
    pub fn into_mut(self) -> &'a mut T {
        &mut self.map.entries[self.index].value
    }

    /// Sets the name's values to `value` alone, returning the first old one.
    pub fn insert(&mut self, value: T) -> T {
        self.map.replace(self.index, value)
    }

    /// Sets the name's values to `value` alone, returning all the old ones.
    pub fn insert_mult(&mut self, value: T) -> ValueDrain<'_, T> {
        let b = &mut self.map.entries[self.index];
        let extra = mem::replace(&mut b.extra, Extra::new()).into_vec();
        self.map.len -= extra.len();
        let first = mem::replace(&mut b.value, value);
        ValueDrain {
            first: Some(first),
            rest: extra.into_iter(),
            _map: PhantomData,
        }
    }

    /// Adds `value` after the name's other values.
    pub fn append(&mut self, value: T) {
        self.map.entries[self.index].extra.push(value);
        self.map.len += 1;
    }

    /// Removes the name, returning its first value.
    pub fn remove(self) -> T {
        self.map.remove_at(self.index).value
    }

    /// Removes the name, returning it and its first value.
    pub fn remove_entry(self) -> (HeaderName, T) {
        let b = self.map.remove_at(self.index);
        (b.key, b.value)
    }

    /// Removes the name, returning it and all its values.
    pub fn remove_entry_mult(self) -> (HeaderName, ValueDrain<'a, T>) {
        let b = self.map.remove_at(self.index);
        (
            b.key,
            ValueDrain {
                first: Some(b.value),
                rest: b.extra.into_vec().into_iter(),
                _map: PhantomData,
            },
        )
    }

    /// The name's values.
    pub fn iter(&self) -> ValueIter<'_, T> {
        ValueIter::of(Some(&self.map.entries[self.index]))
    }

    /// The name's values, mutably.
    pub fn iter_mut(&mut self) -> ValueIterMut<'_, T> {
        let b = &mut self.map.entries[self.index];
        ValueIterMut {
            first: Some(&mut b.value),
            rest: b.extra.iter_mut(),
        }
    }
}

impl<'a, T> IntoIterator for OccupiedEntry<'a, T> {
    type Item = &'a mut T;
    type IntoIter = ValueIterMut<'a, T>;

    fn into_iter(self) -> ValueIterMut<'a, T> {
        let b = &mut self.map.entries[self.index];
        ValueIterMut {
            first: Some(&mut b.value),
            rest: b.extra.iter_mut(),
        }
    }
}

impl<'a, 'b: 'a, T> IntoIterator for &'b OccupiedEntry<'a, T> {
    type Item = &'a T;
    type IntoIter = ValueIter<'a, T>;

    fn into_iter(self) -> ValueIter<'a, T> {
        self.iter()
    }
}

impl<'a, 'b: 'a, T> IntoIterator for &'b mut OccupiedEntry<'a, T> {
    type Item = &'a mut T;
    type IntoIter = ValueIterMut<'a, T>;

    fn into_iter(self) -> ValueIterMut<'a, T> {
        self.iter_mut()
    }
}

impl<T: fmt::Debug> fmt::Debug for Entry<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Occupied(e) => f.debug_tuple("Occupied").field(e).finish(),
            Entry::Vacant(e) => f.debug_tuple("Vacant").field(e).finish(),
        }
    }
}

impl<T> fmt::Debug for VacantEntry<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VacantEntry")
            .field("key", &self.key)
            .finish()
    }
}

impl<T: fmt::Debug> fmt::Debug for OccupiedEntry<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OccupiedEntry")
            .field("key", self.key())
            .field("values", &self.iter())
            .finish()
    }
}

// ===== Traits =====

impl<'a, T> IntoIterator for &'a HeaderMap<T> {
    type Item = (&'a HeaderName, &'a T);
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Iter<'a, T> {
        self.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut HeaderMap<T> {
    type Item = (&'a HeaderName, &'a mut T);
    type IntoIter = IterMut<'a, T>;

    fn into_iter(self) -> IterMut<'a, T> {
        self.iter_mut()
    }
}

impl<T> IntoIterator for HeaderMap<T> {
    type Item = (Option<HeaderName>, T);
    type IntoIter = IntoIter<T>;

    fn into_iter(self) -> IntoIter<T> {
        IntoIter::new(self.entries)
    }
}

impl<T> FromIterator<(HeaderName, T)> for HeaderMap<T> {
    fn from_iter<I: IntoIterator<Item = (HeaderName, T)>>(iter: I) -> Self {
        let mut map = HeaderMap::default();
        map.extend(iter);
        map
    }
}

/// Appends every pair.
impl<T> Extend<(HeaderName, T)> for HeaderMap<T> {
    fn extend<I: IntoIterator<Item = (HeaderName, T)>>(&mut self, iter: I) {
        let iter = iter.into_iter();
        let hint = if self.is_empty() {
            iter.size_hint().0
        } else {
            iter.size_hint().0.div_ceil(2)
        };
        let room = MAX_KEYS.saturating_sub(self.entries.len());
        self.reserve(hint.min(room));
        for (k, v) in iter {
            self.append(k, v);
        }
    }
}

/// A `Some(name)` replaces that name's values with this one; a `None`
/// value goes after the previous name's.
///
/// # Panics
///
/// If the first item has no name.
impl<T> Extend<(Option<HeaderName>, T)> for HeaderMap<T> {
    fn extend<I: IntoIterator<Item = (Option<HeaderName>, T)>>(&mut self, iter: I) {
        let mut iter = iter.into_iter();
        let hint = if self.is_empty() {
            iter.size_hint().0
        } else {
            iter.size_hint().0.div_ceil(2)
        };
        let room = MAX_KEYS.saturating_sub(self.entries.len());
        self.reserve(hint.min(room));
        let mut at = match iter.next() {
            Some((Some(key), val)) => self.set(key, val),
            Some((None, _)) => panic!("expected a header name, but got None"),
            None => return,
        };
        for (key, val) in iter {
            match key {
                Some(key) => at = self.set(key, val),
                None => {
                    self.entries[at].extra.push(val);
                    self.len += 1;
                }
            }
        }
    }
}

impl<T> HeaderMap<T> {
    /// Sets `key` to `val` alone; its entry index.
    fn set(&mut self, key: HeaderName, val: T) -> usize {
        self.room_for_one().expect("size overflows MAX_SIZE");
        match self.find(&key) {
            Some(i) => {
                self.replace(i, val);
                i
            }
            None => self.push(key, val).expect("size overflows MAX_SIZE"),
        }
    }
}

/// Builds a map one field after another, as a parsed header block gives
/// them: what `append` does, but whether a standard name is present is a
/// bit, not a scan of the names so far (custom names are still looked up,
/// and only once one is present), and room is reserved once.
pub struct HeaderMapBuilder<T = HeaderValue> {
    map: HeaderMap<T>,
    /// The standard names present, by tag.
    standard: u128,
    /// Whether a custom name is present.
    custom: bool,
}

const _: () = assert!(super::standard::COUNT <= 128);

impl<T> HeaderMapBuilder<T> {
    /// A builder with room for `capacity` names (at most the map's limit).
    pub fn with_capacity(capacity: usize) -> HeaderMapBuilder<T> {
        HeaderMapBuilder {
            map: HeaderMap::with_capacity(capacity.min(MAX_KEYS)),
            standard: 0,
            custom: false,
        }
    }

    /// Adds `value` after `key`'s other values, as `HeaderMap::try_append`.
    #[inline]
    pub fn append(&mut self, key: HeaderName, value: T) -> Result<(), MaxSizeReached> {
        self.map.room_for_one()?;
        let tag = key.tag();
        let seen = if tag == CUSTOM {
            mem::replace(&mut self.custom, true)
        } else {
            let bit = 1u128 << tag;
            let seen = self.standard & bit != 0;
            self.standard |= bit;
            seen
        };
        match seen.then(|| self.map.find(&key)).flatten() {
            Some(i) => {
                self.map.entries[i].extra.push(value);
                self.map.len += 1;
            }
            // Below the size that keeps an index, a new name is a push in
            // place (`push` also keeps the index; room was made above).
            None if self.map.index.is_none() && self.map.entries.len() < INDEX_AT => {
                self.map.entries.push(Bucket {
                    key,
                    value,
                    extra: Extra::new(),
                });
                self.map.len += 1;
            }
            None => {
                self.map.push(key, value)?;
            }
        }
        Ok(())
    }

    /// The map.
    #[inline]
    pub fn finish(self) -> HeaderMap<T> {
        self.map
    }
}

/// Equal when both hold the same values under the same names (in the same
/// order per name; the order of names does not matter).
impl<T: PartialEq> PartialEq for HeaderMap<T> {
    fn eq(&self, other: &HeaderMap<T>) -> bool {
        self.len() == other.len()
            && self
                .keys()
                .all(|key| self.get_all(key) == other.get_all(key))
    }
}

impl<T: Eq> Eq for HeaderMap<T> {}

impl<T: fmt::Debug> fmt::Debug for HeaderMap<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// The first value of a name.
///
/// # Panics
///
/// If the name is absent.
impl<K: AsHeaderName, T> ops::Index<K> for HeaderMap<T> {
    type Output = T;

    fn index(&self, key: K) -> &T {
        match key.find(self) {
            Some(i) => &self.entries[i].value,
            None => panic!("no entry found for key {:?}", sealed::AsName::text(&key)),
        }
    }
}

impl fmt::Debug for MaxSizeReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaxSizeReached").finish()
    }
}

impl fmt::Display for MaxSizeReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("max size reached")
    }
}

impl Error for MaxSizeReached {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::HeaderValueBlock;

    /// The builder makes the map `append` makes: names in first-seen
    /// order, each name's values in order, standard and custom, repeated
    /// and not, below and past the size that keeps an index.
    #[test]
    fn builder_matches_append() {
        let names = [
            "server",
            "x-a",
            "set-cookie",
            "etag",
            "X-A",
            "Set-Cookie",
            "x-b",
            "vary",
            "x-a",
        ];
        for n in [0, 1, 5, 9, 40, 200] {
            let mut by_append = HeaderMap::new();
            let mut builder = HeaderMapBuilder::with_capacity(n);
            for i in 0..n {
                let text = match i % 7 {
                    6 => format!("x-many-{}", i / 3),
                    k => names[(i + k) % names.len()].to_string(),
                };
                let name = HeaderName::from_bytes(text.as_bytes()).unwrap();
                let value = HeaderValue::from_str(&i.to_string()).unwrap();
                by_append.append(name.clone(), value.clone());
                builder.append(name, value).unwrap();
            }
            let built = builder.finish();
            assert_eq!(built.len(), by_append.len());
            assert!(built.iter().eq(by_append.iter()), "{n}");
            for key in by_append.keys() {
                assert!(built.get_all(key).iter().eq(by_append.get_all(key).iter()));
            }
        }
    }

    /// Custom names either side of the length held in place (22 bytes),
    /// each made three ways (parsed from uppercase, parsed from lowercase,
    /// static), meet in one map below and past the size that keeps a hash
    /// index: one entry per name whichever way it was made, found by any
    /// of the others or by text in any case, equal and hashed alike.
    #[test]
    fn names_held_in_place_or_shared_meet_in_one_map() {
        use std::hash::BuildHasher;
        let state = std::collections::hash_map::RandomState::new();
        for count in [6, 40] {
            let texts: Vec<String> = (0..count)
                .map(|i| {
                    let mut t = format!("x-{i:03}-");
                    while t.len() < 20 + i % 6 {
                        t.push('a');
                    }
                    t
                })
                .collect();
            let ways = |t: &str| {
                let leaked: &'static str = Box::leak(t.to_string().into_boxed_str());
                [
                    HeaderName::from_bytes(t.to_ascii_uppercase().as_bytes()).unwrap(),
                    HeaderName::from_bytes(t.as_bytes()).unwrap(),
                    HeaderName::from_static(leaked),
                ]
            };
            let mut map = HeaderMap::new();
            for (i, t) in texts.iter().enumerate() {
                map.append(ways(t)[i % 3].clone(), HeaderValue::from(i));
            }
            for (i, t) in texts.iter().enumerate() {
                map.append(ways(t)[(i + 1) % 3].clone(), HeaderValue::from(i + 1000));
            }
            assert_eq!(map.keys_len(), count);
            assert_eq!(map.len(), 2 * count);
            for (i, t) in texts.iter().enumerate() {
                let names = ways(t);
                for n in &names {
                    assert_eq!(n.as_str(), t);
                    assert_eq!(*n, names[0]);
                    assert_eq!(state.hash_one(n), state.hash_one(&names[0]));
                    let all: Vec<_> = map.get_all(n).iter().cloned().collect();
                    assert_eq!(
                        all,
                        [HeaderValue::from(i), HeaderValue::from(i + 1000)],
                        "{t}"
                    );
                }
                assert_eq!(
                    map.get(t.to_ascii_uppercase().as_str()),
                    Some(&HeaderValue::from(i))
                );
            }
            let copy = map.clone();
            assert!(copy == map);
            assert!(copy.keys().eq(map.keys()));
            let mut less = map.clone();
            for t in texts.iter().step_by(2) {
                assert!(less.remove(t.as_str()).is_some());
            }
            for (i, t) in texts.iter().enumerate() {
                assert_eq!(less.contains_key(t.as_str()), i % 2 == 1, "{t}");
            }
        }
    }

    #[test]
    fn value_block_is_checked_once_and_sliced() {
        let block =
            HeaderValueBlock::new(bytes::Bytes::from_static(b"text/plain\xffgzip")).unwrap();
        assert_eq!(block.value(0..10), "text/plain");
        assert_eq!(block.value(11..15), "gzip");
        assert_eq!(block.value(10..11).as_bytes(), b"\xff");
        for bad in [&b"a\rb"[..], b"\n", b"\0", b"x\x7f", b"\x1f"] {
            assert!(HeaderValueBlock::new(bytes::Bytes::copy_from_slice(bad)).is_err());
        }
        assert!(HeaderValueBlock::new(bytes::Bytes::from_static(b"a\tb ")).is_ok());
    }
}
