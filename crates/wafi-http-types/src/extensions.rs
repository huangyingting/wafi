//! A request's or response's extensions: one value per type, as
//! `http::Extensions`. Nothing is allocated until the first insert.

use std::any::{Any, TypeId, type_name};
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};

type AnyMap = HashMap<TypeId, Box<dyn AnyClone + Send + Sync>, BuildHasherDefault<IdHasher>>;

/// A `TypeId` is already a hash: it is used as it is.
#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        // TypeId hashes through write_u64; fold anything else in.
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u64(&mut self, id: u64) {
        self.0 = id;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// A map from a type to one value of it.
#[derive(Clone, Default)]
pub struct Extensions {
    map: Option<Box<AnyMap>>,
}

impl Extensions {
    /// An empty map (no allocation).
    #[inline]
    pub fn new() -> Extensions {
        Extensions { map: None }
    }

    /// Inserts a value, returning the previous one of its type.
    pub fn insert<T: Clone + Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
        self.map
            .get_or_insert_with(Box::default)
            .insert(TypeId::of::<T>(), Box::new(val))
            .and_then(|old| old.into_any().downcast().ok().map(|old| *old))
    }

    /// The value of type `T`.
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.map
            .as_ref()?
            .get(&TypeId::of::<T>())
            .and_then(|val| (**val).as_any().downcast_ref())
    }

    /// The value of type `T`, mutably.
    pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
        self.map
            .as_mut()?
            .get_mut(&TypeId::of::<T>())
            .and_then(|val| (**val).as_any_mut().downcast_mut())
    }

    /// The value of type `T`, inserting `value` first if there is none.
    pub fn get_or_insert<T: Clone + Send + Sync + 'static>(&mut self, value: T) -> &mut T {
        self.get_or_insert_with(|| value)
    }

    /// The value of type `T`, inserting `f()` first if there is none.
    pub fn get_or_insert_with<T: Clone + Send + Sync + 'static, F: FnOnce() -> T>(
        &mut self,
        f: F,
    ) -> &mut T {
        let val = self
            .map
            .get_or_insert_with(Box::default)
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(f()));
        (**val)
            .as_any_mut()
            .downcast_mut()
            .expect("the entry of TypeId::of::<T>() holds a T")
    }

    /// The value of type `T`, inserting `T::default()` first if there is none.
    pub fn get_or_insert_default<T: Default + Clone + Send + Sync + 'static>(&mut self) -> &mut T {
        self.get_or_insert_with(T::default)
    }

    /// Removes and returns the value of type `T`.
    pub fn remove<T: Send + Sync + 'static>(&mut self) -> Option<T> {
        self.map
            .as_mut()?
            .remove(&TypeId::of::<T>())
            .and_then(|val| val.into_any().downcast().ok().map(|val| *val))
    }

    /// Removes every value (keeping the allocation).
    #[inline]
    pub fn clear(&mut self) {
        if let Some(map) = &mut self.map {
            map.clear();
        }
    }

    /// Whether there is no value.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.as_ref().is_none_or(|map| map.is_empty())
    }

    /// How many values there are.
    #[inline]
    pub fn len(&self) -> usize {
        self.map.as_ref().map_or(0, |map| map.len())
    }

    /// Moves `other`'s values in, replacing values of the same types.
    pub fn extend(&mut self, other: Self) {
        let Some(other) = other.map else {
            return;
        };
        match &mut self.map {
            Some(map) => map.extend(*other),
            None => self.map = Some(other),
        }
    }
}

/// The set of the values' type names.
impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct TypeName(&'static str);
        impl fmt::Debug for TypeName {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0)
            }
        }
        let mut set = f.debug_set();
        if let Some(map) = &self.map {
            set.entries(map.values().map(|val| TypeName((**val).type_name())));
        }
        set.finish()
    }
}

trait AnyClone: Any {
    fn clone_box(&self) -> Box<dyn AnyClone + Send + Sync>;
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
    fn type_name(&self) -> &'static str;
}

impl<T: Clone + Send + Sync + 'static> AnyClone for T {
    fn clone_box(&self) -> Box<dyn AnyClone + Send + Sync> {
        Box::new(self.clone())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
    fn type_name(&self) -> &'static str {
        type_name::<T>()
    }
}

impl Clone for Box<dyn AnyClone + Send + Sync> {
    fn clone(&self) -> Self {
        (**self).clone_box()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_value_per_type() {
        #[derive(Clone, Debug, PartialEq)]
        struct Mine(i32);
        let mut ext = Extensions::new();
        assert!(ext.is_empty() && format!("{ext:?}") == "{}");
        assert_eq!(ext.insert(5i32), None);
        assert_eq!(ext.insert(6i32), Some(5));
        ext.insert(Mine(10));
        assert_eq!(ext.get::<i32>(), Some(&6));
        *ext.get_mut::<i32>().unwrap() += 1;
        let copy = ext.clone();
        assert_eq!(ext.remove::<i32>(), Some(7));
        assert_eq!(ext.get::<i32>(), None);
        assert_eq!(copy.get::<i32>(), Some(&7));
        assert_eq!(copy.get(), Some(&Mine(10)));
        assert_eq!(ext.len(), 1);
        let mut more = Extensions::new();
        more.insert(true);
        ext.extend(more);
        assert_eq!(ext.get::<bool>(), Some(&true));
        assert_eq!(*ext.get_or_insert_default::<u8>(), 0);
        ext.clear();
        assert!(ext.is_empty());
    }
}
