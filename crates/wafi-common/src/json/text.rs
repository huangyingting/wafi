//! Typed values read straight from JSON text (serde's `Deserializer` over
//! the reader): no `Value` in between, strings without escapes lent from
//! the text. Arrays and objects nest at most 127 deep, as values do.

use serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor};

use super::read::{Error, Reader, Str};
use super::value::N;

/// Arrays and objects nested this deep are refused (127 deep are read).
const MAX_DEPTH: usize = 128;

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn expect(&mut self, word: &[u8]) -> Result<(), Error> {
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(())
        } else {
            Err(self.error("expected a value"))
        }
    }

    /// Opens an array or object (at its bracket), counting the depth.
    fn open(&mut self) -> Result<(), Error> {
        if self.depth + 1 >= MAX_DEPTH {
            return Err(self.error("recursion limit exceeded"));
        }
        self.depth += 1;
        self.at += 1;
        Ok(())
    }

    /// Closes an array or object: its closing bracket must come next.
    fn close(&mut self, bracket: u8) -> Result<(), Error> {
        self.space();
        if self.peek() != Some(bracket) {
            return Err(self.error(if bracket == b']' {
                "expected `,` or `]`"
            } else {
                "expected `,` or `}`"
            }));
        }
        self.at += 1;
        self.depth -= 1;
        Ok(())
    }

    fn visit_str<'de, V: Visitor<'de>>(&mut self, visitor: V) -> Result<V::Value, Error>
    where
        'a: 'de,
    {
        match self.str_parts()? {
            Str::Lent(s) => visitor.visit_borrowed_str(s),
            Str::Unescaped => visitor.visit_str(&self.unescaped),
        }
    }
}

impl<'de> de::Deserializer<'de> for &mut Reader<'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.peek() {
            Some(b'"') => self.visit_str(visitor),
            Some(b'-' | b'0'..=b'9') => match self.number_n()? {
                N::PosInt(v) => visitor.visit_u64(v),
                N::NegInt(v) => visitor.visit_i64(v),
                N::Float(v) => visitor.visit_f64(v),
            },
            Some(b'n') => {
                self.expect(b"null")?;
                visitor.visit_unit()
            }
            Some(b't') => {
                self.expect(b"true")?;
                visitor.visit_bool(true)
            }
            Some(b'f') => {
                self.expect(b"false")?;
                visitor.visit_bool(false)
            }
            Some(b'[') => {
                self.open()?;
                let value = visitor.visit_seq(Items {
                    reader: &mut *self,
                    first: true,
                })?;
                self.close(b']')?;
                Ok(value)
            }
            Some(b'{') => {
                self.open()?;
                let value = visitor.visit_map(Members {
                    reader: &mut *self,
                    first: true,
                })?;
                self.close(b'}')?;
                Ok(value)
            }
            Some(_) => Err(self.error("expected a value")),
            None => Err(self.error("EOF while parsing a value")),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.peek() == Some(b'n') {
            self.expect(b"null")?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        match self.peek() {
            // A unit variant, by name.
            Some(b'"') => match self.str_parts()? {
                Str::Lent(s) => visitor.visit_enum(s.into_deserializer()),
                Str::Unescaped => {
                    let name = self.unescaped.clone();
                    visitor.visit_enum(name.into_deserializer())
                }
            },
            // `{"Variant": value}`.
            Some(b'{') => {
                self.open()?;
                self.space();
                let value = visitor.visit_enum(Variant { reader: &mut *self })?;
                self.close(b'}')?;
                Ok(value)
            }
            _ => Err(self.error("expected a string or an object")),
        }
    }

    /// A float beyond `f32`'s range is an error, not an infinity.
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if !matches!(self.peek(), Some(b'-' | b'0'..=b'9')) {
            return self.deserialize_any(visitor);
        }
        let start = self.at;
        match self.number_n()? {
            N::PosInt(v) => visitor.visit_u64(v),
            N::NegInt(v) => visitor.visit_i64(v),
            N::Float(v) => {
                let narrow = v as f32;
                if narrow.is_infinite() {
                    self.at = start;
                    return Err(self.error("number out of range"));
                }
                visitor.visit_f32(narrow)
            }
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.peek() == Some(b'"') {
            match self.str_parts()? {
                Str::Lent(s) => visitor.visit_borrowed_bytes(s.as_bytes()),
                Str::Unescaped => visitor.visit_bytes(self.unescaped.as_bytes()),
            }
        } else {
            self.deserialize_any(visitor)
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_bytes(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f64 char str string
        unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
}

/// Whether `s` is a JSON number (`integer` with no fraction or exponent,
/// and not `-0`, which JSON reads as a float).
fn json_number(s: &str, integer: bool) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if integer {
        return i == b.len() && s != "-0";
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        let digits = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == digits {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let digits = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == digits {
            return false;
        }
    }
    i == b.len()
}

/// An array's items.
struct Items<'r, 'de> {
    reader: &'r mut Reader<'de>,
    first: bool,
}

impl<'de> de::SeqAccess<'de> for Items<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        let r = &mut *self.reader;
        r.space();
        if std::mem::take(&mut self.first) {
            if r.peek() == Some(b']') {
                return Ok(None);
            }
        } else {
            match r.peek() {
                Some(b',') => {
                    r.at += 1;
                    r.space();
                    if r.peek() == Some(b']') {
                        return Err(r.error("trailing comma"));
                    }
                }
                Some(b']') => return Ok(None),
                _ => return Err(r.error("expected `,` or `]`")),
            }
        }
        seed.deserialize(&mut *r).map(Some)
    }
}

/// An object's members.
struct Members<'r, 'de> {
    reader: &'r mut Reader<'de>,
    first: bool,
}

impl<'de> de::MapAccess<'de> for Members<'_, 'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let r = &mut *self.reader;
        r.space();
        if std::mem::take(&mut self.first) {
            if r.peek() == Some(b'}') {
                return Ok(None);
            }
        } else {
            match r.peek() {
                Some(b',') => {
                    r.at += 1;
                    r.space();
                }
                Some(b'}') => return Ok(None),
                _ => return Err(r.error("expected `,` or `}`")),
            }
        }
        if r.peek() != Some(b'"') {
            return Err(r.error("expected a key"));
        }
        let key = seed.deserialize(Key { reader: &mut *r })?;
        r.space();
        if r.peek() != Some(b':') {
            return Err(r.error("expected `:`"));
        }
        r.at += 1;
        Ok(Some(key))
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let r = &mut *self.reader;
        r.space();
        seed.deserialize(&mut *r)
    }
}

/// An object key: a string, or (when a number, a boolean or a unit variant
/// is asked for) what its text says.
struct Key<'r, 'de> {
    reader: &'r mut Reader<'de>,
}

macro_rules! key_parses {
    ($($method:ident => $visit:ident, $integer:expr),*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            let r = self.reader;
            let text = match r.str_parts()? {
                Str::Lent(s) => s,
                Str::Unescaped => r.unescaped.as_str(),
            };
            // A number in a key is read as JSON reads numbers.
            let parsed = if json_number(text, $integer) { text.parse().ok() } else { None };
            match parsed {
                Some(v) => visitor.$visit(v),
                None => Err(r.error("invalid number in a key")),
            }
        }
    )*};
}

impl<'de> de::Deserializer<'de> for Key<'_, 'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.reader.visit_str(visitor)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let r = self.reader;
        let text = match r.str_parts()? {
            Str::Lent(s) => s,
            Str::Unescaped => r.unescaped.as_str(),
        };
        match text {
            "true" => visitor.visit_bool(true),
            "false" => visitor.visit_bool(false),
            _ => Err(r.error("invalid boolean in a key")),
        }
    }

    key_parses! {
        deserialize_i8 => visit_i8, true, deserialize_i16 => visit_i16, true,
        deserialize_i32 => visit_i32, true, deserialize_i64 => visit_i64, true,
        deserialize_i128 => visit_i128, true,
        deserialize_u8 => visit_u8, true, deserialize_u16 => visit_u16, true,
        deserialize_u32 => visit_u32, true, deserialize_u64 => visit_u64, true,
        deserialize_u128 => visit_u128, true,
        deserialize_f32 => visit_f32, false, deserialize_f64 => visit_f64, false
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let r = self.reader;
        match r.str_parts()? {
            Str::Lent(s) => visitor.visit_enum(s.into_deserializer()),
            Str::Unescaped => {
                let name = r.unescaped.clone();
                visitor.visit_enum(name.into_deserializer())
            }
        }
    }

    serde::forward_to_deserialize_any! {
        char str string bytes byte_buf unit unit_struct seq tuple tuple_struct
        map struct identifier ignored_any
    }
}

/// `{"Variant": value}`: the name, then the value.
struct Variant<'r, 'de> {
    reader: &'r mut Reader<'de>,
}

impl<'de> de::EnumAccess<'de> for Variant<'_, 'de> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self), Error> {
        let r = &mut *self.reader;
        if r.peek() != Some(b'"') {
            return Err(r.error("expected a variant name"));
        }
        let name = seed.deserialize(Key { reader: &mut *r })?;
        r.space();
        if r.peek() != Some(b':') {
            return Err(r.error("expected `:`"));
        }
        r.at += 1;
        r.space();
        Ok((name, self))
    }
}

impl<'de> de::VariantAccess<'de> for Variant<'_, 'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        de::Deserialize::deserialize(&mut *self.reader)
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, Error> {
        seed.deserialize(&mut *self.reader)
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_seq(&mut *self.reader, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_map(&mut *self.reader, visitor)
    }
}
