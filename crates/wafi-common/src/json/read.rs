//! Reading JSON text into a [`Value`]: strict
//! RFC 8259, arrays and objects nested at most 127 deep, a repeated key's
//! last value kept, lone surrogate escapes and raw control characters
//! refused, integers as `u64` or (negative) `i64` and anything else as a
//! finite `f64` (`-0` and integers out of range too; a number too large
//! for `f64` is an error).
//!
//! It shares the JSON Schema reader's scanning (`json_schema::json::scan`):
//! the document is checked to be UTF-8 at once, and the plain run of each
//! string is found a vector at a time. Arrays and objects are gathered on
//! a per-thread stack, so each array gets one allocation of its size and
//! each object is built from its members sorted (no inserts one by one).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::DeserializeOwned;

use super::value::{Map, N, Number, Value};
use crate::json_schema::json::scan;

/// Arrays and objects nested this deep are refused (127 deep are read).
const MAX_DEPTH: usize = 128;

/// What kind of error an [`Error`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// The text is not JSON.
    Syntax,
    /// The text ended before its value did.
    Eof,
    /// JSON, but not what was asked for (a type, a field, a range).
    Data,
    /// Writing failed.
    Io,
}

/// An error reading, writing or converting JSON.
#[derive(Clone, PartialEq, Eq)]
pub struct Error {
    category: Category,
    message: String,
    /// Where in the text (from 1), or 0 when the error is not in text.
    line: usize,
    column: usize,
}

impl Error {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Error {
            category: Category::Data,
            message: message.into(),
            line: 0,
            column: 0,
        }
    }

    pub(super) fn io(message: impl Into<String>) -> Self {
        Error {
            category: Category::Io,
            ..Error::new(message)
        }
    }

    pub fn classify(&self) -> Category {
        self.category
    }

    pub fn is_syntax(&self) -> bool {
        self.category == Category::Syntax
    }

    pub fn is_eof(&self) -> bool {
        self.category == Category::Eof
    }

    pub fn is_data(&self) -> bool {
        self.category == Category::Data
    }

    pub fn is_io(&self) -> bool {
        self.category == Category::Io
    }

    /// The line of the text where the error is (from 1), or 0.
    pub fn line(&self) -> usize {
        self.line
    }

    /// The column (a byte count from 1), or 0.
    pub fn column(&self) -> usize {
        self.column
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(
                f,
                "{} at line {} column {}",
                self.message, self.line, self.column
            )
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Error({:?}, line: {}, column: {})",
            self.message, self.line, self.column
        )
    }
}

impl std::error::Error for Error {}

impl serde::de::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Error::new(message.to_string())
    }
}

impl serde::ser::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Error::new(message.to_string())
    }
}

/// A `T` read from JSON text: a [`Value`] by the value reader (arrays and
/// objects built at once), anything else straight from the text (strings
/// without escapes lent, not copied).
pub fn from_str<T: DeserializeOwned + 'static>(text: &str) -> Result<T, Error> {
    read_as(text.as_bytes(), text)
}

/// [`from_str`], of bytes (which must be UTF-8).
pub fn from_slice<T: DeserializeOwned + 'static>(bytes: &[u8]) -> Result<T, Error> {
    let text = scan::Path::chosen()
        .text(bytes)
        .map_err(|e| at(bytes, e.valid_up_to(), "invalid UTF-8"))?;
    read_as(bytes, text)
}

/// Like [`from_str::<Value>`], except duplicate keys in any JSON object at
/// any nesting depth are rejected as a syntax error (RFC 8259 §4).
pub fn from_str_unique(text: &str) -> Result<Value, Error> {
    read_unique(text.as_bytes(), text)
}

/// Like [`from_slice::<Value>`], except duplicate keys in any JSON object at
/// any nesting depth are rejected as a syntax error (RFC 8259 §4).
pub fn from_slice_unique(bytes: &[u8]) -> Result<Value, Error> {
    let text = scan::Path::chosen()
        .text(bytes)
        .map_err(|e| at(bytes, e.valid_up_to(), "invalid UTF-8"))?;
    read_unique(bytes, text)
}

/// The values of a text holding several in a row (whitespace between
/// them, as a JSON stream), in order.
pub fn from_str_many(text: &str) -> Result<Vec<Value>, Error> {
    let mut reader = Reader::new(text.as_bytes(), text);
    let mut values = Vec::new();
    loop {
        reader.space();
        if reader.at == text.len() {
            return Ok(values);
        }
        values.push(reader.value(0)?);
    }
}

/// `bytes` (which must be UTF-8) read into `seed` as they are parsed (a
/// streaming read: every member of every object reaches the seed, repeated
/// keys too, and what comes before an error has reached it), then nothing
/// but whitespace. Bytes that are not UTF-8 are an error where they start,
/// the text before them read as usual (a body cut inside a character is
/// still read up to the cut).
pub fn from_slice_seed<'a, S: serde::de::DeserializeSeed<'a>>(
    bytes: &'a [u8],
    seed: S,
) -> Result<S::Value, Error> {
    let (text, valid) = match scan::Path::chosen().text(bytes) {
        Ok(text) => (text, bytes.len()),
        Err(e) => {
            let valid = e.valid_up_to();
            let text = std::str::from_utf8(&bytes[..valid]).expect("UTF-8 up to there");
            (text, valid)
        }
    };
    let mut reader = Reader::new(&bytes[..valid], text);
    reader.space();
    let read = seed.deserialize(&mut reader);
    if valid < bytes.len() {
        // (Whatever the reader made of the text before.)
        return Err(at(bytes, valid, "invalid UTF-8"));
    }
    let value = read?;
    reader.space();
    if reader.at != bytes.len() {
        return Err(reader.error("trailing characters"));
    }
    Ok(value)
}

fn read_as<T: DeserializeOwned + 'static>(bytes: &[u8], text: &str) -> Result<T, Error> {
    if std::any::TypeId::of::<T>() == std::any::TypeId::of::<Value>() {
        let mut slot = Some(read(bytes, text)?);
        let same = (&mut slot as &mut dyn std::any::Any)
            .downcast_mut::<Option<T>>()
            .expect("T is Value");
        return Ok(same.take().expect("the value is there"));
    }
    let mut reader = Reader::new(bytes, text);
    reader.space();
    let value = T::deserialize(&mut reader)?;
    reader.space();
    if reader.at != bytes.len() {
        return Err(reader.error("trailing characters"));
    }
    Ok(value)
}

/// An error at byte `offset` of `bytes`.
fn at(bytes: &[u8], offset: usize, message: &str) -> Error {
    let before = &bytes[..offset.min(bytes.len())];
    let line = 1 + before.iter().filter(|&&b| b == b'\n').count();
    let column = before.len()
        - before
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
    Error {
        category: if message.starts_with("EOF") {
            Category::Eof
        } else {
            Category::Syntax
        },
        message: message.into(),
        line,
        column: column + 1,
    }
}

/// A reader's items and members, kept between documents.
type Stacks = (Vec<Value>, Vec<(String, Value)>, String);

thread_local! {
    static STACKS: std::cell::Cell<Stacks> =
        const { std::cell::Cell::new((Vec::new(), Vec::new(), String::new())) };
}

/// The most stack entries a thread keeps.
const KEPT: usize = 1024;

fn read(bytes: &[u8], text: &str) -> Result<Value, Error> {
    read_with_opts(bytes, text, false)
}

fn read_unique(bytes: &[u8], text: &str) -> Result<Value, Error> {
    read_with_opts(bytes, text, true)
}

fn read_with_opts(bytes: &[u8], text: &str, unique_keys: bool) -> Result<Value, Error> {
    let (items, members, unescaped) = STACKS.take();
    let mut reader = Reader {
        items,
        members,
        unescaped,
        unique_keys,
        ..Reader::new(bytes, text)
    };
    let value = reader.document();
    let (mut items, mut members, mut unescaped) = (reader.items, reader.members, reader.unescaped);
    if items.capacity() <= KEPT && members.capacity() <= KEPT && unescaped.capacity() <= KEPT * 16 {
        items.clear();
        members.clear();
        unescaped.clear();
        STACKS.set((items, members, unescaped));
    }
    value
}

pub(super) struct Reader<'a> {
    pub(super) bytes: &'a [u8],
    text: &'a str,
    pub(super) at: usize,
    scan: scan::Path,
    items: Vec<Value>,
    members: Vec<(String, Value)>,
    /// Strings with escapes, as they are read.
    pub(super) unescaped: String,
    /// Arrays and objects open (typed reads).
    pub(super) depth: usize,
    unique_keys: bool,
}

/// A string read: lent from the text, or (escaped) in the reader's buffer.
pub(super) enum Str<'a> {
    Lent(&'a str),
    Unescaped,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], text: &'a str) -> Self {
        Reader {
            bytes,
            text,
            at: 0,
            scan: scan::Path::chosen(),
            items: Vec::new(),
            members: Vec::new(),
            unescaped: String::new(),
            depth: 0,
            unique_keys: false,
        }
    }

    fn document(&mut self) -> Result<Value, Error> {
        self.space();
        let value = self.value(0)?;
        self.space();
        if self.at != self.bytes.len() {
            return Err(self.error("trailing characters"));
        }
        Ok(value)
    }

    #[cold]
    pub(super) fn error(&self, message: &str) -> Error {
        at(self.bytes, self.at, message)
    }

    #[inline]
    pub(super) fn space(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &[u8], value: Value) -> Result<Value, Error> {
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(self.error("expected a value"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        match self.bytes.get(self.at) {
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'[') => {
                // An array or object at depth 127 is the 128th: one too many.
                if depth + 1 >= MAX_DEPTH {
                    return Err(self.error("recursion limit exceeded"));
                }
                self.at += 1;
                self.space();
                if self.bytes.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Value::Array(Vec::new()));
                }
                let start = self.items.len();
                loop {
                    let item = self.value(depth + 1)?;
                    self.items.push(item);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => {
                            self.at += 1;
                            self.space();
                        }
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::Array(self.items.split_off(start)));
                        }
                        _ => return Err(self.error("expected `,` or `]`")),
                    }
                }
            }
            Some(b'{') => {
                if depth + 1 >= MAX_DEPTH {
                    return Err(self.error("recursion limit exceeded"));
                }
                self.at += 1;
                self.space();
                if self.bytes.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Value::Object(Map::new()));
                }
                let start = self.members.len();
                self.members(start, depth)
            }
            Some(_) => Err(self.error("expected a value")),
            None => Err(self.error("EOF while parsing a value")),
        }
    }

    /// An object's members from the first key on, gathered on
    /// `self.members` from `start`. (On an error the stacks are left as
    /// they are: `read` clears them.)
    fn members(&mut self, start: usize, depth: usize) -> Result<Value, Error> {
        loop {
            if self.bytes.get(self.at) != Some(&b'"') {
                return Err(self.error("expected a key"));
            }
            let key = self.string()?;
            self.space();
            if self.bytes.get(self.at) != Some(&b':') {
                return Err(self.error("expected `:`"));
            }
            self.at += 1;
            self.space();
            let value = self.value(depth + 1)?;
            self.members.push((key, value));
            self.space();
            match self.bytes.get(self.at) {
                Some(b',') => {
                    self.at += 1;
                    self.space();
                }
                Some(b'}') => {
                    self.at += 1;
                    // A repeated key keeps its last value unless `unique_keys`
                    // is set. Small objects (one tree node) by insertion; larger
                    // ones sorted, then built at once (`BTreeMap`'s `FromIterator`).
                    let map: BTreeMap<String, Value> = if self.unique_keys {
                        let mut map = BTreeMap::new();
                        let mut dup = false;
                        for (k, v) in self.members.drain(start..) {
                            if map.insert(k, v).is_some() {
                                dup = true;
                            }
                        }
                        if dup {
                            return Err(self.error("duplicate object key"));
                        }
                        map
                    } else if self.members.len() - start <= 11 {
                        let mut map = BTreeMap::new();
                        for (k, v) in self.members.drain(start..) {
                            map.insert(k, v);
                        }
                        map
                    } else {
                        self.members.drain(start..).collect()
                    };
                    return Ok(Value::Object(Map::from_btree(map)));
                }
                _ => return Err(self.error("expected `,` or `}`")),
            }
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        self.number_n().map(|n| Value::Number(Number(n)))
    }

    pub(super) fn number_n(&mut self) -> Result<N, Error> {
        let bytes = self.bytes;
        let start = self.at;
        let mut i = start;
        let negative = bytes[i] == b'-';
        if negative {
            i += 1;
        }
        let mut magnitude: u64 = 0;
        let mut overflow = false;
        match bytes.get(i) {
            Some(b'0') => i += 1,
            Some(b'1'..=b'9') => {
                while let Some(&d) = bytes.get(i).filter(|b| b.is_ascii_digit()) {
                    match magnitude
                        .checked_mul(10)
                        .and_then(|m| m.checked_add(u64::from(d - b'0')))
                    {
                        Some(m) => magnitude = m,
                        None => overflow = true,
                    }
                    i += 1;
                }
            }
            _ => {
                self.at = i;
                return Err(self.error("invalid number"));
            }
        }
        let mut float = overflow;
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            let digits = i;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == digits {
                self.at = i;
                return Err(self.error("invalid number"));
            }
            float = true;
        }
        if matches!(bytes.get(i), Some(b'e' | b'E')) {
            i += 1;
            if matches!(bytes.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            let digits = i;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == digits {
                self.at = i;
                return Err(self.error("invalid number"));
            }
            float = true;
        }
        self.at = i;
        let n = if !float {
            if !negative {
                N::PosInt(magnitude)
            } else if magnitude != 0 && magnitude <= 1 << 63 {
                N::NegInt((magnitude as i64).wrapping_neg())
            } else {
                // `-0`, and below `i64::MIN`.
                N::Float(-(magnitude as f64))
            }
        } else {
            // (Correctly rounded; the text is checked above.)
            let f: f64 = self.text[start..i]
                .parse()
                .map_err(|_| self.error("invalid number"))?;
            if !f.is_finite() {
                self.at = start;
                return Err(self.error("number out of range"));
            }
            N::Float(f)
        };
        Ok(n)
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .filter(|d| d.iter().all(u8::is_ascii_hexdigit))
            .ok_or_else(|| self.error("invalid escape"))?;
        let v = digits.iter().fold(0, |v, d| {
            v << 4 | (*d as char).to_digit(16).expect("a hex digit")
        });
        self.at += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        Ok(match self.str_parts()? {
            Str::Lent(s) => s.to_string(),
            Str::Unescaped => self.unescaped.as_str().to_string(),
        })
    }

    /// A string (at its opening quote): lent from the text when it has no
    /// escapes (most), else unescaped into the reader's buffer (it grows
    /// once, not every string).
    pub(super) fn str_parts(&mut self) -> Result<Str<'a>, Error> {
        self.at += 1;
        let start = self.at;
        self.at = self.scan.string_run(self.bytes, self.at);
        if self.bytes.get(self.at) == Some(&b'"') {
            self.at += 1;
            return Ok(Str::Lent(&self.text[start..self.at - 1]));
        }
        let mut out = std::mem::take(&mut self.unescaped);
        out.clear();
        out.push_str(&self.text[start..self.at]);
        let read = self.escapes(&mut out);
        self.unescaped = out;
        read.map(|()| Str::Unescaped)
    }

    /// The rest of a string from an escape (or its end), added to `out`.
    fn escapes(&mut self, out: &mut String) -> Result<(), Error> {
        loop {
            match self.bytes.get(self.at) {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.at += 1;
                    let escape = *self
                        .bytes
                        .get(self.at)
                        .ok_or_else(|| self.error("EOF while parsing a string"))?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let c = if (0xD800..0xDC00).contains(&first) {
                                if !self.bytes[self.at..].starts_with(b"\\u") {
                                    return Err(self.error("lone leading surrogate in hex escape"));
                                }
                                self.at += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.error("lone leading surrogate in hex escape"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            out.push(char::from_u32(c).ok_or_else(|| {
                                self.error("lone trailing surrogate in hex escape")
                            })?);
                        }
                        _ => return Err(self.error("invalid escape")),
                    }
                }
                Some(_) => return Err(self.error("control character in a string")),
                None => return Err(self.error("EOF while parsing a string")),
            }
            let run = self.at;
            self.at = self.scan.string_run(self.bytes, self.at);
            out.push_str(&self.text[run..self.at]);
        }
    }
}
