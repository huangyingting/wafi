//! Writing JSON text, and converting to a [`Value`]. Text is compact (or
//! indented by two spaces), keys as the value has them (a `Map` in
//! order), strings escaped (`\"`, `\\`, `\b \f \n \r \t`, other control
//! characters as `\u00xx`), floats in their shortest round-trip digits
//! (positional from `0.00001` to below `1e16`, or for `f32` from
//! `0.000001` to below `1e13`; else `1.5e+16`, `1e-7`; integers end in
//! `.0`), non-finite floats as `null`.

use std::io;

use serde::ser::{self, Serialize};

use super::read::Error;
use super::value::{Map, Number, Value};
use crate::json_schema::json::scan;

/// `value` as compact JSON text.
pub fn to_vec<T: ?Sized + Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(128);
    value.serialize(&mut Writer::<false>::new(&mut out))?;
    Ok(out)
}

/// `value` as compact JSON text.
pub fn to_string<T: ?Sized + Serialize>(value: &T) -> Result<String, Error> {
    // The writer writes only UTF-8 (strings as they are, the rest ASCII).
    to_vec(value).map(|v| String::from_utf8(v).expect("JSON text is UTF-8"))
}

/// `value` as JSON text indented by two spaces.
pub fn to_vec_pretty<T: ?Sized + Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(128);
    value.serialize(&mut Writer::<true>::new(&mut out))?;
    Ok(out)
}

/// `value` as JSON text indented by two spaces.
pub fn to_string_pretty<T: ?Sized + Serialize>(value: &T) -> Result<String, Error> {
    to_vec_pretty(value).map(|v| String::from_utf8(v).expect("JSON text is UTF-8"))
}

/// `value` as compact JSON text, written to `writer`.
pub fn to_writer<W: io::Write, T: ?Sized + Serialize>(
    mut writer: W,
    value: &T,
) -> Result<(), Error> {
    let text = to_vec(value)?;
    writer
        .write_all(&text)
        .map_err(|e| Error::io(e.to_string()))
}

/// `value` as a [`Value`].
pub fn to_value<T: Serialize>(value: T) -> Result<Value, Error> {
    value.serialize(ValueSerializer)
}

// --- Numbers ---------------------------------------------------------------

/// `v` in decimal.
#[inline]
fn write_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 20];
    let n = decimal_length20(v);
    put_digits(&mut buf[..n], v);
    out.extend_from_slice(&buf[..n]);
}

#[inline]
fn write_i64(out: &mut Vec<u8>, v: i64) {
    if v < 0 {
        out.push(b'-');
    }
    write_u64(out, v.unsigned_abs());
}

/// How many decimal digits `v` has (1 for 0).
#[inline]
fn decimal_length20(v: u64) -> usize {
    if v >= 100_000_000_000_000_000 {
        if v >= 10_000_000_000_000_000_000 {
            20
        } else if v >= 1_000_000_000_000_000_000 {
            19
        } else {
            18
        }
    } else {
        decimal_length17(v)
    }
}

/// How many decimal digits `v` has (1 for 0), for `v` < 10^17: a few
/// comparisons, most numbers having many digits.
fn decimal_length17(v: u64) -> usize {
    debug_assert!(v < 100_000_000_000_000_000);
    if v >= 10_000_000_000_000_000 {
        17
    } else if v >= 1_000_000_000_000_000 {
        16
    } else if v >= 100_000_000_000_000 {
        15
    } else if v >= 10_000_000_000_000 {
        14
    } else if v >= 1_000_000_000_000 {
        13
    } else if v >= 100_000_000_000 {
        12
    } else if v >= 10_000_000_000 {
        11
    } else if v >= 1_000_000_000 {
        10
    } else {
        decimal_length9(v as u32)
    }
}

fn decimal_length9(v: u32) -> usize {
    if v >= 100_000_000 {
        9
    } else if v >= 10_000_000 {
        8
    } else if v >= 1_000_000 {
        7
    } else if v >= 100_000 {
        6
    } else if v >= 10_000 {
        5
    } else if v >= 1_000 {
        4
    } else if v >= 100 {
        3
    } else if v >= 10 {
        2
    } else {
        1
    }
}

/// `n` (below 10^8) as eight ASCII digits, leading zeros kept: split in
/// one 64-bit word into two 4-digit lanes, four 2-digit, eight 1-digit
/// (division by 100 and 10 as a multiply and shift per lane).
#[inline]
fn eight_digits(n: u32) -> [u8; 8] {
    debug_assert!(n < 100_000_000);
    let n = u64::from(n);
    let hi = n / 10_000;
    let x = hi | ((n - hi * 10_000) << 32);
    let hundreds = ((x * 5243) >> 19) & 0x0000_007f_0000_007f;
    let x = hundreds | ((x - hundreds * 100) << 16);
    let tens = ((x * 103) >> 10) & 0x000f_000f_000f_000f;
    let x = tens | ((x - tens * 10) << 8);
    (x + 0x3030_3030_3030_3030).to_le_bytes()
}

/// `v`'s digits filling `dst` (exactly as many as it has), eight at a time.
fn put_digits(dst: &mut [u8], v: u64) {
    let n = dst.len();
    if n <= 8 {
        dst.copy_from_slice(&eight_digits(v as u32)[8 - n..]);
    } else if n <= 16 {
        let hi = v / 100_000_000;
        dst[n - 8..].copy_from_slice(&eight_digits((v - hi * 100_000_000) as u32));
        dst[..n - 8].copy_from_slice(&eight_digits(hi as u32)[16 - n..]);
    } else {
        let hi = v / 100_000_000;
        let top = hi / 100_000_000;
        dst[n - 8..].copy_from_slice(&eight_digits((v - hi * 100_000_000) as u32));
        dst[n - 16..n - 8].copy_from_slice(&eight_digits((hi - top * 100_000_000) as u32));
        dst[..n - 16].copy_from_slice(&eight_digits(top as u32)[24 - n..]);
    }
}

/// A float's shortest digits (`digits` × 10^`e`) laid out: positional up
/// to `max_int` integer digits (16 for `f64`, 13 for `f32`), `0.000ddd`
/// down to `min_point` (−5, −6), else `d.ddde-x` or `d.ddde+x`; integers
/// end in `.0`. Made in a buffer on the stack and copied once.
fn write_digits(
    out: &mut Vec<u8>,
    negative: bool,
    digits: u64,
    e: i32,
    max_int: i32,
    min_point: i32,
) {
    let mut buf = [b'0'; 32];
    let sign = usize::from(negative);
    if negative {
        buf[0] = b'-';
    }
    let b = &mut buf[sign..];
    let length = decimal_length17(digits);
    // value = 0.d1d2…dk × 10^kk.
    let kk = length as i32 + e;
    let n = if 0 <= e && kk <= max_int {
        // 1234e2: 123400.0 (the zeros are there already).
        let kk = kk as usize;
        put_digits(&mut b[..length], digits);
        b[kk] = b'.';
        b[kk + 1] = b'0';
        kk + 2
    } else if 0 < kk && kk <= max_int {
        // 1234e-2: 12.34.
        let kk = kk as usize;
        put_digits(&mut b[1..=length], digits);
        b.copy_within(1..=kk, 0);
        b[kk] = b'.';
        length + 1
    } else if min_point < kk && kk <= 0 {
        // 1234e-6: 0.001234.
        let start = 2 + (-kk) as usize;
        b[1] = b'.';
        put_digits(&mut b[start..start + length], digits);
        start + length
    } else {
        // 1234e30: 1.234e+33.
        put_digits(&mut b[1..=length], digits);
        b[0] = b[1];
        let mut at = if length > 1 {
            b[1] = b'.';
            length + 1
        } else {
            1
        };
        b[at] = b'e';
        at += 1;
        let x = kk - 1;
        b[at] = if x < 0 { b'-' } else { b'+' };
        at += 1;
        let x = x.unsigned_abs() as u64;
        let width = decimal_length9(x as u32);
        put_digits(&mut b[at..at + width], x);
        at + width
    };
    out.extend_from_slice(&buf[..sign + n]);
}

fn write_f64(out: &mut Vec<u8>, v: f64) {
    if !v.is_finite() {
        out.extend_from_slice(b"null");
        return;
    }
    let bits = v.to_bits();
    let negative = bits >> 63 != 0;
    let (mantissa, exponent) = (bits & ((1 << 52) - 1), ((bits >> 52) & 0x7ff) as u32);
    if mantissa == 0 && exponent == 0 {
        out.extend_from_slice(if negative { b"-0.0" } else { b"0.0" });
        return;
    }
    let (digits, e) = super::float::f64_digits(mantissa, exponent);
    write_digits(out, negative, digits, e, 16, -5);
}

fn write_f32(out: &mut Vec<u8>, v: f32) {
    if !v.is_finite() {
        out.extend_from_slice(b"null");
        return;
    }
    let bits = v.to_bits();
    let negative = bits >> 31 != 0;
    let (mantissa, exponent) = (bits & ((1 << 23) - 1), (bits >> 23) & 0xff);
    if mantissa == 0 && exponent == 0 {
        out.extend_from_slice(if negative { b"-0.0" } else { b"0.0" });
        return;
    }
    let (digits, e) = super::float::f32_digits(mantissa, exponent);
    write_digits(out, negative, digits, e, 13, -6);
}

/// A finite `f64` as JSON text.
pub(super) fn format_f64(v: f64) -> String {
    let mut out = Vec::new();
    write_f64(&mut out, v);
    String::from_utf8(out).expect("ASCII")
}

/// A finite `f32` as JSON text.
pub(super) fn format_f32(v: f32) -> String {
    let mut out = Vec::new();
    write_f32(&mut out, v);
    String::from_utf8(out).expect("ASCII")
}

// --- Strings ---------------------------------------------------------------

/// The bytes a string escapes: control characters, `"` and `\\`.
static ESCAPED: [bool; 256] = {
    let mut t = [false; 256];
    let mut b = 0;
    while b < 0x20 {
        t[b] = true;
        b += 1;
    }
    t[b'"' as usize] = true;
    t[b'\\' as usize] = true;
    t
};

/// Where the plain run of `bytes` from `at` ends: by the reader's scan (a
/// vector or two words at a time) when 16 bytes or more are left, else a
/// byte at a time by table.
#[inline]
fn plain_run(bytes: &[u8], at: usize) -> usize {
    if bytes.len() - at >= 16 {
        return long_run(bytes, at);
    }
    let mut i = at;
    while i < bytes.len() && !ESCAPED[usize::from(bytes[i])] {
        i += 1;
    }
    i
}

/// [`plain_run`] of 16 bytes or more (kept out of line, so short strings
/// do not pay for the vector code's registers).
#[inline(never)]
fn long_run(bytes: &[u8], at: usize) -> usize {
    scan::Path::chosen().string_run(bytes, at)
}

/// `s` quoted and escaped: a plain string (nearly all) in one copy.
#[inline]
fn write_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.reserve(bytes.len() + 2);
    out.push(b'"');
    let run = plain_run(bytes, 0);
    out.extend_from_slice(&bytes[..run]);
    if run < bytes.len() {
        write_escaped(out, bytes, run);
    }
    out.push(b'"');
}

/// The rest of a string from its first byte to escape.
#[cold]
#[inline(never)]
fn write_escaped(out: &mut Vec<u8>, bytes: &[u8], mut at: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    while let Some(&b) = bytes.get(at) {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            _ => out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[usize::from(b >> 4)],
                HEX[usize::from(b & 15)],
            ]),
        }
        let run = plain_run(bytes, at + 1);
        out.extend_from_slice(&bytes[at + 1..run]);
        at = run;
    }
}

// --- The writer ------------------------------------------------------------

/// (`PRETTY`: indented by two spaces; a type of its own, so compact
/// writing has no branch for it.)
struct Writer<'a, const PRETTY: bool> {
    out: &'a mut Vec<u8>,
    level: usize,
}

impl<'a, const PRETTY: bool> Writer<'a, PRETTY> {
    #[inline]
    fn new(out: &'a mut Vec<u8>) -> Self {
        Writer { out, level: 0 }
    }

    #[inline]
    fn indent(&mut self) {
        self.out.push(b'\n');
        self.out.extend(std::iter::repeat_n(b' ', 2 * self.level));
    }

    /// Opens an array or object.
    #[inline]
    fn open(&mut self, bracket: u8) {
        self.out.push(bracket);
        self.level += 1;
    }

    /// Before an item or a key: a comma after the first, and the indent.
    #[inline]
    fn item(&mut self, first: &mut bool) {
        if !std::mem::take(first) {
            self.out.push(b',');
        }
        if PRETTY {
            self.indent();
        }
    }

    /// After a key.
    #[inline]
    fn colon(&mut self) {
        self.out
            .extend_from_slice(if PRETTY { b": " } else { b":" });
    }

    /// Closes an array or object, `empty` if nothing went in.
    #[inline]
    fn close(&mut self, bracket: u8, empty: bool) {
        self.level -= 1;
        if PRETTY && !empty {
            self.indent();
        }
        self.out.push(bracket);
    }

    /// `{"variant":` (an enum variant's outer object, opened).
    fn open_variant(&mut self, variant: &str) {
        self.open(b'{');
        self.item(&mut true);
        write_str(self.out, variant);
        self.colon();
    }
}

/// An array or object being written; `variant` when it is the value in an
/// enum variant's outer object, which closes after it.
pub(super) struct Compound<'w, 'a, const PRETTY: bool> {
    writer: &'w mut Writer<'a, PRETTY>,
    first: bool,
    variant: bool,
}

impl<const PRETTY: bool> Compound<'_, '_, PRETTY> {
    #[inline]
    fn finish(self, bracket: u8) -> Result<(), Error> {
        self.writer.close(bracket, self.first);
        if self.variant {
            self.writer.close(b'}', false);
        }
        Ok(())
    }
}

impl<'w, 'a, const PRETTY: bool> ser::Serializer for &'w mut Writer<'a, PRETTY> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Compound<'w, 'a, PRETTY>;
    type SerializeTuple = Compound<'w, 'a, PRETTY>;
    type SerializeTupleStruct = Compound<'w, 'a, PRETTY>;
    type SerializeTupleVariant = Compound<'w, 'a, PRETTY>;
    type SerializeMap = Compound<'w, 'a, PRETTY>;
    type SerializeStruct = Compound<'w, 'a, PRETTY>;
    type SerializeStructVariant = Compound<'w, 'a, PRETTY>;

    #[inline]
    fn serialize_bool(self, v: bool) -> Result<(), Error> {
        self.out
            .extend_from_slice(if v { b"true" } else { b"false" });
        Ok(())
    }

    #[inline]
    fn serialize_i8(self, v: i8) -> Result<(), Error> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i16(self, v: i16) -> Result<(), Error> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i32(self, v: i32) -> Result<(), Error> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i64(self, v: i64) -> Result<(), Error> {
        write_i64(self.out, v);
        Ok(())
    }

    #[inline]
    fn serialize_i128(self, v: i128) -> Result<(), Error> {
        self.out.extend_from_slice(v.to_string().as_bytes());
        Ok(())
    }

    #[inline]
    fn serialize_u8(self, v: u8) -> Result<(), Error> {
        self.serialize_u64(u64::from(v))
    }

    #[inline]
    fn serialize_u16(self, v: u16) -> Result<(), Error> {
        self.serialize_u64(u64::from(v))
    }

    #[inline]
    fn serialize_u32(self, v: u32) -> Result<(), Error> {
        self.serialize_u64(u64::from(v))
    }

    #[inline]
    fn serialize_u64(self, v: u64) -> Result<(), Error> {
        write_u64(self.out, v);
        Ok(())
    }

    #[inline]
    fn serialize_u128(self, v: u128) -> Result<(), Error> {
        self.out.extend_from_slice(v.to_string().as_bytes());
        Ok(())
    }

    #[inline]
    fn serialize_f32(self, v: f32) -> Result<(), Error> {
        write_f32(self.out, v);
        Ok(())
    }

    #[inline]
    fn serialize_f64(self, v: f64) -> Result<(), Error> {
        write_f64(self.out, v);
        Ok(())
    }

    #[inline]
    fn serialize_char(self, v: char) -> Result<(), Error> {
        write_str(self.out, v.encode_utf8(&mut [0; 4]));
        Ok(())
    }

    #[inline]
    fn serialize_str(self, v: &str) -> Result<(), Error> {
        write_str(self.out, v);
        Ok(())
    }

    #[inline]
    fn serialize_bytes(self, v: &[u8]) -> Result<(), Error> {
        use ser::SerializeSeq;
        let mut seq = self.serialize_seq(Some(v.len()))?;
        for b in v {
            seq.serialize_element(b)?;
        }
        seq.end()
    }

    #[inline]
    fn serialize_none(self) -> Result<(), Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Error> {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<(), Error> {
        self.out.extend_from_slice(b"null");
        Ok(())
    }

    #[inline]
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        self.serialize_str(variant)
    }

    #[inline]
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.open_variant(variant);
        value.serialize(&mut *self)?;
        self.close(b'}', false);
        Ok(())
    }

    #[inline]
    fn serialize_seq(self, _len: Option<usize>) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.open(b'[');
        Ok(Compound {
            writer: self,
            first: true,
            variant: false,
        })
    }

    #[inline]
    fn serialize_tuple(self, len: usize) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.serialize_seq(Some(len))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.serialize_seq(Some(len))
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.open_variant(variant);
        self.open(b'[');
        Ok(Compound {
            writer: self,
            first: true,
            variant: true,
        })
    }

    #[inline]
    fn serialize_map(self, _len: Option<usize>) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.open(b'{');
        Ok(Compound {
            writer: self,
            first: true,
            variant: false,
        })
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.serialize_map(Some(len))
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Compound<'w, 'a, PRETTY>, Error> {
        self.open_variant(variant);
        self.open(b'{');
        Ok(Compound {
            writer: self,
            first: true,
            variant: true,
        })
    }
}

impl<const PRETTY: bool> ser::SerializeSeq for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.writer.item(&mut self.first);
        value.serialize(&mut *self.writer)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b']')
    }
}

impl<const PRETTY: bool> ser::SerializeTuple for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b']')
    }
}

impl<const PRETTY: bool> ser::SerializeTupleStruct for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b']')
    }
}

impl<const PRETTY: bool> ser::SerializeTupleVariant for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b']')
    }
}

impl<const PRETTY: bool> ser::SerializeMap for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Error> {
        self.writer.item(&mut self.first);
        key.serialize(KeySerializer(&mut Quoted(self.writer.out)))?;
        self.writer.colon();
        Ok(())
    }

    #[inline]
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        value.serialize(&mut *self.writer)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b'}')
    }
}

impl<const PRETTY: bool> ser::SerializeStruct for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.writer.item(&mut self.first);
        write_str(self.writer.out, key);
        self.writer.colon();
        value.serialize(&mut *self.writer)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b'}')
    }
}

impl<const PRETTY: bool> ser::SerializeStructVariant for Compound<'_, '_, PRETTY> {
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        ser::SerializeStruct::serialize_field(self, key, value)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        Compound::finish(self, b'}')
    }
}

// --- Object keys -------------------------------------------------------------

/// Where an object key's text goes: written quoted, or kept as a string.
trait KeyOut {
    fn text(&mut self, s: &str);
    /// Digits and the like (no escaping needed).
    fn plain(&mut self, s: &[u8]);
}

struct Quoted<'a>(&'a mut Vec<u8>);

impl KeyOut for Quoted<'_> {
    #[inline]
    fn text(&mut self, s: &str) {
        write_str(self.0, s);
    }

    #[inline]
    fn plain(&mut self, s: &[u8]) {
        self.0.push(b'"');
        self.0.extend_from_slice(s);
        self.0.push(b'"');
    }
}

impl KeyOut for String {
    fn text(&mut self, s: &str) {
        self.push_str(s);
    }

    fn plain(&mut self, s: &[u8]) {
        self.push_str(std::str::from_utf8(s).expect("ASCII"));
    }
}

/// An object key: strings, and numbers, booleans
/// and characters as their text, unit variants as their names.
struct KeySerializer<'k, K: KeyOut>(&'k mut K);

fn key_must_be_a_string() -> Error {
    Error::new("key must be a string")
}

impl<K: KeyOut> KeySerializer<'_, K> {
    fn digits(self, write: impl FnOnce(&mut Vec<u8>)) -> Result<(), Error> {
        let mut buf = Vec::with_capacity(24);
        write(&mut buf);
        self.0.plain(&buf);
        Ok(())
    }
}

impl<K: KeyOut> ser::Serializer for KeySerializer<'_, K> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = ser::Impossible<(), Error>;
    type SerializeTuple = ser::Impossible<(), Error>;
    type SerializeTupleStruct = ser::Impossible<(), Error>;
    type SerializeTupleVariant = ser::Impossible<(), Error>;
    type SerializeMap = ser::Impossible<(), Error>;
    type SerializeStruct = ser::Impossible<(), Error>;
    type SerializeStructVariant = ser::Impossible<(), Error>;

    #[inline]
    fn serialize_bool(self, v: bool) -> Result<(), Error> {
        self.0.plain(if v { b"true" } else { b"false" });
        Ok(())
    }

    #[inline]
    fn serialize_i8(self, v: i8) -> Result<(), Error> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i16(self, v: i16) -> Result<(), Error> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i32(self, v: i32) -> Result<(), Error> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i64(self, v: i64) -> Result<(), Error> {
        self.digits(|b| write_i64(b, v))
    }

    #[inline]
    fn serialize_i128(self, v: i128) -> Result<(), Error> {
        self.digits(|b| b.extend_from_slice(v.to_string().as_bytes()))
    }

    #[inline]
    fn serialize_u8(self, v: u8) -> Result<(), Error> {
        self.serialize_u64(u64::from(v))
    }

    #[inline]
    fn serialize_u16(self, v: u16) -> Result<(), Error> {
        self.serialize_u64(u64::from(v))
    }

    #[inline]
    fn serialize_u32(self, v: u32) -> Result<(), Error> {
        self.serialize_u64(u64::from(v))
    }

    #[inline]
    fn serialize_u64(self, v: u64) -> Result<(), Error> {
        self.digits(|b| write_u64(b, v))
    }

    #[inline]
    fn serialize_u128(self, v: u128) -> Result<(), Error> {
        self.digits(|b| b.extend_from_slice(v.to_string().as_bytes()))
    }

    #[inline]
    fn serialize_f32(self, v: f32) -> Result<(), Error> {
        if !v.is_finite() {
            return Err(Error::new("float key must be finite (got NaN or +/-inf)"));
        }
        self.digits(|b| write_f32(b, v))
    }

    #[inline]
    fn serialize_f64(self, v: f64) -> Result<(), Error> {
        if !v.is_finite() {
            return Err(Error::new("float key must be finite (got NaN or +/-inf)"));
        }
        self.digits(|b| write_f64(b, v))
    }

    #[inline]
    fn serialize_char(self, v: char) -> Result<(), Error> {
        self.0.text(v.encode_utf8(&mut [0; 4]));
        Ok(())
    }

    #[inline]
    fn serialize_str(self, v: &str) -> Result<(), Error> {
        self.0.text(v);
        Ok(())
    }

    #[inline]
    fn serialize_bytes(self, _v: &[u8]) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_none(self) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_unit(self) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        self.0.text(variant);
        Ok(())
    }

    #[inline]
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        Err(key_must_be_a_string())
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        Err(key_must_be_a_string())
    }
}

// --- Serialize for the value types -----------------------------------------

impl Serialize for Value {
    fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => s.serialize_unit(),
            Value::Bool(b) => s.serialize_bool(*b),
            Value::Number(n) => n.serialize(s),
            Value::String(v) => s.serialize_str(v),
            Value::Array(a) => s.collect_seq(a),
            Value::Object(m) => m.serialize(s),
        }
    }
}

impl Serialize for Map {
    fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use ser::SerializeMap;
        let mut map = s.serialize_map(Some(self.len()))?;
        for (k, v) in self {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl Serialize for Number {
    fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use super::value::N;
        match self.0 {
            N::PosInt(v) => s.serialize_u64(v),
            N::NegInt(v) => s.serialize_i64(v),
            N::Float(v) => s.serialize_f64(v),
        }
    }
}

// --- To a Value ------------------------------------------------------------

/// Makes a [`Value`] of anything that serializes.
struct ValueSerializer;

pub(super) struct SerializeVec {
    vec: Vec<Value>,
    /// The variant whose array this is.
    variant: Option<&'static str>,
}

pub(super) struct SerializeMapValue {
    map: Map,
    next_key: Option<String>,
    /// The variant whose object this is.
    variant: Option<&'static str>,
}

fn in_variant(variant: Option<&'static str>, value: Value) -> Value {
    match variant {
        None => value,
        Some(name) => {
            let mut outer = Map::new();
            outer.insert(name.to_owned(), value);
            Value::Object(outer)
        }
    }
}

impl ser::Serializer for ValueSerializer {
    type Ok = Value;
    type Error = Error;
    type SerializeSeq = SerializeVec;
    type SerializeTuple = SerializeVec;
    type SerializeTupleStruct = SerializeVec;
    type SerializeTupleVariant = SerializeVec;
    type SerializeMap = SerializeMapValue;
    type SerializeStruct = SerializeMapValue;
    type SerializeStructVariant = SerializeMapValue;

    fn serialize_bool(self, v: bool) -> Result<Value, Error> {
        Ok(Value::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Value, Error> {
        Ok(Value::from(i64::from(v)))
    }

    fn serialize_i16(self, v: i16) -> Result<Value, Error> {
        Ok(Value::from(i64::from(v)))
    }

    fn serialize_i32(self, v: i32) -> Result<Value, Error> {
        Ok(Value::from(i64::from(v)))
    }

    fn serialize_i64(self, v: i64) -> Result<Value, Error> {
        Ok(Value::from(v))
    }

    fn serialize_i128(self, v: i128) -> Result<Value, Error> {
        if let Ok(v) = u64::try_from(v) {
            Ok(Value::from(v))
        } else if let Ok(v) = i64::try_from(v) {
            Ok(Value::from(v))
        } else {
            Err(Error::new("number out of range"))
        }
    }

    fn serialize_u8(self, v: u8) -> Result<Value, Error> {
        Ok(Value::from(u64::from(v)))
    }

    fn serialize_u16(self, v: u16) -> Result<Value, Error> {
        Ok(Value::from(u64::from(v)))
    }

    fn serialize_u32(self, v: u32) -> Result<Value, Error> {
        Ok(Value::from(u64::from(v)))
    }

    fn serialize_u64(self, v: u64) -> Result<Value, Error> {
        Ok(Value::from(v))
    }

    fn serialize_u128(self, v: u128) -> Result<Value, Error> {
        u64::try_from(v)
            .map(Value::from)
            .map_err(|_| Error::new("number out of range"))
    }

    fn serialize_f32(self, v: f32) -> Result<Value, Error> {
        Ok(Value::from(v))
    }

    fn serialize_f64(self, v: f64) -> Result<Value, Error> {
        Ok(Value::from(v))
    }

    fn serialize_char(self, v: char) -> Result<Value, Error> {
        Ok(Value::String(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<Value, Error> {
        Ok(Value::String(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Value, Error> {
        Ok(Value::Array(
            v.iter().map(|&b| Value::from(u64::from(b))).collect(),
        ))
    }

    fn serialize_none(self) -> Result<Value, Error> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Value, Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, Error> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, Error> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<Value, Error> {
        Ok(Value::String(variant.to_owned()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Value, Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value, Error> {
        Ok(in_variant(Some(variant), value.serialize(self)?))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<SerializeVec, Error> {
        Ok(SerializeVec {
            vec: Vec::with_capacity(len.unwrap_or(0)),
            variant: None,
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<SerializeVec, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<SerializeVec, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<SerializeVec, Error> {
        Ok(SerializeVec {
            vec: Vec::with_capacity(len),
            variant: Some(variant),
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<SerializeMapValue, Error> {
        Ok(SerializeMapValue {
            map: Map::new(),
            next_key: None,
            variant: None,
        })
    }

    fn serialize_struct(self, _name: &'static str, len: usize) -> Result<SerializeMapValue, Error> {
        self.serialize_map(Some(len))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<SerializeMapValue, Error> {
        Ok(SerializeMapValue {
            map: Map::new(),
            next_key: None,
            variant: Some(variant),
        })
    }
}

impl ser::SerializeSeq for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.vec.push(value.serialize(ValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        Ok(in_variant(self.variant, Value::Array(self.vec)))
    }
}

impl ser::SerializeTuple for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Error> {
        ser::SerializeSeq::end(self)
    }
}

impl ser::SerializeTupleStruct for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Error> {
        ser::SerializeSeq::end(self)
    }
}

impl ser::SerializeTupleVariant for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Error> {
        ser::SerializeSeq::end(self)
    }
}

impl ser::SerializeMap for SerializeMapValue {
    type Ok = Value;
    type Error = Error;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Error> {
        let mut text = String::new();
        key.serialize(KeySerializer(&mut text))?;
        self.next_key = Some(text);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        let key = self
            .next_key
            .take()
            .ok_or_else(|| Error::new("serialize_value called before serialize_key"))?;
        self.map.insert(key, value.serialize(ValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        Ok(in_variant(self.variant, Value::Object(self.map)))
    }
}

impl ser::SerializeStruct for SerializeMapValue {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.map
            .insert(key.to_owned(), value.serialize(ValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        ser::SerializeMap::end(self)
    }
}

impl ser::SerializeStructVariant for SerializeMapValue {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        ser::SerializeStruct::serialize_field(self, key, value)
    }

    fn end(self) -> Result<Value, Error> {
        ser::SerializeMap::end(self)
    }
}

impl Value {
    /// This value as compact JSON text, written directly (not through
    /// serde: the same text as [`to_vec`], sooner).
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        write_value(&mut out, self);
        out
    }
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
    use super::value::N;
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => match n.0 {
            N::PosInt(v) => write_u64(out, v),
            N::NegInt(v) => write_i64(out, v),
            N::Float(v) => write_f64(out, v),
        },
        Value::String(s) => write_str(out, s),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, item);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(out, k);
                out.push(b':');
                write_value(out, v);
            }
            out.push(b'}');
        }
    }
}
