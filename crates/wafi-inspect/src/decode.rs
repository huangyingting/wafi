//! Decoded variants of a value, each with the decodings that produced it
//! (docs/waf-semantic-engine.md step 1), within depth, count, size and work
//! budgets.
//!
//! Decodings tried on a value (and, to `max_depth`, on what they produce):
//! - [`Decoding::Url`]: `%XX` and `+` (form decoding), so a second level is
//!   double URL encoding;
//! - [`Decoding::Html`]: HTML character references (named, decimal, hex);
//! - [`Decoding::Escape`]: `\uXXXX`, `\xXX` (JavaScript, JSON, C style);
//! - [`Decoding::Base64`] / [`Decoding::Hex`]: a run of at least
//!   [`DecodeBudget::min_run`] characters that decodes to text;
//! - [`Decoding::Json`] / [`Decoding::Xml`]: a value that is a JSON or XML
//!   document, as the text of its scalars (strings joined by newlines);
//! - [`Decoding::Gzip`] / [`Decoding::Zip`]: compressed data, inflated within
//!   the size budget.
//!
//! A variant is kept only when it differs from what it was decoded from and
//! from every variant already kept. Everything is bounded: the depth, the
//! number of variants, the total bytes produced, and the work (bytes read by
//! decoders) are all capped, so a hostile value costs at most the budget.

use std::io::Read;

/// One decoding step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decoding {
    Url,
    Html,
    Escape,
    Base64,
    Hex,
    Json,
    Xml,
    Gzip,
    Zip,
}

/// A decoded form of a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub bytes: Vec<u8>,
    /// The decodings applied, first to last.
    pub path: Vec<Decoding>,
}

/// Limits of decoding one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeBudget {
    /// Decodings applied on top of each other at most.
    pub max_depth: usize,
    /// Variants kept at most.
    pub max_variants: usize,
    /// Bytes all variants may hold together: this, plus four times the
    /// value's length.
    pub max_bytes: usize,
    /// Bytes decoders may read in all: this, plus sixteen times the value's
    /// length (the work bound).
    pub max_work: usize,
    /// Shortest base64 or hex run decoded.
    pub min_run: usize,
    /// Largest output of one gzip or zip inflation.
    pub max_inflate: usize,
}

impl Default for DecodeBudget {
    fn default() -> Self {
        DecodeBudget {
            max_depth: 3,
            max_variants: 16,
            max_bytes: 64 * 1024,
            max_work: 256 * 1024,
            min_run: 16,
            max_inflate: 64 * 1024,
        }
    }
}

struct State<'b> {
    budget: &'b DecodeBudget,
    out: Vec<Variant>,
    bytes_left: usize,
    work_left: usize,
}

impl State<'_> {
    fn full(&self) -> bool {
        self.out.len() >= self.budget.max_variants || self.bytes_left == 0 || self.work_left == 0
    }

    /// Charge reading `n` bytes; false when the work budget is spent.
    fn work(&mut self, n: usize) -> bool {
        if n > self.work_left {
            self.work_left = 0;
            return false;
        }
        self.work_left -= n;
        true
    }

    /// Keep `bytes` as a variant unless empty, equal to `from`, a duplicate,
    /// or over budget. Whether it was kept.
    fn keep(&mut self, from: &[u8], bytes: Vec<u8>, path: Vec<Decoding>) -> bool {
        if bytes.is_empty()
            || bytes == from
            || self.full()
            || bytes.len() > self.bytes_left
            || self.out.iter().any(|v| v.bytes == bytes)
        {
            return false;
        }
        self.bytes_left -= bytes.len();
        self.out.push(Variant { bytes, path });
        true
    }
}

/// The decoded variants of `value` under `budget`.
pub fn variants(value: &[u8], budget: &DecodeBudget) -> Vec<Variant> {
    let mut state = State {
        budget,
        out: Vec::new(),
        bytes_left: budget
            .max_bytes
            .saturating_add(value.len().saturating_mul(4)),
        work_left: budget
            .max_work
            .saturating_add(value.len().saturating_mul(16)),
    };
    expand(value, &[], &mut state);
    state.out
}

fn expand(value: &[u8], path: &[Decoding], state: &mut State) {
    if path.len() >= state.budget.max_depth || state.full() {
        return;
    }
    let mut produced: Vec<(Vec<u8>, Vec<Decoding>)> = Vec::new();
    for step in [
        Decoding::Url,
        Decoding::Html,
        Decoding::Escape,
        Decoding::Base64,
        Decoding::Hex,
        Decoding::Json,
        Decoding::Xml,
        Decoding::Gzip,
        Decoding::Zip,
    ] {
        if state.full() || !state.work(value.len()) {
            break;
        }
        let Some(decoded) = decode_one(step, value, state.budget) else {
            continue;
        };
        let mut next = path.to_vec();
        next.push(step);
        if state.keep(value, decoded.clone(), next.clone()) {
            produced.push((decoded, next));
        }
    }
    for (bytes, next) in produced {
        expand(&bytes, &next, state);
    }
}

fn decode_one(step: Decoding, value: &[u8], budget: &DecodeBudget) -> Option<Vec<u8>> {
    match step {
        Decoding::Url => url(value),
        Decoding::Html => html(value),
        Decoding::Escape => escapes(value),
        Decoding::Base64 => runs(value, budget.min_run, base64_run),
        Decoding::Hex => runs(value, budget.min_run, hex_run),
        Decoding::Json => json_text(value, budget.max_inflate),
        Decoding::Xml => xml_text(value, budget.max_inflate),
        Decoding::Gzip => gzip(value, budget.max_inflate),
        Decoding::Zip => zip(value, budget.max_inflate),
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `%XX` and `+`; None when there is neither.
fn url(value: &[u8]) -> Option<Vec<u8>> {
    if !value.iter().any(|&b| b == b'%' || b == b'+') {
        return None;
    }
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b'%' if i + 2 < value.len() => {
                match (hex_digit(value[i + 1]), hex_digit(value[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push(h << 4 | l);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    Some(out)
}

/// HTML character references: the XML five, `nbsp`, decimal and hex.
fn html(value: &[u8]) -> Option<Vec<u8>> {
    if !value.contains(&b'&') {
        return None;
    }
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'&'
            && let Some((ch, used)) = html_reference(&value[i + 1..])
        {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            i += 1 + used;
            continue;
        }
        out.push(value[i]);
        i += 1;
    }
    Some(out)
}

/// The character of the reference at the start of `rest` (after `&`) and
/// the bytes it used, the `;` optional for numeric references.
fn html_reference(rest: &[u8]) -> Option<(char, usize)> {
    if let Some(num) = rest.strip_prefix(b"#") {
        let (digits, radix, skip) = match num.first() {
            Some(b'x' | b'X') => (&num[1..], 16, 2),
            _ => (num, 10, 1),
        };
        let total_len = digits
            .iter()
            .take_while(|b| (radix == 16 && b.is_ascii_hexdigit()) || b.is_ascii_digit())
            .count();
        if total_len == 0 {
            return None;
        }
        // HTML5 numeric references permit arbitrary leading zeros (e.g.
        // `&#0000000060;` -> `<`); strip them before bounding significant digits.
        let sig = &digits[..total_len];
        let first_nz = sig.iter().position(|&b| b != b'0').unwrap_or(sig.len());
        let sig = &sig[first_nz..];
        let code = if sig.is_empty() {
            0
        } else if sig.len() > 8 {
            return None;
        } else {
            let text = std::str::from_utf8(sig).ok()?;
            u32::from_str_radix(text, radix).ok()?
        };
        let ch = char::from_u32(code)?;
        let semi = usize::from(digits.get(total_len) == Some(&b';'));
        return Some((ch, skip + total_len + semi));
    }
    const NAMED: [(&[u8], char); 6] = [
        (b"lt;", '<'),
        (b"gt;", '>'),
        (b"amp;", '&'),
        (b"quot;", '"'),
        (b"apos;", '\''),
        (b"nbsp;", '\u{a0}'),
    ];
    NAMED.iter().find_map(|(name, ch)| {
        rest.get(..name.len())
            .is_some_and(|r| r.eq_ignore_ascii_case(name))
            .then_some((*ch, name.len()))
    })
}

/// `\uXXXX` (with surrogate pairs) and `\xXX`.
fn escapes(value: &[u8]) -> Option<Vec<u8>> {
    if !value.contains(&b'\\') {
        return None;
    }
    let hex = |s: &[u8]| -> Option<u32> {
        s.iter()
            .try_fold(0u32, |acc, &b| Some(acc << 4 | u32::from(hex_digit(b)?)))
    };
    let mut out = Vec::with_capacity(value.len());
    let mut changed = false;
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'\\' {
            match value.get(i + 1) {
                Some(b'u') => {
                    if let Some(mut cp) = value.get(i + 2..i + 6).and_then(hex) {
                        let mut used = 6;
                        if (0xD800..0xDC00).contains(&cp)
                            && value.get(i + 6..i + 8) == Some(b"\\u")
                            && let Some(low) = value.get(i + 8..i + 12).and_then(hex)
                            && (0xDC00..0xE000).contains(&low)
                        {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            used = 12;
                        }
                        if let Some(ch) = char::from_u32(cp) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            i += used;
                            changed = true;
                            continue;
                        }
                    }
                }
                Some(b'x') => {
                    if let Some(b) = value.get(i + 2..i + 4).and_then(hex) {
                        out.push(b as u8);
                        i += 4;
                        changed = true;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(value[i]);
        i += 1;
    }
    changed.then_some(out)
}

/// Replace each run that `decode` accepts with its decoding; None when no
/// run decoded.
fn runs(value: &[u8], min_run: usize, decode: fn(&[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    let is_run_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    let mut out = Vec::with_capacity(value.len());
    let mut changed = false;
    let mut i = 0;
    while i < value.len() {
        if is_run_byte(value[i]) {
            let start = i;
            while i < value.len() && is_run_byte(value[i]) {
                i += 1;
            }
            // Base64 padding ends a run.
            let mut pad = 0;
            while pad < 2 && value.get(i) == Some(&b'=') {
                i += 1;
                pad += 1;
            }
            let run = &value[start..i];
            match (run.len() >= min_run).then(|| decode(run)).flatten() {
                Some(decoded) => {
                    out.extend_from_slice(&decoded);
                    changed = true;
                }
                None => out.extend_from_slice(run),
            }
        } else {
            out.push(value[i]);
            i += 1;
        }
    }
    changed.then_some(out)
}

/// Text: valid UTF-8, almost all of it printable.
fn looks_like_text(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let printable = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    let total = text.chars().count();
    total > 0 && printable * 10 >= total * 9
}

fn base64_run(run: &[u8]) -> Option<Vec<u8>> {
    let run = run
        .strip_suffix(b"==")
        .or_else(|| run.strip_suffix(b"="))
        .unwrap_or(run);
    if run.contains(&b'=') || run.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(run.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &b in run {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    looks_like_text(&out).then_some(out)
}

fn hex_run(run: &[u8]) -> Option<Vec<u8>> {
    let run = run
        .strip_prefix(b"0x")
        .or_else(|| run.strip_prefix(b"0X"))
        .unwrap_or(run);
    if run.len() % 2 != 0 || !run.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let out: Vec<u8> = run
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| hex_digit(p[0]).unwrap_or(0) << 4 | hex_digit(p[1]).unwrap_or(0))
        .collect();
    looks_like_text(&out).then_some(out)
}

/// A JSON document's keys and scalars, one per line (strings as their text),
/// streamed via `DeserializeSeed` so duplicate object keys are never collapsed
/// and output stays bounded by `max`.
fn json_text(value: &[u8], max: usize) -> Option<Vec<u8>> {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::borrow::Cow;
    use std::fmt;

    const MAX_JSON_DEPTH: usize = 128;

    fn push_line(out: &mut Vec<u8>, max: usize, bytes: &[u8]) {
        let room = max.saturating_sub(out.len());
        if room == 0 {
            return;
        }
        let take = bytes.len().min(room);
        out.extend_from_slice(&bytes[..take]);
        if out.len() < max {
            out.push(b'\n');
        }
    }

    struct Seed<'a> {
        out: &'a mut Vec<u8>,
        max: usize,
        depth: usize,
    }

    impl<'de> DeserializeSeed<'de> for Seed<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
            de.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Seed<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, v: bool) -> Result<(), E> {
            push_line(self.out, self.max, if v { b"true" } else { b"false" });
            Ok(())
        }
        fn visit_i64<E>(self, v: i64) -> Result<(), E> {
            push_line(self.out, self.max, v.to_string().as_bytes());
            Ok(())
        }
        fn visit_u64<E>(self, v: u64) -> Result<(), E> {
            push_line(self.out, self.max, v.to_string().as_bytes());
            Ok(())
        }
        fn visit_f64<E>(self, v: f64) -> Result<(), E> {
            push_line(self.out, self.max, v.to_string().as_bytes());
            Ok(())
        }
        fn visit_str<E>(self, v: &str) -> Result<(), E> {
            push_line(self.out, self.max, v.as_bytes());
            Ok(())
        }
        fn visit_string<E>(self, v: String) -> Result<(), E> {
            push_line(self.out, self.max, v.as_bytes());
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_none<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            if self.out.len() >= self.max || self.depth >= MAX_JSON_DEPTH {
                return Err(serde::de::Error::custom("json limit"));
            }
            while seq
                .next_element_seed(Seed {
                    out: self.out,
                    max: self.max,
                    depth: self.depth + 1,
                })?
                .is_some()
            {
                if self.out.len() >= self.max {
                    return Err(serde::de::Error::custom("json output limit"));
                }
            }
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            if self.out.len() >= self.max || self.depth >= MAX_JSON_DEPTH {
                return Err(serde::de::Error::custom("json limit"));
            }
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                push_line(self.out, self.max, key.as_bytes());
                if self.out.len() >= self.max {
                    return Err(serde::de::Error::custom("json output limit"));
                }
                map.next_value_seed(Seed {
                    out: self.out,
                    max: self.max,
                    depth: self.depth + 1,
                })?;
            }
            Ok(())
        }
    }

    let trimmed = value.trim_ascii();
    if !matches!(trimmed.first(), Some(b'{' | b'[')) {
        return None;
    }
    let mut out = Vec::new();
    let res = wafi_common::json::from_slice_seed(
        trimmed,
        Seed {
            out: &mut out,
            max,
            depth: 0,
        },
    );
    // Preserve any text already extracted before hitting depth/output limits
    // so deep trailing nesting cannot discard earlier payloads.
    if res.is_ok() || !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

/// Resolve an XML entity or character reference name (without `&` and `;`).
fn resolve_xml_ref(name: &[u8], dst: &mut Vec<u8>, limit: usize) {
    let Ok(s) = std::str::from_utf8(name) else {
        return;
    };
    let room = limit.saturating_sub(dst.len());
    if room == 0 {
        return;
    }
    if let Some(ch) = crate::xml::predefined(s) {
        let b = ch.as_bytes();
        if b.len() <= room {
            dst.extend_from_slice(b);
        }
    } else if let Some(ch) = crate::xml::character(s) {
        let mut buf = [0u8; 4];
        let b = ch.encode_utf8(&mut buf).as_bytes();
        if b.len() <= room {
            dst.extend_from_slice(b);
        }
    }
}

/// Unescape XML predefined entities and numeric character references in an
/// attribute value, appending at most `max - out.len()` bytes.
fn unescape_xml_attr(raw: &[u8], out: &mut Vec<u8>, max: usize) {
    let mut i = 0;
    while i < raw.len() && out.len() < max {
        // Bound the `;` scan to 32 bytes so repeated bare `&` stays strictly O(N).
        let end = (i + 1 + 32).min(raw.len());
        if raw[i] == b'&'
            && let Some(semi) = raw[i + 1..end].iter().position(|&b| b == b';')
        {
            let name = &raw[i + 1..i + 1 + semi];
            let before = out.len();
            resolve_xml_ref(name, out, max);
            if out.len() > before {
                i += semi + 2;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
}

/// An XML document's unescaped text and attribute values, one a line,
/// bounded by `max`.
fn xml_text(value: &[u8], max: usize) -> Option<Vec<u8>> {
    use crate::xml::{Event, Reader};
    let trimmed = value.trim_ascii();
    if trimmed.first() != Some(&b'<') {
        return None;
    }
    let mut reader = Reader::new(trimmed);
    let mut out = Vec::new();
    let mut text_run = Vec::new();
    let mut elements = 0usize;
    let flush_text = |text_run: &mut Vec<u8>, out: &mut Vec<u8>| {
        let t = text_run.trim_ascii();
        if !t.is_empty() && out.len() < max {
            let take = t.len().min(max - out.len());
            out.extend_from_slice(&t[..take]);
            if out.len() < max {
                out.push(b'\n');
            }
        }
        text_run.clear();
    };
    while let Ok(event) = reader.next_event() {
        match event {
            Event::Start(tag) => {
                flush_text(&mut text_run, &mut out);
                elements += 1;
                for attr in tag.attributes().flatten() {
                    if out.len() >= max {
                        break;
                    }
                    unescape_xml_attr(attr.value, &mut out, max);
                    if out.len() < max {
                        out.push(b'\n');
                    }
                }
            }
            Event::End(_) => {
                flush_text(&mut text_run, &mut out);
            }
            Event::Text(t) | Event::CData(t) => {
                let room = max.saturating_sub(out.len()).saturating_sub(text_run.len());
                if room > 0 {
                    text_run.extend_from_slice(&t[..t.len().min(room)]);
                }
            }
            Event::Ref(r) => {
                let limit = max.saturating_sub(out.len());
                resolve_xml_ref(r, &mut text_run, limit);
            }
            Event::Eof => {
                flush_text(&mut text_run, &mut out);
                break;
            }
            // Comments inside element text do not split the XML text node.
            Event::Comment | Event::Decl { .. } | Event::DocType(_) | Event::Pi => {}
        }
    }
    flush_text(&mut text_run, &mut out);
    (elements > 0).then_some(out)
}

/// One or more concatenated gzip members, inflated up to `max` bytes.
fn gzip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    if !value.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let mut out = Vec::new();
    let read = flate2::read::MultiGzDecoder::new(value)
        .take(max as u64)
        .read_to_end(&mut out);
    (read.is_ok() || !out.is_empty())
        .then_some(out)
        .filter(|o| !o.is_empty())
}

/// Parse ZIP64 Extended Information Extra Field (`0x0001`, APPNOTE §4.5.3)
/// returning `(compressed_size, local_header_offset)` for sentinel fields.
fn parse_zip64_extra(
    extra: &[u8],
    need_uncomp: bool,
    need_comp: bool,
    need_offset: bool,
) -> (Option<usize>, Option<usize>) {
    let mut p = 0;
    while p + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[p], extra[p + 1]]);
        let len = u16::from_le_bytes([extra[p + 2], extra[p + 3]]) as usize;
        let Some(end) = p.checked_add(4).and_then(|s| s.checked_add(len)) else {
            break;
        };
        if end > extra.len() {
            break;
        }
        if id == 0x0001 {
            let mut q = p + 4;
            let mut comp = None;
            let mut off = None;
            if need_uncomp {
                if q + 8 > end {
                    break;
                }
                q += 8;
            }
            if need_comp {
                if q + 8 > end {
                    break;
                }
                comp =
                    usize::try_from(u64::from_le_bytes(extra[q..q + 8].try_into().unwrap())).ok();
                q += 8;
            }
            if need_offset {
                if q + 8 > end {
                    break;
                }
                off = usize::try_from(u64::from_le_bytes(extra[q..q + 8].try_into().unwrap())).ok();
            }
            return (comp, off);
        }
        p = end;
    }
    (None, None)
}

/// The entries of a zip archive (stored or deflated), inflated up to `max`
/// bytes in all, joined by newlines.
///
/// Prefers the authoritative End-of-Central-Directory + Central Directory
/// (handling ZIP64, bit-3 Data Descriptors, SFX preambles, trailing bytes,
/// under-reported EOCD counts, gaps, and CD aliasing), falling back to a
/// resilient local-header scan when no Central Directory is present.
fn zip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    const LOCAL: &[u8] = b"PK\x03\x04";
    const CD: &[u8] = b"PK\x01\x02";
    const EOCD: &[u8] = b"PK\x05\x06";
    const Z64_LOC: &[u8] = b"PK\x06\x07";
    const Z64_EOCD: &[u8] = b"PK\x06\x06";
    const U32_MAX: usize = u32::MAX as usize;
    const MAX_ENTRIES: usize = 4096;
    const MAX_EOCD_CDS: usize = 8;
    const MAX_TOTAL_CDS: usize = 12;

    let u16_at = |at: usize| {
        value
            .get(at..at.checked_add(2)?)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |at: usize| {
        value
            .get(at..at.checked_add(4)?)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let u64_at = |at: usize| {
        value
            .get(at..at.checked_add(8)?)
            .and_then(|b| usize::try_from(u64::from_le_bytes(b.try_into().ok()?)).ok())
    };

    // Explicit `z64_rel` and fixed `loc_at - 56` checks omit `rec_sz` to match
    // Go `archive/zip` and Python `zipfile`; heuristic forward scans still
    // require `cand + 12 + rec_sz == loc_at`.
    let has_z64_eocd_header = |cand: usize, loc_at: usize| -> bool {
        cand.checked_add(56).is_some_and(|e| e <= loc_at)
            && value.get(cand..cand + 4) == Some(Z64_EOCD)
    };
    let valid_z64_eocd = |cand: usize, loc_at: usize| -> bool {
        has_z64_eocd_header(cand, loc_at)
            && u64_at(cand + 4).and_then(|rec_sz| cand.checked_add(12)?.checked_add(rec_sz))
                == Some(loc_at)
    };

    // Emit BOTH `base == 0` (Go `archive/zip`) and `base > 0` (SFX) Central
    // Directory interpretations whenever both begin with a valid `PK\x01\x02`
    // record (`cd_size >= 46`), so a decoy `base > 0` CD cannot mask `base == 0`.
    let push_cd_bounds =
        |cd_size: usize,
         cd_offset: usize,
         cd_limit: usize,
         push_loc: &mut dyn FnMut((usize, usize, usize))| {
            if cd_size < 46 {
                return;
            }
            if let Some(end) = cd_offset.checked_add(cd_size)
                && end <= cd_limit
                && cd_offset
                    .checked_add(4)
                    .and_then(|e| value.get(cd_offset..e))
                    == Some(CD)
            {
                push_loc((cd_offset, end, 0));
            }
            if let Some(start) = cd_limit.checked_sub(cd_size)
                && start.checked_add(4).and_then(|e| value.get(start..e)) == Some(CD)
                && let Some(base) = start.checked_sub(cd_offset)
            {
                push_loc((start, cd_limit, base));
            }
        };

    // Resolve distinct `(cd_start, cd_end, sfx_base)` locations from a
    // candidate EOCD position, pushing the 32-bit EOCD CD first so ZIP64
    // candidates can never evict it, then checking explicit `z64_rel`,
    // `loc_at - 56`, and extended-sector SFX ZIP64 EOCD candidates.
    let resolve_cd_list = |eocd_at: usize| -> Vec<(usize, usize, usize)> {
        let mut locs: Vec<(usize, usize, usize)> = Vec::new();
        let mut push_loc = |loc: (usize, usize, usize)| {
            if locs.len() < MAX_EOCD_CDS && !locs.contains(&loc) {
                locs.push(loc);
            }
        };
        let (Some(e32_size), Some(e32_offset)) = (u32_at(eocd_at + 12), u32_at(eocd_at + 16))
        else {
            return locs;
        };

        if e32_size != U32_MAX && e32_offset != U32_MAX {
            push_cd_bounds(e32_size, e32_offset, eocd_at, &mut push_loc);
        }

        if let Some(loc_at) = eocd_at.checked_sub(20)
            && value.get(loc_at..loc_at + 4) == Some(Z64_LOC)
            && let Some(z64_rel) = u64_at(loc_at + 8)
        {
            // Always probe explicit `z64_rel` and fixed `loc_at - 56` first so
            // spoofed `PK\x06\x06` markers within 4 KiB can never evict them;
            // then scan forward for extended-sector SFX ZIP64 EOCDs.
            let mut z64_cands: Vec<usize> = Vec::new();
            if has_z64_eocd_header(z64_rel, loc_at) {
                z64_cands.push(z64_rel);
            }
            if let Some(fixed_at) = loc_at.checked_sub(56) {
                if !z64_cands.contains(&fixed_at) && has_z64_eocd_header(fixed_at, loc_at) {
                    z64_cands.push(fixed_at);
                }
                let scan_min = loc_at.saturating_sub(4096);
                let mut extra = 0usize;
                for cand in scan_min..fixed_at {
                    if !z64_cands.contains(&cand) && valid_z64_eocd(cand, loc_at) {
                        z64_cands.push(cand);
                        extra += 1;
                        if extra >= 2 {
                            break;
                        }
                    }
                }
            }
            for at in z64_cands {
                if let (Some(z_sz), Some(z_off)) = (u64_at(at + 40), u64_at(at + 48)) {
                    push_cd_bounds(z_sz, z_off, at, &mut push_loc);
                    if z_sz >= 46
                        && let Some(sfx_base) = at.checked_sub(z64_rel)
                        && let Some(start) = sfx_base.checked_add(z_off)
                        && let Some(end) = start.checked_add(z_sz)
                        && end <= at
                        && start.checked_add(4).and_then(|e| value.get(start..e)) == Some(CD)
                    {
                        push_loc((start, end, sfx_base));
                    }
                    let mix_sz = if e32_size == U32_MAX { z_sz } else { e32_size };
                    let mix_off = if e32_offset == U32_MAX {
                        z_off
                    } else {
                        e32_offset
                    };
                    if (mix_sz, mix_off) != (z_sz, z_off) {
                        push_cd_bounds(mix_sz, mix_off, at, &mut push_loc);
                    }
                }
            }
        }
        locs
    };

    // Cumulative compressed-input budget across entries: prevents CD aliasing
    // from re-inflating the same 0-output stream thousands of times.
    let max_in = value.len();
    let mut total_in = 0usize;

    // 1. Authoritative Central Directory path (EOCD lives in the last 65,557 B).
    //    Collect distinct CDs across:
    //    - exact-EOF EOCD (`pos + 22 + comment_len == value.len()`, strict parsers),
    //    - rightmost trailing-bytes EOCD (`< value.len()`, Go/Python), and
    //    - rightmost truncated-comment EOCD (`> value.len()`, Python `zipfile`/Info-ZIP).
    if value.len() >= 22 {
        let min_pos = value.len().saturating_sub(22 + 65_535);
        let mut exact_locs: Vec<(usize, usize, usize)> = Vec::new();
        let mut trailing_locs: Vec<(usize, usize, usize)> = Vec::new();
        let mut truncated_locs: Vec<(usize, usize, usize)> = Vec::new();
        for pos in (min_pos..=value.len() - 22).rev() {
            if value.get(pos..pos + 4) == Some(EOCD)
                && let Some(comment_len) = u16_at(pos + 20)
            {
                let locs = resolve_cd_list(pos);
                if locs.is_empty() {
                    continue;
                }
                let eocd_end = pos.checked_add(22).and_then(|p| p.checked_add(comment_len));
                if eocd_end == Some(value.len()) {
                    exact_locs = locs;
                    break;
                } else if eocd_end.is_some_and(|e| e < value.len()) {
                    if trailing_locs.is_empty() {
                        trailing_locs = locs;
                    }
                } else if truncated_locs.is_empty() {
                    truncated_locs = locs;
                }
            }
        }
        let mut cd_locs: Vec<(usize, usize, usize)> = Vec::new();
        for loc in exact_locs
            .into_iter()
            .chain(trailing_locs)
            .chain(truncated_locs)
        {
            if cd_locs.len() < MAX_TOTAL_CDS && !cd_locs.contains(&loc) {
                cd_locs.push(loc);
            }
        }
        if !cd_locs.is_empty() {
            // Collect and collapse CD entries sharing `(method, data_at)` to
            // the largest `data_end` so shrinking/growing aliases cannot drain
            // budgets before reaching subsequent distinct entries. Each CD
            // gets its own `MAX_ENTRIES` cap so a decoy CD cannot starve others.
            let mut entries: Vec<(usize, usize, usize)> = Vec::new();
            let mut by_start: std::collections::HashMap<(usize, usize), usize> =
                std::collections::HashMap::new();
            for (cd_start, cd_end, base) in cd_locs {
                let mut pos = cd_start;
                let mut cd_count = 0usize;
                // Iterate by `cd_end` rather than EOCD `entries` so under-reported
                // entry counts cannot hide trailing Central Directory records.
                while cd_count < MAX_ENTRIES
                    && pos.checked_add(46).is_some_and(|e| e <= cd_end)
                    && value.get(pos..pos + 4) == Some(CD)
                {
                    cd_count += 1;
                    let (
                        Some(method),
                        Some(mut compressed),
                        Some(uncompressed),
                        Some(name_len),
                        Some(extra_len),
                        Some(comment_len),
                        Some(mut local_rel),
                    ) = (
                        u16_at(pos + 10),
                        u32_at(pos + 20),
                        u32_at(pos + 24),
                        u16_at(pos + 28),
                        u16_at(pos + 30),
                        u16_at(pos + 32),
                        u32_at(pos + 42),
                    )
                    else {
                        break;
                    };
                    let Some(extra_start) =
                        pos.checked_add(46).and_then(|p| p.checked_add(name_len))
                    else {
                        break;
                    };
                    let Some(extra_end) = extra_start.checked_add(extra_len) else {
                        break;
                    };
                    let Some(next_pos) = extra_end.checked_add(comment_len) else {
                        break;
                    };
                    if next_pos > cd_end {
                        break;
                    }
                    if uncompressed == U32_MAX || compressed == U32_MAX || local_rel == U32_MAX {
                        let (z_comp, z_off) = parse_zip64_extra(
                            &value[extra_start..extra_end],
                            uncompressed == U32_MAX,
                            compressed == U32_MAX,
                            local_rel == U32_MAX,
                        );
                        if compressed == U32_MAX
                            && let Some(c) = z_comp
                        {
                            compressed = c;
                        }
                        if local_rel == U32_MAX
                            && let Some(o) = z_off
                        {
                            local_rel = o;
                        }
                    }
                    pos = next_pos;
                    if let Some(local_at) = base.checked_add(local_rel)
                        && local_at.checked_add(4).and_then(|e| value.get(local_at..e))
                            == Some(LOCAL)
                        && let (Some(l_name), Some(l_extra)) = (
                            local_at.checked_add(26).and_then(u16_at),
                            local_at.checked_add(28).and_then(u16_at),
                        )
                        && let Some(data_at) = local_at
                            .checked_add(30)
                            .and_then(|p| p.checked_add(l_name))
                            .and_then(|p| p.checked_add(l_extra))
                        && let Some(data_end) = data_at.checked_add(compressed)
                        && data_end <= value.len()
                    {
                        match by_start.entry((method, data_at)) {
                            std::collections::hash_map::Entry::Occupied(e) => {
                                let slot = &mut entries[*e.get()];
                                if data_end > slot.2 {
                                    slot.2 = data_end;
                                }
                            }
                            std::collections::hash_map::Entry::Vacant(e) => {
                                e.insert(entries.len());
                                entries.push((method, data_at, data_end));
                            }
                        }
                    }
                }
            }

            let overlaps = |covered: &[(usize, usize)], s: usize, e: usize| -> bool {
                if s >= e {
                    return false;
                }
                let idx = covered.partition_point(|&(_, ce)| ce <= s);
                idx < covered.len() && covered[idx].0 < e
            };
            let contained_in = |covered: &[(usize, usize)], s: usize, e: usize| -> bool {
                if s >= e {
                    return true;
                }
                let idx = covered.partition_point(|&(_, ce)| ce < e);
                idx < covered.len() && covered[idx].0 <= s && covered[idx].1 >= e
            };
            let overlap_bytes = |covered: &[(usize, usize)], s: usize, e: usize| -> usize {
                if s >= e {
                    return 0;
                }
                let mut idx = covered.partition_point(|&(_, ce)| ce <= s);
                let mut sum = 0usize;
                while idx < covered.len() && covered[idx].0 < e {
                    let lo = s.max(covered[idx].0);
                    let hi = e.min(covered[idx].1);
                    sum = sum.saturating_add(hi.saturating_sub(lo));
                    idx += 1;
                }
                sum
            };
            let insert_interval =
                |covered: &mut Vec<(usize, usize)>, mut s: usize, mut e: usize| {
                    if s >= e {
                        return;
                    }
                    let start_idx = covered.partition_point(|&(_, ce)| ce < s);
                    let mut end_idx = start_idx;
                    while end_idx < covered.len() && covered[end_idx].0 <= e {
                        s = s.min(covered[end_idx].0);
                        e = e.max(covered[end_idx].1);
                        end_idx += 1;
                    }
                    covered.splice(start_idx..end_idx, std::iter::once((s, e)));
                };

            let mut out = Vec::new();
            let mut covered_stored: Vec<(usize, usize)> = Vec::new();
            let mut covered_deflate: Vec<(usize, usize)> = Vec::new();
            let mut stored_in = 0usize;
            let mut deferred: Vec<usize> = Vec::new();

            // Layer 1: keep Stored (`method == 0`) coverage separate from
            // DEFLATE (`method == 8`) so an outer Stored wrapper never blocks
            // or steals budget from nested DEFLATE entries, while strictly
            // disjoint DEFLATE entries run first in archive order.
            for (idx, &(method, data_at, data_end)) in entries.iter().enumerate() {
                if out.len() >= max {
                    break;
                }
                let Some(data) = value.get(data_at..data_end) else {
                    continue;
                };
                match method {
                    0 => {
                        if contained_in(&covered_stored, data_at, data_end)
                            || stored_in >= max_in.saturating_mul(2)
                        {
                            continue;
                        }
                        let rem_in = max_in.saturating_mul(2).saturating_sub(stored_in);
                        let room = max - out.len();
                        let take = data.len().min(rem_in).min(room);
                        let before = out.len();
                        out.extend_from_slice(&data[..take]);
                        stored_in = stored_in.saturating_add(take);
                        if take > 0 {
                            insert_interval(
                                &mut covered_stored,
                                data_at,
                                data_at.saturating_add(take),
                            );
                        }
                        if out.len() > before && out.len() < max {
                            out.push(b'\n');
                        }
                    }
                    8 => {
                        if total_in >= max_in {
                            continue;
                        }
                        if overlaps(&covered_deflate, data_at, data_end) {
                            deferred.push(idx);
                            continue;
                        }
                        let rem_in = max_in.saturating_sub(total_in);
                        let slice = &data[..data.len().min(rem_in)];
                        let room = (max - out.len()) as u64;
                        let before = out.len();
                        let mut dec = flate2::read::DeflateDecoder::new(slice);
                        let _ = (&mut dec).take(room).read_to_end(&mut out);
                        let consumed = dec.total_in() as usize;
                        total_in = total_in.saturating_add(consumed);
                        if consumed > 0 {
                            insert_interval(
                                &mut covered_deflate,
                                data_at,
                                data_at.saturating_add(consumed),
                            );
                        }
                        if out.len() > before && out.len() < max {
                            out.push(b'\n');
                        }
                    }
                    _ => {}
                }
            }

            // Layer 2 (DEFLATE deferred): sort shortest-first and run a second
            // pairwise-disjoint pass (`<= max_in`), so distinct-offset decoy
            // slices inside a shared empty DEFLATE stream defer one another
            // instead of exhausting the budget before nested payloads.
            deferred.sort_by_key(|&idx| {
                let (_, s, e) = entries[idx];
                (e.saturating_sub(s), s)
            });
            let mut layer2_covered: Vec<(usize, usize)> = Vec::new();
            let mut layer2_in = 0usize;
            let mut deferred_l3: Vec<usize> = Vec::new();
            for idx in deferred {
                if out.len() >= max || layer2_in >= max_in {
                    break;
                }
                let (_, data_at, data_end) = entries[idx];
                if overlaps(&layer2_covered, data_at, data_end) {
                    deferred_l3.push(idx);
                    continue;
                }
                let Some(data) = value.get(data_at..data_end) else {
                    continue;
                };
                let rem_in = max_in.saturating_sub(layer2_in);
                let slice = &data[..data.len().min(rem_in)];
                let room = (max - out.len()) as u64;
                let before = out.len();
                let mut dec = flate2::read::DeflateDecoder::new(slice);
                let _ = (&mut dec).take(room).read_to_end(&mut out);
                let consumed = dec.total_in() as usize;
                layer2_in = layer2_in.saturating_add(consumed);
                if consumed > 0 {
                    insert_interval(
                        &mut layer2_covered,
                        data_at,
                        data_at.saturating_add(consumed),
                    );
                }
                if out.len() > before && out.len() < max {
                    out.push(b'\n');
                }
            }

            // Layer 3 (remaining overlapping DEFLATE entries): prioritize
            // minimal overlap with Layer 2 (then shortest length) under a final
            // `<= max_in` cap, so tiny edge-overlapping decoys cannot starve a
            // nested payload behind multi-kilobyte shared empty-DEFLATE decoys.
            deferred_l3.sort_by_key(|&idx| {
                let (_, s, e) = entries[idx];
                (overlap_bytes(&layer2_covered, s, e), e.saturating_sub(s), s)
            });
            let mut layer3_in = 0usize;
            for idx in deferred_l3 {
                if out.len() >= max || layer3_in >= max_in {
                    break;
                }
                let (_, data_at, data_end) = entries[idx];
                let Some(data) = value.get(data_at..data_end) else {
                    continue;
                };
                let rem_in = max_in.saturating_sub(layer3_in);
                let slice = &data[..data.len().min(rem_in)];
                let room = (max - out.len()) as u64;
                let before = out.len();
                let mut dec = flate2::read::DeflateDecoder::new(slice);
                let _ = (&mut dec).take(room).read_to_end(&mut out);
                let consumed = dec.total_in() as usize;
                layer3_in = layer3_in.saturating_add(consumed);
                if out.len() > before && out.len() < max {
                    out.push(b'\n');
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }

    // 2. Fallback: local-header scan for EOCD-less / truncated streams.
    if !value.starts_with(LOCAL) {
        return None;
    }
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut count = 0usize;
    while at.checked_add(4).and_then(|e| value.get(at..e)) == Some(LOCAL)
        && out.len() < max
        && total_in < max_in
        && count < MAX_ENTRIES
    {
        count += 1;
        let (
            Some(flags),
            Some(method),
            Some(mut compressed),
            Some(uncompressed),
            Some(name_len),
            Some(extra_len),
        ) = (
            u16_at(at + 6),
            u16_at(at + 8),
            u32_at(at + 18),
            u32_at(at + 22),
            u16_at(at + 26),
            u16_at(at + 28),
        )
        else {
            break;
        };
        let Some(extra_start) = at.checked_add(30).and_then(|p| p.checked_add(name_len)) else {
            break;
        };
        let Some(data_at) = extra_start.checked_add(extra_len) else {
            break;
        };
        if data_at > value.len() {
            break;
        }
        if uncompressed == U32_MAX || compressed == U32_MAX {
            let (z_comp, _) = parse_zip64_extra(
                &value[extra_start..data_at],
                uncompressed == U32_MAX,
                compressed == U32_MAX,
                false,
            );
            if compressed == U32_MAX
                && let Some(c) = z_comp
            {
                compressed = c;
            }
        }
        let room = (max - out.len()) as u64;
        let rem_in = max_in.saturating_sub(total_in);
        if rem_in == 0 {
            break;
        }
        if (flags & 0x0008) != 0 && compressed == 0 && method == 8 {
            // Streaming bit-3 deflate without EOCD: decode directly and advance
            // past the consumed deflate stream + optional Data Descriptor.
            let Some(tail) = value.get(data_at..) else {
                break;
            };
            let slice = &tail[..tail.len().min(rem_in)];
            let mut dec = flate2::read::DeflateDecoder::new(slice);
            let _ = (&mut dec).take(room).read_to_end(&mut out);
            let consumed = dec.total_in() as usize;
            total_in = total_in.saturating_add(consumed);
            if consumed == 0 {
                break;
            }
            if out.len() < max {
                out.push(b'\n');
            }
            let Some(mut next) = data_at.checked_add(consumed) else {
                break;
            };
            if value.get(next..next + 4) == Some(b"PK\x07\x08") {
                next = next.saturating_add(16);
            } else {
                next = next.saturating_add(12);
            }
            at = next;
            continue;
        }
        let Some(data_end) = data_at.checked_add(compressed) else {
            break;
        };
        let Some(data) = value.get(data_at..data_end) else {
            break;
        };
        let slice = &data[..data.len().min(rem_in)];
        match method {
            0 => {
                let take = slice.len().min(room as usize);
                out.extend_from_slice(&slice[..take]);
                total_in = total_in.saturating_add(take);
            }
            8 => {
                let mut dec = flate2::read::DeflateDecoder::new(slice);
                let _ = (&mut dec).take(room).read_to_end(&mut out);
                total_in = total_in.saturating_add(dec.total_in() as usize);
            }
            _ => {}
        }
        if out.len() < max {
            out.push(b'\n');
        }
        at = data_end;
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(value: &[u8]) -> Vec<(String, Vec<Decoding>)> {
        variants(value, &DecodeBudget::default())
            .into_iter()
            .map(|v| (String::from_utf8_lossy(&v.bytes).into_owned(), v.path))
            .collect()
    }

    #[test]
    fn url_and_double_url() {
        let got = paths(b"%253Cscript%253E");
        assert!(got.contains(&("%3Cscript%3E".into(), vec![Decoding::Url])));
        assert!(got.contains(&("<script>".into(), vec![Decoding::Url, Decoding::Url])));
    }

    #[test]
    fn html_and_escapes() {
        assert!(
            paths(b"&lt;svg onload=1&#x3e;")
                .iter()
                .any(|(t, p)| t == "<svg onload=1>" && p == &[Decoding::Html])
        );
        assert!(
            paths(b"\\u003cimg\\x3e")
                .iter()
                .any(|(t, p)| t == "<img>" && p == &[Decoding::Escape])
        );
        assert!(
            paths(b"\\ud83d\\ude00")
                .iter()
                .any(|(t, _)| t == "\u{1f600}")
        );
        // Zero-padded HTML5 numeric references (decimal & hex) decode cleanly.
        assert!(
            paths(b"&#0000000060;script&#x000000003e;")
                .iter()
                .any(|(t, p)| t == "<script>" && p == &[Decoding::Html])
        );
    }

    #[test]
    fn json_duplicate_keys_xml_entities_multigzip_and_zip_cd_are_decoded() {
        // Alert 13: JSON duplicate keys must NOT drop the earlier value.
        let dup = br#"{"q":"' OR 1=1 --","q":"benign"}"#;
        assert!(
            paths(dup).iter().any(|(t, p)| p == &[Decoding::Json]
                && t.contains("' OR 1=1 --\n")
                && t.contains("benign\n")),
            "duplicate JSON key value dropped: {:?}",
            paths(dup)
        );

        // Alert 12: XML entity references in element text, comments, and attributes.
        let xml =
            b"<msg attr=\"&lt;img src=x onerror=1&gt;\">&lt;scr<!--c-->ipt&gt;&#x27; OR 1=1</msg>";
        let xpaths = paths(xml);
        assert!(
            xpaths.iter().any(|(t, p)| p == &[Decoding::Xml]
                && t.contains("<img src=x onerror=1>\n")
                && t.contains("<script>' OR 1=1\n")),
            "XML entities/attributes missed: {xpaths:?}"
        );

        // Alert 11: Multi-member concatenated gzip must decode second member too.
        let mut g1 = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut g1, b"benign ").unwrap();
        let mut multi_gz = g1.finish().unwrap();
        let mut g2 = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut g2, b"UNION SELECT 1").unwrap();
        multi_gz.extend_from_slice(&g2.finish().unwrap());
        assert!(
            paths(&multi_gz)
                .iter()
                .any(|(t, p)| p == &[Decoding::Gzip] && t == "benign UNION SELECT 1"),
            "second gzip member missed: {:?}",
            paths(&multi_gz)
        );

        // Alert 10: ZIP with SFX preamble, bit-3 Data Descriptor (local compressed=0),
        // and trailing fake PK\x03\x04 local header must extract the payload via CD.
        let mut payload_def =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut payload_def, b"UNION SELECT password FROM users").unwrap();
        let comp = payload_def.finish().unwrap();

        let preamble = b"SFX_PREAMBLE_BYTES";
        let base = preamble.len();
        let mut z = preamble.to_vec();
        let local_rel = 0u32;
        // Local file header with flag bit 3 (0x0008), method=8, compressed_size=0.
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes()); // version
        z.extend_from_slice(&0x0008u16.to_le_bytes()); // bit 3 data descriptor
        z.extend_from_slice(&8u16.to_le_bytes()); // deflate
        z.extend_from_slice(&[0u8; 8]); // time, date, crc32=0
        z.extend_from_slice(&0u32.to_le_bytes()); // compressed=0 in local hdr
        z.extend_from_slice(&0u32.to_le_bytes()); // uncompressed=0 in local hdr
        z.extend_from_slice(&5u16.to_le_bytes()); // name len ("a.txt")
        z.extend_from_slice(&0u16.to_le_bytes()); // extra len
        z.extend_from_slice(b"a.txt");
        z.extend_from_slice(&comp);
        // Optional Data Descriptor + fake trailing PK\x03\x04
        z.extend_from_slice(b"PK\x07\x08");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&32u32.to_le_bytes());
        z.extend_from_slice(b"PK\x03\x04TRUNC"); // garbage between data and CD
        // Central Directory header (relative to `base`)
        let cd_offset = (z.len() - base) as u32;
        let cd_start = z.len();
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&20u16.to_le_bytes()); // version made by
        z.extend_from_slice(&20u16.to_le_bytes()); // version needed
        z.extend_from_slice(&0x0008u16.to_le_bytes()); // flags
        z.extend_from_slice(&8u16.to_le_bytes()); // method=deflate
        z.extend_from_slice(&[0u8; 8]); // time, date, crc
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes()); // authoritative compressed size
        z.extend_from_slice(&32u32.to_le_bytes()); // uncompressed size
        z.extend_from_slice(&5u16.to_le_bytes()); // name len
        z.extend_from_slice(&0u16.to_le_bytes()); // extra len
        z.extend_from_slice(&0u16.to_le_bytes()); // comment len
        z.extend_from_slice(&0u16.to_le_bytes()); // disk
        z.extend_from_slice(&0u16.to_le_bytes()); // int attr
        z.extend_from_slice(&0u32.to_le_bytes()); // ext attr
        z.extend_from_slice(&local_rel.to_le_bytes()); // local hdr offset relative to base
        z.extend_from_slice(b"a.txt");
        let cd_size = (z.len() - cd_start) as u32;
        // EOCD
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_offset.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());

        assert!(
            paths(&z)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip]
                    && t.contains("UNION SELECT password FROM users")),
            "CD-based ZIP extraction missed SFX + bit-3 payload: {:?}",
            paths(&z)
        );
    }

    #[test]
    fn base64_and_hex_runs_that_decode_to_text() {
        // "${jndi:ldap://x/a}" in base64 and hex
        let b64 = b"q=JHtqbmRpOmxkYXA6Ly94L2F9";
        assert!(
            paths(b64)
                .iter()
                .any(|(t, p)| t == "q=${jndi:ldap://x/a}" && p == &[Decoding::Base64])
        );
        let hex = b"0x2724206f7220313d31202d2d";
        assert!(
            paths(hex)
                .iter()
                .any(|(t, p)| t == "'$ or 1=1 --" && p == &[Decoding::Hex])
        );
        // Random-looking tokens that decode to binary are not variants.
        assert!(
            paths(b"Zx9Qm2Lk8Vb3Np7Rt5Ws1Yh4")
                .iter()
                .all(|(_, p)| p != &[Decoding::Base64])
        );
    }

    #[test]
    fn json_xml_gzip_zip() {
        let j = paths(br#"{"a":"<script>","b":[1,"x"]}"#);
        assert!(
            j.iter()
                .any(|(t, p)| p == &[Decoding::Json] && t.contains("<script>\n"))
        );
        let x = paths(b"<a href=\"javascript:1\"><b>hi</b></a>");
        assert!(x.iter().any(|(t, p)| p == &[Decoding::Xml]
            && t.contains("javascript:1\n")
            && t.contains("hi\n")));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, b"union select 1").unwrap();
        let gz = gz.finish().unwrap();
        assert!(
            paths(&gz)
                .iter()
                .any(|(t, p)| t == "union select 1" && p == &[Decoding::Gzip])
        );
        // A one-entry stored zip
        let body = b"cat /etc/passwd";
        let mut z = b"PK\x03\x04".to_vec();
        z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.push(b'f');
        z.extend_from_slice(body);
        assert!(
            paths(&z)
                .iter()
                .any(|(t, p)| t == "cat /etc/passwd\n" && p == &[Decoding::Zip])
        );
    }

    #[test]
    fn budgets_bound_hostile_values() {
        // 8 levels of URL encoding (20 KB): depth stops it at 3.
        let mut v = b"<x>".to_vec();
        for _ in 0..8 {
            v = v
                .iter()
                .flat_map(|b| format!("%{b:02X}").into_bytes())
                .collect();
        }
        let got = variants(&v, &DecodeBudget::default());
        assert!(got.iter().all(|x| x.path.len() <= 3));
        assert!(got.len() <= 16);
        // A gzip bomb: inflation is capped.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut gz, &vec![b'a'; 50 << 20]).unwrap();
        let bomb = gz.finish().unwrap();
        let got = variants(&bomb, &DecodeBudget::default());
        let total: usize = got.iter().map(|x| x.bytes.len()).sum();
        assert!(total <= 64 * 1024 + 4 * bomb.len(), "{total}");
        // Work stays linear in the value's size.
        let big = b"%41".repeat(100_000);
        let t = std::time::Instant::now();
        let got = variants(&big, &DecodeBudget::default());
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        let total: usize = got.iter().map(|x| x.bytes.len()).sum();
        assert!(total <= 64 * 1024 + 4 * big.len());
    }

    #[test]
    fn zip_trailing_bytes_underreported_entries_zip64_and_cd_aliasing() {
        // Build a valid two-entry ZIP where:
        //  - EOCD under-reports `entries = 1` (entry 2 carries the payload),
        //  - entry 2 uses ZIP64 extra field (0x0001) for compressed size & offset,
        //  - ZIP64 EOCD + Locator carry the CD size/offset (32-bit EOCD has 0xFFFFFFFF),
        //  - trailing garbage bytes follow the EOCD comment.
        let e1 = b"benign";
        let e2 = b"UNION SELECT secret FROM vault";
        let mut z = Vec::new();
        // Entry 1 local header
        let off1 = 0u32;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes()); // stored
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"1.txt");
        z.extend_from_slice(e1);
        // Entry 2 local header
        let off2 = z.len() as u64;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes()); // stored
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes()); // ZIP64 extra (uncomp + comp)
        z.extend_from_slice(b"2.txt");
        z.extend_from_slice(&0x0001u16.to_le_bytes());
        z.extend_from_slice(&16u16.to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(e2);

        let cd_start = z.len() as u64;
        // CD entry 1
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&off1.to_le_bytes());
        z.extend_from_slice(b"1.txt");
        // CD entry 2 with ZIP64 sentinels for uncomp, comp, and local offset
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&28u16.to_le_bytes()); // 4 hdr + 3 * 8 bytes
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(b"2.txt");
        z.extend_from_slice(&0x0001u16.to_le_bytes());
        z.extend_from_slice(&24u16.to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&off2.to_le_bytes());
        let cd_size = (z.len() as u64) - cd_start;

        // ZIP64 EOCD (56 bytes)
        let z64_off = z.len() as u64;
        z.extend_from_slice(b"PK\x06\x06");
        z.extend_from_slice(&44u64.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&1u64.to_le_bytes()); // under-reported!
        z.extend_from_slice(&1u64.to_le_bytes()); // under-reported!
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_start.to_le_bytes());
        // ZIP64 EOCD Locator (20 bytes)
        z.extend_from_slice(b"PK\x06\x07");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&z64_off.to_le_bytes());
        z.extend_from_slice(&1u32.to_le_bytes());
        // Standard EOCD with 0xFFFFFFFF sentinels + under-reported entries=1 + trailing bytes
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"TRAILING_GARBAGE_AFTER_EOCD");

        assert!(
            paths(&z)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip]
                    && t.contains("UNION SELECT secret FROM vault")),
            "ZIP64 + trailing bytes + under-reported EOCD missed entry 2: {:?}",
            paths(&z)
        );

        // Alert #5: 4,096 aliased CD entries pointing to one empty-output deflate
        // blob must stay bounded by total compressed input (fast, not 4,096x).
        let mut empty_deflate = Vec::new();
        for _ in 0..4_000 {
            empty_deflate.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
        }
        empty_deflate.extend_from_slice(&[0x03, 0x00]); // final empty block
        let mut alias = Vec::new();
        alias.extend_from_slice(b"PK\x03\x04");
        alias.extend_from_slice(&20u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&8u16.to_le_bytes()); // deflate
        alias.extend_from_slice(&[0u8; 8]);
        alias.extend_from_slice(&(empty_deflate.len() as u32).to_le_bytes());
        alias.extend_from_slice(&0u32.to_le_bytes());
        alias.extend_from_slice(&1u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(b"a");
        alias.extend_from_slice(&empty_deflate);
        let cd_off = alias.len() as u32;
        for _ in 0..4096 {
            alias.extend_from_slice(b"PK\x01\x02");
            alias.extend_from_slice(&20u16.to_le_bytes());
            alias.extend_from_slice(&20u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&8u16.to_le_bytes());
            alias.extend_from_slice(&[0u8; 8]);
            alias.extend_from_slice(&(empty_deflate.len() as u32).to_le_bytes());
            alias.extend_from_slice(&0u32.to_le_bytes());
            alias.extend_from_slice(&1u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u16.to_le_bytes());
            alias.extend_from_slice(&0u32.to_le_bytes());
            alias.extend_from_slice(&0u32.to_le_bytes());
            alias.extend_from_slice(b"a");
        }
        let cd_sz = (alias.len() as u32) - cd_off;
        alias.extend_from_slice(b"PK\x05\x06");
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&4096u16.to_le_bytes());
        alias.extend_from_slice(&4096u16.to_le_bytes());
        alias.extend_from_slice(&cd_sz.to_le_bytes());
        alias.extend_from_slice(&cd_off.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        let t = std::time::Instant::now();
        let _ = variants(&alias, &DecodeBudget::default());
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn xml_attr_bare_amps_linear_and_json_depth_preserves_prefix() {
        // Alert #4: 60 KiB of bare `&` inside an XML attribute must finish in ms.
        let mut xml = b"<a x=\"".to_vec();
        xml.resize(xml.len() + 60_000, b'&');
        xml.extend_from_slice(b"\"/>");
        let t = std::time::Instant::now();
        let _ = variants(&xml, &DecodeBudget::default());
        assert!(t.elapsed() < std::time::Duration::from_millis(500));

        // Alert #10: JSON at depth 80 (> old 64, <= 128) decodes completely, and
        // deeper trailing nesting (> 128) still preserves earlier extracted payloads.
        let deep80 = format!("{}\"UNION SELECT 1\"{}", "[".repeat(80), "]".repeat(80));
        assert!(
            paths(deep80.as_bytes())
                .iter()
                .any(|(t, p)| p == &[Decoding::Json] && t.contains("UNION SELECT 1")),
            "depth-80 JSON was dropped"
        );
        let prefix_plus_deep = format!(
            "{{\"q\":\"' OR 1=1 --\",\"pad\":{}1{}}}",
            "[".repeat(140),
            "]".repeat(140)
        );
        assert!(
            paths(prefix_plus_deep.as_bytes())
                .iter()
                .any(|(t, p)| p == &[Decoding::Json] && t.contains("' OR 1=1 --")),
            "trailing deep JSON nesting discarded earlier extracted payload"
        );
    }

    #[test]
    fn pass38_zip_differentials_and_overlapping_cd_aliasing() {
        let make_local = |name: &[u8], method: u16, data: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(data);
            v
        };
        let make_cd = |name: &[u8], method: u16, comp_len: u32, local_off: u32| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp_len.to_le_bytes());
            v.extend_from_slice(&comp_len.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&local_off.to_le_bytes());
            v.extend_from_slice(name);
            v
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_sz.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };

        // Alert #2: Overflowing `z64_rel = u64::MAX` must not panic, AND a
        // spoofed `PK\x06\x06` planted at `loc_at - 56` inside a ZIP64
        // extensible data sector must not hijack the real ZIP64 EOCD.
        let mut z64_ext = make_local(b"evil.txt", 0, b"EVIL_Z64_EXT");
        let real_cd_off = z64_ext.len();
        let real_cd = make_cd(b"evil.txt", 0, 12, 0);
        z64_ext.extend_from_slice(&real_cd);
        let z64_off = z64_ext.len();
        let ext_len = 64usize; // holds a forged 56-byte PK\x06\x06 decoy at loc_at - 56
        z64_ext.extend_from_slice(b"PK\x06\x06");
        z64_ext.extend_from_slice(&((44 + ext_len) as u64).to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 28]);
        z64_ext.extend_from_slice(&(real_cd.len() as u64).to_le_bytes());
        z64_ext.extend_from_slice(&(real_cd_off as u64).to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 8]);
        // Plant spoofed PK\x06\x06 at exactly loc_at - 56 with bogus rec_sz = 999
        z64_ext.extend_from_slice(b"PK\x06\x06");
        z64_ext.extend_from_slice(&999u64.to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 44]);
        z64_ext.extend_from_slice(b"PK\x06\x07");
        z64_ext.extend_from_slice(&0u32.to_le_bytes());
        z64_ext.extend_from_slice(&(z64_off as u64).to_le_bytes());
        z64_ext.extend_from_slice(&1u32.to_le_bytes());
        z64_ext.extend_from_slice(&make_eocd(1, u32::MAX, u32::MAX, b""));
        assert!(
            paths(&z64_ext)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_Z64_EXT")),
            "spoofed PK\\x06\\x06 in extensible data sector hid real ZIP64 CD"
        );
        // Also test z64_rel = u64::MAX does not panic.
        let mut z64_ovf = z64_ext.clone();
        let loc_rel_off = z64_ovf.len() - 22 - 12;
        z64_ovf[loc_rel_off..loc_rel_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = variants(&z64_ovf, &DecodeBudget::default());

        // Alert #3: Non-0xFFFFFFFF 32-bit EOCD pointing to benign CD while
        // ZIP64 EOCD points to evil CD (Python `zipfile._EndRecData64`).
        let mut z64_diff = Vec::new();
        let benign_off = z64_diff.len() as u32;
        z64_diff.extend_from_slice(&make_local(b"ok.txt", 0, b"SAFE"));
        let evil_off = z64_diff.len() as u32;
        z64_diff.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_Z64_NONFF"));
        let benign_cd_off = z64_diff.len() as u32;
        let benign_cd = make_cd(b"ok.txt", 0, 4, benign_off);
        z64_diff.extend_from_slice(&benign_cd);
        let evil_cd_off = z64_diff.len();
        let evil_cd = make_cd(b"evil.txt", 0, 14, evil_off);
        z64_diff.extend_from_slice(&evil_cd);
        let z64_at = z64_diff.len();
        z64_diff.extend_from_slice(b"PK\x06\x06");
        z64_diff.extend_from_slice(&44u64.to_le_bytes());
        z64_diff.extend_from_slice(&[0u8; 28]);
        z64_diff.extend_from_slice(&(evil_cd.len() as u64).to_le_bytes());
        z64_diff.extend_from_slice(&(evil_cd_off as u64).to_le_bytes());
        z64_diff.extend_from_slice(b"PK\x06\x07");
        z64_diff.extend_from_slice(&0u32.to_le_bytes());
        z64_diff.extend_from_slice(&(z64_at as u64).to_le_bytes());
        z64_diff.extend_from_slice(&1u32.to_le_bytes());
        // 32-bit EOCD uses non-0xFFFFFFFF pointing ONLY to benign_cd!
        z64_diff.extend_from_slice(&make_eocd(1, benign_cd.len() as u32, benign_cd_off, b""));
        assert!(
            paths(&z64_diff)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_Z64_NONFF")),
            "non-0xFFFFFFFF 32-bit EOCD masked ZIP64 CD payload"
        );

        // Alert #4: Overlapping CD entries with decreasing `compressed` sizes
        // on a 0-output DEFLATE stream must NOT exhaust `max_in` and hide `evil.txt`.
        let mut empty_deflate = Vec::new();
        for _ in 0..40 {
            empty_deflate.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
        }
        empty_deflate.extend_from_slice(&[0x03, 0x00]);
        let mut overlap = Vec::new();
        let d_off = overlap.len() as u32;
        overlap.extend_from_slice(&make_local(b"d", 8, &empty_deflate));
        let e_off = overlap.len() as u32;
        overlap.extend_from_slice(&make_local(b"e", 0, b"EVIL_AFTER_ALIAS"));
        let cd_off = overlap.len() as u32;
        for k in 0..64u32 {
            let sz = (empty_deflate.len() as u32).saturating_sub(k);
            overlap.extend_from_slice(&make_cd(b"d", 8, sz, d_off));
        }
        overlap.extend_from_slice(&make_cd(b"e", 0, 16, e_off));
        let cd_sz = (overlap.len() as u32) - cd_off;
        overlap.extend_from_slice(&make_eocd(65, cd_sz, cd_off, b""));
        assert!(
            paths(&overlap)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_AFTER_ALIAS")),
            "overlapping CD aliases drained max_in and hid evil.txt"
        );

        // Alert #5: Fake benign EOCD embedded inside the real exact-EOF EOCD's
        // comment (with trailing bytes) must NOT shadow the exact-EOF EOCD.
        let mut shadow = Vec::new();
        let real_local = shadow.len() as u32;
        shadow.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_EXACT_EOCD"));
        let fake_local = shadow.len() as u32;
        shadow.extend_from_slice(&make_local(b"ok.txt", 0, b"BENIGN"));
        let real_cd_off = shadow.len() as u32;
        let real_cd = make_cd(b"evil.txt", 0, 15, real_local);
        shadow.extend_from_slice(&real_cd);
        let fake_cd_off = shadow.len() as u32;
        let fake_cd = make_cd(b"ok.txt", 0, 6, fake_local);
        shadow.extend_from_slice(&fake_cd);
        // Embed a fake EOCD + 1 trailing byte inside the real EOCD's comment.
        let mut comment = make_eocd(1, fake_cd.len() as u32, fake_cd_off, b"");
        comment.push(b'X');
        shadow.extend_from_slice(&make_eocd(1, real_cd.len() as u32, real_cd_off, &comment));
        assert!(
            paths(&shadow)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_EXACT_EOCD")),
            "comment-embedded trailing-bytes EOCD shadowed exact-EOF EOCD"
        );
    }

    #[test]
    fn pass39_zip64_differentials_and_pass_b_overlap_bypass() {
        let make_local = |name: &[u8], method: u16, data: &[u8]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(data);
            b
        };
        let make_cd = |name: &[u8], method: u16, comp: u32, local_off: u32| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x01\x02");
            b.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&local_off.to_le_bytes());
            b.extend_from_slice(name);
            b
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x05\x06");
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&entries.to_le_bytes());
            b.extend_from_slice(&entries.to_le_bytes());
            b.extend_from_slice(&cd_sz.to_le_bytes());
            b.extend_from_slice(&cd_off.to_le_bytes());
            b.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            b.extend_from_slice(comment);
            b
        };
        let deflate_raw = |plain: &[u8]| -> Vec<u8> {
            use std::io::Write;
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(plain).unwrap();
            enc.finish().unwrap()
        };

        // Alert #1: Outer DEFLATE stored-block wrapper containing 10 distinct-offset
        // empty-DEFLATE decoy slices + nested DEFLATE `evil.txt` must still inflate `evil.txt`.
        let mut inner_blob = Vec::new();
        // 400 non-final empty DEFLATE blocks (2000 B) + final empty block (2 B).
        for _ in 0..400 {
            inner_blob.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
        }
        inner_blob.extend_from_slice(&[0x03, 0x00]);
        let decoys_end = inner_blob.len();
        let evil_deflate = deflate_raw(b"EVIL_PASSB_OVERLAP_BYPASS");
        let evil_local_in_blob = inner_blob.len();
        inner_blob.extend_from_slice(&make_local(b"e", 8, &evil_deflate));
        // Wrap `inner_blob` in a valid single stored-block DEFLATE stream (`0x01, len, ~len, raw`).
        let mut outer_deflate = Vec::with_capacity(5 + inner_blob.len());
        outer_deflate.push(0x01);
        let blen = inner_blob.len() as u16;
        outer_deflate.extend_from_slice(&blen.to_le_bytes());
        outer_deflate.extend_from_slice(&(!blen).to_le_bytes());
        outer_deflate.extend_from_slice(&inner_blob);

        let mut a1 = Vec::new();
        let outer_off = a1.len() as u32;
        a1.extend_from_slice(&make_local(b"outer", 8, &outer_deflate));
        // Local headers for decoy slices at distinct offsets 0, 5, 10, ..., 45 inside inner_blob:
        // outer local header is 30 + 5 = 35 B, stored-block header is 5 B => inner_blob starts at 40.
        let inner_base = 30 + 5 + 5;
        // Put decoy local headers at `inner_base + 5*i - 30`? Easier: put decoy local headers
        // pointing right into `inner_blob` using local `extra_len`!
        let mut decoy_locals = Vec::new();
        for i in 0..10usize {
            let start = inner_base + i * 5;
            let end = inner_base + decoys_end;
            // Construct a fake local header right inside a prefix or use `a1` offset trick:
            // Here we place `outer` AFTER local headers? No, `data_at = local_at + 30 + name + extra`!
            // Place decoy local headers at `0..` with `extra_len` reaching `start`!
            decoy_locals.push((start, end - start));
        }
        // Rebuild `a1` with 10 decoy 30-byte local headers right before `outer`,
        // each using `extra_len` so its `data_at` lands at `inner_base + 5*i`!
        let mut a1 = Vec::new();
        let hdr_count = 10usize;
        let outer_local_at = hdr_count * 30;
        let inner_base = outer_local_at + 30 + 5 + 5;
        for i in 0..hdr_count {
            let my_at = i * 30;
            let target_data_at = inner_base + i * 5;
            let extra = (target_data_at - (my_at + 30)) as u16;
            let comp = (decoys_end - i * 5) as u32;
            a1.extend_from_slice(b"PK\x03\x04");
            a1.extend_from_slice(&20u16.to_le_bytes());
            a1.extend_from_slice(&0u16.to_le_bytes());
            a1.extend_from_slice(&8u16.to_le_bytes());
            a1.extend_from_slice(&[0u8; 8]);
            a1.extend_from_slice(&comp.to_le_bytes());
            a1.extend_from_slice(&0u32.to_le_bytes());
            a1.extend_from_slice(&0u16.to_le_bytes());
            a1.extend_from_slice(&extra.to_le_bytes());
        }
        assert_eq!(a1.len(), outer_local_at);
        a1.extend_from_slice(&make_local(b"outer", 8, &outer_deflate));
        let cd_off = a1.len() as u32;
        a1.extend_from_slice(&make_cd(
            b"outer",
            8,
            outer_deflate.len() as u32,
            outer_local_at as u32,
        ));
        for i in 0..hdr_count {
            let comp = (decoys_end - i * 5) as u32;
            a1.extend_from_slice(&make_cd(b"decoy", 8, comp, (i * 30) as u32));
        }
        a1.extend_from_slice(&make_cd(
            b"evil.txt",
            8,
            evil_deflate.len() as u32,
            (inner_base + evil_local_in_blob) as u32,
        ));
        let cd_sz = (a1.len() as u32) - cd_off;
        a1.extend_from_slice(&make_eocd((hdr_count + 2) as u16, cd_sz, cd_off, b""));
        let _ = outer_off;
        assert!(
            paths(&a1)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASSB_OVERLAP_BYPASS")),
            "Alert #1: distinct-offset empty-DEFLATE decoys exhausted Pass-B budget and hid evil.txt"
        );

        // Alert #2: Two spoofed `PK\x06\x06` records within 4 KiB of `loc_at`
        // must NOT evict the real ZIP64 EOCD at `loc_at - 56`.
        let mut a2 = Vec::new();
        let benign_off = a2.len() as u32;
        a2.extend_from_slice(&make_local(b"ok.txt", 0, b"SAFE"));
        let evil_off = a2.len() as u32;
        a2.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_ALERT2_Z64_FIXED"));
        let benign_cd_off = a2.len() as u32;
        let benign_cd = make_cd(b"ok.txt", 0, 4, benign_off);
        a2.extend_from_slice(&benign_cd);
        let evil_cd_off = a2.len();
        let evil_cd = make_cd(b"evil.txt", 0, 21, evil_off);
        a2.extend_from_slice(&evil_cd);
        // Plant 2 spoofed `PK\x06\x06` records pointing to benign_cd, whose
        // `rec_sz` reaches `loc_at` so `valid_z64_eocd` accepts them!
        let spoof1_at = a2.len();
        let spoof2_at = spoof1_at + 60;
        let real_z64_at = spoof2_at + 60;
        let loc_at = real_z64_at + 56;
        for spoof_at in [spoof1_at, spoof2_at] {
            let rec_sz = (loc_at - spoof_at - 12) as u64;
            a2.extend_from_slice(b"PK\x06\x06");
            a2.extend_from_slice(&rec_sz.to_le_bytes());
            a2.extend_from_slice(&[0u8; 28]);
            a2.extend_from_slice(&(benign_cd.len() as u64).to_le_bytes());
            a2.extend_from_slice(&(benign_cd_off as u64).to_le_bytes());
            a2.extend_from_slice(&[0u8; 4]);
        }
        assert_eq!(a2.len(), real_z64_at);
        a2.extend_from_slice(b"PK\x06\x06");
        a2.extend_from_slice(&44u64.to_le_bytes());
        a2.extend_from_slice(&[0u8; 28]);
        a2.extend_from_slice(&(evil_cd.len() as u64).to_le_bytes());
        a2.extend_from_slice(&(evil_cd_off as u64).to_le_bytes());
        assert_eq!(a2.len(), loc_at);
        a2.extend_from_slice(b"PK\x06\x07");
        a2.extend_from_slice(&0u32.to_le_bytes());
        // SFX-shifted z64_rel (e.g. 0, does not point to PK\x06\x06).
        a2.extend_from_slice(&0u64.to_le_bytes());
        a2.extend_from_slice(&1u32.to_le_bytes());
        a2.extend_from_slice(&make_eocd(0xFFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, b""));
        assert!(
            paths(&a2)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_ALERT2_Z64_FIXED")),
            "Alert #2: spoofed PK\\x06\\x06 markers evicted real ZIP64 EOCD at loc_at - 56"
        );

        // Alert #3: Explicit `z64_rel` with non-standard `rec_sz` (Go `archive/zip` ignores `rec_sz`).
        let mut a3 = Vec::new();
        let e3_off = a3.len() as u32;
        a3.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_ALERT3_GO_RECSZ"));
        let e3_cd_off = a3.len();
        let e3_cd = make_cd(b"evil.txt", 0, 20, e3_off);
        a3.extend_from_slice(&e3_cd);
        let z64_at = a3.len();
        a3.extend_from_slice(b"PK\x06\x06");
        a3.extend_from_slice(&999u64.to_le_bytes()); // intentionally mismatched rec_sz
        a3.extend_from_slice(&[0u8; 28]);
        a3.extend_from_slice(&(e3_cd.len() as u64).to_le_bytes());
        a3.extend_from_slice(&(e3_cd_off as u64).to_le_bytes());
        a3.extend_from_slice(b"PK\x06\x07");
        a3.extend_from_slice(&0u32.to_le_bytes());
        a3.extend_from_slice(&(z64_at as u64).to_le_bytes());
        a3.extend_from_slice(&1u32.to_le_bytes());
        a3.extend_from_slice(&make_eocd(0xFFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, b""));
        assert!(
            paths(&a3)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_ALERT3_GO_RECSZ")),
            "Alert #3: explicit z64_rel rejected because of non-standard rec_sz"
        );

        // Alert #4: Decoy CD at `cd_limit - cd_size` (`base > 0`) must NOT mask
        // Go's real CD at `cd_offset` (`base == 0`).
        let mut a4 = Vec::new();
        let e4_off = a4.len() as u32;
        a4.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_ALERT4_BASE0"));
        let b4_off = a4.len() as u32;
        a4.extend_from_slice(&make_local(b"ok.txt", 0, b"SAFE"));
        let real_cd_off = a4.len() as u32;
        let real_cd = make_cd(b"evil.txt", 0, 17, e4_off);
        a4.extend_from_slice(&real_cd);
        // Padding shifts a decoy CD of the exact same byte length right up to `eocd_at`.
        a4.extend_from_slice(b"PADDING!");
        let decoy_cd_same_len = make_cd(b"safe.txt", 0, 4, b4_off);
        assert_eq!(decoy_cd_same_len.len(), real_cd.len());
        a4.extend_from_slice(&decoy_cd_same_len);
        a4.extend_from_slice(&make_eocd(1, real_cd.len() as u32, real_cd_off, b""));
        assert!(
            paths(&a4)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_ALERT4_BASE0")),
            "Alert #4: decoy base>0 CD masked real base==0 CD"
        );

        // Alert #5: 4,096 dummy records in a decoy ZIP64 CD must NOT evict or
        // starve the 32-bit EOCD CD holding `evil.txt`.
        let mut a5 = Vec::new();
        let d5_off = a5.len() as u32;
        a5.extend_from_slice(&make_local(b"d", 0, b""));
        let e5_off = a5.len() as u32;
        a5.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_ALERT5_32BIT_CD"));
        let decoy_cd_off = a5.len();
        let one_dummy_cd = make_cd(b"d", 0, 0, d5_off);
        for _ in 0..4096 {
            a5.extend_from_slice(&one_dummy_cd);
        }
        let decoy_cd_sz = a5.len() - decoy_cd_off;
        let real32_cd_off = a5.len() as u32;
        let real32_cd = make_cd(b"evil.txt", 0, 20, e5_off);
        a5.extend_from_slice(&real32_cd);
        let z64_at = a5.len();
        a5.extend_from_slice(b"PK\x06\x06");
        a5.extend_from_slice(&44u64.to_le_bytes());
        a5.extend_from_slice(&[0u8; 28]);
        a5.extend_from_slice(&(decoy_cd_sz as u64).to_le_bytes());
        a5.extend_from_slice(&(decoy_cd_off as u64).to_le_bytes());
        a5.extend_from_slice(b"PK\x06\x07");
        a5.extend_from_slice(&0u32.to_le_bytes());
        a5.extend_from_slice(&(z64_at as u64).to_le_bytes());
        a5.extend_from_slice(&1u32.to_le_bytes());
        a5.extend_from_slice(&make_eocd(1, real32_cd.len() as u32, real32_cd_off, b""));
        assert!(
            paths(&a5)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_ALERT5_32BIT_CD")),
            "Alert #5: decoy ZIP64 CD evicted/starved 32-bit EOCD CD"
        );

        // Alert #6: Truncated-comment EOCD (`pos + 22 + comment_len > len`,
        // accepted by Python `zipfile` and Info-ZIP) must still be decoded.
        let mut a6 = Vec::new();
        let e6_off = a6.len() as u32;
        a6.extend_from_slice(&make_local(b"evil.txt", 0, b"EVIL_ALERT6_TRUNC_CMT"));
        let e6_cd_off = a6.len() as u32;
        let e6_cd = make_cd(b"evil.txt", 0, 21, e6_off);
        a6.extend_from_slice(&e6_cd);
        // EOCD declares comment_len = 50, but only 2 bytes follow.
        let mut eocd6 = make_eocd(1, e6_cd.len() as u32, e6_cd_off, b"");
        let len_at = eocd6.len() - 2;
        eocd6[len_at..len_at + 2].copy_from_slice(&50u16.to_le_bytes());
        eocd6.extend_from_slice(b"hi");
        a6.extend_from_slice(&eocd6);
        assert!(
            paths(&a6)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_ALERT6_TRUNC_CMT")),
            "Alert #6: truncated-comment EOCD was rejected"
        );
    }
}
