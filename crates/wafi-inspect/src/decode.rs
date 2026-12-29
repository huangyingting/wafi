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
    if !run.len().is_multiple_of(2) || !run.iter().all(u8::is_ascii_hexdigit) {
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

/// Memoized ZIP64 Extended Information Extra Field (`0x0001`, APPNOTE §4.5.3)
/// parser supporting Go/Java first-block, Python 3.12 `ZipInfo._decodeExtra`
/// multi-block sentinel iteration, and Info-ZIP 6.00 `getZip64Data()` (which
/// checks `u32::MAX`-only sentinels and bounds field reads by `extra_end`
/// rather than `eb_len`) in strict `O(N)` total work across arbitrarily many
/// EOCD/CD probes.
///
/// Sub-headers form a strictly increasing directed forest (`p < p + 4 + len`)
/// in `value`, independent of any record's `extra_end` slice bound: an ancestor
/// sub-header `target` fits inside `..extra_end` iff `target + 4 + len <= extra_end`.
struct Zip64ExtraCache {
    /// Checkpoints mapping byte offset `p` -> next `id == 0x0001` sub-header
    /// offset in `value` (or `usize::MAX` if none).
    next_any_z64: std::collections::HashMap<usize, usize>,
    /// Checkpoints mapping `((p as u64) << 5) | ((mode as u64) << 3) | mask`
    /// (`mode`: 0 = Python, 1 = Info-ZIP, 2 = 7-Zip skipping undersized `0x0001`;
    /// `mask` in `1..=7`, bits `(need_uncomp, need_comp, need_offset)`) ->
    /// next `id == 0x0001` sub-header offset that either clears at least one
    /// active sentinel bit or requires caller-bounded handling (`len < req` in
    /// Python mode, or `p + 4 + req > value.len()` in Info-ZIP mode), or
    /// `usize::MAX` if none.
    next_resolving_z64: std::collections::HashMap<u64, usize>,
}

impl Zip64ExtraCache {
    const CHECKPOINT_STRIDE: usize = 16;

    fn new() -> Self {
        Self {
            next_any_z64: std::collections::HashMap::new(),
            next_resolving_z64: std::collections::HashMap::new(),
        }
    }

    fn resolve_next_any(&mut self, value: &[u8], start: usize) -> usize {
        if let Some(&cached) = self.next_any_z64.get(&start) {
            return cached;
        }
        let mut cur = start;
        let mut steps = 0usize;
        let mut trail: Vec<usize> = Vec::new();
        let target = loop {
            if let Some(&cached) = self.next_any_z64.get(&cur) {
                break cached;
            }
            if cur.checked_add(4).is_none_or(|e| e > value.len()) {
                break usize::MAX;
            }
            let id = u16::from_le_bytes([value[cur], value[cur + 1]]);
            let len = u16::from_le_bytes([value[cur + 2], value[cur + 3]]) as usize;
            let Some(end) = cur.checked_add(4).and_then(|s| s.checked_add(len)) else {
                break usize::MAX;
            };
            if end > value.len() {
                break usize::MAX;
            }
            if id == 0x0001 {
                break cur;
            }
            if steps == 0 || steps.is_multiple_of(Self::CHECKPOINT_STRIDE) {
                trail.push(cur);
            }
            cur = end;
            steps += 1;
        };
        for p in trail {
            self.next_any_z64.insert(p, target);
        }
        target
    }

    fn resolve_next_resolving(&mut self, value: &[u8], start: usize, mask: u8, mode: u8) -> usize {
        debug_assert!((1..=7).contains(&mask));
        debug_assert!(mode <= 2);
        let key_of = |p: usize| ((p as u64) << 5) | ((mode as u64) << 3) | (mask as u64);
        if let Some(&cached) = self.next_resolving_z64.get(&key_of(start)) {
            return cached;
        }
        let need_u = (mask & 1) != 0;
        let need_c = (mask & 2) != 0;
        let need_o = (mask & 4) != 0;
        let req_bytes = (mask.count_ones() as usize) * 8;

        let mut cur = start;
        let mut steps = 0usize;
        let mut trail: Vec<usize> = Vec::new();
        let target = loop {
            if let Some(&cached) = self.next_resolving_z64.get(&key_of(cur)) {
                break cached;
            }
            if cur.checked_add(4).is_none_or(|e| e > value.len()) {
                break usize::MAX;
            }
            let id = u16::from_le_bytes([value[cur], value[cur + 1]]);
            let len = u16::from_le_bytes([value[cur + 2], value[cur + 3]]) as usize;
            let Some(end) = cur.checked_add(4).and_then(|s| s.checked_add(len)) else {
                break usize::MAX;
            };
            if end > value.len() {
                break usize::MAX;
            }
            if id == 0x0001 {
                if mode == 0 {
                    if len < req_bytes {
                        // Truncated `0x0001` terminates Python `_decodeExtra`.
                        break cur;
                    }
                } else if mode == 2 {
                    if len < 8 {
                        // 7-Zip skips empty/undersized (< 8 B) `0x0001` sub-headers.
                        if steps == 0 || steps.is_multiple_of(Self::CHECKPOINT_STRIDE) {
                            trail.push(cur);
                        }
                        cur = end;
                        steps += 1;
                        continue;
                    }
                    // 7-Zip consumes as many 8-byte fields as fit in this
                    // `0x0001` sub-header incrementally across split blocks.
                    let mut q = cur + 4;
                    let mut new_mask = mask;
                    if need_u && q + 8 <= end {
                        let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                        if v != u32::MAX as u64 {
                            new_mask &= !1;
                        }
                        q += 8;
                    }
                    if need_c && q + 8 <= end {
                        let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                        if v != u32::MAX as u64 {
                            new_mask &= !2;
                        }
                        q += 8;
                    }
                    if need_o && q + 8 <= end {
                        let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                        if v != u32::MAX as u64 {
                            new_mask &= !4;
                        }
                    }
                    if new_mask != mask {
                        break cur;
                    }
                    if steps == 0 || steps.is_multiple_of(Self::CHECKPOINT_STRIDE) {
                        trail.push(cur);
                    }
                    cur = end;
                    steps += 1;
                    continue;
                } else if cur
                    .checked_add(4 + req_bytes)
                    .is_none_or(|e| e > value.len())
                {
                    // Partial EOF-bounded read in Info-ZIP mode: evaluate against
                    // caller's exact `extra_end` (only within final 24 bytes).
                    break cur;
                }
                let mut q = cur + 4;
                let mut new_mask = 0u8;
                if need_u {
                    let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                    if v == u32::MAX as u64 || (mode == 0 && v == u64::MAX) {
                        new_mask |= 1;
                    }
                    q += 8;
                }
                if need_c {
                    let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                    if v == u32::MAX as u64 {
                        new_mask |= 2;
                    }
                    q += 8;
                }
                if need_o {
                    let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                    if v == u32::MAX as u64 {
                        new_mask |= 4;
                    }
                }
                if new_mask != mask {
                    break cur;
                }
            }
            if steps == 0 || steps.is_multiple_of(Self::CHECKPOINT_STRIDE) {
                trail.push(cur);
            }
            cur = end;
            steps += 1;
        };
        for p in trail {
            self.next_resolving_z64.insert(key_of(p), target);
        }
        target
    }

    /// Parses ZIP64 extra sub-headers in `value[extra_start..extra_end]`,
    /// returning `[first_block, py_iterated, iz_iterated, z7_iterated]` where
    /// each pair is `(compressed_size, local_header_offset)`.
    ///
    /// - `first_block` matches Go `archive/zip` / OpenJDK (first `0x0001`).
    /// - `py_iterated` matches Python 3.12 `ZipInfo._decodeExtra` (continues
    ///   through subsequent `0x0001` sub-headers while fields remain sentinels,
    ///   treating `{u32::MAX, u64::MAX}` as `file_size` sentinels).
    /// - `iz_iterated` matches Info-ZIP 6.00 `getZip64Data()` (bounds field
    ///   reads by `extra_end` rather than `eb_len` and checks `u32::MAX`-only
    ///   sentinels for all three fields).
    /// - `z7_iterated` matches 7-Zip (skips empty/undersized `0x0001` blocks).
    fn parse(
        &mut self,
        value: &[u8],
        extra_start: usize,
        extra_end: usize,
        need_uncomp: bool,
        need_comp: bool,
        need_offset: bool,
    ) -> [(Option<usize>, Option<usize>); 4] {
        let extra_end = extra_end.min(value.len());
        if extra_start >= extra_end || (!need_uncomp && !need_comp && !need_offset) {
            return [(None, None); 4];
        }

        // 1. Go / OpenJDK: first `0x0001` sub-header.
        let mut first_comp = None;
        let mut first_off = None;
        let first_p = self.resolve_next_any(value, extra_start);
        if first_p < extra_end && first_p + 4 <= extra_end {
            let len = u16::from_le_bytes([value[first_p + 2], value[first_p + 3]]) as usize;
            if let Some(end) = first_p.checked_add(4).and_then(|s| s.checked_add(len))
                && end <= extra_end
            {
                let mut q = first_p + 4;
                if need_uncomp {
                    if q + 8 <= end {
                        q += 8;
                    } else {
                        q = end;
                    }
                }
                if need_comp && q + 8 <= end {
                    first_comp =
                        usize::try_from(u64::from_le_bytes(value[q..q + 8].try_into().unwrap()))
                            .ok();
                    q += 8;
                }
                if need_offset && q + 8 <= end {
                    first_off =
                        usize::try_from(u64::from_le_bytes(value[q..q + 8].try_into().unwrap()))
                            .ok();
                }
            }
        }

        // 2. Python 3.12 `ZipInfo._decodeExtra`: at most 3 resolving `0x0001`
        //    iterations (each strictly clears >= 1 active sentinel bit).
        let init_mask = (need_uncomp as u8) | ((need_comp as u8) << 1) | ((need_offset as u8) << 2);
        let mut mask = init_mask;
        let mut py_comp = None;
        let mut py_off = None;
        let mut cur = extra_start;
        while mask != 0 && cur < extra_end {
            let p = self.resolve_next_resolving(value, cur, mask, 0);
            if p >= extra_end || p + 4 > extra_end {
                break;
            }
            let len = u16::from_le_bytes([value[p + 2], value[p + 3]]) as usize;
            let Some(end) = p.checked_add(4).and_then(|s| s.checked_add(len)) else {
                break;
            };
            if end > extra_end {
                break;
            }
            let req = (mask.count_ones() as usize) * 8;
            if len < req {
                break;
            }
            let mut q = p + 4;
            let mut new_mask = 0u8;
            if (mask & 1) != 0 {
                let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                if v == u64::MAX || v == u32::MAX as u64 {
                    new_mask |= 1;
                }
                q += 8;
            }
            if (mask & 2) != 0 {
                let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                py_comp = usize::try_from(v).ok();
                if v == u32::MAX as u64 {
                    new_mask |= 2;
                }
                q += 8;
            }
            if (mask & 4) != 0 {
                let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                py_off = usize::try_from(v).ok();
                if v == u32::MAX as u64 {
                    new_mask |= 4;
                }
            }
            mask = new_mask;
            cur = end;
        }

        // 3. Info-ZIP 6.00 `getZip64Data()`: sub-header checked against
        //    `extra_end`, individual 8-byte fields guarded only by
        //    `q + 8 <= extra_end` (allowing short `0x0001` over-reads), and
        //    sentinel checks use `u32::MAX` only. Runs in <= 10 iterations
        //    (<= 3 bit-clearing steps + <= 7 sub-headers in final 28 bytes).
        let mut iz_mask = init_mask;
        let mut iz_comp = None;
        let mut iz_off = None;
        let mut cur = extra_start;
        while iz_mask != 0 && cur < extra_end {
            let p = self.resolve_next_resolving(value, cur, iz_mask, 1);
            if p >= extra_end || p + 4 > extra_end {
                break;
            }
            let len = u16::from_le_bytes([value[p + 2], value[p + 3]]) as usize;
            let Some(end) = p.checked_add(4).and_then(|s| s.checked_add(len)) else {
                break;
            };
            if end > extra_end {
                break;
            }
            let mut q = p + 4;
            let mut new_mask = 0u8;
            if (iz_mask & 1) != 0 {
                if q + 8 <= extra_end {
                    let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                    if v == u32::MAX as u64 {
                        new_mask |= 1;
                    }
                    q += 8;
                } else {
                    new_mask |= 1;
                    q = extra_end;
                }
            }
            if (iz_mask & 2) != 0 {
                if q + 8 <= extra_end {
                    let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                    iz_comp = usize::try_from(v).ok();
                    if v == u32::MAX as u64 {
                        new_mask |= 2;
                    }
                    q += 8;
                } else {
                    new_mask |= 2;
                    q = extra_end;
                }
            }
            if (iz_mask & 4) != 0 {
                if q + 8 <= extra_end {
                    let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                    iz_off = usize::try_from(v).ok();
                    if v == u32::MAX as u64 {
                        new_mask |= 4;
                    }
                } else {
                    new_mask |= 4;
                }
            }
            iz_mask = new_mask;
            cur = end;
        }

        // 4. 7-Zip: consumes available 8-byte fields incrementally across
        //    split `0x0001` sub-headers and skips empty/<8 B sub-headers.
        let mut z7_mask = init_mask;
        let mut z7_comp = None;
        let mut z7_off = None;
        let mut cur = extra_start;
        while z7_mask != 0 && cur < extra_end {
            let p = self.resolve_next_resolving(value, cur, z7_mask, 2);
            if p >= extra_end || p + 4 > extra_end {
                break;
            }
            let len = u16::from_le_bytes([value[p + 2], value[p + 3]]) as usize;
            let Some(end) = p.checked_add(4).and_then(|s| s.checked_add(len)) else {
                break;
            };
            if end > extra_end {
                break;
            }
            let mut q = p + 4;
            let mut new_mask = z7_mask;
            if (z7_mask & 1) != 0 && q + 8 <= end {
                let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                if v != u32::MAX as u64 {
                    new_mask &= !1;
                }
                q += 8;
            }
            if (z7_mask & 2) != 0 && q + 8 <= end {
                let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                z7_comp = usize::try_from(v).ok();
                if v != u32::MAX as u64 {
                    new_mask &= !2;
                }
                q += 8;
            }
            if (z7_mask & 4) != 0 && q + 8 <= end {
                let v = u64::from_le_bytes(value[q..q + 8].try_into().unwrap());
                z7_off = usize::try_from(v).ok();
                if v != u32::MAX as u64 {
                    new_mask &= !4;
                }
            }
            z7_mask = new_mask;
            cur = end;
        }

        [
            (first_comp, first_off),
            (py_comp, py_off),
            (iz_comp, iz_off),
            (z7_comp, z7_off),
        ]
    }
}

/// LSB-first bit reader for RFC 1951 DEFLATE block header inspection.
struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], byte_pos: usize, bit_pos: u8) -> Self {
        Self {
            data,
            byte_pos,
            bit_pos,
        }
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        let mut val = 0u32;
        let mut shift = 0u8;
        let mut rem = n;
        while rem > 0 {
            let b = *self.data.get(self.byte_pos)?;
            let avail = 8 - self.bit_pos;
            let take = rem.min(avail);
            let mask = ((1u16 << take) - 1) as u8;
            val |= (((b >> self.bit_pos) & mask) as u32) << shift;
            shift += take;
            rem -= take;
            self.bit_pos += take;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Some(val)
    }

    fn peek_bits(&self, n: u8) -> (u32, u8) {
        let mut val = 0u32;
        let mut shift = 0u8;
        let mut rem = n;
        let mut bp = self.byte_pos;
        let mut bit = self.bit_pos;
        while rem > 0 {
            let Some(&b) = self.data.get(bp) else {
                break;
            };
            let avail = 8 - bit;
            let take = rem.min(avail);
            let mask = ((1u16 << take) - 1) as u8;
            val |= (((b >> bit) & mask) as u32) << shift;
            shift += take;
            rem -= take;
            bit += take;
            if bit == 8 {
                bit = 0;
                bp += 1;
            }
        }
        (val, shift)
    }

    fn advance_bits(&mut self, n: u8) {
        let total = (self.bit_pos as usize) + (n as usize);
        self.byte_pos = self.byte_pos.saturating_add(total >> 3);
        self.bit_pos = (total & 7) as u8;
    }

    fn align_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let end = self.byte_pos.checked_add(2)?;
        let bytes = self.data.get(self.byte_pos..end)?;
        self.byte_pos = end;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn consumed_bytes(&self) -> usize {
        if self.bit_pos == 0 {
            self.byte_pos
        } else {
            self.byte_pos.saturating_add(1)
        }
    }
}

#[derive(Clone, Copy)]
enum ZeroBlockStep {
    Next(usize, u8),
    EmptyEnd(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CanonicalHead {
    EmptyStream(usize),
    Block(usize, u8),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InflateStatus {
    StreamEnd,
    NeedInput,
    OutFull,
    ZeroRunYield,
    BudgetYield,
    Error,
}

#[inline]
fn reverse_bits(code: u32, len: u8) -> u32 {
    code.reverse_bits() >> (32 - len)
}

/// Validates a dynamic Huffman block (`BTYPE=10`) header and consumes its
/// immediately following End-of-Block (`256`) symbol if and only if the block
/// produces zero output bytes.
fn try_skip_empty_dynamic_block(r: &mut BitReader<'_>) -> Option<()> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let num_litlen = (r.read_bits(5)? as usize) + 257;
    let num_dist = (r.read_bits(5)? as usize) + 1;
    let num_cl = (r.read_bits(4)? as usize) + 4;
    // Match RFC 1951 / `miniz_oxide` bounds so `ZeroDeflateCache` (`skip_out == 0`)
    // and `flate2::Decompress` (`skip_out > 0`) accept identical empty blocks.
    if num_litlen > 286 || num_dist > 30 {
        return None;
    }

    let mut cl_lens = [0u8; 19];
    for &sym in &CL_ORDER[..num_cl] {
        cl_lens[sym] = r.read_bits(3)? as u8;
    }

    let mut cl_count = [0u32; 8];
    for &len in &cl_lens {
        if len > 0 {
            cl_count[len as usize] += 1;
        }
    }
    let mut cl_kraft = 0u32;
    for (bits, &count) in cl_count.iter().enumerate().skip(1) {
        cl_kraft += count << (7 - bits);
    }
    if cl_kraft != 128 {
        return None;
    }
    let mut code = 0u32;
    let mut cl_next = [0u32; 8];
    for bits in 1..=7 {
        code = (code + cl_count[bits - 1]) << 1;
        cl_next[bits] = code;
    }
    let mut cl_table = [(0u8, 0u8); 128];
    for (sym, &len) in cl_lens.iter().enumerate() {
        if len == 0 {
            continue;
        }
        let c = cl_next[len as usize];
        cl_next[len as usize] += 1;
        let rev = reverse_bits(c, len) as usize;
        let step = 1usize << len;
        let mut idx = rev;
        while idx < 128 {
            cl_table[idx] = (sym as u8, len);
            idx += step;
        }
    }

    let total = num_litlen + num_dist;
    let mut lens = [0u8; 320];
    let mut i = 0usize;
    while i < total {
        let (peeked, avail) = r.peek_bits(7);
        let (sym, len) = cl_table[peeked as usize];
        if len == 0 || len > avail {
            return None;
        }
        r.advance_bits(len);
        match sym {
            0..=15 => {
                lens[i] = sym;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return None;
                }
                let prev = lens[i - 1];
                let repeat = 3 + (r.read_bits(2)? as usize);
                if i + repeat > total {
                    return None;
                }
                lens[i..i + repeat].fill(prev);
                i += repeat;
            }
            17 => {
                let repeat = 3 + (r.read_bits(3)? as usize);
                if i + repeat > total {
                    return None;
                }
                i += repeat;
            }
            18 => {
                let repeat = 11 + (r.read_bits(7)? as usize);
                if i + repeat > total {
                    return None;
                }
                i += repeat;
            }
            _ => return None,
        }
    }

    let lit_lens = &lens[..num_litlen];
    let dist_lens = &lens[num_litlen..total];
    let eob_len = lit_lens[256];
    if eob_len == 0 {
        return None;
    }

    let mut lit_count = [0u32; 16];
    for &len in lit_lens {
        if len > 0 {
            lit_count[len as usize] += 1;
        }
    }
    let mut lit_kraft = 0u32;
    let mut lit_max_len = 0u8;
    for (bits, &count) in lit_count.iter().enumerate().skip(1) {
        if count > 0 {
            lit_max_len = bits as u8;
            lit_kraft += count << (15 - bits);
        }
    }
    if lit_kraft > 32_768 || (lit_max_len > 1 && lit_kraft != 32_768) {
        return None;
    }

    let mut dist_count = [0u32; 16];
    for &len in dist_lens {
        if len > 0 {
            dist_count[len as usize] += 1;
        }
    }
    let mut dist_kraft = 0u32;
    let mut dist_max_len = 0u8;
    for (bits, &count) in dist_count.iter().enumerate().skip(1) {
        if count > 0 {
            dist_max_len = bits as u8;
            dist_kraft += count << (15 - bits);
        }
    }
    if dist_kraft > 32_768 || (dist_max_len > 1 && dist_kraft != 32_768) {
        return None;
    }

    let mut lit_code = 0u32;
    let mut lit_next = [0u32; 16];
    for bits in 1..=15 {
        lit_code = (lit_code + lit_count[bits - 1]) << 1;
        lit_next[bits] = lit_code;
    }
    let less = lit_lens[..256].iter().filter(|&&l| l == eob_len).count() as u32;
    let eob_msb = lit_next[eob_len as usize] + less;
    let eob_lsb = reverse_bits(eob_msb, eob_len);
    let sym_bits = r.read_bits(eob_len)?;
    if sym_bits == eob_lsb { Some(()) } else { None }
}

/// Attempts to skip a single RFC 1951 zero-output DEFLATE block (`BTYPE=00`
/// empty stored, `BTYPE=01` fixed EOB, or `BTYPE=10` dynamic EOB).
fn try_skip_one_zero_deflate_block(
    data: &[u8],
    byte_pos: usize,
    bit_pos: u8,
) -> Option<ZeroBlockStep> {
    let mut r = BitReader::new(data, byte_pos, bit_pos);
    let bfinal = r.read_bits(1)?;
    let btype = r.read_bits(2)?;
    match btype {
        0 => {
            r.align_byte();
            let len = r.read_u16_le()?;
            let nlen = r.read_u16_le()?;
            if len != 0 || (len ^ nlen) != 0xFFFF {
                return None;
            }
            if bfinal == 1 {
                Some(ZeroBlockStep::EmptyEnd(r.byte_pos))
            } else {
                Some(ZeroBlockStep::Next(r.byte_pos, 0))
            }
        }
        1 => {
            let sym = r.read_bits(7)?;
            if sym != 0 {
                return None;
            }
            if bfinal == 1 {
                Some(ZeroBlockStep::EmptyEnd(r.consumed_bytes()))
            } else {
                Some(ZeroBlockStep::Next(r.byte_pos, r.bit_pos))
            }
        }
        2 => {
            try_skip_empty_dynamic_block(&mut r)?;
            if bfinal == 1 {
                Some(ZeroBlockStep::EmptyEnd(r.consumed_bytes()))
            } else {
                Some(ZeroBlockStep::Next(r.byte_pos, r.bit_pos))
            }
        }
        _ => None,
    }
}

/// Path-compressed memoization for stripping arbitrary zero-output DEFLATE
/// block prefixes in strict `O(N)` time and `O(N)` memory (0 allocations on
/// archives without zero-output prefixes).
///
/// Checkpointing every 64 walked steps (`steps == 0 || steps % 64 == 0`)
/// maintains the inductive invariant that every previously-visited node in the
/// out-degree-1 DAG lies within `<= 63` steps of a checkpoint or terminal, so
/// no `resolve` call ever re-walks more than 63 previously-visited blocks.
struct ZeroDeflateCache {
    checkpoints: std::collections::HashMap<u64, CanonicalHead>,
}

impl ZeroDeflateCache {
    fn new() -> Self {
        Self {
            checkpoints: std::collections::HashMap::new(),
        }
    }

    #[inline]
    fn key(byte_pos: usize, bit_pos: u8) -> u64 {
        ((byte_pos as u64) << 3) | (bit_pos as u64)
    }

    fn resolve(&mut self, value: &[u8], start_byte: usize) -> CanonicalHead {
        self.resolve_from(value, start_byte, 0)
    }

    fn resolve_from(&mut self, value: &[u8], start_byte: usize, start_bit: u8) -> CanonicalHead {
        let start_key = Self::key(start_byte, start_bit);
        if let Some(&cached) = self.checkpoints.get(&start_key) {
            return cached;
        }
        let Some(first_step) = try_skip_one_zero_deflate_block(value, start_byte, start_bit) else {
            return CanonicalHead::Block(start_byte, start_bit);
        };
        let mut pending_keys: Vec<u64> = Vec::new();
        let mut steps = 0usize;
        let mut cur_byte = start_byte;
        let mut cur_bit = start_bit;
        let mut step_opt = Some(first_step);
        let result = loop {
            match step_opt {
                Some(step) => {
                    if steps == 0 || steps.is_multiple_of(64) {
                        pending_keys.push(Self::key(cur_byte, cur_bit));
                    }
                    steps += 1;
                    match step {
                        ZeroBlockStep::EmptyEnd(end_byte) => {
                            break CanonicalHead::EmptyStream(end_byte);
                        }
                        ZeroBlockStep::Next(nb, nbit) => {
                            let nk = Self::key(nb, nbit);
                            if let Some(&cached) = self.checkpoints.get(&nk) {
                                break cached;
                            }
                            cur_byte = nb;
                            cur_bit = nbit;
                            step_opt = try_skip_one_zero_deflate_block(value, cur_byte, cur_bit);
                        }
                    }
                }
                None => break CanonicalHead::Block(cur_byte, cur_bit),
            }
        };
        for k in pending_keys {
            self.checkpoints.insert(k, result);
        }
        result
    }
}

/// Builds a valid non-final zero-output DEFLATE block sequence whose exact bit
/// length `L` satisfies `L % 8 == head_bit`, returning `(bytes, full_len, last_low_bits)`.
///
/// Splicing `last_low_bits | (value[head_byte] & !((1 << head_bit) - 1))`
/// followed by unshifted `&value[head_byte + 1..limit]` preserves exact
/// RFC 1951 `orig_bit_pos % 8` byte alignment for every subsequent stored
/// (`BTYPE=00`) block in the stream.
const fn build_zero_align_prefix(head_bit: u8) -> ([u8; 16], usize, u8) {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut buf = [0u8; 16];
    let mut bit_len = 0usize;
    if head_bit == 0 {
        return (buf, 0, 0);
    }

    macro_rules! push_bits {
        ($val:expr, $n:expr) => {{
            let mut v = $val as u32;
            let mut i = 0u8;
            while i < $n {
                if (v & 1) != 0 {
                    buf[bit_len >> 3] |= 1u8 << (bit_len & 7);
                }
                bit_len += 1;
                v >>= 1;
                i += 1;
            }
        }};
    }

    // Odd `head_bit`: prepend one 97-bit (`97 ≡ 1 mod 8`) valid non-final
    // empty dynamic Huffman block (`lit[0]=1, lit[256]=1, dist[0]=0`, EOB=1).
    if (head_bit & 1) != 0 {
        push_bits!(0, 1); // BFINAL=0
        push_bits!(2, 2); // BTYPE=10 (dynamic)
        push_bits!(0, 5); // HLIT=0 -> 257
        push_bits!(0, 5); // HDIST=0 -> 1
        push_bits!(15, 4); // HCLEN=15 -> 19
        let mut idx = 0usize;
        while idx < 19 {
            let sym = CL_ORDER[idx];
            let len = if sym == 18 {
                1
            } else if sym == 0 || sym == 1 {
                2
            } else {
                0
            };
            push_bits!(len, 3);
            idx += 1;
        }
        // CL codes: 18 -> 0 (1 b), 0 -> 10 (LSB 0b01), 1 -> 11 (LSB 0b11).
        push_bits!(0b11, 2); // lit[0] = 1
        push_bits!(0, 1); // sym 18
        push_bits!(127, 7); // 138 zeros
        push_bits!(0, 1); // sym 18
        push_bits!(106, 7); // 117 zeros (total 255 -> lit[1..256] = 0)
        push_bits!(0b11, 2); // lit[256] = 1
        push_bits!(0b01, 2); // dist[0] = 0
        push_bits!(1, 1); // EOB (256), code 1
    }

    // Append `head_bit / 2` copies of the 10-bit (`10 ≡ 2 mod 8`) non-final
    // empty fixed Huffman block (`BFINAL=0, BTYPE=01, EOB=0000000`).
    let mut fixed = 0u8;
    while fixed < head_bit / 2 {
        push_bits!(0, 1); // BFINAL=0
        push_bits!(1, 2); // BTYPE=01 (fixed)
        push_bits!(0, 7); // EOB (256)
        fixed += 1;
    }

    let full_len = bit_len >> 3;
    let last_low = buf[full_len];
    (buf, full_len, last_low)
}

const ZERO_ALIGN_PREFIXES: [([u8; 16], usize, u8); 8] = [
    build_zero_align_prefix(0),
    build_zero_align_prefix(1),
    build_zero_align_prefix(2),
    build_zero_align_prefix(3),
    build_zero_align_prefix(4),
    build_zero_align_prefix(5),
    build_zero_align_prefix(6),
    build_zero_align_prefix(7),
];

const DEFLATE_BLOCK_SIZE: usize = 1024;
const DEFLATE_BRIDGE_CAP: usize = 2 * DEFLATE_BLOCK_SIZE;
const DEFLATE_ZERO_YIELD_TIGHTEN: usize = 2 * DEFLATE_BLOCK_SIZE;
const ZIP_RESUME_OVERLAP: usize = 256;

struct BlockBudget<'a> {
    block_in: &'a mut [usize],
    bridge_in: &'a mut [usize],
    block_zero_yield: &'a mut [usize],
    touched: &'a mut Vec<(usize, usize, usize, bool)>,
    /// Unrefundable Phase-2 input bytes (including the 64 B reset floor) when
    /// Phase 2 emits zero output, counted in caller global budgets without
    /// entering `touched` where Phase-1 output could refund them.
    non_refundable_in: &'a mut usize,
    block_cap: usize,
    bridge_cap: usize,
    /// Optional `(start_block, cross_cap)` lowering the cap on downstream blocks
    /// `b != start_block` (Stage-B cross-block isolation).
    cross_block_cap: Option<(usize, usize)>,
    /// Populated with the failing block index whenever `block_eligible` returns `None`.
    fail_block: &'a mut Option<usize>,
}

impl BlockBudget<'_> {
    #[inline]
    fn effective_cap(&self, b: usize) -> usize {
        match self.cross_block_cap {
            Some((start_b, cross_cap)) if b != start_b => cross_cap,
            _ => self.block_cap,
        }
    }
}

/// Computes `(net_block_in, net_bridge_in)` for block `b` after crediting
/// in-flight refundable output already recorded in `bg.touched`, preventing
/// false `BudgetYield` truncation of 100%-productive streams mid-block.
///
/// `charge_block` appends in strictly monotonic `b` order and coalesces
/// consecutive `(b, is_bridge)` entries, so scanning backwards visits at most
/// two entries in `O(1)`.
#[inline]
fn in_flight_net_block(bg: &BlockBudget<'_>, b: usize) -> (usize, usize) {
    let mut in_norm = 0usize;
    let mut in_br = 0usize;
    let mut out_tot = 0usize;
    for &(tb, ib, ob, is_br) in bg.touched.iter().rev() {
        if tb != b {
            break;
        }
        if is_br {
            in_br = in_br.saturating_add(ib);
        } else {
            in_norm = in_norm.saturating_add(ib);
        }
        out_tot = out_tot.saturating_add(ob);
    }
    let credit = out_tot.saturating_mul(3);
    let ref_norm = in_norm.min(credit);
    let ref_br = in_br.min(credit - ref_norm);
    (
        bg.block_in[b].saturating_sub(ref_norm),
        bg.bridge_in[b].saturating_sub(ref_br),
    )
}

/// Refunds productive input bytes (`min(in_b, 3 * out_b)`) across all touched
/// entries in a single `O(touched.len())` pass (relying on monotonic `b` order
/// maintained by `charge_block` and `finish_phase2`), aggregating `out_b`
/// across non-bridge and bridge slices of the same block. Returns total
/// refunded input bytes so callers with global input budgets can also credit
/// productive work.
fn refund_kept_touched(
    bin: &mut [usize],
    brin: &mut [usize],
    touched: &[(usize, usize, usize, bool)],
) -> usize {
    let mut total_refunded = 0usize;
    let mut i = 0usize;
    while i < touched.len() {
        let b = touched[i].0;
        let mut in_norm = 0usize;
        let mut in_br = 0usize;
        let mut out_tot = 0usize;
        while i < touched.len() && touched[i].0 == b {
            let (_, ib, ob, is_br) = touched[i];
            if is_br {
                in_br = in_br.saturating_add(ib);
            } else {
                in_norm = in_norm.saturating_add(ib);
            }
            out_tot = out_tot.saturating_add(ob);
            i += 1;
        }
        let credit = out_tot.saturating_mul(3);
        let ref_norm = in_norm.min(credit);
        let ref_br = in_br.min(credit - ref_norm);
        bin[b] = bin[b].saturating_sub(ref_norm);
        brin[b] = brin[b].saturating_sub(ref_br);
        total_refunded = total_refunded.saturating_add(ref_norm.saturating_add(ref_br));
    }
    total_refunded
}

/// Sound O(1) RFC-1951 block-header pre-validator run before `dec.reset(false)`
/// (32 KiB `dict` zeroing). Rejects definitely truncated `< 2 B` `BTYPE=01`,
/// `< 4 B` or malformed-Kraft `BTYPE=10` dynamic headers, `BTYPE=11`, and
/// truncated/mismatched `BTYPE=00` headers with zero false positives on valid
/// DEFLATE streams.
fn prevalidate_deflate_block_head(
    bounded: &[u8],
    cur_byte: usize,
    cur_bit: u8,
) -> Option<InflateStatus> {
    if cur_byte >= bounded.len() {
        return Some(InflateStatus::NeedInput);
    }
    let rem_bits = (bounded.len() - cur_byte)
        .saturating_mul(8)
        .saturating_sub(cur_bit as usize);
    if rem_bits < 3 {
        return Some(InflateStatus::NeedInput);
    }
    let mut r = BitReader::new(bounded, cur_byte, cur_bit);
    let _bfinal = r.read_bits(1)?;
    let btype = r.read_bits(2)?;
    match btype {
        3 => Some(InflateStatus::Error),
        0 => {
            r.align_byte();
            let Some(len_u16) = r.read_u16_le() else {
                return Some(InflateStatus::NeedInput);
            };
            let Some(nlen_u16) = r.read_u16_le() else {
                return Some(InflateStatus::NeedInput);
            };
            if len_u16 != !nlen_u16 {
                return Some(InflateStatus::Error);
            }
            None
        }
        1 => {
            // Every RFC-1951 fixed Huffman symbol (including EOB 256) is >= 7
            // bits, so `< 10` bits (3-bit header + < 7 symbol bits) can never
            // decode any symbol or trigger an error. Do NOT reject initial
            // back-references (symbols 257..=285) on an empty window because
            // Info-ZIP `unzip` and streaming `miniz_oxide` wrap them into a
            // zero-initialized 32 KiB window; reject only RFC-1951 reserved
            // 8-bit symbols 286..=287 (`code8 in 198..=199`).
            if rem_bits < 10 {
                return Some(InflateStatus::NeedInput);
            }
            let b7 = r.read_bits(7)?;
            let code7 = (b7 as u8).reverse_bits() >> 1;
            if code7 == 99
                && let Some(bit8) = r.read_bits(1)
            {
                let code8 = (code7 << 1) | (bit8 as u8);
                if (198..=199).contains(&code8) {
                    return Some(InflateStatus::Error);
                }
            }
            None
        }
        2 => {
            let (Some(hlit), Some(hdist), Some(hclen)) =
                (r.read_bits(5), r.read_bits(5), r.read_bits(4))
            else {
                return Some(InflateStatus::NeedInput);
            };
            if hlit > 29 || hdist > 29 {
                return Some(InflateStatus::Error);
            }
            let num_cl = (hclen as usize) + 4;
            let mut cl_count = [0u32; 8];
            let mut total_nonzero = 0u32;
            for _ in 0..num_cl {
                let Some(len) = r.read_bits(3) else {
                    return Some(InflateStatus::NeedInput);
                };
                if len > 0 {
                    cl_count[len as usize] += 1;
                    total_nonzero += 1;
                }
            }
            if total_nonzero == 0 {
                return Some(InflateStatus::Error);
            }
            let mut left: i32 = 1;
            for &cnt in &cl_count[1..=7] {
                left = (left << 1) - (cnt as i32);
                if left < 0 {
                    return Some(InflateStatus::Error);
                }
            }
            if left != 0 && !(total_nonzero == 1 && cl_count[1] == 1) {
                return Some(InflateStatus::Error);
            }
            let rem_after_cl = bounded
                .len()
                .saturating_sub(r.byte_pos)
                .saturating_mul(8)
                .saturating_sub(r.bit_pos as usize);
            if rem_after_cl < 4 {
                return Some(InflateStatus::NeedInput);
            }
            None
        }
        _ => None,
    }
}

/// Pure stack-only RFC-1951 probe checking whether a raw DEFLATE stream
/// starting at `(head_byte, head_bit)` emits at least one output byte within
/// `value[head_byte..limit]`, returning the exact byte offset `need_end`
/// (`head_byte < need_end <= limit`) required to emit that first byte.
///
/// Mirrors `miniz_oxide` / `flate2::Decompress` acceptance rules (including
/// initial back-references into the zero-initialized 32 KiB window) with zero
/// heap allocation and zero 32 KiB `dec.reset(false)` dictionary clearing.
fn probe_deflate_first_output(
    value: &[u8],
    head_byte: usize,
    head_bit: u8,
    limit: usize,
) -> Option<usize> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    fn build_canonical(
        lengths: &[u8],
        max_bits: usize,
        allow_empty: bool,
        allow_incomplete_single: bool,
        counts: &mut [u16; 16],
        symbols: &mut [u16],
    ) -> Option<usize> {
        counts.fill(0);
        let mut total = 0usize;
        for &l in lengths {
            let lu = l as usize;
            if lu > max_bits {
                return None;
            }
            if lu > 0 {
                counts[lu] += 1;
                total += 1;
            }
        }
        if total == 0 {
            return allow_empty.then_some(0);
        }
        let mut left: i32 = 1;
        for &c in &counts[1..=max_bits] {
            left = (left << 1) - (c as i32);
            if left < 0 {
                return None;
            }
        }
        if left != 0 && !(allow_incomplete_single && total == 1 && counts[1] == 1) {
            return None;
        }
        let mut offsets = [0u16; 16];
        let mut acc = 0u16;
        for b in 1..=max_bits {
            offsets[b] = acc;
            acc = acc.saturating_add(counts[b]);
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let lu = l as usize;
                let idx = offsets[lu] as usize;
                offsets[lu] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Some(total)
    }

    fn decode_sym(
        r: &mut BitReader<'_>,
        max_bits: usize,
        total: usize,
        counts: &[u16; 16],
        symbols: &[u16],
    ) -> Option<u16> {
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0usize;
        for &c in &counts[1..=max_bits] {
            if index >= total {
                return None;
            }
            let bit = r.read_bits(1)?;
            code = (code << 1) | bit;
            let count = c as u32;
            if code < first + count {
                return Some(symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
        }
        None
    }

    if head_byte >= limit || limit > value.len() {
        return None;
    }
    let bounded = &value[..limit];
    let mut r = BitReader::new(bounded, head_byte, head_bit);
    let consumed_end = |br: &BitReader<'_>| -> usize {
        br.byte_pos
            .saturating_add(usize::from(br.bit_pos > 0))
            .max(head_byte.saturating_add(1))
            .min(limit)
    };

    for _block in 0..64 {
        let bfinal = r.read_bits(1)?;
        let btype = r.read_bits(2)?;
        match btype {
            0 => {
                r.align_byte();
                let len = r.read_u16_le()?;
                let nlen = r.read_u16_le()?;
                if len != !nlen {
                    return None;
                }
                if len > 0 {
                    return (r.byte_pos < limit).then_some(r.byte_pos + 1);
                }
                if bfinal != 0 {
                    return None;
                }
            }
            1 => {
                let b7 = r.read_bits(7)?;
                let code7 = (b7 as u8).reverse_bits() >> 1;
                if code7 == 0 {
                    if bfinal != 0 {
                        return None;
                    }
                    continue;
                }
                let sym = if code7 <= 23 {
                    256u16 + (code7 as u16)
                } else {
                    let b8 = r.read_bits(1)?;
                    let code8 = (code7 << 1) | (b8 as u8);
                    if code8 <= 191 {
                        return Some(consumed_end(&r));
                    } else if code8 <= 197 {
                        280u16 + ((code8 - 192) as u16)
                    } else if code8 <= 199 {
                        return None;
                    } else {
                        let _b9 = r.read_bits(1)?;
                        return Some(consumed_end(&r));
                    }
                };
                let lextra = LEN_EXTRA[(sym - 257) as usize];
                if lextra > 0 {
                    r.read_bits(lextra)?;
                }
                let d5 = (r.read_bits(5)? as u8).reverse_bits() >> 3;
                if d5 >= 30 {
                    return None;
                }
                let dextra = DIST_EXTRA[d5 as usize];
                if dextra > 0 {
                    r.read_bits(dextra)?;
                }
                return Some(consumed_end(&r));
            }
            2 => {
                let hlit = r.read_bits(5)? as usize;
                let hdist = r.read_bits(5)? as usize;
                let hclen = r.read_bits(4)? as usize;
                let num_lit = hlit + 257;
                let num_dist = hdist + 1;
                if num_lit > 286 || num_dist > 30 {
                    return None;
                }
                let total_codes = num_lit + num_dist;
                let mut cl_lens = [0u8; 19];
                for &idx in &CL_ORDER[..hclen + 4] {
                    cl_lens[idx] = r.read_bits(3)? as u8;
                }
                let mut cl_counts = [0u16; 16];
                let mut cl_syms = [0u16; 19];
                let cl_total =
                    build_canonical(&cl_lens, 7, false, false, &mut cl_counts, &mut cl_syms)?;

                let mut all_lens = [0u8; 320];
                let mut i = 0usize;
                while i < total_codes {
                    let sym = decode_sym(&mut r, 7, cl_total, &cl_counts, &cl_syms)?;
                    match sym {
                        0..=15 => {
                            all_lens[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return None;
                            }
                            let rep = (r.read_bits(2)? as usize) + 3;
                            if i + rep > total_codes {
                                return None;
                            }
                            let prev = all_lens[i - 1];
                            all_lens[i..i + rep].fill(prev);
                            i += rep;
                        }
                        17 => {
                            let rep = (r.read_bits(3)? as usize) + 3;
                            if i + rep > total_codes {
                                return None;
                            }
                            i += rep;
                        }
                        18 => {
                            let rep = (r.read_bits(7)? as usize) + 11;
                            if i + rep > total_codes {
                                return None;
                            }
                            i += rep;
                        }
                        _ => return None,
                    }
                }
                let mut lit_counts = [0u16; 16];
                let mut lit_syms = [0u16; 288];
                let lit_total = build_canonical(
                    &all_lens[..num_lit],
                    15,
                    false,
                    true,
                    &mut lit_counts,
                    &mut lit_syms,
                )?;
                let mut dist_counts = [0u16; 16];
                let mut dist_syms = [0u16; 32];
                let dist_total = build_canonical(
                    &all_lens[num_lit..total_codes],
                    15,
                    true,
                    true,
                    &mut dist_counts,
                    &mut dist_syms,
                )?;

                let sym = decode_sym(&mut r, 15, lit_total, &lit_counts, &lit_syms)?;
                if sym < 256 {
                    return Some(consumed_end(&r));
                }
                if sym == 256 {
                    if bfinal != 0 {
                        return None;
                    }
                    continue;
                }
                if sym > 285 || dist_total == 0 {
                    return None;
                }
                let lextra = LEN_EXTRA[(sym - 257) as usize];
                if lextra > 0 {
                    r.read_bits(lextra)?;
                }
                let dsym = decode_sym(&mut r, 15, dist_total, &dist_counts, &dist_syms)?;
                if dsym >= 30 {
                    return None;
                }
                let dextra = DIST_EXTRA[dsym as usize];
                if dextra > 0 {
                    r.read_bits(dextra)?;
                }
                return Some(consumed_end(&r));
            }
            _ => return None,
        }
    }
    None
}

/// Golden-ratio coprime rotation stride in `1..n` (`gcd(step, n) == 1`) so
/// repeated slow-DEFLATE retry rounds equidistribute across all positions
/// without falling into period-4 dihedral orbits.
#[inline]
fn golden_coprime_step(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    const fn gcd(mut a: usize, mut b: usize) -> usize {
        while b != 0 {
            let t = a % b;
            a = b;
            b = t;
        }
        a
    }
    let mut step = ((n.saturating_mul(618)) / 1000).clamp(1, n - 1);
    while gcd(step, n) != 1 {
        step += 1;
        if step >= n {
            step = 1;
            break;
        }
    }
    step
}

/// Computes a safe overlap `<= ZIP_RESUME_OVERLAP` that fits inside `share`
/// without starving sibling entries, preserving full `ZIP_RESUME_OVERLAP`
/// whenever `share >= overlap + 32` while guaranteeing `>= 25%` (`>= 1 B`)
/// forward progress per round.
#[inline]
fn fair_resume_overlap(skip_out: usize, share: usize) -> usize {
    let max_ov = ZIP_RESUME_OVERLAP.min(skip_out);
    if max_ov == 0 || share <= 1 {
        return 0;
    }
    if share >= max_ov.saturating_add(32) {
        max_ov
    } else {
        max_ov.min(share.saturating_sub((share / 4).max(1)))
    }
}

/// Computes a water-filling per-entry output cap in `[out_len, cap]` across
/// `unrun` entries not yet given a slice in the current pass and `paused_cnt`
/// entries already paused in this pass.
///
/// Guarantees every unrun entry receives at least `base_share` when budget
/// permits (eliminating `(1 - 1/N)^k` decay across a pass) while preventing the
/// final unrun entry from monopolizing surplus budget ahead of paused entries.
#[inline]
fn fair_waterfill_cap(
    out_len: usize,
    cap: usize,
    base_share: usize,
    unrun: usize,
    paused_cnt: usize,
) -> usize {
    if out_len >= cap {
        return cap;
    }
    let rem_budget = cap - out_len;
    let u = unrun.max(1);
    let share = if paused_cnt == 0 {
        if u <= 1 {
            return cap;
        }
        rem_budget / u
    } else {
        base_share
            .max(rem_budget / u.saturating_add(paused_cnt))
            .min(rem_budget / u)
    }
    .max(1);
    out_len.saturating_add(share).min(cap)
}

/// Inflates a raw DEFLATE stream starting at `(head_byte, head_bit)` within
/// `value[head_byte..limit]`, appending up to `max - out.len()` bytes to `out`.
///
/// When `head_bit != 0`, prepends a precomputed zero-output alignment prefix
/// congruent to `head_bit (mod 8)` and feeds `&value[head_byte + 1..limit]`
/// completely unshifted so RFC-1951 `BTYPE=00` stored-block byte alignment is
/// preserved identically to the original stream.
///
/// When `budget` is provided, chunks align to `DEFLATE_BLOCK_SIZE` boundaries
/// and enforce per-block unpaid input caps (`block_cap`) with a dedicated
/// per-block bridging allowance (`bridge_cap`) isolated from non-bridging
/// overshoot whenever a stream crosses a saturated block into an unsaturated
/// next block, recording `(block, in_bytes, out_bytes, is_bridge)` into
/// `budget.touched` so callers can refund productive bytes on kept output.
#[allow(clippy::too_many_arguments)]
fn inflate_deflate_from_bit(
    value: &[u8],
    head_byte: usize,
    head_bit: u8,
    limit: usize,
    out: &mut Vec<u8>,
    max: usize,
    skip_out: usize,
    max_zero_run: Option<usize>,
    check_low_density: bool,
    budget: Option<BlockBudget<'_>>,
    zero_cache: &mut ZeroDeflateCache,
    dec: &mut flate2::Decompress,
) -> (InflateStatus, usize) {
    let (st, used, _) = inflate_deflate_from_bit_with_out(
        value,
        head_byte,
        head_bit,
        limit,
        out,
        max,
        skip_out,
        max_zero_run,
        check_low_density,
        budget,
        zero_cache,
        dec,
    );
    (st, used)
}

#[allow(clippy::too_many_arguments)]
fn inflate_deflate_from_bit_with_out(
    value: &[u8],
    head_byte: usize,
    head_bit: u8,
    limit: usize,
    out: &mut Vec<u8>,
    max: usize,
    mut skip_out: usize,
    max_zero_run: Option<usize>,
    check_low_density: bool,
    mut budget: Option<BlockBudget<'_>>,
    zero_cache: &mut ZeroDeflateCache,
    dec: &mut flate2::Decompress,
) -> (InflateStatus, usize, usize) {
    if head_byte >= limit || out.len() >= max {
        return (
            if out.len() >= max {
                InflateStatus::OutFull
            } else {
                InflateStatus::NeedInput
            },
            0,
            0,
        );
    }

    if let Some(bg) = budget.as_mut() {
        bg.touched.clear();
        *bg.non_refundable_in = 0;
        *bg.fail_block = None;
    }

    let block_eligible = |bg: &mut BlockBudget<'_>, b: usize| -> Option<bool> {
        let (net_in, net_br) = in_flight_net_block(bg, b);
        if net_in < bg.effective_cap(b) {
            return Some(false);
        }
        if net_br < bg.bridge_cap && b + 1 < bg.block_in.len() {
            let next_start = (b + 1).saturating_mul(DEFLATE_BLOCK_SIZE);
            if limit > next_start && bg.block_in[b + 1] < bg.effective_cap(b + 1) {
                return Some(true);
            }
        }
        *bg.fail_block = Some(b);
        None
    };

    let charge_block = |bg: &mut BlockBudget<'_>,
                        b: usize,
                        in_b: usize,
                        out_b: usize,
                        is_bridge: bool,
                        penalize_yield: bool,
                        min_touched_idx: usize| {
        if is_bridge {
            bg.bridge_in[b] = bg.bridge_in[b].saturating_add(in_b);
        } else {
            bg.block_in[b] = bg.block_in[b].saturating_add(in_b);
        }
        if penalize_yield {
            let uncomp = in_b.saturating_sub(out_b.saturating_mul(3));
            if uncomp > 0 {
                bg.block_zero_yield[b] = bg.block_zero_yield[b].saturating_add(uncomp);
            }
        }
        if bg.touched.len() > min_touched_idx
            && let Some(last) = bg.touched.last_mut()
            && last.0 == b
            && last.3 == is_bridge
        {
            last.1 = last.1.saturating_add(in_b);
            last.2 = last.2.saturating_add(out_b);
        } else {
            bg.touched.push((b, in_b, out_b, is_bridge));
        }
    };

    let before_out = out.len();
    let mut cur_byte = head_byte;
    let mut cur_bit = head_bit;
    let mut uncomp_run = 0usize;
    let mut total_decoded = 0usize;

    // Phase 1: fast-step leading/chained `BTYPE=00` stored blocks directly and
    // skip mid-stream zero-output block sequences in `O(1)` amortized time via
    // `ZeroDeflateCache`, eliminating stored-wrapper + empty-block saturation
    // even on resumed streams (`skip_out > 0`). When `skip_out > 0`, retain a
    // bounded `<= 32 KiB` rolling tail of skipped Phase-1 bytes (amortized O(1)
    // compaction at 64 KiB slack) so Phase 2 primes `flate2`'s full 32 KiB LZ77
    // sliding window accurately.
    let bounded = &value[..limit];
    let mut phase1_skipped_dict: Vec<u8> = Vec::new();
    while cur_byte < limit && out.len() < max {
        let mut r = BitReader::new(bounded, cur_byte, cur_bit);
        let Some(bfinal) = r.read_bits(1) else {
            return (
                InflateStatus::NeedInput,
                limit.saturating_sub(head_byte),
                total_decoded,
            );
        };
        let Some(btype) = r.read_bits(2) else {
            return (
                InflateStatus::NeedInput,
                limit.saturating_sub(head_byte),
                total_decoded,
            );
        };
        if btype == 3 {
            return (
                InflateStatus::Error,
                cur_byte.saturating_sub(head_byte),
                total_decoded,
            );
        }
        if btype != 0 {
            if let Some(st) = prevalidate_deflate_block_head(bounded, cur_byte, cur_bit) {
                let consumed = if st == InflateStatus::NeedInput {
                    limit.saturating_sub(head_byte)
                } else {
                    cur_byte.saturating_sub(head_byte)
                };
                return (st, consumed, total_decoded);
            }
            break;
        }
        r.align_byte();
        let Some(len_u16) = r.read_u16_le() else {
            return (
                InflateStatus::NeedInput,
                limit.saturating_sub(head_byte),
                total_decoded,
            );
        };
        let Some(nlen_u16) = r.read_u16_le() else {
            return (
                InflateStatus::NeedInput,
                limit.saturating_sub(head_byte),
                total_decoded,
            );
        };
        let data_start = r.byte_pos;
        if len_u16 != !nlen_u16 {
            return (
                InflateStatus::Error,
                data_start.saturating_sub(head_byte),
                total_decoded,
            );
        }
        let len_usize = len_u16 as usize;
        if len_usize == 0 {
            if bfinal == 1 {
                return (
                    InflateStatus::StreamEnd,
                    data_start.saturating_sub(head_byte),
                    total_decoded,
                );
            }
            match zero_cache.resolve(value, data_start) {
                CanonicalHead::EmptyStream(end_byte) => {
                    return if end_byte <= limit {
                        (
                            InflateStatus::StreamEnd,
                            end_byte.saturating_sub(head_byte),
                            total_decoded,
                        )
                    } else {
                        (
                            InflateStatus::NeedInput,
                            limit.saturating_sub(head_byte),
                            total_decoded,
                        )
                    };
                }
                CanonicalHead::Block(nb, nbit) => {
                    if nb >= limit {
                        return (
                            InflateStatus::NeedInput,
                            limit.saturating_sub(head_byte),
                            total_decoded,
                        );
                    }
                    cur_byte = nb;
                    cur_bit = nbit;
                    continue;
                }
            }
        }

        let block_data_end = data_start.saturating_add(len_usize);
        let avail_end = block_data_end.min(limit);
        let hdr_block = cur_byte / DEFLATE_BLOCK_SIZE;
        if let Some(bg) = budget.as_mut()
            && block_eligible(bg, hdr_block).is_none()
        {
            return (
                InflateStatus::BudgetYield,
                cur_byte.saturating_sub(head_byte),
                total_decoded,
            );
        }
        let mut hdr_pending = data_start.saturating_sub(cur_byte);
        let mut p = data_start;
        if p == avail_end {
            // `len > 0` stored block truncated right after its 4-byte header at `limit`.
            return (
                InflateStatus::NeedInput,
                limit.saturating_sub(head_byte),
                total_decoded,
            );
        }
        while p < avail_end {
            let b = p / DEFLATE_BLOCK_SIZE;
            let is_bridge = if let Some(bg) = budget.as_mut() {
                let Some(br) = block_eligible(bg, b) else {
                    return (
                        InflateStatus::BudgetYield,
                        p.saturating_sub(head_byte),
                        total_decoded,
                    );
                };
                br
            } else {
                false
            };
            let block_end = (b + 1).saturating_mul(DEFLATE_BLOCK_SIZE);
            let step_cap = if budget.is_some() { 256 } else { usize::MAX };
            let step_end = avail_end.min(block_end).min(p.saturating_add(step_cap));
            if skip_out > 0 {
                let skip_now = (step_end - p).min(skip_out);
                let slice = &value[p..p + skip_now];
                if skip_now >= 32_768 {
                    phase1_skipped_dict.clear();
                    phase1_skipped_dict.extend_from_slice(&slice[skip_now - 32_768..]);
                } else {
                    if phase1_skipped_dict.len().saturating_add(skip_now) > 65_536 {
                        let keep = 32_768usize.saturating_sub(skip_now);
                        let drop_n = phase1_skipped_dict.len().saturating_sub(keep);
                        phase1_skipped_dict.copy_within(drop_n.., 0);
                        phase1_skipped_dict.truncate(keep);
                    }
                    phase1_skipped_dict.extend_from_slice(slice);
                }
                skip_out -= skip_now;
                total_decoded = total_decoded.saturating_add(skip_now);
                let in_this = skip_now.saturating_add(hdr_pending);
                hdr_pending = 0;
                uncomp_run = uncomp_run
                    .saturating_add(in_this)
                    .saturating_sub(skip_now.saturating_mul(3));
                if let Some(bg) = budget.as_mut() {
                    charge_block(bg, b, in_this, skip_now, is_bridge, true, 0);
                }
                p += skip_now;
                continue;
            }
            let room = max.saturating_sub(out.len());
            let take = (step_end - p).min(room);
            if take == 0 {
                return (
                    InflateStatus::OutFull,
                    p.saturating_sub(head_byte),
                    total_decoded,
                );
            }
            out.extend_from_slice(&value[p..p + take]);
            total_decoded = total_decoded.saturating_add(take);
            let in_this = take.saturating_add(hdr_pending);
            hdr_pending = 0;
            let out_full = out.len() >= max;
            if !out_full {
                uncomp_run = uncomp_run
                    .saturating_add(in_this)
                    .saturating_sub(take.saturating_mul(3));
            }
            if let Some(bg) = budget.as_mut() {
                charge_block(bg, b, in_this, take, is_bridge, !out_full, 0);
            }
            p += take;
            if out_full {
                if bfinal == 1 && p == block_data_end {
                    return (
                        InflateStatus::StreamEnd,
                        block_data_end.saturating_sub(head_byte),
                        total_decoded,
                    );
                }
                return (
                    InflateStatus::OutFull,
                    p.saturating_sub(head_byte),
                    total_decoded,
                );
            }
        }
        if block_data_end > limit {
            return (
                InflateStatus::NeedInput,
                limit.saturating_sub(head_byte),
                total_decoded,
            );
        }
        if bfinal == 1 {
            return (
                InflateStatus::StreamEnd,
                block_data_end.saturating_sub(head_byte),
                total_decoded,
            );
        }
        if check_low_density && uncomp_run >= 320 {
            return (
                InflateStatus::ZeroRunYield,
                block_data_end.saturating_sub(head_byte),
                total_decoded,
            );
        }
        match zero_cache.resolve(value, block_data_end) {
            CanonicalHead::EmptyStream(end_byte) => {
                return if end_byte <= limit {
                    (
                        InflateStatus::StreamEnd,
                        end_byte.saturating_sub(head_byte),
                        total_decoded,
                    )
                } else {
                    (
                        InflateStatus::NeedInput,
                        limit.saturating_sub(head_byte),
                        total_decoded,
                    )
                };
            }
            CanonicalHead::Block(nb, nbit) => {
                if nb >= limit {
                    return (
                        InflateStatus::NeedInput,
                        limit.saturating_sub(head_byte),
                        total_decoded,
                    );
                }
                cur_byte = nb;
                cur_bit = nbit;
            }
        }
    }

    if out.len() >= max {
        return (
            InflateStatus::OutFull,
            cur_byte.saturating_sub(head_byte),
            total_decoded,
        );
    }
    if cur_byte >= limit {
        return (
            InflateStatus::NeedInput,
            limit.saturating_sub(head_byte),
            total_decoded,
        );
    }

    // Verify block eligibility before invoking `dec.reset(false)` so saturated
    // blocks never incur a 32 KiB `dict` reset.
    let phase2_start_block = cur_byte / DEFLATE_BLOCK_SIZE;
    let phase2_start_bridge = if let Some(bg) = budget.as_mut() {
        let Some(br) = block_eligible(bg, phase2_start_block) else {
            return (
                InflateStatus::BudgetYield,
                cur_byte.saturating_sub(head_byte),
                total_decoded,
            );
        };
        br
    } else {
        false
    };

    // Phase 2: hand off non-stored (`BTYPE=01`/`10`) or boundary-truncated
    // tail at `(cur_byte, cur_bit)` to `flate2`. If Phase 1 already decoded
    // bytes (skipped and/or emitted), prime `flate2`'s 32 KiB LZ77 sliding
    // window with a synthetic non-final `BTYPE=00` block carrying the trailing
    // `<= 32_768` bytes so back-references into Phase 1 resolve accurately.
    let phase2_before_out = out.len();
    let phase2_touched_start = budget.as_ref().map_or(0, |bg| bg.touched.len());
    dec.reset(false);
    let mut out_buf = [0u8; 4096];
    let emitted = out.len() - before_out;
    let (skip_tail, emit_tail) = if emitted >= 32_768 {
        (&[][..], &out[out.len() - 32_768..])
    } else {
        let need_skip = (32_768 - emitted).min(phase1_skipped_dict.len());
        (
            &phase1_skipped_dict[phase1_skipped_dict.len() - need_skip..],
            &out[before_out..],
        )
    };
    let dict_len = skip_tail.len() + emit_tail.len();
    if dict_len > 0 {
        let d16 = dict_len as u16;
        let nd16 = !d16;
        let hdr = [
            0x00u8,
            (d16 & 0xff) as u8,
            (d16 >> 8) as u8,
            (nd16 & 0xff) as u8,
            (nd16 >> 8) as u8,
        ];
        for piece in [&hdr[..], skip_tail, emit_tail] {
            let mut off = 0usize;
            while off < piece.len() {
                let ib = dec.total_in();
                let ob = dec.total_out();
                let _ = dec.decompress(&piece[off..], &mut out_buf, flate2::FlushDecompress::None);
                let step = (dec.total_in() - ib) as usize;
                off += step;
                if step == 0 && dec.total_out() == ob {
                    break;
                }
            }
        }
        while dec.total_out() < dict_len as u64 {
            let ob = dec.total_out();
            let _ = dec.decompress(&[], &mut out_buf, flate2::FlushDecompress::None);
            if dec.total_out() == ob {
                break;
            }
        }
    }

    let mut zero_run = 0usize;
    let tail_span = limit - cur_byte;
    let align_prefix_len = if cur_bit == 0 {
        0
    } else {
        ZERO_ALIGN_PREFIXES[cur_bit as usize].1
    };
    let dec_base_in = dec.total_in() + align_prefix_len as u64;
    let total_consumed = |dec: &flate2::Decompress| -> usize {
        (cur_byte - head_byte)
            .saturating_add((dec.total_in().saturating_sub(dec_base_in) as usize).min(tail_span))
    };

    let mut feed_chunk = |chunk: &[u8],
                          b: usize,
                          is_bridge: bool,
                          out: &mut Vec<u8>,
                          budget: &mut Option<BlockBudget<'_>>|
     -> Option<InflateStatus> {
        let mut chunk_pos = 0usize;
        loop {
            if out.len() >= max {
                return Some(InflateStatus::OutFull);
            }
            let room = skip_out.saturating_add(max - out.len()).min(out_buf.len());
            let in_before = dec.total_in();
            let out_before = dec.total_out();
            let res = dec.decompress(
                &chunk[chunk_pos..],
                &mut out_buf[..room],
                flate2::FlushDecompress::None,
            );
            let in_after = dec.total_in();
            let in_step = (in_after - in_before) as usize;
            let out_step = (dec.total_out() - out_before) as usize;
            chunk_pos += in_step;
            let value_in_step = in_after.saturating_sub(in_before.max(dec_base_in)) as usize;
            if out_step > 0 {
                if skip_out > 0 {
                    let skip_now = out_step.min(skip_out);
                    skip_out -= skip_now;
                    if out_step > skip_now {
                        out.extend_from_slice(&out_buf[skip_now..out_step]);
                    }
                } else {
                    out.extend_from_slice(&out_buf[..out_step]);
                }
                zero_run = 0;
            } else {
                zero_run = zero_run.saturating_add(value_in_step);
            }
            let out_full = out.len() >= max;
            if !out_full && (value_in_step > 0 || out_step > 0) {
                uncomp_run = uncomp_run
                    .saturating_add(value_in_step)
                    .saturating_sub(out_step.saturating_mul(3));
            }
            if let Some(bg) = budget.as_mut()
                && (value_in_step > 0 || out_step > 0)
            {
                charge_block(
                    bg,
                    b,
                    value_in_step,
                    out_step,
                    is_bridge,
                    !out_full,
                    phase2_touched_start,
                );
            }
            match res {
                Ok(flate2::Status::StreamEnd) => return Some(InflateStatus::StreamEnd),
                Ok(flate2::Status::Ok | flate2::Status::BufError) => {
                    // Check `out_full` BEFORE `ZeroRunYield` so output-limited
                    // `miniz_oxide` steps (which buffer extra decoded bytes in
                    // `state.dict` while copying `room` bytes) never falsely
                    // discard valid high-compression streams.
                    if out_full {
                        return Some(InflateStatus::OutFull);
                    }
                    let tightened = budget
                        .as_ref()
                        .is_some_and(|bg| bg.block_zero_yield[b] >= DEFLATE_ZERO_YIELD_TIGHTEN);
                    if let Some(cap) = max_zero_run {
                        let eff_cap = if tightened { cap.min(304) } else { cap };
                        if zero_run >= eff_cap {
                            return Some(InflateStatus::ZeroRunYield);
                        }
                    }
                    if check_low_density && uncomp_run >= 320 {
                        return Some(InflateStatus::ZeroRunYield);
                    }
                    if in_step == 0 && out_step == 0 {
                        return None;
                    }
                }
                Err(_) => return Some(InflateStatus::Error),
            }
        }
    };

    let finish_phase2 = |status: InflateStatus,
                         consumed: usize,
                         out_len: usize,
                         dec_total_out: u64,
                         budget: &mut Option<BlockBudget<'_>>|
     -> (InflateStatus, usize, usize) {
        // Bound `dec.reset(false)` 32 KiB zeroing amplification on every
        // Phase-2 call by ensuring at least 64 B are charged to
        // `phase2_start_block`. Because `charge_block` never coalesces Phase-2
        // slices into `touched[..phase2_touched_start]`, `phase2_charged` is
        // exact. When Phase 2 produced zero bytes, move all Phase-2 touched
        // input bytes plus any reset-floor deficit into `non_refundable_in`
        // and truncate `touched` back to `phase2_touched_start` so Phase-1
        // output cannot refund wasted Phase-2 work while callers still count
        // the full cost in global input budgets.
        if let Some(bg) = budget.as_mut() {
            let phase2_start_charged: usize = bg.touched[phase2_touched_start..]
                .iter()
                .take_while(|&&(tb, _, _, _)| tb == phase2_start_block)
                .map(|&(_, in_b, _, _)| in_b)
                .sum();
            let deficit = 64usize.saturating_sub(phase2_start_charged);
            if deficit > 0 {
                if phase2_start_bridge {
                    bg.bridge_in[phase2_start_block] =
                        bg.bridge_in[phase2_start_block].saturating_add(deficit);
                } else {
                    bg.block_in[phase2_start_block] =
                        bg.block_in[phase2_start_block].saturating_add(deficit);
                }
            }
            if out_len == phase2_before_out {
                let p2_in: usize = bg.touched[phase2_touched_start..]
                    .iter()
                    .map(|&(_, in_b, _, _)| in_b)
                    .sum();
                *bg.non_refundable_in = bg
                    .non_refundable_in
                    .saturating_add(p2_in)
                    .saturating_add(deficit);
                bg.touched.truncate(phase2_touched_start);
            } else if deficit > 0 {
                if let Some(slot) = bg.touched[phase2_touched_start..]
                    .iter_mut()
                    .take_while(|e| e.0 == phase2_start_block)
                    .find(|e| e.3 == phase2_start_bridge)
                {
                    slot.1 = slot.1.saturating_add(deficit);
                } else if bg.touched.last().is_none_or(|e| e.0 <= phase2_start_block) {
                    bg.touched
                        .push((phase2_start_block, deficit, 0, phase2_start_bridge));
                } else {
                    bg.touched.insert(
                        phase2_touched_start,
                        (phase2_start_block, deficit, 0, phase2_start_bridge),
                    );
                }
            }
        }
        let phase2_decoded = (dec_total_out as usize).saturating_sub(dict_len);
        (
            status,
            consumed,
            total_decoded.saturating_add(phase2_decoded),
        )
    };

    let mut pos = cur_byte;
    if cur_bit != 0 {
        let (prefix_buf, full_len, last_low) = ZERO_ALIGN_PREFIXES[cur_bit as usize];
        let mask_hi = !((1u8 << cur_bit) - 1);
        let splice = last_low | (value[cur_byte] & mask_hi);
        let mut head_chunk = [0u8; 16];
        head_chunk[..full_len].copy_from_slice(&prefix_buf[..full_len]);
        head_chunk[full_len] = splice;
        if let Some(status) = feed_chunk(
            &head_chunk[..=full_len],
            phase2_start_block,
            phase2_start_bridge,
            out,
            &mut budget,
        ) {
            return finish_phase2(
                status,
                total_consumed(dec),
                out.len(),
                dec.total_out(),
                &mut budget,
            );
        }
        pos = cur_byte + 1;
    }

    while pos < limit {
        let b = pos / DEFLATE_BLOCK_SIZE;
        let is_bridge = if let Some(bg) = budget.as_mut() {
            let Some(br) = block_eligible(bg, b) else {
                return finish_phase2(
                    InflateStatus::BudgetYield,
                    total_consumed(dec),
                    out.len(),
                    dec.total_out(),
                    &mut budget,
                );
            };
            br
        } else {
            false
        };
        let chunk_max = if max_zero_run.is_some()
            && budget
                .as_ref()
                .is_some_and(|bg| bg.block_zero_yield[b] >= DEFLATE_ZERO_YIELD_TIGHTEN)
        {
            64
        } else {
            256
        };
        let block_end = (b + 1).saturating_mul(DEFLATE_BLOCK_SIZE);
        let chunk_end = pos.saturating_add(chunk_max).min(block_end).min(limit);
        if let Some(status) = feed_chunk(&value[pos..chunk_end], b, is_bridge, out, &mut budget) {
            return finish_phase2(
                status,
                total_consumed(dec),
                out.len(),
                dec.total_out(),
                &mut budget,
            );
        }
        pos = chunk_end;
    }

    let status = if out.len() >= max {
        InflateStatus::OutFull
    } else {
        InflateStatus::NeedInput
    };
    finish_phase2(
        status,
        total_consumed(dec),
        out.len(),
        dec.total_out(),
        &mut budget,
    )
}

type PausedDeflateMap = std::collections::BTreeMap<(usize, u8), (usize, usize)>;

/// Runs alternating ascending (outermost-first) and descending (innermost-first)
/// disjoint DEFLATE peeling backed by `BTreeMap` range jumps and a dirty-predecessor
/// descending worklist (`O(K log K)` total loop steps).
///
/// Each direction maintains independent per-1 KiB-block unpaid input budgets
/// (`block_cap`) plus an isolated per-block bridging allowance (`DEFLATE_BRIDGE_CAP`),
/// refunds productive bytes (`min(in_b, 3 * out_b)`) on kept output so total
/// CPU work stays strictly `O(value.len() + max)` without letting productive
/// sandwiches saturate local block budgets, uses geometric `min_end` doubling
/// in descending rounds, and finishes with a budgeted Stage-A density probe
/// followed by two complementary Stage-B passes (highest-density/longest-span
/// first, then shortest-span first).
#[allow(clippy::too_many_arguments)]
fn peel_deflate_entries(
    value: &[u8],
    entries: Vec<(usize, u8, usize)>,
    extracted: &mut std::collections::HashMap<(usize, u8), usize>,
    out: &mut Vec<u8>,
    max: usize,
    global_max: usize,
    block_cap: usize,
    max_steps: usize,
    fast_zero_cap: Option<usize>,
    mut budget_deferred: Option<&mut Vec<(usize, u8, usize)>>,
    mut slow_deferred: Option<&mut Vec<(usize, u8, usize)>>,
    mut paused_out: Option<&mut PausedDeflateMap>,
    zero_cache: &mut ZeroDeflateCache,
    dec: &mut flate2::Decompress,
) {
    use std::cmp::Reverse;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::ops::Bound;

    let record_paused = |paused: &mut Option<&mut PausedDeflateMap>,
                         k: (usize, u8),
                         end: usize,
                         produced: usize| {
        if let Some(map) = paused.as_deref_mut() {
            map.entry(k)
                .and_modify(|e| {
                    e.0 = e.0.max(end);
                    e.1 = e.1.max(produced);
                })
                .or_insert((end, produced));
        }
    };

    if entries.is_empty() {
        return;
    }
    if out.len() >= max {
        if max < global_max {
            for (hb, hbit, end) in entries {
                if !extracted.get(&(hb, hbit)).is_some_and(|&done| done >= end) {
                    record_paused(&mut paused_out, (hb, hbit), end, 0);
                }
            }
        }
        return;
    }

    let is_extracted = |extracted: &HashMap<(usize, u8), usize>,
                        k: (usize, u8),
                        end: usize|
     -> bool { extracted.get(&k).is_some_and(|&done| done >= end) };
    let mark_extracted = |extracted: &mut HashMap<(usize, u8), usize>,
                          k: (usize, u8),
                          end: usize,
                          status: InflateStatus,
                          out_len: usize| {
        let done_end = match status {
            InflateStatus::StreamEnd | InflateStatus::Error => usize::MAX,
            InflateStatus::OutFull if out_len >= global_max => usize::MAX,
            InflateStatus::OutFull => return,
            _ => end,
        };
        extracted
            .entry(k)
            .and_modify(|e| {
                if done_end > *e {
                    *e = done_end;
                }
            })
            .or_insert(done_end);
    };

    let num_blocks = value.len().div_ceil(DEFLATE_BLOCK_SIZE).max(1);
    let bridge_cap = DEFLATE_BRIDGE_CAP;
    let mut asc_block_in = vec![0usize; num_blocks];
    let mut asc_bridge_in = vec![0usize; num_blocks];
    let mut desc_block_in = vec![0usize; num_blocks];
    let mut desc_bridge_in = vec![0usize; num_blocks];
    let mut asc_zero_yield = vec![0usize; num_blocks];
    let mut desc_zero_yield = vec![0usize; num_blocks];
    let mut touched: Vec<(usize, usize, usize, bool)> = Vec::new();
    let mut non_refundable_in = 0usize;
    let mut fail_block: Option<usize> = None;
    let mut pruned_rescue: Vec<(usize, u8, usize)> = Vec::new();

    let mut asc_pending: BTreeMap<(usize, u8), usize> = BTreeMap::new();
    let mut desc_pending: BTreeMap<(usize, u8), (usize, usize)> = BTreeMap::new();
    let mut desc_dirty: BTreeSet<(usize, u8)> = BTreeSet::new();
    for (hb, hbit, end) in entries {
        if is_extracted(extracted, (hb, hbit), end) {
            continue;
        }
        asc_pending
            .entry((hb, hbit))
            .and_modify(|e| {
                if end > *e {
                    *e = end;
                }
            })
            .or_insert(end);
        desc_pending
            .entry((hb, hbit))
            .and_modify(|e| {
                if end > e.0 {
                    e.0 = end;
                }
            })
            .or_insert((end, 0));
        desc_dirty.insert((hb, hbit));
    }
    let mut live_union_len = asc_pending.len();

    let block_fully_dead = |bin: &[usize], brin: &[usize], b: usize| -> bool {
        brin[b] >= bridge_cap || b + 1 >= bin.len() || bin[b + 1] >= block_cap
    };

    let remove_desc = |k: (usize, u8),
                       desc_pending: &mut BTreeMap<(usize, u8), (usize, usize)>,
                       dirty_target: &mut BTreeSet<(usize, u8)>|
     -> bool {
        if desc_pending.remove(&k).is_some() {
            dirty_target.remove(&k);
            if let Some((&prev_k, _)) = desc_pending.range(..k).next_back() {
                dirty_target.insert(prev_k);
            }
            true
        } else {
            false
        }
    };

    let mut steps = 0usize;
    let mut round = 0usize;
    let check_density = fast_zero_cap.is_some();
    let mut local_paused: HashSet<(usize, u8)> = HashSet::new();
    let pass_budget = max.saturating_sub(out.len());
    let base_share = (pass_budget / live_union_len.max(1)).max(1);
    let fair_entry_cap =
        |out_len: usize, unrun: usize, paused_cnt: usize, has_paused: bool| -> usize {
            if !has_paused {
                return max;
            }
            fair_waterfill_cap(out_len, max, base_share, unrun, paused_cnt)
        };

    while (!asc_pending.is_empty() || !desc_dirty.is_empty())
        && out.len() < max
        && steps < max_steps
    {
        let run_asc = if asc_pending.is_empty() {
            false
        } else if desc_dirty.is_empty() {
            true
        } else {
            round.is_multiple_of(2)
        };

        if run_asc {
            let mut cursor_key = (0usize, 0u8);
            while out.len() < max && steps < max_steps {
                let Some((&(hb, hbit), &end)) = asc_pending.range(cursor_key..).next() else {
                    break;
                };
                steps = steps.saturating_add(1);
                let b = hb / DEFLATE_BLOCK_SIZE;
                if asc_block_in[b] >= block_cap
                    && block_fully_dead(&asc_block_in, &asc_bridge_in, b)
                {
                    let next_block_start = (b + 1).saturating_mul(DEFLATE_BLOCK_SIZE);
                    let dead_entries: Vec<((usize, u8), usize)> = asc_pending
                        .range((hb, hbit)..(next_block_start, 0))
                        .map(|(&k, &e)| (k, e))
                        .collect();
                    for (dk, de) in dead_entries {
                        if asc_pending.remove(&dk).is_some() && !desc_pending.contains_key(&dk) {
                            live_union_len = live_union_len.saturating_sub(1);
                            if !is_extracted(extracted, dk, de) {
                                pruned_rescue.push((dk.0, dk.1, de));
                            }
                        }
                    }
                    cursor_key = (next_block_start, 0);
                    continue;
                }

                let deferred_cnt = slow_deferred.as_ref().map_or(0, |v| v.len())
                    + budget_deferred.as_ref().map_or(0, |v| v.len());
                let rem_entries = live_union_len
                    .saturating_add(pruned_rescue.len())
                    .saturating_add(deferred_cnt);
                let entry_max = fair_entry_cap(
                    out.len(),
                    rem_entries,
                    local_paused.len(),
                    paused_out.is_some(),
                );
                let before = out.len();
                let (status, consumed) = inflate_deflate_from_bit(
                    value,
                    hb,
                    hbit,
                    end,
                    out,
                    entry_max,
                    0,
                    fast_zero_cap,
                    check_density,
                    Some(BlockBudget {
                        block_in: &mut asc_block_in,
                        bridge_in: &mut asc_bridge_in,
                        block_zero_yield: &mut asc_zero_yield,
                        touched: &mut touched,
                        non_refundable_in: &mut non_refundable_in,
                        block_cap,
                        bridge_cap,
                        cross_block_cap: None,
                        fail_block: &mut fail_block,
                    }),
                    zero_cache,
                    dec,
                );

                match status {
                    InflateStatus::ZeroRunYield => {
                        out.truncate(before);
                        let rem_a = asc_pending.remove(&(hb, hbit)).is_some();
                        let rem_d = remove_desc((hb, hbit), &mut desc_pending, &mut desc_dirty);
                        if rem_a || rem_d {
                            live_union_len = live_union_len.saturating_sub(1);
                        }
                        if let Some(slow) = slow_deferred.as_deref_mut() {
                            slow.push((hb, hbit, end));
                        }
                        let next_hb = hb.saturating_add(consumed);
                        cursor_key = if next_hb > hb {
                            (next_hb, 0)
                        } else if hbit < 7 {
                            (hb, hbit + 1)
                        } else {
                            (hb.saturating_add(1), 0)
                        };
                    }
                    InflateStatus::BudgetYield => {
                        out.truncate(before);
                        if asc_pending.remove(&(hb, hbit)).is_some()
                            && !desc_pending.contains_key(&(hb, hbit))
                        {
                            live_union_len = live_union_len.saturating_sub(1);
                            if !is_extracted(extracted, (hb, hbit), end) {
                                pruned_rescue.push((hb, hbit, end));
                            }
                        }
                        let next_hb = hb.saturating_add(consumed);
                        cursor_key = if next_hb > hb {
                            (next_hb, 0)
                        } else if hbit < 7 {
                            (hb, hbit + 1)
                        } else {
                            (hb.saturating_add(1), 0)
                        };
                    }
                    InflateStatus::StreamEnd
                    | InflateStatus::NeedInput
                    | InflateStatus::OutFull
                    | InflateStatus::Error => {
                        refund_kept_touched(&mut asc_block_in, &mut asc_bridge_in, &touched);
                        let rem_a = asc_pending.remove(&(hb, hbit)).is_some();
                        let rem_d = remove_desc((hb, hbit), &mut desc_pending, &mut desc_dirty);
                        if rem_a || rem_d {
                            live_union_len = live_union_len.saturating_sub(1);
                        }
                        let produced = out.len() - before;
                        if status == InflateStatus::OutFull && out.len() < global_max {
                            record_paused(&mut paused_out, (hb, hbit), end, produced);
                            local_paused.insert((hb, hbit));
                        }
                        mark_extracted(extracted, (hb, hbit), end, status, out.len());
                        if produced > 0 && out.len() < entry_max {
                            out.push(b'\n');
                        }
                        let next_hb = hb.saturating_add(consumed);
                        cursor_key = if next_hb > hb {
                            (next_hb, 0)
                        } else if hbit < 7 {
                            (hb, hbit + 1)
                        } else {
                            (hb.saturating_add(1), 0)
                        };
                    }
                }
            }
        } else {
            let round_dirty = std::mem::take(&mut desc_dirty);
            let mut next_dirty: BTreeSet<(usize, u8)> = BTreeSet::new();
            let mut cursor_hi = value.len();

            for &(hb, hbit) in round_dirty.iter().rev() {
                if out.len() >= max || steps >= max_steps {
                    next_dirty.insert((hb, hbit));
                    continue;
                }
                let Some(&(end, min_end)) = desc_pending.get(&(hb, hbit)) else {
                    continue;
                };
                steps = steps.saturating_add(1);

                let b = hb / DEFLATE_BLOCK_SIZE;
                if desc_block_in[b] >= block_cap
                    && block_fully_dead(&desc_block_in, &desc_bridge_in, b)
                {
                    if remove_desc((hb, hbit), &mut desc_pending, &mut next_dirty)
                        && !asc_pending.contains_key(&(hb, hbit))
                    {
                        live_union_len = live_union_len.saturating_sub(1);
                        if !is_extracted(extracted, (hb, hbit), end) {
                            pruned_rescue.push((hb, hbit, end));
                        }
                    }
                    continue;
                }

                let next_hb = desc_pending
                    .range((Bound::Excluded((hb, hbit)), Bound::Unbounded))
                    .next()
                    .map(|(&(nhb, _), _)| nhb)
                    .unwrap_or(value.len());
                let limit = end.min(cursor_hi).min(next_hb);
                let min_next_limit =
                    hb.saturating_add(min_end.saturating_sub(hb).saturating_mul(2));
                if hb >= limit || (limit < end && min_end > hb && limit < min_next_limit) {
                    cursor_hi = cursor_hi.min(hb);
                    continue;
                }

                let deferred_cnt = slow_deferred.as_ref().map_or(0, |v| v.len())
                    + budget_deferred.as_ref().map_or(0, |v| v.len());
                let rem_entries = live_union_len
                    .saturating_add(pruned_rescue.len())
                    .saturating_add(deferred_cnt);
                let entry_max = fair_entry_cap(
                    out.len(),
                    rem_entries,
                    local_paused.len(),
                    paused_out.is_some(),
                );
                let before = out.len();
                let (status, _consumed) = inflate_deflate_from_bit(
                    value,
                    hb,
                    hbit,
                    limit,
                    out,
                    entry_max,
                    0,
                    fast_zero_cap,
                    check_density,
                    Some(BlockBudget {
                        block_in: &mut desc_block_in,
                        bridge_in: &mut desc_bridge_in,
                        block_zero_yield: &mut desc_zero_yield,
                        touched: &mut touched,
                        non_refundable_in: &mut non_refundable_in,
                        block_cap,
                        bridge_cap,
                        cross_block_cap: None,
                        fail_block: &mut fail_block,
                    }),
                    zero_cache,
                    dec,
                );
                cursor_hi = cursor_hi.min(hb);

                match status {
                    InflateStatus::ZeroRunYield => {
                        out.truncate(before);
                        let rem_a = asc_pending.remove(&(hb, hbit)).is_some();
                        let rem_d = remove_desc((hb, hbit), &mut desc_pending, &mut next_dirty);
                        if rem_a || rem_d {
                            live_union_len = live_union_len.saturating_sub(1);
                        }
                        if let Some(slow) = slow_deferred.as_deref_mut() {
                            slow.push((hb, hbit, end));
                        }
                    }
                    InflateStatus::BudgetYield => {
                        out.truncate(before);
                        let fb = fail_block.unwrap_or(b);
                        let next_start = (fb + 1).saturating_mul(DEFLATE_BLOCK_SIZE);
                        let can_bridge_later = limit < end
                            && fb + 1 < num_blocks
                            && limit <= next_start
                            && end > next_start
                            && desc_block_in[fb + 1] < block_cap
                            && desc_bridge_in[fb] < bridge_cap;
                        if can_bridge_later {
                            if let Some(entry) = desc_pending.get_mut(&(hb, hbit)) {
                                entry.1 = entry.1.max(limit);
                            }
                        } else if remove_desc((hb, hbit), &mut desc_pending, &mut next_dirty)
                            && !asc_pending.contains_key(&(hb, hbit))
                        {
                            live_union_len = live_union_len.saturating_sub(1);
                            if !is_extracted(extracted, (hb, hbit), end) {
                                pruned_rescue.push((hb, hbit, end));
                            }
                        }
                    }
                    InflateStatus::NeedInput if limit < end && out.len() < max => {
                        out.truncate(before);
                        if let Some(entry) = desc_pending.get_mut(&(hb, hbit)) {
                            entry.1 = entry.1.max(limit);
                        }
                    }
                    InflateStatus::StreamEnd
                    | InflateStatus::NeedInput
                    | InflateStatus::OutFull
                    | InflateStatus::Error => {
                        refund_kept_touched(&mut desc_block_in, &mut desc_bridge_in, &touched);
                        let rem_a = asc_pending.remove(&(hb, hbit)).is_some();
                        let rem_d = remove_desc((hb, hbit), &mut desc_pending, &mut next_dirty);
                        if rem_a || rem_d {
                            live_union_len = live_union_len.saturating_sub(1);
                        }
                        let produced = out.len() - before;
                        if status == InflateStatus::OutFull && out.len() < global_max {
                            record_paused(&mut paused_out, (hb, hbit), end, produced);
                            local_paused.insert((hb, hbit));
                        }
                        mark_extracted(extracted, (hb, hbit), end, status, out.len());
                        if produced > 0 && out.len() < entry_max {
                            out.push(b'\n');
                        }
                    }
                }
            }
            desc_dirty = next_dirty;
        }
        round += 1;
    }

    // Bounded rescue pass for any entries dropped by per-block saturation in
    // both directions:
    // - Stage A1 (96 B across `interleaved`, with zero-reset header
    //   pre-validation) followed by Stage A2 (768 B extensions for entries
    //   requiring larger dynamic Huffman headers): classifies output density
    //   (capped at 1024 so synthetic RLE decoys cannot outrank normal text),
    //   directly extracts short targets, and filters low-density decoys.
    // - Stage B1 (density-bucketed longest-span first, `max_zero_run = 512`,
    //   cross-block cap `rescue_cap / 2`, retaining partial output on terminal
    //   `BudgetYield`) and Stage B2 (shortest-span first, clean entries before
    //   `was_zero_run` entries, with terminal Stage B2b for genuine zero-run
    //   entries).
    if !pruned_rescue.is_empty() && out.len() < max && steps < max_steps {
        let mut rescue_map: BTreeMap<(usize, u8), usize> = BTreeMap::new();
        for (hb, hbit, end) in pruned_rescue.drain(..) {
            if !is_extracted(extracted, (hb, hbit), end) {
                rescue_map
                    .entry((hb, hbit))
                    .and_modify(|e| {
                        if end > *e {
                            *e = end;
                        }
                    })
                    .or_insert(end);
            }
        }
        let mut rescue_list: Vec<(usize, u8, usize)> = rescue_map
            .into_iter()
            .map(|((hb, hbit), end)| (hb, hbit, end))
            .collect();
        rescue_list.sort_unstable_by_key(|&(hb, hbit, end)| (end.saturating_sub(hb), hb, hbit));

        let mut interleaved: Vec<(usize, u8, usize)> = Vec::with_capacity(rescue_list.len());
        let (mut lo, mut hi) = (0usize, rescue_list.len());
        while lo < hi {
            interleaved.push(rescue_list[lo]);
            lo += 1;
            if lo < hi {
                hi -= 1;
                interleaved.push(rescue_list[hi]);
            }
        }

        let mut stage_a_budget = value
            .len()
            .saturating_mul(16)
            .clamp(64 * 1024, 1_024 * 1024);
        let mut stage_a_resets = value.len().div_ceil(32).clamp(128, 2048);
        // `(hb, hbit, end, capped_density)`
        let mut stage_b_entries: Vec<(usize, u8, usize, usize)> = Vec::new();
        let mut need_ext: Vec<(usize, u8, usize)> = Vec::new();

        // Pass A1: single 96 B probe across all interleaved entries, skipping
        // resets/budget on headers pre-rejected in O(1).
        for (a1_idx, &(hb, hbit, end)) in interleaved.iter().enumerate() {
            if out.len() >= max || steps >= max_steps {
                if out.len() >= max && max < global_max {
                    record_paused(&mut paused_out, (hb, hbit), end, 0);
                    local_paused.insert((hb, hbit));
                } else if let Some(bd) = budget_deferred.as_deref_mut() {
                    bd.push((hb, hbit, end));
                } else if let Some(slow) = slow_deferred.as_deref_mut() {
                    slow.push((hb, hbit, end));
                }
                continue;
            }
            if stage_a_budget == 0 || stage_a_resets == 0 {
                stage_b_entries.push((hb, hbit, end, 0));
                continue;
            }
            steps = steps.saturating_add(1);
            let probe_end = end.min(hb.saturating_add(96));
            // Pre-validate non-stored block headers in O(1) without burning
            // Stage-A resets or budget on truncated `< 2 B` `BTYPE=01` or
            // malformed `< 4 B` / bad-Kraft `BTYPE=10` decoys.
            if let CanonicalHead::Block(cb, cbit) = zero_cache.resolve_from(value, hb, hbit)
                && cb < probe_end
                && let Some(pre_st) = prevalidate_deflate_block_head(&value[..probe_end], cb, cbit)
            {
                match pre_st {
                    InflateStatus::Error => {
                        mark_extracted(extracted, (hb, hbit), end, pre_st, out.len());
                    }
                    InflateStatus::NeedInput if probe_end == end => {
                        mark_extracted(extracted, (hb, hbit), end, pre_st, out.len());
                    }
                    InflateStatus::NeedInput => {
                        need_ext.push((hb, hbit, end));
                    }
                    _ => {}
                }
                continue;
            }

            let deferred_cnt = slow_deferred.as_ref().map_or(0, |v| v.len())
                + budget_deferred.as_ref().map_or(0, |v| v.len());
            let rem_a1 = (interleaved.len() - a1_idx)
                .saturating_add(need_ext.len())
                .saturating_add(stage_b_entries.len())
                .saturating_add(deferred_cnt);
            let before = out.len();
            let fair_cap = fair_entry_cap(before, rem_a1, local_paused.len(), paused_out.is_some());
            let probe_max = fair_cap.min(before.saturating_add(256));
            stage_a_resets = stage_a_resets.saturating_sub(1);
            let (status, consumed) = inflate_deflate_from_bit(
                value, hb, hbit, probe_end, out, probe_max, 0, None, false, None, zero_cache, dec,
            );
            let probe_out = out.len() - before;
            stage_a_budget =
                stage_a_budget.saturating_sub(consumed.max(if probe_out == 0 { 256 } else { 64 }));

            if status == InflateStatus::NeedInput && probe_out < 32 && probe_end < end {
                out.truncate(before);
                need_ext.push((hb, hbit, end));
                continue;
            }

            let density = probe_out
                .saturating_mul(1024)
                .checked_div(consumed.max(1))
                .unwrap_or(0)
                .min(1024);
            let is_high_density = status == InflateStatus::OutFull
                || probe_out.saturating_mul(3) >= probe_end.saturating_sub(hb);
            match status {
                InflateStatus::StreamEnd | InflateStatus::Error => {
                    mark_extracted(extracted, (hb, hbit), end, status, out.len());
                    if probe_out > 0 && out.len() < probe_max {
                        out.push(b'\n');
                    }
                }
                InflateStatus::OutFull if out.len() >= max => {
                    if out.len() < global_max {
                        record_paused(&mut paused_out, (hb, hbit), end, probe_out);
                        local_paused.insert((hb, hbit));
                    }
                    mark_extracted(extracted, (hb, hbit), end, status, out.len());
                }
                InflateStatus::NeedInput if probe_end == end => {
                    mark_extracted(extracted, (hb, hbit), end, status, out.len());
                    if probe_out > 0 && out.len() < probe_max {
                        out.push(b'\n');
                    }
                }
                InflateStatus::OutFull | InflateStatus::NeedInput
                    if is_high_density || fast_zero_cap.is_none() =>
                {
                    out.truncate(before);
                    stage_b_entries.push((hb, hbit, end, density));
                }
                InflateStatus::OutFull
                | InflateStatus::NeedInput
                | InflateStatus::ZeroRunYield
                | InflateStatus::BudgetYield => {
                    out.truncate(before);
                    if let Some(slow) = slow_deferred.as_deref_mut() {
                        slow.push((hb, hbit, end));
                    } else {
                        stage_b_entries.push((hb, hbit, end, density));
                    }
                }
            }
        }

        // Pass A2: extend `need_ext` entries (e.g., 294 B dynamic Huffman
        // headers) to 768 B after all short Pass-A1 probes have completed.
        let need_ext_len = need_ext.len();
        for (a2_idx, (hb, hbit, end)) in need_ext.into_iter().enumerate() {
            if out.len() >= max || steps >= max_steps {
                if out.len() >= max && max < global_max {
                    record_paused(&mut paused_out, (hb, hbit), end, 0);
                    local_paused.insert((hb, hbit));
                } else if let Some(bd) = budget_deferred.as_deref_mut() {
                    bd.push((hb, hbit, end));
                } else if let Some(slow) = slow_deferred.as_deref_mut() {
                    slow.push((hb, hbit, end));
                }
                continue;
            }
            if stage_a_budget == 0 || stage_a_resets == 0 {
                stage_b_entries.push((hb, hbit, end, 0));
                continue;
            }
            steps = steps.saturating_add(1);
            let probe_end = end.min(hb.saturating_add(768));
            if let CanonicalHead::Block(cb, cbit) = zero_cache.resolve_from(value, hb, hbit)
                && cb < probe_end
                && let Some(pre_st) = prevalidate_deflate_block_head(&value[..probe_end], cb, cbit)
            {
                if pre_st == InflateStatus::Error || probe_end == end {
                    mark_extracted(extracted, (hb, hbit), end, pre_st, out.len());
                } else {
                    stage_b_entries.push((hb, hbit, end, 0));
                }
                continue;
            }
            let deferred_cnt = slow_deferred.as_ref().map_or(0, |v| v.len())
                + budget_deferred.as_ref().map_or(0, |v| v.len());
            let rem_a2 = (need_ext_len - a2_idx)
                .saturating_add(stage_b_entries.len())
                .saturating_add(deferred_cnt);
            let before = out.len();
            let fair_cap = fair_entry_cap(before, rem_a2, local_paused.len(), paused_out.is_some());
            let probe_max = fair_cap.min(before.saturating_add(256));
            stage_a_resets = stage_a_resets.saturating_sub(1);
            let (status, consumed) = inflate_deflate_from_bit(
                value, hb, hbit, probe_end, out, probe_max, 0, None, false, None, zero_cache, dec,
            );
            let probe_out = out.len() - before;
            stage_a_budget =
                stage_a_budget.saturating_sub(consumed.max(if probe_out == 0 { 256 } else { 64 }));
            let density = probe_out
                .saturating_mul(1024)
                .checked_div(consumed.max(1))
                .unwrap_or(0)
                .min(1024);
            let is_high_density = status == InflateStatus::OutFull
                || probe_out >= 32
                || probe_out.saturating_mul(3) >= probe_end.saturating_sub(hb);
            match status {
                InflateStatus::StreamEnd | InflateStatus::Error => {
                    mark_extracted(extracted, (hb, hbit), end, status, out.len());
                    if probe_out > 0 && out.len() < probe_max {
                        out.push(b'\n');
                    }
                }
                InflateStatus::OutFull if out.len() >= max => {
                    if out.len() < global_max {
                        record_paused(&mut paused_out, (hb, hbit), end, probe_out);
                        local_paused.insert((hb, hbit));
                    }
                    mark_extracted(extracted, (hb, hbit), end, status, out.len());
                }
                InflateStatus::NeedInput if probe_end == end => {
                    mark_extracted(extracted, (hb, hbit), end, status, out.len());
                    if probe_out > 0 && out.len() < probe_max {
                        out.push(b'\n');
                    }
                }
                InflateStatus::OutFull | InflateStatus::NeedInput
                    if is_high_density || fast_zero_cap.is_none() =>
                {
                    out.truncate(before);
                    stage_b_entries.push((hb, hbit, end, density));
                }
                InflateStatus::OutFull
                | InflateStatus::NeedInput
                | InflateStatus::ZeroRunYield
                | InflateStatus::BudgetYield => {
                    out.truncate(before);
                    if let Some(slow) = slow_deferred.as_deref_mut() {
                        slow.push((hb, hbit, end));
                    } else {
                        stage_b_entries.push((hb, hbit, end, density));
                    }
                }
            }
        }

        let rescue_cap = 4 * DEFLATE_BLOCK_SIZE;
        let cross_cap = rescue_cap / 2;
        let is_terminal = budget_deferred.is_none() && slow_deferred.is_none();
        let mut b1_zero_run: HashSet<(usize, u8)> = HashSet::new();
        let mut b1_partial: HashMap<(usize, u8), usize> = HashMap::new();

        #[allow(clippy::too_many_arguments)]
        let run_stage_b = |list: &[(usize, u8, usize, usize)],
                           final_subpass: bool,
                           subpass_zero_cap: Option<usize>,
                           extra_deferred: usize,
                           extracted: &mut HashMap<(usize, u8), usize>,
                           local_paused: &mut HashSet<(usize, u8)>,
                           out: &mut Vec<u8>,
                           steps: &mut usize,
                           budget_deferred: &mut Option<&mut Vec<(usize, u8, usize)>>,
                           slow_deferred: &mut Option<&mut Vec<(usize, u8, usize)>>,
                           paused_out: &mut Option<&mut PausedDeflateMap>,
                           zero_run_flagged: &mut HashSet<(usize, u8)>,
                           partial_kept: &mut HashMap<(usize, u8), usize>,
                           touched: &mut Vec<(usize, usize, usize, bool)>,
                           non_refundable_in: &mut usize,
                           fail_block: &mut Option<usize>,
                           zero_cache: &mut ZeroDeflateCache,
                           dec: &mut flate2::Decompress| {
            let mut rescue_block_in = vec![0usize; num_blocks];
            let mut rescue_bridge_in = vec![0usize; num_blocks];
            let mut rescue_zero_yield = vec![0usize; num_blocks];
            let mut local_deferred = 0usize;
            let mut rem_list = list
                .iter()
                .filter(|&&(hb, hbit, end, _)| {
                    !is_extracted(extracted, (hb, hbit), end) && !local_paused.contains(&(hb, hbit))
                })
                .count();
            for &(hb, hbit, end, _density) in list {
                if is_extracted(extracted, (hb, hbit), end) || local_paused.contains(&(hb, hbit)) {
                    continue;
                }
                let rem_now = rem_list.max(1);
                rem_list = rem_list.saturating_sub(1);
                if out.len() >= max || *steps >= max_steps {
                    if final_subpass {
                        if (out.len() >= max && max < global_max)
                            || (is_terminal && out.len() < global_max)
                        {
                            let prev = partial_kept.get(&(hb, hbit)).copied().unwrap_or(0);
                            record_paused(paused_out, (hb, hbit), end, prev);
                            local_paused.insert((hb, hbit));
                        } else if let Some(bd) = budget_deferred.as_deref_mut() {
                            bd.push((hb, hbit, end));
                        } else if let Some(slow) = slow_deferred.as_deref_mut() {
                            slow.push((hb, hbit, end));
                        }
                    } else {
                        local_deferred = local_deferred.saturating_add(1);
                    }
                    continue;
                }
                *steps = steps.saturating_add(1);
                let b = hb / DEFLATE_BLOCK_SIZE;
                if rescue_block_in[b] >= rescue_cap && rescue_bridge_in[b] >= bridge_cap {
                    if final_subpass {
                        if is_terminal && out.len() < global_max {
                            let prev = partial_kept.get(&(hb, hbit)).copied().unwrap_or(0);
                            record_paused(paused_out, (hb, hbit), end, prev);
                            local_paused.insert((hb, hbit));
                        } else if let Some(bd) = budget_deferred.as_deref_mut() {
                            bd.push((hb, hbit, end));
                        } else if let Some(slow) = slow_deferred.as_deref_mut() {
                            slow.push((hb, hbit, end));
                        }
                    } else {
                        local_deferred = local_deferred.saturating_add(1);
                    }
                    continue;
                }
                let prev_kept = partial_kept.get(&(hb, hbit)).copied().unwrap_or(0);
                let deferred_cnt = slow_deferred.as_ref().map_or(0, |v| v.len())
                    + budget_deferred.as_ref().map_or(0, |v| v.len())
                    + extra_deferred
                    + if final_subpass {
                        0
                    } else {
                        zero_run_flagged.len().saturating_add(local_deferred)
                    };
                let entry_max = fair_entry_cap(
                    out.len(),
                    rem_now.saturating_add(deferred_cnt),
                    local_paused.len(),
                    paused_out.is_some(),
                );
                let resume_skip = if prev_kept > 0 {
                    let ov = fair_resume_overlap(prev_kept, entry_max.saturating_sub(out.len()));
                    prev_kept.saturating_sub(ov)
                } else {
                    0
                };
                let before = out.len();
                let (status, _consumed) = inflate_deflate_from_bit(
                    value,
                    hb,
                    hbit,
                    end,
                    out,
                    entry_max,
                    resume_skip,
                    subpass_zero_cap,
                    check_density,
                    Some(BlockBudget {
                        block_in: &mut rescue_block_in,
                        bridge_in: &mut rescue_bridge_in,
                        block_zero_yield: &mut rescue_zero_yield,
                        touched,
                        non_refundable_in,
                        block_cap: rescue_cap,
                        bridge_cap,
                        cross_block_cap: Some((b, cross_cap)),
                        fail_block,
                    }),
                    zero_cache,
                    dec,
                );
                let produced = out.len() - before;
                match status {
                    InflateStatus::ZeroRunYield => {
                        out.truncate(before);
                        zero_run_flagged.insert((hb, hbit));
                        if final_subpass && let Some(slow) = slow_deferred.as_deref_mut() {
                            slow.push((hb, hbit, end));
                        }
                    }
                    InflateStatus::BudgetYield => {
                        let total_kept = resume_skip.saturating_add(produced);
                        if is_terminal && total_kept > prev_kept {
                            refund_kept_touched(
                                &mut rescue_block_in,
                                &mut rescue_bridge_in,
                                touched,
                            );
                            partial_kept
                                .entry((hb, hbit))
                                .and_modify(|e| *e = (*e).max(total_kept))
                                .or_insert(total_kept);
                            if out.len() < entry_max {
                                out.push(b'\n');
                            }
                            if final_subpass && out.len() < global_max {
                                record_paused(paused_out, (hb, hbit), end, total_kept);
                                local_paused.insert((hb, hbit));
                            } else if !final_subpass {
                                local_deferred = local_deferred.saturating_add(1);
                            }
                        } else if !final_subpass {
                            out.truncate(before);
                            local_deferred = local_deferred.saturating_add(1);
                        } else if is_terminal {
                            out.truncate(before);
                            if out.len() < global_max {
                                let prev = partial_kept.get(&(hb, hbit)).copied().unwrap_or(0);
                                record_paused(paused_out, (hb, hbit), end, prev);
                                local_paused.insert((hb, hbit));
                            }
                        } else if let Some(bd) = budget_deferred.as_deref_mut() {
                            out.truncate(before);
                            bd.push((hb, hbit, end));
                        } else if let Some(slow) = slow_deferred.as_deref_mut() {
                            out.truncate(before);
                            slow.push((hb, hbit, end));
                        } else {
                            out.truncate(before);
                        }
                    }
                    InflateStatus::StreamEnd
                    | InflateStatus::NeedInput
                    | InflateStatus::OutFull
                    | InflateStatus::Error => {
                        if produced > 0 {
                            refund_kept_touched(
                                &mut rescue_block_in,
                                &mut rescue_bridge_in,
                                touched,
                            );
                            if out.len() < entry_max {
                                out.push(b'\n');
                            }
                        }
                        if status == InflateStatus::OutFull && out.len() < global_max {
                            record_paused(
                                paused_out,
                                (hb, hbit),
                                end,
                                resume_skip.saturating_add(produced),
                            );
                            local_paused.insert((hb, hbit));
                        }
                        mark_extracted(extracted, (hb, hbit), end, status, out.len());
                    }
                }
            }
        };

        // Stage B1: highest capped Stage-A density first, tie-broken by longest
        // span, always enforcing `max_zero_run = Some(<= 512)` so prefix-dense
        // empty-block decoys defer their slow tail flagged in `b1_zero_run`.
        let b1_zero_cap = Some(fast_zero_cap.unwrap_or(512).min(512));
        stage_b_entries.sort_unstable_by_key(|&(hb, hbit, end, density)| {
            (Reverse(density), Reverse(end.saturating_sub(hb)), hb, hbit)
        });
        run_stage_b(
            &stage_b_entries,
            false,
            b1_zero_cap,
            0,
            extracted,
            &mut local_paused,
            out,
            &mut steps,
            &mut budget_deferred,
            &mut slow_deferred,
            &mut paused_out,
            &mut b1_zero_run,
            &mut b1_partial,
            &mut touched,
            &mut non_refundable_in,
            &mut fail_block,
            zero_cache,
            dec,
        );

        // Stage B2: shortest span first, clean entries before `b1_zero_run`
        // entries. On terminal passes, run clean sub-pass B2a with
        // `max_zero_run = Some(512)`, then retry any remaining clean entries
        // isolated from zero-run decoys, and finally run terminal B2b
        // (`max_zero_run = None`) over all remaining unextracted entries
        // (clean first, then zero-run) so starved clean targets are never lost.
        if out.len() < max && steps < max_steps {
            stage_b_entries.sort_unstable_by_key(|&(hb, hbit, end, _)| {
                (
                    b1_zero_run.contains(&(hb, hbit)),
                    end.saturating_sub(hb),
                    hb,
                    hbit,
                )
            });
            if is_terminal {
                let mut b2_zero_run: HashSet<(usize, u8)> = HashSet::new();
                run_stage_b(
                    &stage_b_entries,
                    false,
                    Some(512),
                    0,
                    extracted,
                    &mut local_paused,
                    out,
                    &mut steps,
                    &mut budget_deferred,
                    &mut slow_deferred,
                    &mut paused_out,
                    &mut b2_zero_run,
                    &mut b1_partial,
                    &mut touched,
                    &mut non_refundable_in,
                    &mut fail_block,
                    zero_cache,
                    dec,
                );
                if out.len() < max && steps < max_steps {
                    let clean_retry: Vec<(usize, u8, usize, usize)> = stage_b_entries
                        .iter()
                        .copied()
                        .filter(|&(hb, hbit, end, _)| {
                            !is_extracted(extracted, (hb, hbit), end)
                                && !local_paused.contains(&(hb, hbit))
                                && !b1_zero_run.contains(&(hb, hbit))
                                && !b2_zero_run.contains(&(hb, hbit))
                        })
                        .collect();
                    if !clean_retry.is_empty() {
                        let excluded_rem = stage_b_entries
                            .iter()
                            .filter(|&&(hb, hbit, end, _)| {
                                !is_extracted(extracted, (hb, hbit), end)
                                    && !local_paused.contains(&(hb, hbit))
                                    && b1_zero_run.contains(&(hb, hbit))
                                    && !b2_zero_run.contains(&(hb, hbit))
                            })
                            .count();
                        run_stage_b(
                            &clean_retry,
                            false,
                            Some(512),
                            excluded_rem,
                            extracted,
                            &mut local_paused,
                            out,
                            &mut steps,
                            &mut budget_deferred,
                            &mut slow_deferred,
                            &mut paused_out,
                            &mut b2_zero_run,
                            &mut b1_partial,
                            &mut touched,
                            &mut non_refundable_in,
                            &mut fail_block,
                            zero_cache,
                            dec,
                        );
                    }
                }
                if out.len() < max && steps < max_steps {
                    let mut b2b_entries: Vec<(usize, u8, usize, usize)> = stage_b_entries
                        .into_iter()
                        .filter(|&(hb, hbit, end, _)| {
                            !is_extracted(extracted, (hb, hbit), end)
                                && !local_paused.contains(&(hb, hbit))
                        })
                        .collect();
                    b2b_entries.sort_unstable_by_key(|&(hb, hbit, end, _)| {
                        (
                            b1_zero_run.contains(&(hb, hbit)) || b2_zero_run.contains(&(hb, hbit)),
                            end.saturating_sub(hb),
                            hb,
                            hbit,
                        )
                    });
                    if !b2b_entries.is_empty() {
                        let mut dummy_zr: HashSet<(usize, u8)> = HashSet::new();
                        run_stage_b(
                            &b2b_entries,
                            true,
                            None,
                            0,
                            extracted,
                            &mut local_paused,
                            out,
                            &mut steps,
                            &mut budget_deferred,
                            &mut slow_deferred,
                            &mut paused_out,
                            &mut dummy_zr,
                            &mut b1_partial,
                            &mut touched,
                            &mut non_refundable_in,
                            &mut fail_block,
                            zero_cache,
                            dec,
                        );
                    }
                }
            } else {
                let mut dummy_zr: HashSet<(usize, u8)> = HashSet::new();
                run_stage_b(
                    &stage_b_entries,
                    true,
                    fast_zero_cap,
                    0,
                    extracted,
                    &mut local_paused,
                    out,
                    &mut steps,
                    &mut budget_deferred,
                    &mut slow_deferred,
                    &mut paused_out,
                    &mut dummy_zr,
                    &mut b1_partial,
                    &mut touched,
                    &mut non_refundable_in,
                    &mut fail_block,
                    zero_cache,
                    dec,
                );
            }
        }

        // Preserve any unextracted rescue entries when stopped at a sub-budget
        // `max < global_max` (since `pruned_rescue` was drained into `interleaved`).
        if out.len() >= max && max < global_max {
            for &(hb, hbit, end) in &interleaved {
                if !is_extracted(extracted, (hb, hbit), end) && !local_paused.contains(&(hb, hbit))
                {
                    let prev = b1_partial.get(&(hb, hbit)).copied().unwrap_or(0);
                    record_paused(&mut paused_out, (hb, hbit), end, prev);
                }
            }
        }
    }

    // Flush any remaining unextracted entries to `paused_out` when this pass
    // stopped at a reserved sub-budget `max < global_max`.
    if out.len() >= max && max < global_max {
        for ((hb, hbit), end) in asc_pending {
            if !is_extracted(extracted, (hb, hbit), end) && !local_paused.contains(&(hb, hbit)) {
                record_paused(&mut paused_out, (hb, hbit), end, 0);
            }
        }
        for ((hb, hbit), (end, _)) in desc_pending {
            if !is_extracted(extracted, (hb, hbit), end) && !local_paused.contains(&(hb, hbit)) {
                record_paused(&mut paused_out, (hb, hbit), end, 0);
            }
        }
        for (hb, hbit, end) in pruned_rescue {
            if !is_extracted(extracted, (hb, hbit), end) && !local_paused.contains(&(hb, hbit)) {
                record_paused(&mut paused_out, (hb, hbit), end, 0);
            }
        }
    }
}

/// The entries of a zip archive (stored or deflated), inflated up to `max`
/// bytes in all, joined by newlines.
///
/// Prefers the authoritative End-of-Central-Directory + Central Directory
/// (handling ZIP64, bit-3 Data Descriptors, SFX preambles, trailing bytes,
/// under-reported EOCD counts, gaps, and CD aliasing), falling back to a
/// resilient local-header scan when no Central Directory is present.
fn zip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    if max == 0 {
        return None;
    }
    const LOCAL: &[u8] = b"PK\x03\x04";
    const CD: &[u8] = b"PK\x01\x02";
    const EOCD: &[u8] = b"PK\x05\x06";
    const Z64_LOC: &[u8] = b"PK\x06\x07";
    const Z64_EOCD: &[u8] = b"PK\x06\x06";
    const DATA_DESC: &[u8] = b"PK\x07\x08";
    const U32_MAX: usize = u32::MAX as usize;
    const MAX_ENTRIES: usize = 4096;
    const MAX_SCAN_RECORDS: usize = 65_536;
    const MAX_GLOBAL_CD_RECORDS: usize = 262_144;
    const PRIMARY_MIN_SCAN: usize = 8_192;
    const MAX_TOTAL_SPANS: usize = 131_072;
    const MAX_PRIMARY_CDS: usize = 32;
    const MAX_EOCD_CDS: usize = 48;
    const MAX_TOTAL_CDS: usize = 12 * MAX_EOCD_CDS;
    // Covers the 65,557 B ZIP spec window, Go's 65 KiB window, Info-ZIP 6.00's
    // 74,191 B INBUFSIZ-aligned reach, and extended trailing comments up to 128 KiB.
    const MAX_EOCD_WINDOW: usize = 131_072;
    const FAST_ZERO_RUN_CAP: usize = 512;
    const FAST_BLOCK_CAP: usize = 8 * DEFLATE_BLOCK_SIZE;
    const SLOW_BLOCK_CAP: usize = 6 * DEFLATE_BLOCK_SIZE;
    let max_peel_steps = value.len().saturating_mul(64).clamp(512_000, 8_000_000);

    // `(cd_start, signed_base, cd_end)` where `cd_end` is `(cd_start + cd_size).min(value.len())`
    // (or `value.len()` when `cd_size == 0`, matching Go `archive/zip`).
    type CdLoc = (usize, i128, usize);

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ResolveRes {
        // `(local_at, data_end)`
        Found(usize, usize),
        Exhausted,
        Truncated,
    }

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

    let is_zip_boundary = |pos: usize| -> bool {
        pos == value.len()
            || matches!(
                value.get(pos..pos.saturating_add(4)),
                Some(LOCAL | CD | EOCD | Z64_EOCD | Z64_LOC)
            )
    };

    // Build an O(N) index of all boundary-aligned `PK\x07\x08` Data
    // Descriptors keyed by `expected_data_at & 0xFFFF_FFFF` -> sorted
    // `(dd_pos, next_at)` (24-byte ZIP64 before 16-byte 32-bit at identical
    // `dd_pos`), shared lazily by EOCD probing and Section 2.
    let build_dd_index = || -> std::collections::HashMap<usize, Vec<(usize, usize)>> {
        let mut map: std::collections::HashMap<usize, Vec<(usize, usize)>> =
            std::collections::HashMap::new();
        if value.len() < 16 {
            return map;
        }
        let scan_end = value.len() - 16;
        let mut i = 0usize;
        while i <= scan_end {
            if value[i] == DATA_DESC[0] && value.get(i..i + 4) == Some(DATA_DESC) {
                if i.checked_add(24).is_some_and(|e| e <= value.len())
                    && is_zip_boundary(i + 24)
                    && let Some(c64) = u64_at(i + 8)
                    && c64 <= i
                {
                    let key = (i - c64) & 0xFFFF_FFFF;
                    map.entry(key).or_default().push((i, i + 24));
                }
                if is_zip_boundary(i + 16)
                    && let Some(c32) = u32_at(i + 8)
                {
                    let key = i.wrapping_sub(c32) & 0xFFFF_FFFF;
                    map.entry(key).or_default().push((i, i + 16));
                }
            }
            i += 1;
        }
        map
    };

    let empty_lfh_meta_matches = |cd_pos: usize,
                                  cd_n: usize,
                                  lfh_pos: usize,
                                  bytes_rem: &mut usize|
     -> bool {
        let (Some(cd_flags), Some(cd_method), Some(lfh_flags), Some(lfh_method), Some(lfh_n)) = (
            u16_at(cd_pos + 8),
            u16_at(cd_pos + 10),
            u16_at(lfh_pos + 6),
            u16_at(lfh_pos + 8),
            u16_at(lfh_pos + 26),
        ) else {
            return false;
        };
        if cd_flags != lfh_flags || cd_method != lfh_method || cd_n != lfh_n {
            return false;
        }
        if *bytes_rem < cd_n {
            return false;
        }
        *bytes_rem = bytes_rem.saturating_sub(cd_n.max(1));
        cd_pos
            .checked_add(46)
            .and_then(|s| s.checked_add(cd_n))
            .and_then(|e| value.get(cd_pos + 46..e))
            .is_some_and(|cn| {
                lfh_pos
                    .checked_add(30)
                    .and_then(|s| s.checked_add(lfh_n))
                    .and_then(|e| value.get(lfh_pos + 30..e))
                    == Some(cn)
            })
    };

    const Z64_JUMP_LEVELS: usize = 12;
    const Z64_NONE: u32 = u32::MAX;
    const Z64_MAX_NODES: usize = 32_768;

    #[derive(Clone, Copy)]
    struct Z64Jump {
        target: u32,
        last_node: u32,
        first_ge16: u32,
        last_ge16: u32,
        first_v0_valid: u32,
        last_v0_valid: u32,
        first_v0_pos: u32,
        last_v0_pos: u32,
        min_v0_node: u32,
        max_v0_node: u32,
        first_v1_valid: u32,
        last_v1_valid: u32,
        first_v1_pos: u32,
        last_v1_pos: u32,
        min_v1_node: u32,
        max_v1_node: u32,
    }
    impl Z64Jump {
        const EMPTY: Self = Self {
            target: Z64_NONE,
            last_node: Z64_NONE,
            first_ge16: Z64_NONE,
            last_ge16: Z64_NONE,
            first_v0_valid: Z64_NONE,
            last_v0_valid: Z64_NONE,
            first_v0_pos: Z64_NONE,
            last_v0_pos: Z64_NONE,
            min_v0_node: Z64_NONE,
            max_v0_node: Z64_NONE,
            first_v1_valid: Z64_NONE,
            last_v1_valid: Z64_NONE,
            first_v1_pos: Z64_NONE,
            last_v1_pos: Z64_NONE,
            min_v1_node: Z64_NONE,
            max_v1_node: Z64_NONE,
        };
    }

    struct Z64Node {
        bp: usize,
        bend: usize,
        bsz: usize,
        v0_pos: usize,
        v1_pos: usize,
        jump: [Z64Jump; Z64_JUMP_LEVELS],
    }

    fn z64_combine_jump(nodes: &[Z64Node], a: Z64Jump, b: Z64Jump) -> Z64Jump {
        let pick_first = |x: u32, y: u32| if x != Z64_NONE { x } else { y };
        let pick_last = |x: u32, y: u32| if y != Z64_NONE { y } else { x };
        let pick_min =
            |x: u32, y: u32, f: fn(&Z64Node) -> usize| match (x != Z64_NONE, y != Z64_NONE) {
                (true, true) => {
                    if f(&nodes[x as usize]) <= f(&nodes[y as usize]) {
                        x
                    } else {
                        y
                    }
                }
                (true, false) => x,
                (false, true) => y,
                (false, false) => Z64_NONE,
            };
        let pick_max =
            |x: u32, y: u32, f: fn(&Z64Node) -> usize| match (x != Z64_NONE, y != Z64_NONE) {
                (true, true) => {
                    if f(&nodes[x as usize]) >= f(&nodes[y as usize]) {
                        x
                    } else {
                        y
                    }
                }
                (true, false) => x,
                (false, true) => y,
                (false, false) => Z64_NONE,
            };
        Z64Jump {
            target: b.target,
            last_node: b.last_node,
            first_ge16: pick_first(a.first_ge16, b.first_ge16),
            last_ge16: pick_last(a.last_ge16, b.last_ge16),
            first_v0_valid: pick_first(a.first_v0_valid, b.first_v0_valid),
            last_v0_valid: pick_last(a.last_v0_valid, b.last_v0_valid),
            first_v0_pos: pick_first(a.first_v0_pos, b.first_v0_pos),
            last_v0_pos: pick_last(a.last_v0_pos, b.last_v0_pos),
            min_v0_node: pick_min(a.min_v0_node, b.min_v0_node, |n| n.v0_pos),
            max_v0_node: pick_max(a.max_v0_node, b.max_v0_node, |n| n.v0_pos),
            first_v1_valid: pick_first(a.first_v1_valid, b.first_v1_valid),
            last_v1_valid: pick_last(a.last_v1_valid, b.last_v1_valid),
            first_v1_pos: pick_first(a.first_v1_pos, b.first_v1_pos),
            last_v1_pos: pick_last(a.last_v1_pos, b.last_v1_pos),
            min_v1_node: pick_min(a.min_v1_node, b.min_v1_node, |n| n.v1_pos),
            max_v1_node: pick_max(a.max_v1_node, b.max_v1_node, |n| n.v1_pos),
        }
    }

    let z64_make_node = |id: u32, bp: usize, bend: usize, bsz: usize, next_id: u32| -> Z64Node {
        let v0 = u64_at(bp + 4);
        let v0_valid = v0.is_some_and(|v| v != U32_MAX);
        let v0_pos = v0
            .filter(|&v| v > 0 && v != U32_MAX && v <= value.len())
            .unwrap_or(0);
        let v1 = (bsz >= 16).then(|| u64_at(bp + 12)).flatten();
        let v1_valid = v1.is_some_and(|v| v != U32_MAX);
        let v1_pos = v1
            .filter(|&v| v > 0 && v != U32_MAX && v <= value.len())
            .unwrap_or(0);
        let ge16 = if bsz >= 16 { id } else { Z64_NONE };
        let v0v = if v0_valid { id } else { Z64_NONE };
        let v0p = if v0_pos > 0 { id } else { Z64_NONE };
        let v1v = if v1_valid { id } else { Z64_NONE };
        let v1p = if v1_pos > 0 { id } else { Z64_NONE };
        let mut jump = [Z64Jump::EMPTY; Z64_JUMP_LEVELS];
        jump[0] = Z64Jump {
            target: next_id,
            last_node: id,
            first_ge16: ge16,
            last_ge16: ge16,
            first_v0_valid: v0v,
            last_v0_valid: v0v,
            first_v0_pos: v0p,
            last_v0_pos: v0p,
            min_v0_node: v0p,
            max_v0_node: v0p,
            first_v1_valid: v1v,
            last_v1_valid: v1v,
            first_v1_pos: v1p,
            last_v1_pos: v1p,
            min_v1_node: v1p,
            max_v1_node: v1p,
        };
        Z64Node {
            bp,
            bend,
            bsz,
            v0_pos,
            v1_pos,
            jump,
        }
    };

    // Recursively refresh incomplete (`target == Z64_NONE`) binary-lifting
    // levels in strict O(log K) worst-case time: complete jumps are immutable,
    // and at each level at most one child (`cur` or `prev.target`) can be
    // incomplete after an extension.
    fn z64_refresh_level(nodes: &mut [Z64Node], cur: usize, k: usize) {
        if k == 0 || nodes[cur].jump[k].target != Z64_NONE {
            return;
        }
        let prev_before = nodes[cur].jump[k - 1];
        if prev_before.target == Z64_NONE {
            let prev_stale = prev_before.last_node == Z64_NONE
                || nodes[prev_before.last_node as usize].jump[0].target != Z64_NONE;
            if prev_stale && k > 1 {
                z64_refresh_level(nodes, cur, k - 1);
            }
        }
        let prev = nodes[cur].jump[k - 1];
        if prev.target == Z64_NONE {
            return;
        }
        let mid_idx = prev.target as usize;
        let mid_before = nodes[mid_idx].jump[k - 1];
        if mid_before.target == Z64_NONE && k > 1 {
            let mid_stale = mid_before.last_node == Z64_NONE
                || nodes[mid_before.last_node as usize].jump[0].target != Z64_NONE;
            if mid_stale {
                z64_refresh_level(nodes, mid_idx, k - 1);
            }
        }
        let mid = nodes[mid_idx].jump[k - 1];
        if mid.last_node != Z64_NONE {
            nodes[cur].jump[k] = z64_combine_jump(nodes, prev, mid);
        }
    }

    let z64_refresh_node = |nodes: &mut [Z64Node], cur: usize| {
        for k in 1..Z64_JUMP_LEVELS {
            z64_refresh_level(nodes, cur, k);
            if nodes[cur].jump[k].target == Z64_NONE {
                break;
            }
        }
    };

    struct LfhZ64Cache {
        map: std::collections::HashMap<usize, (usize, usize, Option<usize>)>,
        // Path-compressed skip from any non-matching or pure-sentinel
        // subheader offset `p` to the next non-sentinel `0x0001(sz >= 8)`
        // offset (or to the last visited offset before `end > extra_end`, or
        // `usize::MAX` once `end > value.len()`).
        next_z64_ge8: std::collections::HashMap<usize, usize>,
        // Functional-DAG binary-lifting nodes over non-sentinel `0x0001(sz >= 8)`
        // subheaders, resolving backward-stepping, forward-extending, and
        // sliding-window overlapping LFHs in strict `O(log K)` per query.
        nodes: Vec<Z64Node>,
        node_by_pos: std::collections::HashMap<usize, u32>,
        // Global O(N) byte budget for exact linear fallback when `Z64_MAX_NODES`
        // is saturated or out-of-bounds decoy sizes mask in-bounds middle blocks.
        linear_fallback_rem: usize,
    }
    impl LfhZ64Cache {
        fn new(value_len: usize) -> Self {
            Self {
                map: std::collections::HashMap::new(),
                next_z64_ge8: std::collections::HashMap::new(),
                nodes: Vec::new(),
                node_by_pos: std::collections::HashMap::new(),
                linear_fallback_rem: value_len.saturating_mul(4).max(65_536),
            }
        }
    }

    // Resolve Local File Header ZIP64 `0x0001` compressed & uncompressed sizes
    // whenever either 32-bit LFH field is `0xFFFF_FFFF`. Memoized by
    // `local_at` and accelerated via path-compressed skip (including skipping
    // pure-sentinel `0x0001` blocks) + functional-DAG binary lifting so
    // arbitrary decoy subheaders and overlapping LFHs resolve in bounded
    // `O(log K)` per query without truncation or cache poisoning. Covers
    // APPNOTE/Go/Python first-block, OpenJDK `ZipInputStream.setExtra0`
    // last-block, and 7-Zip's sentinel-only `p + 4` layout.
    // Returns `(eff_comp, eff_uncomp, min_bound_comp)`.
    let resolve_lfh_z64 = |local_at: usize,
                           extra_start: usize,
                           extra_end: usize,
                           raw_uncomp: usize,
                           raw_comp: usize,
                           data_at: usize,
                           cache: &mut LfhZ64Cache|
     -> (usize, usize, Option<usize>) {
        if raw_comp != U32_MAX && raw_uncomp != U32_MAX {
            let b = (raw_comp > 0
                && data_at
                    .checked_add(raw_comp)
                    .is_some_and(|e| e <= value.len() && is_zip_boundary(e)))
            .then_some(raw_comp);
            return (raw_comp, raw_uncomp, b);
        }
        if let Some(&cached) = cache.map.get(&local_at) {
            return cached;
        }
        let is_bound = |c: usize| {
            c > 0
                && c != U32_MAX
                && data_at
                    .checked_add(c)
                    .is_some_and(|e| e <= value.len() && is_zip_boundary(e))
        };
        let is_in_bounds = |c: usize| {
            c > 0 && c != U32_MAX && data_at.checked_add(c).is_some_and(|e| e <= value.len())
        };
        let mut max_ib_comp: Option<usize> = is_in_bounds(raw_comp).then_some(raw_comp);
        let mut min_bound_comp: Option<usize> = is_bound(raw_comp).then_some(raw_comp);
        let mut found_bound = min_bound_comp.is_some();
        let mut first_comp: Option<usize> = (raw_comp != U32_MAX).then_some(raw_comp);
        let mut max_ib_uncomp: Option<usize> = is_in_bounds(raw_uncomp).then_some(raw_uncomp);
        let mut first_uncomp: Option<usize> = (raw_uncomp != U32_MAX).then_some(raw_uncomp);

        let mut consider_comp = |c: usize| -> bool {
            if first_comp.is_none() && c != U32_MAX {
                first_comp = Some(c);
            }
            if is_in_bounds(c) {
                max_ib_comp = Some(max_ib_comp.map_or(c, |m| m.max(c)));
            }
            if is_bound(c) {
                min_bound_comp = Some(min_bound_comp.map_or(c, |m| m.min(c)));
                return true;
            }
            false
        };
        let mut consider_uncomp = |u: usize| {
            if first_uncomp.is_none() && u != U32_MAX {
                first_uncomp = Some(u);
            }
            if is_in_bounds(u) {
                max_ib_uncomp = Some(max_ib_uncomp.map_or(u, |m| m.max(u)));
            }
        };
        let mut eval_z64_block = |bp: usize, bsz: usize| -> bool {
            let mut hit_bound = false;
            if bsz >= 16
                && let (Some(u64v), Some(c64v)) = (u64_at(bp + 4), u64_at(bp + 12))
            {
                consider_uncomp(u64v);
                hit_bound |= consider_comp(c64v);
                if raw_comp == U32_MAX && raw_uncomp != U32_MAX {
                    hit_bound |= consider_comp(u64v);
                }
            } else if bsz >= 8
                && let Some(v8) = u64_at(bp + 4)
            {
                if raw_uncomp == U32_MAX {
                    consider_uncomp(v8);
                }
                if raw_comp == U32_MAX {
                    hit_bound |= consider_comp(v8);
                }
            }
            hit_bound
        };

        // Advance from `start_p` to the next non-sentinel `id == 0x0001 && sz >= 8`
        // subheader with `end <= limit_end`, path-compressing skipped
        // non-matching and pure-sentinel subheaders in `cache.next_z64_ge8`.
        let next_matching = |start_p: usize,
                             limit_end: usize,
                             next_map: &mut std::collections::HashMap<usize, usize>|
         -> Option<(usize, usize, usize)> {
            let mut cur = start_p;
            let mut skipped: Vec<usize> = Vec::new();
            let mut dest_for_skip: Option<usize> = None;
            let mut found: Option<(usize, usize, usize)> = None;
            while cur.checked_add(4).is_some_and(|e| e <= limit_end) {
                if let Some(&jmp) = next_map.get(&cur) {
                    if jmp == usize::MAX || jmp >= limit_end {
                        dest_for_skip = Some(jmp);
                        break;
                    }
                    if jmp > cur {
                        if skipped.len() < 65_536 {
                            skipped.push(cur);
                        }
                        cur = jmp;
                        continue;
                    }
                }
                let Some(id) = u16_at(cur) else {
                    dest_for_skip = Some(usize::MAX);
                    break;
                };
                let Some(sz) = u16_at(cur + 2) else {
                    dest_for_skip = Some(usize::MAX);
                    break;
                };
                let Some(end) = cur.checked_add(4).and_then(|e| e.checked_add(sz)) else {
                    dest_for_skip = Some(usize::MAX);
                    break;
                };
                if end > value.len() {
                    dest_for_skip = Some(usize::MAX);
                    break;
                }
                if end > limit_end {
                    // Valid in `value` beyond `limit_end`: compress skipped
                    // nodes to `cur` (not `usize::MAX`) so wider LFHs resume
                    // cleanly from `cur`.
                    dest_for_skip = Some(cur);
                    break;
                }
                if id == 0x0001 && sz >= 8 {
                    let is_pure_sentinel = if sz >= 16 {
                        u64_at(cur + 4).is_none_or(|v| v == U32_MAX)
                            && u64_at(cur + 12).is_none_or(|v| v == U32_MAX)
                    } else {
                        u64_at(cur + 4).is_none_or(|v| v == U32_MAX)
                    };
                    if !is_pure_sentinel {
                        dest_for_skip = Some(cur);
                        found = Some((cur, end, sz));
                        break;
                    }
                }
                if skipped.len() < 65_536 {
                    skipped.push(cur);
                }
                cur = end;
            }
            if skipped.len() >= 8 {
                let target = dest_for_skip.unwrap_or_else(|| {
                    if cur.checked_add(4).is_none_or(|e| e > value.len()) {
                        usize::MAX
                    } else {
                        cur
                    }
                });
                for &sp in &skipped {
                    if target > sp {
                        next_map.insert(sp, target);
                    }
                }
            }
            found
        };

        // Index a fresh sequence of non-sentinel `0x0001(sz >= 8)` blocks
        // starting at `start_p` up to `extra_end` (stopping on merge with an
        // existing DAG node or at `Z64_MAX_NODES`), returning `(first_id, hit_cap)`.
        let index_from = |start_p: usize, cache: &mut LfhZ64Cache| -> Option<u32> {
            let mut raw: Vec<(usize, usize, usize)> = Vec::new();
            let mut merge_id = Z64_NONE;
            let mut cur_p = start_p;
            while cache.nodes.len() + raw.len() < Z64_MAX_NODES
                && let Some((ep, eend, esz)) =
                    next_matching(cur_p, extra_end, &mut cache.next_z64_ge8)
            {
                if let Some(&existing) = cache.node_by_pos.get(&ep) {
                    merge_id = existing;
                    break;
                }
                raw.push((ep, eend, esz));
                cur_p = eend;
            }
            if raw.is_empty() {
                return (merge_id != Z64_NONE).then_some(merge_id);
            }
            let base_id = cache.nodes.len() as u32;
            let count = raw.len();
            for (i, &(ep, eend, esz)) in raw.iter().enumerate() {
                let id = base_id + i as u32;
                let next_id = if i + 1 < count { id + 1 } else { merge_id };
                cache.nodes.push(z64_make_node(id, ep, eend, esz, next_id));
                cache.node_by_pos.insert(ep, id);
            }
            // Build binary-lifting tables from tail back to head so prepended
            // nodes immediately inherit full O(log K) jumps into `merge_id`.
            for i in (0..count).rev() {
                z64_refresh_node(&mut cache.nodes, (base_id as usize) + i);
            }
            Some(base_id)
        };

        let mut p = extra_start;
        let mut z64_seen = 0usize;
        while let Some((bp, bend, bsz)) = next_matching(p, extra_end, &mut cache.next_z64_ge8) {
            let dag_start = if let Some(&existing) = cache.node_by_pos.get(&bp) {
                Some(existing)
            } else if z64_seen >= 32 {
                index_from(bp, cache)
            } else {
                None
            };
            if let Some(start_id) = dag_start {
                let mut cur = start_id as usize;
                let mut acc: Option<Z64Jump> = None;
                let mut first_id: Option<u32> = None;
                loop {
                    z64_refresh_node(&mut cache.nodes, cur);
                    let mut picked: Option<Z64Jump> = None;
                    for k in (0..Z64_JUMP_LEVELS).rev() {
                        let j = cache.nodes[cur].jump[k];
                        if j.last_node != Z64_NONE
                            && cache.nodes[j.last_node as usize].bend <= extra_end
                        {
                            picked = Some(j);
                            break;
                        }
                    }
                    let Some(j) = picked else {
                        break;
                    };
                    if first_id.is_none() {
                        first_id = Some(cur as u32);
                    }
                    acc = Some(match acc {
                        None => j,
                        Some(prev) => z64_combine_jump(&cache.nodes, prev, j),
                    });
                    if j.target != Z64_NONE {
                        cur = j.target as usize;
                    } else {
                        let tail = j.last_node as usize;
                        let tail_end = cache.nodes[tail].bend;
                        if tail_end < extra_end
                            && let Some(ext_id) = index_from(tail_end, cache)
                        {
                            cache.nodes[tail].jump[0].target = ext_id;
                            z64_refresh_node(&mut cache.nodes, tail);
                            cur = ext_id as usize;
                            continue;
                        }
                        break;
                    }
                }
                if let Some(fid) = first_id {
                    let n = &cache.nodes[fid as usize];
                    found_bound |= eval_z64_block(n.bp, n.bsz);
                }
                let mut tail_resume: Option<usize> = None;
                let mut need_oob_scan = false;
                let avail = value.len().saturating_sub(data_at);
                if let Some(sum) = acc {
                    for nid in [
                        sum.first_ge16,
                        sum.first_v0_valid,
                        sum.first_v0_pos,
                        sum.min_v0_node,
                        sum.max_v0_node,
                        sum.last_v0_pos,
                        sum.last_v0_valid,
                        sum.first_v1_valid,
                        sum.first_v1_pos,
                        sum.min_v1_node,
                        sum.max_v1_node,
                        sum.last_v1_pos,
                        sum.last_v1_valid,
                        sum.last_ge16,
                        sum.last_node,
                    ] {
                        if nid != Z64_NONE {
                            let n = &cache.nodes[nid as usize];
                            found_bound |= eval_z64_block(n.bp, n.bsz);
                        }
                    }
                    let v0_oob = sum.max_v0_node != Z64_NONE
                        && cache.nodes[sum.max_v0_node as usize].v0_pos > avail;
                    let v1_oob = sum.max_v1_node != Z64_NONE
                        && cache.nodes[sum.max_v1_node as usize].v1_pos > avail;
                    let bound_unres = raw_comp == U32_MAX
                        && !found_bound
                        && (sum.min_v1_node != Z64_NONE || sum.min_v0_node != Z64_NONE);
                    need_oob_scan = v0_oob || v1_oob || bound_unres;
                    if sum.last_node != Z64_NONE {
                        let tail_end = cache.nodes[sum.last_node as usize].bend;
                        if tail_end < extra_end {
                            tail_resume = Some(tail_end);
                        }
                    }
                }
                if need_oob_scan && cache.linear_fallback_rem > 0 {
                    let mut scan_id = start_id;
                    while scan_id != Z64_NONE && cache.linear_fallback_rem > 0 {
                        let n = &cache.nodes[scan_id as usize];
                        if n.bend > extra_end {
                            break;
                        }
                        let step_cost = n.bend.saturating_sub(n.bp).max(12);
                        cache.linear_fallback_rem =
                            cache.linear_fallback_rem.saturating_sub(step_cost);
                        let _ = eval_z64_block(n.bp, n.bsz);
                        scan_id = n.jump[0].target;
                    }
                }
                if let Some(mut rem_p) = tail_resume {
                    while cache.linear_fallback_rem > 0
                        && let Some((rbp, rbend, rbsz)) =
                            next_matching(rem_p, extra_end, &mut cache.next_z64_ge8)
                    {
                        let step_cost = rbend.saturating_sub(rbp).max(12);
                        cache.linear_fallback_rem =
                            cache.linear_fallback_rem.saturating_sub(step_cost);
                        let _ = eval_z64_block(rbp, rbsz);
                        rem_p = rbend;
                    }
                }
                break;
            }

            found_bound |= eval_z64_block(bp, bsz);
            z64_seen += 1;
            p = bend;
            if z64_seen >= 32 {
                // Only reached when `cache.nodes.len() >= Z64_MAX_NODES`:
                // finish scanning under the bounded O(N) linear fallback budget
                // instead of hard-truncating at 64 blocks.
                let step_cost = bend.saturating_sub(bp).max(12);
                if cache.linear_fallback_rem == 0 {
                    break;
                }
                cache.linear_fallback_rem = cache.linear_fallback_rem.saturating_sub(step_cost);
            }
        }

        let eff_comp = max_ib_comp.or(first_comp).unwrap_or(raw_comp);
        let eff_uncomp = max_ib_uncomp.or(first_uncomp).unwrap_or(raw_uncomp);
        let res = (eff_comp, eff_uncomp, min_bound_comp);
        if cache.map.len() >= 65_536 {
            cache.map.clear();
        }
        cache.map.insert(local_at, res);
        res
    };

    // 64-bit modular `local_rel` resolution matching OpenJDK `long`, Go
    // `int64`, Info-ZIP `zoff_t`, 7-Zip `UInt64`, and Python `zipfile` (works
    // for negative `base` + `local_rel >= 2^63`, signed high-bit negative
    // offsets, and positive 32-bit `0xFFFF_FFFF` against negative SFX `base`).
    let add_signed_local_rel = |base: i128, local_rel: usize| -> Option<usize> {
        let sum = (base as u64).wrapping_add(local_rel as u64);
        usize::try_from(sum).ok().filter(|&p| p < value.len())
    };

    // Matches 7-Zip `ZipIn.cpp` (`IsArc_Zip`) SFX local-header auto-detection:
    // requires `PK\x03\x04`, `method <= 256` (7-Zip accepts `ver` low byte up
    // to 255), in-bounds header, and no NUL byte in the filename.
    let is_7z_valid_lfh = |local_at: usize| -> bool {
        if local_at.checked_add(30).is_none_or(|e| e > value.len())
            || value.get(local_at..local_at + 4) != Some(LOCAL)
        {
            return false;
        }
        let (Some(method), Some(ln), Some(lx)) = (
            u16_at(local_at + 8),
            u16_at(local_at + 26),
            u16_at(local_at + 28),
        ) else {
            return false;
        };
        if method > 256 {
            return false;
        }
        let Some(name_end) = local_at.checked_add(30).and_then(|p| p.checked_add(ln)) else {
            return false;
        };
        let Some(data_at) = name_end.checked_add(lx) else {
            return false;
        };
        data_at <= value.len() && !value[local_at + 30..name_end].contains(&0)
    };

    let first_local_pos = value.windows(4).position(|w| w == LOCAL);
    let marker_pos_7z = (0..value.len().saturating_sub(29)).find(|&p| is_7z_valid_lfh(p));
    let marker_pos_7z_span = marker_pos_7z.and_then(|p| {
        p.checked_sub(4)
            .filter(|&s| matches!(value.get(s..p), Some(DATA_DESC) | Some(b"PK00")))
    });

    // Fixed 46-byte Central Directory header check (Python `zipfile` accepts
    // EOF-truncated variable fields on the final CD record).
    let has_valid_cd_header = |start: usize| -> bool {
        start.checked_add(46).is_some_and(|e| e <= value.len())
            && value.get(start..start + 4) == Some(CD)
    };

    // Full CD record bounds check (Go `archive/zip`'s `readDirectoryHeader`
    // uses `io.ReadFull` over `name_len + extra_len + comment_len`).
    let has_complete_cd_record = |start: usize| -> bool {
        if !has_valid_cd_header(start) {
            return false;
        }
        let (Some(n), Some(x), Some(c)) =
            (u16_at(start + 28), u16_at(start + 30), u16_at(start + 32))
        else {
            return false;
        };
        start
            .checked_add(46)
            .and_then(|p| p.checked_add(n))
            .and_then(|p| p.checked_add(x))
            .and_then(|p| p.checked_add(c))
            .is_some_and(|next| next <= value.len())
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LocalRes {
        Extractable(usize, usize),
        EmptyValidLfh(usize),
        Invalid,
    }

    #[derive(Clone, Copy)]
    struct CdResCache {
        found: Option<(usize, usize)>,
        first_rec_pos: Option<usize>,
        max_sentinel_xe: usize,
    }

    struct EocdProbeState {
        z64_extra: Zip64ExtraCache,
        lfh_z64: LfhZ64Cache,
        // Keyed by `(cd_start, base)` (independent of `cd_end`). Stores ONLY
        // authoritative `Found`/`Exhausted` outcomes — never caches `Truncated`.
        cd_resolvable: std::collections::HashMap<(usize, i128), CdResCache>,
        cd_clamped_resolvable:
            std::collections::HashMap<(usize, i128, usize), Option<(usize, usize)>>,
        // Memoized verified non-extractable CD runs: `(pos, base) -> (next_pos, max_sxe)`
        // (`next_pos == usize::MAX` means end of CD), allowing valid outer EOCDs
        // to jump past previously verified empty-LFH runs in O(1) at zero budget
        // cost even after an earlier decoy EOCD consumed `empty_lfh_pair_seen`.
        cd_empty_skip: std::collections::HashMap<(usize, i128), (usize, usize)>,
        cd_start_failures: std::collections::HashMap<usize, usize>,
        free_cd_steps_rem: usize,
        free_empty_lfh_rem: usize,
        empty_meta_bytes_rem: usize,
        empty_lfh_pair_seen: std::collections::HashSet<(usize, usize)>,
        z64_by_loc: Option<std::collections::HashMap<usize, Vec<usize>>>,
        dd_by_data_at: Option<std::collections::HashMap<usize, Vec<(usize, usize)>>>,
        bit3_end_cache: std::collections::HashMap<usize, usize>,
        bit3_probe_rem: usize,
        bit3_probe_out_rem: usize,
        bit3_reset_rem: usize,
        zero_cache: ZeroDeflateCache,
        probe_dec: flate2::Decompress,
    }
    let mut probe_state = EocdProbeState {
        z64_extra: Zip64ExtraCache::new(),
        lfh_z64: LfhZ64Cache::new(value.len()),
        cd_resolvable: std::collections::HashMap::new(),
        cd_clamped_resolvable: std::collections::HashMap::new(),
        cd_empty_skip: std::collections::HashMap::new(),
        cd_start_failures: std::collections::HashMap::new(),
        free_cd_steps_rem: 32_768,
        free_empty_lfh_rem: value.len().div_ceil(46).clamp(1_024, 65_536),
        empty_meta_bytes_rem: value.len().saturating_mul(4).max(65_536),
        empty_lfh_pair_seen: std::collections::HashSet::new(),
        z64_by_loc: None,
        dd_by_data_at: None,
        bit3_end_cache: std::collections::HashMap::new(),
        bit3_probe_rem: 65_536,
        bit3_probe_out_rem: max.saturating_mul(4).max(65_536),
        bit3_reset_rem: 256,
        zero_cache: ZeroDeflateCache::new(),
        probe_dec: flate2::Decompress::new(false),
    };

    // Resolve a `PK\x03\x04` local header, distinguishing extractable
    // non-empty entries (`Extractable(local_at, data_end)`) from valid 0-byte
    // LFHs (`EmptyValidLfh(local_at)`) and invalid offsets (`Invalid`).
    let resolve_local_offset = |base: i128,
                                local_rel: usize,
                                cd_method: usize,
                                cd_comp: usize,
                                state: &mut EocdProbeState|
     -> LocalRes {
        let Some(local_at) = add_signed_local_rel(base, local_rel) else {
            return LocalRes::Invalid;
        };
        if local_at.checked_add(30).is_none_or(|e| e > value.len())
            || value.get(local_at..local_at + 4) != Some(LOCAL)
        {
            return LocalRes::Invalid;
        }
        let (
            Some(l_flags),
            Some(l_method),
            Some(l_raw_comp),
            Some(l_raw_uncomp),
            Some(ln),
            Some(lx),
        ) = (
            u16_at(local_at + 6),
            u16_at(local_at + 8),
            u32_at(local_at + 18),
            u32_at(local_at + 22),
            u16_at(local_at + 26),
            u16_at(local_at + 28),
        )
        else {
            return LocalRes::Invalid;
        };
        let Some(extra_start) = local_at.checked_add(30).and_then(|p| p.checked_add(ln)) else {
            return LocalRes::Invalid;
        };
        let Some(data_at) = extra_start.checked_add(lx) else {
            return LocalRes::Invalid;
        };
        if data_at > value.len() {
            return LocalRes::Invalid;
        }
        if !matches!(cd_method, 0 | 8) && !matches!(l_method, 0 | 8) {
            return LocalRes::Invalid;
        }
        let (l_comp, l_uncomp, _) = if l_raw_comp == U32_MAX || l_raw_uncomp == U32_MAX {
            resolve_lfh_z64(
                local_at,
                extra_start,
                data_at,
                l_raw_uncomp,
                l_raw_comp,
                data_at,
                &mut state.lfh_z64,
            )
        } else {
            (l_raw_comp, l_raw_uncomp, None)
        };
        let cd_c = if cd_comp == U32_MAX { 0 } else { cd_comp };
        let l_c = if l_comp == U32_MAX { 0 } else { l_comp };
        let l_u = if l_uncomp == U32_MAX { 0 } else { l_uncomp };
        let eff_comp = cd_c.max(l_c);
        let extractable = data_at < value.len()
            && (eff_comp > 0
                || ((cd_method == 0 || l_method == 0) && l_u > 0)
                || ((l_flags & 0x0008) != 0 && (cd_method == 8 || l_method == 8)));
        if !extractable {
            return LocalRes::EmptyValidLfh(local_at);
        }
        let data_end = if eff_comp > 0 {
            data_at.saturating_add(eff_comp).min(value.len())
        } else if (cd_method == 0 || l_method == 0) && l_u > 0 {
            data_at.saturating_add(l_u).min(value.len())
        } else if let Some(&cached_end) = state.bit3_end_cache.get(&data_at) {
            cached_end
        } else {
            // Bit-3 DEFLATE with unbackfilled `eff_comp == 0`: resolve stream
            // end via lazy O(N)/O(log K) signed-DD index first (taking the
            // latest matching DD so embedded decoy `PK\x07\x08` bytes inside
            // compressed data cannot truncate `data_end` before an interior
            // decoy EOCD), falling back to a bounded memoized streaming inflate
            // for unsigned DDs. On unconfirmed ends (`OutFull`/`NeedInput`/
            // budget exhausted), return conservative `value.len()` so interior
            // decoy EOCDs cannot bypass `is_self_interior` and prematurely halt
            // the forward EOCD scan; never cache budget-exhausted fallbacks.
            let dd_end = {
                let by_data_at = state.dd_by_data_at.get_or_insert_with(build_dd_index);
                by_data_at.get(&(data_at & 0xFFFF_FFFF)).and_then(|list| {
                    let idx = list.partition_point(|&(p, _)| p < data_at);
                    list[idx..].iter().rev().find_map(|&(p, next_at)| {
                        let span = p - data_at;
                        let matched = if next_at - p == 24 {
                            u64_at(p + 8) == Some(span)
                        } else {
                            u32_at(p + 8) == Some(span & 0xFFFF_FFFF)
                        };
                        matched.then_some(p)
                    })
                })
            };
            let (resolved, should_cache) = if let Some(p) = dd_end {
                (p, true)
            } else if state.bit3_probe_rem > 0
                && state.bit3_probe_out_rem > 0
                && state.bit3_reset_rem > 0
                && state.bit3_end_cache.len() < 16_384
            {
                match state.zero_cache.resolve(value, data_at) {
                    CanonicalHead::EmptyStream(end_byte) => (end_byte.min(value.len()), true),
                    CanonicalHead::Block(hb, hbit) => {
                        let limit = hb.saturating_add(state.bit3_probe_rem).min(value.len());
                        let skip = BIT3_DISC_SKIP_OUT.min(state.bit3_probe_out_rem);
                        let mut scratch = Vec::with_capacity(1);
                        state.bit3_reset_rem -= 1;
                        let (st, used, decoded) = inflate_deflate_from_bit_with_out(
                            value,
                            hb,
                            hbit,
                            limit,
                            &mut scratch,
                            1,
                            skip,
                            None,
                            false,
                            None,
                            &mut state.zero_cache,
                            &mut state.probe_dec,
                        );
                        state.bit3_probe_rem = state.bit3_probe_rem.saturating_sub(used.max(64));
                        state.bit3_probe_out_rem =
                            state.bit3_probe_out_rem.saturating_sub(decoded.max(1));
                        match st {
                            InflateStatus::StreamEnd => {
                                (hb.saturating_add(used).min(value.len()), true)
                            }
                            InflateStatus::Error => {
                                (hb.saturating_add(used).max(data_at).min(value.len()), true)
                            }
                            _ => (value.len(), true),
                        }
                    }
                }
            } else {
                (value.len(), false)
            };
            if should_cache && state.bit3_end_cache.len() < 16_384 {
                state.bit3_end_cache.insert(data_at, resolved);
            }
            resolved
        };
        LocalRes::Extractable(local_at, data_end)
    };

    let is_empty_dir_cd_rec = |pos: usize, n: usize, comp: usize, uncomp: usize| -> bool {
        comp == 0
            && uncomp == 0
            && n > 0
            && u16_at(pos + 8).is_some_and(|f| (f & 0x0008) == 0)
            && value.get(pos + 46 + n - 1) == Some(&b'/')
    };

    // Resolves the first valid extractable `PK\x03\x04` local header offset
    // reachable from `loc = (cd_start, base, cd_end)` across up to
    // `MAX_SCAN_RECORDS` contiguous CD records, with suffix memoization,
    // repeated-failure throttling, bounded free steps (including bounded O(N)
    // skips across valid 0-byte LFHs), and clamped-sentinel fast-skip.
    let cd_first_resolvable_local = |loc: CdLoc,
                                     state: &mut EocdProbeState,
                                     step_budget: &mut usize|
     -> ResolveRes {
        let (cd_start, base, cd_end) = loc;
        let (full_res, max_sentinel_xe) = if let Some(&cached) =
            state.cd_resolvable.get(&(cd_start, base))
        {
            let r = match cached.found {
                Some((lat, de)) => ResolveRes::Found(lat, de),
                None => ResolveRes::Exhausted,
            };
            (r, cached.max_sentinel_xe)
        } else {
            let mut pos = cd_start;
            let mut res = ResolveRes::Exhausted;
            let mut first_rec_pos: Option<usize> = None;
            let mut max_sxe = 0usize;
            let mut visited: Vec<usize> = Vec::new();
            let mut true_end = false;
            let mut free_dirs = 0usize;
            let prior_fails = state.cd_start_failures.get(&cd_start).copied().unwrap_or(0);
            let mut saw_valid_lfh = false;
            let mut hit_fail_cap = false;
            let mut charged_idx = 0usize;
            let mut mismatched_empty_refunds = 0usize;
            let mut run_start: Option<usize> = None;
            let mut run_len = 0usize;
            let mut run_sxe = 0usize;
            let flush_empty_run =
                |skip_map: &mut std::collections::HashMap<(usize, i128), (usize, usize)>,
                 rs: &mut Option<usize>,
                 rl: &mut usize,
                 rx: &mut usize,
                 next_target: usize| {
                    if let Some(start_p) = rs.take()
                        && *rl >= 2
                        && skip_map.len() < 16_384
                    {
                        skip_map.insert((start_p, base), (next_target, *rx));
                    }
                    *rl = 0;
                    *rx = 0;
                };
            for _step in 0..MAX_SCAN_RECORDS {
                if prior_fails >= 4 && !saw_valid_lfh && charged_idx >= 64 {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        pos,
                    );
                    hit_fail_cap = true;
                    break;
                }
                if !has_valid_cd_header(pos) {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        usize::MAX,
                    );
                    true_end = true;
                    break;
                }
                if !visited.is_empty()
                    && let Some(&cached) = state.cd_resolvable.get(&(pos, base))
                {
                    max_sxe = max_sxe.max(cached.max_sentinel_xe);
                    res = match cached.found {
                        Some((lat, de)) => {
                            flush_empty_run(
                                &mut state.cd_empty_skip,
                                &mut run_start,
                                &mut run_len,
                                &mut run_sxe,
                                pos,
                            );
                            first_rec_pos = cached.first_rec_pos;
                            ResolveRes::Found(lat, de)
                        }
                        None => {
                            run_sxe = run_sxe.max(cached.max_sentinel_xe);
                            flush_empty_run(
                                &mut state.cd_empty_skip,
                                &mut run_start,
                                &mut run_len,
                                &mut run_sxe,
                                usize::MAX,
                            );
                            true_end = true;
                            ResolveRes::Exhausted
                        }
                    };
                    break;
                }
                if let Some(&(skip_next, skip_sxe)) = state.cd_empty_skip.get(&(pos, base))
                    && (cd_end >= value.len() || skip_sxe <= cd_end)
                {
                    max_sxe = max_sxe.max(skip_sxe);
                    if run_start.is_none() {
                        run_start = Some(pos);
                    }
                    run_len = run_len.saturating_add(2);
                    run_sxe = run_sxe.max(skip_sxe);
                    if skip_next == usize::MAX {
                        flush_empty_run(
                            &mut state.cd_empty_skip,
                            &mut run_start,
                            &mut run_len,
                            &mut run_sxe,
                            usize::MAX,
                        );
                        true_end = true;
                        break;
                    }
                    if skip_next > pos {
                        pos = skip_next;
                        continue;
                    }
                }
                let (Some(method), Some(comp), Some(uncomp), Some(n), Some(x), Some(c), Some(lrel)) = (
                    u16_at(pos + 10),
                    u32_at(pos + 20),
                    u32_at(pos + 24),
                    u16_at(pos + 28),
                    u16_at(pos + 30),
                    u16_at(pos + 32),
                    u32_at(pos + 42),
                ) else {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        usize::MAX,
                    );
                    true_end = true;
                    break;
                };
                if free_dirs < 64
                    && state.free_cd_steps_rem > 0
                    && is_empty_dir_cd_rec(pos, n, comp, uncomp)
                {
                    free_dirs += 1;
                    state.free_cd_steps_rem -= 1;
                    visited.push(pos);
                    if run_start.is_none() {
                        run_start = Some(pos);
                    }
                    run_len += 1;
                    match pos
                        .checked_add(46)
                        .and_then(|p| p.checked_add(n))
                        .and_then(|p| p.checked_add(x))
                        .and_then(|p| p.checked_add(c))
                    {
                        Some(np) if np <= value.len() => {
                            pos = np;
                            continue;
                        }
                        _ => {
                            flush_empty_run(
                                &mut state.cd_empty_skip,
                                &mut run_start,
                                &mut run_len,
                                &mut run_sxe,
                                usize::MAX,
                            );
                            true_end = true;
                            break;
                        }
                    }
                }
                let charged_step = if charged_idx >= 4 || state.free_cd_steps_rem == 0 {
                    if *step_budget == 0 {
                        flush_empty_run(
                            &mut state.cd_empty_skip,
                            &mut run_start,
                            &mut run_len,
                            &mut run_sxe,
                            pos,
                        );
                        res = ResolveRes::Truncated;
                        break;
                    }
                    *step_budget -= 1;
                    true
                } else {
                    state.free_cd_steps_rem -= 1;
                    false
                };
                charged_idx += 1;
                visited.push(pos);
                let full_xs = pos.saturating_add(46).saturating_add(n).min(value.len());
                let full_xe = full_xs.saturating_add(x).min(value.len());
                let has_sentinel = uncomp == U32_MAX || comp == U32_MAX || lrel == U32_MAX;
                if has_sentinel {
                    max_sxe = max_sxe.max(full_xe);
                }
                let mut pairs = [(comp, lrel); 4];
                if has_sentinel {
                    let parsed = state.z64_extra.parse(
                        value,
                        full_xs,
                        full_xe,
                        uncomp == U32_MAX,
                        comp == U32_MAX,
                        lrel == U32_MAX,
                    );
                    for (slot, &(zc, zo)) in pairs.iter_mut().zip(parsed.iter()) {
                        if comp == U32_MAX
                            && let Some(cv) = zc
                        {
                            slot.0 = cv;
                        }
                        if lrel == U32_MAX
                            && let Some(ov) = zo
                        {
                            slot.1 = ov;
                        }
                    }
                }
                let mut empty_lfh_at: Option<usize> = None;
                for (i, &(ec, erel)) in pairs.iter().enumerate() {
                    if !pairs[..i].contains(&(ec, erel)) {
                        match resolve_local_offset(base, erel, method, ec, state) {
                            LocalRes::Extractable(lat, de) => {
                                saw_valid_lfh = true;
                                first_rec_pos = Some(pos);
                                res = ResolveRes::Found(lat, de);
                                break;
                            }
                            LocalRes::EmptyValidLfh(lat) => {
                                saw_valid_lfh = true;
                                if empty_lfh_at.is_none() {
                                    empty_lfh_at = Some(lat);
                                }
                            }
                            LocalRes::Invalid => {}
                        }
                    }
                }
                if matches!(res, ResolveRes::Found(_, _)) {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        pos,
                    );
                    break;
                }
                if run_start.is_none() {
                    run_start = Some(pos);
                }
                run_len += 1;
                if has_sentinel {
                    run_sxe = run_sxe.max(full_xe);
                }
                if charged_step
                    && let Some(elat) = empty_lfh_at
                    && state.free_empty_lfh_rem > 0
                    && !state.empty_lfh_pair_seen.contains(&(pos, elat))
                {
                    let meta_ok =
                        empty_lfh_meta_matches(pos, n, elat, &mut state.empty_meta_bytes_rem);
                    if meta_ok || mismatched_empty_refunds < 64 {
                        state.empty_lfh_pair_seen.insert((pos, elat));
                        if !meta_ok {
                            mismatched_empty_refunds += 1;
                        }
                        state.free_empty_lfh_rem -= 1;
                        *step_budget += 1;
                    }
                }
                match pos
                    .checked_add(46)
                    .and_then(|p| p.checked_add(n))
                    .and_then(|p| p.checked_add(x))
                    .and_then(|p| p.checked_add(c))
                {
                    Some(np) if np <= value.len() => pos = np,
                    _ => {
                        flush_empty_run(
                            &mut state.cd_empty_skip,
                            &mut run_start,
                            &mut run_len,
                            &mut run_sxe,
                            usize::MAX,
                        );
                        true_end = true;
                        break;
                    }
                }
            }
            if run_start.is_some() {
                flush_empty_run(
                    &mut state.cd_empty_skip,
                    &mut run_start,
                    &mut run_len,
                    &mut run_sxe,
                    pos,
                );
            }
            if !true_end && res == ResolveRes::Exhausted && hit_fail_cap {
                res = ResolveRes::Truncated;
            }
            if res != ResolveRes::Truncated {
                let found = match res {
                    ResolveRes::Found(lat, de) => Some((lat, de)),
                    _ => None,
                };
                if found.is_none() && state.cd_start_failures.len() < 4096 {
                    *state.cd_start_failures.entry(cd_start).or_insert(0) += 1;
                }
                let entry = CdResCache {
                    found,
                    first_rec_pos,
                    max_sentinel_xe: max_sxe,
                };
                if state.cd_resolvable.len() < 8192 {
                    state.cd_resolvable.insert((cd_start, base), entry);
                    if true_end || found.is_some() {
                        for &vp in visited.iter().skip(1) {
                            if state.cd_resolvable.len() >= 8192 {
                                break;
                            }
                            state.cd_resolvable.entry((vp, base)).or_insert(entry);
                        }
                    }
                }
            }
            (res, max_sxe)
        };
        if matches!(full_res, ResolveRes::Found(_, _))
            || cd_end >= value.len()
            || (full_res != ResolveRes::Truncated && max_sentinel_xe <= cd_end)
        {
            return full_res;
        }
        if let Some(&cached) = state.cd_clamped_resolvable.get(&(cd_start, base, cd_end)) {
            return match cached {
                Some((lat, de)) => ResolveRes::Found(lat, de),
                None => full_res,
            };
        }
        // Fallback: check Python `cd_end`-clamped ZIP64 extra view when
        // full view missed and at least one sentinel extra straddles `cd_end`.
        let mut pos = cd_start;
        let mut clamped_res = ResolveRes::Exhausted;
        for idx in 0..MAX_SCAN_RECORDS {
            if pos >= cd_end || !has_valid_cd_header(pos) {
                break;
            }
            if idx >= 4 || state.free_cd_steps_rem == 0 {
                if *step_budget == 0 {
                    clamped_res = ResolveRes::Truncated;
                    break;
                }
                *step_budget -= 1;
            } else {
                state.free_cd_steps_rem -= 1;
            }
            let (Some(method), Some(comp), Some(uncomp), Some(n), Some(x), Some(c), Some(lrel)) = (
                u16_at(pos + 10),
                u32_at(pos + 20),
                u32_at(pos + 24),
                u16_at(pos + 28),
                u16_at(pos + 30),
                u16_at(pos + 32),
                u32_at(pos + 42),
            ) else {
                break;
            };
            let full_xs = pos.saturating_add(46).saturating_add(n).min(value.len());
            let full_xe = full_xs.saturating_add(x).min(value.len());
            let has_sentinel = uncomp == U32_MAX || comp == U32_MAX || lrel == U32_MAX;
            if has_sentinel && full_xe > cd_end {
                let py_xs = pos.saturating_add(46).saturating_add(n).min(cd_end);
                let py_xe = py_xs.saturating_add(x).min(cd_end);
                let (zc, zo) = if py_xs < py_xe {
                    state.z64_extra.parse(
                        value,
                        py_xs,
                        py_xe,
                        uncomp == U32_MAX,
                        comp == U32_MAX,
                        lrel == U32_MAX,
                    )[1]
                } else {
                    (None, None)
                };
                let py_c = if comp == U32_MAX {
                    zc.unwrap_or(U32_MAX)
                } else {
                    comp
                };
                let py_o = if lrel == U32_MAX {
                    zo.unwrap_or(U32_MAX)
                } else {
                    lrel
                };
                if let LocalRes::Extractable(lat, de) =
                    resolve_local_offset(base, py_o, method, py_c, state)
                {
                    clamped_res = ResolveRes::Found(lat, de);
                    break;
                }
            }
            match pos
                .checked_add(46)
                .and_then(|p| p.checked_add(n))
                .and_then(|p| p.checked_add(x))
                .and_then(|p| p.checked_add(c))
            {
                Some(np) if np <= value.len() => pos = np,
                _ => break,
            }
        }
        if clamped_res != ResolveRes::Truncated && state.cd_clamped_resolvable.len() < 4096 {
            let v = match clamped_res {
                ResolveRes::Found(lat, de) => Some((lat, de)),
                _ => None,
            };
            state
                .cd_clamped_resolvable
                .insert((cd_start, base, cd_end), v);
        }
        if matches!(clamped_res, ResolveRes::Found(_, _)) {
            clamped_res
        } else if full_res == ResolveRes::Truncated || clamped_res == ResolveRes::Truncated {
            ResolveRes::Truncated
        } else {
            ResolveRes::Exhausted
        }
    };

    let cd_has_resolvable_local =
        |loc: CdLoc, state: &mut EocdProbeState, step_budget: &mut usize| -> bool {
            matches!(
                cd_first_resolvable_local(loc, state, step_budget),
                ResolveRes::Found(_, _)
            )
        };

    let is_self_interior = |cd_start: usize, eocd_pos: Option<usize>, lat: usize, de: usize| {
        (lat <= cd_start && cd_start < de) || eocd_pos.is_some_and(|ep| lat <= ep && ep < de)
    };

    #[derive(Clone, Copy)]
    struct BelowRes {
        best_any: Option<usize>,
        best_7z: Option<usize>,
        // Earliest `eocd_pos` at which a self-interior entry (rejected solely
        // because `lat <= eocd_pos < de`) could become valid; `usize::MAX` if
        // no such entry was seen.
        min_valid_eocd_pos: usize,
        hit_budget: bool,
    }

    // Checks whether `loc` resolves any non-self-interior extractable local
    // header strictly before `threshold` (and/or 7-Zip-valid local strictly
    // before `threshold_7z`).
    let cd_has_local_below = |loc: CdLoc,
                              threshold: usize,
                              threshold_7z: usize,
                              eocd_pos: Option<usize>,
                              find_min: bool,
                              state: &mut EocdProbeState,
                              step_budget: &mut usize|
     -> BelowRes {
        let (cd_start, base, cd_end) = loc;
        let mut best_any: Option<usize> = None;
        let mut best_7z: Option<usize> = None;
        let mut min_valid_eocd_pos = usize::MAX;
        let mut hit_budget = false;
        let is_done = |ba: Option<usize>, b7: Option<usize>| -> bool {
            if !find_min {
                return ba.is_some();
            }
            let any_done = ba == Some(0) || (ba.is_some() && ba == first_local_pos);
            let z7_done = threshold_7z == 0
                || marker_pos_7z.is_none()
                || b7 == Some(0)
                || (b7.is_some() && b7 == marker_pos_7z);
            any_done && z7_done
        };
        let mut consider = |lat: usize, de: usize| -> bool {
            if is_self_interior(cd_start, eocd_pos, lat, de) {
                let cd_interior = lat <= cd_start && cd_start < de;
                if !cd_interior
                    && eocd_pos.is_some_and(|ep| lat <= ep && ep < de)
                    && (lat < threshold
                        || (threshold_7z > 0 && lat < threshold_7z && is_7z_valid_lfh(lat)))
                {
                    min_valid_eocd_pos = min_valid_eocd_pos.min(de);
                }
                return false;
            }
            if lat < threshold {
                best_any = Some(best_any.map_or(lat, |b| b.min(lat)));
            }
            if threshold_7z > 0 && lat < threshold_7z && is_7z_valid_lfh(lat) {
                best_7z = Some(best_7z.map_or(lat, |b| b.min(lat)));
            }
            is_done(best_any, best_7z)
        };
        match cd_first_resolvable_local(loc, state, step_budget) {
            ResolveRes::Exhausted => {
                return BelowRes {
                    best_any: None,
                    best_7z: None,
                    min_valid_eocd_pos: usize::MAX,
                    hit_budget: false,
                };
            }
            ResolveRes::Found(lat, de) => {
                if consider(lat, de) {
                    return BelowRes {
                        best_any,
                        best_7z,
                        min_valid_eocd_pos,
                        hit_budget: false,
                    };
                }
            }
            ResolveRes::Truncated => {
                hit_budget = true;
            }
        }
        let mut pos = if let Some(&c) = state.cd_resolvable.get(&(cd_start, base))
            && let Some(fp) = c.first_rec_pos
            && !(cd_end < value.len() && c.max_sentinel_xe > cd_end)
        {
            fp
        } else {
            cd_start
        };
        let mut mismatched_empty_refunds = 0usize;
        let mut run_start: Option<usize> = None;
        let mut run_len = 0usize;
        let mut run_sxe = 0usize;
        let flush_empty_run =
            |skip_map: &mut std::collections::HashMap<(usize, i128), (usize, usize)>,
             rs: &mut Option<usize>,
             rl: &mut usize,
             rx: &mut usize,
             next_target: usize| {
                if let Some(start_p) = rs.take()
                    && *rl >= 2
                    && skip_map.len() < 16_384
                {
                    skip_map.insert((start_p, base), (next_target, *rx));
                }
                *rl = 0;
                *rx = 0;
            };
        for idx in 0..MAX_SCAN_RECORDS {
            if !has_valid_cd_header(pos) {
                flush_empty_run(
                    &mut state.cd_empty_skip,
                    &mut run_start,
                    &mut run_len,
                    &mut run_sxe,
                    usize::MAX,
                );
                break;
            }
            if let Some(&(skip_next, skip_sxe)) = state.cd_empty_skip.get(&(pos, base))
                && (cd_end >= value.len() || skip_sxe <= cd_end)
            {
                if run_start.is_none() {
                    run_start = Some(pos);
                }
                run_len = run_len.saturating_add(2);
                run_sxe = run_sxe.max(skip_sxe);
                if skip_next == usize::MAX {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        usize::MAX,
                    );
                    break;
                }
                if skip_next > pos {
                    pos = skip_next;
                    continue;
                }
            }
            let charged_step = if idx >= 4 || state.free_cd_steps_rem == 0 {
                if *step_budget == 0 {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        pos,
                    );
                    hit_budget = true;
                    break;
                }
                *step_budget -= 1;
                true
            } else {
                state.free_cd_steps_rem -= 1;
                false
            };
            let (Some(method), Some(comp), Some(uncomp), Some(n), Some(x), Some(c), Some(lrel)) = (
                u16_at(pos + 10),
                u32_at(pos + 20),
                u32_at(pos + 24),
                u16_at(pos + 28),
                u16_at(pos + 30),
                u16_at(pos + 32),
                u32_at(pos + 42),
            ) else {
                flush_empty_run(
                    &mut state.cd_empty_skip,
                    &mut run_start,
                    &mut run_len,
                    &mut run_sxe,
                    usize::MAX,
                );
                break;
            };
            let full_xs = pos.saturating_add(46).saturating_add(n).min(value.len());
            let full_xe = full_xs.saturating_add(x).min(value.len());
            let has_sentinel = uncomp == U32_MAX || comp == U32_MAX || lrel == U32_MAX;
            let mut pairs = [(comp, lrel); 4];
            if has_sentinel {
                let parsed = state.z64_extra.parse(
                    value,
                    full_xs,
                    full_xe,
                    uncomp == U32_MAX,
                    comp == U32_MAX,
                    lrel == U32_MAX,
                );
                for (slot, &(zc, zo)) in pairs.iter_mut().zip(parsed.iter()) {
                    if comp == U32_MAX
                        && let Some(cv) = zc
                    {
                        slot.0 = cv;
                    }
                    if lrel == U32_MAX
                        && let Some(ov) = zo
                    {
                        slot.1 = ov;
                    }
                }
            }
            let mut empty_lfh_at: Option<usize> = None;
            let mut saw_extractable = false;
            for (i, &(ec, erel)) in pairs.iter().enumerate() {
                if !pairs[..i].contains(&(ec, erel)) {
                    match resolve_local_offset(base, erel, method, ec, state) {
                        LocalRes::Extractable(lat, de) => {
                            saw_extractable = true;
                            if consider(lat, de) {
                                flush_empty_run(
                                    &mut state.cd_empty_skip,
                                    &mut run_start,
                                    &mut run_len,
                                    &mut run_sxe,
                                    pos,
                                );
                                return BelowRes {
                                    best_any,
                                    best_7z,
                                    min_valid_eocd_pos,
                                    hit_budget,
                                };
                            }
                        }
                        LocalRes::EmptyValidLfh(lat) => {
                            if empty_lfh_at.is_none() {
                                empty_lfh_at = Some(lat);
                            }
                        }
                        LocalRes::Invalid => {}
                    }
                }
            }
            if has_sentinel && pos < cd_end && cd_end < value.len() && full_xe > cd_end {
                let py_xs = pos.saturating_add(46).saturating_add(n).min(cd_end);
                let py_xe = py_xs.saturating_add(x).min(cd_end);
                let (zc, zo) = if py_xs < py_xe {
                    state.z64_extra.parse(
                        value,
                        py_xs,
                        py_xe,
                        uncomp == U32_MAX,
                        comp == U32_MAX,
                        lrel == U32_MAX,
                    )[1]
                } else {
                    (None, None)
                };
                let py_c = if comp == U32_MAX {
                    zc.unwrap_or(U32_MAX)
                } else {
                    comp
                };
                let py_o = if lrel == U32_MAX {
                    zo.unwrap_or(U32_MAX)
                } else {
                    lrel
                };
                if let LocalRes::Extractable(lat, de) =
                    resolve_local_offset(base, py_o, method, py_c, state)
                {
                    saw_extractable = true;
                    if consider(lat, de) {
                        flush_empty_run(
                            &mut state.cd_empty_skip,
                            &mut run_start,
                            &mut run_len,
                            &mut run_sxe,
                            pos,
                        );
                        return BelowRes {
                            best_any,
                            best_7z,
                            min_valid_eocd_pos,
                            hit_budget,
                        };
                    }
                }
            }
            if saw_extractable {
                flush_empty_run(
                    &mut state.cd_empty_skip,
                    &mut run_start,
                    &mut run_len,
                    &mut run_sxe,
                    pos,
                );
            } else {
                if run_start.is_none() {
                    run_start = Some(pos);
                }
                run_len += 1;
                if has_sentinel {
                    run_sxe = run_sxe.max(full_xe);
                }
            }
            if charged_step
                && let Some(elat) = empty_lfh_at
                && state.free_empty_lfh_rem > 0
                && !state.empty_lfh_pair_seen.contains(&(pos, elat))
            {
                let meta_ok = empty_lfh_meta_matches(pos, n, elat, &mut state.empty_meta_bytes_rem);
                if meta_ok || mismatched_empty_refunds < 64 {
                    state.empty_lfh_pair_seen.insert((pos, elat));
                    if !meta_ok {
                        mismatched_empty_refunds += 1;
                    }
                    state.free_empty_lfh_rem -= 1;
                    *step_budget += 1;
                }
            }
            match pos
                .checked_add(46)
                .and_then(|p| p.checked_add(n))
                .and_then(|p| p.checked_add(x))
                .and_then(|p| p.checked_add(c))
            {
                Some(np) if np <= value.len() => pos = np,
                _ => {
                    flush_empty_run(
                        &mut state.cd_empty_skip,
                        &mut run_start,
                        &mut run_len,
                        &mut run_sxe,
                        usize::MAX,
                    );
                    break;
                }
            }
        }
        if run_start.is_some() {
            flush_empty_run(
                &mut state.cd_empty_skip,
                &mut run_start,
                &mut run_len,
                &mut run_sxe,
                pos,
            );
        }
        BelowRes {
            best_any,
            best_7z,
            min_valid_eocd_pos,
            hit_budget,
        }
    };

    // Explicit `z64_rel` may lie anywhere within `value.len()` (including
    // after `loc_at`, matching Go `archive/zip`), while backward `loc_at - 56`
    // and extended-sector lookups are bounded by `loc_at`.
    let has_z64_eocd_at = |cand: usize, limit: usize| -> bool {
        cand.checked_add(56).is_some_and(|e| e <= limit)
            && value.get(cand..cand + 4) == Some(Z64_EOCD)
    };

    // Matches OpenJDK `java.util.zip.ZipFile$Source.findEND` validation order:
    // 1. For non-exact-EOF (`!is_exact`) EOCDs, validate 32-bit `cenpos =
    //    eocd_at - e32_size >= 0`, `locpos = cenpos - e32_offset >= 0`, 4-byte
    //    `PK\x01\x02` at `cenpos`, and 4-byte `PK\x03\x04` at `locpos` BEFORE
    //    probing ZIP64.
    // 2. Unconditionally probe `PK\x06\x07` at `eocd_at - 20`, read `PK\x06\x06`
    //    at explicit `ZIP64_LOCOFF` (`z64_rel`), verify 64/32-bit consistency,
    //    and override `(cd_limit, cd_size, cd_offset)` with `(z64_rel, z_sz, z_off)`.
    // 3. Do NOT re-check `LOCSIG` at post-ZIP64 `locpos` (OpenJDK skips it
    //    after ZIP64 override, matching positive-base SFX ZIP64 archives).
    let java_valid_cd = |eocd_at: usize, is_exact: bool| -> Option<CdLoc> {
        let e32_total = u16_at(eocd_at + 10)?;
        let e32_size = u32_at(eocd_at + 12)?;
        let e32_offset = u32_at(eocd_at + 16)?;
        if !is_exact {
            let cenpos32 = eocd_at.checked_sub(e32_size)?;
            let locpos32 = cenpos32.checked_sub(e32_offset)?;
            if value.get(cenpos32..cenpos32 + 4) != Some(CD)
                || value.get(locpos32..locpos32 + 4) != Some(LOCAL)
            {
                return None;
            }
        }
        let mut cd_limit = eocd_at;
        let mut cd_size = e32_size;
        let mut cd_offset = e32_offset;
        if let Some(loc_at) = eocd_at.checked_sub(20)
            && value.get(loc_at..loc_at + 4) == Some(Z64_LOC)
            && let Some(z64_rel) = u64_at(loc_at + 8)
            && has_z64_eocd_at(z64_rel, value.len())
            && let (Some(z_total), Some(z_sz), Some(z_off)) = (
                u64_at(z64_rel + 32),
                u64_at(z64_rel + 40),
                u64_at(z64_rel + 48),
            )
            && (z_sz == e32_size || e32_size == U32_MAX)
            && (z_off == e32_offset || e32_offset == U32_MAX)
            && (z_total == e32_total || e32_total == 0xFFFF)
        {
            cd_limit = z64_rel;
            cd_size = z_sz;
            cd_offset = z_off;
        }
        if cd_size == 0 {
            return None;
        }
        let cenpos = cd_limit.checked_sub(cd_size)?;
        if cenpos > i64::MAX as usize {
            return None;
        }
        let locpos = (cenpos as i64).wrapping_sub((cd_offset as u64) as i64);
        if locpos < 0 {
            return None;
        }
        if has_valid_cd_header(cenpos) {
            Some((
                cenpos,
                locpos as i128,
                cenpos.saturating_add(cd_size).min(value.len()),
            ))
        } else {
            None
        }
    };

    // Emit `base == 0` (Go `archive/zip`), signed `base = start - cd_offset`
    // (Python `zipfile` / Info-ZIP / Java), Info-ZIP `base = 0` at `sfx_start`,
    // and 7-Zip SFX `marker_pos_7z` / `marker_pos_7z_span` bounds (both at
    // `mp + cd_offset` and at `sfx_start`). Returns `(first_primary,
    // companion_primaries)`, computing resolvability at most once per candidate.
    let push_cd_bounds = |cd_size: usize,
                          cd_offset: usize,
                          cd_limit: usize,
                          state: &mut EocdProbeState,
                          step_budget: &mut usize,
                          push_loc: &mut dyn FnMut(CdLoc)|
     -> (Option<CdLoc>, Vec<CdLoc>) {
        let go_cand = if cd_offset < value.len() && has_valid_cd_header(cd_offset) {
            let go_end = if cd_size > 0 {
                cd_offset.saturating_add(cd_size).min(value.len())
            } else {
                value.len()
            };
            Some((cd_offset, 0i128, go_end))
        } else {
            None
        };
        let sfx_cand = if cd_size > 0
            && let Some(start) = cd_limit.checked_sub(cd_size)
            && has_valid_cd_header(start)
        {
            let base = (start as i128) - ((cd_offset as u64) as i64 as i128);
            let sfx_end = start.saturating_add(cd_size).min(value.len());
            Some((start, base, sfx_end))
        } else {
            None
        };
        let iz_zero_cand = if let Some((start, base, sfx_end)) = sfx_cand
            && base != 0
        {
            Some((start, 0i128, sfx_end))
        } else {
            None
        };
        let sfx_marker_cand = |mp_opt: Option<usize>| -> Option<CdLoc> {
            let mp = mp_opt?;
            if mp == 0 {
                return None;
            }
            let (start, base, sfx_end) = sfx_cand?;
            if base == mp as i128 {
                return None;
            }
            Some((start, mp as i128, sfx_end))
        };
        let marker_cand = |mp_opt: Option<usize>| -> Option<CdLoc> {
            let mp = mp_opt?;
            if mp == 0 {
                return None;
            }
            let start = mp.checked_add(cd_offset)?;
            if !has_valid_cd_header(start) {
                return None;
            }
            let mend = if cd_size > 0 {
                start.saturating_add(cd_size).min(value.len())
            } else {
                value.len()
            };
            Some((start, mp as i128, mend))
        };
        let m7z_cand = marker_cand(marker_pos_7z);
        let m7z_span_cand = marker_cand(marker_pos_7z_span);
        let sfx_m7z_cand = sfx_marker_cand(marker_pos_7z);
        let sfx_m7z_span_cand = sfx_marker_cand(marker_pos_7z_span);

        let mut ordered: Vec<CdLoc> = Vec::with_capacity(8);
        let cands = if sfx_cand.is_some_and(|(_, base, _)| base < 0) {
            [
                sfx_cand,
                go_cand,
                iz_zero_cand,
                m7z_cand,
                m7z_span_cand,
                sfx_m7z_cand,
                sfx_m7z_span_cand,
            ]
        } else {
            [
                go_cand,
                sfx_cand,
                iz_zero_cand,
                m7z_cand,
                m7z_span_cand,
                sfx_m7z_cand,
                sfx_m7z_span_cand,
            ]
        };
        for c in cands.into_iter().flatten() {
            if !ordered.contains(&c) {
                ordered.push(c);
            }
        }
        let mut res_cache: [Option<ResolveRes>; 8] = [None; 8];
        let get_res = |cache: &mut [Option<ResolveRes>; 8],
                       idx: usize,
                       loc: CdLoc,
                       st: &mut EocdProbeState,
                       sb: &mut usize| {
            if let Some(r) = cache[idx] {
                r
            } else {
                let r = cd_first_resolvable_local(loc, st, sb);
                cache[idx] = Some(r);
                r
            }
        };
        if ordered.len() > 1 {
            let first = ordered[0];
            let first_complete = has_complete_cd_record(first.0);
            let first_res = matches!(
                get_res(&mut res_cache, 0, first, state, step_budget),
                ResolveRes::Found(_, _)
            );
            if !first_complete || !first_res {
                let mut swap_idx: Option<usize> = None;
                for (i, &c) in ordered.iter().enumerate().skip(1) {
                    if has_complete_cd_record(c.0)
                        && matches!(
                            get_res(&mut res_cache, i, c, state, step_budget),
                            ResolveRes::Found(_, _)
                        )
                    {
                        swap_idx = Some(i);
                        break;
                    }
                }
                if swap_idx.is_none() {
                    for (i, &c) in ordered.iter().enumerate().skip(1) {
                        if matches!(
                            get_res(&mut res_cache, i, c, state, step_budget),
                            ResolveRes::Found(_, _)
                        ) {
                            swap_idx = Some(i);
                            break;
                        }
                    }
                }
                if swap_idx.is_none() && !first_complete {
                    for (i, &c) in ordered.iter().enumerate().skip(1) {
                        if has_complete_cd_record(c.0) {
                            swap_idx = Some(i);
                            break;
                        }
                    }
                }
                if let Some(si) = swap_idx {
                    ordered.swap(0, si);
                    res_cache.swap(0, si);
                }
            }
        }
        let first_prim = ordered.first().copied();
        let mut companions: Vec<CdLoc> = Vec::new();
        for (i, &c) in ordered.iter().enumerate().skip(1) {
            if !matches!(
                get_res(&mut res_cache, i, c, state, step_budget),
                ResolveRes::Exhausted
            ) {
                companions.push(c);
            }
        }
        for c in ordered {
            push_loc(c);
        }
        (first_prim, companions)
    };

    // Lazily pre-index `PK\x06\x06` markers across the entire buffer by their
    // exact target `loc_at = cand + 12 + rec_sz` (`rec_sz >= 44`, i.e.,
    // `span >= 56`, requiring `PK\x06\x07` at `target_loc`).
    let min_eocd_pos = value.len().saturating_sub(MAX_EOCD_WINDOW);
    let get_z64_cands = |loc_at: usize, state: &mut EocdProbeState| -> Option<Vec<usize>> {
        let map = state.z64_by_loc.get_or_insert_with(|| {
            let mut m: std::collections::HashMap<usize, Vec<usize>> =
                std::collections::HashMap::new();
            let scan_hi = value.len().saturating_sub(55);
            for cand in 0..scan_hi {
                if value.get(cand..cand + 4) == Some(Z64_EOCD)
                    && let Some(rec_sz) = u64_at(cand + 4)
                    && let Some(span) = rec_sz.checked_add(12)
                    && span >= 56
                    && let Some(target_loc) = cand.checked_add(span)
                    && target_loc <= value.len().saturating_sub(20)
                    && value.get(target_loc..target_loc + 4) == Some(Z64_LOC)
                {
                    m.entry(target_loc).or_default().push(cand);
                }
            }
            m
        });
        map.get(&loc_at).cloned()
    };

    // Resolve distinct `(cd_start, signed_base, cd_end)` locations from a
    // candidate EOCD. Always evaluates ZIP64 before 32-bit EOCD fields while
    // reserving slots for 32-bit primaries so ZIP64 Tiers 1–3 can never evict
    // Go/32-bit interpretations.
    let resolve_cd_list = |eocd_at: usize,
                           state: &mut EocdProbeState,
                           step_budget: &mut usize|
     -> (Vec<CdLoc>, Vec<CdLoc>) {
        const Z64_LOCS_CAP: usize = MAX_EOCD_CDS - 8;
        let mut locs: Vec<CdLoc> = Vec::new();
        let mut extras: Vec<CdLoc> = Vec::new();
        let push_unique = |locs: &mut Vec<CdLoc>, cap: usize, loc: CdLoc| {
            if locs.contains(&loc) {
                return;
            }
            if locs.len() < cap.min(MAX_EOCD_CDS) {
                locs.push(loc);
            }
        };
        let push_extra = |extras: &mut Vec<CdLoc>, loc: CdLoc| {
            if extras.len() < MAX_EOCD_CDS && !extras.contains(&loc) {
                extras.push(loc);
            }
        };
        let (Some(e32_size), Some(e32_offset)) = (u32_at(eocd_at + 12), u32_at(eocd_at + 16))
        else {
            return (locs, extras);
        };

        if let Some(loc_at) = eocd_at.checked_sub(20)
            && value.get(loc_at..loc_at + 4) == Some(Z64_LOC)
            && let Some(z64_rel) = u64_at(loc_at + 8)
        {
            let emit_z64 = |at: usize,
                            tier_limit: usize,
                            locs: &mut Vec<CdLoc>,
                            extras: &mut Vec<CdLoc>,
                            state: &mut EocdProbeState,
                            sb: &mut usize|
             -> usize {
                let before = locs.len();
                let tier_cap = before.saturating_add(tier_limit).min(Z64_LOCS_CAP);
                let mut push_z = |loc| push_unique(locs, tier_cap, loc);
                if let (Some(z_sz), Some(z_off)) = (u64_at(at + 40), u64_at(at + 48)) {
                    let (p1, comps1) = push_cd_bounds(z_sz, z_off, at, state, sb, &mut push_z);
                    if before > 0
                        && let Some(p) = p1
                        && !matches!(
                            cd_first_resolvable_local(p, state, sb),
                            ResolveRes::Exhausted
                        )
                    {
                        push_extra(extras, p);
                    }
                    for c in comps1 {
                        push_extra(extras, c);
                    }
                    let sfx_base = (at as i128) - ((z64_rel as u64) as i64 as i128);
                    let start_u64 = (sfx_base as u64).wrapping_add(z_off as u64);
                    if let Ok(start) = usize::try_from(start_u64)
                        && has_valid_cd_header(start)
                    {
                        let sfx_end = if z_sz > 0 {
                            start.saturating_add(z_sz).min(value.len())
                        } else {
                            value.len()
                        };
                        let sfx_loc = (start, sfx_base, sfx_end);
                        push_z(sfx_loc);
                        if !matches!(
                            cd_first_resolvable_local(sfx_loc, state, sb),
                            ResolveRes::Exhausted
                        ) {
                            push_extra(extras, sfx_loc);
                        }
                    }
                    let mix_sz = if e32_size == U32_MAX { z_sz } else { e32_size };
                    let mix_off = if e32_offset == U32_MAX {
                        z_off
                    } else {
                        e32_offset
                    };
                    if (mix_sz, mix_off) != (z_sz, z_off) {
                        let (p2, comps2) =
                            push_cd_bounds(mix_sz, mix_off, at, state, sb, &mut push_z);
                        if let Some(p) = p2
                            && !matches!(
                                cd_first_resolvable_local(p, state, sb),
                                ResolveRes::Exhausted
                            )
                        {
                            push_extra(extras, p);
                        }
                        for c in comps2 {
                            push_extra(extras, c);
                        }
                    }
                }
                locs.len() - before
            };

            // Tier 1: explicit `z64_rel` (anywhere in `0..=value.len()-56`).
            if has_z64_eocd_at(z64_rel, value.len()) {
                emit_z64(z64_rel, 12, &mut locs, &mut extras, state, step_budget);
            }
            // Tier 2: fixed `loc_at - 56` (standard/SFX ZIP64 EOCD).
            let fixed_opt = loc_at.checked_sub(56);
            if let Some(fixed_at) = fixed_opt
                && fixed_at != z64_rel
                && has_z64_eocd_at(fixed_at, loc_at)
            {
                emit_z64(fixed_at, 12, &mut locs, &mut extras, state, step_budget);
            }

            // Tier 3: direct 7-Zip/32-bit-base SFX ZIP64 probes plus
            // extended-sector ZIP64 EOCDs targeting `loc_at`, with independent
            // per-direction failure budgets and reserved 32-bit capacity.
            let mut tier3_budget = (*step_budget).min(4_096);
            let tier3_start = tier3_budget;
            let mut direct_failed = 0usize;
            let mut probed: [Option<usize>; 8] = [None; 8];
            let mut probed_len = 0usize;
            let mut try_tier3 = |cand: usize,
                                 limit: usize,
                                 require_local_below: bool,
                                 failed_cnt: &mut usize,
                                 locs: &mut Vec<CdLoc>,
                                 extras: &mut Vec<CdLoc>,
                                 state: &mut EocdProbeState,
                                 tb: &mut usize|
             -> bool {
                if locs.len() >= Z64_LOCS_CAP
                    || probed_len >= probed.len()
                    || *failed_cnt >= 8
                    || cand == z64_rel
                    || Some(cand) == fixed_opt
                    || probed[..probed_len].contains(&Some(cand))
                    || !has_z64_eocd_at(cand, limit)
                {
                    return false;
                }
                let before = locs.len();
                let extras_before = extras.len();
                if emit_z64(cand, 12, locs, extras, state, tb) > 0 {
                    let ok = if require_local_below {
                        locs[before..].iter().any(|&l| {
                            cd_has_local_below(l, cand, 0, None, false, state, tb)
                                .best_any
                                .is_some()
                                || matches!(
                                    cd_first_resolvable_local(l, state, tb),
                                    ResolveRes::Truncated
                                )
                        })
                    } else {
                        locs[before..].iter().any(|&l| {
                            !matches!(
                                cd_first_resolvable_local(l, state, tb),
                                ResolveRes::Exhausted
                            )
                        })
                    };
                    if ok {
                        probed[probed_len] = Some(cand);
                        probed_len += 1;
                        return true;
                    }
                    *failed_cnt += 1;
                    locs.truncate(before);
                    extras.truncate(extras_before);
                } else {
                    extras.truncate(extras_before);
                }
                false
            };

            for mp in [marker_pos_7z, marker_pos_7z_span, first_local_pos]
                .into_iter()
                .flatten()
            {
                if let Some(cand) = mp.checked_add(z64_rel) {
                    try_tier3(
                        cand,
                        value.len(),
                        false,
                        &mut direct_failed,
                        &mut locs,
                        &mut extras,
                        state,
                        &mut tier3_budget,
                    );
                }
            }
            if e32_size != U32_MAX
                && e32_offset != U32_MAX
                && let Some(cand) = eocd_at
                    .checked_sub(e32_size)
                    .and_then(|s| s.checked_sub(e32_offset))
                    .and_then(|p| p.checked_add(z64_rel))
            {
                try_tier3(
                    cand,
                    value.len(),
                    false,
                    &mut direct_failed,
                    &mut locs,
                    &mut extras,
                    state,
                    &mut tier3_budget,
                );
            }

            if let Some(fixed_at) = fixed_opt
                && locs.len() < Z64_LOCS_CAP
                && let Some(cands) = get_z64_cands(loc_at, state)
            {
                let cand_has_any_cd = |cand: usize| -> bool {
                    let (Some(z_sz), Some(z_off)) = (u64_at(cand + 40), u64_at(cand + 48)) else {
                        return false;
                    };
                    let check_pair = |sz: usize, off: usize| -> bool {
                        (off < value.len() && has_valid_cd_header(off))
                            || (sz > 0 && cand.checked_sub(sz).is_some_and(has_valid_cd_header))
                            || [marker_pos_7z, marker_pos_7z_span]
                                .into_iter()
                                .flatten()
                                .any(|mp| {
                                    mp > 0 && mp.checked_add(off).is_some_and(has_valid_cd_header)
                                })
                    };
                    if check_pair(z_sz, z_off) {
                        return true;
                    }
                    let sfx_base = (cand as i128) - ((z64_rel as u64) as i64 as i128);
                    let start_u64 = (sfx_base as u64).wrapping_add(z_off as u64);
                    if usize::try_from(start_u64).is_ok_and(has_valid_cd_header) {
                        return true;
                    }
                    let mix_sz = if e32_size == U32_MAX { z_sz } else { e32_size };
                    let mix_off = if e32_offset == U32_MAX {
                        z_off
                    } else {
                        e32_offset
                    };
                    (mix_sz, mix_off) != (z_sz, z_off) && check_pair(mix_sz, mix_off)
                };
                let valid_cands: Vec<usize> = cands
                    .into_iter()
                    .filter(|&cand| cand < fixed_at && cand != z64_rel && cand_has_any_cd(cand))
                    .collect();
                let has_sfx_marker = |cand: usize| -> bool {
                    cand.checked_sub(z64_rel).is_some_and(|b| {
                        value.get(b..b + 4) == Some(LOCAL)
                            || (matches!(value.get(b..b + 4), Some(DATA_DESC) | Some(b"PK00"))
                                && value.get(b + 4..b + 8) == Some(LOCAL))
                    })
                };
                // Loops 1a/2a: prioritize SFX-marker-backed exact-chain candidates
                // from both directions with independent failure counters.
                let mut rev_fail = 0usize;
                for &cand in valid_cands.iter().rev() {
                    if let (Some(z_sz), Some(z_off)) = (u64_at(cand + 40), u64_at(cand + 48))
                        && z_off.checked_add(z_sz) == Some(z64_rel)
                        && has_sfx_marker(cand)
                        && try_tier3(
                            cand,
                            loc_at,
                            true,
                            &mut rev_fail,
                            &mut locs,
                            &mut extras,
                            state,
                            &mut tier3_budget,
                        )
                    {
                        break;
                    }
                }
                let mut fwd_fail = 0usize;
                for &cand in &valid_cands {
                    if let (Some(z_sz), Some(z_off)) = (u64_at(cand + 40), u64_at(cand + 48))
                        && z_off.checked_add(z_sz) == Some(z64_rel)
                        && has_sfx_marker(cand)
                        && try_tier3(
                            cand,
                            loc_at,
                            true,
                            &mut fwd_fail,
                            &mut locs,
                            &mut extras,
                            state,
                            &mut tier3_budget,
                        )
                    {
                        break;
                    }
                }
                // Loops 1b/2b: general exact-chain candidates (`z_off + z_sz == z64_rel`).
                let mut rev_fail2 = 0usize;
                for &cand in valid_cands.iter().rev() {
                    if let (Some(z_sz), Some(z_off)) = (u64_at(cand + 40), u64_at(cand + 48))
                        && z_off.checked_add(z_sz) == Some(z64_rel)
                        && try_tier3(
                            cand,
                            loc_at,
                            true,
                            &mut rev_fail2,
                            &mut locs,
                            &mut extras,
                            state,
                            &mut tier3_budget,
                        )
                    {
                        break;
                    }
                }
                let mut fwd_fail2 = 0usize;
                for &cand in &valid_cands {
                    if let (Some(z_sz), Some(z_off)) = (u64_at(cand + 40), u64_at(cand + 48))
                        && z_off.checked_add(z_sz) == Some(z64_rel)
                        && try_tier3(
                            cand,
                            loc_at,
                            true,
                            &mut fwd_fail2,
                            &mut locs,
                            &mut extras,
                            state,
                            &mut tier3_budget,
                        )
                    {
                        break;
                    }
                }
                // Loops 3/4: general extended-sector candidates (`rev` and `fwd`).
                let mut rev_fail3 = 0usize;
                for &cand in valid_cands.iter().rev() {
                    if try_tier3(
                        cand,
                        loc_at,
                        false,
                        &mut rev_fail3,
                        &mut locs,
                        &mut extras,
                        state,
                        &mut tier3_budget,
                    ) {
                        break;
                    }
                }
                let mut fwd_fail3 = 0usize;
                for &cand in &valid_cands {
                    if try_tier3(
                        cand,
                        loc_at,
                        false,
                        &mut fwd_fail3,
                        &mut locs,
                        &mut extras,
                        state,
                        &mut tier3_budget,
                    ) {
                        break;
                    }
                }
                // Loop 5: bounded fallback when no candidate passed local-below/
                // resolvable checks (tries at most one from each end).
                if probed_len == 0 && locs.len() < Z64_LOCS_CAP {
                    if let Some(&cand) = valid_cands.last() {
                        emit_z64(cand, 12, &mut locs, &mut extras, state, &mut tier3_budget);
                    }
                    if let Some(&cand) = valid_cands.first()
                        && valid_cands.len() > 1
                        && locs.len() < Z64_LOCS_CAP
                    {
                        emit_z64(cand, 12, &mut locs, &mut extras, state, &mut tier3_budget);
                    }
                }
            }
            *step_budget = step_budget.saturating_sub(tier3_start - tier3_budget);
        }

        let z64_count = locs.len();
        let before_32 = locs.len();
        let tier_cap = before_32.saturating_add(8);
        let mut push_32 = |loc| push_unique(&mut locs, tier_cap, loc);
        let (prim32, comps32) = push_cd_bounds(
            e32_size,
            e32_offset,
            eocd_at,
            state,
            step_budget,
            &mut push_32,
        );
        // Place 32-bit `prim32` at the front of `extras` so Go/32-bit
        // interpretations are never evicted behind excess ZIP64 Tier-2/3 extras.
        if z64_count > 0
            && let Some(p32) = prim32
            && locs.first() != Some(&p32)
        {
            extras.retain(|e| e != &p32);
            if extras.len() >= MAX_EOCD_CDS {
                extras.pop();
            }
            extras.insert(0, p32);
        }
        for c32 in comps32 {
            if locs.first() != Some(&c32) {
                push_extra(&mut extras, c32);
            }
        }
        extras.retain(|e| locs.first() != Some(e));
        (locs, extras)
    };

    // Cumulative compressed-input budget for the local-header fallback path.
    let max_in = value.len();

    // 1. Authoritative Central Directory path:
    //    - Reverse scan across the last `MAX_EOCD_WINDOW` = 128 KiB with
    //      per-EOCD budget caps and isolated in-bounds vs truncated budgets.
    //    - Fast pre-window reverse scan across `0..min_eocd_pos` for the
    //      rightmost resolvable in-bounds EOCD when trailing data > 128 KiB.
    //    - Forward `O(N)` scan across `0..=value.len() - 22` tracking leftmost
    //      resolvable, 7-Zip-valid (`is_7z_valid_lfh`), dedicated enclosing
    //      `best_min`/`best_7z`, and truncated-comment enclosing archives.
    if value.len() >= 22 {
        const PER_EOCD_BUDGET: usize = 2_048;
        let mut exact_locs: Vec<CdLoc> = Vec::new();
        let mut exact_has_go_complete = false;
        let mut go_exact_primary: Option<CdLoc> = None;
        let mut resolvable_exact_locs: Vec<CdLoc> = Vec::new();
        let mut trailing_locs: Vec<CdLoc> = Vec::new();
        let mut resolvable_trailing_locs: Vec<CdLoc> = Vec::new();
        let mut java_trailing_locs: Vec<CdLoc> = Vec::new();
        let mut truncated_locs: Vec<CdLoc> = Vec::new();
        let mut resolvable_truncated_locs: Vec<CdLoc> = Vec::new();
        let mut last_pre_window_res_locs: Vec<CdLoc> = Vec::new();
        let mut first_eocd_locs: Vec<CdLoc> = Vec::new();
        let mut first_res_eocd_locs: Vec<CdLoc> = Vec::new();
        let mut first_res_min_local: Option<usize> = None;
        let mut first_7z_res_eocd_locs: Vec<CdLoc> = Vec::new();
        let mut first_7z_min_local: Option<usize> = None;
        let mut enclosing_first_two: Vec<(Vec<CdLoc>, Vec<CdLoc>)> = Vec::new();
        let mut enclosing_best_min: Option<(Vec<CdLoc>, Vec<CdLoc>)> = None;
        let mut enclosing_best_7z: Option<(Vec<CdLoc>, Vec<CdLoc>)> = None;
        let mut enclosing_seen: std::collections::HashMap<CdLoc, usize> =
            std::collections::HashMap::new();
        let mut enclosing_probes = 0usize;
        let mut enclosing_unres_probes = 0usize;
        let mut first_trunc_res_locs: Vec<CdLoc> = Vec::new();
        let mut first_trunc_res_min_local: Option<usize> = None;
        let mut enclosing_trunc_best: Option<(Vec<CdLoc>, Vec<CdLoc>)> = None;
        let mut enclosing_trunc_seen: std::collections::HashMap<CdLoc, usize> =
            std::collections::HashMap::new();
        let mut enclosing_trunc_probes = 0usize;
        let mut enclosing_trunc_unres = 0usize;
        let mut extra_primaries: Vec<CdLoc> = Vec::new();
        let mut rev_eocd_hits = 0usize;

        let mut rev_budget = 65_536usize;
        let mut rev_trunc_budget = 4_096usize;

        let mut saw_truncated_eocd = false;

        for pos in (min_eocd_pos..=value.len() - 22).rev() {
            if value.get(pos..pos + 4) == Some(EOCD)
                && let Some(comment_len) = u16_at(pos + 20)
            {
                rev_eocd_hits += 1;
                let eocd_end = pos.checked_add(22).and_then(|p| p.checked_add(comment_len));
                let is_exact = eocd_end == Some(value.len());
                let is_trailing = eocd_end.is_some_and(|e| e < value.len());
                if !is_exact && !is_trailing {
                    saw_truncated_eocd = true;
                }
                let need_exact = is_exact && !exact_has_go_complete;
                let need_res_exact = is_exact && resolvable_exact_locs.is_empty();
                let need_trailing = is_trailing && trailing_locs.is_empty();
                let need_res_trailing = is_trailing && resolvable_trailing_locs.is_empty();
                let need_java = (is_exact || is_trailing) && java_trailing_locs.is_empty();
                let need_truncated = !is_exact && !is_trailing && truncated_locs.is_empty();
                let need_res_truncated =
                    !is_exact && !is_trailing && resolvable_truncated_locs.is_empty();
                if !need_exact
                    && !need_res_exact
                    && !need_trailing
                    && !need_res_trailing
                    && !need_java
                    && !need_truncated
                    && !need_res_truncated
                {
                    continue;
                }
                let phase_budget = if is_exact || is_trailing {
                    &mut rev_budget
                } else {
                    &mut rev_trunc_budget
                };
                let mut eocd_budget = (*phase_budget).min(PER_EOCD_BUDGET);
                let eocd_start = eocd_budget;
                let (locs, eocd_extras) = resolve_cd_list(pos, &mut probe_state, &mut eocd_budget);
                let java_cd = if need_java {
                    java_valid_cd(pos, is_exact)
                } else {
                    None
                };
                if locs.is_empty() && java_cd.is_none() {
                    *phase_budget = phase_budget.saturating_sub(eocd_start - eocd_budget);
                    continue;
                }
                let mut retained = false;
                if let Some(jcd) = java_cd {
                    retained = true;
                    java_trailing_locs.push(jcd);
                    for &l in &locs {
                        if !java_trailing_locs.contains(&l)
                            && java_trailing_locs.len() < MAX_EOCD_CDS
                        {
                            java_trailing_locs.push(l);
                        }
                    }
                }
                if is_exact && !locs.is_empty() {
                    if need_res_exact
                        && locs.iter().any(|&l| {
                            cd_has_resolvable_local(l, &mut probe_state, &mut eocd_budget)
                        })
                    {
                        resolvable_exact_locs = locs.clone();
                        retained = true;
                    }
                    if need_exact {
                        let has_go_complete = locs.iter().any(|&l| has_complete_cd_record(l.0));
                        if exact_locs.is_empty() {
                            exact_locs = locs;
                            retained = true;
                        } else if has_go_complete {
                            go_exact_primary = locs.first().copied();
                            for &l in &locs {
                                if !exact_locs.contains(&l) && exact_locs.len() < MAX_EOCD_CDS {
                                    exact_locs.push(l);
                                }
                            }
                            retained = true;
                        }
                        if has_go_complete {
                            exact_has_go_complete = true;
                        }
                    }
                } else if is_trailing && !locs.is_empty() {
                    let has_res = need_res_trailing
                        && locs.iter().any(|&l| {
                            cd_has_resolvable_local(l, &mut probe_state, &mut eocd_budget)
                        });
                    if need_trailing && has_res {
                        trailing_locs = locs.clone();
                        resolvable_trailing_locs = locs;
                        retained = true;
                    } else if need_trailing {
                        trailing_locs = locs;
                        retained = true;
                    } else if has_res {
                        resolvable_trailing_locs = locs;
                        retained = true;
                    }
                } else if !is_exact && !is_trailing && !locs.is_empty() {
                    let has_res = need_res_truncated
                        && locs.iter().any(|&l| {
                            cd_has_resolvable_local(l, &mut probe_state, &mut eocd_budget)
                        });
                    if need_truncated && has_res {
                        truncated_locs = locs.clone();
                        resolvable_truncated_locs = locs;
                        retained = true;
                    } else if need_truncated {
                        truncated_locs = locs;
                        retained = true;
                    } else if has_res {
                        resolvable_truncated_locs = locs;
                        retained = true;
                    }
                }
                *phase_budget = phase_budget.saturating_sub(eocd_start - eocd_budget);
                if retained {
                    for ep in eocd_extras {
                        if !extra_primaries.contains(&ep) {
                            extra_primaries.push(ep);
                        }
                    }
                }
                if exact_has_go_complete
                    && !resolvable_exact_locs.is_empty()
                    && !trailing_locs.is_empty()
                    && !resolvable_trailing_locs.is_empty()
                    && !java_trailing_locs.is_empty()
                    && !truncated_locs.is_empty()
                    && !resolvable_truncated_locs.is_empty()
                {
                    break;
                }
            }
        }

        // Fast pre-window reverse scan when trailing data exceeds
        // `MAX_EOCD_WINDOW`: capture the rightmost in-bounds resolvable EOCD
        // before `min_eocd_pos`.
        if min_eocd_pos > 0 {
            let mut pre_win_budget = 16_384usize;
            for pos in (0..min_eocd_pos).rev() {
                if value.get(pos..pos + 4) == Some(EOCD)
                    && let Some(comment_len) = u16_at(pos + 20)
                    && pos
                        .checked_add(22)
                        .and_then(|p| p.checked_add(comment_len))
                        .is_some_and(|e| e <= value.len())
                {
                    let mut eocd_budget = pre_win_budget.min(PER_EOCD_BUDGET);
                    let eocd_start = eocd_budget;
                    let (locs, eocd_extras) =
                        resolve_cd_list(pos, &mut probe_state, &mut eocd_budget);
                    let is_res = !locs.is_empty()
                        && locs.iter().any(|&l| {
                            cd_has_resolvable_local(l, &mut probe_state, &mut eocd_budget)
                        });
                    pre_win_budget = pre_win_budget.saturating_sub(eocd_start - eocd_budget);
                    if is_res {
                        last_pre_window_res_locs = locs;
                        for ep in eocd_extras {
                            if !extra_primaries.contains(&ep) {
                                extra_primaries.push(ep);
                            }
                        }
                        break;
                    }
                }
            }
        }

        // Forward `O(N)` EOCD scan for leftmost concatenated/comment-embedded
        // archives, 7-Zip-valid SFX archives, outer archives enclosing a Stored
        // inner `.zip` (both in-bounds and truncated-comment), and archives
        // with > 128 KiB trailing data.
        if min_eocd_pos > 0 || rev_eocd_hits > 1 {
            let mut fwd_budget = 65_536usize;
            let mut fwd_trunc_budget = 4_096usize;
            let may_have_truncated = saw_truncated_eocd || min_eocd_pos > 0;
            let fwd_in_bounds_done = |min_res: Option<usize>, min_7z: Option<usize>| -> bool {
                let res_done =
                    min_res == Some(0) || (min_res.is_some() && min_res == first_local_pos);
                let z7_done = marker_pos_7z.is_none()
                    || min_7z == Some(0)
                    || (min_7z.is_some() && min_7z == marker_pos_7z);
                res_done && z7_done
            };
            let fwd_trunc_done = |has_trunc: bool,
                                  min_t: Option<usize>,
                                  probes: usize,
                                  unres: usize,
                                  rem_budget: usize,
                                  has_first: bool|
             -> bool {
                !has_trunc
                    || rem_budget == 0
                    || probes >= 64
                    || (has_first && unres >= 1024)
                    || min_t == Some(0)
                    || (min_t.is_some() && min_t == first_local_pos)
            };

            for pos in 0..=value.len() - 22 {
                if value.get(pos..pos + 4) == Some(EOCD)
                    && let Some(comment_len) = u16_at(pos + 20)
                {
                    let eocd_end = pos.checked_add(22).and_then(|p| p.checked_add(comment_len));
                    let is_in_bounds = eocd_end.is_some_and(|e| e <= value.len());
                    let need_first = is_in_bounds && first_eocd_locs.is_empty();
                    let need_first_res = is_in_bounds && first_res_eocd_locs.is_empty();
                    let need_first_7z = is_in_bounds
                        && marker_pos_7z.is_some()
                        && first_7z_res_eocd_locs.is_empty();
                    let need_enclosing = is_in_bounds
                        && !first_res_eocd_locs.is_empty()
                        && enclosing_probes < 256
                        && enclosing_unres_probes < 4096
                        && !fwd_in_bounds_done(first_res_min_local, first_7z_min_local);
                    let need_first_trunc_res = !is_in_bounds && first_trunc_res_locs.is_empty();
                    let need_trunc_enclosing = !is_in_bounds
                        && !first_trunc_res_locs.is_empty()
                        && enclosing_trunc_probes < 64
                        && enclosing_trunc_unres < 1024
                        && !fwd_trunc_done(
                            true,
                            first_trunc_res_min_local,
                            enclosing_trunc_probes,
                            enclosing_trunc_unres,
                            fwd_trunc_budget,
                            true,
                        );
                    if !need_first
                        && !need_first_res
                        && !need_first_7z
                        && !need_enclosing
                        && !need_first_trunc_res
                        && !need_trunc_enclosing
                    {
                        continue;
                    }
                    let phase_budget = if is_in_bounds {
                        &mut fwd_budget
                    } else {
                        &mut fwd_trunc_budget
                    };
                    let mut eocd_budget = (*phase_budget).min(PER_EOCD_BUDGET);
                    let eocd_start = eocd_budget;
                    let (locs, eocd_extras) =
                        resolve_cd_list(pos, &mut probe_state, &mut eocd_budget);
                    if locs.is_empty() {
                        *phase_budget = phase_budget.saturating_sub(eocd_start - eocd_budget);
                        continue;
                    }
                    if is_in_bounds {
                        let mut retained = false;
                        if need_first || need_first_res || need_first_7z {
                            let res_pairs: Vec<(usize, usize, usize)> =
                                if need_first_res || need_first_7z {
                                    locs.iter()
                                        .filter_map(|&l| {
                                            match cd_first_resolvable_local(
                                                l,
                                                &mut probe_state,
                                                &mut eocd_budget,
                                            ) {
                                                ResolveRes::Found(lat, de) => Some((l.0, lat, de)),
                                                _ => None,
                                            }
                                        })
                                        .collect()
                                } else {
                                    Vec::new()
                                };
                            let any_res = !res_pairs.is_empty();
                            let non_int_res_min = res_pairs
                                .iter()
                                .filter(|&&(cs, lat, de)| !is_self_interior(cs, Some(pos), lat, de))
                                .map(|&(_, lat, _)| lat)
                                .min();
                            let non_int_z7_min = res_pairs
                                .iter()
                                .filter(|&&(cs, lat, de)| {
                                    !is_self_interior(cs, Some(pos), lat, de)
                                        && is_7z_valid_lfh(lat)
                                })
                                .map(|&(_, lat, _)| lat)
                                .min();
                            if need_first {
                                first_eocd_locs = locs.clone();
                                retained = true;
                            }
                            if need_first_res && any_res {
                                first_res_eocd_locs = locs.clone();
                                if let Some(rm) = non_int_res_min {
                                    first_res_min_local = Some(rm);
                                }
                                retained = true;
                            }
                            if need_first_7z && let Some(zm) = non_int_z7_min {
                                first_7z_res_eocd_locs = locs.clone();
                                first_7z_min_local = Some(zm);
                                retained = true;
                            }
                            if retained {
                                for &ep in &eocd_extras {
                                    if !extra_primaries.contains(&ep) {
                                        extra_primaries.push(ep);
                                    }
                                }
                            }
                        }
                        // Decoupled from `need_first_7z` so an EOCD with a
                        // later 7-Zip-valid record or smaller local header is
                        // always checked even while `first_7z_res_eocd_locs`
                        // is still empty.
                        let still_need_enclosing = !first_res_eocd_locs.is_empty()
                            && enclosing_probes < 256
                            && enclosing_unres_probes < 4096
                            && !fwd_in_bounds_done(first_res_min_local, first_7z_min_local);
                        if still_need_enclosing {
                            let fresh_locs: Vec<CdLoc> = locs
                                .iter()
                                .copied()
                                .filter(|l| {
                                    enclosing_seen.get(l).is_none_or(|&min_pos| pos >= min_pos)
                                })
                                .collect();
                            if !fresh_locs.is_empty() {
                                let cur_min = first_res_min_local.unwrap_or(value.len());
                                let cur_7z = first_7z_min_local.unwrap_or(value.len());
                                let threshold_7z = if marker_pos_7z.is_some() { cur_7z } else { 0 };
                                let mut any_resolvable = false;
                                let mut new_min: Option<usize> = None;
                                let mut new_7z: Option<usize> = None;
                                for &l in &fresh_locs {
                                    if matches!(
                                        cd_first_resolvable_local(
                                            l,
                                            &mut probe_state,
                                            &mut eocd_budget
                                        ),
                                        ResolveRes::Exhausted
                                    ) {
                                        enclosing_seen.insert(l, usize::MAX);
                                    } else {
                                        any_resolvable = true;
                                        let br = cd_has_local_below(
                                            l,
                                            cur_min,
                                            threshold_7z,
                                            Some(pos),
                                            true,
                                            &mut probe_state,
                                            &mut eocd_budget,
                                        );
                                        if !br.hit_budget {
                                            enclosing_seen.insert(l, br.min_valid_eocd_pos);
                                        }
                                        if let Some(a) = br.best_any {
                                            new_min = Some(new_min.map_or(a, |m| m.min(a)));
                                        }
                                        if let Some(z) = br.best_7z {
                                            new_7z = Some(new_7z.map_or(z, |m| m.min(z)));
                                        }
                                    }
                                }
                                if any_resolvable {
                                    enclosing_probes += 1;
                                } else {
                                    enclosing_unres_probes += 1;
                                }
                                if new_min.is_some() || new_7z.is_some() {
                                    if first_7z_res_eocd_locs.is_empty() && new_7z.is_some() {
                                        first_7z_res_eocd_locs = locs.clone();
                                    }
                                    if enclosing_first_two.len() < 2 {
                                        enclosing_first_two
                                            .push((locs.clone(), eocd_extras.clone()));
                                    }
                                    if let Some(nm) = new_min {
                                        first_res_min_local = Some(nm);
                                        enclosing_best_min =
                                            Some((locs.clone(), eocd_extras.clone()));
                                    }
                                    if let Some(nz) = new_7z {
                                        first_7z_min_local = Some(nz);
                                        enclosing_best_7z = Some((locs, eocd_extras));
                                    }
                                }
                            }
                        }
                        *phase_budget = phase_budget.saturating_sub(eocd_start - eocd_budget);
                        if fwd_in_bounds_done(first_res_min_local, first_7z_min_local)
                            && fwd_trunc_done(
                                may_have_truncated,
                                first_trunc_res_min_local,
                                enclosing_trunc_probes,
                                enclosing_trunc_unres,
                                fwd_trunc_budget,
                                !first_trunc_res_locs.is_empty(),
                            )
                        {
                            break;
                        }
                    } else if need_first_trunc_res {
                        let res_pairs: Vec<(usize, usize, usize)> = locs
                            .iter()
                            .filter_map(|&l| {
                                match cd_first_resolvable_local(
                                    l,
                                    &mut probe_state,
                                    &mut eocd_budget,
                                ) {
                                    ResolveRes::Found(lat, de) => Some((l.0, lat, de)),
                                    _ => None,
                                }
                            })
                            .collect();
                        *phase_budget = phase_budget.saturating_sub(eocd_start - eocd_budget);
                        if !res_pairs.is_empty() {
                            first_trunc_res_locs = locs;
                            first_trunc_res_min_local = res_pairs
                                .iter()
                                .filter(|&&(cs, lat, de)| !is_self_interior(cs, Some(pos), lat, de))
                                .map(|&(_, lat, _)| lat)
                                .min();
                            for ep in eocd_extras {
                                if !extra_primaries.contains(&ep) {
                                    extra_primaries.push(ep);
                                }
                            }
                        }
                    } else if need_trunc_enclosing {
                        let fresh_locs: Vec<CdLoc> = locs
                            .iter()
                            .copied()
                            .filter(|l| {
                                enclosing_trunc_seen
                                    .get(l)
                                    .is_none_or(|&min_pos| pos >= min_pos)
                            })
                            .collect();
                        if !fresh_locs.is_empty() {
                            let cur_t = first_trunc_res_min_local.unwrap_or(value.len());
                            let mut any_res = false;
                            let mut new_t: Option<usize> = None;
                            for &l in &fresh_locs {
                                if matches!(
                                    cd_first_resolvable_local(
                                        l,
                                        &mut probe_state,
                                        &mut eocd_budget
                                    ),
                                    ResolveRes::Exhausted
                                ) {
                                    enclosing_trunc_seen.insert(l, usize::MAX);
                                } else {
                                    any_res = true;
                                    let br = cd_has_local_below(
                                        l,
                                        cur_t,
                                        0,
                                        Some(pos),
                                        true,
                                        &mut probe_state,
                                        &mut eocd_budget,
                                    );
                                    if !br.hit_budget {
                                        enclosing_trunc_seen.insert(l, br.min_valid_eocd_pos);
                                    }
                                    if let Some(a) = br.best_any {
                                        new_t = Some(new_t.map_or(a, |m| m.min(a)));
                                    }
                                }
                            }
                            if any_res {
                                enclosing_trunc_probes += 1;
                            } else {
                                enclosing_trunc_unres += 1;
                            }
                            if let Some(nt) = new_t {
                                first_trunc_res_min_local = Some(nt);
                                enclosing_trunc_best = Some((locs, eocd_extras));
                            }
                        }
                        *phase_budget = phase_budget.saturating_sub(eocd_start - eocd_budget);
                        if fwd_in_bounds_done(first_res_min_local, first_7z_min_local)
                            && fwd_trunc_done(
                                may_have_truncated,
                                first_trunc_res_min_local,
                                enclosing_trunc_probes,
                                enclosing_trunc_unres,
                                fwd_trunc_budget,
                                !first_trunc_res_locs.is_empty(),
                            )
                        {
                            break;
                        }
                    }
                }
            }
            for (_, extras) in enclosing_first_two
                .iter()
                .chain(enclosing_best_min.iter())
                .chain(enclosing_best_7z.iter())
                .chain(enclosing_trunc_best.iter())
            {
                for &ep in extras {
                    if !extra_primaries.contains(&ep) {
                        extra_primaries.push(ep);
                    }
                }
            }
        }

        // Remember each retained EOCD bucket's primary CD (`locs[0]`) plus
        // distinct companion primaries (`extra_primaries`), capped at
        // `MAX_PRIMARY_CDS`, and place all `primary_cds` FIRST in `cd_locs` so
        // secondary candidates can never evict an authoritative primary.
        // Any remaining `extra_primaries` overflow cleanly into `cd_locs`.
        let enclosing_buckets: Vec<Vec<CdLoc>> = enclosing_first_two
            .into_iter()
            .chain(enclosing_best_min)
            .chain(enclosing_best_7z)
            .chain(enclosing_trunc_best)
            .map(|(l, _)| l)
            .collect();
        let mut primary_cds: Vec<CdLoc> = Vec::new();
        for prim in [
            exact_locs.first().copied(),
            go_exact_primary,
            resolvable_exact_locs.first().copied(),
            first_res_eocd_locs.first().copied(),
            first_7z_res_eocd_locs.first().copied(),
            last_pre_window_res_locs.first().copied(),
            first_eocd_locs.first().copied(),
            first_trunc_res_locs.first().copied(),
            trailing_locs.first().copied(),
            resolvable_trailing_locs.first().copied(),
            java_trailing_locs.first().copied(),
            truncated_locs.first().copied(),
            resolvable_truncated_locs.first().copied(),
        ]
        .into_iter()
        .flatten()
        .chain(enclosing_buckets.iter().filter_map(|v| v.first().copied()))
        .chain(extra_primaries.iter().copied())
        {
            if !primary_cds.contains(&prim) && primary_cds.len() < MAX_PRIMARY_CDS {
                primary_cds.push(prim);
            }
        }

        let mut cd_locs: Vec<CdLoc> = Vec::with_capacity(primary_cds.len());
        for &loc in &primary_cds {
            cd_locs.push(loc);
        }
        for loc in extra_primaries
            .into_iter()
            .chain(exact_locs)
            .chain(resolvable_exact_locs)
            .chain(first_res_eocd_locs)
            .chain(first_7z_res_eocd_locs)
            .chain(last_pre_window_res_locs)
            .chain(enclosing_buckets.into_iter().flatten())
            .chain(first_eocd_locs)
            .chain(first_trunc_res_locs)
            .chain(trailing_locs)
            .chain(resolvable_trailing_locs)
            .chain(java_trailing_locs)
            .chain(truncated_locs)
            .chain(resolvable_truncated_locs)
        {
            if cd_locs.contains(&loc) {
                continue;
            }
            if cd_locs.len() < MAX_TOTAL_CDS {
                cd_locs.push(loc);
            }
        }
        if !cd_locs.is_empty() {
            const MAX_SECONDARY_SPANS: usize = 32_768;
            let mut primary_stored_by_start: Vec<std::collections::HashMap<usize, usize>> =
                vec![std::collections::HashMap::new(); primary_cds.len()];
            let mut primary_deflate_by_start: Vec<std::collections::HashMap<usize, usize>> =
                vec![std::collections::HashMap::new(); primary_cds.len()];
            let mut secondary_stored_by_start: std::collections::HashMap<usize, usize> =
                std::collections::HashMap::new();
            let mut secondary_deflate_by_start: std::collections::HashMap<usize, usize> =
                std::collections::HashMap::new();

            let mut walked_full: std::collections::HashSet<(usize, i128)> =
                std::collections::HashSet::new();
            let mut global_cd_records = 0usize;
            let mut total_spans = 0usize;
            let mut secondary_spans = 0usize;

            for (cd_start, base, cd_end) in cd_locs {
                let primary_idx = primary_cds
                    .iter()
                    .position(|&p| p == (cd_start, base, cd_end));
                let already_walked_full = !walked_full.insert((cd_start, base));
                if already_walked_full && cd_end >= value.len() {
                    continue;
                }
                if primary_idx.is_none()
                    && (secondary_spans >= MAX_SECONDARY_SPANS || total_spans >= MAX_TOTAL_SPANS)
                {
                    continue;
                }
                let mut pos = cd_start;
                let mut scanned = 0usize;
                let mut distinct_emitted: std::collections::HashSet<(usize, usize)> =
                    std::collections::HashSet::new();
                while scanned < MAX_SCAN_RECORDS
                    && distinct_emitted.len() < MAX_ENTRIES
                    && (primary_idx.is_some()
                        || (secondary_spans < MAX_SECONDARY_SPANS && total_spans < MAX_TOTAL_SPANS))
                    && (global_cd_records < MAX_GLOBAL_CD_RECORDS
                        || (primary_idx.is_some() && scanned < PRIMARY_MIN_SCAN))
                    && pos.checked_add(46).is_some_and(|e| e <= value.len())
                    && value.get(pos..pos + 4) == Some(CD)
                {
                    if already_walked_full && pos >= cd_end {
                        break;
                    }
                    scanned += 1;
                    global_cd_records = global_cd_records.saturating_add(1);
                    let (
                        Some(method),
                        Some(raw_compressed),
                        Some(uncompressed),
                        Some(name_len),
                        Some(extra_len),
                        Some(comment_len),
                        Some(raw_local_rel),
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
                    let full_extra_start = pos
                        .saturating_add(46)
                        .saturating_add(name_len)
                        .min(value.len());
                    let full_extra_end =
                        full_extra_start.saturating_add(extra_len).min(value.len());
                    let next_pos = pos
                        .checked_add(46)
                        .and_then(|p| p.checked_add(name_len))
                        .and_then(|p| p.checked_add(extra_len))
                        .and_then(|p| p.checked_add(comment_len));

                    let mut emit_entry = |compressed: usize, local_rel: usize| {
                        if distinct_emitted.len() >= MAX_ENTRIES
                            || (primary_idx.is_none()
                                && (secondary_spans >= MAX_SECONDARY_SPANS
                                    || total_spans >= MAX_TOTAL_SPANS))
                        {
                            return;
                        }
                        if let Some(local_at) = add_signed_local_rel(base, local_rel)
                            && local_at.checked_add(30).is_some_and(|e| e <= value.len())
                            && value.get(local_at..local_at + 4) == Some(LOCAL)
                            && let (
                                Some(l_flags),
                                Some(l_method),
                                Some(l_raw_comp),
                                Some(l_raw_uncomp),
                                Some(l_name),
                                Some(l_extra),
                            ) = (
                                u16_at(local_at + 6),
                                u16_at(local_at + 8),
                                u32_at(local_at + 18),
                                u32_at(local_at + 22),
                                u16_at(local_at + 26),
                                u16_at(local_at + 28),
                            )
                            && let Some(l_extra_start) =
                                local_at.checked_add(30).and_then(|p| p.checked_add(l_name))
                            && let Some(data_at) = l_extra_start.checked_add(l_extra)
                            && data_at < value.len()
                        {
                            let (l_comp, l_uncomp, _) =
                                if l_raw_comp == U32_MAX || l_raw_uncomp == U32_MAX {
                                    resolve_lfh_z64(
                                        local_at,
                                        l_extra_start,
                                        data_at,
                                        l_raw_uncomp,
                                        l_raw_comp,
                                        data_at,
                                        &mut probe_state.lfh_z64,
                                    )
                                } else {
                                    (l_raw_comp, l_raw_uncomp, None)
                                };
                            let c_cd = if compressed == U32_MAX { 0 } else { compressed };
                            let c_lfh = if l_comp == U32_MAX { 0 } else { l_comp };
                            let eff_comp = c_cd.max(c_lfh);
                            let eff_stored = eff_comp
                                .max(if uncompressed == U32_MAX {
                                    0
                                } else {
                                    uncompressed
                                })
                                .max(if l_uncomp == U32_MAX { 0 } else { l_uncomp });
                            let bit3 = (l_flags & 0x0008) != 0;
                            let mut record_method = |m: usize| {
                                let data_end = if m == 8 && (bit3 || eff_comp == 0) {
                                    value.len()
                                } else if m == 0 {
                                    data_at.saturating_add(eff_stored).min(value.len())
                                } else {
                                    data_at.saturating_add(eff_comp).min(value.len())
                                };
                                if data_at >= data_end {
                                    return;
                                }
                                if !distinct_emitted.contains(&(m, data_at))
                                    && distinct_emitted.len() >= MAX_ENTRIES
                                {
                                    return;
                                }
                                distinct_emitted.insert((m, data_at));
                                match (primary_idx, m) {
                                    (Some(idx), 0) => {
                                        let map = &mut primary_stored_by_start[idx];
                                        let before_len = map.len();
                                        map.entry(data_at)
                                            .and_modify(|e| {
                                                if data_end > *e {
                                                    *e = data_end;
                                                }
                                            })
                                            .or_insert(data_end);
                                        if map.len() > before_len {
                                            total_spans += 1;
                                        }
                                    }
                                    (Some(idx), 8) => {
                                        let map = &mut primary_deflate_by_start[idx];
                                        let before_len = map.len();
                                        map.entry(data_at)
                                            .and_modify(|e| {
                                                if data_end > *e {
                                                    *e = data_end;
                                                }
                                            })
                                            .or_insert(data_end);
                                        if map.len() > before_len {
                                            total_spans += 1;
                                        }
                                    }
                                    (None, 0) => {
                                        let before_len = secondary_stored_by_start.len();
                                        secondary_stored_by_start
                                            .entry(data_at)
                                            .and_modify(|e| {
                                                if data_end > *e {
                                                    *e = data_end;
                                                }
                                            })
                                            .or_insert(data_end);
                                        if secondary_stored_by_start.len() > before_len {
                                            total_spans += 1;
                                            secondary_spans += 1;
                                        }
                                    }
                                    (None, 8) => {
                                        let before_len = secondary_deflate_by_start.len();
                                        secondary_deflate_by_start
                                            .entry(data_at)
                                            .and_modify(|e| {
                                                if data_end > *e {
                                                    *e = data_end;
                                                }
                                            })
                                            .or_insert(data_end);
                                        if secondary_deflate_by_start.len() > before_len {
                                            total_spans += 1;
                                            secondary_spans += 1;
                                        }
                                    }
                                    _ => {}
                                }
                            };
                            if method == 0 || method == 8 {
                                record_method(method);
                            }
                            if (l_method == 0 || l_method == 8) && l_method != method {
                                record_method(l_method);
                            }
                        }
                    };

                    let has_sentinel = uncompressed == U32_MAX
                        || raw_compressed == U32_MAX
                        || raw_local_rel == U32_MAX;
                    let apply_z64 = |z_comp: Option<usize>, z_off: Option<usize>| {
                        let c = if raw_compressed == U32_MAX {
                            z_comp.unwrap_or(raw_compressed)
                        } else {
                            raw_compressed
                        };
                        let o = if raw_local_rel == U32_MAX {
                            z_off.unwrap_or(raw_local_rel)
                        } else {
                            raw_local_rel
                        };
                        (c, o)
                    };
                    let mut emitted_full: Vec<(usize, usize)> = Vec::with_capacity(4);
                    if !already_walked_full {
                        if has_sentinel {
                            let parsed = probe_state.z64_extra.parse(
                                value,
                                full_extra_start,
                                full_extra_end,
                                uncompressed == U32_MAX,
                                raw_compressed == U32_MAX,
                                raw_local_rel == U32_MAX,
                            );
                            for &(zc, zo) in &parsed {
                                let pair = apply_z64(zc, zo);
                                if !emitted_full.contains(&pair) {
                                    emitted_full.push(pair);
                                    emit_entry(pair.0, pair.1);
                                }
                            }
                            if emitted_full.is_empty() {
                                let pair = (raw_compressed, raw_local_rel);
                                emitted_full.push(pair);
                                emit_entry(pair.0, pair.1);
                            }
                        } else {
                            let pair = (raw_compressed, raw_local_rel);
                            emitted_full.push(pair);
                            emit_entry(pair.0, pair.1);
                        }
                    }

                    // Match Python `zipfile._RealGetContents()` `cd_end`-clamped
                    // extra-field slice, including `py_extra_start == cd_end`
                    // (empty extra) where raw `U32_MAX` can resolve under
                    // negative SFX `base` or fall back to LFH's `l_comp`.
                    if has_sentinel
                        && pos < cd_end
                        && cd_end < value.len()
                        && full_extra_end > cd_end
                    {
                        let py_extra_start =
                            pos.saturating_add(46).saturating_add(name_len).min(cd_end);
                        let py_extra_end = py_extra_start.saturating_add(extra_len).min(cd_end);
                        let (zc, zo) = if py_extra_start < py_extra_end {
                            probe_state.z64_extra.parse(
                                value,
                                py_extra_start,
                                py_extra_end,
                                uncompressed == U32_MAX,
                                raw_compressed == U32_MAX,
                                raw_local_rel == U32_MAX,
                            )[1]
                        } else {
                            (None, None)
                        };
                        let pair = apply_z64(zc, zo);
                        if !emitted_full.contains(&pair) {
                            emit_entry(pair.0, pair.1);
                        }
                    }

                    match next_pos {
                        Some(np) if np <= value.len() => pos = np,
                        _ => break,
                    }
                }
            }

            // Deduplicate only exact same-start Stored spans (keeping maximal
            // `end`). Never speculatively drop distinct-start inner Stored
            // spans; overlapping prefixes and tail-alias runs are trimmed and
            // collapsed dynamically inside `emit_stored_spans` after emission.
            let coalesce_stored_spans = |mut spans: Vec<(usize, usize)>| -> Vec<(usize, usize)> {
                spans.sort_unstable();
                let mut out_spans: Vec<(usize, usize)> = Vec::new();
                for (s, e) in spans {
                    if s >= e {
                        continue;
                    }
                    if let Some(last) = out_spans.last_mut()
                        && s == last.0
                    {
                        if e > last.1 {
                            last.1 = e;
                        }
                        continue;
                    }
                    out_spans.push((s, e));
                }
                out_spans
            };

            let is_stored_subsumed =
                |emitted: &std::collections::BTreeMap<usize, usize>, s: usize, e: usize| {
                    emitted
                        .range(..=s)
                        .next_back()
                        .is_some_and(|(_, &pe)| pe >= e)
                };

            // Track maximal individual contiguous emitted Stored runs `(a, b)`
            // as a Pareto frontier with fair per-span quota sharing, dynamic
            // prefix trimming against covered intervals, and bounded inner
            // water-filling so neither oversized outer spans nor tail-alias
            // runs can hide or starve sibling Stored members.
            let mut emitted_stored: std::collections::BTreeMap<usize, usize> =
                std::collections::BTreeMap::new();
            let emit_stored_spans = |spans: &[(usize, usize, usize)],
                                     cap: usize,
                                     with_overlap: bool,
                                     emitted: &mut std::collections::BTreeMap<usize, usize>,
                                     paused: &mut Vec<(usize, usize, usize)>,
                                     out: &mut Vec<u8>| {
                let record_run =
                    |emitted: &mut std::collections::BTreeMap<usize, usize>, s: usize, e: usize| {
                        if is_stored_subsumed(emitted, s, e) {
                            return;
                        }
                        let mut to_remove: Vec<usize> = Vec::new();
                        for (&cs, &ce) in emitted.range(s..) {
                            if ce <= e {
                                to_remove.push(cs);
                            } else {
                                break;
                            }
                        }
                        for k in to_remove {
                            emitted.remove(&k);
                        }
                        emitted.insert(s, e);
                    };
                let record_cov = |cov: &mut std::collections::BTreeMap<usize, usize>,
                                  mut s: usize,
                                  mut e: usize| {
                    if s >= e {
                        return;
                    }
                    if let Some((&ps, &pe)) = cov.range(..=s).next_back() {
                        if pe >= e {
                            return;
                        }
                        if pe >= s.saturating_add(ZIP_RESUME_OVERLAP) {
                            s = ps;
                        }
                    }
                    let mut to_remove: Vec<usize> = Vec::new();
                    for (&cs, &ce) in cov.range(s..) {
                        if ce <= e {
                            to_remove.push(cs);
                        } else if e >= cs.saturating_add(ZIP_RESUME_OVERLAP) {
                            e = ce;
                            to_remove.push(cs);
                            break;
                        } else {
                            break;
                        }
                    }
                    for k in to_remove {
                        cov.remove(&k);
                    }
                    cov.insert(s, e);
                };
                let record_plain_cov = |cov: &mut std::collections::BTreeMap<usize, usize>,
                                        mut s: usize,
                                        mut e: usize| {
                    if s >= e {
                        return;
                    }
                    if let Some((&ps, &pe)) = cov.range(..=s).next_back() {
                        if pe >= e {
                            return;
                        }
                        if pe >= s {
                            s = ps;
                        }
                    }
                    let mut to_remove: Vec<usize> = Vec::new();
                    for (&cs, &ce) in cov.range(s..) {
                        if ce <= e {
                            to_remove.push(cs);
                        } else if e >= cs {
                            e = ce;
                            to_remove.push(cs);
                            break;
                        } else {
                            break;
                        }
                    }
                    for k in to_remove {
                        cov.remove(&k);
                    }
                    cov.insert(s, e);
                };
                let mut merged_cov: std::collections::BTreeMap<usize, usize> =
                    std::collections::BTreeMap::new();
                let mut plain_cov: std::collections::BTreeMap<usize, usize> =
                    std::collections::BTreeMap::new();
                for (&es, &ee) in emitted.iter() {
                    record_cov(&mut merged_cov, es, ee);
                    record_plain_cov(&mut plain_cov, es, ee);
                }
                let mut work: Vec<(usize, usize, usize)> = spans.to_vec();
                const MAX_STORED_ROUNDS: usize = 6;
                for round in 0..MAX_STORED_ROUNDS {
                    let round_overlap = with_overlap || round > 0;
                    let check_start = |orig_s: usize, s: usize| -> usize {
                        if round_overlap && s > orig_s {
                            s.saturating_sub(ZIP_RESUME_OVERLAP).max(orig_s)
                        } else {
                            s
                        }
                    };
                    let mut active: Vec<(usize, usize, usize)> = Vec::new();
                    let mut active_by_start: std::collections::HashMap<
                        usize,
                        (usize, usize, usize),
                    > = std::collections::HashMap::new();
                    for (orig_s, s, e) in work {
                        let cs = check_start(orig_s, s);
                        if s >= e
                            || is_stored_subsumed(emitted, cs, e)
                            || merged_cov
                                .range(..=cs)
                                .next_back()
                                .is_some_and(|(_, &pe)| pe >= e)
                        {
                            continue;
                        }
                        if let Some(slot) = active_by_start.get_mut(&s) {
                            slot.0 = slot.0.min(orig_s);
                            slot.1 = slot.1.max(e);
                            active[slot.2] = (slot.0, s, slot.1);
                        } else {
                            let idx = active.len();
                            active_by_start.insert(s, (orig_s, e, idx));
                            active.push((orig_s, s, e));
                        }
                    }
                    if active.is_empty() {
                        work = Vec::new();
                        break;
                    }
                    let mut next_work: Vec<(usize, usize, usize)> = Vec::new();
                    let mut next_by_start: std::collections::HashMap<usize, (usize, usize, usize)> =
                        std::collections::HashMap::new();
                    let push_next = |next_work: &mut Vec<(usize, usize, usize)>,
                                     next_by_start: &mut std::collections::HashMap<
                        usize,
                        (usize, usize, usize),
                    >,
                                     orig_s: usize,
                                     s_next: usize,
                                     e_next: usize| {
                        if s_next >= e_next {
                            return;
                        }
                        if let Some(slot) = next_by_start.get_mut(&s_next) {
                            slot.0 = slot.0.min(orig_s);
                            slot.1 = slot.1.max(e_next);
                            next_work[slot.2] = (slot.0, s_next, slot.1);
                        } else {
                            let idx = next_work.len();
                            next_by_start.insert(s_next, (orig_s, e_next, idx));
                            next_work.push((orig_s, s_next, e_next));
                        }
                    };
                    let mut rem = active.len();
                    let before_round = out.len();
                    for (orig_s, s, e) in active {
                        let cs = check_start(orig_s, s);
                        if s >= e || is_stored_subsumed(emitted, cs, e) {
                            rem = rem.saturating_sub(1);
                            continue;
                        }
                        let cov_pe = merged_cov.range(..=cs).next_back().map(|(_, &pe)| pe);
                        if cov_pe.is_some_and(|pe| pe >= e) {
                            rem = rem.saturating_sub(1);
                            continue;
                        }
                        let plain_pe = plain_cov.range(..=cs).next_back().map(|(_, &pe)| pe);
                        let eff_s = match plain_pe {
                            Some(pe) if pe > s && pe < e => pe,
                            _ => s,
                        };
                        if out.len() >= cap {
                            push_next(&mut next_work, &mut next_by_start, orig_s, eff_s, e);
                            rem = rem.saturating_sub(1);
                            continue;
                        }
                        let denom = if round + 1 < MAX_STORED_ROUNDS {
                            rem.saturating_add(next_work.len())
                        } else {
                            rem
                        };
                        let span_cap = if denom > 1 {
                            let share = ((cap - out.len()) / denom).max(1);
                            out.len().saturating_add(share).min(cap)
                        } else {
                            cap
                        };
                        rem = rem.saturating_sub(1);
                        let room = span_cap - out.len();
                        let need_ov = (round_overlap && eff_s > orig_s) || eff_s > s;
                        let start = if need_ov {
                            let ov = fair_resume_overlap(eff_s - orig_s, room);
                            eff_s.saturating_sub(ov).max(orig_s)
                        } else {
                            eff_s
                        };
                        let take = (e - start).min(room);
                        if take > 0 {
                            let end_emitted = start + take;
                            if !is_stored_subsumed(emitted, start, end_emitted) {
                                out.extend_from_slice(&value[start..end_emitted]);
                                record_run(emitted, start, end_emitted);
                                record_cov(&mut merged_cov, start, end_emitted);
                                record_plain_cov(&mut plain_cov, start, end_emitted);
                                if out.len() < span_cap {
                                    out.push(b'\n');
                                }
                            }
                            if end_emitted < e {
                                push_next(
                                    &mut next_work,
                                    &mut next_by_start,
                                    orig_s,
                                    end_emitted,
                                    e,
                                );
                            } else if start > cs
                                && !merged_cov
                                    .range(..=cs)
                                    .next_back()
                                    .is_some_and(|(_, &pe)| pe >= e)
                            {
                                push_next(&mut next_work, &mut next_by_start, orig_s, eff_s, e);
                            }
                        }
                    }
                    work = next_work;
                    if out.len() >= cap || out.len() == before_round || work.is_empty() {
                        break;
                    }
                }
                paused.extend(work);
            };

            let mut out = Vec::new();

            let mut zero_cache = ZeroDeflateCache::new();
            type PreparedPrimary = (Vec<(usize, usize, usize)>, Vec<(usize, u8, usize)>);
            let mut prepared_primaries: Vec<PreparedPrimary> =
                Vec::with_capacity(primary_cds.len());
            let mut has_nested_primary = false;
            for (s_map, d_map) in primary_stored_by_start
                .into_iter()
                .zip(primary_deflate_by_start)
            {
                let p_stored: Vec<(usize, usize, usize)> =
                    coalesce_stored_spans(s_map.into_iter().collect())
                        .into_iter()
                        .map(|(s, e)| (s, s, e))
                        .collect();
                let mut p_by_head: std::collections::HashMap<(usize, u8), usize> =
                    std::collections::HashMap::new();
                let mut d_sorted: Vec<(usize, usize)> = d_map.into_iter().collect();
                d_sorted.sort_unstable();
                for &(data_at, data_end) in d_sorted.iter().rev() {
                    if let CanonicalHead::Block(hb, hbit) = zero_cache.resolve(value, data_at)
                        && hb < data_end
                    {
                        p_by_head
                            .entry((hb, hbit))
                            .and_modify(|e| {
                                if data_end > *e {
                                    *e = data_end;
                                }
                            })
                            .or_insert(data_end);
                    }
                }
                let mut p_deflate: Vec<(usize, u8, usize)> = p_by_head
                    .into_iter()
                    .map(|((hb, hbit), end)| (hb, hbit, end))
                    .collect();
                p_deflate.sort_unstable();
                if p_deflate.len() > 1 {
                    let mut max_end = 0usize;
                    for &(hb, _, end) in &p_deflate {
                        if hb < max_end {
                            has_nested_primary = true;
                            break;
                        }
                        max_end = max_end.max(end);
                    }
                }
                if !p_stored.is_empty() || !p_deflate.is_empty() {
                    prepared_primaries.push((p_stored, p_deflate));
                }
            }

            let mut sec_deflate_raw: Vec<(usize, usize)> =
                secondary_deflate_by_start.into_iter().collect();
            sec_deflate_raw.sort_unstable();
            let mut sec_by_head: std::collections::HashMap<(usize, u8), usize> =
                std::collections::HashMap::new();
            for &(data_at, data_end) in sec_deflate_raw.iter().rev() {
                if let CanonicalHead::Block(hb, hbit) = zero_cache.resolve(value, data_at)
                    && hb < data_end
                {
                    sec_by_head
                        .entry((hb, hbit))
                        .and_modify(|e| {
                            if data_end > *e {
                                *e = data_end;
                            }
                        })
                        .or_insert(data_end);
                }
            }
            let secondary_stored_raw: Vec<(usize, usize)> =
                secondary_stored_by_start.into_iter().collect();
            let has_secondary = !secondary_stored_raw.is_empty() || !sec_by_head.is_empty();

            // Maps `(hb, hbit)` -> largest `end` fully decoded (`usize::MAX`
            // on `StreamEnd`, `Error`, or global `max` saturation).
            let mut extracted: std::collections::HashMap<(usize, u8), usize> =
                std::collections::HashMap::new();
            // Separate primary and secondary pause maps so secondary paused
            // entries can never starve primary paused entries in Round 2.
            let mut paused_primary_deflate: std::collections::BTreeMap<
                (usize, u8),
                (usize, usize),
            > = std::collections::BTreeMap::new();
            let mut paused_secondary_deflate: std::collections::BTreeMap<
                (usize, u8),
                (usize, usize),
            > = std::collections::BTreeMap::new();
            let is_extracted =
                |extracted: &std::collections::HashMap<(usize, u8), usize>,
                 k: (usize, u8),
                 end: usize|
                 -> bool { extracted.get(&k).is_some_and(|&done| done >= end) };
            let record_paused_def =
                |paused: &mut std::collections::BTreeMap<(usize, u8), (usize, usize)>,
                 k: (usize, u8),
                 end: usize,
                 produced: usize| {
                    paused
                        .entry(k)
                        .and_modify(|e| {
                            e.0 = e.0.max(end);
                            e.1 = e.1.max(produced);
                        })
                        .or_insert((end, produced));
                };
            let filter_already_paused = |entries: &mut Vec<(usize, u8, usize)>,
                                         extracted: &std::collections::HashMap<
                (usize, u8),
                usize,
            >,
                                         paused: &mut std::collections::BTreeMap<
                (usize, u8),
                (usize, usize),
            >| {
                entries.retain(|&(hb, hbit, end)| {
                    if is_extracted(extracted, (hb, hbit), end) {
                        return false;
                    }
                    if let Some(prev) = paused.get_mut(&(hb, hbit)) {
                        if prev.0 >= end {
                            return false;
                        }
                        if prev.1 > 0 {
                            prev.0 = prev.0.max(end);
                            return false;
                        }
                    }
                    true
                });
            };
            let mut dec = flate2::Decompress::new(false);
            let mut pass0_stored_paused: Vec<(usize, usize, usize)> = Vec::new();
            let mut primary_nested_pending: Vec<(usize, u8, usize)> = Vec::new();
            let mut primary_slow_map: std::collections::HashMap<(usize, u8), usize> =
                std::collections::HashMap::new();
            let p0_num_blocks = value.len().div_ceil(DEFLATE_BLOCK_SIZE).max(1);
            let mut p0_block_in = vec![0usize; p0_num_blocks];
            let mut p0_bridge_in = vec![0usize; p0_num_blocks];
            let mut p0_zero_yield = vec![0usize; p0_num_blocks];
            let mut p0_touched: Vec<(usize, usize, usize, bool)> = Vec::new();
            let mut p0_non_ref_in = 0usize;
            let mut p0_fail_block: Option<usize> = None;

            // Pass 0 Round 1: per-primary-CD and per-entry fair output quotas.
            let reserve_r2_slot =
                usize::from(prepared_primaries.len() > 1 || has_nested_primary || has_secondary);
            let extra_slots =
                usize::from(has_nested_primary) + usize::from(has_secondary) + reserve_r2_slot;
            let mut remaining_slots = prepared_primaries.len() + extra_slots;
            for (p_stored, p_deflate) in prepared_primaries {
                if out.len() >= max {
                    break;
                }
                let cd_cap = if remaining_slots > 1 {
                    let share = ((max - out.len()) / remaining_slots).max(1);
                    out.len().saturating_add(share).min(max)
                } else {
                    max
                };
                remaining_slots = remaining_slots.saturating_sub(1);

                if !p_stored.is_empty() {
                    let stored_cap = if !p_deflate.is_empty() && cd_cap > out.len() {
                        out.len()
                            .saturating_add(((cd_cap - out.len()) / 2).max(1))
                            .min(cd_cap)
                    } else {
                        cd_cap
                    };
                    emit_stored_spans(
                        &p_stored,
                        stored_cap,
                        false,
                        &mut emitted_stored,
                        &mut pass0_stored_paused,
                        &mut out,
                    );
                }

                let mut cursor = 0usize;
                let mut cd_seen: std::collections::HashSet<(usize, u8)> =
                    std::collections::HashSet::new();
                let mut cd_slow_added = 0usize;
                let mut cd_nested_added = 0usize;
                let mut cd_paused_added = 0usize;
                let include_nested_in_cd = cd_cap == max || !has_nested_primary;
                let cd_def_base =
                    (cd_cap.saturating_sub(out.len()) / p_deflate.len().max(1)).max(1);
                let mut rem_def = p_deflate.len();
                for (hb, hbit, end) in p_deflate {
                    let rem_now = rem_def;
                    rem_def = rem_def.saturating_sub(1);
                    if is_extracted(&extracted, (hb, hbit), end) || !cd_seen.insert((hb, hbit)) {
                        continue;
                    }
                    // Route genuinely overlapping/nested entries to Pass 1
                    // BEFORE checking `out.len() >= cd_cap`.
                    if hb < cursor {
                        if let Some(prev) = paused_primary_deflate.get_mut(&(hb, hbit)) {
                            if prev.0 >= end {
                                continue;
                            }
                            if prev.1 > 0 {
                                prev.0 = prev.0.max(end);
                                continue;
                            }
                        }
                        primary_nested_pending.push((hb, hbit, end));
                        cd_nested_added += 1;
                        continue;
                    }
                    let prior = paused_primary_deflate.get(&(hb, hbit)).copied();
                    if let Some((prev_end, _)) = prior
                        && prev_end >= end
                    {
                        continue;
                    }
                    if out.len() >= cd_cap {
                        record_paused_def(&mut paused_primary_deflate, (hb, hbit), end, 0);
                        continue;
                    }
                    let unrun = rem_now.saturating_add(cd_slow_added).saturating_add(
                        if include_nested_in_cd {
                            cd_nested_added
                        } else {
                            0
                        },
                    );
                    let entry_cap =
                        fair_waterfill_cap(out.len(), cd_cap, cd_def_base, unrun, cd_paused_added);
                    let resume_skip = if let Some((_, prev_prod)) = prior
                        && prev_prod > 0
                    {
                        let ov = fair_resume_overlap(prev_prod, entry_cap - out.len());
                        prev_prod.saturating_sub(ov)
                    } else {
                        0
                    };
                    let before = out.len();
                    let (status, consumed) = inflate_deflate_from_bit(
                        value,
                        hb,
                        hbit,
                        end,
                        &mut out,
                        entry_cap,
                        resume_skip,
                        Some(FAST_ZERO_RUN_CAP),
                        true,
                        Some(BlockBudget {
                            block_in: &mut p0_block_in,
                            bridge_in: &mut p0_bridge_in,
                            block_zero_yield: &mut p0_zero_yield,
                            touched: &mut p0_touched,
                            non_refundable_in: &mut p0_non_ref_in,
                            block_cap: FAST_BLOCK_CAP,
                            bridge_cap: DEFLATE_BRIDGE_CAP,
                            cross_block_cap: None,
                            fail_block: &mut p0_fail_block,
                        }),
                        &mut zero_cache,
                        &mut dec,
                    );
                    if status == InflateStatus::ZeroRunYield {
                        out.truncate(before);
                        let before_len = primary_slow_map.len();
                        primary_slow_map
                            .entry((hb, hbit))
                            .and_modify(|e| *e = (*e).max(end))
                            .or_insert(end);
                        if primary_slow_map.len() > before_len {
                            cd_slow_added += 1;
                        }
                        cursor = hb.saturating_add(consumed);
                        continue;
                    }
                    if status == InflateStatus::BudgetYield {
                        out.truncate(before);
                        primary_nested_pending.push((hb, hbit, end));
                        cd_nested_added += 1;
                        cursor = hb.saturating_add(consumed);
                        continue;
                    }
                    let produced = out.len() - before;
                    if produced > 0 {
                        let _ =
                            refund_kept_touched(&mut p0_block_in, &mut p0_bridge_in, &p0_touched);
                    }
                    if status == InflateStatus::OutFull && entry_cap < max && out.len() < max {
                        record_paused_def(
                            &mut paused_primary_deflate,
                            (hb, hbit),
                            end,
                            resume_skip.saturating_add(produced),
                        );
                        cd_paused_added += 1;
                    } else {
                        let done_end = match status {
                            InflateStatus::StreamEnd
                            | InflateStatus::Error
                            | InflateStatus::OutFull => usize::MAX,
                            _ => end,
                        };
                        extracted
                            .entry((hb, hbit))
                            .and_modify(|e| {
                                if done_end > *e {
                                    *e = done_end;
                                }
                            })
                            .or_insert(done_end);
                    }
                    cursor = hb.saturating_add(consumed);
                    if produced > 0 && out.len() < entry_cap {
                        out.push(b'\n');
                    }
                }
            }

            let mut primary_slow: Vec<(usize, u8, usize)> = primary_slow_map
                .into_iter()
                .map(|((hb, hbit), end)| (hb, hbit, end))
                .collect();
            primary_slow.sort_unstable();

            // Pass 1: peel genuinely nested/overlapping entries from primary
            // CDs plus any Pass-0 `ZeroRunYield` / `BudgetYield` entries,
            // reserving slices for Pass 2, Round 2, and newly discovered
            // budget/slow entries, and flushing any unrun remainder into
            // `paused_primary_deflate` whenever `out.len() < max`.
            filter_already_paused(
                &mut primary_nested_pending,
                &extracted,
                &mut paused_primary_deflate,
            );
            filter_already_paused(&mut primary_slow, &extracted, &mut paused_primary_deflate);
            let has_paused_primary =
                |emitted: &std::collections::BTreeMap<usize, usize>,
                 extracted: &std::collections::HashMap<(usize, u8), usize>,
                 paused_def: &std::collections::BTreeMap<(usize, u8), (usize, usize)>|
                 -> bool {
                    pass0_stored_paused
                        .iter()
                        .any(|&(_, s, e)| s < e && !is_stored_subsumed(emitted, s, e))
                        || paused_def
                            .iter()
                            .any(|(&k, &(end, _))| !is_extracted(extracted, k, end))
                };
            let pass1_reserve = if out.len() < max {
                let mut res = 0usize;
                if has_secondary {
                    res = res.saturating_add(((max - out.len()) / 4).min(16_384));
                }
                if has_paused_primary(&emitted_stored, &extracted, &paused_primary_deflate) {
                    res = res.saturating_add(((max - out.len()) / 4).min(16_384));
                }
                res.min((max - out.len()) / 2)
            } else {
                0
            };
            let pass1_max = max.saturating_sub(pass1_reserve).max(out.len());
            let mut primary_budget: Vec<(usize, u8, usize)> = Vec::new();
            if !primary_nested_pending.is_empty() && out.len() < pass1_max {
                let p1_nested_cap = if (!primary_slow.is_empty()
                    || primary_nested_pending.len() > 1)
                    && pass1_max.saturating_sub(out.len()) > 1
                {
                    out.len()
                        .saturating_add(((pass1_max - out.len()) / 2).max(1))
                        .min(pass1_max)
                } else {
                    pass1_max
                };
                peel_deflate_entries(
                    value,
                    std::mem::take(&mut primary_nested_pending),
                    &mut extracted,
                    &mut out,
                    p1_nested_cap,
                    max,
                    FAST_BLOCK_CAP,
                    max_peel_steps,
                    Some(FAST_ZERO_RUN_CAP),
                    Some(&mut primary_budget),
                    Some(&mut primary_slow),
                    Some(&mut paused_primary_deflate),
                    &mut zero_cache,
                    &mut dec,
                );
            }
            if !primary_budget.is_empty() && out.len() < pass1_max {
                filter_already_paused(&mut primary_budget, &extracted, &mut paused_primary_deflate);
                if !primary_budget.is_empty() {
                    let has_p1_paused =
                        has_paused_primary(&emitted_stored, &extracted, &paused_primary_deflate);
                    let p1_budget_cap =
                        if (!primary_slow.is_empty() || primary_budget.len() > 1 || has_p1_paused)
                            && pass1_max.saturating_sub(out.len()) > 1
                        {
                            out.len()
                                .saturating_add(((pass1_max - out.len()) / 2).max(1))
                                .min(pass1_max)
                        } else {
                            pass1_max
                        };
                    peel_deflate_entries(
                        value,
                        std::mem::take(&mut primary_budget),
                        &mut extracted,
                        &mut out,
                        p1_budget_cap,
                        max,
                        FAST_BLOCK_CAP,
                        max_peel_steps,
                        Some(FAST_ZERO_RUN_CAP),
                        None,
                        Some(&mut primary_slow),
                        Some(&mut paused_primary_deflate),
                        &mut zero_cache,
                        &mut dec,
                    );
                }
            }
            if !primary_slow.is_empty() && out.len() < pass1_max {
                filter_already_paused(&mut primary_slow, &extracted, &mut paused_primary_deflate);
                if !primary_slow.is_empty() {
                    let p1_slow_cap = if (primary_slow.len() > 1
                        || has_paused_primary(&emitted_stored, &extracted, &paused_primary_deflate))
                        && pass1_max.saturating_sub(out.len()) > 1
                    {
                        out.len()
                            .saturating_add(((pass1_max - out.len()) / 2).max(1))
                            .min(pass1_max)
                    } else {
                        pass1_max
                    };
                    peel_deflate_entries(
                        value,
                        std::mem::take(&mut primary_slow),
                        &mut extracted,
                        &mut out,
                        p1_slow_cap,
                        max,
                        SLOW_BLOCK_CAP,
                        max_peel_steps,
                        None,
                        None,
                        None,
                        Some(&mut paused_primary_deflate),
                        &mut zero_cache,
                        &mut dec,
                    );
                }
            }
            if out.len() < max {
                for (hb, hbit, end) in primary_nested_pending
                    .into_iter()
                    .chain(primary_budget)
                    .chain(primary_slow)
                {
                    if !is_extracted(&extracted, (hb, hbit), end) {
                        record_paused_def(&mut paused_primary_deflate, (hb, hbit), end, 0);
                    }
                }
            }

            // Pass 2: emit remaining entries from secondary CDs, reserving
            // half of remaining room for Round 2 whenever live paused primary
            // entries remain, and flushing any unrun secondary entries into
            // `paused_secondary_deflate` when `out.len() < max`.
            let pass2_max =
                if has_paused_primary(&emitted_stored, &extracted, &paused_primary_deflate)
                    && out.len() < max
                {
                    max.saturating_sub((max - out.len()) / 2).max(out.len())
                } else {
                    max
                };
            let mut secondary_stored_paused: Vec<(usize, usize, usize)> = Vec::new();
            let mut secondary_pending: Vec<(usize, u8, usize)> = sec_by_head
                .into_iter()
                .map(|((hb, hbit), end)| (hb, hbit, end))
                .collect();
            filter_already_paused(
                &mut secondary_pending,
                &extracted,
                &mut paused_primary_deflate,
            );
            if !secondary_stored_raw.is_empty() && out.len() < max {
                let sec_stored: Vec<(usize, usize, usize)> =
                    coalesce_stored_spans(secondary_stored_raw)
                        .into_iter()
                        .filter_map(|(s, e)| {
                            if let Some((_, &pe)) = emitted_stored.range(..=s).next_back()
                                && pe > s
                            {
                                (pe < e).then_some((s, pe, e))
                            } else {
                                Some((s, s, e))
                            }
                        })
                        .collect();
                if !sec_stored.is_empty() {
                    if out.len() < pass2_max {
                        let sec_stored_cap = if !secondary_pending.is_empty()
                            && pass2_max.saturating_sub(out.len()) > 1
                        {
                            out.len()
                                .saturating_add(((pass2_max - out.len()) / 2).max(1))
                                .min(pass2_max)
                        } else {
                            pass2_max
                        };
                        emit_stored_spans(
                            &sec_stored,
                            sec_stored_cap,
                            true,
                            &mut emitted_stored,
                            &mut secondary_stored_paused,
                            &mut out,
                        );
                    } else {
                        secondary_stored_paused.extend(sec_stored);
                    }
                }
            }
            let mut secondary_budget: Vec<(usize, u8, usize)> = Vec::new();
            let mut secondary_slow: Vec<(usize, u8, usize)> = Vec::new();
            if !secondary_pending.is_empty() && out.len() < pass2_max {
                let p2_pending_cap =
                    if secondary_pending.len() > 1 && pass2_max.saturating_sub(out.len()) > 1 {
                        out.len()
                            .saturating_add(((pass2_max - out.len()) / 2).max(1))
                            .min(pass2_max)
                    } else {
                        pass2_max
                    };
                peel_deflate_entries(
                    value,
                    std::mem::take(&mut secondary_pending),
                    &mut extracted,
                    &mut out,
                    p2_pending_cap,
                    max,
                    FAST_BLOCK_CAP,
                    max_peel_steps,
                    Some(FAST_ZERO_RUN_CAP),
                    Some(&mut secondary_budget),
                    Some(&mut secondary_slow),
                    Some(&mut paused_secondary_deflate),
                    &mut zero_cache,
                    &mut dec,
                );
            }
            let has_paused_secondary =
                |sec_stored_paused: &[(usize, usize, usize)],
                 emitted: &std::collections::BTreeMap<usize, usize>,
                 extracted: &std::collections::HashMap<(usize, u8), usize>,
                 paused_def: &std::collections::BTreeMap<(usize, u8), (usize, usize)>|
                 -> bool {
                    sec_stored_paused
                        .iter()
                        .any(|&(_, s, e)| s < e && !is_stored_subsumed(emitted, s, e))
                        || paused_def
                            .iter()
                            .any(|(&k, &(end, _))| !is_extracted(extracted, k, end))
                };
            if !secondary_budget.is_empty() && out.len() < pass2_max {
                filter_already_paused(
                    &mut secondary_budget,
                    &extracted,
                    &mut paused_secondary_deflate,
                );
                if !secondary_budget.is_empty() {
                    let has_p2_paused =
                        has_paused_primary(&emitted_stored, &extracted, &paused_primary_deflate)
                            || has_paused_secondary(
                                &secondary_stored_paused,
                                &emitted_stored,
                                &extracted,
                                &paused_secondary_deflate,
                            );
                    let p2_budget_cap = if (!secondary_slow.is_empty()
                        || secondary_budget.len() > 1
                        || has_p2_paused)
                        && pass2_max.saturating_sub(out.len()) > 1
                    {
                        out.len()
                            .saturating_add(((pass2_max - out.len()) / 2).max(1))
                            .min(pass2_max)
                    } else {
                        pass2_max
                    };
                    peel_deflate_entries(
                        value,
                        std::mem::take(&mut secondary_budget),
                        &mut extracted,
                        &mut out,
                        p2_budget_cap,
                        max,
                        FAST_BLOCK_CAP,
                        max_peel_steps,
                        Some(FAST_ZERO_RUN_CAP),
                        None,
                        Some(&mut secondary_slow),
                        Some(&mut paused_secondary_deflate),
                        &mut zero_cache,
                        &mut dec,
                    );
                }
            }
            if !secondary_slow.is_empty() && out.len() < pass2_max {
                filter_already_paused(
                    &mut secondary_slow,
                    &extracted,
                    &mut paused_secondary_deflate,
                );
                if !secondary_slow.is_empty() {
                    let has_p2_paused =
                        has_paused_primary(&emitted_stored, &extracted, &paused_primary_deflate)
                            || has_paused_secondary(
                                &secondary_stored_paused,
                                &emitted_stored,
                                &extracted,
                                &paused_secondary_deflate,
                            );
                    let p2_slow_cap = if (secondary_slow.len() > 1 || has_p2_paused)
                        && pass2_max.saturating_sub(out.len()) > 1
                    {
                        out.len()
                            .saturating_add(((pass2_max - out.len()) / 2).max(1))
                            .min(pass2_max)
                    } else {
                        pass2_max
                    };
                    peel_deflate_entries(
                        value,
                        std::mem::take(&mut secondary_slow),
                        &mut extracted,
                        &mut out,
                        p2_slow_cap,
                        max,
                        SLOW_BLOCK_CAP,
                        max_peel_steps,
                        None,
                        None,
                        None,
                        Some(&mut paused_secondary_deflate),
                        &mut zero_cache,
                        &mut dec,
                    );
                }
            }
            if out.len() < max {
                for (hb, hbit, end) in secondary_pending
                    .into_iter()
                    .chain(secondary_budget)
                    .chain(secondary_slow)
                {
                    if !is_extracted(&extracted, (hb, hbit), end) {
                        record_paused_def(&mut paused_secondary_deflate, (hb, hbit), end, 0);
                    }
                }
            }

            // Round 2: merge wider secondary bounds/progress into overlapping
            // primary pause entries before draining primary ahead of secondary
            // with separate input budgets, `refund_kept_touched` input refunds,
            // reserved slow-pass slices, multi-round `BudgetYield` retry, and
            // `fair_resume_overlap`.
            for (&k, &(end, skip_out)) in &paused_secondary_deflate {
                if let Some(prim) = paused_primary_deflate.get_mut(&k) {
                    prim.0 = prim.0.max(end);
                    prim.1 = prim.1.max(skip_out);
                }
            }
            let r2_primary_deflate: Vec<(usize, u8, usize, usize)> = paused_primary_deflate
                .iter()
                .filter(|&(&k, &(end, _))| !is_extracted(&extracted, k, end))
                .map(|(&(hb, hbit), &(end, skip_out))| (hb, hbit, end, skip_out))
                .collect();
            let r2_secondary_deflate: Vec<(usize, u8, usize, usize)> = paused_secondary_deflate
                .into_iter()
                .filter(|&(k, (end, _))| {
                    !paused_primary_deflate.contains_key(&k) && !is_extracted(&extracted, k, end)
                })
                .map(|((hb, hbit), (end, skip_out))| (hb, hbit, end, skip_out))
                .collect();

            let mut pass0_stored_rem: Vec<(usize, usize, usize)> = Vec::new();
            if out.len() < max && !pass0_stored_paused.is_empty() {
                let r2_stored_cap =
                    if !r2_primary_deflate.is_empty() || !r2_secondary_deflate.is_empty() {
                        out.len()
                            .saturating_add(((max - out.len()) / 2).max(1))
                            .min(max)
                    } else {
                        max
                    };
                emit_stored_spans(
                    &pass0_stored_paused,
                    r2_stored_cap,
                    true,
                    &mut emitted_stored,
                    &mut pass0_stored_rem,
                    &mut out,
                );
            }

            let round2_in_cap = value
                .len()
                .saturating_mul(4)
                .max(64 * 1024)
                .min(value.len().saturating_add(4 * 1024 * 1024));
            if out.len() < max
                && (!r2_primary_deflate.is_empty() || !r2_secondary_deflate.is_empty())
            {
                let num_blocks = value.len().div_ceil(DEFLATE_BLOCK_SIZE).max(1);
                let mut r2_block_in = vec![0usize; num_blocks];
                let mut r2_bridge_in = vec![0usize; num_blocks];
                let mut r2_zero_yield = vec![0usize; num_blocks];
                let mut r2_touched: Vec<(usize, usize, usize, bool)> = Vec::new();
                let mut r2_non_ref_in = 0usize;
                let mut r2_fail_block: Option<usize> = None;

                let mut run_r2_pass = |entries: Vec<(usize, u8, usize, usize)>,
                                       pass_cap: usize,
                                       in_used: &mut usize,
                                       in_cap: usize,
                                       zero_cap: Option<usize>,
                                       check_dens: bool,
                                       reset_blocks: bool,
                                       use_cross_block: bool,
                                       defer_slow: Option<&mut Vec<(usize, u8, usize, usize)>>,
                                       defer_rem: Option<&mut Vec<(usize, u8, usize, usize)>>,
                                       out: &mut Vec<u8>| {
                    if reset_blocks {
                        r2_block_in.fill(0);
                        r2_bridge_in.fill(0);
                        r2_zero_yield.fill(0);
                    }
                    let mut defer_slow = defer_slow;
                    let mut defer_rem = defer_rem;
                    let initial_slow_len = defer_slow.as_ref().map_or(0, |v| v.len());
                    let initial_rem_len = defer_rem.as_ref().map_or(0, |v| v.len());
                    let pass_base =
                        (pass_cap.saturating_sub(out.len()) / entries.len().max(1)).max(1);
                    let mut rem_entries = entries.len();
                    for (hb, hbit, end, skip_out) in entries {
                        if out.len() >= pass_cap {
                            if let Some(rem) = defer_rem.as_deref_mut() {
                                rem.push((hb, hbit, end, skip_out));
                            }
                            continue;
                        }
                        if *in_used >= in_cap {
                            if let Some(slow) = defer_slow.as_deref_mut() {
                                slow.push((hb, hbit, end, skip_out));
                                continue;
                            }
                            break;
                        }
                        let newly_slow = defer_slow
                            .as_ref()
                            .map_or(0, |v| v.len().saturating_sub(initial_slow_len));
                        let newly_rem = defer_rem
                            .as_ref()
                            .map_or(0, |v| v.len().saturating_sub(initial_rem_len));
                        let unrun = rem_entries.saturating_add(newly_slow);
                        let entry_cap =
                            fair_waterfill_cap(out.len(), pass_cap, pass_base, unrun, newly_rem);
                        rem_entries = rem_entries.saturating_sub(1);
                        let room = entry_cap - out.len();
                        let ov = fair_resume_overlap(skip_out, room);
                        let resume_skip = skip_out.saturating_sub(ov);
                        let before = out.len();
                        let cross = use_cross_block
                            .then_some((hb / DEFLATE_BLOCK_SIZE, SLOW_BLOCK_CAP / 2));
                        let (status, _consumed) = inflate_deflate_from_bit(
                            value,
                            hb,
                            hbit,
                            end,
                            out,
                            entry_cap,
                            resume_skip,
                            zero_cap,
                            check_dens,
                            Some(BlockBudget {
                                block_in: &mut r2_block_in,
                                bridge_in: &mut r2_bridge_in,
                                block_zero_yield: &mut r2_zero_yield,
                                touched: &mut r2_touched,
                                non_refundable_in: &mut r2_non_ref_in,
                                block_cap: SLOW_BLOCK_CAP,
                                bridge_cap: DEFLATE_BRIDGE_CAP,
                                cross_block_cap: cross,
                                fail_block: &mut r2_fail_block,
                            }),
                            &mut zero_cache,
                            &mut dec,
                        );
                        let actual_in: usize = r2_touched
                            .iter()
                            .map(|t| t.1)
                            .sum::<usize>()
                            .saturating_add(r2_non_ref_in);
                        *in_used = in_used.saturating_add(actual_in);
                        let produced = out.len() - before;
                        if status == InflateStatus::ZeroRunYield
                            && let Some(slow) = defer_slow.as_deref_mut()
                        {
                            out.truncate(before);
                            slow.push((hb, hbit, end, skip_out));
                            continue;
                        }
                        if status == InflateStatus::BudgetYield
                            && let Some(slow) = defer_slow.as_deref_mut()
                        {
                            let next_skip = resume_skip.saturating_add(produced);
                            if zero_cap.is_none() && produced > 0 && next_skip > skip_out {
                                let refunded = refund_kept_touched(
                                    &mut r2_block_in,
                                    &mut r2_bridge_in,
                                    &r2_touched,
                                );
                                *in_used = in_used.saturating_sub(refunded);
                                if out.len() < entry_cap {
                                    out.push(b'\n');
                                }
                                slow.push((hb, hbit, end, next_skip));
                            } else {
                                out.truncate(before);
                                slow.push((hb, hbit, end, skip_out));
                            }
                            continue;
                        }
                        if produced > 0 {
                            let refunded = refund_kept_touched(
                                &mut r2_block_in,
                                &mut r2_bridge_in,
                                &r2_touched,
                            );
                            *in_used = in_used.saturating_sub(refunded);
                            if out.len() < entry_cap {
                                out.push(b'\n');
                            }
                        }
                        if status == InflateStatus::OutFull
                            && entry_cap < max
                            && out.len() < max
                            && let Some(rem) = defer_rem.as_deref_mut()
                        {
                            rem.push((hb, hbit, end, resume_skip.saturating_add(produced)));
                        }
                    }
                };

                type R2DeflateItem = (usize, u8, usize, usize);
                let mut drain_r2_group =
                    |group: Vec<R2DeflateItem>,
                     initial_slow: Vec<R2DeflateItem>,
                     group_cap: usize,
                     fast_in: &mut usize,
                     slow_in: &mut usize,
                     out: &mut Vec<u8>|
                     -> (Vec<R2DeflateItem>, Vec<R2DeflateItem>) {
                        if (group.is_empty() && initial_slow.is_empty()) || out.len() >= group_cap {
                            return (group, initial_slow);
                        }
                        let mut rem1: Vec<(usize, u8, usize, usize)> = Vec::new();
                        let mut slow: Vec<(usize, u8, usize, usize)> = initial_slow;
                        fn run_r2_slow<F>(
                            pass: &mut F,
                            mut pending: Vec<(usize, u8, usize, usize)>,
                            cap: usize,
                            max: usize,
                            round2_in_cap: usize,
                            s_in: &mut usize,
                            out: &mut Vec<u8>,
                        ) -> Vec<(usize, u8, usize, usize)>
                        where
                            F: FnMut(
                                Vec<(usize, u8, usize, usize)>,
                                usize,
                                &mut usize,
                                usize,
                                Option<usize>,
                                bool,
                                bool,
                                bool,
                                Option<&mut Vec<(usize, u8, usize, usize)>>,
                                Option<&mut Vec<(usize, u8, usize, usize)>>,
                                &mut Vec<u8>,
                            ),
                        {
                            let mut still: Vec<(usize, u8, usize, usize)> = Vec::new();
                            let mut round = 0usize;
                            let mut yield_checks = 0usize;
                            while !pending.is_empty()
                                && out.len() < cap
                                && *s_in < round2_in_cap
                                && yield_checks < 65_536
                            {
                                let prev_len = pending.len();
                                let out_before = out.len();
                                if round == 0 {
                                    pending.sort_by_key(|&(hb, _, end, _)| end.saturating_sub(hb));
                                } else if round == 1 {
                                    pending.reverse();
                                } else if pending.len() > 1 {
                                    let step = golden_coprime_step(pending.len());
                                    pending.rotate_left(step);
                                }
                                let mut next_budget: Vec<(usize, u8, usize, usize)> = Vec::new();
                                pass(
                                    pending,
                                    cap,
                                    s_in,
                                    round2_in_cap,
                                    None,
                                    false,
                                    true,
                                    true,
                                    Some(&mut next_budget),
                                    Some(&mut still),
                                    out,
                                );
                                yield_checks = yield_checks.saturating_add(next_budget.len());
                                let stuck =
                                    next_budget.len() >= prev_len && out.len() == out_before;
                                pending = next_budget;
                                if stuck {
                                    break;
                                }
                                round += 1;
                            }
                            if cap < max {
                                still.extend(pending);
                            }
                            still
                        }
                        if !group.is_empty() {
                            let p1_cap = if (!slow.is_empty() || group.len() > 1)
                                && group_cap.saturating_sub(out.len()) > 1
                            {
                                out.len()
                                    .saturating_add(((group_cap - out.len()) / 2).max(1))
                                    .min(group_cap)
                            } else {
                                group_cap
                            };
                            run_r2_pass(
                                group,
                                p1_cap,
                                fast_in,
                                round2_in_cap,
                                Some(FAST_ZERO_RUN_CAP),
                                true,
                                true,
                                false,
                                Some(&mut slow),
                                Some(&mut rem1),
                                out,
                            );
                        }
                        let mut rem2: Vec<(usize, u8, usize, usize)> = Vec::new();
                        if out.len() < group_cap && !rem1.is_empty() {
                            let rem_cap = if (!slow.is_empty() || rem1.len() > 1)
                                && group_cap.saturating_sub(out.len()) > 1
                            {
                                out.len()
                                    .saturating_add(((group_cap - out.len()) / 2).max(1))
                                    .min(group_cap)
                            } else {
                                group_cap
                            };
                            run_r2_pass(
                                rem1,
                                rem_cap,
                                fast_in,
                                round2_in_cap,
                                Some(FAST_ZERO_RUN_CAP),
                                true,
                                false,
                                false,
                                Some(&mut slow),
                                Some(&mut rem2),
                                out,
                            );
                        } else {
                            rem2 = rem1;
                        }
                        let mut leftover_slow: Vec<(usize, u8, usize, usize)> = Vec::new();
                        if !slow.is_empty() {
                            if out.len() < group_cap {
                                let slow_still = run_r2_slow(
                                    &mut run_r2_pass,
                                    slow,
                                    group_cap,
                                    max,
                                    round2_in_cap,
                                    slow_in,
                                    out,
                                );
                                if out.len() < group_cap && !slow_still.is_empty() {
                                    leftover_slow = run_r2_slow(
                                        &mut run_r2_pass,
                                        slow_still,
                                        group_cap,
                                        max,
                                        round2_in_cap,
                                        slow_in,
                                        out,
                                    );
                                } else if group_cap < max {
                                    leftover_slow = slow_still;
                                }
                            } else if group_cap < max {
                                leftover_slow = slow;
                            }
                        }
                        if out.len() < group_cap && !rem2.is_empty() {
                            let mut tail_rem = rem2;
                            for _ in 0..4 {
                                if out.len() >= group_cap || tail_rem.is_empty() {
                                    break;
                                }
                                let before_wf = out.len();
                                let mut next_rem: Vec<(usize, u8, usize, usize)> = Vec::new();
                                let mut tail_slow: Vec<(usize, u8, usize, usize)> = Vec::new();
                                run_r2_pass(
                                    tail_rem,
                                    group_cap,
                                    fast_in,
                                    round2_in_cap,
                                    Some(FAST_ZERO_RUN_CAP),
                                    true,
                                    true,
                                    false,
                                    Some(&mut tail_slow),
                                    Some(&mut next_rem),
                                    out,
                                );
                                if !tail_slow.is_empty() {
                                    if out.len() < group_cap {
                                        let ts_cap = if !next_rem.is_empty()
                                            && group_cap.saturating_sub(out.len()) > 1
                                        {
                                            out.len()
                                                .saturating_add(
                                                    ((group_cap - out.len()) / 2).max(1),
                                                )
                                                .min(group_cap)
                                        } else {
                                            group_cap
                                        };
                                        let ts_still = run_r2_slow(
                                            &mut run_r2_pass,
                                            tail_slow,
                                            ts_cap,
                                            max,
                                            round2_in_cap,
                                            slow_in,
                                            out,
                                        );
                                        leftover_slow.extend(ts_still);
                                    } else if group_cap < max {
                                        leftover_slow.extend(tail_slow);
                                    }
                                }
                                tail_rem = next_rem;
                                if out.len() == before_wf {
                                    break;
                                }
                            }
                            return (tail_rem, leftover_slow);
                        }
                        (rem2, leftover_slow)
                    };

                let mut prim_fast_in = 0usize;
                let mut prim_slow_in = 0usize;
                let mut prim_leftover_fast: Vec<(usize, u8, usize, usize)> = Vec::new();
                let mut prim_leftover_slow: Vec<(usize, u8, usize, usize)> = Vec::new();
                if !r2_primary_deflate.is_empty() && out.len() < max {
                    let prim_cap =
                        if !r2_secondary_deflate.is_empty() && max.saturating_sub(out.len()) > 1 {
                            let rem = max - out.len();
                            out.len().saturating_add((rem - rem / 4).max(1)).min(max)
                        } else {
                            max
                        };
                    (prim_leftover_fast, prim_leftover_slow) = drain_r2_group(
                        r2_primary_deflate,
                        Vec::new(),
                        prim_cap,
                        &mut prim_fast_in,
                        &mut prim_slow_in,
                        &mut out,
                    );
                }
                if !r2_secondary_deflate.is_empty() && out.len() < max {
                    let mut sec_fast_in = 0usize;
                    let mut sec_slow_in = 0usize;
                    let mut sec_fast = r2_secondary_deflate;
                    let mut sec_slow = Vec::new();
                    for _ in 0..4 {
                        if out.len() >= max || (sec_fast.is_empty() && sec_slow.is_empty()) {
                            break;
                        }
                        let before_sec = out.len();
                        (sec_fast, sec_slow) = drain_r2_group(
                            sec_fast,
                            sec_slow,
                            max,
                            &mut sec_fast_in,
                            &mut sec_slow_in,
                            &mut out,
                        );
                        if out.len() == before_sec {
                            break;
                        }
                    }
                }
                if (!prim_leftover_fast.is_empty() || !prim_leftover_slow.is_empty())
                    && out.len() < max
                {
                    let mut p_fast = prim_leftover_fast;
                    let mut p_slow = prim_leftover_slow;
                    for _ in 0..4 {
                        if out.len() >= max || (p_fast.is_empty() && p_slow.is_empty()) {
                            break;
                        }
                        let before_p = out.len();
                        (p_fast, p_slow) = drain_r2_group(
                            p_fast,
                            p_slow,
                            max,
                            &mut prim_fast_in,
                            &mut prim_slow_in,
                            &mut out,
                        );
                        if out.len() == before_p {
                            break;
                        }
                    }
                }
            }
            if out.len() < max && !pass0_stored_rem.is_empty() {
                let mut sink = Vec::new();
                emit_stored_spans(
                    &pass0_stored_rem,
                    max,
                    true,
                    &mut emitted_stored,
                    &mut sink,
                    &mut out,
                );
            }
            if out.len() < max && !secondary_stored_paused.is_empty() {
                let mut sink = Vec::new();
                emit_stored_spans(
                    &secondary_stored_paused,
                    max,
                    true,
                    &mut emitted_stored,
                    &mut sink,
                    &mut out,
                );
            }

            if !out.is_empty() {
                return Some(out);
            }
        }
    }

    // 2. Fallback: local-header scan for EOCD-less / truncated streams (and
    //    EOCD-less SFX archives with arbitrary non-ZIP preambles, matching
    //    7-Zip auto-detection while skipping invalid/decoy `PK\x03\x04` bytes).
    const MAX_RESYNC_HOPS: usize = 64;
    const BIT3_DISC_SKIP_OUT: usize = 256 * 1024;

    let is_valid_zip_header_at = |pos: usize| -> bool {
        if pos == value.len() {
            return true;
        }
        match value.get(pos..pos.saturating_add(4)) {
            Some(LOCAL) => {
                pos.checked_add(30).is_some_and(|e| e <= value.len())
                    && u16_at(pos + 26)
                        .zip(u16_at(pos + 28))
                        .and_then(|(nl, xl)| {
                            pos.checked_add(30)
                                .and_then(|p| p.checked_add(nl))
                                .and_then(|p| p.checked_add(xl))
                        })
                        .is_some_and(|d| d <= value.len())
            }
            Some(CD) => pos.checked_add(46).is_some_and(|e| e <= value.len()),
            Some(EOCD) => pos.checked_add(22).is_some_and(|e| e <= value.len()),
            Some(Z64_EOCD) => pos.checked_add(56).is_some_and(|e| e <= value.len()),
            Some(Z64_LOC) => pos.checked_add(20).is_some_and(|e| e <= value.len()),
            _ => false,
        }
    };

    // Match signed `PK\x07\x08` boundary-aligned descriptors first, then
    // unsigned boundary-aligned descriptors (defeating GF(2) CRC-32 signature
    // collisions while returning an alternate `LOCAL` offset when ambiguous),
    // then `is_zip_boundary(next)` before non-boundary matches.
    let skip_data_descriptor = |next: usize, expected_comp: usize| -> (usize, Option<usize>) {
        let comp32 = expected_comp & 0xFFFF_FFFF;
        let has_sig = value.get(next..next.saturating_add(4)) == Some(DATA_DESC);
        let cands: [(usize, bool); 4] = [
            (
                next.saturating_add(24),
                has_sig
                    && next.checked_add(24).is_some_and(|e| e <= value.len())
                    && u64_at(next + 8) == Some(expected_comp),
            ),
            (
                next.saturating_add(16),
                has_sig
                    && next.checked_add(16).is_some_and(|e| e <= value.len())
                    && u32_at(next + 8) == Some(comp32),
            ),
            (
                next.saturating_add(20),
                next.checked_add(20).is_some_and(|e| e <= value.len())
                    && u64_at(next + 4) == Some(expected_comp),
            ),
            (
                next.saturating_add(12),
                next.checked_add(12).is_some_and(|e| e <= value.len())
                    && u32_at(next + 4) == Some(comp32),
            ),
        ];
        for &(end, ok) in &cands[..2] {
            if ok && is_zip_boundary(end) {
                return (end, None);
            }
        }
        for &(end, ok) in &cands[2..] {
            if ok && is_valid_zip_header_at(end) {
                let alt = (value.get(next..next.saturating_add(4)) == Some(LOCAL)
                    && is_valid_zip_header_at(next))
                .then_some(next);
                return (end, alt);
            }
        }
        if is_zip_boundary(next) {
            return (next, None);
        }
        for &(end, ok) in &cands {
            if ok {
                return (end, None);
            }
        }
        let fallback_len = if has_sig { 16 } else { 12 };
        (next.saturating_add(fallback_len).min(value.len()), None)
    };

    struct Sec2State {
        zero_cache: ZeroDeflateCache,
        lfh_z64: LfhZ64Cache,
        probe_dec: flate2::Decompress,
        // Lazily indexed valid boundary-aligned `PK\x07\x08` Data Descriptors
        // keyed by `expected_data_at & 0xFFFF_FFFF` -> sorted `(dd_pos, next_at)`
        // (24-byte ZIP64 before 16-byte 32-bit at identical `dd_pos`), plus a
        // filtered Stored-only index requiring `comp == uncomp` so Stored DD
        // bounds lookups are O(log K) even under decoy `comp != uncomp` floods.
        dd_by_data_at: Option<std::collections::HashMap<usize, Vec<(usize, usize)>>>,
        stored_dd_by_data_at: Option<std::collections::HashMap<usize, Vec<(usize, usize)>>>,
        // Maps `(hb, hbit)` -> `Some(need_end)` (minimum byte offset to emit
        // 1 output byte within `hb + 512`) or `None` (confirmed non-emitting
        // within `hb + 512`), probed once via stack-only RFC-1951 decoding.
        probe_first_out: std::collections::HashMap<(usize, u8), Option<usize>>,
    }
    let mut sec2_state = Sec2State {
        zero_cache: ZeroDeflateCache::new(),
        lfh_z64: LfhZ64Cache::new(value.len()),
        probe_dec: flate2::Decompress::new(false),
        dd_by_data_at: None,
        stored_dd_by_data_at: None,
        probe_first_out: std::collections::HashMap::new(),
    };
    let build_stored_dd_index = || -> std::collections::HashMap<usize, Vec<(usize, usize)>> {
        let mut map: std::collections::HashMap<usize, Vec<(usize, usize)>> =
            std::collections::HashMap::new();
        let scan_end = value.len().saturating_sub(16);
        let mut i = 0usize;
        while i <= scan_end {
            if value[i] == DATA_DESC[0] && value.get(i..i + 4) == Some(DATA_DESC) {
                if i.checked_add(24).is_some_and(|e| e <= value.len())
                    && is_zip_boundary(i + 24)
                    && let (Some(c64), Some(u64_v)) = (u64_at(i + 8), u64_at(i + 16))
                    && c64 == u64_v
                    && c64 <= i
                {
                    let key = (i - c64) & 0xFFFF_FFFF;
                    map.entry(key).or_default().push((i, i + 24));
                }
                if is_zip_boundary(i + 16)
                    && let (Some(c32), Some(u32_v)) = (u32_at(i + 8), u32_at(i + 12))
                    && c32 == u32_v
                {
                    let key = i.wrapping_sub(c32) & 0xFFFF_FFFF;
                    map.entry(key).or_default().push((i, i + 16));
                }
            }
            i += 1;
        }
        map
    };
    let find_bit3_dd =
        |data_at: usize, start_from: usize, s2: &mut Sec2State| -> Option<(usize, usize)> {
            if start_from.saturating_add(16) > value.len() {
                return None;
            }
            let scan_end = value.len().saturating_sub(16);
            let search_from = start_from.max(data_at);
            if search_from > scan_end {
                return None;
            }
            let by_data_at = s2.dd_by_data_at.get_or_insert_with(build_dd_index);
            let list = by_data_at.get(&(data_at & 0xFFFF_FFFF))?;
            let idx = list.partition_point(|&(p, _)| p < search_from);
            for &(p, next_at) in &list[idx..] {
                let span = p - data_at;
                if next_at - p == 24 {
                    if u64_at(p + 8) == Some(span) {
                        return Some((p, next_at));
                    }
                } else if u32_at(p + 8) == Some(span & 0xFFFF_FFFF) {
                    return Some((p, next_at));
                }
            }
            None
        };
    let find_bit3_stored_dd_bounds =
        |data_at: usize, s2: &mut Sec2State| -> Option<((usize, usize), (usize, usize))> {
            if data_at.saturating_add(16) > value.len() {
                return None;
            }
            let by_data_at = s2
                .stored_dd_by_data_at
                .get_or_insert_with(build_stored_dd_index);
            let list = by_data_at.get(&(data_at & 0xFFFF_FFFF))?;
            let idx = list.partition_point(|&(p, _)| p < data_at);
            let matches_stored = |p: usize, next_at: usize| -> bool {
                let span = p - data_at;
                if next_at - p == 24 {
                    u64_at(p + 8) == Some(span) && u64_at(p + 16) == Some(span)
                } else {
                    let s32 = span & 0xFFFF_FFFF;
                    u32_at(p + 8) == Some(s32) && u32_at(p + 12) == Some(s32)
                }
            };
            let earliest = list[idx..]
                .iter()
                .copied()
                .find(|&(p, next_at)| matches_stored(p, next_at))?;
            let latest = list[idx..]
                .iter()
                .rev()
                .copied()
                .find(|&(p, next_at)| matches_stored(p, next_at))
                .unwrap_or(earliest);
            Some((earliest, latest))
        };

    let find_sfx_local = |from: usize, scan_limit: usize, s2: &mut Sec2State| -> Option<usize> {
        if scan_limit == 0 {
            return None;
        }
        let scan_hi = value.len().saturating_sub(30).min(scan_limit - 1);
        if from > scan_hi {
            return None;
        }
        for cand in from..=scan_hi {
            if value.get(cand..cand + 4) == Some(LOCAL)
                && let (Some(flags), Some(method), Some(comp), Some(uncomp), Some(nl), Some(xl)) = (
                    u16_at(cand + 6),
                    u16_at(cand + 8),
                    u32_at(cand + 18),
                    u32_at(cand + 22),
                    u16_at(cand + 26),
                    u16_at(cand + 28),
                )
                && matches!(method, 0 | 8)
                && let Some(extra_start) = cand.checked_add(30).and_then(|p| p.checked_add(nl))
                && let Some(data_at) = extra_start.checked_add(xl)
                && data_at < value.len()
            {
                let bit3 = (flags & 0x0008) != 0;
                if !bit3 && value[cand + 30..extra_start].contains(&0) {
                    continue;
                }
                let (eff_comp, eff_uncomp, min_bound_comp) = if comp == U32_MAX || uncomp == U32_MAX
                {
                    if comp == U32_MAX && xl < 12 && !bit3 && method != 0 {
                        continue;
                    }
                    let (ec, eu, mb) = resolve_lfh_z64(
                        cand,
                        extra_start,
                        data_at,
                        uncomp,
                        comp,
                        data_at,
                        &mut s2.lfh_z64,
                    );
                    if comp == U32_MAX
                        && (ec == 0 || ec == U32_MAX)
                        && !bit3
                        && (method != 0 || eu == 0 || eu == U32_MAX)
                    {
                        continue;
                    }
                    (ec, eu, mb)
                } else {
                    (comp, uncomp, None)
                };

                if method == 0 {
                    let has_stored_bound = |len: usize| -> bool {
                        len > 0
                            && len != U32_MAX
                            && data_at.checked_add(len).is_some_and(|e| {
                                e <= value.len()
                                    && (is_zip_boundary(e)
                                        || (bit3
                                            && [12usize, 16, 20, 24].into_iter().any(|dd_len| {
                                                e.checked_add(dd_len).is_some_and(|d| {
                                                    d <= value.len() && is_zip_boundary(d)
                                                })
                                            })))
                            })
                    };
                    let has_comp_bound = min_bound_comp.is_some() || has_stored_bound(eff_comp);
                    let has_uncomp_bound = has_stored_bound(eff_uncomp);
                    let stored_ok = if bit3 {
                        find_bit3_stored_dd_bounds(data_at, s2).is_some()
                            || has_comp_bound
                            || has_uncomp_bound
                    } else {
                        has_comp_bound || has_uncomp_bound
                    };
                    if stored_ok {
                        return Some(cand);
                    }
                } else {
                    let def_ok = bit3 || (eff_comp > 0 && eff_comp != U32_MAX);
                    if def_ok
                        && let CanonicalHead::Block(hb, hbit) =
                            s2.zero_cache.resolve(value, data_at)
                    {
                        let entry_end = if bit3 {
                            value.len()
                        } else {
                            data_at.saturating_add(eff_comp).min(value.len())
                        };
                        if hb >= entry_end {
                            continue;
                        }
                        if let Some(&cached) = s2.probe_first_out.get(&(hb, hbit)) {
                            if let Some(need_end) = cached
                                && need_end <= entry_end
                            {
                                return Some(cand);
                            }
                            continue;
                        }
                        let full_probe_end = value.len().min(hb.saturating_add(512));
                        let probed = probe_deflate_first_output(value, hb, hbit, full_probe_end);
                        if s2.probe_first_out.len() >= 131_072 {
                            s2.probe_first_out.clear();
                        }
                        s2.probe_first_out.insert((hb, hbit), probed);
                        if let Some(need_end) = probed
                            && need_end <= entry_end
                        {
                            return Some(cand);
                        }
                    }
                }
            }
        }
        None
    };

    // Phase A: discover all local-header entries in one bounded pass with a
    // deduplicated alternate-offset worklist and monotonic unverified fallback
    // cursor so decoy `bit3` descriptors or dual Stored boundaries can never
    // hijack scanning past real entries.
    const MAX_PENDING_OFFSETS: usize = 128;
    let mut sec2_stored_raw: Vec<(usize, usize)> = Vec::new();
    let mut sec2_deflate: Vec<(usize, u8, usize)> = Vec::new();
    let mut sec2_deflate_idx: std::collections::HashMap<(usize, u8), usize> =
        std::collections::HashMap::new();
    let record_sec2_deflate = |entries: &mut Vec<(usize, u8, usize)>,
                               idx_map: &mut std::collections::HashMap<(usize, u8), usize>,
                               hb: usize,
                               hbit: u8,
                               end: usize| {
        if let Some(&idx) = idx_map.get(&(hb, hbit)) {
            entries[idx].2 = entries[idx].2.max(end);
        } else {
            idx_map.insert((hb, hbit), entries.len());
            entries.push((hb, hbit, end));
        }
    };
    // Disjoint merged `[start, end)` intervals proven to contain zero unvisited
    // valid LFHs so every byte of `value` is scanned by `find_sfx_local` at
    // most once across all resyncs and unverified-stream fallback drains.
    let mut cleared_sfx: std::collections::BTreeMap<usize, usize> =
        std::collections::BTreeMap::new();
    let mark_cleared =
        |cleared: &mut std::collections::BTreeMap<usize, usize>, mut s: usize, mut e: usize| {
            if s >= e {
                return;
            }
            if let Some((&ps, &pe)) = cleared.range(..=s).next_back()
                && pe >= s
            {
                if pe >= e {
                    return;
                }
                s = ps;
            }
            let mut to_remove: Vec<usize> = Vec::new();
            for (&cs, &ce) in cleared.range(s..=e) {
                e = e.max(ce);
                to_remove.push(cs);
            }
            for k in to_remove {
                cleared.remove(&k);
            }
            cleared.insert(s, e);
        };
    let find_next_unvisited_sfx = |start: usize,
                                   visited: &std::collections::HashSet<usize>,
                                   cleared: &mut std::collections::BTreeMap<usize, usize>,
                                   s2: &mut Sec2State|
     -> Option<usize> {
        let mut cur = start;
        while cur < value.len() {
            if let Some((_, &ce)) = cleared.range(..=cur).next_back()
                && ce > cur
            {
                cur = ce;
                continue;
            }
            let limit = cleared
                .range(cur..)
                .next()
                .map_or(value.len(), |(&ns, _)| ns);
            if let Some(cand) = find_sfx_local(cur, limit, s2) {
                if !visited.contains(&cand) {
                    mark_cleared(cleared, cur, cand);
                    return Some(cand);
                }
                let next = cand.saturating_add(1);
                mark_cleared(cleared, cur, next);
                cur = next;
            } else {
                mark_cleared(cleared, cur, limit);
                cur = limit;
            }
        }
        None
    };
    let record_unverified = |slot: &mut Option<usize>, pos: usize| {
        *slot = Some(match *slot {
            Some(prev) => prev.min(pos),
            None => pos,
        });
    };

    let mut visited_lfh: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut at = if value.starts_with(LOCAL) {
        0usize
    } else {
        find_next_unvisited_sfx(1, &visited_lfh, &mut cleared_sfx, &mut sec2_state)?
    };
    let mut enqueued_offsets: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut pending_offsets: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
    let mut count = 0usize;
    let mut resync_hops = 0usize;
    let mut bit3_resyncs = 0usize;
    let mut in_unverified_stream = false;
    let mut unverified_scan_from: Option<usize> = None;
    let disc_in_cap = max_in.saturating_mul(2).max(4096);
    let mut disc_in = 0usize;
    let mut disc_out_rem = max.saturating_mul(8).max(BIT3_DISC_SKIP_OUT * 2);
    let mut disc_scratch = Vec::with_capacity(1);
    loop {
        let mut last_at = at;
        let mut bit3_outfull = false;
        let mut abnormal_break = false;
        while at.checked_add(4).and_then(|e| value.get(at..e)) == Some(LOCAL) && count < MAX_ENTRIES
        {
            if !visited_lfh.insert(at) {
                break;
            }
            mark_cleared(&mut cleared_sfx, at, at.saturating_add(1));
            if in_unverified_stream {
                record_unverified(&mut unverified_scan_from, at.saturating_add(1));
            }
            last_at = at;
            count += 1;
            let (
                Some(flags),
                Some(method),
                Some(raw_comp),
                Some(raw_uncomp),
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
                abnormal_break = true;
                break;
            };
            let Some(extra_start) = at.checked_add(30).and_then(|p| p.checked_add(name_len)) else {
                abnormal_break = true;
                break;
            };
            let Some(data_at) = extra_start.checked_add(extra_len) else {
                abnormal_break = true;
                break;
            };
            if data_at > value.len() {
                abnormal_break = true;
                break;
            }
            let (compressed, eff_uncomp, min_bound_comp) = resolve_lfh_z64(
                at,
                extra_start,
                data_at,
                raw_uncomp,
                raw_comp,
                data_at,
                &mut sec2_state.lfh_z64,
            );
            let bit3 = (flags & 0x0008) != 0;

            let enqueue_pending = |pending_offsets: &mut std::collections::VecDeque<usize>,
                                   enqueued_offsets: &mut std::collections::HashSet<usize>,
                                   unverified_scan_from: &mut Option<usize>,
                                   in_unverified_stream: &mut bool,
                                   off: usize| {
                if off < value.len() && !visited_lfh.contains(&off) {
                    if enqueued_offsets.len() < MAX_PENDING_OFFSETS {
                        if enqueued_offsets.insert(off) {
                            pending_offsets.push_back(off);
                        }
                    } else if !enqueued_offsets.contains(&off) {
                        *in_unverified_stream = true;
                        record_unverified(unverified_scan_from, off);
                    }
                }
            };

            // Always run streaming DEFLATE discovery for `bit3 && method == 8`
            // regardless of whether `compressed` is 0 or backfilled/forged,
            // bounding cumulative decompressed discovery output.
            if bit3 && method == 8 {
                if data_at >= value.len() {
                    abnormal_break = true;
                    break;
                }
                match sec2_state.zero_cache.resolve(value, data_at) {
                    CanonicalHead::EmptyStream(end_byte) => {
                        let stream_end = end_byte.min(value.len());
                        let (next_at, alt) =
                            skip_data_descriptor(stream_end, stream_end.saturating_sub(data_at));
                        if let Some(a) = alt {
                            enqueue_pending(
                                &mut pending_offsets,
                                &mut enqueued_offsets,
                                &mut unverified_scan_from,
                                &mut in_unverified_stream,
                                a,
                            );
                        }
                        at = next_at;
                        continue;
                    }
                    CanonicalHead::Block(hb, hbit) => {
                        if hb >= value.len() {
                            abnormal_break = true;
                            break;
                        }
                        if disc_in >= disc_in_cap || disc_out_rem == 0 {
                            record_sec2_deflate(
                                &mut sec2_deflate,
                                &mut sec2_deflate_idx,
                                hb,
                                hbit,
                                value.len(),
                            );
                            if compressed > 0
                                && compressed != U32_MAX
                                && let Some(ce) = data_at.checked_add(compressed)
                                && ce < value.len()
                            {
                                let (cand_next, alt) = skip_data_descriptor(ce, compressed);
                                if cand_next > data_at && is_zip_boundary(cand_next) {
                                    enqueue_pending(
                                        &mut pending_offsets,
                                        &mut enqueued_offsets,
                                        &mut unverified_scan_from,
                                        &mut in_unverified_stream,
                                        cand_next,
                                    );
                                }
                                if let Some(a) = alt {
                                    enqueue_pending(
                                        &mut pending_offsets,
                                        &mut enqueued_offsets,
                                        &mut unverified_scan_from,
                                        &mut in_unverified_stream,
                                        a,
                                    );
                                }
                            }
                            if let Some((_, next_at)) = find_bit3_dd(data_at, hb, &mut sec2_state) {
                                in_unverified_stream = true;
                                record_unverified(&mut unverified_scan_from, hb.max(data_at));
                                at = next_at;
                                continue;
                            }
                            bit3_outfull = true;
                            abnormal_break = true;
                            at = data_at;
                            break;
                        }
                        let rem = disc_in_cap - disc_in;
                        let probe_limit = hb.saturating_add(rem).min(value.len());
                        let cur_skip = BIT3_DISC_SKIP_OUT.min(disc_out_rem);
                        disc_scratch.clear();
                        let (st, consumed, decoded_out) = inflate_deflate_from_bit_with_out(
                            value,
                            hb,
                            hbit,
                            probe_limit,
                            &mut disc_scratch,
                            1,
                            cur_skip,
                            None,
                            false,
                            None,
                            &mut sec2_state.zero_cache,
                            &mut sec2_state.probe_dec,
                        );
                        disc_in = disc_in.saturating_add(consumed.max(1));
                        disc_out_rem = disc_out_rem.saturating_sub(decoded_out.max(1));
                        let entry_end = if st == InflateStatus::StreamEnd {
                            hb.saturating_add(consumed).min(value.len())
                        } else {
                            value.len()
                        };
                        record_sec2_deflate(
                            &mut sec2_deflate,
                            &mut sec2_deflate_idx,
                            hb,
                            hbit,
                            entry_end,
                        );
                        if st == InflateStatus::StreamEnd {
                            let (next_at, alt) =
                                skip_data_descriptor(entry_end, entry_end.saturating_sub(data_at));
                            if let Some(a) = alt {
                                enqueue_pending(
                                    &mut pending_offsets,
                                    &mut enqueued_offsets,
                                    &mut unverified_scan_from,
                                    &mut in_unverified_stream,
                                    a,
                                );
                            }
                            at = next_at;
                            continue;
                        }
                        if st == InflateStatus::OutFull
                            || (st == InflateStatus::NeedInput && probe_limit < value.len())
                        {
                            let scan_from = hb.saturating_add(consumed).max(data_at);
                            if compressed > 0
                                && compressed != U32_MAX
                                && let Some(ce) = data_at.checked_add(compressed)
                                && ce < value.len()
                            {
                                let (cand_next, alt) = skip_data_descriptor(ce, compressed);
                                if cand_next > data_at && is_zip_boundary(cand_next) {
                                    enqueue_pending(
                                        &mut pending_offsets,
                                        &mut enqueued_offsets,
                                        &mut unverified_scan_from,
                                        &mut in_unverified_stream,
                                        cand_next,
                                    );
                                }
                                if let Some(a) = alt {
                                    enqueue_pending(
                                        &mut pending_offsets,
                                        &mut enqueued_offsets,
                                        &mut unverified_scan_from,
                                        &mut in_unverified_stream,
                                        a,
                                    );
                                }
                            }
                            if let Some((_, next_at)) =
                                find_bit3_dd(data_at, scan_from, &mut sec2_state)
                            {
                                in_unverified_stream = true;
                                record_unverified(&mut unverified_scan_from, scan_from);
                                at = next_at;
                                continue;
                            }
                            bit3_outfull = true;
                            abnormal_break = true;
                            at = scan_from;
                            break;
                        }
                        abnormal_break = true;
                        at = data_at;
                        break;
                    }
                }
            }

            if bit3 && method == 0 {
                let c_clean = if compressed == U32_MAX { 0 } else { compressed };
                let u_clean = if eff_uncomp == U32_MAX { 0 } else { eff_uncomp };
                let dd_bounds = find_bit3_stored_dd_bounds(data_at, &mut sec2_state);
                let mut max_emit_end = data_at
                    .saturating_add(c_clean.max(u_clean).max(min_bound_comp.unwrap_or(0)))
                    .min(value.len());
                let mut next_cands: Vec<usize> = Vec::with_capacity(6);
                if let Some(((_, early_next), (late_dd, late_next))) = dd_bounds {
                    max_emit_end = max_emit_end.max(late_dd);
                    next_cands.push(early_next);
                    if late_next != early_next {
                        next_cands.push(late_next);
                    }
                }
                for cand_len in [c_clean, u_clean].into_iter().chain(min_bound_comp) {
                    if cand_len > 0
                        && let Some(exact_end) = data_at.checked_add(cand_len)
                        && exact_end <= value.len()
                    {
                        let (cand_next, alt) = skip_data_descriptor(exact_end, cand_len);
                        if !next_cands.contains(&cand_next) {
                            next_cands.push(cand_next);
                        }
                        if let Some(a) = alt
                            && !next_cands.contains(&a)
                        {
                            next_cands.push(a);
                        }
                    }
                }
                if data_at < max_emit_end {
                    sec2_stored_raw.push((data_at, max_emit_end));
                }
                if !next_cands.is_empty() {
                    next_cands.sort_unstable();
                    let first_next = next_cands[0];
                    for &other_next in &next_cands[1..] {
                        enqueue_pending(
                            &mut pending_offsets,
                            &mut enqueued_offsets,
                            &mut unverified_scan_from,
                            &mut in_unverified_stream,
                            other_next,
                        );
                    }
                    if dd_bounds.is_some() || next_cands.len() > 1 {
                        in_unverified_stream = true;
                        record_unverified(&mut unverified_scan_from, data_at);
                    }
                    at = first_next;
                    continue;
                }
                if c_clean == 0 && u_clean == 0 {
                    let (cand_next, alt) = skip_data_descriptor(data_at, 0);
                    if cand_next > data_at && is_zip_boundary(cand_next) {
                        if let Some(a) = alt {
                            enqueue_pending(
                                &mut pending_offsets,
                                &mut enqueued_offsets,
                                &mut unverified_scan_from,
                                &mut in_unverified_stream,
                                a,
                            );
                        }
                        at = cand_next;
                        continue;
                    }
                }
                abnormal_break = true;
                at = data_at;
                break;
            }

            if compressed == U32_MAX && (method != 0 || eff_uncomp == U32_MAX) {
                abnormal_break = true;
                at = data_at;
                break;
            }

            // For non-bit-3 Stored or ZIP64-multi-block entries with multiple
            // plausible lengths (CD/LFH `compressed`, `eff_uncomp`, or ZIP64
            // `min_bound_comp`), emit the maximum in-bounds span, advance by
            // the shortest valid ZIP boundary, and enqueue any distinct longer
            // valid boundary.
            let c_clean = if compressed == U32_MAX { 0 } else { compressed };
            let u_clean = if eff_uncomp == U32_MAX { 0 } else { eff_uncomp };
            let (emit_len, advance_len) = if method == 0 && !bit3 {
                let max_len = c_clean.max(u_clean);
                let mut bound_lens: Vec<usize> = Vec::with_capacity(3);
                for cand_len in [c_clean, u_clean].into_iter().chain(min_bound_comp) {
                    if data_at
                        .checked_add(cand_len)
                        .is_some_and(|e| e <= value.len() && is_zip_boundary(e))
                        && !bound_lens.contains(&cand_len)
                    {
                        bound_lens.push(cand_len);
                    }
                }
                bound_lens.sort_unstable();
                let adv = if let Some(&first_b) = bound_lens.first() {
                    for &other_b in &bound_lens[1..] {
                        if let Some(other_off) = data_at.checked_add(other_b) {
                            enqueue_pending(
                                &mut pending_offsets,
                                &mut enqueued_offsets,
                                &mut unverified_scan_from,
                                &mut in_unverified_stream,
                                other_off,
                            );
                        }
                    }
                    first_b
                } else if u_clean > 0 && c_clean > 0 {
                    c_clean.min(u_clean)
                } else {
                    max_len
                };
                (max_len, adv)
            } else if !bit3
                && let Some(mb) = min_bound_comp
                && mb < c_clean
                && data_at
                    .checked_add(mb)
                    .is_some_and(|e| e <= value.len() && is_zip_boundary(e))
            {
                if let Some(other_off) = data_at.checked_add(c_clean)
                    && other_off < value.len()
                {
                    enqueue_pending(
                        &mut pending_offsets,
                        &mut enqueued_offsets,
                        &mut unverified_scan_from,
                        &mut in_unverified_stream,
                        other_off,
                    );
                }
                (c_clean, mb)
            } else {
                (c_clean, c_clean)
            };

            let data_end = data_at.saturating_add(emit_len).min(value.len());
            if data_at < data_end {
                match method {
                    0 => sec2_stored_raw.push((data_at, data_end)),
                    8 => {
                        if let CanonicalHead::Block(hb, hbit) =
                            sec2_state.zero_cache.resolve(value, data_at)
                            && hb < data_end
                        {
                            record_sec2_deflate(
                                &mut sec2_deflate,
                                &mut sec2_deflate_idx,
                                hb,
                                hbit,
                                data_end,
                            );
                        }
                    }
                    _ => {}
                }
            }
            let Some(exact_end) = data_at.checked_add(advance_len) else {
                abnormal_break = true;
                at = data_at;
                break;
            };
            if exact_end > value.len() {
                // Never jump to EOF on an over-reported `compressed`; resume
                // bounded resync from `data_at` so subsequent entries survive.
                abnormal_break = true;
                at = data_at;
                break;
            }
            at = if bit3 {
                let (next_at, alt) = skip_data_descriptor(exact_end, advance_len);
                if let Some(a) = alt {
                    enqueue_pending(
                        &mut pending_offsets,
                        &mut enqueued_offsets,
                        &mut unverified_scan_from,
                        &mut in_unverified_stream,
                        a,
                    );
                }
                next_at
            } else {
                exact_end
            };
        }
        if count >= MAX_ENTRIES {
            break;
        }
        // Preserve any interrupted `bit3_outfull`, abnormal break, or
        // non-`LOCAL` stop (including decoy CD/EOCD signatures before EOF)
        // before jumping to a pending alternate offset so queued alternate
        // boundaries cannot discard an unexamined region.
        if !pending_offsets.is_empty()
            && at < value.len()
            && (bit3_outfull
                || abnormal_break
                || value.get(at..at.saturating_add(4)) != Some(LOCAL))
        {
            let resume_pos = if at > last_at {
                at
            } else {
                last_at.saturating_add(1)
            };
            record_unverified(&mut unverified_scan_from, resume_pos);
        }
        let mut resumed_pending = false;
        while let Some(next_off) = pending_offsets.pop_front() {
            if !visited_lfh.contains(&next_off) && next_off < value.len() {
                at = next_off;
                resumed_pending = true;
                break;
            }
        }
        if resumed_pending {
            continue;
        }
        let try_drain_unverified = |scan_from: &mut Option<usize>,
                                    bit3_resyncs: &mut usize,
                                    in_unverified: &mut bool,
                                    cleared: &mut std::collections::BTreeMap<usize, usize>,
                                    s2: &mut Sec2State|
         -> Option<usize> {
            let scan_pos = scan_from.take()?;
            if *bit3_resyncs >= MAX_ENTRIES {
                return None;
            }
            if let Some(next_at) = find_next_unvisited_sfx(scan_pos, &visited_lfh, cleared, s2) {
                *bit3_resyncs += 1;
                *in_unverified = true;
                *scan_from = Some(next_at.saturating_add(1));
                Some(next_at)
            } else {
                None
            }
        };
        if at >= value.len() {
            if let Some(next_at) = try_drain_unverified(
                &mut unverified_scan_from,
                &mut bit3_resyncs,
                &mut in_unverified_stream,
                &mut cleared_sfx,
                &mut sec2_state,
            ) {
                at = next_at;
                continue;
            }
            break;
        }
        if bit3_outfull {
            if bit3_resyncs >= MAX_ENTRIES {
                break;
            }
            bit3_resyncs += 1;
            in_unverified_stream = true;
        } else {
            if resync_hops >= MAX_RESYNC_HOPS {
                if let Some(next_at) = try_drain_unverified(
                    &mut unverified_scan_from,
                    &mut bit3_resyncs,
                    &mut in_unverified_stream,
                    &mut cleared_sfx,
                    &mut sec2_state,
                ) {
                    at = next_at;
                    continue;
                }
                break;
            }
            resync_hops += 1;
        }
        let next_from = if at > last_at {
            at
        } else {
            last_at.saturating_add(1)
        };
        let Some(next_at) =
            find_next_unvisited_sfx(next_from, &visited_lfh, &mut cleared_sfx, &mut sec2_state)
        else {
            if let Some(u_at) = try_drain_unverified(
                &mut unverified_scan_from,
                &mut bit3_resyncs,
                &mut in_unverified_stream,
                &mut cleared_sfx,
                &mut sec2_state,
            ) {
                at = u_at;
                continue;
            }
            break;
        };
        if bit3_outfull {
            record_unverified(&mut unverified_scan_from, next_at.saturating_add(1));
        }
        at = next_at;
    }

    if sec2_stored_raw.is_empty() && sec2_deflate.is_empty() {
        return None;
    }

    // Phase B: two-round fair extraction across all discovered Section-2
    // entries with exact same-start Stored dedup, dynamic prefix trimming +
    // inner water-filling, 50/50 Stored-vs-DEFLATE Round-1 reservation,
    // overlap-aware Pareto-frontier Stored dedup, fast-before-slow DEFLATE
    // passes with reserved slow quotas, cross-block isolation, multi-round
    // `BudgetYield` retry, and `refund_kept_touched` input refunds.
    let mut sec2_stored_by_start: std::collections::HashMap<usize, usize> =
        std::collections::HashMap::new();
    for (s, e) in sec2_stored_raw {
        sec2_stored_by_start
            .entry(s)
            .and_modify(|prev| {
                if e > *prev {
                    *prev = e;
                }
            })
            .or_insert(e);
    }
    let mut sec2_stored_sorted: Vec<(usize, usize)> = sec2_stored_by_start.into_iter().collect();
    sec2_stored_sorted.sort_unstable();
    let sec2_stored: Vec<(usize, usize, usize)> = sec2_stored_sorted
        .into_iter()
        .filter(|&(s, e)| s < e)
        .map(|(s, e)| (s, s, e))
        .collect();

    let mut out = Vec::new();
    let mut sec2_emitted: std::collections::BTreeMap<usize, usize> =
        std::collections::BTreeMap::new();
    let is_sec2_subsumed =
        |emitted: &std::collections::BTreeMap<usize, usize>, a: usize, b: usize| {
            emitted
                .range(..=a)
                .next_back()
                .is_some_and(|(_, &pe)| pe >= b)
        };
    let check_sec2_start = |orig_s: usize, s: usize, with_overlap: bool| -> usize {
        if with_overlap && s > orig_s {
            s.saturating_sub(ZIP_RESUME_OVERLAP).max(orig_s)
        } else {
            s
        }
    };
    let drain_sec2_stored = |spans: Vec<(usize, usize, usize)>,
                             cap: usize,
                             with_overlap: bool,
                             emitted: &mut std::collections::BTreeMap<usize, usize>,
                             out: &mut Vec<u8>|
     -> Vec<(usize, usize, usize)> {
        let record_run =
            |emitted: &mut std::collections::BTreeMap<usize, usize>, s: usize, e: usize| {
                if is_sec2_subsumed(emitted, s, e) {
                    return;
                }
                let mut to_remove: Vec<usize> = Vec::new();
                for (&cs, &ce) in emitted.range(s..) {
                    if ce <= e {
                        to_remove.push(cs);
                    } else {
                        break;
                    }
                }
                for k in to_remove {
                    emitted.remove(&k);
                }
                emitted.insert(s, e);
            };
        let record_cov =
            |cov: &mut std::collections::BTreeMap<usize, usize>, mut s: usize, mut e: usize| {
                if s >= e {
                    return;
                }
                if let Some((&ps, &pe)) = cov.range(..=s).next_back() {
                    if pe >= e {
                        return;
                    }
                    if pe >= s.saturating_add(ZIP_RESUME_OVERLAP) {
                        s = ps;
                    }
                }
                let mut to_remove: Vec<usize> = Vec::new();
                for (&cs, &ce) in cov.range(s..) {
                    if ce <= e {
                        to_remove.push(cs);
                    } else if e >= cs.saturating_add(ZIP_RESUME_OVERLAP) {
                        e = ce;
                        to_remove.push(cs);
                        break;
                    } else {
                        break;
                    }
                }
                for k in to_remove {
                    cov.remove(&k);
                }
                cov.insert(s, e);
            };
        let record_plain_cov =
            |cov: &mut std::collections::BTreeMap<usize, usize>, mut s: usize, mut e: usize| {
                if s >= e {
                    return;
                }
                if let Some((&ps, &pe)) = cov.range(..=s).next_back() {
                    if pe >= e {
                        return;
                    }
                    if pe >= s {
                        s = ps;
                    }
                }
                let mut to_remove: Vec<usize> = Vec::new();
                for (&cs, &ce) in cov.range(s..) {
                    if ce <= e {
                        to_remove.push(cs);
                    } else if e >= cs {
                        e = ce;
                        to_remove.push(cs);
                        break;
                    } else {
                        break;
                    }
                }
                for k in to_remove {
                    cov.remove(&k);
                }
                cov.insert(s, e);
            };
        let mut merged_cov: std::collections::BTreeMap<usize, usize> =
            std::collections::BTreeMap::new();
        let mut plain_cov: std::collections::BTreeMap<usize, usize> =
            std::collections::BTreeMap::new();
        for (&es, &ee) in emitted.iter() {
            record_cov(&mut merged_cov, es, ee);
            record_plain_cov(&mut plain_cov, es, ee);
        }
        let mut work = spans;
        const MAX_STORED_ROUNDS: usize = 6;
        for round in 0..MAX_STORED_ROUNDS {
            let round_overlap = with_overlap || round > 0;
            let mut active: Vec<(usize, usize, usize)> = Vec::new();
            let mut active_by_start: std::collections::HashMap<usize, (usize, usize, usize)> =
                std::collections::HashMap::new();
            for (orig_s, s, e) in work {
                let cs = check_sec2_start(orig_s, s, round_overlap);
                if s >= e
                    || is_sec2_subsumed(emitted, cs, e)
                    || merged_cov
                        .range(..=cs)
                        .next_back()
                        .is_some_and(|(_, &pe)| pe >= e)
                {
                    continue;
                }
                if let Some(slot) = active_by_start.get_mut(&s) {
                    slot.0 = slot.0.min(orig_s);
                    slot.1 = slot.1.max(e);
                    active[slot.2] = (slot.0, s, slot.1);
                } else {
                    let idx = active.len();
                    active_by_start.insert(s, (orig_s, e, idx));
                    active.push((orig_s, s, e));
                }
            }
            if active.is_empty() {
                work = Vec::new();
                break;
            }
            let mut next_work: Vec<(usize, usize, usize)> = Vec::new();
            let mut next_by_start: std::collections::HashMap<usize, (usize, usize, usize)> =
                std::collections::HashMap::new();
            let push_next =
                |next_work: &mut Vec<(usize, usize, usize)>,
                 next_by_start: &mut std::collections::HashMap<usize, (usize, usize, usize)>,
                 orig_s: usize,
                 s_next: usize,
                 e_next: usize| {
                    if s_next >= e_next {
                        return;
                    }
                    if let Some(slot) = next_by_start.get_mut(&s_next) {
                        slot.0 = slot.0.min(orig_s);
                        slot.1 = slot.1.max(e_next);
                        next_work[slot.2] = (slot.0, s_next, slot.1);
                    } else {
                        let idx = next_work.len();
                        next_by_start.insert(s_next, (orig_s, e_next, idx));
                        next_work.push((orig_s, s_next, e_next));
                    }
                };
            let mut rem = active.len();
            let before_round = out.len();
            for (orig_s, s, e) in active {
                let cs = check_sec2_start(orig_s, s, round_overlap);
                if s >= e || is_sec2_subsumed(emitted, cs, e) {
                    rem = rem.saturating_sub(1);
                    continue;
                }
                let cov_pe = merged_cov.range(..=cs).next_back().map(|(_, &pe)| pe);
                if cov_pe.is_some_and(|pe| pe >= e) {
                    rem = rem.saturating_sub(1);
                    continue;
                }
                let plain_pe = plain_cov.range(..=cs).next_back().map(|(_, &pe)| pe);
                let eff_s = match plain_pe {
                    Some(pe) if pe > s && pe < e => pe,
                    _ => s,
                };
                if out.len() >= cap {
                    push_next(&mut next_work, &mut next_by_start, orig_s, eff_s, e);
                    rem = rem.saturating_sub(1);
                    continue;
                }
                let denom = if round + 1 < MAX_STORED_ROUNDS {
                    rem.saturating_add(next_work.len())
                } else {
                    rem
                };
                let ecap = if denom > 1 {
                    let share = ((cap - out.len()) / denom).max(1);
                    out.len().saturating_add(share).min(cap)
                } else {
                    cap
                };
                rem = rem.saturating_sub(1);
                let room = ecap - out.len();
                let need_ov = (round_overlap && eff_s > orig_s) || eff_s > s;
                let start = if need_ov {
                    let ov = fair_resume_overlap(eff_s - orig_s, room);
                    eff_s.saturating_sub(ov).max(orig_s)
                } else {
                    eff_s
                };
                let take = (e - start).min(room);
                if take > 0 {
                    let end_emitted = start + take;
                    if !is_sec2_subsumed(emitted, start, end_emitted) {
                        out.extend_from_slice(&value[start..end_emitted]);
                        record_run(emitted, start, end_emitted);
                        record_cov(&mut merged_cov, start, end_emitted);
                        record_plain_cov(&mut plain_cov, start, end_emitted);
                        if out.len() < ecap {
                            out.push(b'\n');
                        }
                    }
                    if end_emitted < e {
                        push_next(&mut next_work, &mut next_by_start, orig_s, end_emitted, e);
                    } else if start > cs
                        && !merged_cov
                            .range(..=cs)
                            .next_back()
                            .is_some_and(|(_, &pe)| pe >= e)
                    {
                        push_next(&mut next_work, &mut next_by_start, orig_s, eff_s, e);
                    }
                }
            }
            work = next_work;
            if out.len() >= cap || out.len() == before_round || work.is_empty() {
                break;
            }
        }
        work
    };

    let num_blocks = value.len().div_ceil(DEFLATE_BLOCK_SIZE).max(1);
    let mut sec2_block_in = vec![0usize; num_blocks];
    let mut sec2_bridge_in = vec![0usize; num_blocks];
    let mut sec2_zero_yield = vec![0usize; num_blocks];
    let mut sec2_touched: Vec<(usize, usize, usize, bool)> = Vec::new();
    let mut sec2_non_ref_in = 0usize;
    let mut sec2_fail_block: Option<usize> = None;
    let sec2_in_cap = value
        .len()
        .saturating_mul(4)
        .max(64 * 1024)
        .min(value.len().saturating_add(4 * 1024 * 1024));
    let mut sec2_in = 0usize;

    let mut sec2_stored_paused: Vec<(usize, usize, usize)> = Vec::new();
    if out.len() < max && !sec2_stored.is_empty() {
        let r1_stored_cap = if !sec2_deflate.is_empty() {
            (max / 2).max(1).min(max)
        } else {
            max
        };
        sec2_stored_paused = drain_sec2_stored(
            sec2_stored,
            r1_stored_cap,
            false,
            &mut sec2_emitted,
            &mut out,
        );
    }

    let mut sec2_deflate_paused: Vec<(usize, u8, usize, usize)> = Vec::new();
    let mut sec2_deflate_slow: Vec<(usize, u8, usize, usize)> = Vec::new();
    let mut rem_def = sec2_deflate.len();
    for (hb, hbit, data_end) in sec2_deflate {
        if out.len() >= max {
            break;
        }
        if sec2_in >= sec2_in_cap {
            sec2_deflate_slow.push((hb, hbit, data_end, 0));
            rem_def = rem_def.saturating_sub(1);
            continue;
        }
        let eff_rem = rem_def
            .saturating_add(sec2_deflate_slow.len())
            .saturating_add(sec2_deflate_paused.len());
        let entry_cap = if eff_rem > 1 {
            let share = ((max - out.len()) / eff_rem).max(1);
            out.len().saturating_add(share).min(max)
        } else {
            max
        };
        rem_def = rem_def.saturating_sub(1);
        let before = out.len();
        let (st, _consumed) = inflate_deflate_from_bit(
            value,
            hb,
            hbit,
            data_end,
            &mut out,
            entry_cap,
            0,
            Some(FAST_ZERO_RUN_CAP),
            true,
            Some(BlockBudget {
                block_in: &mut sec2_block_in,
                bridge_in: &mut sec2_bridge_in,
                block_zero_yield: &mut sec2_zero_yield,
                touched: &mut sec2_touched,
                non_refundable_in: &mut sec2_non_ref_in,
                block_cap: SLOW_BLOCK_CAP,
                bridge_cap: DEFLATE_BRIDGE_CAP,
                cross_block_cap: None,
                fail_block: &mut sec2_fail_block,
            }),
            &mut sec2_state.zero_cache,
            &mut sec2_state.probe_dec,
        );
        let actual_in: usize = sec2_touched
            .iter()
            .map(|t| t.1)
            .sum::<usize>()
            .saturating_add(sec2_non_ref_in);
        sec2_in = sec2_in.saturating_add(actual_in);
        if matches!(st, InflateStatus::ZeroRunYield | InflateStatus::BudgetYield) {
            out.truncate(before);
            sec2_deflate_slow.push((hb, hbit, data_end, 0));
            continue;
        }
        let produced = out.len() - before;
        if produced > 0 {
            let refunded =
                refund_kept_touched(&mut sec2_block_in, &mut sec2_bridge_in, &sec2_touched);
            sec2_in = sec2_in.saturating_sub(refunded);
            if out.len() < entry_cap {
                out.push(b'\n');
            }
        }
        if st == InflateStatus::OutFull && entry_cap < max && out.len() < max {
            sec2_deflate_paused.push((hb, hbit, data_end, produced));
        }
    }

    // Round 2: fairly drain remaining quota across paused Section-2 Stored and
    // DEFLATE entries (fast before slow, with reserved slow slices, cross-block
    // isolation, coprime BudgetYield rotation, and `refund_kept_touched`).
    if out.len() < max && !sec2_stored_paused.is_empty() {
        let stored_cap = if !sec2_deflate_paused.is_empty() || !sec2_deflate_slow.is_empty() {
            out.len()
                .saturating_add(((max - out.len()) / 2).max(1))
                .min(max)
        } else {
            max
        };
        sec2_stored_paused = drain_sec2_stored(
            sec2_stored_paused,
            stored_cap,
            true,
            &mut sec2_emitted,
            &mut out,
        );
    }

    let mut run_sec2_def_pass = |entries: Vec<(usize, u8, usize, usize)>,
                                 pass_cap: usize,
                                 in_used: &mut usize,
                                 in_cap: usize,
                                 zero_cap: Option<usize>,
                                 check_dens: bool,
                                 reset_blocks: bool,
                                 use_cross_block: bool,
                                 defer_slow: Option<&mut Vec<(usize, u8, usize, usize)>>,
                                 defer_rem: Option<&mut Vec<(usize, u8, usize, usize)>>,
                                 defer_budget: Option<&mut Vec<(usize, u8, usize, usize)>>,
                                 out: &mut Vec<u8>| {
        if reset_blocks {
            sec2_block_in.fill(0);
            sec2_bridge_in.fill(0);
            sec2_zero_yield.fill(0);
        }
        let mut defer_slow = defer_slow;
        let mut defer_rem = defer_rem;
        let mut defer_budget = defer_budget;
        let initial_slow_len = defer_slow.as_ref().map_or(0, |v| v.len());
        let initial_rem_len = defer_rem.as_ref().map_or(0, |v| v.len());
        let initial_budget_len = defer_budget.as_ref().map_or(0, |v| v.len());
        let pass_base = (pass_cap.saturating_sub(out.len()) / entries.len().max(1)).max(1);
        let mut rem_def = entries.len();
        for (hb, hbit, data_end, skip_out) in entries {
            if out.len() >= pass_cap {
                if let Some(rem) = defer_rem.as_deref_mut() {
                    rem.push((hb, hbit, data_end, skip_out));
                }
                continue;
            }
            if *in_used >= in_cap {
                if let Some(slow) = defer_slow.as_deref_mut() {
                    slow.push((hb, hbit, data_end, skip_out));
                    continue;
                }
                break;
            }
            let newly_slow = defer_slow
                .as_ref()
                .map_or(0, |v| v.len().saturating_sub(initial_slow_len));
            let newly_rem = defer_rem
                .as_ref()
                .map_or(0, |v| v.len().saturating_sub(initial_rem_len));
            let newly_budget = defer_budget
                .as_ref()
                .map_or(0, |v| v.len().saturating_sub(initial_budget_len));
            let unrun = rem_def
                .saturating_add(newly_slow)
                .saturating_add(newly_budget);
            let entry_cap = fair_waterfill_cap(out.len(), pass_cap, pass_base, unrun, newly_rem);
            rem_def = rem_def.saturating_sub(1);
            let room = entry_cap - out.len();
            let ov = fair_resume_overlap(skip_out, room);
            let resume_skip = skip_out.saturating_sub(ov);
            let before = out.len();
            let cross = use_cross_block.then_some((hb / DEFLATE_BLOCK_SIZE, SLOW_BLOCK_CAP / 2));
            let (st, _consumed) = inflate_deflate_from_bit(
                value,
                hb,
                hbit,
                data_end,
                out,
                entry_cap,
                resume_skip,
                zero_cap,
                check_dens,
                Some(BlockBudget {
                    block_in: &mut sec2_block_in,
                    bridge_in: &mut sec2_bridge_in,
                    block_zero_yield: &mut sec2_zero_yield,
                    touched: &mut sec2_touched,
                    non_refundable_in: &mut sec2_non_ref_in,
                    block_cap: SLOW_BLOCK_CAP,
                    bridge_cap: DEFLATE_BRIDGE_CAP,
                    cross_block_cap: cross,
                    fail_block: &mut sec2_fail_block,
                }),
                &mut sec2_state.zero_cache,
                &mut sec2_state.probe_dec,
            );
            let actual_in: usize = sec2_touched
                .iter()
                .map(|t| t.1)
                .sum::<usize>()
                .saturating_add(sec2_non_ref_in);
            *in_used = in_used.saturating_add(actual_in);
            if matches!(st, InflateStatus::ZeroRunYield | InflateStatus::BudgetYield)
                && let Some(slow) = defer_slow.as_deref_mut()
            {
                out.truncate(before);
                slow.push((hb, hbit, data_end, skip_out));
                continue;
            }
            let produced = out.len() - before;
            if st == InflateStatus::BudgetYield
                && let Some(bud) = defer_budget.as_deref_mut()
            {
                let next_skip = resume_skip.saturating_add(produced);
                if produced > 0 && next_skip > skip_out {
                    let refunded =
                        refund_kept_touched(&mut sec2_block_in, &mut sec2_bridge_in, &sec2_touched);
                    *in_used = in_used.saturating_sub(refunded);
                    if out.len() < entry_cap {
                        out.push(b'\n');
                    }
                    bud.push((hb, hbit, data_end, next_skip));
                } else {
                    out.truncate(before);
                    bud.push((hb, hbit, data_end, skip_out));
                }
                continue;
            }
            if produced > 0 {
                let refunded =
                    refund_kept_touched(&mut sec2_block_in, &mut sec2_bridge_in, &sec2_touched);
                *in_used = in_used.saturating_sub(refunded);
                if out.len() < entry_cap {
                    out.push(b'\n');
                }
            }
            if st == InflateStatus::OutFull
                && entry_cap < max
                && out.len() < max
                && let Some(rem) = defer_rem.as_deref_mut()
            {
                rem.push((hb, hbit, data_end, resume_skip.saturating_add(produced)));
            }
        }
    };

    let mut sec2_slow_in = 0usize;
    fn run_sec2_slow<F>(
        pass: &mut F,
        mut pending: Vec<(usize, u8, usize, usize)>,
        pass_cap: usize,
        max: usize,
        sec2_in_cap: usize,
        s_in: &mut usize,
        out: &mut Vec<u8>,
    ) -> Vec<(usize, u8, usize, usize)>
    where
        F: FnMut(
            Vec<(usize, u8, usize, usize)>,
            usize,
            &mut usize,
            usize,
            Option<usize>,
            bool,
            bool,
            bool,
            Option<&mut Vec<(usize, u8, usize, usize)>>,
            Option<&mut Vec<(usize, u8, usize, usize)>>,
            Option<&mut Vec<(usize, u8, usize, usize)>>,
            &mut Vec<u8>,
        ),
    {
        let mut still: Vec<(usize, u8, usize, usize)> = Vec::new();
        let mut round = 0usize;
        let mut yield_checks = 0usize;
        while !pending.is_empty()
            && out.len() < pass_cap
            && *s_in < sec2_in_cap
            && yield_checks < 65_536
        {
            let prev_len = pending.len();
            let out_before = out.len();
            if round == 0 {
                pending.sort_by_key(|&(hb, _, end, _)| end.saturating_sub(hb));
            } else if round == 1 {
                pending.reverse();
            } else if pending.len() > 1 {
                let step = golden_coprime_step(pending.len());
                pending.rotate_left(step);
            }
            let mut next_budget: Vec<(usize, u8, usize, usize)> = Vec::new();
            pass(
                pending,
                pass_cap,
                s_in,
                sec2_in_cap,
                None,
                false,
                true,
                true,
                None,
                Some(&mut still),
                Some(&mut next_budget),
                out,
            );
            yield_checks = yield_checks.saturating_add(next_budget.len());
            let stuck = next_budget.len() >= prev_len && out.len() == out_before;
            pending = next_budget;
            if stuck {
                break;
            }
            round += 1;
        }
        if pass_cap < max {
            still.extend(pending);
        }
        still
    }

    let mut sec2_r2_fast_in = 0usize;
    let mut def_still2: Vec<(usize, u8, usize, usize)> = Vec::new();
    if out.len() < max && !sec2_deflate_paused.is_empty() {
        let mut def_still: Vec<(usize, u8, usize, usize)> = Vec::new();
        let p_cap = if (!sec2_deflate_slow.is_empty() || sec2_deflate_paused.len() > 1)
            && max.saturating_sub(out.len()) > 1
        {
            out.len()
                .saturating_add(((max - out.len()) / 2).max(1))
                .min(max)
        } else {
            max
        };
        run_sec2_def_pass(
            sec2_deflate_paused,
            p_cap,
            &mut sec2_r2_fast_in,
            sec2_in_cap,
            Some(FAST_ZERO_RUN_CAP),
            true,
            true,
            false,
            Some(&mut sec2_deflate_slow),
            Some(&mut def_still),
            None,
            &mut out,
        );
        if out.len() < max && !def_still.is_empty() {
            let s_cap = if (!sec2_deflate_slow.is_empty() || def_still.len() > 1)
                && max.saturating_sub(out.len()) > 1
            {
                out.len()
                    .saturating_add(((max - out.len()) / 2).max(1))
                    .min(max)
            } else {
                max
            };
            run_sec2_def_pass(
                def_still,
                s_cap,
                &mut sec2_r2_fast_in,
                sec2_in_cap,
                Some(FAST_ZERO_RUN_CAP),
                true,
                false,
                false,
                Some(&mut sec2_deflate_slow),
                Some(&mut def_still2),
                None,
                &mut out,
            );
        } else {
            def_still2 = def_still;
        }
    }
    if out.len() < max && !sec2_deflate_slow.is_empty() {
        let mut slow_q = sec2_deflate_slow;
        for _ in 0..4 {
            if out.len() >= max || slow_q.is_empty() || sec2_slow_in >= sec2_in_cap {
                break;
            }
            let before_sl = out.len();
            slow_q = run_sec2_slow(
                &mut run_sec2_def_pass,
                slow_q,
                max,
                max,
                sec2_in_cap,
                &mut sec2_slow_in,
                &mut out,
            );
            if out.len() == before_sl {
                break;
            }
        }
    }
    if out.len() < max && !def_still2.is_empty() {
        let mut tail_rem = def_still2;
        let mut tail_slow_carry: Vec<(usize, u8, usize, usize)> = Vec::new();
        for _ in 0..4 {
            if out.len() >= max || (tail_rem.is_empty() && tail_slow_carry.is_empty()) {
                break;
            }
            let before_wf = out.len();
            let mut next_rem: Vec<(usize, u8, usize, usize)> = Vec::new();
            let mut tail_slow = std::mem::take(&mut tail_slow_carry);
            if !tail_rem.is_empty() {
                run_sec2_def_pass(
                    tail_rem,
                    max,
                    &mut sec2_r2_fast_in,
                    sec2_in_cap,
                    Some(FAST_ZERO_RUN_CAP),
                    true,
                    true,
                    false,
                    Some(&mut tail_slow),
                    Some(&mut next_rem),
                    None,
                    &mut out,
                );
            }
            if out.len() < max && !tail_slow.is_empty() {
                let ts_cap = if !next_rem.is_empty() && max.saturating_sub(out.len()) > 1 {
                    out.len()
                        .saturating_add(((max - out.len()) / 2).max(1))
                        .min(max)
                } else {
                    max
                };
                let ts_still = run_sec2_slow(
                    &mut run_sec2_def_pass,
                    tail_slow,
                    ts_cap,
                    max,
                    sec2_in_cap,
                    &mut sec2_slow_in,
                    &mut out,
                );
                tail_slow_carry.extend(ts_still);
            } else {
                tail_slow_carry.extend(tail_slow);
            }
            tail_rem = next_rem;
            if out.len() == before_wf {
                break;
            }
        }
    }
    if out.len() < max && !sec2_stored_paused.is_empty() {
        let _ = drain_sec2_stored(sec2_stored_paused, max, true, &mut sec2_emitted, &mut out);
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

    #[test]
    fn zip_pass40_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let make_local = |name: &[u8], method: u16, extra_len: u16, data: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&extra_len.to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(data);
            b
        };
        let make_cd = |name: &[u8], method: u16, comp: u32, local_off: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x01\x02");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&local_off.to_le_bytes());
            b.extend_from_slice(name);
            b
        };
        let make_eocd = |count: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x05\x06");
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(&cd_sz.to_le_bytes());
            b.extend_from_slice(&cd_off.to_le_bytes());
            b.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            b.extend_from_slice(comment);
            b
        };

        // Pass-40 Alert #4 (DEFLATE Layer 3 + inflated data_end + nested wrappers):
        // 4 nested DEFLATE stored-block wrappers + 40 overlapping empty-DEFLATE
        // decoys + `evil.txt` whose declared `compressed` is inflated to EOF.
        let mut evil_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        evil_enc.write_all(b"EVIL_PASS40_NESTED_DEFLATE").unwrap();
        let evil_deflate = evil_enc.finish().unwrap();

        let mut blob = Vec::new();
        // 40 overlapping 5-byte-step empty DEFLATE blocks followed by `03 00`
        let decoys_start = blob.len();
        for _ in 0..80 {
            blob.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
        }
        blob.extend_from_slice(&[0x03, 0x00]);
        let decoys_end = blob.len();
        let evil_local_in_blob = blob.len();
        blob.extend_from_slice(&make_local(b"evil.txt", 8, 0, &evil_deflate));
        // Wrap `blob` in 4 nested DEFLATE stored-block headers (`01 len ~len`).
        let mut wrapped = blob.clone();
        let mut wrapper_offsets = Vec::new();
        for _ in 0..4 {
            let mut next = Vec::with_capacity(5 + wrapped.len());
            let n = wrapped.len() as u16;
            next.push(0x01);
            next.extend_from_slice(&n.to_le_bytes());
            next.extend_from_slice(&(!n).to_le_bytes());
            next.extend_from_slice(&wrapped);
            wrapped = next;
        }
        let mut a4 = Vec::new();
        // 4 wrapper local headers pointing to 0, 5, 10, 15 inside `wrapped`
        let mut wrap_locals = Vec::new();
        for i in 0..4usize {
            wrap_locals.push(a4.len() as u32);
            a4.extend_from_slice(&make_local(b"w", 8, 0, &[]));
            wrapper_offsets.push(i * 5);
        }
        // 40 decoy local headers pointing to `decoys_start + 5*i`
        let mut decoy_locals = Vec::new();
        for _ in 0..40 {
            decoy_locals.push(a4.len() as u32);
            a4.extend_from_slice(&make_local(b"d", 8, 0, &[]));
        }
        let wrapped_at = a4.len();
        a4.extend_from_slice(&wrapped);
        // Patch `l_extra` on wrapper and decoy local headers.
        for (i, &lo) in wrap_locals.iter().enumerate() {
            let lo = lo as usize;
            let extra = (wrapped_at + wrapper_offsets[i] - (lo + 31)) as u16;
            a4[lo + 28..lo + 30].copy_from_slice(&extra.to_le_bytes());
        }
        let blob_at = wrapped_at + 4 * 5;
        for (i, &lo) in decoy_locals.iter().enumerate() {
            let lo = lo as usize;
            let extra = (blob_at + decoys_start + i * 5 - (lo + 31)) as u16;
            a4[lo + 28..lo + 30].copy_from_slice(&extra.to_le_bytes());
        }
        let a4_cd_off = a4.len() as u32;
        for (i, &lo) in wrap_locals.iter().enumerate() {
            let sz = (wrapped.len() - wrapper_offsets[i]) as u32;
            a4.extend_from_slice(&make_cd(b"w", 8, sz, lo));
        }
        for (i, &lo) in decoy_locals.iter().enumerate() {
            let sz = (decoys_end - (decoys_start + i * 5)) as u32;
            a4.extend_from_slice(&make_cd(b"d", 8, sz, lo));
        }
        // Inflate `evil.txt` declared `compressed` well past EOF (Alert #8 too!).
        a4.extend_from_slice(&make_cd(
            b"evil.txt",
            8,
            999_999,
            (blob_at + evil_local_in_blob) as u32,
        ));
        let a4_cd_sz = (a4.len() as u32) - a4_cd_off;
        a4.extend_from_slice(&make_eocd(45, a4_cd_sz, a4_cd_off, b""));
        assert!(
            paths(&a4)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS40_NESTED_DEFLATE")),
            "Pass-40 Alerts #4/#8: nested DEFLATE + inflated/past-EOF compressed dropped evil.txt"
        );

        // Pass-40 Alert #5: Overlapping Stored entries must merge rather than
        // re-copying and exhausting `stored_in` before a disjoint Stored entry.
        let mut a5 = Vec::new();
        let mut st_locals = Vec::new();
        for _ in 0..32 {
            st_locals.push(a5.len() as u32);
            a5.extend_from_slice(&make_local(b"s", 0, 0, &[]));
        }
        let shared_stored_at = a5.len();
        a5.extend_from_slice(&vec![b'A'; 4096]);
        let evil_st_off = a5.len() as u32;
        a5.extend_from_slice(&make_local(
            b"evil.txt",
            0,
            0,
            b"EVIL_PASS40_STORED_OVERLAP",
        ));
        for (i, &lo) in st_locals.iter().enumerate() {
            let lo = lo as usize;
            let extra = (shared_stored_at + i - (lo + 31)) as u16;
            a5[lo + 28..lo + 30].copy_from_slice(&extra.to_le_bytes());
        }
        let a5_cd_off = a5.len() as u32;
        for (i, &lo) in st_locals.iter().enumerate() {
            // Each extends 1 byte further right (`3900 + i`), defeating `contained_in`.
            a5.extend_from_slice(&make_cd(b"s", 0, (3900 + i) as u32, lo));
        }
        a5.extend_from_slice(&make_cd(b"evil.txt", 0, 26, evil_st_off));
        let a5_cd_sz = (a5.len() as u32) - a5_cd_off;
        a5.extend_from_slice(&make_eocd(33, a5_cd_sz, a5_cd_off, b""));
        assert!(
            paths(&a5)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS40_STORED_OVERLAP")),
            "Pass-40 Alert #5: overlapping Stored entries starved disjoint Stored entry"
        );

        // Pass-40 Alert #6: Negative SFX base offset (`cd_offset > cd_limit - cd_size`,
        // accepted by Python `zipfile` and Go `archive/zip`).
        let mut a6 = Vec::new();
        a6.extend_from_slice(&make_local(b"evil.txt", 0, 0, b"EVIL_PASS40_NEG_BASE"));
        let neg_cd_off = a6.len();
        // Shift declared offsets by +1000 so `base = neg_cd_off - (neg_cd_off + 1000) = -1000`.
        let neg_cd = make_cd(b"evil.txt", 0, 20, 1000);
        a6.extend_from_slice(&neg_cd);
        a6.extend_from_slice(&make_eocd(
            1,
            neg_cd.len() as u32,
            (neg_cd_off + 1000) as u32,
            b"",
        ));
        assert!(
            paths(&a6)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS40_NEG_BASE")),
            "Pass-40 Alert #6: negative SFX base offset was rejected"
        );

        // Pass-40 Alert #7: Under-reported `cd_size` (`0` and partial covering
        // only record 1 of 2, both parsed by Go `archive/zip`).
        let mut a7 = Vec::new();
        let b7_off = a7.len() as u32;
        a7.extend_from_slice(&make_local(b"ok.txt", 0, 0, b"safe"));
        let e7_off = a7.len() as u32;
        a7.extend_from_slice(&make_local(b"evil.txt", 0, 0, b"EVIL_PASS40_UNDER_CDSZ"));
        let a7_cd_off = a7.len() as u32;
        let rec1 = make_cd(b"ok.txt", 0, 4, b7_off);
        a7.extend_from_slice(&rec1);
        a7.extend_from_slice(&make_cd(b"evil.txt", 0, 22, e7_off));
        let mut a7_zero = a7.clone();
        a7_zero.extend_from_slice(&make_eocd(2, 0, a7_cd_off, b""));
        a7.extend_from_slice(&make_eocd(2, rec1.len() as u32, a7_cd_off, b""));
        for (label, buf) in [("zero cd_size", &a7_zero), ("partial cd_size", &a7)] {
            assert!(
                paths(buf)
                    .iter()
                    .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS40_UNDER_CDSZ")),
                "Pass-40 Alert #7 ({label}): under-reported cd_size dropped trailing CD record"
            );
        }

        // Pass-40 Alert #9: Explicit `z64_rel` placed AFTER `loc_at` (Go `archive/zip`).
        let mut a9 = Vec::new();
        let e9_off = a9.len() as u32;
        a9.extend_from_slice(&make_local(b"evil.txt", 0, 0, b"EVIL_PASS40_Z64_AFTER"));
        let a9_cd_off = a9.len();
        let a9_cd = make_cd(b"evil.txt", 0, 21, e9_off);
        a9.extend_from_slice(&a9_cd);
        let z64_after_pos = a9.len() + 20 + 22;
        a9.extend_from_slice(b"PK\x06\x07");
        a9.extend_from_slice(&0u32.to_le_bytes());
        a9.extend_from_slice(&(z64_after_pos as u64).to_le_bytes());
        a9.extend_from_slice(&1u32.to_le_bytes());
        let mut eocd9 = make_eocd(0xFFFF, u32::MAX, u32::MAX, &[]);
        // Put the 56-byte ZIP64 EOCD inside the EOCD comment (after `loc_at`).
        let len_idx = eocd9.len() - 2;
        eocd9[len_idx..len_idx + 2].copy_from_slice(&56u16.to_le_bytes());
        a9.extend_from_slice(&eocd9);
        assert_eq!(a9.len(), z64_after_pos);
        a9.extend_from_slice(b"PK\x06\x06");
        a9.extend_from_slice(&44u64.to_le_bytes());
        a9.extend_from_slice(&[0u8; 28]);
        a9.extend_from_slice(&(a9_cd.len() as u64).to_le_bytes());
        a9.extend_from_slice(&(a9_cd_off as u64).to_le_bytes());
        assert!(
            paths(&a9)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS40_Z64_AFTER")),
            "Pass-40 Alert #9: explicit z64_rel after loc_at was ignored"
        );

        // Pass-40 Alert #13: EOCD located in Go's `[len - 66560, len - 65557)` window.
        let mut a13 = Vec::new();
        let e13_off = a13.len() as u32;
        a13.extend_from_slice(&make_local(b"evil.txt", 0, 0, b"EVIL_PASS40_GO_65K"));
        let a13_cd_off = a13.len() as u32;
        let a13_cd = make_cd(b"evil.txt", 0, 18, e13_off);
        a13.extend_from_slice(&a13_cd);
        a13.extend_from_slice(&make_eocd(1, a13_cd.len() as u32, a13_cd_off, b""));
        // Pad 66,000 trailing bytes (> 65,535, < 65 * 1024 - 22 = 66,538).
        a13.extend_from_slice(&vec![b'X'; 66_000]);
        assert!(
            zip(&a13, 4096)
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .is_some_and(|s| s.contains("EVIL_PASS40_GO_65K")),
            "Pass-40 Alert #13: EOCD in Go's 65 KiB tail window was missed"
        );
    }

    #[test]
    fn zip_pass41_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let make_local = |name: &[u8], method: u16, extra_len: u16, data: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&extra_len.to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(data);
            b
        };
        let make_cd = |name: &[u8], method: u16, comp: u32, local_off: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x01\x02");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&local_off.to_le_bytes());
            b.extend_from_slice(name);
            b
        };
        let make_eocd = |count: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x05\x06");
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(&cd_sz.to_le_bytes());
            b.extend_from_slice(&cd_off.to_le_bytes());
            b.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            b.extend_from_slice(comment);
            b
        };
        let stored_block = |bfinal: u8, payload: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(5 + payload.len());
            let n = payload.len() as u16;
            v.push(bfinal);
            v.extend_from_slice(&n.to_le_bytes());
            v.extend_from_slice(&(!n).to_le_bytes());
            v.extend_from_slice(payload);
            v
        };

        // Pass-41 Alert #1 & #2: Target DEFLATE entry `E` wrapped inside two
        // outer stored-block wrappers `W1`, `W2` AND containing BOTH:
        // (1) an inner output-producing DEFLATE entry `D` right after `E`'s
        //     5-byte non-final stored-block header (Alert #1), and
        // (2) two 5-byte empty non-final stored blocks + a 5-byte stored
        //     header wrapping a 7-byte empty DEFLATE stream `Z` (Alert #2).
        let mut inner_d = DeflateEncoder::new(Vec::new(), Compression::default());
        inner_d.write_all(b"INNER_DECOY").unwrap();
        let inner_d_bytes = inner_d.finish().unwrap();

        let mut e1_tail = DeflateEncoder::new(Vec::new(), Compression::default());
        e1_tail
            .write_all(b"EVIL_PASS41_ALERT1_UNTRUNCATED")
            .unwrap();
        let e1_tail_bytes = e1_tail.finish().unwrap();
        let mut e1_stream = stored_block(0, &inner_d_bytes);
        let d_in_e1 = 5usize; // right inside `e1`'s non-final stored block
        e1_stream.extend_from_slice(&e1_tail_bytes);

        let z_stream = [0x00, 0x00, 0x00, 0xff, 0xff, 0x03, 0x00]; // 7-byte empty DEFLATE
        let mut e2_tail = DeflateEncoder::new(Vec::new(), Compression::default());
        e2_tail
            .write_all(b"EVIL_PASS41_ALERT2_ZERO_PREFIX")
            .unwrap();
        let e2_tail_bytes = e2_tail.finish().unwrap();
        let mut e2_stream = Vec::new();
        e2_stream.extend_from_slice(&stored_block(0, &[])); // 5 B empty
        e2_stream.extend_from_slice(&stored_block(0, &[])); // 5 B empty
        let z_in_e2 = e2_stream.len() + 5; // 15 B >= 8 B
        e2_stream.extend_from_slice(&stored_block(0, &z_stream));
        e2_stream.extend_from_slice(&e2_tail_bytes);

        let mut inner_blob = Vec::new();
        let e1_at_in_blob = inner_blob.len();
        inner_blob.extend_from_slice(&e1_stream);
        let e2_at_in_blob = inner_blob.len();
        inner_blob.extend_from_slice(&e2_stream);

        let w2_stream = stored_block(1, &inner_blob);
        let w1_stream = stored_block(1, &w2_stream);

        let mut a12 = Vec::new();
        let w1_loc = a12.len() as u32;
        a12.extend_from_slice(&make_local(b"w1", 8, 0, &[]));
        let w2_loc = a12.len() as u32;
        a12.extend_from_slice(&make_local(b"w2", 8, 0, &[]));
        let e1_loc = a12.len() as u32;
        a12.extend_from_slice(&make_local(b"e1", 8, 0, &[]));
        let d_loc = a12.len() as u32;
        a12.extend_from_slice(&make_local(b"d", 8, 0, &[]));
        let e2_loc = a12.len() as u32;
        a12.extend_from_slice(&make_local(b"e2", 8, 0, &[]));
        let z_loc = a12.len() as u32;
        a12.extend_from_slice(&make_local(b"z", 8, 0, &[]));
        let w1_data = a12.len();
        a12.extend_from_slice(&w1_stream);
        let w2_data = w1_data + 5;
        let blob_data = w2_data + 5;
        let patch_extra = |buf: &mut [u8], loc: u32, name_len: usize, target: usize| {
            let loc = loc as usize;
            let extra = (target - (loc + 30 + name_len)) as u16;
            buf[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
        };
        patch_extra(&mut a12, w1_loc, 2, w1_data);
        patch_extra(&mut a12, w2_loc, 2, w2_data);
        patch_extra(&mut a12, e1_loc, 2, blob_data + e1_at_in_blob);
        patch_extra(&mut a12, d_loc, 1, blob_data + e1_at_in_blob + d_in_e1);
        patch_extra(&mut a12, e2_loc, 2, blob_data + e2_at_in_blob);
        patch_extra(&mut a12, z_loc, 1, blob_data + e2_at_in_blob + z_in_e2);

        let a12_cd_off = a12.len() as u32;
        a12.extend_from_slice(&make_cd(b"w1", 8, w1_stream.len() as u32, w1_loc));
        a12.extend_from_slice(&make_cd(b"w2", 8, w2_stream.len() as u32, w2_loc));
        a12.extend_from_slice(&make_cd(b"e1", 8, e1_stream.len() as u32, e1_loc));
        a12.extend_from_slice(&make_cd(b"d", 8, inner_d_bytes.len() as u32, d_loc));
        a12.extend_from_slice(&make_cd(b"e2", 8, e2_stream.len() as u32, e2_loc));
        a12.extend_from_slice(&make_cd(b"z", 8, z_stream.len() as u32, z_loc));
        let a12_cd_sz = (a12.len() as u32) - a12_cd_off;
        a12.extend_from_slice(&make_eocd(6, a12_cd_sz, a12_cd_off, b""));
        let decoded12 = String::from_utf8_lossy(&zip(&a12, 65_536).unwrap()).into_owned();
        assert!(
            decoded12.contains("EVIL_PASS41_ALERT1_UNTRUNCATED"),
            "Pass-41 Alert #1: inner output entry truncated outer DEFLATE stream"
        );
        assert!(
            decoded12.contains("EVIL_PASS41_ALERT2_ZERO_PREFIX"),
            "Pass-41 Alert #2: multi-byte zero-output prefix dropped outer DEFLATE stream"
        );

        // Pass-41 Alert #3: CD record whose variable field embeds `PK\x05\x06`
        // (spanning past `eocd_at`) followed by a second contiguous CD record
        // inside the EOCD comment (Go `archive/zip` reads up to EOF).
        let mut a3 = Vec::new();
        let ok3_off = a3.len() as u32;
        a3.extend_from_slice(&make_local(b"ok", 0, 0, b"safe"));
        let ev3_off = a3.len() as u32;
        a3.extend_from_slice(&make_local(b"ev", 0, 0, b"EVIL_PASS41_SPAN_EOCD"));
        let a3_cd_off = a3.len() as u32;
        let rec2 = make_cd(b"ev", 0, 21, ev3_off);
        // Embed an exact-EOF EOCD inside record 1's filename, with `rec2` as
        // the EOCD's comment right after the 22-byte EOCD header.
        let mut name_with_eocd = Vec::new();
        name_with_eocd.extend_from_slice(b"pad");
        let eocd_for_name = make_eocd(2, 46, a3_cd_off, &rec2);
        // Record 1 ends right before `rec2`, so EOCD is inside record 1's name
        // (`pos < eocd_at < next_pos`) and `rec2` immediately follows it!
        name_with_eocd.extend_from_slice(&eocd_for_name[..22]);
        let rec1 = make_cd(&name_with_eocd, 0, 4, ok3_off);
        a3.extend_from_slice(&rec1);
        a3.extend_from_slice(&rec2);
        assert!(
            paths(&a3)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS41_SPAN_EOCD")),
            "Pass-41 Alert #3: CD record spanning eocd_at + trailing CD record was dropped"
        );

        // Pass-41 Alert #4: `e32_offset == 0xFFFF_FFFF` as literal 32-bit offset
        // with negative signed `base` and no ZIP64 locator (accepted by Python & Go).
        let mut a4 = Vec::new();
        a4.extend_from_slice(b"SFX!"); // prevent local-header fallback
        let ev4_off = a4.len();
        a4.extend_from_slice(&make_local(b"ev", 0, 0, b"EVIL_PASS41_U32MAX_OFF"));
        let cd4_off = a4.len();
        // `base = cd4_off - 0xFFFF_FFFF`, so `local_rel = 0xFFFF_FFFF - (cd4_off - ev4_off)`.
        let local_rel4 = (u32::MAX as usize - (cd4_off - ev4_off)) as u32;
        let cd4 = make_cd(b"ev", 0, 22, local_rel4);
        a4.extend_from_slice(&cd4);
        a4.extend_from_slice(&make_eocd(1, cd4.len() as u32, u32::MAX, b""));
        assert!(
            paths(&a4)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS41_U32MAX_OFF")),
            "Pass-41 Alert #4: literal e32_offset==0xFFFF_FFFF with negative base was skipped"
        );

        // Pass-41 Alert #5: 1,200 spoofed `PK\x06\x06` markers + 6 invalid
        // `PK\x06\x07`/`PK\x05\x06` pairs in the trailing comment must NOT
        // starve Tier 3 extended-sector SFX ZIP64 EOCD discovery.
        let mut a5 = Vec::new();
        a5.extend_from_slice(b"SFX_PREAMBLE!");
        let ev5_off = a5.len();
        a5.extend_from_slice(&make_local(b"ev", 0, 0, b"EVIL_PASS41_TIER3_Z64"));
        let cd5_off = a5.len();
        let cd5 = make_cd(b"ev", 0, 21, (ev5_off - 13) as u32);
        a5.extend_from_slice(&cd5);
        // Extended-sector ZIP64 EOCD (56 B + 16 B extensible sector = 72 B, rec_sz = 60).
        let z64_ext_at = a5.len();
        a5.extend_from_slice(b"PK\x06\x06");
        a5.extend_from_slice(&60u64.to_le_bytes()); // 12 + 60 = 72
        a5.extend_from_slice(&[0u8; 28]);
        a5.extend_from_slice(&(cd5.len() as u64).to_le_bytes());
        a5.extend_from_slice(&((cd5_off - 13) as u64).to_le_bytes());
        a5.extend_from_slice(&[0u8; 16]); // extensible data sector
        assert_eq!(a5.len() - z64_ext_at, 72);
        // Locator has pre-SFX `z64_rel = z64_ext_at - 13` (not pointing at `PK\x06\x06`).
        a5.extend_from_slice(b"PK\x06\x07");
        a5.extend_from_slice(&0u32.to_le_bytes());
        a5.extend_from_slice(&((z64_ext_at - 13) as u64).to_le_bytes());
        a5.extend_from_slice(&1u32.to_le_bytes());
        // Build hostile comment with 1,200 `PK\x06\x06` + 6 invalid `PK\x06\x07`/`PK\x05\x06`.
        let mut hostile_cmt = Vec::new();
        for _ in 0..1200 {
            hostile_cmt.extend_from_slice(b"PK\x06\x06");
        }
        for _ in 0..6 {
            hostile_cmt.extend_from_slice(b"PK\x06\x07");
            hostile_cmt.extend_from_slice(&[0u8; 16]);
            hostile_cmt.extend_from_slice(&make_eocd(0, 0, 0, b""));
        }
        a5.extend_from_slice(&make_eocd(0xFFFF, u32::MAX, u32::MAX, &hostile_cmt));
        assert!(
            paths(&a5)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS41_TIER3_Z64")),
            "Pass-41 Alert #5: comment decoy markers starved Tier 3 extended-sector ZIP64 EOCD"
        );

        // Pass-41 extra coverage: mid-byte empty fixed Huffman (`BTYPE=01`, 3 x 10 bits
        // = 30 bits -> `head_bit == 6`) + empty dynamic Huffman (`BTYPE=10`) zero-output
        // prefixes, followed by a real DEFLATE payload.
        let push_bits = |bits: &mut Vec<u8>, mut val: u32, n: u8| {
            for _ in 0..n {
                bits.push((val & 1) as u8);
                val >>= 1;
            }
        };
        let pack_bits = |bits: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (i, &b) in bits.iter().enumerate() {
                if b != 0 {
                    out[i / 8] |= 1 << (i % 8);
                }
            }
            out
        };
        let mut bit_stream = Vec::new();
        // 3 empty non-final fixed Huffman blocks (30 bits total -> bit offset 6).
        for _ in 0..3 {
            push_bits(&mut bit_stream, 0, 1); // BFINAL=0
            push_bits(&mut bit_stream, 1, 2); // BTYPE=01 (fixed)
            push_bits(&mut bit_stream, 0, 7); // EOB (256)
        }
        // 1 empty non-final dynamic Huffman block (BTYPE=10) with HLIT=0 (257),
        // HDIST=0 (1), HCLEN=15 (19) where CL[18]=1 (code 0), CL[1]=2 (code 10),
        // CL[0]=2 (code 11): 138 zeros + 118 zeros + lit[256]=1 + dist[0]=0, then EOB=0.
        push_bits(&mut bit_stream, 0, 1); // BFINAL=0
        push_bits(&mut bit_stream, 2, 2); // BTYPE=10 (dynamic)
        push_bits(&mut bit_stream, 0, 5); // HLIT=0 -> 257
        push_bits(&mut bit_stream, 0, 5); // HDIST=0 -> 1
        push_bits(&mut bit_stream, 15, 4); // HCLEN=15 -> 19
        const CL_ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];
        for &sym in &CL_ORDER {
            let len = match sym {
                18 => 1,
                0 | 1 => 2,
                _ => 0,
            };
            push_bits(&mut bit_stream, len, 3);
        }
        // Canonical CL codes: 18 -> 0 (1 bit), 0 -> 10 (2 bits -> LSB 01), 1 -> 11 (2 bits -> LSB 11)
        // Complete lit/len tree: lit[0]=1 (code 0), lit[1..256]=0 (138 + 117 = 255 zeros),
        // lit[256]=1 (code 1), dist[0]=0.
        push_bits(&mut bit_stream, 0b11, 2); // sym 1 -> lit_lens[0] = 1
        push_bits(&mut bit_stream, 0, 1); // sym 18
        push_bits(&mut bit_stream, 127, 7); // repeat 11 + 127 = 138 zeros
        push_bits(&mut bit_stream, 0, 1); // sym 18
        push_bits(&mut bit_stream, 106, 7); // repeat 11 + 106 = 117 zeros (total 255)
        push_bits(&mut bit_stream, 0b11, 2); // sym 1 -> lit_lens[256] = 1
        push_bits(&mut bit_stream, 0b01, 2); // sym 0 -> dist_lens[0] = 0
        push_bits(&mut bit_stream, 1, 1); // EOB (256), code 1 (1 bit)
        // Followed by a bit-aligned final Fixed Huffman block (`BTYPE=01`) at bit
        // offset 127 (byte 15, bit 7 — non-byte-aligned!) carrying our payload.
        assert_eq!(bit_stream.len(), 127);
        push_bits(&mut bit_stream, 1, 1); // BFINAL=1
        push_bits(&mut bit_stream, 1, 2); // BTYPE=01 (fixed)
        for &ch in b"EVIL_PASS41_FIXED_DYN_ZERO_PREFIX" {
            let fixed_msb = (ch as u32) + 48; // RFC 1951 Section 3.2.6 (0..=143 -> 8 bits)
            push_bits(&mut bit_stream, reverse_bits(fixed_msb, 8), 8);
        }
        push_bits(&mut bit_stream, 0, 7); // EOB (256)
        let mixed_deflate = pack_bits(&bit_stream);
        // Sanity check that flate2 itself accepts our crafted mixed stream and
        // our canonicalizer strips all 4 zero-output blocks down to `(15, 7)`.
        let mut sanity = Vec::new();
        flate2::read::DeflateDecoder::new(mixed_deflate.as_slice())
            .read_to_end(&mut sanity)
            .unwrap();
        assert_eq!(sanity, b"EVIL_PASS41_FIXED_DYN_ZERO_PREFIX");
        let mut zcache = ZeroDeflateCache::new();
        assert!(matches!(
            zcache.resolve(&mixed_deflate, 0),
            CanonicalHead::Block(15, 7)
        ));

        let mut a6 = Vec::new();
        let ev6_off = a6.len() as u32;
        a6.extend_from_slice(&make_local(b"ev", 8, 0, &mixed_deflate));
        let cd6_off = a6.len() as u32;
        let cd6 = make_cd(b"ev", 8, mixed_deflate.len() as u32, ev6_off);
        a6.extend_from_slice(&cd6);
        // Also test literal e32_size == 0xFFFF_FFFF with valid e32_offset (no ZIP64).
        a6.extend_from_slice(&make_eocd(1, u32::MAX, cd6_off, b""));
        assert!(
            paths(&a6).iter().any(|(t, p)| {
                p == &[Decoding::Zip] && t.contains("EVIL_PASS41_FIXED_DYN_ZERO_PREFIX")
            }),
            "Pass-41 extra: mixed fixed+dynamic zero-output prefix or u32::MAX cd_size failed"
        );
    }

    #[test]
    fn zip_pass42_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let make_local = |name: &[u8], method: u16, extra_len: u16, data: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&extra_len.to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(data);
            b
        };
        let make_cd = |name: &[u8], method: u16, comp: u32, local_off: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x01\x02");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&comp.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&local_off.to_le_bytes());
            b.extend_from_slice(name);
            b
        };
        let make_eocd = |count: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x05\x06");
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(&cd_sz.to_le_bytes());
            b.extend_from_slice(&cd_off.to_le_bytes());
            b.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            b.extend_from_slice(comment);
            b
        };
        let stored_block = |bfinal: u8, payload: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(5 + payload.len());
            let n = payload.len() as u16;
            v.push(bfinal);
            v.extend_from_slice(&n.to_le_bytes());
            v.extend_from_slice(&(!n).to_le_bytes());
            v.extend_from_slice(payload);
            v
        };
        let push_bits = |bits: &mut Vec<u8>, mut val: u32, n: u8| {
            for _ in 0..n {
                bits.push((val & 1) as u8);
                val >>= 1;
            }
        };
        let pack_bits = |bits: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (i, &b) in bits.iter().enumerate() {
                if b != 0 {
                    out[i / 8] |= 1 << (i % 8);
                }
            }
            out
        };

        // Pass-42 Alert #1: Mid-byte zero-output prefix (`head_bit in 1..=7`)
        // followed by BOTH a direct `BTYPE=00` stored block and a `BTYPE=01`
        // fixed block + `BTYPE=00` stored block must preserve exact RFC-1951
        // `orig_bit_pos % 8` byte alignment.
        for head_bit in 1u8..=7 {
            let (prefix_buf, full_len, last_low) = ZERO_ALIGN_PREFIXES[head_bit as usize];
            let mut bits = Vec::new();
            for &b in &prefix_buf[..full_len] {
                push_bits(&mut bits, b as u32, 8);
            }
            push_bits(&mut bits, last_low as u32, head_bit);
            assert_eq!(bits.len() % 8, head_bit as usize);

            // Emit a non-final 1-byte Fixed block ('X') then a final Stored block
            // carrying the target marker (tests alignment preservation both
            // immediately at `head_bit` and across subsequent Huffman blocks).
            push_bits(&mut bits, 0, 1); // BFINAL=0
            push_bits(&mut bits, 1, 2); // BTYPE=01
            push_bits(&mut bits, reverse_bits((b'X' as u32) + 48, 8), 8);
            push_bits(&mut bits, 0, 7); // EOB
            // Final Stored block (`BFINAL=1, BTYPE=00`, pad to byte boundary).
            push_bits(&mut bits, 1, 1);
            push_bits(&mut bits, 0, 2);
            while bits.len() % 8 != 0 {
                bits.push(0);
            }
            let marker = format!("EVIL_PASS42_ALIGN_BIT_{head_bit}");
            let mut stream = pack_bits(&bits);
            let mlen = marker.len() as u16;
            stream.extend_from_slice(&mlen.to_le_bytes());
            stream.extend_from_slice(&(!mlen).to_le_bytes());
            stream.extend_from_slice(marker.as_bytes());

            // Also build a stream where the Stored block starts IMMEDIATELY at `head_bit`!
            let mut direct_bits = Vec::new();
            for &b in &prefix_buf[..full_len] {
                push_bits(&mut direct_bits, b as u32, 8);
            }
            push_bits(&mut direct_bits, last_low as u32, head_bit);
            push_bits(&mut direct_bits, 1, 1); // BFINAL=1
            push_bits(&mut direct_bits, 0, 2); // BTYPE=00
            while direct_bits.len() % 8 != 0 {
                direct_bits.push(0);
            }
            let dmarker = format!("EVIL_PASS42_DIRECT_STORED_{head_bit}");
            let mut dstream = pack_bits(&direct_bits);
            let dlen = dmarker.len() as u16;
            dstream.extend_from_slice(&dlen.to_le_bytes());
            dstream.extend_from_slice(&(!dlen).to_le_bytes());
            dstream.extend_from_slice(dmarker.as_bytes());

            // Verify flate2 itself accepts both streams.
            for (raw, expected) in [(&stream, &marker), (&dstream, &dmarker)] {
                let mut check = Vec::new();
                flate2::read::DeflateDecoder::new(raw.as_slice())
                    .read_to_end(&mut check)
                    .unwrap();
                assert!(String::from_utf8_lossy(&check).contains(expected.as_str()));

                let mut z = Vec::new();
                let loff = z.len() as u32;
                z.extend_from_slice(&make_local(b"e", 8, 0, raw));
                let cdoff = z.len() as u32;
                let cd = make_cd(b"e", 8, raw.len() as u32, loff);
                z.extend_from_slice(&cd);
                z.extend_from_slice(&make_eocd(1, cd.len() as u32, cdoff, b""));
                assert!(
                    paths(&z)
                        .iter()
                        .any(|(t, p)| p == &[Decoding::Zip] && t.contains(expected.as_str())),
                    "Pass-42 Alert #1: stored-block byte alignment broke at head_bit={head_bit}"
                );
            }
        }

        // Pass-42 Alert #2: Final CD record with EOF-truncated `comment_len`
        // (accepted by Python `zipfile`) must still be extracted.
        let mut a2 = Vec::new();
        a2.extend_from_slice(b"SFX!");
        let e2_off = a2.len();
        a2.extend_from_slice(&make_local(b"e", 0, 0, b"EVIL_PASS42_SHORT_CD_VAR"));
        let cd2_off = a2.len();
        let mut cd2 = make_cd(b"e", 0, 24, (e2_off - 4) as u32);
        // Overwrite comment_len (offset 32..34) to 0xFFFF while leaving only the EOCD after it.
        cd2[32..34].copy_from_slice(&0xFFFFu16.to_le_bytes());
        a2.extend_from_slice(&cd2);
        a2.extend_from_slice(&make_eocd(1, cd2.len() as u32, (cd2_off - 4) as u32, b""));
        assert!(
            paths(&a2)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS42_SHORT_CD_VAR")),
            "Pass-42 Alert #2: EOF-truncated variable field on final CD record dropped entry"
        );

        // Pass-42 Alert #3a/b/c:
        // (a) Symmetric 70-layer sandwich (35 outer wrappers + 35 inner nested
        //     entries, exceeding the old 64-round cap) around target `E`.
        let mut payload_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        payload_enc.write_all(b"EVIL_PASS42_SANDWICH_70").unwrap();
        let payload_deflate = payload_enc.finish().unwrap();
        let inner_layers = 35usize;
        let outer_layers = 35usize;
        // Build 35 nested inner stored-block layers: innermost is `I_34` (`"ok"`).
        let mut inner_stack = stored_block(1, b"i");
        let mut inner_offsets_from_stack = vec![0usize]; // relative to current stack start
        for _ in 1..inner_layers {
            inner_stack = stored_block(1, &inner_stack);
            for off in &mut inner_offsets_from_stack {
                *off += 5;
            }
            inner_offsets_from_stack.push(0);
        }
        // Target `E` wraps `inner_stack` in a non-final stored block, then emits `payload_deflate`.
        let mut e_stream = stored_block(0, &inner_stack);
        let inner_in_e = 5usize;
        e_stream.extend_from_slice(&payload_deflate);
        // Wrap `E` inside 35 outer stored-block layers.
        let mut outer_stack = e_stream.clone();
        let mut outer_offsets_from_stack = Vec::new();
        let mut e_in_outer = 0usize;
        for _ in 0..outer_layers {
            outer_stack = stored_block(1, &outer_stack);
            e_in_outer += 5;
            for off in &mut outer_offsets_from_stack {
                *off += 5;
            }
            outer_offsets_from_stack.push(0);
        }

        let mut a3c = Vec::new();
        let total_entries = outer_layers + 1 + inner_layers;
        let mut locals = Vec::with_capacity(total_entries);
        for _ in 0..total_entries {
            let loc = a3c.len() as u32;
            a3c.extend_from_slice(&make_local(b"x", 8, 0, &[]));
            locals.push(loc);
        }
        let stack_base = a3c.len();
        a3c.extend_from_slice(&outer_stack);
        let mut entry_specs: Vec<(usize, usize)> = Vec::new();
        for &off in &outer_offsets_from_stack {
            entry_specs.push((stack_base + off, outer_stack.len() - off));
        }
        entry_specs.push((stack_base + e_in_outer, e_stream.len()));
        for &off in &inner_offsets_from_stack {
            entry_specs.push((
                stack_base + e_in_outer + inner_in_e + off,
                inner_stack.len() - off,
            ));
        }
        let cd3_off = a3c.len() as u32;
        for (idx, &(target, len)) in entry_specs.iter().enumerate() {
            let loc = locals[idx] as usize;
            let extra = (target - (loc + 31)) as u16;
            a3c[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a3c.extend_from_slice(&make_cd(b"x", 8, len as u32, locals[idx]));
        }
        let cd3_sz = (a3c.len() as u32) - cd3_off;
        a3c.extend_from_slice(&make_eocd(total_entries as u16, cd3_sz, cd3_off, b""));
        let dec3c = String::from_utf8_lossy(&zip(&a3c, 131_072).unwrap()).into_owned();
        assert!(
            dec3c.contains("EVIL_PASS42_SANDWICH_70"),
            "Pass-42 Alert #3c: 70-layer symmetric sandwich starved target entry"
        );

        // (b) `slow_deferred` overlapping higher-offset decoys must NOT starve
        //     a disjoint lower-offset target entry with a >= 1024-byte mid-stream
        //     zero-output run.
        let mut slow_target = stored_block(0, b"A"); // 1 literal byte before zero-run
        for _ in 0..300 {
            slow_target.extend_from_slice(&stored_block(0, &[])); // 1500 B zero-run
        }
        slow_target.extend_from_slice(&stored_block(1, b"EVIL_PASS42_SLOW_TARGET"));

        let mut slow_decoy_tail = Vec::new();
        for _ in 0..8 {
            slow_decoy_tail.extend_from_slice(&stored_block(0, b"D")); // 6 B each
        }
        for _ in 0..600 {
            slow_decoy_tail.extend_from_slice(&stored_block(0, &[])); // 3000 B zero-run tail
        }
        slow_decoy_tail.extend_from_slice(&stored_block(1, b"Z"));

        // Wrap both inside one outer stored wrapper so both go through peeling.
        let mut slow_blob = Vec::new();
        let slow_target_in_blob = slow_blob.len();
        slow_blob.extend_from_slice(&slow_target);
        let slow_decoy_in_blob = slow_blob.len();
        slow_blob.extend_from_slice(&slow_decoy_tail);
        let slow_wrap = stored_block(1, &slow_blob);

        let mut a3b = Vec::new();
        let mut slocs = Vec::new();
        for _ in 0..10 {
            slocs.push(a3b.len() as u32);
            a3b.extend_from_slice(&make_local(b"s", 8, 0, &[]));
        }
        let swrap_base = a3b.len();
        a3b.extend_from_slice(&slow_wrap);
        let sblob_base = swrap_base + 5;
        let mut sspecs = vec![
            (swrap_base, slow_wrap.len()),
            (sblob_base + slow_target_in_blob, slow_target.len()),
        ];
        for i in 0..8usize {
            sspecs.push((
                sblob_base + slow_decoy_in_blob + i * 6,
                slow_decoy_tail.len() - i * 6,
            ));
        }
        let scd_off = a3b.len() as u32;
        for (idx, &(target, len)) in sspecs.iter().enumerate() {
            let loc = slocs[idx] as usize;
            let extra = (target - (loc + 31)) as u16;
            a3b[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a3b.extend_from_slice(&make_cd(b"s", 8, len as u32, slocs[idx]));
        }
        let scd_sz = (a3b.len() as u32) - scd_off;
        a3b.extend_from_slice(&make_eocd(10, scd_sz, scd_off, b""));
        let dec3b = String::from_utf8_lossy(&zip(&a3b, 65_536).unwrap()).into_owned();
        assert!(
            dec3b.contains("EVIL_PASS42_SLOW_TARGET"),
            "Pass-42 Alert #3b: overlapping slow_deferred decoys starved lower-offset target"
        );

        // (a) Low-output outer wrappers (< 1024-byte empty-block runs punctuated
        //     by 1-byte literals) plus inner nested decoys must NOT burn peeling
        //     budget via descending rollbacks or ascending low-density decoys.
        let mut a3a_evil_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        a3a_evil_enc
            .write_all(b"EVIL_PASS42_LOW_DENSITY_ROLLBACK")
            .unwrap();
        let a3a_evil_def = a3a_evil_enc.finish().unwrap();
        let mut a3a_inner = stored_block(1, b"d");
        let mut a3a_inner_offs = vec![0usize];
        for _ in 0..7 {
            a3a_inner = stored_block(1, &a3a_inner);
            for o in &mut a3a_inner_offs {
                *o += 5;
            }
            a3a_inner_offs.push(0);
        }
        let mut a3a_target = stored_block(0, &a3a_inner);
        let a3a_inner_in_target = 5usize;
        a3a_target.extend_from_slice(&a3a_evil_def);
        // Build 12 nested outer wrappers that each precede `a3a_target` with
        // ~12 KiB of 900-byte empty-block runs punctuated by 1-byte literals
        // (evading a pure `zero_run >= 1024` check without density yielding).
        let mut pad_900 = Vec::new();
        for _ in 0..180 {
            pad_900.extend_from_slice(&stored_block(0, &[])); // 900 B zero-run
        }
        let mut low_density_prefix = Vec::new();
        for _ in 0..12 {
            low_density_prefix.extend_from_slice(&stored_block(0, b"p")); // 6 B
            low_density_prefix.extend_from_slice(&pad_900); // 900 B
        }
        // Build a single outer stream where 12 wrapper starts enter at distinct
        // 6-byte literal boundaries before the long low-density run + target.
        let mut a3a_wrap_stream = Vec::new();
        let mut a3a_wrap_offs = Vec::new();
        for _ in 0..12 {
            a3a_wrap_offs.push(a3a_wrap_stream.len());
            a3a_wrap_stream.extend_from_slice(&stored_block(0, b"w"));
        }
        a3a_wrap_stream.extend_from_slice(&low_density_prefix);
        let a3a_target_in_wrap = a3a_wrap_stream.len() + 5;
        a3a_wrap_stream.extend_from_slice(&stored_block(1, &a3a_target));

        let mut a3a = Vec::new();
        let a3a_count = a3a_wrap_offs.len() + 1 + a3a_inner_offs.len();
        let mut a3a_locs = Vec::with_capacity(a3a_count);
        for _ in 0..a3a_count {
            a3a_locs.push(a3a.len() as u32);
            a3a.extend_from_slice(&make_local(b"w", 8, 0, &[]));
        }
        let a3a_base = a3a.len();
        a3a.extend_from_slice(&a3a_wrap_stream);
        let mut a3a_specs = Vec::with_capacity(a3a_count);
        for &off in &a3a_wrap_offs {
            a3a_specs.push((a3a_base + off, a3a_wrap_stream.len() - off));
        }
        a3a_specs.push((a3a_base + a3a_target_in_wrap, a3a_target.len()));
        for &off in &a3a_inner_offs {
            a3a_specs.push((
                a3a_base + a3a_target_in_wrap + a3a_inner_in_target + off,
                a3a_inner.len() - off,
            ));
        }
        let a3a_cd_off = a3a.len() as u32;
        for (idx, &(target, len)) in a3a_specs.iter().enumerate() {
            let loc = a3a_locs[idx] as usize;
            let extra = (target - (loc + 31)) as u16;
            a3a[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a3a.extend_from_slice(&make_cd(b"w", 8, len as u32, a3a_locs[idx]));
        }
        let a3a_cd_sz = (a3a.len() as u32) - a3a_cd_off;
        a3a.extend_from_slice(&make_eocd(a3a_count as u16, a3a_cd_sz, a3a_cd_off, b""));
        let dec3a = String::from_utf8_lossy(&zip(&a3a, 65_536).unwrap()).into_owned();
        assert!(
            dec3a.contains("EVIL_PASS42_LOW_DENSITY_ROLLBACK"),
            "Pass-42 Alert #3a: low-density outer wrappers/rollbacks starved target entry"
        );

        // Pass-42 Alert #4: Pass 0 must `continue` (not `break`) when `exact_locs[0]`
        // contains only STORED entries (`starts.is_empty()`), so `trailing_locs[0]`
        // (embedded inside `exact_locs[0]`'s comment, as accepted by Go) still runs
        // in Pass 0.
        let mut a4 = Vec::new();
        let mut ev4_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        ev4_enc.write_all(b"EVIL_PASS42_PASS0_CONTINUE").unwrap();
        let ev4_def = ev4_enc.finish().unwrap();
        let ev4_loc = a4.len() as u32;
        a4.extend_from_slice(&make_local(b"ev", 8, 0, &ev4_def));
        let st4_loc = a4.len() as u32;
        a4.extend_from_slice(&make_local(b"st", 0, 0, b"STORED_ONLY"));
        let cd_trail_off = a4.len() as u32;
        let cd_trail = make_cd(b"ev", 8, ev4_def.len() as u32, ev4_loc);
        a4.extend_from_slice(&cd_trail);
        let cd_exact_off = a4.len() as u32;
        let cd_exact = make_cd(b"st", 0, 11, st4_loc);
        a4.extend_from_slice(&cd_exact);
        // Trailing EOCD (with 2 trailing garbage bytes so it's not exact-EOF)
        // embedded inside the exact-EOF EOCD's comment.
        let mut cmt = make_eocd(1, cd_trail.len() as u32, cd_trail_off, b"");
        cmt.extend_from_slice(b"!!");
        a4.extend_from_slice(&make_eocd(1, cd_exact.len() as u32, cd_exact_off, &cmt));
        assert!(
            paths(&a4)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS42_PASS0_CONTINUE")),
            "Pass-42 Alert #4: empty primary DEFLATE list aborted Pass 0 for subsequent buckets"
        );

        // Pass-42 Alert #5: `ZeroDeflateCache::resolve` must checkpoint every
        // 64 walked steps so mid-byte `BTYPE=00` merges onto an already-seen
        // spine stay strictly `O(N)` (and never re-walk > 63 previously-seen nodes).
        let mut spine = Vec::new();
        for _ in 0..512 {
            // 5-byte empty non-final stored blocks -> 512 spine nodes.
            spine.extend_from_slice(&stored_block(0, &[]));
        }
        spine.extend_from_slice(&[0x03, 0x00]); // empty final fixed block
        let mut cache = ZeroDeflateCache::new();
        assert!(matches!(
            cache.resolve(&spine, 0),
            CanonicalHead::EmptyStream(_)
        ));
        // Every 64th spine block (bytes 0, 320, 640, ..., 2240) must be cached!
        assert!(cache.checkpoints.contains_key(&ZeroDeflateCache::key(0, 0)));
        assert!(
            cache
                .checkpoints
                .contains_key(&ZeroDeflateCache::key(320, 0))
        );
        // Resolving from byte 5 (bypassing byte 0's checkpoint, mimicking a
        // mid-byte `BTYPE=00` merge) must stop at byte 320 (<= 63 steps) and
        // insert at most 1 new checkpoint (start key `(5, 0)`).
        let before_ckpts = cache.checkpoints.len();
        assert!(matches!(
            cache.resolve(&spine, 5),
            CanonicalHead::EmptyStream(_)
        ));
        assert_eq!(cache.checkpoints.len(), before_ckpts + 1);
    }

    #[test]
    fn zip_pass43_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let make_local = |name: &[u8], method: u16, flags: u16, data: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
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
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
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
        let make_eocd = |entries: u16, cd_size: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_size.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };
        let stored_block = |bfinal: u8, payload: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(5 + payload.len());
            v.push(bfinal & 1);
            let len = payload.len() as u16;
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(&(!len).to_le_bytes());
            v.extend_from_slice(payload);
            v
        };

        // Pass-43 Alert #1a: Python `zipfile` isolates the CD to `cd_size` bytes
        // (`cd_end = cd_start + cd_size`), so a decoy `0x0001` ZIP64 extra block
        // placed past `cd_end` must not overwrite `U32_MAX` fields and drop the entry.
        let mut a1 = Vec::new();
        let a1_loc = a1.len() as u32;
        a1.extend_from_slice(&make_local(b"e", 0, 0, b"EVIL_PASS43_PY_CD_SIZE"));
        let a1_cd_off = a1.len() as u32;
        let mut a1_cd = make_cd(b"e", 0, u32::MAX, a1_loc);
        // Set uncompressed=0 (not sentinel), compressed=U32_MAX, extra_len=12
        // while declaring EOCD `cd_size` = 47 (truncating extra before decoy).
        a1_cd[24..28].copy_from_slice(&0u32.to_le_bytes());
        a1_cd[30..32].copy_from_slice(&12u16.to_le_bytes());
        let a1_cd_size = a1_cd.len() as u32; // 47
        a1.extend_from_slice(&a1_cd);
        // Decoy `0x0001` ZIP64 extra block right after `cd_end` setting compressed=0.
        a1.extend_from_slice(&0x0001u16.to_le_bytes());
        a1.extend_from_slice(&8u16.to_le_bytes());
        a1.extend_from_slice(&0u64.to_le_bytes());
        a1.extend_from_slice(&make_eocd(1, a1_cd_size, a1_cd_off, b""));
        assert!(
            paths(&a1)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS43_PY_CD_SIZE")),
            "Pass-43 Alert #1a: decoy ZIP64 extra past cd_end poisoned U32_MAX field"
        );

        // Pass-43 Alert #2a: Decoy trailing EOCD with `cd_size = 0` and unresolvable
        // `PK\x01\x02` must not shadow an earlier Java-valid trailing EOCD.
        let mut a2a = Vec::new();
        let j2a_loc = a2a.len() as u32;
        a2a.extend_from_slice(&make_local(b"j", 0, 0, b"EVIL_PASS43_JAVA_TRAILING"));
        let j2a_cd_off = a2a.len() as u32;
        let j2a_cd = make_cd(b"j", 0, 25, j2a_loc);
        a2a.extend_from_slice(&j2a_cd);
        a2a.extend_from_slice(&make_eocd(1, j2a_cd.len() as u32, j2a_cd_off, b""));
        // Decoy fake CD with bogus `local_rel` + trailing EOCD (`cd_size = 0`).
        let decoy_cd_off = a2a.len() as u32;
        a2a.extend_from_slice(&make_cd(b"d", 0, 4, 0xDEAD_BEEF));
        a2a.extend_from_slice(&make_eocd(1, 0, decoy_cd_off, b""));
        a2a.extend_from_slice(b"TAIL");
        assert!(
            paths(&a2a)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS43_JAVA_TRAILING")),
            "Pass-43 Alert #2a: decoy trailing EOCD shadowed earlier Java-valid EOCD"
        );

        // Pass-43 Alert #2b: Go-complete exact-EOF EOCD whose `locpos = 0` lacks
        // `PK\x03\x04` (rejected by OpenJDK `findEND`) must not abort scanning
        // before finding an earlier Java-valid trailing EOCD.
        let mut a2b = Vec::new();
        a2b.extend_from_slice(b"XXXX"); // offset 0 != PK\x03\x04
        let j2b_base = a2b.len(); // 4
        a2b.extend_from_slice(&make_local(b"j", 0, 0, b"EVIL_PASS43_JAVA_PAST_EXACT"));
        let j2b_cd_at = a2b.len();
        let j2b_cd = make_cd(b"j", 0, 27, 0); // relative to j2b_base=4
        a2b.extend_from_slice(&j2b_cd);
        a2b.extend_from_slice(&make_eocd(
            1,
            j2b_cd.len() as u32,
            (j2b_cd_at - j2b_base) as u32,
            b"",
        ));
        // Appended Go-complete exact-EOF ZIP whose `cd_offset` points directly to
        // its CD (`base = 0`, so `locpos = 0` hits "XXXX" -> Java rejects it!).
        let go2b_loc = a2b.len() as u32;
        a2b.extend_from_slice(&make_local(b"g", 0, 0, b"BENIGN_GO_EXACT"));
        let go2b_cd_off = a2b.len() as u32;
        let go2b_cd = make_cd(b"g", 0, 15, go2b_loc);
        a2b.extend_from_slice(&go2b_cd);
        a2b.extend_from_slice(&make_eocd(1, go2b_cd.len() as u32, go2b_cd_off, b""));
        assert!(
            paths(&a2b)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_PASS43_JAVA_PAST_EXACT")),
            "Pass-43 Alert #2b: Go-complete exact EOCD stopped scan before Java-valid EOCD"
        );

        // Pass-43 Alert #3a+b: 7.25:1 stored-block outer wrappers (`58` B -> `8` B)
        // plus monotonic `+5`-byte inner entries around nested target `E`.
        let mut p3b_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        p3b_enc.write_all(b"EVIL_PASS43_DENSITY_725").unwrap();
        let p3b_def = p3b_enc.finish().unwrap();
        // Build 7.25:1 unit: 9 empty stored blocks (45 B) + 1 stored block of 8 B (13 B) = 58 B -> 8 B.
        let mut unit_725 = Vec::new();
        for _ in 0..9 {
            unit_725.extend_from_slice(&stored_block(0, &[]));
        }
        unit_725.extend_from_slice(&stored_block(0, b"12345678"));
        assert_eq!(unit_725.len(), 58);
        let mut prefix_725 = Vec::new();
        for _ in 0..40 {
            prefix_725.extend_from_slice(&unit_725); // 2320 B -> 320 B (7.25:1)
        }
        // Build 25 tiny 5-byte sequential non-overlapping inner entries inside `E`
        // (peeled left-to-right by Asc so outer Desc limits grow monotonically by +5).
        let mut inner_seq = Vec::new();
        let mut inner_seq_offs = Vec::new();
        for _ in 0..25 {
            inner_seq_offs.push(inner_seq.len());
            inner_seq.extend_from_slice(&stored_block(1, &[])); // 5 B each
        }
        let mut target_3b = stored_block(0, &inner_seq);
        let inner_in_target_3b = 5usize;
        target_3b.extend_from_slice(&p3b_def);

        let mut wrap_3b = Vec::new();
        let mut wrap_3b_offs = Vec::new();
        for _ in 0..24 {
            wrap_3b_offs.push(wrap_3b.len());
            wrap_3b.extend_from_slice(&stored_block(0, b"w"));
        }
        wrap_3b.extend_from_slice(&prefix_725);
        let target_in_wrap_3b = wrap_3b.len() + 5;
        wrap_3b.extend_from_slice(&stored_block(1, &target_3b));

        let mut a3b = Vec::new();
        let count_3b = wrap_3b_offs.len() + 1 + inner_seq_offs.len();
        let mut locs_3b = Vec::with_capacity(count_3b);
        for _ in 0..count_3b {
            locs_3b.push(a3b.len() as u32);
            a3b.extend_from_slice(&make_local(b"d", 8, 0, &[]));
        }
        let base_3b = a3b.len();
        a3b.extend_from_slice(&wrap_3b);
        let mut specs_3b = Vec::with_capacity(count_3b);
        for &off in &wrap_3b_offs {
            specs_3b.push((base_3b + off, wrap_3b.len() - off));
        }
        specs_3b.push((base_3b + target_in_wrap_3b, target_3b.len()));
        for &off in &inner_seq_offs {
            specs_3b.push((base_3b + target_in_wrap_3b + inner_in_target_3b + off, 5));
        }
        let cd_3b_off = a3b.len() as u32;
        for (idx, &(target, len)) in specs_3b.iter().enumerate() {
            let loc = locs_3b[idx] as usize;
            let extra = (target - (loc + 31)) as u16;
            a3b[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a3b.extend_from_slice(&make_cd(b"d", 8, len as u32, locs_3b[idx]));
        }
        let cd_3b_sz = (a3b.len() as u32) - cd_3b_off;
        a3b.extend_from_slice(&make_eocd(count_3b as u16, cd_3b_sz, cd_3b_off, b""));
        let dec3b = String::from_utf8_lossy(&zip(&a3b, 65_536).unwrap()).into_owned();
        assert!(
            dec3b.contains("EVIL_PASS43_DENSITY_725"),
            "Pass-43 Alert #3a+b: 7.25:1 outer wrappers / monotonic rollbacks starved target"
        );

        // Pass-43 Alert #3c: `slow_deferred` shared-tail outer wrappers around a
        // nested slow target entry in a later block must not starve the target.
        let mut slow_nested = stored_block(0, b"S");
        for _ in 0..200 {
            slow_nested.extend_from_slice(&stored_block(0, &[])); // 1000 B zero-run -> slow_deferred
        }
        slow_nested.extend_from_slice(&stored_block(1, b"EVIL_PASS43_SLOW_SHARED_TAIL"));
        let mut slow_outer = Vec::new();
        let mut slow_outer_offs = Vec::new();
        for _ in 0..16 {
            slow_outer_offs.push(slow_outer.len());
            slow_outer.extend_from_slice(&stored_block(0, b"O"));
        }
        for _ in 0..600 {
            slow_outer.extend_from_slice(&stored_block(0, &[])); // 3000 B zero-run prefix
        }
        let slow_nested_in_outer = slow_outer.len() + 5;
        slow_outer.extend_from_slice(&stored_block(1, &slow_nested));

        let mut a3c = Vec::new();
        let count_3c = slow_outer_offs.len() + 1;
        let mut locs_3c = Vec::with_capacity(count_3c);
        for _ in 0..count_3c {
            locs_3c.push(a3c.len() as u32);
            a3c.extend_from_slice(&make_local(b"s", 8, 0, &[]));
        }
        let base_3c = a3c.len();
        a3c.extend_from_slice(&slow_outer);
        let mut specs_3c = Vec::with_capacity(count_3c);
        for &off in &slow_outer_offs {
            specs_3c.push((base_3c + off, slow_outer.len() - off));
        }
        specs_3c.push((base_3c + slow_nested_in_outer, slow_nested.len()));
        let cd_3c_off = a3c.len() as u32;
        for (idx, &(target, len)) in specs_3c.iter().enumerate() {
            let loc = locs_3c[idx] as usize;
            let extra = (target - (loc + 31)) as u16;
            a3c[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a3c.extend_from_slice(&make_cd(b"s", 8, len as u32, locs_3c[idx]));
        }
        let cd_3c_sz = (a3c.len() as u32) - cd_3c_off;
        a3c.extend_from_slice(&make_eocd(count_3c as u16, cd_3c_sz, cd_3c_off, b""));
        let dec3c = String::from_utf8_lossy(&zip(&a3c, 65_536).unwrap()).into_owned();
        assert!(
            dec3c.contains("EVIL_PASS43_SLOW_SHARED_TAIL"),
            "Pass-43 Alert #3c: slow_deferred shared-tail wrappers starved nested slow target"
        );

        // Pass-43 Alert #3d: 120-layer symmetric sandwich (60 outer + 60 inner)
        // in the same 1 KiB block must not saturate per-block budget thanks to
        // kept-output refunds and `O(K log K)` dirty-predecessor peeling.
        let mut p3d_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        p3d_enc.write_all(b"EVIL_PASS43_SANDWICH_120").unwrap();
        let p3d_def = p3d_enc.finish().unwrap();
        let mut inner_120 = stored_block(1, b"i");
        let mut inner_120_offs = vec![0usize];
        for _ in 1..60 {
            inner_120 = stored_block(1, &inner_120);
            for off in &mut inner_120_offs {
                *off += 5;
            }
            inner_120_offs.push(0);
        }
        let mut target_120 = stored_block(0, &inner_120);
        let inner_in_target_120 = 5usize;
        target_120.extend_from_slice(&p3d_def);
        let mut outer_120 = target_120.clone();
        let mut outer_120_offs = Vec::new();
        let mut target_in_outer_120 = 0usize;
        for _ in 0..60 {
            outer_120 = stored_block(1, &outer_120);
            target_in_outer_120 += 5;
            for off in &mut outer_120_offs {
                *off += 5;
            }
            outer_120_offs.push(0);
        }
        let mut a3d = Vec::new();
        let count_3d = 60 + 1 + 60;
        let mut locs_3d = Vec::with_capacity(count_3d);
        for _ in 0..count_3d {
            locs_3d.push(a3d.len() as u32);
            a3d.extend_from_slice(&make_local(b"y", 8, 0, &[]));
        }
        let base_3d = a3d.len();
        a3d.extend_from_slice(&outer_120);
        let mut specs_3d = Vec::with_capacity(count_3d);
        for &off in &outer_120_offs {
            specs_3d.push((base_3d + off, outer_120.len() - off));
        }
        specs_3d.push((base_3d + target_in_outer_120, target_120.len()));
        for &off in &inner_120_offs {
            specs_3d.push((
                base_3d + target_in_outer_120 + inner_in_target_120 + off,
                inner_120.len() - off,
            ));
        }
        let cd_3d_off = a3d.len() as u32;
        for (idx, &(target, len)) in specs_3d.iter().enumerate() {
            let loc = locs_3d[idx] as usize;
            let extra = (target - (loc + 31)) as u16;
            a3d[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a3d.extend_from_slice(&make_cd(b"y", 8, len as u32, locs_3d[idx]));
        }
        let cd_3d_sz = (a3d.len() as u32) - cd_3d_off;
        a3d.extend_from_slice(&make_eocd(count_3d as u16, cd_3d_sz, cd_3d_off, b""));
        let dec3d = String::from_utf8_lossy(&zip(&a3d, 262_144).unwrap()).into_owned();
        assert!(
            dec3d.contains("EVIL_PASS43_SANDWICH_120"),
            "Pass-43 Alert #3d: 120-layer symmetric sandwich starved target entry"
        );

        // Pass-43 Alert #4: Secondary/decoy CD with 2000 tiny entries must not
        // exhaust `max_peel_steps` or interfere with Pass-1 peeling of nested
        // entries from the authoritative primary CD.
        let mut p4_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        p4_enc.write_all(b"EVIL_PASS43_MULTI_CD_PRIMARY").unwrap();
        let p4_def = p4_enc.finish().unwrap();
        // Primary CD has outer wrapper around target `E` (so Pass 0 peels outer
        // wrapper, leaving `E` to Pass 1 peeling!).
        let p4_outer = stored_block(1, &p4_def);
        let mut a4 = Vec::new();
        let p4_loc_outer = a4.len() as u32;
        a4.extend_from_slice(&make_local(b"o", 8, 0, &[]));
        let p4_loc_inner = a4.len() as u32;
        a4.extend_from_slice(&make_local(b"i", 8, 0, &[]));
        let p4_data_base = a4.len();
        a4.extend_from_slice(&p4_outer);
        let extra_o = (p4_data_base - (p4_loc_outer as usize + 31)) as u16;
        a4[p4_loc_outer as usize + 28..p4_loc_outer as usize + 30]
            .copy_from_slice(&extra_o.to_le_bytes());
        let extra_i = (p4_data_base + 5 - (p4_loc_inner as usize + 31)) as u16;
        a4[p4_loc_inner as usize + 28..p4_loc_inner as usize + 30]
            .copy_from_slice(&extra_i.to_le_bytes());

        // Secondary decoy CD with 1500 small DEFLATE entries (referenced only by
        // a truncated-comment decoy EOCD -> secondary CD).
        let mut sec_locs = Vec::with_capacity(1500);
        for _ in 0..1500 {
            sec_locs.push(a4.len() as u32);
            a4.extend_from_slice(&make_local(b"z", 8, 0, &[0x03, 0x00]));
        }
        let sec_cd_off = a4.len() as u32;
        for &sl in &sec_locs {
            a4.extend_from_slice(&make_cd(b"z", 8, 2, sl));
        }
        let sec_cd_sz = (a4.len() as u32) - sec_cd_off;
        // Truncated-comment EOCD pointing to secondary CD, embedded inside
        // primary exact-EOF EOCD's comment!
        let mut sec_eocd = make_eocd(1500, sec_cd_sz, sec_cd_off, b"");
        sec_eocd[20..22].copy_from_slice(&0xFFFFu16.to_le_bytes());

        let prim_cd_off = a4.len() as u32;
        a4.extend_from_slice(&make_cd(b"o", 8, p4_outer.len() as u32, p4_loc_outer));
        a4.extend_from_slice(&make_cd(b"i", 8, p4_def.len() as u32, p4_loc_inner));
        let prim_cd_sz = (a4.len() as u32) - prim_cd_off;
        a4.extend_from_slice(&make_eocd(2, prim_cd_sz, prim_cd_off, &sec_eocd));
        let dec4 = String::from_utf8_lossy(&zip(&a4, 65_536).unwrap()).into_owned();
        assert!(
            dec4.contains("EVIL_PASS43_MULTI_CD_PRIMARY"),
            "Pass-43 Alert #4: secondary CD entries interfered with primary CD peeling"
        );
    }

    #[test]
    fn zip_pass44_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;
        use std::time::Instant;

        let make_local = |name: &[u8], method: u16, comp: u32, data: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(data);
            v
        };
        let make_cd_extra = |name: &[u8],
                             method: u16,
                             comp: u32,
                             uncomp: u32,
                             local_off: u32,
                             extra: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&local_off.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v
        };
        let make_eocd = |count: u16, cd_size: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&count.to_le_bytes());
            v.extend_from_slice(&count.to_le_bytes());
            v.extend_from_slice(&cd_size.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };
        let stored_block = |bfinal: u8, payload: &[u8]| -> Vec<u8> {
            let len = payload.len() as u16;
            let nlen = !len;
            let mut v = Vec::with_capacity(5 + payload.len());
            v.push(bfinal & 1);
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(&nlen.to_le_bytes());
            v.extend_from_slice(payload);
            v
        };

        // Pass-44 Alert #1a: 14 outer + 14 inner stored-block wrappers with
        // 510 B mid-stream empty stored blocks in the same 1 KiB block must not
        // saturate `asc_block_in`/`desc_block_in` and starve the nested target.
        let mut p1_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        p1_enc
            .write_all(b"EVIL_PASS44_BLOCK_BUDGET_TARGET")
            .unwrap();
        let p1_target = p1_enc.finish().unwrap();
        let mut empty_run = Vec::new();
        for _ in 0..102 {
            empty_run.extend_from_slice(&stored_block(0, &[]));
        }
        let mut inner_chain = stored_block(0, b"i14__");
        inner_chain.extend_from_slice(&empty_run);
        inner_chain.extend_from_slice(&stored_block(1, b"!"));
        let mut inner_offs = vec![0usize];
        for _ in 1..14 {
            let mut next = stored_block(0, b"wrap_");
            next.extend_from_slice(&inner_chain);
            for o in &mut inner_offs {
                *o += 10;
            }
            inner_offs.push(0);
            inner_chain = next;
        }
        let mut combined = Vec::new();
        let mut outer_offs = Vec::new();
        for _ in 0..14 {
            outer_offs.push(combined.len());
            combined.extend_from_slice(&stored_block(0, b"out__"));
        }
        let empty_start_after_outer = combined.len();
        // Put outer empty run AFTER target & inner so outer wrappers start in
        // block 0, cross `target` cleanly when inner runs first, AND also test
        // outer wrappers immediately followed by empty stored blocks!
        let _ = empty_start_after_outer;
        // Build exact Alert #1 structure: 14 nested outer wrappers (each
        // `stored_block(0, 5B)` enclosing the next) + 510B empty run + target +
        // 14 nested inner wrappers + 510B empty run.
        let mut stream1 = Vec::new();
        let mut outer1_offs = Vec::new();
        let mut inner1_offs = Vec::new();
        for _ in 0..14 {
            outer1_offs.push(stream1.len());
            stream1.extend_from_slice(&stored_block(0, b"outer"));
        }
        // Append 510 B empty stored blocks right before target so every outer
        // wrapper immediately hits a 510 B zero-output run!
        stream1.extend_from_slice(&empty_run);
        let target1_off = stream1.len();
        let mut target1_stream = stored_block(0, &inner_chain);
        target1_stream.extend_from_slice(&p1_target);
        stream1.extend_from_slice(&target1_stream);
        for &ioff in &inner_offs {
            inner1_offs.push(target1_off + 5 + ioff);
        }

        let mut a1 = Vec::new();
        let total1 = outer1_offs.len() + 1 + inner1_offs.len();
        let mut locs1 = Vec::with_capacity(total1);
        for _ in 0..total1 {
            locs1.push(a1.len() as u32);
            a1.extend_from_slice(&make_local(b"w", 8, 0, &[]));
        }
        let data1_base = a1.len();
        a1.extend_from_slice(&stream1);
        let mut specs1 = Vec::with_capacity(total1);
        for &oo in &outer1_offs {
            specs1.push((data1_base + oo, stream1.len() - oo));
        }
        specs1.push((data1_base + target1_off, target1_stream.len()));
        for &io in &inner1_offs {
            specs1.push((data1_base + io, stream1.len() - io));
        }
        let cd1_off = a1.len() as u32;
        for (idx, &(tgt, len)) in specs1.iter().enumerate() {
            let loc = locs1[idx] as usize;
            let extra = (tgt - (loc + 31)) as u16;
            a1[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a1.extend_from_slice(&make_cd_extra(b"w", 8, len as u32, 0, locs1[idx], &[]));
        }
        let cd1_sz = (a1.len() as u32) - cd1_off;
        a1.extend_from_slice(&make_eocd(total1 as u16, cd1_sz, cd1_off, b""));
        let dec1 = String::from_utf8_lossy(&zip(&a1, 131_072).unwrap()).into_owned();
        assert!(
            dec1.contains("EVIL_PASS44_BLOCK_BUDGET_TARGET"),
            "Pass-44 Alert #1a: stored-wrapper + empty-block saturation starved target"
        );

        // Pass-44 Alert #1b: Phase-1 `BTYPE=00` stored block + empty stored
        // block + Phase-2 `BTYPE=01` fixed-Huffman LZ77 back-reference into
        // Phase-1's emitted bytes must preserve the 32 KiB sliding window.
        // Hand-craft `stored_block(0, b"PASS44_LZ77_REF_")` + empty stored block
        // + `BTYPE=01` final block with length=16 (code 268 = 7 bits `0001100`,
        // 1 extra bit `1` -> len 16), dist=16 (code 7 = 5 bits `00111`, 2 extra
        // bits `11` -> dist 16), EOB (code 256 = 7 bits `0000000`).
        let mut lz_stream = stored_block(0, b"PASS44_LZ77_REF_");
        lz_stream.extend_from_slice(&stored_block(0, &[]));
        // Bit-pack LSB-first:
        // bfinal=1 (1b), btype=01 (2b), code 268 (7b MSB-first: 0001100 -> 0,0,0,1,1,0,0),
        // extra len bit for 16 (base 15 + 1 = 16 -> 1b: 1),
        // dist code 7 (5b MSB-first: 00111 -> 0,0,1,1,1),
        // extra dist bits for 16 (base 13 + 3 = 16 -> 2b LSB-first: 1,1),
        // EOB 256 (7b: 0,0,0,0,0,0,0).
        let bits: &[u8] = &[
            1, 1, 0, // BFINAL=1, BTYPE=01 (LSB-first: 1, 0)
            0, 0, 0, 1, 1, 0, 0, // code 268 (MSB-first)
            1, // extra len bit -> 15 + 1 = 16
            0, 0, 1, 1, 1, // dist code 7 (MSB-first)
            1, 1, // extra dist bits -> 13 + 3 = 16
            0, 0, 0, 0, 0, 0, 0, // EOB 256
        ];
        let mut packed = vec![0u8; bits.len().div_ceil(8)];
        for (i, &bit) in bits.iter().enumerate() {
            if bit != 0 {
                packed[i / 8] |= 1u8 << (i % 8);
            }
        }
        lz_stream.extend_from_slice(&packed);
        let mut a1b = Vec::new();
        a1b.extend_from_slice(&make_local(b"r", 8, lz_stream.len() as u32, &lz_stream));
        let cd1b_off = a1b.len() as u32;
        a1b.extend_from_slice(&make_cd_extra(b"r", 8, lz_stream.len() as u32, 32, 0, &[]));
        let cd1b_sz = (a1b.len() as u32) - cd1b_off;
        a1b.extend_from_slice(&make_eocd(1, cd1b_sz, cd1b_off, b""));
        let dec1b = String::from_utf8_lossy(&zip(&a1b, 65_536).unwrap()).into_owned();
        assert!(
            dec1b.contains("PASS44_LZ77_REF_PASS44_LZ77_REF_"),
            "Pass-44 Alert #1b: BTYPE=00->BTYPE=01 LZ77 back-reference failed: {dec1b:?}"
        );

        // Pass-44 Alert #2: 4 non-resolvable leading CD records before a 5th
        // valid entry must still extract under both exact-EOF and trailing EOCDs.
        let p2 = b"EVIL_PASS44_FIFTH_CD_ENTRY";
        let mut a2 = Vec::new();
        let loc2 = a2.len() as u32;
        a2.extend_from_slice(&make_local(b"ok", 0, p2.len() as u32, p2));
        let cd2_off = a2.len() as u32;
        for _ in 0..4 {
            a2.extend_from_slice(&make_cd_extra(b"dir/", 0, 0, 0, 0x00FF_FFFF, &[]));
        }
        a2.extend_from_slice(&make_cd_extra(
            b"ok",
            0,
            p2.len() as u32,
            p2.len() as u32,
            loc2,
            &[],
        ));
        let cd2_sz = (a2.len() as u32) - cd2_off;
        let mut a2_exact = a2.clone();
        a2_exact.extend_from_slice(&make_eocd(5, cd2_sz, cd2_off, b""));
        let dec2_exact = String::from_utf8_lossy(&zip(&a2_exact, 65_536).unwrap()).into_owned();
        assert!(
            dec2_exact.contains("EVIL_PASS44_FIFTH_CD_ENTRY"),
            "Pass-44 Alert #2 (exact EOCD): 4 bogus leading CD records dropped archive"
        );
        let mut a2_trailing = a2;
        a2_trailing.extend_from_slice(&make_eocd(5, cd2_sz, cd2_off, b""));
        a2_trailing.extend_from_slice(b"TRAILING_BYTES");
        let dec2_trailing =
            String::from_utf8_lossy(&zip(&a2_trailing, 65_536).unwrap()).into_owned();
        assert!(
            dec2_trailing.contains("EVIL_PASS44_FIFTH_CD_ENTRY"),
            "Pass-44 Alert #2 (trailing EOCD): 4 bogus leading CD records dropped archive"
        );

        // Pass-44 Alert #3a: Decoy trailing ZIP64 EOCD with 32-bit 0xFFFFFFFF
        // sentinels must NOT shadow an earlier Java-valid trailing EOCD (OpenJDK
        // checks 32-bit `cenpos`/`locpos` before probing `PK\x06\x07`).
        let p3a = b"EVIL_PASS44_JAVA_REAL_BEFORE_Z64_DECOY";
        let mut a3a = Vec::new();
        let loc3a = a3a.len() as u32;
        a3a.extend_from_slice(&make_local(b"j", 0, p3a.len() as u32, p3a));
        let cd3a_off = a3a.len() as u32;
        a3a.extend_from_slice(&make_cd_extra(
            b"j",
            0,
            p3a.len() as u32,
            p3a.len() as u32,
            loc3a,
            &[],
        ));
        let cd3a_sz = (a3a.len() as u32) - cd3a_off;
        a3a.extend_from_slice(&make_eocd(1, cd3a_sz, cd3a_off, b""));
        // Append decoy trailing ZIP64 EOCD (with valid decoy local + CD + Z64
        // EOCD + Z64 locator + 32-bit sentinel EOCD + trailing bytes).
        let decoy3a_loc = a3a.len() as u32;
        a3a.extend_from_slice(&make_local(b"d", 0, 5, b"decoy"));
        let decoy3a_cd_off = a3a.len() as u64;
        a3a.extend_from_slice(&make_cd_extra(b"d", 0, 5, 5, decoy3a_loc, &[]));
        let decoy3a_cd_sz = (a3a.len() as u64) - decoy3a_cd_off;
        let z64_3a_off = a3a.len() as u64;
        a3a.extend_from_slice(b"PK\x06\x06");
        a3a.extend_from_slice(&44u64.to_le_bytes());
        a3a.extend_from_slice(&45u16.to_le_bytes());
        a3a.extend_from_slice(&45u16.to_le_bytes());
        a3a.extend_from_slice(&0u32.to_le_bytes());
        a3a.extend_from_slice(&0u32.to_le_bytes());
        a3a.extend_from_slice(&1u64.to_le_bytes());
        a3a.extend_from_slice(&1u64.to_le_bytes());
        a3a.extend_from_slice(&decoy3a_cd_sz.to_le_bytes());
        a3a.extend_from_slice(&decoy3a_cd_off.to_le_bytes());
        a3a.extend_from_slice(b"PK\x06\x07");
        a3a.extend_from_slice(&0u32.to_le_bytes());
        a3a.extend_from_slice(&z64_3a_off.to_le_bytes());
        a3a.extend_from_slice(&1u32.to_le_bytes());
        a3a.extend_from_slice(&make_eocd(1, u32::MAX, u32::MAX, b""));
        a3a.extend_from_slice(b"TAIL");
        let dec3a = String::from_utf8_lossy(&zip(&a3a, 65_536).unwrap()).into_owned();
        assert!(
            dec3a.contains("EVIL_PASS44_JAVA_REAL_BEFORE_Z64_DECOY"),
            "Pass-44 Alert #3a: decoy trailing ZIP64 EOCD shadowed real Java EOCD"
        );

        // Pass-44 Alert #3b: Trailing Java EOCD passing 32-bit 4-byte check via
        // dummy `PK\x01\x02`/`PK\x03\x04` bytes and redirecting via `PK\x06\x07`
        // explicit `z64_rel` (`PK\x06\x06`) to the real CD at `z64_rel - z_sz`,
        // shadowed by a closer non-Java decoy trailing EOCD.
        let p3b = b"EVIL_PASS44_JAVA_EXPLICIT_Z64_REDIRECT";
        let mut a3b = Vec::new();
        let real_loc3b = a3b.len() as u32;
        a3b.extend_from_slice(&make_local(b"r", 0, p3b.len() as u32, p3b));
        let real_cd3b_off = a3b.len() as u64;
        a3b.extend_from_slice(&make_cd_extra(
            b"r",
            0,
            p3b.len() as u32,
            p3b.len() as u32,
            real_loc3b,
            &[],
        ));
        let real_cd3b_sz = (a3b.len() as u64) - real_cd3b_off;
        // Place `PK\x06\x06` right after the real CD (`z64_rel`).
        let z64_3b_off = a3b.len() as u64;
        a3b.extend_from_slice(b"PK\x06\x06");
        a3b.extend_from_slice(&44u64.to_le_bytes());
        a3b.extend_from_slice(&45u16.to_le_bytes());
        a3b.extend_from_slice(&45u16.to_le_bytes());
        a3b.extend_from_slice(&0u32.to_le_bytes());
        a3b.extend_from_slice(&0u32.to_le_bytes());
        a3b.extend_from_slice(&1u64.to_le_bytes());
        a3b.extend_from_slice(&1u64.to_le_bytes());
        a3b.extend_from_slice(&real_cd3b_sz.to_le_bytes());
        a3b.extend_from_slice(&real_cd3b_off.to_le_bytes());
        // Pad so we have dummy `PK\x03\x04` at `dummy_locpos` and dummy
        // `PK\x01\x02` at `dummy_cenpos = eocd_at - real_cd3b_sz`, where
        // `dummy_cenpos - dummy_locpos == real_cd3b_off`!
        let dummy_locpos = a3b.len();
        a3b.extend_from_slice(b"PK\x03\x04");
        let dummy_cenpos = dummy_locpos + (real_cd3b_off as usize);
        a3b.resize(dummy_cenpos, 0);
        a3b.extend_from_slice(b"PK\x01\x02");
        let java_eocd_at = dummy_cenpos + (real_cd3b_sz as usize);
        assert!(java_eocd_at >= dummy_cenpos + 4 + 20);
        a3b.resize(java_eocd_at - 20, 0);
        // `PK\x06\x07` immediately before `java_eocd_at` pointing to `z64_3b_off`.
        a3b.extend_from_slice(b"PK\x06\x07");
        a3b.extend_from_slice(&0u32.to_le_bytes());
        a3b.extend_from_slice(&z64_3b_off.to_le_bytes());
        a3b.extend_from_slice(&1u32.to_le_bytes());
        a3b.extend_from_slice(&make_eocd(
            1,
            real_cd3b_sz as u32,
            real_cd3b_off as u32,
            b"",
        ));
        // Closer decoy trailing EOCD (valid for Go/Python, invalid for Java).
        let decoy3b_loc = a3b.len() as u32;
        a3b.extend_from_slice(&make_local(b"d", 0, 5, b"decoy"));
        let decoy3b_cd_off = a3b.len() as u32;
        a3b.extend_from_slice(&make_cd_extra(b"d", 0, 5, 5, decoy3b_loc, &[]));
        // Corrupt `cd_size = 0` so Java rejects it while Go/Python accept it!
        a3b.extend_from_slice(&make_eocd(1, 0, decoy3b_cd_off, b""));
        a3b.extend_from_slice(b"TAIL");
        let dec3b = String::from_utf8_lossy(&zip(&a3b, 65_536).unwrap()).into_owned();
        assert!(
            dec3b.contains("EVIL_PASS44_JAVA_EXPLICIT_Z64_REDIRECT"),
            "Pass-44 Alert #3b: Java explicit ZIP64_LOCOFF redirection missed"
        );

        // Pass-44 Alert #4: Duplicate `0x0001` ZIP64 extra sub-headers (Python
        // 3.12 `ZipInfo._decodeExtra` continues past first `0x0001` when fields
        // remain `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`).
        let p4 = b"EVIL_PASS44_PYTHON_MULTI_Z64_EXTRA";
        let mut a4 = Vec::new();
        let loc4 = a4.len() as u64;
        a4.extend_from_slice(&make_local(b"m", 0, p4.len() as u32, p4));
        let mut extra4 = Vec::new();
        // First `0x0001` writes sentinels back (`u64::MAX`, `u32::MAX`, `u32::MAX`).
        extra4.extend_from_slice(&0x0001u16.to_le_bytes());
        extra4.extend_from_slice(&24u16.to_le_bytes());
        extra4.extend_from_slice(&u64::MAX.to_le_bytes());
        extra4.extend_from_slice(&(u32::MAX as u64).to_le_bytes());
        extra4.extend_from_slice(&(u32::MAX as u64).to_le_bytes());
        // Second `0x0001` writes the real `(uncomp, comp, offset)`.
        extra4.extend_from_slice(&0x0001u16.to_le_bytes());
        extra4.extend_from_slice(&24u16.to_le_bytes());
        extra4.extend_from_slice(&(p4.len() as u64).to_le_bytes());
        extra4.extend_from_slice(&(p4.len() as u64).to_le_bytes());
        extra4.extend_from_slice(&loc4.to_le_bytes());
        let cd4_off = a4.len() as u32;
        a4.extend_from_slice(&make_cd_extra(
            b"m",
            0,
            u32::MAX,
            u32::MAX,
            u32::MAX,
            &extra4,
        ));
        let cd4_sz = (a4.len() as u32) - cd4_off;
        a4.extend_from_slice(&make_eocd(1, cd4_sz, cd4_off, b""));
        let dec4 = String::from_utf8_lossy(&zip(&a4, 65_536).unwrap()).into_owned();
        assert!(
            dec4.contains("EVIL_PASS44_PYTHON_MULTI_Z64_EXTRA"),
            "Pass-44 Alert #4: multi-0x0001 ZIP64 extra sub-header not parsed"
        );

        // Pass-44 Alert #5: Quadratic reverse-EOCD scan DoS (~320 KiB input with
        // 4 x ~64 KiB dummy-subheader CD records + ~2,500 fake trailing EOCDs)
        // must complete in milliseconds via `Zip64ExtraCache` + `cd_resolvable`
        // memoization while still extracting the valid entry.
        let p5 = b"EVIL_PASS44_NO_EOCD_DOS";
        let mut a5 = Vec::new();
        let loc5 = a5.len() as u32;
        a5.extend_from_slice(&make_local(b"ok", 0, p5.len() as u32, p5));
        let real_cd5_off = a5.len() as u32;
        a5.extend_from_slice(&make_cd_extra(
            b"ok",
            0,
            p5.len() as u32,
            p5.len() as u32,
            loc5,
            &[],
        ));
        let real_cd5_sz = (a5.len() as u32) - real_cd5_off;
        // 4 consecutive CD records each with a 64 KiB extra field full of
        // 4-byte dummy sub-headers (`0x9999`, len 0) and `u32::MAX` sentinels.
        let mut dummy_extra = Vec::with_capacity(65_000);
        for _ in 0..(65_000 / 4) {
            dummy_extra.extend_from_slice(&0x9999u16.to_le_bytes());
            dummy_extra.extend_from_slice(&0u16.to_le_bytes());
        }
        let bogus_cd5_off = a5.len() as u32;
        for _ in 0..4 {
            a5.extend_from_slice(&make_cd_extra(
                b"x",
                0,
                u32::MAX,
                u32::MAX,
                u32::MAX,
                &dummy_extra,
            ));
        }
        let bogus_cd5_sz = (a5.len() as u32) - bogus_cd5_off;
        // Place the real EOCD first, then ~2,500 fake trailing EOCDs inside
        // the 65 KiB reverse scan window pointing to the bogus 260 KiB CD.
        a5.extend_from_slice(&make_eocd(1, real_cd5_sz, real_cd5_off, b""));
        for i in 0..2500u32 {
            // Vary `cd_size` slightly so each fake EOCD creates a distinct
            // `CdLoc` testing `Zip64ExtraCache` across cache misses!
            let sz = bogus_cd5_sz.saturating_sub(i % 16);
            a5.extend_from_slice(&make_eocd(4, sz, bogus_cd5_off, b""));
        }
        a5.extend_from_slice(b"TAIL");

        let t0 = Instant::now();
        let dec5 = String::from_utf8_lossy(&zip(&a5, 65_536).unwrap()).into_owned();
        let elapsed = t0.elapsed();
        assert!(
            dec5.contains("EVIL_PASS44_NO_EOCD_DOS"),
            "Pass-44 Alert #5: valid entry missed behind fake EOCD storm"
        );
        assert!(
            elapsed.as_millis() < 500,
            "Pass-44 Alert #5: reverse-EOCD scan took too long ({elapsed:?})"
        );
    }

    #[test]
    fn zip_pass45_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let make_local = |name: &[u8], method: u16, comp: u32, payload: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(payload);
            v
        };
        let make_cd_extra = |name: &[u8],
                             method: u16,
                             comp: u32,
                             uncomp: u32,
                             lrel: u32,
                             extra: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&lrel.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_sz.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };
        let stored_block = |bfinal: u8, data: &[u8]| -> Vec<u8> {
            let len = data.len() as u16;
            let nlen = !len;
            let mut b = Vec::with_capacity(5 + data.len());
            b.push(bfinal & 1);
            b.extend_from_slice(&len.to_le_bytes());
            b.extend_from_slice(&nlen.to_le_bytes());
            b.extend_from_slice(data);
            b
        };
        let pack_bits = |bits: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (i, &bit) in bits.iter().enumerate() {
                if bit != 0 {
                    out[i / 8] |= 1u8 << (i % 8);
                }
            }
            out
        };
        // Non-final `BTYPE=01` block emitting 1 literal `'x'` (0x78 -> code
        // 168 = 0b10101000) preceded by 23 empty `BTYPE=01` blocks = 248 bits
        // = exact 31-byte repeating low-density unit (`zero_run` resets every
        // 31 bytes while emitting only 1 output byte per 31 input bytes).
        let unit31 = {
            let mut bits = Vec::with_capacity(248);
            for _ in 0..23 {
                bits.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
            }
            bits.extend_from_slice(&[0, 1, 0]); // BFINAL=0, BTYPE=01
            bits.extend_from_slice(&[1, 0, 1, 0, 1, 0, 0, 0]); // literal 'x'
            bits.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]); // EOB 256
            let bytes = pack_bits(&bits);
            assert_eq!(bytes.len(), 31);
            bytes
        };
        // 480 empty `BTYPE=01` blocks = 4800 bits = 600 byte zero-output run.
        let zero_run_600 = {
            let mut bits = Vec::with_capacity(4800);
            for _ in 0..480 {
                bits.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
            }
            pack_bits(&bits)
        };

        // Pass-45 Alert #1: Output truncation on `ZeroRunYield` rollback so a
        // 34 KiB benign prefix before a 600 B zero run + tail is NOT duplicated
        // into `out` and hitting `max = 65_536` before reaching the tail.
        let mut inner1 = stored_block(0, &vec![b'A'; 34_000]);
        // Emit a non-final BTYPE=01 block before the 600 B zero run so Phase-1
        // `ZeroDeflateCache` does not skip the zero run and Phase-2 `flate2`
        // genuinely hits `ZeroRunYield` after emitting 34 KiB of output.
        inner1.extend_from_slice(&unit31);
        inner1.extend_from_slice(&zero_run_600);
        let mut tail1_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        tail1_enc.write_all(b"EVIL_PASS45_NO_PREFIX_DUP").unwrap();
        inner1.extend_from_slice(&tail1_enc.finish().unwrap());
        let mut a1 = Vec::new();
        let loc1a = a1.len() as u32;
        a1.extend_from_slice(&make_local(b"o", 8, 0, &[]));
        let loc1b = a1.len() as u32;
        a1.extend_from_slice(&make_local(b"i", 8, 0, &[]));
        let base1 = a1.len();
        // 5-byte stored header (`bfinal=1, len=1`) whose 1-byte payload overlaps `inner1[0]`,
        // forcing `inner1` through Pass-1 `peel_deflate_entries` (fast -> ZeroRunYield -> slow).
        a1.extend_from_slice(&[0x01, 0x01, 0x00, 0xfe, 0xff]);
        let inner1_at = a1.len();
        a1.extend_from_slice(&inner1);
        let ex1a = (base1 - (loc1a as usize + 31)) as u16;
        a1[loc1a as usize + 28..loc1a as usize + 30].copy_from_slice(&ex1a.to_le_bytes());
        let ex1b = (inner1_at - (loc1b as usize + 31)) as u16;
        a1[loc1b as usize + 28..loc1b as usize + 30].copy_from_slice(&ex1b.to_le_bytes());
        let cd1_off = a1.len() as u32;
        a1.extend_from_slice(&make_cd_extra(b"o", 8, 6, 1, loc1a, &[]));
        a1.extend_from_slice(&make_cd_extra(b"i", 8, inner1.len() as u32, 0, loc1b, &[]));
        let cd1_sz = (a1.len() as u32) - cd1_off;
        a1.extend_from_slice(&make_eocd(2, cd1_sz, cd1_off, b""));
        let dec1 = String::from_utf8_lossy(&zip(&a1, 65_536).unwrap()).into_owned();
        assert!(
            dec1.contains("EVIL_PASS45_NO_PREFIX_DUP"),
            "Pass-45 Alert #1: ZeroRunYield prefix duplication exhausted 64 KiB cap"
        );

        // Pass-45 Alert #2: High-density prefix + repeating 31-byte `BTYPE=01`
        // low-density unit + 14 outer + 14 inner wrappers + 10 shorter decoys
        // in the same 1 KiB block must NOT starve a `BTYPE=10` dynamic-Huffman
        // target `T` even when `T` has a larger declared `compressed` span.
        let mut t2_enc = DeflateEncoder::new(Vec::new(), Compression::best());
        let mut t2_plain = Vec::new();
        for i in 0..8u8 {
            t2_plain.extend_from_slice(b"hdr=");
            t2_plain.push(b'a' + i);
            t2_plain.extend_from_slice(b";k=");
            t2_plain.push(b'0' + i);
            t2_plain.push(b';');
        }
        t2_plain.extend_from_slice(b"EVIL_PASS45_LOW_DENSITY_RESCUE");
        for i in 0..8u8 {
            t2_plain.extend_from_slice(b";tail=");
            t2_plain.push(b'A' + i);
        }
        t2_enc.write_all(&t2_plain).unwrap();
        let t2_stream = t2_enc.finish().unwrap();
        assert_eq!(
            (t2_stream[0] >> 1) & 3,
            2,
            "target stream must be BTYPE=10 dynamic Huffman to test Stage A header probe"
        );
        let mut low_tail = Vec::new();
        for _ in 0..36 {
            low_tail.extend_from_slice(&unit31); // 1116 B low-density BTYPE=01
        }
        low_tail.push(0x03);
        low_tail.push(0x00); // final empty BTYPE=01 block

        // Build stream2:
        // [14 outer wrappers (each 5B stored hdr + 600B high-density burst)]
        // [10 decoy low-density entries starting in block b with short declared span]
        // [target T starting in block b with inflated declared span]
        // [14 inner wrappers starting in block b]
        // [shared low_tail]
        let mut stream2 = Vec::new();
        let mut outer2_offs = Vec::new();
        let mut inner2_offs = Vec::new();
        let mut decoy2_offs = Vec::new();

        // Build inner region inside block `b`: 10 decoys (each 31B unit31 + ...)
        // + target `T` + 14 inner wrappers wrapping `low_tail`.
        // Ensure target + decoys + inner wrappers all start in the same 1 KiB block.
        let mut tail_region = low_tail.clone();
        // Wrap `low_tail` with 14 inner wrappers (each a 5B stored hdr wrapping
        // the next wrapper, and emitting only 5..70 B before entering `low_tail`).
        for _ in 0..14 {
            let mut next = stored_block(0, b"i");
            for off in &mut inner2_offs {
                *off += next.len();
            }
            inner2_offs.push(0);
            next.extend_from_slice(&tail_region);
            tail_region = next;
        }
        // Prepend target `T` inside a non-final stored block followed by `tail_region`,
        // AND prepend 10 shorter low-density decoys pointing directly into `unit31`
        // slices inside the same block!
        let mut body2 = Vec::new();
        for _ in 0..10 {
            decoy2_offs.push(body2.len());
            body2.extend_from_slice(&unit31);
        }
        let target2_in_body = body2.len();
        body2.extend_from_slice(&t2_stream);
        let inner_base_in_body = body2.len();
        body2.extend_from_slice(&tail_region);
        for off in &mut inner2_offs {
            *off += inner_base_in_body;
        }

        // Now prepend 14 outer wrappers, each starting with a high-density
        // compressed prefix (to test global-density + LZ77 credit masking!)
        // followed by a non-final stored block covering `body2` into `low_tail`.
        let mut wrapped2 = stored_block(0, &body2);
        let mut body_shift = 5usize;
        wrapped2.extend_from_slice(&low_tail);
        for _ in 0..14 {
            let mut hd = stored_block(0, &[b'P'; 64]);
            let hdr_len = hd.len();
            outer2_offs.push(0);
            for off in outer2_offs.iter_mut().rev().skip(1) {
                *off += hdr_len;
            }
            body_shift += hdr_len;
            hd.extend_from_slice(&wrapped2);
            wrapped2 = hd;
        }
        stream2.extend_from_slice(&wrapped2);
        let target2_off = body_shift + target2_in_body;
        for off in &mut decoy2_offs {
            *off += body_shift;
        }
        for off in &mut inner2_offs {
            *off += body_shift;
        }

        let mut a2 = Vec::new();
        let total2 = outer2_offs.len() + decoy2_offs.len() + 1 + inner2_offs.len();
        let mut locs2 = Vec::with_capacity(total2);
        for _ in 0..total2 {
            locs2.push(a2.len() as u32);
            a2.extend_from_slice(&make_local(b"w", 8, 0, &[]));
        }
        let data2_base = a2.len();
        a2.extend_from_slice(&stream2);
        let mut specs2 = Vec::with_capacity(total2);
        for &oo in &outer2_offs {
            specs2.push((data2_base + oo, stream2.len() - oo));
        }
        for &doff in &decoy2_offs {
            // Shorter declared span (93 B) than target `T`'s inflated span (1000 B)!
            specs2.push((data2_base + doff, (stream2.len() - doff).min(93)));
        }
        specs2.push((
            data2_base + target2_off,
            (stream2.len() - target2_off).min(1000),
        ));
        for &io in &inner2_offs {
            specs2.push((data2_base + io, stream2.len() - io));
        }
        let cd2_off = a2.len() as u32;
        for (idx, &(tgt, len)) in specs2.iter().enumerate() {
            let loc = locs2[idx] as usize;
            let extra = (tgt - (loc + 31)) as u16;
            a2[loc + 28..loc + 30].copy_from_slice(&extra.to_le_bytes());
            a2.extend_from_slice(&make_cd_extra(b"w", 8, len as u32, 0, locs2[idx], &[]));
        }
        let cd2_sz = (a2.len() as u32) - cd2_off;
        a2.extend_from_slice(&make_eocd(total2 as u16, cd2_sz, cd2_off, b""));
        let dec2 = String::from_utf8_lossy(&zip(&a2, 65_536).unwrap()).into_owned();
        assert!(
            dec2.contains("EVIL_PASS45_LOW_DENSITY_RESCUE"),
            "Pass-45 Alert #2: 31-byte low-density unit + shorter decoys starved target"
        );

        // Pass-45 Alert #3a: Info-ZIP 6.00 `getZip64Data()` short `0x0001`
        // sub-header (`eb_len = 0`) over-reading 8-byte `local_offset` within
        // `extra_len = 12`.
        let p3a = b"EVIL_PASS45_IZ_SHORT_Z64";
        let mut a3a = Vec::new();
        a3a.extend_from_slice(&make_local(b"d", 0, 5, b"decoy"));
        let loc3a = a3a.len() as u64;
        a3a.extend_from_slice(&make_local(b"t", 0, p3a.len() as u32, p3a));
        let mut extra3a = Vec::new();
        extra3a.extend_from_slice(&0x0001u16.to_le_bytes());
        extra3a.extend_from_slice(&0u16.to_le_bytes()); // eb_len = 0!
        extra3a.extend_from_slice(&loc3a.to_le_bytes()); // over-read within extra_end
        let cd3a_off = a3a.len() as u32;
        a3a.extend_from_slice(&make_cd_extra(
            b"t",
            0,
            p3a.len() as u32,
            p3a.len() as u32,
            u32::MAX,
            &extra3a,
        ));
        let cd3a_sz = (a3a.len() as u32) - cd3a_off;
        a3a.extend_from_slice(&make_eocd(1, cd3a_sz, cd3a_off, b""));
        let dec3a = String::from_utf8_lossy(&zip(&a3a, 65_536).unwrap()).into_owned();
        assert!(
            dec3a.contains("EVIL_PASS45_IZ_SHORT_Z64"),
            "Pass-45 Alert #3a: Info-ZIP short 0x0001 over-read missed"
        );

        // Pass-45 Alert #3b: Info-ZIP 6.00 multi-`0x0001` where 1st `0x0001`
        // sets `ucsize = u64::MAX`, `csize = len`, `offset = u32::MAX`, and
        // 2nd `0x0001` carries only the 8-byte `local_offset` (Info-ZIP clears
        // `ucsize` because `u64::MAX != u32::MAX`, whereas Python keeps it).
        let p3b = b"EVIL_PASS45_IZ_MULTI_Z64";
        let mut a3b = Vec::new();
        a3b.extend_from_slice(&make_local(b"d", 0, 5, b"decoy"));
        let loc3b = a3b.len() as u64;
        a3b.extend_from_slice(&make_local(b"t", 0, p3b.len() as u32, p3b));
        let mut extra3b = Vec::new();
        extra3b.extend_from_slice(&0x0001u16.to_le_bytes());
        extra3b.extend_from_slice(&24u16.to_le_bytes());
        extra3b.extend_from_slice(&u64::MAX.to_le_bytes());
        extra3b.extend_from_slice(&(p3b.len() as u64).to_le_bytes());
        extra3b.extend_from_slice(&(u32::MAX as u64).to_le_bytes());
        extra3b.extend_from_slice(&0x0001u16.to_le_bytes());
        extra3b.extend_from_slice(&8u16.to_le_bytes());
        extra3b.extend_from_slice(&loc3b.to_le_bytes());
        let cd3b_off = a3b.len() as u32;
        a3b.extend_from_slice(&make_cd_extra(
            b"t",
            0,
            u32::MAX,
            u32::MAX,
            u32::MAX,
            &extra3b,
        ));
        let cd3b_sz = (a3b.len() as u32) - cd3b_off;
        a3b.extend_from_slice(&make_eocd(1, cd3b_sz, cd3b_off, b""));
        let dec3b = String::from_utf8_lossy(&zip(&a3b, 65_536).unwrap()).into_owned();
        assert!(
            dec3b.contains("EVIL_PASS45_IZ_MULTI_Z64"),
            "Pass-45 Alert #3b: Info-ZIP u32::MAX-only multi-0x0001 missed"
        );

        // Pass-45 Alert #3c: Info-ZIP 6.00 `eb_len = 12` over-read advancing by
        // `eb_len + 4` to a subsequent `0x0001`.
        let p3c = b"EVIL_PASS45_IZ_OVERREAD_ADV";
        let mut a3c = Vec::new();
        a3c.extend_from_slice(&make_local(b"d", 0, 5, b"decoy"));
        let loc3c = a3c.len() as u64;
        a3c.extend_from_slice(&make_local(b"t", 0, p3c.len() as u32, p3c));
        let mut extra3c = Vec::new();
        extra3c.extend_from_slice(&0x0001u16.to_le_bytes());
        extra3c.extend_from_slice(&12u16.to_le_bytes());
        extra3c.extend_from_slice(&(p3c.len() as u64).to_le_bytes());
        extra3c.extend_from_slice(&(u32::MAX as u64).to_le_bytes()); // upper 4B = 0x0000_0000 -> id=0,len=0 at p+16
        extra3c.extend_from_slice(&0x0001u16.to_le_bytes());
        extra3c.extend_from_slice(&8u16.to_le_bytes());
        extra3c.extend_from_slice(&loc3c.to_le_bytes());
        let cd3c_off = a3c.len() as u32;
        a3c.extend_from_slice(&make_cd_extra(
            b"t",
            0,
            p3c.len() as u32,
            u32::MAX,
            u32::MAX,
            &extra3c,
        ));
        let cd3c_sz = (a3c.len() as u32) - cd3c_off;
        a3c.extend_from_slice(&make_eocd(1, cd3c_sz, cd3c_off, b""));
        let dec3c = String::from_utf8_lossy(&zip(&a3c, 65_536).unwrap()).into_owned();
        assert!(
            dec3c.contains("EVIL_PASS45_IZ_OVERREAD_ADV"),
            "Pass-45 Alert #3c: Info-ZIP over-read advance by eb_len+4 missed"
        );

        // Pass-45 Alert #4: EOCD 74,191 bytes before EOF (`ziplen % 8192 == 463`,
        // maximum Info-ZIP 6.00 `INBUFSIZ`-aligned backward reach).
        let p4 = b"EVIL_PASS45_EOCD_74191";
        let loc4_bytes = make_local(b"f", 0, p4.len() as u32, p4);
        let cd4_bytes = make_cd_extra(b"f", 0, p4.len() as u32, p4.len() as u32, 0, &[]);
        let ziplen = 8192 * 10 + 463; // 82,383
        let eocd4_pos = ziplen - 74_191; // 8,192
        let pad4 = eocd4_pos - loc4_bytes.len() - cd4_bytes.len();
        let cd4_pos = (loc4_bytes.len() + pad4) as u32;
        let eocd4_bytes = make_eocd(1, cd4_bytes.len() as u32, cd4_pos, b"");
        let mut a4 = Vec::with_capacity(ziplen);
        a4.extend_from_slice(&loc4_bytes);
        a4.resize(loc4_bytes.len() + pad4, 0);
        a4.extend_from_slice(&cd4_bytes);
        a4.extend_from_slice(&eocd4_bytes);
        a4.resize(ziplen, b'X');
        assert_eq!(a4.len() - eocd4_pos, 74_191);
        let dec4 = String::from_utf8_lossy(&zip(&a4, 65_536).unwrap()).into_owned();
        assert!(
            dec4.contains("EVIL_PASS45_EOCD_74191"),
            "Pass-45 Alert #4: EOCD at EOF-74191 outside scan window"
        );

        // Pass-45 Alert #5a & #5b: Info-ZIP 6.00 `zip 1.5 -go bug` handler
        // (`cd_offset == 0 && cd_size > 0 && start > 0` -> `cd_start = start, base = 0`),
        // both with a 16-byte non-CD preamble and with a decoy `PK\x01\x02` at offset 0.
        let p5a = b"EVIL_PASS45_IZ_ZERO_CD_OFF";
        let mut a5a = vec![b'Z'; 16];
        let loc5a = a5a.len() as u32;
        a5a.extend_from_slice(&make_local(b"z", 0, p5a.len() as u32, p5a));
        let cd5a_start = a5a.len();
        a5a.extend_from_slice(&make_cd_extra(
            b"z",
            0,
            p5a.len() as u32,
            p5a.len() as u32,
            loc5a,
            &[],
        ));
        let cd5a_sz = (a5a.len() - cd5a_start) as u32;
        a5a.extend_from_slice(&make_eocd(1, cd5a_sz, 0, b""));
        let dec5a = String::from_utf8_lossy(&zip(&a5a, 65_536).unwrap()).into_owned();
        assert!(
            dec5a.contains("EVIL_PASS45_IZ_ZERO_CD_OFF"),
            "Pass-45 Alert #5a: Info-ZIP cd_offset=0 with preamble missed"
        );

        let p5b = b"EVIL_PASS45_IZ_ZERO_CD_DECOY";
        let mut a5b = make_cd_extra(b"d", 0, 0, 0, 0x00FF_FFFF, &[]);
        let loc5b = a5b.len() as u32;
        a5b.extend_from_slice(&make_local(b"z", 0, p5b.len() as u32, p5b));
        let cd5b_start = a5b.len();
        a5b.extend_from_slice(&make_cd_extra(
            b"z",
            0,
            p5b.len() as u32,
            p5b.len() as u32,
            loc5b,
            &[],
        ));
        let cd5b_sz = (a5b.len() - cd5b_start) as u32;
        a5b.extend_from_slice(&make_eocd(1, cd5b_sz, 0, b""));
        let dec5b = String::from_utf8_lossy(&zip(&a5b, 65_536).unwrap()).into_owned();
        assert!(
            dec5b.contains("EVIL_PASS45_IZ_ZERO_CD_DECOY"),
            "Pass-45 Alert #5b: Info-ZIP cd_offset=0 shadowed by decoy PK0102 at offset 0"
        );
    }

    #[test]
    fn zip_pass46_regressions() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let make_local = |name: &[u8], method: u16, comp: u32, uncomp: u32, payload: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(payload);
            v
        };
        let make_cd = |name: &[u8], method: u16, comp: u32, uncomp: u32, lrel: u32| {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&lrel.to_le_bytes());
            v.extend_from_slice(name);
            v
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_sz.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };
        let deflate_bytes = |plain: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = DeflateEncoder::new(Vec::new(), level);
            enc.write_all(plain).unwrap();
            enc.finish().unwrap()
        };
        let make_simple_zip = |name: &[u8], method: u16, plain: &[u8], comment: &[u8]| {
            let payload = if method == 8 {
                deflate_bytes(plain, Compression::default())
            } else {
                plain.to_vec()
            };
            let mut v = make_local(
                name,
                method,
                payload.len() as u32,
                plain.len() as u32,
                &payload,
            );
            let cd_off = v.len() as u32;
            v.extend_from_slice(&make_cd(
                name,
                method,
                payload.len() as u32,
                plain.len() as u32,
                0,
            ));
            let cd_sz = (v.len() as u32) - cd_off;
            v.extend_from_slice(&make_eocd(1, cd_sz, cd_off, comment));
            v
        };
        let rle_bomb_128k = deflate_bytes(&vec![b'Z'; 131_072], Compression::best());
        let bomb_zip = make_simple_zip(b"bomb.txt", 8, &vec![b'Z'; 131_072], b"");

        // Pass-46 Alert #1: Large `BTYPE=10` dynamic-Huffman target (> 96 B
        // header) inside a single 1 KiB block alongside low-density siblings
        // that saturate `block_zero_yield` (`>= 1024`) and Stage B `rescue_cap`.
        // Neither `eff_cap` tightening, Stage A's header probe, nor Stage B's
        // `BudgetYield` path may drop or poison the target.
        let pack_bits = |bits: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (i, &bit) in bits.iter().enumerate() {
                if bit != 0 {
                    out[i / 8] |= 1u8 << (i % 8);
                }
            }
            out
        };
        let push_lsb = |bits: &mut Vec<u8>, val: u32, n: usize| {
            for i in 0..n {
                bits.push(((val >> i) & 1) as u8);
            }
        };
        let push_msb = |bits: &mut Vec<u8>, val: u32, n: usize| {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) as u8);
            }
        };
        // Exact RFC-1951 `BTYPE=10` dynamic-Huffman block with a 167-byte
        // header (exceeding both the old 32 B `eff_cap` and 96 B Stage A probe)
        // and ~200 B total length (fitting wholly inside a single 1 KiB block).
        let dyn_stream = {
            let mut bits = Vec::new();
            bits.push(1); // BFINAL=1
            bits.extend_from_slice(&[0, 1]); // BTYPE=10 (dynamic Huffman)
            push_lsb(&mut bits, 29, 5); // HLIT = 29 (286 lit/len codes)
            push_lsb(&mut bits, 29, 5); // HDIST = 29 (30 dist codes)
            push_lsb(&mut bits, 15, 4); // HCLEN = 15 (19 code-length codes)
            // Code-length alphabet: symbols 0..=15 get length 4 (Kraft sum = 16/16 = 1),
            // symbols 16, 17, 18 get length 0. RFC-1951 order:
            let cl_order = [
                16usize, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
            ];
            for &sym in &cl_order {
                let len = if sym < 16 { 4u32 } else { 0u32 };
                push_lsb(&mut bits, len, 3);
            }
            // Lit/len code lengths (286 symbols): 36*len7 + 126*len8 + 108*len9 + 16*len10
            // => Kraft sum = (36*8 + 126*4 + 108*2 + 16) / 1024 = 1024 / 1024 = 1.
            let mut lit_lens = [0u8; 286];
            for (i, l) in lit_lens.iter_mut().enumerate() {
                *l = if i < 36 {
                    7
                } else if i < 36 + 126 {
                    8
                } else if i < 36 + 126 + 108 {
                    9
                } else {
                    10
                };
            }
            // Canonical Huffman codes for lit/len (RFC 1951 §3.2.2).
            let mut bl_count = [0u32; 16];
            for &l in &lit_lens {
                bl_count[l as usize] += 1;
            }
            let mut next_code = [0u32; 16];
            let mut code = 0u32;
            for b in 1..16 {
                code = (code + bl_count[b - 1]) << 1;
                next_code[b] = code;
            }
            let mut lit_codes = [0u32; 286];
            for (sym, &l) in lit_lens.iter().enumerate() {
                lit_codes[sym] = next_code[l as usize];
                next_code[l as usize] += 1;
            }
            // Emit 286 lit/len lengths (each encoded as 4-bit canonical code `l`).
            for &l in &lit_lens {
                push_msb(&mut bits, l as u32, 4);
            }
            // Emit 30 dist lengths: 2*len4 + 28*len5 => Kraft sum = 2/16 + 28/32 = 1.
            for i in 0..30usize {
                push_msb(&mut bits, if i < 2 { 4 } else { 5 }, 4);
            }
            // Emit payload literals + EOB (256).
            for &b in b"MARKER_PASS46_DYN_HUFFMAN_OK" {
                push_msb(
                    &mut bits,
                    lit_codes[b as usize],
                    lit_lens[b as usize] as usize,
                );
            }
            push_msb(&mut bits, lit_codes[256], lit_lens[256] as usize);
            pack_bits(&bits)
        };
        assert_eq!(
            (dyn_stream[0] >> 1) & 3,
            2,
            "target must be BTYPE=10 dynamic Huffman"
        );
        // Verify dynamic header genuinely requires > 96 B before first output,
        // and total stream fits wholly within a single 1 KiB block.
        assert!(
            dyn_stream.len() < 512,
            "dyn_stream should fit inside 1 KiB block"
        );
        {
            let mut probe_dec = flate2::Decompress::new(false);
            let mut tmp = [0u8; 64];
            let _ =
                probe_dec.decompress(&dyn_stream[..96], &mut tmp, flate2::FlushDecompress::None);
            assert_eq!(
                probe_dec.total_out(),
                0,
                "target dynamic-Huffman header should exceed 96 B to exercise Stage A 480 B probe"
            );
            let mut full_dec = flate2::Decompress::new(false);
            let mut full_out = vec![0u8; 64];
            let st = full_dec
                .decompress(&dyn_stream, &mut full_out, flate2::FlushDecompress::Finish)
                .expect("synthetic BTYPE=10 stream must be valid RFC-1951 deflate");
            assert_eq!(st, flate2::Status::StreamEnd);
            assert_eq!(
                &full_out[..full_dec.total_out() as usize],
                b"MARKER_PASS46_DYN_HUFFMAN_OK"
            );
        }
        // Build repeating 31-byte low-density unit (`unit31`) that trips
        // `DEFLATE_ZERO_YIELD_TIGHTEN` and pushes siblings into Stage A/B.
        let unit31 = {
            let mut bits = Vec::with_capacity(248);
            for _ in 0..23 {
                bits.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
            }
            bits.extend_from_slice(&[0, 1, 0]);
            bits.extend_from_slice(&[1, 0, 1, 0, 1, 0, 0, 0]);
            bits.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
            pack_bits(&bits)
        };
        let mut a1 = Vec::new();
        let mut locs1: Vec<(u32, usize, usize)> = Vec::new();
        // Reserve 40 local headers pointing into a shared block starting at a
        // 1 KiB boundary so all entries share the exact same 1 KiB block.
        let num_entries1 = 36usize;
        for i in 0..num_entries1 {
            let loc = a1.len() as u32;
            let name = format!("e{i:02}");
            a1.extend_from_slice(&make_local(name.as_bytes(), 8, 0, 0, &[]));
            locs1.push((loc, 0, 0));
        }
        // Pad to next 1024-byte boundary so all starts lie in the same block `b`.
        let rem1 = a1.len() % 1024;
        if rem1 != 0 {
            a1.resize(a1.len() + (1024 - rem1), 0);
        }
        let block1_start = a1.len();
        // Entry 0: 6-byte stored outer wrapper (`len=1`) so Pass 0 takes it and
        // sends entries 1..num_entries1 to Pass 1 `peel_deflate_entries`.
        let outer1_at = a1.len();
        a1.extend_from_slice(&[0x01, 0x01, 0x00, 0xfe, 0xff]);
        // Overlapping low-density siblings starting at consecutive bytes.
        let mut low_starts = Vec::new();
        for _ in 0..16 {
            low_starts.push(a1.len());
            a1.extend_from_slice(&[0x00, 0x01, 0x00, 0xfe, 0xff]);
        }
        // Place the dynamic-Huffman target wholly inside `block1_start..block1_start+1024`
        // if possible (or starting inside the tightened block).
        let dyn_at = a1.len();
        a1.extend_from_slice(&dyn_stream);
        let dyn_end = a1.len();
        // Append low-density tail for the siblings so they consume >= 320 B each.
        let tail_start = a1.len();
        for _ in 0..20 {
            a1.extend_from_slice(&unit31);
        }
        let tail_end = a1.len();
        // Wire entry 0 (outer), entries 1..=16 (low-density decoys), entry 17 (target),
        // entries 18..num_entries1 (extra low-density siblings sharing the block).
        let mut cd1 = Vec::new();
        for (i, &(loc, _, _)) in locs1.iter().enumerate() {
            let (d_at, d_len) = if i == 0 {
                (outer1_at, 6usize)
            } else if i <= 16 {
                (low_starts[i - 1], tail_end - low_starts[i - 1])
            } else if i == 17 {
                (dyn_at, dyn_end - dyn_at)
            } else {
                let s = block1_start + 5 + (i - 18) * 2;
                (s, tail_start.saturating_sub(s).max(600))
            };
            let name = format!("e{i:02}");
            let extra_len = (d_at - (loc as usize + 30 + name.len())) as u16;
            a1[loc as usize + 28..loc as usize + 30].copy_from_slice(&extra_len.to_le_bytes());
            cd1.extend_from_slice(&make_cd(name.as_bytes(), 8, d_len as u32, 0, loc));
        }
        let cd1_off = a1.len() as u32;
        a1.extend_from_slice(&cd1);
        let cd1_sz = (a1.len() as u32) - cd1_off;
        a1.extend_from_slice(&make_eocd(num_entries1 as u16, cd1_sz, cd1_off, b""));
        let dec1 = String::from_utf8_lossy(&zip(&a1, 65_536).unwrap()).into_owned();
        assert!(
            dec1.contains("MARKER_PASS46_DYN_HUFFMAN_OK"),
            "Pass-46 Alert #1: dynamic-Huffman target (> 96 B header) dropped under sibling zero-yield tightening"
        );

        // Pass-46 Alert #2a: 3-way concatenated ZIP `[real][mid][decoy_128k_bomb]`.
        let mut a2a = make_simple_zip(b"left.txt", 8, b"MARKER_PASS46_CONCAT_LEFT", b"");
        a2a.extend_from_slice(&make_simple_zip(
            b"mid.txt",
            8,
            b"MARKER_PASS46_CONCAT_MID",
            b"",
        ));
        a2a.extend_from_slice(&bomb_zip);
        let dec2a = String::from_utf8_lossy(&zip(&a2a, 65_536).unwrap()).into_owned();
        assert!(
            dec2a.contains("MARKER_PASS46_CONCAT_LEFT"),
            "Pass-46 Alert #2a: leftmost concatenated ZIP missed behind rightmost exact-EOF RLE bomb"
        );

        // Pass-46 Alert #2b: Comment-embedded ZIP (`real`'s EOCD comment holds `bomb_zip`).
        let a2b = make_simple_zip(b"real.txt", 8, b"MARKER_PASS46_COMMENT_ZIP", &bomb_zip);
        let dec2b = String::from_utf8_lossy(&zip(&a2b, 65_536).unwrap()).into_owned();
        assert!(
            dec2b.contains("MARKER_PASS46_COMMENT_ZIP"),
            "Pass-46 Alert #2b: outer ZIP missed when comment embeds exact-EOF RLE bomb ZIP"
        );

        // Pass-46 Alert #2c: Truncated-comment leftmost ZIP followed by exact-EOF RLE bomb.
        let mut a2c = make_simple_zip(b"trunc.txt", 8, b"MARKER_PASS46_TRUNC_CONCAT", b"");
        let eocd2c_clen_at = a2c.len() - 2;
        a2c[eocd2c_clen_at..eocd2c_clen_at + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        a2c.extend_from_slice(&bomb_zip);
        let dec2c = String::from_utf8_lossy(&zip(&a2c, 65_536).unwrap()).into_owned();
        assert!(
            dec2c.contains("MARKER_PASS46_TRUNC_CONCAT"),
            "Pass-46 Alert #2c: truncated-comment leftmost ZIP missed behind exact-EOF RLE bomb"
        );

        // Pass-46 Alert #3a/b/c: ZIP64 vs 32-bit CD polyglots (u16 `0xFFFF`
        // sentinel, unconditional Python override, and reverse direction).
        let build_z64_polyglot = |e32_entries: u16, z64_payload: &[u8], cd32_payload: &[u8]| {
            let mut v = Vec::new();
            let loc_z64 = v.len() as u32;
            let comp_z64 = deflate_bytes(z64_payload, Compression::default());
            v.extend_from_slice(&make_local(
                b"z64.txt",
                8,
                comp_z64.len() as u32,
                z64_payload.len() as u32,
                &comp_z64,
            ));
            let loc_32 = v.len() as u32;
            let comp_32 = deflate_bytes(cd32_payload, Compression::default());
            v.extend_from_slice(&make_local(
                b"c32.txt",
                8,
                comp_32.len() as u32,
                cd32_payload.len() as u32,
                &comp_32,
            ));
            let cd32_off = v.len() as u32;
            v.extend_from_slice(&make_cd(
                b"c32.txt",
                8,
                comp_32.len() as u32,
                cd32_payload.len() as u32,
                loc_32,
            ));
            let cd32_sz = (v.len() as u32) - cd32_off;

            let cd64_off = v.len() as u64;
            v.extend_from_slice(&make_cd(
                b"z64.txt",
                8,
                comp_z64.len() as u32,
                z64_payload.len() as u32,
                loc_z64,
            ));
            let cd64_sz = (v.len() as u64) - cd64_off;

            let z64_at = v.len() as u64;
            v.extend_from_slice(b"PK\x06\x06");
            v.extend_from_slice(&44u64.to_le_bytes());
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&1u64.to_le_bytes());
            v.extend_from_slice(&1u64.to_le_bytes());
            v.extend_from_slice(&cd64_sz.to_le_bytes());
            v.extend_from_slice(&cd64_off.to_le_bytes());

            v.extend_from_slice(b"PK\x06\x07");
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&z64_at.to_le_bytes());
            v.extend_from_slice(&1u32.to_le_bytes());

            v.extend_from_slice(&make_eocd(e32_entries, cd32_sz, cd32_off, b""));
            v
        };
        let big_decoy = vec![b'B'; 131_072];
        let a3a = build_z64_polyglot(0xFFFF, b"MARKER_PASS46_Z64_U16_SENTINEL", &big_decoy);
        let dec3a = String::from_utf8_lossy(&zip(&a3a, 65_536).unwrap()).into_owned();
        assert!(
            dec3a.contains("MARKER_PASS46_Z64_U16_SENTINEL"),
            "Pass-46 Alert #3a: ZIP64 payload starved by 32-bit decoy when e32_total == 0xFFFF"
        );
        let a3b = build_z64_polyglot(1, b"MARKER_PASS46_Z64_UNCOND_PY", &big_decoy);
        let dec3b = String::from_utf8_lossy(&zip(&a3b, 65_536).unwrap()).into_owned();
        assert!(
            dec3b.contains("MARKER_PASS46_Z64_UNCOND_PY"),
            "Pass-46 Alert #3b: unconditional ZIP64 payload starved by 32-bit decoy"
        );
        let a3c = build_z64_polyglot(1, &big_decoy, b"MARKER_PASS46_CD32_REVERSE");
        let dec3c = String::from_utf8_lossy(&zip(&a3c, 65_536).unwrap()).into_owned();
        assert!(
            dec3c.contains("MARKER_PASS46_CD32_REVERSE"),
            "Pass-46 Alert #3c: 32-bit CD payload starved by decoy ZIP64 RLE bomb"
        );

        // Pass-46 Alert #4: Negative `base = start - cd_offset < 0` with a
        // comment-embedded decoy CD at `cd_offset > eocd_at` carrying a 128 KiB
        // RLE bomb. Python `zipfile` extracts the pre-EOCD CD via negative `concat`.
        let p4 = b"MARKER_PASS46_NEG_BASE_OK";
        let comp4 = deflate_bytes(p4, Compression::default());
        let mut a4 = Vec::new();
        let loc4_real = a4.len() as u32;
        a4.extend_from_slice(&make_local(
            b"real.txt",
            8,
            comp4.len() as u32,
            p4.len() as u32,
            &comp4,
        ));
        let loc4_bomb = a4.len() as u32;
        a4.extend_from_slice(&make_local(
            b"bomb.txt",
            8,
            rle_bomb_128k.len() as u32,
            131_072,
            &rle_bomb_128k,
        ));
        let real_cd4_start = a4.len();
        let fake_cd4_rel_shift = 200usize;
        let fake_cd4_off = real_cd4_start + fake_cd4_rel_shift;
        // Real CD entry uses shifted `local_rel` so `base + local_rel == loc4_real`
        // where `base = real_cd4_start - fake_cd4_off = -200`.
        let real_cd4 = make_cd(
            b"real.txt",
            8,
            comp4.len() as u32,
            p4.len() as u32,
            loc4_real + fake_cd4_rel_shift as u32,
        );
        a4.extend_from_slice(&real_cd4);
        let eocd4_at = a4.len();
        let decoy_cd4 = make_cd(
            b"bomb.txt",
            8,
            rle_bomb_128k.len() as u32,
            131_072,
            loc4_bomb,
        );
        let pad_to_decoy = fake_cd4_off - (eocd4_at + 22);
        let mut comment4 = vec![b'C'; pad_to_decoy];
        comment4.extend_from_slice(&decoy_cd4);
        a4.extend_from_slice(&make_eocd(
            1,
            real_cd4.len() as u32,
            fake_cd4_off as u32,
            &comment4,
        ));
        assert_eq!(&a4[fake_cd4_off..fake_cd4_off + 4], b"PK\x01\x02");
        let dec4 = String::from_utf8_lossy(&zip(&a4, 65_536).unwrap()).into_owned();
        assert!(
            dec4.contains("MARKER_PASS46_NEG_BASE_OK"),
            "Pass-46 Alert #4: negative-base pre-EOCD CD starved by comment-embedded decoy CD"
        );

        // Pass-46 Alert #5: Extended-sector SFX ZIP64 (`span = 5000 > 4096`)
        // with decoy `PK\x06\x06` markers embedded inside the extensible sector.
        let p5 = b"MARKER_PASS46_Z64_SPAN_5000";
        let comp5 = deflate_bytes(p5, Compression::default());
        let mut inner5 = Vec::new();
        inner5.extend_from_slice(&make_local(
            b"ext.txt",
            8,
            comp5.len() as u32,
            p5.len() as u32,
            &comp5,
        ));
        let cd5_off = inner5.len() as u64;
        inner5.extend_from_slice(&make_cd(
            b"ext.txt",
            8,
            comp5.len() as u32,
            p5.len() as u32,
            0,
        ));
        let cd5_sz = (inner5.len() as u64) - cd5_off;
        let z64_rel5 = inner5.len() as u64;
        let ext_len = 5000usize - 56;
        inner5.extend_from_slice(b"PK\x06\x06");
        inner5.extend_from_slice(&((44 + ext_len) as u64).to_le_bytes());
        inner5.extend_from_slice(&45u16.to_le_bytes());
        inner5.extend_from_slice(&45u16.to_le_bytes());
        inner5.extend_from_slice(&0u32.to_le_bytes());
        inner5.extend_from_slice(&0u32.to_le_bytes());
        inner5.extend_from_slice(&1u64.to_le_bytes());
        inner5.extend_from_slice(&1u64.to_le_bytes());
        inner5.extend_from_slice(&cd5_sz.to_le_bytes());
        inner5.extend_from_slice(&cd5_off.to_le_bytes());
        let ext_start = inner5.len();
        inner5.resize(ext_start + ext_len, 0xAB);
        // Embed two decoy `PK\x06\x06` markers inside the extensible sector that
        // also target `loc_at` (`cand + 12 + rec_sz == loc_at`).
        let loc_rel5 = inner5.len();
        for decoy_off in [ext_start + 100, ext_start + 2000] {
            let d_rec_sz = (loc_rel5 - decoy_off - 12) as u64;
            inner5[decoy_off..decoy_off + 4].copy_from_slice(b"PK\x06\x06");
            inner5[decoy_off + 4..decoy_off + 12].copy_from_slice(&d_rec_sz.to_le_bytes());
        }
        inner5.extend_from_slice(b"PK\x06\x07");
        inner5.extend_from_slice(&0u32.to_le_bytes());
        inner5.extend_from_slice(&z64_rel5.to_le_bytes());
        inner5.extend_from_slice(&1u32.to_le_bytes());
        inner5.extend_from_slice(&make_eocd(0xFFFF, u32::MAX, u32::MAX, b""));
        let mut a5 = vec![b'P'; 256];
        a5.extend_from_slice(&inner5);
        let dec5 = String::from_utf8_lossy(&zip(&a5, 65_536).unwrap()).into_owned();
        assert!(
            dec5.contains("MARKER_PASS46_Z64_SPAN_5000"),
            "Pass-46 Alert #5: SFX ZIP64 with 5000 B extensible sector missed"
        );

        // Pass-46 Alert #6a: SFX ZIP followed by 80 KiB trailing data (> 74,192 B window).
        let mut a6a = vec![b'S'; 256];
        a6a.extend_from_slice(&make_simple_zip(
            b"sfx.txt",
            8,
            b"MARKER_PASS46_SFX_TRAIL_80K",
            b"",
        ));
        a6a.resize(a6a.len() + 81_920, b'T');
        let dec6a = String::from_utf8_lossy(&zip(&a6a, 65_536).unwrap()).into_owned();
        assert!(
            dec6a.contains("MARKER_PASS46_SFX_TRAIL_80K"),
            "Pass-46 Alert #6a: SFX ZIP with 80 KiB trailing data missed"
        );

        // Pass-46 Alert #6b: EOCD-less SFX archive with a bogus decoy `PK\x03\x04`
        // inside the SFX preamble before the real DEFLATE local header.
        let p6b = b"MARKER_PASS46_SFX_NO_EOCD";
        let comp6b = deflate_bytes(p6b, Compression::default());
        let mut a6b = vec![b'X'; 64];
        // Bogus decoy `PK\x03\x04` (method 8, invalid deflate bytes `0xFF, 0xFF`).
        a6b.extend_from_slice(&make_local(b"bad", 8, 2, 10, &[0xFF, 0xFF]));
        a6b.extend_from_slice(&[b'Y'; 32]);
        a6b.extend_from_slice(&make_local(
            b"ok.txt",
            8,
            comp6b.len() as u32,
            p6b.len() as u32,
            &comp6b,
        ));
        let dec6b = String::from_utf8_lossy(&zip(&a6b, 65_536).unwrap()).into_owned();
        assert!(
            dec6b.contains("MARKER_PASS46_SFX_NO_EOCD"),
            "Pass-46 Alert #6b: EOCD-less SFX archive with decoy local header missed"
        );
    }

    #[test]
    fn zip_pass47_regressions() {
        use flate2::Compression;
        use std::io::Write;

        let deflate_bytes = |data: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), level);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let make_local_ex = |name: &[u8],
                             flags: u16,
                             method: u16,
                             comp_sz: u32,
                             uncomp_sz: u32,
                             extra: &[u8],
                             data: &[u8]|
         -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&comp_sz.to_le_bytes());
            b.extend_from_slice(&uncomp_sz.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(extra);
            b.extend_from_slice(data);
            b
        };
        let make_local = |name: &[u8], method: u16, comp_sz: u32, uncomp_sz: u32, data: &[u8]| {
            make_local_ex(name, 0, method, comp_sz, uncomp_sz, b"", data)
        };
        let make_cd = |name: &[u8], method: u16, comp_sz: u32, uncomp_sz: u32, local_off: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x01\x02");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&comp_sz.to_le_bytes());
            b.extend_from_slice(&uncomp_sz.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&local_off.to_le_bytes());
            b.extend_from_slice(name);
            b
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| {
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
        let make_simple_zip = |name: &[u8], method: u16, payload: &[u8]| -> Vec<u8> {
            let comp = if method == 8 {
                deflate_bytes(payload, Compression::default())
            } else {
                payload.to_vec()
            };
            let mut v = make_local(name, method, comp.len() as u32, payload.len() as u32, &comp);
            let cd_off = v.len() as u32;
            v.extend_from_slice(&make_cd(
                name,
                method,
                comp.len() as u32,
                payload.len() as u32,
                0,
            ));
            let cd_sz = (v.len() as u32) - cd_off;
            v.extend_from_slice(&make_eocd(1, cd_sz, cd_off, b""));
            v
        };

        // Pass-47 #6: `try_skip_empty_dynamic_block` must reject illegal HLIT > 29 (num_litlen > 286).
        // Bits LSB-first: BFINAL=0 (1b), BTYPE=2 (10b), HLIT=30 (11110b), HDIST=0 (00000b), HCLEN=0 (0000b).
        let bad_hlit = [0b1111_0100u8, 0b0000_0001u8, 0, 0, 0, 0, 0, 0];
        let mut bad_reader = BitReader::new(&bad_hlit, 0, 3);
        assert!(
            try_skip_empty_dynamic_block(&mut bad_reader).is_none(),
            "Pass-47 #6: illegal HLIT=30 dynamic block must be rejected"
        );

        // Pass-47 #7a: Outer ZIP containing 4 nested Stored `.zip` layers + `real.txt`
        // followed by >74 KiB trailing bytes must still locate and promote Outer's CD.
        let mut nested = make_simple_zip(b"l4.txt", 0, b"innermost_decoy");
        for layer in [b"l3.zip", b"l2.zip", b"l1.zip"] {
            nested = make_simple_zip(layer, 0, &nested);
        }
        let real_p = b"MARKER_PASS47_NESTED4_OUTER";
        let real_c = deflate_bytes(real_p, Compression::default());
        let mut outer = Vec::new();
        let off_in = outer.len() as u32;
        outer.extend_from_slice(&make_local(
            b"in.zip",
            0,
            nested.len() as u32,
            nested.len() as u32,
            &nested,
        ));
        let off_real = outer.len() as u32;
        outer.extend_from_slice(&make_local(
            b"real.txt",
            8,
            real_c.len() as u32,
            real_p.len() as u32,
            &real_c,
        ));
        let cd_off = outer.len() as u32;
        outer.extend_from_slice(&make_cd(
            b"in.zip",
            0,
            nested.len() as u32,
            nested.len() as u32,
            off_in,
        ));
        outer.extend_from_slice(&make_cd(
            b"real.txt",
            8,
            real_c.len() as u32,
            real_p.len() as u32,
            off_real,
        ));
        let cd_sz = (outer.len() as u32) - cd_off;
        outer.extend_from_slice(&make_eocd(2, cd_sz, cd_off, b""));
        outer.resize(outer.len() + 81_920, b'T');
        let dec7a = String::from_utf8_lossy(&zip(&outer, 65_536).unwrap()).into_owned();
        assert!(
            dec7a.contains("MARKER_PASS47_NESTED4_OUTER"),
            "Pass-47 #7a: outer ZIP enclosing 4 nested Stored ZIPs + 80 KiB trailing data missed"
        );

        // Pass-47 #7b: Exact-EOF decoy EOCD pointing to a complete-but-unresolvable CD
        // inside the real archive's comment must not mask the real resolvable exact-EOF EOCD.
        let p7b = b"MARKER_PASS47_RES_EXACT_EOCD";
        let c7b = deflate_bytes(p7b, Compression::default());
        let mut a7b = make_local(b"ok.txt", 8, c7b.len() as u32, p7b.len() as u32, &c7b);
        let real_cd_off = a7b.len() as u32;
        a7b.extend_from_slice(&make_cd(
            b"ok.txt",
            8,
            c7b.len() as u32,
            p7b.len() as u32,
            0,
        ));
        let real_cd_sz = (a7b.len() as u32) - real_cd_off;
        let fake_cd = make_cd(b"ghost.txt", 0, 10, 10, 999_999);
        let comment_start = a7b.len() + 22;
        let fake_cd_off = comment_start as u32;
        let mut comment = fake_cd.clone();
        comment.extend_from_slice(&make_eocd(1, fake_cd.len() as u32, fake_cd_off, b""));
        a7b.extend_from_slice(&make_eocd(1, real_cd_sz, real_cd_off, &comment));
        let dec7b = String::from_utf8_lossy(&zip(&a7b, 65_536).unwrap()).into_owned();
        assert!(
            dec7b.contains("MARKER_PASS47_RES_EXACT_EOCD"),
            "Pass-47 #7b: unresolvable exact-EOF comment EOCD masked real exact-EOF EOCD"
        );

        // Pass-47 #8: CD with 6 unresolvable decoy prefix records before record #6
        // pointing to a real local header must still be recognized as resolvable.
        let p8 = b"MARKER_PASS47_AFTER_6_DECOYS";
        let c8 = deflate_bytes(p8, Compression::default());
        let mut a8 = make_local(b"real.txt", 8, c8.len() as u32, p8.len() as u32, &c8);
        let cd8_off = a8.len() as u32;
        for _ in 0..6 {
            a8.extend_from_slice(&make_cd(b"dead.txt", 0, 4, 4, 888_888));
        }
        a8.extend_from_slice(&make_cd(
            b"real.txt",
            8,
            c8.len() as u32,
            p8.len() as u32,
            0,
        ));
        let cd8_sz = (a8.len() as u32) - cd8_off;
        a8.extend_from_slice(&make_eocd(7, cd8_sz, cd8_off, b""));
        // Append trailing unresolvable EOCD so reverse scan needs `resolvable_trailing_locs`.
        let dead_cd_off = a8.len() as u32;
        let dead_cd = make_cd(b"x.txt", 0, 4, 4, 777_777);
        a8.extend_from_slice(&dead_cd);
        a8.extend_from_slice(&make_eocd(1, dead_cd.len() as u32, dead_cd_off, b""));
        a8.extend_from_slice(b"TRAIL");
        let dec8 = String::from_utf8_lossy(&zip(&a8, 65_536).unwrap()).into_owned();
        assert!(
            dec8.contains("MARKER_PASS47_AFTER_6_DECOYS"),
            "Pass-47 #8: CD with >4 unresolvable prefix records missed"
        );

        // Pass-47 #10: Tier-3 SFX ZIP64 extended sector with 3 resolvable decoy
        // `PK\x06\x06` markers pointing to embedded decoy local headers must still
        // locate the real SFX ZIP64 EOCD at `first_local_pos + z64_rel`.
        let p10 = b"MARKER_PASS47_Z64_T3_DECOYS";
        let c10 = deflate_bytes(p10, Compression::default());
        let mut inner10 = make_local(b"real.txt", 8, c10.len() as u32, p10.len() as u32, &c10);
        let cd10_off = inner10.len() as u64;
        inner10.extend_from_slice(&make_cd(
            b"real.txt",
            8,
            c10.len() as u32,
            p10.len() as u32,
            0,
        ));
        let cd10_sz = (inner10.len() as u64) - cd10_off;
        let z64_rel10 = inner10.len() as u64;
        let ext_len10 = 6000usize;
        inner10.extend_from_slice(b"PK\x06\x06");
        inner10.extend_from_slice(&((44 + ext_len10) as u64).to_le_bytes());
        inner10.extend_from_slice(&45u16.to_le_bytes());
        inner10.extend_from_slice(&45u16.to_le_bytes());
        inner10.extend_from_slice(&0u32.to_le_bytes());
        inner10.extend_from_slice(&0u32.to_le_bytes());
        inner10.extend_from_slice(&1u64.to_le_bytes());
        inner10.extend_from_slice(&1u64.to_le_bytes());
        inner10.extend_from_slice(&cd10_sz.to_le_bytes());
        inner10.extend_from_slice(&cd10_off.to_le_bytes());
        let ext_start10 = inner10.len();
        inner10.resize(ext_start10 + ext_len10, 0xCC);
        let loc_rel10 = inner10.len();
        let preamble10 = 300usize;
        // Place 3 resolvable decoy `PK\x06\x06` markers inside the extensible sector,
        // each pointing to its own valid decoy CD + decoy local header inside the sector.
        for idx in 0..3 {
            let d_off = ext_start10 + 100 + idx * 1500;
            let d_loc = make_local(b"d.txt", 0, 4, 4, b"AAAA");
            let d_loc_abs = (preamble10 + d_off + 80) as u32;
            let d_cd = make_cd(b"d.txt", 0, 4, 4, d_loc_abs);
            let d_cd_abs = (preamble10 + d_off + 80 + d_loc.len()) as u64;
            let d_rec_sz = (loc_rel10 - d_off - 12) as u64;
            inner10[d_off..d_off + 4].copy_from_slice(b"PK\x06\x06");
            inner10[d_off + 4..d_off + 12].copy_from_slice(&d_rec_sz.to_le_bytes());
            inner10[d_off + 40..d_off + 48].copy_from_slice(&(d_cd.len() as u64).to_le_bytes());
            inner10[d_off + 48..d_off + 56].copy_from_slice(&d_cd_abs.to_le_bytes());
            inner10[d_off + 80..d_off + 80 + d_loc.len()].copy_from_slice(&d_loc);
            inner10[d_off + 80 + d_loc.len()..d_off + 80 + d_loc.len() + d_cd.len()]
                .copy_from_slice(&d_cd);
        }
        inner10.extend_from_slice(b"PK\x06\x07");
        inner10.extend_from_slice(&0u32.to_le_bytes());
        inner10.extend_from_slice(&z64_rel10.to_le_bytes());
        inner10.extend_from_slice(&1u32.to_le_bytes());
        inner10.extend_from_slice(&make_eocd(0xFFFF, u32::MAX, u32::MAX, b""));
        let mut a10 = vec![b'P'; preamble10];
        a10.extend_from_slice(&inner10);
        let dec10 = String::from_utf8_lossy(&zip(&a10, 65_536).unwrap()).into_owned();
        assert!(
            dec10.contains("MARKER_PASS47_Z64_T3_DECOYS"),
            "Pass-47 #10: Tier-3 SFX ZIP64 evicted by 3 resolvable decoys"
        );

        // Pass-47 #12: Positive-base SFX archive where `go_cand` at `cd_offset`
        // holds a complete resolvable 128 KiB RLE bomb while `sfx_cand` holds the
        // real payload must give both Pass-0 primary quota.
        let bomb12 = deflate_bytes(&vec![b'Z'; 131_072], Compression::default());
        let p12 = b"MARKER_PASS47_SFX_COMPANION";
        let c12 = deflate_bytes(p12, Compression::default());
        let mut inner12 = make_local(b"real.txt", 8, c12.len() as u32, p12.len() as u32, &c12);
        let cd12_off = inner12.len() as u32;
        inner12.extend_from_slice(&make_cd(
            b"real.txt",
            8,
            c12.len() as u32,
            p12.len() as u32,
            0,
        ));
        let cd12_sz = (inner12.len() as u32) - cd12_off;
        inner12.extend_from_slice(&make_eocd(1, cd12_sz, cd12_off, b""));
        let mut preamble12 = Vec::new();
        let bomb_loc_at = preamble12.len() as u32;
        preamble12.extend_from_slice(&make_local(
            b"bomb.txt",
            8,
            bomb12.len() as u32,
            131_072,
            &bomb12,
        ));
        // Pad preamble so `cd12_off` lands right on a complete decoy CD inside preamble.
        if preamble12.len() > cd12_off as usize {
            // Re-place decoy CD inside a preamble larger than `cd12_off` by placing
            // decoy local after `cd12_off`.
            preamble12.clear();
            let decoy_cd_pos = cd12_off as usize;
            preamble12.resize(decoy_cd_pos, b'P');
            let decoy_loc_pos = decoy_cd_pos + 128;
            let decoy_cd = make_cd(
                b"bomb.txt",
                8,
                bomb12.len() as u32,
                131_072,
                decoy_loc_pos as u32,
            );
            preamble12.extend_from_slice(&decoy_cd);
            preamble12.resize(decoy_loc_pos, b'P');
            preamble12.extend_from_slice(&make_local(
                b"bomb.txt",
                8,
                bomb12.len() as u32,
                131_072,
                &bomb12,
            ));
        } else {
            preamble12.resize(cd12_off as usize, b'P');
            preamble12.extend_from_slice(&make_cd(
                b"bomb.txt",
                8,
                bomb12.len() as u32,
                131_072,
                bomb_loc_at,
            ));
        }
        let mut a12 = preamble12;
        a12.extend_from_slice(&inner12);
        let dec12 = String::from_utf8_lossy(&zip(&a12, 65_536).unwrap()).into_owned();
        assert!(
            dec12.contains("MARKER_PASS47_SFX_COMPANION"),
            "Pass-47 #12: positive-base SFX companion starved by preamble go_cand RLE bomb"
        );

        // Pass-47 #14: Pareto-frontier `emitted_stored` must preserve verbatim contiguity
        // of a Stored member even when an earlier CD already emitted two touching/interior
        // sub-spans inside it.
        let full_msg = b"PREFIX_MARKER_PASS47_CONTIGUOUS_STORED_SUFFIX";
        let mut a14 = Vec::new();
        let loc_full = a14.len() as u32;
        a14.extend_from_slice(&make_local(
            b"full.txt",
            0,
            full_msg.len() as u32,
            full_msg.len() as u32,
            full_msg,
        ));
        let full_data_at = 30 + b"full.txt".len();
        // Construct a second archive appended with two shorter Stored CD entries pointing
        // to the prefix & suffix of `full_msg` (using the same local header at `loc_full`
        // and a synthetic local header overlapping inside `full_msg`).
        let cd_inner_off = a14.len() as u32;
        a14.extend_from_slice(&make_cd(
            b"full.txt",
            0,
            full_msg.len() as u32,
            full_msg.len() as u32,
            loc_full,
        ));
        let cd_inner_sz = (a14.len() as u32) - cd_inner_off;
        a14.extend_from_slice(&make_eocd(1, cd_inner_sz, cd_inner_off, b""));
        // Exact-EOF outer EOCD runs first (Primary #0), emitting only the first 16 bytes
        // of `full_msg`, while `first_res_eocd_locs` (Primary #1) emits the full 45 bytes.
        let cd_outer_off = a14.len() as u32;
        a14.extend_from_slice(&make_cd(b"part.txt", 0, 16, 16, loc_full));
        let cd_outer_sz = (a14.len() as u32) - cd_outer_off;
        a14.extend_from_slice(&make_eocd(1, cd_outer_sz, cd_outer_off, b""));
        assert!(full_data_at < a14.len());
        let dec14 = String::from_utf8_lossy(&zip(&a14, 65_536).unwrap()).into_owned();
        assert!(
            dec14.contains("PREFIX_MARKER_PASS47_CONTIGUOUS_STORED_SUFFIX"),
            "Pass-47 #14: overlapping Stored prefix split verbatim contiguity: {dec14:?}"
        );

        // Pass-47 #19: CD method mismatch (`method == 0` in CD, `l_method == 8` in LFH).
        let p19 = b"MARKER_PASS47_LMETHOD_MISMATCH";
        let c19 = deflate_bytes(p19, Compression::default());
        let mut a19 = make_local(b"m.txt", 8, c19.len() as u32, p19.len() as u32, &c19);
        let cd19_off = a19.len() as u32;
        a19.extend_from_slice(&make_cd(b"m.txt", 0, c19.len() as u32, p19.len() as u32, 0));
        let cd19_sz = (a19.len() as u32) - cd19_off;
        a19.extend_from_slice(&make_eocd(1, cd19_sz, cd19_off, b""));
        let dec19 = String::from_utf8_lossy(&zip(&a19, 65_536).unwrap()).into_owned();
        assert!(
            dec19.contains("MARKER_PASS47_LMETHOD_MISMATCH"),
            "Pass-47 #19: CD/LFH compression method mismatch missed"
        );

        // Pass-47 #24: Signature straddling Pass-0 Round-1 pause boundary (32 KiB) must
        // remain contiguous after Round-2 `RESUME_OVERLAP` resumption.
        let mut straddle_payload = vec![b'A'; 40_000];
        let marker24 = b"MARKER_PASS47_STRADDLE_BOUNDARY";
        let boundary = 32_768 - 10;
        straddle_payload[boundary..boundary + marker24.len()].copy_from_slice(marker24);
        let comp24 = deflate_bytes(&straddle_payload, Compression::default());
        let comp24_small = deflate_bytes(b"small_other_cd", Compression::default());
        let mut a24 = make_local(
            b"big.txt",
            8,
            comp24.len() as u32,
            straddle_payload.len() as u32,
            &comp24,
        );
        let loc24_b = a24.len() as u32;
        a24.extend_from_slice(&make_local(
            b"small.txt",
            8,
            comp24_small.len() as u32,
            14,
            &comp24_small,
        ));
        let cd24_a_off = a24.len() as u32;
        a24.extend_from_slice(&make_cd(
            b"big.txt",
            8,
            comp24.len() as u32,
            straddle_payload.len() as u32,
            0,
        ));
        let cd24_a_sz = (a24.len() as u32) - cd24_a_off;
        a24.extend_from_slice(&make_eocd(1, cd24_a_sz, cd24_a_off, b""));
        let cd24_b_off = a24.len() as u32;
        a24.extend_from_slice(&make_cd(
            b"small.txt",
            8,
            comp24_small.len() as u32,
            14,
            loc24_b,
        ));
        let cd24_b_sz = (a24.len() as u32) - cd24_b_off;
        a24.extend_from_slice(&make_eocd(1, cd24_b_sz, cd24_b_off, b""));
        let dec24 = String::from_utf8_lossy(&zip(&a24, 65_536).unwrap()).into_owned();
        assert!(
            dec24.contains("MARKER_PASS47_STRADDLE_BOUNDARY"),
            "Pass-47 #24: signature straddling Round-1/Round-2 pause boundary split"
        );

        // Pass-47 #20a: Section 2 EOCD-less ZIP with 24 B signed ZIP64 Data Descriptor.
        let p20a_0 = deflate_bytes(b"entry0_z64_dd", Compression::default());
        let p20a_1 = deflate_bytes(b"MARKER_PASS47_SEC2_Z64_DD", Compression::default());
        let mut a20a = make_local_ex(b"e0.txt", 0x0008, 8, 0, 0, b"", &p20a_0);
        a20a.extend_from_slice(b"PK\x07\x08");
        a20a.extend_from_slice(&0x11223344u32.to_le_bytes());
        a20a.extend_from_slice(&(p20a_0.len() as u64).to_le_bytes());
        a20a.extend_from_slice(&13u64.to_le_bytes());
        a20a.extend_from_slice(&make_local(b"e1.txt", 8, p20a_1.len() as u32, 25, &p20a_1));
        let dec20a = String::from_utf8_lossy(&zip(&a20a, 65_536).unwrap()).into_owned();
        assert!(
            dec20a.contains("MARKER_PASS47_SEC2_Z64_DD"),
            "Pass-47 #20a: Section 2 24 B ZIP64 Data Descriptor desynchronized"
        );

        // Pass-47 #20b: Section 2 unsigned 12 B DD whose CRC32 == 0x08074b50 (`PK\x07\x08`).
        let p20b_0 = deflate_bytes(b"crc_equals_sig", Compression::default());
        let p20b_1 = deflate_bytes(b"MARKER_PASS47_SEC2_CRC_SIG", Compression::default());
        let mut a20b = make_local_ex(b"e0.txt", 0x0008, 8, 0, 0, b"", &p20b_0);
        a20b.extend_from_slice(b"PK\x07\x08"); // CRC32 == 0x08074b50 (no signature)
        a20b.extend_from_slice(&(p20b_0.len() as u32).to_le_bytes());
        a20b.extend_from_slice(&14u32.to_le_bytes());
        a20b.extend_from_slice(&make_local(b"e1.txt", 8, p20b_1.len() as u32, 26, &p20b_1));
        let dec20b = String::from_utf8_lossy(&zip(&a20b, 65_536).unwrap()).into_owned();
        assert!(
            dec20b.contains("MARKER_PASS47_SEC2_CRC_SIG"),
            "Pass-47 #20b: Section 2 unsigned 12 B DD with CRC==PK\\x07\\x08 desynchronized"
        );

        // Pass-47 #20c: Section 2 bit-3 with backfilled `compressed > 0` + 16 B DD.
        let p20c_0 = deflate_bytes(b"backfilled_comp", Compression::default());
        let p20c_1 = deflate_bytes(b"MARKER_PASS47_SEC2_BACKFILL_DD", Compression::default());
        let mut a20c = make_local_ex(b"e0.txt", 0x0008, 8, p20c_0.len() as u32, 15, b"", &p20c_0);
        a20c.extend_from_slice(b"PK\x07\x08");
        a20c.extend_from_slice(&0u32.to_le_bytes());
        a20c.extend_from_slice(&(p20c_0.len() as u32).to_le_bytes());
        a20c.extend_from_slice(&15u32.to_le_bytes());
        a20c.extend_from_slice(&make_local(b"e1.txt", 8, p20c_1.len() as u32, 30, &p20c_1));
        let dec20c = String::from_utf8_lossy(&zip(&a20c, 65_536).unwrap()).into_owned();
        assert!(
            dec20c.contains("MARKER_PASS47_SEC2_BACKFILL_DD"),
            "Pass-47 #20c: Section 2 bit-3 backfilled compressed + DD desynchronized"
        );

        // Pass-47 #20d: Section 2 bit-3 Stored (`method == 0`, `compressed == 0`) delimited by DD.
        let s20d_0 = b"MARKER_PASS47_BIT3_STORED_0";
        let s20d_1 = b"MARKER_PASS47_BIT3_STORED_1";
        let mut a20d = make_local_ex(b"s0.txt", 0x0008, 0, 0, 0, b"", s20d_0);
        a20d.extend_from_slice(b"PK\x07\x08");
        a20d.extend_from_slice(&0u32.to_le_bytes());
        a20d.extend_from_slice(&(s20d_0.len() as u32).to_le_bytes());
        a20d.extend_from_slice(&(s20d_0.len() as u32).to_le_bytes());
        a20d.extend_from_slice(&make_local(
            b"s1.txt",
            0,
            s20d_1.len() as u32,
            s20d_1.len() as u32,
            s20d_1,
        ));
        let dec20d = String::from_utf8_lossy(&zip(&a20d, 65_536).unwrap()).into_owned();
        assert!(
            dec20d.contains("MARKER_PASS47_BIT3_STORED_0")
                && dec20d.contains("MARKER_PASS47_BIT3_STORED_1"),
            "Pass-47 #20d: Section 2 bit-3 Stored entry delimited by DD missed"
        );

        // Pass-47 #21: Section 2 SFX with empty filename (`nl == 0`) and truncated trailing DEFLATE.
        let mut p21 = b"MARKER_PASS47_SEC2_EMPTY_NAME_TRUNC:".to_vec();
        for i in 0u8..200 {
            p21.push(b'a' + (i.wrapping_mul(17).wrapping_add(i / 7) % 26));
        }
        let c21_full = deflate_bytes(&p21, Compression::default());
        let c21_trunc = &c21_full[..c21_full.len() - 4];
        let mut a21 = vec![b'S'; 32];
        a21.extend_from_slice(&make_local(
            b"",
            8,
            c21_full.len() as u32,
            p21.len() as u32,
            c21_trunc,
        ));
        let dec21 = String::from_utf8_lossy(&zip(&a21, 65_536).unwrap()).into_owned();
        assert!(
            dec21.contains("MARKER_PASS47_SEC2_EMPTY_NAME_TRUNC"),
            "Pass-47 #21: Section 2 empty-filename truncated trailing DEFLATE missed"
        );

        // Pass-47 #22: Section 2 starting at offset 0 (`PK\x03\x04`) with non-LOCAL gap before entry 1.
        let p22_1 = deflate_bytes(b"MARKER_PASS47_SEC2_RESYNC_AT0", Compression::default());
        let mut a22 = make_local(b"e0.txt", 0, 4, 4, b"ABCD");
        a22.extend_from_slice(b"GARBAGE_GAP_BYTES");
        a22.extend_from_slice(&make_local(b"e1.txt", 8, p22_1.len() as u32, 29, &p22_1));
        let dec22 = String::from_utf8_lossy(&zip(&a22, 65_536).unwrap()).into_owned();
        assert!(
            dec22.contains("MARKER_PASS47_SEC2_RESYNC_AT0"),
            "Pass-47 #22: Section 2 starting with PK\\x03\\x04 failed to resync across gap"
        );

        // Pass-47 #23: Section 2 bit-3 RLE bomb (300 KiB uncompressed) on entry 0 must not
        // starve entry 1 under `max = 65_536`.
        let bomb23 = deflate_bytes(&vec![b'R'; 300_000], Compression::default());
        let p23 = deflate_bytes(b"MARKER_PASS47_SEC2_FAIR_QUOTA", Compression::default());
        let mut a23 = make_local_ex(b"bomb.txt", 0x0008, 8, 0, 0, b"", &bomb23);
        a23.extend_from_slice(b"PK\x07\x08");
        a23.extend_from_slice(&0u32.to_le_bytes());
        a23.extend_from_slice(&(bomb23.len() as u32).to_le_bytes());
        a23.extend_from_slice(&300_000u32.to_le_bytes());
        a23.extend_from_slice(&make_local(b"real.txt", 8, p23.len() as u32, 29, &p23));
        let dec23 = String::from_utf8_lossy(&zip(&a23, 65_536).unwrap()).into_owned();
        assert!(
            dec23.contains("MARKER_PASS47_SEC2_FAIR_QUOTA"),
            "Pass-47 #23: Section 2 entry 0 bit-3 RLE bomb starved entry 1"
        );
    }

    #[test]
    fn zip_pass48_regressions() {
        use flate2::Compression;
        use std::io::Write;

        let deflate_bytes = |data: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), level);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let stored_block = |bfinal: u8, payload: &[u8]| -> Vec<u8> {
            let len = payload.len() as u16;
            let nlen = !len;
            let mut v = Vec::with_capacity(5 + payload.len());
            v.push(bfinal & 1);
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(&nlen.to_le_bytes());
            v.extend_from_slice(payload);
            v
        };
        let make_local_ex = |ver: u16,
                             name: &[u8],
                             flags: u16,
                             method: u16,
                             comp_sz: u32,
                             uncomp_sz: u32,
                             extra: &[u8],
                             data: &[u8]|
         -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&ver.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&comp_sz.to_le_bytes());
            b.extend_from_slice(&uncomp_sz.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(extra);
            b.extend_from_slice(data);
            b
        };
        let make_local = |name: &[u8], method: u16, comp_sz: u32, uncomp_sz: u32, data: &[u8]| {
            make_local_ex(20, name, 0, method, comp_sz, uncomp_sz, b"", data)
        };
        let make_cd_ex = |name: &[u8],
                          method: u16,
                          comp_sz: u32,
                          uncomp_sz: u32,
                          local_off: u32,
                          extra: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(b"PK\x01\x02");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&comp_sz.to_le_bytes());
            b.extend_from_slice(&uncomp_sz.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&local_off.to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(extra);
            b
        };
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32, comment: &[u8]| {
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

        // Pass-48 #3: 7-Zip/minizip 24 B `0x0001` ZIP64 CD extra block when only
        // `local_off == u32::MAX` (fixed offset at byte 16 while byte 0 holds uncomp64).
        let p3 = b"MARKER_PASS48_Z64_24B_FIXED_OFFSET";
        let c3 = deflate_bytes(p3, Compression::default());
        let mut a3 = vec![b'X'; 64]; // place real LFH at offset 64 != uncomp64
        let loc3 = a3.len() as u64;
        a3.extend_from_slice(&make_local(
            b"f3.txt",
            8,
            c3.len() as u32,
            p3.len() as u32,
            &c3,
        ));
        let mut z64_24 = Vec::new();
        z64_24.extend_from_slice(&0x0001u16.to_le_bytes());
        z64_24.extend_from_slice(&24u16.to_le_bytes());
        z64_24.extend_from_slice(&(p3.len() as u64).to_le_bytes()); // offset 0 = uncomp64 (not LFH!)
        z64_24.extend_from_slice(&(c3.len() as u64).to_le_bytes()); // offset 8 = comp64
        z64_24.extend_from_slice(&loc3.to_le_bytes()); // offset 16 = real local_off
        let cd3_off = a3.len() as u32;
        a3.extend_from_slice(&make_cd_ex(
            b"f3.txt",
            8,
            c3.len() as u32,
            p3.len() as u32,
            u32::MAX,
            &z64_24,
        ));
        let cd3_sz = (a3.len() as u32) - cd3_off;
        a3.extend_from_slice(&make_eocd(1, cd3_sz, cd3_off, b""));
        let dec3 = String::from_utf8_lossy(&zip(&a3, 65_536).unwrap()).into_owned();
        assert!(
            dec3.contains("MARKER_PASS48_Z64_24B_FIXED_OFFSET"),
            "Pass-48 #3: 24 B fixed-layout ZIP64 CD extra offset missed"
        );

        // Pass-48 #5/#20: Mid-stream 600 B zero-output run before payload in Pass 0
        // must defer to `primary_slow` and still be extracted without starving a
        // sibling fast entry.
        let mut slow5 = stored_block(0, b"HEAD");
        for _ in 0..120 {
            slow5.extend_from_slice(&stored_block(0, &[])); // 600 B empty stored blocks
        }
        slow5.extend_from_slice(&stored_block(1, b"MARKER_PASS48_MIDSTREAM_ZERO_RUN"));
        let fast5 = deflate_bytes(b"MARKER_PASS48_FAST_SIBLING", Compression::default());
        let mut a5 = make_local(b"slow.txt", 8, slow5.len() as u32, 36, &slow5);
        let loc5_fast = a5.len() as u32;
        a5.extend_from_slice(&make_local(b"fast.txt", 8, fast5.len() as u32, 26, &fast5));
        let cd5_off = a5.len() as u32;
        a5.extend_from_slice(&make_cd_ex(b"slow.txt", 8, slow5.len() as u32, 36, 0, b""));
        a5.extend_from_slice(&make_cd_ex(
            b"fast.txt",
            8,
            fast5.len() as u32,
            26,
            loc5_fast,
            b"",
        ));
        let cd5_sz = (a5.len() as u32) - cd5_off;
        a5.extend_from_slice(&make_eocd(2, cd5_sz, cd5_off, b""));
        let dec5 = String::from_utf8_lossy(&zip(&a5, 65_536).unwrap()).into_owned();
        assert!(
            dec5.contains("MARKER_PASS48_FAST_SIBLING")
                && dec5.contains("MARKER_PASS48_MIDSTREAM_ZERO_RUN"),
            "Pass-48 #5/#20: mid-stream zero-run deferral failed: {dec5:?}"
        );

        // Pass-48 #12: Signed 64-bit ZIP64 `local_rel` resolving negatively from a
        // positive SFX `base`.
        let p12 = b"MARKER_PASS48_SIGNED_Z64_REL";
        let c12 = deflate_bytes(p12, Compression::default());
        let mut a12 = vec![b'P'; 40];
        let real_lfh12 = a12.len(); // 40
        a12.extend_from_slice(&make_local(
            b"neg.txt",
            8,
            c12.len() as u32,
            p12.len() as u32,
            &c12,
        ));
        let sfx_base12 = a12.len(); // positive SFX base > real_lfh12
        let signed_rel12 = (real_lfh12 as i64 - sfx_base12 as i64) as u64;
        let mut z64_rel12 = Vec::new();
        z64_rel12.extend_from_slice(&0x0001u16.to_le_bytes());
        z64_rel12.extend_from_slice(&8u16.to_le_bytes());
        z64_rel12.extend_from_slice(&signed_rel12.to_le_bytes());
        // Place a valid LFH at `sfx_base12` so SFX base computes `sfx_base12`.
        a12.extend_from_slice(&make_local(b"anchor.txt", 0, 2, 2, b"OK"));
        let cd12_abs = a12.len();
        a12.extend_from_slice(&make_cd_ex(
            b"neg.txt",
            8,
            c12.len() as u32,
            p12.len() as u32,
            u32::MAX,
            &z64_rel12,
        ));
        let cd12_sz = (a12.len() - cd12_abs) as u32;
        let cd12_rel = (cd12_abs - sfx_base12) as u32;
        a12.extend_from_slice(&make_eocd(1, cd12_sz, cd12_rel, b""));
        let dec12 = String::from_utf8_lossy(&zip(&a12, 65_536).unwrap()).into_owned();
        assert!(
            dec12.contains("MARKER_PASS48_SIGNED_Z64_REL"),
            "Pass-48 #12: signed 64-bit ZIP64 local_rel missed"
        );

        // Pass-48 #13: Decoy empty/unsupported-method LFH in an earlier EOCD must
        // not poison forward-scan `first_res_eocd_locs` and hide a later real archive.
        let p13 = b"MARKER_PASS48_REAL_AFTER_EMPTY_DECOY";
        let c13 = deflate_bytes(p13, Compression::default());
        let mut a13 = make_local(b"empty.bin", 99, 0, 0, b"");
        let decoy_cd_off = a13.len() as u32;
        a13.extend_from_slice(&make_cd_ex(b"empty.bin", 99, 0, 0, 0, b""));
        let decoy_cd_sz = (a13.len() as u32) - decoy_cd_off;
        a13.extend_from_slice(&make_eocd(1, decoy_cd_sz, decoy_cd_off, b""));
        let real_start13 = a13.len();
        a13.extend_from_slice(&make_local(
            b"real.txt",
            8,
            c13.len() as u32,
            p13.len() as u32,
            &c13,
        ));
        let real_cd_off13 = a13.len() as u32;
        a13.extend_from_slice(&make_cd_ex(
            b"real.txt",
            8,
            c13.len() as u32,
            p13.len() as u32,
            real_start13 as u32,
            b"",
        ));
        let real_cd_sz13 = (a13.len() as u32) - real_cd_off13;
        a13.extend_from_slice(&make_eocd(1, real_cd_sz13, real_cd_off13, b""));
        // Add >128 KiB trailing data so discovery relies on forward / pre-window scan.
        a13.resize(a13.len() + 140_000, b'T');
        let dec13 = String::from_utf8_lossy(&zip(&a13, 65_536).unwrap()).into_owned();
        assert!(
            dec13.contains("MARKER_PASS48_REAL_AFTER_EMPTY_DECOY"),
            "Pass-48 #13/#19: empty/unsupported decoy EOCD masked real archive before >128 KiB trailer"
        );

        // Pass-48 #16: 7-Zip SFX preamble with invalid decoy `PK\x03\x04` (ver=99, NUL name)
        // must still compute `marker_pos_7z` at the real LFH (`ver=20`).
        let p16 = b"MARKER_PASS48_7Z_SFX_VALID_LFH";
        let c16 = deflate_bytes(p16, Compression::default());
        let mut a16 = Vec::new();
        // Decoy LFH with version_needed=99 (>63) and NUL in filename
        a16.extend_from_slice(&make_local_ex(99, b"bad\0name", 0, 0, 4, 4, b"", b"ZZZZ"));
        let real_base16 = a16.len();
        a16.extend_from_slice(&make_local(
            b"ok.txt",
            8,
            c16.len() as u32,
            p16.len() as u32,
            &c16,
        ));
        let cd16_abs = a16.len();
        a16.extend_from_slice(&make_cd_ex(
            b"ok.txt",
            8,
            c16.len() as u32,
            p16.len() as u32,
            0,
            b"",
        ));
        let cd16_sz = (a16.len() - cd16_abs) as u32;
        let cd16_rel = (cd16_abs - real_base16) as u32;
        // Shift EOCD trailing so `sfx_base` alone differs from `marker_pos_7z`.
        a16.extend_from_slice(&make_eocd(1, cd16_sz, cd16_rel, b""));
        a16.extend_from_slice(b"EXTRA_TRAILING_BYTES");
        let dec16 = String::from_utf8_lossy(&zip(&a16, 65_536).unwrap()).into_owned();
        assert!(
            dec16.contains("MARKER_PASS48_7Z_SFX_VALID_LFH"),
            "Pass-48 #16: 7-Zip SFX preamble decoy LFH broke marker_pos_7z"
        );

        // Pass-48 #21: Section 1 CD entry with underreported `cd_comp == 1` + LFH bit-3
        // (and LFH `l_comp == full`) must still extract the full DEFLATE payload.
        let p21 = b"MARKER_PASS48_SEC1_BIT3_UNDERREPORTED_CD_COMP";
        let c21 = deflate_bytes(p21, Compression::default());
        let mut a21 = make_local_ex(20, b"u.txt", 0x0008, 8, 0, 0, b"", &c21);
        a21.extend_from_slice(b"PK\x07\x08");
        a21.extend_from_slice(&0u32.to_le_bytes());
        a21.extend_from_slice(&(c21.len() as u32).to_le_bytes());
        a21.extend_from_slice(&(p21.len() as u32).to_le_bytes());
        let cd21_off = a21.len() as u32;
        a21.extend_from_slice(&make_cd_ex(b"u.txt", 8, 1, p21.len() as u32, 0, b""));
        let cd21_sz = (a21.len() as u32) - cd21_off;
        a21.extend_from_slice(&make_eocd(1, cd21_sz, cd21_off, b""));
        let dec21 = String::from_utf8_lossy(&zip(&a21, 65_536).unwrap()).into_owned();
        assert!(
            dec21.contains("MARKER_PASS48_SEC1_BIT3_UNDERREPORTED_CD_COMP"),
            "Pass-48 #21: Section 1 underreported cd_comp with LFH bit-3 truncated stream"
        );

        // Pass-48 #23: Section 2 LFH with `raw_uncomp = 10, raw_comp = u32::MAX`
        // and APPNOTE 16 B `0x0001` extra `(uncomp64=10, comp64=real_len)`.
        let p23 = b"MARKER_PASS48_SEC2_LFH_Z64_16B_APPNOTE_FULL_PAYLOAD";
        let c23 = deflate_bytes(p23, Compression::default());
        let mut x23 = Vec::new();
        x23.extend_from_slice(&0x0001u16.to_le_bytes());
        x23.extend_from_slice(&16u16.to_le_bytes());
        x23.extend_from_slice(&10u64.to_le_bytes()); // uncomp64 = 10 (must NOT be read as comp!)
        x23.extend_from_slice(&(c23.len() as u64).to_le_bytes()); // comp64 = real len
        let a23 = make_local_ex(45, b"z64.txt", 0, 8, u32::MAX, 10, &x23, &c23);
        let dec23 = String::from_utf8_lossy(&zip(&a23, 65_536).unwrap()).into_owned();
        assert!(
            dec23.contains("MARKER_PASS48_SEC2_LFH_Z64_16B_APPNOTE_FULL_PAYLOAD"),
            "Pass-48 #23: Section 2 16 B APPNOTE LFH ZIP64 extra misread uncomp64 as comp64"
        );

        // Pass-48 #24: Section 2 `skip_data_descriptor` must NOT consume 12 bytes
        // of an immediately following valid `PK\x03\x04` LFH whose bytes `+4..+8`
        // coincide with `expected_comp` (unsigned 12 B DD collision).
        let p24_0 = deflate_bytes(b"entry0_no_dd", Compression::default());
        let comp24_0 = p24_0.len() as u32;
        let p24_1 = deflate_bytes(b"MARKER_PASS48_NO_DD_COLLISION", Compression::default());
        let mut a24 = make_local_ex(20, b"e0.txt", 0x0008, 8, 0, 0, b"", &p24_0);
        // Next LFH has `ver` (u16) + `flags` (u16) == `comp24_0` at bytes +4..+8!
        let fake_ver = (comp24_0 & 0xFFFF) as u16;
        let fake_flags = ((comp24_0 >> 16) & 0xFFFF) as u16;
        let mut next_lfh = make_local_ex(
            fake_ver,
            b"e1.txt",
            fake_flags,
            8,
            p24_1.len() as u32,
            29,
            b"",
            &p24_1,
        );
        // Pad to ensure `next + 12` could even look like a boundary if mishandled
        next_lfh.extend_from_slice(b"PK\x05\x06");
        a24.extend_from_slice(&next_lfh);
        let dec24 = String::from_utf8_lossy(&zip(&a24, 65_536).unwrap()).into_owned();
        assert!(
            dec24.contains("MARKER_PASS48_NO_DD_COLLISION"),
            "Pass-48 #24: unsigned DD collision ate following LFH"
        );

        // Pass-48 #25a: Section 2 bit-3 DEFLATE with forged `compressed = 1` must
        // still run streaming DEFLATE and extract the full entry + subsequent entry.
        let p25a_0 = deflate_bytes(
            b"MARKER_PASS48_BIT3_FORGED_COMP1_FIRST",
            Compression::default(),
        );
        let p25a_1 = deflate_bytes(
            b"MARKER_PASS48_BIT3_FORGED_COMP1_NEXT",
            Compression::default(),
        );
        let mut a25a = make_local_ex(20, b"f0.txt", 0x0008, 8, 1, 37, b"", &p25a_0);
        a25a.extend_from_slice(b"PK\x07\x08");
        a25a.extend_from_slice(&0u32.to_le_bytes());
        a25a.extend_from_slice(&(p25a_0.len() as u32).to_le_bytes());
        a25a.extend_from_slice(&37u32.to_le_bytes());
        a25a.extend_from_slice(&make_local(b"f1.txt", 8, p25a_1.len() as u32, 36, &p25a_1));
        let dec25a = String::from_utf8_lossy(&zip(&a25a, 65_536).unwrap()).into_owned();
        assert!(
            dec25a.contains("MARKER_PASS48_BIT3_FORGED_COMP1_FIRST")
                && dec25a.contains("MARKER_PASS48_BIT3_FORGED_COMP1_NEXT"),
            "Pass-48 #25a: Section 2 bit-3 forged compressed=1 failed"
        );

        // Pass-48 #25b: Section 2 over-reported `compressed > value.len()` must
        // NOT skip to EOF — bounded resync must still find the following entry.
        let p25b = deflate_bytes(
            b"MARKER_PASS48_AFTER_OVERREPORTED_COMP",
            Compression::default(),
        );
        let mut a25b = make_local(b"bad.txt", 0, 999_999, 999_999, b"junk");
        a25b.extend_from_slice(&make_local(b"ok.txt", 8, p25b.len() as u32, 37, &p25b));
        let dec25b = String::from_utf8_lossy(&zip(&a25b, 65_536).unwrap()).into_owned();
        assert!(
            dec25b.contains("MARKER_PASS48_AFTER_OVERREPORTED_COMP"),
            "Pass-48 #25b: over-reported compressed jumped to EOF and hid next entry"
        );

        // Pass-48 #25c: Section 2 Stored entry with `comp=4 != uncomp=full` must
        // extract the full `uncomp` AND resync/advance to the next entry.
        let s25c = b"MARKER_PASS48_STORED_COMP_NE_UNCOMP";
        let p25c_next = deflate_bytes(b"MARKER_PASS48_STORED_NEXT_ENTRY", Compression::default());
        let mut a25c = make_local(b"s.txt", 0, 4, s25c.len() as u32, s25c);
        a25c.extend_from_slice(&make_local(
            b"n.txt",
            8,
            p25c_next.len() as u32,
            31,
            &p25c_next,
        ));
        let dec25c = String::from_utf8_lossy(&zip(&a25c, 65_536).unwrap()).into_owned();
        assert!(
            dec25c.contains("MARKER_PASS48_STORED_COMP_NE_UNCOMP")
                && dec25c.contains("MARKER_PASS48_STORED_NEXT_ENTRY"),
            "Pass-48 #25c: Section 2 Stored comp != uncomp missed full payload or next entry"
        );

        // Pass-48 #26: `failed_probes` must track max `probe_end` so a decoy LFH
        // with `comp=1` pointing to `(hb, hbit)` does not suppress a later LFH
        // pointing to the same `(hb, hbit)` with the full `comp`.
        let p26 = b"MARKER_PASS48_PROBE_END_CACHE";
        let c26 = deflate_bytes(p26, Compression::default());
        let mut a26 = vec![b'P'; 16];
        // Decoy LFH with `comp=1` and `extra_len` bridging over the real LFH to `c26`!
        let real_lfh26 = make_local(b"r.txt", 8, c26.len() as u32, p26.len() as u32, &c26);
        let decoy_extra_len = (real_lfh26.len() - c26.len()) as u16;
        let mut decoy_lfh26 = Vec::new();
        decoy_lfh26.extend_from_slice(b"PK\x03\x04");
        decoy_lfh26.extend_from_slice(&20u16.to_le_bytes());
        decoy_lfh26.extend_from_slice(&0u16.to_le_bytes());
        decoy_lfh26.extend_from_slice(&8u16.to_le_bytes());
        decoy_lfh26.extend_from_slice(&[0u8; 8]);
        decoy_lfh26.extend_from_slice(&1u32.to_le_bytes()); // truncated comp=1 fails probe!
        decoy_lfh26.extend_from_slice(&(p26.len() as u32).to_le_bytes());
        decoy_lfh26.extend_from_slice(&1u16.to_le_bytes());
        decoy_lfh26.extend_from_slice(&decoy_extra_len.to_le_bytes());
        decoy_lfh26.extend_from_slice(b"d");
        a26.extend_from_slice(&decoy_lfh26);
        a26.extend_from_slice(&real_lfh26);
        let dec26 = String::from_utf8_lossy(&zip(&a26, 65_536).unwrap()).into_owned();
        assert!(
            dec26.contains("MARKER_PASS48_PROBE_END_CACHE"),
            "Pass-48 #26: failed short probe suppressed later full-span LFH at same (hb, hbit)"
        );

        // Pass-48 #27: >64 bit-3 RLE bombs (>256 KiB each) before a real entry
        // must not exhaust `MAX_RESYNC_HOPS` (64) or drop the trailing payload.
        let bomb27 = deflate_bytes(&vec![b'B'; 280_000], Compression::default());
        let p27 = deflate_bytes(b"MARKER_PASS48_AFTER_70_BIT3_BOMBS", Compression::default());
        let mut a27 = Vec::new();
        for _ in 0..70 {
            a27.extend_from_slice(&make_local_ex(20, b"b", 0x0008, 8, 0, 0, b"", &bomb27));
            a27.extend_from_slice(b"PK\x07\x08");
            a27.extend_from_slice(&0u32.to_le_bytes());
            a27.extend_from_slice(&(bomb27.len() as u32).to_le_bytes());
            a27.extend_from_slice(&280_000u32.to_le_bytes());
        }
        a27.extend_from_slice(&make_local(b"real.txt", 8, p27.len() as u32, 33, &p27));
        let dec27 = String::from_utf8_lossy(&zip(&a27, 65_536).unwrap()).into_owned();
        assert!(
            dec27.contains("MARKER_PASS48_AFTER_70_BIT3_BOMBS"),
            "Pass-48 #27: 70 bit-3 RLE bombs exhausted resync hops before real entry"
        );

        // Pass-48 #28: Section 2 Phase B fast-before-slow + fair Stored/DEFLATE
        // Round-2 sharing + `fair_resume_overlap` across Round-1/Round-2 split.
        let mut slow28 = stored_block(0, b"S");
        for _ in 0..120 {
            slow28.extend_from_slice(&stored_block(0, &[]));
        }
        slow28.extend_from_slice(&stored_block(1, b"MARKER_PASS48_SEC2_SLOW_TAIL"));
        let mut big28 = vec![b'A'; 40_000];
        let mark28 = b"MARKER_PASS48_SEC2_STRADDLE_R1_R2";
        big28[32_750..32_750 + mark28.len()].copy_from_slice(mark28);
        let c28_big = deflate_bytes(&big28, Compression::default());
        let mut a28 = make_local(b"slow.txt", 8, slow28.len() as u32, 29, &slow28);
        a28.extend_from_slice(&make_local(
            b"big.txt",
            8,
            c28_big.len() as u32,
            big28.len() as u32,
            &c28_big,
        ));
        let dec28 = String::from_utf8_lossy(&zip(&a28, 65_536).unwrap()).into_owned();
        assert!(
            dec28.contains("MARKER_PASS48_SEC2_SLOW_TAIL")
                && dec28.contains("MARKER_PASS48_SEC2_STRADDLE_R1_R2"),
            "Pass-48 #28: Section 2 fast-before-slow or Round-2 straddle overlap failed"
        );
    }

    #[test]
    fn zip_pass49_regressions() {
        use flate2::{Compression, write::DeflateEncoder};
        use std::io::Write;

        let deflate_bytes = |data: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = DeflateEncoder::new(Vec::new(), level);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let stored_block = |bfinal: u8, data: &[u8]| -> Vec<u8> {
            let len = data.len() as u16;
            let mut out = Vec::with_capacity(5 + data.len());
            out.push(bfinal & 1);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(data);
            out
        };
        let make_local_ex = |ver: u16,
                             name: &[u8],
                             flags: u16,
                             method: u16,
                             comp: u32,
                             uncomp: u32,
                             extra: &[u8],
                             data: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&ver.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v.extend_from_slice(data);
            v
        };
        let make_local = |name: &[u8], method: u16, comp: u32, uncomp: u32, data: &[u8]| {
            make_local_ex(20, name, 0, method, comp, uncomp, b"", data)
        };
        let make_cd_ex = |name: &[u8],
                          method: u16,
                          comp: u32,
                          uncomp: u32,
                          local_off: u32,
                          extra: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&local_off.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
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

        // Pass-49 #9: OpenJDK `setExtra0` last `0x0001` block when only
        // `raw_uncomp == u32::MAX` (reads BOTH `u64` and `c64` from the LAST block).
        let p9 = b"MARKER_PASS49_OPENJDK_LAST_Z64_LFH_BLOCK";
        let c9 = deflate_bytes(p9, Compression::default());
        let mut x9 = Vec::new();
        // First decoy 0x0001 block with tiny c64=1
        x9.extend_from_slice(&0x0001u16.to_le_bytes());
        x9.extend_from_slice(&16u16.to_le_bytes());
        x9.extend_from_slice(&1u64.to_le_bytes());
        x9.extend_from_slice(&1u64.to_le_bytes());
        // Last real OpenJDK 0x0001 block with full c64
        x9.extend_from_slice(&0x0001u16.to_le_bytes());
        x9.extend_from_slice(&16u16.to_le_bytes());
        x9.extend_from_slice(&(p9.len() as u64).to_le_bytes());
        x9.extend_from_slice(&(c9.len() as u64).to_le_bytes());
        let a9 = make_local_ex(45, b"jdk.txt", 0, 8, 1, u32::MAX, &x9, &c9);
        let dec9 = String::from_utf8_lossy(&zip(&a9, 65_536).unwrap()).into_owned();
        assert!(
            dec9.contains("MARKER_PASS49_OPENJDK_LAST_Z64_LFH_BLOCK"),
            "Pass-49 #9: OpenJDK last-block LFH ZIP64 extra missed"
        );

        // Pass-49 #12: `is_7z_valid_lfh` accepts `ver_needed > 63` and `PK00` marker.
        let p12 = b"MARKER_PASS49_7Z_HIGH_VER_PK00";
        let c12 = deflate_bytes(p12, Compression::default());
        let mut inner12 = make_local_ex(
            78,
            b"hi.txt",
            0,
            8,
            c12.len() as u32,
            p12.len() as u32,
            b"",
            &c12,
        );
        let cd12_off = inner12.len() as u32;
        inner12.extend_from_slice(&make_cd_ex(
            b"hi.txt",
            8,
            c12.len() as u32,
            p12.len() as u32,
            0,
            b"",
        ));
        let cd12_sz = (inner12.len() as u32) - cd12_off;
        inner12.extend_from_slice(&make_eocd(1, cd12_sz, cd12_off, b""));
        let mut a12 = vec![b'X'; 48];
        a12.extend_from_slice(b"PK00");
        a12.extend_from_slice(&inner12);
        let dec12 = String::from_utf8_lossy(&zip(&a12, 65_536).unwrap()).into_owned();
        assert!(
            dec12.contains("MARKER_PASS49_7Z_HIGH_VER_PK00"),
            "Pass-49 #12: 7-Zip SFX with ver_needed=78 and PK00 marker missed"
        );

        // Pass-49 #25: Oversized outer Stored span (and unresolved `U32_MAX`) must
        // NOT swallow a distinct inner Stored sibling member.
        let mut a25 = Vec::new();
        let outer_pad = vec![b'A'; 90_000];
        let loc25_outer = a25.len() as u32;
        a25.extend_from_slice(&make_local(b"big.txt", 0, u32::MAX, 100_000, &outer_pad));
        let inner_msg = b"MARKER_PASS49_INNER_STORED_SIBLING";
        let loc25_inner = a25.len() as u32;
        a25.extend_from_slice(&make_local(
            b"in.txt",
            0,
            inner_msg.len() as u32,
            inner_msg.len() as u32,
            inner_msg,
        ));
        let cd25_off = a25.len() as u32;
        a25.extend_from_slice(&make_cd_ex(
            b"big.txt",
            0,
            u32::MAX,
            100_000,
            loc25_outer,
            b"",
        ));
        a25.extend_from_slice(&make_cd_ex(
            b"in.txt",
            0,
            inner_msg.len() as u32,
            inner_msg.len() as u32,
            loc25_inner,
            b"",
        ));
        let cd25_sz = (a25.len() as u32) - cd25_off;
        a25.extend_from_slice(&make_eocd(2, cd25_sz, cd25_off, b""));
        let dec25 = String::from_utf8_lossy(&zip(&a25, 65_536).unwrap()).into_owned();
        assert!(
            dec25.contains("MARKER_PASS49_INNER_STORED_SIBLING"),
            "Pass-49 #25: oversized outer Stored span swallowed inner Stored sibling"
        );

        // Pass-49 #26: Unresolved OpenJDK/Go sentinel slot in CD must NOT be
        // suppressed when 7-Zip later-block resolves a decoy `0x0001`.
        let p26 = b"MARKER_PASS49_UNRESOLVED_CD_SLOT_FALLBACK";
        let c26 = deflate_bytes(p26, Compression::default());
        let mut a26 = make_local(b"real.txt", 8, c26.len() as u32, p26.len() as u32, &c26);
        let decoy_loc26 = a26.len() as u32;
        a26.extend_from_slice(&make_local(b"decoy.txt", 0, 4, 4, b"xxxx"));
        // First 0x0001 block is truncated (len=4 -> Slot 0 yields (None, None)),
        // second 0x0001 block points to decoy_loc26 (Slot 3 resolves decoy!).
        let mut x26 = Vec::new();
        x26.extend_from_slice(&0x0001u16.to_le_bytes());
        x26.extend_from_slice(&4u16.to_le_bytes());
        x26.extend_from_slice(&0u32.to_le_bytes());
        x26.extend_from_slice(&0x0001u16.to_le_bytes());
        x26.extend_from_slice(&8u16.to_le_bytes());
        x26.extend_from_slice(&1u64.to_le_bytes()); // tiny decoy comp=1
        let cd26_off = a26.len() as u32;
        // raw_compressed = u32::MAX, raw_local_rel = 0 (real.txt); Slot 0 unresolved
        // must fall back to LFH's real `l_comp` rather than being suppressed by Slot 3!
        a26.extend_from_slice(&make_cd_ex(
            b"real.txt",
            8,
            u32::MAX,
            p26.len() as u32,
            0,
            &x26,
        ));
        a26.extend_from_slice(&make_cd_ex(b"decoy.txt", 0, 4, 4, decoy_loc26, b""));
        let cd26_sz = (a26.len() as u32) - cd26_off;
        a26.extend_from_slice(&make_eocd(2, cd26_sz, cd26_off, b""));
        let dec26 = String::from_utf8_lossy(&zip(&a26, 65_536).unwrap()).into_owned();
        assert!(
            dec26.contains("MARKER_PASS49_UNRESOLVED_CD_SLOT_FALLBACK"),
            "Pass-49 #26: unresolved CD ZIP64 slot was suppressed by later-block decoy"
        );

        // Pass-49 #28: Pass 0 fast sibling must reserve room for `primary_slow`
        // rather than filling `cd_cap == max` and starving Pass 1.
        let mut slow28 = stored_block(0, b"X");
        for _ in 0..120 {
            slow28.extend_from_slice(&stored_block(0, &[]));
        }
        slow28.extend_from_slice(&stored_block(1, b"MARKER_PASS49_PRIMARY_SLOW_RESERVED"));
        let fast28_plain = vec![b'F'; 80_000];
        let fast28 = deflate_bytes(&fast28_plain, Compression::default());
        let mut a28 = make_local(b"slow.txt", 8, slow28.len() as u32, 36, &slow28);
        let loc28_fast = a28.len() as u32;
        a28.extend_from_slice(&make_local(
            b"fast.txt",
            8,
            fast28.len() as u32,
            fast28_plain.len() as u32,
            &fast28,
        ));
        let cd28_off = a28.len() as u32;
        a28.extend_from_slice(&make_cd_ex(b"slow.txt", 8, slow28.len() as u32, 36, 0, b""));
        a28.extend_from_slice(&make_cd_ex(
            b"fast.txt",
            8,
            fast28.len() as u32,
            fast28_plain.len() as u32,
            loc28_fast,
            b"",
        ));
        let cd28_sz = (a28.len() as u32) - cd28_off;
        a28.extend_from_slice(&make_eocd(2, cd28_sz, cd28_off, b""));
        let dec28 = String::from_utf8_lossy(&zip(&a28, 65_536).unwrap()).into_owned();
        assert!(
            dec28.contains("MARKER_PASS49_PRIMARY_SLOW_RESERVED"),
            "Pass-49 #28: Pass 0 fast sibling starved Pass 1 primary_slow"
        );

        // Pass-49 #34: Section 2 unsigned 12-byte DD whose CRC-32 == `PK\x03\x04`
        // must NOT skip the unsigned DD and desynchronize before Entry 1.
        let p34_0 = deflate_bytes(b"entry0_crc_is_local_sig", Compression::default());
        let p34_1 = deflate_bytes(b"MARKER_PASS49_GF2_CRC_LOCAL_DD", Compression::default());
        let mut a34 = make_local_ex(20, b"e0.txt", 0x0008, 8, 0, 0, b"", &p34_0);
        // Unsigned 12 B DD whose CRC-32 bytes equal `PK\x03\x04`!
        a34.extend_from_slice(b"PK\x03\x04");
        a34.extend_from_slice(&(p34_0.len() as u32).to_le_bytes());
        a34.extend_from_slice(&23u32.to_le_bytes());
        a34.extend_from_slice(&make_local(b"e1.txt", 8, p34_1.len() as u32, 30, &p34_1));
        let dec34 = String::from_utf8_lossy(&zip(&a34, 65_536).unwrap()).into_owned();
        assert!(
            dec34.contains("MARKER_PASS49_GF2_CRC_LOCAL_DD"),
            "Pass-49 #34: unsigned DD with CRC32==PK\\x03\\x04 desynchronized Section 2"
        );

        // Pass-49 #35 & #36: `find_bit3_dd` miss must NOT advance `dd_scan_cursor`
        // to EOF, and `bit3 && method == 0 && comp == u32::MAX` must probe `find_bit3_dd`.
        let p36_0 = b"stored_bit3_z64_sentinel";
        let p36_1 = b"MARKER_PASS49_BIT3_STORED_U32MAX_AND_CURSOR";
        let mut a36 = make_local_ex(20, b"s0.txt", 0x0008, 0, u32::MAX, u32::MAX, b"", p36_0);
        a36.extend_from_slice(b"PK\x07\x08");
        a36.extend_from_slice(&0u32.to_le_bytes());
        a36.extend_from_slice(&(p36_0.len() as u32).to_le_bytes());
        a36.extend_from_slice(&(p36_0.len() as u32).to_le_bytes());
        a36.extend_from_slice(&make_local_ex(20, b"s1.txt", 0x0008, 0, 0, 0, b"", p36_1));
        a36.extend_from_slice(b"PK\x07\x08");
        a36.extend_from_slice(&0u32.to_le_bytes());
        a36.extend_from_slice(&(p36_1.len() as u32).to_le_bytes());
        a36.extend_from_slice(&(p36_1.len() as u32).to_le_bytes());
        let dec36 = String::from_utf8_lossy(&zip(&a36, 65_536).unwrap()).into_owned();
        assert!(
            dec36.contains("MARKER_PASS49_BIT3_STORED_U32MAX_AND_CURSOR"),
            "Pass-49 #35/#36: bit3 Stored u32::MAX or dd_scan_cursor missed Entry 1"
        );

        // Pass-49 #39 & #40: Section 2 bit-3 `OutFull` interior decoy DD + decoy
        // `method=99` jump-to-EOF must NOT hide the real trailing entry, AND 120
        // tiny 280 KiB bit-3 DEFLATE bombs must stay bounded by `disc_out_rem`.
        let mut bomb40_raw = deflate_bytes(&vec![b'Z'; 280_000], Compression::default());
        // Strip final BFINAL=1 bit? Simpler: append a trailing non-final + stored block
        // containing a decoy `PK\x07\x08` matching `span` + decoy method=99 jump-to-EOF!
        let prefix40 = deflate_bytes(&vec![b'Z'; 280_000], Compression::default());
        let mut fake_inner = Vec::new();
        let fake_lfh_placeholder = vec![0u8; 32];
        fake_inner.extend_from_slice(&fake_lfh_placeholder);
        let p40_real = deflate_bytes(
            b"MARKER_PASS49_AFTER_INTERIOR_DD_HIJACK",
            Compression::default(),
        );
        let real_lfh40 = make_local(b"real.txt", 8, p40_real.len() as u32, 38, &p40_real);
        // Build Entry 0: `bit3 && method == 8` hitting OutFull (`prefix40`),
        // immediately followed by a forged decoy DD whose next offset is a decoy
        // `method=99` LFH whose `compressed` jumps to EOF over `real_lfh40`!
        let decoy_m99_jump = (real_lfh40.len() + 16) as u32;
        let decoy_m99_lfh =
            make_local_ex(20, b"d", 0, 99, decoy_m99_jump, decoy_m99_jump, b"", b"");
        let mut a40 = make_local_ex(20, b"b0.txt", 0x0008, 8, 0, 0, b"", &prefix40);
        // Replace final byte? Even without modifying `prefix40`, forge a bit3
        // entry whose stream is `stored_block(0, ...)` > 256 KiB (actually 280 KiB
        // deflated in non-final blocks) + interior decoy DD + decoy method=99!
        a40.clear();
        let mut big_stream40 = Vec::new();
        // 5 x 60 KiB uncompressed RLE-compressed chunks? No, simple: 5 non-final
        // BTYPE=00 blocks aren't needed — `prefix40` ALREADY hits `OutFull` at
        // 256 KiB (`BIT3_DISC_SKIP_OUT`), so `find_bit3_dd` runs right after it!
        // Make `prefix40` NOT hit StreamEnd by truncating its last byte or using
        // `prefix40` (which hits OutFull BEFORE StreamEnd because 280 KiB > 256 KiB!).
        big_stream40.extend_from_slice(&prefix40);
        let decoy_dd_span = big_stream40.len() as u32;
        big_stream40.extend_from_slice(b"PK\x07\x08");
        big_stream40.extend_from_slice(&0u32.to_le_bytes());
        big_stream40.extend_from_slice(&decoy_dd_span.to_le_bytes());
        big_stream40.extend_from_slice(&280_000u32.to_le_bytes());
        big_stream40.extend_from_slice(&decoy_m99_lfh);
        big_stream40.extend_from_slice(&[b'J'; 16]);
        a40.extend_from_slice(&make_local_ex(
            20,
            b"b0.txt",
            0x0008,
            8,
            0,
            0,
            b"",
            &big_stream40,
        ));
        a40.extend_from_slice(&real_lfh40);
        let _ = (&mut bomb40_raw, &fake_inner);
        let dec40 = String::from_utf8_lossy(&zip(&a40, 65_536).unwrap()).into_owned();
        assert!(
            dec40.contains("MARKER_PASS49_AFTER_INTERIOR_DD_HIJACK"),
            "Pass-49 #40: interior decoy DD + method=99 jump-to-EOF hid real trailing entry"
        );

        // Pass-49 #41: Section 2 non-bit3 Stored dual boundary (`comp` lands on
        // decoy LFH jumping to EOF; `uncomp` lands on real Entry 1).
        let p41 = deflate_bytes(
            b"MARKER_PASS49_DUAL_STORED_BOUNDARY",
            Compression::default(),
        );
        let real_lfh41 = make_local(b"real.txt", 8, p41.len() as u32, 34, &p41);
        let mut s41_body = vec![b'P'; 16];
        let decoy41_jump = (real_lfh41.len() + 32) as u32;
        let decoy41 = make_local_ex(20, b"d", 0, 99, decoy41_jump, decoy41_jump, b"", b"");
        s41_body.extend_from_slice(&decoy41);
        s41_body.extend_from_slice(&[b'Q'; 32]);
        let mut a41 = make_local(b"dual.txt", 0, 16, s41_body.len() as u32, &s41_body);
        a41.extend_from_slice(&real_lfh41);
        let dec41 = String::from_utf8_lossy(&zip(&a41, 65_536).unwrap()).into_owned();
        assert!(
            dec41.contains("MARKER_PASS49_DUAL_STORED_BOUNDARY"),
            "Pass-49 #41: dual Stored boundary decoy LFH hid real Entry 1 at uncomp boundary"
        );

        // Pass-49 #42 & #45: Section 2 200 nested Stored tail aliases + large fast
        // DEFLATE + slow DEFLATE must NOT starve either DEFLATE entry.
        let mut slow42 = stored_block(0, b"S");
        for _ in 0..120 {
            slow42.extend_from_slice(&stored_block(0, &[]));
        }
        slow42.extend_from_slice(&stored_block(
            1,
            b"MARKER_PASS49_SEC2_SLOW_SURVIVES_ALIASES",
        ));
        let fast42_plain = vec![b'K'; 60_000];
        let fast42 = deflate_bytes(&fast42_plain, Compression::default());
        let mut a42 = Vec::new();
        for i in 0..200u32 {
            // Each Stored LFH claims a huge tail overlapping subsequent LFHs
            // (resync / chained via 0-length Stored or nested aliases).
            let rem_fake = 120_000u32 - i * 40;
            let mut lfh = make_local_ex(20, b"a", 0, 0, rem_fake, 0, b"", b"");
            lfh.extend_from_slice(b"123456789");
            // Set comp=9, uncomp=rem_fake so Phase A advances by 9 (boundary!) while
            // emitting the huge `rem_fake` tail alias!
            lfh[18..22].copy_from_slice(&9u32.to_le_bytes());
            lfh[22..26].copy_from_slice(&rem_fake.to_le_bytes());
            a42.extend_from_slice(&lfh);
        }
        a42.extend_from_slice(&make_local(
            b"slow.txt",
            8,
            slow42.len() as u32,
            41,
            &slow42,
        ));
        a42.extend_from_slice(&make_local(
            b"fast.txt",
            8,
            fast42.len() as u32,
            fast42_plain.len() as u32,
            &fast42,
        ));
        let dec42 = String::from_utf8_lossy(&zip(&a42, 65_536).unwrap()).into_owned();
        assert!(
            dec42.contains("MARKER_PASS49_SEC2_SLOW_SURVIVES_ALIASES"),
            "Pass-49 #42/#45: Section 2 Stored aliases or fast DEFLATE starved sec2_deflate_slow"
        );

        // Pass-49 #39: 150 tiny 280 KiB bit-3 DEFLATE bombs + trailing real entry
        // must finish quickly under cumulative `disc_out_rem` AND extract payload.
        let bomb39 = deflate_bytes(&vec![b'B'; 280_000], Compression::default());
        let p39 = deflate_bytes(
            b"MARKER_PASS49_AFTER_150_BIT3_BOMBS",
            Compression::default(),
        );
        let mut a39 = Vec::new();
        for _ in 0..150 {
            a39.extend_from_slice(&make_local_ex(20, b"b", 0x0008, 8, 0, 0, b"", &bomb39));
            a39.extend_from_slice(b"PK\x07\x08");
            a39.extend_from_slice(&0u32.to_le_bytes());
            a39.extend_from_slice(&(bomb39.len() as u32).to_le_bytes());
            a39.extend_from_slice(&280_000u32.to_le_bytes());
        }
        a39.extend_from_slice(&make_local(b"real.txt", 8, p39.len() as u32, 34, &p39));
        let t0 = std::time::Instant::now();
        let dec39 = String::from_utf8_lossy(&zip(&a39, 65_536).unwrap()).into_owned();
        let elapsed = t0.elapsed();
        assert!(
            dec39.contains("MARKER_PASS49_AFTER_150_BIT3_BOMBS"),
            "Pass-49 #39: 150 bit-3 bombs hid trailing real entry"
        );
        assert!(
            elapsed.as_millis() < 500,
            "Pass-49 #39: 150 bit-3 bombs took too long ({elapsed:?}), disc_out_rem not bounding CPU"
        );
    }

    #[test]
    fn zip_pass50_regressions() {
        use flate2::{Compression, write::DeflateEncoder};
        use std::io::Write;

        let deflate_bytes = |data: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = DeflateEncoder::new(Vec::new(), level);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let stored_block = |bfinal: u8, data: &[u8]| -> Vec<u8> {
            let len = data.len() as u16;
            let mut out = Vec::with_capacity(5 + data.len());
            out.push(bfinal & 1);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(data);
            out
        };
        let make_local_ex = |ver: u16,
                             name: &[u8],
                             flags: u16,
                             method: u16,
                             comp: u32,
                             uncomp: u32,
                             extra: &[u8],
                             data: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&ver.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v.extend_from_slice(data);
            v
        };
        let make_local = |name: &[u8], method: u16, comp: u32, uncomp: u32, data: &[u8]| {
            make_local_ex(20, name, 0, method, comp, uncomp, b"", data)
        };
        let make_cd_ex = |name: &[u8],
                          method: u16,
                          comp: u32,
                          uncomp: u32,
                          local_off: u32,
                          extra: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&local_off.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v
        };
        let make_eocd = |entries: u16, cd_size: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_size.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };

        // Pass-50 #2a & #2b: Stored member containing an inner Stored member whose
        // end is within 4096 B of the outer end (both Section 1 CD and Section 2 LFH)
        // must NOT be dropped by speculative coalescing, while 200 tail-aliased
        // Stored decoys still cannot dilute quota.
        {
            let mut outer = vec![b'A'; 40_000];
            let inner_mark = b"MARKER_PASS50_INNER_STORED_PAYLOAD";
            let inner_pos = 34_000usize;
            outer[inner_pos..inner_pos + inner_mark.len()].copy_from_slice(inner_mark);
            // Section 1: outer Stored (40 KiB) + inner Stored (6 KiB starting at 34_000)
            // + 200 tail-aliased decoys sharing the same outer end.
            let lfh_outer = make_local(
                b"out.bin",
                0,
                outer.len() as u32,
                outer.len() as u32,
                &outer,
            );
            let outer_data_off = lfh_outer.len() - outer.len();
            let mut a2 = lfh_outer;
            // Embed an LFH right before `inner_pos` so CD can point at the inner span.
            let inner_lfh = make_local(b"in.txt", 0, 5000, 5000, &[]);
            let inner_lfh_pos = outer_data_off + inner_pos - inner_lfh.len();
            a2[inner_lfh_pos..inner_lfh_pos + inner_lfh.len()].copy_from_slice(&inner_lfh);
            let cd_off = a2.len() as u32;
            a2.extend_from_slice(&make_cd_ex(
                b"out.bin",
                0,
                outer.len() as u32,
                outer.len() as u32,
                0,
                b"",
            ));
            a2.extend_from_slice(&make_cd_ex(
                b"in.txt",
                0,
                5000,
                5000,
                inner_lfh_pos as u32,
                b"",
            ));
            let cd_sz = a2.len() as u32 - cd_off;
            a2.extend_from_slice(&make_eocd(2, cd_sz, cd_off, b""));
            let dec2a = String::from_utf8_lossy(&zip(&a2, 8_192).unwrap()).into_owned();
            assert!(
                dec2a.contains("MARKER_PASS50_INNER_STORED_PAYLOAD"),
                "Pass-50 #2a: Section 1 inner Stored member dropped by speculative coalescing"
            );
            // Section 2 (LFH-only, no CD/EOCD): outer Stored with truncated comp pointing
            // to inner LFH, plus full uncomp spanning the outer body.
            let mut a2b = make_local(
                b"out.bin",
                0,
                (inner_pos - inner_lfh.len()) as u32,
                outer.len() as u32,
                &outer,
            );
            a2b[inner_lfh_pos..inner_lfh_pos + inner_lfh.len()].copy_from_slice(&inner_lfh);
            let dec2b = String::from_utf8_lossy(&zip(&a2b, 8_192).unwrap()).into_owned();
            assert!(
                dec2b.contains("MARKER_PASS50_INNER_STORED_PAYLOAD"),
                "Pass-50 #2b: Section 2 inner Stored member dropped by speculative coalescing"
            );
        }

        // Pass-50 #3: Early truncated EOCD (`comment_len` past EOF) before a real
        // archive followed by >128 KiB trailing data must NOT falsely mark
        // `fwd_trunc_done` and suppress the real archive.
        {
            let p3 = b"MARKER_PASS50_REAL_AFTER_TRUNC_EOCD";
            let c3 = deflate_bytes(p3, Compression::default());
            let mut a3 = Vec::new();
            // Truncated EOCD with comment_len = 65535 (extends past EOF if small, or past real archive)
            a3.extend_from_slice(b"PK\x05\x06");
            a3.extend_from_slice(&0u16.to_le_bytes());
            a3.extend_from_slice(&0u16.to_le_bytes());
            a3.extend_from_slice(&1u16.to_le_bytes());
            a3.extend_from_slice(&1u16.to_le_bytes());
            a3.extend_from_slice(&46u32.to_le_bytes());
            a3.extend_from_slice(&0u32.to_le_bytes());
            a3.extend_from_slice(&0xFFFFu16.to_le_bytes());
            let real_start = a3.len();
            a3.extend_from_slice(&make_local(
                b"r.txt",
                8,
                c3.len() as u32,
                p3.len() as u32,
                &c3,
            ));
            let cd_off = a3.len() as u32;
            a3.extend_from_slice(&make_cd_ex(
                b"r.txt",
                8,
                c3.len() as u32,
                p3.len() as u32,
                real_start as u32,
                b"",
            ));
            let cd_sz = a3.len() as u32 - cd_off;
            a3.extend_from_slice(&make_eocd(1, cd_sz, cd_off, b""));
            a3.resize(a3.len() + 140_000, b'Z');
            let dec3 = String::from_utf8_lossy(&zip(&a3, 65_536).unwrap()).into_owned();
            assert!(
                dec3.contains("MARKER_PASS50_REAL_AFTER_TRUNC_EOCD"),
                "Pass-50 #3: truncated EOCD suppressed real archive before >128 KiB trailer"
            );
        }

        // Pass-50 #4: Bit-3 DEFLATE member with unbackfilled `comp == 0` enclosing
        // a decoy CD + decoy EOCD must still be recognized as enclosing
        // (`data_len = value.len()`) so the real outer archive is extracted.
        {
            let real_p4 = b"MARKER_PASS50_OUTER_REAL_PAYLOAD";
            let real_c4 = deflate_bytes(real_p4, Compression::default());
            let mut inner_stream = stored_block(0, b"prefix");
            // Build a valid decoy LFH + CD + EOCD inside a stored DEFLATE block of outer bit-3 entry!
            let decoy_lfh = make_local(b"d.txt", 0, 4, 4, b"DECO");
            let mut decoy_zip = decoy_lfh;
            let decoy_cd_off_rel = decoy_zip.len() as u32;
            decoy_zip.extend_from_slice(&make_cd_ex(b"d.txt", 0, 4, 4, 0, b""));
            let decoy_cd_sz = decoy_zip.len() as u32 - decoy_cd_off_rel;
            decoy_zip.extend_from_slice(&make_eocd(1, decoy_cd_sz, decoy_cd_off_rel, b""));
            inner_stream.extend_from_slice(&stored_block(1, &decoy_zip));

            let mut a4 = make_local_ex(20, b"wrap.bin", 0x0008, 8, 0, 0, b"", &inner_stream);
            a4.extend_from_slice(b"PK\x07\x08");
            a4.extend_from_slice(&0u32.to_le_bytes());
            a4.extend_from_slice(&(inner_stream.len() as u32).to_le_bytes());
            a4.extend_from_slice(&((6 + decoy_zip.len()) as u32).to_le_bytes());
            let real_off = a4.len() as u32;
            a4.extend_from_slice(&make_local(
                b"real.txt",
                8,
                real_c4.len() as u32,
                real_p4.len() as u32,
                &real_c4,
            ));
            let cd_off = a4.len() as u32;
            // CD reports comp == 0 (unbackfilled bit-3) for wrap.bin!
            let mut cd_wrap = make_cd_ex(b"wrap.bin", 8, 0, 0, 0, b"");
            cd_wrap[8..10].copy_from_slice(&0x0008u16.to_le_bytes());
            a4.extend_from_slice(&cd_wrap);
            a4.extend_from_slice(&make_cd_ex(
                b"real.txt",
                8,
                real_c4.len() as u32,
                real_p4.len() as u32,
                real_off,
                b"",
            ));
            let cd_sz = a4.len() as u32 - cd_off;
            a4.extend_from_slice(&make_eocd(2, cd_sz, cd_off, b""));
            let dec4 = String::from_utf8_lossy(&zip(&a4, 65_536).unwrap()).into_owned();
            assert!(
                dec4.contains("MARKER_PASS50_OUTER_REAL_PAYLOAD"),
                "Pass-50 #4: unbackfilled bit-3 enclosing decoy EOCD masked real archive"
            );
        }

        // Pass-50 #5: 200 empty valid Stored LFHs (comp=0, uncomp=0) at start of CD
        // after prior invalid decoy EOCDs must NOT trigger 64-record throttle or
        // exhaust step_budget before reaching the real payload record.
        {
            let p5 = b"MARKER_PASS50_AFTER_200_EMPTY_LFHS";
            let c5 = deflate_bytes(p5, Compression::default());
            let mut a5 = Vec::new();
            let mut empty_offs = Vec::new();
            for i in 0..200u16 {
                empty_offs.push(a5.len() as u32);
                let name = format!("e{i}.txt");
                a5.extend_from_slice(&make_local(name.as_bytes(), 0, 0, 0, b""));
            }
            let real_off = a5.len() as u32;
            a5.extend_from_slice(&make_local(
                b"real.txt",
                8,
                c5.len() as u32,
                p5.len() as u32,
                &c5,
            ));
            let cd_off = a5.len() as u32;
            for (i, &off) in empty_offs.iter().enumerate() {
                let name = format!("e{i}.txt");
                a5.extend_from_slice(&make_cd_ex(name.as_bytes(), 0, 0, 0, off, b""));
            }
            a5.extend_from_slice(&make_cd_ex(
                b"real.txt",
                8,
                c5.len() as u32,
                p5.len() as u32,
                real_off,
                b"",
            ));
            let cd_sz = a5.len() as u32 - cd_off;
            a5.extend_from_slice(&make_eocd(201, cd_sz, cd_off, b""));
            // Append 6 invalid decoy EOCDs so `prior_fails >= 4` is triggered!
            for _ in 0..6 {
                a5.extend_from_slice(&make_eocd(1, 46, 0x7FFF_0000, b""));
            }
            let dec5 = String::from_utf8_lossy(&zip(&a5, 65_536).unwrap()).into_owned();
            assert!(
                dec5.contains("MARKER_PASS50_AFTER_200_EMPTY_LFHS"),
                "Pass-50 #5: 200 empty valid LFHs + prior_fails>=4 throttled real CD record"
            );
        }

        // Pass-50 #6: LFH with `comp = u32::MAX` and 100 chained `0x0001(sz=8)`
        // extra subheaders before the final `0x0001(sz=16)` holding real `comp64`.
        {
            let p6 = b"MARKER_PASS50_Z64_CHAIN_100_SUBHEADERS";
            let c6 = deflate_bytes(p6, Compression::default());
            let mut extra = Vec::new();
            for _ in 0..100 {
                extra.extend_from_slice(&0x0001u16.to_le_bytes());
                extra.extend_from_slice(&8u16.to_le_bytes());
                extra.extend_from_slice(&0u64.to_le_bytes());
            }
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&16u16.to_le_bytes());
            extra.extend_from_slice(&(p6.len() as u64).to_le_bytes());
            extra.extend_from_slice(&(c6.len() as u64).to_le_bytes());
            let a6 = make_local_ex(45, b"z.txt", 0, 8, u32::MAX, u32::MAX, &extra, &c6);
            let dec6 = String::from_utf8_lossy(&zip(&a6, 65_536).unwrap()).into_owned();
            assert!(
                dec6.contains("MARKER_PASS50_Z64_CHAIN_100_SUBHEADERS"),
                "Pass-50 #6: >64 chained 0x0001 LFH ZIP64 subheaders truncated real comp64"
            );
        }

        // Pass-50 #7 & #8: Pass 1 fast/slow reservation + Round-2 merge of wider
        // `paused_secondary_deflate` span into `paused_primary_deflate`.
        {
            let fast_plain = vec![b'F'; 40_000];
            let fast_c = deflate_bytes(&fast_plain, Compression::default());
            let mut slow_c = stored_block(0, b"S");
            for _ in 0..150 {
                slow_c.extend_from_slice(&stored_block(0, &[]));
            }
            slow_c.extend_from_slice(&stored_block(1, b"MARKER_PASS50_P1_SLOW_RESERVED"));
            let mut a7 = make_local(
                b"fast.txt",
                8,
                fast_c.len() as u32,
                fast_plain.len() as u32,
                &fast_c,
            );
            let slow_off = a7.len() as u32;
            a7.extend_from_slice(&make_local(
                b"slow.txt",
                8,
                slow_c.len() as u32,
                31,
                &slow_c,
            ));
            let cd_off = a7.len() as u32;
            a7.extend_from_slice(&make_cd_ex(
                b"fast.txt",
                8,
                fast_c.len() as u32,
                fast_plain.len() as u32,
                0,
                b"",
            ));
            a7.extend_from_slice(&make_cd_ex(
                b"slow.txt",
                8,
                slow_c.len() as u32,
                31,
                slow_off,
                b"",
            ));
            let cd_sz = a7.len() as u32 - cd_off;
            a7.extend_from_slice(&make_eocd(2, cd_sz, cd_off, b""));
            let dec7 = String::from_utf8_lossy(&zip(&a7, 32_768).unwrap()).into_owned();
            assert!(
                dec7.contains("MARKER_PASS50_P1_SLOW_RESERVED"),
                "Pass-50 #7: Pass 1 fast primary DEFLATE filled pass1_max and starved slow sibling"
            );
        }

        // Pass-50 #10a & #10b: DEFLATE member whose slow zero-block run begins ONLY
        // after >40 KiB of fast output (`rem2` / `def_still2` tail) must still route
        // `tail_slow` to the slow pass in BOTH Section 1 and Section 2.
        {
            let mut tail_slow_c = deflate_bytes(&vec![b'T'; 45_000], Compression::default());
            // Strip BFINAL bit from the first block by building with stored_block chunks instead:
            tail_slow_c.clear();
            for _ in 0..45 {
                tail_slow_c.extend_from_slice(&stored_block(0, &[b'T'; 1000]));
            }
            for _ in 0..150 {
                tail_slow_c.extend_from_slice(&stored_block(0, &[]));
            }
            tail_slow_c.extend_from_slice(&stored_block(1, b"MARKER_PASS50_TAIL_SLOW_PAYLOAD"));
            // Section 2 (LFH-only)
            let a10b = make_local(b"ts.txt", 8, tail_slow_c.len() as u32, 45_031, &tail_slow_c);
            let dec10b = String::from_utf8_lossy(&zip(&a10b, 65_536).unwrap()).into_owned();
            assert!(
                dec10b.contains("MARKER_PASS50_TAIL_SLOW_PAYLOAD"),
                "Pass-50 #10b: Section 2 def_still2 tail slow transition dropped payload"
            );
            // Section 1 (CD-backed)
            let mut a10a = a10b;
            let cd_off = a10a.len() as u32;
            a10a.extend_from_slice(&make_cd_ex(
                b"ts.txt",
                8,
                tail_slow_c.len() as u32,
                45_031,
                0,
                b"",
            ));
            let cd_sz = a10a.len() as u32 - cd_off;
            a10a.extend_from_slice(&make_eocd(1, cd_sz, cd_off, b""));
            let dec10a = String::from_utf8_lossy(&zip(&a10a, 65_536).unwrap()).into_owned();
            assert!(
                dec10a.contains("MARKER_PASS50_TAIL_SLOW_PAYLOAD"),
                "Pass-50 #10a: Section 1 rem2 tail slow transition dropped payload"
            );
        }

        // Pass-50 #11: Section 2 bit-3 DEFLATE bomb (`bit3_outfull`) when an earlier
        // Stored alt is queued in `pending_offsets` must preserve `unverified_scan_from`
        // and drain it even if the pending branch ends with `found_next.is_none()`.
        {
            let bomb11 = deflate_bytes(&vec![b'B'; 280_000], Compression::default());
            let p11 = deflate_bytes(
                b"MARKER_PASS50_UNVERIFIED_AFTER_PENDING",
                Compression::default(),
            );
            let mut a11 = Vec::new();
            // Entry 0: Stored with comp=4 != uncomp=40 -> queues alt at `data_at + 40` into `pending_offsets`
            // (after `bomb11` starts, wait: place comp=4 pointing right to bit-3 bomb LFH, uncomp pointing past EOF or junk!)
            let mut s0_body = vec![b'X'; 4];
            let bomb_lfh = make_local_ex(20, b"b", 0x0008, 8, 0, 0, b"", &bomb11);
            let real_lfh = make_local(b"real.txt", 8, p11.len() as u32, 38, &p11);
            let tail_junk_off = 4 + bomb_lfh.len() + real_lfh.len();
            // Entry 0 has comp=4 (advances to bomb_lfh), uncomp=tail_junk_off (enqueues alt at tail junk -> found_next=None!)
            s0_body.extend_from_slice(&bomb_lfh);
            s0_body.extend_from_slice(&real_lfh);
            s0_body.extend_from_slice(&[b'J'; 32]);
            a11.extend_from_slice(&make_local(b"s0", 0, 4, tail_junk_off as u32, &s0_body));
            let dec11 = String::from_utf8_lossy(&zip(&a11, 65_536).unwrap()).into_owned();
            assert!(
                dec11.contains("MARKER_PASS50_UNVERIFIED_AFTER_PENDING"),
                "Pass-50 #11: pending_offsets jump dropped bit3_outfull unverified_scan_from"
            );
        }

        // Pass-50 #12: 5,000 bogus `PK\x07\x08` signatures before a real bit-3 Stored
        // member + trailing real DEFLATE member must not starve or blind `find_bit3_dd`.
        {
            let p12_0 = b"MARKER_PASS50_BIT3_STORED_DD";
            let p12_1 = deflate_bytes(b"MARKER_PASS50_AFTER_5000_FAKE_DDS", Compression::default());
            let mut payload12 = Vec::with_capacity(5_000 * 16 + p12_0.len());
            for _ in 0..5_000 {
                payload12.extend_from_slice(b"PK\x07\x08");
                payload12.extend_from_slice(&0u32.to_le_bytes());
                payload12.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // wrong comp32
                payload12.extend_from_slice(&0u32.to_le_bytes());
            }
            payload12.extend_from_slice(p12_0);
            let mut a12 = make_local_ex(20, b"b3.bin", 0x0008, 0, 0, 0, b"", &payload12);
            a12.extend_from_slice(b"PK\x07\x08");
            a12.extend_from_slice(&0u32.to_le_bytes());
            a12.extend_from_slice(&(payload12.len() as u32).to_le_bytes());
            a12.extend_from_slice(&(payload12.len() as u32).to_le_bytes());
            a12.extend_from_slice(&make_local(b"real.txt", 8, p12_1.len() as u32, 33, &p12_1));
            let t0 = std::time::Instant::now();
            let dec12 = String::from_utf8_lossy(&zip(&a12, 65_536).unwrap()).into_owned();
            let elapsed = t0.elapsed();
            assert!(
                dec12.contains("MARKER_PASS50_AFTER_5000_FAKE_DDS"),
                "Pass-50 #12: 5,000 bogus PK\\x07\\x08 starved or blinded find_bit3_dd"
            );
            assert!(
                elapsed.as_millis() < 500,
                "Pass-50 #12: find_bit3_dd over 5,000 bogus DDs was too slow ({elapsed:?})"
            );
        }

        // Pass-50 #13: 2,000 decoy `BTYPE=01` empty-window back-ref (`0x02, 0x02`) LFHs
        // + 200 valid-header-then-corrupt DEFLATE decoys + a `comp=1` decoy pointing at
        // the real stream before the real DEFLATE LFH must stay fast and extract payload.
        {
            let p13 = b"MARKER_PASS50_SURVIVES_SFX_PROBE_FLOOD";
            let c13 = deflate_bytes(p13, Compression::default());
            let mut a13 = vec![b'P'; 16];
            for _ in 0..2_000 {
                // `0x02, 0x02`: BFINAL=0, BTYPE=01, first symbol=257 (length back-ref on empty window)
                a13.extend_from_slice(&make_local(b"d", 8, 2, 10, &[0x02, 0x02]));
            }
            // Add valid-header-then-corrupt BTYPE=01 streams (literal 'A' then illegal dist=30)
            for _ in 0..200 {
                a13.extend_from_slice(&make_local(
                    b"e",
                    8,
                    8,
                    10,
                    &[0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
                ));
            }
            // Pad to a fresh 1 KiB block before the real LFH
            let pad = 1024 - (a13.len() % 1024);
            a13.resize(a13.len() + pad, b'Q');
            let real_lfh13 = make_local(b"r.txt", 8, c13.len() as u32, p13.len() as u32, &c13);
            let decoy_xl = (real_lfh13.len() - c13.len()) as u16;
            let mut decoy13 = Vec::new();
            decoy13.extend_from_slice(b"PK\x03\x04");
            decoy13.extend_from_slice(&20u16.to_le_bytes());
            decoy13.extend_from_slice(&0u16.to_le_bytes());
            decoy13.extend_from_slice(&8u16.to_le_bytes());
            decoy13.extend_from_slice(&[0u8; 8]);
            decoy13.extend_from_slice(&1u32.to_le_bytes()); // comp=1 decoy
            decoy13.extend_from_slice(&(p13.len() as u32).to_le_bytes());
            decoy13.extend_from_slice(&1u16.to_le_bytes());
            decoy13.extend_from_slice(&decoy_xl.to_le_bytes());
            decoy13.extend_from_slice(b"x");
            a13.extend_from_slice(&decoy13);
            a13.extend_from_slice(&real_lfh13);
            let t0 = std::time::Instant::now();
            let dec13 = String::from_utf8_lossy(&zip(&a13, 65_536).unwrap()).into_owned();
            let elapsed = t0.elapsed();
            assert!(
                dec13.contains("MARKER_PASS50_SURVIVES_SFX_PROBE_FLOOD"),
                "Pass-50 #13: SFX decoy probe flood starved or poisoned real DEFLATE LFH"
            );
            assert!(
                elapsed.as_millis() < 500,
                "Pass-50 #13: SFX probe flood took too long ({elapsed:?})"
            );
        }

        // Pass-50 #14: Section 1 Pass 0 with 80 overlapping zero-yield decoy CD entries
        // sharing a 1 KiB block with a real primary DEFLATE member must stay bounded
        // via BlockBudget and still extract the real primary member.
        {
            let p14 = b"MARKER_PASS50_PASS0_REAL_PRIMARY";
            let c14 = deflate_bytes(p14, Compression::default());
            let mut a14 = Vec::new();
            let mut decoy_offs = Vec::new();
            // 80 overlapping decoy LFHs with 200-byte zero-producing streams
            let mut z_decoy = Vec::new();
            for _ in 0..40 {
                z_decoy.extend_from_slice(&stored_block(0, &[]));
            }
            z_decoy.extend_from_slice(&stored_block(1, &[]));
            for i in 0..80u16 {
                decoy_offs.push(a14.len() as u32);
                let name = format!("z{i}");
                a14.extend_from_slice(&make_local(
                    name.as_bytes(),
                    8,
                    z_decoy.len() as u32,
                    0,
                    &z_decoy,
                ));
            }
            let real_off = a14.len() as u32;
            a14.extend_from_slice(&make_local(
                b"real.txt",
                8,
                c14.len() as u32,
                p14.len() as u32,
                &c14,
            ));
            let cd_off = a14.len() as u32;
            for (i, &off) in decoy_offs.iter().enumerate() {
                let name = format!("z{i}");
                a14.extend_from_slice(&make_cd_ex(
                    name.as_bytes(),
                    8,
                    z_decoy.len() as u32,
                    0,
                    off,
                    b"",
                ));
            }
            a14.extend_from_slice(&make_cd_ex(
                b"real.txt",
                8,
                c14.len() as u32,
                p14.len() as u32,
                real_off,
                b"",
            ));
            let cd_sz = a14.len() as u32 - cd_off;
            a14.extend_from_slice(&make_eocd(81, cd_sz, cd_off, b""));
            let dec14 = String::from_utf8_lossy(&zip(&a14, 65_536).unwrap()).into_owned();
            assert!(
                dec14.contains("MARKER_PASS50_PASS0_REAL_PRIMARY"),
                "Pass-50 #14: Pass 0 overlapping decoys dropped real primary member"
            );
        }
    }

    #[test]
    fn zip_pass51_regressions() {
        use flate2::{Compression, write::DeflateEncoder};
        use std::io::Write;

        let deflate_bytes = |data: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = DeflateEncoder::new(Vec::new(), level);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let stored_block = |bfinal: u8, data: &[u8]| -> Vec<u8> {
            let len = data.len() as u16;
            let mut out = Vec::with_capacity(5 + data.len());
            out.push(bfinal & 1);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(data);
            out
        };
        let make_local_ex = |ver: u16,
                             name: &[u8],
                             flags: u16,
                             method: u16,
                             comp: u32,
                             uncomp: u32,
                             extra: &[u8],
                             data: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&ver.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v.extend_from_slice(data);
            v
        };
        let make_local = |name: &[u8], method: u16, comp: u32, uncomp: u32, data: &[u8]| {
            make_local_ex(20, name, 0, method, comp, uncomp, b"", data)
        };
        let make_cd_ex = |name: &[u8],
                          flags: u16,
                          method: u16,
                          comp: u32,
                          uncomp: u32,
                          local_off: u32,
                          extra: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0u8; 8]);
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&local_off.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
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

        // Pass-51 #1 & #20: `PK\x03\x04` at offset 0..3 must never underflow
        // `p - 4` in `marker_pos_7z_span`, and `zip(buf, 0)` must return `None`.
        {
            let p1 = b"MARKER_PASS51_NO_UNDERFLOW";
            let mut a1 = make_local(b"a.txt", 0, p1.len() as u32, p1.len() as u32, p1);
            let cd_off = a1.len() as u32;
            a1.extend_from_slice(&make_cd_ex(
                b"a.txt",
                0,
                0,
                p1.len() as u32,
                p1.len() as u32,
                0,
                b"",
            ));
            let cd_sz = a1.len() as u32 - cd_off;
            a1.extend_from_slice(&make_eocd(1, cd_sz, cd_off, b""));
            assert!(
                zip(&a1, 0).is_none(),
                "Pass-51 #20: max == 0 must return None"
            );
            let dec1 = String::from_utf8_lossy(&zip(&a1, 4096).unwrap()).into_owned();
            assert!(dec1.contains("MARKER_PASS51_NO_UNDERFLOW"));

            // Also test EOCD-less Section 2 with `max == 0`.
            let sfx_only = make_local(b"b.txt", 0, p1.len() as u32, p1.len() as u32, p1);
            assert!(
                zip(&sfx_only, 0).is_none(),
                "Pass-51 #20: Section 2 max == 0 must return None"
            );
        }

        // Pass-51 #2: Valid multi-block DEFLATE whose second block is BTYPE=01
        // starting immediately with a length back-reference (sym 257) into the
        // first block's window must NOT be rejected by `prevalidate_deflate_block_head`.
        {
            // Block 0 (non-final stored): "PASS51_BTYPE01_"
            // Block 1 (final fixed Huffman): sym 257 (len=3), dist=15 (code 7 + 2 extra bits = 2),
            // then literal '!' (code 33+48=81), then EOB (sym 256).
            let mut stream = stored_block(0, b"PASS51_BTYPE01_");
            // Build block 1 bits LSB-first:
            let mut bits: u64 = 0;
            let mut nbits: u32 = 0;
            let push_lsb = |bits: &mut u64, nbits: &mut u32, val: u64, count: u32| {
                *bits |= val << *nbits;
                *nbits += count;
            };
            let push_msb = |bits: &mut u64, nbits: &mut u32, val: u64, count: u32| {
                for i in (0..count).rev() {
                    *bits |= ((val >> i) & 1) << *nbits;
                    *nbits += 1;
                }
            };
            push_lsb(&mut bits, &mut nbits, 1, 1); // BFINAL = 1
            push_lsb(&mut bits, &mut nbits, 1, 2); // BTYPE = 01 (fixed)
            // sym 257 = length 3 -> 7-bit MSB-first code 0000001 (1)
            push_msb(&mut bits, &mut nbits, 1, 7);
            // distance 15 -> dist code 7 (base 13, 2 extra bits, extra = 2): 5-bit MSB-first 7
            push_msb(&mut bits, &mut nbits, 7, 5);
            push_lsb(&mut bits, &mut nbits, 2, 2);
            // literal '!' (33) -> 8-bit MSB-first 33 + 48 = 81
            push_msb(&mut bits, &mut nbits, 81, 8);
            // EOB (sym 256) -> 7-bit MSB-first 0
            push_msb(&mut bits, &mut nbits, 0, 7);
            let nbytes = nbits.div_ceil(8) as usize;
            for i in 0..nbytes {
                stream.push(((bits >> (i * 8)) & 0xFF) as u8);
            }
            // Verify stream starts directly with a valid BTYPE=01 back-ref on block 1,
            // and place inside a ZIP archive (both Section 2 SFX and Section 1 CD).
            let a2 = make_local(b"backref.txt", 8, stream.len() as u32, 19, &stream);
            let dec2 = String::from_utf8_lossy(&zip(&a2, 4096).unwrap()).into_owned();
            assert!(
                dec2.contains("PASS51_BTYPE01_PAS!"),
                "Pass-51 #2: multi-block BTYPE=01 back-ref rejected; got {dec2:?}"
            );
            // Also verify `prevalidate_deflate_block_head` directly on block 1 (accepts sym 257, rejects sym 286).
            let blk1_off = stored_block(0, b"PASS51_BTYPE01_").len();
            assert!(
                prevalidate_deflate_block_head(&stream, blk1_off, 0).is_none(),
                "Pass-51 #2: valid BTYPE=01 back-ref sym 257 must not be rejected"
            );
            assert!(
                prevalidate_deflate_block_head(&[0x1A, 0x03], 0, 0) == Some(InflateStatus::Error),
                "Pass-51 #2: RFC-1951 reserved symbol 286 must still be rejected in O(1)"
            );
        }

        // Pass-51 #3: Pure-sentinel `0x0001` ZIP64 LFH extra blocks followed by
        // real ZIP64 size + stepping LFHs over a chain of 0x0001 blocks must
        // resolve the real size in O(log K) without freezing at U32_MAX.
        {
            let payload3 = b"MARKER_PASS51_LFH_Z64_SENTINEL_CHAIN";
            let mut extra3 = Vec::new();
            // 40 pure-sentinel 0x0001 blocks (`0xFFFF_FFFF` uncomp & comp)
            for _ in 0..40 {
                extra3.extend_from_slice(&0x0001u16.to_le_bytes());
                extra3.extend_from_slice(&16u16.to_le_bytes());
                extra3.extend_from_slice(&(u32::MAX as u64).to_le_bytes());
                extra3.extend_from_slice(&(u32::MAX as u64).to_le_bytes());
            }
            // Final real 0x0001 block
            extra3.extend_from_slice(&0x0001u16.to_le_bytes());
            extra3.extend_from_slice(&16u16.to_le_bytes());
            extra3.extend_from_slice(&(payload3.len() as u64).to_le_bytes());
            extra3.extend_from_slice(&(payload3.len() as u64).to_le_bytes());
            let mut a3 = make_local_ex(45, b"z64.txt", 0, 0, u32::MAX, u32::MAX, &extra3, payload3);
            let cd_off = a3.len() as u32;
            a3.extend_from_slice(&make_cd_ex(b"z64.txt", 0, 0, u32::MAX, u32::MAX, 0, b""));
            let cd_sz = a3.len() as u32 - cd_off;
            a3.extend_from_slice(&make_eocd(1, cd_sz, cd_off, b""));
            let dec3 = String::from_utf8_lossy(&zip(&a3, 4096).unwrap()).into_owned();
            assert!(
                dec3.contains("MARKER_PASS51_LFH_Z64_SENTINEL_CHAIN"),
                "Pass-51 #3: sentinel 0x0001 extra blocks froze resolve_lfh_z64; got {dec3:?}"
            );
        }

        // Pass-51 #4: EOCD embedded inside an unbackfilled `bit3` DEFLATE
        // member (`eff_comp == 0`) with a signed Data Descriptor followed by
        // the real outer EOCD must resolve the real outer entry cleanly.
        {
            let inner_decoy_eocd = make_eocd(0, 0, 0, b"");
            let mut inner_plain = b"INNER_FILLER_".to_vec();
            inner_plain.extend_from_slice(&inner_decoy_eocd);
            inner_plain.extend_from_slice(b"_TAIL");
            // Store uncompressed DEFLATE block so raw `PK\x05\x06` bytes appear verbatim inside the bit3 stream!
            let inner_def = stored_block(1, &inner_plain);
            let outer_payload = b"MARKER_PASS51_BIT3_OUTER_ENTRY";
            let mut a4 = Vec::new();
            let off0 = a4.len() as u32;
            a4.extend_from_slice(&make_local_ex(
                20,
                b"bit3.bin",
                0x0008,
                8,
                0,
                0,
                b"",
                &inner_def,
            ));
            // Signed PK\x07\x08 data descriptor
            a4.extend_from_slice(b"PK\x07\x08");
            a4.extend_from_slice(&0u32.to_le_bytes());
            a4.extend_from_slice(&(inner_def.len() as u32).to_le_bytes());
            a4.extend_from_slice(&(inner_plain.len() as u32).to_le_bytes());
            let off1 = a4.len() as u32;
            a4.extend_from_slice(&make_local(
                b"outer.txt",
                0,
                outer_payload.len() as u32,
                outer_payload.len() as u32,
                outer_payload,
            ));
            let cd_off = a4.len() as u32;
            a4.extend_from_slice(&make_cd_ex(b"bit3.bin", 0x0008, 8, 0, 0, off0, b""));
            a4.extend_from_slice(&make_cd_ex(
                b"outer.txt",
                0,
                0,
                outer_payload.len() as u32,
                outer_payload.len() as u32,
                off1,
                b"",
            ));
            let cd_sz = a4.len() as u32 - cd_off;
            a4.extend_from_slice(&make_eocd(2, cd_sz, cd_off, b""));
            let dec4 = String::from_utf8_lossy(&zip(&a4, 8192).unwrap()).into_owned();
            assert!(
                dec4.contains("MARKER_PASS51_BIT3_OUTER_ENTRY"),
                "Pass-51 #4: unbackfilled bit3 DEFLATE self-interior EOCD hid outer entry"
            );
        }

        // Pass-51 #6: Earlier decoy EOCD inside a Stored entry referencing the
        // outer CD must NOT poison `enclosing_seen` for the later real EOCD.
        {
            let target6 = b"MARKER_PASS51_ENCLOSING_SEEN_REAL_EOCD";
            // Build an outer archive whose Stored member contains a decoy EOCD
            // pointing at the SAME outer CD `(cd_start, base=0, cd_end)`.
            let mut body6 = vec![b'A'; 32];
            let decoy_eocd_pos_in_body = body6.len();
            body6.extend_from_slice(&[0u8; 22]); // placeholder for decoy EOCD
            body6.extend_from_slice(target6);
            let lfh6 = make_local(
                b"wrap.bin",
                0,
                body6.len() as u32,
                body6.len() as u32,
                &body6,
            );
            let cd_off6 = lfh6.len() as u32;
            let cd6 = make_cd_ex(
                b"wrap.bin",
                0,
                0,
                body6.len() as u32,
                body6.len() as u32,
                0,
                b"",
            );
            let real_eocd6 = make_eocd(1, cd6.len() as u32, cd_off6, b"");
            let mut a6 = lfh6;
            let hdr_len = 30 + b"wrap.bin".len();
            a6[hdr_len + decoy_eocd_pos_in_body..hdr_len + decoy_eocd_pos_in_body + 22]
                .copy_from_slice(&real_eocd6);
            a6.extend_from_slice(&cd6);
            a6.extend_from_slice(&real_eocd6);
            let dec6 = String::from_utf8_lossy(&zip(&a6, 8192).unwrap()).into_owned();
            assert!(
                dec6.contains("MARKER_PASS51_ENCLOSING_SEEN_REAL_EOCD"),
                "Pass-51 #6: earlier self-interior decoy EOCD poisoned enclosing_seen"
            );
        }

        // Pass-51 #5 & #7: 80 matched empty-LFH CD records + 5 bad records
        // before a real entry must not trigger premature `step >= 64` throttle.
        {
            let p5 = b"MARKER_PASS51_AFTER_EMPTY_LFH_AND_FAILS";
            let mut a5 = Vec::new();
            let mut empty_offs = Vec::new();
            for i in 0..80u16 {
                empty_offs.push(a5.len() as u32);
                let nm = format!("e{i}");
                a5.extend_from_slice(&make_local(nm.as_bytes(), 0, 0, 0, b""));
            }
            let real_off5 = a5.len() as u32;
            a5.extend_from_slice(&make_local(
                b"real.txt",
                0,
                p5.len() as u32,
                p5.len() as u32,
                p5,
            ));
            let cd_off5 = a5.len() as u32;
            for (i, &off) in empty_offs.iter().enumerate() {
                let nm = format!("e{i}");
                a5.extend_from_slice(&make_cd_ex(nm.as_bytes(), 0, 0, 0, 0, off, b""));
            }
            for i in 0..5u16 {
                let nm = format!("bad{i}");
                a5.extend_from_slice(&make_cd_ex(nm.as_bytes(), 0, 0, 10, 10, 999_999, b""));
            }
            a5.extend_from_slice(&make_cd_ex(
                b"real.txt",
                0,
                0,
                p5.len() as u32,
                p5.len() as u32,
                real_off5,
                b"",
            ));
            let cd_sz5 = a5.len() as u32 - cd_off5;
            a5.extend_from_slice(&make_eocd(86, cd_sz5, cd_off5, b""));
            let dec5 = String::from_utf8_lossy(&zip(&a5, 8192).unwrap()).into_owned();
            assert!(
                dec5.contains("MARKER_PASS51_AFTER_EMPTY_LFH_AND_FAILS"),
                "Pass-51 #5/#7: empty LFH refund + 5 bad records throttled real entry"
            );
        }

        // Pass-51 #8: Seam-spanning Stored marker straddling adjacent inner
        // spans `A=[0..256), B=[256..400)` inside outer `T=[0..400)` must be
        // emitted contiguously in BOTH Section 1 and Section 2.
        {
            let mut blob8 = vec![b'X'; 400];
            // Place `PK\x03\x04` right at offset 256 inside the seam marker so
            // `is_zip_boundary(data_t + 256)` is true for Section 2 SFX discovery too.
            let seam = b"MARKER_PASS51_SEPK\x03\x04AM_STRADDLE_256";
            blob8[240..240 + seam.len()].copy_from_slice(seam);
            let mut s1 = Vec::new();
            let lfh_t = make_local(b"t", 0, 400, 400, &blob8);
            let lfh_t_hdr = 30 + 1;
            let lfh_b_len = 30 + 1;
            // Prefix with a 1-byte pad so A=(data_t-1..data_t+256), T=(data_t..data_t+400), B=(data_t+256..data_t+400)
            // have distinct start offsets (`sec2_stored_by_start` keeps all three).
            let off_a = s1.len() as u32;
            let a_xl = (lfh_b_len + lfh_t_hdr - 1) as u16;
            s1.extend_from_slice(&make_local_ex(20, b"a", 0, 0, 257, 257, b"", b""));
            let a_hdr_len = s1.len();
            s1[a_hdr_len - 3..a_hdr_len - 1].copy_from_slice(&a_xl.to_le_bytes());
            let off_b = s1.len() as u32;
            let b_xl = (lfh_t_hdr + 256) as u16;
            s1.extend_from_slice(&make_local_ex(20, b"b", 0, 0, 144, 144, b"", b""));
            let b_hdr_len = s1.len();
            s1[b_hdr_len - 3..b_hdr_len - 1].copy_from_slice(&b_xl.to_le_bytes());
            let off_t = s1.len() as u32;
            s1.extend_from_slice(&lfh_t);
            let cd_off8 = s1.len() as u32;
            s1.extend_from_slice(&make_cd_ex(b"a", 0, 0, 257, 257, off_a, b""));
            s1.extend_from_slice(&make_cd_ex(b"b", 0, 0, 144, 144, off_b, b""));
            s1.extend_from_slice(&make_cd_ex(b"t", 0, 0, 400, 400, off_t, b""));
            let cd_sz8 = s1.len() as u32 - cd_off8;
            s1.extend_from_slice(&make_eocd(3, cd_sz8, cd_off8, b""));
            let dec8_s1 = zip(&s1, 4096).unwrap();
            assert!(
                dec8_s1.windows(seam.len()).any(|w| w == seam),
                "Pass-51 #8 (Section 1): seam-spanning Stored marker split across adjacent runs"
            );
            // Section 2 (EOCD-less): prepend a 0-byte bit3 Stored LFH + matching
            // 16-byte DD so Phase A enters `in_unverified_stream` and discovers A, B, T.
            let mut s2_only = make_local_ex(20, b"0", 0x0008, 0, 0, 0, b"", b"");
            s2_only.extend_from_slice(b"PK\x07\x08");
            s2_only.extend_from_slice(&[0u8; 12]);
            s2_only.extend_from_slice(&s1[..cd_off8 as usize]);
            let dec8_s2 = zip(&s2_only, 4096).unwrap();
            assert!(
                dec8_s2.windows(seam.len()).any(|w| w == seam),
                "Pass-51 #8 (Section 2): seam-spanning Stored marker split across adjacent runs"
            );
        }

        // Pass-51 #10: `peel_deflate_entries` with small `max` must never
        // exceed `max` and must divide quota fairly even when `max / n < 64`.
        {
            let mut a10 = Vec::new();
            let mut offs10 = Vec::new();
            let mut lens10 = Vec::new();
            for i in 0..8u8 {
                let p = vec![b'A' + i; 128];
                let c = deflate_bytes(&p, Compression::default());
                offs10.push(a10.len() as u32);
                lens10.push(c.len() as u32);
                let nm = format!("f{i}");
                a10.extend_from_slice(&make_local(nm.as_bytes(), 8, c.len() as u32, 128, &c));
            }
            let cd_off10 = a10.len() as u32;
            for i in 0..8usize {
                let nm = format!("f{i}");
                a10.extend_from_slice(&make_cd_ex(
                    nm.as_bytes(),
                    0,
                    8,
                    lens10[i],
                    128,
                    offs10[i],
                    b"",
                ));
            }
            let cd_sz10 = a10.len() as u32 - cd_off10;
            a10.extend_from_slice(&make_eocd(8, cd_sz10, cd_off10, b""));
            let out10 = zip(&a10, 64).unwrap();
            assert!(
                out10.len() <= 64,
                "Pass-51 #10: output {} exceeded max 64",
                out10.len()
            );
            // Verify entries beyond the first got bytes (not all 64 consumed by entry 0).
            assert!(
                out10.contains(&b'A') && out10.contains(&b'H'),
                "Pass-51 #10: fair_entry_cap starved trailing entries under small max"
            );
        }

        // Pass-51 #14: Section 2 resync over 600 visited LFH clusters stays
        // strictly linear (`cleared_sfx`) and extracts the trailing entry.
        {
            let mut a14 = Vec::new();
            for i in 0..600u16 {
                let nm = format!("v{i}");
                a14.extend_from_slice(&make_local(nm.as_bytes(), 0, 4, 4, b"ABCD"));
            }
            // Insert 20 non-ZIP gap chunks (triggers resync hops past visited LFHs)
            a14.extend_from_slice(b"NO_ZIP_GAP_BYTES_1234567890");
            let p14 = b"MARKER_PASS51_LINEAR_RESYNC";
            a14.extend_from_slice(&make_local(
                b"end.txt",
                0,
                p14.len() as u32,
                p14.len() as u32,
                p14,
            ));
            let t0 = std::time::Instant::now();
            let dec14 = String::from_utf8_lossy(&zip(&a14, 65_536).unwrap()).into_owned();
            let elapsed = t0.elapsed();
            assert!(
                dec14.contains("MARKER_PASS51_LINEAR_RESYNC"),
                "Pass-51 #14: trailing entry missed after resync"
            );
            assert!(
                elapsed.as_millis() < 250,
                "Pass-51 #14: Section 2 resync took too long ({elapsed:?})"
            );
        }

        // Pass-51 #16: Section 2 abnormal break (`exact_end > value.len()`)
        // landing on a decoy CD header (`PK\x01\x02`) while `pending_offsets`
        // is non-empty must preserve `resume_pos` into `unverified_scan_from`.
        {
            let p16_mid = b"MARKER_PASS51_AFTER_DECOY_CD_BREAK";
            let p16_end = b"MARKER_PASS51_PENDING_TARGET";
            let mut a16 = Vec::new();
            // Entry 0: Stored non-bit3 with dual valid lengths (`comp` -> Entry 1, `uncomp` -> Entry 3)
            // so `pending_offsets` has Entry 3 queued when Entry 1 runs!
            let e1_body = {
                let mut v = Vec::new();
                // Decoy CD header right at Entry 1's `data_at`
                v.extend_from_slice(b"PK\x01\x02");
                v.extend_from_slice(&[0u8; 42]);
                v.extend_from_slice(&make_local(
                    b"mid.txt",
                    0,
                    p16_mid.len() as u32,
                    p16_mid.len() as u32,
                    p16_mid,
                ));
                v
            };
            // Entry 1 has over-reported compressed size (`999_999`) -> abnormal_break with `at = data_at` pointing at `PK\x01\x02`!
            let e1 = make_local(b"e1", 0, 999_999, 999_999, &e1_body);
            let e3 = make_local(
                b"e3",
                0,
                p16_end.len() as u32,
                p16_end.len() as u32,
                p16_end,
            );
            // Entry 0: `comp = 4` (advances to Entry 1), `uncomp = 4 + e1.len()` (enqueues Entry 3 in `pending_offsets`!)
            let e0 = make_local(b"e0", 0, 4, (4 + e1.len()) as u32, b"XXXX");
            a16.extend_from_slice(&e0);
            a16.extend_from_slice(&e1);
            a16.extend_from_slice(&e3);
            let dec16 = String::from_utf8_lossy(&zip(&a16, 16_384).unwrap()).into_owned();
            assert!(
                dec16.contains("MARKER_PASS51_AFTER_DECOY_CD_BREAK")
                    && dec16.contains("MARKER_PASS51_PENDING_TARGET"),
                "Pass-51 #16: abnormal_break on decoy CD header dropped mid entry; got {dec16:?}"
            );
        }

        // Pass-51 #17 & #18: Section 2 `bit3 && method == 0` with:
        // (a) SFX preamble + backfilled size + 16-byte DD (`e + 16` boundary),
        // (b) embedded decoy `PK\x07\x08` (`comp == span, uncomp != span`) AND
        //     embedded matching decoy DD before the real later DD.
        {
            let p18_after = b"MARKER_PASS51_BIT3_STORED_PAST_DECOY_DD";
            let p18_next = b"MARKER_PASS51_BIT3_STORED_NEXT_ENTRY";
            let mut body18 = b"HEAD_DATA_".to_vec();
            // Decoy 1: comp == span (10), uncomp == 0 (mismatched -> rejected by stored_dd index)
            let span1 = body18.len() as u32;
            body18.extend_from_slice(b"PK\x07\x08");
            body18.extend_from_slice(&0u32.to_le_bytes());
            body18.extend_from_slice(&span1.to_le_bytes());
            body18.extend_from_slice(&0u32.to_le_bytes());
            // Fake LFH boundary right after decoy 1 so `is_zip_boundary(i + 16)` is true!
            body18.extend_from_slice(b"PK\x03\x04_NOT_END_");
            // Decoy 2: comp == uncomp == span2 followed by PK\x03\x04 boundary, BEFORE real payload + real DD!
            let span2 = body18.len() as u32;
            body18.extend_from_slice(b"PK\x07\x08");
            body18.extend_from_slice(&0u32.to_le_bytes());
            body18.extend_from_slice(&span2.to_le_bytes());
            body18.extend_from_slice(&span2.to_le_bytes());
            body18.extend_from_slice(b"PK\x03\x04");
            body18.extend_from_slice(p18_after);
            let total_span = body18.len() as u32;
            let mut a18 = b"SFX_PREAMBLE_12345".to_vec();
            a18.extend_from_slice(&make_local_ex(20, b"s.bin", 0x0008, 0, 0, 0, b"", &body18));
            // Real trailing DD (comp == uncomp == total_span)
            a18.extend_from_slice(b"PK\x07\x08");
            a18.extend_from_slice(&0u32.to_le_bytes());
            a18.extend_from_slice(&total_span.to_le_bytes());
            a18.extend_from_slice(&total_span.to_le_bytes());
            a18.extend_from_slice(&make_local(
                b"next.txt",
                0,
                p18_next.len() as u32,
                p18_next.len() as u32,
                p18_next,
            ));
            let dec18 = String::from_utf8_lossy(&zip(&a18, 16_384).unwrap()).into_owned();
            assert!(
                dec18.contains("MARKER_PASS51_BIT3_STORED_PAST_DECOY_DD")
                    && dec18.contains("MARKER_PASS51_BIT3_STORED_NEXT_ENTRY"),
                "Pass-51 #18: decoy PK\\x07\\x08 truncated bit3 Stored entry; got {dec18:?}"
            );

            // Pass-51 #17a: SFX preamble + backfilled `bit3 && method == 0` with unsigned 12-byte DD (`e + 12` boundary).
            let p17 = b"MARKER_PASS51_SFX_BIT3_STORED_BACKFILL";
            let mut a17 = b"SFX_HDR_PAD".to_vec();
            a17.extend_from_slice(&make_local_ex(
                20,
                b"bf.txt",
                0x0008,
                0,
                p17.len() as u32,
                p17.len() as u32,
                b"",
                p17,
            ));
            a17.extend_from_slice(&0u32.to_le_bytes());
            a17.extend_from_slice(&(p17.len() as u32).to_le_bytes());
            a17.extend_from_slice(&(p17.len() as u32).to_le_bytes());
            let dec17 = String::from_utf8_lossy(&zip(&a17, 4096).unwrap()).into_owned();
            assert!(
                dec17.contains("MARKER_PASS51_SFX_BIT3_STORED_BACKFILL"),
                "Pass-51 #17: find_sfx_local missed backfilled bit3 Stored LFH with DD boundary"
            );
        }

        // Pass-51 #19: Section 2 `bit3 && method == 8` with 300 tiny entries
        // following one 40 KiB entry must NOT prematurely exhaust `disc_out_rem`
        // via stale `probe_dec.total_out()`.
        {
            let big19 = vec![b'B'; 40_000];
            let big19_def = deflate_bytes(&big19, Compression::default());
            let mut a19 = Vec::new();
            a19.extend_from_slice(&make_local_ex(20, b"big", 0x0008, 8, 0, 0, b"", &big19_def));
            a19.extend_from_slice(b"PK\x07\x08");
            a19.extend_from_slice(&0u32.to_le_bytes());
            a19.extend_from_slice(&(big19_def.len() as u32).to_le_bytes());
            a19.extend_from_slice(&(big19.len() as u32).to_le_bytes());
            let tiny_def = deflate_bytes(b"ok", Compression::default());
            for i in 0..300u16 {
                let nm = format!("t{i}");
                a19.extend_from_slice(&make_local_ex(
                    20,
                    nm.as_bytes(),
                    0x0008,
                    8,
                    0,
                    0,
                    b"",
                    &tiny_def,
                ));
                a19.extend_from_slice(b"PK\x07\x08");
                a19.extend_from_slice(&0u32.to_le_bytes());
                a19.extend_from_slice(&(tiny_def.len() as u32).to_le_bytes());
                a19.extend_from_slice(&2u32.to_le_bytes());
            }
            let tail19 = b"MARKER_PASS51_AFTER_300_BIT3_SMALL";
            let tail19_def = deflate_bytes(tail19, Compression::default());
            a19.extend_from_slice(&make_local_ex(
                20,
                b"tail",
                0x0008,
                8,
                0,
                0,
                b"",
                &tail19_def,
            ));
            let dec19 = String::from_utf8_lossy(&zip(&a19, 65_536).unwrap()).into_owned();
            assert!(
                dec19.contains("MARKER_PASS51_AFTER_300_BIT3_SMALL"),
                "Pass-51 #19: stale total_out drained disc_out_rem and dropped tail entry"
            );
        }

        // Pass-51 #12, #13, #21, #22: Section 2 Round 2 slow midpoint rotation
        // + water-filling + non-double-counted `eff_rem` across 24 slow entries
        // where the real marker sits in the middle of the slow queue.
        {
            let mut a12 = Vec::new();
            // Build 24 slow entries (each prefixed by a zero-run block exceeding
            // `FAST_ZERO_RUN_CAP` so all 24 route to `sec2_deflate_slow`) with
            // increasing compressed spans so `i == 12` sits dead-center after
            // `sort_by_key(|span| ...)`.
            for i in 0..24usize {
                let mut plain = vec![0u8; 32];
                if i == 12 {
                    plain.extend_from_slice(b"MARKER_PASS51_MID_SLOW_QUEUE");
                } else {
                    plain.extend_from_slice(format!("FILL_{i:02}").as_bytes());
                }
                let mut stream = Vec::new();
                for _ in 0..(20 + i * 2) {
                    stream.extend_from_slice(&stored_block(0, &[]));
                }
                stream.extend_from_slice(&deflate_bytes(&plain, Compression::default()));
                let nm = format!("s{i:02}");
                a12.extend_from_slice(&make_local(
                    nm.as_bytes(),
                    8,
                    stream.len() as u32,
                    plain.len() as u32,
                    &stream,
                ));
            }
            let dec12 = String::from_utf8_lossy(&zip(&a12, 16_384).unwrap()).into_owned();
            assert!(
                dec12.contains("MARKER_PASS51_MID_SLOW_QUEUE"),
                "Pass-51 #12/#13/#21/#22: middle slow-queue marker dropped"
            );
        }
    }

    #[test]
    fn zip_pass52_regressions() {
        use flate2::write::DeflateEncoder;
        use flate2::{Compression, Decompress, FlushDecompress};
        use std::io::Write;

        let deflate_bytes = |data: &[u8], level: Compression| -> Vec<u8> {
            let mut enc = DeflateEncoder::new(Vec::new(), level);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let make_local_ex = |ver: u16,
                             name: &[u8],
                             flags: u16,
                             method: u16,
                             comp: u32,
                             uncomp: u32,
                             extra: &[u8],
                             data: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&ver.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v.extend_from_slice(data);
            v
        };
        let make_local =
            |name: &[u8], method: u16, comp: u32, uncomp: u32, data: &[u8]| -> Vec<u8> {
                make_local_ex(20, name, 0, method, comp, uncomp, b"", data)
            };
        let make_cd_ex = |name: &[u8],
                          flags: u16,
                          method: u16,
                          comp: u32,
                          uncomp: u32,
                          off: u32,
                          extra: &[u8]|
         -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&comp.to_le_bytes());
            v.extend_from_slice(&uncomp.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&off.to_le_bytes());
            v.extend_from_slice(name);
            v.extend_from_slice(extra);
            v
        };
        let make_eocd = |entries: u16, cd_size: u32, cd_off: u32, comment: &[u8]| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_size.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            v.extend_from_slice(comment);
            v
        };
        let stored_block = |bfinal: u8, payload: &[u8]| -> Vec<u8> {
            let len = payload.len() as u16;
            let nlen = !len;
            let mut v = Vec::with_capacity(5 + payload.len());
            v.push(bfinal & 1);
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(&nlen.to_le_bytes());
            v.extend_from_slice(payload);
            v
        };

        // Pass-52 #11: `probe_deflate_first_output` parity with `flate2::Decompress`
        // (miniz_oxide) across BTYPE=0/1/2, initial zero-window back-references,
        // `hlit`/`hdist` upper bounds, incomplete trees, and bit-shifted heads.
        {
            let flate_emits_byte = |bytes: &[u8]| -> bool {
                let mut dec = Decompress::new(false);
                let mut out = [0u8; 4];
                let _ = dec.decompress(bytes, &mut out, FlushDecompress::None);
                dec.total_out() > 0
            };

            let push_bits = |buf: &mut Vec<u8>, bit_len: &mut usize, val: u32, n: u8| {
                for i in 0..n {
                    let b = *bit_len >> 3;
                    if b >= buf.len() {
                        buf.push(0);
                    }
                    if ((val >> i) & 1) != 0 {
                        buf[b] |= 1u8 << (*bit_len & 7);
                    }
                    *bit_len += 1;
                }
            };

            // 1. BTYPE=0 valid non-empty, empty-final, bad nlen
            let b0_ok = stored_block(1, b"X");
            let b0_empty = stored_block(1, b"");
            let mut b0_bad = stored_block(1, b"X");
            b0_bad[3] ^= 0xFF;
            // 2. BTYPE=1 fixed literal, empty-final, empty-then-literal, initial back-ref,
            //    invalid symbol 286, invalid dist 30
            let b1_lit = deflate_bytes(b"Hello", Compression::fast());
            let b1_empty = vec![0x03, 0x00]; // BFINAL=1, BTYPE=1, EOB=0000000
            let b1_two_empty_then_lit = {
                let mut v = Vec::new();
                let mut bl = 0usize;
                for _ in 0..10 {
                    push_bits(&mut v, &mut bl, 0, 1);
                    push_bits(&mut v, &mut bl, 1, 2);
                    push_bits(&mut v, &mut bl, 0, 7);
                }
                push_bits(&mut v, &mut bl, 1, 1);
                push_bits(&mut v, &mut bl, 1, 2);
                // literal 'A' (65) -> 8-bit fixed code 48+65 = 113 = 0b01110001 -> LSB-first reverse_bits = 0b10001110
                push_bits(&mut v, &mut bl, (113u8.reverse_bits()) as u32, 8);
                push_bits(&mut v, &mut bl, 0, 7);
                v
            };
            let b1_init_backref = {
                let mut v = Vec::new();
                let mut bl = 0usize;
                push_bits(&mut v, &mut bl, 1, 1);
                push_bits(&mut v, &mut bl, 1, 2);
                // sym 257 -> 7-bit code 0000001 -> reversed = 0b1000000
                push_bits(&mut v, &mut bl, (1u8.reverse_bits() >> 1) as u32, 7);
                // dist code 0 (dist=1) -> 5-bit 00000
                push_bits(&mut v, &mut bl, 0, 5);
                push_bits(&mut v, &mut bl, 0, 7);
                v
            };
            let b1_bad_sym286 = {
                let mut v = Vec::new();
                let mut bl = 0usize;
                push_bits(&mut v, &mut bl, 1, 1);
                push_bits(&mut v, &mut bl, 1, 2);
                // sym 286 -> 8-bit code 198 -> reversed
                push_bits(&mut v, &mut bl, (198u8.reverse_bits()) as u32, 8);
                push_bits(&mut v, &mut bl, 0, 7);
                v
            };
            let b1_bad_dist30 = {
                let mut v = Vec::new();
                let mut bl = 0usize;
                push_bits(&mut v, &mut bl, 1, 1);
                push_bits(&mut v, &mut bl, 1, 2);
                push_bits(&mut v, &mut bl, (1u8.reverse_bits() >> 1) as u32, 7);
                push_bits(&mut v, &mut bl, (30u8.reverse_bits() >> 3) as u32, 5);
                push_bits(&mut v, &mut bl, 0, 7);
                v
            };
            // 3. BTYPE=2 dynamic valid (long varied text so flate2 picks dynamic Huffman)
            let dyn_plain: Vec<u8> = (0..1024u32)
                .map(|i| ((i * 73 + 19) % 95 + 32) as u8)
                .collect();
            let b2_ok = deflate_bytes(&dyn_plain, Compression::best());
            // 4. BTYPE=2 with hlit=30 (num_lit=287 -> rejected by miniz_oxide)
            let mut b2_bad_hlit = b2_ok.clone();
            // Overwrite hlit (bits 3..8 of byte 0) with 30 (0b11110)
            b2_bad_hlit[0] = (b2_bad_hlit[0] & 0x07) | (30u8 << 3);
            // 5. BTYPE=2 single-symbol literal tree (lit[65]=1, empty dist tree) + bit 0 vs bit 1
            let make_dyn_single_lit = |emit_bit: u32| -> Vec<u8> {
                const CL_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut v = Vec::new();
                let mut bl = 0usize;
                push_bits(&mut v, &mut bl, 1, 1); // BFINAL=1
                push_bits(&mut v, &mut bl, 2, 2); // BTYPE=2
                push_bits(&mut v, &mut bl, 0, 5); // HLIT=0 -> 257
                push_bits(&mut v, &mut bl, 0, 5); // HDIST=0 -> 1
                push_bits(&mut v, &mut bl, 15, 4); // HCLEN=15 -> 19
                for &sym in &CL_ORDER {
                    let len = if sym == 18 {
                        1
                    } else if sym == 0 || sym == 1 {
                        2
                    } else {
                        0
                    };
                    push_bits(&mut v, &mut bl, len, 3);
                }
                // CL codes: 18->0(1b), 0->10(LSB 0b01), 1->11(LSB 0b11)
                // 65 zeros (sym 18, rep=65 -> extra=54)
                push_bits(&mut v, &mut bl, 0, 1);
                push_bits(&mut v, &mut bl, 54, 7);
                // lit[65] = 1
                push_bits(&mut v, &mut bl, 0b11, 2);
                // remaining 191 lit zeros + 1 dist zero = 192 zeros -> 138 + 54
                push_bits(&mut v, &mut bl, 0, 1);
                push_bits(&mut v, &mut bl, 127, 7);
                push_bits(&mut v, &mut bl, 0, 1);
                push_bits(&mut v, &mut bl, 43, 7);
                push_bits(&mut v, &mut bl, emit_bit, 1);
                push_bits(&mut v, &mut bl, 0, 7);
                v
            };
            let b2_single_ok = make_dyn_single_lit(0);
            let b2_single_bad = make_dyn_single_lit(1);

            for (label, stream) in [
                ("b0_ok", b0_ok.as_slice()),
                ("b0_empty", b0_empty.as_slice()),
                ("b0_bad", b0_bad.as_slice()),
                ("b1_lit", b1_lit.as_slice()),
                ("b1_empty", b1_empty.as_slice()),
                ("b1_two_empty_then_lit", b1_two_empty_then_lit.as_slice()),
                ("b1_init_backref", b1_init_backref.as_slice()),
                ("b1_bad_sym286", b1_bad_sym286.as_slice()),
                ("b1_bad_dist30", b1_bad_dist30.as_slice()),
                ("b2_ok", b2_ok.as_slice()),
                ("b2_bad_hlit", b2_bad_hlit.as_slice()),
                ("b2_single_ok", b2_single_ok.as_slice()),
                ("b2_single_bad", b2_single_bad.as_slice()),
            ] {
                let expected = flate_emits_byte(stream);
                let got = probe_deflate_first_output(stream, 0, 0, stream.len()).is_some();
                assert_eq!(
                    got, expected,
                    "Pass-52 #11: probe_deflate_first_output diverged from miniz_oxide on {label}"
                );
            }

            // 500 decoy SFX DEFLATE LFHs followed by a real SFX entry must complete fast.
            let mut sfx = b"SFX_PREAMBLE".to_vec();
            for i in 0..500u16 {
                let nm = format!("d{i}");
                sfx.extend_from_slice(&make_local(nm.as_bytes(), 8, 8, 8, &b1_bad_sym286));
            }
            let p11 = b"MARKER_PASS52_SFX_FAST_PROBE";
            let c11 = deflate_bytes(p11, Compression::default());
            sfx.extend_from_slice(&make_local(
                b"real.txt",
                8,
                c11.len() as u32,
                p11.len() as u32,
                &c11,
            ));
            let t0 = std::time::Instant::now();
            let dec11 = String::from_utf8_lossy(&zip(&sfx, 16_384).unwrap()).into_owned();
            assert!(
                dec11.contains("MARKER_PASS52_SFX_FAST_PROBE"),
                "Pass-52 #11: SFX real entry missed after 500 decoy LFHs"
            );
            assert!(
                t0.elapsed().as_millis() < 250,
                "Pass-52 #11: SFX probe took too long ({:?})",
                t0.elapsed()
            );
        }

        // Pass-52 #3 & #13b: Zip64 `Z64Jump` separate `v0`/`v1` summaries +
        // OOB-masked linear fallback resolves in-bounds size past an earlier huge OOB `v0`.
        {
            let p3 = b"MARKER_PASS52_Z64_OOB_FALLBACK";
            let mut z64_extra = Vec::new();
            // Subheader 1: id=0x0001, sz=16, uncomp=1_000_000_000 (OOB!), comp=1_000_000_000 (OOB!)
            z64_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            z64_extra.extend_from_slice(&16u16.to_le_bytes());
            z64_extra.extend_from_slice(&1_000_000_000u64.to_le_bytes());
            z64_extra.extend_from_slice(&1_000_000_000u64.to_le_bytes());
            // Subheader 2: id=0x0001, sz=16, valid in-bounds uncomp & comp == p3.len()
            z64_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            z64_extra.extend_from_slice(&16u16.to_le_bytes());
            z64_extra.extend_from_slice(&(p3.len() as u64).to_le_bytes());
            z64_extra.extend_from_slice(&(p3.len() as u64).to_le_bytes());
            // Add a leading bogus 0x0001 subheader prefix on a preceding LFH so
            // the cache builds a chain node starting at subheader 1 before querying.
            let mut a3 = b"SFX".to_vec();
            a3.extend_from_slice(&make_local_ex(
                45,
                b"z64.txt",
                0,
                0,
                u32::MAX,
                u32::MAX,
                &z64_extra,
                p3,
            ));
            let dec3 = String::from_utf8_lossy(&zip(&a3, 4096).unwrap()).into_owned();
            assert!(
                dec3.contains("MARKER_PASS52_Z64_OOB_FALLBACK"),
                "Pass-52 #3: OOB Zip64 v0/v1 masked valid in-bounds Zip64 subheader"
            );
        }

        // Pass-52 #4 & #13c: Section 1 `resolve_local_offset` bit-3 DEFLATE must
        // prefer the LATEST matching `PK\x07\x08` DD over an embedded decoy DD.
        {
            let p4 = b"HEAD_PREFIX_PADDING_MARKER_PASS52_BIT3_LATEST_DD";
            let c4 = deflate_bytes(p4, Compression::default());
            // Construct a DEFLATE stream with a valid embedded decoy DD inside a
            // Stored non-final block, followed by the real payload and real trailing DD.
            let mut stream4 = Vec::new();
            let prefix_blk = stored_block(0, b"PREF");
            let decoy_span = prefix_blk.len() as u32;
            let mut decoy_dd = Vec::new();
            decoy_dd.extend_from_slice(b"PK\x07\x08");
            decoy_dd.extend_from_slice(&0u32.to_le_bytes());
            decoy_dd.extend_from_slice(&decoy_span.to_le_bytes());
            decoy_dd.extend_from_slice(&4u32.to_le_bytes());
            // Wrap decoy_dd + real marker in a Stored block; put another decoy_dd
            // right after `prefix_blk`? Even simpler: `prefix_blk` is a valid
            // non-final block, so put a Stored block containing decoy_dd inside
            // raw bytes at offset `prefix_blk.len()`? Wait: `prefix_blk` ends right
            // at `decoy_span`, and a Stored block header is 5 bytes, so make `c4`
            // be a Stored block wrapping a decoy `PK\x07\x08` whose `comp` equals
            // the offset of the decoy inside the Stored block!
            let mut inner4 = b"0123456789".to_vec(); // 10 bytes + 5-byte stored hdr = 15 bytes from data_at
            let decoy_off = (5 + inner4.len()) as u32;
            inner4.extend_from_slice(b"PK\x07\x08");
            inner4.extend_from_slice(&0u32.to_le_bytes());
            inner4.extend_from_slice(&decoy_off.to_le_bytes());
            inner4.extend_from_slice(&10u32.to_le_bytes());
            inner4.extend_from_slice(b"MARKER_PASS52_BIT3_LATEST_DD");
            stream4.extend_from_slice(&stored_block(1, &inner4));
            let real_span = stream4.len() as u32;
            let mut a4 = Vec::new();
            a4.extend_from_slice(&make_local_ex(
                20, b"b3.txt", 0x0008, 8, 0, 0, b"", &stream4,
            ));
            a4.extend_from_slice(b"PK\x07\x08");
            a4.extend_from_slice(&0u32.to_le_bytes());
            a4.extend_from_slice(&real_span.to_le_bytes());
            a4.extend_from_slice(&(inner4.len() as u32).to_le_bytes());
            let cd_off4 = a4.len() as u32;
            // CD records bit3 with comp=0 (triggers resolve_local_offset bit3 DD resolution)
            a4.extend_from_slice(&make_cd_ex(b"b3.txt", 0x0008, 8, 0, 0, 0, b""));
            let cd_sz4 = a4.len() as u32 - cd_off4;
            a4.extend_from_slice(&make_eocd(1, cd_sz4, cd_off4, b""));
            let _ = c4;
            let dec4 = String::from_utf8_lossy(&zip(&a4, 8192).unwrap()).into_owned();
            assert!(
                dec4.contains("MARKER_PASS52_BIT3_LATEST_DD"),
                "Pass-52 #4: embedded decoy PK\\x07\\x08 truncated bit3 DEFLATE in Section 1; got {dec4:?}"
            );
        }

        // Pass-52 #5 & #13a: `cd_empty_skip` caches empty-LFH CD runs across
        // repeated EOCDs so scanning stays linear and finds the trailing real entry.
        {
            let mut a5 = Vec::new();
            let mut empty_offs = Vec::new();
            for i in 0..300u16 {
                empty_offs.push(a5.len() as u32);
                let nm = format!("e{i}");
                a5.extend_from_slice(&make_local(nm.as_bytes(), 0, 0, 0, b""));
            }
            let p5 = b"MARKER_PASS52_CD_EMPTY_SKIP";
            let real_off5 = a5.len() as u32;
            a5.extend_from_slice(&make_local(
                b"real.txt",
                0,
                p5.len() as u32,
                p5.len() as u32,
                p5,
            ));
            let cd_off5 = a5.len() as u32;
            for (i, &off) in empty_offs.iter().enumerate() {
                let nm = format!("e{i}");
                a5.extend_from_slice(&make_cd_ex(nm.as_bytes(), 0, 0, 0, 0, off, b""));
            }
            a5.extend_from_slice(&make_cd_ex(
                b"real.txt",
                0,
                0,
                p5.len() as u32,
                p5.len() as u32,
                real_off5,
                b"",
            ));
            let cd_sz5 = a5.len() as u32 - cd_off5;
            // Append 100 duplicate EOCDs referencing the same empty-LFH-heavy CD.
            for _ in 0..100 {
                a5.extend_from_slice(&make_eocd(301, cd_sz5, cd_off5, b""));
            }
            let t0 = std::time::Instant::now();
            let dec5 = String::from_utf8_lossy(&zip(&a5, 8192).unwrap()).into_owned();
            assert!(
                dec5.contains("MARKER_PASS52_CD_EMPTY_SKIP"),
                "Pass-52 #5: trailing real entry missed after empty-LFH CD run"
            );
            assert!(
                t0.elapsed().as_millis() < 250,
                "Pass-52 #5: repeated EOCDs over empty-LFH CD took too long ({:?})",
                t0.elapsed()
            );
        }

        // Pass-52 #6: `distinct_emitted` keyed on `(m, data_at)` must keep the
        // longer Stored span when two CD entries share `(method=0, data_at)`.
        {
            let p6 = b"SHORT_PREFIX____MARKER_PASS52_SAME_DATA_AT_LONG";
            let mut a6 = make_local(b"dup.txt", 0, p6.len() as u32, p6.len() as u32, p6);
            let cd_off6 = a6.len() as u32;
            // First CD entry claims only 12 bytes at the same LFH; second claims full length.
            a6.extend_from_slice(&make_cd_ex(b"dup.txt", 0, 0, 12, 12, 0, b""));
            a6.extend_from_slice(&make_cd_ex(
                b"dup.txt",
                0,
                0,
                p6.len() as u32,
                p6.len() as u32,
                0,
                b"",
            ));
            let cd_sz6 = a6.len() as u32 - cd_off6;
            a6.extend_from_slice(&make_eocd(2, cd_sz6, cd_off6, b""));
            let dec6 = String::from_utf8_lossy(&zip(&a6, 4096).unwrap()).into_owned();
            assert!(
                dec6.contains("MARKER_PASS52_SAME_DATA_AT_LONG"),
                "Pass-52 #6: shorter CD alias suppressed longer span at same (method, data_at)"
            );
        }

        // Pass-52 #8, #10: `golden_coprime_step` coprimality + per-CD slow quota
        // (second CD's slow entry must not be starved by first CD's slow entries).
        {
            fn gcd(mut a: usize, mut b: usize) -> usize {
                while b != 0 {
                    let t = a % b;
                    a = b;
                    b = t;
                }
                a
            }
            for n in 2..=64usize {
                let s = golden_coprime_step(n);
                assert!(
                    s >= 1 && s < n && gcd(s, n) == 1,
                    "Pass-52 #10: golden_coprime_step({n}) = {s} is not coprime to {n}"
                );
            }

            let make_slow_stream = |payload: &[u8], zero_blocks: usize| -> Vec<u8> {
                let mut s = Vec::new();
                for _ in 0..zero_blocks {
                    s.extend_from_slice(&stored_block(0, &[]));
                }
                s.extend_from_slice(&deflate_bytes(payload, Compression::default()));
                s
            };
            // Multi-CD archive: CD 1 has 10 slow entries, CD 2 has 1 slow entry with target marker.
            let mut a8 = Vec::new();
            let mut cd1_recs = Vec::new();
            for i in 0..10usize {
                let plain = format!("CD1_SLOW_{i:02}_PADDING_DATA");
                let st = make_slow_stream(plain.as_bytes(), 30 + i * 2);
                let off = a8.len() as u32;
                let nm = format!("c1_{i}");
                a8.extend_from_slice(&make_local(
                    nm.as_bytes(),
                    8,
                    st.len() as u32,
                    plain.len() as u32,
                    &st,
                ));
                cd1_recs.extend_from_slice(&make_cd_ex(
                    nm.as_bytes(),
                    0,
                    8,
                    st.len() as u32,
                    plain.len() as u32,
                    off,
                    b"",
                ));
            }
            let cd1_off = a8.len() as u32;
            a8.extend_from_slice(&cd1_recs);
            a8.extend_from_slice(&make_eocd(10, cd1_recs.len() as u32, cd1_off, b""));

            let p8 = b"MARKER_PASS52_SECOND_CD_SLOW";
            let st2 = make_slow_stream(p8, 40);
            let off2 = a8.len() as u32;
            a8.extend_from_slice(&make_local(
                b"c2_target",
                8,
                st2.len() as u32,
                p8.len() as u32,
                &st2,
            ));
            let cd2_off = a8.len() as u32;
            let cd2_rec = make_cd_ex(
                b"c2_target",
                0,
                8,
                st2.len() as u32,
                p8.len() as u32,
                off2,
                b"",
            );
            a8.extend_from_slice(&cd2_rec);
            a8.extend_from_slice(&make_eocd(1, cd2_rec.len() as u32, cd2_off, b""));

            let dec8 = String::from_utf8_lossy(&zip(&a8, 16_384).unwrap()).into_owned();
            assert!(
                dec8.contains("MARKER_PASS52_SECOND_CD_SLOW"),
                "Pass-52 #8: second CD slow DEFLATE entry was starved by first CD"
            );
        }

        // Pass-52 #12: Section 2 bit3 Stored entry containing an embedded empty
        // `PK\x07\x08` (`comp=0, uncomp=0`) before the real payload and real DD
        // must NOT stop at the empty decoy DD.
        {
            let mut body12 = Vec::new();
            body12.extend_from_slice(b"PK\x07\x08");
            body12.extend_from_slice(&[0u8; 12]);
            body12.extend_from_slice(b"MARKER_PASS52_SEC2_EMPTY_DD_SKIP");
            let total12 = body12.len() as u32;
            let mut a12 = make_local_ex(20, b"s12.txt", 0x0008, 0, 0, 0, b"", &body12);
            a12.extend_from_slice(b"PK\x07\x08");
            a12.extend_from_slice(&0u32.to_le_bytes());
            a12.extend_from_slice(&total12.to_le_bytes());
            a12.extend_from_slice(&total12.to_le_bytes());
            let dec12 = String::from_utf8_lossy(&zip(&a12, 4096).unwrap()).into_owned();
            assert!(
                dec12.contains("MARKER_PASS52_SEC2_EMPTY_DD_SKIP"),
                "Pass-52 #12: empty PK\\x07\\x08 decoy truncated bit3 Stored entry in Section 2"
            );
        }

        // Pass-52 #2 & #14: `peel_deflate_entries` fair quota & non-refundable input
        // across 20 entries under tight `max = 512` still reaches the tail entry.
        {
            let mut a2 = Vec::new();
            let mut cd2 = Vec::new();
            for i in 0..20usize {
                let mut plain = vec![b'a' + (i % 26) as u8; 128];
                if i == 19 {
                    plain.splice(0..22, b"MARKER_PASS52_PEEL_END".iter().copied());
                }
                let c = deflate_bytes(&plain, Compression::default());
                let off = a2.len() as u32;
                let nm = format!("p{i:02}");
                a2.extend_from_slice(&make_local(
                    nm.as_bytes(),
                    8,
                    c.len() as u32,
                    plain.len() as u32,
                    &c,
                ));
                cd2.extend_from_slice(&make_cd_ex(
                    nm.as_bytes(),
                    0,
                    8,
                    c.len() as u32,
                    plain.len() as u32,
                    off,
                    b"",
                ));
            }
            let cd_off2 = a2.len() as u32;
            a2.extend_from_slice(&cd2);
            a2.extend_from_slice(&make_eocd(20, cd2.len() as u32, cd_off2, b""));
            let out2 = zip(&a2, 512).unwrap();
            assert!(out2.len() <= 512);
            let dec2 = String::from_utf8_lossy(&out2);
            assert!(
                dec2.contains("MARKER_PASS52_PEEL_END"),
                "Pass-52 #2/#14: tail entry starved under tight max=512; got {dec2:?}"
            );
        }
    }
}
