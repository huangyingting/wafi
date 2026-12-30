//! Decoded variants of a value, each with the decodings that produced it
//! (docs/waf/semantic-engine.md step 1), within depth, count, size and work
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

/// Standard ZIP archive extractor (Stored and Deflate), bounded to `max` output
/// bytes and strict `O(N + max)` work with KB-scale memory.
///
/// Targets well-formed Central Directory archives (including SFX preambles,
/// ZIP64 EOCD/extra fields, bit-3 Data Descriptors, and trailing bytes) with a
/// contiguous Local File Header fallback for truncated/EOCD-less streams.
/// Ambiguous/polyglot multi-parser ZIPs are intentionally not emulated here
/// (see `docs/development/decisions.md` and `docs/development/engineering-lessons.md` §4).
fn zip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    const LOCAL: &[u8] = b"PK\x03\x04";
    const CD: &[u8] = b"PK\x01\x02";
    const EOCD: &[u8] = b"PK\x05\x06";
    const Z64_EOCD: &[u8] = b"PK\x06\x06";
    const Z64_LOC: &[u8] = b"PK\x06\x07";
    const DD_SIG: &[u8] = b"PK\x07\x08";
    const U32_MAX: usize = u32::MAX as usize;
    const MAX_ENTRIES: usize = 1_024;
    const ZERO_OUT_IN_CAP: usize = 16_384;

    if max == 0 || value.len() < 30 {
        return None;
    }

    let u16_at = |at: usize| -> Option<usize> {
        let b = value.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |at: usize| -> Option<usize> {
        let b = value.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let u64_at = |at: usize| -> Option<usize> {
        let b = value.get(at..at.checked_add(8)?)?;
        let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        usize::try_from(v).ok()
    };

    let parse_zip64_extra = |extra: &[u8],
                             need_uncomp: bool,
                             need_comp: bool,
                             need_off: bool|
     -> (Option<usize>, Option<usize>, Option<usize>) {
        let mut p = 0usize;
        while let Some(hdr) = extra.get(p..p.saturating_add(4)) {
            if hdr.len() < 4 {
                break;
            }
            let id = u16::from_le_bytes([hdr[0], hdr[1]]);
            let sz = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let Some(end) = p.checked_add(4).and_then(|s| s.checked_add(sz)) else {
                break;
            };
            if end > extra.len() {
                break;
            }
            if id == 0x0001 {
                let mut q = p + 4;
                let mut read_u64 = || -> Option<usize> {
                    let b = extra.get(q..q.checked_add(8)?)?;
                    if q + 8 > end {
                        return None;
                    }
                    q += 8;
                    let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    usize::try_from(v).ok()
                };
                let uncomp = if need_uncomp { read_u64() } else { None };
                let comp = if need_comp { read_u64() } else { None };
                let off = if need_off { read_u64() } else { None };
                return (uncomp, comp, off);
            }
            p = end;
        }
        (None, None, None)
    };

    let inflate_bounded = |data: &[u8],
                           out: &mut Vec<u8>,
                           out_cap: usize,
                           in_rem: &mut usize,
                           dec: &mut flate2::Decompress|
     -> (usize, bool) {
        dec.reset(false);
        let mut buf = [0u8; 4096];
        let mut pos = 0usize;
        let mut zero_in = 0usize;
        loop {
            if out.len() >= out_cap {
                break;
            }
            let in_chunk = if pos < data.len() && *in_rem > 0 {
                (data.len() - pos).min(*in_rem).min(buf.len())
            } else {
                0
            };
            let out_room = (out_cap - out.len()).min(buf.len());
            let before_in = dec.total_in();
            let before_out = dec.total_out();
            let status = dec.decompress(
                &data[pos..pos + in_chunk],
                &mut buf[..out_room],
                flate2::FlushDecompress::None,
            );
            let used_in = (dec.total_in() - before_in) as usize;
            let made_out = (dec.total_out() - before_out) as usize;
            pos += used_in;
            *in_rem = in_rem.saturating_sub(used_in);
            if made_out > 0 {
                out.extend_from_slice(&buf[..made_out]);
                zero_in = 0;
            } else {
                zero_in = zero_in.saturating_add(used_in);
                if zero_in >= ZERO_OUT_IN_CAP {
                    return (pos, false);
                }
            }
            match status {
                Ok(flate2::Status::StreamEnd) => return (pos, true),
                Ok(flate2::Status::Ok | flate2::Status::BufError) => {
                    if used_in == 0 && made_out == 0 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        (pos, false)
    };

    let resolve_cd = |eocd_pos: usize| -> Option<(usize, usize, usize)> {
        let mut cd_size = u32_at(eocd_pos + 12)?;
        let mut cd_off = u32_at(eocd_pos + 16)?;
        let mut anchor = eocd_pos;

        if (cd_size == U32_MAX || cd_off == U32_MAX)
            && eocd_pos >= 20
            && value.get(eocd_pos - 20..eocd_pos - 16) == Some(Z64_LOC)
        {
            let loc_at = eocd_pos - 20;
            let z64_rel = u64_at(loc_at + 8)?;
            let valid_z64 = |z_at: usize| -> Option<(usize, usize, usize)> {
                if z_at.checked_add(56)? > loc_at || value.get(z_at..z_at + 4) != Some(Z64_EOCD) {
                    return None;
                }
                let rec_sz = u64_at(z_at + 4)?;
                if rec_sz < 44 || z_at.checked_add(12)?.checked_add(rec_sz)? != loc_at {
                    return None;
                }
                Some((u64_at(z_at + 40)?, u64_at(z_at + 48)?, z_at))
            };
            let (z_sz, z_off, z_at) = valid_z64(z64_rel).or_else(|| {
                let sfx_z = loc_at.checked_sub(56)?;
                (sfx_z >= z64_rel).then(|| valid_z64(sfx_z)).flatten()
            })?;
            if cd_size == U32_MAX {
                cd_size = z_sz;
            }
            if cd_off == U32_MAX {
                cd_off = z_off;
            }
            anchor = z_at;
        }

        if cd_off.checked_add(46).is_some_and(|e| e <= value.len())
            && value.get(cd_off..cd_off + 4) == Some(CD)
        {
            return Some((cd_off, anchor, 0));
        }
        let sfx_cd = anchor.checked_sub(cd_size)?;
        if sfx_cd >= cd_off
            && sfx_cd.checked_add(46).is_some_and(|e| e <= value.len())
            && value.get(sfx_cd..sfx_cd + 4) == Some(CD)
        {
            return Some((sfx_cd, anchor, sfx_cd - cd_off));
        }
        None
    };

    let mut out = Vec::new();
    let mut in_rem = value.len().saturating_mul(2).max(65_536);
    let mut dec = flate2::Decompress::new(false);

    // 1. Standard Central Directory extraction (preferring exact-EOF EOCD).
    let search_from = value.len().saturating_sub(65_557);
    let mut chosen_cd: Option<(usize, usize, usize)> = None;
    for pos in (search_from..=value.len() - 22).rev() {
        if value.get(pos..pos + 4) != Some(EOCD) {
            continue;
        }
        let Some(comment_len) = u16_at(pos + 20) else {
            continue;
        };
        let Some(eocd_end) = pos.checked_add(22).and_then(|p| p.checked_add(comment_len)) else {
            continue;
        };
        if eocd_end > value.len() {
            continue;
        }
        if let Some(cd) = resolve_cd(pos) {
            if eocd_end == value.len() {
                chosen_cd = Some(cd);
                break;
            }
            if chosen_cd.is_none() {
                chosen_cd = Some(cd);
            }
        }
    }

    if let Some((cd_start, cd_limit, base)) = chosen_cd {
        let mut entries: Vec<(usize, usize, usize)> = Vec::new();
        let mut seen: std::collections::HashSet<(usize, usize)> = std::collections::HashSet::new();
        let mut pos = cd_start;
        for _ in 0..MAX_ENTRIES {
            if pos.checked_add(46).is_none_or(|e| e > cd_limit)
                || value.get(pos..pos + 4) != Some(CD)
            {
                break;
            }
            let (
                Some(method),
                Some(mut comp),
                Some(uncomp),
                Some(n),
                Some(x),
                Some(c),
                Some(mut lrel),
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
            let Some(extra_start) = pos.checked_add(46).and_then(|p| p.checked_add(n)) else {
                break;
            };
            let Some(extra_end) = extra_start.checked_add(x) else {
                break;
            };
            let Some(next_pos) = extra_end.checked_add(c) else {
                break;
            };
            if next_pos > value.len() {
                break;
            }
            if comp == U32_MAX || uncomp == U32_MAX || lrel == U32_MAX {
                let (_, zc, zo) = parse_zip64_extra(
                    &value[extra_start..extra_end],
                    uncomp == U32_MAX,
                    comp == U32_MAX,
                    lrel == U32_MAX,
                );
                if let Some(v) = zc {
                    comp = v;
                }
                if let Some(v) = zo {
                    lrel = v;
                }
            }
            pos = next_pos;

            if method != 0 && method != 8 {
                continue;
            }
            let Some(local_at) = base.checked_add(lrel) else {
                continue;
            };
            if local_at.checked_add(30).is_none_or(|e| e > value.len())
                || value.get(local_at..local_at + 4) != Some(LOCAL)
            {
                continue;
            }
            let (Some(mut l_comp), Some(l_uncomp), Some(ln), Some(lx)) = (
                u32_at(local_at + 18),
                u32_at(local_at + 22),
                u16_at(local_at + 26),
                u16_at(local_at + 28),
            ) else {
                continue;
            };
            let Some(lextra_start) = local_at.checked_add(30).and_then(|p| p.checked_add(ln))
            else {
                continue;
            };
            let Some(data_at) = lextra_start.checked_add(lx) else {
                continue;
            };
            if data_at >= value.len() {
                continue;
            }
            if l_comp == U32_MAX || l_uncomp == U32_MAX {
                let (_, zc, _) = parse_zip64_extra(
                    &value[lextra_start..data_at],
                    l_uncomp == U32_MAX,
                    l_comp == U32_MAX,
                    false,
                );
                if let Some(v) = zc {
                    l_comp = v;
                }
            }
            let eff_comp = if comp > 0 { comp } else { l_comp };
            let data_end = if eff_comp > 0 {
                data_at.saturating_add(eff_comp).min(value.len())
            } else if method == 8 {
                value.len()
            } else {
                continue;
            };
            if data_at < data_end && seen.insert((data_at, method)) {
                entries.push((data_at, data_end, method));
            }
        }

        // Dynamic water-fill budget: prevents an oversized early member from
        // starving later small members while letting small members pass their
        // unused share forward in a single pass.
        let total = entries.len();
        for (idx, &(data_at, data_end, method)) in entries.iter().enumerate() {
            if out.len() >= max {
                break;
            }
            let rem_entries = total - idx;
            let share = ((max - out.len()) / rem_entries).max(1);
            let entry_cap = out.len().saturating_add(share).min(max);
            let before = out.len();
            match method {
                0 => {
                    let take = (data_end - data_at).min(entry_cap - out.len());
                    out.extend_from_slice(&value[data_at..data_at + take]);
                }
                8 => {
                    let _ = inflate_bounded(
                        &value[data_at..data_end],
                        &mut out,
                        entry_cap,
                        &mut in_rem,
                        &mut dec,
                    );
                }
                _ => {}
            }
            if out.len() > before && out.len() < entry_cap {
                out.push(b'\n');
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }

    // 2. Fallback: contiguous Local File Header scan for EOCD-less / truncated
    //    ZIP streams starting with `PK\x03\x04`.
    if !value.starts_with(LOCAL) {
        return None;
    }
    let mut at = 0usize;
    for _ in 0..MAX_ENTRIES {
        if out.len() >= max
            || at.checked_add(30).is_none_or(|e| e > value.len())
            || value.get(at..at + 4) != Some(LOCAL)
        {
            break;
        }
        let (Some(method), Some(mut comp), Some(uncomp), Some(nl), Some(xl)) = (
            u16_at(at + 8),
            u32_at(at + 18),
            u32_at(at + 22),
            u16_at(at + 26),
            u16_at(at + 28),
        ) else {
            break;
        };
        let Some(extra_start) = at.checked_add(30).and_then(|p| p.checked_add(nl)) else {
            break;
        };
        let Some(data_at) = extra_start.checked_add(xl) else {
            break;
        };
        if data_at > value.len() {
            break;
        }
        if comp == U32_MAX || uncomp == U32_MAX {
            let (_, zc, _) = parse_zip64_extra(
                &value[extra_start..data_at],
                uncomp == U32_MAX,
                comp == U32_MAX,
                false,
            );
            if let Some(v) = zc {
                comp = v;
            }
        }
        let before = out.len();
        let next_at = match method {
            0 => {
                let end = data_at.saturating_add(comp).min(value.len());
                let take = (end - data_at).min(max - out.len());
                out.extend_from_slice(&value[data_at..data_at + take]);
                data_at.checked_add(comp)
            }
            8 => {
                let slice_end = if comp > 0 {
                    data_at.saturating_add(comp).min(value.len())
                } else {
                    value.len()
                };
                let (consumed, hit_end) = inflate_bounded(
                    &value[data_at..slice_end],
                    &mut out,
                    max,
                    &mut in_rem,
                    &mut dec,
                );
                if comp > 0 {
                    data_at.checked_add(comp)
                } else if hit_end {
                    let after = data_at.saturating_add(consumed);
                    let is_hdr = |p: usize| {
                        matches!(value.get(p..p.saturating_add(4)), Some(LOCAL | CD | EOCD))
                    };
                    if value.get(after..after.saturating_add(4)) == Some(DD_SIG) {
                        if is_hdr(after.saturating_add(16)) {
                            Some(after + 16)
                        } else if is_hdr(after.saturating_add(24)) {
                            Some(after + 24)
                        } else {
                            None
                        }
                    } else if is_hdr(after.saturating_add(12)) {
                        Some(after + 12)
                    } else if is_hdr(after) {
                        Some(after)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => (comp > 0).then(|| data_at.checked_add(comp)).flatten(),
        };
        if out.len() > before && out.len() < max {
            out.push(b'\n');
        }
        match next_at {
            Some(np) if np > at && np <= value.len() => at = np,
            _ => break,
        }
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
        // JSON duplicate keys must NOT drop the earlier value.
        let dup = br#"{"q":"' OR 1=1 --","q":"benign"}"#;
        assert!(
            paths(dup).iter().any(|(t, p)| p == &[Decoding::Json]
                && t.contains("' OR 1=1 --\n")
                && t.contains("benign\n")),
            "duplicate JSON key value dropped: {:?}",
            paths(dup)
        );

        // XML entity references in element text, comments, and attributes.
        let xml =
            b"<msg attr=\"&lt;img src=x onerror=1&gt;\">&lt;scr<!--c-->ipt&gt;&#x27; OR 1=1</msg>";
        let xpaths = paths(xml);
        assert!(
            xpaths.iter().any(|(t, p)| p == &[Decoding::Xml]
                && t.contains("<img src=x onerror=1>\n")
                && t.contains("<script>' OR 1=1\n")),
            "XML entities/attributes missed: {xpaths:?}"
        );

        // Multi-member concatenated gzip must decode second member too.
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

        // ZIP with SFX preamble, bit-3 Data Descriptor (local compressed=0),
        // and trailing fake PK\x03\x04 local header must extract the payload via CD.
        let mut payload_def =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut payload_def, b"UNION SELECT password FROM users").unwrap();
        let comp = payload_def.finish().unwrap();

        let preamble = b"SFX_PREAMBLE_BYTES";
        let base = preamble.len();
        let mut z = preamble.to_vec();
        let local_rel = 0u32;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0x0008u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"a.txt");
        z.extend_from_slice(&comp);
        z.extend_from_slice(b"PK\x07\x08");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&32u32.to_le_bytes());
        z.extend_from_slice(b"PK\x03\x04TRUNC");
        let cd_offset = (z.len() - base) as u32;
        let cd_start = z.len();
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0x0008u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&32u32.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&local_rel.to_le_bytes());
        z.extend_from_slice(b"a.txt");
        let cd_size = (z.len() - cd_start) as u32;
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

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut gz, &vec![b'a'; 50 << 20]).unwrap();
        let bomb = gz.finish().unwrap();
        let got = variants(&bomb, &DecodeBudget::default());
        let total: usize = got.iter().map(|x| x.bytes.len()).sum();
        assert!(total <= 64 * 1024 + 4 * bomb.len(), "{total}");

        let big = b"%41".repeat(100_000);
        let t = std::time::Instant::now();
        let got = variants(&big, &DecodeBudget::default());
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        let total: usize = got.iter().map(|x| x.bytes.len()).sum();
        assert!(total <= 64 * 1024 + 4 * big.len());
    }

    #[test]
    fn zip_trailing_bytes_underreported_entries_zip64_and_cd_aliasing() {
        let e1 = b"benign";
        let e2 = b"UNION SELECT secret FROM vault";
        let mut z = Vec::new();
        let off1 = 0u32;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&(e1.len() as u32).to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"1.txt");
        z.extend_from_slice(e1);

        let off2 = z.len() as u64;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(b"2.txt");
        z.extend_from_slice(&0x0001u16.to_le_bytes());
        z.extend_from_slice(&16u16.to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(&(e2.len() as u64).to_le_bytes());
        z.extend_from_slice(e2);

        let cd_start = z.len() as u64;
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

        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&u32::MAX.to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&28u16.to_le_bytes());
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

        let z64_off = z.len() as u64;
        z.extend_from_slice(b"PK\x06\x06");
        z.extend_from_slice(&44u64.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&1u64.to_le_bytes());
        z.extend_from_slice(&1u64.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_start.to_le_bytes());
        z.extend_from_slice(b"PK\x06\x07");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&z64_off.to_le_bytes());
        z.extend_from_slice(&1u32.to_le_bytes());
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

        // 4,096 aliased CD entries pointing to one empty-output deflate blob
        // must stay bounded and finish quickly.
        let mut empty_deflate = Vec::new();
        for _ in 0..4_000 {
            empty_deflate.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
        }
        empty_deflate.extend_from_slice(&[0x03, 0x00]);
        let mut alias = Vec::new();
        alias.extend_from_slice(b"PK\x03\x04");
        alias.extend_from_slice(&20u16.to_le_bytes());
        alias.extend_from_slice(&0u16.to_le_bytes());
        alias.extend_from_slice(&8u16.to_le_bytes());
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
        let mut xml = b"<a x=\"".to_vec();
        xml.resize(xml.len() + 60_000, b'&');
        xml.extend_from_slice(b"\"/>");
        let t = std::time::Instant::now();
        let _ = variants(&xml, &DecodeBudget::default());
        assert!(t.elapsed() < std::time::Duration::from_millis(500));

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
    fn zip_fair_share_zip64_extensible_and_bounds_safety() {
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
        let make_eocd = |entries: u16, cd_sz: u32, cd_off: u32| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&entries.to_le_bytes());
            v.extend_from_slice(&cd_sz.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        };

        // 1. Oversized member 1 must not starve member 2 under tight `max`.
        let mut big_def =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut big_def, &vec![b'A'; 128 * 1024]).unwrap();
        let big_comp = big_def.finish().unwrap();
        let mut z = make_local(b"big.txt", 8, &big_comp);
        let off2 = z.len() as u32;
        let small = b"SELECT * FROM secrets";
        z.extend_from_slice(&make_local(b"s.txt", 0, small));
        let cd_off = z.len() as u32;
        let mut cd = make_cd(b"big.txt", 8, big_comp.len() as u32, 0);
        cd.extend_from_slice(&make_cd(b"s.txt", 0, small.len() as u32, off2));
        z.extend_from_slice(&cd);
        z.extend_from_slice(&make_eocd(2, cd.len() as u32, cd_off));

        let out = zip(&z, 4096).unwrap();
        assert!(out.len() <= 4096);
        assert!(
            String::from_utf8_lossy(&out).contains("SELECT * FROM secrets"),
            "oversized first member starved second member"
        );

        // 2. Spoofed PK\x06\x06 inside ZIP64 extensible data sector must not
        //    hijack the real ZIP64 EOCD referenced by the locator.
        let mut z64_ext = make_local(b"evil.txt", 0, b"EVIL_Z64_EXT");
        let real_cd_off = z64_ext.len();
        let real_cd = make_cd(b"evil.txt", 0, 12, 0);
        z64_ext.extend_from_slice(&real_cd);
        let z64_off = z64_ext.len();
        let ext_len = 64usize;
        z64_ext.extend_from_slice(b"PK\x06\x06");
        z64_ext.extend_from_slice(&((44 + ext_len) as u64).to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 28]);
        z64_ext.extend_from_slice(&(real_cd.len() as u64).to_le_bytes());
        z64_ext.extend_from_slice(&(real_cd_off as u64).to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 8]);
        z64_ext.extend_from_slice(b"PK\x06\x06");
        z64_ext.extend_from_slice(&999u64.to_le_bytes());
        z64_ext.extend_from_slice(&[0u8; 44]);
        z64_ext.extend_from_slice(b"PK\x06\x07");
        z64_ext.extend_from_slice(&0u32.to_le_bytes());
        z64_ext.extend_from_slice(&(z64_off as u64).to_le_bytes());
        z64_ext.extend_from_slice(&1u32.to_le_bytes());
        z64_ext.extend_from_slice(&make_eocd(1, u32::MAX, u32::MAX));
        assert!(
            paths(&z64_ext)
                .iter()
                .any(|(t, p)| p == &[Decoding::Zip] && t.contains("EVIL_Z64_EXT")),
            "ZIP64 extensible data decoy hijacked EOCD"
        );

        // 3. Overflowing ZIP64 locator offset (`u64::MAX`) must not panic.
        let mut z64_ovf = Vec::new();
        z64_ovf.extend_from_slice(b"PK\x06\x07");
        z64_ovf.extend_from_slice(&0u32.to_le_bytes());
        z64_ovf.extend_from_slice(&u64::MAX.to_le_bytes());
        z64_ovf.extend_from_slice(&1u32.to_le_bytes());
        z64_ovf.extend_from_slice(&make_eocd(1, u32::MAX, u32::MAX));
        let _ = variants(&z64_ovf, &DecodeBudget::default());

        // 4. Truncated/EOCD-less bit-3 DEFLATE local-header fallback extracts
        //    subsequent entries cleanly.
        let mut d1 = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut d1, b"first_entry").unwrap();
        let c1 = d1.finish().unwrap();
        let mut no_eocd = Vec::new();
        no_eocd.extend_from_slice(b"PK\x03\x04");
        no_eocd.extend_from_slice(&20u16.to_le_bytes());
        no_eocd.extend_from_slice(&0x0008u16.to_le_bytes());
        no_eocd.extend_from_slice(&8u16.to_le_bytes());
        no_eocd.extend_from_slice(&[0u8; 16]);
        no_eocd.extend_from_slice(&1u16.to_le_bytes());
        no_eocd.extend_from_slice(&0u16.to_le_bytes());
        no_eocd.push(b'a');
        no_eocd.extend_from_slice(&c1);
        no_eocd.extend_from_slice(b"PK\x07\x08");
        no_eocd.extend_from_slice(&[0u8; 12]);
        no_eocd.extend_from_slice(&make_local(b"b", 0, b"second_entry_payload"));
        let out_no_eocd = String::from_utf8_lossy(&zip(&no_eocd, 4096).unwrap()).into_owned();
        assert!(out_no_eocd.contains("first_entry"));
        assert!(out_no_eocd.contains("second_entry_payload"));
    }
}
