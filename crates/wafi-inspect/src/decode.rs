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

    const MAX_JSON_DEPTH: usize = 64;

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
            if self.depth >= MAX_JSON_DEPTH {
                return Err(serde::de::Error::custom("json depth limit"));
            }
            while seq
                .next_element_seed(Seed {
                    out: self.out,
                    max: self.max,
                    depth: self.depth + 1,
                })?
                .is_some()
            {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            if self.depth >= MAX_JSON_DEPTH {
                return Err(serde::de::Error::custom("json depth limit"));
            }
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                push_line(self.out, self.max, key.as_bytes());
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
    wafi_common::json::from_slice_seed(
        trimmed,
        Seed {
            out: &mut out,
            max,
            depth: 0,
        },
    )
    .ok()?;
    Some(out)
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
        if raw[i] == b'&'
            && let Some(semi) = raw[i + 1..].iter().position(|&b| b == b';')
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

/// The entries of a zip archive (stored or deflated), inflated up to `max`
/// bytes in all, joined by newlines.
///
/// Prefers the authoritative End-of-Central-Directory + Central Directory
/// (handling bit-3 Data Descriptors, SFX preambles, gaps, and trailing fake
/// local headers), falling back to a resilient local-header scan when no
/// Central Directory is present.
fn zip(value: &[u8], max: usize) -> Option<Vec<u8>> {
    const LOCAL: &[u8] = b"PK\x03\x04";
    const CD: &[u8] = b"PK\x01\x02";
    const EOCD: &[u8] = b"PK\x05\x06";
    const MAX_ENTRIES: usize = 4096;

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

    // 1. Authoritative Central Directory path (EOCD lives in the last 65,557 B).
    if value.len() >= 22 {
        let min_pos = value.len().saturating_sub(22 + 65_535);
        let mut eocd = None;
        for pos in (min_pos..=value.len() - 22).rev() {
            if value.get(pos..pos + 4) == Some(EOCD)
                && let Some(comment_len) = u16_at(pos + 20)
                && pos + 22 + comment_len == value.len()
            {
                eocd = Some(pos);
                break;
            }
        }
        if let Some(eocd_at) = eocd
            && let (Some(entries), Some(cd_size), Some(cd_offset)) = (
                u16_at(eocd_at + 10),
                u32_at(eocd_at + 12),
                u32_at(eocd_at + 16),
            )
        {
            // Compute SFX base offset (0 for regular zips, >0 when prepended).
            let cd_loc = if let Some(start) = eocd_at.checked_sub(cd_size)
                && (entries == 0 || value.get(start..start + 4) == Some(CD))
            {
                start.checked_sub(cd_offset).map(|base| (start, base))
            } else if value.get(cd_offset..cd_offset + 4) == Some(CD) {
                Some((cd_offset, 0))
            } else {
                None
            };
            if let Some((cd_start, base)) = cd_loc
                && let Some(cd_end) = cd_start.checked_add(cd_size)
                && cd_end <= eocd_at
            {
                let mut out = Vec::new();
                let mut pos = cd_start;
                for _ in 0..entries.min(MAX_ENTRIES) {
                    if out.len() >= max || pos + 46 > cd_end || value.get(pos..pos + 4) != Some(CD)
                    {
                        break;
                    }
                    let (
                        Some(method),
                        Some(compressed),
                        Some(name_len),
                        Some(extra_len),
                        Some(comment_len),
                        Some(local_rel),
                    ) = (
                        u16_at(pos + 10),
                        u32_at(pos + 20),
                        u16_at(pos + 28),
                        u16_at(pos + 30),
                        u16_at(pos + 32),
                        u32_at(pos + 42),
                    )
                    else {
                        break;
                    };
                    let Some(next_pos) = pos
                        .checked_add(46)
                        .and_then(|p| p.checked_add(name_len))
                        .and_then(|p| p.checked_add(extra_len))
                        .and_then(|p| p.checked_add(comment_len))
                    else {
                        break;
                    };
                    pos = next_pos;
                    if let Some(local_at) = base.checked_add(local_rel)
                        && value.get(local_at..local_at + 4) == Some(LOCAL)
                        && let (Some(l_name), Some(l_extra)) =
                            (u16_at(local_at + 26), u16_at(local_at + 28))
                        && let Some(data_at) = local_at
                            .checked_add(30)
                            .and_then(|p| p.checked_add(l_name))
                            .and_then(|p| p.checked_add(l_extra))
                        && let Some(data_end) = data_at.checked_add(compressed)
                        && let Some(data) = value.get(data_at..data_end)
                    {
                        let room = (max - out.len()) as u64;
                        match method {
                            0 => out.extend_from_slice(&data[..data.len().min(room as usize)]),
                            8 => {
                                let _ = flate2::read::DeflateDecoder::new(data)
                                    .take(room)
                                    .read_to_end(&mut out);
                            }
                            _ => {}
                        }
                        if out.len() < max {
                            out.push(b'\n');
                        }
                    }
                }
                if !out.is_empty() {
                    return Some(out);
                }
            }
        }
    }

    // 2. Fallback: local-header scan for EOCD-less / truncated streams.
    if !value.starts_with(LOCAL) {
        return None;
    }
    let mut out = Vec::new();
    let mut at = 0;
    let mut count = 0usize;
    while value.get(at..at + 4) == Some(LOCAL) && out.len() < max && count < MAX_ENTRIES {
        count += 1;
        let (Some(flags), Some(method), Some(compressed), Some(name_len), Some(extra_len)) = (
            u16_at(at + 6),
            u16_at(at + 8),
            u32_at(at + 18),
            u16_at(at + 26),
            u16_at(at + 28),
        ) else {
            break;
        };
        let Some(data_at) = at
            .checked_add(30)
            .and_then(|p| p.checked_add(name_len))
            .and_then(|p| p.checked_add(extra_len))
        else {
            break;
        };
        let room = (max - out.len()) as u64;
        if (flags & 0x0008) != 0 && compressed == 0 && method == 8 {
            // Streaming bit-3 deflate without EOCD: decode directly and advance
            // past the consumed deflate stream + optional Data Descriptor.
            let Some(tail) = value.get(data_at..) else {
                break;
            };
            let mut dec = flate2::read::DeflateDecoder::new(tail);
            let _ = (&mut dec).take(room).read_to_end(&mut out);
            let consumed = dec.total_in() as usize;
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
        match method {
            0 => out.extend_from_slice(&data[..data.len().min(room as usize)]),
            8 => {
                let _ = flate2::read::DeflateDecoder::new(data)
                    .take(room)
                    .read_to_end(&mut out);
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
}
