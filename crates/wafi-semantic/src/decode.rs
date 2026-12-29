//! Bounded iterative decoder for Step 1 of the semantic pipeline
//! (`docs/waf-semantic-engine.md`, issue #115).
//!
//! Produces deduplicated decoded variants using breadth-first search (no
//! recursion) under strict depth, variant-count, total-byte, and total-work
//! budgets. Each variant records the sequence of decodings that produced it.

use std::collections::VecDeque;

use crate::profile::{ByteClass, ByteProfile};

/// One decoding transformation applied to produce a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeStep {
    /// `%XX`, `%uXXXX`, and `+` (form space).
    Url,
    /// HTML character references (`&lt;`, `&#60;`, `&#x3c;`, etc.).
    HtmlEntity,
    /// `\uXXXX`, `\u{XXXXX}`, and `\xXX` escapes.
    UnicodeEscape,
    /// Contiguous Base64 runs that decode to predominantly printable text.
    Base64,
    /// Contiguous hex runs (`0x...` or even-length hex) that decode to printable text.
    Hex,
}

impl DecodeStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::HtmlEntity => "html_entity",
            Self::UnicodeEscape => "unicode_escape",
            Self::Base64 => "base64",
            Self::Hex => "hex",
        }
    }
}

/// A decoded variant of an input value, with provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub bytes: Vec<u8>,
    pub path: Vec<DecodeStep>,
}

/// Budgets for bounded decoding of a single value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeConfig {
    /// Maximum number of decoding layers applied in sequence.
    pub max_depth: usize,
    /// Maximum number of distinct decoded variants retained.
    pub max_variants: usize,
    /// Base byte budget across all retained variants (plus 4x input length).
    pub max_bytes: usize,
    /// Base work budget in bytes read across decoders (plus 16x input length).
    pub max_work: usize,
    /// Minimum length of a Base64 or hex run before attempting text decoding.
    pub min_encoded_run: usize,
}

impl Default for DecodeConfig {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_variants: 12,
            max_bytes: 32 * 1024,
            max_work: 128 * 1024,
            min_encoded_run: 16,
        }
    }
}

/// Result of bounded decoding, including whether budgets were exhausted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeResult {
    pub variants: Vec<Variant>,
    pub over_budget: bool,
}

/// Decode `input` iteratively under `config`.
pub fn decode_variants(input: &[u8], config: &DecodeConfig) -> DecodeResult {
    if input.is_empty() || config.max_depth == 0 || config.max_variants == 0 {
        return DecodeResult {
            variants: Vec::new(),
            over_budget: false,
        };
    }
    let profile = ByteProfile::of(input);
    decode_variants_with_profile(input, &profile, config)
}

#[inline]
fn step_maybe_applicable(step: DecodeStep, profile: &ByteProfile, min_run: usize) -> bool {
    match step {
        DecodeStep::Url => profile.has_any(ByteClass::Percent as u32 | ByteClass::Plus as u32),
        DecodeStep::HtmlEntity => profile.has(ByteClass::Amp),
        DecodeStep::UnicodeEscape => profile.has_any(
            ByteClass::Backslash as u32
                | ByteClass::Nul as u32
                | ByteClass::High as u32
                | ByteClass::Plus as u32,
        ),
        DecodeStep::Base64 | DecodeStep::Hex => {
            profile.len >= min_run
                && profile.has_any(
                    ByteClass::Lower as u32 | ByteClass::Upper as u32 | ByteClass::Digit as u32,
                )
        }
    }
}

/// Decode `input` iteratively under `config`, reusing a precomputed [`ByteProfile`].
pub fn decode_variants_with_profile(
    input: &[u8],
    raw_profile: &ByteProfile,
    config: &DecodeConfig,
) -> DecodeResult {
    if input.is_empty() || config.max_depth == 0 || config.max_variants == 0 {
        return DecodeResult {
            variants: Vec::new(),
            over_budget: false,
        };
    }

    let mut bytes_left = config
        .max_bytes
        .saturating_add(input.len().saturating_mul(4));
    let mut work_left = config
        .max_work
        .saturating_add(input.len().saturating_mul(16));
    let mut out: Vec<Variant> = Vec::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut over_budget = false;

    const STEPS: [DecodeStep; 5] = [
        DecodeStep::Url,
        DecodeStep::HtmlEntity,
        DecodeStep::UnicodeEscape,
        DecodeStep::Base64,
        DecodeStep::Hex,
    ];

    // Seed pass from original `input` (depth 0 -> 1).
    for step in STEPS {
        if out.len() >= config.max_variants || bytes_left == 0 {
            over_budget = true;
            break;
        }
        if input.len() > work_left {
            work_left = 0;
            over_budget = true;
            break;
        }
        work_left -= input.len();

        if !step_maybe_applicable(step, raw_profile, config.min_encoded_run) {
            continue;
        }
        let Some(decoded) =
            apply_step_with_profile(step, input, raw_profile, config.min_encoded_run)
        else {
            continue;
        };
        if decoded.is_empty() || decoded == input {
            continue;
        }
        if decoded.len() > bytes_left {
            over_budget = true;
            continue;
        }
        if out.iter().any(|v| v.bytes == decoded) {
            continue;
        }
        bytes_left -= decoded.len();
        let idx = out.len();
        out.push(Variant {
            bytes: decoded,
            path: vec![step],
        });
        if config.max_depth > 1 {
            queue.push_back(idx);
        }
    }

    // BFS layers 1..max_depth.
    while let Some(idx) = queue.pop_front() {
        let depth = out[idx].path.len();
        if depth >= config.max_depth {
            continue;
        }
        let parent_len = out[idx].bytes.len();
        let parent_profile = ByteProfile::of(&out[idx].bytes);
        for step in STEPS {
            if out.len() >= config.max_variants || bytes_left == 0 {
                over_budget = true;
                break;
            }
            if parent_len > work_left {
                work_left = 0;
                over_budget = true;
                break;
            }
            work_left -= parent_len;

            if !step_maybe_applicable(step, &parent_profile, config.min_encoded_run) {
                continue;
            }
            let Some(decoded) = apply_step_with_profile(
                step,
                &out[idx].bytes,
                &parent_profile,
                config.min_encoded_run,
            ) else {
                continue;
            };
            if decoded.is_empty() || decoded == input || decoded == out[idx].bytes {
                continue;
            }
            if decoded.len() > bytes_left {
                over_budget = true;
                continue;
            }
            if out.iter().any(|v| v.bytes == decoded) {
                continue;
            }
            let mut path = out[idx].path.clone();
            path.push(step);
            bytes_left -= decoded.len();
            let next_idx = out.len();
            out.push(Variant {
                bytes: decoded,
                path,
            });
            if depth + 1 < config.max_depth {
                queue.push_back(next_idx);
            }
        }
        if over_budget && (out.len() >= config.max_variants || work_left == 0 || bytes_left == 0) {
            break;
        }
    }

    DecodeResult {
        variants: out,
        over_budget,
    }
}

fn apply_step_with_profile(
    step: DecodeStep,
    input: &[u8],
    profile: &ByteProfile,
    min_run: usize,
) -> Option<Vec<u8>> {
    match step {
        DecodeStep::Url => decode_url(input),
        DecodeStep::HtmlEntity => decode_html_entities(input),
        DecodeStep::UnicodeEscape => decode_unicode_escapes_with_profile(input, profile),
        DecodeStep::Base64 => decode_base64_runs(input, min_run),
        DecodeStep::Hex => decode_hex_runs(input, min_run),
    }
}

#[inline]
fn ensure_out<'a>(
    out: &'a mut Option<Vec<u8>>,
    input: &[u8],
    prefix_end: usize,
) -> &'a mut Vec<u8> {
    out.get_or_insert_with(|| {
        let mut v = Vec::with_capacity(input.len());
        v.extend_from_slice(&input[..prefix_end]);
        v
    })
}

const HEX_LUT: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0xff,
        };
        i += 1;
    }
    t
};

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    let v = HEX_LUT[b as usize];
    if v == 0xff { None } else { Some(v) }
}

fn decode_url(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => {
                ensure_out(&mut out, input, i).push(b' ');
                i += 1;
            }
            b'%' if i + 5 < input.len()
                && (input[i + 1] == b'u' || input[i + 1] == b'U')
                && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                    hex_val(input[i + 2]),
                    hex_val(input[i + 3]),
                    hex_val(input[i + 4]),
                    hex_val(input[i + 5]),
                ) =>
            {
                let cp =
                    ((d0 as u32) << 12) | ((d1 as u32) << 8) | ((d2 as u32) << 4) | (d3 as u32);
                if let Some(ch) = char::from_u32(cp) {
                    let mut buf = [0u8; 4];
                    ensure_out(&mut out, input, i)
                        .extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += 6;
                } else {
                    if let Some(v) = out.as_mut() {
                        v.push(b'%');
                    }
                    i += 1;
                }
            }
            b'%' if i + 2 < input.len() => match (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                (Some(hi), Some(lo)) => {
                    ensure_out(&mut out, input, i).push((hi << 4) | lo);
                    i += 3;
                }
                _ => {
                    if let Some(v) = out.as_mut() {
                        v.push(b'%');
                    }
                    i += 1;
                }
            },
            b => {
                if let Some(v) = out.as_mut() {
                    v.push(b);
                }
                i += 1;
            }
        }
    }
    out
}

pub(crate) fn decode_html_entities(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'&' {
            if let Some(v) = out.as_mut() {
                v.push(input[i]);
            }
            i += 1;
            continue;
        }
        if i + 2 < input.len() && input[i + 1] == b'#' {
            let (is_hex, start) = if input[i + 2] == b'x' || input[i + 2] == b'X' {
                (true, i + 3)
            } else {
                (false, i + 2)
            };
            let mut j = start;
            let mut val: u32 = 0;
            let mut digits = 0usize;
            while j < input.len() && digits < 8 {
                let d = if is_hex {
                    hex_val(input[j])
                } else if input[j].is_ascii_digit() {
                    Some(input[j] - b'0')
                } else {
                    None
                };
                match d {
                    Some(d) => {
                        val = val
                            .saturating_mul(if is_hex { 16 } else { 10 })
                            .saturating_add(d as u32);
                        digits += 1;
                        j += 1;
                    }
                    None => break,
                }
            }
            if digits > 0 {
                // Consume trailing leading-zero overflow digits if any, up to 16.
                while j < input.len()
                    && j - start < 16
                    && ((is_hex && hex_val(input[j]).is_some())
                        || (!is_hex && input[j].is_ascii_digit()))
                {
                    j += 1;
                }
                if j < input.len() && input[j] == b';' {
                    j += 1;
                }
                if let Some(ch) = char::from_u32(val) {
                    let mut buf = [0u8; 4];
                    ensure_out(&mut out, input, i)
                        .extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i = j;
                    continue;
                }
            }
        } else {
            // Named entity up to 12 ASCII letters.
            let mut j = i + 1;
            while j < input.len() && j - (i + 1) < 12 && input[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j > i + 1 {
                let name = &input[i + 1..j];
                let has_semi = j < input.len() && input[j] == b';';
                let decoded: Option<&[u8]> = if name.eq_ignore_ascii_case(b"lt") {
                    Some(b"<")
                } else if name.eq_ignore_ascii_case(b"gt") {
                    Some(b">")
                } else if name.eq_ignore_ascii_case(b"quot") {
                    Some(b"\"")
                } else if name.eq_ignore_ascii_case(b"apos") {
                    Some(b"'")
                } else if name.eq_ignore_ascii_case(b"amp") {
                    Some(b"&")
                } else if has_semi && name.eq_ignore_ascii_case(b"colon") {
                    Some(b":")
                } else if has_semi && name.eq_ignore_ascii_case(b"tab") {
                    Some(b"\t")
                } else if has_semi && name.eq_ignore_ascii_case(b"newline") {
                    Some(b"\n")
                } else if has_semi && name.eq_ignore_ascii_case(b"lpar") {
                    Some(b"(")
                } else if has_semi && name.eq_ignore_ascii_case(b"rpar") {
                    Some(b")")
                } else if has_semi && name.eq_ignore_ascii_case(b"sol") {
                    Some(b"/")
                } else if has_semi && name.eq_ignore_ascii_case(b"bsol") {
                    Some(b"\\")
                } else if has_semi && name.eq_ignore_ascii_case(b"semi") {
                    Some(b";")
                } else if has_semi && name.eq_ignore_ascii_case(b"equals") {
                    Some(b"=")
                } else if has_semi && name.eq_ignore_ascii_case(b"comma") {
                    Some(b",")
                } else if has_semi && name.eq_ignore_ascii_case(b"quest") {
                    Some(b"?")
                } else if has_semi && name.eq_ignore_ascii_case(b"num") {
                    Some(b"#")
                } else {
                    None
                };
                if let Some(rep) = decoded {
                    ensure_out(&mut out, input, i).extend_from_slice(rep);
                    i = if has_semi { j + 1 } else { j };
                    continue;
                }
            }
        }
        if let Some(v) = out.as_mut() {
            v.push(b'&');
        }
        i += 1;
    }
    out
}

fn map_confusable_cp(cp: u32) -> Option<u8> {
    match cp {
        0xff01..=0xff5e => Some((cp - 0xfee0) as u8),
        0x2215 | 0x2044 => Some(b'/'),
        0x2216 => Some(b'\\'),
        // IDNA / WHATWG URL dot confusables (`。`, `｡`, `︒`).
        0x3002 | 0xff61 | 0xfe12 => Some(b'.'),
        // Circled Latin letters and digits (`ⓛⓞⓒⓐⓛⓗⓞⓢⓣ`, `①②⑦`).
        0x24b6..=0x24cf => Some(b'A' + (cp - 0x24b6) as u8),
        0x24d0..=0x24e9 => Some(b'a' + (cp - 0x24d0) as u8),
        0x2460..=0x2468 => Some(b'1' + (cp - 0x2460) as u8),
        0x24ea => Some(b'0'),
        _ => None,
    }
}

fn decode_unicode_escapes_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Vec<u8>> {
    let has_bs = profile.has(ByteClass::Backslash);
    let has_nul = profile.has(ByteClass::Nul);
    let has_high = profile.has(ByteClass::High);
    let has_plus = profile.has(ByteClass::Plus);
    if !has_bs && !has_nul && !has_high && !has_plus {
        return None;
    }

    // UTF-16 / UTF-32 NUL-interleaved ASCII (e.g. `\0\0\0<\0\0\0s\0\0\0v\0\0\0g`).
    if has_nul && input.len() >= 8 {
        let mut nuls = 0usize;
        let mut non_nuls = 0usize;
        let mut printable_non_nuls = 0usize;
        for &b in input {
            if b == 0 {
                nuls += 1;
            } else {
                non_nuls += 1;
                if (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n') {
                    printable_non_nuls += 1;
                }
            }
        }
        if non_nuls >= 4 && nuls * 10 >= input.len() * 4 && printable_non_nuls * 20 >= non_nuls * 17
        {
            let stripped: Vec<u8> = input.iter().copied().filter(|&b| b != 0).collect();
            return Some(stripped);
        }
    }

    let mut out: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        // Common UTF-7 HTML/XML active-character shifts (`+ADw-` = `<`, `+AD4-` = `>`, etc.).
        if has_plus && b == b'+' && i + 4 < input.len() && input[i + 4] == b'-' {
            let mapped = match &input[i..i + 5] {
                b"+ADw-" => Some(b'<'),
                b"+AD4-" => Some(b'>'),
                b"+ACI-" => Some(b'"'),
                b"+ACc-" => Some(b'\''),
                b"+AD0-" => Some(b'='),
                b"+AC8-" => Some(b'/'),
                b"+ACg-" => Some(b'('),
                b"+ACk-" => Some(b')'),
                _ => None,
            };
            if let Some(ch) = mapped {
                ensure_out(&mut out, input, i).push(ch);
                i += 5;
                continue;
            }
        }
        // Raw 2-byte overlong UTF-8 (`0xC0`/`0xC1` + `0x80..=0xBF` -> ASCII `0x00..=0x7F`).
        if has_high
            && (b == 0xc0 || b == 0xc1)
            && i + 1 < input.len()
            && (input[i + 1] & 0xc0) == 0x80
        {
            let cp = ((b as u32 & 0x1f) << 6) | (input[i + 1] as u32 & 0x3f);
            if (0x20..=0x7e).contains(&cp) {
                ensure_out(&mut out, input, i).push(cp as u8);
                i += 2;
                continue;
            }
        }
        // Raw 4-byte overlong UTF-8 (`0xF0 0x80 0x80..0x81 0x80..0xBF` -> ASCII `0x20..=0x7E`).
        if has_high
            && b == 0xf0
            && i + 3 < input.len()
            && input[i + 1] == 0x80
            && (input[i + 2] == 0x80 || input[i + 2] == 0x81)
            && (input[i + 3] & 0xc0) == 0x80
        {
            let cp = ((input[i + 2] as u32 & 0x3f) << 6) | (input[i + 3] as u32 & 0x3f);
            if (0x20..=0x7e).contains(&cp) {
                ensure_out(&mut out, input, i).push(cp as u8);
                i += 4;
                continue;
            }
        }
        // Raw 3-byte overlong UTF-8 (`0xE0 0x80..0x81 0x80..0xBF`) & fullwidth/slash confusables.
        if has_high && b >= 0xe0 && i + 2 < input.len() {
            let (b0, b1, b2) = (b, input[i + 1], input[i + 2]);
            if b0 == 0xe0 && (b1 == 0x80 || b1 == 0x81) && (b2 & 0xc0) == 0x80 {
                let cp = ((b1 as u32 & 0x3f) << 6) | (b2 as u32 & 0x3f);
                if (0x20..=0x7e).contains(&cp) {
                    ensure_out(&mut out, input, i).push(cp as u8);
                    i += 3;
                    continue;
                }
            } else if matches!(b0, 0xe2 | 0xe3 | 0xef) && (b1 & 0xc0) == 0x80 && (b2 & 0xc0) == 0x80
            {
                let cp =
                    ((b0 as u32 & 0x0f) << 12) | ((b1 as u32 & 0x3f) << 6) | (b2 as u32 & 0x3f);
                if let Some(ch) = map_confusable_cp(cp) {
                    ensure_out(&mut out, input, i).push(ch);
                    i += 3;
                    continue;
                }
            }
        }
        if has_bs && b == b'\\' && i + 1 < input.len() {
            match input[i + 1] {
                b'x' | b'X' if i + 3 < input.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(input[i + 2]), hex_val(input[i + 3])) {
                        ensure_out(&mut out, input, i).push((hi << 4) | lo);
                        i += 4;
                        continue;
                    }
                }
                b'u' | b'U' => {
                    if i + 2 < input.len() && input[i + 2] == b'{' {
                        let mut j = i + 3;
                        let mut cp: u32 = 0;
                        let mut digits = 0usize;
                        while j < input.len() && digits < 6 {
                            if let Some(d) = hex_val(input[j]) {
                                cp = (cp << 4) | (d as u32);
                                digits += 1;
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        if digits > 0
                            && j < input.len()
                            && input[j] == b'}'
                            && let Some(ch) = char::from_u32(cp)
                        {
                            let dst = ensure_out(&mut out, input, i);
                            if let Some(ascii) = map_confusable_cp(cp) {
                                dst.push(ascii);
                            } else {
                                let mut buf = [0u8; 4];
                                dst.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            i = j + 1;
                            continue;
                        }
                    } else if i + 5 < input.len()
                        && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                            hex_val(input[i + 2]),
                            hex_val(input[i + 3]),
                            hex_val(input[i + 4]),
                            hex_val(input[i + 5]),
                        )
                    {
                        let cp = ((d0 as u32) << 12)
                            | ((d1 as u32) << 8)
                            | ((d2 as u32) << 4)
                            | (d3 as u32);
                        if let Some(ch) = char::from_u32(cp) {
                            let dst = ensure_out(&mut out, input, i);
                            if let Some(ascii) = map_confusable_cp(cp) {
                                dst.push(ascii);
                            } else {
                                let mut buf = [0u8; 4];
                                dst.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            i += 6;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(v) = out.as_mut() {
            v.push(b);
        }
        i += 1;
    }
    out
}

const B64_LUT: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => 64,
            _ => 0xff,
        };
        i += 1;
    }
    t
};

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    let v = B64_LUT[b as usize];
    if v < 64 { Some(v) } else { None }
}

#[inline]
fn is_b64_char(b: u8) -> bool {
    B64_LUT[b as usize] != 0xff
}

pub(crate) fn decode_base64_slice(src: &[u8]) -> Option<Vec<u8>> {
    // Strip trailing '=' padding.
    let trimmed = {
        let end = src.iter().rposition(|&b| b != b'=')?;
        &src[..=end]
    };
    if trimmed.len() < 4 || trimmed.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= trimmed.len() {
        let a = b64_val(trimmed[i])?;
        let b = b64_val(trimmed[i + 1])?;
        let c = b64_val(trimmed[i + 2])?;
        let d = b64_val(trimmed[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match trimmed.len() - i {
        0 => {}
        2 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            let c = b64_val(trimmed[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }
    Some(out)
}

#[inline]
fn is_printable_text_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\r' || b == b'\n'
}

#[inline]
fn is_binary_ctrl_byte(b: u8) -> bool {
    (b < 0x20 && b != b'\t' && b != b'\r' && b != b'\n') || b == 0x7f
}

fn decode_base64_text(src: &[u8]) -> Option<Vec<u8>> {
    let end = src.iter().rposition(|&b| b != b'=')?;
    let trimmed = &src[..=end];
    if trimmed.len() < 4 || trimmed.len() % 4 == 1 {
        return None;
    }
    // Zero-allocation pre-check on the first 4 groups (12 decoded bytes):
    // rejects binary/random tokens, UUIDs, and hashes without allocating.
    let mut stack = [0u8; 12];
    let mut stack_len = 0usize;
    let mut printable = 0usize;
    let mut i = 0usize;
    let pre_limit = trimmed.len().min(16);
    while i + 4 <= pre_limit {
        let a = b64_val(trimmed[i])?;
        let b = b64_val(trimmed[i + 1])?;
        let c = b64_val(trimmed[i + 2])?;
        let d = b64_val(trimmed[i + 3])?;
        let b0 = (a << 2) | (b >> 4);
        let b1 = (b << 4) | (c >> 2);
        let b2 = (c << 6) | d;
        if is_binary_ctrl_byte(b0) || is_binary_ctrl_byte(b1) || is_binary_ctrl_byte(b2) {
            return None;
        }
        printable += usize::from(is_printable_text_byte(b0))
            + usize::from(is_printable_text_byte(b1))
            + usize::from(is_printable_text_byte(b2));
        stack[stack_len] = b0;
        stack[stack_len + 1] = b1;
        stack[stack_len + 2] = b2;
        stack_len += 3;
        i += 4;
    }

    let total_cap = (trimmed.len() * 3) / 4;
    let mut out = Vec::with_capacity(total_cap);
    out.extend_from_slice(&stack[..stack_len]);
    while i + 4 <= trimmed.len() {
        let a = b64_val(trimmed[i])?;
        let b = b64_val(trimmed[i + 1])?;
        let c = b64_val(trimmed[i + 2])?;
        let d = b64_val(trimmed[i + 3])?;
        let b0 = (a << 2) | (b >> 4);
        let b1 = (b << 4) | (c >> 2);
        let b2 = (c << 6) | d;
        if is_binary_ctrl_byte(b0) || is_binary_ctrl_byte(b1) || is_binary_ctrl_byte(b2) {
            return None;
        }
        printable += usize::from(is_printable_text_byte(b0))
            + usize::from(is_printable_text_byte(b1))
            + usize::from(is_printable_text_byte(b2));
        out.push(b0);
        out.push(b1);
        out.push(b2);
        i += 4;
    }
    match trimmed.len() - i {
        0 => {}
        2 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            let b0 = (a << 2) | (b >> 4);
            if is_binary_ctrl_byte(b0) {
                return None;
            }
            printable += usize::from(is_printable_text_byte(b0));
            out.push(b0);
        }
        3 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            let c = b64_val(trimmed[i + 2])?;
            let b0 = (a << 2) | (b >> 4);
            let b1 = (b << 4) | (c >> 2);
            if is_binary_ctrl_byte(b0) || is_binary_ctrl_byte(b1) {
                return None;
            }
            printable +=
                usize::from(is_printable_text_byte(b0)) + usize::from(is_printable_text_byte(b1));
            out.push(b0);
            out.push(b1);
        }
        _ => return None,
    }
    if !out.is_empty() && printable * 20 >= out.len() * 19 {
        Some(out)
    } else {
        None
    }
}

fn decode_base64_runs(input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    if input.len() < min_run || min_run == 0 {
        return None;
    }
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0usize;

    // Stride-skipping fast scan while nothing has decoded yet: any maximal b64 run
    // of length >= min_run starting at >= i must cover `i + min_run - 1` or start
    // strictly after it. Invariant: i == 0 || !is_b64_char(input[i - 1]).
    while i + min_run <= input.len() {
        let probe = i + min_run - 1;
        if !is_b64_char(input[probe]) {
            i = probe + 1;
            continue;
        }
        let mut start = probe;
        while start > i && is_b64_char(input[start - 1]) {
            start -= 1;
        }
        let mut end = probe + 1;
        while end < input.len() && is_b64_char(input[end]) {
            end += 1;
        }
        if end - start >= min_run
            && let Some(decoded) = decode_base64_text(&input[start..end])
        {
            ensure_out(&mut out, input, start).extend_from_slice(&decoded);
            i = end;
            break;
        }
        i = end + 1;
    }

    let out_vec = out.as_mut()?;
    while i < input.len() {
        if is_b64_char(input[i]) {
            let start = i;
            while i < input.len() && is_b64_char(input[i]) {
                i += 1;
            }
            let run = &input[start..i];
            if run.len() >= min_run
                && let Some(decoded) = decode_base64_text(run)
            {
                out_vec.extend_from_slice(&decoded);
                continue;
            }
            out_vec.extend_from_slice(run);
        } else {
            out_vec.push(input[i]);
            i += 1;
        }
    }
    out
}

fn decode_hex_text(run: &[u8], has_prefix: bool) -> Option<Vec<u8>> {
    // Zero-allocation pre-check on the first 12 decoded bytes (24 hex chars).
    let mut stack = [0u8; 12];
    let mut stack_len = 0usize;
    let mut printable = 0usize;
    let mut alpha = 0usize;
    let mut k = 0usize;
    let pre_limit = run.len().min(24);
    while k < pre_limit {
        let byte = (hex_val(run[k])? << 4) | hex_val(run[k + 1])?;
        if is_binary_ctrl_byte(byte) {
            return None;
        }
        printable += usize::from(is_printable_text_byte(byte));
        alpha += usize::from(byte.is_ascii_alphabetic());
        stack[stack_len] = byte;
        stack_len += 1;
        k += 2;
    }
    let mut out = Vec::with_capacity(run.len() / 2);
    out.extend_from_slice(&stack[..stack_len]);
    while k < run.len() {
        let byte = (hex_val(run[k])? << 4) | hex_val(run[k + 1])?;
        if is_binary_ctrl_byte(byte) {
            return None;
        }
        printable += usize::from(is_printable_text_byte(byte));
        alpha += usize::from(byte.is_ascii_alphabetic());
        out.push(byte);
        k += 2;
    }
    if (has_prefix || alpha >= 3) && !out.is_empty() && printable * 20 >= out.len() * 19 {
        Some(out)
    } else {
        None
    }
}

#[inline]
fn is_hex(b: u8) -> bool {
    HEX_LUT[b as usize] != 0xff
}

/// Exact check for whether a maximal hex run at `start` had an unconsumed `0x`/`0X` prefix
/// under the left-to-right greedy scanner.
fn hex_run_has_prefix(input: &[u8], start: usize) -> bool {
    if start < 2 || input[start - 2] != b'0' || (input[start - 1] | 0x20) != b'x' {
        return false;
    }
    let mut p = start - 2;
    let mut consumed = false;
    while p > 0 {
        if is_hex(input[p - 1]) {
            return false;
        }
        if p >= 2 && input[p - 2] == b'0' && (input[p - 1] | 0x20) == b'x' {
            consumed = !consumed;
            p -= 2;
        } else {
            break;
        }
    }
    !consumed
}

fn decode_hex_runs(input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    if input.len() < min_run || min_run == 0 {
        return None;
    }
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0usize;

    // Stride-skipping fast scan while nothing has decoded yet.
    // Invariant: i == 0 || !is_hex(input[i - 1]).
    while i + min_run <= input.len() {
        let probe = i + min_run - 1;
        if !is_hex(input[probe]) {
            i = probe + 1;
            continue;
        }
        let mut start = probe;
        while start > i && is_hex(input[start - 1]) {
            start -= 1;
        }
        let mut end = probe + 1;
        while end < input.len() && is_hex(input[end]) {
            end += 1;
        }
        let run = &input[start..end];
        if run.len() >= min_run && run.len().is_multiple_of(2) {
            let prefix = hex_run_has_prefix(input, start);
            if let Some(decoded) = decode_hex_text(run, prefix) {
                let copy_until = if prefix { start - 2 } else { start };
                ensure_out(&mut out, input, copy_until).extend_from_slice(&decoded);
                i = end;
                break;
            }
        }
        i = end + 1;
    }

    let out_vec = out.as_mut()?;
    while i < input.len() {
        let prefix = i + 2 < input.len()
            && input[i] == b'0'
            && (input[i + 1] == b'x' || input[i + 1] == b'X');
        let start = if prefix { i + 2 } else { i };
        if start < input.len() && is_hex(input[start]) {
            let mut j = start;
            while j < input.len() && is_hex(input[j]) {
                j += 1;
            }
            let run = &input[start..j];
            if run.len() >= min_run
                && run.len().is_multiple_of(2)
                && let Some(decoded) = decode_hex_text(run, prefix)
            {
                out_vec.extend_from_slice(&decoded);
                i = j;
                continue;
            }
            out_vec.extend_from_slice(&input[i..j]);
            i = j;
        } else {
            out_vec.push(input[i]);
            i += 1;
        }
    }
    out
}
