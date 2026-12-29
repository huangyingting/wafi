//! Bounded iterative decoder for Step 1 of the semantic pipeline
//! (`docs/waf-semantic-engine.md`, issue #115).
//!
//! Produces deduplicated decoded variants using breadth-first search (no
//! recursion) under strict depth, variant-count, total-byte, and total-work
//! budgets. Each variant records the sequence of decodings that produced it.

use std::collections::VecDeque;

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

        let Some(decoded) = apply_step(step, input, config.min_encoded_run) else {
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

            let Some(decoded) = apply_step(step, &out[idx].bytes, config.min_encoded_run) else {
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

fn apply_step(step: DecodeStep, input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    match step {
        DecodeStep::Url => decode_url(input),
        DecodeStep::HtmlEntity => decode_html_entities(input),
        DecodeStep::UnicodeEscape => decode_unicode_escapes(input),
        DecodeStep::Base64 => decode_base64_runs(input, min_run),
        DecodeStep::Hex => decode_hex_runs(input, min_run),
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_url(input: &[u8]) -> Option<Vec<u8>> {
    if !input.iter().any(|&b| b == b'%' || b == b'+') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => {
                out.push(b' ');
                changed = true;
                i += 1;
            }
            b'%' if i + 5 < input.len()
                && (input[i + 1] == b'u' || input[i + 1] == b'U')
                && hex_val(input[i + 2]).is_some()
                && hex_val(input[i + 3]).is_some()
                && hex_val(input[i + 4]).is_some()
                && hex_val(input[i + 5]).is_some() =>
            {
                let cp = ((hex_val(input[i + 2]).unwrap() as u32) << 12)
                    | ((hex_val(input[i + 3]).unwrap() as u32) << 8)
                    | ((hex_val(input[i + 4]).unwrap() as u32) << 4)
                    | (hex_val(input[i + 5]).unwrap() as u32);
                if let Some(ch) = char::from_u32(cp) {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    changed = true;
                    i += 6;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'%' if i + 2 < input.len() => match (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    changed = true;
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    changed.then_some(out)
}

pub(crate) fn decode_html_entities(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'&') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'&' {
            out.push(input[i]);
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
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    changed = true;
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
                    out.extend_from_slice(rep);
                    changed = true;
                    i = if has_semi { j + 1 } else { j };
                    continue;
                }
            }
        }
        out.push(b'&');
        i += 1;
    }
    changed.then_some(out)
}

fn map_confusable_cp(cp: u32) -> Option<u8> {
    match cp {
        0xff01..=0xff5e => Some((cp - 0xfee0) as u8),
        0x2215 => Some(b'/'),
        0x2216 => Some(b'\\'),
        _ => None,
    }
}

fn decode_unicode_escapes(input: &[u8]) -> Option<Vec<u8>> {
    let has_bs = input.contains(&b'\\');
    let has_nul = input.contains(&0);
    let has_high = input.iter().any(|&b| b >= 0xc0);
    let has_utf7 = input.windows(3).any(|w| w == b"+AD" || w == b"+AC");
    if !has_bs && !has_nul && !has_high && !has_utf7 {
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

    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        // Common UTF-7 HTML/XML active-character shifts (`+ADw-` = `<`, `+AD4-` = `>`, etc.).
        if has_utf7 && input[i] == b'+' && i + 4 < input.len() && input[i + 4] == b'-' {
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
                out.push(ch);
                changed = true;
                i += 5;
                continue;
            }
        }
        // Raw 2-byte overlong UTF-8 (`0xC0`/`0xC1` + `0x80..=0xBF` -> ASCII `0x00..=0x7F`).
        if has_high
            && (input[i] == 0xc0 || input[i] == 0xc1)
            && i + 1 < input.len()
            && (input[i + 1] & 0xc0) == 0x80
        {
            let cp = ((input[i] as u32 & 0x1f) << 6) | (input[i + 1] as u32 & 0x3f);
            if (0x20..=0x7e).contains(&cp) {
                out.push(cp as u8);
                changed = true;
                i += 2;
                continue;
            }
        }
        // Raw 3-byte overlong UTF-8 (`0xE0 0x80..0x81 0x80..0xBF`) & fullwidth/slash confusables.
        if has_high && i + 2 < input.len() {
            let (b0, b1, b2) = (input[i], input[i + 1], input[i + 2]);
            if b0 == 0xe0 && (b1 == 0x80 || b1 == 0x81) && (b2 & 0xc0) == 0x80 {
                let cp = ((b1 as u32 & 0x3f) << 6) | (b2 as u32 & 0x3f);
                if (0x20..=0x7e).contains(&cp) {
                    out.push(cp as u8);
                    changed = true;
                    i += 3;
                    continue;
                }
            } else if b0 == 0xef && (b1 == 0xbc || b1 == 0xbd) && (b2 & 0xc0) == 0x80 {
                let cp = ((0x0fu32) << 12) | ((b1 as u32 & 0x3f) << 6) | (b2 as u32 & 0x3f);
                if let Some(ch) = map_confusable_cp(cp) {
                    out.push(ch);
                    changed = true;
                    i += 3;
                    continue;
                }
            } else if [b0, b1, b2] == [0xe2, 0x88, 0x95] {
                out.push(b'/');
                changed = true;
                i += 3;
                continue;
            } else if [b0, b1, b2] == [0xe2, 0x88, 0x96] {
                out.push(b'\\');
                changed = true;
                i += 3;
                continue;
            }
        }
        if has_bs && input[i] == b'\\' && i + 1 < input.len() {
            match input[i + 1] {
                b'x' | b'X' if i + 3 < input.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(input[i + 2]), hex_val(input[i + 3])) {
                        out.push((hi << 4) | lo);
                        changed = true;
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
                            if let Some(ascii) = map_confusable_cp(cp) {
                                out.push(ascii);
                            } else {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            changed = true;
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
                            if let Some(ascii) = map_confusable_cp(cp) {
                                out.push(ascii);
                            } else {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            changed = true;
                            i += 6;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(input[i]);
        i += 1;
    }
    changed.then_some(out)
}

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

#[inline]
fn is_b64_char(b: u8) -> bool {
    b64_val(b).is_some() || b == b'='
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut printable = 0usize;
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\r' || b == b'\n' {
            printable += 1;
        } else if b < 0x20 || b == 0x7f {
            // Reject binary/control bytes (e.g. protobuf/numeric hex artifacts).
            return false;
        }
    }
    printable * 20 >= bytes.len() * 19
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

fn decode_base64_runs(input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    if input.len() < min_run {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        if is_b64_char(input[i]) {
            let start = i;
            while i < input.len() && is_b64_char(input[i]) {
                i += 1;
            }
            let run = &input[start..i];
            if run.len() >= min_run
                && let Some(decoded) = decode_base64_slice(run)
                && looks_like_text(&decoded)
            {
                out.extend_from_slice(&decoded);
                changed = true;
                continue;
            }
            out.extend_from_slice(run);
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    changed.then_some(out)
}

fn decode_hex_runs(input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    if input.len() < min_run {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        let prefix = i + 2 < input.len()
            && input[i] == b'0'
            && (input[i + 1] == b'x' || input[i + 1] == b'X');
        let start = if prefix { i + 2 } else { i };
        if start < input.len() && hex_val(input[start]).is_some() {
            let mut j = start;
            while j < input.len() && hex_val(input[j]).is_some() {
                j += 1;
            }
            let run = &input[start..j];
            if run.len() >= min_run && run.len().is_multiple_of(2) {
                let mut decoded = Vec::with_capacity(run.len() / 2);
                let mut k = 0;
                while k < run.len() {
                    let hi = hex_val(run[k]).unwrap();
                    let lo = hex_val(run[k + 1]).unwrap();
                    decoded.push((hi << 4) | lo);
                    k += 2;
                }
                let has_alpha_word =
                    prefix || decoded.iter().filter(|b| b.is_ascii_alphabetic()).count() >= 3;
                if has_alpha_word && looks_like_text(&decoded) {
                    out.extend_from_slice(&decoded);
                    changed = true;
                    i = j;
                    continue;
                }
            }
            out.extend_from_slice(&input[i..j]);
            i = j;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    changed.then_some(out)
}
