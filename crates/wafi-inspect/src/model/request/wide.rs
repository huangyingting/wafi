//! UTF-16 and UTF-32 XML and JSON bodies: detecting their encoding and
//! decoding them, and the DOCTYPE's embedded `>` check.

use super::charset::is_xml_after_lt;
use super::xml_salvage::is_dtd_markup_decl;

#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum XmlWide {
    Utf32Le(usize),
    Utf32Be(usize),
    Utf32Order2143,
    Utf32Order3412,
    Utf16Le(usize),
    Utf16Be(usize),
}

/// Return the first byte offset of a `>` appearing inside a quoted literal,
/// comment (before `-->`), or processing instruction (before `?>`) inside a
/// `Event::DocType` body. Clean DTD declarations such as
/// `BOOK [<!ENTITY writer "hi">]` return `None`.
pub(super) fn doctype_embedded_gt(doctype: &[u8]) -> Option<usize> {
    let mut i = 0;
    let mut depth = 0usize;
    let mut in_dtd_decl = false;
    let mut quote: Option<u8> = None;
    while i < doctype.len() {
        if depth > 0 && !in_dtd_decl && quote.is_none() {
            if doctype[i..].starts_with(b"<!--") {
                if let Some(rel) = wafi_common::find::byte(b'>', &doctype[i + 4..]) {
                    let gt = i + 4 + rel;
                    if rel >= 2 && &doctype[gt - 2..=gt] == b"-->" {
                        i = gt + 1;
                        continue;
                    }
                    return Some(gt);
                }
                return None;
            }
            if doctype[i..].starts_with(b"<?") {
                if let Some(rel) = wafi_common::find::byte(b'>', &doctype[i + 2..]) {
                    let gt = i + 2 + rel;
                    if rel >= 1 && doctype[gt - 1] == b'?' {
                        i = gt + 1;
                        continue;
                    }
                    return Some(gt);
                }
                return None;
            }
            if is_dtd_markup_decl(&doctype[i..]) {
                in_dtd_decl = true;
                i += 2;
                continue;
            }
        }
        let b = doctype[i];
        if let Some(q) = quote {
            if b == b'>' {
                return Some(i);
            }
            if b == q {
                quote = None;
            }
        } else if in_dtd_decl {
            if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                in_dtd_decl = false;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            depth += 1;
        } else if b == b']' && depth > 0 {
            depth -= 1;
        }
        i += 1;
    }
    None
}

/// Extract all distinct wide-charset candidates from `Content-Type` headers
/// using both an RFC 9110 quote-aware parameter splitter (respecting `"..."`
/// quoted strings and `\` quoted-pairs) and a quote-blind `;`/`,` fallback when
/// `"` appears so an unclosed quote can never pair with a later `charset="..."`
/// opening quote and shadow it.
fn collect_wide_charsets_from_content_types(content_types: &[String]) -> Vec<XmlWide> {
    let mut out: Vec<XmlWide> = Vec::new();
    let mut push = |w: XmlWide| {
        if !out.contains(&w) {
            out.push(w);
        }
    };
    let mut push_segment = |seg: &str| {
        let trimmed = seg.trim();
        let Some((k, raw_v)) = trimmed.split_once('=') else {
            return;
        };
        if !k.trim().eq_ignore_ascii_case("charset") {
            return;
        }
        // Unquote `"..."` (unescaping RFC 9110 quoted-pairs) or `'...'`,
        // then normalize identically to `xml_encoding_name` (uppercase
        // ASCII alphanumerics only).
        let v = raw_v.trim();
        let unquoted = if let Some(inner) = v.strip_prefix('"') {
            let mut buf = String::with_capacity(inner.len());
            let mut esc = false;
            for ch in inner.chars() {
                if esc {
                    buf.push(ch);
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    break;
                } else {
                    buf.push(ch);
                }
            }
            buf
        } else {
            v.trim_matches('\'').to_string()
        };
        let norm: String = unquoted
            .bytes()
            .filter(u8::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase() as char)
            .collect();
        match norm.as_str() {
            "UTF16LE" | "UCS2LE" | "ISO10646UCS2LE" => push(XmlWide::Utf16Le(0)),
            "UTF16BE" | "UCS2BE" | "ISO10646UCS2BE" => push(XmlWide::Utf16Be(0)),
            "UTF16" | "UCS2" | "ISO10646UCS2" => {
                push(XmlWide::Utf16Be(0));
                push(XmlWide::Utf16Le(0));
            }
            "UTF32LE" | "UCS4LE" | "ISO10646UCS4LE" => push(XmlWide::Utf32Le(0)),
            "UTF32BE" | "UCS4BE" | "ISO10646UCS4BE" => push(XmlWide::Utf32Be(0)),
            "UTF32" | "UCS4" | "ISO10646UCS4" => {
                push(XmlWide::Utf32Be(0));
                push(XmlWide::Utf32Le(0));
            }
            _ => {}
        }
    };
    for ct in content_types {
        let bytes = ct.as_bytes();
        let mut p = 0;
        let mut no_more_dquote = false;
        let mut seg_start = 0;
        let mut first_segment = true;
        while p <= bytes.len() {
            let at_end = p == bytes.len();
            let b = if at_end { 0 } else { bytes[p] };
            if !at_end && b == b'"' && !no_more_dquote {
                // Only treat `"` as a quoted-string if a closing `"` exists;
                // an unclosed quote must not swallow subsequent `; charset=`
                // or comma-folded `, application/xml; charset=` parameters.
                let mut q = p + 1;
                let mut esc = false;
                let mut closed = None;
                while q < bytes.len() {
                    if esc {
                        esc = false;
                    } else if bytes[q] == b'\\' {
                        esc = true;
                    } else if bytes[q] == b'"' {
                        closed = Some(q + 1);
                        break;
                    }
                    q += 1;
                }
                if let Some(after_q) = closed {
                    p = after_q;
                    continue;
                }
                no_more_dquote = true;
                p += 1;
                continue;
            }
            if at_end || b == b';' || b == b',' {
                let seg = &ct[seg_start..p];
                seg_start = p + 1;
                let was_first = first_segment;
                // A `,` begins a new folded media-type entry whose first
                // segment is the media type, not a parameter.
                first_segment = b == b',';
                p += 1;
                if was_first {
                    continue;
                }
                push_segment(seg);
                continue;
            }
            p += 1;
        }
        // Quote-blind pass when `"` appears so an unclosed quote paired with a
        // later quoted `charset="utf-16le"` or `y=""` can never shadow it.
        if bytes.contains(&b'"') {
            for seg in ct.split([';', ',']) {
                push_segment(seg);
            }
        }
    }
    out
}

fn wide_matches_body(body: &[u8], wide: XmlWide) -> bool {
    match wide {
        XmlWide::Utf16Le(_) => {
            let mut i = 0;
            while i + 2 <= body.len() {
                let u = u16::from_le_bytes([body[i], body[i + 1]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 2;
                    continue;
                }
                // Require non-zero low byte in every sampled UTF-16LE code unit
                // so UTF-32LE (`[ch, 0, 0, 0]`, whose second 16-bit unit is
                // `[0, 0]`) never false-matches as UTF-16LE.
                return u == u16::from(b'<')
                    || (body.len() >= 4
                        && body[..body.len().min(16)]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .all(|c| c[0] != 0 && c[1] == 0));
            }
            false
        }
        XmlWide::Utf16Be(_) => {
            let mut i = 0;
            while i + 2 <= body.len() {
                let u = u16::from_be_bytes([body[i], body[i + 1]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 2;
                    continue;
                }
                return u == u16::from(b'<')
                    || (body.len() >= 4
                        && body[..body.len().min(16)]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .all(|c| c[0] == 0 && c[1] != 0));
            }
            false
        }
        XmlWide::Utf32Le(_) => {
            let mut i = 0;
            while i + 4 <= body.len() {
                let u = u32::from_le_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 4;
                    continue;
                }
                return u == u32::from(b'<')
                    || (body.len() >= 8
                        && body[..body.len().min(32)]
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .all(|c| c[0] != 0 && c[1] == 0 && c[2] == 0 && c[3] == 0));
            }
            false
        }
        XmlWide::Utf32Be(_) => {
            let mut i = 0;
            while i + 4 <= body.len() {
                let u = u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 4;
                    continue;
                }
                return u == u32::from(b'<')
                    || (body.len() >= 8
                        && body[..body.len().min(32)]
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .all(|c| c[0] == 0 && c[1] == 0 && c[2] == 0 && c[3] != 0));
            }
            false
        }
        XmlWide::Utf32Order2143 | XmlWide::Utf32Order3412 => true,
    }
}

pub(super) fn detect_xml_wide_encoding(body: &[u8], content_types: &[String]) -> Option<XmlWide> {
    match body {
        [0xFF, 0xFE, 0x00, 0x00, ..] => Some(XmlWide::Utf32Le(4)),
        [0x00, 0x00, 0xFE, 0xFF, ..] => Some(XmlWide::Utf32Be(4)),
        [0, 0, 0, 0x3c, ..] => Some(XmlWide::Utf32Be(0)),
        [0x3c, 0, 0, 0, ..] => Some(XmlWide::Utf32Le(0)),
        [0, 0, 0x3c, 0, ..] => Some(XmlWide::Utf32Order2143),
        [0, 0x3c, 0, 0, ..] => Some(XmlWide::Utf32Order3412),
        [0xfe, 0xff, ..] => Some(XmlWide::Utf16Be(2)),
        [0xff, 0xfe, ..] => Some(XmlWide::Utf16Le(2)),
        [0, 0x3c, 0, b, ..] if is_xml_after_lt(*b) => Some(XmlWide::Utf16Be(0)),
        [0x3c, 0, b, 0, ..] if is_xml_after_lt(*b) => Some(XmlWide::Utf16Le(0)),
        _ => {
            let candidates = collect_wide_charsets_from_content_types(content_types);
            // Check 4-byte UTF-32 candidates before 2-byte UTF-16 candidates
            // so a leading `charset=utf-16le` header cannot shadow a real
            // UTF-32 body when both headers are present.
            candidates
                .iter()
                .copied()
                .find(|w| {
                    matches!(w, XmlWide::Utf32Le(_) | XmlWide::Utf32Be(_))
                        && wide_matches_body(body, *w)
                })
                .or_else(|| candidates.into_iter().find(|&w| wide_matches_body(body, w)))
        }
    }
}

/// Decoded UTF-8 bytes of a UTF-16/UTF-32 XML body plus per-byte raw spans.
pub type WideXmlDecoded = (Vec<u8>, Vec<(usize, usize)>);

/// Decode a wide UTF-16/UTF-32 body into UTF-8 along with the raw byte range
/// `(start, end)` for every output UTF-8 byte. Single-pass `O(N)`.
fn decode_wide_bytes(body: &[u8], mode: XmlWide) -> WideXmlDecoded {
    let mut decoded = Vec::with_capacity(body.len());
    let mut spans = Vec::with_capacity(body.len());
    let mut push_char = |ch: char, start: usize, end: usize| {
        let mut buf = [0u8; 4];
        for &b in ch.encode_utf8(&mut buf).as_bytes() {
            decoded.push(b);
            spans.push((start, end));
        }
    };
    match mode {
        XmlWide::Utf16Le(skip) | XmlWide::Utf16Be(skip) => {
            let le = matches!(mode, XmlWide::Utf16Le(_));
            let mut i = skip;
            while i + 2 <= body.len() {
                let u = if le {
                    u16::from_le_bytes([body[i], body[i + 1]])
                } else {
                    u16::from_be_bytes([body[i], body[i + 1]])
                };
                if (0xD800..=0xDBFF).contains(&u) && i + 4 <= body.len() {
                    let low = if le {
                        u16::from_le_bytes([body[i + 2], body[i + 3]])
                    } else {
                        u16::from_be_bytes([body[i + 2], body[i + 3]])
                    };
                    if (0xDC00..=0xDFFF).contains(&low) {
                        let cp =
                            0x10000 + ((u32::from(u) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                        push_char(char::from_u32(cp).unwrap_or('\u{FFFD}'), i, i + 4);
                        i += 4;
                        continue;
                    }
                }
                push_char(char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}'), i, i + 2);
                i += 2;
            }
        }
        XmlWide::Utf32Le(skip) | XmlWide::Utf32Be(skip) => {
            let le = matches!(mode, XmlWide::Utf32Le(_));
            let mut i = skip;
            while i + 4 <= body.len() {
                let code = if le {
                    u32::from_le_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]])
                } else {
                    u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]])
                };
                push_char(char::from_u32(code).unwrap_or('\u{FFFD}'), i, i + 4);
                i += 4;
            }
        }
        XmlWide::Utf32Order2143 => {
            let mut i = 0;
            while i + 4 <= body.len() {
                let code = u32::from_be_bytes([body[i + 1], body[i], body[i + 3], body[i + 2]]);
                push_char(char::from_u32(code).unwrap_or('\u{FFFD}'), i, i + 4);
                i += 4;
            }
        }
        XmlWide::Utf32Order3412 => {
            let mut i = 0;
            while i + 4 <= body.len() {
                let code = u32::from_be_bytes([body[i + 2], body[i + 3], body[i], body[i + 1]]);
                push_char(char::from_u32(code).unwrap_or('\u{FFFD}'), i, i + 4);
                i += 4;
            }
        }
    }
    (decoded, spans)
}

/// Decode a UTF-16 or UCS-4/UTF-32 XML body into UTF-8 along with the raw byte
/// range `(start, end)` for every output UTF-8 byte so both `parse_xml_body`
/// and audit redaction (`mask_xml_args` / `sanitiseMatched`) share the exact
/// same wide-encoding detection and decoding logic. Single-pass `O(N)`.
pub fn decode_xml_wide_with_spans(body: &[u8], content_types: &[String]) -> Option<WideXmlDecoded> {
    let mode = detect_xml_wide_encoding(body, content_types)?;
    Some(decode_wide_bytes(body, mode))
}

fn is_json_wide_first_byte(b: u8) -> bool {
    matches!(
        b,
        b'{' | b'[' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n' | b'-' | b'0'
            ..=b'9' | b't' | b'f' | b'n' | b'/'
    )
}

fn is_json_wide_ascii(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E)
}

fn json_wide_matches_body(body: &[u8], wide: XmlWide) -> bool {
    match wide {
        XmlWide::Utf16Le(_) => {
            let mut i = 0;
            while i + 2 <= body.len() {
                let u = u16::from_le_bytes([body[i], body[i + 1]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 2;
                    continue;
                }
                return (u < 0x80 && is_json_wide_first_byte(u as u8))
                    || (body.len() >= 4
                        && body[..body.len().min(16)]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .all(|c| c[0] != 0 && c[1] == 0));
            }
            false
        }
        XmlWide::Utf16Be(_) => {
            let mut i = 0;
            while i + 2 <= body.len() {
                let u = u16::from_be_bytes([body[i], body[i + 1]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 2;
                    continue;
                }
                return (u < 0x80 && is_json_wide_first_byte(u as u8))
                    || (body.len() >= 4
                        && body[..body.len().min(16)]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .all(|c| c[0] == 0 && c[1] != 0));
            }
            false
        }
        XmlWide::Utf32Le(_) => {
            let mut i = 0;
            while i + 4 <= body.len() {
                let u = u32::from_le_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 4;
                    continue;
                }
                return (u < 0x80 && is_json_wide_first_byte(u as u8))
                    || (body.len() >= 8
                        && body[..body.len().min(32)]
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .all(|c| c[0] != 0 && c[1] == 0 && c[2] == 0 && c[3] == 0));
            }
            false
        }
        XmlWide::Utf32Be(_) => {
            let mut i = 0;
            while i + 4 <= body.len() {
                let u = u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
                if matches!(u, 0x20 | 0x09 | 0x0A | 0x0D) {
                    i += 4;
                    continue;
                }
                return (u < 0x80 && is_json_wide_first_byte(u as u8))
                    || (body.len() >= 8
                        && body[..body.len().min(32)]
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .all(|c| c[0] == 0 && c[1] == 0 && c[2] == 0 && c[3] != 0));
            }
            false
        }
        XmlWide::Utf32Order2143 | XmlWide::Utf32Order3412 => false,
    }
}

fn detect_json_wide_encoding(body: &[u8], content_types: &[String]) -> Option<XmlWide> {
    match body {
        [0xFF, 0xFE, 0x00, 0x00, ..] => Some(XmlWide::Utf32Le(4)),
        [0x00, 0x00, 0xFE, 0xFF, ..] => Some(XmlWide::Utf32Be(4)),
        [0xFE, 0xFF, ..] => Some(XmlWide::Utf16Be(2)),
        [0xFF, 0xFE, ..] => Some(XmlWide::Utf16Le(2)),
        [0, 0, 0, b, ..] if is_json_wide_first_byte(*b) => Some(XmlWide::Utf32Be(0)),
        [b, 0, 0, 0, ..] if is_json_wide_first_byte(*b) => Some(XmlWide::Utf32Le(0)),
        [0, b1, 0, b2, ..] if is_json_wide_first_byte(*b1) && is_json_wide_ascii(*b2) => {
            Some(XmlWide::Utf16Be(0))
        }
        [b1, 0, b2, 0, ..] if is_json_wide_first_byte(*b1) && is_json_wide_ascii(*b2) => {
            Some(XmlWide::Utf16Le(0))
        }
        _ => {
            let candidates = collect_wide_charsets_from_content_types(content_types);
            candidates
                .iter()
                .copied()
                .find(|w| {
                    matches!(w, XmlWide::Utf32Le(_) | XmlWide::Utf32Be(_))
                        && json_wide_matches_body(body, *w)
                })
                .or_else(|| {
                    candidates
                        .into_iter()
                        .find(|&w| json_wide_matches_body(body, w))
                })
        }
    }
}

/// Decode a UTF-16 or UTF-32 JSON/NDJSON body into UTF-8 for defense-in-depth
/// inspection while callers still keep `REQBODY_ERROR` set. Single-pass `O(N)`.
pub(super) fn decode_json_utf16_or_utf32(body: &[u8], content_types: &[String]) -> Option<Vec<u8>> {
    let mode = detect_json_wide_encoding(body, content_types)?;
    Some(decode_wide_bytes(body, mode).0)
}

/// Decode a UTF-16 or UCS-4/UTF-32 XML body into UTF-8 so content rules can
/// inspect its elements and attributes even though `REQBODY_ERROR` is still
/// set for the non-ASCII-compatible encoding. Single-pass `O(N)`.
pub(super) fn decode_xml_utf16_or_ucs4(body: &[u8], content_types: &[String]) -> Option<Vec<u8>> {
    decode_xml_wide_with_spans(body, content_types).map(|(decoded, _)| decoded)
}
