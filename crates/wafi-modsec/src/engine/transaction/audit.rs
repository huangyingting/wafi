//! The audit log record of a transaction, as v3 writes it
//! (`Transaction::toOldAuditLogFormat`, `toJSON` and
//! `toOldAuditLogFormatIndex` in `src/transaction.cc`, `RuleMessage::log`
//! in `src/rule_message.cc`), handed to the rule set's
//! [`AuditLog`](crate::engine::audit::AuditLog) (#105).

use std::collections::HashSet;

use super::Transaction;
use crate::actions::SanitiseOp;
use crate::engine::audit::{json_escape, AuditLog, AuditLogFormat, Stamp};
use crate::engine::control::AuditEngineMode;
use crate::engine::intervention::{limit_to, to_hex_if_needed, RuleMessage};
use crate::engine::ruleset::{CompiledRule, RuleEngineMode};
use crate::parser::OperatorName;

/// The platform v3's `whoAmI` names.
const PLATFORM: &str = if cfg!(target_os = "linux") {
    "Linux"
} else if cfg!(target_os = "macos") {
    "MacOSX"
} else if cfg!(target_os = "freebsd") {
    "FreeBSD"
} else if cfg!(target_os = "openbsd") {
    "OpenBSD"
} else if cfg!(target_os = "netbsd") {
    "NetBSD"
} else if cfg!(windows) {
    "Windows"
} else {
    "Linux"
};

/// v3's name for an operator, as its match message writes it.
fn operator_name(name: OperatorName) -> String {
    match name {
        OperatorName::StreQ => "StrEq".into(),
        OperatorName::DetectSqli => "DetectSQLi".into(),
        OperatorName::DetectXss => "DetectXSS".into(),
        OperatorName::ValidateDtd => "ValidateDTD".into(),
        OperatorName::VerifyCc => "VerifyCC".into(),
        OperatorName::VerifySsn => "VerifySSN".into(),
        OperatorName::VerifyCpf => "VerifyCPF".into(),
        OperatorName::VerifySvnr => "VerifySVNR".into(),
        OperatorName::Pmf => "PmFromFile".into(),
        OperatorName::IpMatchF => "IpMatchFromFile".into(),
        other => format!("{other:?}"),
    }
}

/// `"` as `\"` (v3's `escapeQuotes`).
fn escape_quotes(text: &str) -> String {
    text.replace('"', "\\\"")
}

fn bytes(text: &str) -> std::borrow::Cow<'_, [u8]> {
    crate::bytes::request_bytes(text)
}

/// The headers as sent, for the audit log.
#[derive(Debug, Default)]
pub(crate) struct AuditHeaders {
    request: Vec<(String, String)>,
    response: Vec<(String, String)>,
}

/// What `sanitise*` actions asked this transaction to mask with `*` when
/// writing its audit record.
#[derive(Debug, Default)]
pub(crate) struct AuditSanitise {
    request_headers: HashSet<String>,
    response_headers: HashSet<String>,
    /// Stored ASCII-lowercased so case-folded wire names and `json.<path>`
    /// keys match consistently.
    args: HashSet<String>,
    /// Cookie names (ASCII-lowercased) targeted by `sanitiseMatched` on
    /// `REQUEST_COOKIES:<name>`.
    cookies: HashSet<String>,
    /// Matched raw byte slices with `(keep_head, keep_tail)` unmasked bytes.
    matched_values: Vec<(Vec<u8>, usize, usize)>,
}

impl AuditSanitise {
    fn mask_header_value(&self, request: bool, name: &str, raw: &[u8]) -> Vec<u8> {
        let lower = name.to_ascii_lowercase();
        let targeted = if request {
            self.request_headers.contains(&lower)
        } else {
            self.response_headers.contains(&lower)
        };
        if targeted {
            return vec![b'*'; raw.len().max(1)];
        }
        let intermediate = if request && lower == "cookie" && !self.cookies.is_empty() {
            mask_cookie_header(raw, &self.cookies)
        } else {
            raw.to_vec()
        };
        self.mask_matched_slices(&intermediate)
    }

    fn mask_uri(&self, raw: &[u8], separator: u8) -> Vec<u8> {
        let out = if self.args.is_empty() {
            raw.to_vec()
        } else if let Some(q) = raw.iter().position(|&b| b == b'?') {
            let mut buf = Vec::with_capacity(raw.len());
            buf.extend_from_slice(&raw[..=q]);
            let rest = &raw[q + 1..];
            let (query, frag) = match rest.iter().position(|&b| b == b'#') {
                Some(f) => (&rest[..f], &rest[f..]),
                None => (rest, &[][..]),
            };
            buf.extend_from_slice(&mask_urlencoded_args(query, &self.args, separator));
            buf.extend_from_slice(frag);
            buf
        } else {
            raw.to_vec()
        };
        self.mask_matched_slices(&out)
    }

    fn mask_request_body(&self, raw: &[u8], content_type: Option<&str>, separator: u8) -> Vec<u8> {
        let out = if self.args.is_empty() {
            raw.to_vec()
        } else {
            let ct_raw = content_type.unwrap_or("");
            let ct = ct_raw.to_ascii_lowercase();
            let first_non_ws = raw.iter().find(|b| !b.is_ascii_whitespace()).copied();
            if ct.contains("multipart/form-data") {
                mask_multipart_body(raw, ct_raw, &self.args)
            } else if ct.contains("json") || matches!(first_non_ws, Some(b'{' | b'[')) {
                mask_json_args(raw, &self.args)
            } else {
                mask_urlencoded_args(raw, &self.args, separator)
            }
        };
        self.mask_matched_slices(&out)
    }

    fn mask_variable_value(
        &self,
        var_name: &str,
        raw: &[u8],
        content_type: Option<&str>,
        separator: u8,
    ) -> Vec<u8> {
        let (prefix, key) = match var_name.split_once(':') {
            Some((p, k)) => (p.to_ascii_uppercase(), Some(k)),
            None => (var_name.to_ascii_uppercase(), None),
        };
        if let Some(k) = key {
            let k_lower = k.to_ascii_lowercase();
            match prefix.as_str() {
                "REQUEST_HEADERS" => return self.mask_header_value(true, k, raw),
                "RESPONSE_HEADERS" => return self.mask_header_value(false, k, raw),
                "ARGS" | "ARGS_GET" | "ARGS_POST" => {
                    let leaf = k_lower.rsplit('.').next().unwrap_or(&k_lower);
                    if self.args.contains(&k_lower) || self.args.contains(leaf) {
                        return vec![b'*'; raw.len().max(1)];
                    }
                }
                "REQUEST_COOKIES" if self.cookies.contains(&k_lower) => {
                    return vec![b'*'; raw.len().max(1)];
                }
                _ => {}
            }
        } else {
            match prefix.as_str() {
                "REQUEST_URI" | "REQUEST_URI_RAW" => return self.mask_uri(raw, separator),
                "QUERY_STRING" => {
                    let out = if self.args.is_empty() {
                        raw.to_vec()
                    } else {
                        mask_urlencoded_args(raw, &self.args, separator)
                    };
                    return self.mask_matched_slices(&out);
                }
                "REQUEST_BODY" => return self.mask_request_body(raw, content_type, separator),
                _ => {}
            }
        }
        self.mask_matched_slices(raw)
    }

    fn mask_matched_slices(&self, raw: &[u8]) -> Vec<u8> {
        if self.matched_values.is_empty() || raw.is_empty() {
            return raw.to_vec();
        }
        let mut out = raw.to_vec();
        for (needle, keep_head, keep_tail) in &self.matched_values {
            mask_needle_in_bytes(&mut out, needle, *keep_head, *keep_tail);
        }
        out
    }
}

/// Mask all case-insensitive direct, URL-encoded (`%XX`/`+`), and JSON-escaped
/// (`\uXXXX`, `\"`, `\\`, ...) occurrences of `needle` inside `out`, keeping
/// `keep_head` leading and `keep_tail` trailing decoded units unmasked.
fn mask_needle_in_bytes(out: &mut [u8], needle: &[u8], keep_head: usize, keep_tail: usize) {
    if needle.is_empty() || out.is_empty() {
        return;
    }
    let nlen = needle.len();
    let (head, tail) = if keep_head.saturating_add(keep_tail) >= nlen {
        (0, 0)
    } else {
        (keep_head, keep_tail)
    };
    // 1. Direct ASCII case-insensitive substring match.
    if nlen <= out.len() {
        let mut i = 0;
        while i + nlen <= out.len() {
            if out[i..i + nlen].eq_ignore_ascii_case(needle) {
                for b in &mut out[i + head..i + nlen - tail] {
                    *b = b'*';
                }
                i += nlen;
            } else {
                i += 1;
            }
        }
    }
    // 2. URL-encoded (`%XX` / `+`) wire representation match.
    if out.iter().any(|&b| b == b'%' || b == b'+') {
        let (decoded, spans) = decode_urlencoded_with_spans(out);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    // 3. JSON-escaped (`\uXXXX` / `\"` / `\\` / ...) wire representation match.
    if out.contains(&b'\\') {
        let (decoded, spans) = decode_json_escapes_with_spans(out);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
}

fn mask_via_decoded_spans(
    out: &mut [u8],
    decoded: &[u8],
    spans: &[(usize, usize)],
    needle: &[u8],
    head: usize,
    tail: usize,
) {
    let nlen = needle.len();
    if nlen == 0 || nlen > decoded.len() {
        return;
    }
    let mut i = 0;
    while i + nlen <= decoded.len() {
        if decoded[i..i + nlen].eq_ignore_ascii_case(needle) {
            let mask_start = i + head;
            let mask_end = i + nlen - tail;
            if mask_start < mask_end {
                let raw_start = spans[mask_start].0;
                let raw_end = spans[mask_end - 1].1;
                for b in &mut out[raw_start..raw_end] {
                    *b = b'*';
                }
            }
            i += nlen;
        } else {
            i += 1;
        }
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_urlencoded_with_spans(raw: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'+' {
            decoded.push(b' ');
            spans.push((i, i + 1));
            i += 1;
        } else if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                decoded.push((hi << 4) | lo);
                spans.push((i, i + 3));
                i += 3;
                continue;
            }
            decoded.push(raw[i]);
            spans.push((i, i + 1));
            i += 1;
        } else {
            decoded.push(raw[i]);
            spans.push((i, i + 1));
            i += 1;
        }
    }
    (decoded, spans)
}

fn parse_u16_hex(slice: &[u8]) -> Option<u16> {
    if slice.len() < 4 {
        return None;
    }
    let a = u16::from(hex_val(slice[0])?);
    let b = u16::from(hex_val(slice[1])?);
    let c = u16::from(hex_val(slice[2])?);
    let d = u16::from(hex_val(slice[3])?);
    Some((a << 12) | (b << 8) | (c << 4) | d)
}

fn decode_json_escapes_with_spans(raw: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            let start = i;
            match raw[i + 1] {
                b'"' => {
                    decoded.push(b'"');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'\\' => {
                    decoded.push(b'\\');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'/' => {
                    decoded.push(b'/');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'b' => {
                    decoded.push(0x08);
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'f' => {
                    decoded.push(0x0c);
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'n' => {
                    decoded.push(b'\n');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'r' => {
                    decoded.push(b'\r');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b't' => {
                    decoded.push(b'\t');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'u' if i + 6 <= raw.len() => {
                    if let Some(code) = parse_u16_hex(&raw[i + 2..i + 6]) {
                        let (ch, end) = if (0xD800..=0xDBFF).contains(&code)
                            && i + 12 <= raw.len()
                            && &raw[i + 6..i + 8] == b"\\u"
                        {
                            if let Some(low) = parse_u16_hex(&raw[i + 8..i + 12]) {
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000
                                        + ((u32::from(code) - 0xD800) << 10)
                                        + (u32::from(low) - 0xDC00);
                                    (char::from_u32(cp), i + 12)
                                } else {
                                    (char::from_u32(u32::from(code)), i + 6)
                                }
                            } else {
                                (char::from_u32(u32::from(code)), i + 6)
                            }
                        } else {
                            (char::from_u32(u32::from(code)), i + 6)
                        };
                        if let Some(c) = ch {
                            let mut buf = [0u8; 4];
                            for &b in c.encode_utf8(&mut buf).as_bytes() {
                                decoded.push(b);
                                spans.push((start, end));
                            }
                            i = end;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        decoded.push(raw[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    (decoded, spans)
}

fn unescape_json_string(raw: &[u8]) -> String {
    let (decoded, _) = decode_json_escapes_with_spans(raw);
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Mask targeted cookie values inside a raw `Cookie:` header (`a=1; secret=val`).
fn mask_cookie_header(raw: &[u8], cookies: &HashSet<String>) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for (idx, pair) in raw.split(|&b| b == b';').enumerate() {
        if idx > 0 {
            out.push(b';');
        }
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            let name_bytes = &pair[..eq];
            let val_bytes = &pair[eq + 1..];
            let name_lower = String::from_utf8_lossy(name_bytes)
                .trim()
                .to_ascii_lowercase();
            if cookies.contains(&name_lower) {
                out.extend_from_slice(name_bytes);
                out.push(b'=');
                out.resize(out.len() + val_bytes.len().max(1), b'*');
            } else {
                out.extend_from_slice(pair);
            }
        } else {
            out.extend_from_slice(pair);
        }
    }
    out
}

/// Mask `name=value` values in a query string or `application/x-www-form-urlencoded` body,
/// respecting `SecArgumentSeparator`, URL-encoded keys, and ASCII case folding.
fn mask_urlencoded_args(raw: &[u8], args: &HashSet<String>, separator: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for (idx, part) in raw.split(|&b| b == separator).enumerate() {
        if idx > 0 {
            out.push(separator);
        }
        if let Some(eq) = part.iter().position(|&b| b == b'=') {
            let key = &part[..eq];
            let val = &part[eq + 1..];
            let raw_key_lower = String::from_utf8_lossy(key).to_ascii_lowercase();
            let (decoded_key, _) = decode_urlencoded_with_spans(key);
            let decoded_key_lower = String::from_utf8_lossy(&decoded_key).to_ascii_lowercase();
            if args.contains(&raw_key_lower) || args.contains(&decoded_key_lower) {
                out.extend_from_slice(key);
                out.push(b'=');
                out.resize(out.len() + val.len().max(1), b'*');
            } else {
                out.extend_from_slice(part);
            }
        } else {
            out.extend_from_slice(part);
        }
    }
    out
}

/// Extract the multipart boundary token from a `Content-Type` header value.
fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    let idx = lower.find("boundary")?;
    let mut rest = content_type[idx + "boundary".len()..].trim_start();
    rest = rest.strip_prefix('=')?.trim_start();
    let boundary = if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"').unwrap_or(after_quote.len());
        &after_quote[..end]
    } else {
        let end = rest
            .find(|c: char| c == ';' || c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        &rest[..end]
    };
    if boundary.is_empty() {
        None
    } else {
        Some(boundary.to_string())
    }
}

/// Extract `name="..."` / `name=...` from a multipart part's header block.
fn extract_multipart_field_name(headers: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(headers);
    for line in text.lines() {
        let Some((hdr_name, hdr_val)) = line.split_once(':') else {
            continue;
        };
        if !hdr_name.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in hdr_val.split(';').skip(1) {
            let Some((k, v)) = param.split_once('=') else {
                continue;
            };
            if !k.trim().eq_ignore_ascii_case("name") {
                continue;
            }
            let v = v.trim();
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                let mut unescaped = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(n) = chars.next() {
                            unescaped.push(n);
                        }
                    } else {
                        unescaped.push(c);
                    }
                }
                return Some(unescaped);
            }
            return Some(v.to_string());
        }
    }
    None
}

/// Mask body bytes of targeted field names inside a `multipart/form-data` body.
fn mask_multipart_body(raw: &[u8], content_type: &str, args: &HashSet<String>) -> Vec<u8> {
    let Some(boundary) = extract_multipart_boundary(content_type) else {
        return raw.to_vec();
    };
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    let positions: Vec<usize> = memchr::memmem::find_iter(raw, &delim).collect();
    if positions.is_empty() {
        return raw.to_vec();
    }

    let mut out = raw.to_vec();
    for (idx, &start) in positions.iter().enumerate() {
        let after_delim = start + delim.len();
        if raw.get(after_delim..after_delim + 2) == Some(b"--") {
            break;
        }
        let part_start = if raw.get(after_delim..after_delim + 2) == Some(b"\r\n") {
            after_delim + 2
        } else if raw.get(after_delim) == Some(&b'\n') {
            after_delim + 1
        } else {
            continue;
        };
        let next_boundary = positions.get(idx + 1).copied().unwrap_or(raw.len());
        let part_end = if next_boundary >= part_start + 2
            && &raw[next_boundary - 2..next_boundary] == b"\r\n"
        {
            next_boundary - 2
        } else if next_boundary > part_start && raw[next_boundary - 1] == b'\n' {
            next_boundary - 1
        } else {
            next_boundary
        };
        if part_start >= part_end {
            continue;
        }
        let part = &raw[part_start..part_end];
        let (hdr_len, body_rel) = if let Some(p) = memchr::memmem::find(part, b"\r\n\r\n") {
            (p, p + 4)
        } else if let Some(p) = memchr::memmem::find(part, b"\n\n") {
            (p, p + 2)
        } else {
            continue;
        };
        if let Some(name) = extract_multipart_field_name(&part[..hdr_len]) {
            if args.contains(&name.to_ascii_lowercase()) {
                for b in &mut out[part_start + body_rel..part_end] {
                    *b = b'*';
                }
            }
        }
    }
    out
}

/// Mask values for targeted keys (`<leaf>` or `json.<path>`, case-insensitive,
/// with `\uXXXX` and JSON escape decoding) across JSON objects and arrays,
/// including nested objects/arrays under a targeted key.
fn mask_json_args(raw: &[u8], args: &HashSet<String>) -> Vec<u8> {
    let mut out = raw.to_vec();
    let mut path = String::from("json");
    let _ = mask_json_value(&mut out, 0, &mut path, args, false, 0);
    out
}

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn mask_json_value(
    out: &mut [u8],
    pos: usize,
    path: &mut String,
    args: &HashSet<String>,
    mask_all: bool,
    depth: usize,
) -> Option<usize> {
    if depth > 128 {
        return None;
    }
    let i = skip_json_ws(out, pos);
    let b = *out.get(i)?;
    match b {
        b'"' => match find_json_string_end(out, i + 1) {
            Some(end) => {
                if mask_all {
                    for slot in &mut out[i + 1..end] {
                        *slot = b'*';
                    }
                }
                Some(end + 1)
            }
            None => {
                if mask_all {
                    for slot in &mut out[i + 1..] {
                        *slot = b'*';
                    }
                }
                None
            }
        },
        b'{' => {
            let mut cur = skip_json_ws(out, i + 1);
            if out.get(cur) == Some(&b'}') {
                return Some(cur + 1);
            }
            loop {
                cur = skip_json_ws(out, cur);
                if out.get(cur) != Some(&b'"') {
                    return None;
                }
                let key_end = find_json_string_end(out, cur + 1)?;
                let leaf_lower = unescape_json_string(&out[cur + 1..key_end]).to_ascii_lowercase();
                let saved_len = path.len();
                path.push('.');
                path.push_str(&leaf_lower);
                let matched =
                    mask_all || args.contains(&leaf_lower) || args.contains(path.as_str());

                cur = skip_json_ws(out, key_end + 1);
                if out.get(cur) != Some(&b':') {
                    path.truncate(saved_len);
                    return None;
                }
                let next = mask_json_value(out, cur + 1, path, args, matched, depth + 1);
                path.truncate(saved_len);
                cur = skip_json_ws(out, next?);
                match out.get(cur) {
                    Some(&b',') => cur += 1,
                    Some(&b'}') => return Some(cur + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut cur = skip_json_ws(out, i + 1);
            if out.get(cur) == Some(&b']') {
                return Some(cur + 1);
            }
            let mut idx = 0usize;
            loop {
                cur = skip_json_ws(out, cur);
                let saved_len = path.len();
                {
                    use std::fmt::Write;
                    let _ = write!(path, ".{idx}");
                }
                let matched = mask_all || args.contains(path.as_str());
                let next = mask_json_value(out, cur, path, args, matched, depth + 1);
                path.truncate(saved_len);
                cur = skip_json_ws(out, next?);
                idx += 1;
                match out.get(cur) {
                    Some(&b',') => cur += 1,
                    Some(&b']') => return Some(cur + 1),
                    _ => return None,
                }
            }
        }
        _ => {
            let mut end = i;
            while end < out.len()
                && !matches!(out[end], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                end += 1;
            }
            if mask_all {
                for slot in &mut out[i..end] {
                    *slot = b'*';
                }
            }
            Some(end)
        }
    }
}

fn find_json_string_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[i] == b'\\' {
            escaped = true;
        } else if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Neutralize CR, LF, NUL, and control characters on a single native audit log
/// line (Parts A, B, F) so attacker-controlled values can never forge new
/// headers or section boundary markers (`--<boundary>-X--`).
fn escape_native_line(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for &b in raw {
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            use std::fmt::Write;
            let mut tmp = String::with_capacity(4);
            let _ = write!(tmp, "\\x{b:02x}");
            out.extend_from_slice(tmp.as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// Escape an unquoted space-delimited field for the concurrent audit index
/// line so whitespace, quotes, backslashes, control chars, or non-ASCII bytes
/// can never shift column offsets or inject extra lines.
fn escape_index_token(text: &str) -> String {
    let raw = bytes(text);
    if raw.is_empty() {
        return "-".to_string();
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_ref() {
        if b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\' {
            use std::fmt::Write;
            let _ = write!(out, "\\x{b:02x}");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Escape a double-quoted field (`"user-agent"`) for the concurrent audit index
/// line so quotes, backslashes, CR/LF, and control chars cannot break quoting
/// or inject lines.
fn escape_index_quoted(text: &str) -> String {
    let raw = bytes(text);
    if raw.is_empty() {
        return "-".to_string();
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_ref() {
        if !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\' {
            use std::fmt::Write;
            let _ = write!(out, "\\x{b:02x}");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

impl Transaction {
    /// Record `sanitise*` actions from a rule that just matched.
    pub(super) fn record_sanitise(&mut self, ops: &[SanitiseOp]) {
        let sanitise = self.sanitise.get_or_insert_with(Default::default);
        for op in ops {
            match op {
                SanitiseOp::RequestHeader(name) => {
                    sanitise.request_headers.insert(name.to_ascii_lowercase());
                }
                SanitiseOp::ResponseHeader(name) => {
                    sanitise.response_headers.insert(name.to_ascii_lowercase());
                }
                SanitiseOp::Arg(name) => {
                    sanitise.args.insert(name.to_ascii_lowercase());
                }
                SanitiseOp::Matched => {
                    for (var_name, value) in &self.matched_vars {
                        if let Some(hdr) = var_name.strip_prefix("REQUEST_HEADERS:") {
                            sanitise.request_headers.insert(hdr.to_ascii_lowercase());
                        } else if let Some(hdr) = var_name.strip_prefix("RESPONSE_HEADERS:") {
                            sanitise.response_headers.insert(hdr.to_ascii_lowercase());
                        } else if let Some(arg) = var_name
                            .strip_prefix("ARGS:")
                            .or_else(|| var_name.strip_prefix("ARGS_GET:"))
                            .or_else(|| var_name.strip_prefix("ARGS_POST:"))
                        {
                            sanitise.args.insert(arg.to_ascii_lowercase());
                        } else if let Some(cookie) = var_name.strip_prefix("REQUEST_COOKIES:") {
                            sanitise.cookies.insert(cookie.to_ascii_lowercase());
                        }
                        let raw = bytes(value).into_owned();
                        if !raw.is_empty() {
                            sanitise.matched_values.push((raw, 0, 0));
                        }
                    }
                }
                SanitiseOp::MatchedBytes(first, last) => {
                    for (_, value) in &self.matched_vars {
                        let raw = bytes(value).into_owned();
                        if !raw.is_empty() {
                            sanitise.matched_values.push((raw, *first, *last));
                        }
                    }
                }
            }
        }
    }

    fn audit_arg_separator(&self) -> u8 {
        self.request.limits.argument_separator.unwrap_or(b'&')
    }

    fn audit_content_type(&self) -> Option<&str> {
        self.request
            .headers
            .values("content-type")
            .first()
            .map(String::as_str)
    }

    fn audit_uri(&self) -> Vec<u8> {
        let raw = bytes(&self.request.uri_raw);
        match &self.sanitise {
            Some(s) => s.mask_uri(&raw, self.audit_arg_separator()),
            None => raw.into_owned(),
        }
    }

    fn audit_path(&self) -> Vec<u8> {
        let raw = bytes(&self.request.path);
        match &self.sanitise {
            Some(s) => s.mask_matched_slices(&raw),
            None => raw.into_owned(),
        }
    }

    fn audit_header_value(&self, request: bool, name: &str, value: &str) -> Vec<u8> {
        let raw = bytes(value);
        match &self.sanitise {
            Some(s) => s.mask_header_value(request, name, &raw),
            None => raw.into_owned(),
        }
    }

    fn audit_request_body(&self) -> Vec<u8> {
        match &self.sanitise {
            Some(s) => s.mask_request_body(
                &self.request.body,
                self.audit_content_type(),
                self.audit_arg_separator(),
            ),
            None => self.request.body.clone(),
        }
    }

    fn audit_response_body(&self) -> Vec<u8> {
        match &self.sanitise {
            Some(s) => s.mask_matched_slices(&self.response.body),
            None => self.response.body.clone(),
        }
    }

    /// Collect concrete secret values of any header, argument, or cookie
    /// targeted by `sanitise*` actions on this transaction, longest first, so
    /// rule messages (`msg`, `logdata`, `match`) never leak them unmasked.
    fn targeted_secret_values(&self) -> Vec<Vec<u8>> {
        let Some(s) = &self.sanitise else {
            return Vec::new();
        };
        let mut secrets: Vec<Vec<u8>> = Vec::new();
        for hdr in &s.request_headers {
            for val in self.request.headers.values(hdr) {
                let raw = bytes(val).into_owned();
                if !raw.is_empty() {
                    secrets.push(raw);
                }
            }
        }
        for hdr in &s.response_headers {
            for val in self.response.headers.values(hdr) {
                let raw = bytes(val).into_owned();
                if !raw.is_empty() {
                    secrets.push(raw);
                }
            }
        }
        if !s.args.is_empty() {
            for (k, v) in self
                .request
                .args_get
                .iter()
                .chain(self.request.args_post.iter())
            {
                let k_lower = k.to_ascii_lowercase();
                let leaf = k_lower.rsplit('.').next().unwrap_or(&k_lower);
                if s.args.contains(&k_lower) || s.args.contains(leaf) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        secrets.push(raw);
                    }
                }
            }
        }
        if !s.cookies.is_empty() {
            for (k, v) in self.request.cookies.iter() {
                if s.cookies.contains(&k.to_ascii_lowercase()) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        secrets.push(raw);
                    }
                }
            }
        }
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        secrets
    }

    /// Mask an audit-log message string (`msg`, `data`, or matched value).
    fn redact_audit_text(&self, text: &str, exact_var: Option<&str>) -> Vec<u8> {
        let raw = bytes(text);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let mut out = if let Some(var) = exact_var {
            s.mask_variable_value(
                var,
                &raw,
                self.audit_content_type(),
                self.audit_arg_separator(),
            )
        } else {
            s.mask_matched_slices(&raw)
        };
        for secret in self.targeted_secret_values() {
            if out.eq_ignore_ascii_case(&secret) {
                return vec![b'*'; out.len().max(1)];
            }
            if secret.len() >= 3 {
                mask_needle_in_bytes(&mut out, &secret, 0, 0);
            }
        }
        out
    }

    /// Keep a header as sent (`name` in its case), when the rule set has an
    /// audit log; its value blanks trimmed, as the collection keeps it.
    pub(super) fn keep_audit_header(&mut self, request: bool, name: &str, value: &str) {
        if self.ruleset.audit_log().is_none() {
            return;
        }
        let headers = self.audit_headers.get_or_insert_with(Default::default);
        let list = if request {
            &mut headers.request
        } else {
            &mut headers.response
        };
        list.push((
            name.to_string(),
            value.trim_matches([' ', '\t']).to_string(),
        ));
    }

    /// The request's (or the response's) headers as sent.
    fn sent_headers(&self, request: bool) -> Vec<(&str, &str)> {
        match &self.audit_headers {
            Some(headers) => {
                let list = if request {
                    &headers.request
                } else {
                    &headers.response
                };
                list.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
            }
            None if request => self.request.headers.iter().collect(),
            None => self.response.headers.iter().collect(),
        }
    }

    /// Write this transaction to the rule set's audit log, if it has one
    /// and the transaction is one to keep (`AuditLog::saveIfRelevant`).
    pub(crate) fn write_audit_log(&self) {
        let Some(audit) = self.ruleset.audit_log() else {
            return;
        };
        let engine = self.controls.audit_engine().unwrap_or(audit.engine);
        if engine == AuditEngineMode::Off {
            return;
        }
        let messages = self.messages();
        let any_for_audit = messages.iter().any(|m| !m.no_audit_log);
        let status = self.returned_status();
        if engine == AuditEngineMode::RelevantOnly && !audit.is_relevant(status) && !any_for_audit {
            return;
        }
        let parts = self.audit_log_parts(&audit.parts);
        let has = |letter: char| parts.contains(letter);
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .saturating_sub(
                self.request
                    .started
                    .map_or(0, |started| started.elapsed().as_secs()),
            );
        let stamp = Stamp::of(secs);
        let record = match audit.format {
            AuditLogFormat::Json => self.json_record(audit, &has, &stamp, status, messages),
            AuditLogFormat::Native => self.native_record(audit, &has, &stamp, status, messages),
        };
        audit.write(
            &record,
            &self.request.unique_id,
            &stamp,
            |file, size, md5| self.index_line(&stamp, status, file, size, md5),
        );
    }

    /// The status v3 logs (`m_httpCodeReturned`): the response's, else the
    /// intervention's, else 200.
    fn returned_status(&self) -> u16 {
        match self.response.status {
            0 => self.intervention.as_ref().map_or(200, |i| i.status),
            status => status,
        }
    }

    /// The HTTP version without `HTTP/` (`1.1`).
    fn http_version(&self) -> &str {
        let protocol = self.request.protocol.as_str();
        protocol.strip_prefix("HTTP/").unwrap_or(protocol)
    }

    fn host_name(&self) -> String {
        let raw = self
            .request
            .headers
            .values("host")
            .first()
            .cloned()
            .unwrap_or_default();
        if raw.is_empty() {
            raw
        } else {
            String::from_utf8_lossy(&self.audit_header_value(true, "host", &raw)).into_owned()
        }
    }

    /// The rule behind `message`, if it is known.
    fn rule_of(&self, message: &RuleMessage) -> Option<&CompiledRule> {
        let (phase, index) = message.rule_at.0?;
        self.ruleset.rules_for_phase(phase).get(index)
    }

    /// v3's `m_match` for `message`: what its rule's operator matched,
    /// with the variable and value of its rule's first match (masked per
    /// `sanitise*`).
    fn match_text(&self, message: &RuleMessage) -> String {
        let Some(rule) = self.rule_of(message) else {
            return String::new();
        };
        match rule.operator_spec.name {
            OperatorName::DetectSqli => return "detected SQLi using libinjection.".into(),
            OperatorName::DetectXss => return "detected XSS using libinjection.".into(),
            OperatorName::UnconditionalMatch if rule.variables.is_empty() => {
                return String::new();
            }
            _ => {}
        }
        let matched = self
            .matched_data()
            .iter()
            .find(|d| d.rule_id.is_some() && d.rule_id == message.rule_id);
        let (raw_key, raw_value) =
            matched.map_or(("", ""), |d| (d.variable.as_str(), d.value.as_str()));
        let key = escape_quotes(&to_hex_if_needed(&bytes(raw_key), false));
        let masked_value = self.redact_audit_text(
            raw_value,
            if raw_key.is_empty() {
                None
            } else {
                Some(raw_key)
            },
        );
        let value = escape_quotes(&String::from_utf8_lossy(&limit_to(
            100,
            to_hex_if_needed(&masked_value, false).as_bytes(),
        )));
        let param = String::from_utf8_lossy(&limit_to(200, rule.operator_spec.argument.as_bytes()))
            .into_owned();
        format!(
            "Matched \"Operator `{}' with parameter `{param}' against variable `{key}' (Value: `{value}' )",
            operator_name(rule.operator_spec.name)
        )
    }

    /// Build a `RuleMessage` copy with `msg` and `data` redacted per
    /// `sanitise*` so Part H never leaks masked secrets.
    fn redacted_message_log_line(&self, message: &RuleMessage) -> String {
        if self.sanitise.is_none() {
            return message.log_line();
        }
        let mut copy = message.clone();
        if let Some(msg) = &message.msg {
            let redacted = self.redact_audit_text(msg, None);
            copy.msg = Some(crate::bytes::text(&redacted));
        }
        if let Some(data) = &message.data {
            let redacted = self.redact_audit_text(data, None);
            copy.data = Some(crate::bytes::text(&redacted));
        }
        copy.log_line()
    }

    /// v3's `RuleMessage::log(rm, 0, code)`: one line of printable ASCII.
    fn message_line(&self, message: &RuleMessage, status: u16) -> String {
        let rule = self.rule_of(message);
        let disruptive = self.intervention.as_ref().is_some_and(|i| {
            message.rule_id.is_some()
                && i.rule_ids
                    .iter()
                    .any(|id| Some(id) == message.rule_id.as_ref())
        });
        let mut line = if disruptive {
            let phase = rule.map_or(0, |r| r.phase.number());
            format!("ModSecurity: Access denied with code {status} (phase {phase}). ")
        } else {
            "ModSecurity: Warning. ".to_string()
        };
        line.push_str(&self.match_text(message));
        let (file, number) = rule
            .and_then(|r| r.source.clone())
            .map_or((String::new(), 0), |(file, line)| (file.to_string(), line));
        line.push_str(&format!(" [file \"{file}\"] [line \"{number}\"] "));
        line.push_str(&self.redacted_message_log_line(message));
        let uri = String::from_utf8_lossy(&limit_to(200, &self.audit_path())).into_owned();
        line.push_str(&format!(
            " [hostname \"{}\"] [uri \"{}\"] [unique_id \"{}\"] [ref \"\"]",
            escape_quotes(&self.host_name()),
            escape_quotes(&uri),
            escape_quotes(&self.request.unique_id)
        ));
        to_hex_if_needed(&bytes(&line), false)
    }

    fn native_record(
        &self,
        audit: &AuditLog,
        has: &dyn Fn(char) -> bool,
        stamp: &Stamp,
        status: u16,
        messages: &[RuleMessage],
    ) -> Vec<u8> {
        let prefix = audit.prefix.as_bytes();
        let append_line = |buf: &mut Vec<u8>, text: &[u8]| {
            buf.extend_from_slice(prefix);
            buf.extend_from_slice(text);
            buf.push(b'\n');
        };
        let append_safe_line = |buf: &mut Vec<u8>, text: &[u8]| {
            append_line(buf, &escape_native_line(text));
        };

        let mut sections: Vec<(char, Vec<u8>)> = Vec::with_capacity(11);
        let request = &self.request;
        {
            let mut body = Vec::new();
            append_safe_line(
                &mut body,
                format!(
                    "{} {} {} {} {} {}",
                    stamp.bracketed(),
                    request.unique_id,
                    request.client_ip,
                    request.client_port,
                    request.server_addr,
                    request.server_port
                )
                .as_bytes(),
            );
            sections.push(('A', body));
        }
        if has('B') {
            let mut body = Vec::new();
            let method = if request.method.is_empty() {
                "-"
            } else {
                request.method.as_str()
            };
            let mut first = method.as_bytes().to_vec();
            first.push(b' ');
            first.extend_from_slice(&self.audit_uri());
            first.extend_from_slice(format!(" HTTP/{}", self.http_version()).as_bytes());
            append_safe_line(&mut body, &first);
            for (name, value) in self.sent_headers(true) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&self.audit_header_value(true, name, value));
                append_safe_line(&mut body, &text);
            }
            append_line(&mut body, b"");
            sections.push(('B', body));
        }
        if has('C') && !request.body.is_empty() {
            let mut body = Vec::new();
            append_line(
                &mut body,
                to_hex_if_needed(&self.audit_request_body(), false).as_bytes(),
            );
            append_line(&mut body, b"");
            sections.push(('C', body));
        }
        if has('D') {
            let mut body = Vec::new();
            append_line(&mut body, b"");
            sections.push(('D', body));
        }
        if has('E') && !self.response.body.is_empty() {
            let mut body = Vec::new();
            append_line(
                &mut body,
                to_hex_if_needed(&self.audit_response_body(), false).as_bytes(),
            );
            append_line(&mut body, b"");
            sections.push(('E', body));
        }
        if has('F') {
            let mut body = Vec::new();
            append_safe_line(
                &mut body,
                format!("HTTP/{} {status}", self.http_version()).as_bytes(),
            );
            for (name, value) in self.sent_headers(false) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&self.audit_header_value(false, name, value));
                append_safe_line(&mut body, &text);
            }
            append_line(&mut body, b"");
            sections.push(('F', body));
        } else {
            // Preserve the trailing blank separator line after the last section
            // before G/H/Z even when F is disabled.
            if let Some((_, last)) = sections.last_mut() {
                append_line(last, b"");
            }
        }
        if has('G') {
            sections.push(('G', vec![b'\n']));
        }
        if has('H') {
            let mut body = Vec::new();
            for message in messages {
                append_line(&mut body, self.message_line(message, status).as_bytes());
            }
            append_line(&mut body, b"");
            sections.push(('H', body));
        }
        for part in ['I', 'J', 'K'] {
            if has(part) {
                let mut body = Vec::new();
                append_line(&mut body, b"");
                sections.push((part, body));
            }
        }

        // Generate a CSPRNG boundary guaranteed not to collide with any byte
        // sequence inside the serialized record sections.
        let boundary = loop {
            let candidate = wafi_common::rand::csprng_alnum(8);
            let needle = candidate.as_bytes();
            if sections
                .iter()
                .all(|(_, body)| memchr::memmem::find(body, needle).is_none())
            {
                break candidate;
            }
        };
        let trailer = format!("-{boundary}--");
        let mut out = Vec::with_capacity(4096);
        for (part, body) in sections {
            out.extend_from_slice(prefix);
            out.extend_from_slice(format!("--{trailer}-{part}--\n").as_bytes());
            out.extend_from_slice(&body);
        }
        out.extend_from_slice(prefix);
        out.extend_from_slice(format!("--{trailer}-Z--\n\n").as_bytes());
        out
    }

    fn json_record(
        &self,
        _audit: &AuditLog,
        has: &dyn Fn(char) -> bool,
        stamp: &Stamp,
        status: u16,
        messages: &[RuleMessage],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        let string = |out: &mut Vec<u8>, value: &[u8]| {
            out.push(b'"');
            json_escape(out, value);
            out.push(b'"');
        };
        let key = |out: &mut Vec<u8>, name: &str| {
            if !matches!(out.last(), Some(b'{' | b'[')) {
                out.push(b',');
            }
            string(out, name.as_bytes());
            out.push(b':');
        };
        let field = |out: &mut Vec<u8>, name: &str, value: &[u8]| {
            key(out, name);
            string(out, value);
        };
        let request = &self.request;
        out.extend_from_slice(b"{");
        key(&mut out, "transaction");
        out.push(b'{');
        field(&mut out, "client_ip", request.client_ip.as_bytes());
        field(&mut out, "time_stamp", stamp.asctime().as_bytes());
        field(&mut out, "server_id", server_id().as_bytes());
        key(&mut out, "client_port");
        out.extend_from_slice(request.client_port.to_string().as_bytes());
        field(&mut out, "host_ip", request.server_addr.as_bytes());
        key(&mut out, "host_port");
        out.extend_from_slice(request.server_port.to_string().as_bytes());
        field(&mut out, "unique_id", request.unique_id.as_bytes());
        key(&mut out, "is_interrupted");
        let interrupted = self.intervention.is_some() && self.engine_mode() == RuleEngineMode::On;
        out.extend_from_slice(if interrupted { b"true" } else { b"false" });
        key(&mut out, "request");
        out.push(b'{');
        let method = if request.method.is_empty() {
            "-"
        } else {
            request.method.as_str()
        };
        field(&mut out, "method", method.as_bytes());
        field(&mut out, "http_version", self.http_version().as_bytes());
        field(&mut out, "hostname", self.host_name().as_bytes());
        field(&mut out, "uri", &self.audit_uri());
        if has('C') {
            field(
                &mut out,
                "body",
                to_hex_if_needed(&self.audit_request_body(), false).as_bytes(),
            );
        }
        if has('B') {
            key(&mut out, "headers");
            out.push(b'{');
            for (name, value) in self.sent_headers(true) {
                key(&mut out, &to_hex_if_needed(&bytes(name), false));
                let val = self.audit_header_value(true, name, value);
                string(&mut out, to_hex_if_needed(&val, false).as_bytes());
            }
            out.push(b'}');
        }
        out.push(b'}');
        key(&mut out, "response");
        out.push(b'{');
        if has('E') {
            field(&mut out, "body", &self.audit_response_body());
        }
        key(&mut out, "http_code");
        out.extend_from_slice(status.to_string().as_bytes());
        if has('F') {
            key(&mut out, "headers");
            out.push(b'{');
            for (name, value) in self.sent_headers(false) {
                key(&mut out, &String::from_utf8_lossy(&bytes(name)));
                let val = self.audit_header_value(false, name, value);
                string(&mut out, &val);
            }
            out.push(b'}');
        }
        out.push(b'}');
        if has('H') {
            key(&mut out, "producer");
            out.push(b'{');
            field(
                &mut out,
                "modsecurity",
                format!("ModSecurity v3.0.19-wafi ({PLATFORM})").as_bytes(),
            );
            field(&mut out, "connector", b"");
            let state = match self.engine_mode() {
                RuleEngineMode::On => "Enabled",
                RuleEngineMode::DetectionOnly => "DetectionOnly",
                RuleEngineMode::Off => "Disabled",
            };
            field(&mut out, "secrules_engine", state.as_bytes());
            key(&mut out, "components");
            out.push(b'[');
            for (n, component) in self.ruleset.components().iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                string(&mut out, component.as_bytes());
            }
            out.push(b']');
            out.push(b'}');
            key(&mut out, "messages");
            out.push(b'[');
            for (n, message) in messages.iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                let rule = self.rule_of(message);
                out.push(b'{');
                let redacted_msg =
                    self.redact_audit_text(message.msg.as_deref().unwrap_or(""), None);
                field(&mut out, "message", &redacted_msg);
                key(&mut out, "details");
                out.push(b'{');
                field(&mut out, "match", &bytes(&self.match_text(message)));
                field(&mut out, "reference", b"");
                field(
                    &mut out,
                    "ruleId",
                    message.rule_id.as_deref().unwrap_or("0").as_bytes(),
                );
                let (file, line) = rule
                    .and_then(|r| r.source.clone())
                    .map_or((String::new(), 0), |(file, line)| (file.to_string(), line));
                field(&mut out, "file", file.as_bytes());
                field(&mut out, "lineNumber", line.to_string().as_bytes());
                let redacted_data =
                    self.redact_audit_text(message.data.as_deref().unwrap_or(""), None);
                field(
                    &mut out,
                    "data",
                    to_hex_if_needed(&redacted_data, false).as_bytes(),
                );
                field(
                    &mut out,
                    "severity",
                    message.severity.unwrap_or(0).to_string().as_bytes(),
                );
                field(
                    &mut out,
                    "ver",
                    &bytes(message.ver.as_deref().unwrap_or("")),
                );
                field(
                    &mut out,
                    "rev",
                    &bytes(message.rev.as_deref().unwrap_or("")),
                );
                key(&mut out, "tags");
                out.push(b'[');
                for (n, tag) in message.tags.iter().enumerate() {
                    if n > 0 {
                        out.push(b',');
                    }
                    string(&mut out, &bytes(tag));
                }
                out.push(b']');
                field(
                    &mut out,
                    "maturity",
                    message.maturity.unwrap_or(0).to_string().as_bytes(),
                );
                field(
                    &mut out,
                    "accuracy",
                    message.accuracy.unwrap_or(0).to_string().as_bytes(),
                );
                out.push(b'}');
                out.push(b'}');
            }
            out.push(b']');
        }
        out.push(b'}');
        out.push(b'}');
        out.push(b'\n');
        out
    }

    /// v3's `toOldAuditLogFormatIndex`: the index line of a concurrent
    /// log's record. Every request-derived field is escaped so whitespace,
    /// quotes, backslashes, or control characters cannot inject forged lines
    /// or shift column positions for `mlogc` / index parsers.
    fn index_line(&self, stamp: &Stamp, status: u16, file: &str, size: usize, md5: &str) -> String {
        let header = |name: &str| {
            let raw = self
                .request
                .headers
                .values(name)
                .first()
                .cloned()
                .unwrap_or_default();
            if raw.is_empty() {
                raw
            } else {
                String::from_utf8_lossy(&self.audit_header_value(true, name, &raw)).into_owned()
            }
        };
        let uri = String::from_utf8_lossy(&self.audit_uri()).into_owned();
        let referer = escape_index_token(&header("referer"));
        let request = &self.request;
        format!(
            "{} {} - {} \"{} {} HTTP/{}\" {} {} {} \"{}\" {} {} {} 0 {:.6} md5:{}\n",
            escape_index_token(&self.host_name()),
            escape_index_token(&request.client_ip),
            stamp.bracketed(),
            escape_index_token(&request.method),
            escape_index_token(&uri),
            escape_index_token(self.http_version()),
            status,
            self.response.body.len(),
            referer,
            escape_index_quoted(&header("user-agent")),
            escape_index_token(&request.unique_id),
            referer,
            escape_index_token(file),
            size as f64,
            md5
        )
    }
}

/// An id for this host, as v3's `server_id` (the hash of the host name).
fn server_id() -> String {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
        crate::transformations::digest::sha1(host.trim().as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
    .clone()
}
