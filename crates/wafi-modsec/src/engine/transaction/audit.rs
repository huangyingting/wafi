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
    /// Response JSON/XML argument names (ASCII-lowercased) targeted by
    /// `sanitiseMatched` on `RESPONSE_ARGS:<name>` or `RESPONSE_XML:<xpath>`.
    response_args: HashSet<String>,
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
            // `parse_query_string` parses past `#`, so redact the entire tail.
            buf.extend_from_slice(&mask_urlencoded_args(&raw[q + 1..], &self.args, separator));
            buf
        } else {
            raw.to_vec()
        };
        self.mask_matched_slices(&out)
    }

    fn mask_request_body(
        &self,
        raw: &[u8],
        body_processor: &str,
        content_types: &[String],
        multipart_spans: &[(String, std::ops::Range<usize>)],
        separator: u8,
    ) -> Vec<u8> {
        let out = if self.args.is_empty() {
            raw.to_vec()
        } else {
            let mut masked = raw.to_vec();
            let mp_cts = find_all_multipart_content_types(content_types);
            let has_xml = has_content_type_matching(content_types, |p| {
                super::is_xml_content_type(&super::media_type_essence(p))
            });
            let has_json = has_content_type_matching(content_types, |p| {
                super::is_json_content_type(&super::media_type_essence(p))
            });
            let has_form = has_content_type_matching(content_types, |p| {
                super::media_type_essence(p)
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });

            let mut ran_mp = false;
            let mut ran_xml = false;
            let mut ran_json = false;
            let mut ran_form = false;

            if body_processor.eq_ignore_ascii_case("MULTIPART") {
                if !multipart_spans.is_empty() {
                    masked = mask_multipart_spans(&masked, multipart_spans, &self.args);
                }
                for ct in &mp_cts {
                    masked = mask_multipart_body(&masked, ct, &self.args);
                }
                ran_mp = true;
            } else if body_processor.eq_ignore_ascii_case("JSON") {
                masked = mask_json_args(&masked, &self.args);
                ran_json = true;
            } else if body_processor.eq_ignore_ascii_case("URLENCODED") {
                masked = mask_urlencoded_args(&masked, &self.args, separator);
                ran_form = true;
            } else if body_processor.eq_ignore_ascii_case("XML") {
                masked = mask_xml_args(&masked, &self.args);
                ran_xml = true;
            }

            // Apply redactors for EVERY declared Content-Type so conflicting or
            // duplicate headers (e.g. `application/xml` + `application/json`, or
            // two `multipart/form-data` headers with different boundaries) can
            // never bypass body redaction on either the WAF or backend view.
            if !mp_cts.is_empty() && !ran_mp {
                for ct in &mp_cts {
                    masked = mask_multipart_body(&masked, ct, &self.args);
                }
                ran_mp = true;
            }
            if has_xml && !ran_xml {
                masked = mask_xml_args(&masked, &self.args);
                ran_xml = true;
            }
            if has_json && !ran_json {
                masked = mask_json_args(&masked, &self.args);
                ran_json = true;
            }
            if has_form && !ran_form {
                masked = mask_urlencoded_args(&masked, &self.args, separator);
                ran_form = true;
            }

            if !ran_mp && !ran_xml && !ran_json && !ran_form {
                // Unrecognized or absent Content-Type: `transaction.rs` parses
                // the body with `parse_form_body_with_limit(false)` into
                // `ARGS_POST`, so always run `mask_urlencoded_args` (even if
                // the body also starts with `{`/`[` and happens to parse as JSON).
                let trimmed = masked.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&masked);
                let first_non_ws = trimmed.iter().find(|b| !b.is_ascii_whitespace()).copied();
                if matches!(first_non_ws, Some(b'{' | b'[')) {
                    masked = mask_json_args(&masked, &self.args);
                }
                masked = mask_urlencoded_args(&masked, &self.args, separator);
            }
            masked
        };
        self.mask_matched_slices(&out)
    }

    fn mask_response_body(
        &self,
        raw: &[u8],
        response_processor: &str,
        response_content_types: &[String],
    ) -> Vec<u8> {
        let out = if self.response_args.is_empty() {
            raw.to_vec()
        } else {
            let mut masked = raw.to_vec();
            let trimmed = masked.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&masked);
            let first_non_ws = trimmed.iter().find(|b| !b.is_ascii_whitespace()).copied();
            let looks_json = response_processor.eq_ignore_ascii_case("JSON")
                || has_content_type_matching(response_content_types, |p| {
                    super::is_json_content_type(&super::media_type_essence(p))
                })
                || matches!(first_non_ws, Some(b'{' | b'['));
            let looks_xml = response_processor.eq_ignore_ascii_case("XML")
                || has_content_type_matching(response_content_types, |p| {
                    super::is_xml_content_type(&super::media_type_essence(p))
                });
            if looks_json {
                masked = mask_json_args(&masked, &self.response_args);
            }
            if looks_xml {
                masked = mask_xml_args(&masked, &self.response_args);
            }
            masked
        };
        self.mask_matched_slices(&out)
    }

    #[allow(clippy::too_many_arguments)]
    fn mask_variable_value(
        &self,
        var_name: &str,
        raw: &[u8],
        body_processor: &str,
        content_types: &[String],
        multipart_spans: &[(String, std::ops::Range<usize>)],
        separator: u8,
        response_processor: &str,
        response_content_types: &[String],
    ) -> Vec<u8> {
        let (prefix, key) = match var_name.split_once(':') {
            Some((p, k)) => (p.to_ascii_uppercase(), Some(k)),
            None => (var_name.to_ascii_uppercase(), None),
        };
        if let Some(k) = key {
            match prefix.as_str() {
                "REQUEST_HEADERS" => return self.mask_header_value(true, k, raw),
                "RESPONSE_HEADERS" => return self.mask_header_value(false, k, raw),
                "ARGS" | "ARGS_GET" | "ARGS_POST" | "ARGS_PATH"
                    if arg_matches_sanitise(k, &self.args) =>
                {
                    return vec![b'*'; raw.len().max(1)];
                }
                "XML" | "REQUEST_XML"
                    if arg_matches_sanitise(&xml_xpath_to_arg_key(k), &self.args) =>
                {
                    return vec![b'*'; raw.len().max(1)];
                }
                "RESPONSE_ARGS" if arg_matches_sanitise(k, &self.response_args) => {
                    return vec![b'*'; raw.len().max(1)];
                }
                "RESPONSE_XML"
                    if arg_matches_sanitise(&xml_xpath_to_arg_key(k), &self.response_args) =>
                {
                    return vec![b'*'; raw.len().max(1)];
                }
                "REQUEST_COOKIES" if cookie_matches_sanitise(k, &self.cookies) => {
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
                "REQUEST_BODY" => {
                    return self.mask_request_body(
                        raw,
                        body_processor,
                        content_types,
                        multipart_spans,
                        separator,
                    );
                }
                "RESPONSE_BODY" => {
                    return self.mask_response_body(
                        raw,
                        response_processor,
                        response_content_types,
                    );
                }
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
    // 2. Percent-encoded RFC 3986 (`%XX` only, preserving literal `+` in URI
    //    paths) and form URL-encoded (`%XX` + `+` -> space) wire matches.
    let has_pct = out.contains(&b'%');
    let has_plus = out.contains(&b'+');
    if has_pct {
        let (decoded, spans) = decode_urlencoded_with_spans(out, false);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if has_plus {
        let (decoded, spans) = decode_urlencoded_with_spans(out, true);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    // 3. JSON-escaped (`\uXXXX` / `\"` / `\\` / ...) wire representation match.
    if out.contains(&b'\\') {
        let (decoded, spans) = decode_json_escapes_with_spans(out);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    // 4. XML entity/character-reference (`&#000052;`, `&#x34;`, `&amp;`, ...),
    //    CDATA/comment/PI-split, and XML 1.0 §3.3.3 attribute-whitespace
    //    normalized wire representation matches.
    let has_lt = out.contains(&b'<');
    if out.contains(&b'&')
        || out.contains(&b'\r')
        || (has_lt
            && (memchr::memmem::find(out, b"<![CDATA[").is_some()
                || memchr::memmem::find(out, b"<!--").is_some()
                || memchr::memmem::find(out, b"<?").is_some()))
    {
        let (decoded, spans) = decode_xml_with_spans(out, false);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if has_lt && out.iter().any(|&b| matches!(b, b'\t' | b'\r' | b'\n')) {
        let (decoded, spans) = decode_xml_with_spans(out, true);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
}

/// Decode XML predefined/numeric entities (including arbitrary leading-zero
/// padding such as `&#00000052;`) outside `<![CDATA[...]]>`, strip CDATA
/// markers, XML comments (`<!--...-->`), and processing instructions
/// (`<?...?>`), and normalize EOL / XML 1.0 §3.3.3 attribute whitespace while
/// mapping each decoded byte back to its raw wire span.
fn decode_xml_with_spans(raw: &[u8], normalize_ws: bool) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with(b"<![CDATA[") {
            let mut j = i + 9;
            let cdata_end = memchr::memmem::find(&raw[j..], b"]]>").map(|rel| j + rel);
            let content_end = cdata_end.unwrap_or(raw.len());
            while j < content_end {
                if raw[j] == b'\r' {
                    let end = if j + 1 < content_end && raw[j + 1] == b'\n' {
                        j + 2
                    } else {
                        j + 1
                    };
                    decoded.push(if normalize_ws { b' ' } else { b'\n' });
                    spans.push((j, end));
                    j = end;
                    continue;
                }
                decoded.push(raw[j]);
                spans.push((j, j + 1));
                j += 1;
            }
            i = cdata_end.map_or(raw.len(), |end| end + 3);
            continue;
        }
        if raw[i..].starts_with(b"<!--") {
            i = memchr::memmem::find(&raw[i + 4..], b"-->")
                .map_or(raw.len(), |end| i + 4 + end + 3);
            continue;
        }
        if raw[i..].starts_with(b"<?") {
            i = memchr::memmem::find(&raw[i + 2..], b"?>").map_or(raw.len(), |end| i + 2 + end + 2);
            continue;
        }
        if raw[i] == b'&' {
            let mut resolved: Option<(char, usize)> = None;
            if raw.get(i + 1) == Some(&b'#') {
                if matches!(raw.get(i + 2), Some(b'x' | b'X')) {
                    let mut j = i + 3;
                    while j < raw.len() && raw[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    if j > i + 3 && raw.get(j) == Some(&b';') {
                        let digits = &raw[i + 3..j];
                        let trimmed = match digits.iter().position(|&b| b != b'0') {
                            Some(pos) => &digits[pos..],
                            None => b"0",
                        };
                        if trimmed.len() <= 6 {
                            if let Some(ch) = std::str::from_utf8(trimmed)
                                .ok()
                                .and_then(|s| u32::from_str_radix(s, 16).ok())
                                .filter(|&u| u != 0)
                                .and_then(char::from_u32)
                            {
                                resolved = Some((ch, j + 1));
                            }
                        }
                    }
                } else {
                    let mut j = i + 2;
                    while j < raw.len() && raw[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j > i + 2 && raw.get(j) == Some(&b';') {
                        let digits = &raw[i + 2..j];
                        let trimmed = match digits.iter().position(|&b| b != b'0') {
                            Some(pos) => &digits[pos..],
                            None => b"0",
                        };
                        if trimmed.len() <= 7 {
                            if let Some(ch) = std::str::from_utf8(trimmed)
                                .ok()
                                .and_then(|s| s.parse::<u32>().ok())
                                .filter(|&u| u != 0)
                                .and_then(char::from_u32)
                            {
                                resolved = Some((ch, j + 1));
                            }
                        }
                    }
                }
            } else {
                let max_scan = (i + 8).min(raw.len());
                if let Some(rel) = memchr::memchr(b';', &raw[i + 1..max_scan]) {
                    let ch = match &raw[i + 1..i + 1 + rel] {
                        b"amp" => Some('&'),
                        b"lt" => Some('<'),
                        b"gt" => Some('>'),
                        b"quot" => Some('"'),
                        b"apos" => Some('\''),
                        _ => None,
                    };
                    if let Some(ch) = ch {
                        resolved = Some((ch, i + 1 + rel + 1));
                    }
                }
            }
            if let Some((ch, end)) = resolved {
                let mut buf = [0u8; 4];
                for &b in ch.encode_utf8(&mut buf).as_bytes() {
                    decoded.push(b);
                    spans.push((i, end));
                }
                i = end;
                continue;
            }
        }
        if normalize_ws {
            if raw[i] == b'\r' {
                let end = if raw.get(i + 1) == Some(&b'\n') {
                    i + 2
                } else {
                    i + 1
                };
                decoded.push(b' ');
                spans.push((i, end));
                i = end;
                continue;
            }
            if matches!(raw[i], b'\n' | b'\t') {
                decoded.push(b' ');
                spans.push((i, i + 1));
                i += 1;
                continue;
            }
        } else if raw[i] == b'\r' {
            let end = if raw.get(i + 1) == Some(&b'\n') {
                i + 2
            } else {
                i + 1
            };
            decoded.push(b'\n');
            spans.push((i, end));
            i = end;
            continue;
        }
        decoded.push(raw[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    (decoded, spans)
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

fn decode_urlencoded_with_spans(raw: &[u8], plus_as_space: bool) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if plus_as_space && raw[i] == b'+' {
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

/// Fold a collection key identically to `variables/resolver.rs::same_key`
/// (ASCII lowercase for ASCII keys; Unicode simple case folding otherwise).
fn fold_key(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_uppercase().to_lowercase()
    }
}

/// Whether `key` matches `selected` either directly (Unicode case-insensitive,
/// matching `resolver::same_key`) or via its PHP normalized alias (`php_name`).
fn same_key_or_php(key: &str, selected: &str) -> bool {
    crate::variables::same_key(key, selected)
        || crate::variables::php_name(key)
            .is_some_and(|alias| crate::variables::same_key(&alias, selected))
}

/// Convert an `XML:` / `REQUEST_XML:` XPath member key (such as `/req/card` or
/// `/req/user/@token`) into the dotted collection key `xml.req.card` /
/// `xml.req.user.@token`.
fn xml_xpath_to_arg_key(xpath: &str) -> String {
    let trimmed = xpath.trim_start_matches('/');
    format!("xml.{}", trimmed.replace('/', "."))
}

/// Whether a cookie name matches any targeted `sanitiseMatched` cookie entry,
/// accounting for Unicode case folding and PHP name normalization.
fn cookie_matches_sanitise(key: &str, cookies: &HashSet<String>) -> bool {
    if cookies.is_empty() || key.is_empty() {
        return false;
    }
    if cookies.contains(&fold_key(key)) {
        return true;
    }
    crate::variables::php_name(key).is_some_and(|alias| cookies.contains(&fold_key(&alias)))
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
            let name = String::from_utf8_lossy(name_bytes);
            if cookie_matches_sanitise(name.trim(), cookies)
                || cookie_matches_sanitise(&name, cookies)
            {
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
/// respecting `SecArgumentSeparator`, URL-encoded keys, PHP parameter aliases,
/// and Unicode case folding.
fn mask_urlencoded_args(raw: &[u8], args: &HashSet<String>, separator: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for (idx, part) in raw.split(|&b| b == separator).enumerate() {
        if idx > 0 {
            out.push(separator);
        }
        if let Some(eq) = part.iter().position(|&b| b == b'=') {
            let key = &part[..eq];
            let val = &part[eq + 1..];
            let raw_key = String::from_utf8_lossy(key);
            let (decoded_key, _) = decode_urlencoded_with_spans(key, true);
            let decoded_key_str = String::from_utf8_lossy(&decoded_key);
            if arg_matches_sanitise(&raw_key, args) || arg_matches_sanitise(&decoded_key_str, args)
            {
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

/// Whether an argument name (such as `password`, ` password`, `user.password`,
/// `pa\u{017f}sword`, `json.auth.token`, `xml.req.user.@password`,
/// `secrets.secrets`, or `json.passwords.0`) matches any targeted `sanitiseArg`
/// entry — covering Unicode case folding, PHP name normalization (`php_name`),
/// `SecJsonArgNames V2`, `SecParseXmlIntoArgs` (`xml.<path>`), ancestor paths,
/// and leaf segments.
fn arg_matches_sanitise(key: &str, args: &HashSet<String>) -> bool {
    if args.is_empty() || key.is_empty() {
        return false;
    }
    if arg_matches_sanitise_folded(&fold_key(key), args) {
        return true;
    }
    if let Some(alias) = crate::variables::php_name(key) {
        if arg_matches_sanitise_folded(&fold_key(&alias), args) {
            return true;
        }
    }
    false
}

fn arg_matches_sanitise_folded(key_folded: &str, args: &HashSet<String>) -> bool {
    if key_folded.is_empty() {
        return false;
    }
    if args.contains(key_folded) {
        return true;
    }
    let stripped = key_folded
        .strip_prefix("json.")
        .or_else(|| key_folded.strip_prefix("xml."))
        .unwrap_or(key_folded);
    if args.contains(stripped) {
        return true;
    }
    for prefix in ["json.", "xml."] {
        let mut with_prefix = String::with_capacity(prefix.len() + stripped.len());
        with_prefix.push_str(prefix);
        with_prefix.push_str(stripped);
        if args.contains(&with_prefix) {
            return true;
        }
    }
    // `SecJsonArgNames V2` top-level arrays of objects produce
    // `array.array.<key>` while callers may target either `array.array.<key>`
    // or `array.<key>`.
    if let Some(rest) = stripped.strip_prefix("array.array.") {
        let mut single_array = String::with_capacity("array.".len() + rest.len());
        single_array.push_str("array.");
        single_array.push_str(rest);
        if args.contains(&single_array) {
            return true;
        }
    }
    for segment in stripped.split('.') {
        if !segment.is_empty() && args.contains(segment) {
            return true;
        }
    }
    let mut prefix_end = 0;
    while let Some(dot) = stripped[prefix_end..].find('.') {
        let end = prefix_end + dot;
        let ancestor = &stripped[..end];
        if args.contains(ancestor) {
            return true;
        }
        let suffix = &stripped[end + 1..];
        if !suffix.is_empty() && args.contains(suffix) {
            return true;
        }
        for prefix in ["json.", "xml."] {
            let mut with_prefix = String::with_capacity(prefix.len() + ancestor.len());
            with_prefix.push_str(prefix);
            with_prefix.push_str(ancestor);
            if args.contains(&with_prefix) {
                return true;
            }
            if !suffix.is_empty() {
                with_prefix.clear();
                with_prefix.push_str(prefix);
                with_prefix.push_str(suffix);
                if args.contains(&with_prefix) {
                    return true;
                }
            }
        }
        prefix_end = end + 1;
    }
    false
}

/// Mask exact part value byte ranges recorded by `variables/multipart.rs`
/// during request body parsing (eliminating multipart parser differentials).
fn mask_multipart_spans(
    raw: &[u8],
    spans: &[(String, std::ops::Range<usize>)],
    args: &HashSet<String>,
) -> Vec<u8> {
    let mut out = raw.to_vec();
    for (name, range) in spans {
        if arg_matches_sanitise(name, args) {
            let start = range.start.min(out.len());
            let end = range.end.min(out.len());
            if start < end {
                for b in &mut out[start..end] {
                    *b = b'*';
                }
            }
        }
    }
    out
}

/// Whether any parsed `Content-Type` header value (after quote-aware comma
/// splitting, identical to `transaction.rs`) satisfies `predicate`.
fn has_content_type_matching(content_types: &[String], predicate: impl Fn(&str) -> bool) -> bool {
    content_types.iter().any(|ct| {
        let (parts, _) = super::split_unquoted_commas(ct);
        parts.into_iter().any(&predicate)
    })
}

/// Find all multipart `Content-Type` declarations across all `Content-Type`
/// header values using `transaction.rs`'s exact media-type splitting rules.
fn find_all_multipart_content_types<'a>(content_types: &'a [String]) -> Vec<&'a str> {
    let mut found: Vec<&'a str> = Vec::new();
    let mut push_unique = |cand: &'a str| {
        if !cand.is_empty() && !found.contains(&cand) {
            found.push(cand);
        }
    };
    for ct in content_types {
        let (parts, malformed) = super::split_unquoted_commas(ct);
        let has_folded = parts.iter().skip(1).any(|p| super::is_media_type(p));
        if !malformed
            && !has_folded
            && parts
                .first()
                .is_some_and(|p| super::is_multipart_content_type(p))
        {
            push_unique(ct.trim());
            continue;
        }
        for part in parts {
            let trimmed = part.trim();
            if super::is_multipart_content_type(trimmed) {
                push_unique(trimmed);
            }
        }
    }
    found
}

/// Split a header value on `;` while respecting `"..."` and `'...'` parameter
/// values (with `\` escapes inside both quote styles). Only enters quote mode
/// immediately after `=` (and optional SP/HTAB) so unquoted values containing
/// apostrophes (e.g. `filename=Bob's.txt; name="password"`) never swallow
/// subsequent parameters.
fn split_header_params(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut after_eq = false;
    let mut expect_quote = false;
    let b = value.as_bytes();
    for (i, &ch) in b.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if ch == b'\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == b';' {
            parts.push(&value[start..i]);
            start = i + 1;
            after_eq = false;
            expect_quote = false;
        } else if ch == b'=' && !after_eq {
            after_eq = true;
            expect_quote = true;
        } else if expect_quote {
            if ch == b' ' || ch == b'\t' {
                continue;
            }
            expect_quote = false;
            if ch == b'"' || ch == b'\'' {
                quote = Some(ch);
            }
        }
    }
    parts.push(&value[start..]);
    parts
}

/// Unquote a `"..."` or `'...'` header parameter value (supporting `\` escapes
/// inside both quote styles, matching `variables/multipart.rs`).
fn unquote_param_value(raw: &str) -> String {
    let v = raw.trim();
    if let Some(inner) = v
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
    {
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
        unescaped
    } else {
        v.to_string()
    }
}

/// Extract all candidate multipart boundary tokens from a `Content-Type`
/// header value: both `variables/multipart.rs`'s exact boundary extractor AND
/// every `boundary=` parameter (handling duplicate `boundary=FAKE; boundary=REAL`
/// headers where backends pick last-wins while WAF picks first-wins).
fn extract_all_multipart_boundaries(content_type: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |cand: String| {
        if !cand.is_empty() && !out.contains(&cand) {
            out.push(cand);
        }
    };
    if let Some(b) = crate::variables::extract_multipart_boundary(content_type) {
        push_unique(b);
    }
    for param in split_header_params(content_type).into_iter().skip(1) {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let boundary = unquote_param_value(v);
        push_unique(boundary);
    }
    out
}

/// Unfold continuation lines (any C `isspace`: SP, HTAB, VT, FF, matching
/// `variables/multipart.rs`) and extract ALL candidate field names (`name=`
/// and RFC 5987 `name*=`) across ALL `Content-Disposition` headers in a part
/// so duplicate `name=` parameters or duplicate `Content-Disposition` headers
/// can never hide a targeted field name.
fn extract_multipart_field_names(headers: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(headers);
    let mut logical_lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line
            .bytes()
            .next()
            .is_some_and(|b| matches!(b, b' ' | b'\t' | 0x0b | 0x0c))
        {
            if let Some(last) = logical_lines.last_mut() {
                last.push(' ');
                last.push_str(line.trim_start_matches([' ', '\t', '\x0b', '\x0c']));
                continue;
            }
        }
        logical_lines.push(line.to_string());
    }
    let mut names = Vec::new();
    for line in logical_lines {
        let Some((hdr_name, hdr_val)) = line.split_once(':') else {
            continue;
        };
        if !hdr_name.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in split_header_params(hdr_val).into_iter().skip(1) {
            let Some((k, v)) = param.split_once('=') else {
                continue;
            };
            let key = k.trim();
            if key.eq_ignore_ascii_case("name") {
                names.push(unquote_param_value(v));
            } else if key.eq_ignore_ascii_case("name*") {
                let unquoted = unquote_param_value(v);
                let encoded = unquoted
                    .split_once('\'')
                    .and_then(|(_, rest)| rest.split_once('\''))
                    .map_or(unquoted.as_str(), |(_, val)| val);
                let (decoded, _) = decode_urlencoded_with_spans(encoded.as_bytes(), false);
                names.push(String::from_utf8_lossy(&decoded).into_owned());
            }
        }
    }
    names
}

/// Find the header/body split inside a multipart part by scanning line-by-line
/// for the first blank line (`\r\n` or `\n`, handling mixed `\n\r\n` endings
/// identically to `variables/multipart.rs`).
fn find_multipart_header_body_split(part: &[u8]) -> Option<(usize, usize)> {
    let mut pos = 0;
    while let Some(rel) = memchr::memchr(b'\n', &part[pos..]) {
        let line_end = pos + rel;
        let line = &part[pos..line_end];
        let content = line.strip_suffix(b"\r").unwrap_or(line);
        if content.is_empty() {
            return Some((pos, line_end + 1));
        }
        pos = line_end + 1;
    }
    None
}

/// Fallback multipart body redactor (used when `multipart_value_spans` is
/// empty, e.g. Phase-1 rules evaluated before request body parsing). Runs the
/// exact `variables/multipart.rs` parser first, then layers line-anchored
/// scanning across every candidate boundary on top so any parts following an
/// early fatal parser abort or duplicate boundary parameter are still masked.
fn mask_multipart_body(raw: &[u8], content_type: &str, args: &HashSet<String>) -> Vec<u8> {
    let mp = crate::variables::parse_multipart(content_type, raw, None);
    let masked = if !mp.value_spans.is_empty() {
        mask_multipart_spans(raw, &mp.value_spans, args)
    } else {
        raw.to_vec()
    };
    mask_multipart_fallback(&masked, content_type, args)
}

/// Line-anchored multipart fallback scanner that complements
/// `mask_multipart_spans` for parts after an early fatal parser abort,
/// duplicate `boundary=` parameters, or non-strict boundary headers.
fn mask_multipart_fallback(raw: &[u8], content_type: &str, args: &HashSet<String>) -> Vec<u8> {
    let candidate_boundaries = extract_all_multipart_boundaries(content_type);
    if candidate_boundaries.is_empty() {
        return raw.to_vec();
    }
    let mut out = raw.to_vec();
    for boundary in candidate_boundaries {
        mask_multipart_for_boundary(&mut out, &boundary, args);
    }
    out
}

fn mask_multipart_for_boundary(out: &mut [u8], boundary: &str, args: &HashSet<String>) {
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    let mut boundaries: Vec<(usize, bool, usize)> = Vec::new();
    for start in memchr::memmem::find_iter(out, &delim) {
        if start > 0 && out[start - 1] != b'\n' {
            continue;
        }
        let mut cursor = start + delim.len();
        let is_closing = if out.get(cursor..cursor + 2) == Some(b"--") {
            cursor += 2;
            true
        } else {
            false
        };
        while matches!(out.get(cursor), Some(b' ' | b'\t')) {
            cursor += 1;
        }
        if out.get(cursor..cursor + 2) == Some(b"\r\n") {
            boundaries.push((start, is_closing, cursor + 2));
        } else if out.get(cursor) == Some(&b'\n') {
            boundaries.push((start, is_closing, cursor + 1));
        } else if is_closing && cursor == out.len() {
            boundaries.push((start, true, cursor));
        }
    }
    if boundaries.is_empty() {
        return;
    }

    for (idx, &(_, is_closing, part_start)) in boundaries.iter().enumerate() {
        if is_closing {
            continue;
        }
        let next_boundary = boundaries
            .get(idx + 1)
            .map(|(pos, _, _)| *pos)
            .unwrap_or(out.len());
        let part_end = if next_boundary >= part_start + 2
            && &out[next_boundary - 2..next_boundary] == b"\r\n"
        {
            next_boundary - 2
        } else if next_boundary > part_start && out[next_boundary - 1] == b'\n' {
            next_boundary - 1
        } else {
            next_boundary
        };
        if part_start >= part_end {
            continue;
        }
        let Some((hdr_len, body_rel)) =
            find_multipart_header_body_split(&out[part_start..part_end])
        else {
            continue;
        };
        if extract_multipart_field_names(&out[part_start..part_start + hdr_len])
            .iter()
            .any(|name| arg_matches_sanitise(name, args))
        {
            for b in &mut out[part_start + body_rel..part_end] {
                *b = b'*';
            }
        }
    }
}

/// Mask text content, CDATA, and attribute values for targeted element or
/// attribute names in an XML request body (`body_processor == "XML"`).
fn mask_xml_args(raw: &[u8], args: &HashSet<String>) -> Vec<u8> {
    if args.is_empty() || raw.is_empty() {
        return raw.to_vec();
    }
    let mut out = raw.to_vec();
    // Stack of `(full_name_lower, local_name_lower, masked_subtree)`.
    let mut stack: Vec<(String, String, bool)> = Vec::new();
    let mut i = 0;
    while i < out.len() {
        if out[i] == b'<' {
            if out[i..].starts_with(b"<!--") {
                i = memchr::memmem::find(&out[i + 4..], b"-->")
                    .map_or(out.len(), |end| i + 4 + end + 3);
                continue;
            }
            if out[i..].starts_with(b"<![CDATA[") {
                let content_start = i + 9;
                let (content_end, next_i) =
                    match memchr::memmem::find(&out[content_start..], b"]]>") {
                        Some(rel) => (content_start + rel, content_start + rel + 3),
                        None => (out.len(), out.len()),
                    };
                if stack.last().is_some_and(|(_, _, masked)| *masked) {
                    for b in &mut out[content_start..content_end] {
                        *b = b'*';
                    }
                }
                i = next_i;
                continue;
            }
            if out[i..].starts_with(b"<?") {
                i = memchr::memmem::find(&out[i + 2..], b"?>")
                    .map_or(out.len(), |end| i + 2 + end + 2);
                continue;
            }
            if out[i..].starts_with(b"<!") {
                // Quote-, comment-, PI-, and bracket-aware DOCTYPE/declaration
                // skip (matching `xml.rs::Reader`) so quoted `>` or comments
                // inside SYSTEM / PUBLIC literals or internal subsets never
                // desynchronize the XML scanner.
                let mut quote: Option<u8> = None;
                let mut depth = 0usize;
                let mut k = i + 2;
                while k < out.len() {
                    if quote.is_none() && out[k..].starts_with(b"<!--") {
                        k = memchr::memmem::find(&out[k + 4..], b"-->")
                            .map_or(out.len(), |end| k + 4 + end + 3);
                        continue;
                    }
                    if quote.is_none() && out[k..].starts_with(b"<?") {
                        k = memchr::memmem::find(&out[k + 2..], b"?>")
                            .map_or(out.len(), |end| k + 2 + end + 2);
                        continue;
                    }
                    let b = out[k];
                    match (quote, b) {
                        (Some(q), _) if b == q => quote = None,
                        (Some(_), _) => {}
                        (None, b'"' | b'\'') => quote = Some(b),
                        (None, b'[') => depth += 1,
                        (None, b']') => depth = depth.saturating_sub(1),
                        (None, b'>') if depth == 0 => {
                            k += 1;
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                i = k;
                continue;
            }
            let is_close = out.get(i + 1) == Some(&b'/');
            let name_start = if is_close { i + 2 } else { i + 1 };
            let mut j = name_start;
            while j < out.len() && !matches!(out[j], b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            let full_tag = fold_key(&String::from_utf8_lossy(&out[name_start..j]));
            let local_tag = full_tag
                .rsplit_once(':')
                .map_or(full_tag.as_str(), |(_, local)| local)
                .to_string();

            // Scan tag interior up to `>`, masking matching attribute values.
            let mut tag_end = j;
            let mut self_closing = false;
            let parent_masked = stack.last().is_some_and(|(_, _, masked)| *masked);
            let elem_path = if stack.is_empty() {
                local_tag.clone()
            } else {
                let mut p = String::new();
                for (_, seg, _) in &stack {
                    p.push_str(seg);
                    p.push('.');
                }
                p.push_str(&local_tag);
                p
            };
            let full_elem_path = if stack.is_empty() {
                full_tag.clone()
            } else {
                let mut p = String::new();
                for (seg, _, _) in &stack {
                    p.push_str(seg);
                    p.push('.');
                }
                p.push_str(&full_tag);
                p
            };
            let elem_masked = !is_close
                && (parent_masked
                    || arg_matches_sanitise(&local_tag, args)
                    || arg_matches_sanitise(&elem_path, args)
                    || (full_elem_path != elem_path
                        && arg_matches_sanitise(&full_elem_path, args)));

            while tag_end < out.len() && out[tag_end] != b'>' {
                if !is_close && !out[tag_end].is_ascii_whitespace() && out[tag_end] != b'/' {
                    let attr_start = tag_end;
                    while tag_end < out.len()
                        && !matches!(
                            out[tag_end],
                            b'=' | b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'
                        )
                    {
                        tag_end += 1;
                    }
                    let attr_name = fold_key(&String::from_utf8_lossy(&out[attr_start..tag_end]));
                    let attr_local = attr_name
                        .rsplit_once(':')
                        .map_or(attr_name.as_str(), |(_, local)| local);
                    while tag_end < out.len() && out[tag_end].is_ascii_whitespace() {
                        tag_end += 1;
                    }
                    if out.get(tag_end) == Some(&b'=') {
                        tag_end += 1;
                        while tag_end < out.len() && out[tag_end].is_ascii_whitespace() {
                            tag_end += 1;
                        }
                        if let Some(&q) = out.get(tag_end).filter(|&&c| c == b'"' || c == b'\'') {
                            let val_start = tag_end + 1;
                            let val_end = memchr::memchr(q, &out[val_start..])
                                .map_or(out.len(), |rel| val_start + rel);
                            let attr_path = format!("{elem_path}.{attr_local}");
                            let elem_at_attr = format!("{elem_path}.@{attr_local}");
                            let full_at_attr = format!("{full_elem_path}.@{attr_name}");
                            let at_attr = format!("@{attr_local}");
                            if elem_masked
                                || arg_matches_sanitise(attr_local, args)
                                || arg_matches_sanitise(&attr_path, args)
                                || arg_matches_sanitise(&elem_at_attr, args)
                                || arg_matches_sanitise(&full_at_attr, args)
                                || arg_matches_sanitise(&at_attr, args)
                            {
                                for b in &mut out[val_start..val_end] {
                                    *b = b'*';
                                }
                            }
                            tag_end = (val_end + 1).min(out.len());
                            continue;
                        }
                    }
                    continue;
                }
                if out[tag_end] == b'/' && out.get(tag_end + 1) == Some(&b'>') {
                    self_closing = true;
                }
                tag_end += 1;
            }
            if is_close {
                if let Some(pos) = stack.iter().rposition(|(_, name, _)| *name == local_tag) {
                    stack.truncate(pos);
                }
            } else if !self_closing && !local_tag.is_empty() {
                stack.push((full_tag, local_tag, elem_masked));
            }
            i = (tag_end + 1).min(out.len());
        } else {
            let text_start = i;
            let text_end = memchr::memchr(b'<', &out[i..]).map_or(out.len(), |rel| i + rel);
            if stack.last().is_some_and(|(_, _, masked)| *masked) {
                for b in &mut out[text_start..text_end] {
                    if !b.is_ascii_whitespace() {
                        *b = b'*';
                    }
                }
            }
            i = text_end;
        }
    }
    out
}

/// Mask values for targeted keys (`<leaf>`, `<path>`, `json.<path>`, or
/// `SecJsonArgNames V2` array/object names, case-insensitive, with `\uXXXX`
/// and JSON escape decoding) across JSON objects and arrays, stripping any
/// leading UTF-8 BOM and falling back to an iterative path-aware scanner if
/// deep nesting (>128), NDJSON, or earlier syntax errors stop the structured
/// walker.
fn mask_json_args(raw: &[u8], args: &HashSet<String>) -> Vec<u8> {
    let mut out = raw.to_vec();
    let start = if out.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut path = String::from("json");
    let mut v2 = crate::variables::V2Names::default();
    let structured_ok = match mask_json_value(&mut out, start, &mut path, &mut v2, args, false, 0) {
        Some(end) => skip_json_ws(&out, end) == out.len(),
        None => false,
    };
    if !structured_ok {
        mask_json_flat_fallback(&mut out, start, args);
    }
    out
}

enum JsonFlatFrame {
    Object(Option<String>),
    Array { key: Option<String>, index: usize },
}

fn build_flat_json_path(frames: &[JsonFlatFrame], leaf: Option<&str>) -> String {
    use std::fmt::Write;
    let mut path = String::new();
    for frame in frames {
        match frame {
            JsonFlatFrame::Object(Some(k)) => {
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(k);
            }
            JsonFlatFrame::Object(None) => {}
            JsonFlatFrame::Array { key, index } => {
                if let Some(k) = key {
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(k);
                }
                if !path.is_empty() {
                    path.push('.');
                }
                let _ = write!(path, "{index}");
            }
        }
    }
    if let Some(leaf) = leaf {
        if !path.is_empty() {
            path.push('.');
        }
        path.push_str(leaf);
    }
    path
}

/// Iterative path-aware fallback JSON redactor used when nesting depth (>128),
/// trailing garbage/NDJSON, or earlier malformed syntax prevents full recursive
/// JSON parsing from reaching later `"key": value` pairs or indexed array
/// elements (`json.passwords.0`, `json.users.0.token`, `array.array`).
fn mask_json_flat_fallback(out: &mut [u8], mut i: usize, args: &HashSet<String>) {
    let mut frames: Vec<JsonFlatFrame> = Vec::new();
    let mut v2 = crate::variables::V2Names::default();
    let mut v2_pushed: Vec<bool> = Vec::new();
    let mut pending_key: Option<String> = None;
    while i < out.len() {
        let in_array = matches!(frames.last(), Some(JsonFlatFrame::Array { .. }));
        match out[i] {
            b'{' => {
                if in_array {
                    let elem_path = build_flat_json_path(&frames, None);
                    let v2_path = v2.name();
                    if arg_matches_sanitise(&elem_path, args)
                        || arg_matches_sanitise(&v2_path, args)
                    {
                        i = mask_json_value_flat(out, i);
                        pending_key = None;
                        continue;
                    }
                }
                let pushed = v2.start_map();
                v2_pushed.push(pushed);
                frames.push(JsonFlatFrame::Object(pending_key.take()));
                i += 1;
            }
            b'[' => {
                if in_array {
                    let elem_path = build_flat_json_path(&frames, None);
                    let v2_path = v2.name();
                    if arg_matches_sanitise(&elem_path, args)
                        || arg_matches_sanitise(&v2_path, args)
                    {
                        i = mask_json_value_flat(out, i);
                        pending_key = None;
                        continue;
                    }
                }
                let arr_key = pending_key.take();
                v2.start_array();
                let v2_arr_path = v2.name();
                let v1_match = if let Some(ref k) = arr_key {
                    let v1_arr_leaf = format!("{k}.{k}");
                    let v1_arr_path = build_flat_json_path(&frames, Some(&v1_arr_leaf));
                    let v1_key_path = build_flat_json_path(&frames, Some(k));
                    arg_matches_sanitise(&v1_arr_leaf, args)
                        || arg_matches_sanitise(&v1_arr_path, args)
                        || arg_matches_sanitise(&v1_key_path, args)
                } else {
                    false
                };
                if arg_matches_sanitise(&v2_arr_path, args) || v1_match {
                    v2.end();
                    if frames.is_empty() {
                        v2.current = None;
                    }
                    i = mask_json_value_flat(out, i);
                    continue;
                }
                v2_pushed.push(true);
                frames.push(JsonFlatFrame::Array {
                    key: arr_key,
                    index: 0,
                });
                i += 1;
            }
            b'}' | b']' => {
                frames.pop();
                if v2_pushed.pop() == Some(true) {
                    v2.end();
                }
                if frames.is_empty() {
                    v2.current = None;
                }
                pending_key = None;
                i += 1;
            }
            b',' => {
                pending_key = None;
                if let Some(JsonFlatFrame::Array { index, .. }) = frames.last_mut() {
                    *index += 1;
                }
                i += 1;
            }
            b'"' => {
                let Some(key_end) = find_json_string_end(out, i + 1) else {
                    if in_array {
                        let elem_path = build_flat_json_path(&frames, None);
                        let v2_path = v2.name();
                        if arg_matches_sanitise(&elem_path, args)
                            || arg_matches_sanitise(&v2_path, args)
                        {
                            for slot in &mut out[i + 1..] {
                                *slot = b'*';
                            }
                        }
                    }
                    break;
                };
                let after_key = skip_json_ws(out, key_end + 1);
                if out.get(after_key) == Some(&b':') {
                    let key_raw = unescape_json_string(&out[i + 1..key_end]);
                    v2.current = Some(key_raw.clone());
                    let v2_path = v2.name();
                    let full_path = build_flat_json_path(&frames, Some(&key_raw));
                    let val_start = skip_json_ws(out, after_key + 1);
                    if (arg_matches_sanitise(&key_raw, args)
                        || arg_matches_sanitise(&full_path, args)
                        || arg_matches_sanitise(&v2_path, args))
                        && val_start < out.len()
                    {
                        i = mask_json_value_flat(out, val_start);
                        pending_key = None;
                        continue;
                    }
                    pending_key = Some(key_raw);
                    i = val_start;
                    continue;
                }
                if in_array {
                    let elem_path = build_flat_json_path(&frames, None);
                    let v2_path = v2.name();
                    if arg_matches_sanitise(&elem_path, args)
                        || arg_matches_sanitise(&v2_path, args)
                    {
                        for slot in &mut out[i + 1..key_end] {
                            *slot = b'*';
                        }
                    }
                }
                pending_key = None;
                i = key_end + 1;
            }
            b' ' | b'\t' | b'\r' | b'\n' | b':' => {
                i += 1;
            }
            _ => {
                if in_array {
                    let elem_path = build_flat_json_path(&frames, None);
                    let v2_path = v2.name();
                    if arg_matches_sanitise(&elem_path, args)
                        || arg_matches_sanitise(&v2_path, args)
                    {
                        i = mask_json_value_flat(out, i);
                        pending_key = None;
                        continue;
                    }
                }
                let start = i;
                while i < out.len()
                    && !matches!(
                        out[i],
                        b',' | b'}'
                            | b']'
                            | b'{'
                            | b'['
                            | b'"'
                            | b':'
                            | b' '
                            | b'\t'
                            | b'\r'
                            | b'\n'
                    )
                {
                    i += 1;
                }
                if i == start {
                    i += 1;
                }
            }
        }
    }
}

/// Mask a single JSON value (string, primitive, or balanced `{...}`/`[...]`)
/// iteratively with O(1) stack depth.
fn mask_json_value_flat(out: &mut [u8], start: usize) -> usize {
    match out.get(start).copied() {
        Some(b'"') => match find_json_string_end(out, start + 1) {
            Some(end) => {
                for slot in &mut out[start + 1..end] {
                    *slot = b'*';
                }
                end + 1
            }
            None => {
                for slot in &mut out[start + 1..] {
                    *slot = b'*';
                }
                out.len()
            }
        },
        Some(b'{' | b'[') => {
            let mut depth = 0usize;
            let mut i = start;
            while i < out.len() {
                match out[i] {
                    b'"' => match find_json_string_end(out, i + 1) {
                        Some(end) => {
                            let after = skip_json_ws(out, end + 1);
                            let is_obj_key = out.get(after) == Some(&b':');
                            if !is_obj_key {
                                for slot in &mut out[i + 1..end] {
                                    *slot = b'*';
                                }
                            }
                            i = end + 1;
                        }
                        None => {
                            for slot in &mut out[i + 1..] {
                                *slot = b'*';
                            }
                            return out.len();
                        }
                    },
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        i += 1;
                        if depth == 0 {
                            return i;
                        }
                    }
                    b',' | b':' | b' ' | b'\t' | b'\r' | b'\n' => i += 1,
                    _ => {
                        let mut end = i;
                        while end < out.len()
                            && !matches!(
                                out[end],
                                b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                            )
                        {
                            end += 1;
                        }
                        for slot in &mut out[i..end] {
                            *slot = b'*';
                        }
                        i = end;
                    }
                }
            }
            i
        }
        Some(_) => {
            let mut end = start;
            while end < out.len()
                && !matches!(out[end], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                end += 1;
            }
            for slot in &mut out[start..end] {
                *slot = b'*';
            }
            end
        }
        None => start,
    }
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
    v2: &mut crate::variables::V2Names,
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
            let pushed = v2.start_map();
            let res = loop {
                cur = skip_json_ws(out, cur);
                if out.get(cur) != Some(&b'"') {
                    break None;
                }
                let Some(key_end) = find_json_string_end(out, cur + 1) else {
                    break None;
                };
                let leaf_folded = fold_key(&unescape_json_string(&out[cur + 1..key_end]));
                let saved_len = path.len();
                path.push('.');
                path.push_str(&leaf_folded);
                let leaf_matched = arg_matches_sanitise(&leaf_folded, args);
                v2.current = Some(leaf_folded);
                let v2_name = v2.name();
                let matched = mask_all
                    || leaf_matched
                    || arg_matches_sanitise(path.as_str(), args)
                    || arg_matches_sanitise(&v2_name, args);

                cur = skip_json_ws(out, key_end + 1);
                if out.get(cur) != Some(&b':') {
                    path.truncate(saved_len);
                    break None;
                }
                let next = mask_json_value(out, cur + 1, path, v2, args, matched, depth + 1);
                path.truncate(saved_len);
                let Some(next_pos) = next else {
                    break None;
                };
                cur = skip_json_ws(out, next_pos);
                match out.get(cur) {
                    Some(&b',') => cur += 1,
                    Some(&b'}') => break Some(cur + 1),
                    _ => break None,
                }
            };
            if pushed {
                v2.end();
            }
            res
        }
        b'[' => {
            let mut cur = skip_json_ws(out, i + 1);
            if out.get(cur) == Some(&b']') {
                return Some(cur + 1);
            }
            v2.start_array();
            let mut idx = 0usize;
            let res = loop {
                cur = skip_json_ws(out, cur);
                let saved_len = path.len();
                {
                    use std::fmt::Write;
                    let _ = write!(path, ".{idx}");
                }
                let v2_name = v2.name();
                let matched = mask_all
                    || arg_matches_sanitise(path.as_str(), args)
                    || arg_matches_sanitise(&v2_name, args);
                let next = mask_json_value(out, cur, path, v2, args, matched, depth + 1);
                path.truncate(saved_len);
                let Some(next_pos) = next else {
                    break None;
                };
                cur = skip_json_ws(out, next_pos);
                idx += 1;
                match out.get(cur) {
                    Some(&b',') => cur += 1,
                    Some(&b']') => break Some(cur + 1),
                    _ => break None,
                }
            };
            v2.end();
            res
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
    /// Collect raw pre-transformation values for a matched variable name so
    /// `sanitiseMatched` and `sanitiseMatchedBytes` still redact the original
    /// wire value when structural transforms (`t:removeWhitespace`,
    /// `t:base64Decode`, `t:htmlEntityDecode`, `t:urlDecode`, etc.) ran.
    fn raw_values_for_var(&self, var_name: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let (prefix, key) = match var_name.split_once(':') {
            Some((p, k)) => (p.to_ascii_uppercase(), Some(k)),
            None => (var_name.to_ascii_uppercase(), None),
        };
        match (prefix.as_str(), key) {
            ("REQUEST_HEADERS", Some(k)) => {
                for v in self.request.headers.values(&k.to_ascii_lowercase()) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        out.push(raw);
                    }
                }
            }
            ("RESPONSE_HEADERS", Some(k)) => {
                for v in self.response.headers.values(&k.to_ascii_lowercase()) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        out.push(raw);
                    }
                }
            }
            ("ARGS", Some(k)) => {
                for (ak, av) in self
                    .request
                    .args_get
                    .iter()
                    .chain(self.request.args_post.iter())
                    .chain(self.request.args_path.iter())
                {
                    if same_key_or_php(ak, k) {
                        let raw = bytes(av).into_owned();
                        if !raw.is_empty() {
                            out.push(raw);
                        }
                    }
                }
            }
            ("ARGS_GET", Some(k)) => {
                for (ak, av) in self.request.args_get.iter() {
                    if same_key_or_php(ak, k) {
                        let raw = bytes(av).into_owned();
                        if !raw.is_empty() {
                            out.push(raw);
                        }
                    }
                }
            }
            ("ARGS_POST", Some(k)) => {
                for (ak, av) in self.request.args_post.iter() {
                    if same_key_or_php(ak, k) {
                        let raw = bytes(av).into_owned();
                        if !raw.is_empty() {
                            out.push(raw);
                        }
                    }
                }
            }
            ("ARGS_PATH", Some(k)) => {
                for (ak, av) in self.request.args_path.iter() {
                    if same_key_or_php(ak, k) {
                        let raw = bytes(av).into_owned();
                        if !raw.is_empty() {
                            out.push(raw);
                        }
                    }
                }
            }
            ("XML" | "REQUEST_XML", Some(k)) => {
                let target = xml_xpath_to_arg_key(k);
                for (xk, xv) in self.request.xml.iter() {
                    if crate::variables::same_key(xk, &target) {
                        let raw = bytes(xv).into_owned();
                        if !raw.is_empty() {
                            out.push(raw);
                        }
                    }
                }
            }
            ("RESPONSE_ARGS", Some(k)) => {
                if let Some(proc) = self.response.processor.as_deref() {
                    for (ak, av) in proc.args.iter() {
                        if same_key_or_php(ak, k) {
                            let raw = bytes(av).into_owned();
                            if !raw.is_empty() {
                                out.push(raw);
                            }
                        }
                    }
                }
            }
            ("RESPONSE_XML", Some(k)) => {
                if let Some(proc) = self.response.processor.as_deref() {
                    let target = xml_xpath_to_arg_key(k);
                    for (xk, xv) in proc.xml.iter() {
                        if crate::variables::same_key(xk, &target) {
                            let raw = bytes(xv).into_owned();
                            if !raw.is_empty() {
                                out.push(raw);
                            }
                        }
                    }
                }
            }
            ("REQUEST_COOKIES", Some(k)) => {
                for (ck, cv) in self.request.cookies.iter() {
                    if same_key_or_php(ck, k) {
                        let raw = bytes(cv).into_owned();
                        if !raw.is_empty() {
                            out.push(raw);
                        }
                    }
                }
            }
            ("REQUEST_URI" | "REQUEST_URI_RAW", None) => {
                let raw = bytes(&self.request.uri_raw).into_owned();
                if !raw.is_empty() {
                    out.push(raw);
                }
            }
            ("QUERY_STRING", None) => {
                let raw = bytes(&self.request.query_string).into_owned();
                if !raw.is_empty() {
                    out.push(raw);
                }
            }
            ("REQUEST_BODY", None) if !self.request.body.is_empty() => {
                out.push(self.request.body.clone());
            }
            ("RESPONSE_BODY", None) if !self.response.body.is_empty() => {
                out.push(self.response.body.clone());
            }
            _ => {}
        }
        out
    }

    /// Record `sanitise*` actions from a rule that just matched.
    pub(super) fn record_sanitise(&mut self, ops: &[SanitiseOp]) {
        let mut raw_matched: Vec<(Vec<u8>, usize, usize)> = Vec::new();
        for op in ops {
            match op {
                SanitiseOp::Matched => {
                    for (var_name, value) in &self.matched_vars {
                        let post = bytes(value).into_owned();
                        if !post.is_empty() {
                            raw_matched.push((post, 0, 0));
                        }
                        for raw in self.raw_values_for_var(var_name) {
                            raw_matched.push((raw, 0, 0));
                        }
                    }
                }
                SanitiseOp::MatchedBytes(first, last) => {
                    for (var_name, value) in &self.matched_vars {
                        let post = bytes(value).into_owned();
                        if !post.is_empty() {
                            raw_matched.push((post, *first, *last));
                        }
                        for raw in self.raw_values_for_var(var_name) {
                            raw_matched.push((raw, *first, *last));
                        }
                    }
                }
                _ => {}
            }
        }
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
                    sanitise.args.insert(fold_key(name));
                }
                SanitiseOp::Matched => {
                    for (var_name, _) in &self.matched_vars {
                        if let Some(hdr) = var_name.strip_prefix("REQUEST_HEADERS:") {
                            sanitise.request_headers.insert(hdr.to_ascii_lowercase());
                        } else if let Some(hdr) = var_name.strip_prefix("RESPONSE_HEADERS:") {
                            sanitise.response_headers.insert(hdr.to_ascii_lowercase());
                        } else if let Some(arg) = var_name
                            .strip_prefix("ARGS:")
                            .or_else(|| var_name.strip_prefix("ARGS_GET:"))
                            .or_else(|| var_name.strip_prefix("ARGS_POST:"))
                            .or_else(|| var_name.strip_prefix("ARGS_PATH:"))
                        {
                            sanitise.args.insert(fold_key(arg));
                        } else if let Some(xpath) = var_name
                            .strip_prefix("XML:")
                            .or_else(|| var_name.strip_prefix("REQUEST_XML:"))
                        {
                            sanitise.args.insert(fold_key(&xml_xpath_to_arg_key(xpath)));
                        } else if let Some(rarg) = var_name.strip_prefix("RESPONSE_ARGS:") {
                            sanitise.response_args.insert(fold_key(rarg));
                        } else if let Some(rxpath) = var_name.strip_prefix("RESPONSE_XML:") {
                            sanitise
                                .response_args
                                .insert(fold_key(&xml_xpath_to_arg_key(rxpath)));
                        } else if let Some(cookie) = var_name.strip_prefix("REQUEST_COOKIES:") {
                            sanitise.cookies.insert(fold_key(cookie));
                        }
                    }
                }
                SanitiseOp::MatchedBytes(_, _) => {}
            }
        }
        for entry in raw_matched {
            if !sanitise.matched_values.contains(&entry) {
                sanitise.matched_values.push(entry);
            }
        }
    }

    fn audit_arg_separator(&self) -> u8 {
        self.request.limits.argument_separator.unwrap_or(b'&')
    }

    fn audit_content_types(&self) -> &[String] {
        self.request.headers.values("content-type")
    }

    fn audit_uri(&self) -> Vec<u8> {
        let raw = bytes(&self.request.uri_raw);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let mut out = s.mask_uri(&raw, self.audit_arg_separator());
        if !s.args.is_empty() {
            for (k, v) in self.request.args_path.iter() {
                if arg_matches_sanitise(k, &s.args) {
                    let val = bytes(v);
                    if !val.is_empty() {
                        mask_needle_in_bytes(&mut out, &val, 0, 0);
                    }
                }
            }
        }
        out
    }

    fn audit_path(&self) -> Vec<u8> {
        let raw = bytes(&self.request.path);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let mut out = s.mask_matched_slices(&raw);
        if !s.args.is_empty() {
            for (k, v) in self.request.args_path.iter() {
                if arg_matches_sanitise(k, &s.args) {
                    let val = bytes(v);
                    if !val.is_empty() {
                        mask_needle_in_bytes(&mut out, &val, 0, 0);
                    }
                }
            }
        }
        out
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
                &self.request.body_processor,
                self.audit_content_types(),
                &self.request.multipart_value_spans,
                self.audit_arg_separator(),
            ),
            None => self.request.body.clone(),
        }
    }

    fn audit_response_processor(&self) -> &str {
        self.response
            .processor
            .as_deref()
            .map_or("", |p| p.name.as_str())
    }

    fn audit_response_content_types(&self) -> &[String] {
        self.response.headers.values("content-type")
    }

    fn audit_response_body(&self) -> Vec<u8> {
        match &self.sanitise {
            Some(s) => s.mask_response_body(
                &self.response.body,
                self.audit_response_processor(),
                self.audit_response_content_types(),
            ),
            None => self.response.body.clone(),
        }
    }

    /// Collect concrete secret values of any header, argument, XML node, or
    /// cookie targeted by `sanitise*` actions on this transaction, longest
    /// first, so rule messages (`msg`, `logdata`, `match`) never leak them
    /// unmasked.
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
                .chain(self.request.args_path.iter())
                .chain(self.request.xml.iter())
            {
                if arg_matches_sanitise(k, &s.args) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        secrets.push(raw);
                    }
                }
            }
        }
        if !s.response_args.is_empty() {
            if let Some(proc) = self.response.processor.as_deref() {
                for (k, v) in proc.args.iter().chain(proc.xml.iter()) {
                    if arg_matches_sanitise(k, &s.response_args) {
                        let raw = bytes(v).into_owned();
                        if !raw.is_empty() {
                            secrets.push(raw);
                        }
                    }
                }
            }
        }
        if !s.cookies.is_empty() {
            for (k, v) in self.request.cookies.iter() {
                if cookie_matches_sanitise(k, &s.cookies) {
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
                &self.request.body_processor,
                self.audit_content_types(),
                &self.request.multipart_value_spans,
                self.audit_arg_separator(),
                self.audit_response_processor(),
                self.audit_response_content_types(),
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
