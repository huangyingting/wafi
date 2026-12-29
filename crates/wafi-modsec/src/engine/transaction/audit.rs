//! The audit log record of a transaction, as v3 writes it
//! (`Transaction::toOldAuditLogFormat`, `toJSON` and
//! `toOldAuditLogFormatIndex` in `src/transaction.cc`, `RuleMessage::log`
//! in `src/rule_message.cc`), handed to the rule set's
//! [`AuditLog`](crate::engine::audit::AuditLog) (#105).

use std::collections::{HashMap, HashSet};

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
        OperatorName::DetectSqli2 => "DetectSQLi2".into(),
        OperatorName::DetectXss2 => "DetectXSS2".into(),
        OperatorName::DetectLookup => "DetectLookup".into(),
        OperatorName::DetectPath => "DetectPath".into(),
        OperatorName::DetectRce => "DetectRCE".into(),
        OperatorName::DetectSsti => "DetectSSTI".into(),
        OperatorName::DetectNosql => "DetectNoSQL".into(),
        OperatorName::DetectSsrf => "DetectSSRF".into(),
        OperatorName::DetectXxe => "DetectXXE".into(),
        OperatorName::DetectDeser => "DetectDeser".into(),
        OperatorName::DetectLdap => "DetectLDAP".into(),
        OperatorName::DetectXpath => "DetectXPath".into(),
        OperatorName::DetectCode => "DetectCode".into(),
        OperatorName::DetectSemantic => "DetectSemantic".into(),
        OperatorName::DetectResponseLeak => "DetectResponseLeak".into(),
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
    fn mask_header_value_in_place(
        &self,
        request: bool,
        name: &str,
        raw: &[u8],
    ) -> (Vec<u8>, Vec<usize>) {
        let lower = name.to_ascii_lowercase();
        let targeted = if request {
            self.request_headers.contains(&lower)
        } else {
            self.response_headers.contains(&lower)
        };
        if targeted {
            return (vec![b'*'; raw.len().max(1)], Vec::new());
        }
        let mut out = raw.to_vec();
        let empty_positions = if request && lower == "cookie" && !self.cookies.is_empty() {
            mask_cookie_header_in_place(raw, &mut out, &self.cookies)
        } else {
            Vec::new()
        };
        self.mask_matched_slices_in_place(raw, &mut out);
        (out, empty_positions)
    }

    fn mask_header_value(&self, request: bool, name: &str, raw: &[u8]) -> Vec<u8> {
        let (out, empty_positions) = self.mask_header_value_in_place(request, name, raw);
        insert_empty_placeholders(out, &empty_positions)
    }

    fn mask_uri_in_place(&self, raw: &[u8], out: &mut [u8], separator: u8) -> Vec<usize> {
        let mut empty_positions = Vec::new();
        if !self.args.is_empty() {
            if let Some(q) = raw.iter().position(|&b| b == b'?') {
                let matcher = SanitiseArgMatcher::new(&self.args);
                // `parse_query_string` parses past `#`, so redact the entire tail.
                mask_urlencoded_args_in_place_at(
                    raw,
                    out,
                    q + 1,
                    &matcher,
                    separator,
                    &mut empty_positions,
                );
            }
        }
        self.mask_matched_slices_in_place(raw, out);
        empty_positions
    }

    fn mask_request_body_in_place(
        &self,
        raw: &[u8],
        body_processor: &str,
        content_types: &[String],
        multipart_spans: &[(String, std::ops::Range<usize>)],
        separator: u8,
    ) -> (Vec<u8>, Vec<usize>) {
        let mut masked = raw.to_vec();
        let mut empty_positions = Vec::new();
        if !self.args.is_empty() {
            let matcher = SanitiseArgMatcher::new(&self.args);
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

            let run_mp = body_processor.eq_ignore_ascii_case("MULTIPART") || !mp_cts.is_empty();
            let run_xml = body_processor.eq_ignore_ascii_case("XML") || has_xml;
            let run_json = body_processor.eq_ignore_ascii_case("JSON") || has_json;
            let run_form = body_processor.eq_ignore_ascii_case("URLENCODED") || has_form;

            // Keep `masked.len() == raw.len()` across every redactor and
            // `matched_values` pass; only insert `*` placeholders for empty
            // targeted URL-encoded values after all raw-aligned passes finish.
            if run_mp {
                if body_processor.eq_ignore_ascii_case("MULTIPART") && !multipart_spans.is_empty() {
                    mask_multipart_spans_in_place(&mut masked, multipart_spans, &matcher);
                }
                mask_multipart_bodies_into(raw, &mut masked, &mp_cts, &matcher);
            }
            if run_xml {
                let pass = mask_xml_args(raw, content_types, &matcher);
                merge_redaction_pass(&mut masked, raw, &pass);
            }
            if run_json {
                let pass = mask_json_args(raw, &matcher);
                merge_redaction_pass(&mut masked, raw, &pass);
            }
            if run_form {
                mask_urlencoded_args_in_place_at(
                    raw,
                    &mut masked,
                    0,
                    &matcher,
                    separator,
                    &mut empty_positions,
                );
            }
            if !run_mp && !run_xml && !run_json && !run_form {
                // Unrecognized or absent Content-Type: `transaction.rs`
                // parses the body with `parse_form_body_with_limit(false)`
                // into `ARGS_POST`, so run both JSON (when starting with
                // `{`/`[` after lenient trivia/BOM/comments) and URL-encoded
                // redaction independently over immutable `raw`.
                let start = skip_json_trivia_lenient(raw, 0);
                if matches!(raw.get(start), Some(b'{' | b'[')) {
                    let pass = mask_json_args(raw, &matcher);
                    merge_redaction_pass(&mut masked, raw, &pass);
                }
                mask_urlencoded_args_in_place_at(
                    raw,
                    &mut masked,
                    0,
                    &matcher,
                    separator,
                    &mut empty_positions,
                );
            }
        }
        self.mask_matched_slices_with_ct_in_place(raw, content_types, &mut masked);
        (masked, empty_positions)
    }

    fn mask_request_body(
        &self,
        raw: &[u8],
        body_processor: &str,
        content_types: &[String],
        multipart_spans: &[(String, std::ops::Range<usize>)],
        separator: u8,
    ) -> Vec<u8> {
        let (masked, empty_positions) = self.mask_request_body_in_place(
            raw,
            body_processor,
            content_types,
            multipart_spans,
            separator,
        );
        insert_empty_placeholders(masked, &empty_positions)
    }

    fn mask_response_body(
        &self,
        raw: &[u8],
        response_processor: &str,
        response_content_types: &[String],
    ) -> Vec<u8> {
        let mut masked = raw.to_vec();
        if !self.response_args.is_empty() {
            let matcher = SanitiseArgMatcher::new(&self.response_args);
            let start = skip_json_trivia_lenient(raw, 0);
            let looks_json = response_processor.eq_ignore_ascii_case("JSON")
                || has_content_type_matching(response_content_types, |p| {
                    super::is_json_content_type(&super::media_type_essence(p))
                })
                || matches!(raw.get(start), Some(b'{' | b'['));
            let looks_xml = response_processor.eq_ignore_ascii_case("XML")
                || has_content_type_matching(response_content_types, |p| {
                    super::is_xml_content_type(&super::media_type_essence(p))
                });
            if looks_json {
                let pass = mask_json_args(raw, &matcher);
                merge_redaction_pass(&mut masked, raw, &pass);
            }
            if looks_xml {
                let pass = mask_xml_args(raw, response_content_types, &matcher);
                merge_redaction_pass(&mut masked, raw, &pass);
            }
        }
        self.mask_matched_slices_with_ct_in_place(raw, response_content_types, &mut masked);
        masked
    }

    #[allow(clippy::too_many_arguments)]
    fn mask_variable_value_in_place(
        &self,
        var_name: &str,
        raw: &[u8],
        body_processor: &str,
        content_types: &[String],
        multipart_spans: &[(String, std::ops::Range<usize>)],
        separator: u8,
        response_processor: &str,
        response_content_types: &[String],
    ) -> (Vec<u8>, Vec<usize>) {
        let (prefix, key) = match var_name.split_once(':') {
            Some((p, k)) => (p.to_ascii_uppercase(), Some(k)),
            None => (var_name.to_ascii_uppercase(), None),
        };
        if let Some(k) = key {
            match prefix.as_str() {
                "REQUEST_HEADERS" => return self.mask_header_value_in_place(true, k, raw),
                "RESPONSE_HEADERS" => return self.mask_header_value_in_place(false, k, raw),
                "ARGS" | "ARGS_GET" | "ARGS_POST" | "ARGS_PATH"
                    if arg_matches_sanitise(k, &self.args) =>
                {
                    return (vec![b'*'; raw.len().max(1)], Vec::new());
                }
                "XML" | "REQUEST_XML"
                    if arg_matches_sanitise(&xml_xpath_to_arg_key(k), &self.args) =>
                {
                    return (vec![b'*'; raw.len().max(1)], Vec::new());
                }
                "RESPONSE_ARGS" if arg_matches_sanitise(k, &self.response_args) => {
                    return (vec![b'*'; raw.len().max(1)], Vec::new());
                }
                "RESPONSE_XML"
                    if arg_matches_sanitise(&xml_xpath_to_arg_key(k), &self.response_args) =>
                {
                    return (vec![b'*'; raw.len().max(1)], Vec::new());
                }
                "REQUEST_COOKIES" if cookie_matches_sanitise(k, &self.cookies) => {
                    return (vec![b'*'; raw.len().max(1)], Vec::new());
                }
                _ => {}
            }
        } else {
            match prefix.as_str() {
                "REQUEST_URI" | "REQUEST_URI_RAW" => {
                    let mut out = raw.to_vec();
                    let empty_positions = self.mask_uri_in_place(raw, &mut out, separator);
                    return (out, empty_positions);
                }
                "QUERY_STRING" => {
                    let mut out = raw.to_vec();
                    let mut empty_positions = Vec::new();
                    if !self.args.is_empty() {
                        let matcher = SanitiseArgMatcher::new(&self.args);
                        mask_urlencoded_args_in_place_at(
                            raw,
                            &mut out,
                            0,
                            &matcher,
                            separator,
                            &mut empty_positions,
                        );
                    }
                    self.mask_matched_slices_in_place(raw, &mut out);
                    return (out, empty_positions);
                }
                "REQUEST_BODY" => {
                    return self.mask_request_body_in_place(
                        raw,
                        body_processor,
                        content_types,
                        multipart_spans,
                        separator,
                    );
                }
                "RESPONSE_BODY" => {
                    return (
                        self.mask_response_body(raw, response_processor, response_content_types),
                        Vec::new(),
                    );
                }
                _ => {}
            }
        }
        (self.mask_matched_slices(raw), Vec::new())
    }

    fn mask_matched_slices(&self, raw: &[u8]) -> Vec<u8> {
        if self.matched_values.is_empty() || raw.is_empty() {
            return raw.to_vec();
        }
        let mut out = raw.to_vec();
        for (needle, keep_head, keep_tail) in &self.matched_values {
            mask_needle_in_bytes(raw, &mut out, needle, *keep_head, *keep_tail);
        }
        out
    }

    fn mask_matched_slices_in_place(&self, raw: &[u8], out: &mut [u8]) {
        self.mask_matched_slices_with_ct_in_place(raw, &[], out);
    }

    fn mask_matched_slices_with_ct_in_place(
        &self,
        raw: &[u8],
        content_types: &[String],
        out: &mut [u8],
    ) {
        if self.matched_values.is_empty() || raw.is_empty() || raw.len() != out.len() {
            return;
        }
        for (needle, keep_head, keep_tail) in &self.matched_values {
            mask_needle_in_bytes(raw, out, needle, *keep_head, *keep_tail);
        }
        if let Some((decoded, spans)) =
            crate::variables::decode_xml_wide_with_spans(raw, content_types)
        {
            let mut wide_masked = decoded.clone();
            for (needle, keep_head, keep_tail) in &self.matched_values {
                mask_needle_in_bytes(&decoded, &mut wide_masked, needle, *keep_head, *keep_tail);
            }
            let out_len = out.len();
            for (idx, (&orig, &m)) in decoded.iter().zip(wide_masked.iter()).enumerate() {
                if m != orig {
                    if let Some(&(rs, re)) = spans.get(idx) {
                        for b in &mut out[rs..re.min(out_len)] {
                            *b = b'*';
                        }
                    }
                }
            }
        }
    }
}

/// Insert `*` placeholders for targeted empty parameter/cookie values (`k=` ->
/// `k=*`) as the final step after all `raw`-aligned redaction passes have run.
fn insert_empty_placeholders(out: Vec<u8>, empty_positions: &[usize]) -> Vec<u8> {
    if empty_positions.is_empty() {
        return out;
    }
    let mut expanded = Vec::with_capacity(out.len() + empty_positions.len());
    let mut prev = 0usize;
    for &pos in empty_positions {
        let clamped = pos.min(out.len());
        if clamped < prev {
            continue;
        }
        if clamped == prev && prev > 0 && expanded.last() == Some(&b'*') {
            continue;
        }
        expanded.extend_from_slice(&out[prev..clamped]);
        // Only insert `*` when the preceding `=` wasn't already overwritten by
        // an overlapping full-value / matched-slice redaction.
        if clamped == 0 || out[clamped - 1] == b'=' {
            expanded.push(b'*');
        }
        prev = clamped;
    }
    expanded.extend_from_slice(&out[prev..]);
    expanded
}

/// Union masked byte positions from a single redaction pass computed against
/// immutable `raw` into `out`.
fn merge_redaction_pass(out: &mut [u8], raw: &[u8], pass: &[u8]) {
    if pass.len() == raw.len() && out.len() == raw.len() {
        for (dst, (&orig, &masked)) in out.iter_mut().zip(raw.iter().zip(pass)) {
            if masked != orig {
                *dst = b'*';
            }
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum XmlWsMode {
    /// Preserve raw `\r`, `\n`, `\t` bytes (matching `xml.rs` `Event::Text`
    /// and `Event::CData`).
    Preserve,
    /// Normalize `\r\n` and `\r` to `\n` (XML 1.0 §2.11 EOL normalization).
    EolToLf,
    /// Normalize `\r\n`, `\r`, `\n`, and `\t` to ASCII space (XML 1.0 §3.3.3
    /// attribute-value normalization).
    AttrToSpace,
}

/// Mask all case-insensitive direct, URL-encoded (`%XX`/`+`), JSON-escaped
/// (`\uXXXX`, `\"`, `\\`, ...), and XML-encoded occurrences of `needle` inside
/// `raw`, writing `*` into the corresponding byte positions of `out` while
/// keeping `keep_head` leading and `keep_tail` trailing decoded units unmasked.
///
/// Every decoding pass reads immutable `raw` so earlier matches cannot destroy
/// percent/JSON/XML escape sequences needed by later passes or later needles.
fn mask_needle_in_bytes(
    raw: &[u8],
    out: &mut [u8],
    needle: &[u8],
    keep_head: usize,
    keep_tail: usize,
) {
    if needle.is_empty() || raw.is_empty() || raw.len() != out.len() {
        return;
    }
    let nlen = needle.len();
    let (head, tail) = if keep_head.saturating_add(keep_tail) >= nlen {
        (0, 0)
    } else {
        (keep_head, keep_tail)
    };
    // 1. Direct ASCII case-insensitive substring match on immutable `raw`.
    if nlen <= raw.len() {
        let mut i = 0;
        while i + nlen <= raw.len() {
            if raw[i..i + nlen].eq_ignore_ascii_case(needle) {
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
    let has_pct = raw.contains(&b'%');
    let has_plus = raw.contains(&b'+');
    if has_pct {
        let (decoded, spans) = decode_urlencoded_with_spans(raw, false);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if has_plus {
        let (decoded, spans) = decode_urlencoded_with_spans(raw, true);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    // 3. JSON-escaped (`\uXXXX` / `\"` / `\\` / ...) wire representation match.
    if raw.contains(&b'\\') {
        let (decoded, spans) = decode_json_escapes_with_spans(raw);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    // 4. XML entity/character-reference (`&#000052;`, `&#x34;`, `&amp;`, ...),
    //    CDATA/comment/PI-split, and EOL / XML 1.0 §3.3.3 attribute-whitespace
    //    normalized wire representation matches.
    let has_lt = raw.contains(&b'<');
    let has_cr = raw.contains(&b'\r');
    let has_xml_markup = raw.contains(&b'&')
        || (has_lt
            && (wafi_common::find::sub(raw, b"<![CDATA[").is_some()
                || wafi_common::find::sub(raw, b"<!--").is_some()
                || wafi_common::find::sub(raw, b"<?").is_some()));
    if has_xml_markup {
        let (decoded, spans) = decode_xml_with_spans(raw, XmlWsMode::Preserve);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if has_cr && (has_xml_markup || has_lt) {
        let (decoded, spans) = decode_xml_with_spans(raw, XmlWsMode::EolToLf);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if has_lt && raw.iter().any(|&b| matches!(b, b'\t' | b'\r' | b'\n')) {
        let (decoded, spans) = decode_xml_with_spans(raw, XmlWsMode::AttrToSpace);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
}

/// Whether `slice` starts with a standard XML markup declaration keyword
/// (`<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`).
fn starts_with_xml_decl_keyword(slice: &[u8]) -> bool {
    const KEYWORDS: &[&[u8]] = &[
        b"<!doctype",
        b"<!entity",
        b"<!element",
        b"<!attlist",
        b"<!notation",
    ];
    KEYWORDS.iter().any(|kw| {
        slice.len() >= kw.len()
            && slice[..kw.len()].eq_ignore_ascii_case(kw)
            && slice
                .get(kw.len())
                .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'[' | b'>'))
    })
}

/// Whether `slice` starts with `<!DOCTYPE` followed by whitespace, `[`, `>`, or
/// EOF (matching `xml.rs`).
fn starts_with_xml_doctype(slice: &[u8]) -> bool {
    const KW: &[u8] = b"<!doctype";
    slice.len() >= KW.len()
        && slice[..KW.len()].eq_ignore_ascii_case(KW)
        && slice
            .get(KW.len())
            .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'[' | b'>'))
}

/// Whether `slice` starts with a W3C XML 1.0 §2.8 DTD markup declaration
/// (`<!ELEMENT`, `<!ATTLIST`, `<!ENTITY`, `<!NOTATION`) followed by whitespace.
fn starts_with_xml_dtd_markup_decl(slice: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[b"<!element", b"<!attlist", b"<!entity", b"<!notation"];
    PREFIXES.iter().any(|p| {
        slice.len() > p.len()
            && slice[..p.len()].eq_ignore_ascii_case(p)
            && slice[p.len()].is_ascii_whitespace()
    })
}

/// Skip a valid W3C XML 1.0 §2.8 parameter entity reference (`%Name;`) at `i`.
fn skip_xml_pe_ref(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'%') {
        return None;
    }
    let mut j = i + 1;
    let &first = bytes.get(j)?;
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b':') || first >= 0x80) {
        return None;
    }
    j += 1;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric()
            || matches!(bytes[j], b'_' | b':' | b'-' | b'.')
            || bytes[j] >= 0x80)
    {
        j += 1;
    }
    (bytes.get(j) == Some(&b';')).then_some(j + 1)
}

/// Precomputed last positions of XML declaration closing delimiters so
/// unclosed comments, CDATA sections, or `>` bail out in `O(1)` without
/// ever capping valid declaration scans or triggering `O(N^2)` rescans.
struct XmlLastDelims {
    last_gt: Option<usize>,
    last_comment_end: Option<usize>,
    last_cdata_end: Option<usize>,
}

impl XmlLastDelims {
    fn scan(raw: &[u8]) -> Self {
        Self {
            last_gt: wafi_common::find::byte_rev(b'>', raw),
            last_comment_end: wafi_common::find::sub_rev(raw, b"-->"),
            last_cdata_end: wafi_common::find::sub_rev(raw, b"]]>"),
        }
    }
}

/// Exact memoization table for failed XML `<!DOCTYPE>` declaration scans at
/// `depth <= 3`, lazy sorted `>` jump table so nested comments/PIs never
/// rescan overlapping suffixes, and a bounded fallback budget for deeper
/// nested brackets (`depth >= 4`).
///
/// Every buffer is lazily allocated only when needed, so valid XML bodies
/// allocate zero bytes, while repeated malformed `<!DOCTYPE [`, `<!ELEMENT '`,
/// `<![CDATA[<!--]]>`, or `<!DOCTYPE [[[[` decoys can never starve a
/// subsequent real `<!DOCTYPE ...>` declaration and remain strictly
/// `O(N log N)` in worst-case total runtime.
struct XmlDeclMemo {
    dead: Vec<u32>,
    visited: Vec<(usize, u32)>,
    gt_ends: Option<Vec<usize>>,
    deep_budget: usize,
}

impl XmlDeclMemo {
    fn new(len: usize) -> Self {
        Self {
            dead: Vec::new(),
            visited: Vec::new(),
            gt_ends: None,
            deep_budget: len.saturating_mul(8).max(8192),
        }
    }

    #[inline]
    fn state_bit(depth: usize, mode: u8, quote: Option<u8>) -> Option<u32> {
        if depth > 3 {
            return None;
        }
        let q: u32 = match quote {
            None => 0,
            Some(b'"') => 1,
            Some(b'\'') => 2,
            _ => return None,
        };
        let idx = if depth == 0 {
            debug_assert!(mode <= 3);
            u32::from(mode) * 3 + q
        } else {
            debug_assert!(mode <= 1);
            12 + (((depth as u32) - 1) * 2 + u32::from(mode)) * 3 + q
        };
        Some(1u32 << idx)
    }

    #[inline]
    fn is_dead(&self, pos: usize, bit: u32) -> bool {
        self.dead.get(pos).is_some_and(|&m| m & bit != 0)
    }

    fn mark_visited_dead(&mut self, len: usize) {
        if self.visited.is_empty() {
            return;
        }
        if self.dead.is_empty() {
            self.dead.resize(len, 0);
        }
        for &(pos, bit) in &self.visited {
            self.dead[pos] |= bit;
        }
        self.visited.clear();
    }

    /// Find the first `>` at or after `from` using a lazily built sorted
    /// position table (`O(N)` once + `O(log N)` per lookup, zero rescans).
    fn next_gt(&mut self, raw: &[u8], from: usize) -> Option<usize> {
        let ends = self
            .gt_ends
            .get_or_insert_with(|| wafi_common::find::byte_iter(b'>', raw).collect());
        let idx = ends.partition_point(|&p| p < from);
        ends.get(idx).copied()
    }
}

/// Skip a quote- and bracket-aware XML `<!...>` declaration matching
/// `xml.rs::Reader::markup` and `request.rs::salvage_xml_tail`: bails out
/// immediately at `<` or invalid internal-subset tokens (per W3C XML 1.0 §2.8)
/// so embedded elements like `<!DOCTYPE r [<secret token="S">V</secret>]>` are
/// parsed with full attribute and element-stack masking instead of having
/// their opening tag skipped.
fn skip_xml_declaration_bounded(
    raw: &[u8],
    start: usize,
    in_prolog: bool,
    delims: &XmlLastDelims,
    memo: &mut XmlDeclMemo,
) -> Option<usize> {
    if delims.last_gt.is_none_or(|p| p < start + 2) {
        return None;
    }
    let is_doctype = in_prolog && starts_with_xml_doctype(&raw[start..]);
    if !is_doctype {
        // Non-DOCTYPE or out-of-prolog `<!...>` declarations match
        // `request.rs::salvage_xml_tail`: never track quotes or `[`, terminate
        // at the first `>`, or stop at non-comment/PI `<` so subsequent
        // elements are never swallowed.
        let mut k = start + 2;
        while k < raw.len() {
            if raw[k] == b'>' {
                return Some(k + 1);
            }
            if raw[k] == b'<' && !raw[k..].starts_with(b"<!--") && !raw[k..].starts_with(b"<?") {
                return Some(k);
            }
            k += 1;
        }
        return None;
    }
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut in_dtd_decl = false;
    // W3C XML 1.0 §2.8 ExternalID quote budget at `depth == 0`:
    // 0 = before ExternalID/intSubset, 1 = 1 quote left (`SYSTEM` or 2nd
    // `PUBLIC` literal), 2 = 2 quotes left (`PUBLIC`), 3 = done (no more
    // `SYSTEM`/`PUBLIC` or quoted literals allowed).
    let mut ext_mode: u8 = 0;
    let mut first_quoted_gt: Option<usize> = None;
    let mut k = start + 2;
    memo.visited.clear();
    while k < raw.len() {
        let mode = if depth == 0 {
            ext_mode
        } else {
            u8::from(in_dtd_decl)
        };
        if let Some(bit) = XmlDeclMemo::state_bit(depth, mode, quote) {
            if memo.is_dead(k, bit) {
                break;
            }
            memo.visited.push((k, bit));
        } else {
            if memo.deep_budget == 0 {
                break;
            }
            memo.deep_budget -= 1;
        }
        let b = raw[k];
        if depth > 0 {
            if !in_dtd_decl && quote.is_none() {
                if raw[k..].starts_with(b"<!--") {
                    if raw[k + 4..].starts_with(b">") {
                        memo.visited.clear();
                        return Some(k + 5);
                    }
                    if raw[k + 4..].starts_with(b"->") {
                        memo.visited.clear();
                        return Some(k + 6);
                    }
                    let Some(gt) = memo.next_gt(raw, k + 4) else {
                        break;
                    };
                    if gt >= k + 6 && &raw[gt - 2..=gt] == b"-->" {
                        k = gt + 1;
                        continue;
                    }
                    memo.visited.clear();
                    if let Some(rel) = wafi_common::find::byte(b'<', &raw[k + 4..gt]) {
                        return Some(k + 4 + rel);
                    }
                    return Some(gt + 1);
                }
                if raw[k..].starts_with(b"<?") {
                    let Some(gt) = memo.next_gt(raw, k + 2) else {
                        break;
                    };
                    if gt >= k + 3 && raw[gt - 1] == b'?' {
                        k = gt + 1;
                        continue;
                    }
                    memo.visited.clear();
                    if let Some(rel) = wafi_common::find::byte(b'<', &raw[k + 2..gt]) {
                        return Some(k + 2 + rel);
                    }
                    return Some(gt + 1);
                }
                if starts_with_xml_dtd_markup_decl(&raw[k..]) {
                    in_dtd_decl = true;
                    k += 2;
                    continue;
                }
                match b {
                    b' ' | b'\t' | b'\r' | b'\n' => {
                        k += 1;
                        continue;
                    }
                    b'[' => {
                        depth += 1;
                        k += 1;
                        continue;
                    }
                    b']' => {
                        depth -= 1;
                        k += 1;
                        continue;
                    }
                    b'%' => {
                        if let Some(next) = skip_xml_pe_ref(raw, k) {
                            k = next;
                            continue;
                        }
                        memo.visited.clear();
                        return Some(k);
                    }
                    b'>' => {
                        memo.visited.clear();
                        return Some(k + 1);
                    }
                    _ => {
                        // Bare `<secret ...>`, bare quotes, or stray text in
                        // `[...]` violate W3C XML 1.0 §2.8; stop right at `k`
                        // so elements/attributes/text are redacted in full.
                        memo.visited.clear();
                        return Some(k);
                    }
                }
            }
            if in_dtd_decl {
                if let Some(q) = quote {
                    if b == b'>' && first_quoted_gt.is_none() {
                        first_quoted_gt = Some(k);
                    }
                    if b == q {
                        quote = None;
                    }
                } else if b == b'>' {
                    in_dtd_decl = false;
                } else if b == b'<' {
                    memo.visited.clear();
                    return Some(first_quoted_gt.map_or(k, |gt| gt + 1));
                } else if b == b'"' {
                    quote = Some(b'"');
                } else if b == b'\'' {
                    quote = Some(b'\'');
                }
                k += 1;
                continue;
            }
        }
        // `depth == 0`
        if quote.is_none()
            && ext_mode == 0
            && k > start + 2
            && raw[k - 1].is_ascii_whitespace()
            && raw.get(k + 6).is_some_and(|c| c.is_ascii_whitespace())
        {
            if raw[k..].starts_with(b"SYSTEM") {
                ext_mode = 1;
                k += 6;
                continue;
            }
            if raw[k..].starts_with(b"PUBLIC") {
                ext_mode = 2;
                k += 6;
                continue;
            }
        }
        match (quote, b) {
            (Some(q), _) if b == q => {
                quote = None;
                ext_mode = if ext_mode == 2 { 1 } else { 3 };
            }
            (Some(_), b'>') => {
                if first_quoted_gt.is_none() {
                    first_quoted_gt = Some(k);
                }
            }
            (Some(_), _) => {}
            (None, b'<') => {
                memo.visited.clear();
                return Some(first_quoted_gt.map_or(k, |gt| gt + 1));
            }
            (None, b'"') if matches!(ext_mode, 1 | 2) => {
                quote = Some(b'"');
            }
            (None, b'\'') if matches!(ext_mode, 1 | 2) => {
                quote = Some(b'\'');
            }
            (None, b'[') => {
                ext_mode = 3;
                depth += 1;
            }
            (None, b'>') => {
                memo.visited.clear();
                return Some(k + 1);
            }
            _ => {}
        }
        k += 1;
    }
    if let Some(gt) = first_quoted_gt {
        memo.visited.clear();
        return Some(gt + 1);
    }
    memo.mark_visited_dead(raw.len());
    None
}

/// Decode XML predefined/numeric entities (including arbitrary leading-zero
/// padding such as `&#00000052;`) outside `<![CDATA[...]]>`, skip `<!DOCTYPE>`
/// declarations in a quote-aware manner, strip CDATA markers, XML comments
/// (`<!--...-->`), and processing instructions (`<?...?>`), and apply the
/// requested whitespace/EOL normalization mode while mapping each decoded byte
/// back to its raw wire span.
fn decode_xml_with_spans(raw: &[u8], ws_mode: XmlWsMode) -> (Vec<u8>, Vec<(usize, usize)>) {
    decode_xml_with_spans_inner(raw, ws_mode, true)
}

fn decode_xml_with_spans_inner(
    raw: &[u8],
    ws_mode: XmlWsMode,
    initial_in_prolog: bool,
) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let delims = XmlLastDelims::scan(raw);
    let mut decl_memo = XmlDeclMemo::new(raw.len());
    let mut in_prolog = initial_in_prolog;
    let mut embedded_doctype_tail: Option<usize> = None;
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with(b"<![CDATA[") {
            let mut j = i + 9;
            if let Some(cdata_end) = delims
                .last_cdata_end
                .filter(|&p| p >= j)
                .and_then(|_| wafi_common::find::sub(&raw[j..], b"]]>").map(|rel| j + rel))
            {
                while j < cdata_end {
                    if raw[j] == b'\r' && ws_mode != XmlWsMode::Preserve {
                        let end = if j + 1 < cdata_end && raw[j + 1] == b'\n' {
                            j + 2
                        } else {
                            j + 1
                        };
                        decoded.push(if ws_mode == XmlWsMode::AttrToSpace {
                            b' '
                        } else {
                            b'\n'
                        });
                        spans.push((j, end));
                        j = end;
                        continue;
                    }
                    if ws_mode == XmlWsMode::AttrToSpace && matches!(raw[j], b'\n' | b'\t') {
                        decoded.push(b' ');
                        spans.push((j, j + 1));
                        j += 1;
                        continue;
                    }
                    decoded.push(raw[j]);
                    spans.push((j, j + 1));
                    j += 1;
                }
                i = cdata_end + 3;
                continue;
            }
            // Never jump to EOF on an unclosed `<![CDATA[` so subsequent
            // entity-encoded secrets remain decoded and redactable.
            i = j;
            continue;
        }
        if raw[i..].starts_with(b"<!--") {
            // HTML5 abrupt-closing empty comments (`<!-->` and `<!--->`) close
            // immediately, matching `request.rs::salvage_xml_tail`.
            if raw[i + 4..].starts_with(b">") {
                i += 5;
                continue;
            }
            if raw[i + 4..].starts_with(b"->") {
                i += 6;
                continue;
            }
            // Never jump to EOF on an unclosed `<!--` so subsequent `<secret>`
            // elements remain decoded and redactable.
            if delims.last_comment_end.is_some_and(|p| p >= i + 4) {
                if let Some(rel) = wafi_common::find::sub(&raw[i + 4..], b"-->") {
                    i = i + 4 + rel + 3;
                    continue;
                }
            }
            i += 4;
            continue;
        }
        if raw[i..].starts_with(b"<!") && starts_with_xml_decl_keyword(&raw[i..]) {
            let is_prolog_doctype = in_prolog && starts_with_xml_doctype(&raw[i..]);
            if let Some(end) =
                skip_xml_declaration_bounded(raw, i, in_prolog, &delims, &mut decl_memo)
            {
                if is_prolog_doctype && end > i + 9 {
                    // Mirror `mask_xml_args_ascii_inner` and `request.rs`:
                    // if a `>` appeared inside a prolog DOCTYPE, record the
                    // earliest embedded tail for a single non-prolog pass
                    // through EOF (`O(N)`) so `sanitiseMatched` redacts
                    // entity-encoded secrets both inside and spanning `end`.
                    let search_end = if raw.get(end - 1) == Some(&b'>') {
                        end - 1
                    } else {
                        end
                    };
                    if search_end > i + 9 {
                        if let Some(rel) = wafi_common::find::byte(b'>', &raw[i + 9..search_end]) {
                            let sub_start = i + 9 + rel + 1;
                            if sub_start < raw.len() {
                                embedded_doctype_tail.get_or_insert(sub_start);
                            }
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        if raw[i..].starts_with(b"<?") {
            if delims.last_gt.is_some_and(|p| p >= i + 2) {
                if let Some(gt) = decl_memo.next_gt(raw, i + 2) {
                    if gt >= i + 3 && raw[gt - 1] == b'?' {
                        i = gt + 1;
                    } else if let Some(rel) = wafi_common::find::byte(b'<', &raw[i + 2..gt]) {
                        i = i + 2 + rel;
                    } else {
                        i = gt + 1;
                    }
                    continue;
                }
            }
            i += 2;
            continue;
        }
        if raw[i] == b'<'
            && raw
                .get(i + 1)
                .is_some_and(|&c| c != b'!' && c != b'?' && c != b'/')
        {
            in_prolog = false;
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
                if let Some(rel) = wafi_common::find::byte(b';', &raw[i + 1..max_scan]) {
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
        match ws_mode {
            XmlWsMode::AttrToSpace => {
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
            }
            XmlWsMode::EolToLf => {
                if raw[i] == b'\r' {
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
            }
            XmlWsMode::Preserve => {}
        }
        decoded.push(raw[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    if let Some(sub_start) = embedded_doctype_tail {
        decoded.push(b'\n');
        spans.push((0, 0));
        let (sub_dec, sub_spans) = decode_xml_with_spans_inner(&raw[sub_start..], ws_mode, false);
        decoded.extend_from_slice(&sub_dec);
        spans.extend(
            sub_spans
                .into_iter()
                .map(|(s, e)| (s + sub_start, e + sub_start)),
        );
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
                b'u' => {
                    if i + 6 <= raw.len() {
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
                                        (Some(char::REPLACEMENT_CHARACTER), i + 6)
                                    }
                                } else {
                                    (Some(char::REPLACEMENT_CHARACTER), i + 6)
                                }
                            } else if (0xD800..=0xDFFF).contains(&code) {
                                (Some(char::REPLACEMENT_CHARACTER), i + 6)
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
                    // Invalid or truncated `\u` escape: strip `\` and emit `'u'`
                    // to match `variables/json.rs::parse_lenient_json_string`.
                    decoded.push(b'u');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'x' => {
                    if i + 4 <= raw.len() {
                        if let (Some(h), Some(l)) = (hex_val(raw[i + 2]), hex_val(raw[i + 3])) {
                            decoded.push((h << 4) | l);
                            spans.push((start, i + 4));
                            i += 4;
                            continue;
                        }
                    }
                    // Invalid or truncated `\x` escape: strip `\` and emit `'x'`
                    // to match `variables/json.rs::parse_lenient_json_string`.
                    decoded.push(b'x');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'\'' => {
                    decoded.push(b'\'');
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                b'0' => {
                    decoded.push(0);
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
                other => {
                    decoded.push(other);
                    spans.push((start, i + 2));
                    i += 2;
                    continue;
                }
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

/// Mask targeted cookie values inside a raw `Cookie:` header in place (keeping
/// `out.len() == raw.len()`) and return byte offsets where a targeted empty
/// cookie value (`sid=`) requires a `*` placeholder after all needle passes.
fn mask_cookie_header_in_place(
    raw: &[u8],
    out: &mut [u8],
    cookies: &HashSet<String>,
) -> Vec<usize> {
    let mut empty_positions = Vec::new();
    if raw.len() != out.len() || cookies.is_empty() {
        return empty_positions;
    }
    let mut pos = 0;
    while pos <= raw.len() {
        let end = wafi_common::find::byte(b';', &raw[pos..]).map_or(raw.len(), |rel| pos + rel);
        let pair = &raw[pos..end];
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            let name_bytes = &pair[..eq];
            let val_start = pos + eq + 1;
            let name = String::from_utf8_lossy(name_bytes);
            if cookie_matches_sanitise(name.trim(), cookies)
                || cookie_matches_sanitise(&name, cookies)
            {
                if val_start < end {
                    for b in &mut out[val_start..end] {
                        *b = b'*';
                    }
                } else {
                    empty_positions.push(val_start);
                }
            }
        }
        if end == raw.len() {
            break;
        }
        pos = end + 1;
    }
    empty_positions
}

/// Pre-normalized lookup structure for `sanitiseArg` / `response_args` targets
/// so runtime path matching performs zero heap allocations and bounds ancestor
/// and suffix scans to `O(max_len)` instead of `O(L^2)`.
struct SanitiseArgMatcher {
    /// Exact folded targets plus targets with leading `json.` / `xml.`
    /// stripped so runtime matching never allocates prefixed strings.
    targets: HashSet<String>,
    /// Suffixes `<rest>` for targets of the form `array.<rest>` (or
    /// `json.array.<rest>`) so `SecJsonArgNames V2` `array.array.<rest>`
    /// matches (including ancestor prefixes like `array.user` for
    /// `array.array.user.secret`) without allocating.
    single_array_targets: HashSet<String>,
    /// Maximum byte length across `targets`.
    max_len: usize,
    /// Maximum number of `.` or `_` separators across `targets` (counting `_`
    /// so PHP-aliased targets like `json_a_b` retain sufficient suffix depth).
    max_dots: usize,
    /// Whether any target begins with `json_` (PHP-normalized `json.<path>`).
    has_json_alias: bool,
    /// Whether any target begins with `xml_` (PHP-normalized `xml.<path>`).
    has_xml_alias: bool,
}

impl SanitiseArgMatcher {
    fn new(args: &HashSet<String>) -> Self {
        let mut targets = HashSet::with_capacity(args.len() * 2);
        let mut single_array_targets = HashSet::new();
        let mut has_json_alias = false;
        let mut has_xml_alias = false;
        for a in args {
            targets.insert(a.clone());
            if a.starts_with("json_") {
                has_json_alias = true;
            }
            if a.starts_with("xml_") {
                has_xml_alias = true;
            }
            let stripped = a
                .strip_prefix("json.")
                .or_else(|| a.strip_prefix("xml."))
                .unwrap_or(a.as_str());
            if stripped != a.as_str() {
                targets.insert(stripped.to_string());
            }
            if let Some(rest) = stripped.strip_prefix("array.") {
                single_array_targets.insert(rest.to_string());
            }
        }
        let max_len = targets.iter().map(String::len).max().unwrap_or(0);
        let max_dots = targets
            .iter()
            .map(|s| s.bytes().filter(|&b| matches!(b, b'.' | b'_')).count())
            .max()
            .unwrap_or(0);
        Self {
            targets,
            single_array_targets,
            max_len,
            max_dots,
            has_json_alias,
            has_xml_alias,
        }
    }

    fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Upper bound on raw byte length of a suffix that could still match a
    /// folded/PHP-normalized target (accounts for Unicode folding expansion).
    fn max_raw_suffix_bytes(&self) -> usize {
        self.max_len.saturating_mul(2).saturating_add(16)
    }

    fn matches(&self, key: &str) -> bool {
        if self.targets.is_empty() || key.is_empty() {
            return false;
        }
        if self.matches_folded(&fold_key(key)) {
            return true;
        }
        if let Some(alias) = crate::variables::php_name(key) {
            if self.matches_folded(&fold_key(&alias)) {
                return true;
            }
        }
        false
    }

    fn matches_folded(&self, key_folded: &str) -> bool {
        if self.targets.is_empty() || key_folded.is_empty() {
            return false;
        }
        if key_folded.len() <= self.max_len && self.targets.contains(key_folded) {
            return true;
        }
        let stripped = key_folded
            .strip_prefix("json.")
            .or_else(|| key_folded.strip_prefix("xml."))
            .unwrap_or(key_folded);
        if stripped.len() <= self.max_len && self.targets.contains(stripped) {
            return true;
        }
        // `SecJsonArgNames V2` top-level arrays of objects produce
        // `array.array.<key>` (and descendants `array.array.<key>.<child>`)
        // while callers may target `array.<key>`.
        if let Some(rest) = stripped.strip_prefix("array.array.") {
            if rest.len() <= self.max_len && self.single_array_targets.contains(rest) {
                return true;
            }
            let limit = rest.len().min(self.max_len.saturating_add(1));
            for (idx, &b) in rest.as_bytes()[..limit].iter().enumerate() {
                if b == b'.' && idx > 0 && self.single_array_targets.contains(&rest[..idx]) {
                    return true;
                }
            }
        }
        for segment in stripped.split('.') {
            if !segment.is_empty()
                && segment.len() <= self.max_len
                && self.targets.contains(segment)
            {
                return true;
            }
        }
        if self.max_dots == 0 {
            return false;
        }
        // Bounded ancestor scan: stop once prefix length exceeds `max_len`.
        let ancestor_limit = stripped.len().min(self.max_len.saturating_add(1));
        for (idx, &b) in stripped.as_bytes()[..ancestor_limit].iter().enumerate() {
            if b == b'.' && idx > 0 && self.targets.contains(&stripped[..idx]) {
                return true;
            }
        }
        // Bounded suffix scan: only inspect dots in the last `max_len + 1` bytes.
        let suffix_start = stripped
            .len()
            .saturating_sub(self.max_len.saturating_add(1));
        for (rel, &b) in stripped.as_bytes()[suffix_start..].iter().enumerate() {
            if b == b'.' {
                let suffix = &stripped[suffix_start + rel + 1..];
                if !suffix.is_empty()
                    && suffix.len() <= self.max_len
                    && self.targets.contains(suffix)
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Same-length in-place URL-encoded redactor starting at `offset` in `raw` /
/// `out`: masks every targeted non-empty parameter value at its exact wire
/// offset and records empty targeted value offsets (`key=`) into
/// `empty_positions` for deferred `*` insertion after all raw-aligned passes.
fn mask_urlencoded_args_in_place_at(
    raw: &[u8],
    out: &mut [u8],
    offset: usize,
    matcher: &SanitiseArgMatcher,
    separator: u8,
    empty_positions: &mut Vec<usize>,
) {
    if raw.len() != out.len() || matcher.is_empty() || offset > raw.len() {
        return;
    }
    let mut pos = offset;
    while pos <= raw.len() {
        let end =
            wafi_common::find::byte(separator, &raw[pos..]).map_or(raw.len(), |rel| pos + rel);
        let part = &raw[pos..end];
        if let Some(eq) = part.iter().position(|&b| b == b'=') {
            let key = &part[..eq];
            let val_start = pos + eq + 1;
            let raw_key = String::from_utf8_lossy(key);
            let (decoded_key, _) = decode_urlencoded_with_spans(key, true);
            let decoded_key_str = String::from_utf8_lossy(&decoded_key);
            if matcher.matches(&raw_key) || matcher.matches(&decoded_key_str) {
                if val_start < end {
                    for b in &mut out[val_start..end] {
                        *b = b'*';
                    }
                } else {
                    empty_positions.push(val_start);
                }
            }
        }
        if end == raw.len() {
            break;
        }
        pos = end + 1;
    }
}

/// Whether an argument name matches any targeted `sanitiseArg` entry.
fn arg_matches_sanitise(key: &str, args: &HashSet<String>) -> bool {
    if args.is_empty() || key.is_empty() {
        return false;
    }
    SanitiseArgMatcher::new(args).matches(key)
}

/// Mask exact part value byte ranges recorded by `variables/multipart.rs`
/// during request body parsing (eliminating multipart parser differentials).
fn mask_multipart_spans_in_place(
    out: &mut [u8],
    spans: &[(String, std::ops::Range<usize>)],
    matcher: &SanitiseArgMatcher,
) {
    for (name, range) in spans {
        if matcher.matches(name) {
            let start = range.start.min(out.len());
            let end = range.end.min(out.len());
            if start < end {
                for b in &mut out[start..end] {
                    *b = b'*';
                }
            }
        }
    }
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
/// header values in chronological order: splits folded `multipart/...` headers
/// on unquoted commas, while also preserving both contiguous non-multipart
/// spans (`boundary=a,b/c`) and the full unsplit header whenever it starts
/// with `multipart/` (so `boundary=a,multipart/form-data` stays intact for
/// parsers that do not split `Content-Type` on `,`).
fn find_all_multipart_content_types<'a>(content_types: &'a [String]) -> Vec<&'a str> {
    let mut seen: HashSet<&'a str> = HashSet::new();
    let mut found: Vec<&'a str> = Vec::new();
    let mut push_unique = |cand: &'a str| {
        if !cand.is_empty() && seen.insert(cand) {
            found.push(cand);
        }
    };
    let emit_monotonic = |ct: &'a str, parts: &[&'a str], push_unique: &mut dyn FnMut(&'a str)| {
        let base_ptr = ct.as_ptr() as usize;
        let mut emitted_first_tail = false;
        let mut last_tail_start: Option<usize> = None;
        let mut idx = 0;
        while idx < parts.len() {
            let trimmed = parts[idx].trim();
            if super::is_multipart_content_type(trimmed) {
                push_unique(trimmed);
                let mut end_idx = idx;
                while end_idx + 1 < parts.len()
                    && !super::is_multipart_content_type(parts[end_idx + 1].trim())
                {
                    end_idx += 1;
                }
                let start_off = parts[idx].as_ptr() as usize - base_ptr;
                if end_idx > idx {
                    let end_off =
                        (parts[end_idx].as_ptr() as usize - base_ptr) + parts[end_idx].len();
                    if let Some(span) = ct.get(start_off..end_off) {
                        push_unique(span.trim());
                    }
                }
                // If another `multipart/...` piece follows in the same header,
                // keep `O(L)` total emitted bytes while preserving boundaries
                // containing `,multipart/...` (unquoted, single-quoted, or
                // paired with earlier quotes) for backends that do not split
                // `Content-Type` on `,`:
                //  1. Emit the full suffix `ct[start_off..]` only for the
                //     first and last such segments (`<= 2 * L` bytes).
                //  2. Emit a bounded local join across the immediately
                //     following `multipart/...` segment(s) (extending up to 4
                //     segments while quotes are unbalanced or the joined piece
                //     has no `=`), guaranteeing `O(L)` total bytes even on
                //     500+ comma-folded headers.
                if end_idx + 1 < parts.len() {
                    if !emitted_first_tail {
                        push_unique(ct[start_off..].trim());
                        emitted_first_tail = true;
                    } else if trimmed.contains('=') || last_tail_start.is_none() {
                        last_tail_start = Some(start_off);
                    }
                    let mut join_end = end_idx;
                    let mut joined_mps = 0usize;
                    while join_end + 1 < parts.len() && joined_mps < 4 {
                        let next_mp = join_end + 1;
                        let mut seg_end = next_mp;
                        while seg_end + 1 < parts.len()
                            && !super::is_multipart_content_type(parts[seg_end + 1].trim())
                        {
                            seg_end += 1;
                        }
                        let seg_end_off =
                            (parts[seg_end].as_ptr() as usize - base_ptr) + parts[seg_end].len();
                        join_end = seg_end;
                        joined_mps += 1;
                        if let Some(span) = ct.get(start_off..seg_end_off) {
                            let s = span.trim();
                            push_unique(s);
                            let odd_dq = s.bytes().filter(|&b| b == b'"').count() % 2 == 1;
                            let odd_sq = s.bytes().filter(|&b| b == b'\'').count() % 2 == 1;
                            let next_is_bare = !parts[next_mp].contains('=');
                            if !odd_dq && !odd_sq && !next_is_bare {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                idx = end_idx + 1;
            } else {
                idx += 1;
            }
        }
        if let Some(start_off) = last_tail_start {
            push_unique(ct[start_off..].trim());
        }
    };

    for ct in content_types {
        let ct_trimmed = ct.trim();
        if super::is_multipart_content_type(ct_trimmed) {
            push_unique(ct_trimmed);
        }
        let (primary, malformed) = super::split_quote_aware_commas(ct);
        emit_monotonic(ct, &primary, &mut push_unique);
        if malformed || ct.contains('"') {
            let quote_blind: Vec<&'a str> = ct.split(',').collect();
            emit_monotonic(ct, &quote_blind, &mut push_unique);
        }
    }
    found
}

#[inline]
fn is_param_ws_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x0b' | '\x1c'..='\x1f')
}

#[inline]
fn trim_param_ws(s: &str) -> &str {
    s.trim_matches(is_param_ws_char)
}

/// Strip leading and trailing balanced RFC 2045 CFWS comments `(...)` (with
/// nested parentheses and `\` escapes) plus surrounding Unicode/ASCII
/// whitespace (including vertical tab `\x0b`, trimmed by PHP/Tomcat, and
/// Unicode `White_Space` like `\u{00A0}`, trimmed by Go `mime.ParseMediaType`)
/// in strict `O(N)` time.
fn strip_rfc2045_cfws(mut s: &str) -> &str {
    loop {
        s = trim_param_ws(s);
        let b = s.as_bytes();
        if b.first() == Some(&b'(') {
            let mut depth = 0usize;
            let mut escaped = false;
            let mut close_idx = None;
            for (i, &ch) in b.iter().enumerate() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == b'\\' {
                    escaped = true;
                } else if ch == b'(' {
                    depth += 1;
                } else if ch == b')' {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
            }
            if let Some(end) = close_idx {
                s = &s[end + 1..];
                continue;
            }
        }
        break;
    }
    s = trim_param_ws(s);
    if s.ends_with(')') {
        // Single O(N) forward pass: track balanced comments and quoted strings
        // and record the end of the last char outside trailing balanced CFWS.
        let mut comment_depth = 0usize;
        let mut in_quote = false;
        let mut escaped = false;
        let mut last_token_end = 0usize;
        for (i, ch) in s.char_indices() {
            let next_end = i + ch.len_utf8();
            if escaped {
                escaped = false;
                if comment_depth == 0 {
                    last_token_end = next_end;
                }
                continue;
            }
            if in_quote {
                last_token_end = next_end;
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quote = false;
                }
            } else if comment_depth > 0 {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '(' {
                    comment_depth += 1;
                } else if ch == ')' {
                    comment_depth -= 1;
                }
            } else if ch == '"' {
                in_quote = true;
                last_token_end = next_end;
            } else if ch == '(' {
                comment_depth = 1;
            } else if ch == '\\' {
                escaped = true;
                last_token_end = next_end;
            } else if !is_param_ws_char(ch) {
                last_token_end = next_end;
            }
        }
        if comment_depth == 0 && !in_quote {
            s = &s[..last_token_end];
        }
    }
    trim_param_ws(s)
}

/// Split a header parameter `k=v` at the first `=` outside quotes and balanced
/// RFC 2045 CFWS comments (e.g. `boundary(a=1)=REAL` -> `("boundary(a=1)", "REAL")`).
fn split_param_key_val_cfws(param: &str) -> Option<(&str, &str)> {
    let mut quote: Option<u8> = None;
    let mut comment_depth = 0usize;
    let mut escaped = false;
    for (i, &ch) in param.as_bytes().iter().enumerate() {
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
        } else if comment_depth > 0 {
            if ch == b'\\' {
                escaped = true;
            } else if ch == b'(' {
                comment_depth += 1;
            } else if ch == b')' {
                comment_depth -= 1;
            }
        } else if ch == b'"' {
            quote = Some(ch);
        } else if ch == b'(' {
            comment_depth = 1;
        } else if ch == b'=' {
            return Some((&param[..i], &param[i + 1..]));
        }
    }
    None
}

/// Split a header value on `;` while respecting `"..."` (and optionally
/// `'...'`) parameter values, optional `\` escapes (`allow_backslash_escape`
/// is `false` for RFC 7578 / PHP `rfc1867.c` / Ruby Rack parity), and
/// optionally balanced RFC 2045 CFWS comments `(...)` outside quotes.
///
/// Only enters quote mode immediately after `=` (+ SP/HTAB and balanced inline
/// `(...)` containing no `;`), matching RFC 9110 §5.6.6 and WHATWG MIME
/// Sniffing §4.4 so unquoted mid-token quotes (`c=foo"bar`, `Bob's.txt`)
/// never swallow subsequent `; boundary=...` parameters. When `!allow_cfws`,
/// also skips balanced inline `(...)` (with no `;`) before `=` (`a(c=1)="..."`),
/// after `=` (`a=(c)"..."`), and after a closing quote (`a="..." (c)`).
///
/// Returns `(parts, anomalous_parts, parity_parts, closed_eq_parts, tail_interior_parts)`:
/// - `anomalous_parts` collects genuinely unclosed quotes, mid-token stray
///   quotes, unclosed comments, and ONLY the post-quote trailing suffix of a
///   closed quote (`"foo" boundary=REAL`) so closed quoted bodies can never
///   flood `anomaly_clean`.
/// - `parity_parts` collects ONLY full segments whose closed-quote interior
///   ends with `=` (after stripping CFWS) AND had trailing non-whitespace text
///   after the closing quote (`tail_anom == true`, e.g.
///   `c="unclosed; boundary=REAL; d="x`, `d=" ;`, `d=(c)"x"`), so cleanly
///   closed `=`-ending decoys (`a="x; boundary=f1..f4; z="`) can never evict
///   `parity_clean`.
/// - `closed_eq_parts` collects cleanly closed `=`-ending segments
///   (`tail_anom == false`, e.g. EOF parity flip `c="unclosed; boundary=REAL; d="`)
///   in their own isolated tier.
struct SplitHeaderParams<'a> {
    parts: Vec<&'a str>,
    anomalous: Vec<&'a str>,
    parity_anomalous: Vec<&'a str>,
    closed_eq_anomalous: Vec<&'a str>,
    tail_interior: Vec<&'a str>,
}

/// - `tail_interior` collects non-`=`-ending trailing-garbage segments
///   (`a="unclosed; name=password; filename=Bob"s.txt`) in their own isolated
///   tier.
fn split_header_params<'a>(
    value: &'a str,
    allow_single_quotes: bool,
    allow_cfws: bool,
    allow_backslash_escape: bool,
) -> SplitHeaderParams<'a> {
    let mut parts = Vec::new();
    let mut anomalous = Vec::new();
    let mut parity_anomalous = Vec::new();
    let mut closed_eq_anomalous = Vec::new();
    let mut tail_interior = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut opened_quote_pos: Option<usize> = None;
    let mut comment_depth = 0usize;
    let mut inline_comment_depth = 0usize;
    let mut escaped = false;
    let mut after_eq = false;
    let mut expect_quote = false;
    let mut after_closed_quote = false;
    let mut closed_quote_end: Option<usize> = None;
    let mut seg_full_anomalous = false;
    let mut seg_tail_anomalous = false;
    let classify_closed_segment = |anomalous: &mut Vec<&'a str>,
                                   parity_anomalous: &mut Vec<&'a str>,
                                   closed_eq_anomalous: &mut Vec<&'a str>,
                                   tail_interior: &mut Vec<&'a str>,
                                   seg_start: usize,
                                   seg_end: usize,
                                   q_open: Option<usize>,
                                   q_end: Option<usize>,
                                   tail_anom: bool| {
        if tail_anom {
            if let Some(qe) = q_end {
                let suffix = &value[qe + 1..seg_end];
                if !suffix.trim().is_empty() {
                    anomalous.push(suffix);
                }
                if let Some(qo) = q_open {
                    let interior = &value[qo + 1..qe];
                    if strip_rfc2045_cfws(interior).ends_with('=') {
                        parity_anomalous.push(&value[seg_start..seg_end]);
                    } else if interior.contains('=') {
                        tail_interior.push(&value[seg_start..seg_end]);
                    }
                }
            } else {
                anomalous.push(&value[seg_start..seg_end]);
            }
        } else if let (Some(qo), Some(qe)) = (q_open, q_end) {
            let interior = &value[qo + 1..qe];
            if strip_rfc2045_cfws(interior).ends_with('=') {
                closed_eq_anomalous.push(&value[seg_start..seg_end]);
            }
        }
    };
    for (i, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if allow_backslash_escape && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
                after_closed_quote = true;
                closed_quote_end = Some(i);
            }
        } else if comment_depth > 0 {
            if allow_backslash_escape && ch == '\\' {
                escaped = true;
            } else if ch == '(' {
                comment_depth += 1;
            } else if ch == ')' {
                comment_depth -= 1;
            }
        } else if allow_cfws && ch == '(' {
            comment_depth = 1;
        } else if ch == ';' {
            let seg = &value[start..i];
            parts.push(seg);
            if seg_full_anomalous || (inline_comment_depth > 0 && !after_closed_quote) {
                anomalous.push(seg);
            } else if after_closed_quote {
                classify_closed_segment(
                    &mut anomalous,
                    &mut parity_anomalous,
                    &mut closed_eq_anomalous,
                    &mut tail_interior,
                    start,
                    i,
                    opened_quote_pos,
                    closed_quote_end,
                    seg_tail_anomalous || inline_comment_depth > 0,
                );
            }
            start = i + 1;
            after_eq = false;
            expect_quote = false;
            after_closed_quote = false;
            opened_quote_pos = None;
            closed_quote_end = None;
            inline_comment_depth = 0;
            seg_full_anomalous = false;
            seg_tail_anomalous = false;
        } else if inline_comment_depth > 0 {
            // Balanced inline `(...)` (with no `;`) before `=`, right after
            // `=`, or after a closing quote when `!allow_cfws`, so valid RFC
            // 2045 CFWS (`a(c=1)="..."`, `a=(c)"..."`, `a="..." (c)`) stays
            // cleanly quoted while `x=(; boundary=REAL; y=)` splits on `;`.
            if allow_backslash_escape && ch == '\\' {
                escaped = true;
            } else if ch == '(' {
                inline_comment_depth += 1;
            } else if ch == ')' {
                inline_comment_depth -= 1;
            }
        } else if after_closed_quote {
            if is_param_ws_char(ch) {
                continue;
            }
            if !allow_cfws && ch == '(' {
                inline_comment_depth = 1;
                continue;
            }
            seg_tail_anomalous = true;
        } else if !after_eq && !allow_cfws && ch == '(' {
            inline_comment_depth = 1;
        } else if ch == '=' && !after_eq {
            after_eq = true;
            expect_quote = true;
        } else if expect_quote {
            if is_param_ws_char(ch) {
                continue;
            }
            if !allow_cfws && ch == '(' {
                inline_comment_depth = 1;
                continue;
            }
            expect_quote = false;
            if ch == '"' || (allow_single_quotes && ch == '\'') {
                quote = Some(ch);
                opened_quote_pos = Some(i);
            }
        } else if ch == '"' || (allow_single_quotes && ch == '\'') {
            seg_full_anomalous = true;
        }
    }
    let tail = &value[start..];
    parts.push(tail);
    if seg_full_anomalous
        || quote.is_some()
        || comment_depth > 0
        || (inline_comment_depth > 0 && !after_closed_quote)
    {
        anomalous.push(tail);
    } else if after_closed_quote {
        classify_closed_segment(
            &mut anomalous,
            &mut parity_anomalous,
            &mut closed_eq_anomalous,
            &mut tail_interior,
            start,
            value.len(),
            opened_quote_pos,
            closed_quote_end,
            seg_tail_anomalous || inline_comment_depth > 0,
        );
    }
    SplitHeaderParams {
        parts,
        anomalous,
        parity_anomalous,
        closed_eq_anomalous,
        tail_interior,
    }
}

/// Split a string on unquoted ASCII whitespace (respecting `"..."`, optionally
/// `'...'`, optional `\` escapes, and optionally balanced `(...)`) returning
/// byte spans. Only opens a quote at the start of a token or immediately after
/// `=` (+ inline CFWS) so mid-token apostrophes (`Bob's`, `Bob's.txt`) and
/// stray mid-token quotes (`foo"bar`) never swallow subsequent `name="..."` or
/// `boundary=...` parameters.
fn split_unquoted_ws_spans(
    value: &str,
    allow_single_quotes: bool,
    allow_cfws: bool,
    allow_backslash_escape: bool,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let b = value.as_bytes();
    let mut start: Option<usize> = None;
    let mut quote: Option<u8> = None;
    let mut comment_depth = 0usize;
    let mut escaped = false;
    let mut expect_quote = false;
    for (i, &ch) in b.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if allow_backslash_escape && ch == b'\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if comment_depth > 0 {
            if allow_backslash_escape && ch == b'\\' {
                escaped = true;
            } else if ch == b'(' {
                comment_depth += 1;
            } else if ch == b')' {
                comment_depth -= 1;
            }
        } else if ch == b' ' || ch == b'\t' {
            if let Some(s) = start.take() {
                spans.push((s, i));
            }
            expect_quote = false;
        } else {
            let at_token_start = start.is_none();
            if at_token_start {
                start = Some(i);
            }
            if allow_cfws && ch == b'(' {
                comment_depth = 1;
            } else if ch == b'=' && !expect_quote {
                expect_quote = true;
            } else if (at_token_start || expect_quote)
                && (ch == b'"' || (allow_single_quotes && ch == b'\''))
            {
                quote = Some(ch);
                expect_quote = false;
            } else {
                expect_quote = false;
            }
        }
    }
    if let Some(s) = start {
        spans.push((s, b.len()));
    }
    spans
}

/// Emit space-separated `k=v` / `k = v` parameter slices from `seg` without
/// letting an empty/trailing-`=` token (`a=`, `a =`, `a=x=`) swallow a
/// subsequent `boundary=...`, `boundary = ...`, `name=...`, or `name = ...`
/// token.
fn push_ws_param_candidates<'a>(
    seg: &'a str,
    allow_single_quotes: bool,
    allow_cfws: bool,
    allow_backslash_escape: bool,
    push: &mut impl FnMut(&'a str),
) {
    if !seg.contains('=') {
        return;
    }
    let spans =
        split_unquoted_ws_spans(seg, allow_single_quotes, allow_cfws, allow_backslash_escape);
    if spans.len() <= 1 {
        return;
    }
    let looks_like_param_start = |k: usize| -> bool {
        let Some(&(ks, ke)) = spans.get(k) else {
            return false;
        };
        let t = &seg[ks..ke];
        t.contains('=')
            || spans
                .get(k + 1)
                .is_some_and(|&(ns, ne)| seg[ns..ne].starts_with('='))
    };
    let mut idx = 0;
    while idx < spans.len() {
        let (s, e) = spans[idx];
        let tok = &seg[s..e];
        let has_eq = if allow_cfws {
            split_param_key_val_cfws(tok).is_some()
        } else {
            tok.contains('=')
        };
        if has_eq {
            if tok.ends_with('=') && idx + 1 < spans.len() {
                push(&seg[s..spans[idx + 1].1]);
                // If `spans[idx + 1]` itself begins a `k=v`, `k = v`, or `k =v`
                // parameter (`a= boundary=REAL`, `a= name = "password"`), do
                // NOT skip past it.
                idx += if looks_like_param_start(idx + 1) {
                    1
                } else {
                    2
                };
                continue;
            }
            push(tok);
        } else if idx + 1 < spans.len() {
            let next = &seg[spans[idx + 1].0..spans[idx + 1].1];
            if next == "=" && idx + 2 < spans.len() {
                push(&seg[s..spans[idx + 2].1]);
                idx += if looks_like_param_start(idx + 2) {
                    2
                } else {
                    3
                };
                continue;
            } else if let Some(rest) = next.strip_prefix('=') {
                push(&seg[s..spans[idx + 1].1]);
                idx += if rest.contains('=') || (rest.is_empty() && looks_like_param_start(idx + 2))
                {
                    1
                } else {
                    2
                };
                continue;
            }
        }
        idx += 1;
    }
}

/// Strictly `O(L)` quote-agnostic ASCII-whitespace parameter recovery for
/// anomalous / quote-parity-flipped segments containing multiple unclosed
/// quotes (`a="x b="y name = "password"`, `a="x b="y name="my pass"`,
/// `a="x b="y boundary = "REAL"`). Precomputes balanced `(...)` jump targets
/// and next unescaped `"`/`'` indices in linear passes so every `finish_val_end`
/// lookup is `O(1)` (immune to `"=( ".repeat(N)` quadratic DoS).
fn push_quote_agnostic_ws_params<'a>(seg: &'a str, push: &mut impl FnMut(&'a str)) {
    if !seg.contains('=') {
        return;
    }
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut raw_spans: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &ch) in bytes.iter().enumerate() {
        if ch.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                raw_spans.push((s, i));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        raw_spans.push((s, n));
    }

    // Precompute `comment_end[i]` = byte index immediately after all
    // consecutive balanced `(...)` blocks starting at `i` (or `n` if unclosed),
    // honoring `\`-escapes inside `(...)` (`\)` does not close a comment).
    let mut comment_end = vec![usize::MAX; n];
    let mut paren_stack: Vec<usize> = Vec::new();
    let mut paren_esc = false;
    for (i, &ch) in bytes.iter().enumerate() {
        if paren_esc {
            paren_esc = false;
            continue;
        }
        if ch == b'\\' && !paren_stack.is_empty() {
            paren_esc = true;
        } else if ch == b'(' {
            paren_stack.push(i);
        } else if ch == b')' {
            if let Some(open) = paren_stack.pop() {
                comment_end[open] = i + 1;
            }
        }
    }
    for i in (0..n).rev() {
        if bytes[i] == b'(' {
            let end = comment_end[i];
            if end == usize::MAX {
                comment_end[i] = n;
            } else if end < n && bytes[end] == b'(' {
                comment_end[i] = comment_end[end];
            }
        }
    }

    // Precompute next unescaped `"` / `'` at or after index `i`. Because a
    // quote byte `bytes[p]` is never `\`, the parity of consecutive `\` bytes
    // immediately preceding any later index `j > p` is independent of `p`.
    let mut bs_odd = false;
    let mut unescaped_dq = vec![false; n];
    let mut unescaped_sq = vec![false; n];
    for (i, &ch) in bytes.iter().enumerate() {
        if ch == b'\\' {
            bs_odd = !bs_odd;
        } else {
            if !bs_odd {
                if ch == b'"' {
                    unescaped_dq[i] = true;
                } else if ch == b'\'' {
                    unescaped_sq[i] = true;
                }
            }
            bs_odd = false;
        }
    }
    let mut next_dq = vec![usize::MAX; n + 1];
    let mut next_sq = vec![usize::MAX; n + 1];
    for i in (0..n).rev() {
        next_dq[i] = if unescaped_dq[i] { i } else { next_dq[i + 1] };
        next_sq[i] = if unescaped_sq[i] { i } else { next_sq[i + 1] };
    }

    let finish_val_end = |val_start: usize, default_end: usize| -> usize {
        let mut p = val_start;
        if p < n && bytes[p] == b'(' {
            p = comment_end[p];
        }
        if p < n && (bytes[p] == b'"' || bytes[p] == b'\'') {
            let close = if bytes[p] == b'"' {
                next_dq[p + 1]
            } else {
                next_sq[p + 1]
            };
            if close != usize::MAX {
                return close + 1;
            }
        }
        default_end
    };
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(raw_spans.len());
    for idx in 0..raw_spans.len() {
        let (s, e) = raw_spans[idx];
        let tok = &seg[s..e];
        if let Some(eq_rel) = tok.find('=') {
            spans.push((s, e));
            let eq_pos = s + eq_rel;
            if eq_pos + 1 < e {
                let end = finish_val_end(eq_pos + 1, e);
                if end > e {
                    spans.push((s, end));
                }
            } else if idx + 1 < raw_spans.len() {
                let (ns, ne) = raw_spans[idx + 1];
                let end = finish_val_end(ns, ne);
                spans.push((s, end));
            }
        } else if idx + 1 < raw_spans.len() {
            let (ns, ne) = raw_spans[idx + 1];
            let next = &seg[ns..ne];
            if next == "=" && idx + 2 < raw_spans.len() {
                let (vs, ve) = raw_spans[idx + 2];
                let end = finish_val_end(vs, ve);
                spans.push((s, end));
            } else if next.starts_with('=') {
                let end = if ns + 1 < ne {
                    finish_val_end(ns + 1, ne)
                } else {
                    ne
                };
                spans.push((s, end));
            }
        }
    }

    // Emit spans under a strict linear `O(L)` byte budget: all non-overlapping
    // spans (whose total length is `<= 2 * seg.len()`) plus bounded short
    // overlapping spans from both head and tail (`<= 32 KiB`), preventing
    // nested `name=( name=( ... )"" )""` inputs from triggering `O(L^2)` heap
    // or CPU DoS in downstream parameter parsing.
    const MAX_OVERLAP_BYTES: usize = 32 * 1024;
    const HALF_OVERLAP_BYTES: usize = MAX_OVERLAP_BYTES / 2;
    const MAX_OVERLAP_SPAN_LEN: usize = 512;
    let max_total_bytes = n.saturating_mul(2).saturating_add(MAX_OVERLAP_BYTES);
    let mut emitted = vec![false; spans.len()];
    let mut total_emitted = 0usize;
    let mut head_overlap_emitted = 0usize;
    let mut tail_overlap_emitted = 0usize;
    let mut max_end_seen = 0usize;
    for (idx, &(s, e)) in spans.iter().enumerate() {
        let len = e.saturating_sub(s);
        if s >= max_end_seen {
            if total_emitted.saturating_add(len) <= max_total_bytes {
                push(&seg[s..e]);
                emitted[idx] = true;
                total_emitted += len;
                max_end_seen = e;
            }
        } else if len <= MAX_OVERLAP_SPAN_LEN
            && head_overlap_emitted.saturating_add(len) <= HALF_OVERLAP_BYTES
        {
            push(&seg[s..e]);
            emitted[idx] = true;
            head_overlap_emitted += len;
            total_emitted += len;
        }
    }
    let mut tail_min_start = n;
    for (idx, &(s, e)) in spans.iter().enumerate().rev() {
        if emitted[idx] {
            if s < tail_min_start {
                tail_min_start = s;
            }
            continue;
        }
        let len = e.saturating_sub(s);
        if e <= tail_min_start && total_emitted.saturating_add(len) <= max_total_bytes {
            push(&seg[s..e]);
            emitted[idx] = true;
            total_emitted += len;
            tail_min_start = s;
        } else if len <= MAX_OVERLAP_SPAN_LEN
            && tail_overlap_emitted.saturating_add(len) <= HALF_OVERLAP_BYTES
        {
            push(&seg[s..e]);
            emitted[idx] = true;
            tail_overlap_emitted += len;
            total_emitted += len;
        }
    }
}

/// Split header parameters on unquoted `;` AND `,`, PLUS Apache Tomcat /
/// Commons FileUpload's exact `ParameterParser.parse(str, new char[]{';', ','})`
/// earliest-separator-only mode (which chooses whichever of `;` or `,` appears
/// first and splits ONLY on that separator, so `multipart/form-data, boundary=a;b`
/// preserves `boundary=a;b` intact).
fn split_header_params_comma<'a>(value: &'a str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut seen_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut push_part = |seg: &'a str| {
        if !seg.is_empty() && seen_spans.insert((seg.as_ptr() as usize, seg.len())) {
            parts.push(seg);
        }
    };

    // Pass 1: Tomcat earliest-separator-only split (`ParameterParser.parse`).
    let mut earliest_sep: Option<char> = None;
    {
        let mut quote = false;
        let mut escaped = false;
        for ch in value.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if quote {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = false;
                }
            } else if ch == '"' {
                quote = true;
            } else if ch == ';' || ch == ',' {
                earliest_sep = Some(ch);
                break;
            }
        }
    }
    if let Some(sep) = earliest_sep {
        let mut quote = false;
        let mut escaped = false;
        let mut start = 0usize;
        for (i, ch) in value.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if quote {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = false;
                }
            } else if ch == '"' {
                quote = true;
            } else if ch == sep {
                push_part(value[start..i].trim());
                start = i + 1;
            }
        }
        push_part(value[start..].trim());
    }

    // Pass 2: combined `;` + `,` split (covers `; x=1, boundary=REAL`).
    let mut quote = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quote = false;
            }
        } else if ch == '"' {
            quote = true;
        } else if ch == ';' || ch == ',' {
            push_part(value[start..i].trim());
            start = i + 1;
        }
    }
    push_part(value[start..].trim());
    parts
}

/// Extract multipart boundary candidates using PHP's `main/rfc1867.c:743-778`
/// raw `strstr("boundary")` -> `strstr("BOUNDARY")` (plus case-insensitive
/// fallback). Tests `raw_after_eq.starts_with('"')` BEFORE trimming leading
/// whitespace so `boundary= "REAL"` follows PHP's unquoted branch and keeps
/// literal ` "REAL"`, while also emitting the trimmed/quoted forms.
fn extract_php_rfc1867_boundaries(ct: &str) -> Vec<String> {
    let extract_from = |start_after_kw: usize| -> Vec<String> {
        let rest = &ct[start_after_kw..];
        let Some(eq_rel) = rest.find('=') else {
            return Vec::new();
        };
        let raw_after_eq = &rest[eq_rel + 1..];
        let after_eq = raw_after_eq.trim_start_matches([' ', '\t']);
        let mut out = Vec::new();
        let mut push_cand = |s: &str| {
            if !s.is_empty() && !out.iter().any(|x: &String| x == s) {
                out.push(s.to_string());
            }
        };
        if let Some(quoted) = raw_after_eq.strip_prefix('"') {
            if let Some(end) = quoted.find('"') {
                push_cand(&quoted[..end]);
            }
            let up_to_delim = quoted
                .split(['"', ';', ','])
                .next()
                .unwrap_or("")
                .trim_end_matches([' ', '\t']);
            push_cand(up_to_delim);
        } else {
            // PHP `boundary[0] != '"'` branch: preserves leading whitespace
            // and quotes verbatim up to `,` or `;` (e.g. `boundary= "REAL"` ->
            // ` "REAL"`), plus trimmed/unquoted fallbacks.
            let raw_delim = raw_after_eq.split([';', ',']).next().unwrap_or("");
            let up_to_delim = after_eq
                .split([';', ','])
                .next()
                .unwrap_or("")
                .trim_end_matches([' ', '\t']);
            push_cand(raw_delim);
            push_cand(up_to_delim);
            if let Some(stripped) = up_to_delim.strip_suffix('"') {
                push_cand(stripped);
            }
            if let Some(quoted) = after_eq.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    push_cand(&quoted[..end]);
                }
            }
            if let Some(first_ws) = up_to_delim.split_whitespace().next() {
                push_cand(first_ws);
            }
        }
        out
    };
    let mut results = Vec::new();
    let lower_pos = ct.find("boundary");
    let upper_pos = ct.find("BOUNDARY");
    let ci_pos = ct
        .as_bytes()
        .windows(8)
        .position(|w| w.eq_ignore_ascii_case(b"boundary"));
    let mut seen_pos = [None; 3];
    let mut seen_len = 0;
    for pos in [lower_pos, upper_pos, ci_pos].into_iter().flatten() {
        if !seen_pos[..seen_len].contains(&Some(pos)) {
            seen_pos[seen_len] = Some(pos);
            seen_len += 1;
            for b in extract_from(pos + 8) {
                if !results.contains(&b) {
                    results.push(b);
                }
            }
        }
    }
    results
}

/// Isolated header parameter candidate tiers, each with its OWN deduplication
/// set so a lower-priority or different-mode pass can never steal or poison a
/// parameter in another pass:
/// 1. `rfc_cfws_primary`: RFC 9110 double-quote + CFWS-aware params.
/// 2. `v3_cfws_primary`: ModSecurity-v3 single-quote + CFWS-aware params.
/// 3. `noesc_cfws_primary`: CFWS-aware, no-backslash-escape params.
/// 4. `noesc_quoted_primary`: comment-agnostic, no-backslash-escape params.
/// 5. `rfc_quoted_primary`: comment-agnostic, double-quote + backslash params.
/// 6. `v3_quoted_primary`: comment-agnostic, single-quote + backslash params.
/// 7. `ws_fallback`: whitespace-separated pseudo-parameters.
/// 8. `anomaly_fallback`: raw `;`/ws recovery over unclosed/mid-token quotes.
/// 9. `parity_fallback`: raw `;`/ws recovery over genuine `tail_anom` parity flips.
/// 10. `closed_eq_fallback`: raw `;`/ws recovery over cleanly closed `=`-ending quotes.
/// 11. `tail_fallback`: raw `;`/ws recovery over non-`=` trailing-garbage quotes.
struct HeaderParamTiers<'a> {
    rfc_cfws_primary: Vec<&'a str>,
    v3_cfws_primary: Vec<&'a str>,
    noesc_cfws_primary: Vec<&'a str>,
    noesc_quoted_primary: Vec<&'a str>,
    rfc_quoted_primary: Vec<&'a str>,
    v3_quoted_primary: Vec<&'a str>,
    ws_fallback: Vec<&'a str>,
    anomaly_fallback: Vec<&'a str>,
    parity_fallback: Vec<&'a str>,
    closed_eq_fallback: Vec<&'a str>,
    tail_fallback: Vec<&'a str>,
}

fn collect_header_param_candidates<'a>(value: &'a str) -> HeaderParamTiers<'a> {
    let mut seen_rfc_cfws: HashSet<&'a str> = HashSet::new();
    let mut seen_v3_cfws: HashSet<&'a str> = HashSet::new();
    let mut seen_noesc_cfws: HashSet<&'a str> = HashSet::new();
    let mut seen_noesc_quoted: HashSet<&'a str> = HashSet::new();
    let mut seen_rfc_quoted: HashSet<&'a str> = HashSet::new();
    let mut seen_v3_quoted: HashSet<&'a str> = HashSet::new();
    let mut seen_ws: HashSet<&'a str> = HashSet::new();
    let mut rfc_cfws_primary = Vec::new();
    let mut v3_cfws_primary = Vec::new();
    let mut noesc_cfws_primary = Vec::new();
    let mut noesc_quoted_primary = Vec::new();
    let mut rfc_quoted_primary = Vec::new();
    let mut v3_quoted_primary = Vec::new();
    let mut ws_fallback = Vec::new();
    let mut anomaly_slices: Vec<&'a str> = Vec::new();
    let mut parity_slices: Vec<&'a str> = Vec::new();
    let mut closed_eq_slices: Vec<&'a str> = Vec::new();
    let mut tail_slices: Vec<&'a str> = Vec::new();

    let collect_into = |segments: Vec<&'a str>,
                        allow_single_quotes: bool,
                        allow_cfws: bool,
                        allow_backslash_escape: bool,
                        primary_seen: &mut HashSet<&'a str>,
                        primary_out: &mut Vec<&'a str>,
                        ws_seen: &mut HashSet<&'a str>,
                        ws_out: &mut Vec<&'a str>| {
        if let Some((first, rest)) = segments.split_first() {
            let first_trimmed = first.trim();
            if let Some(ws) = first_trimmed.find([' ', '\t']) {
                let tail = first_trimmed[ws + 1..].trim();
                if tail.contains('=') {
                    if !tail.is_empty() && primary_seen.insert(tail) {
                        primary_out.push(tail);
                    }
                    let mut push_ws = |p: &'a str| {
                        let trimmed = p.trim();
                        if !trimmed.is_empty() && ws_seen.insert(trimmed) {
                            ws_out.push(trimmed);
                        }
                    };
                    push_ws_param_candidates(
                        tail,
                        allow_single_quotes,
                        allow_cfws,
                        allow_backslash_escape,
                        &mut push_ws,
                    );
                }
            }
            for seg in rest {
                let seg_trimmed = seg.trim();
                if !seg_trimmed.is_empty() && primary_seen.insert(seg_trimmed) {
                    primary_out.push(seg_trimmed);
                }
                let mut push_ws = |p: &'a str| {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && ws_seen.insert(trimmed) {
                        ws_out.push(trimmed);
                    }
                };
                push_ws_param_candidates(
                    seg_trimmed,
                    allow_single_quotes,
                    allow_cfws,
                    allow_backslash_escape,
                    &mut push_ws,
                );
            }
        }
    };

    let mut run_pass = |allow_single_quotes: bool,
                        allow_cfws: bool,
                        allow_backslash_escape: bool,
                        primary_seen: &mut HashSet<&'a str>,
                        primary_out: &mut Vec<&'a str>| {
        let split = split_header_params(
            value,
            allow_single_quotes,
            allow_cfws,
            allow_backslash_escape,
        );
        collect_into(
            split.parts,
            allow_single_quotes,
            allow_cfws,
            allow_backslash_escape,
            primary_seen,
            primary_out,
            &mut seen_ws,
            &mut ws_fallback,
        );
        anomaly_slices.extend(split.anomalous);
        parity_slices.extend(split.parity_anomalous);
        closed_eq_slices.extend(split.closed_eq_anomalous);
        tail_slices.extend(split.tail_interior);
    };

    run_pass(false, true, true, &mut seen_rfc_cfws, &mut rfc_cfws_primary);
    run_pass(true, true, true, &mut seen_v3_cfws, &mut v3_cfws_primary);
    run_pass(
        false,
        true,
        false,
        &mut seen_noesc_cfws,
        &mut noesc_cfws_primary,
    );
    run_pass(
        false,
        false,
        false,
        &mut seen_noesc_quoted,
        &mut noesc_quoted_primary,
    );
    run_pass(
        false,
        false,
        true,
        &mut seen_rfc_quoted,
        &mut rfc_quoted_primary,
    );
    run_pass(
        true,
        false,
        true,
        &mut seen_v3_quoted,
        &mut v3_quoted_primary,
    );

    let collect_fallback = |slices: Vec<&'a str>| -> Vec<&'a str> {
        let mut out = Vec::new();
        let mut seen_slice: HashSet<&'a str> = HashSet::new();
        let mut seen_param: HashSet<&'a str> = HashSet::new();
        for slice in slices {
            if !seen_slice.insert(slice) {
                continue;
            }
            let mut push_param = |p: &'a str| {
                let trimmed = p.trim();
                if !trimmed.is_empty() && seen_param.insert(trimmed) {
                    out.push(trimmed);
                }
            };
            for seg in slice.split(';') {
                let seg_trimmed = seg.trim();
                push_param(seg_trimmed);
                push_ws_param_candidates(seg_trimmed, false, false, false, &mut push_param);
                push_quote_agnostic_ws_params(seg_trimmed, &mut push_param);
            }
        }
        out
    };

    let anomaly_fallback = collect_fallback(anomaly_slices);
    let parity_fallback = collect_fallback(parity_slices);
    let closed_eq_fallback = collect_fallback(closed_eq_slices);
    let tail_fallback = collect_fallback(tail_slices);

    HeaderParamTiers {
        rfc_cfws_primary,
        v3_cfws_primary,
        noesc_cfws_primary,
        noesc_quoted_primary,
        rfc_quoted_primary,
        v3_quoted_primary,
        ws_fallback,
        anomaly_fallback,
        parity_fallback,
        closed_eq_fallback,
        tail_fallback,
    }
}

/// RFC 2045 §5.1 / Go `mime.ParseMediaType` `isTSpecial` character set.
#[inline]
fn is_rfc2045_tspecial(c: char) -> bool {
    matches!(
        c,
        '(' | ')' | '<' | '>' | '@' | ',' | ';' | ':' | '\\' | '"' | '/' | '[' | ']' | '?' | '='
    )
}

/// Decode standard Base64 (ignoring optional `=` padding) for RFC 2047 `B`
/// encoded-words.
fn decode_rfc2047_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input.as_bytes() {
        if b == b'=' {
            break;
        }
        let v = val(b)?;
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn decode_rfc2047_payload(charset: &str, enc: char, payload: &str) -> Option<String> {
    let bytes = match enc {
        'B' | 'b' => decode_rfc2047_base64(payload)?,
        'Q' | 'q' => {
            let mut b = Vec::with_capacity(payload.len());
            let pb = payload.as_bytes();
            let mut i = 0;
            while i < pb.len() {
                if pb[i] == b'_' {
                    b.push(b' ');
                    i += 1;
                } else if pb[i] == b'=' && i + 2 < pb.len() {
                    if let (Some(h), Some(l)) = (
                        (pb[i + 1] as char).to_digit(16),
                        (pb[i + 2] as char).to_digit(16),
                    ) {
                        b.push(((h << 4) | l) as u8);
                        i += 3;
                        continue;
                    }
                    b.push(pb[i]);
                    i += 1;
                } else {
                    b.push(pb[i]);
                    i += 1;
                }
            }
            b
        }
        _ => return None,
    };
    decode_rfc2231_charset_bytes(charset, &bytes)
        .into_iter()
        .next()
}

/// Decode RFC 2047 encoded-words (`=?charset?[BQ]?encoded-text?=`) in strict
/// amortized `O(N)` time using monotonic `?=` and whitespace cursors so
/// adversarial strings with repeated `=?` and no valid `?=` cannot trigger
/// `O(N^2)` rescanning.
fn decode_rfc2047_words(s: &str) -> Option<String> {
    const MAX_CHARSET_LEN: usize = 64;
    if !s.contains("=?") || !s.contains("?=") {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut cur = 0usize;
    let mut decoded_any = false;
    let mut prev_was_ew = false;
    let mut next_close_pos: Option<usize> = s.find("?=");
    let mut next_ws_pos: usize = s.find(char::is_whitespace).unwrap_or(s.len());

    while cur < s.len() {
        let Some(rel_open) = s[cur..].find("=?") else {
            break;
        };
        let pos = cur + rel_open;
        let after_open = pos + 2;

        // Advance monotonic `next_ws_pos` and `next_close_pos` past `after_open`.
        if next_ws_pos < after_open {
            next_ws_pos = s[after_open..]
                .find(char::is_whitespace)
                .map_or(s.len(), |r| after_open + r);
        }
        let close_abs = loop {
            match next_close_pos {
                Some(c) if c >= after_open => break Some(c),
                Some(_) => {
                    next_close_pos = s[after_open..].find("?=").map(|r| after_open + r);
                }
                None => break None,
            }
        };
        let Some(mut close_pos) = close_abs else {
            // No more `?=` anywhere in the remainder of `s`.
            break;
        };

        let charset_end_limit = after_open
            .saturating_add(MAX_CHARSET_LEN)
            .min(next_ws_pos)
            .min(s.len());
        // Search raw bytes so `after_open + MAX_CHARSET_LEN` can never panic
        // by splitting a multi-byte UTF-8 character (including `U+FFFD` from
        // lossy decoding of raw non-UTF-8 header bytes).
        let parsed = if after_open < charset_end_limit {
            wafi_common::find::byte(b'?', &bytes[after_open..charset_end_limit]).and_then(|q1| {
                let charset_raw = &s[after_open..after_open + q1];
                if charset_raw.is_empty() {
                    return None;
                }
                let q1_abs = after_open + q1;
                if bytes.get(q1_abs + 2) != Some(&b'?') {
                    return None;
                }
                let enc = bytes[q1_abs + 1] as char;
                if !matches!(enc, 'B' | 'b' | 'Q' | 'q') {
                    return None;
                }
                let after_q2 = q1_abs + 3;
                while close_pos < after_q2 {
                    next_close_pos = s[after_q2..].find("?=").map(|r| after_q2 + r);
                    close_pos = next_close_pos?;
                }
                if next_ws_pos < after_q2 {
                    next_ws_pos = s[after_q2..]
                        .find(char::is_whitespace)
                        .map_or(s.len(), |r| after_q2 + r);
                }
                if close_pos >= next_ws_pos {
                    return None;
                }
                let charset = charset_raw.split('*').next().unwrap_or(charset_raw);
                let payload = &s[after_q2..close_pos];
                Some((charset, enc, payload, close_pos + 2))
            })
        } else {
            None
        };

        if let Some((charset, enc, payload, consumed_end)) = parsed {
            if let Some(decoded) = decode_rfc2047_payload(charset, enc, payload) {
                let prefix = &s[cur..pos];
                if !(prev_was_ew && prefix.chars().all(char::is_whitespace)) {
                    out.push_str(prefix);
                }
                out.push_str(&decoded);
                decoded_any = true;
                prev_was_ew = true;
                cur = consumed_end;
                continue;
            }
        }
        out.push_str(&s[cur..after_open]);
        prev_was_ew = false;
        cur = after_open;
    }
    if !decoded_any {
        return None;
    }
    out.push_str(&s[cur..]);
    Some(out)
}

/// Apache Tomcat / Commons FileUpload `MimeUtility.decodeText` / `decodeWord`
/// variant in strict `O(N)` time: splits on linear whitespace and for each
/// token starting with `=?`, decodes the first `=?charset?[BQ]?payload?=` and
/// discards any trailing non-whitespace suffix after `?=` (e.g.
/// `=?UTF-8?B?cGFzc3dvcmQ=?=x` -> `password`). Returns `Some` only when at
/// least one trailing suffix was discarded.
fn decode_rfc2047_words_tomcat(s: &str) -> Option<String> {
    if !s.contains("=?") || !s.contains("?=") {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut prev_was_ew = false;
    let mut discarded_any = false;
    let mut pending_ws_start: Option<usize> = None;

    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            if pending_ws_start.is_none() {
                pending_ws_start = Some(i);
            }
            i += 1;
            continue;
        }
        let tok_start = i;
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        let tok = &s[tok_start..i];
        let mut decoded_tok = None;
        if let Some(after_open) = tok.strip_prefix("=?") {
            if let Some(q1) = after_open.find('?') {
                let charset_raw = &after_open[..q1];
                let after_q1 = &after_open[q1 + 1..];
                if !charset_raw.is_empty() && after_q1.as_bytes().get(1) == Some(&b'?') {
                    let enc = after_q1.as_bytes()[0] as char;
                    if matches!(enc, 'B' | 'b' | 'Q' | 'q') {
                        let after_q2 = &after_q1[2..];
                        if let Some(close) = after_q2.find("?=") {
                            let charset = charset_raw.split('*').next().unwrap_or(charset_raw);
                            let payload = &after_q2[..close];
                            if let Some(decoded) = decode_rfc2047_payload(charset, enc, payload) {
                                if close + 2 < after_q2.len() {
                                    discarded_any = true;
                                }
                                decoded_tok = Some(decoded);
                            }
                        }
                    }
                }
            }
        }
        if let Some(decoded) = decoded_tok {
            if !prev_was_ew {
                if let Some(ws_start) = pending_ws_start.take() {
                    out.push_str(&s[ws_start..tok_start]);
                }
            } else {
                pending_ws_start = None;
            }
            out.push_str(&decoded);
            prev_was_ew = true;
        } else {
            if let Some(ws_start) = pending_ws_start.take() {
                out.push_str(&s[ws_start..tok_start]);
            }
            out.push_str(tok);
            prev_was_ew = false;
        }
    }
    if let Some(ws_start) = pending_ws_start {
        out.push_str(&s[ws_start..]);
    }
    discarded_any.then_some(out)
}

/// Replace `%22` (case-insensitive) with `"` (Werkzeug `unquote_header_value`).
fn decode_percent_22(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let mut out = String::new();
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'%' && bytes[i + 1] == b'2' && bytes[i + 2] == b'2' {
            if !changed {
                out.push_str(&s[..i]);
                changed = true;
            }
            out.push('"');
            i += 3;
        } else {
            let ch = s[i..].chars().next().unwrap();
            if changed {
                out.push(ch);
            }
            i += ch.len_utf8();
        }
    }
    changed.then_some(out)
}

/// Unquote a header parameter value (`"..."`, `'...'`, `<...>`, or unquoted),
/// handling full RFC 2045 `\` escapes, `\"`/`\\`-only escapes (Node `busboy`,
/// Python `compat32`, FastAPI `python-multipart`, PHP, Spring), Go `isTSpecial`
/// escapes, Apache Tomcat `ParameterParser` raw-between-escaped-quotes, RFC
/// 7578 non-backslash-escaped `"..."` up to the first `"`, RFC 2047
/// `=?charset?[BQ]?...?=`, Werkzeug `%22`, leading/trailing RFC 2045 CFWS
/// comments, literal single-quoted RFC 9110 tokens, and stray trailing quotes.
fn unquote_param_values(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_unique = |cand: String| {
        if !cand.is_empty() && seen.insert(cand.clone()) {
            out.push(cand);
        }
    };
    let v = strip_rfc2045_cfws(raw);
    if let Some(q) = v.chars().next().filter(|&c| c == '"' || c == '\'') {
        let mut full = String::with_capacity(v.len());
        let mut qbs = String::with_capacity(v.len());
        let mut go_ts = String::with_capacity(v.len());
        let mut tomcat_end: Option<usize> = None;
        let rest = &v[q.len_utf8()..];
        let mut chars = rest.char_indices();
        while let Some((idx, c)) = chars.next() {
            if c == '\\' {
                if let Some((_, n)) = chars.next() {
                    full.push(n);
                    if n == '\\' || n == q {
                        qbs.push(n);
                    } else {
                        qbs.push('\\');
                        qbs.push(n);
                    }
                    if is_rfc2045_tspecial(n) {
                        go_ts.push(n);
                    } else {
                        go_ts.push('\\');
                        go_ts.push(n);
                    }
                } else {
                    qbs.push('\\');
                    go_ts.push('\\');
                }
            } else if c == q {
                tomcat_end = Some(idx);
                break;
            } else {
                full.push(c);
                qbs.push(c);
                go_ts.push(c);
            }
        }
        push_unique(full);
        let raw_ascii_trimmed = raw.trim_matches(|c: char| c.is_ascii() && is_param_ws_char(c));
        if raw_ascii_trimmed != v && raw_ascii_trimmed != raw.trim() {
            push_unique(raw_ascii_trimmed.to_string());
        }
        if q == '"' {
            push_unique(qbs);
            push_unique(go_ts);
            if let Some(end) = tomcat_end {
                push_unique(rest[..end].to_string());
                // Apache Tomcat / FastAPI `python-multipart` full-value outer
                // quote handling when extra bytes follow the first closing `"`
                // (e.g. `boundary="a"b` -> `"a"b`; `boundary="a""b"` -> `a""b`).
                if end + 1 < rest.len() {
                    if v.len() >= 2 && v.ends_with('"') {
                        let outer_inner = &v[1..v.len() - 1];
                        push_unique(outer_inner.to_string());
                        let mut outer_qbs = String::with_capacity(outer_inner.len());
                        let mut ochars = outer_inner.chars();
                        while let Some(oc) = ochars.next() {
                            if oc == '\\' {
                                if let Some(on) = ochars.next() {
                                    if on == '\\' || on == '"' {
                                        outer_qbs.push(on);
                                    } else {
                                        outer_qbs.push('\\');
                                        outer_qbs.push(on);
                                    }
                                } else {
                                    outer_qbs.push('\\');
                                }
                            } else {
                                outer_qbs.push(oc);
                            }
                        }
                        push_unique(outer_qbs);
                    } else {
                        push_unique(v.to_string());
                    }
                }
            } else if !rest.is_empty() {
                push_unique(rest.to_string());
            }
            if let Some(end) = rest.find('"') {
                push_unique(rest[..end].to_string());
            }
        } else {
            // RFC 9110 treats `'` as an ordinary tchar token byte (e.g.
            // `boundary='B'` or `name='secret'`), so also preserve the
            // unstripped token alongside the single-quote-unquoted value.
            push_unique(v.to_string());
            let token = v
                .split(|c: char| is_param_ws_char(c) || c == '(')
                .next()
                .unwrap_or("")
                .trim_matches(is_param_ws_char);
            if !token.is_empty() {
                push_unique(token.to_string());
            }
        }
    } else {
        push_unique(v.to_string());
        if let Some(inner) = v.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            push_unique(inner.to_string());
            let mut qbs = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        if n == '\\' || n == '"' {
                            qbs.push(n);
                        } else {
                            qbs.push('\\');
                            qbs.push(n);
                        }
                    } else {
                        qbs.push('\\');
                    }
                } else {
                    qbs.push(c);
                }
            }
            push_unique(qbs);
        }
        let raw_trimmed = raw.trim();
        if raw_trimmed != v {
            push_unique(raw_trimmed.to_string());
        }
        let raw_ascii_trimmed = raw.trim_matches(|c: char| c.is_ascii() && is_param_ws_char(c));
        if raw_ascii_trimmed != v && raw_ascii_trimmed != raw_trimmed {
            push_unique(raw_ascii_trimmed.to_string());
        }
        let token = v
            .split(|c: char| is_param_ws_char(c) || c == '(')
            .next()
            .unwrap_or("")
            .trim_matches(is_param_ws_char);
        if !token.is_empty() {
            push_unique(token.to_string());
            if let Some(stripped) = token.strip_suffix('"').or_else(|| token.strip_suffix('\'')) {
                push_unique(stripped.to_string());
            }
        }
        if let Some(stripped) = v.strip_suffix('"').or_else(|| v.strip_suffix('\'')) {
            push_unique(trim_param_ws(stripped).to_string());
        }
    }
    let mut extra: Vec<String> = Vec::new();
    for cand in &out {
        if let Some(decoded) = decode_percent_22(cand) {
            extra.push(decoded);
        }
        if let Some(decoded) = decode_rfc2047_words(cand) {
            extra.push(decoded);
        }
        if let Some(decoded) = decode_rfc2047_words_tomcat(cand) {
            extra.push(decoded);
        }
    }
    for decoded in extra {
        if !decoded.is_empty() && seen.insert(decoded.clone()) {
            out.push(decoded);
        }
    }
    out
}

/// Whether `raw_key` (immediately preceding `=`) is a strict RFC 9110 /
/// WHATWG parameter name matching `expected` with no trailing whitespace
/// before `=`, no non-ASCII Unicode whitespace, and no RFC 2045 CFWS comments
/// (`boundary=`, never `boundary =`, `\u{00A0}boundary=`, or `boundary(c)=`).
#[inline]
fn is_strict_rfc9110_param_name(raw_key: &str, expected: &str) -> bool {
    raw_key
        .trim_start_matches([' ', '\t'])
        .eq_ignore_ascii_case(expected)
}

#[derive(Clone, Copy)]
enum Rfc2231UnescapeMode {
    /// RFC 2045 full quoted-pair unescape: unescape any `\c` -> `c`.
    Full,
    /// Python `email` `_unquotevalue`: unescape only `\\` -> `\` and `\"` -> `"`.
    QuoteBackslashOnly,
    /// Go `mime.ParseMediaType`: unescape `\c` -> `c` only when `isTSpecial(c)`.
    GoTSpecialOnly,
}

/// Unquote an RFC 2231 parameter value (extended or plain) per RFC 2045
/// (`Full`), Python `email` (`QuoteBackslashOnly`, including `<...>`), or Go
/// `mime.ParseMediaType` (`GoTSpecialOnly`), optionally preserving leading `'`
/// as a literal RFC 2045 token byte.
fn unquote_rfc2231_value(raw: &str, mode: Rfc2231UnescapeMode, strip_squote: bool) -> String {
    let v = strip_rfc2045_cfws(raw);
    let unescape_str = |rest: &str, stop_at_dq: bool| -> String {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    match mode {
                        Rfc2231UnescapeMode::Full => out.push(n),
                        Rfc2231UnescapeMode::QuoteBackslashOnly => {
                            if n == '\\' || n == '"' {
                                out.push(n);
                            } else {
                                out.push('\\');
                                out.push(n);
                            }
                        }
                        Rfc2231UnescapeMode::GoTSpecialOnly => {
                            if is_rfc2045_tspecial(n) {
                                out.push(n);
                            } else {
                                out.push('\\');
                                out.push(n);
                            }
                        }
                    }
                } else {
                    out.push('\\');
                }
            } else if stop_at_dq && c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        out
    };
    if let Some(rest) = v.strip_prefix('"') {
        unescape_str(rest, true)
    } else if matches!(mode, Rfc2231UnescapeMode::QuoteBackslashOnly)
        && v.starts_with('<')
        && v.ends_with('>')
        && v.len() >= 2
    {
        unescape_str(&v[1..v.len() - 1], false)
    } else if strip_squote {
        v.strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .unwrap_or(v)
            .to_string()
    } else {
        v.to_string()
    }
}

/// Decode RFC 2152 UTF-7 bytes (`+...[-]` modified Base64 -> UTF-16BE).
fn decode_utf7_bytes(bytes: &[u8]) -> String {
    fn b64_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'-' {
                out.push('+');
                i += 1;
                continue;
            }
            let mut acc: u32 = 0;
            let mut bits: u32 = 0;
            let mut utf16: Vec<u16> = Vec::new();
            while i < bytes.len() {
                if let Some(v) = b64_val(bytes[i]) {
                    acc = (acc << 6) | (v as u32);
                    bits += 6;
                    if bits >= 16 {
                        bits -= 16;
                        utf16.push(((acc >> bits) & 0xFFFF) as u16);
                    }
                    i += 1;
                } else {
                    if bytes[i] == b'-' {
                        i += 1;
                    }
                    break;
                }
            }
            for r in char::decode_utf16(utf16) {
                out.push(r.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Decode raw percent-decoded RFC 2231 / RFC 2047 bytes under the declared
/// charset (normalizing `_` to `-`, supporting UTF-8/US-ASCII, ISO-8859-1,
/// Windows-1252, UTF-16BE/LE/BOM, UTF-32BE/LE/BOM, UTF-7, and EBCDIC CP037).
fn decode_rfc2231_charset_bytes(charset: &str, bytes: &[u8]) -> Vec<String> {
    const CP1252_80_9F: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    const CP037_TABLE: [char; 256] = [
        '\u{0000}', '\u{0001}', '\u{0002}', '\u{0003}', '\u{009C}', '\u{0009}', '\u{0086}',
        '\u{007F}', '\u{0097}', '\u{008D}', '\u{008E}', '\u{000B}', '\u{000C}', '\u{000D}',
        '\u{000E}', '\u{000F}', '\u{0010}', '\u{0011}', '\u{0012}', '\u{0013}', '\u{009D}',
        '\u{0085}', '\u{0008}', '\u{0087}', '\u{0018}', '\u{0019}', '\u{0092}', '\u{008F}',
        '\u{001C}', '\u{001D}', '\u{001E}', '\u{001F}', '\u{0080}', '\u{0081}', '\u{0082}',
        '\u{0083}', '\u{0084}', '\u{000A}', '\u{0017}', '\u{001B}', '\u{0088}', '\u{0089}',
        '\u{008A}', '\u{008B}', '\u{008C}', '\u{0005}', '\u{0006}', '\u{0007}', '\u{0090}',
        '\u{0091}', '\u{0016}', '\u{0093}', '\u{0094}', '\u{0095}', '\u{0096}', '\u{0004}',
        '\u{0098}', '\u{0099}', '\u{009A}', '\u{009B}', '\u{0014}', '\u{0015}', '\u{009E}',
        '\u{001A}', '\u{0020}', '\u{00A0}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E1}',
        '\u{00E3}', '\u{00E5}', '\u{00E7}', '\u{00F1}', '\u{00A2}', '\u{002E}', '\u{003C}',
        '\u{0028}', '\u{002B}', '\u{007C}', '\u{0026}', '\u{00E9}', '\u{00EA}', '\u{00EB}',
        '\u{00E8}', '\u{00ED}', '\u{00EE}', '\u{00EF}', '\u{00EC}', '\u{00DF}', '\u{0021}',
        '\u{0024}', '\u{002A}', '\u{0029}', '\u{003B}', '\u{00AC}', '\u{002D}', '\u{002F}',
        '\u{00C2}', '\u{00C4}', '\u{00C0}', '\u{00C1}', '\u{00C3}', '\u{00C5}', '\u{00C7}',
        '\u{00D1}', '\u{00A6}', '\u{002C}', '\u{0025}', '\u{005F}', '\u{003E}', '\u{003F}',
        '\u{00F8}', '\u{00C9}', '\u{00CA}', '\u{00CB}', '\u{00C8}', '\u{00CD}', '\u{00CE}',
        '\u{00CF}', '\u{00CC}', '\u{0060}', '\u{003A}', '\u{0023}', '\u{0040}', '\u{0027}',
        '\u{003D}', '\u{0022}', '\u{00D8}', '\u{0061}', '\u{0062}', '\u{0063}', '\u{0064}',
        '\u{0065}', '\u{0066}', '\u{0067}', '\u{0068}', '\u{0069}', '\u{00AB}', '\u{00BB}',
        '\u{00F0}', '\u{00FD}', '\u{00FE}', '\u{00B1}', '\u{00B0}', '\u{006A}', '\u{006B}',
        '\u{006C}', '\u{006D}', '\u{006E}', '\u{006F}', '\u{0070}', '\u{0071}', '\u{0072}',
        '\u{00AA}', '\u{00BA}', '\u{00E6}', '\u{00B8}', '\u{00C6}', '\u{00A4}', '\u{00B5}',
        '\u{007E}', '\u{0073}', '\u{0074}', '\u{0075}', '\u{0076}', '\u{0077}', '\u{0078}',
        '\u{0079}', '\u{007A}', '\u{00A1}', '\u{00BF}', '\u{00D0}', '\u{00DD}', '\u{00DE}',
        '\u{00AE}', '\u{005E}', '\u{00A3}', '\u{00A5}', '\u{00B7}', '\u{00A9}', '\u{00A7}',
        '\u{00B6}', '\u{00BC}', '\u{00BD}', '\u{00BE}', '\u{005B}', '\u{005D}', '\u{00AF}',
        '\u{00A8}', '\u{00B4}', '\u{00D7}', '\u{007B}', '\u{0041}', '\u{0042}', '\u{0043}',
        '\u{0044}', '\u{0045}', '\u{0046}', '\u{0047}', '\u{0048}', '\u{0049}', '\u{00AD}',
        '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00F3}', '\u{00F5}', '\u{007D}', '\u{004A}',
        '\u{004B}', '\u{004C}', '\u{004D}', '\u{004E}', '\u{004F}', '\u{0050}', '\u{0051}',
        '\u{0052}', '\u{00B9}', '\u{00FB}', '\u{00FC}', '\u{00F9}', '\u{00FA}', '\u{00FF}',
        '\u{005C}', '\u{00F7}', '\u{0053}', '\u{0054}', '\u{0055}', '\u{0056}', '\u{0057}',
        '\u{0058}', '\u{0059}', '\u{005A}', '\u{00B2}', '\u{00D4}', '\u{00D6}', '\u{00D2}',
        '\u{00D3}', '\u{00D5}', '\u{0030}', '\u{0031}', '\u{0032}', '\u{0033}', '\u{0034}',
        '\u{0035}', '\u{0036}', '\u{0037}', '\u{0038}', '\u{0039}', '\u{00B3}', '\u{00DB}',
        '\u{00DC}', '\u{00D9}', '\u{00DA}', '\u{009F}',
    ];
    let decode_utf16 = |data: &[u8], big_endian: bool| -> String {
        let units = data.as_chunks::<2>().0.iter().map(|&pair| {
            if big_endian {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        });
        let s: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        s.strip_prefix('\u{FEFF}').unwrap_or(&s).to_string()
    };
    let decode_utf32 = |data: &[u8], big_endian: bool| -> String {
        let s: String = data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&quad| {
                let code = if big_endian {
                    u32::from_be_bytes(quad)
                } else {
                    u32::from_le_bytes(quad)
                };
                char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect();
        s.strip_prefix('\u{FEFF}').unwrap_or(&s).to_string()
    };

    let norm = charset.trim().to_ascii_lowercase().replace('_', "-");
    match norm.as_str() {
        "" | "utf-8" | "utf8" | "us-ascii" | "ascii" => {
            vec![String::from_utf8_lossy(bytes).into_owned()]
        }
        "iso-8859-1" | "iso8859-1" | "latin-1" | "latin1" | "l1" => {
            vec![bytes.iter().map(|&b| b as char).collect()]
        }
        "windows-1252" | "cp1252" | "cp-1252" | "x-cp1252" => {
            let s: String = bytes
                .iter()
                .map(|&b| {
                    if (0x80..=0x9F).contains(&b) {
                        CP1252_80_9F[(b - 0x80) as usize]
                    } else {
                        b as char
                    }
                })
                .collect();
            vec![s]
        }
        "utf-16be" | "utf-16-be" | "utf16be" => vec![decode_utf16(bytes, true)],
        "utf-16le" | "utf-16-le" | "utf16le" => vec![decode_utf16(bytes, false)],
        "utf-16" | "utf16" => {
            if bytes.starts_with(&[0xFE, 0xFF]) {
                vec![decode_utf16(&bytes[2..], true)]
            } else if bytes.starts_with(&[0xFF, 0xFE]) {
                vec![decode_utf16(&bytes[2..], false)]
            } else {
                vec![decode_utf16(bytes, true), decode_utf16(bytes, false)]
            }
        }
        "utf-32be" | "utf-32-be" | "utf32be" => vec![decode_utf32(bytes, true)],
        "utf-32le" | "utf-32-le" | "utf32le" => vec![decode_utf32(bytes, false)],
        "utf-32" | "utf32" => {
            if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
                vec![decode_utf32(&bytes[4..], true)]
            } else if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
                vec![decode_utf32(&bytes[4..], false)]
            } else {
                vec![decode_utf32(bytes, true), decode_utf32(bytes, false)]
            }
        }
        "utf-7" | "utf7" => vec![decode_utf7_bytes(bytes)],
        "cp037" | "cp-037" | "ibm037" | "ibm-037" | "ebcdic-cp-us" | "037" | "csibm037" => {
            vec![bytes.iter().map(|&b| CP037_TABLE[b as usize]).collect()]
        }
        _ => vec![String::from_utf8_lossy(bytes).into_owned()],
    }
}

/// Strip ALL RFC 2045 comments `(...)` and Unicode whitespace (matching Go
/// `mime.ParseMediaType` `unicode.IsSpace`) from a raw parameter key and
/// classify it as an RFC 2231 `base*=`, `base*N=`, or `base*N*=` key.
/// Returns `(kind, is_strict_clean_key)` where `is_strict_clean_key` is true
/// iff `raw_key` has no trailing/internal whitespace, Unicode whitespace, or
/// CFWS comments.
enum Rfc2231KeyKind {
    SingleExt,
    Section {
        sec_idx: usize,
        is_encoded: bool,
        has_leading_zero: bool,
    },
}

fn parse_rfc2231_param_key(raw_key: &str, base_name: &str) -> Option<(Rfc2231KeyKind, bool)> {
    if !raw_key.contains('*') {
        return None;
    }
    let mut clean = String::with_capacity(raw_key.len());
    let mut depth = 0usize;
    let mut escaped = false;
    let mut has_ws_or_cfws = false;
    for ch in raw_key.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if depth > 0 {
            has_ws_or_cfws = true;
            if ch == '\\' {
                escaped = true;
            } else if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
            }
        } else if ch == '(' {
            has_ws_or_cfws = true;
            depth = 1;
        } else if is_param_ws_char(ch) {
            has_ws_or_cfws = true;
        } else {
            clean.push(ch);
        }
    }
    let base_len = base_name.len();
    if clean.len() <= base_len
        || !clean.is_char_boundary(base_len)
        || !clean[..base_len].eq_ignore_ascii_case(base_name)
    {
        return None;
    }
    let after_star = clean[base_len..].strip_prefix('*')?;
    // Allow leading ASCII whitespace only for the strict-key check (matching
    // `is_strict_rfc9110_param_name`), rejecting trailing/internal WS, non-ASCII
    // Unicode whitespace (routed to `relaxed`), or CFWS comments.
    let trimmed_ascii = raw_key.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let is_strict_clean_key = !has_ws_or_cfws
        || (trimmed_ascii.len() == clean.len()
            && !trimmed_ascii
                .chars()
                .any(|c| is_param_ws_char(c) || matches!(c, '(' | ')')));
    if after_star.is_empty() {
        return Some((Rfc2231KeyKind::SingleExt, is_strict_clean_key));
    }
    let (digits, is_encoded) = match after_star.strip_suffix('*') {
        Some(d) => (d, true),
        None => (after_star, false),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sec_idx = digits.parse::<usize>().ok()?;
    let has_leading_zero = digits.len() > 1 && digits.starts_with('0');
    Some((
        Rfc2231KeyKind::Section {
            sec_idx,
            is_encoded,
            has_leading_zero,
        },
        is_strict_clean_key,
    ))
}

/// Decode a single RFC 2231/5987 extended value (`charset'lang'percent-val`)
/// into `(Option<charset>, decoded_bytes)` after unquoting with `unescape_mode`.
/// When `go_strict_charset` is true (matching Go `mime.ParseMediaType`
/// `decode2231Enc`), rejects missing delimiters, empty/unsupported charsets
/// (anything other than `utf-8` / `us-ascii`), or malformed `%` escapes by
/// returning `None` (so section 0 appends nothing while section 1+ still
/// concatenate).
fn decode_rfc2231_ext_bytes_mode(
    raw_val: &str,
    strip_charset_lang: bool,
    go_strict_charset: bool,
    unescape_mode: Rfc2231UnescapeMode,
    strip_squote: bool,
) -> Option<(Option<String>, Vec<u8>)> {
    let inner = unquote_rfc2231_value(raw_val, unescape_mode, strip_squote);
    let (charset, encoded) = if strip_charset_lang {
        if go_strict_charset {
            let (cs, rest) = inner.split_once('\'')?;
            let (_lang, val) = rest.split_once('\'')?;
            if !(cs.eq_ignore_ascii_case("utf-8") || cs.eq_ignore_ascii_case("us-ascii")) {
                return None;
            }
            (Some(cs.to_string()), val)
        } else if let Some((cs, rest)) = inner.split_once('\'') {
            if let Some((_lang, val)) = rest.split_once('\'') {
                (Some(cs.to_string()), val)
            } else {
                (None, inner.as_str())
            }
        } else {
            (None, inner.as_str())
        }
    } else {
        (None, inner.as_str())
    };
    if go_strict_charset {
        let eb = encoded.as_bytes();
        let mut i = 0;
        while i < eb.len() {
            if eb[i] == b'%' {
                if i + 2 >= eb.len()
                    || !eb[i + 1].is_ascii_hexdigit()
                    || !eb[i + 2].is_ascii_hexdigit()
                {
                    return None;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
    }
    Some((
        charset,
        decode_urlencoded_with_spans(encoded.as_bytes(), false).0,
    ))
}

/// Split an optional ASCII `charset'lang'` prefix from raw combined RFC 2231
/// bytes (works even when the trailing payload contains NUL bytes from UTF-16).
fn split_rfc2231_charset_prefix_bytes(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let q1 = wafi_common::find::byte(b'\'', bytes)?;
    let cs_bytes = &bytes[..q1];
    if !cs_bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let rest = &bytes[q1 + 1..];
    let q2 = wafi_common::find::byte(b'\'', rest)?;
    let lang_bytes = &rest[..q2];
    if !lang_bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    let charset = std::str::from_utf8(cs_bytes).ok()?;
    Some((charset, &rest[q2 + 1..]))
}

/// RFC 2231 decoded variant groups split into isolated strict continuation,
/// strict single-extended, and relaxed (CFWS-decorated key) pools so decoys
/// like `boundary*(c1)=` or `boundary*=` cannot evict `boundary*0`+`boundary*1`.
#[derive(Default)]
struct Rfc2231DecodedGroups {
    cont_strict: Vec<Vec<String>>,
    ext_strict: Vec<Vec<String>>,
    relaxed: Vec<Vec<String>>,
}

/// Decode RFC 2231 extended parameters (`base*=`) and unbounded numeric
/// continuations (`base*0=`..`base*N=`, `base*0*=`..`base*N*=`) from a slice
/// of header parameters into per-logical-parameter variant groups, matching
/// both Go `mime.ParseMediaType` and Python `email` (`policy.default` and
/// `compat32`), including quoted-pair unescaping, non-UTF-8 charsets, missing
/// section 0, gaps, duplicate-index concatenation, mixed plain+extended
/// `charset'lang'` stripping, and internal CFWS in keys.
fn decode_rfc2231_param_groups(params: &[&str], base_name: &str) -> Rfc2231DecodedGroups {
    let mut out = Rfc2231DecodedGroups::default();
    let mut seen_cont: HashSet<String> = HashSet::new();
    let mut seen_ext: HashSet<String> = HashSet::new();
    let mut seen_relaxed: HashSet<String> = HashSet::new();

    fn push_into(dst: &mut Vec<Vec<String>>, seen: &mut HashSet<String>, cands: Vec<String>) {
        let mut group = Vec::new();
        for c in cands {
            if !c.is_empty() && seen.insert(c.clone()) {
                group.push(c);
            }
        }
        if !group.is_empty() {
            dst.push(group);
        }
    }

    type FirstLast<'b> = (&'b str, &'b str);
    #[derive(Default)]
    struct SectionMaps<'b> {
        plain_canon: std::collections::BTreeMap<usize, FirstLast<'b>>,
        ext_canon: std::collections::BTreeMap<usize, FirstLast<'b>>,
        plain_lz: std::collections::BTreeMap<usize, FirstLast<'b>>,
        ext_lz: std::collections::BTreeMap<usize, FirstLast<'b>>,
        all_sections: Vec<(usize, usize, bool, &'b str)>,
        saw_leading_zero: bool,
    }

    impl<'b> SectionMaps<'b> {
        fn insert(
            &mut self,
            sec_idx: usize,
            order: usize,
            is_encoded: bool,
            has_lz: bool,
            v: &'b str,
        ) {
            fn ins<'c>(
                map: &mut std::collections::BTreeMap<usize, FirstLast<'c>>,
                idx: usize,
                val: &'c str,
            ) {
                map.entry(idx)
                    .and_modify(|(_, last)| *last = val)
                    .or_insert((val, val));
            }
            self.all_sections.push((sec_idx, order, is_encoded, v));
            if has_lz {
                self.saw_leading_zero = true;
                ins(
                    if is_encoded {
                        &mut self.ext_lz
                    } else {
                        &mut self.plain_lz
                    },
                    sec_idx,
                    v,
                );
            } else {
                ins(
                    if is_encoded {
                        &mut self.ext_canon
                    } else {
                        &mut self.plain_canon
                    },
                    sec_idx,
                    v,
                );
                ins(
                    if is_encoded {
                        &mut self.ext_lz
                    } else {
                        &mut self.plain_lz
                    },
                    sec_idx,
                    v,
                );
            }
        }
    }

    let mut strict_secs = SectionMaps::default();
    let mut all_secs = SectionMaps::default();
    let mut saw_relaxed_section = false;

    for (order, &param) in params.iter().enumerate() {
        let Some((k, v)) = split_param_key_val_cfws(param).or_else(|| param.split_once('=')) else {
            continue;
        };
        let Some((kind, is_strict_key)) = parse_rfc2231_param_key(k, base_name) else {
            continue;
        };
        match kind {
            Rfc2231KeyKind::SingleExt => {
                let mut cands = Vec::new();
                for mode in [
                    Rfc2231UnescapeMode::Full,
                    Rfc2231UnescapeMode::QuoteBackslashOnly,
                    Rfc2231UnescapeMode::GoTSpecialOnly,
                ] {
                    for strip_squote in [false, true] {
                        if let Some((cs, bytes)) =
                            decode_rfc2231_ext_bytes_mode(v, true, false, mode, strip_squote)
                        {
                            cands.extend(decode_rfc2231_charset_bytes(
                                cs.as_deref().unwrap_or(""),
                                &bytes,
                            ));
                        }
                    }
                }
                for unquoted in unquote_param_values(v) {
                    if let Some((cs, encoded)) = unquoted
                        .split_once('\'')
                        .and_then(|(c, rest)| rest.split_once('\'').map(|(_, val)| (c, val)))
                    {
                        let (decoded, _) = decode_urlencoded_with_spans(encoded.as_bytes(), false);
                        cands.extend(decode_rfc2231_charset_bytes(cs, &decoded));
                    } else {
                        // Python `email` `compat32` (`decode_rfc2231(unquote(val))`)
                        // percent-decodes `%27` BEFORE splitting on `'`
                        // (e.g. `name*=utf-8%27%27password`).
                        let (decoded, _) = decode_urlencoded_with_spans(unquoted.as_bytes(), false);
                        if let Some((cs, payload)) = split_rfc2231_charset_prefix_bytes(&decoded) {
                            if !payload.is_empty() {
                                cands.extend(decode_rfc2231_charset_bytes(cs, payload));
                            }
                        } else {
                            cands.extend(decode_rfc2231_charset_bytes("", &decoded));
                        }
                    }
                }
                if is_strict_key {
                    push_into(&mut out.ext_strict, &mut seen_ext, cands);
                } else {
                    push_into(&mut out.relaxed, &mut seen_relaxed, cands);
                }
            }
            Rfc2231KeyKind::Section {
                sec_idx,
                is_encoded,
                has_leading_zero,
            } => {
                all_secs.insert(sec_idx, order, is_encoded, has_leading_zero, v);
                if is_strict_key {
                    strict_secs.insert(sec_idx, order, is_encoded, has_leading_zero, v);
                } else {
                    saw_relaxed_section = true;
                }
            }
        }
    }

    let assemble_go_map = |plain: &std::collections::BTreeMap<usize, FirstLast<'_>>,
                           ext: &std::collections::BTreeMap<usize, FirstLast<'_>>|
     -> Vec<String> {
        if !plain.contains_key(&0) && !ext.contains_key(&0) {
            return Vec::new();
        }
        let mut cands = Vec::new();
        for prefer_plain in [true, false] {
            for pick_last in [false, true] {
                for go_strict_charset in [true, false] {
                    for mode in [
                        Rfc2231UnescapeMode::Full,
                        Rfc2231UnescapeMode::QuoteBackslashOnly,
                        Rfc2231UnescapeMode::GoTSpecialOnly,
                    ] {
                        for strip_squote in [false, true] {
                            let mut combined: Vec<u8> = Vec::new();
                            let mut declared_charset: Option<String> = None;
                            for sec in 0.. {
                                let chosen = if prefer_plain {
                                    plain
                                        .get(&sec)
                                        .map(|fl| (false, fl))
                                        .or_else(|| ext.get(&sec).map(|fl| (true, fl)))
                                } else {
                                    ext.get(&sec)
                                        .map(|fl| (true, fl))
                                        .or_else(|| plain.get(&sec).map(|fl| (false, fl)))
                                };
                                let Some((is_encoded, &(first, last))) = chosen else {
                                    break;
                                };
                                let raw_v = if pick_last { last } else { first };
                                if is_encoded {
                                    if let Some((cs, bytes)) = decode_rfc2231_ext_bytes_mode(
                                        raw_v,
                                        sec == 0,
                                        go_strict_charset,
                                        mode,
                                        strip_squote,
                                    ) {
                                        if sec == 0 && declared_charset.is_none() {
                                            declared_charset = cs;
                                        }
                                        combined.extend_from_slice(&bytes);
                                    }
                                } else {
                                    let val = unquote_rfc2231_value(raw_v, mode, strip_squote);
                                    combined.extend_from_slice(val.as_bytes());
                                }
                            }
                            if !combined.is_empty() {
                                cands.extend(decode_rfc2231_charset_bytes(
                                    declared_charset.as_deref().unwrap_or(""),
                                    &combined,
                                ));
                            }
                        }
                    }
                }
            }
        }
        cands
    };

    // Python `email` compatible continuation assembly: supports missing
    // section 0 (`*1` + `*2`), non-contiguous gaps (`*0` + `*2`), duplicate-
    // index concatenation (`*0` + `*0` + `*1`), mixed plain+extended sections
    // where `charset'lang'` is stripped from the combined buffer whenever ANY
    // section is extended (`*0="utf-8''pa"; *1*=%73sword`), and non-UTF-8
    // charsets (`utf-16be`/`le`, `iso-8859-1`, `windows-1252`).
    let assemble_python = |secs: &[(usize, usize, bool, &str)]| -> Vec<String> {
        if secs.is_empty() {
            return Vec::new();
        }
        let mut sorted = secs.to_vec();
        sorted.sort_by_key(|&(sec_idx, order, _, _)| (sec_idx, order));

        let mut seqs: Vec<Vec<(usize, bool, &str)>> = Vec::new();
        // 1. All occurrences in `(sec_idx, order)` order (Python concatenation).
        seqs.push(sorted.iter().map(|&(s, _, e, v)| (s, e, v)).collect());
        // 1b. Original header scan order when section indices appear out of
        //     order (`name*1=pass; name*0=word` — Werkzeug `parse_options_header`).
        let is_out_of_order = secs.windows(2).any(|w| w[0].0 > w[1].0);
        if is_out_of_order {
            seqs.push(secs.iter().map(|&(s, _, e, v)| (s, e, v)).collect());
        }
        // 2. First-per-section and last-per-section if duplicates exist.
        let has_dups = sorted.windows(2).any(|w| w[0].0 == w[1].0);
        if has_dups {
            let mut first_only = Vec::new();
            let mut last_only = Vec::new();
            let mut i = 0;
            while i < sorted.len() {
                let sec = sorted[i].0;
                first_only.push((sec, sorted[i].2, sorted[i].3));
                let mut j = i + 1;
                while j < sorted.len() && sorted[j].0 == sec {
                    j += 1;
                }
                last_only.push((sec, sorted[j - 1].2, sorted[j - 1].3));
                i = j;
            }
            seqs.push(first_only);
            seqs.push(last_only);
        }

        let mut cands = Vec::new();
        for seq in &seqs {
            let any_encoded = seq.iter().any(|&(_, enc, _)| enc);
            for mode in [
                Rfc2231UnescapeMode::QuoteBackslashOnly,
                Rfc2231UnescapeMode::Full,
                Rfc2231UnescapeMode::GoTSpecialOnly,
            ] {
                for strip_squote in [false, true] {
                    if !any_encoded {
                        let mut combined: Vec<u8> = Vec::new();
                        for &(_, _, raw_v) in seq {
                            let val = unquote_rfc2231_value(raw_v, mode, strip_squote);
                            combined.extend_from_slice(val.as_bytes());
                        }
                        if !combined.is_empty() {
                            cands.push(String::from_utf8_lossy(&combined).into_owned());
                        }
                        continue;
                    }
                    // Decode each extended section's `%XX` bytes (preserving
                    // `charset'lang'` prefix from the first section whether
                    // plain or extended), then strip `charset'lang'` from the
                    // combined byte buffer and apply charset decoding.
                    let mut combined_bytes: Vec<u8> = Vec::new();
                    for (pos, &(_, is_enc, raw_v)) in seq.iter().enumerate() {
                        let unq = unquote_rfc2231_value(raw_v, mode, strip_squote);
                        if is_enc {
                            if pos == 0 {
                                if let Some((cs, rest)) = unq.split_once('\'') {
                                    if let Some((lang, val)) = rest.split_once('\'') {
                                        combined_bytes.extend_from_slice(cs.as_bytes());
                                        combined_bytes.push(b'\'');
                                        combined_bytes.extend_from_slice(lang.as_bytes());
                                        combined_bytes.push(b'\'');
                                        let (dec, _) =
                                            decode_urlencoded_with_spans(val.as_bytes(), false);
                                        combined_bytes.extend_from_slice(&dec);
                                        continue;
                                    }
                                }
                            }
                            let (dec, _) = decode_urlencoded_with_spans(unq.as_bytes(), false);
                            combined_bytes.extend_from_slice(&dec);
                        } else {
                            combined_bytes.extend_from_slice(unq.as_bytes());
                        }
                    }
                    if let Some((cs, payload)) = split_rfc2231_charset_prefix_bytes(&combined_bytes)
                    {
                        if !payload.is_empty() {
                            cands.extend(decode_rfc2231_charset_bytes(cs, payload));
                        }
                    } else if !combined_bytes.is_empty() {
                        cands.push(String::from_utf8_lossy(&combined_bytes).into_owned());
                    }
                }
            }
        }
        cands
    };

    // Strict clean-key continuations (`cont_strict`), immune to CFWS-decorated
    // key decoys like `boundary*(c1)=` or `boundary *0=BAD`.
    push_into(
        &mut out.cont_strict,
        &mut seen_cont,
        assemble_go_map(&strict_secs.plain_canon, &strict_secs.ext_canon),
    );
    if strict_secs.saw_leading_zero {
        push_into(
            &mut out.cont_strict,
            &mut seen_cont,
            assemble_go_map(&strict_secs.plain_lz, &strict_secs.ext_lz),
        );
    }
    push_into(
        &mut out.cont_strict,
        &mut seen_cont,
        assemble_python(&strict_secs.all_sections),
    );

    if saw_relaxed_section {
        push_into(
            &mut out.relaxed,
            &mut seen_relaxed,
            assemble_go_map(&all_secs.plain_canon, &all_secs.ext_canon),
        );
        if all_secs.saw_leading_zero {
            push_into(
                &mut out.relaxed,
                &mut seen_relaxed,
                assemble_go_map(&all_secs.plain_lz, &all_secs.ext_lz),
            );
        }
        push_into(
            &mut out.relaxed,
            &mut seen_relaxed,
            assemble_python(&all_secs.all_sections),
        );
    }

    out
}

/// RFC 9110 §5.6.2 `tchar` token byte.
#[inline]
fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Four-way classification of a `boundary=` parameter value so strict RFC 9110
/// tokens/quoted-strings (including `>70`-byte valid tokens), valid quoted
/// values with edge spaces (`boundary="REAL "`), clean leading-whitespace
/// values (`boundary= REAL`), and malformed/CFWS/tspecial values (`boundary=f1@`,
/// `boundary=(c)f1`, `boundary=" "`) never evict one another.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BoundaryValueClass {
    Strict,
    QuotedWithEdgeSpace,
    LeadingWsClean,
    Relaxed,
}

fn classify_rfc9110_boundary_value(raw: &str) -> BoundaryValueClass {
    if raw.is_empty() {
        return BoundaryValueClass::Relaxed;
    }
    let has_leading_ws = raw.as_bytes()[0].is_ascii_whitespace();
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return BoundaryValueClass::Relaxed;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut escaped = false;
        let mut unescaped_len = 0usize;
        let mut has_non_ws = false;
        let mut first_byte = 0u8;
        let mut last_byte = 0u8;
        for (idx, b) in rest.bytes().enumerate() {
            if escaped {
                escaped = false;
                if unescaped_len == 0 {
                    first_byte = b;
                }
                if !b.is_ascii_whitespace() {
                    has_non_ws = true;
                }
                unescaped_len += 1;
                last_byte = b;
                continue;
            }
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                if !rest[idx + 1..].is_empty() || unescaped_len == 0 || !has_non_ws {
                    return BoundaryValueClass::Relaxed;
                }
                if has_leading_ws {
                    return BoundaryValueClass::LeadingWsClean;
                }
                if first_byte == b' ' || last_byte == b' ' {
                    return BoundaryValueClass::QuotedWithEdgeSpace;
                }
                return BoundaryValueClass::Strict;
            } else if (b < 0x20 && b != b'\t') || b == 0x7f {
                return BoundaryValueClass::Relaxed;
            } else {
                if unescaped_len == 0 {
                    first_byte = b;
                }
                if !b.is_ascii_whitespace() {
                    has_non_ws = true;
                }
                unescaped_len += 1;
                last_byte = b;
            }
        }
        BoundaryValueClass::Relaxed
    } else if trimmed.bytes().all(is_rfc9110_tchar) {
        if has_leading_ws {
            BoundaryValueClass::LeadingWsClean
        } else {
            BoundaryValueClass::Strict
        }
    } else {
        BoundaryValueClass::Relaxed
    }
}

fn is_strict_rfc9110_boundary_value(raw: &str) -> bool {
    classify_rfc9110_boundary_value(raw) == BoundaryValueClass::Strict
}

/// Per-tier deduplicated boundary group collector so no lower-priority or
/// lower-cap tier can ever poison a higher-priority tier's `seen` set.
#[derive(Default)]
struct BoundaryTierPool {
    seen: HashSet<String>,
    groups: Vec<Vec<String>>,
}

impl BoundaryTierPool {
    fn push_value(&mut self, raw_val: &str) {
        self.push_group(unquote_param_values(raw_val));
    }

    fn push_group(&mut self, cands: Vec<String>) {
        let mut group = Vec::new();
        for boundary in cands {
            if !boundary.is_empty() && self.seen.insert(boundary.clone()) {
                group.push(boundary.clone());
            }
            // Python `email` `get_boundary()` applies `.rstrip()` on quoted
            // boundaries (e.g. `boundary="REAL "` -> `REAL`).
            let rtrimmed = boundary.trim_end();
            if !rtrimmed.is_empty()
                && rtrimmed.len() < boundary.len()
                && self.seen.insert(rtrimmed.to_string())
            {
                group.push(rtrimmed.to_string());
            }
        }
        if !group.is_empty() {
            self.groups.push(group);
        }
    }
}

/// Maximum number of distinct candidate multipart boundary parameters scanned
/// per request body in Tier 0 (`strict_primary`), capping worst-case body
/// scanning to `O(N)` even under flooded `Content-Type` headers.
const MAX_MULTIPART_BOUNDARIES: usize = 16;

/// Extracted candidate multipart boundaries partitioned into fully isolated,
/// per-tier-deduplicated pools so neither `boundary =` / `boundary(c)=` /
/// `boundary= f1` / `boundary=" "` / uppercase `BOUNDARY=` decoys, cross-mode
/// `seen` poisoning, cross-slice RFC 2231 eviction, whitespace pseudo-params,
/// nor quote-parity decoys can evict a genuine boundary.
struct MultipartBoundaryTiers {
    strict_primary: Vec<Vec<String>>,
    lowercase_boundary_primary: Vec<Vec<String>>,
    php_raw_strstr: Vec<Vec<String>>,
    tomcat_comma: Vec<Vec<String>>,
    quoted_ws_primary: Vec<Vec<String>>,
    leading_ws_primary: Vec<Vec<String>>,
    exact_relaxed_primary: Vec<Vec<String>>,
    cfws_relaxed_primary: Vec<Vec<String>>,
    v3_cfws_strict: Vec<Vec<String>>,
    v3_cfws_relaxed: Vec<Vec<String>>,
    noesc_cfws_strict: Vec<Vec<String>>,
    noesc_cfws_relaxed: Vec<Vec<String>>,
    noesc_quoted_strict: Vec<Vec<String>>,
    noesc_quoted_relaxed: Vec<Vec<String>>,
    quoted_strict: Vec<Vec<String>>,
    quoted_relaxed: Vec<Vec<String>>,
    v3_quoted_strict: Vec<Vec<String>>,
    v3_quoted_relaxed: Vec<Vec<String>>,
    rfc2231_cfws_cont: Vec<Vec<String>>,
    rfc2231_cfws_ext: Vec<Vec<String>>,
    rfc2231_quoted_cont: Vec<Vec<String>>,
    rfc2231_quoted_ext: Vec<Vec<String>>,
    rfc2231_noesc_cont: Vec<Vec<String>>,
    rfc2231_noesc_ext: Vec<Vec<String>>,
    rfc2231_relaxed: Vec<Vec<String>>,
    ws_strict: Vec<Vec<String>>,
    ws_relaxed: Vec<Vec<String>>,
    anomaly_clean: Vec<Vec<String>>,
    anomaly_dirty: Vec<Vec<String>>,
    parity_clean: Vec<Vec<String>>,
    parity_dirty: Vec<Vec<String>>,
    closed_eq_clean: Vec<Vec<String>>,
    closed_eq_dirty: Vec<Vec<String>>,
    tail_clean: Vec<Vec<String>>,
    tail_dirty: Vec<Vec<String>>,
}

/// Extract candidate multipart boundary tokens from a `Content-Type` header
/// value into isolated per-parameter tiers in `O(P)` time.
fn extract_all_multipart_boundaries(content_type: &str) -> MultipartBoundaryTiers {
    let mut strict_primary = BoundaryTierPool::default();
    let mut lowercase_boundary_primary = BoundaryTierPool::default();
    let mut php_raw_strstr = BoundaryTierPool::default();
    let mut tomcat_comma = BoundaryTierPool::default();
    let mut quoted_ws_primary = BoundaryTierPool::default();
    let mut leading_ws_primary = BoundaryTierPool::default();
    let mut exact_relaxed_primary = BoundaryTierPool::default();
    let mut cfws_relaxed_primary = BoundaryTierPool::default();
    let mut v3_cfws_strict = BoundaryTierPool::default();
    let mut v3_cfws_relaxed = BoundaryTierPool::default();
    let mut noesc_cfws_strict = BoundaryTierPool::default();
    let mut noesc_cfws_relaxed = BoundaryTierPool::default();
    let mut noesc_quoted_strict = BoundaryTierPool::default();
    let mut noesc_quoted_relaxed = BoundaryTierPool::default();
    let mut quoted_strict = BoundaryTierPool::default();
    let mut quoted_relaxed = BoundaryTierPool::default();
    let mut v3_quoted_strict = BoundaryTierPool::default();
    let mut v3_quoted_relaxed = BoundaryTierPool::default();
    let mut rfc2231_cfws_cont = BoundaryTierPool::default();
    let mut rfc2231_cfws_ext = BoundaryTierPool::default();
    let mut rfc2231_quoted_cont = BoundaryTierPool::default();
    let mut rfc2231_quoted_ext = BoundaryTierPool::default();
    let mut rfc2231_noesc_cont = BoundaryTierPool::default();
    let mut rfc2231_noesc_ext = BoundaryTierPool::default();
    let mut rfc2231_relaxed = BoundaryTierPool::default();
    let mut ws_strict = BoundaryTierPool::default();
    let mut ws_relaxed = BoundaryTierPool::default();
    let mut anomaly_clean = BoundaryTierPool::default();
    let mut anomaly_dirty = BoundaryTierPool::default();
    let mut parity_clean = BoundaryTierPool::default();
    let mut parity_dirty = BoundaryTierPool::default();
    let mut closed_eq_clean = BoundaryTierPool::default();
    let mut closed_eq_dirty = BoundaryTierPool::default();
    let mut tail_clean = BoundaryTierPool::default();
    let mut tail_dirty = BoundaryTierPool::default();

    let php_cands = extract_php_rfc1867_boundaries(content_type);
    if !php_cands.is_empty() {
        php_raw_strstr.push_group(php_cands);
    }

    let push_split_params = |params: &[&str],
                             cfws_only_split: bool,
                             skip_spans: Option<&HashSet<(usize, usize)>>,
                             strict_pool: &mut BoundaryTierPool,
                             relaxed_pool: &mut BoundaryTierPool| {
        for &param in params {
            if let Some(skip) = skip_spans {
                if skip.contains(&(param.as_ptr() as usize, param.len())) {
                    continue;
                }
            }
            let split = if cfws_only_split {
                split_param_key_val_cfws(param)
            } else {
                split_param_key_val_cfws(param).or_else(|| param.split_once('='))
            };
            let Some((k, v)) = split else {
                continue;
            };
            if !strip_rfc2045_cfws(k).eq_ignore_ascii_case("boundary") {
                continue;
            }
            if is_strict_rfc9110_param_name(k, "boundary") && is_strict_rfc9110_boundary_value(v) {
                strict_pool.push_value(v);
            } else {
                relaxed_pool.push_value(v);
            }
        }
    };

    if let Some(b) = crate::variables::extract_multipart_boundary(content_type) {
        strict_primary.push_group(vec![b]);
    }
    let tiers = collect_header_param_candidates(content_type);

    // Track exact byte spans emitted by `rfc_cfws_primary` so secondary modes
    // (`noesc_*`, `rfc_quoted`, `tomcat_comma`) only consume their bounded
    // slots on parameters newly uncovered beyond `rfc_cfws_primary`.
    let rfc_cfws_spans: HashSet<(usize, usize)> = tiers
        .rfc_cfws_primary
        .iter()
        .map(|s| (s.as_ptr() as usize, s.len()))
        .collect();

    // Apache Tomcat / Commons FileUpload comma-delimited parameters
    // (`multipart/form-data,boundary=REAL` and `multipart/form-data; x=1,boundary=REAL`).
    if content_type.contains(',') {
        let comma_params = split_header_params_comma(content_type);
        for &param in &comma_params {
            if rfc_cfws_spans.contains(&(param.as_ptr() as usize, param.len())) {
                continue;
            }
            if let Some((k, v)) = split_param_key_val_cfws(param).or_else(|| param.split_once('='))
            {
                if strip_rfc2045_cfws(k).eq_ignore_ascii_case("boundary") {
                    tomcat_comma.push_value(v);
                }
            }
        }
        let decoded_comma = decode_rfc2231_param_groups(&comma_params, "boundary");
        for group in decoded_comma
            .cont_strict
            .into_iter()
            .chain(decoded_comma.ext_strict)
            .chain(decoded_comma.relaxed)
        {
            tomcat_comma.push_group(group);
        }
    }

    for &param in &tiers.rfc_cfws_primary {
        let Some((k, v)) = split_param_key_val_cfws(param) else {
            continue;
        };
        let stripped_k = strip_rfc2045_cfws(k);
        if !stripped_k.eq_ignore_ascii_case("boundary") {
            continue;
        }
        // PHP `main/rfc1867.c:743-754` prefers exact uncommented lowercase
        // `"boundary"` before falling back to case-insensitive search; isolate
        // it so uppercase `BOUNDARY=` or commented `boundary(c)=` decoys can
        // never evict exact lowercase `boundary=`.
        let strict_key = is_strict_rfc9110_param_name(k, "boundary");
        if strict_key && k.trim_start_matches([' ', '\t']) == "boundary" {
            lowercase_boundary_primary.push_value(v);
        }
        if !strict_key {
            cfws_relaxed_primary.push_value(v);
            continue;
        }
        match classify_rfc9110_boundary_value(v) {
            BoundaryValueClass::Strict => strict_primary.push_value(v),
            BoundaryValueClass::QuotedWithEdgeSpace => quoted_ws_primary.push_value(v),
            BoundaryValueClass::LeadingWsClean => leading_ws_primary.push_value(v),
            BoundaryValueClass::Relaxed => exact_relaxed_primary.push_value(v),
        }
    }

    push_split_params(
        &tiers.v3_cfws_primary,
        true,
        None,
        &mut v3_cfws_strict,
        &mut v3_cfws_relaxed,
    );
    push_split_params(
        &tiers.noesc_cfws_primary,
        false,
        Some(&rfc_cfws_spans),
        &mut noesc_cfws_strict,
        &mut noesc_cfws_relaxed,
    );
    push_split_params(
        &tiers.noesc_quoted_primary,
        false,
        Some(&rfc_cfws_spans),
        &mut noesc_quoted_strict,
        &mut noesc_quoted_relaxed,
    );
    push_split_params(
        &tiers.rfc_quoted_primary,
        false,
        Some(&rfc_cfws_spans),
        &mut quoted_strict,
        &mut quoted_relaxed,
    );
    push_split_params(
        &tiers.v3_quoted_primary,
        false,
        Some(&rfc_cfws_spans),
        &mut v3_quoted_strict,
        &mut v3_quoted_relaxed,
    );
    push_split_params(
        &tiers.ws_fallback,
        false,
        None,
        &mut ws_strict,
        &mut ws_relaxed,
    );
    push_split_params(
        &tiers.anomaly_fallback,
        false,
        None,
        &mut anomaly_clean,
        &mut anomaly_dirty,
    );
    push_split_params(
        &tiers.parity_fallback,
        false,
        None,
        &mut parity_clean,
        &mut parity_dirty,
    );
    push_split_params(
        &tiers.closed_eq_fallback,
        false,
        None,
        &mut closed_eq_clean,
        &mut closed_eq_dirty,
    );
    push_split_params(
        &tiers.tail_fallback,
        false,
        None,
        &mut tail_clean,
        &mut tail_dirty,
    );

    // Decode RFC 2231 `boundary*=` and `boundary*0`..`boundary*N` continuations
    // per slice family (CFWS, comment-agnostic quoted, and noesc) into separate
    // isolated pools so slice 0 (`rfc_cfws`) and slices 4-5 (`noesc_*`) can
    // never evict slice 2 (`rfc_quoted`, e.g. Werkzeug/Flask).
    for slice in [
        tiers.rfc_cfws_primary.as_slice(),
        tiers.v3_cfws_primary.as_slice(),
    ] {
        let decoded = decode_rfc2231_param_groups(slice, "boundary");
        for group in decoded.cont_strict {
            rfc2231_cfws_cont.push_group(group);
        }
        for group in decoded.ext_strict {
            rfc2231_cfws_ext.push_group(group);
        }
        for group in decoded.relaxed {
            rfc2231_relaxed.push_group(group);
        }
    }
    for slice in [
        tiers.rfc_quoted_primary.as_slice(),
        tiers.v3_quoted_primary.as_slice(),
    ] {
        let decoded = decode_rfc2231_param_groups(slice, "boundary");
        for group in decoded.cont_strict {
            rfc2231_quoted_cont.push_group(group);
        }
        for group in decoded.ext_strict {
            rfc2231_quoted_ext.push_group(group);
        }
        for group in decoded.relaxed {
            rfc2231_relaxed.push_group(group);
        }
    }
    for slice in [
        tiers.noesc_cfws_primary.as_slice(),
        tiers.noesc_quoted_primary.as_slice(),
    ] {
        let decoded = decode_rfc2231_param_groups(slice, "boundary");
        for group in decoded.cont_strict {
            rfc2231_noesc_cont.push_group(group);
        }
        for group in decoded.ext_strict {
            rfc2231_noesc_ext.push_group(group);
        }
        for group in decoded.relaxed {
            rfc2231_relaxed.push_group(group);
        }
    }
    for slice in [
        tiers.ws_fallback.as_slice(),
        tiers.anomaly_fallback.as_slice(),
        tiers.parity_fallback.as_slice(),
        tiers.closed_eq_fallback.as_slice(),
        tiers.tail_fallback.as_slice(),
    ] {
        let decoded = decode_rfc2231_param_groups(slice, "boundary");
        for group in decoded
            .cont_strict
            .into_iter()
            .chain(decoded.ext_strict)
            .chain(decoded.relaxed)
        {
            rfc2231_relaxed.push_group(group);
        }
    }
    let all_params: Vec<&str> = tiers
        .rfc_cfws_primary
        .iter()
        .chain(tiers.v3_cfws_primary.iter())
        .chain(tiers.noesc_cfws_primary.iter())
        .chain(tiers.noesc_quoted_primary.iter())
        .chain(tiers.rfc_quoted_primary.iter())
        .chain(tiers.v3_quoted_primary.iter())
        .chain(tiers.ws_fallback.iter())
        .chain(tiers.anomaly_fallback.iter())
        .chain(tiers.parity_fallback.iter())
        .chain(tiers.closed_eq_fallback.iter())
        .chain(tiers.tail_fallback.iter())
        .copied()
        .collect();
    let decoded_all = decode_rfc2231_param_groups(&all_params, "boundary");
    for group in decoded_all
        .cont_strict
        .into_iter()
        .chain(decoded_all.ext_strict)
        .chain(decoded_all.relaxed)
    {
        rfc2231_relaxed.push_group(group);
    }

    MultipartBoundaryTiers {
        strict_primary: strict_primary.groups,
        lowercase_boundary_primary: lowercase_boundary_primary.groups,
        php_raw_strstr: php_raw_strstr.groups,
        tomcat_comma: tomcat_comma.groups,
        quoted_ws_primary: quoted_ws_primary.groups,
        leading_ws_primary: leading_ws_primary.groups,
        exact_relaxed_primary: exact_relaxed_primary.groups,
        cfws_relaxed_primary: cfws_relaxed_primary.groups,
        v3_cfws_strict: v3_cfws_strict.groups,
        v3_cfws_relaxed: v3_cfws_relaxed.groups,
        noesc_cfws_strict: noesc_cfws_strict.groups,
        noesc_cfws_relaxed: noesc_cfws_relaxed.groups,
        noesc_quoted_strict: noesc_quoted_strict.groups,
        noesc_quoted_relaxed: noesc_quoted_relaxed.groups,
        quoted_strict: quoted_strict.groups,
        quoted_relaxed: quoted_relaxed.groups,
        v3_quoted_strict: v3_quoted_strict.groups,
        v3_quoted_relaxed: v3_quoted_relaxed.groups,
        rfc2231_cfws_cont: rfc2231_cfws_cont.groups,
        rfc2231_cfws_ext: rfc2231_cfws_ext.groups,
        rfc2231_quoted_cont: rfc2231_quoted_cont.groups,
        rfc2231_quoted_ext: rfc2231_quoted_ext.groups,
        rfc2231_noesc_cont: rfc2231_noesc_cont.groups,
        rfc2231_noesc_ext: rfc2231_noesc_ext.groups,
        rfc2231_relaxed: rfc2231_relaxed.groups,
        ws_strict: ws_strict.groups,
        ws_relaxed: ws_relaxed.groups,
        anomaly_clean: anomaly_clean.groups,
        anomaly_dirty: anomaly_dirty.groups,
        parity_clean: parity_clean.groups,
        parity_dirty: parity_dirty.groups,
        closed_eq_clean: closed_eq_clean.groups,
        closed_eq_dirty: closed_eq_dirty.groups,
        tail_clean: tail_clean.groups,
        tail_dirty: tail_dirty.groups,
    }
}

/// Unfold continuation lines (any C `isspace`: SP, HTAB, VT, FF, matching
/// `variables/multipart.rs`, plus colon-less continuation lines matching PHP
/// `main/rfc1867.c:427-441`) and extract ALL candidate field names (`name=`,
/// RFC 5987 `name*=`, RFC 2231 `name*0`/`name*0*` continuations, RFC 2047
/// Split a header block on `\r\n`, `\n`, and standalone `\r` (Werkzeug).
fn split_header_lines_any(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start <= bytes.len() {
        let Some(rel) = wafi_common::find::byte2(b'\r', b'\n', &bytes[start..]) else {
            lines.push(&text[start..]);
            break;
        };
        let end = start + rel;
        lines.push(&text[start..end]);
        if bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n') {
            start = end + 2;
        } else {
            start = end + 1;
        }
        if start == bytes.len() {
            break;
        }
    }
    lines
}

/// Trim leading and trailing bytes `<= 0x20` (matching Java `String.trim()`
/// used by Apache Tomcat `FileUploadBase.parseHeaders`).
#[inline]
fn trim_java_ctrl_and_space_bytes(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first <= 0x20 {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last <= 0x20 {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

/// Unfold continuation lines and extract ALL candidate field names (`name=`,
/// RFC 5987 `name*=`, RFC 2231 `name*0`/`name*0*` continuations, RFC 2047
/// `=?...?=`, Tomcat comma-delimited params, and trimmed names) across ALL
/// `Content-Disposition` headers in a part in `O(P)` time.
fn extract_multipart_field_names(headers: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(headers);
    let mut seen: HashSet<String> = HashSet::new();
    let mut names = Vec::new();
    let mut push_unique = |cand: String| {
        if !cand.is_empty() && seen.insert(cand.clone()) {
            names.push(cand.clone());
        }
        // Apache Tomcat / Commons FileUpload (`FileUploadBase.java:192`) trims
        // leading and trailing `<= 0x20` characters from extracted `name` values.
        let trimmed = cand.trim_matches(|c: char| c <= ' ' || c.is_whitespace());
        if !trimmed.is_empty() && trimmed.len() < cand.len() && seen.insert(trimmed.to_string()) {
            names.push(trimmed.to_string());
        }
    };

    let mut extract_from_lines = |lines: &[&str], fold_vt_ff: bool| {
        let mut run_pass = |fold_colonless: bool| {
            let mut logical_lines: Vec<String> = Vec::new();
            for &line in lines {
                let starts_fold = line.bytes().next().is_some_and(|b| {
                    matches!(b, b' ' | b'\t') || (fold_vt_ff && matches!(b, 0x0b | 0x0c))
                });
                if !line.is_empty() && (starts_fold || (fold_colonless && !line.contains(':'))) {
                    if let Some(last) = logical_lines.last_mut() {
                        last.push(' ');
                        last.push_str(if fold_vt_ff {
                            line.trim_start_matches([' ', '\t', '\x0b', '\x0c'])
                        } else {
                            line.trim_start_matches([' ', '\t'])
                        });
                        continue;
                    }
                }
                logical_lines.push(line.to_string());
            }
            for line in logical_lines {
                let Some((hdr_name, hdr_val)) = line.split_once(':') else {
                    continue;
                };
                if !hdr_name
                    .trim_matches(|c: char| c <= ' ' || c.is_whitespace())
                    .eq_ignore_ascii_case("content-disposition")
                {
                    continue;
                }
                let tiers = collect_header_param_candidates(hdr_val);
                let comma_params = if hdr_val.contains(',') {
                    split_header_params_comma(hdr_val)
                } else {
                    Vec::new()
                };
                let tier_slices: [&[&str]; 12] = [
                    tiers.rfc_cfws_primary.as_slice(),
                    tiers.v3_cfws_primary.as_slice(),
                    tiers.noesc_cfws_primary.as_slice(),
                    tiers.noesc_quoted_primary.as_slice(),
                    tiers.rfc_quoted_primary.as_slice(),
                    tiers.v3_quoted_primary.as_slice(),
                    comma_params.as_slice(),
                    tiers.ws_fallback.as_slice(),
                    tiers.anomaly_fallback.as_slice(),
                    tiers.parity_fallback.as_slice(),
                    tiers.closed_eq_fallback.as_slice(),
                    tiers.tail_fallback.as_slice(),
                ];
                // Decode RFC 2231 `name*` / `name*0..N` per isolated tier FIRST so
                // divergent modes (e.g. `noesc_cfws` seeing `filename="x\"; name*0=BAD; y=\""`)
                // can never poison `rfc_cfws`'s `name*0=pass; name*1=word` assembly.
                for slice in tier_slices {
                    let decoded = decode_rfc2231_param_groups(slice, "name");
                    for group in decoded
                        .cont_strict
                        .into_iter()
                        .chain(decoded.ext_strict)
                        .chain(decoded.relaxed)
                    {
                        for name in group {
                            push_unique(name);
                        }
                    }
                }
                let all_params: Vec<&str> =
                    tier_slices.iter().flat_map(|s| s.iter().copied()).collect();
                for &param in &all_params {
                    let Some((k, v)) =
                        split_param_key_val_cfws(param).or_else(|| param.split_once('='))
                    else {
                        continue;
                    };
                    let key = strip_rfc2045_cfws(k);
                    if key.eq_ignore_ascii_case("name") {
                        for name in unquote_param_values(v) {
                            push_unique(name);
                        }
                    }
                }
                let decoded_all = decode_rfc2231_param_groups(&all_params, "name");
                for group in decoded_all
                    .cont_strict
                    .into_iter()
                    .chain(decoded_all.ext_strict)
                    .chain(decoded_all.relaxed)
                {
                    for name in group {
                        push_unique(name);
                    }
                }
            }
        };
        // Run standard RFC 822 SP/HTAB folding first so a following colon-less
        // junk line (e.g. `name=password\r\nx`) cannot mutate the field name
        // under Go/Python/FastAPI/busboy/Werkzeug; if any non-first non-folded
        // line lacks `:`, also run PHP `rfc1867.c` colon-less folding.
        run_pass(false);
        let has_colonless_cont = lines.iter().skip(1).any(|line| {
            !line.is_empty()
                && !line.bytes().next().is_some_and(|b| {
                    matches!(b, b' ' | b'\t') || (fold_vt_ff && matches!(b, 0x0b | 0x0c))
                })
                && !line.contains(':')
        });
        if has_colonless_cont {
            run_pass(true);
        }
    };

    let any_lines = split_header_lines_any(&text);
    extract_from_lines(&any_lines, false);

    // Inspect raw header bytes once for control-folding (`\x0b`/`\x0c`) and
    // bare `\r` or bare `\n` line breaks so clean CRLF headers do zero extra work.
    let mut has_vt_ff = false;
    let mut has_bare_cr = false;
    let mut has_bare_lf = false;
    let mut i = 0usize;
    while i < headers.len() {
        match headers[i] {
            0x0b | 0x0c => has_vt_ff = true,
            b'\r' => {
                if headers.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                has_bare_cr = true;
            }
            b'\n' => has_bare_lf = true,
            _ => {}
        }
        i += 1;
    }
    if has_vt_ff {
        // C `isspace` unfolding (PHP/libmodsecurity): `\x0b`/`\x0c` fold lines
        // such as `\x0bfilename="a:b"; name="password"` onto `Content-Disposition`.
        extract_from_lines(&any_lines, true);
    }
    if has_bare_cr {
        // LF-only line splitting (PHP/Go/Python): bare `\r` inside a quoted
        // filename (`filename="foo\rbar:baz"; name="password"`) does not split
        // the `Content-Disposition` header.
        let lf_lines: Vec<&str> = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        extract_from_lines(&lf_lines, has_vt_ff);
    }
    if has_bare_cr || has_bare_lf {
        // Strict CRLF line splitting (Apache Tomcat): neither bare `\n` nor
        // bare `\r` inside a header value splits `Content-Disposition`.
        let crlf_lines: Vec<&str> = text.split("\r\n").collect();
        extract_from_lines(&crlf_lines, false);
    }

    names
}

/// Find the first LF-terminated blank line (`\n\n`, `\r\n\n`, or `\n\r\n`,
/// ignoring bare `\r\r` lines) inside a multipart part so PHP/Go/Python LF-only
/// header-body splits cannot be masked by an earlier bare `\r\r` decoy.
fn find_multipart_lf_header_body_split(part: &[u8]) -> Option<(usize, usize)> {
    let mut pos = 0usize;
    let mut prev_was_cr = false;
    while let Some(rel) = wafi_common::find::byte2(b'\r', b'\n', &part[pos..]) {
        let line_end = pos + rel;
        let (next, is_lf_term, cur_is_cr) =
            if part[line_end] == b'\r' && part.get(line_end + 1) == Some(&b'\n') {
                (line_end + 2, true, false)
            } else if part[line_end] == b'\n' {
                (line_end + 1, true, false)
            } else {
                (line_end + 1, false, true)
            };
        if line_end == pos && is_lf_term && !prev_was_cr {
            return Some((pos, next));
        }
        prev_was_cr = cur_is_cr;
        pos = next;
    }
    None
}

/// Find the header/body split inside a multipart part by scanning line-by-line
/// for the first blank line (`\r\n`, `\n`, or bare `\r` as accepted by
/// Werkzeug).
fn find_multipart_header_body_split(part: &[u8]) -> Option<(usize, usize)> {
    let mut pos = 0;
    while let Some(rel) = wafi_common::find::byte2(b'\r', b'\n', &part[pos..]) {
        let line_end = pos + rel;
        let next = if part[line_end] == b'\r' && part.get(line_end + 1) == Some(&b'\n') {
            line_end + 2
        } else {
            line_end + 1
        };
        if line_end == pos {
            return Some((pos, next));
        }
        pos = next;
    }
    None
}

/// Find the first strict CRLF header/body split (`\r\n\r\n`, or leading
/// `\r\n`) inside a multipart part (matching Apache Tomcat `MultipartStream`
/// `HEADER_SEPARATOR = "\r\n\r\n"` so an earlier bare `\n\n` in a malformed
/// header cannot hide a later `Content-Disposition` header).
fn find_multipart_strict_crlf_header_body_split(part: &[u8]) -> Option<(usize, usize)> {
    if part.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    wafi_common::find::sub(part, b"\r\n\r\n").map(|pos| (pos, pos + 4))
}

/// Multipart body redactor across all candidate `Content-Type` headers,
/// reading structure from immutable `raw` and writing `*` masks into `out`:
/// applies `variables/multipart.rs` spans first, then scans up to
/// `MAX_MULTIPART_BOUNDARIES` deduplicated Tier-0 strict RFC 9110 boundary
/// parameter groups (head + tail) plus dedicated per-parameter-capped head and
/// tail pools for CFWS-relaxed, RFC 7578 `\"`, comment-agnostic, RFC 2231,
/// whitespace, anomaly, and quote-parity candidates.
fn mask_multipart_bodies_into(
    raw: &[u8],
    out: &mut [u8],
    content_types: &[&str],
    matcher: &SanitiseArgMatcher,
) {
    if raw.len() != out.len() || matcher.is_empty() || content_types.is_empty() {
        return;
    }
    let head_cap = MAX_MULTIPART_BOUNDARIES / 2;
    let tail_cap = MAX_MULTIPART_BOUNDARIES - head_cap;
    // Apply `variables/multipart.rs` spans for the first and last `Content-Type`
    // declarations (bounded by `MAX_MULTIPART_BOUNDARIES`).
    let mut parsed_ct: HashSet<usize> = HashSet::new();
    for (idx, &ct) in content_types
        .iter()
        .enumerate()
        .take(head_cap)
        .chain(content_types.iter().enumerate().rev().take(tail_cap))
    {
        if parsed_ct.insert(idx) {
            let mp = crate::variables::parse_multipart(ct, raw, None);
            if !mp.value_spans.is_empty() {
                mask_multipart_spans_in_place(out, &mp.value_spans, matcher);
            }
        }
    }
    // Cap variants per merged group at 64 so Tomcat RFC 2047, Werkzeug `%22`
    // with `trim_end` twins, and RFC 2231 Go/Python fanouts (up to 48) are
    // never truncated while staying strictly `O(1)` per group in the single
    // `O(|raw|)` body pass.
    const MAX_VARIANTS_PER_GROUP: usize = 64;
    let push_groups =
        |groups: Vec<Vec<String>>, pool: &mut Vec<Vec<String>>, cap: usize, rev: bool| {
            let mut add = |g: Vec<String>| {
                if let Some(existing) = pool.iter_mut().find(|e| e[0] == g[0]) {
                    for variant in g {
                        if existing.len() >= MAX_VARIANTS_PER_GROUP {
                            break;
                        }
                        if !existing.contains(&variant) {
                            existing.push(variant);
                        }
                    }
                } else if pool.len() < cap {
                    let mut bounded = g;
                    bounded.truncate(MAX_VARIANTS_PER_GROUP);
                    pool.push(bounded);
                }
            };
            if rev {
                for g in groups.into_iter().rev() {
                    add(g);
                }
            } else {
                for g in groups {
                    add(g);
                }
            }
        };
    let mut strict_head: Vec<Vec<String>> = Vec::new();
    let mut strict_tail: Vec<Vec<String>> = Vec::new();
    let mut lowercase_head: Vec<Vec<String>> = Vec::new();
    let mut lowercase_tail: Vec<Vec<String>> = Vec::new();
    let mut php_raw_head: Vec<Vec<String>> = Vec::new();
    let mut php_raw_tail: Vec<Vec<String>> = Vec::new();
    let mut tomcat_comma_head: Vec<Vec<String>> = Vec::new();
    let mut tomcat_comma_tail: Vec<Vec<String>> = Vec::new();
    let mut quoted_ws_head: Vec<Vec<String>> = Vec::new();
    let mut quoted_ws_tail: Vec<Vec<String>> = Vec::new();
    let mut leading_ws_head: Vec<Vec<String>> = Vec::new();
    let mut leading_ws_tail: Vec<Vec<String>> = Vec::new();
    let mut exact_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut exact_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut v3_cfws_strict_head: Vec<Vec<String>> = Vec::new();
    let mut v3_cfws_strict_tail: Vec<Vec<String>> = Vec::new();
    let mut v3_cfws_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut v3_cfws_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut noesc_cfws_strict_head: Vec<Vec<String>> = Vec::new();
    let mut noesc_cfws_strict_tail: Vec<Vec<String>> = Vec::new();
    let mut noesc_cfws_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut noesc_cfws_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut noesc_quoted_strict_head: Vec<Vec<String>> = Vec::new();
    let mut noesc_quoted_strict_tail: Vec<Vec<String>> = Vec::new();
    let mut noesc_quoted_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut noesc_quoted_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut quoted_strict_head: Vec<Vec<String>> = Vec::new();
    let mut quoted_strict_tail: Vec<Vec<String>> = Vec::new();
    let mut quoted_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut quoted_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut v3_quoted_strict_head: Vec<Vec<String>> = Vec::new();
    let mut v3_quoted_strict_tail: Vec<Vec<String>> = Vec::new();
    let mut v3_quoted_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut v3_quoted_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_cfws_cont_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_cfws_cont_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_cfws_ext_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_cfws_ext_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_quoted_cont_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_quoted_cont_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_quoted_ext_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_quoted_ext_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_noesc_cont_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_noesc_cont_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_noesc_ext_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_noesc_ext_tail: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut rfc2231_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut ws_strict_head: Vec<Vec<String>> = Vec::new();
    let mut ws_strict_tail: Vec<Vec<String>> = Vec::new();
    let mut ws_relaxed_head: Vec<Vec<String>> = Vec::new();
    let mut ws_relaxed_tail: Vec<Vec<String>> = Vec::new();
    let mut clean_fb_head: Vec<Vec<String>> = Vec::new();
    let mut clean_fb_tail: Vec<Vec<String>> = Vec::new();
    let mut dirty_fb_head: Vec<Vec<String>> = Vec::new();
    let mut dirty_fb_tail: Vec<Vec<String>> = Vec::new();
    let mut parity_clean_head: Vec<Vec<String>> = Vec::new();
    let mut parity_clean_tail: Vec<Vec<String>> = Vec::new();
    let mut parity_dirty_head: Vec<Vec<String>> = Vec::new();
    let mut parity_dirty_tail: Vec<Vec<String>> = Vec::new();
    let mut closed_eq_clean_head: Vec<Vec<String>> = Vec::new();
    let mut closed_eq_clean_tail: Vec<Vec<String>> = Vec::new();
    let mut closed_eq_dirty_head: Vec<Vec<String>> = Vec::new();
    let mut closed_eq_dirty_tail: Vec<Vec<String>> = Vec::new();
    let mut tail_clean_head: Vec<Vec<String>> = Vec::new();
    let mut tail_clean_tail: Vec<Vec<String>> = Vec::new();
    let mut tail_dirty_head: Vec<Vec<String>> = Vec::new();
    let mut tail_dirty_tail: Vec<Vec<String>> = Vec::new();

    for &ct in content_types {
        let tiers = extract_all_multipart_boundaries(ct);
        push_groups(tiers.strict_primary, &mut strict_head, head_cap, false);
        push_groups(
            tiers.lowercase_boundary_primary,
            &mut lowercase_head,
            4,
            false,
        );
        push_groups(tiers.php_raw_strstr, &mut php_raw_head, 2, false);
        push_groups(tiers.tomcat_comma, &mut tomcat_comma_head, 2, false);
        push_groups(tiers.quoted_ws_primary, &mut quoted_ws_head, 2, false);
        push_groups(tiers.leading_ws_primary, &mut leading_ws_head, 2, false);
        push_groups(
            tiers.exact_relaxed_primary,
            &mut exact_relaxed_head,
            4,
            false,
        );
        push_groups(tiers.cfws_relaxed_primary, &mut relaxed_head, 2, false);
        push_groups(tiers.v3_cfws_strict, &mut v3_cfws_strict_head, 2, false);
        push_groups(tiers.v3_cfws_relaxed, &mut v3_cfws_relaxed_head, 2, false);
        push_groups(
            tiers.noesc_cfws_strict,
            &mut noesc_cfws_strict_head,
            2,
            false,
        );
        push_groups(
            tiers.noesc_cfws_relaxed,
            &mut noesc_cfws_relaxed_head,
            2,
            false,
        );
        push_groups(
            tiers.noesc_quoted_strict,
            &mut noesc_quoted_strict_head,
            2,
            false,
        );
        push_groups(
            tiers.noesc_quoted_relaxed,
            &mut noesc_quoted_relaxed_head,
            2,
            false,
        );
        push_groups(tiers.quoted_strict, &mut quoted_strict_head, 2, false);
        push_groups(tiers.quoted_relaxed, &mut quoted_relaxed_head, 2, false);
        push_groups(tiers.v3_quoted_strict, &mut v3_quoted_strict_head, 2, false);
        push_groups(
            tiers.v3_quoted_relaxed,
            &mut v3_quoted_relaxed_head,
            2,
            false,
        );
        push_groups(
            tiers.rfc2231_cfws_cont,
            &mut rfc2231_cfws_cont_head,
            4,
            false,
        );
        push_groups(tiers.rfc2231_cfws_ext, &mut rfc2231_cfws_ext_head, 4, false);
        push_groups(
            tiers.rfc2231_quoted_cont,
            &mut rfc2231_quoted_cont_head,
            4,
            false,
        );
        push_groups(
            tiers.rfc2231_quoted_ext,
            &mut rfc2231_quoted_ext_head,
            4,
            false,
        );
        push_groups(
            tiers.rfc2231_noesc_cont,
            &mut rfc2231_noesc_cont_head,
            2,
            false,
        );
        push_groups(
            tiers.rfc2231_noesc_ext,
            &mut rfc2231_noesc_ext_head,
            2,
            false,
        );
        push_groups(tiers.rfc2231_relaxed, &mut rfc2231_relaxed_head, 4, false);
        push_groups(tiers.ws_strict, &mut ws_strict_head, 2, false);
        push_groups(tiers.ws_relaxed, &mut ws_relaxed_head, 2, false);
        push_groups(tiers.anomaly_clean, &mut clean_fb_head, 4, false);
        push_groups(tiers.anomaly_dirty, &mut dirty_fb_head, 2, false);
        push_groups(tiers.parity_clean, &mut parity_clean_head, 4, false);
        push_groups(tiers.parity_dirty, &mut parity_dirty_head, 2, false);
        push_groups(tiers.closed_eq_clean, &mut closed_eq_clean_head, 4, false);
        push_groups(tiers.closed_eq_dirty, &mut closed_eq_dirty_head, 2, false);
        push_groups(tiers.tail_clean, &mut tail_clean_head, 2, false);
        push_groups(tiers.tail_dirty, &mut tail_dirty_head, 2, false);
    }
    for &ct in content_types.iter().rev() {
        let tiers = extract_all_multipart_boundaries(ct);
        push_groups(tiers.strict_primary, &mut strict_tail, tail_cap, true);
        push_groups(
            tiers.lowercase_boundary_primary,
            &mut lowercase_tail,
            4,
            true,
        );
        push_groups(tiers.php_raw_strstr, &mut php_raw_tail, 2, true);
        push_groups(tiers.tomcat_comma, &mut tomcat_comma_tail, 2, true);
        push_groups(tiers.quoted_ws_primary, &mut quoted_ws_tail, 2, true);
        push_groups(tiers.leading_ws_primary, &mut leading_ws_tail, 2, true);
        push_groups(
            tiers.exact_relaxed_primary,
            &mut exact_relaxed_tail,
            4,
            true,
        );
        push_groups(tiers.cfws_relaxed_primary, &mut relaxed_tail, 2, true);
        push_groups(tiers.v3_cfws_strict, &mut v3_cfws_strict_tail, 2, true);
        push_groups(tiers.v3_cfws_relaxed, &mut v3_cfws_relaxed_tail, 2, true);
        push_groups(
            tiers.noesc_cfws_strict,
            &mut noesc_cfws_strict_tail,
            2,
            true,
        );
        push_groups(
            tiers.noesc_cfws_relaxed,
            &mut noesc_cfws_relaxed_tail,
            2,
            true,
        );
        push_groups(
            tiers.noesc_quoted_strict,
            &mut noesc_quoted_strict_tail,
            2,
            true,
        );
        push_groups(
            tiers.noesc_quoted_relaxed,
            &mut noesc_quoted_relaxed_tail,
            2,
            true,
        );
        push_groups(tiers.quoted_strict, &mut quoted_strict_tail, 2, true);
        push_groups(tiers.quoted_relaxed, &mut quoted_relaxed_tail, 2, true);
        push_groups(tiers.v3_quoted_strict, &mut v3_quoted_strict_tail, 2, true);
        push_groups(
            tiers.v3_quoted_relaxed,
            &mut v3_quoted_relaxed_tail,
            2,
            true,
        );
        push_groups(
            tiers.rfc2231_cfws_cont,
            &mut rfc2231_cfws_cont_tail,
            4,
            true,
        );
        push_groups(tiers.rfc2231_cfws_ext, &mut rfc2231_cfws_ext_tail, 4, true);
        push_groups(
            tiers.rfc2231_quoted_cont,
            &mut rfc2231_quoted_cont_tail,
            4,
            true,
        );
        push_groups(
            tiers.rfc2231_quoted_ext,
            &mut rfc2231_quoted_ext_tail,
            4,
            true,
        );
        push_groups(
            tiers.rfc2231_noesc_cont,
            &mut rfc2231_noesc_cont_tail,
            2,
            true,
        );
        push_groups(
            tiers.rfc2231_noesc_ext,
            &mut rfc2231_noesc_ext_tail,
            2,
            true,
        );
        push_groups(tiers.rfc2231_relaxed, &mut rfc2231_relaxed_tail, 4, true);
        push_groups(tiers.ws_strict, &mut ws_strict_tail, 2, true);
        push_groups(tiers.ws_relaxed, &mut ws_relaxed_tail, 2, true);
        push_groups(tiers.anomaly_clean, &mut clean_fb_tail, 4, true);
        push_groups(tiers.anomaly_dirty, &mut dirty_fb_tail, 2, true);
        push_groups(tiers.parity_clean, &mut parity_clean_tail, 4, true);
        push_groups(tiers.parity_dirty, &mut parity_dirty_tail, 2, true);
        push_groups(tiers.closed_eq_clean, &mut closed_eq_clean_tail, 4, true);
        push_groups(tiers.closed_eq_dirty, &mut closed_eq_dirty_tail, 2, true);
        push_groups(tiers.tail_clean, &mut tail_clean_tail, 2, true);
        push_groups(tiers.tail_dirty, &mut tail_dirty_tail, 2, true);
    }

    // Round-robin across all isolated pools so group 0 of every primary/fallback
    // pool is placed ahead of group 1 of any single pool (preventing head/tail
    // decoy floods in one pool from starving another pool's fallback slots).
    let pools: [Vec<Vec<String>>; 70] = [
        strict_head,
        strict_tail,
        lowercase_head,
        lowercase_tail,
        php_raw_head,
        php_raw_tail,
        tomcat_comma_head,
        tomcat_comma_tail,
        quoted_ws_head,
        quoted_ws_tail,
        leading_ws_head,
        leading_ws_tail,
        exact_relaxed_head,
        exact_relaxed_tail,
        relaxed_head,
        relaxed_tail,
        v3_cfws_strict_head,
        v3_cfws_strict_tail,
        v3_cfws_relaxed_head,
        v3_cfws_relaxed_tail,
        noesc_cfws_strict_head,
        noesc_cfws_strict_tail,
        noesc_cfws_relaxed_head,
        noesc_cfws_relaxed_tail,
        noesc_quoted_strict_head,
        noesc_quoted_strict_tail,
        noesc_quoted_relaxed_head,
        noesc_quoted_relaxed_tail,
        quoted_strict_head,
        quoted_strict_tail,
        quoted_relaxed_head,
        quoted_relaxed_tail,
        v3_quoted_strict_head,
        v3_quoted_strict_tail,
        v3_quoted_relaxed_head,
        v3_quoted_relaxed_tail,
        rfc2231_cfws_cont_head,
        rfc2231_cfws_cont_tail,
        rfc2231_cfws_ext_head,
        rfc2231_cfws_ext_tail,
        rfc2231_quoted_cont_head,
        rfc2231_quoted_cont_tail,
        rfc2231_quoted_ext_head,
        rfc2231_quoted_ext_tail,
        rfc2231_noesc_cont_head,
        rfc2231_noesc_cont_tail,
        rfc2231_noesc_ext_head,
        rfc2231_noesc_ext_tail,
        rfc2231_relaxed_head,
        rfc2231_relaxed_tail,
        ws_strict_head,
        ws_strict_tail,
        ws_relaxed_head,
        ws_relaxed_tail,
        clean_fb_head,
        clean_fb_tail,
        dirty_fb_head,
        dirty_fb_tail,
        parity_clean_head,
        parity_clean_tail,
        parity_dirty_head,
        parity_dirty_tail,
        closed_eq_clean_head,
        closed_eq_clean_tail,
        closed_eq_dirty_head,
        closed_eq_dirty_tail,
        tail_clean_head,
        tail_clean_tail,
        tail_dirty_head,
        tail_dirty_tail,
    ];
    let mut seen: HashSet<String> = HashSet::new();
    let mut selected: Vec<(usize, String)> = Vec::with_capacity(192);
    let max_groups = pools.iter().map(Vec::len).max().unwrap_or(0);
    for g in 0..max_groups {
        let max_variants = pools
            .iter()
            .filter_map(|p| p.get(g).map(Vec::len))
            .max()
            .unwrap_or(0);
        for v in 0..max_variants {
            for (pool_idx, pool) in pools.iter().enumerate() {
                if let Some(b) = pool.get(g).and_then(|group| group.get(v)) {
                    if seen.insert(b.clone()) {
                        selected.push((pool_idx, b.clone()));
                    }
                }
            }
        }
    }
    mask_multipart_boundaries_single_pass(raw, out, &selected, matcher);
}

#[derive(Default)]
struct ReversedBoundaryTrieNode {
    children: Vec<(u8, usize)>,
    boundary_id: Option<usize>,
}

struct ReversedBoundaryTrie {
    nodes: Vec<ReversedBoundaryTrieNode>,
}

impl ReversedBoundaryTrie {
    fn new() -> Self {
        Self {
            nodes: vec![ReversedBoundaryTrieNode::default()],
        }
    }

    fn insert(&mut self, boundary: &[u8], boundary_id: usize) {
        let mut cur = 0usize;
        for &byte in boundary.iter().rev().chain(b"--".iter()) {
            let next = match self.nodes[cur]
                .children
                .binary_search_by_key(&byte, |&(b, _)| b)
            {
                Ok(idx) => self.nodes[cur].children[idx].1,
                Err(idx) => {
                    let id = self.nodes.len();
                    self.nodes.push(ReversedBoundaryTrieNode::default());
                    self.nodes[cur].children.insert(idx, (byte, id));
                    id
                }
            };
            cur = next;
        }
        self.nodes[cur].boundary_id = Some(boundary_id);
    }

    fn match_suffixes<F>(&self, line: &[u8], mut on_match: F)
    where
        F: FnMut(usize, usize),
    {
        let mut cur = 0usize;
        for (rev_idx, &byte) in line.iter().rev().enumerate() {
            let Ok(idx) = self.nodes[cur]
                .children
                .binary_search_by_key(&byte, |&(b, _)| b)
            else {
                break;
            };
            cur = self.nodes[cur].children[idx].1;
            if let Some(bid) = self.nodes[cur].boundary_id {
                let start_rel = line.len() - 1 - rev_idx;
                on_match(start_rel, bid);
            }
        }
    }
}

fn extend_cd_header_span(
    raw: &[u8],
    start: usize,
    hdr_end: usize,
    mode: MultipartBoundaryLineMode,
) -> usize {
    let mut pos = start;
    let mut first = true;
    while pos < hdr_end {
        let (line_end, next_pos) = match mode {
            MultipartBoundaryLineMode::Lenient => {
                match wafi_common::find::byte2(b'\r', b'\n', &raw[pos..hdr_end]) {
                    Some(off) => {
                        let le = pos + off;
                        let np = if raw[le] == b'\r' && raw.get(le + 1) == Some(&b'\n') {
                            (le + 2).min(hdr_end)
                        } else {
                            le + 1
                        };
                        (le, np)
                    }
                    None => (hdr_end, hdr_end),
                }
            }
            MultipartBoundaryLineMode::LfOrCrlf => {
                match wafi_common::find::byte(b'\n', &raw[pos..hdr_end]) {
                    Some(off) => {
                        let lf = pos + off;
                        let le = if lf > pos && raw[lf - 1] == b'\r' {
                            lf - 1
                        } else {
                            lf
                        };
                        (le, lf + 1)
                    }
                    None => (hdr_end, hdr_end),
                }
            }
            MultipartBoundaryLineMode::StrictCrlf => {
                match wafi_common::find::sub(&raw[pos..hdr_end], b"\r\n") {
                    Some(off) => {
                        let le = pos + off;
                        (le, (le + 2).min(hdr_end))
                    }
                    None => (hdr_end, hdr_end),
                }
            }
        };
        let line = &raw[pos..line_end];
        if !first {
            let starts_fold = line
                .first()
                .is_some_and(|&b| matches!(b, b' ' | b'\t' | 0x0b | 0x0c));
            let has_colon = wafi_common::find::byte(b':', line).is_some();
            if !starts_fold && has_colon {
                return pos;
            }
        }
        first = false;
        pos = next_pos;
    }
    hdr_end
}

fn line_starts_content_disposition(line: &[u8]) -> Option<bool> {
    let name = match wafi_common::find::byte(b':', line) {
        Some(colon) => &line[..colon],
        // Also recognize colon-folded `Content-Disposition\r\n : form-data; ...`
        // accepted by Apache Tomcat and Werkzeug.
        None => line,
    };
    if name.len() < 19 {
        return None;
    }
    let is_cd = if name.is_ascii() {
        trim_java_ctrl_and_space_bytes(name).eq_ignore_ascii_case(b"content-disposition")
    } else {
        String::from_utf8_lossy(name)
            .trim_matches(|c: char| c <= ' ' || c.is_whitespace())
            .eq_ignore_ascii_case("content-disposition")
    };
    if is_cd {
        // Only SP (`0x20`) and HTAB (`0x09`) fold RFC 822 / Tomcat headers;
        // control bytes like `\x0b` / `\x0c` start standalone header names.
        let has_leading_ws = line.first().is_some_and(|&b| matches!(b, b' ' | b'\t'));
        Some(has_leading_ws)
    } else {
        None
    }
}

/// Select up to `total_cap` fallback candidates with per-pool fairness:
/// Pass 1 guarantees the first candidate from every distinct `pool_idx`
/// (preventing high-fanout decoy groups in one pool from evicting another
/// pool's primary boundary), Pass 2 adds the last candidate from each pool
/// (preserving tail winners), and Pass 3 fills remaining capacity from head
/// and tail.
fn select_fair_fallback<T: Copy + PartialEq>(items: &[(usize, T)], total_cap: usize) -> Vec<T> {
    let mut out: Vec<T> = Vec::with_capacity(items.len().min(total_cap));
    let mut seen_first_pool: HashSet<usize> = HashSet::new();
    for &(pool_idx, val) in items {
        if out.len() >= total_cap {
            return out;
        }
        if seen_first_pool.insert(pool_idx) && !out.contains(&val) {
            out.push(val);
        }
    }
    let mut seen_last_pool: HashSet<usize> = HashSet::new();
    for &(pool_idx, val) in items.iter().rev() {
        if out.len() >= total_cap {
            return out;
        }
        if seen_last_pool.insert(pool_idx) && !out.contains(&val) {
            out.push(val);
        }
    }
    let mut lo = 0usize;
    let mut hi = items.len();
    while lo < hi && out.len() < total_cap {
        let val = items[lo].1;
        lo += 1;
        if !out.contains(&val) {
            out.push(val);
            if out.len() >= total_cap {
                break;
            }
        }
        if lo < hi {
            hi -= 1;
            let tail_val = items[hi].1;
            if !out.contains(&tail_val) {
                out.push(tail_val);
            }
        }
    }
    out
}

/// Disjoint per-CD-span memoization cache + path-compressed skip pointers for
/// permanently false spans, bounding total header parsing across all queries
/// on one span list to `<= 2*|raw|`.
struct CdSpanCache {
    full: Vec<Option<bool>>,
    clipped: HashMap<(usize, usize), bool>,
    skip_false: Vec<usize>,
}

impl CdSpanCache {
    fn new(len: usize) -> Self {
        Self {
            full: vec![None; len],
            clipped: HashMap::new(),
            skip_false: (0..len).map(|i| i + 1).collect(),
        }
    }

    fn flush_visited(visited: &mut Vec<usize>, skip: &mut [usize], target: usize) {
        for v in visited.drain(..) {
            skip[v] = target;
        }
    }

    fn check(
        &mut self,
        spans: &[(usize, usize, Option<usize>)],
        raw: &[u8],
        lenient_blanks: &[(usize, usize)],
        matcher: &SanitiseArgMatcher,
        part_start: usize,
        hdr_end: usize,
    ) -> bool {
        let mut idx = spans.partition_point(|&(start, _, _)| start < part_start);
        let mut visited_false: Vec<usize> = Vec::new();
        let mut matched = false;
        while idx < spans.len() {
            let (cd_start, cd_end, leading_ws_min_start) = spans[idx];
            if cd_start >= hdr_end {
                Self::flush_visited(&mut visited_false, &mut self.skip_false, idx);
                break;
            }
            if let Some(min_start) = leading_ws_min_start {
                if part_start < min_start {
                    Self::flush_visited(&mut visited_false, &mut self.skip_false, idx);
                    idx += 1;
                    continue;
                }
            }
            let is_match = if cd_end <= hdr_end {
                if let Some(cached) = self.full[idx] {
                    cached
                } else {
                    let m = extract_multipart_field_names(&raw[cd_start..cd_end])
                        .iter()
                        .any(|name| matcher.matches(name));
                    self.full[idx] = Some(m);
                    m
                }
            } else {
                *self.clipped.entry((idx, hdr_end)).or_insert_with(|| {
                    extract_multipart_field_names(&raw[cd_start..hdr_end])
                        .iter()
                        .any(|name| matcher.matches(name))
                })
            };
            if is_match {
                Self::flush_visited(&mut visited_false, &mut self.skip_false, idx);
                matched = true;
                break;
            }
            if cd_end <= hdr_end && leading_ws_min_start.is_none() {
                // Only path-compress spans that contain no internal lenient
                // blank line (so their full evaluation is invariant across all
                // lenient, LF-only, and strict queries).
                let lb_idx = lenient_blanks.partition_point(|&(bs, _)| bs <= cd_start);
                let has_internal_blank = lenient_blanks
                    .get(lb_idx)
                    .is_some_and(|&(bs, _)| bs < cd_end);
                if !has_internal_blank {
                    visited_false.push(idx);
                    idx = self.skip_false[idx];
                    continue;
                }
            }
            Self::flush_visited(&mut visited_false, &mut self.skip_false, idx);
            idx += 1;
        }
        Self::flush_visited(&mut visited_false, &mut self.skip_false, idx);
        matched
    }
}

/// Mask sensitive multipart fields across ALL candidate `boundaries` in a
/// single `O(|raw|)` body pass (handling `\r\n`, `\n`, and bare `\r` line
/// endings, trailing-whitespace / all-whitespace boundaries, per-pool-fair
/// multiline & >256-byte fallbacks, a reversed trie for non-LF preamble first
/// boundaries, `O(log |raw|)` blank-line lookup, and dual disjoint per-header
/// memoization bounding total `extract_multipart_field_names` work to `<= 4*|raw|`).
fn mask_multipart_boundaries_single_pass(
    raw: &[u8],
    out: &mut [u8],
    boundaries: &[(usize, String)],
    matcher: &SanitiseArgMatcher,
) {
    if raw.len() < 3 || boundaries.is_empty() {
        return;
    }
    // RFC 2046 max boundary is 70 bytes; bound trie entries at 256 bytes so
    // trie construction stays small even on adversarial multi-KB headers.
    const MAX_PREAMBLE_TRIE_BOUNDARY_LEN: usize = 256;
    // Exceeds the 70 boundary pools so every pool is guaranteed at least one
    // fallback slot regardless of variant fanout in other pools.
    const FALLBACK_TOTAL_CAP: usize = 96;
    let mut active: Vec<&[u8]> = Vec::new();
    let mut candidate_map: HashMap<&[u8], usize> = HashMap::new();
    let mut preamble_trie = ReversedBoundaryTrie::new();
    let mut all_long_preamble: Vec<(usize, usize)> = Vec::new();
    let mut all_multiline: Vec<(usize, &str)> = Vec::new();
    let mut cand_trailing_ws: Vec<usize> = Vec::new();
    let mut trie_trailing_ws: Vec<usize> = Vec::new();

    for (pool_idx, b) in boundaries {
        let bytes = b.as_bytes();
        if bytes.is_empty() || bytes.len() + 2 > raw.len() {
            continue;
        }
        if bytes.iter().any(|&c| c == b'\r' || c == b'\n') {
            all_multiline.push((*pool_idx, b.as_str()));
            continue;
        }
        let trailing_ws = bytes
            .iter()
            .rev()
            .take_while(|&&c| matches!(c, b' ' | b'\t'))
            .count();
        let bid = active.len();
        active.push(bytes);
        candidate_map.insert(bytes, bid);
        cand_trailing_ws.push(trailing_ws);
        if bytes.len() <= MAX_PREAMBLE_TRIE_BOUNDARY_LEN {
            preamble_trie.insert(bytes, bid);
            trie_trailing_ws.push(trailing_ws);
        } else {
            all_long_preamble.push((*pool_idx, bid));
        }
    }
    cand_trailing_ws.sort_unstable();
    cand_trailing_ws.dedup();
    trie_trailing_ws.sort_unstable();
    trie_trailing_ws.dedup();

    // Pre-filter fallback pools to candidates whose `--<boundary>` delimiter
    // actually occurs in `raw` before applying `FALLBACK_TOTAL_CAP`, so absent
    // decoy variants from other headers/pools cannot evict real boundaries.
    let present_multiline: Vec<(usize, &str)> = all_multiline
        .into_iter()
        .filter(|&(_, b)| {
            let mut delim = Vec::with_capacity(b.len() + 2);
            delim.extend_from_slice(b"--");
            delim.extend_from_slice(b.as_bytes());
            wafi_common::find::sub(raw, &delim).is_some()
        })
        .collect();
    let present_long_preamble: Vec<(usize, usize)> = all_long_preamble
        .into_iter()
        .filter(|&(_, bid)| {
            let mut delim = Vec::with_capacity(active[bid].len() + 2);
            delim.extend_from_slice(b"--");
            delim.extend_from_slice(active[bid]);
            overlapping_sub_iter(raw, &delim).any(|start| {
                if start == 0 || matches!(raw[start - 1], b'\n' | b'\r') {
                    return false;
                }
                let mut cursor = start + delim.len();
                if raw.get(cursor..cursor + 2) == Some(b"--") {
                    return false;
                }
                while matches!(raw.get(cursor), Some(b' ' | b'\t')) {
                    cursor += 1;
                }
                matches!(raw.get(cursor), Some(b'\r' | b'\n'))
            })
        })
        .collect();

    let multiline_fallback = select_fair_fallback(&present_multiline, FALLBACK_TOTAL_CAP);
    let long_preamble_fallback = select_fair_fallback(&present_long_preamble, FALLBACK_TOTAL_CAP);

    for b in multiline_fallback {
        mask_multipart_for_boundary(raw, out, b, matcher);
    }
    if active.is_empty() {
        return;
    }

    let has_crlf_in_raw = wafi_common::find::sub(raw, b"\r\n").is_some();
    let mut lenient_occ: Vec<Vec<(usize, bool, usize)>> = vec![Vec::new(); active.len()];
    let mut lf_occ: Vec<Vec<(usize, bool, usize)>> = vec![Vec::new(); active.len()];
    let mut strict_occ: Vec<Vec<(usize, bool, usize)>> = if has_crlf_in_raw {
        vec![Vec::new(); active.len()]
    } else {
        Vec::new()
    };
    let mut lenient_no_tw: Vec<Vec<(usize, bool, usize)>> = vec![Vec::new(); active.len()];
    let mut lf_no_tw: Vec<Vec<(usize, bool, usize)>> = vec![Vec::new(); active.len()];
    let mut strict_no_tw: Vec<Vec<(usize, bool, usize)>> = if has_crlf_in_raw {
        vec![Vec::new(); active.len()]
    } else {
        Vec::new()
    };
    let mut saw_extra_tw: Vec<bool> = vec![false; active.len()];
    let mut lenient_blanks: Vec<(usize, usize)> = Vec::new();
    let mut lf_only_blanks: Vec<(usize, usize)> = Vec::new();
    let mut strict_crlf_blanks: Vec<(usize, usize)> = Vec::new();
    // Three primary pairwise-disjoint `Content-Disposition` span lists matching
    // the three blank-line regimes (`cd_spans_crlf`, `cd_spans_lf`,
    // `cd_spans_lenient`), plus mode-matched auxiliary tracks for:
    // - `preamble_fold_*`: parts opened by a mode-matched preamble suffix
    //   (`--B` mid-line) or first-occurrence non-mode line-start boundary; keeps
    //   an open `Content-Disposition:` span alive across folded continuations
    //   (even with `:`) and colon-less continuations when a second preamble
    //   boundary appears mid-header.
    // - `preamble_reset_*`: same mode-matched preamble parts, but resets/opens
    //   a fresh span on a folded ` Content-Disposition:` line immediately after
    //   a preamble boundary so inner preamble parts opened at a folded
    //   ` Content-Disposition:` line are also captured independently.
    // - `ctrl_*`: standalone `\x0b`/`\x0c`-prefixed `Content-Disposition:`
    //   headers (Tomcat), kept separate so primary tracks never split a
    //   C-`isspace()`-folded header on a colon-less `\x0bContent-Disposition`.
    // - `no_tw_*`: primary tracks that ignore boundaries carrying extra trailing
    //   SP/HTAB so a decoy `--B \r\n` inside a header block never prematurely
    //   closes `Content-Disposition:` under zero-trailing-WS parsers.
    let mut cd_spans_crlf: Vec<(usize, usize, Option<usize>)> = Vec::new();
    let mut open_crlf: Option<usize> = None;
    let mut cd_spans_lf: Vec<(usize, usize, Option<usize>)> = Vec::new();
    let mut open_lf: Option<usize> = None;
    let mut cd_spans_lenient: Vec<(usize, usize, Option<usize>)> = Vec::new();
    let mut open_lenient: Option<usize> = None;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TrackMode {
        StrictCrlf,
        LfOrCrlf,
        Lenient,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BreakKind {
        Start,
        Crlf,
        Lf,
        Cr,
    }
    struct AuxCdTrack {
        mode: TrackMode,
        spans: Vec<(usize, usize, Option<usize>)>,
        open: Option<usize>,
        active: bool,
    }
    impl AuxCdTrack {
        fn new(mode: TrackMode) -> Self {
            Self {
                mode,
                spans: Vec::new(),
                open: None,
                active: false,
            }
        }
        fn close_at(&mut self, pos: usize) {
            if let Some(idx) = self.open.take() {
                self.spans[idx].1 = pos;
            }
        }
        fn open_at(
            &mut self,
            line_start: usize,
            raw_len: usize,
            leading_ws_min_start: Option<usize>,
        ) {
            self.close_at(line_start);
            self.open = Some(self.spans.len());
            self.spans.push((line_start, raw_len, leading_ws_min_start));
        }
        #[allow(clippy::too_many_arguments)]
        fn step_preamble(
            &mut self,
            reset_on_folded_cd: bool,
            mode_preamble: bool,
            mode_line_start: bool,
            is_blank_line: bool,
            line_is_ws_only: bool,
            line_start: usize,
            raw_len: usize,
            prev_break: BreakKind,
            cur_break: BreakKind,
            line_starts_folded_ws: bool,
            line_has_colon: bool,
            line_cd: Option<Option<usize>>,
        ) {
            let closes_blank = match self.mode {
                TrackMode::StrictCrlf => {
                    cur_break == BreakKind::Crlf && line_start >= 2 && prev_break == BreakKind::Crlf
                }
                TrackMode::LfOrCrlf => {
                    matches!(cur_break, BreakKind::Lf | BreakKind::Crlf)
                        && matches!(prev_break, BreakKind::Lf | BreakKind::Crlf)
                }
                TrackMode::Lenient => true,
            };
            if mode_preamble {
                if is_blank_line {
                    if closes_blank {
                        let end = if self.mode == TrackMode::StrictCrlf {
                            line_start - 2
                        } else {
                            line_start
                        };
                        self.close_at(end);
                        self.active = false;
                    } else {
                        if reset_on_folded_cd {
                            self.close_at(line_start);
                        }
                        self.active = true;
                    }
                } else {
                    let ignore_break = match self.mode {
                        TrackMode::StrictCrlf => prev_break != BreakKind::Crlf,
                        TrackMode::LfOrCrlf => prev_break == BreakKind::Cr,
                        TrackMode::Lenient => false,
                    };
                    let keep_open = self.open.is_some()
                        && (ignore_break || line_starts_folded_ws || !line_has_colon)
                        && !(reset_on_folded_cd
                            && (ignore_break || line_cd.is_some() || line_is_ws_only));
                    if !keep_open {
                        self.close_at(line_start);
                        self.active = true;
                        if let Some(leading_ws_min) = line_cd {
                            self.open_at(line_start, raw_len, leading_ws_min);
                        }
                    }
                }
            } else if mode_line_start {
                self.close_at(line_start);
                self.active = false;
            } else if self.active {
                if is_blank_line {
                    if closes_blank {
                        let end = if self.mode == TrackMode::StrictCrlf {
                            line_start - 2
                        } else {
                            line_start
                        };
                        self.close_at(end);
                        self.active = false;
                    }
                } else if self.open.is_some() {
                    let ignore_break = match self.mode {
                        TrackMode::StrictCrlf => prev_break != BreakKind::Crlf,
                        TrackMode::LfOrCrlf => prev_break == BreakKind::Cr,
                        TrackMode::Lenient => false,
                    };
                    if ignore_break || line_starts_folded_ws {
                        // Keep open across non-mode line breaks and folded continuations.
                    } else if let Some(leading_ws_min) = line_cd {
                        self.open_at(line_start, raw_len, leading_ws_min);
                    } else if line_has_colon
                        && (self.mode == TrackMode::StrictCrlf
                            || matches!(prev_break, BreakKind::Crlf | BreakKind::Lf))
                    {
                        self.close_at(line_start);
                    }
                } else if let Some(leading_ws_min) = line_cd {
                    self.open_at(line_start, raw_len, leading_ws_min);
                }
            }
        }
        #[allow(clippy::too_many_arguments)]
        fn step_primary(
            &mut self,
            part_resets: bool,
            is_blank_line: bool,
            line_start: usize,
            raw_len: usize,
            prev_break: BreakKind,
            cur_break: BreakKind,
            line_starts_folded_ws: bool,
            line_has_colon: bool,
            line_cd: Option<Option<usize>>,
        ) {
            if part_resets {
                self.close_at(line_start);
            }
            if is_blank_line {
                let closes_blank = match self.mode {
                    TrackMode::StrictCrlf => {
                        cur_break == BreakKind::Crlf
                            && line_start >= 2
                            && prev_break == BreakKind::Crlf
                    }
                    TrackMode::LfOrCrlf => {
                        matches!(cur_break, BreakKind::Lf | BreakKind::Crlf)
                            && matches!(prev_break, BreakKind::Lf | BreakKind::Crlf)
                    }
                    TrackMode::Lenient => true,
                };
                if closes_blank {
                    let end = if self.mode == TrackMode::StrictCrlf {
                        line_start - 2
                    } else {
                        line_start
                    };
                    self.close_at(end);
                }
                return;
            }
            let ignore_break = self.open.is_some()
                && match self.mode {
                    TrackMode::StrictCrlf => prev_break != BreakKind::Crlf,
                    TrackMode::LfOrCrlf => prev_break == BreakKind::Cr,
                    TrackMode::Lenient => false,
                };
            if ignore_break || (self.open.is_some() && line_starts_folded_ws) {
                return;
            }
            if let Some(leading_ws_min) = line_cd {
                self.open_at(line_start, raw_len, leading_ws_min);
            } else if self.open.is_some()
                && line_has_colon
                && (self.mode == TrackMode::StrictCrlf
                    || matches!(prev_break, BreakKind::Crlf | BreakKind::Lf))
            {
                self.close_at(line_start);
            }
        }
        #[allow(clippy::too_many_arguments)]
        fn close_on_boundary(
            &mut self,
            line_start: usize,
            content_end: usize,
            prev_is_crlf: bool,
            has_crlf: bool,
            prev_is_cr: bool,
            cur_is_cr: bool,
            clear_active: bool,
        ) {
            let should_close = match self.mode {
                TrackMode::StrictCrlf => prev_is_crlf && has_crlf,
                TrackMode::LfOrCrlf => !prev_is_cr && !cur_is_cr,
                TrackMode::Lenient => true,
            };
            if should_close {
                if let Some(idx) = self.open.take() {
                    self.spans[idx].1 = if self.spans[idx].0 < line_start {
                        line_start
                    } else {
                        content_end
                    };
                }
                if clear_active {
                    self.active = false;
                }
            }
        }
    }
    let mut preamble_fold_crlf = AuxCdTrack::new(TrackMode::StrictCrlf);
    let mut preamble_fold_lf = AuxCdTrack::new(TrackMode::LfOrCrlf);
    let mut preamble_fold_lenient = AuxCdTrack::new(TrackMode::Lenient);
    let mut preamble_reset_crlf = AuxCdTrack::new(TrackMode::StrictCrlf);
    let mut preamble_reset_lf = AuxCdTrack::new(TrackMode::LfOrCrlf);
    let mut preamble_reset_lenient = AuxCdTrack::new(TrackMode::Lenient);
    let mut ctrl_crlf = AuxCdTrack::new(TrackMode::StrictCrlf);
    let mut ctrl_lf = AuxCdTrack::new(TrackMode::LfOrCrlf);
    let mut ctrl_lenient = AuxCdTrack::new(TrackMode::Lenient);
    let mut ctrl_reset_crlf = AuxCdTrack::new(TrackMode::StrictCrlf);
    let mut ctrl_reset_lf = AuxCdTrack::new(TrackMode::LfOrCrlf);
    let mut ctrl_reset_lenient = AuxCdTrack::new(TrackMode::Lenient);
    let mut no_tw_crlf = AuxCdTrack::new(TrackMode::StrictCrlf);
    let mut no_tw_lf = AuxCdTrack::new(TrackMode::LfOrCrlf);
    let mut no_tw_lenient = AuxCdTrack::new(TrackMode::Lenient);
    let mut long_preamble_part_starts_crlf: Vec<usize> = Vec::new();
    let mut long_preamble_part_starts_lf: Vec<usize> = Vec::new();
    let mut long_preamble_part_starts_lenient: Vec<usize> = Vec::new();

    // Pre-scan non-LF first boundary for rare >256-byte boundaries (`\r\n`, `\n`, or bare `\r`).
    for &bid in &long_preamble_fallback {
        let mut delim = Vec::with_capacity(active[bid].len() + 2);
        delim.extend_from_slice(b"--");
        delim.extend_from_slice(active[bid]);
        let mut found_lenient = false;
        let mut found_lf = false;
        let mut found_strict = !has_crlf_in_raw;
        let mut found_lenient_no_tw = false;
        let mut found_lf_no_tw = false;
        let mut found_strict_no_tw = !has_crlf_in_raw;
        for start in overlapping_sub_iter(raw, &delim) {
            if found_lenient
                && found_lf
                && found_strict
                && found_lenient_no_tw
                && found_lf_no_tw
                && found_strict_no_tw
            {
                break;
            }
            let mut cursor = start + delim.len();
            let is_closing = if raw.get(cursor..cursor + 2) == Some(b"--") {
                cursor += 2;
                true
            } else {
                false
            };
            let ws_start = cursor;
            while matches!(raw.get(cursor), Some(b' ' | b'\t')) {
                cursor += 1;
            }
            let extra_tw = cursor > ws_start;
            let (eol_next, eol_break) = if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
                (Some(cursor + 2), BreakKind::Crlf)
            } else if raw.get(cursor) == Some(&b'\n') {
                (Some(cursor + 1), BreakKind::Lf)
            } else if raw.get(cursor) == Some(&b'\r') {
                (Some(cursor + 1), BreakKind::Cr)
            } else if is_closing && cursor == raw.len() {
                (Some(cursor), BreakKind::Start)
            } else {
                (None, BreakKind::Start)
            };
            let Some(next_after) = eol_next else {
                continue;
            };
            if extra_tw {
                saw_extra_tw[bid] = true;
            }
            if start == 0 || matches!(raw[start - 1], b'\n' | b'\r') {
                found_lenient = true;
                if !extra_tw {
                    found_lenient_no_tw = true;
                }
                let prev_is_cr = start > 0 && raw[start - 1] == b'\r';
                let prev_is_crlf = start == 0 || (start >= 2 && &raw[start - 2..start] == b"\r\n");
                if is_closing {
                    if !prev_is_cr && (eol_break != BreakKind::Cr || cursor == raw.len()) {
                        found_lf = true;
                        if !extra_tw {
                            found_lf_no_tw = true;
                        }
                    }
                    if prev_is_crlf && (eol_break == BreakKind::Crlf || cursor == raw.len()) {
                        found_strict = true;
                        if !extra_tw {
                            found_strict_no_tw = true;
                        }
                    }
                } else {
                    if eol_break != BreakKind::Cr {
                        found_lf = true;
                        if !extra_tw {
                            found_lf_no_tw = true;
                        }
                    }
                    if eol_break == BreakKind::Crlf {
                        found_strict = true;
                        if !extra_tw {
                            found_strict_no_tw = true;
                        }
                    }
                }
                continue;
            }
            if !is_closing {
                if !found_lenient {
                    found_lenient = true;
                    lenient_occ[bid].push((start, false, next_after));
                    long_preamble_part_starts_lenient.push(next_after);
                    long_preamble_part_starts_lf.push(next_after);
                    if has_crlf_in_raw {
                        long_preamble_part_starts_crlf.push(next_after);
                    }
                }
                if !found_lf && eol_break != BreakKind::Cr {
                    found_lf = true;
                    lf_occ[bid].push((start, false, next_after));
                    long_preamble_part_starts_lf.push(next_after);
                }
                if !found_strict && eol_break == BreakKind::Crlf {
                    found_strict = true;
                    strict_occ[bid].push((start, false, next_after));
                    long_preamble_part_starts_crlf.push(next_after);
                }
                if !extra_tw {
                    if !found_lenient_no_tw {
                        found_lenient_no_tw = true;
                        lenient_no_tw[bid].push((start, false, next_after));
                        long_preamble_part_starts_lenient.push(next_after);
                        long_preamble_part_starts_lf.push(next_after);
                        if has_crlf_in_raw {
                            long_preamble_part_starts_crlf.push(next_after);
                        }
                    }
                    if !found_lf_no_tw && eol_break != BreakKind::Cr {
                        found_lf_no_tw = true;
                        lf_no_tw[bid].push((start, false, next_after));
                        long_preamble_part_starts_lf.push(next_after);
                    }
                    if !found_strict_no_tw && eol_break == BreakKind::Crlf {
                        found_strict_no_tw = true;
                        strict_no_tw[bid].push((start, false, next_after));
                        long_preamble_part_starts_crlf.push(next_after);
                    }
                }
            }
        }
    }
    for starts in [
        &mut long_preamble_part_starts_crlf,
        &mut long_preamble_part_starts_lf,
        &mut long_preamble_part_starts_lenient,
    ] {
        starts.sort_unstable();
        starts.dedup();
    }

    let mut prev_break = BreakKind::Start;
    let mut prev_line_was_strict_crlf_line_start = false;
    let mut prev_line_was_lf_line_start = false;
    let mut prev_line_was_lenient_line_start = false;
    let mut prev_line_was_strict_crlf_no_tw = false;
    let mut prev_line_was_lf_no_tw = false;
    let mut prev_line_was_lenient_no_tw = false;
    let mut prev_line_was_preamble_crlf = false;
    let mut prev_line_was_preamble_lf = false;
    let mut prev_line_was_preamble_lenient = false;
    let mut ws_only_run_start = 0usize;
    let mut line_start = 0usize;
    while line_start < raw.len() {
        let (content_end, next_line_start, has_line_break, cur_break) =
            match wafi_common::find::byte2(b'\r', b'\n', &raw[line_start..]) {
                Some(rel) => {
                    let pos = line_start + rel;
                    if raw[pos] == b'\r' && raw.get(pos + 1) == Some(&b'\n') {
                        (pos, pos + 2, true, BreakKind::Crlf)
                    } else if raw[pos] == b'\n' {
                        (pos, pos + 1, true, BreakKind::Lf)
                    } else {
                        (pos, pos + 1, true, BreakKind::Cr)
                    }
                }
                None => (raw.len(), raw.len(), false, BreakKind::Start),
            };
        let has_crlf = cur_break == BreakKind::Crlf;
        let prev_is_crlf = matches!(prev_break, BreakKind::Start | BreakKind::Crlf);
        let line_slice = &raw[line_start..content_end];
        let line_starts_folded_ws = line_slice
            .first()
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | 0x0b | 0x0c));
        let line_starts_ctrl_ws = line_slice
            .first()
            .is_some_and(|&b| matches!(b, 0x0b | 0x0c));
        let is_blank_line = has_line_break && content_end == line_start;
        let line_is_ws_only = if line_slice.is_ascii() {
            line_slice.iter().all(|&b| b <= 0x20)
        } else {
            String::from_utf8_lossy(line_slice)
                .chars()
                .all(|c| c <= ' ' || c.is_whitespace())
        };
        let line_cd = if is_blank_line {
            None
        } else {
            line_starts_content_disposition(line_slice).map(|has_leading_ws| {
                if has_leading_ws {
                    Some(ws_only_run_start)
                } else {
                    None
                }
            })
        };
        let is_strict_crlf_line_start = prev_line_was_strict_crlf_line_start;
        let is_lf_line_start = prev_line_was_lf_line_start;
        let is_lenient_line_start = prev_line_was_lenient_line_start;
        let is_preamble_crlf = prev_line_was_preamble_crlf
            || long_preamble_part_starts_crlf
                .binary_search(&line_start)
                .is_ok();
        let is_preamble_lf = prev_line_was_preamble_lf
            || long_preamble_part_starts_lf
                .binary_search(&line_start)
                .is_ok();
        let is_preamble_lenient = prev_line_was_preamble_lenient
            || long_preamble_part_starts_lenient
                .binary_search(&line_start)
                .is_ok();
        let line_has_colon = !is_blank_line && wafi_common::find::byte(b':', line_slice).is_some();

        // Update strict-CRLF span list (`cd_spans_crlf`): never split by bare
        // `\r`/`\n` embedded `Content-Disposition:` lines, non-CRLF decoy `--`
        // lines, preamble suffixes, or folded continuations (` `, `\t`, `\x0b`, `\x0c`).
        if is_blank_line {
            lenient_blanks.push((line_start, next_line_start));
            if matches!(cur_break, BreakKind::Lf | BreakKind::Crlf)
                && matches!(prev_break, BreakKind::Lf | BreakKind::Crlf)
            {
                lf_only_blanks.push((line_start, next_line_start));
            }
            if has_crlf && line_start >= 2 && prev_break == BreakKind::Crlf {
                strict_crlf_blanks.push((line_start - 2, next_line_start));
                if let Some(open) = open_crlf.take() {
                    cd_spans_crlf[open].1 = line_start - 2;
                }
            }
        } else if is_strict_crlf_line_start && line_cd.is_some() {
            if let Some(open) = open_crlf.take() {
                cd_spans_crlf[open].1 = line_start;
            }
            open_crlf = Some(cd_spans_crlf.len());
            cd_spans_crlf.push((line_start, raw.len(), line_cd.unwrap()));
        } else if open_crlf.is_some() && prev_break != BreakKind::Crlf {
            // Bare `\r` or `\n` inside a CRLF header never ends or splits the
            // open `Content-Disposition` span (even if followed by `Content-Disposition:`).
        } else if open_crlf.is_some() && line_starts_folded_ws {
            // Keep open across folded continuations (` `, `\t`, `\x0b`, `\x0c`);
            // standalone `\x0b`/`\x0c`-prefixed `Content-Disposition:` headers
            // are tracked independently in `ctrl_crlf`.
        } else if let Some(has_leading_ws) = line_cd {
            if let Some(open) = open_crlf.take() {
                cd_spans_crlf[open].1 = line_start;
            }
            open_crlf = Some(cd_spans_crlf.len());
            cd_spans_crlf.push((line_start, raw.len(), has_leading_ws));
        } else if open_crlf.is_some() && line_has_colon {
            if let Some(open) = open_crlf.take() {
                cd_spans_crlf[open].1 = line_start;
            }
        }

        // Update LF/CRLF span list (`cd_spans_lf`): never closed by bare `\r`,
        // `\r\r`, bare-`\r` decoy `--` lines, folded continuations, or
        // non-line-start preamble suffixes.
        if is_lf_line_start {
            if let Some(open) = open_lf.take() {
                cd_spans_lf[open].1 = line_start;
            }
        }
        if is_blank_line {
            if matches!(cur_break, BreakKind::Lf | BreakKind::Crlf)
                && matches!(prev_break, BreakKind::Lf | BreakKind::Crlf)
            {
                if let Some(open) = open_lf.take() {
                    cd_spans_lf[open].1 = line_start;
                }
            }
        } else if open_lf.is_some() && prev_break == BreakKind::Cr {
            // Bare `\r` never ends or splits an LF/CRLF header.
        } else if open_lf.is_some() && line_starts_folded_ws {
            // Folded continuation inside the current part (` `, `\t`, `\x0b`, `\x0c`).
        } else if let Some(has_leading_ws) = line_cd {
            if let Some(open) = open_lf.take() {
                cd_spans_lf[open].1 = line_start;
            }
            open_lf = Some(cd_spans_lf.len());
            cd_spans_lf.push((line_start, raw.len(), has_leading_ws));
        } else if open_lf.is_some()
            && matches!(prev_break, BreakKind::Crlf | BreakKind::Lf)
            && line_has_colon
        {
            if let Some(open) = open_lf.take() {
                cd_spans_lf[open].1 = line_start;
            }
        }

        // Update per-part lenient span list (`cd_spans_lenient`): closes on
        // lenient line-start boundaries and any blank line so a new part's
        // leading-WS `Content-Disposition:` always opens at `part_start`.
        if is_lenient_line_start {
            if let Some(open) = open_lenient.take() {
                cd_spans_lenient[open].1 = line_start;
            }
        }
        if is_blank_line {
            if let Some(open) = open_lenient.take() {
                cd_spans_lenient[open].1 = line_start;
            }
        } else if open_lenient.is_some() && line_starts_folded_ws {
            // Folded continuation inside the current part (` `, `\t`, `\x0b`, `\x0c`).
        } else if let Some(leading_ws_min) = line_cd {
            // Never keep a leading-WS decoy span open across bare `\r`/`\n`
            // when the current line is an unindented `Content-Disposition:`
            // (`leading_ws_min.is_none()`), so a real unindented header always
            // opens a clean `None` span.
            let keep_leading_ws_open = open_lenient.is_some_and(|open| {
                cd_spans_lenient[open].2.is_some()
                    && prev_break != BreakKind::Crlf
                    && leading_ws_min.is_some()
            });
            if !keep_leading_ws_open {
                if let Some(open) = open_lenient.take() {
                    cd_spans_lenient[open].1 = line_start;
                }
                open_lenient = Some(cd_spans_lenient.len());
                cd_spans_lenient.push((line_start, raw.len(), leading_ws_min));
            }
        } else if open_lenient.is_some()
            && matches!(prev_break, BreakKind::Crlf | BreakKind::Lf)
            && line_has_colon
        {
            if let Some(open) = open_lenient.take() {
                cd_spans_lenient[open].1 = line_start;
            }
        }

        for (track, part_resets) in [
            (&mut no_tw_crlf, prev_line_was_strict_crlf_no_tw),
            (&mut no_tw_lf, prev_line_was_lf_no_tw),
            (&mut no_tw_lenient, prev_line_was_lenient_no_tw),
        ] {
            track.step_primary(
                part_resets,
                is_blank_line,
                line_start,
                raw.len(),
                prev_break,
                cur_break,
                line_starts_folded_ws,
                line_has_colon,
                line_cd,
            );
        }

        // Mode-matched auxiliary span tracks for parts opened by a
        // preamble-suffix boundary (or first-occurrence non-mode line-start
        // boundary): `preamble_fold_*` keeps open spans alive across folded
        // (including colon-bearing) and colon-less continuations, while
        // `preamble_reset_*` also resets on folded ` Content-Disposition:`.
        // Use zero-trailing-WS line-start resets (`prev_line_was_*_no_tw`) so
        // an extra-trailing-whitespace decoy `--B \r\n` inside a preamble
        // part's folded `Content-Disposition:` never truncates the header.
        for (track, reset_on_folded_cd, mode_preamble, mode_line_start) in [
            (
                &mut preamble_fold_crlf,
                false,
                is_preamble_crlf,
                prev_line_was_strict_crlf_no_tw,
            ),
            (
                &mut preamble_fold_lf,
                false,
                is_preamble_lf,
                prev_line_was_lf_no_tw,
            ),
            (
                &mut preamble_fold_lenient,
                false,
                is_preamble_lenient,
                prev_line_was_lenient_no_tw,
            ),
            (
                &mut preamble_reset_crlf,
                true,
                is_preamble_crlf,
                prev_line_was_strict_crlf_no_tw,
            ),
            (
                &mut preamble_reset_lf,
                true,
                is_preamble_lf,
                prev_line_was_lf_no_tw,
            ),
            (
                &mut preamble_reset_lenient,
                true,
                is_preamble_lenient,
                prev_line_was_lenient_no_tw,
            ),
        ] {
            track.step_preamble(
                reset_on_folded_cd,
                mode_preamble,
                mode_line_start,
                is_blank_line,
                line_is_ws_only,
                line_start,
                raw.len(),
                prev_break,
                cur_break,
                line_starts_folded_ws,
                line_has_colon,
                line_cd,
            );
        }

        // Mode-matched auxiliary tracks for standalone `\x0b`/`\x0c`-prefixed
        // `Content-Disposition:` headers (Tomcat/Werkzeug): `ctrl_*` keeps
        // colon-less `\x0b`/`\x0c` lines folded into an already-open ctrl span,
        // while `ctrl_reset_*` opens a fresh standalone span on every
        // `\x0b`/`\x0c`-prefixed `Content-Disposition` (including colon-less
        // headers followed by folded ` : ...` continuations).
        for (track, reset_on_ctrl_cd) in [
            (&mut ctrl_crlf, false),
            (&mut ctrl_lf, false),
            (&mut ctrl_lenient, false),
            (&mut ctrl_reset_crlf, true),
            (&mut ctrl_reset_lf, true),
            (&mut ctrl_reset_lenient, true),
        ] {
            let part_resets = match track.mode {
                TrackMode::StrictCrlf => prev_line_was_strict_crlf_no_tw,
                TrackMode::LfOrCrlf => prev_line_was_lf_no_tw,
                TrackMode::Lenient => prev_line_was_lenient_no_tw,
            };
            if part_resets {
                track.close_at(line_start);
            }
            if is_blank_line {
                let closes_blank = match track.mode {
                    TrackMode::StrictCrlf => {
                        has_crlf && line_start >= 2 && prev_break == BreakKind::Crlf
                    }
                    TrackMode::LfOrCrlf => {
                        matches!(cur_break, BreakKind::Lf | BreakKind::Crlf)
                            && matches!(prev_break, BreakKind::Lf | BreakKind::Crlf)
                    }
                    TrackMode::Lenient => true,
                };
                if closes_blank {
                    let end = if track.mode == TrackMode::StrictCrlf {
                        line_start - 2
                    } else {
                        line_start
                    };
                    track.close_at(end);
                }
            } else {
                let ignore_break = track.open.is_some()
                    && match track.mode {
                        TrackMode::StrictCrlf => prev_break != BreakKind::Crlf,
                        TrackMode::LfOrCrlf => prev_break == BreakKind::Cr,
                        TrackMode::Lenient => false,
                    };
                if ignore_break {
                    // Bare `\r`/`\n` never ends or splits an open span in this mode.
                } else if line_starts_ctrl_ws
                    && line_cd.is_some()
                    && (reset_on_ctrl_cd || track.open.is_none())
                {
                    track.open_at(line_start, raw.len(), None);
                } else if track.open.is_some() {
                    if line_starts_folded_ws {
                        // Keep open across folded continuations (including colon-less `\x0b`/`\x0c`).
                    } else if line_has_colon
                        && (track.mode == TrackMode::StrictCrlf
                            || matches!(prev_break, BreakKind::Crlf | BreakKind::Lf))
                    {
                        track.close_at(line_start);
                    }
                }
            }
        }

        let mut trimmed_end = content_end;
        while trimmed_end > line_start && matches!(raw[trimmed_end - 1], b' ' | b'\t') {
            trimmed_end -= 1;
        }
        let avail_ws = content_end - trimmed_end;
        let mut line_start_matched_boundary = false;
        let mut line_start_matched_strict_crlf = false;
        let mut line_start_matched_lf = false;
        let mut line_start_matched_no_tw = false;
        let mut line_start_matched_strict_crlf_no_tw = false;
        let mut line_start_matched_lf_no_tw = false;
        let mut preamble_matched_crlf = false;
        let mut preamble_matched_lf = false;
        let mut preamble_matched_lenient = false;

        if content_end >= line_start + 2 && &raw[line_start..line_start + 2] == b"--" {
            if has_line_break {
                for &tw in &cand_trailing_ws {
                    if tw > avail_ws {
                        break;
                    }
                    let end = trimmed_end + tw;
                    if end <= line_start + 2 {
                        continue;
                    }
                    let token = &raw[line_start + 2..end];
                    if let Some(&bid) = candidate_map.get(token) {
                        let extra_tw = avail_ws > tw;
                        if extra_tw {
                            saw_extra_tw[bid] = true;
                        }
                        line_start_matched_boundary = true;
                        lenient_occ[bid].push((line_start, false, next_line_start));
                        if !extra_tw {
                            line_start_matched_no_tw = true;
                            lenient_no_tw[bid].push((line_start, false, next_line_start));
                        }
                        if prev_break != BreakKind::Cr && cur_break != BreakKind::Cr {
                            line_start_matched_lf = true;
                            lf_occ[bid].push((line_start, false, next_line_start));
                            if !extra_tw {
                                line_start_matched_lf_no_tw = true;
                                lf_no_tw[bid].push((line_start, false, next_line_start));
                            }
                        } else {
                            preamble_matched_lf = true;
                            if cur_break != BreakKind::Cr && lf_occ[bid].is_empty() {
                                lf_occ[bid].push((line_start, false, next_line_start));
                            }
                            if !extra_tw && cur_break != BreakKind::Cr && lf_no_tw[bid].is_empty() {
                                lf_no_tw[bid].push((line_start, false, next_line_start));
                            }
                        }
                        if has_crlf_in_raw {
                            if prev_is_crlf && has_crlf {
                                line_start_matched_strict_crlf = true;
                                strict_occ[bid].push((line_start, false, next_line_start));
                                if !extra_tw {
                                    line_start_matched_strict_crlf_no_tw = true;
                                    strict_no_tw[bid].push((line_start, false, next_line_start));
                                }
                            } else {
                                preamble_matched_crlf = true;
                                if has_crlf && strict_occ[bid].is_empty() {
                                    strict_occ[bid].push((line_start, false, next_line_start));
                                }
                                if !extra_tw && has_crlf && strict_no_tw[bid].is_empty() {
                                    strict_no_tw[bid].push((line_start, false, next_line_start));
                                }
                            }
                        }
                    }
                }
            }
            if trimmed_end >= line_start + 4 {
                let token = &raw[line_start + 2..trimmed_end];
                if &token[token.len() - 2..] == b"--" {
                    let closing_key = &token[..token.len() - 2];
                    if let Some(&bid) = candidate_map.get(closing_key) {
                        let extra_tw = avail_ws > 0;
                        if extra_tw {
                            saw_extra_tw[bid] = true;
                        }
                        line_start_matched_boundary = true;
                        lenient_occ[bid].push((line_start, true, next_line_start));
                        if !extra_tw {
                            line_start_matched_no_tw = true;
                            lenient_no_tw[bid].push((line_start, true, next_line_start));
                        }
                        if prev_break != BreakKind::Cr
                            && (cur_break != BreakKind::Cr || !has_line_break)
                        {
                            line_start_matched_lf = true;
                            lf_occ[bid].push((line_start, true, next_line_start));
                            if !extra_tw {
                                line_start_matched_lf_no_tw = true;
                                lf_no_tw[bid].push((line_start, true, next_line_start));
                            }
                        }
                        if has_crlf_in_raw && prev_is_crlf && (has_crlf || !has_line_break) {
                            line_start_matched_strict_crlf = true;
                            strict_occ[bid].push((line_start, true, next_line_start));
                            if !extra_tw {
                                line_start_matched_strict_crlf_no_tw = true;
                                strict_no_tw[bid].push((line_start, true, next_line_start));
                            }
                        }
                    }
                }
            }
        }

        if has_line_break && !trie_trailing_ws.is_empty() {
            for &tw in &trie_trailing_ws {
                if tw > avail_ws {
                    break;
                }
                let end = trimmed_end + tw;
                if end <= line_start + 2 {
                    continue;
                }
                let extra_tw = avail_ws > tw;
                preamble_trie.match_suffixes(&raw[line_start..end], |start_rel, bid| {
                    if start_rel == 0 {
                        return;
                    }
                    if extra_tw {
                        saw_extra_tw[bid] = true;
                    }
                    let abs_start = line_start + start_rel;
                    if lenient_occ[bid].is_empty() {
                        lenient_occ[bid].push((abs_start, false, next_line_start));
                        preamble_matched_lenient = true;
                        preamble_matched_lf = true;
                        if has_crlf_in_raw {
                            preamble_matched_crlf = true;
                        }
                    }
                    if cur_break != BreakKind::Cr && lf_occ[bid].is_empty() {
                        lf_occ[bid].push((abs_start, false, next_line_start));
                        preamble_matched_lf = true;
                    }
                    if has_crlf_in_raw && has_crlf && strict_occ[bid].is_empty() {
                        strict_occ[bid].push((abs_start, false, next_line_start));
                        preamble_matched_crlf = true;
                    }
                    if !extra_tw {
                        if lenient_no_tw[bid].is_empty() {
                            lenient_no_tw[bid].push((abs_start, false, next_line_start));
                            preamble_matched_lenient = true;
                            preamble_matched_lf = true;
                            if has_crlf_in_raw {
                                preamble_matched_crlf = true;
                            }
                        }
                        if cur_break != BreakKind::Cr && lf_no_tw[bid].is_empty() {
                            lf_no_tw[bid].push((abs_start, false, next_line_start));
                            preamble_matched_lf = true;
                        }
                        if has_crlf_in_raw && has_crlf && strict_no_tw[bid].is_empty() {
                            strict_no_tw[bid].push((abs_start, false, next_line_start));
                            preamble_matched_crlf = true;
                        }
                    }
                });
            }
        }

        if line_start_matched_boundary {
            if prev_is_crlf && has_crlf {
                if let Some(open) = open_crlf.take() {
                    cd_spans_crlf[open].1 = if cd_spans_crlf[open].0 < line_start {
                        line_start
                    } else {
                        content_end
                    };
                }
            }
            if prev_break != BreakKind::Cr && cur_break != BreakKind::Cr {
                if let Some(open) = open_lf.take() {
                    cd_spans_lf[open].1 = if cd_spans_lf[open].0 < line_start {
                        line_start
                    } else {
                        content_end
                    };
                }
            }
            if let Some(open) = open_lenient.take() {
                cd_spans_lenient[open].1 = if cd_spans_lenient[open].0 < line_start {
                    line_start
                } else {
                    content_end
                };
            }
            let prev_is_cr = prev_break == BreakKind::Cr;
            let cur_is_cr = cur_break == BreakKind::Cr;
            if line_start_matched_no_tw {
                for track in [
                    &mut preamble_fold_crlf,
                    &mut preamble_fold_lf,
                    &mut preamble_fold_lenient,
                    &mut preamble_reset_crlf,
                    &mut preamble_reset_lf,
                    &mut preamble_reset_lenient,
                ] {
                    track.close_on_boundary(
                        line_start,
                        content_end,
                        prev_is_crlf,
                        has_crlf,
                        prev_is_cr,
                        cur_is_cr,
                        true,
                    );
                }
                for track in [
                    &mut ctrl_crlf,
                    &mut ctrl_lf,
                    &mut ctrl_lenient,
                    &mut ctrl_reset_crlf,
                    &mut ctrl_reset_lf,
                    &mut ctrl_reset_lenient,
                ] {
                    track.close_on_boundary(
                        line_start,
                        content_end,
                        prev_is_crlf,
                        has_crlf,
                        prev_is_cr,
                        cur_is_cr,
                        false,
                    );
                }
                for track in [&mut no_tw_crlf, &mut no_tw_lf, &mut no_tw_lenient] {
                    track.close_on_boundary(
                        line_start,
                        content_end,
                        prev_is_crlf,
                        has_crlf,
                        prev_is_cr,
                        cur_is_cr,
                        false,
                    );
                }
            }
        }

        prev_line_was_strict_crlf_line_start = line_start_matched_strict_crlf;
        prev_line_was_lf_line_start = line_start_matched_lf;
        prev_line_was_lenient_line_start = line_start_matched_boundary;
        prev_line_was_strict_crlf_no_tw = line_start_matched_strict_crlf_no_tw;
        prev_line_was_lf_no_tw = line_start_matched_lf_no_tw;
        prev_line_was_lenient_no_tw = line_start_matched_no_tw;
        prev_line_was_preamble_crlf = preamble_matched_crlf;
        prev_line_was_preamble_lf = preamble_matched_lf;
        prev_line_was_preamble_lenient = preamble_matched_lenient;
        if !line_is_ws_only {
            ws_only_run_start = next_line_start;
        }
        prev_break = cur_break;
        line_start = next_line_start;
    }

    let any_extra_tw = saw_extra_tw.iter().any(|&b| b);
    let empty_spans: Vec<(usize, usize, Option<usize>)> = Vec::new();
    let all_span_lists = [
        &cd_spans_crlf,
        &cd_spans_lf,
        &cd_spans_lenient,
        &preamble_fold_crlf.spans,
        &preamble_fold_lf.spans,
        &preamble_fold_lenient.spans,
        &preamble_reset_crlf.spans,
        &preamble_reset_lf.spans,
        &preamble_reset_lenient.spans,
        &ctrl_crlf.spans,
        &ctrl_lf.spans,
        &ctrl_lenient.spans,
        &ctrl_reset_crlf.spans,
        &ctrl_reset_lf.spans,
        &ctrl_reset_lenient.spans,
        if any_extra_tw {
            &no_tw_crlf.spans
        } else {
            &empty_spans
        },
        if any_extra_tw {
            &no_tw_lf.spans
        } else {
            &empty_spans
        },
        if any_extra_tw {
            &no_tw_lenient.spans
        } else {
            &empty_spans
        },
    ];
    if all_span_lists.iter().all(|s| s.is_empty()) {
        return;
    }

    type CdSpanSlice<'a> = &'a [(usize, usize, Option<usize>)];
    let mut caches: [CdSpanCache; 18] = all_span_lists.map(|s| CdSpanCache::new(s.len()));
    let preamble_pairs: [(CdSpanSlice<'_>, CdSpanSlice<'_>); 12] = [
        (&preamble_fold_crlf.spans, &preamble_reset_crlf.spans),
        (&preamble_fold_lf.spans, &preamble_reset_lf.spans),
        (&preamble_fold_lenient.spans, &preamble_reset_lenient.spans),
        (&ctrl_crlf.spans, &ctrl_reset_crlf.spans),
        (&ctrl_lf.spans, &ctrl_reset_lf.spans),
        (&ctrl_lenient.spans, &ctrl_reset_lenient.spans),
        (&preamble_fold_crlf.spans, &ctrl_reset_crlf.spans),
        (&preamble_fold_lf.spans, &ctrl_reset_lf.spans),
        (&preamble_fold_lenient.spans, &ctrl_reset_lenient.spans),
        (&ctrl_crlf.spans, &preamble_reset_crlf.spans),
        (&ctrl_lf.spans, &preamble_reset_lf.spans),
        (&ctrl_lenient.spans, &preamble_reset_lenient.spans),
    ];
    let mut nested_preamble_cache: HashMap<(usize, usize), bool> = HashMap::new();
    let mut nested_preamble_budget: usize = raw.len().saturating_mul(8);
    let mut mask_intervals: Vec<(usize, usize)> = Vec::new();

    let mut check_header = |part_start: usize, hdr_end: usize| -> bool {
        if all_span_lists
            .iter()
            .zip(caches.iter_mut())
            .any(|(spans, cache)| {
                !spans.is_empty()
                    && cache.check(spans, raw, &lenient_blanks, matcher, part_start, hdr_end)
            })
        {
            return true;
        }
        // Arbitrary-depth nested preamble chains (`A -> B -> C` where a middle
        // boundary `B` opens on a folded ` Content-Disposition:`, a colon-less
        // `\x0b`/`\x0c` `Content-Disposition`, or a `Content-Disposition:`
        // after an intervening header, and another preamble boundary `C` opens
        // on a later folded ` Content-Disposition:` line): extend each
        // matching `preamble_reset_*` span in `[part_start, hdr_end)` through
        // its enclosing `preamble_fold_*` span end with memoization and a
        // fail-closed `8 * |raw|` byte budget so evaluation stays strictly O(|raw|).
        for &(fold_spans, reset_spans) in &preamble_pairs {
            if reset_spans.is_empty() || fold_spans.is_empty() {
                continue;
            }
            let r_idx = reset_spans.partition_point(|s| s.0 < part_start);
            for &(r_start, r_end, r_leading_ws_min) in &reset_spans[r_idx..] {
                if r_start >= hdr_end {
                    break;
                }
                if r_leading_ws_min.is_some_and(|min_start| part_start < min_start)
                    || r_end >= hdr_end
                {
                    continue;
                }
                let f_idx = fold_spans.partition_point(|s| s.0 <= r_start);
                if f_idx == 0 {
                    continue;
                }
                let (f_start, f_end, _) = fold_spans[f_idx - 1];
                let ext_end = f_end.min(hdr_end);
                if f_start >= r_start || ext_end <= r_end {
                    continue;
                }
                let key = (r_start, ext_end);
                if let Some(&hit) = nested_preamble_cache.get(&key) {
                    if hit {
                        return true;
                    }
                    continue;
                }
                let slice_len = ext_end - r_start;
                if slice_len > nested_preamble_budget {
                    // Fail closed: mask the body rather than risking quadratic work.
                    return true;
                }
                nested_preamble_budget -= slice_len;
                let hit = extract_multipart_field_names(&raw[r_start..ext_end])
                    .into_iter()
                    .any(|name| matcher.matches(&name));
                nested_preamble_cache.insert(key, hit);
                if hit {
                    return true;
                }
            }
        }
        false
    };

    let mut collect_pass = |occ: &[(usize, bool, usize)], strict_crlf: bool| {
        for (idx, &(_, is_closing, part_start)) in occ.iter().enumerate() {
            if is_closing {
                continue;
            }
            let next_boundary = occ
                .get(idx + 1)
                .map(|(pos, _, _)| *pos)
                .unwrap_or(raw.len());
            let part_end = if next_boundary >= part_start + 2
                && &raw[next_boundary - 2..next_boundary] == b"\r\n"
            {
                next_boundary - 2
            } else if !strict_crlf
                && next_boundary > part_start
                && matches!(raw[next_boundary - 1], b'\n' | b'\r')
            {
                next_boundary - 1
            } else {
                next_boundary
            };
            if part_start >= part_end {
                continue;
            }

            let l_idx = lenient_blanks.partition_point(|&(bs, _)| bs < part_start);
            let lenient_split = lenient_blanks
                .get(l_idx)
                .copied()
                .filter(|&(_, ae)| ae <= part_end);
            if let Some((hdr_end, body_start)) = lenient_split {
                if check_header(part_start, hdr_end) && body_start < part_end {
                    mask_intervals.push((body_start, part_end));
                }
            }

            let lf_split = {
                let lf_idx = lf_only_blanks.partition_point(|&(bs, _)| bs < part_start);
                lf_only_blanks
                    .get(lf_idx)
                    .copied()
                    .filter(|&(_, ae)| ae <= part_end)
            };
            if let Some((hdr_end, body_start)) = lf_split {
                if lenient_split != Some((hdr_end, body_start))
                    && check_header(part_start, hdr_end)
                    && body_start < part_end
                {
                    mask_intervals.push((body_start, part_end));
                }
            }

            let strict_split = if raw[part_start..part_end].starts_with(b"\r\n") {
                Some((part_start, part_start + 2))
            } else {
                let s_idx = strict_crlf_blanks.partition_point(|&(bs, _)| bs < part_start);
                strict_crlf_blanks
                    .get(s_idx)
                    .copied()
                    .filter(|&(_, ae)| ae <= part_end)
            };
            if let Some((hdr_end, body_start)) = strict_split {
                if lenient_split != Some((hdr_end, body_start))
                    && lf_split != Some((hdr_end, body_start))
                    && check_header(part_start, hdr_end)
                    && body_start < part_end
                {
                    mask_intervals.push((body_start, part_end));
                }
            }
        }
    };

    for (idx, occ) in lenient_occ.iter().enumerate() {
        if !occ.is_empty() {
            collect_pass(occ, false);
        }
        let lf = &lf_occ[idx];
        if !lf.is_empty() && lf != occ {
            collect_pass(lf, false);
        }
        if saw_extra_tw[idx] {
            let l_ntw = &lenient_no_tw[idx];
            if !l_ntw.is_empty() && l_ntw != occ {
                collect_pass(l_ntw, false);
            }
            let lf_ntw = &lf_no_tw[idx];
            if !lf_ntw.is_empty() && lf_ntw != lf && lf_ntw != l_ntw {
                collect_pass(lf_ntw, false);
            }
        }
    }
    for (idx, occ) in strict_occ.iter().enumerate() {
        if !occ.is_empty() {
            collect_pass(occ, true);
        }
        if saw_extra_tw[idx] {
            let s_ntw = &strict_no_tw[idx];
            if !s_ntw.is_empty() && s_ntw != occ {
                collect_pass(s_ntw, true);
            }
        }
    }

    if mask_intervals.is_empty() {
        return;
    }
    mask_intervals.sort_unstable();
    let mut cur_lo = mask_intervals[0].0;
    let mut cur_hi = mask_intervals[0].1;
    for &(lo, hi) in &mask_intervals[1..] {
        if lo <= cur_hi {
            if hi > cur_hi {
                cur_hi = hi;
            }
        } else {
            out[cur_lo..cur_hi].fill(b'*');
            cur_lo = lo;
            cur_hi = hi;
        }
    }
    out[cur_lo..cur_hi].fill(b'*');
}

/// Linear-time O(|haystack| + |needle|) overlapping substring iterator using
/// the Knuth-Morris-Pratt prefix table, so self-overlapping multipart
/// delimiters (`---...` preceded by `-`, or `--...--` preceded by `--...`)
/// never skip over the real boundary and never degrade to O(N*M) on dash floods.
struct OverlappingSubIter<'a> {
    haystack: &'a [u8],
    needle: &'a [u8],
    lps: Vec<usize>,
    i: usize,
    j: usize,
}

fn overlapping_sub_iter<'a>(haystack: &'a [u8], needle: &'a [u8]) -> OverlappingSubIter<'a> {
    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    let mut idx = 1usize;
    while idx < needle.len() {
        if needle[idx] == needle[len] {
            len += 1;
            lps[idx] = len;
            idx += 1;
        } else if len > 0 {
            len = lps[len - 1];
        } else {
            lps[idx] = 0;
            idx += 1;
        }
    }
    OverlappingSubIter {
        haystack,
        needle,
        lps,
        i: 0,
        j: 0,
    }
}

impl Iterator for OverlappingSubIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        if self.needle.is_empty() || self.needle.len() > self.haystack.len() {
            return None;
        }
        while self.i < self.haystack.len() {
            if self.haystack[self.i] == self.needle[self.j] {
                self.i += 1;
                self.j += 1;
                if self.j == self.needle.len() {
                    let start = self.i - self.j;
                    self.j = self.lps[self.j - 1];
                    return Some(start);
                }
            } else if self.j > 0 {
                self.j = self.lps[self.j - 1];
            } else {
                self.i += 1;
            }
        }
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MultipartBoundaryLineMode {
    /// Accepts `\r\n`, `\n`, or bare `\r` as boundary prefix/suffix.
    Lenient,
    /// Accepts `\r\n` or `\n` only (rejecting bare `\r` prefix and suffix).
    LfOrCrlf,
    /// Accepts `\r\n` only (RFC 2046 / Go / busboy / FastAPI / Tomcat).
    StrictCrlf,
}

#[derive(Clone, Copy, Default)]
struct MultipartPassFlags {
    used_preamble_fallback: bool,
    saw_trailing_ws: bool,
}

/// Monotonic O(N) cache for locating the first blank-line header/body split at
/// or after `part_start` inside `raw[..part_end]`, avoiding O(R * N) rescans
/// when many self-overlapping boundaries share the same `part_end`.
struct MultipartSplitCache {
    /// `(part_end, no_split_from)`: no split exists in `[no_split_from..part_end]`.
    none_range: Option<(usize, usize)>,
    /// `(part_end, hdr_end, body_abs)` of the most recently discovered split.
    last_split: Option<(usize, usize, usize)>,
}

impl MultipartSplitCache {
    fn new() -> Self {
        Self {
            none_range: None,
            last_split: None,
        }
    }

    fn find(
        &mut self,
        raw: &[u8],
        part_start: usize,
        part_end: usize,
        mode: MultipartBoundaryLineMode,
        finder: fn(&[u8]) -> Option<(usize, usize)>,
    ) -> Option<(usize, usize)> {
        if let Some((cached_end, no_from)) = self.none_range {
            if cached_end == part_end && part_start >= no_from {
                return None;
            }
        }
        if let Some((cached_end, hdr_end, body_abs)) = self.last_split {
            if cached_end == part_end && part_start < hdr_end {
                // O(1) offset-0 blank-line check per line-ending regime so a
                // non-matching leading `\n` or `\r` under `StrictCrlf`/`LfOrCrlf`
                // never falls through to an O(N) `finder` rescan.
                let lead = &raw[part_start..part_end.min(part_start + 2)];
                match mode {
                    MultipartBoundaryLineMode::StrictCrlf => {
                        if lead.starts_with(b"\r\n") {
                            return Some((part_start, part_start + 2));
                        }
                    }
                    MultipartBoundaryLineMode::LfOrCrlf => {
                        if lead.starts_with(b"\r\n") {
                            return Some((part_start, part_start + 2));
                        } else if lead.starts_with(b"\n") {
                            return Some((part_start, part_start + 1));
                        }
                    }
                    MultipartBoundaryLineMode::Lenient => {
                        if lead.starts_with(b"\r\n") {
                            return Some((part_start, part_start + 2));
                        } else if lead.starts_with(b"\n") || lead.starts_with(b"\r") {
                            return Some((part_start, part_start + 1));
                        }
                    }
                }
                return Some((hdr_end, body_abs));
            }
        }
        match finder(&raw[part_start..part_end]) {
            Some((hdr_len, body_rel)) => {
                let hdr_end = part_start + hdr_len;
                let body_abs = part_start + body_rel;
                if hdr_len > 0 {
                    self.last_split = Some((part_end, hdr_end, body_abs));
                }
                Some((hdr_end, body_abs))
            }
            None => {
                self.none_range = Some((part_end, part_start));
                None
            }
        }
    }
}

fn mask_multipart_for_boundary_pass(
    raw: &[u8],
    out: &mut [u8],
    delim: &[u8],
    matcher: &SanitiseArgMatcher,
    mode: MultipartBoundaryLineMode,
    allow_preamble_first: bool,
    allow_trailing_ws: bool,
) -> MultipartPassFlags {
    let mut boundaries: Vec<(usize, bool, usize)> = Vec::new();
    let mut flags = MultipartPassFlags::default();
    for start in overlapping_sub_iter(raw, delim) {
        let mut cursor = start + delim.len();
        let is_closing = if raw.get(cursor..cursor + 2) == Some(b"--") {
            cursor += 2;
            true
        } else {
            false
        };
        let ws_start = cursor;
        while matches!(raw.get(cursor), Some(b' ' | b'\t')) {
            cursor += 1;
        }
        let has_trailing_ws = cursor > ws_start;
        if has_trailing_ws {
            flags.saw_trailing_ws = true;
            if !allow_trailing_ws {
                continue;
            }
        }
        let next_after = if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            Some((cursor + 2, MultipartBoundaryLineMode::StrictCrlf))
        } else if raw.get(cursor) == Some(&b'\n') {
            Some((cursor + 1, MultipartBoundaryLineMode::LfOrCrlf))
        } else if raw.get(cursor) == Some(&b'\r') {
            Some((cursor + 1, MultipartBoundaryLineMode::Lenient))
        } else if is_closing && cursor == raw.len() {
            Some((cursor, MultipartBoundaryLineMode::StrictCrlf))
        } else {
            None
        };
        let Some((part_start, suffix_mode)) = next_after else {
            continue;
        };
        let suffix_ok = match mode {
            MultipartBoundaryLineMode::Lenient => true,
            MultipartBoundaryLineMode::LfOrCrlf => matches!(
                suffix_mode,
                MultipartBoundaryLineMode::LfOrCrlf | MultipartBoundaryLineMode::StrictCrlf
            ),
            MultipartBoundaryLineMode::StrictCrlf => {
                suffix_mode == MultipartBoundaryLineMode::StrictCrlf
            }
        };
        if !suffix_ok {
            continue;
        }
        let line_start_prefix = if start == 0 {
            true
        } else {
            match mode {
                MultipartBoundaryLineMode::StrictCrlf => {
                    start >= 2 && raw[start - 2] == b'\r' && raw[start - 1] == b'\n'
                }
                MultipartBoundaryLineMode::LfOrCrlf => raw[start - 1] == b'\n',
                MultipartBoundaryLineMode::Lenient => matches!(raw[start - 1], b'\n' | b'\r'),
            }
        };
        let preamble_fallback =
            !line_start_prefix && allow_preamble_first && boundaries.is_empty() && !is_closing;
        if !line_start_prefix && !preamble_fallback {
            continue;
        }
        if preamble_fallback {
            flags.used_preamble_fallback = true;
        }
        boundaries.push((start, is_closing, part_start));
    }
    if boundaries.is_empty() {
        return flags;
    }

    // Exact RFC 2046 left-to-right non-overlapping boundary walks:
    // - Walk 1 (`min_prefix = 0`): parsers that allow a zero-byte empty part
    //   immediately at `part_start` (reusing the previous boundary's trailing
    //   line break as the next boundary's leading line break).
    // - Walk 2 (`min_prefix = 2` for `StrictCrlf`, `1` for `LfOrCrlf`/`Lenient`):
    //   parsers that consume the trailing line break exclusively and require a
    //   fresh preceding line break after `part_start`, skipping any phantom
    //   self-overlapping match starting right at `part_start`.
    let mut greedy_part_starts: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let exclusive_prefix = match mode {
        MultipartBoundaryLineMode::StrictCrlf => 2usize,
        MultipartBoundaryLineMode::LfOrCrlf | MultipartBoundaryLineMode::Lenient => 1usize,
    };
    for min_prefix in [0usize, exclusive_prefix] {
        let mut greedy_cursor = 0usize;
        for &(start, is_closing, part_start) in &boundaries {
            if start < greedy_cursor {
                continue;
            }
            greedy_cursor = part_start.saturating_add(min_prefix);
            if is_closing {
                break;
            }
            greedy_part_starts.insert(part_start);
        }
    }

    // Collect every non-closing boundary's `(part_start, part_end)` without
    // letting an overlapping earlier closing or trailing-WS boundary shadow a
    // clean opening boundary.
    let mut parts: Vec<(usize, usize)> = Vec::new();
    for &(_, is_closing, part_start) in &boundaries {
        if is_closing {
            continue;
        }
        let next_idx = boundaries.partition_point(|&(next_start, _, _)| next_start < part_start);
        let next_boundary = boundaries
            .get(next_idx)
            .map(|(pos, _, _)| *pos)
            .unwrap_or(raw.len());
        let part_end = if next_boundary >= part_start + 2
            && &raw[next_boundary - 2..next_boundary] == b"\r\n"
        {
            next_boundary - 2
        } else if next_boundary > part_start
            && ((mode == MultipartBoundaryLineMode::LfOrCrlf && raw[next_boundary - 1] == b'\n')
                || (mode == MultipartBoundaryLineMode::Lenient
                    && matches!(raw[next_boundary - 1], b'\n' | b'\r')))
        {
            next_boundary - 1
        } else {
            next_boundary
        };
        if part_start < part_end {
            parts.push((part_start, part_end));
        }
    }
    if parts.is_empty() {
        return flags;
    }
    parts.sort_unstable();
    parts.dedup();

    // Group overlapping candidates that share the same `(hdr_end, body_abs, part_end)`
    // so each distinct header block is scanned in strict O(N) total time.
    let mut lenient_cache = MultipartSplitCache::new();
    let mut lf_cache = MultipartSplitCache::new();
    let mut crlf_cache = MultipartSplitCache::new();
    let mut split_groups: HashMap<(usize, usize, usize), Vec<usize>> = HashMap::new();
    for &(part_start, part_end) in &parts {
        let lenient_split = lenient_cache.find(
            raw,
            part_start,
            part_end,
            MultipartBoundaryLineMode::Lenient,
            find_multipart_header_body_split,
        );
        if let Some((hdr_end, body_abs)) = lenient_split {
            split_groups
                .entry((hdr_end, body_abs, part_end))
                .or_default()
                .push(part_start);
        }
        let lf_split = lf_cache.find(
            raw,
            part_start,
            part_end,
            MultipartBoundaryLineMode::LfOrCrlf,
            find_multipart_lf_header_body_split,
        );
        if let Some((hdr_end, body_abs)) = lf_split {
            if lenient_split != Some((hdr_end, body_abs)) {
                split_groups
                    .entry((hdr_end, body_abs, part_end))
                    .or_default()
                    .push(part_start);
            }
        }
        let crlf_split = crlf_cache.find(
            raw,
            part_start,
            part_end,
            MultipartBoundaryLineMode::StrictCrlf,
            find_multipart_strict_crlf_header_body_split,
        );
        if let Some((hdr_end, body_abs)) = crlf_split {
            if lenient_split != Some((hdr_end, body_abs)) && lf_split != Some((hdr_end, body_abs)) {
                split_groups
                    .entry((hdr_end, body_abs, part_end))
                    .or_default()
                    .push(part_start);
            }
        }
    }

    let mut mask_intervals: Vec<(usize, usize)> = Vec::new();
    for ((hdr_end, body_abs, part_end), starts) in split_groups {
        if body_abs >= part_end {
            continue;
        }
        let min_start = starts[0];
        if min_start >= hdr_end {
            continue;
        }
        let mut matched = extract_multipart_field_names(&raw[min_start..hdr_end])
            .iter()
            .any(|name| matcher.matches(name));
        if !matched && starts.len() > 1 {
            // First evaluate any true RFC 2046 left-to-right non-overlapping
            // `part_start` in this group (at most two per non-overlapping part
            // across empty-part and exclusive-CRLF walks, strictly O(N) total)
            // so phantom earlier matches never shadow it.
            let mut tested_greedy: Vec<usize> = Vec::new();
            for &s in &starts[1..] {
                if s > min_start && s < hdr_end && greedy_part_starts.contains(&s) {
                    tested_greedy.push(s);
                    if extract_multipart_field_names(&raw[s..hdr_end])
                        .iter()
                        .any(|name| matcher.matches(name))
                    {
                        matched = true;
                        break;
                    }
                }
            }
            // Also evaluate any overlapping `starts[1..]` that begins a genuine
            // `Content-Disposition` header (Unicode whitespace aware, exact
            // header-name match) extended through all folded/colon-less
            // continuation lines up to the next non-folded header line under
            // the active line-ending mode (plus LF/CRLF modes when bare `\r` or
            // bare `\n` appears in the header block).
            if !matched {
                let hdr_slice = &raw[min_start..hdr_end];
                let mut has_bare_cr = false;
                let mut has_bare_lf = false;
                let mut hi = 0usize;
                while hi < hdr_slice.len() {
                    if hdr_slice[hi] == b'\r' {
                        if hdr_slice.get(hi + 1) == Some(&b'\n') {
                            hi += 2;
                            continue;
                        }
                        has_bare_cr = true;
                    } else if hdr_slice[hi] == b'\n' {
                        has_bare_lf = true;
                    }
                    hi += 1;
                }
                let mut span_modes = vec![mode];
                if has_bare_cr && !span_modes.contains(&MultipartBoundaryLineMode::LfOrCrlf) {
                    span_modes.push(MultipartBoundaryLineMode::LfOrCrlf);
                }
                if (has_bare_cr || has_bare_lf)
                    && !span_modes.contains(&MultipartBoundaryLineMode::StrictCrlf)
                {
                    span_modes.push(MultipartBoundaryLineMode::StrictCrlf);
                }
                for span_mode in span_modes {
                    if matched {
                        break;
                    }
                    let mut cd_spans: Vec<(usize, usize)> = Vec::new();
                    let mut last_span_end = 0usize;
                    for &s in &starts[1..] {
                        if s <= min_start || s >= hdr_end || tested_greedy.contains(&s) {
                            continue;
                        }
                        let first_line_end = match span_mode {
                            MultipartBoundaryLineMode::Lenient => {
                                wafi_common::find::byte2(b'\r', b'\n', &raw[s..hdr_end])
                                    .map(|off| s + off)
                                    .unwrap_or(hdr_end)
                            }
                            MultipartBoundaryLineMode::LfOrCrlf => {
                                wafi_common::find::byte(b'\n', &raw[s..hdr_end])
                                    .map(|off| {
                                        let lf = s + off;
                                        if lf > s && raw[lf - 1] == b'\r' {
                                            lf - 1
                                        } else {
                                            lf
                                        }
                                    })
                                    .unwrap_or(hdr_end)
                            }
                            MultipartBoundaryLineMode::StrictCrlf => {
                                wafi_common::find::sub(&raw[s..hdr_end], b"\r\n")
                                    .map(|off| s + off)
                                    .unwrap_or(hdr_end)
                            }
                        };
                        if line_starts_content_disposition(&raw[s..first_line_end]).is_none() {
                            continue;
                        }
                        let span_end = if s < last_span_end {
                            last_span_end
                        } else {
                            let end = extend_cd_header_span(raw, s, hdr_end, span_mode);
                            last_span_end = end;
                            end
                        };
                        cd_spans.push((s, span_end));
                    }
                    // Distinct `span_end` groups are pairwise disjoint; within any
                    // folded run sharing one `span_end`, cap evaluations to at most
                    // 8 candidates (first 4 + last 4) so total work remains O(N).
                    let mut g = 0usize;
                    while g < cd_spans.len() && !matched {
                        let span_end = cd_spans[g].1;
                        let mut g_end = g + 1;
                        while g_end < cd_spans.len() && cd_spans[g_end].1 == span_end {
                            g_end += 1;
                        }
                        let group = &cd_spans[g..g_end];
                        let iter_indices: Vec<usize> = if group.len() <= 8 {
                            (0..group.len()).collect()
                        } else {
                            (0..4).chain(group.len() - 4..group.len()).collect()
                        };
                        for idx in iter_indices {
                            let (s, end) = group[idx];
                            if extract_multipart_field_names(&raw[s..end])
                                .iter()
                                .any(|name| matcher.matches(name))
                            {
                                matched = true;
                                break;
                            }
                        }
                        g = g_end;
                    }
                }
            }
        }
        if matched {
            mask_intervals.push((body_abs, part_end));
        }
    }

    // Merge and apply mask intervals so every byte in `out` is written at most once.
    if !mask_intervals.is_empty() {
        mask_intervals.sort_unstable();
        let (mut cur_l, mut cur_r) = mask_intervals[0];
        for (l, r) in mask_intervals.into_iter().skip(1) {
            if l <= cur_r {
                cur_r = cur_r.max(r);
            } else {
                out[cur_l..cur_r].fill(b'*');
                cur_l = l;
                cur_r = r;
            }
        }
        out[cur_l..cur_r].fill(b'*');
    }

    flags
}

fn run_multipart_boundary_mode(
    raw: &[u8],
    out: &mut [u8],
    delim: &[u8],
    matcher: &SanitiseArgMatcher,
    mode: MultipartBoundaryLineMode,
) {
    let flags = mask_multipart_for_boundary_pass(raw, out, delim, matcher, mode, true, true);
    if flags.used_preamble_fallback {
        // Also run a line-start-only pass so a self-overlapping mid-line
        // preamble boundary cannot shadow a later line-start boundary parsed
        // by line-start-strict multipart engines.
        let strict_flags =
            mask_multipart_for_boundary_pass(raw, out, delim, matcher, mode, false, true);
        if strict_flags.saw_trailing_ws {
            mask_multipart_for_boundary_pass(raw, out, delim, matcher, mode, false, false);
        }
    }
    if flags.saw_trailing_ws {
        // Also run a strict-suffix pass (rejecting trailing spaces/tabs after
        // the boundary) so a trailing-WS boundary inside a field value or at
        // line start cannot truncate or shadow redaction in strict parsers.
        let no_ws_flags =
            mask_multipart_for_boundary_pass(raw, out, delim, matcher, mode, true, false);
        if no_ws_flags.used_preamble_fallback {
            mask_multipart_for_boundary_pass(raw, out, delim, matcher, mode, false, false);
        }
    }
}

fn mask_multipart_for_boundary(
    raw: &[u8],
    out: &mut [u8],
    boundary: &str,
    matcher: &SanitiseArgMatcher,
) {
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    run_multipart_boundary_mode(
        raw,
        out,
        &delim,
        matcher,
        MultipartBoundaryLineMode::Lenient,
    );
    // LF-or-CRLF pass (rejecting bare `\r` prefix/suffix) so an embedded
    // `\r--<boundary>\r` inside an LF-only multiline-boundary body cannot
    // truncate redaction in LF-oriented parsers.
    if raw.contains(&b'\r') && raw.contains(&b'\n') {
        run_multipart_boundary_mode(
            raw,
            out,
            &delim,
            matcher,
            MultipartBoundaryLineMode::LfOrCrlf,
        );
    }
    // Strict CRLF pass so a bare `\n--<boundary>` embedded inside a field value
    // cannot truncate redaction in CRLF-strict parsers (Go, Node busboy,
    // FastAPI python-multipart, Apache Tomcat).
    if wafi_common::find::sub(raw, b"\r\n").is_some() {
        run_multipart_boundary_mode(
            raw,
            out,
            &delim,
            matcher,
            MultipartBoundaryLineMode::StrictCrlf,
        );
    }
}

/// Build a bounded trailing XML path suffix (`<= max_dots + 1` segments,
/// `<= max_raw_suffix_bytes`) from `stack` + `leaves` (leaf-first, so
/// attribute suffixes such as `[local_tag, "@cvv"]` always retain their leaf
/// even when long ancestor element names exceed the byte budget) in
/// `O(max_dots)` time.
fn build_xml_suffix(
    stack: &[(String, String, bool)],
    use_full: bool,
    leaves: &[&str],
    matcher: &SanitiseArgMatcher,
) -> String {
    let max_bytes = matcher.max_raw_suffix_bytes();
    let max_segs = matcher.max_dots + 1;
    let mut rev_segs: Vec<&str> = Vec::with_capacity(max_segs);
    let mut total = 0usize;
    let mut reached_root = true;
    for &leaf in leaves.iter().rev() {
        if rev_segs.len() >= max_segs {
            reached_root = false;
            break;
        }
        let added = if rev_segs.is_empty() {
            leaf.len()
        } else {
            1 + leaf.len()
        };
        if total + added > max_bytes {
            if rev_segs.is_empty() {
                return String::new();
            }
            reached_root = false;
            break;
        }
        rev_segs.push(leaf);
        total += added;
    }
    if rev_segs.is_empty() {
        return String::new();
    }
    if reached_root {
        for entry in stack.iter().rev() {
            if rev_segs.len() >= max_segs {
                reached_root = false;
                break;
            }
            let seg = if use_full {
                entry.0.as_str()
            } else {
                entry.1.as_str()
            };
            if total + 1 + seg.len() > max_bytes {
                reached_root = false;
                break;
            }
            rev_segs.push(seg);
            total += 1 + seg.len();
        }
    }
    if matcher.has_xml_alias && reached_root && rev_segs.len() < max_segs && total + 4 <= max_bytes
    {
        rev_segs.push("xml");
        total += 4;
    }
    let mut out = String::with_capacity(total);
    for (idx, seg) in rev_segs.into_iter().rev().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        out.push_str(seg);
    }
    out
}

/// Mask text content, CDATA, and quoted or unquoted attribute values for
/// targeted element or attribute names in an XML body (UTF-8/ASCII as well as
/// UTF-16 and UTF-32/UCS-4 wide encodings) in strict `O(N)` amortized time,
/// preserving `out.len() == raw.len()`.
fn mask_xml_args(raw: &[u8], content_types: &[String], matcher: &SanitiseArgMatcher) -> Vec<u8> {
    if matcher.is_empty() || raw.is_empty() {
        return raw.to_vec();
    }
    if let Some((decoded, spans)) = crate::variables::decode_xml_wide_with_spans(raw, content_types)
    {
        let masked_decoded = mask_xml_args_ascii(&decoded, matcher);
        let mut out = raw.to_vec();
        let out_len = out.len();
        for (idx, (&orig, &m)) in decoded.iter().zip(masked_decoded.iter()).enumerate() {
            if m != orig {
                if let Some(&(rs, re)) = spans.get(idx) {
                    for b in &mut out[rs..re.min(out_len)] {
                        *b = b'*';
                    }
                }
            }
        }
        return out;
    }
    mask_xml_args_ascii(raw, matcher)
}

#[allow(clippy::too_many_arguments)]
fn xml_attr_matches(
    elem_masked: bool,
    attr_name: &str,
    attr_local: &str,
    full_tag: &str,
    local_tag: &str,
    prefixed_ancestors: usize,
    stack: &[(String, String, bool)],
    matcher: &SanitiseArgMatcher,
    max_bytes: usize,
) -> bool {
    let mut attr_matched = elem_masked;
    if !attr_matched && attr_local.len() <= max_bytes {
        attr_matched = matcher.matches(attr_local)
            || (attr_local.len() < max_bytes && matcher.matches(&format!("@{attr_local}")));
    }
    if !attr_matched && attr_name != attr_local && attr_name.len() <= max_bytes {
        attr_matched = matcher.matches(attr_name)
            || (attr_name.len() < max_bytes && matcher.matches(&format!("@{attr_name}")));
    }
    if !attr_matched && matcher.max_dots > 0 {
        if local_tag.len() + 1 + attr_local.len() <= max_bytes {
            let p1 = build_xml_suffix(stack, false, &[local_tag, attr_local], matcher);
            attr_matched = !p1.is_empty() && matcher.matches(&p1);
            if !attr_matched && local_tag.len() + 2 + attr_local.len() <= max_bytes {
                let at_attr = format!("@{attr_local}");
                let p2 = build_xml_suffix(stack, false, &[local_tag, &at_attr], matcher);
                attr_matched = !p2.is_empty() && matcher.matches(&p2);
            }
        }
        if !attr_matched
            && (prefixed_ancestors > 0 || full_tag != local_tag || attr_name != attr_local)
            && full_tag.len() + 1 + attr_name.len() <= max_bytes
        {
            let p1 = build_xml_suffix(stack, true, &[full_tag, attr_name], matcher);
            attr_matched = !p1.is_empty() && matcher.matches(&p1);
            if !attr_matched && full_tag.len() + 2 + attr_name.len() <= max_bytes {
                let at_attr = format!("@{attr_name}");
                let p2 = build_xml_suffix(stack, true, &[full_tag, &at_attr], matcher);
                attr_matched = !p2.is_empty() && matcher.matches(&p2);
            }
        }
    }
    attr_matched
}

fn mask_xml_args_ascii(raw: &[u8], matcher: &SanitiseArgMatcher) -> Vec<u8> {
    mask_xml_args_ascii_inner(raw, matcher, true)
}

fn mask_xml_args_ascii_inner(
    raw: &[u8],
    matcher: &SanitiseArgMatcher,
    initial_in_prolog: bool,
) -> Vec<u8> {
    if matcher.is_empty() || raw.is_empty() {
        return raw.to_vec();
    }
    let mut out = raw.to_vec();
    let delims = XmlLastDelims::scan(&out);
    let mut decl_memo = XmlDeclMemo::new(out.len());
    let mut in_prolog = initial_in_prolog;
    let mut embedded_doctype_tail: Option<usize> = None;
    // Stack of `(full_name_lower, local_name_lower, masked_subtree)`.
    let mut stack: Vec<(String, String, bool)> = Vec::new();
    // Count of open ancestors with a namespace prefix (`full_name != local_name`)
    // so unprefixed elements/attributes under prefixed ancestors still check
    // namespace-qualified suffix targets (e.g. `ns:req.user.secret`).
    let mut prefixed_ancestors: usize = 0;
    // Open-tag counts by `local_name_lower` so mismatched closing tags skip
    // scanning `stack` in `O(1)` (preventing `O(N^2)` DoS on `<a>*N + </b>*N`).
    let mut tag_counts: HashMap<String, usize> = HashMap::new();
    let max_bytes = matcher.max_raw_suffix_bytes();
    let is_xml_ws = |b: u8| b.is_ascii_whitespace() || b == 0;
    let mut i = 0;
    while i < out.len() {
        if out[i] == b'<' {
            if out[i..].starts_with(b"<!--") {
                // HTML5 abrupt-closing empty comments (`<!-->` and `<!--->`)
                // close immediately, matching `request.rs::salvage_xml_tail`.
                if out[i + 4..].starts_with(b">") {
                    i += 5;
                    continue;
                }
                if out[i + 4..].starts_with(b"->") {
                    i += 6;
                    continue;
                }
                if delims.last_comment_end.is_some_and(|p| p >= i + 4) {
                    if let Some(rel) = wafi_common::find::sub(&out[i + 4..], b"-->") {
                        i = i + 4 + rel + 3;
                        continue;
                    }
                }
                i += 4;
                continue;
            }
            if out[i..].starts_with(b"<![CDATA[") {
                let content_start = i + 9;
                match delims
                    .last_cdata_end
                    .filter(|&p| p >= content_start)
                    .and_then(|_| wafi_common::find::sub(&out[content_start..], b"]]>"))
                {
                    Some(rel) => {
                        let content_end = content_start + rel;
                        if stack.last().is_some_and(|(_, _, masked)| *masked) {
                            for b in &mut out[content_start..content_end] {
                                *b = b'*';
                            }
                        }
                        i = content_end + 3;
                    }
                    None => {
                        if stack.last().is_some_and(|(_, _, masked)| *masked) {
                            for b in &mut out[content_start..] {
                                *b = b'*';
                            }
                            i = out.len();
                        } else {
                            // Never jump to EOF on an unclosed `<![CDATA[`
                            // outside a masked element so subsequent `<secret>`
                            // elements still get parsed and redacted.
                            i = content_start;
                        }
                    }
                }
                continue;
            }
            if out[i..].starts_with(b"<?") {
                if delims.last_gt.is_some_and(|p| p >= i + 2) {
                    if let Some(gt) = decl_memo.next_gt(&out, i + 2) {
                        if gt >= i + 3 && out[gt - 1] == b'?' {
                            i = gt + 1;
                        } else if let Some(rel) = wafi_common::find::byte(b'<', &out[i + 2..gt]) {
                            i = i + 2 + rel;
                        } else {
                            i = gt + 1;
                        }
                        continue;
                    }
                }
                i += 2;
                continue;
            }
            if out[i..].starts_with(b"<!") {
                // Never jump to EOF on an unclosed/malformed `<!...` so
                // subsequent `<secret>` elements still get redacted.
                let is_prolog_doctype = in_prolog && starts_with_xml_doctype(&out[i..]);
                if let Some(end) =
                    skip_xml_declaration_bounded(&out, i, in_prolog, &delims, &mut decl_memo)
                {
                    if is_prolog_doctype && end > i + 9 {
                        // If a `>` appeared inside a prolog DOCTYPE (quoted
                        // literal, comment/PI, or bogus internal subset),
                        // HTML5/lenient parsers close the DOCTYPE there and
                        // expose following elements — including elements opened
                        // before `end` whose text or children extend past `end`.
                        // Record the earliest embedded tail and union a single
                        // non-prolog pass over `&raw[sub_start..]` at the end
                        // (strictly O(N), full element-stack continuity, and
                        // never mutates `out` under `decl_memo`).
                        let search_end = if out.get(end - 1) == Some(&b'>') {
                            end - 1
                        } else {
                            end
                        };
                        if search_end > i + 9 {
                            if let Some(rel) =
                                wafi_common::find::byte(b'>', &out[i + 9..search_end])
                            {
                                let sub_start = i + 9 + rel + 1;
                                if sub_start < raw.len() {
                                    embedded_doctype_tail.get_or_insert(sub_start);
                                }
                            }
                        }
                    }
                    i = end;
                } else {
                    i += 2;
                }
                continue;
            }
            let is_close = out.get(i + 1) == Some(&b'/');
            if !is_close {
                in_prolog = false;
            }
            let name_start = if is_close { i + 2 } else { i + 1 };
            let mut j = name_start;
            while j < out.len() && !matches!(out[j], b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0)
            {
                j += 1;
            }
            let full_tag = fold_key(&String::from_utf8_lossy(&out[name_start..j]));
            let local_tag = full_tag
                .rsplit_once(':')
                .map_or(full_tag.as_str(), |(_, local)| local)
                .to_string();

            // Scan tag interior up to `>`, masking matching attribute values
            // (both quoted and unquoted, matching `salvage_xml_attributes`).
            let mut tag_end = j;
            let mut self_closing = false;
            let parent_masked = stack.last().is_some_and(|(_, _, masked)| *masked);
            let elem_path = if is_close || parent_masked {
                String::new()
            } else {
                build_xml_suffix(&stack, false, &[&local_tag], matcher)
            };
            let full_elem_path = if is_close || parent_masked {
                String::new()
            } else {
                build_xml_suffix(&stack, true, &[&full_tag], matcher)
            };
            let elem_masked = !is_close
                && (parent_masked
                    || (local_tag.len() <= max_bytes && matcher.matches(&local_tag))
                    || (!elem_path.is_empty() && matcher.matches(&elem_path))
                    || (!full_elem_path.is_empty()
                        && full_elem_path != elem_path
                        && matcher.matches(&full_elem_path)));

            while tag_end < out.len() && out[tag_end] != b'>' {
                if !is_close && !is_xml_ws(out[tag_end]) && out[tag_end] != b'/' {
                    let attr_start = tag_end;
                    while tag_end < out.len()
                        && !matches!(
                            out[tag_end],
                            b'=' | b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0
                        )
                    {
                        tag_end += 1;
                    }
                    let attr_name = fold_key(&String::from_utf8_lossy(&out[attr_start..tag_end]));
                    let attr_local = attr_name
                        .rsplit_once(':')
                        .map_or(attr_name.as_str(), |(_, local)| local);
                    while tag_end < out.len() && is_xml_ws(out[tag_end]) {
                        tag_end += 1;
                    }
                    if out.get(tag_end) == Some(&b'=') {
                        tag_end += 1;
                        while tag_end < out.len() && is_xml_ws(out[tag_end]) {
                            tag_end += 1;
                        }
                        if let Some(&q) = out.get(tag_end).filter(|&&c| c == b'"' || c == b'\'') {
                            let val_start = tag_end + 1;
                            let val_end = wafi_common::find::byte(q, &out[val_start..])
                                .map_or(out.len(), |rel| val_start + rel);
                            if xml_attr_matches(
                                elem_masked,
                                &attr_name,
                                attr_local,
                                &full_tag,
                                &local_tag,
                                prefixed_ancestors,
                                &stack,
                                matcher,
                                max_bytes,
                            ) {
                                for b in &mut out[val_start..val_end] {
                                    *b = b'*';
                                }
                            }
                            tag_end = (val_end + 1).min(out.len());
                            continue;
                        } else if tag_end < out.len() && out[tag_end] != b'>' {
                            // Unquoted attribute value (`<req password=SECRET/>`),
                            // matching `salvage_xml_attributes`. Stop before `/>`
                            // so `self_closing` is still detected.
                            let val_start = tag_end;
                            while tag_end < out.len()
                                && !is_xml_ws(out[tag_end])
                                && out[tag_end] != b'>'
                                && !(out[tag_end] == b'/' && out.get(tag_end + 1) == Some(&b'>'))
                            {
                                tag_end += 1;
                            }
                            if tag_end > val_start
                                && xml_attr_matches(
                                    elem_masked,
                                    &attr_name,
                                    attr_local,
                                    &full_tag,
                                    &local_tag,
                                    prefixed_ancestors,
                                    &stack,
                                    matcher,
                                    max_bytes,
                                )
                            {
                                for b in &mut out[val_start..tag_end] {
                                    *b = b'*';
                                }
                            }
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
                if tag_counts.get(&local_tag).copied().unwrap_or(0) > 0 {
                    if let Some(pos) = stack.iter().rposition(|(_, name, _)| *name == local_tag) {
                        for (popped_full, popped_local, _) in stack.drain(pos..) {
                            if popped_full != popped_local {
                                prefixed_ancestors = prefixed_ancestors.saturating_sub(1);
                            }
                            if let Some(cnt) = tag_counts.get_mut(&popped_local) {
                                *cnt = cnt.saturating_sub(1);
                            }
                        }
                    }
                }
            } else if !self_closing && !local_tag.is_empty() {
                if full_tag != local_tag {
                    prefixed_ancestors += 1;
                }
                *tag_counts.entry(local_tag.clone()).or_insert(0) += 1;
                stack.push((full_tag, local_tag, elem_masked));
            }
            i = (tag_end + 1).min(out.len());
        } else {
            let text_start = i;
            let text_end =
                wafi_common::find::byte(b'<', &out[i..]).map_or(out.len(), |rel| i + rel);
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
    if let Some(sub_start) = embedded_doctype_tail {
        let masked_tail = mask_xml_args_ascii_inner(&raw[sub_start..], matcher, false);
        for (o, &m) in out[sub_start..].iter_mut().zip(masked_tail.iter()) {
            if m == b'*' {
                *o = b'*';
            }
        }
    }
    out
}

/// Mask values for targeted keys (`<leaf>`, `<path>`, `json.<path>`, or
/// `SecJsonArgNames V2` array/object names, case-insensitive, with `\uXXXX`
/// and JSON escape decoding) across JSON objects and arrays, stripping any
/// leading UTF-8 BOM and falling back to an iterative `O(N)` path-aware
/// scanner if deep nesting (>128), NDJSON, or earlier syntax errors stop the
/// structured walker.
fn mask_json_args(raw: &[u8], matcher: &SanitiseArgMatcher) -> Vec<u8> {
    if matcher.is_empty() || raw.is_empty() {
        return raw.to_vec();
    }
    let mut out = raw.to_vec();
    let start = if out.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut path = String::from("json");
    let mut v2 = crate::variables::V2Names::default();
    let mut scratch = String::new();
    let structured_ok = match mask_json_value(
        &mut out,
        start,
        &mut path,
        &mut v2,
        &mut scratch,
        matcher,
        false,
        0,
    ) {
        Some(end) => skip_json_ws(&out, end) == out.len(),
        None => false,
    };
    if !structured_ok {
        // Run the lenient fallback on a fresh copy of immutable `raw` so
        // partial mutations made by `mask_json_value` before hitting malformed
        // syntax can never corrupt quote/comment parity, then union both passes.
        let mut flat = raw.to_vec();
        mask_json_flat_fallback(&mut flat, start, matcher, true);
        for (o, &f) in out.iter_mut().zip(flat.iter()) {
            if f == b'*' {
                *o = b'*';
            }
        }
        // When raw NUL bytes appear, also run a quote-parity-preserving pass
        // without early `\x00:` key termination and union its masks so a
        // quote-closed key containing `\x00:` (e.g.
        // `{"a\x00:":"1","password":"SECRET"}`) cannot invert quote parity and
        // unmask later secrets.
        if raw[start..].contains(&0) {
            let mut flat_qp = raw.to_vec();
            mask_json_flat_fallback(&mut flat_qp, start, matcher, false);
            for (o, &f) in out.iter_mut().zip(flat_qp.iter()) {
                if f == b'*' {
                    *o = b'*';
                }
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlatObjState {
    KeyOrEnd,
    Colon,
    Value,
    CommaOrEnd,
}

enum JsonFlatFrameKind {
    Object {
        key: Option<std::rc::Rc<str>>,
        state: FlatObjState,
    },
    Array {
        key: Option<std::rc::Rc<str>>,
        index: usize,
        expect_value: bool,
        last_str_matched_leaf: bool,
    },
}

struct JsonFlatFrame {
    kind: JsonFlatFrameKind,
    /// Previous `last_named` value before this frame was pushed, allowing `O(1)`
    /// skip-pointer traversal over arbitrary runs of unnamed `Object(None)`.
    prev_last_named: Option<usize>,
}

/// Check whether the trailing V1 path suffix ending at `leaf` (or the current
/// array element index when `leaf` is `None`) matches `matcher` in `O(max_dots)`
/// time — never rebuilding the full `O(depth)` path from root.
fn matches_flat_v1_suffix(
    frames: &[JsonFlatFrame],
    last_named: Option<usize>,
    leaf: Option<&str>,
    matcher: &SanitiseArgMatcher,
    buf: &mut String,
) -> bool {
    if let Some(l) = leaf {
        if matcher.matches(l) {
            return true;
        }
    }
    let max_segs = matcher.max_dots + 1;
    let max_bytes = matcher.max_raw_suffix_bytes();
    let mut rev_segs: Vec<std::borrow::Cow<'_, str>> = Vec::with_capacity(max_segs);
    let mut total = 0usize;
    if let Some(l) = leaf {
        if l.len() > max_bytes || max_segs <= 1 {
            return false;
        }
        rev_segs.push(std::borrow::Cow::Borrowed(l));
        total = l.len();
    }
    let mut cur = last_named;
    let mut reached_root = true;
    while let Some(idx) = cur {
        if rev_segs.len() >= max_segs {
            reached_root = false;
            break;
        }
        let frame = &frames[idx];
        match &frame.kind {
            JsonFlatFrameKind::Object { key: Some(k), .. } => {
                let added = if rev_segs.is_empty() {
                    k.len()
                } else {
                    1 + k.len()
                };
                if total + added > max_bytes {
                    reached_root = false;
                    break;
                }
                rev_segs.push(std::borrow::Cow::Borrowed(k.as_ref()));
                total += added;
            }
            JsonFlatFrameKind::Object { key: None, .. } => {}
            JsonFlatFrameKind::Array { key, index, .. } => {
                let idx_str = index.to_string();
                let added = if rev_segs.is_empty() {
                    idx_str.len()
                } else {
                    1 + idx_str.len()
                };
                if total + added > max_bytes {
                    reached_root = false;
                    break;
                }
                rev_segs.push(std::borrow::Cow::Owned(idx_str));
                total += added;
                if let Some(k) = key {
                    if rev_segs.len() < max_segs && total + 1 + k.len() <= max_bytes {
                        rev_segs.push(std::borrow::Cow::Borrowed(k.as_ref()));
                        total += 1 + k.len();
                    } else {
                        reached_root = false;
                    }
                }
            }
        }
        cur = frame.prev_last_named;
    }
    if rev_segs.is_empty() {
        return false;
    }
    if matcher.has_json_alias && reached_root && rev_segs.len() < max_segs && total + 5 <= max_bytes
    {
        rev_segs.push(std::borrow::Cow::Borrowed("json"));
    }
    buf.clear();
    for (i, seg) in rev_segs.into_iter().rev().enumerate() {
        if i > 0 {
            buf.push('.');
        }
        buf.push_str(&seg);
    }
    matcher.matches(buf)
}

/// Check whether the trailing `SecJsonArgNames V2` path suffix matches
/// `matcher` in `O(max_dots)` time without allocating `v2.name()` (`O(depth)`).
fn matches_flat_v2_suffix(
    v2: &crate::variables::V2Names,
    matcher: &SanitiseArgMatcher,
    buf: &mut String,
) -> bool {
    let stack = v2.stack();
    // Allow one extra segment when top-level V2 `array.array.<rest>` could
    // match an `array.<rest>` target.
    let extra_for_array = if !matcher.single_array_targets.is_empty()
        && stack.first().map(std::rc::Rc::as_ref) == Some("array")
    {
        1
    } else {
        0
    };
    let max_segs = matcher.max_dots + 1 + extra_for_array;
    let max_bytes = matcher
        .max_raw_suffix_bytes()
        .saturating_add(extra_for_array * 6);
    let key = v2.current.as_deref().unwrap_or("");
    if key.len() > max_bytes {
        return false;
    }
    if !key.is_empty() && matcher.matches(key) {
        return true;
    }
    if stack.is_empty() {
        return false;
    }
    let mut rev_segs: Vec<&str> = Vec::with_capacity(max_segs);
    if !key.is_empty() {
        rev_segs.push(key);
    }
    let mut total = key.len();
    for seg in stack.iter().rev() {
        if rev_segs.len() >= max_segs {
            break;
        }
        let added = if rev_segs.is_empty() {
            seg.len()
        } else {
            1 + seg.len()
        };
        if total + added > max_bytes {
            break;
        }
        rev_segs.push(seg.as_ref());
        total += added;
    }
    if rev_segs.is_empty() {
        return false;
    }
    buf.clear();
    for (i, seg) in rev_segs.into_iter().rev().enumerate() {
        if i > 0 {
            buf.push('.');
        }
        buf.push_str(seg);
    }
    matcher.matches(buf)
}

/// Iterative `O(N)` path-aware fallback JSON redactor mirroring
/// `variables/json.rs::salvage_json_body`'s explicit `ObjState` / `Arr` state
/// machine so deep nesting (>128), trailing garbage/NDJSON, or earlier syntax
/// errors keep exact V1/V2 path and array-index parity with `json.rs`.
fn mask_json_flat_fallback(
    out: &mut [u8],
    mut i: usize,
    matcher: &SanitiseArgMatcher,
    allow_nul_colon_key: bool,
) {
    let mut frames: Vec<JsonFlatFrame> = Vec::new();
    let mut last_named: Option<usize> = None;
    let mut v2 = crate::variables::V2Names::default();
    let mut v2_pushed: Vec<bool> = Vec::new();
    let mut pending_key: Option<std::rc::Rc<str>> = None;
    let mut scratch = String::new();

    let finish_value = |frames: &mut [JsonFlatFrame],
                        pending_key: &mut Option<std::rc::Rc<str>>| {
        *pending_key = None;
        match frames.last_mut().map(|f| &mut f.kind) {
            Some(JsonFlatFrameKind::Object { state, .. }) => {
                *state = FlatObjState::CommaOrEnd;
            }
            Some(JsonFlatFrameKind::Array {
                index,
                expect_value,
                last_str_matched_leaf,
                ..
            }) => {
                *index += 1;
                *expect_value = false;
                *last_str_matched_leaf = false;
            }
            None => {}
        }
    };

    let pop_frame = |frames: &mut Vec<JsonFlatFrame>,
                     last_named: &mut Option<usize>,
                     v2: &mut crate::variables::V2Names,
                     v2_pushed: &mut Vec<bool>,
                     pending_key: &mut Option<std::rc::Rc<str>>| {
        if let Some(popped) = frames.pop() {
            *last_named = popped.prev_last_named;
        }
        if v2_pushed.pop() == Some(true) {
            v2.end();
        }
        if frames.is_empty() {
            v2.current = None;
        }
        finish_value(frames, pending_key);
    };

    let key_matches = |key_raw: &str,
                       frames: &[JsonFlatFrame],
                       last_named: Option<usize>,
                       v2: &crate::variables::V2Names,
                       scratch: &mut String|
     -> bool {
        if matcher.matches(key_raw) {
            return true;
        }
        if wafi_common::find::byte(0, key_raw.as_bytes()).is_some_and(|nul_pos| {
            let prefix = &key_raw[..nul_pos];
            matcher.matches(prefix)
                || matches_flat_v1_suffix(frames, last_named, Some(prefix), matcher, scratch)
        }) {
            return true;
        }
        matches_flat_v1_suffix(frames, last_named, Some(key_raw), matcher, scratch)
            || matches_flat_v2_suffix(v2, matcher, scratch)
    };

    loop {
        i = skip_json_trivia_lenient(out, i);
        if i >= out.len() {
            break;
        }
        let b = out[i];

        // Object key / colon / comma / value state handling (matching `json.rs`).
        if let Some(JsonFlatFrame {
            kind: JsonFlatFrameKind::Object { state, .. },
            ..
        }) = frames.last_mut()
        {
            match *state {
                FlatObjState::KeyOrEnd => {
                    if b == b'}' {
                        i += 1;
                        pop_frame(
                            &mut frames,
                            &mut last_named,
                            &mut v2,
                            &mut v2_pushed,
                            &mut pending_key,
                        );
                        continue;
                    }
                    if matches!(b, b',' | b']' | b':') {
                        i += 1;
                        continue;
                    }
                    if b == b'"' || b == b'\'' {
                        let Some((key_end, after_str)) =
                            find_lenient_json_string_end(out, i + 1, b, allow_nul_colon_key)
                        else {
                            break;
                        };
                        let key_raw: std::rc::Rc<str> = std::rc::Rc::from(fold_key(
                            &unescape_json_string(&out[i + 1..key_end]),
                        ));
                        v2.current = Some(std::rc::Rc::clone(&key_raw));
                        pending_key = Some(key_raw);
                        *state = FlatObjState::Colon;
                        i = after_str;
                        continue;
                    }
                    if b != b'{' && b != b'[' {
                        let start = i;
                        while i < out.len()
                            && out[i] > 0x20
                            && !matches!(
                                out[i],
                                b':' | b',' | b'}' | b']' | b'{' | b'[' | b'"' | b'\''
                            )
                            && !(out[i] == b'/'
                                && out.get(i + 1).is_some_and(|&c| c == b'/' || c == b'*'))
                        {
                            i += 1;
                        }
                        if i > start {
                            let key_raw: std::rc::Rc<str> = std::rc::Rc::from(fold_key(
                                &String::from_utf8_lossy(&out[start..i]),
                            ));
                            v2.current = Some(std::rc::Rc::clone(&key_raw));
                            pending_key = Some(key_raw);
                            *state = FlatObjState::Colon;
                        } else {
                            i += 1;
                        }
                        continue;
                    }
                    // Stray `{` or `[` in `KeyOrEnd`: fall through to value
                    // parsing so nested keys inside it are still inspected.
                }
                FlatObjState::Colon => {
                    if b == b':' {
                        i += 1;
                        *state = FlatObjState::Value;
                    } else if b == b',' {
                        i += 1;
                        pending_key = None;
                        *state = FlatObjState::KeyOrEnd;
                    } else if b == b'}' {
                        pending_key = None;
                        *state = FlatObjState::KeyOrEnd;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                FlatObjState::CommaOrEnd => {
                    if b == b',' {
                        i += 1;
                        *state = FlatObjState::KeyOrEnd;
                    } else if b == b'}' {
                        i += 1;
                        pop_frame(
                            &mut frames,
                            &mut last_named,
                            &mut v2,
                            &mut v2_pushed,
                            &mut pending_key,
                        );
                    } else if b == b'"'
                        || b == b'\''
                        || b.is_ascii_alphabetic()
                        || b == b'_'
                        || b == b'$'
                    {
                        *state = FlatObjState::KeyOrEnd;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                FlatObjState::Value => {
                    if b == b'}' {
                        pending_key = None;
                        *state = FlatObjState::KeyOrEnd;
                        continue;
                    }
                    if b == b',' {
                        i += 1;
                        pending_key = None;
                        *state = FlatObjState::KeyOrEnd;
                        continue;
                    }
                    if b == b']' || b == b':' {
                        i += 1;
                        continue;
                    }
                    if let Some(ref key_raw) = pending_key {
                        if key_matches(key_raw, &frames, last_named, &v2, &mut scratch) {
                            i = mask_json_value_flat(out, i, allow_nul_colon_key);
                            finish_value(&mut frames, &mut pending_key);
                            continue;
                        }
                    }
                }
            }
        } else if let Some(JsonFlatFrame {
            kind:
                JsonFlatFrameKind::Array {
                    expect_value,
                    last_str_matched_leaf,
                    ..
                },
            ..
        }) = frames.last_mut()
        {
            if b == b']' {
                i += 1;
                pop_frame(
                    &mut frames,
                    &mut last_named,
                    &mut v2,
                    &mut v2_pushed,
                    &mut pending_key,
                );
                continue;
            }
            if !*expect_value {
                if b == b',' {
                    i += 1;
                    *expect_value = true;
                    *last_str_matched_leaf = false;
                } else if b == b':' && *last_str_matched_leaf {
                    // Defense-in-depth for `"password": value` appearing inside
                    // unclosed `[` brackets (e.g. `{"a":[[[[... "password":"S"}`):
                    // skip ONLY trivia and extra `:` (never `]`), and only mask
                    // and advance array index when a real value actually follows.
                    *last_str_matched_leaf = false;
                    let mut val_start = i + 1;
                    loop {
                        val_start = skip_json_trivia_lenient(out, val_start);
                        if out.get(val_start) == Some(&b':') {
                            val_start += 1;
                        } else {
                            break;
                        }
                    }
                    let starts_value = out.get(val_start).is_some_and(|&c| {
                        matches!(c, b'"' | b'\'' | b'{' | b'[' | b'-' | b'0'..=b'9')
                            || c.is_ascii_alphabetic()
                    });
                    if starts_value {
                        i = mask_json_value_flat(out, val_start, allow_nul_colon_key);
                        finish_value(&mut frames, &mut pending_key);
                    } else {
                        i = val_start;
                    }
                } else if matches!(b, b'{' | b'[' | b'"' | b'\'' | b'-' | b'0'..=b'9')
                    || b.is_ascii_alphabetic()
                {
                    *expect_value = true;
                    *last_str_matched_leaf = false;
                } else {
                    *last_str_matched_leaf = false;
                    i += 1;
                }
                continue;
            }
            if matches!(b, b',' | b'}' | b':') {
                i += 1;
                continue;
            }
        } else if matches!(b, b',' | b'}' | b']' | b':') {
            i += 1;
            continue;
        }

        // Parse one JSON value (`{`, `[`, string, or primitive).
        let in_array = matches!(
            frames.last().map(|f| &f.kind),
            Some(JsonFlatFrameKind::Array { .. })
        );
        match b {
            b'{' => {
                if in_array
                    && (matches_flat_v1_suffix(&frames, last_named, None, matcher, &mut scratch)
                        || matches_flat_v2_suffix(&v2, matcher, &mut scratch))
                {
                    i = mask_json_value_flat(out, i, allow_nul_colon_key);
                    finish_value(&mut frames, &mut pending_key);
                    continue;
                }
                let pushed = v2.start_map();
                if pushed && matches_flat_v2_suffix(&v2, matcher, &mut scratch) {
                    v2.end();
                    if frames.is_empty() {
                        v2.current = None;
                    }
                    i = mask_json_value_flat(out, i, allow_nul_colon_key);
                    finish_value(&mut frames, &mut pending_key);
                    continue;
                }
                v2_pushed.push(pushed);
                let obj_key = pending_key.take();
                let is_named = obj_key.is_some();
                let prev_last_named = last_named;
                let idx = frames.len();
                frames.push(JsonFlatFrame {
                    kind: JsonFlatFrameKind::Object {
                        key: obj_key,
                        state: FlatObjState::KeyOrEnd,
                    },
                    prev_last_named,
                });
                if is_named {
                    last_named = Some(idx);
                }
                i += 1;
            }
            b'[' => {
                if in_array
                    && (matches_flat_v1_suffix(&frames, last_named, None, matcher, &mut scratch)
                        || matches_flat_v2_suffix(&v2, matcher, &mut scratch))
                {
                    i = mask_json_value_flat(out, i, allow_nul_colon_key);
                    finish_value(&mut frames, &mut pending_key);
                    continue;
                }
                let arr_key = pending_key.take();
                v2.start_array();
                let v2_match = matches_flat_v2_suffix(&v2, matcher, &mut scratch);
                let v1_match = if let Some(ref k) = arr_key {
                    let max_bytes = matcher.max_raw_suffix_bytes();
                    (k.len().saturating_mul(2).saturating_add(1) <= max_bytes && {
                        let v1_arr_leaf = format!("{k}.{k}");
                        matches_flat_v1_suffix(
                            &frames,
                            last_named,
                            Some(&v1_arr_leaf),
                            matcher,
                            &mut scratch,
                        )
                    }) || matches_flat_v1_suffix(
                        &frames,
                        last_named,
                        Some(k),
                        matcher,
                        &mut scratch,
                    )
                } else {
                    false
                };
                if v2_match || v1_match {
                    v2.end();
                    if frames.is_empty() {
                        v2.current = None;
                    }
                    i = mask_json_value_flat(out, i, allow_nul_colon_key);
                    finish_value(&mut frames, &mut pending_key);
                    continue;
                }
                v2_pushed.push(true);
                let prev_last_named = last_named;
                let idx = frames.len();
                frames.push(JsonFlatFrame {
                    kind: JsonFlatFrameKind::Array {
                        key: arr_key,
                        index: 0,
                        expect_value: true,
                        last_str_matched_leaf: false,
                    },
                    prev_last_named,
                });
                last_named = Some(idx);
                i += 1;
            }
            b'"' | b'\'' => {
                let Some((str_end, after_str)) = find_lenient_json_string_end(out, i + 1, b, false)
                else {
                    if in_array
                        && (matches_flat_v1_suffix(
                            &frames,
                            last_named,
                            None,
                            matcher,
                            &mut scratch,
                        ) || matches_flat_v2_suffix(&v2, matcher, &mut scratch))
                    {
                        for slot in &mut out[i + 1..] {
                            *slot = b'*';
                        }
                    }
                    break;
                };
                // Root-level defense-in-depth for bare `"key": value` outside
                // any `{...}` container (e.g. after stray `}`).
                if frames.is_empty() {
                    let after_key = skip_json_trivia_lenient(out, after_str);
                    if out.get(after_key) == Some(&b':') {
                        let key_raw = fold_key(&unescape_json_string(&out[i + 1..str_end]));
                        let matched = matcher.matches(&key_raw)
                            || wafi_common::find::byte(0, key_raw.as_bytes())
                                .is_some_and(|nul_pos| matcher.matches(&key_raw[..nul_pos]));
                        if matched {
                            i = mask_json_value_flat(out, after_key + 1, allow_nul_colon_key);
                            continue;
                        }
                    }
                }
                let leaf_match_for_array = in_array && {
                    let after_key = skip_json_trivia_lenient(out, after_str);
                    out.get(after_key) == Some(&b':') && {
                        let key_raw = fold_key(&unescape_json_string(&out[i + 1..str_end]));
                        matcher.matches(&key_raw)
                            || wafi_common::find::byte(0, key_raw.as_bytes())
                                .is_some_and(|nul_pos| matcher.matches(&key_raw[..nul_pos]))
                    }
                };
                if in_array
                    && (matches_flat_v1_suffix(&frames, last_named, None, matcher, &mut scratch)
                        || matches_flat_v2_suffix(&v2, matcher, &mut scratch))
                {
                    for slot in &mut out[i + 1..str_end] {
                        *slot = b'*';
                    }
                }
                finish_value(&mut frames, &mut pending_key);
                if leaf_match_for_array {
                    if let Some(JsonFlatFrame {
                        kind:
                            JsonFlatFrameKind::Array {
                                last_str_matched_leaf,
                                ..
                            },
                        ..
                    }) = frames.last_mut()
                    {
                        *last_str_matched_leaf = true;
                    }
                }
                i = after_str;
            }
            _ => {
                if in_array
                    && (matches_flat_v1_suffix(&frames, last_named, None, matcher, &mut scratch)
                        || matches_flat_v2_suffix(&v2, matcher, &mut scratch))
                {
                    i = mask_json_value_flat(out, i, allow_nul_colon_key);
                    finish_value(&mut frames, &mut pending_key);
                    continue;
                }
                let start = i;
                while i < out.len()
                    && out[i] > 0x20
                    && !matches!(
                        out[i],
                        b',' | b'}' | b']' | b'{' | b'[' | b'"' | b'\'' | b':'
                    )
                    && !(out[i] == b'/' && out.get(i + 1).is_some_and(|&c| c == b'/' || c == b'*'))
                {
                    i += 1;
                }
                if frames.is_empty() && i > start {
                    let after_tok = skip_json_trivia_lenient(out, i);
                    if out.get(after_tok) == Some(&b':') {
                        let key_raw = fold_key(&String::from_utf8_lossy(&out[start..i]));
                        if matcher.matches(&key_raw) {
                            i = mask_json_value_flat(out, after_tok + 1, allow_nul_colon_key);
                            continue;
                        }
                    }
                }
                if i > start {
                    finish_value(&mut frames, &mut pending_key);
                } else {
                    i += 1;
                }
            }
        }
    }
}

/// Mask a single JSON value (double- or single-quoted string, primitive, or
/// balanced `{...}`/`[...]`, tolerating JSON5/lenient comments and NUL trivia)
/// iteratively with O(1) recursion depth.
fn mask_json_value_flat(out: &mut [u8], start: usize, allow_nul_colon_key: bool) -> usize {
    let start = skip_json_trivia_lenient(out, start);
    match out.get(start).copied() {
        Some(q @ (b'"' | b'\'')) => match find_lenient_json_string_end(out, start + 1, q, false) {
            Some((end, after)) => {
                for slot in &mut out[start + 1..end] {
                    *slot = b'*';
                }
                after
            }
            None => {
                for slot in &mut out[start + 1..] {
                    *slot = b'*';
                }
                out.len()
            }
        },
        Some(b'{' | b'[') => {
            // `true` = object `{...}`, `false` = array `[...]`.
            // Key recognition (`in_key` / `is_obj_key`) is strictly scoped to
            // object frames so array elements containing `\x00:` are never
            // mistaken for object keys and left unredacted.
            let mut containers: Vec<bool> = Vec::new();
            let mut after_colon = false;
            let mut i = start;
            while i < out.len() {
                let in_obj = containers.last().copied().unwrap_or(false);
                let expecting_key = in_obj && !after_colon;
                match out[i] {
                    q @ (b'"' | b'\'') => {
                        match find_lenient_json_string_end(
                            out,
                            i + 1,
                            q,
                            expecting_key && allow_nul_colon_key,
                        ) {
                            Some((end, after_str)) => {
                                let after = skip_json_trivia_lenient(out, after_str);
                                let is_obj_key = expecting_key && out.get(after) == Some(&b':');
                                if !is_obj_key {
                                    for slot in &mut out[i + 1..end] {
                                        *slot = b'*';
                                    }
                                    after_colon = false;
                                }
                                i = after_str;
                            }
                            None => {
                                for slot in &mut out[i + 1..] {
                                    *slot = b'*';
                                }
                                return out.len();
                            }
                        }
                    }
                    b'/' if out.get(i + 1).is_some_and(|&c| c == b'/' || c == b'*') => {
                        i = skip_json_trivia_lenient(out, i);
                    }
                    b'{' => {
                        containers.push(true);
                        after_colon = false;
                        i += 1;
                    }
                    b'[' => {
                        containers.push(false);
                        after_colon = false;
                        i += 1;
                    }
                    b'}' => {
                        if containers.last() == Some(&true) {
                            containers.pop();
                            after_colon = false;
                            i += 1;
                            if containers.is_empty() {
                                return i;
                            }
                        } else {
                            i += 1;
                        }
                    }
                    b']' => {
                        if containers.last() == Some(&false) {
                            containers.pop();
                            after_colon = false;
                            i += 1;
                            if containers.is_empty() {
                                return i;
                            }
                        } else {
                            i += 1;
                        }
                    }
                    b':' => {
                        after_colon = true;
                        i += 1;
                    }
                    b',' => {
                        after_colon = false;
                        i += 1;
                    }
                    b if b <= 0x20 => i += 1,
                    0xEF if out[i..].starts_with(&[0xEF, 0xBB, 0xBF]) => i += 3,
                    _ => {
                        let mut end = i;
                        while end < out.len()
                            && out[end] > 0x20
                            && !matches!(
                                out[end],
                                b',' | b'}' | b']' | b'{' | b'[' | b'"' | b'\'' | b':'
                            )
                            && !(out[end] == b'/'
                                && out.get(end + 1).is_some_and(|&c| c == b'/' || c == b'*'))
                        {
                            end += 1;
                        }
                        let after = skip_json_trivia_lenient(out, end);
                        let is_unquoted_key = expecting_key && out.get(after) == Some(&b':');
                        if !is_unquoted_key {
                            for slot in &mut out[i..end] {
                                *slot = b'*';
                            }
                            after_colon = false;
                        }
                        i = if end == i { i + 1 } else { end };
                    }
                }
            }
            i
        }
        Some(_) => {
            let mut end = start;
            while end < out.len()
                && out[end] > 0x20
                && !matches!(
                    out[end],
                    b',' | b'}' | b']' | b'{' | b'[' | b'"' | b'\'' | b':'
                )
                && !(out[end] == b'/' && out.get(end + 1).is_some_and(|&c| c == b'/' || c == b'*'))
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

/// Skip ASCII whitespace, control bytes (`<= 0x20`, including NUL), UTF-8 BOM,
/// and `//` or `/* ... */` comments in strict `O(N)` time, matching
/// `variables/json.rs::skip_json_trivia`.
fn skip_json_trivia_lenient(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20 {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(&[0xEF, 0xBB, 0xBF]) {
            i += 3;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = if i + 1 < bytes.len() {
                    i + 2
                } else {
                    bytes.len()
                };
                continue;
            }
        }
        break;
    }
    i
}

/// Locate the end of a double- or single-quoted JSON string starting at
/// `start` (the first byte inside the quote). Returns `(content_end, next_pos)`.
/// When `in_key` is true, also accepts a raw NUL byte followed by optional
/// trivia and `:` (matching `variables/json.rs::parse_lenient_json_string` for
/// `"password\x00:"SECRET"`) in strict `O(N)` time.
fn find_lenient_json_string_end(
    bytes: &[u8],
    start: usize,
    quote: u8,
    in_key: bool,
) -> Option<(usize, usize)> {
    let mut i = start;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        let b = bytes[i];
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == quote {
            return Some((i, i + 1));
        }
        if in_key && b == 0 {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] <= 0x20 {
                j += 1;
            }
            if bytes.get(j) == Some(&b':') {
                return Some((i, j));
            }
            i = j;
            continue;
        }
        i += 1;
    }
    None
}

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    // Strict RFC 8259 §2 whitespace only (excludes 0x0C form feed, which
    // `serde_json` rejects and routes into `salvage_json_body`).
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Extract the longest trailing dot-separated suffix of `path` with at most
/// `matcher.max_dots + 1` segments and byte length `<= max_raw_suffix_bytes()`
/// in `O(max_len)` time without scanning giant ancestor segments.
fn bounded_dotted_suffix<'a>(path: &'a str, matcher: &SanitiseArgMatcher) -> &'a str {
    let max_bytes = matcher.max_raw_suffix_bytes();
    let max_dots = matcher.max_dots;
    let bytes = path.as_bytes();
    let mut dots_seen = 0usize;
    let mut start = bytes.len();
    let min_pos = bytes.len().saturating_sub(max_bytes);
    let mut pos = bytes.len();
    while pos > min_pos {
        pos -= 1;
        if bytes[pos] == b'.' {
            start = pos + 1;
            if dots_seen == max_dots {
                return &path[start..];
            }
            dots_seen += 1;
        }
    }
    if min_pos == 0 {
        path
    } else if start < bytes.len() {
        &path[start..]
    } else {
        ""
    }
}

#[allow(clippy::too_many_arguments)]
fn mask_json_value(
    out: &mut [u8],
    pos: usize,
    path: &mut String,
    v2: &mut crate::variables::V2Names,
    scratch: &mut String,
    matcher: &SanitiseArgMatcher,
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
            None => None,
        },
        b'{' => {
            let mut cur = skip_json_ws(out, i + 1);
            if out.get(cur) == Some(&b'}') {
                return Some(cur + 1);
            }
            let pushed = v2.start_map();
            let map_mask_all = mask_all || (pushed && matches_flat_v2_suffix(v2, matcher, scratch));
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
                let leaf_matched = !map_mask_all && matcher.matches(&leaf_folded);
                let nul_suffix_matched = !map_mask_all
                    && !leaf_matched
                    && wafi_common::find::byte(0, leaf_folded.as_bytes()).is_some_and(|nul_pos| {
                        let suffix =
                            bounded_dotted_suffix(&path[..saved_len + 1 + nul_pos], matcher);
                        !suffix.is_empty() && matcher.matches(suffix)
                    });
                v2.current = Some(std::rc::Rc::from(leaf_folded));
                let matched = map_mask_all
                    || leaf_matched
                    || nul_suffix_matched
                    || {
                        let suffix = bounded_dotted_suffix(path.as_str(), matcher);
                        !suffix.is_empty() && matcher.matches(suffix)
                    }
                    || matches_flat_v2_suffix(v2, matcher, scratch);

                cur = skip_json_ws(out, key_end + 1);
                if out.get(cur) != Some(&b':') {
                    path.truncate(saved_len);
                    break None;
                }
                let next =
                    mask_json_value(out, cur + 1, path, v2, scratch, matcher, matched, depth + 1);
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
            let array_mask_all = mask_all || matches_flat_v2_suffix(v2, matcher, scratch);
            let mut idx = 0usize;
            let res = loop {
                cur = skip_json_ws(out, cur);
                let saved_len = path.len();
                {
                    use std::fmt::Write;
                    let _ = write!(path, ".{idx}");
                }
                let matched = array_mask_all || {
                    let suffix = bounded_dotted_suffix(path.as_str(), matcher);
                    !suffix.is_empty() && matcher.matches(suffix)
                };
                let next =
                    mask_json_value(out, cur, path, v2, scratch, matcher, matched, depth + 1);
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
        b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => {
            let end = parse_strict_json_primitive(out, i)?;
            if mask_all {
                for slot in &mut out[i..end] {
                    *slot = b'*';
                }
            }
            Some(end)
        }
        _ => None,
    }
}

/// Validate a strict RFC 8259 JSON primitive (`true`, `false`, `null`, or
/// number) followed immediately by EOF or an RFC 8259 delimiter/whitespace so
/// adjacent comments, NULs, or comma-less keys (`1/*c*/"pw":...`, `1"pw":...`)
/// cleanly fall back to `mask_json_flat_fallback` without mutating `out`.
fn parse_strict_json_primitive(bytes: &[u8], start: usize) -> Option<usize> {
    let end = match bytes.get(start)? {
        b't' => bytes[start..].starts_with(b"true").then_some(start + 4)?,
        b'f' => bytes[start..].starts_with(b"false").then_some(start + 5)?,
        b'n' => bytes[start..].starts_with(b"null").then_some(start + 4)?,
        b'-' | b'0'..=b'9' => {
            let mut p = start;
            if bytes[p] == b'-' {
                p += 1;
            }
            match bytes.get(p).copied()? {
                b'0' => p += 1,
                b'1'..=b'9' => {
                    p += 1;
                    while p < bytes.len() && bytes[p].is_ascii_digit() {
                        p += 1;
                    }
                }
                _ => return None,
            }
            if bytes.get(p) == Some(&b'.') {
                p += 1;
                if !bytes.get(p).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                while p < bytes.len() && bytes[p].is_ascii_digit() {
                    p += 1;
                }
            }
            if matches!(bytes.get(p), Some(b'e' | b'E')) {
                p += 1;
                if matches!(bytes.get(p), Some(b'+' | b'-')) {
                    p += 1;
                }
                if !bytes.get(p).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                while p < bytes.len() && bytes[p].is_ascii_digit() {
                    p += 1;
                }
            }
            p
        }
        _ => return None,
    };
    match bytes.get(end) {
        None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') => Some(end),
        Some(_) => None,
    }
}

fn parse_json_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 || !bytes[..4].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..4]).ok()?;
    u16::from_str_radix(s, 16).ok()
}

/// Strict RFC 8259 §7 JSON string scanner (starting right after opening `"`).
/// Rejects unescaped control bytes (`0x00..=0x1F`), invalid escape sequences,
/// unpaired UTF-16 surrogates, and invalid UTF-8 so any body rejected by
/// `wafi_common::json` forces `mask_json_flat_fallback`.
fn find_json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return std::str::from_utf8(&bytes[start..i]).ok().map(|_| i);
        }
        if b < 0x20 {
            return None;
        }
        if b == b'\\' {
            let esc = *bytes.get(i + 1)?;
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    i += 2;
                }
                b'u' => {
                    let code = parse_json_hex4(bytes.get(i + 2..i + 6)?)?;
                    if (0xDC00..=0xDFFF).contains(&code) {
                        return None;
                    }
                    if (0xD800..=0xDBFF).contains(&code) {
                        if bytes.get(i + 6..i + 8) != Some(b"\\u") {
                            return None;
                        }
                        let low = parse_json_hex4(bytes.get(i + 8..i + 12)?)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        i += 12;
                    } else {
                        i += 6;
                    }
                }
                _ => return None,
            }
            continue;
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
                    for (var_name, value) in
                        crate::engine::text::MatchedVars::new(&self.matched_vars, &self.texts)
                            .iter()
                    {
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
                    for (var_name, value) in
                        crate::engine::text::MatchedVars::new(&self.matched_vars, &self.texts)
                            .iter()
                    {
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
                    for (var_name, _) in
                        crate::engine::text::MatchedVars::new(&self.matched_vars, &self.texts)
                            .iter()
                    {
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
        let mut out = raw.to_vec();
        let empty_positions = s.mask_uri_in_place(&raw, &mut out, self.audit_arg_separator());
        if !s.args.is_empty() && self.request.args_path.iter().next().is_some() {
            let matcher = SanitiseArgMatcher::new(&s.args);
            for (k, v) in self.request.args_path.iter() {
                if matcher.matches(k) {
                    let val = bytes(v);
                    if !val.is_empty() {
                        mask_needle_in_bytes(&raw, &mut out, &val, 0, 0);
                    }
                }
            }
        }
        insert_empty_placeholders(out, &empty_positions)
    }

    fn audit_path(&self) -> Vec<u8> {
        let raw = bytes(&self.request.path);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let mut out = raw.to_vec();
        s.mask_matched_slices_in_place(&raw, &mut out);
        if !s.args.is_empty() && self.request.args_path.iter().next().is_some() {
            let matcher = SanitiseArgMatcher::new(&s.args);
            for (k, v) in self.request.args_path.iter() {
                if matcher.matches(k) {
                    let val = bytes(v);
                    if !val.is_empty() {
                        mask_needle_in_bytes(&raw, &mut out, &val, 0, 0);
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
            let matcher = SanitiseArgMatcher::new(&s.args);
            for (k, v) in self
                .request
                .args_get
                .iter()
                .chain(self.request.args_post.iter())
                .chain(self.request.args_path.iter())
                .chain(self.request.xml.iter())
            {
                if matcher.matches(k) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        secrets.push(raw);
                    }
                }
            }
        }
        if !s.response_args.is_empty() {
            if let Some(proc) = self.response.processor.as_deref() {
                let matcher = SanitiseArgMatcher::new(&s.response_args);
                for (k, v) in proc.args.iter().chain(proc.xml.iter()) {
                    if matcher.matches(k) {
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

    /// Mask an audit-log message string (`msg`, `data`, or matched value),
    /// keeping `out.len() == raw.len()` across all variable redactors and
    /// `targeted_secret_values()` passes before inserting empty `*`
    /// placeholders once at the end.
    fn redact_audit_text(&self, text: &str, exact_var: Option<&str>) -> Vec<u8> {
        let raw = bytes(text);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let (mut out, empty_positions) = if let Some(var) = exact_var {
            s.mask_variable_value_in_place(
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
            (s.mask_matched_slices(&raw), Vec::new())
        };
        if out.len() == raw.len() {
            for secret in self.targeted_secret_values() {
                if raw.eq_ignore_ascii_case(&secret) || out.eq_ignore_ascii_case(&secret) {
                    return vec![b'*'; out.len().max(1)];
                }
                if secret.len() >= 3 {
                    mask_needle_in_bytes(&raw, &mut out, &secret, 0, 0);
                }
            }
        }
        insert_empty_placeholders(out, &empty_positions)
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
                .all(|(_, body)| wafi_common::find::sub(body, needle).is_none())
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
