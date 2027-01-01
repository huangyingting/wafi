//! Fail-closed audit log redaction (`sanitise*` actions).
//!
//! Design (`docs/security/practices.md` §4):
//! - Clean, unambiguous request/response bodies are redacted per targeted
//!   argument/cookie/header/matched span (using `RequestData`'s already-parsed
//!   `multipart_value_spans` for clean multipart, and strict bounded RFC 8259
//!   JSON / XML / URL-encoded redactors).
//! - Any malformed, errored, strict-flagged, or Content-Type-ambiguous body
//!   fails closed to whole-body `[REDACTED]` when `sanitise*` targets body
//!   arguments or matched values, avoiding duplicate salvage parsers.

use std::collections::HashSet;

use super::structured::{mask_json_args, mask_xml_args, skip_json_ws};
use crate::variables::{RequestData, ResponseData};

/// Replacement written for Part C / Part E (and `REQUEST_BODY`/`RESPONSE_BODY`
/// match text) when a body with active `sanitise*` targets is malformed,
/// errored, or ambiguous.
const REDACTED_BODY: &[u8] = b"[REDACTED]";

/// Maximum JSON / XML nesting depth accepted by the clean strict redactors
/// before failing closed to `REDACTED_BODY`.
pub(super) const MAX_REDACT_DEPTH: usize = 128;

/// What `sanitise*` actions asked this transaction to mask with `*` when
/// writing its audit record.
#[derive(Debug, Default)]
pub(crate) struct AuditSanitise {
    request_headers: HashSet<String>,
    response_headers: HashSet<String>,
    /// Stored folded so case-folded wire names and `json.<path>` keys match
    /// consistently.
    args: HashSet<String>,
    /// Response JSON/XML argument names targeted by `sanitiseMatched` on
    /// `RESPONSE_ARGS:<name>` or `RESPONSE_XML:<xpath>`.
    response_args: HashSet<String>,
    /// Cookie names targeted by `sanitiseMatched` on `REQUEST_COOKIES:<name>`.
    cookies: HashSet<String>,
    /// Matched raw byte slices with `(keep_head, keep_tail)` unmasked bytes.
    matched_values: Vec<(Vec<u8>, usize, usize)>,
}

impl AuditSanitise {
    pub(super) fn request_headers(&self) -> &HashSet<String> {
        &self.request_headers
    }

    pub(super) fn response_headers(&self) -> &HashSet<String> {
        &self.response_headers
    }

    pub(super) fn args(&self) -> &HashSet<String> {
        &self.args
    }

    pub(super) fn response_args(&self) -> &HashSet<String> {
        &self.response_args
    }

    pub(super) fn cookies(&self) -> &HashSet<String> {
        &self.cookies
    }

    pub(super) fn insert_request_header(&mut self, name: &str) {
        self.request_headers.insert(name.to_ascii_lowercase());
    }

    pub(super) fn insert_response_header(&mut self, name: &str) {
        self.response_headers.insert(name.to_ascii_lowercase());
    }

    pub(super) fn insert_arg(&mut self, name: &str) {
        self.args.insert(fold_key(name));
    }

    pub(super) fn push_matched_value(&mut self, needle: Vec<u8>, first: usize, last: usize) {
        let entry = (needle, first, last);
        if !self.matched_values.contains(&entry) {
            self.matched_values.push(entry);
        }
    }

    pub(super) fn record_matched_var(&mut self, var_name: &str) {
        if let Some(hdr) = var_name.strip_prefix("REQUEST_HEADERS:") {
            self.request_headers.insert(hdr.to_ascii_lowercase());
        } else if let Some(hdr) = var_name.strip_prefix("RESPONSE_HEADERS:") {
            self.response_headers.insert(hdr.to_ascii_lowercase());
        } else if let Some(arg) = var_name
            .strip_prefix("ARGS:")
            .or_else(|| var_name.strip_prefix("ARGS_GET:"))
            .or_else(|| var_name.strip_prefix("ARGS_POST:"))
            .or_else(|| var_name.strip_prefix("ARGS_PATH:"))
        {
            self.args.insert(fold_key(arg));
        } else if let Some(xpath) = var_name
            .strip_prefix("XML:")
            .or_else(|| var_name.strip_prefix("REQUEST_XML:"))
        {
            self.args.insert(fold_key(&xml_xpath_to_arg_key(xpath)));
        } else if let Some(rarg) = var_name.strip_prefix("RESPONSE_ARGS:") {
            self.response_args.insert(fold_key(rarg));
        } else if let Some(rxpath) = var_name.strip_prefix("RESPONSE_XML:") {
            self.response_args
                .insert(fold_key(&xml_xpath_to_arg_key(rxpath)));
        } else if let Some(cookie) = var_name.strip_prefix("REQUEST_COOKIES:") {
            self.cookies.insert(fold_key(cookie));
        }
    }

    fn targets_request_body(&self) -> bool {
        !self.args.is_empty() || !self.matched_values.is_empty()
    }

    fn targets_response_body(&self) -> bool {
        !self.response_args.is_empty() || !self.matched_values.is_empty()
    }

    pub(super) fn mask_header_value_in_place(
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

    pub(super) fn mask_header_value(&self, request: bool, name: &str, raw: &[u8]) -> Vec<u8> {
        let (out, empty_positions) = self.mask_header_value_in_place(request, name, raw);
        insert_empty_placeholders(out, &empty_positions)
    }

    pub(super) fn mask_uri_in_place(
        &self,
        raw: &[u8],
        out: &mut [u8],
        separator: u8,
    ) -> Vec<usize> {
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

    /// Redact a request body. Returns `REDACTED_BODY` (fail-closed) whenever
    /// body-targeting `sanitise*` actions are active on a malformed, errored,
    /// strict-flagged, or Content-Type-ambiguous body.
    pub(super) fn mask_request_body_in_place(
        &self,
        req: &RequestData,
        raw: &[u8],
        content_types: &[String],
        separator: u8,
    ) -> (Vec<u8>, Vec<usize>) {
        if raw.is_empty() || !self.targets_request_body() {
            return (raw.to_vec(), Vec::new());
        }
        if request_body_has_error_or_ambiguous_ct(req, content_types) {
            return (REDACTED_BODY.to_vec(), Vec::new());
        }

        let ct = content_types.first().map(String::as_str).unwrap_or("");
        let essence = if ct.is_empty() {
            String::new()
        } else {
            super::super::media_type_essence(ct)
        };
        let proc_name = req.body_processor.as_str();
        let is_mp = proc_name.eq_ignore_ascii_case("MULTIPART")
            || super::super::is_multipart_content_type(ct);
        let is_xml =
            proc_name.eq_ignore_ascii_case("XML") || super::super::is_xml_content_type(&essence);
        let is_json =
            proc_name.eq_ignore_ascii_case("JSON") || super::super::is_json_content_type(&essence);
        let is_form = proc_name.eq_ignore_ascii_case("URLENCODED")
            || essence.eq_ignore_ascii_case("application/x-www-form-urlencoded");

        let mode_count =
            usize::from(is_mp) + usize::from(is_xml) + usize::from(is_json) + usize::from(is_form);
        if mode_count > 1 {
            return (REDACTED_BODY.to_vec(), Vec::new());
        }

        let mut masked = raw.to_vec();
        let mut empty_positions = Vec::new();
        let matcher = SanitiseArgMatcher::new(&self.args);

        if is_mp {
            if !is_clean_multipart_request(req, raw, content_types) {
                return (REDACTED_BODY.to_vec(), Vec::new());
            }
            if !matcher.is_empty() {
                mask_multipart_spans_in_place(&mut masked, &req.multipart_value_spans, &matcher);
            }
        } else if is_xml {
            let Ok(pass) = mask_xml_args(raw, content_types, &matcher) else {
                return (REDACTED_BODY.to_vec(), Vec::new());
            };
            merge_redaction_pass(&mut masked, raw, &pass);
        } else if is_json {
            let Ok(pass) = mask_json_args(raw, &matcher) else {
                return (REDACTED_BODY.to_vec(), Vec::new());
            };
            merge_redaction_pass(&mut masked, raw, &pass);
        } else if is_form {
            if raw.contains(&0) {
                return (REDACTED_BODY.to_vec(), Vec::new());
            }
            if !matcher.is_empty() {
                mask_urlencoded_args_in_place_at(
                    raw,
                    &mut masked,
                    0,
                    &matcher,
                    separator,
                    &mut empty_positions,
                );
            }
        } else {
            // Unrecognized or absent Content-Type: allowlist strict RFC 8259 JSON
            // or clean `k=v` urlencoded when `sanitiseArg` is active; otherwise fail closed.
            if raw.contains(&0) {
                return (REDACTED_BODY.to_vec(), Vec::new());
            }
            if !matcher.is_empty() {
                if let Ok(pass) = mask_json_args(raw, &matcher) {
                    merge_redaction_pass(&mut masked, raw, &pass);
                } else if is_clean_urlencoded_body(raw, separator) {
                    mask_urlencoded_args_in_place_at(
                        raw,
                        &mut masked,
                        0,
                        &matcher,
                        separator,
                        &mut empty_positions,
                    );
                } else {
                    return (REDACTED_BODY.to_vec(), Vec::new());
                }
            }
        }

        self.mask_matched_slices_with_ct_in_place(raw, content_types, &mut masked);
        (masked, empty_positions)
    }

    pub(super) fn mask_request_body(
        &self,
        req: &RequestData,
        raw: &[u8],
        content_types: &[String],
        separator: u8,
    ) -> Vec<u8> {
        let (masked, empty_positions) =
            self.mask_request_body_in_place(req, raw, content_types, separator);
        insert_empty_placeholders(masked, &empty_positions)
    }

    /// Redact a response body, failing closed to `REDACTED_BODY` on errored,
    /// ambiguous, or non-strict JSON/XML bodies.
    pub(super) fn mask_response_body(
        &self,
        resp: &ResponseData,
        raw: &[u8],
        response_processor: &str,
        response_content_types: &[String],
    ) -> Vec<u8> {
        if raw.is_empty() || !self.targets_response_body() {
            return raw.to_vec();
        }
        if response_body_has_error_or_ambiguous_ct(resp, response_content_types) {
            return REDACTED_BODY.to_vec();
        }

        let ct = response_content_types
            .first()
            .map(String::as_str)
            .unwrap_or("");
        let essence = if ct.is_empty() {
            String::new()
        } else {
            super::super::media_type_essence(ct)
        };
        let bom_end = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        let start = skip_json_ws(raw, bom_end);
        let looks_json = response_processor.eq_ignore_ascii_case("JSON")
            || super::super::is_json_content_type(&essence)
            || (ct.is_empty() && matches!(raw.get(start), Some(b'{' | b'[')));
        let looks_xml = response_processor.eq_ignore_ascii_case("XML")
            || super::super::is_xml_content_type(&essence);
        if looks_json && looks_xml {
            return REDACTED_BODY.to_vec();
        }

        let mut masked = raw.to_vec();
        let matcher = SanitiseArgMatcher::new(&self.response_args);
        if looks_json {
            let Ok(pass) = mask_json_args(raw, &matcher) else {
                return REDACTED_BODY.to_vec();
            };
            merge_redaction_pass(&mut masked, raw, &pass);
        } else if looks_xml {
            let Ok(pass) = mask_xml_args(raw, response_content_types, &matcher) else {
                return REDACTED_BODY.to_vec();
            };
            merge_redaction_pass(&mut masked, raw, &pass);
        } else if !matcher.is_empty() {
            return REDACTED_BODY.to_vec();
        }
        self.mask_matched_slices_with_ct_in_place(raw, response_content_types, &mut masked);
        masked
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn mask_variable_value_in_place(
        &self,
        var_name: &str,
        raw: &[u8],
        req: &RequestData,
        content_types: &[String],
        separator: u8,
        resp: &ResponseData,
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
                "REQUEST_BODY" | "WAFI_PARSED_BODY" | "WAFI_UNPARSED_BODY" => {
                    return self.mask_request_body_in_place(req, raw, content_types, separator);
                }
                "RESPONSE_BODY" => {
                    return (
                        self.mask_response_body(
                            resp,
                            raw,
                            response_processor,
                            response_content_types,
                        ),
                        Vec::new(),
                    );
                }
                _ => {}
            }
        }
        (self.mask_matched_slices(raw), Vec::new())
    }

    pub(super) fn mask_matched_slices(&self, raw: &[u8]) -> Vec<u8> {
        if self.matched_values.is_empty() || raw.is_empty() {
            return raw.to_vec();
        }
        let mut out = raw.to_vec();
        for (needle, keep_head, keep_tail) in &self.matched_values {
            mask_needle_in_bytes(raw, &mut out, needle, *keep_head, *keep_tail);
        }
        out
    }

    pub(super) fn mask_matched_slices_in_place(&self, raw: &[u8], out: &mut [u8]) {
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

/// Whether `ct` is a single, clean ASCII `Content-Type` without comma-folding,
/// RFC 2045 comments, RFC 2047 encoded-words, RFC 2231 continuations,
/// apostrophe parameter lures, or control characters.
fn is_clean_content_type(ct: &str) -> bool {
    let trimmed = ct.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return false;
    }
    if trimmed
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return false;
    }
    if trimmed.contains('(')
        || trimmed.contains("=?")
        || trimmed.contains("*=")
        || trimmed.contains('\'')
    {
        return false;
    }
    let (parts, malformed) = super::super::split_quote_aware_commas(trimmed);
    if malformed || parts.len() != 1 {
        return false;
    }
    let essence = super::super::media_type_essence(trimmed);
    !essence.is_empty() && essence.contains('/')
}

fn request_body_has_error_or_ambiguous_ct(req: &RequestData, content_types: &[String]) -> bool {
    if req.body_error.is_some()
        || req.urlencoded_error
        || req.inbound_data_error
        || req.no_files_skipped
        || req.multipart_filename_mismatch
        || req
            .multipart
            .as_ref()
            .is_some_and(|m| m.strict_error() || m.unmatched_boundary != 0)
    {
        return true;
    }
    content_types.len() > 1
        || content_types
            .first()
            .is_some_and(|ct| !is_clean_content_type(ct))
}

fn response_body_has_error_or_ambiguous_ct(resp: &ResponseData, content_types: &[String]) -> bool {
    if resp.outbound_data_error
        || resp.has_invalid_content_type
        || resp.processor.as_deref().is_some_and(|p| p.error.is_some())
    {
        return true;
    }
    content_types.len() > 1
        || content_types
            .first()
            .is_some_and(|ct| !is_clean_content_type(ct))
}

/// Whether an unrecognized-CT body is cleanly structured `k=v` URL-encoded form
/// data without JSON/XML/multipart/comment syntax cues.
fn is_clean_urlencoded_body(raw: &[u8], separator: u8) -> bool {
    if raw
        .iter()
        .any(|&b| matches!(b, 0 | b'\r' | b'\n' | b'<' | b'>'))
    {
        return false;
    }
    if wafi_common::find::sub(raw, b"/*").is_some() || wafi_common::find::sub(raw, b"//").is_some()
    {
        return false;
    }
    let start = skip_json_ws(raw, 0);
    if raw[start..].starts_with(b"--") {
        return false;
    }
    if raw.contains(&b':')
        && raw
            .iter()
            .any(|&b| matches!(b, b'{' | b'}' | b'[' | b']' | b'"' | b'\''))
    {
        return false;
    }
    let mut saw_pair = false;
    for part in raw.split(|&b| b == separator) {
        if part.is_empty() {
            continue;
        }
        if !part.contains(&b'=') {
            return false;
        }
        saw_pair = true;
    }
    saw_pair
}

/// Whether a multipart request is strictly standard RFC 7578 so
/// `req.multipart_value_spans` alone is guaranteed complete and unambiguous.
fn is_clean_multipart_request(req: &RequestData, raw: &[u8], content_types: &[String]) -> bool {
    if !req.body_processor.eq_ignore_ascii_case("MULTIPART") || content_types.len() != 1 {
        return false;
    }
    let ct = content_types[0].trim();
    if !super::super::is_multipart_content_type(ct)
        || ct.contains('"')
        || ct.contains('\'')
        || ct.contains('\\')
    {
        return false;
    }
    let mut boundary_count = 0usize;
    for param in ct.split(';').skip(1) {
        let p = param.trim();
        let Some((k, v)) = p.split_once('=') else {
            return false;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let b = v.trim();
            if b.is_empty()
                || !b
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            {
                return false;
            }
            boundary_count += 1;
        }
    }
    if boundary_count != 1 {
        return false;
    }
    if req
        .multipart
        .as_ref()
        .is_none_or(|m| m.strict_error() || m.unmatched_boundary != 0)
    {
        return false;
    }
    if req.multipart_value_spans.is_empty() && !raw.is_empty() {
        return false;
    }
    if req
        .multipart_value_spans
        .iter()
        .any(|(name, _)| name.trim() != name)
    {
        return false;
    }
    for (idx, &b) in raw.iter().enumerate() {
        if b == 0
            || (b == b'\r' && raw.get(idx + 1) != Some(&b'\n'))
            || (b == b'\n' && (idx == 0 || raw[idx - 1] != b'\r'))
        {
            return false;
        }
    }
    for (_, line) in req.multipart_part_headers.iter() {
        if !line.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || line.contains("=?")
            || line.contains("*=")
            || line.contains('\\')
            || line.contains('\'')
        {
            return false;
        }
        let Some((hname, hval)) = line.split_once(':') else {
            return false;
        };
        let (hname, hval) = (hname.trim(), hval.trim());
        if hname.eq_ignore_ascii_case("content-transfer-encoding")
            && !matches!(
                hval.to_ascii_lowercase().as_str(),
                "7bit" | "8bit" | "binary"
            )
        {
            return false;
        }
        if hname.eq_ignore_ascii_case("content-disposition") {
            let name_params = hval
                .split(';')
                .skip(1)
                .filter(|p| {
                    p.split_once('=')
                        .is_some_and(|(pk, _)| pk.trim().eq_ignore_ascii_case("name"))
                })
                .count();
            if name_params > 1 {
                return false;
            }
        }
    }
    true
}

/// Insert `*` placeholders for targeted empty parameter/cookie values (`k=` ->
/// `k=*`) as the final step after all `raw`-aligned redaction passes have run.
pub(super) fn insert_empty_placeholders(out: Vec<u8>, empty_positions: &[usize]) -> Vec<u8> {
    if empty_positions.is_empty() {
        return out;
    }
    let mut expanded = Vec::with_capacity(out.len() + empty_positions.len());
    let mut prev = 0usize;
    for &pos in empty_positions {
        let clamped = pos.min(out.len());
        if clamped < prev || (clamped == prev && prev > 0 && expanded.last() == Some(&b'*')) {
            continue;
        }
        expanded.extend_from_slice(&out[prev..clamped]);
        if clamped == 0 || out[clamped - 1] == b'=' {
            expanded.push(b'*');
        }
        prev = clamped;
    }
    expanded.extend_from_slice(&out[prev..]);
    expanded
}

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
    Preserve,
    EolToLf,
    AttrToSpace,
}

/// Mask all case-insensitive direct, URL-encoded (`%XX`/`+`), JSON-escaped
/// (`\uXXXX`, `\"`, `\\`, ...), and XML-encoded occurrences of `needle` inside
/// `raw`, writing `*` into the corresponding byte positions of `out` while
/// keeping `keep_head` leading and `keep_tail` trailing decoded units unmasked.
pub(super) fn mask_needle_in_bytes(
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
    if raw.contains(&b'%') {
        let (decoded, spans) = decode_urlencoded_with_spans(raw, false);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if raw.contains(&b'+') {
        let (decoded, spans) = decode_urlencoded_with_spans(raw, true);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
    if raw.contains(&b'\\') {
        let (decoded, spans) = decode_json_escapes_with_spans(raw);
        mask_via_decoded_spans(out, &decoded, &spans, needle, head, tail);
    }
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

fn parse_xml_entity(raw: &[u8], i: usize) -> Option<(char, usize)> {
    if raw.get(i + 1) == Some(&b'#') {
        let (radix, start, max_digits) = if matches!(raw.get(i + 2), Some(b'x' | b'X')) {
            (16, i + 3, 6)
        } else {
            (10, i + 2, 7)
        };
        let mut j = start;
        while j < raw.len()
            && if radix == 16 {
                raw[j].is_ascii_hexdigit()
            } else {
                raw[j].is_ascii_digit()
            }
        {
            j += 1;
        }
        if j == start || raw.get(j) != Some(&b';') {
            return None;
        }
        let digits = &raw[start..j];
        let trimmed = digits
            .iter()
            .position(|&b| b != b'0')
            .map_or(&b"0"[..], |pos| &digits[pos..]);
        if trimmed.len() > max_digits {
            return None;
        }
        let cp = u32::from_str_radix(std::str::from_utf8(trimmed).ok()?, radix).ok()?;
        let ch = (cp != 0).then(|| char::from_u32(cp)).flatten()?;
        return Some((ch, j + 1));
    }
    let max_scan = (i + 8).min(raw.len());
    let rel = wafi_common::find::byte(b';', &raw[i + 1..max_scan])?;
    let ch = match &raw[i + 1..i + 1 + rel] {
        b"amp" => '&',
        b"lt" => '<',
        b"gt" => '>',
        b"quot" => '"',
        b"apos" => '\'',
        _ => return None,
    };
    Some((ch, i + 1 + rel + 1))
}

fn decode_xml_with_spans(raw: &[u8], ws_mode: XmlWsMode) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with(b"<!--") {
            if let Some(rel) = wafi_common::find::sub(&raw[i + 4..], b"-->") {
                i = i + 4 + rel + 3;
                continue;
            }
        }
        if raw[i..].starts_with(b"<![CDATA[") {
            let content_start = i + 9;
            if let Some(rel) = wafi_common::find::sub(&raw[content_start..], b"]]>") {
                let content_end = content_start + rel;
                let mut k = content_start;
                while k < content_end {
                    if ws_mode == XmlWsMode::EolToLf && raw[k] == b'\r' {
                        let end = if k + 1 < content_end && raw[k + 1] == b'\n' {
                            k + 2
                        } else {
                            k + 1
                        };
                        decoded.push(b'\n');
                        spans.push((k, end));
                        k = end;
                    } else {
                        decoded.push(raw[k]);
                        spans.push((k, k + 1));
                        k += 1;
                    }
                }
                i = content_end + 3;
                continue;
            }
        }
        if raw[i..].starts_with(b"<?") {
            if let Some(rel) = wafi_common::find::sub(&raw[i + 2..], b"?>") {
                i = i + 2 + rel + 2;
                continue;
            }
        }
        if raw[i] == b'&' {
            if let Some((ch, end)) = parse_xml_entity(raw, i) {
                let mut buf = [0u8; 4];
                for &b in ch.encode_utf8(&mut buf).as_bytes() {
                    decoded.push(b);
                    spans.push((i, end));
                }
                i = end;
                continue;
            }
        }
        if raw[i] == b'\r' && matches!(ws_mode, XmlWsMode::AttrToSpace | XmlWsMode::EolToLf) {
            let end = if raw.get(i + 1) == Some(&b'\n') {
                i + 2
            } else {
                i + 1
            };
            decoded.push(if ws_mode == XmlWsMode::AttrToSpace {
                b' '
            } else {
                b'\n'
            });
            spans.push((i, end));
            i = end;
            continue;
        }
        if ws_mode == XmlWsMode::AttrToSpace && matches!(raw[i], b'\n' | b'\t') {
            decoded.push(b' ');
            spans.push((i, i + 1));
            i += 1;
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

pub(super) fn parse_u16_hex(slice: &[u8]) -> Option<u16> {
    if slice.len() < 4 {
        return None;
    }
    Some(
        (u16::from(hex_val(slice[0])?) << 12)
            | (u16::from(hex_val(slice[1])?) << 8)
            | (u16::from(hex_val(slice[2])?) << 4)
            | u16::from(hex_val(slice[3])?),
    )
}

fn decode_json_escapes_with_spans(raw: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut spans = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            let start = i;
            if raw[i + 1] == b'u' {
                if let Some(code) = raw.get(i + 2..i + 6).and_then(parse_u16_hex) {
                    let (ch, end) = if (0xD800..=0xDBFF).contains(&code)
                        && raw.get(i + 6..i + 8) == Some(b"\\u")
                    {
                        if let Some(low) = raw
                            .get(i + 8..i + 12)
                            .and_then(parse_u16_hex)
                            .filter(|l| (0xDC00..=0xDFFF).contains(l))
                        {
                            let cp = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            (char::from_u32(cp), i + 12)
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
            let esc = match raw[i + 1] {
                b'b' => 0x08,
                b'f' => 0x0c,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                other => other,
            };
            decoded.push(esc);
            spans.push((start, i + 2));
            i += 2;
            continue;
        }
        decoded.push(raw[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    (decoded, spans)
}

pub(super) fn unescape_json_string(raw: &[u8]) -> String {
    let (decoded, _) = decode_json_escapes_with_spans(raw);
    String::from_utf8_lossy(&decoded).into_owned()
}

pub(super) fn fold_key(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_uppercase().to_lowercase()
    }
}

pub(super) fn same_key_or_php(key: &str, selected: &str) -> bool {
    crate::variables::same_key(key, selected)
        || crate::variables::php_name(key)
            .is_some_and(|alias| crate::variables::same_key(&alias, selected))
}

pub(super) fn xml_xpath_to_arg_key(xpath: &str) -> String {
    format!("xml.{}", xpath.trim_start_matches('/').replace('/', "."))
}

pub(super) fn cookie_matches_sanitise(key: &str, cookies: &HashSet<String>) -> bool {
    if cookies.is_empty() || key.is_empty() {
        return false;
    }
    cookies.contains(&fold_key(key))
        || crate::variables::php_name(key).is_some_and(|alias| cookies.contains(&fold_key(&alias)))
}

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
            let val_start = pos + eq + 1;
            let name = String::from_utf8_lossy(&pair[..eq]);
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
/// bounding ancestor and suffix scans to `O(max_len)`.
pub(super) struct SanitiseArgMatcher {
    targets: HashSet<String>,
    pub(super) single_array_targets: HashSet<String>,
    max_len: usize,
    pub(super) max_dots: usize,
    pub(super) has_xml_alias: bool,
}

impl SanitiseArgMatcher {
    pub(super) fn new(args: &HashSet<String>) -> Self {
        let mut targets = HashSet::with_capacity(args.len() * 2);
        let mut single_array_targets = HashSet::new();
        let mut has_xml_alias = false;
        for a in args {
            targets.insert(a.clone());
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
            has_xml_alias,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub(super) fn max_raw_suffix_bytes(&self) -> usize {
        self.max_len.saturating_mul(2).saturating_add(16)
    }

    pub(super) fn matches(&self, key: &str) -> bool {
        if self.targets.is_empty() || key.is_empty() {
            return false;
        }
        self.matches_folded(&fold_key(key))
            || crate::variables::php_name(key)
                .is_some_and(|alias| self.matches_folded(&fold_key(&alias)))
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
        let ancestor_limit = stripped.len().min(self.max_len.saturating_add(1));
        for (idx, &b) in stripped.as_bytes()[..ancestor_limit].iter().enumerate() {
            if b == b'.' && idx > 0 && self.targets.contains(&stripped[..idx]) {
                return true;
            }
        }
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

fn arg_matches_sanitise(key: &str, args: &HashSet<String>) -> bool {
    !args.is_empty() && !key.is_empty() && SanitiseArgMatcher::new(args).matches(key)
}

fn mask_multipart_spans_in_place(
    out: &mut [u8],
    spans: &[(String, std::ops::Range<usize>)],
    matcher: &SanitiseArgMatcher,
) {
    for (name, range) in spans {
        if matcher.matches(name) || matcher.matches(name.trim()) {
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
