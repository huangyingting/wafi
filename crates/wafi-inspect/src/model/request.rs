//! Request data for variable resolution.

use super::budget::ArgumentBudget;
use super::collection::HashMapCollection;
use super::json::flatten_json_body_with_budget;
use super::{content_type, multipart};
use std::borrow::Cow;

mod body;
mod charset;
mod wide;
mod xml_salvage;

use body::NO_FILES_LIMIT_EXCEEDED;
pub use wide::{WideXmlDecoded, decode_xml_wide_with_spans};

/// Request data container.
#[derive(Debug, Clone, Default)]
pub struct RequestData {
    /// HTTP method.
    pub method: String,
    /// Request URI (with query string).
    pub uri: String,
    /// Raw URI.
    pub uri_raw: String,
    /// Request path (without query string).
    pub path: String,
    /// Query string.
    pub query_string: String,
    /// HTTP protocol version.
    pub protocol: String,
    /// Request headers.
    pub headers: HashMapCollection,
    /// GET arguments.
    pub args_get: HashMapCollection,
    /// POST arguments.
    pub args_post: HashMapCollection,
    /// Path arguments: the placeholders of a `@restpath` template the
    /// request's path matched (Coraza's `ARGS_PATH`). Part of `ARGS`.
    pub args_path: HashMapCollection,
    /// `GEO`: what the last `@geoLookup` found, boxed (most transactions
    /// look nothing up).
    pub geo: Option<Box<HashMapCollection>>,
    /// The uploaded files written to disk (`FILES_TMPNAMES`,
    /// `FILES_TMP_CONTENT`), when the upload directives ask for it.
    pub uploads: Option<Box<super::uploads::Uploads>>,
    /// Arguments were dropped because SecArgumentsLimit was reached
    /// (Coraza's `ARGUMENTS_LIMIT_REACHED`).
    pub arguments_limit_reached: bool,
    /// The request target is not one Go's `url.ParseRequestURI` reads, has
    /// a raw `#`, or is `scheme:rest` (Coraza's `URI_PARSE_ERROR`).
    pub uri_parse_error: bool,
    /// Cookies.
    pub cookies: HashMapCollection,
    /// The XML body flattened for `XML:` targets: element text as
    /// `xml.<path>`, attributes as `xml.<path>.@<name>`. Empty with
    /// `SecParseXmlIntoArgs OnlyArgs`, as v3 then builds no document.
    pub xml: HashMapCollection,
    /// String arguments of a GraphQL request (`GQL_ARGS`, key
    /// `<field>.<argument>`), given by the host's GraphQL guard (#151).
    pub gql_args: HashMapCollection,
    /// String variables of a GraphQL request (`GQL_VARS`, key the
    /// variable's path, `input:name`, `ids[0]`), given by the host (#151).
    pub gql_vars: HashMapCollection,
    /// Text fields of a gRPC request's Protobuf messages (`GRPC_FIELDS`,
    /// key the field path: its name, or tag numbers without a schema),
    /// given by the host's gRPC guard (#151).
    pub grpc_fields: HashMapCollection,
    /// Multipart part headers (key = part name, value = full header line),
    /// populated by the multipart body processor. Mirrors ModSecurity's
    /// `MULTIPART_PART_HEADERS` collection.
    pub multipart_part_headers: HashMapCollection,
    /// Uploaded files (key = part name, value = client-supplied filename),
    /// populated by the multipart body processor. Backs `FILES`/`FILES_NAMES`.
    pub files: HashMapCollection,
    /// Size in bytes of each uploaded file (key = part name), populated by
    /// the multipart body processor. Backs `FILES_SIZES`.
    pub files_sizes: HashMapCollection,
    /// Total size in bytes of all uploaded files. Backs `FILES_COMBINED_SIZE`.
    pub files_combined_size: u64,
    /// Name of every multipart part (key = value = part name). Backs
    /// `MULTIPART_NAME`.
    pub multipart_names: HashMapCollection,
    /// Filename of every multipart part that has one (key = part name).
    /// Backs `MULTIPART_FILENAME`.
    pub multipart_filenames: HashMapCollection,
    /// Charset of every part whose filename came from `filename*` (key =
    /// part name). Backs `MULTIPART_FILENAME_CHARSET`.
    pub multipart_filename_charsets: HashMapCollection,
    /// Language of every part whose filename came from `filename*` and
    /// gave one (key = part name). Backs `MULTIPART_FILENAME_LANGUAGE`.
    pub multipart_filename_languages: HashMapCollection,
    /// What the multipart processor's strict checks found, backing the
    /// `MULTIPART_*` flag variables; `None` when it did not run.
    pub multipart: Option<super::MultipartFlags>,
    /// A multipart part's `filename` and `filename*` differ; the
    /// transaction sets `TX:MSC_MULTIPART_FILENAME_MISMATCH` from it.
    pub multipart_filename_mismatch: bool,
    /// Exact `(field_name, value_byte_range)` spans inside `body` recorded by
    /// `variables/multipart.rs` so audit-log redaction masks the exact parsed
    /// part values with zero parser differential.
    pub multipart_value_spans: Vec<(String, std::ops::Range<usize>)>,
    /// Per-`args_post` entry body value spans for multipart form fields,
    /// keyed identically to `args_post` (`OrderedMap` by field name) so
    /// `Ir::spans()` aligns 1-to-1 with `HashMapCollection::iter()` even when
    /// duplicate field names are interleaved (`a`, `b`, `a`), alongside empty
    /// fields, file uploads, and transfer-decoded views.
    pub multipart_args_post_spans:
        wafi_common::ordered::OrderedMap<Vec<Option<std::ops::Range<usize>>>>,
    /// Identifier unique to this transaction. Backs `UNIQUE_ID`.
    pub unique_id: String,
    /// When the transaction was created. `DURATION` counts from here, on
    /// the monotonic clock so that a wall-clock step cannot skew it.
    pub started: Option<std::time::Instant>,
    /// Name of the body processor that handled the request body
    /// (`MULTIPART`, `URLENCODED`, `JSON`, or empty when none ran). Backs
    /// `REQBODY_PROCESSOR`.
    pub body_processor: String,
    /// A body of a type no processor takes was read as one JSON document
    /// ([`Self::parse_unknown_body`]); `body_processor` stays empty.
    pub body_sniffed_json: bool,
    /// `REQUEST_BODY` is withheld (`SecRequestBodyVariable Processor` and
    /// no URLENCODED processor or forced variable).
    pub body_variable_hidden: bool,
    /// `REQBODY_PROCESSOR` is present (empty) when no processor ran, as in
    /// ModSecurity v2 (`SecRequestBodyVariable Processor`).
    pub body_processor_empty_present: bool,
    /// Why the body processor could not process the body, if it failed.
    ///
    /// Backs `REQBODY_ERROR` (1 when set, 0 otherwise) and
    /// `REQBODY_ERROR_MSG`. CRS rule 200002 blocks on this, which only works
    /// if a failed parse is observable: a strict parser rejecting a payload
    /// that the origin application happily accepts is a bypass when it
    /// happens quietly.
    pub body_error: Option<String>,
    /// The XML processor read the body as a document tree, without an
    /// error (v3 builds one unless SecParseXmlIntoArgs is OnlyArgs):
    /// `@validateDTD` has a document to validate.
    pub xml_document: bool,
    /// Document-order concatenated text across all elements in an XML body
    /// whenever text spans multiple elements (e.g. mixed content like
    /// `<q>1' <b>U</b>NION <b>S</b>ELECT</q>`), matching ModSecurity v3's
    /// `xmlNodeGetContent(/*)` so `XML:/*` cannot be bypassed by inline markup.
    pub xml_root_text: Option<String>,
    /// Request body.
    pub body: Vec<u8>,
    /// Phase 2 has begun: `Some(whether the body is part of FULL_REQUEST)`
    /// (it is when body access is on, as v3 keeps no body otherwise).
    pub full_request: Option<bool>,
    /// An argument of the query string or a urlencoded body has a `%` not
    /// followed by two hex digits (`URLENCODED_ERROR`).
    pub urlencoded_error: bool,
    /// Whether acquisition exceeded the configured body limit.
    pub inbound_data_error: bool,
    /// A urlencoded, JSON or XML body over SecRequestBodyNoFilesLimit was
    /// left unparsed, so no rule saw its arguments. The transaction applies
    /// SecRequestBodyLimitAction to it once the body's rules have run.
    pub no_files_skipped: bool,
    /// Client IP address.
    pub client_ip: String,
    /// Client port.
    pub client_port: u16,
    /// Server name.
    pub server_name: String,
    /// Local address the connection was accepted on. Backs `SERVER_ADDR`.
    pub server_addr: String,
    /// Server port.
    pub server_port: u16,
    /// `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit` and
    /// `SecArgumentSeparator`, set by the transaction before the request is
    /// read.
    pub limits: BodyLimits,
    /// `REQUEST_LINE`, built when a rule first reads it and kept: CRS reads
    /// it from about a dozen rules a request. The setters of the method,
    /// target and protocol forget it.
    request_line: std::sync::OnceLock<String>,
}

/// `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit`,
/// `SecRequestBodyJsonDepthLimit` and `SecArgumentSeparator`, when set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyLimits {
    /// Most arguments, query and body together (v3 counts `ARGS`); the ones
    /// over it are not added.
    pub arguments: Option<usize>,
    /// Most request body bytes other than the files of a multipart body;
    /// over it the body is a request body error.
    pub no_files: Option<usize>,
    /// SecRequestBodyLimitAction ProcessPartial: a urlencoded, JSON or XML
    /// body over `no_files` has its first `no_files` bytes inspected rather
    /// than none (ModSecurity v2's and Coraza's reading of the action).
    pub no_files_partial: bool,
    /// `SecRequestBodyJsonDepthLimit`: most nested JSON arrays and objects.
    pub json_depth: Option<usize>,
    /// `SecResponseBodyJsonDepthLimit` (Coraza): the same for a JSON
    /// response body.
    pub response_json_depth: Option<usize>,
    /// `SecArgumentSeparator`: what separates the arguments of a query
    /// string and of a urlencoded body (an ASCII byte; `&` when unset).
    pub argument_separator: Option<u8>,
}

/// Whether Coraza sets `URI_PARSE_ERROR` for the target `uri` of a request
/// with `method`: a raw `#`; for a CONNECT authority, no host or a port
/// that is not digits; otherwise a control byte, a `%` without two hex
/// digits in the path, a target that is neither origin form, `*` nor
/// absolute, or `scheme:rest` with no `/` after the colon (Go's
/// `url.ParseRequestURI`, which Coraza parses the target with).
fn uri_parse_error(uri: &str, method: &str) -> bool {
    if uri.contains('#') {
        return true;
    }
    let bytes = uri.as_bytes();
    let bad_escape = |path: &[u8]| {
        path.iter().enumerate().any(|(i, &b)| {
            b == b'%'
                && !(path.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && path.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        })
    };
    let port_ok = |authority: &[u8]| {
        let host = authority.rsplit(|&b| b == b'@').next().unwrap_or_default();
        // `[v6]:port` or `host:port`: whatever follows the last colon after
        // any bracket must be digits.
        let after_bracket = host.iter().rposition(|&b| b == b']').map_or(0, |at| at + 1);
        match host[after_bracket..].iter().rposition(|&b| b == b':') {
            Some(colon) => host[after_bracket + colon + 1..]
                .iter()
                .all(u8::is_ascii_digit),
            None => true,
        }
    };
    if method.eq_ignore_ascii_case("CONNECT")
        && !bytes.starts_with(b"/")
        && !bytes.iter().any(|&b| b == b'/' || b == b'?')
    {
        let host = bytes.rsplit(|&b| b == b'@').next().unwrap_or_default();
        let name = host.split(|&b| b == b':').next().unwrap_or_default();
        return name.is_empty() || !port_ok(bytes) || bytes.iter().any(|&b| b < 0x21 || b == 0x7f);
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let path_of = |rest: &[u8]| -> Vec<u8> {
        rest.split(|&b| b == b'?')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    if uri == "*" {
        return false;
    }
    if bytes.starts_with(b"/") {
        return bad_escape(&path_of(bytes));
    }
    let Some(colon) = uri.find(':') else {
        return true;
    };
    let scheme = &bytes[..colon];
    let is_scheme = !scheme.is_empty()
        && scheme[0].is_ascii_alphabetic()
        && scheme[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
    if !is_scheme {
        return true;
    }
    let rest = &bytes[colon + 1..];
    if let Some(after) = rest.strip_prefix(b"//") {
        let end = after
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after.len());
        return !port_ok(&after[..end]) || bad_escape(&path_of(&after[end..]));
    }
    // `scheme:/path` has a path; `scheme:rest` is opaque, flagged.
    !rest.starts_with(b"/") || bad_escape(&path_of(rest))
}

impl RequestData {
    /// Create new request data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the URI and parse path/query string.
    ///
    /// As libmodsecurity v3's `Transaction::processURI`: `REQUEST_URI_RAW`
    /// (and `REQUEST_LINE`) keep the URI as it arrived. A fragment is dropped
    /// from everything else. `REQUEST_FILENAME` (and `REQUEST_BASENAME`) is
    /// the path before the first `?`, and `REQUEST_URI` the whole URI, both
    /// `%XX`-decoded by `uri_decode` (a `+` and an invalid escape kept);
    /// of a target that starts with a scheme, all but `REQUEST_URI_RAW`
    /// start at its path ([`origin_form`]), which is `*` for an `OPTIONS`
    /// request ([`set_method`](Self::set_method) first) that names none.
    /// `QUERY_STRING` stays raw; its arguments are form-decoded.
    pub fn set_uri(&mut self, uri: &str) {
        self.request_line = std::sync::OnceLock::new();
        self.uri_raw = uri.to_string();
        self.uri_parse_error = uri_parse_error(uri, &self.method);
        // A raw `#` ends the target, as in v3: rules written for v3 match
        // the values without it. Coraza keeps the query after it instead;
        // URI_PARSE_ERROR lets a rule reject such a target either way.
        let uri = uri.split_once('#').map_or(uri, |(before, _)| before);
        let target = origin_form(uri, self.method.eq_ignore_ascii_case("OPTIONS"));
        let uri = target.as_ref();
        self.uri = uri_decode(uri);

        if let Some((path, query)) = uri.split_once('?') {
            self.path = uri_decode(path);
            self.parse_query_string(query);
            self.query_string = query.to_string();
        } else {
            self.path = uri_decode(uri);
            self.query_string.clear();
        }
    }

    /// Set the HTTP method.
    pub fn set_method(&mut self, method: &str) {
        self.request_line = std::sync::OnceLock::new();
        self.method = method.to_string();
    }

    /// Set the protocol.
    pub fn set_protocol(&mut self, protocol: &str) {
        self.request_line = std::sync::OnceLock::new();
        self.protocol = protocol.to_string();
    }

    /// The request line as it arrived (`REQUEST_LINE`).
    pub fn request_line(&self) -> String {
        self.request_line_ref().to_owned()
    }

    /// [`request_line`](Self::request_line), built once and borrowed.
    pub fn request_line_ref(&self) -> &str {
        self.request_line.get_or_init(|| {
            let uri = if self.uri_raw.is_empty() {
                &self.uri
            } else {
                &self.uri_raw
            };
            format!("{} {} {}", self.method, uri, self.protocol)
        })
    }

    /// `FULL_REQUEST`, from phase 2 on, as v3.0.19 builds it: the request
    /// line, a blank line, a `name: value` line per header, a blank line,
    /// and the body (when body access is on). Built when a rule asks, not
    /// for every request.
    pub fn full_request(&self) -> Option<String> {
        let with_body = self.full_request?;
        let mut out = self.request_line_ref().to_owned();
        out.push_str("\n\n");
        for (name, value) in self.headers.all() {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
        out.push('\n');
        if with_body {
            out.push_str(&self.body_str());
        }
        Some(out)
    }

    /// `FULL_REQUEST_LENGTH`: its length in bytes, the body counted as it
    /// arrived.
    pub fn full_request_length(&self) -> Option<usize> {
        let with_body = self.full_request?;
        let headers: usize = self
            .headers
            .all()
            .into_iter()
            .map(|(name, value)| name.len() + 2 + value.len() + 1)
            .sum();
        let body = if with_body { self.body.len() } else { 0 };
        Some(self.request_line_ref().len() + 2 + headers + 1 + body)
    }

    /// `REMOTE_USER`: the user name of a `Basic` Authorization header, as v3
    /// reads it (the decoded credentials up to the first `:`), matching the
    /// auth scheme case-insensitively per RFC 9110 §11.1 / RFC 7617 §2.
    pub fn remote_user(&self) -> Option<String> {
        for header in self.headers.get("authorization")? {
            let trimmed = header.trim_start_matches([' ', '\t']);
            let Some((scheme, rest)) = trimmed.split_once([' ', '\t']) else {
                continue;
            };
            if !scheme.eq_ignore_ascii_case("basic") {
                continue;
            }
            let encoded = rest.trim_matches([' ', '\t']);
            if let Ok(decoded) = wafi_common::base64::decode(encoded.as_bytes()) {
                if let Some(colon) = decoded.iter().position(|&b| b == b':') {
                    return Some(crate::bytes::text_from_vec(decoded[..colon].to_vec()));
                }
            }
        }
        None
    }

    /// Add a request header. Spaces and tabs around the value are not part
    /// of it (RFC 9110 §5.5) and are dropped before it is stored or used,
    /// as v3.0.19 does.
    pub fn add_header(&mut self, name: &str, value: &str) {
        let value = value.trim_matches([' ', '\t']);
        let lower = name.to_lowercase();
        if lower == "cookie" {
            self.parse_cookie_header(value);
        }
        self.headers.add(lower, value.to_string());
    }

    /// Parse a `Cookie` request header into the cookies collection, as v3
    /// does (`Transaction::addRequestHeader`): pairs parted by `;`, the
    /// name's leading blanks dropped, the value kept as sent (a leading
    /// blank is the value's, and a rule anchored at it sees it).
    fn parse_cookie_header(&mut self, value: &str) {
        for pair in value.split(';') {
            if pair.trim().is_empty() {
                continue;
            }
            match pair.split_once('=') {
                Some((k, v)) => {
                    let raw = k.trim_start();
                    let trimmed = raw.trim_end_matches([' ', '\t']);
                    self.cookies.add(raw.to_string(), v.to_string());
                    // Backends (Node/Express, Django, Flask, Rack, ASP.NET) trim
                    // OWS before `=`; index the trimmed name too so rules
                    // targeting `REQUEST_COOKIES:session` cannot be bypassed by
                    // `Cookie: session =<payload>`.
                    if trimmed != raw && !trimmed.is_empty() {
                        self.cookies.add(trimmed.to_string(), v.to_string());
                    }
                }
                // A name with no value (v3), and also a value under no name:
                // backends disagree, and some read `{{payload}}` in
                // `a=1; {{payload}}` as a value (as Coraza keeps it).
                None => {
                    let raw = pair.trim_start();
                    let trimmed = raw.trim_end_matches([' ', '\t']);
                    self.cookies.add(raw.to_string(), String::new());
                    if trimmed != raw && !trimmed.is_empty() {
                        self.cookies.add(trimmed.to_string(), String::new());
                    }
                    self.cookies.add(String::new(), pair.trim().to_string());
                }
            }
        }
    }

    /// Append to request body.
    pub fn append_body(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    /// Whether a PHP backend reads `ARGS_POST` under its own names
    /// (`resolver::php_name`): a form, not a JSON or XML body.
    pub fn php_post_names(&self) -> bool {
        !self.body_sniffed_json && !matches!(self.body_processor.as_str(), "JSON" | "XML")
    }

    /// Get body as string.
    pub fn body_str(&self) -> String {
        // Bytes that are not UTF-8 kept as themselves (crate::bytes)
        crate::bytes::text(&self.body)
    }

    /// Get body length.
    pub fn body_length(&self) -> usize {
        self.body.len()
    }

    /// Parse query string into args_get.
    fn parse_query_string(&mut self, qs: &str) {
        self.urlencoded_error |= has_invalid_escape(qs.as_bytes());
        let mut room = self.argument_room();
        let separator = self.argument_separator();
        for pair in qs.split(separator) {
            if pair.is_empty() {
                continue;
            }
            // Past SecArgumentsLimit the rest are skipped, as in v3, and
            // ARGUMENTS_LIMIT_REACHED says so (Coraza)
            if room == 0 {
                self.arguments_limit_reached = true;
                break;
            }
            room -= 1;
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                // URL decode
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_get.add(key, value);
            } else {
                let key = form_decode(pair);
                self.args_get.add(key, String::new());
            }
        }
    }

    /// Add the path argument `key` with `value` (`@restpath`), unless it
    /// holds that value already. Path arguments have SecArgumentsLimit to
    /// themselves, as Coraza counts each source apart; one over it is
    /// dropped and sets [`arguments_limit_reached`](Self::arguments_limit_reached).
    /// Whether it was added.
    pub fn add_path_argument(&mut self, key: &str, value: &str) -> bool {
        if self.args_path.values(key).iter().any(|v| v == value) {
            return false;
        }
        if self
            .limits
            .arguments
            .is_some_and(|limit| self.args_path.count() >= limit)
        {
            self.arguments_limit_reached = true;
            return false;
        }
        self.args_path.add(key.to_owned(), value.to_owned());
        true
    }

    /// How many more arguments SecArgumentsLimit allows (v3 counts `ARGS`,
    /// the query's and the body's together).
    fn argument_separator(&self) -> char {
        char::from(self.limits.argument_separator.unwrap_or(b'&'))
    }

    fn argument_room(&self) -> usize {
        self.limits.arguments.map_or(usize::MAX, |limit| {
            limit.saturating_sub(self.args_get.count() + self.args_post.count())
        })
    }

    /// SecRequestBodyNoFilesLimit for a body all of which counts (urlencoded,
    /// JSON, XML): over it, the body is an error and is not parsed, as in v3,
    /// and `no_files_skipped` tells the transaction, which then applies
    /// SecRequestBodyLimitAction (a body nothing inspected must not pass
    /// for want of rule 200002). With ProcessPartial, the first `no_files`
    /// bytes are parsed instead.
    fn over_no_files_limit(&mut self) -> bool {
        let Some(limit) = self
            .limits
            .no_files
            .filter(|&limit| self.body.len() > limit)
        else {
            return false;
        };
        self.inbound_data_error = true;
        if self.limits.no_files_partial {
            self.body.truncate(limit);
            return false;
        }
        self.body_error = Some(NO_FILES_LIMIT_EXCEEDED.into());
        self.no_files_skipped = true;
        true
    }

    /// Get all arguments (GET + POST combined).
    pub fn all_args(&self) -> Vec<(&str, &str)> {
        let mut all = self.args_get.all();
        all.extend(self.args_post.all());
        all
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let first = needle[0];
    let mut pos = 0;
    while let Some(rel) = wafi_common::find::byte(first, &haystack[pos..]) {
        let idx = pos + rel;
        if haystack[idx..].starts_with(needle) {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

/// Deepest element nesting the XML processor will descend.
///
/// The reader (crate::xml) does not recurse, so this bounds work and
/// argument-name length rather than stack depth.
const MAX_XML_DEPTH: usize = 64;

/// Resolve an entity reference this engine is willing to expand.
///
/// The five predefined XML entities and numeric character references only.
/// Custom entities declared in an internal DTD subset are deliberately not
/// resolved: expanding those is precisely the mechanism behind XXE and
/// billion-laughs, and no amount of care makes expanding attacker-supplied
/// entity definitions safe.
fn resolve_entity(name: &str) -> Option<String> {
    if let Some(predefined) = crate::xml::predefined(name) {
        return Some(predefined.to_string());
    }
    // Numeric character references, as XML 1.0 writes them (CharRef):
    // `&#65;` and `&#x41;`, digits only (no sign, which libxml2 refuses;
    // `&#X41;` is not XML), to characters XML allows (not `&#0;`).
    crate::xml::character(name).map(|c| c.to_string())
}

/// Element and attribute names are ASCII in practice; a malformed name is kept
/// (its bytes that are not UTF-8 as themselves, crate::bytes) rather than
/// rejecting a document over it when the payload is elsewhere.
fn decode_name(raw: &[u8]) -> String {
    crate::bytes::text(raw)
}

/// Whether an attribute's qualified name declares a namespace: `xmlns` itself
/// or an `xmlns:<prefix>`.
/// Only the white space between two tags (v3's `isBlank`).
fn is_blank(text: &str) -> bool {
    text.bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn is_namespace_declaration(name: &str) -> bool {
    name == "xmlns" || name.starts_with("xmlns:")
}

/// libmodsecurity v3's `utils::uri_decode`: each `%XX` decoded to its byte,
/// anything else (a `+`, an invalid or truncated escape) kept. Decoded bytes
/// that are not UTF-8 are kept as themselves (crate::bytes).
fn uri_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    // The request's bytes (crate::bytes)
    let raw = crate::bytes::request_bytes(s);
    let b = &*raw;
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    crate::bytes::text_from_vec(out)
}

/// The path and query of a request target that starts with a scheme
/// (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`, in any case): after
/// `scheme://authority`, with a `/` for an empty path, or after `scheme:`
/// that a `/`, a `?` or nothing follows; the empty path of `scheme://host`
/// is `*` for an `OPTIONS` request (`asterisk`). Any other target is kept as
/// sent:
/// an origin form, `*`, an authority form (`host:443`), `http:admin`, or a
/// "scheme" that is not one (`1http:`, `ht_tp:`, `:`).
fn origin_form(target: &str, asterisk: bool) -> Cow<'_, str> {
    let scheme_len = target
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
        .unwrap_or(target.len());
    if scheme_len == 0
        || !target.as_bytes()[0].is_ascii_alphabetic()
        || target.as_bytes().get(scheme_len) != Some(&b':')
    {
        return Cow::Borrowed(target);
    }
    let rest = &target[scheme_len + 1..];
    if let Some(authority) = rest.strip_prefix("//") {
        let empty_path = if asterisk { "*" } else { "/" };
        return match authority.find(['/', '?']) {
            Some(end) if authority.as_bytes()[end] == b'/' => Cow::Borrowed(&authority[end..]),
            Some(end) => Cow::Owned(format!("{empty_path}{}", &authority[end..])),
            None => Cow::Borrowed(empty_path),
        };
    }
    match rest.bytes().next() {
        None | Some(b'/' | b'?') => Cow::Borrowed(rest),
        Some(_) => Cow::Borrowed(target),
    }
}

/// Decode one component of `application/x-www-form-urlencoded` input.
///
/// In that encoding `+` denotes a space -- it is what a browser emits for a
/// space in a submitted form -- so decoding only percent-escapes leaves the
/// argument holding a literal `+` where the origin application will see a
/// space. Any rule matching a payload that contains whitespace then misses,
/// which is a bypass rather than a coverage gap: the same request reaches the
/// application as spaces either way.
///
/// The `+` substitution happens *before* percent-decoding, so a plus that was
/// genuinely sent as `%2B` survives as a plus instead of becoming a space.
/// Whether `text` has a `%` not followed by two hex digits: what v3 counts
/// as invalid in an argument (`urldecode_nonstrict_inplace`) and reports as
/// `URLENCODED_ERROR`. The separators (`&`, `=`) are not hex digits, so
/// checking the whole text is checking each argument.
fn has_invalid_escape(text: &[u8]) -> bool {
    let mut rest = text;
    while let Some(at) = rest.iter().position(|&b| b == b'%') {
        let hex = rest.get(at + 1..at + 3);
        if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
            return true;
        }
        rest = &rest[at + 3..];
    }
    false
}

fn form_decode(component: &str) -> String {
    let plus_decoded: Cow<'_, str> = if component.as_bytes().contains(&b'+') {
        Cow::Owned(component.replace('+', " "))
    } else {
        Cow::Borrowed(component)
    };
    // Decoded on the request's bytes, and bytes that are not UTF-8 kept as
    // themselves (crate::bytes)
    let raw = crate::bytes::request_bytes(&plus_decoded);
    crate::bytes::text_from_vec(wafi_common::percent::decode(&raw).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQUEST_LINE is built once and kept; the setters forget it.
    #[test]
    fn the_request_line_follows_its_parts() {
        let mut req = RequestData::new();
        req.set_method("GET");
        req.set_uri("/a?x=1");
        req.set_protocol("HTTP/1.1");
        assert_eq!(req.request_line(), "GET /a?x=1 HTTP/1.1");
        req.set_uri("/b");
        assert_eq!(req.request_line(), "GET /b HTTP/1.1");
        req.set_method("POST");
        req.set_protocol("HTTP/2.0");
        assert_eq!(req.request_line_ref(), "POST /b HTTP/2.0");
    }

    #[test]
    fn test_parse_cookie_header() {
        let mut req = RequestData::new();
        req.add_header("Cookie", "session=abc123; theme=dark; bare");
        assert_eq!(req.cookies.get("session"), Some(vec!["abc123"]));
        assert_eq!(req.cookies.get("theme"), Some(vec!["dark"]));
        assert_eq!(req.cookies.get("bare"), Some(vec![""]));
    }

    #[test]
    fn test_parse_multipart_body_fields_and_headers() {
        let mut req = RequestData::new();
        let body = "--XyZ\r\n\
                    Content-Disposition: form-data; name=\"field1\"\r\n\
                    \r\n\
                    value1\r\n\
                    --XyZ\r\n\
                    Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    file contents\r\n\
                    --XyZ--\r\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=XyZ"));

        // Form field lands in ARGS_POST.
        assert_eq!(req.args_post.get("field1"), Some(vec!["value1"]));
        // File part does NOT land in ARGS_POST but in FILES.
        assert_eq!(req.args_post.get("upload"), None);
        assert_eq!(req.files.get("upload"), Some(vec!["a.txt"]));

        // Every part header line is recorded under the part name.
        let field1_headers = req.multipart_part_headers.get("field1").unwrap();
        assert_eq!(
            field1_headers,
            vec!["Content-Disposition: form-data; name=\"field1\""]
        );
        let upload_headers = req.multipart_part_headers.get("upload").unwrap();
        assert!(upload_headers.contains(&"Content-Type: text/plain"));
        assert_eq!(req.body_processor, "MULTIPART");
    }

    #[test]
    fn test_parse_multipart_body_quoted_boundary_and_lf_only() {
        let mut req = RequestData::new();
        let body = "--b1\nContent-Disposition: form-data; name=\"k\"\n\nv\n--b1--\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=\"b1\""));
        assert_eq!(req.args_post.get("k"), Some(vec!["v"]));
        let flags = req.multipart.as_ref().unwrap();
        assert!(flags.boundary_quoted && flags.lf_line && flags.strict_error());
    }

    #[test]
    fn test_parse_multipart_body_missing_boundary() {
        let mut req = RequestData::new();
        req.append_body(b"irrelevant");
        assert!(!req.parse_multipart_body("multipart/form-data"));
        assert_eq!(req.body_processor, "MULTIPART");
        assert_eq!(
            req.body_error.as_deref(),
            Some("Multipart parsing error: Multipart: Boundary not found in C-T.")
        );
        assert!(req.multipart.as_ref().is_some_and(|f| f.strict_error()));
    }

    fn limited(arguments: Option<usize>, no_files: Option<usize>, body: &[u8]) -> RequestData {
        let mut req = RequestData::new();
        req.limits = BodyLimits {
            arguments,
            no_files,
            ..BodyLimits::default()
        };
        req.append_body(body);
        req
    }

    #[test]
    fn sec_arguments_limit_counts_query_and_body_arguments() {
        // The query's arguments come first; the rest of the urlencoded body
        // is skipped, an error (as Coraza; v3 reports nothing) and the flag
        let mut req = limited(Some(3), None, b"c=3&d=4&e=5");
        req.add_header("Content-Type", "application/x-www-form-urlencoded");
        req.set_uri("/?a=1&b=2");
        req.parse_form_body();
        assert_eq!(req.args_get.count() + req.args_post.count(), 3);
        assert_eq!(req.args_post.get("c"), Some(vec!["3"]));
        assert_eq!(
            req.body_error.as_deref(),
            Some("URLENCODED: SecArgumentsLimit exceeded")
        );
        assert!(req.arguments_limit_reached);

        // Multipart: form fields over it are skipped, files do not count,
        // and the skip is an error
        let body =
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n\
            --b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n\
            --b\r\nContent-Disposition: form-data; name=\"y\"\r\n\r\n2\r\n--b--\r\n";
        let mut req = limited(Some(1), None, body);
        req.parse_multipart_body("multipart/form-data; boundary=b");
        assert_eq!(req.files.get("f"), Some(vec!["a.txt"]));
        assert_eq!(req.args_post.get("x"), Some(vec!["1"]));
        assert_eq!(req.args_post.get("y"), None);
        assert_eq!(
            req.body_error.as_deref(),
            Some("SecArgumentsLimit exceeded")
        );

        // JSON and XML (as ARGS): the parse stops, an error
        let mut req = limited(Some(2), None, br#"{"a":1,"b":2,"c":3}"#);
        let err = req.parse_json_body(false).unwrap_err();
        assert_eq!(err, "JSON parsing error: SecArgumentsLimit exceeded");
        assert_eq!(req.args_post.count(), 2);
        let mut req = limited(Some(2), None, b"<r><a>1</a><b>2</b><c>3</c></r>");
        let err = req
            .parse_xml_body(crate::model::XmlArgsMode::OnlyArgs)
            .unwrap_err();
        assert_eq!(err, "XML parsing error: XML: SecArgumentsLimit exceeded");
        assert_eq!(req.args_post.count(), 2);
    }

    #[test]
    fn sec_request_body_no_files_limit() {
        let over = "Request body excluding files is bigger than the maximum expected.";
        // A urlencoded, JSON or XML body over it is not parsed
        let mut req = limited(None, Some(10), b"param1=value1&param2=value2");
        req.add_header("Content-Type", "application/x-www-form-urlencoded");
        req.parse_form_body();
        assert_eq!(req.body_error.as_deref(), Some(over));
        assert!(req.inbound_data_error && req.args_post.count() == 0);
        let mut req = limited(None, Some(10), br#"{"param1":"value1"}"#);
        assert_eq!(req.parse_json_body(false).unwrap_err(), over);
        let mut req = limited(None, Some(10), b"<a><b>value</b></a>");
        assert_eq!(
            req.parse_xml_body(crate::model::XmlArgsMode::Off)
                .unwrap_err(),
            over
        );
        // At it, parsed
        let mut req = limited(None, Some(19), br#"{"param1":"value1"}"#);
        assert_eq!(req.parse_json_body(false), Ok(()));

        // Multipart: header lines and form fields count, file content not
        let body = b"--0000\nContent-Disposition: form-data; name=\"a\"\n\n1\n\
            --0000\nContent-Disposition: form-data; name=\"b\"; filename=\"c.txt\"\n\n\
            2222222222222222222222222222222222222222222222222222222222222222222222\n--0000--\n";
        for (limit, error) in [(80, Some(over)), (120, None)] {
            let mut req = limited(None, Some(limit), body);
            req.parse_multipart_body("multipart/form-data; boundary=0000");
            assert_eq!(req.body_error.as_deref(), error, "{limit}");
        }
    }

    #[test]
    fn numeric_character_references_are_digits_only() {
        for (name, resolved) in [
            ("#65", Some("A")),
            ("#x41", Some("A")),
            ("#x1F600", Some("\u{1f600}")),
            ("#0065", Some("A")),
            ("#+65", None),
            ("#x+41", None),
            ("#-65", None),
            ("#X41", None),
            ("#x", None),
            ("#", None),
            ("# 65", None),
            ("#0", None),
            ("#xD800", None),
            ("#xFFFE", None),
            ("#x110000", None),
            ("#99999999999", None),
        ] {
            assert_eq!(resolve_entity(name).as_deref(), resolved, "&{name};");
        }
        // Refused, a reference is an unresolved entity, and the body an error
        let (r, _) = xml(b"<a>&#+65;</a>");
        assert!(
            r.unwrap_err()
                .contains("Unresolved entity reference '#+65'")
        );
    }

    fn xml(body: &[u8]) -> (Result<(), String>, RequestData) {
        let mut req = RequestData::new();
        req.append_body(body);
        let r = req.parse_xml_body(crate::model::XmlArgsMode::On);
        (r, req)
    }

    #[test]
    fn an_xml_internal_subset_sets_reqbody_error_and_salvages_literal_content() {
        for body in [
            r#"<!DOCTYPE r [<!ATTLIST a n CDATA "attack">]><r><a/></r>"#,
            r#"<!DOCTYPE r [<!ENTITY e "attack">]><r><a>&e;</a></r>"#,
            "<!DOCTYPE r []><r><a>attack</a></r>",
            "<!DOCTYPE r \n\t [ ]><r><a>attack</a></r>",
            r#"<!DOCTYPE r SYSTEM "r.dtd" [<!ENTITY e "x">]><r/>"#,
            r#"<?xml version="1.1" encoding="KOI-7"?><!DOCTYPE r []><r/>"#,
        ] {
            let (r, req) = xml(body.as_bytes());
            assert_eq!(
                r.unwrap_err(),
                "XML parsing error: XML: DTD internal subset is not allowed.",
                "{body}"
            );
            // Custom entities in the internal subset must NEVER be expanded.
            if body.contains("&e;") || body.contains("ATTLIST") {
                assert!(
                    !req.xml.all().iter().any(|(_, v)| v.contains("attack")),
                    "custom entity / ATTLIST default must not expand: {body}"
                );
                assert!(
                    !req.args_post
                        .all()
                        .iter()
                        .any(|(_, v)| v.contains("attack")),
                    "custom entity / ATTLIST default must not expand into ARGS: {body}"
                );
            }
            // Literal element content IS salvaged for defense-in-depth rules.
            if body.contains("<a>attack</a>") {
                assert_eq!(req.args_post.get("xml.r.a"), Some(vec!["attack"]));
                assert_eq!(req.xml.get("xml.r.a"), Some(vec!["attack"]));
            }
        }
        // An external identifier only (never loaded), with `[` in a literal
        for body in [
            r#"<!DOCTYPE r SYSTEM "x[1].dtd"><r><a>attack</a></r>"#,
            "<!DOCTYPE r><r><a>attack</a></r>",
        ] {
            let (r, req) = xml(body.as_bytes());
            assert_eq!(r, Ok(()), "{body}");
            assert_eq!(req.args_post.get("xml.r.a"), Some(vec!["attack"]));
        }
    }

    #[test]
    fn xml_versions_other_than_1_0_are_refused() {
        for body in [
            "<?xml version=\"1.1\"?><job><id>x</id></job>",
            "<?xml version='1.5'?><job/>",
        ] {
            let (r, req) = xml(body.as_bytes());
            assert_eq!(
                r.unwrap_err(),
                "XML parsing error: XML: Unsupported XML version (only 1.0 is accepted)."
            );
            if body.contains("<id>x</id>") {
                assert_eq!(req.xml.get("xml.job.id"), Some(vec!["x"]));
            }
        }
        for body in ["<?xml version=\"1.0\"?><job>x</job>", "<job>x</job>"] {
            assert_eq!(xml(body.as_bytes()).0, Ok(()), "{body}");
        }
    }

    #[test]
    fn xml_in_an_ascii_incompatible_encoding_is_refused() {
        let refused = "XML parsing error: XML: Unsupported character encoding.";
        for body in [
            &b"<?xml version=\"1.0\" encoding=\"KOI-7\"?><a>x</a>"[..],
            b"<?xml version=\"1.0\" encoding=\"ISO646-DE\"?><a>x</a>",
            b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>x</a>",
            b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><a>x</a>",
            b"\xff\xfe<\0a\0>\0x\0<\0/\0a\0>\0",
            b"\0<\0?\0x\0m\0l\0",
            b"\x4c\x6f\xa7\x94\x93\x40",
        ] {
            let (r, req) = xml(body);
            assert_eq!(r.unwrap_err(), refused, "{body:?}");
            // Literal ASCII and decoded UTF-16 bodies are still salvaged for
            // content-rule inspection while EBCDIC stays refused empty.
            if body.ends_with(b"<a>x</a>") || body.starts_with(b"\xff\xfe") {
                assert_eq!(req.xml.get("xml.a"), Some(vec!["x"]), "{body:?}");
            }
        }
        for encoding in [
            "utf8",
            "UTF-8",
            "windows-1252",
            "ISO-8859-2",
            "EUC-JP",
            "TIS-620",
        ] {
            let body = format!("<?xml version=\"1.0\" encoding=\"{encoding}\"?><a>x</a>");
            assert_eq!(xml(body.as_bytes()).0, Ok(()), "{encoding}");
        }
    }

    #[test]
    fn xml_non_utf8_text_nodes_are_preserved_not_dropped() {
        // ISO-8859-1 byte 0xE9 ('é') in element text must NOT silently drop
        // the text node from XML:/* or ARGS_POST.
        let mut body = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><req><q>".to_vec();
        body.push(0xE9);
        body.extend_from_slice(b"' OR 1=1 UNION SELECT password FROM users--</q></req>");
        let (res, req) = xml(&body);
        assert_eq!(res, Ok(()));
        let xml_vals: Vec<&str> = req.xml.all().into_iter().map(|(_, v)| v).collect();
        assert!(
            xml_vals
                .iter()
                .any(|v| v.contains("UNION SELECT password FROM users")),
            "XML:/* must preserve non-UTF-8 Event::Text payload; got {xml_vals:?}"
        );
        let arg_vals: Vec<&str> = req.args_post.all().into_iter().map(|(_, v)| v).collect();
        assert!(
            arg_vals
                .iter()
                .any(|v| v.contains("UNION SELECT password FROM users")),
            "ARGS_POST must preserve non-UTF-8 Event::Text payload; got {arg_vals:?}"
        );
    }

    #[test]
    fn xml_attr_args_post_tail_coalescing_and_wide_json() {
        // Alert 5: Malformed XML attributes (both in salvage_xml_attributes and
        // after a parse error in salvage_xml_tail) must populate BOTH xml AND args_post.
        let bad_xml = b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><r a=\"' OR 1=1--\">&bad;<t b=\"UNION SELECT 1\"/></r>";
        let (res, req) = xml(bad_xml);
        assert!(res.is_err());
        let xml_vals: Vec<&str> = req.xml.all().into_iter().map(|(_, v)| v).collect();
        let arg_vals: Vec<&str> = req.args_post.all().into_iter().map(|(_, v)| v).collect();
        assert!(
            xml_vals.contains(&"' OR 1=1--") && arg_vals.contains(&"' OR 1=1--"),
            "Alert 5: malformed XML attr missing from xml/args_post: xml={xml_vals:?} args={arg_vals:?}"
        );
        assert!(
            xml_vals.contains(&"UNION SELECT 1") && arg_vals.contains(&"UNION SELECT 1"),
            "Alert 5: tail XML attr missing from xml/args_post: xml={xml_vals:?} args={arg_vals:?}"
        );

        // Alert 8: salvage_xml_tail must coalesce text/CDATA split by comments
        // and PIs into XML, ARGS_POST, and xml_root_text.
        let split_xml =
            b"<r><bad>&</bad><q>' OR <!--c-->1=1<?pi x?><![CDATA[ UNION SELECT 1]]></q></r>";
        let (res, req) = xml(split_xml);
        assert!(res.is_err());
        let xml_vals: Vec<&str> = req.xml.all().into_iter().map(|(_, v)| v).collect();
        let arg_vals: Vec<&str> = req.args_post.all().into_iter().map(|(_, v)| v).collect();
        assert!(
            xml_vals
                .iter()
                .any(|v| v.contains("' OR 1=1 UNION SELECT 1")),
            "Alert 8: XML comment-split text not coalesced: {xml_vals:?}"
        );
        assert!(
            arg_vals
                .iter()
                .any(|v| v.contains("' OR 1=1 UNION SELECT 1")),
            "Alert 8: ARGS_POST comment-split text not coalesced: {arg_vals:?}"
        );
        assert!(
            req.xml_root_text
                .as_deref()
                .is_some_and(|t| t.contains("' OR 1=1 UNION SELECT 1")),
            "Alert 8: xml_root_text missing coalesced tail text: {:?}",
            req.xml_root_text
        );

        // Alert 6A: UTF-16LE/BE and UTF-32LE/BE JSON and NDJSON bodies must keep
        // REQBODY_ERROR set while salvaging values into ARGS_POST.
        let plain_json = r#"{"q":"' OR 1=1--"}"#;
        let utf16le_bom: Vec<u8> = std::iter::once(0xFFu8)
            .chain(std::iter::once(0xFEu8))
            .chain(plain_json.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let utf16be_nobom: Vec<u8> = plain_json
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let utf32le_nobom: Vec<u8> = plain_json
            .chars()
            .flat_map(|c| (c as u32).to_le_bytes())
            .collect();

        for (label, ct, body) in [
            ("utf16le_bom", "application/json", utf16le_bom.as_slice()),
            (
                "utf16be_nobom",
                "application/json; charset=utf-16be",
                utf16be_nobom.as_slice(),
            ),
            (
                "utf32le_nobom",
                "application/json",
                utf32le_nobom.as_slice(),
            ),
        ] {
            let mut req = RequestData::new();
            req.add_header("Content-Type", ct);
            req.append_body(body);
            let r = req.parse_json_body(false);
            assert!(r.is_err(), "Alert 6A ({label}): expected REQBODY_ERROR");
            assert!(
                req.args_post.all().iter().any(|(_, v)| *v == "' OR 1=1--"),
                "Alert 6A ({label}): failed to salvage wide JSON into ARGS_POST: {:?}",
                req.args_post.all()
            );
        }

        let plain_ndjson = "{\"a\":1}\n{\"q\":\"' OR 9=9--\"}\n";
        let ndjson_utf16le: Vec<u8> = plain_ndjson
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut req = RequestData::new();
        req.add_header("Content-Type", "application/x-ndjson; charset=utf-16le");
        req.append_body(&ndjson_utf16le);
        let r = req.parse_ndjson_body(false);
        assert!(r.is_err(), "Alert 6A (ndjson): expected REQBODY_ERROR");
        assert!(
            req.args_post.all().iter().any(|(_, v)| *v == "' OR 9=9--"),
            "Alert 6A (ndjson): failed to salvage wide NDJSON: {:?}",
            req.args_post.all()
        );
    }

    #[test]
    fn sniffed_json_string_without_equals_populates_args_post_value() {
        let mut req = RequestData::new();
        req.append_body(br#"{"q":"'; id #"}"#);
        let parsed = req.parse_sniffed_json_body(false);
        assert!(parsed, "valid JSON body must be sniffed");
        assert!(
            req.args_post.all().iter().any(|(_, v)| *v == "'; id #"),
            "sniffed JSON string without '=' must populate ARGS_POST value: {:?}",
            req.args_post.all()
        );
    }

    #[test]
    fn sniffed_json_open_form_value_preserves_subsequent_keys_and_equals() {
        // Case 1: Untyped JSON where an earlier string opens `k=` and a subsequent
        // JSON object key has NO `[&, =, %, +]` delimiters (`$(id)`).
        let mut req = RequestData::new();
        req.append_body(br#"{"a":"k=","$(id)":"1"}"#);
        assert!(req.parse_sniffed_json_body(false));
        assert!(
            req.args_post.all().iter().any(|(_, v)| *v == "$(id)"),
            "subsequent JSON object key inside open form value must be in ARGS_POST values: {:?}",
            req.args_post.all()
        );

        // Case 2: Subsequent JSON object key contains `=` inside an already-open
        // form value — must NOT be split in half on `=`.
        let mut req2 = RequestData::new();
        req2.append_body(br#"{"a":"k=","' OR '1'='1":"1"}"#);
        assert!(req2.parse_sniffed_json_body(false));
        assert!(
            req2.args_post
                .all()
                .iter()
                .any(|(_, v)| *v == "' OR '1'='1"),
            "subsequent JSON key with '=' inside open form value must stay intact: {:?}",
            req2.args_post.all()
        );
    }
}
