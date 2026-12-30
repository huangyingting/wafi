//! Request data for variable resolution.

use super::budget::ArgumentBudget;
use super::collection::HashMapCollection;
use super::json::flatten_json_body_with_budget;
use std::borrow::Cow;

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

    /// Parse a `multipart/form-data` body with libmodsecurity v3's processor
    /// (`super::multipart`).
    ///
    /// Populates `args_post` from form fields, `files` and `files_sizes` from
    /// file parts, `multipart_part_headers` with every part header line keyed
    /// by the part name (ModSecurity `MULTIPART_PART_HEADERS` semantics),
    /// `multipart_names` with the name of every part, `multipart_filenames`,
    /// `multipart_filename_charsets` and `multipart_filename_languages` from
    /// each Content-Disposition (`MULTIPART_FILENAME`,
    /// `MULTIPART_FILENAME_CHARSET`, `MULTIPART_FILENAME_LANGUAGE`),
    /// `multipart_filename_mismatch`, and
    /// `multipart` with what the strict checks found (the `MULTIPART_*`
    /// variables). An error is recorded in `body_error`, as v3 records it
    /// (`REQBODY_ERROR`); the arguments read before it are kept. Returns
    /// `false` when parsing stopped on an error.
    ///
    /// The body is split as bytes, not as text: an uploaded file is usually
    /// not valid UTF-8, and a lossy conversion would change its length,
    /// which `FILES_SIZES` and `FILES_COMBINED_SIZE` must report exactly.
    pub fn parse_multipart_body(&mut self, content_type: &str) -> bool {
        self.parse_multipart_body_with_extra_cts(content_type, &[])
    }

    pub fn parse_multipart_body_with_extra_cts(
        &mut self,
        content_type: &str,
        extra_cts: &[&str],
    ) -> bool {
        let mp = super::multipart::parse_with_extra_cts(
            content_type,
            extra_cts,
            &self.body,
            self.limits.no_files,
        );
        self.multipart_value_spans = mp.value_spans;
        self.multipart_args_post_spans = wafi_common::ordered::OrderedMap::default();
        for (name, line) in mp.part_headers {
            self.multipart_part_headers.add(name, line);
        }
        for (name, filename) in mp.filenames {
            self.multipart_filenames.add(name, filename);
        }
        for (name, charset) in mp.filename_charsets {
            self.multipart_filename_charsets.add(name, charset);
        }
        for (name, language) in mp.filename_languages {
            self.multipart_filename_languages.add(name, language);
        }
        self.multipart_filename_mismatch |= mp.filename_mismatch;
        for name in mp.names {
            self.multipart_names.add(name.clone(), name);
        }
        let mut room = self.argument_room();
        let mut arguments_skipped = false;
        let mut flags = mp.flags;
        let mut upload_error = None;
        for part in mp.parts {
            if part.is_file() {
                let size = part.value.len() as u64;
                self.files_sizes.add(part.name.clone(), size.to_string());
                self.files_combined_size += size;
                // Written to disk when the upload directives ask (v3): past
                // SecUploadFileLimit nothing more is written, an error.
                if let Some(uploads) = self.uploads.as_deref_mut() {
                    match uploads.store(&part.name, &part.value, &self.unique_id) {
                        Ok(true) => {}
                        Ok(false) => {
                            if !flags.file_limit_exceeded {
                                flags.file_limit_exceeded = true;
                                upload_error.get_or_insert_with(|| {
                                    format!(
                                        "Multipart: Upload file limit exceeded {}. Use \
                                         SecUploadFileLimit to change the limit.",
                                        uploads.count()
                                    )
                                });
                            }
                        }
                        Err(e) => {
                            upload_error.get_or_insert(e);
                        }
                    }
                }
                for filename in part.filenames {
                    self.files.add(part.name.clone(), filename);
                }
            } else if room == 0 {
                // Over SecArgumentsLimit: skipped, the others still tried,
                // and the skip reported (v3.0.19, GHSA-44gg-v9jw-j7ch)
                arguments_skipped = true;
            } else {
                room -= 1;
                let (spans, _) = self
                    .multipart_args_post_spans
                    .get_or_insert_with(part.name.clone(), Vec::new);
                spans.push(part.raw_value_span);
                self.args_post
                    .add(part.name, crate::bytes::text_from_vec(part.value));
            }
        }
        self.body_processor = "MULTIPART".to_string();
        if let Some(e) = mp.error {
            self.body_error
                .get_or_insert_with(|| format!("Multipart parsing error: {e}"));
        } else if mp.part_headers_limit_exceeded
            || self
                .limits
                .no_files
                .is_some_and(|limit| mp.no_files_length > limit)
        {
            // As v3.0.19 reports them (`Transaction::processRequestBody`)
            self.inbound_data_error = true;
            self.body_error
                .get_or_insert_with(|| NO_FILES_LIMIT_EXCEEDED.into());
        } else if arguments_skipped {
            self.body_error
                .get_or_insert_with(|| "SecArgumentsLimit exceeded".into());
        }
        self.arguments_limit_reached |= arguments_skipped;
        if let Some(e) = upload_error {
            self.body_error.get_or_insert(e);
        }
        let parsed = !flags.fatal;
        self.multipart = Some(flags);
        parsed
    }

    /// Parse form body into args_post.
    pub fn parse_form_body(&mut self) {
        // The transaction also reads bodies of no known type this way; v3
        // applies the limit to urlencoded ones only.
        let urlencoded = self.headers.get("content-type").is_some_and(|v| {
            v.first()
                .is_some_and(|ct| crate::model::content_type::is_urlencoded_content_type(ct))
        });
        self.parse_form_body_with_limit(urlencoded);
    }

    pub fn parse_form_body_with_limit(&mut self, enforce_no_files_limit: bool) {
        if enforce_no_files_limit && self.over_no_files_limit() {
            return;
        }
        self.urlencoded_error |= has_invalid_escape(&self.body);
        let body_str = self.body_str();
        let mut room = self.argument_room();
        let separator = self.argument_separator();
        for pair in body_str.split(separator) {
            if pair.is_empty() {
                continue;
            }
            // Over SecArgumentsLimit the rest are not inspected: an error
            // of the body, which CRS rule 200002 rejects (as Coraza; v3
            // drops them unreported)
            if room == 0 {
                self.arguments_limit_reached = true;
                self.body_error
                    .get_or_insert_with(|| "URLENCODED: SecArgumentsLimit exceeded".into());
                break;
            }
            room -= 1;
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_post.add(key, value);
            } else {
                // A parameter with no `=` is a name with an empty value, which
                // is how application frameworks parse it. Dropping it here was
                // a bypass: percent-encoding the `=` leaves a body with no
                // literal separator, so the whole body became invisible to
                // ARGS and ARGS_NAMES while the origin still saw a parameter.
                // The query-string parser has always handled this shape.
                self.args_post.add(form_decode(pair), String::new());
            }
        }
    }

    /// A body of a type no processor takes, under `SecRequestBodyUnknownArgs
    /// On`: one complete JSON document is read as the JSON processor reads
    /// it ([`Self::parse_sniffed_json_body`]), anything else as a form.
    /// `REQBODY_PROCESSOR` stays empty and no body error comes of the
    /// sniff: no processor took the declared type.
    pub fn parse_unknown_body(&mut self, v2_names: bool) {
        if !self.parse_sniffed_json_body(v2_names) {
            self.parse_form_body_with_limit(false);
        }
    }

    /// Read the body as JSON if it is one strict JSON document (an object
    /// or an array, UTF-8, nothing after it) within the JSON processor's
    /// limits (`SecRequestBodyNoFilesLimit`, `SecRequestBodyJsonDepthLimit`,
    /// `SecArgumentsLimit`, the argument budget). False, with nothing
    /// added, if not: the caller parses it as a form.
    ///
    /// Beacons, CSP reports and bot telemetry send JSON as `text/plain` or
    /// with no type. Split on `&` and `=`, the document became fragments of
    /// JSON syntax (`{"a":"x`, `1","b":[2]}`) and of opaque strings (Akamai's
    /// `sensor_data`) that SQL, shell and JSON injection rules took for
    /// attacks.
    ///
    /// Who reads such a body as a form: Rack (Rails, Sinatra) and Python's
    /// `cgi` read a POST with no media type as one; for a declared type,
    /// PHP, Rack, Django, Flask, Express, Go, Servlet containers and ASP.NET
    /// read only the urlencoded and multipart types as forms, which the
    /// transaction parses as such whatever their parameters. So with no
    /// media type, where an application gets the form's fragments, the
    /// form's view is kept where it differs from the document's: every
    /// string, as written, that holds the argument separator, `=`, `%` or
    /// `+` is parsed as a form too, its arguments added after the
    /// document's. In a strict document those four bytes occur only inside
    /// strings (`+` also in an exponent), so every fragment the application
    /// can get is a string's form arguments, or the tail of one string, the
    /// JSON between (whole strings, numbers, literals, `","`) and the head of
    /// a later one: each piece inspected, the JSON syntax joining them not.
    /// Under a declared type only code reading the raw body as a form itself
    /// (`parse_str(file_get_contents('php://input'))`) would; for it, the
    /// text of each fragment is in a JSON value, still `%`-encoded
    /// (docs/waf/feature-parity.md).
    ///
    /// The sniff costs one byte check unless the body starts with `{` or `[`
    /// and ends with `}` or `]`; a document that then fails is read again
    /// as a form, so at most two linear passes, over at most
    /// `SecRequestBodyNoFilesLimit` bytes.
    fn parse_sniffed_json_body(&mut self, v2_names: bool) -> bool {
        let text = self.body.trim_ascii();
        if !matches!(
            (text.first(), text.last()),
            (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))
        ) || self
            .limits
            .no_files
            .is_some_and(|limit| self.body.len() > limit)
        {
            return false;
        }
        let mut room = self.argument_room();
        let mut args = HashMapCollection::new();
        let mut budget = ArgumentBudget::new(self.body.len());
        let mut over_room = false;
        if flatten_json_body_with_budget(
            &self.body,
            &mut args,
            "json",
            v2_names,
            room,
            self.limits.json_depth,
            &mut budget,
            None,
            &mut over_room,
        )
        .is_err()
        {
            return false;
        }
        // Strict JSON is UTF-8, and a string ends at the first `"` not
        // escaped by a backslash
        let Ok(text) = std::str::from_utf8(&self.body) else {
            return false;
        };
        room = room.saturating_sub(args.count());
        let separator = self.argument_separator();
        let mut invalid_escape = false;
        let untyped = self
            .headers
            .values("content-type")
            .iter()
            .all(|ct| super::content_type::media_type_essence(ct).is_empty());
        let mut rest = if untyped { text } else { "" };
        // Track whether an earlier `=` opened a form value that has not yet been
        // closed by `separator`: any subsequent JSON object key (even without
        // `[separator, '=', '%', '+']`) lands inside that form value, and any `=`
        // inside an already-open value is literal value data rather than a new split.
        let mut in_open_value = false;
        while let Some(open) = rest.find('"') {
            let bytes = rest.as_bytes();
            let mut end = open + 1;
            while let Some(&b) = bytes.get(end).filter(|&&b| b != b'"') {
                end += if b == b'\\' { 2 } else { 1 };
            }
            let (Some(string), Some(after)) = (rest.get(open + 1..end), rest.get(end + 1..)) else {
                return false;
            };
            rest = after;
            let is_object_key = after.trim_ascii_start().starts_with(':');
            let has_form_delim = string.contains([separator, '=', '%', '+']);
            if !has_form_delim && !(in_open_value && (is_object_key || string.contains('\\'))) {
                continue;
            }
            invalid_escape |= has_invalid_escape(string.as_bytes());
            for (seg_idx, pair) in string.split(separator).enumerate() {
                if seg_idx > 0 {
                    in_open_value = false;
                }
                if pair.is_empty() {
                    continue;
                }
                if room == 0 {
                    return false;
                }
                room -= 1;
                if in_open_value {
                    // Already inside an open `k=` form value: preserve any `=`
                    // verbatim inside the decoded value instead of splitting it.
                    let decoded = form_decode(pair);
                    args.add(decoded.clone(), decoded);
                } else {
                    match pair.split_once('=') {
                        Some((key, value)) => {
                            in_open_value = true;
                            args.add(form_decode(key), form_decode(value));
                        }
                        None => {
                            // A JSON string without `=` can still land in a form value when
                            // parsed by a form decoder; record the decoded text as both key
                            // and value so ARGS value-only rules inspect it too.
                            let decoded = form_decode(pair);
                            args.add(decoded.clone(), decoded);
                        }
                    }
                }
            }
        }
        self.urlencoded_error |= invalid_escape;
        self.body_sniffed_json = true;
        if self.args_post.count() == 0 {
            self.args_post = args;
        } else {
            for (key, value) in args.iter() {
                self.args_post.add(key.to_owned(), value.to_owned());
            }
        }
        true
    }

    /// Parse a JSON body into `args_post`, mirroring ModSecurity's JSON
    /// request body processor.
    ///
    /// Every scalar in the document becomes one argument named by its path,
    /// prefixed with `json.` and joined with `.`, with array indices as path
    /// segments — the naming libmodsecurity uses, so CRS exclusions written as
    /// `ARGS:json.user.name` keep working:
    ///
    /// ```text
    /// {"user": {"name": "bob"}, "tags": ["a", "b"]}
    ///   -> json.user.name = bob
    ///      json.tags.0    = a
    ///      json.tags.1    = b
    /// ```
    ///
    /// Returns `Ok(())` on success, or the reason the body could not be
    /// processed. The caller must surface that reason rather than treating it
    /// as an empty body: a strict parser rejecting a payload that the origin
    /// application accepts is a bypass if it happens quietly.
    pub fn parse_json_body(&mut self, v2_names: bool) -> Result<(), String> {
        self.body_processor = "JSON".to_string();

        // Validate HTTP `Content-Type` syntax and `charset` parameter before
        // parsing so non-UTF-8 charsets (e.g. `charset=utf-7`), comma-folded
        // headers, duplicate headers, and parameter smuggling fail closed via
        // `REQBODY_ERROR` while still populating `ARGS_POST` for defense in
        // depth.
        let content_types: Vec<String> = self.headers.values("content-type").to_vec();
        let mut ct_err: Option<String> = None;
        for (idx, ct) in content_types.iter().enumerate() {
            if idx > 0 || validate_content_type_charset(ct, true).is_err() {
                let msg = format!("JSON parsing error: {}", JSON_ENCODING_REFUSED);
                self.body_error = Some(msg.clone());
                ct_err = Some(msg);
                break;
            }
        }

        // A body that is empty or only whitespace has nothing to inspect, and
        // is not a parse failure. Clients legitimately send an empty body with
        // `Content-Type: application/json` on POST and DELETE; reporting that
        // as an error would make CRS rule 200002 block them.
        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return match ct_err {
                Some(msg) => Err(msg),
                None => Ok(()),
            };
        }
        if self.over_no_files_limit() {
            return Err(NO_FILES_LIMIT_EXCEEDED.into());
        }

        // RFC 4627 / permissive JSON backends (Java Jackson, .NET, Python) can
        // decode UTF-16/UTF-32 JSON bodies even though RFC 8259 mandates UTF-8.
        // Decode wide bodies into UTF-8 for defense-in-depth inspection while
        // always keeping `REQBODY_ERROR` set.
        let wide_decoded = decode_json_utf16_or_utf32(&self.body, &content_types);
        if wide_decoded.is_some() && ct_err.is_none() {
            let msg = format!("JSON parsing error: {}", JSON_ENCODING_REFUSED);
            self.body_error = Some(msg.clone());
            ct_err = Some(msg);
        }
        let parse_body: &[u8] = wide_decoded.as_deref().unwrap_or(&self.body);

        // Arguments are added while the body is parsed, so a body that turns
        // out to be malformed, such as one cut short by `ProcessPartial`,
        // keeps what came before the error (see `super::json`).
        let room = self.argument_room();
        let mut budget = ArgumentBudget::new(parse_body.len().max(self.body.len()));
        let mut pass2_budget = ArgumentBudget::new(parse_body.len().max(self.body.len()));
        let mut over_room = false;
        if let Err(msg) = flatten_json_body_with_budget(
            parse_body,
            &mut self.args_post,
            "json",
            v2_names,
            room,
            self.limits.json_depth,
            &mut budget,
            Some(&mut pass2_budget),
            &mut over_room,
        ) {
            self.arguments_limit_reached |= over_room || msg.contains("SecArgumentsLimit exceeded");
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        if let Some(msg) = ct_err {
            return Err(msg);
        }
        Ok(())
    }

    /// Parse an NDJSON (`application/x-ndjson` / `application/jsonl`) body:
    /// each non-empty line is flattened as a JSON document with its scalars
    /// named `ndjson.<line>.<path>` in `args_post`, sharing the body's
    /// `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit`, and `ArgumentBudget`.
    pub fn parse_ndjson_body(&mut self, v2_names: bool) -> Result<(), String> {
        self.body_processor = "NDJSON".to_string();

        let content_types: Vec<String> = self.headers.values("content-type").to_vec();
        let mut ct_err: Option<String> = None;
        for (idx, ct) in content_types.iter().enumerate() {
            if idx > 0 || validate_content_type_charset(ct, true).is_err() {
                let msg = format!("JSON parsing error: {}", JSON_ENCODING_REFUSED);
                self.body_error = Some(msg.clone());
                ct_err = Some(msg);
                break;
            }
        }

        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return match ct_err {
                Some(msg) => Err(msg),
                None => Ok(()),
            };
        }
        if self.over_no_files_limit() {
            return Err(NO_FILES_LIMIT_EXCEEDED.into());
        }

        let body = std::mem::take(&mut self.body);
        let wide_decoded = decode_json_utf16_or_utf32(&body, &content_types);
        if wide_decoded.is_some() && self.body_error.is_none() {
            self.body_error = Some(format!("JSON parsing error: {}", JSON_ENCODING_REFUSED));
        }
        let parse_body: &[u8] = wide_decoded.as_deref().unwrap_or(&body);
        let mut budget = ArgumentBudget::new(parse_body.len().max(body.len()));
        let mut pass2_budget = ArgumentBudget::new(parse_body.len().max(body.len()));
        for (line_no, line) in parse_body
            .split(|&b| b == b'\n')
            .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
            .enumerate()
        {
            let room = self.argument_room();
            let prefix = format!("ndjson.{line_no}");
            // Keep per-line scalars in a local collection so Pass-2 `\x00:`
            // deduplication scans only this line (`O(line)`, never `O(N^2)`).
            let mut line_args = HashMapCollection::new();
            let mut over_room = false;
            let res = flatten_json_body_with_budget(
                line,
                &mut line_args,
                &prefix,
                v2_names,
                room,
                self.limits.json_depth,
                &mut budget,
                Some(&mut pass2_budget),
                &mut over_room,
            );
            for (name, value) in line_args.iter() {
                self.args_post.add(name.to_string(), value.to_string());
            }
            if let Err(msg) = res {
                let hit_args = over_room || msg.contains("SecArgumentsLimit exceeded");
                self.arguments_limit_reached |= hit_args;
                self.body_error.get_or_insert(msg);
                if hit_args || budget.exceeded() {
                    break;
                }
            }
        }
        self.body = body;

        match &self.body_error {
            Some(msg) => Err(msg.clone()),
            None => Ok(()),
        }
    }

    /// Parse an XML body.
    ///
    /// ModSecurity exposes XML through an XPath-selected `XML:` variable. That
    /// needs an XPath engine, which this does not have, so each text node and
    /// attribute is kept in `xml`, named by its element path, prefixed `xml.`,
    /// and `XML:/*` and `XML://@*` are answered from it:
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> xml.order.item      = widget
    ///      xml.order.item.@id  = 7
    /// ```
    ///
    /// `mode` is `SecParseXmlIntoArgs`. With `On` or `OnlyArgs`, each leaf
    /// element (one with no child element) is also an argument in `ARGS`, as
    /// v3's SAX handler adds it (`MSCSAXHandler`, `request_body_processor/xml.cc`):
    /// named by the local names of its path under the pseudo root `xml`, its
    /// value the element's text as written, whitespace and an empty element
    /// included, attributes not at all. `OnlyArgs` leaves `xml` empty. With
    /// `Off`, v3's default, the document is not in `ARGS`.
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> ARGS:xml.order.item = widget
    /// ```
    ///
    /// The whole document's text is also available as `REQUEST_BODY`.
    ///
    /// As in v3.0.19 (`request_body_processor/xml.cc`), a body sets
    /// `REQBODY_ERROR` when its DOCTYPE has an internal subset (whose entity
    /// and attribute-list declarations a backend's parser applies and this one
    /// does not), when it declares an XML version other than 1.0, and when it
    /// is not in an ASCII-compatible encoding (KOI-7, ISO 646, EBCDIC, UTF-7,
    /// Shift_JIS, UTF-16, UCS-4). Custom DTD entities are NEVER expanded, but
    /// literal element text and attributes (including UTF-16/UCS-4 decoded to
    /// UTF-8 and malformed tails) are still salvaged into `XML` and `ARGS` for
    /// defense in depth so content rules inspect them even without rule 200002.
    pub fn parse_xml_body(&mut self, mode: crate::model::XmlArgsMode) -> Result<(), String> {
        use crate::xml::{Event, Reader, ValueError};

        self.body_processor = "XML".to_string();

        macro_rules! refuse {
            ($msg:expr) => {{
                let msg = format!("XML parsing error: {}", $msg);
                self.body_error = Some(msg.clone());
                return Err(msg);
            }};
        }

        // Refusal priority matches v3:
        // `XML_INTERNAL_SUBSET` > `XML_ENCODING_REFUSED` > `XML_VERSION_REFUSED`.
        let mut refusal: Option<&'static str> = None;
        let record_refusal =
            |slot: &mut Option<&'static str>, next: &'static str| match (*slot, next) {
                (Some(XML_INTERNAL_SUBSET), _) => {}
                (_, XML_INTERNAL_SUBSET) => *slot = Some(XML_INTERNAL_SUBSET),
                (Some(XML_ENCODING_REFUSED), _) => {}
                (_, XML_ENCODING_REFUSED) => *slot = Some(XML_ENCODING_REFUSED),
                (None, _) => *slot = Some(next),
                _ => {}
            };

        // Validate every HTTP `Content-Type` `charset` parameter with an RFC 9110
        // quote-aware parser before touching the body (rejecting non-ASCII
        // encodings, duplicate `Content-Type` headers, unquoted commas,
        // duplicate `charset` params, malformed quoting, RFC 2231 `charset*`,
        // and quoted-semicolon `charset` smuggling). Record the refusal and
        // still extract body text/attributes below for defense in depth.
        let mut ct_values: Vec<String> = Vec::new();
        let mut ct_single_byte = false;
        for ct in self.headers.values("content-type") {
            ct_values.push(ct.to_string());
            match validate_content_type_charset(ct, false) {
                Ok(Some(cs)) if ct_values.len() == 1 => {
                    ct_single_byte = is_xml_non_utf8_ascii_encoding(cs.as_bytes());
                }
                Ok(_) if ct_values.len() == 1 => {}
                _ => record_refusal(&mut refusal, XML_ENCODING_REFUSED),
            }
        }

        // Strip a single optional leading UTF-8 BOM (XML 1.0 §4.3.3).
        let bom_offset = if self.body.starts_with(b"\xEF\xBB\xBF") {
            3
        } else {
            0
        };

        if self.body[bom_offset..].iter().all(|&b| is_xml_space(b)) {
            if let Some(r) = refusal {
                refuse!(r);
            }
            return Ok(());
        }
        if self.over_no_files_limit() {
            if let Some(r) = refusal {
                refuse!(r);
            }
            return Err(NO_FILES_LIMIT_EXCEEDED.into());
        }
        // SecArgumentsLimit counts ARGS; the `xml` collection is not ARGS
        let mut room = self.argument_room();

        let raw_body = &self.body[bom_offset..];
        let body_enc = xml_body_encoding(raw_body);
        if body_enc == XmlEncoding::Refused {
            refuse!(XML_ENCODING_REFUSED);
        }
        let decoded_body: Option<Vec<u8>> =
            if matches!(body_enc, XmlEncoding::Utf16 | XmlEncoding::Ucs4)
                || detect_xml_wide_encoding(raw_body, &ct_values).is_some()
            {
                record_refusal(&mut refusal, XML_ENCODING_REFUSED);
                decode_xml_utf16_or_ucs4(raw_body, &ct_values)
            } else {
                None
            };
        let body = decoded_body.as_deref().unwrap_or(raw_body);

        // First well-formedness error seen during parsing; parsing continues or
        // salvages the remaining bytes so backend-readable content stays
        // visible to rules while `REQBODY_ERROR` is still set to 1.
        let mut first_error: Option<String> = None;
        if let Some(&bad) = body
            .iter()
            .find(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
        {
            let detail = if bad == 0 {
                "NUL byte in XML body"
            } else {
                "illegal XML 1.0 control character in XML body"
            };
            first_error.get_or_insert_with(|| {
                format!("XML parsing error: XML: Failed to parse document ({detail}).")
            });
        }
        let mut decl_single_byte: Option<bool> = None;

        // `<item/>` arrives as an opening and a closing tag, so that it is
        // closed like any other element; end tags are checked against it.
        let mut reader = Reader::new(body);

        let into_xml = mode != crate::model::XmlArgsMode::OnlyArgs;
        let into_args = mode != crate::model::XmlArgsMode::Off;

        let mut path: Vec<String> = Vec::new();
        // The local names of `path`, for the argument names.
        let mut local_path: Vec<String> = Vec::new();
        // Whether each open element has a child element so far.
        let mut has_child: Vec<bool> = Vec::new();
        // Unique ID per opened element to detect text spanning multiple elements.
        let mut next_elem_id: usize = 0;
        let mut elem_ids: Vec<usize> = Vec::new();
        let mut doc_text = String::new();
        let mut doc_text_last_elem: Option<usize> = None;
        let mut doc_text_multi = false;
        let mut doc_text_truncated = false;
        // Post-wide-decode `body.len() * 3` covers worst-case 3x stand-in
        // expansion (U+F780..=U+F7FF or declared single-byte 0x80..=0xFF)
        // so valid XML text is never silently truncated.
        let doc_text_cap = body.len().saturating_mul(3).max(65_536);
        // Whether the single XML 1.0 document root element has been opened.
        let mut seen_root = false;
        // Text arrives in fragments, split around entity references. Buffering
        // per element and flushing on the closing tag keeps a value whole: a
        // payload written as `UNION&#32;SELECT` would otherwise be split into
        // pieces small enough for every rule to miss.
        let mut text: Vec<String> = Vec::new();
        // What the body may build, by bytes of names and values, as in
        // v3.0.19 (super::budget): each name repeats the element names of
        // its ancestors. ARGS as in v3; the `xml` collection, which v3 does
        // not build, has a budget of its own.
        let mut xml_budget = ArgumentBudget::new(self.body.len());
        let mut args_budget = ArgumentBudget::new(self.body.len());
        let mut unresolved_entity: Option<String> = None;
        let mut stopped_on_error = false;

        macro_rules! push_doc_text {
            ($chunk:expr) => {{
                let chunk: &str = $chunk;
                if into_xml && !chunk.is_empty() {
                    if let Some(&cur_id) = elem_ids.last() {
                        if let Some(prev_id) = doc_text_last_elem {
                            if prev_id != cur_id {
                                doc_text_multi = true;
                            }
                        }
                        doc_text_last_elem = Some(cur_id);
                        let avail = doc_text_cap.saturating_sub(doc_text.len());
                        if avail > 0 {
                            if chunk.len() <= avail {
                                doc_text.push_str(chunk);
                            } else {
                                let mut end = avail;
                                while end > 0 && !chunk.is_char_boundary(end) {
                                    end -= 1;
                                }
                                doc_text.push_str(&chunk[..end]);
                                doc_text_truncated = true;
                            }
                        } else {
                            doc_text_truncated = true;
                        }
                    }
                }
            }};
        }

        macro_rules! cap {
            ($into:ident, $budget:ident, $name:expr, $value:expr) => {{
                let (name, value) = ($name, $value);
                if !$budget.charge(name.len(), value.len()) {
                    let msg = format!("XML parsing error: XML: {}", $budget.message());
                    self.body_error = Some(msg.clone());
                    return Err(msg);
                }
                self.$into.add(name, value);
            }};
        }

        macro_rules! record_parse_error {
            ($error:expr) => {{
                if first_error.is_none() {
                    first_error = Some(format!(
                        "XML parsing error: XML: Failed to parse document ({}).",
                        $error
                    ));
                }
            }};
        }

        loop {
            let event = reader.next_event();
            match event {
                Ok(Event::Decl { version, encoding }) => {
                    if let Some(e) = encoding {
                        if xml_encoding_name(e) != XmlEncoding::Ascii {
                            record_refusal(&mut refusal, XML_ENCODING_REFUSED);
                        } else {
                            decl_single_byte = Some(is_xml_non_utf8_ascii_encoding(e));
                        }
                    }
                    if version != Some(b"1.0") {
                        record_refusal(&mut refusal, XML_VERSION_REFUSED);
                    }
                }
                Ok(Event::DocType(doctype)) => {
                    if has_internal_subset(doctype) {
                        record_refusal(&mut refusal, XML_INTERNAL_SUBSET);
                    }
                    // If `>` appears inside a quoted literal or comment/PI
                    // within a valid prolog DOCTYPE (e.g.
                    // `<!DOCTYPE r [<!-- ><q>...</q>-->]>` or
                    // `<!DOCTYPE r SYSTEM "><q>...</q>">`), HTML5/lenient
                    // parsers close `<!DOCTYPE` at that first `>` and parse
                    // everything after it. Record a refusal (unencoded `>` is
                    // illegal in RFC 3986 URIs and XML 1.0 PubidLiteral) AND
                    // salvage the embedded slice with `in_prolog = false`.
                    if let Some(gt) = doctype_embedded_gt(doctype) {
                        record_refusal(&mut refusal, XML_DOCTYPE_EMBEDDED_GT);
                        salvage_xml_tail(
                            &doctype[gt + 1..],
                            false,
                            into_xml,
                            into_args,
                            &mut self.xml,
                            &mut self.args_post,
                            &mut xml_budget,
                            &mut args_budget,
                            &mut room,
                            &mut doc_text,
                            doc_text_cap,
                            &mut doc_text_multi,
                            &mut doc_text_truncated,
                        );
                    }
                }
                Ok(Event::Start(e)) => {
                    if path.is_empty() {
                        if seen_root {
                            record_parse_error!("extra content at the end of the document");
                        }
                        seen_root = true;
                    }
                    if path.len() >= MAX_XML_DEPTH {
                        let msg = format!(
                            "XML parsing error: XML: Failed to parse document (more than \
                             {MAX_XML_DEPTH} levels of nesting)."
                        );
                        self.body_error = Some(msg.clone());
                        return Err(msg);
                    }
                    path.push(decode_name(e.name()));
                    local_path.push(decode_name(e.local_name()));
                    if let Some(parent) = has_child.last_mut() {
                        *parent = true;
                    }
                    has_child.push(false);
                    text.push(String::new());
                    elem_ids.push(next_elem_id);
                    next_elem_id += 1;

                    // An attribute that is not well-formed (a value without
                    // quotes, no value, a repeated name, or `&#0;`) sets
                    // `REQBODY_ERROR`; we still leniently salvage the tag's
                    // remaining attributes and continue reading child content.
                    let mut parsed_keys: Vec<String> = Vec::new();
                    let mut attr_error = false;
                    for attr in e.attributes() {
                        let attr = match attr {
                            Ok(attr) => attr,
                            Err(error) => {
                                record_parse_error!(error);
                                attr_error = true;
                                break;
                            }
                        };
                        let attr_name = decode_name(attr.key);
                        // Validate and normalize every attribute — including
                        // namespace declarations — before deciding whether to
                        // insert into `xml`, so malformed or unresolved entity
                        // references inside `xmlns` attributes cannot bypass
                        // REQBODY_ERROR. For permitted non-UTF-8 single-byte
                        // encodings (e.g. ISO-8859-1), normalize via stand-in
                        // text consistently with `Event::Text`.
                        let mut value = match attr.normalized_value() {
                            // The document's own text (crate::bytes)
                            Ok(value) => crate::bytes::text_str(&value).into_owned(),
                            Err(ValueError::NotUtf8) => {
                                let standin = crate::bytes::text_cow(attr.value);
                                match crate::xml::normalize_attr_str(&standin) {
                                    Ok(v) => v.into_owned(),
                                    Err(ValueError::UnknownEntity(name)) => {
                                        unresolved_entity.get_or_insert(name);
                                        standin.into_owned()
                                    }
                                    Err(error) => {
                                        record_parse_error!(format!("{error:?}"));
                                        normalize_xml_text_lenient(&standin)
                                    }
                                }
                            }
                            // A custom entity, as in text below: not
                            // expanded, and reported; the value is
                            // inspected as written. Dropping the value
                            // hid it from every rule.
                            Err(ValueError::UnknownEntity(name)) => {
                                unresolved_entity.get_or_insert(name);
                                crate::bytes::text(attr.value)
                            }
                            Err(error) => {
                                record_parse_error!(format!("{error:?}"));
                                let raw = crate::bytes::text_cow(attr.value);
                                normalize_xml_text_lenient(&raw)
                            }
                        };
                        parsed_keys.push(attr_name.clone());
                        // Every attribute is an argument `<path>.@<name>`, as
                        // v3's SAX handler adds it: a backend reads it, so
                        // it counts against SecArgumentsLimit and the budget
                        // like any other. A namespace declaration (`xmlns`,
                        // `xmlns:p`) is document structure, not data
                        // (Namespaces in XML 1.0, section 3): it is charged
                        // as v3 charges it, but not added, nor to the XML
                        // collection. As a name it put `xmlns` into
                        // ARGS_NAMES and XML://@*, which CRS 941130 reads as
                        // an XSS vector, blocking any namespaced document
                        // (zentinelproxy/zentinel-modsec#60). Its value
                        // stays visible in REQUEST_BODY.
                        let declaration = is_namespace_declaration(&attr_name);
                        if into_args {
                            if room == 0 {
                                self.arguments_limit_reached = true;
                                let msg = "XML parsing error: XML: SecArgumentsLimit exceeded";
                                self.body_error = Some(msg.into());
                                return Err(msg.into());
                            }
                            room -= 1;
                            let name = format!("xml.{}.@{}", local_path.join("."), attr_name);
                            if declaration {
                                if !args_budget.charge(name.len(), value.len()) {
                                    let msg = format!(
                                        "XML parsing error: XML: {}",
                                        args_budget.message()
                                    );
                                    self.body_error = Some(msg.clone());
                                    return Err(msg);
                                }
                            } else {
                                let value = if into_xml {
                                    value.clone()
                                } else {
                                    std::mem::take(&mut value)
                                };
                                cap!(args_post, args_budget, name, value);
                            }
                        }
                        if declaration {
                            continue;
                        }
                        if into_xml {
                            let name = format!("xml.{}.@{}", path.join("."), attr_name);
                            cap!(xml, xml_budget, name, value);
                        }
                    }
                    if attr_error && (into_xml || into_args) {
                        let xml_prefix = format!("xml.{}", path.join("."));
                        let args_prefix = format!("xml.{}", local_path.join("."));
                        salvage_xml_attributes(
                            e.raw_attributes(),
                            &xml_prefix,
                            &args_prefix,
                            parsed_keys.len(),
                            into_xml,
                            into_args,
                            &mut self.xml,
                            &mut self.args_post,
                            &mut xml_budget,
                            &mut args_budget,
                            &mut room,
                        );
                    }
                }
                Ok(Event::End(_)) => {
                    if let Some(collected) = text.pop() {
                        let trimmed = collected.trim();
                        if into_xml && !trimmed.is_empty() && !path.is_empty() {
                            let name = format!("xml.{}", path.join("."));
                            cap!(xml, xml_budget, name, trimmed.to_string());
                        }
                        // A leaf, or an element whose own text (mixed
                        // content, joined around its children) is more than
                        // the blanks between tags, as v3 adds it.
                        if into_args && (has_child.last() == Some(&false) || !is_blank(&collected))
                        {
                            // Over SecArgumentsLimit the parse stops, an
                            // error, as v3's SAX handler stops it
                            if room == 0 {
                                self.arguments_limit_reached = true;
                                let msg = "XML parsing error: XML: SecArgumentsLimit exceeded";
                                self.body_error = Some(msg.into());
                                return Err(msg.into());
                            }
                            room -= 1;
                            let name = format!("xml.{}", local_path.join("."));
                            cap!(args_post, args_budget, name, collected);
                        }
                    }
                    path.pop();
                    local_path.pop();
                    has_child.pop();
                    elem_ids.pop();
                }
                Ok(Event::Text(e)) => {
                    if let Some(current) = text.last_mut() {
                        match std::str::from_utf8(e) {
                            Ok(t) => {
                                let piece = crate::bytes::text_str(t);
                                current.push_str(&piece);
                                push_doc_text!(&piece);
                            }
                            // Preserve non-UTF-8 bytes (e.g. ISO-8859-1 /
                            // Windows-1252 declared in the XML prolog) using
                            // stand-in characters rather than silently dropping
                            // the text node from XML:/* and ARGS.
                            Err(_) => {
                                let piece = crate::bytes::text_cow(e);
                                current.push_str(&piece);
                                push_doc_text!(&piece);
                            }
                        }
                    } else if !e.iter().all(|&b| is_xml_space(b)) {
                        record_parse_error!("character data outside root element");
                        let val = crate::bytes::text(e);
                        let trimmed = val.trim();
                        if into_xml && !trimmed.is_empty() {
                            let _ = salvage_add(
                                &mut self.xml,
                                &mut xml_budget,
                                "xml.#text".into(),
                                trimmed.to_string(),
                            );
                        }
                        if into_args
                            && room > 0
                            && !trimmed.is_empty()
                            && salvage_add(
                                &mut self.args_post,
                                &mut args_budget,
                                "xml.#text".into(),
                                val,
                            )
                        {
                            room -= 1;
                        }
                    }
                }
                Ok(Event::CData(e)) => {
                    // CDATA is text that is deliberately not markup, and a
                    // classic place to hide a payload.
                    if let Some(current) = text.last_mut() {
                        let piece = crate::bytes::text_cow(e);
                        current.push_str(&piece);
                        push_doc_text!(&piece);
                    } else {
                        record_parse_error!("CDATA section outside root element");
                        let val = crate::bytes::text(e);
                        let trimmed = val.trim();
                        if into_xml && !trimmed.is_empty() {
                            let _ = salvage_add(
                                &mut self.xml,
                                &mut xml_budget,
                                "xml.#text".into(),
                                trimmed.to_string(),
                            );
                        }
                        if into_args
                            && room > 0
                            && !trimmed.is_empty()
                            && salvage_add(
                                &mut self.args_post,
                                &mut args_budget,
                                "xml.#text".into(),
                                val,
                            )
                        {
                            room -= 1;
                        }
                    }
                }
                Ok(Event::Ref(e)) => {
                    if text.is_empty() {
                        record_parse_error!("entity reference outside root element");
                        continue;
                    }
                    let name = String::from_utf8_lossy(e).into_owned();
                    match resolve_entity(&name) {
                        Some(resolved) => {
                            if let Some(current) = text.last_mut() {
                                let piece = crate::bytes::text_str(&resolved);
                                current.push_str(&piece);
                                push_doc_text!(&piece);
                            }
                        }
                        None => {
                            // A custom entity. Expanding it is how XXE and
                            // billion-laughs work, so this deliberately does
                            // not. But the origin application may expand it,
                            // and content this engine cannot see is content it
                            // cannot inspect -- so say so rather than treat
                            // the document as fully examined.
                            unresolved_entity.get_or_insert(name);
                        }
                    }
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => {
                    record_parse_error!(e);
                    stopped_on_error = true;
                    // Flush buffered text on currently open elements, then
                    // linearly salvage any remaining elements/CDATA/attributes
                    // after the syntax error.
                    let in_prolog = !seen_root && path.is_empty();
                    flush_open_xml_elements(
                        &mut path,
                        &mut local_path,
                        &mut has_child,
                        &mut text,
                        into_xml,
                        into_args,
                        &mut self.xml,
                        &mut self.args_post,
                        &mut xml_budget,
                        &mut args_budget,
                        &mut room,
                    );
                    let tail_start = reader.pos().min(body.len());
                    salvage_xml_tail(
                        &body[tail_start..],
                        in_prolog,
                        into_xml,
                        into_args,
                        &mut self.xml,
                        &mut self.args_post,
                        &mut xml_budget,
                        &mut args_budget,
                        &mut room,
                        &mut doc_text,
                        doc_text_cap,
                        &mut doc_text_multi,
                        &mut doc_text_truncated,
                    );
                    break;
                }
            }
        }

        // Elements left open at end of input mean the document was cut short.
        // Flush their buffered text for inspection before reporting the error.
        if !stopped_on_error && !path.is_empty() {
            let open_count = path.len();
            flush_open_xml_elements(
                &mut path,
                &mut local_path,
                &mut has_child,
                &mut text,
                into_xml,
                into_args,
                &mut self.xml,
                &mut self.args_post,
                &mut xml_budget,
                &mut args_budget,
                &mut room,
            );
            record_parse_error!(format!("it ends with {open_count} element(s) still open"));
        }

        if doc_text_truncated {
            record_parse_error!("XML document text exceeded buffer limit");
        }
        if into_xml && doc_text_multi {
            let trimmed = doc_text.trim();
            if !trimmed.is_empty() {
                self.xml_root_text = Some(trimmed.to_string());
            }
        }

        // XML 1.0 §4.3.3: without a declared single-byte encoding (ISO-8859-*,
        // Windows-125*, etc.) the document must be valid UTF-8, and §2.2
        // forbids the non-characters U+FFFE and U+FFFF.
        let allow_non_utf8 = decl_single_byte.unwrap_or(ct_single_byte);
        if !allow_non_utf8 {
            match std::str::from_utf8(body) {
                Err(_) => record_parse_error!("invalid UTF-8 in XML body"),
                Ok(s) if s.chars().any(|c| matches!(c, '\u{FFFE}' | '\u{FFFF}')) => {
                    record_parse_error!("illegal XML 1.0 character");
                }
                Ok(_) => {}
            }
        }

        if !seen_root {
            record_parse_error!("document contains no root element");
        }

        if let Some(r) = refusal {
            refuse!(r);
        }

        if let Some(mut msg) = first_error {
            // With OnlyArgs v3 parses the body for ARGS alone, and says so.
            if mode == crate::model::XmlArgsMode::OnlyArgs {
                msg = "XML parsing error: XML: Failed to parse document for ARGS.".into();
            }
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        // A custom entity is not expanded (expanding one is how XXE and
        // entity-expansion attacks work), so content it carries was not
        // inspected. v3.0.19's message (with SecParseXmlIntoArgs On or
        // OnlyArgs; with Off, v3 drops the text silently).
        if let Some(name) = unresolved_entity {
            let msg = format!(
                "XML parsing error: XML: Unresolved entity reference '{name}' in document for ARGS."
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        self.xml_document = into_xml;
        Ok(())
    }

    /// Get all arguments (GET + POST combined).
    pub fn all_args(&self) -> Vec<(&str, &str)> {
        let mut all = self.args_get.all();
        all.extend(self.args_post.all());
        all
    }
}

/// v3's message for a body over SecRequestBodyNoFilesLimit.
const NO_FILES_LIMIT_EXCEEDED: &str =
    "Request body excluding files is bigger than the maximum expected.";

/// v3.0.19's `kInternalSubsetError`.
const XML_INTERNAL_SUBSET: &str = "XML: DTD internal subset is not allowed.";
const XML_ENCODING_REFUSED: &str = "XML: Unsupported character encoding.";
const JSON_ENCODING_REFUSED: &str =
    "JSON: Unsupported character encoding or malformed Content-Type.";
const XML_VERSION_REFUSED: &str = "XML: Unsupported XML version (only 1.0 is accepted).";
const XML_DOCTYPE_EMBEDDED_GT: &str = "XML: DOCTYPE declaration contains embedded '>'.";

/// Validate `charset` parameters in an HTTP `Content-Type` header using an
/// RFC 9110 quote-aware parameter scanner.
/// RFC 9110 §5.6.2 `token` check (`1*tchar`).
fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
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
        })
}

/// Validate an RFC 9110 `quoted-string` parameter value and return its
/// unescaped inner text; returns `Err(())` on unclosed quotes, dangling
/// escapes, or stray unescaped quotes.
fn parse_rfc9110_quoted_string(v: &str) -> Result<String, ()> {
    if v.len() < 2 || !v.starts_with('"') || !v.ends_with('"') {
        return Err(());
    }
    let inner = &v[1..v.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Err(());
        } else {
            out.push(ch);
        }
    }
    if esc {
        return Err(());
    }
    Ok(out)
}

/// Check whether an encoding name denotes UTF-8 or US-ASCII (RFC 8259 §8.1).
fn is_json_utf8_charset(name: &str) -> bool {
    let mut upper = [0u8; 32];
    let mut n = 0usize;
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() {
            if n == upper.len() {
                return false;
            }
            upper[n] = b.to_ascii_uppercase();
            n += 1;
        }
    }
    matches!(
        std::str::from_utf8(&upper[..n]).ok(),
        Some("UTF8" | "USASCII" | "ASCII")
    )
}

///
/// Rejects:
/// - unquoted commas (RFC 9110 §5.3 header folding),
/// - malformed media type (quotes, comments, semicolons, or invalid RFC 9110
///   `token/token` syntax before the first `;`),
/// - unclosed quoted strings, trailing backslash escapes, non-token parameter
///   names, non-token unquoted parameter values (RFC 9110 §5.6.6), or missing
///   `=`,
/// - RFC 2231/5987 extended `charset*` parameters (`charset*`, `charset*0`, ...),
/// - any parameter segment containing both `;` and `charset` (before OR after
///   quoted-string unescaping, defeating quoted-pair smuggling like `c\harset`),
/// - duplicate `charset` parameters,
/// - empty or non-token `charset` values,
/// - any `charset` outside the allowlist (UTF-8/ASCII for JSON; ASCII-compatible
///   XML encodings for XML).
fn validate_content_type_charset(
    content_type: &str,
    json_only: bool,
) -> Result<Option<String>, ()> {
    let bytes = content_type.as_bytes();
    let mut segments: Vec<&str> = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut seg_start = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b',' => return Err(()),
            b';' => {
                segments.push(&content_type[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err(());
    }
    segments.push(&content_type[seg_start..]);

    // Validate media type (`segments[0]`) so quotes or comments before the
    // first `;` (e.g. `application/xml ";charset=utf-7;"` or
    // `application/xml(x); charset=utf-7`) cannot hide parameters.
    let media_type = segments[0].trim();
    let Some((mt, mst)) = media_type.split_once('/') else {
        return Err(());
    };
    if !is_rfc9110_token(mt) || !is_rfc9110_token(mst) {
        return Err(());
    }

    let mut seen_charset = false;
    let mut found_charset: Option<String> = None;
    for raw_param in segments.into_iter().skip(1) {
        let param = raw_param.trim();
        if param.is_empty() {
            continue;
        }
        if param.contains(';') && param.to_ascii_lowercase().contains("charset") {
            return Err(());
        }
        let Some((raw_k, raw_v)) = param.split_once('=') else {
            return Err(());
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        if !is_rfc9110_token(k) {
            return Err(());
        }
        let decoded = if v.starts_with('"') {
            parse_rfc9110_quoted_string(v)?
        } else {
            if !is_rfc9110_token(v) {
                return Err(());
            }
            v.to_string()
        };
        // Reject RFC 2231 / RFC 5987 extended `charset*` parameters.
        if k.len() > 7 && k[..8].eq_ignore_ascii_case("charset*") {
            return Err(());
        }
        // Reject quoted-semicolon `charset` smuggling AFTER quoted-pair
        // unescaping too (e.g. `x="a; c\harset=utf-7"`).
        if (param.contains(';') || decoded.contains(';'))
            && (param.to_ascii_lowercase().contains("charset")
                || decoded.to_ascii_lowercase().contains("charset"))
        {
            return Err(());
        }
        if !k.eq_ignore_ascii_case("charset") {
            continue;
        }
        if seen_charset {
            return Err(());
        }
        seen_charset = true;

        let charset = decoded.trim();
        if charset.is_empty()
            || !charset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
        {
            return Err(());
        }
        let allowed = if json_only {
            is_json_utf8_charset(charset)
        } else {
            xml_encoding_name(charset.as_bytes()) == XmlEncoding::Ascii
        };
        if !allowed {
            return Err(());
        }
        found_charset = Some(charset.to_string());
    }
    Ok(found_charset)
}

/// XML 1.0 §2.3 white space (`S ::= (#x20 | #x9 | #xD | #xA)+`).
fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether `name` is one of the allowed ASCII-compatible encodings other than
/// UTF-8 / US-ASCII (e.g. `ISO-8859-1`, `Windows-1252`), where raw bytes
/// `0x80..=0xFF` are legal single-byte / EUC characters rather than invalid
/// UTF-8.
fn is_xml_non_utf8_ascii_encoding(name: &[u8]) -> bool {
    if xml_encoding_name(name) != XmlEncoding::Ascii {
        return false;
    }
    let norm: String = name
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase() as char)
        .collect();
    !matches!(norm.as_str(), "UTF8" | "USASCII" | "ASCII")
}

/// The encoding families v3.0.19 tells apart (`EncodingFamily`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlEncoding {
    Refused,
    Ascii,
    Utf16,
    Ucs4,
}

/// The family of an encoding name (v3.0.19's `encodingFamily`): compared
/// upper case and without punctuation, so `utf-8`, `UTF8` and `Utf_8` are
/// one name.
fn xml_encoding_name(name: &[u8]) -> XmlEncoding {
    const ASCII: &[&str] = &[
        "UTF8",
        "USASCII",
        "ASCII",
        "ISOLATIN1",
        "LATIN1",
        "LATIN2",
        "LATIN3",
        "LATIN4",
        "LATIN5",
        "LATIN6",
        "LATIN7",
        "LATIN8",
        "LATIN9",
        "LATIN10",
        "ISO88591",
        "ISO88592",
        "ISO88593",
        "ISO88594",
        "ISO88595",
        "ISO88596",
        "ISO88597",
        "ISO88598",
        "ISO88599",
        "ISO885910",
        "ISO885911",
        "ISO885913",
        "ISO885914",
        "ISO885915",
        "ISO885916",
        "WINDOWS1250",
        "WINDOWS1251",
        "WINDOWS1252",
        "WINDOWS1253",
        "WINDOWS1254",
        "WINDOWS1255",
        "WINDOWS1256",
        "WINDOWS1257",
        "WINDOWS1258",
        "WINDOWS874",
        "CP1250",
        "CP1251",
        "CP1252",
        "CP1253",
        "CP1254",
        "CP1255",
        "CP1256",
        "CP1257",
        "CP1258",
        "CP874",
        "KOI8R",
        "KOI8U",
        "TIS620",
        // multi-byte, but every byte of a multi-byte character is 0x80 or more
        "EUCJP",
        "EUCKR",
        "EUCCN",
        "GB2312",
    ];
    const UTF16: &[&str] = &[
        "UTF16",
        "UTF16LE",
        "UTF16BE",
        "UCS2",
        "UCS2LE",
        "UCS2BE",
        "ISO10646UCS2",
    ];
    const UCS4: &[&str] = &[
        "UCS4",
        "UCS4LE",
        "UCS4BE",
        "ISO10646UCS4",
        "UTF32",
        "UTF32LE",
        "UTF32BE",
    ];
    let name: String = name
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase() as char)
        .collect();
    if name.len() > 31 {
        XmlEncoding::Refused
    } else if ASCII.contains(&name.as_str()) {
        XmlEncoding::Ascii
    } else if UTF16.contains(&name.as_str()) {
        XmlEncoding::Utf16
    } else if UCS4.contains(&name.as_str()) {
        XmlEncoding::Ucs4
    } else {
        XmlEncoding::Refused
    }
}

fn is_xml_after_lt(b: u8) -> bool {
    matches!(b, b'?' | b'!' | b'/' | b'_' | b':' | b'A'..=b'Z' | b'a'..=b'z')
}

/// The family the first bytes of a body show, as libxml2's
/// `xmlDetectCharEncoding` reads them: `<` / `<?` in UTF-16 or UCS-4, or their
/// byte order mark; `<?xm` in EBCDIC is refused; anything else is read as
/// ASCII-compatible.
fn xml_body_encoding(body: &[u8]) -> XmlEncoding {
    match body {
        [0x00, 0x00, 0xFE, 0xFF, ..]
        | [0xFF, 0xFE, 0x00, 0x00, ..]
        | [0, 0, 0, 0x3c, ..]
        | [0x3c, 0, 0, 0, ..]
        | [0, 0, 0x3c, 0, ..]
        | [0, 0x3c, 0, 0, ..] => XmlEncoding::Ucs4,
        [0x4c, 0x6f, 0xa7, 0x94, ..] => XmlEncoding::Refused,
        [0xfe, 0xff, ..] | [0xff, 0xfe, ..] => XmlEncoding::Utf16,
        [0, 0x3c, 0, b, ..] | [0x3c, 0, b, 0, ..] if is_xml_after_lt(*b) => XmlEncoding::Utf16,
        _ => XmlEncoding::Ascii,
    }
}

/// Whether a DOCTYPE (its text after `<!DOCTYPE`) has an internal subset:
/// a `[` outside the quoted literals of its external identifier.
fn has_internal_subset(doctype: &[u8]) -> bool {
    let mut quote = None;
    for &c in doctype {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None if c == b'[' => return true,
            None => {}
        }
    }
    false
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum XmlWide {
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
fn doctype_embedded_gt(doctype: &[u8]) -> Option<usize> {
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

fn detect_xml_wide_encoding(body: &[u8], content_types: &[String]) -> Option<XmlWide> {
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
fn decode_json_utf16_or_utf32(body: &[u8], content_types: &[String]) -> Option<Vec<u8>> {
    let mode = detect_json_wide_encoding(body, content_types)?;
    Some(decode_wide_bytes(body, mode).0)
}

/// Decode a UTF-16 or UCS-4/UTF-32 XML body into UTF-8 so content rules can
/// inspect its elements and attributes even though `REQBODY_ERROR` is still
/// set for the non-ASCII-compatible encoding. Single-pass `O(N)`.
fn decode_xml_utf16_or_ucs4(body: &[u8], content_types: &[String]) -> Option<Vec<u8>> {
    decode_xml_wide_with_spans(body, content_types).map(|(decoded, _)| decoded)
}

/// Add a salvaged XML entry if it fits within `budget`; returns `false` when
/// the budget is exhausted without aborting error reporting.
fn salvage_add(
    collection: &mut HashMapCollection,
    budget: &mut ArgumentBudget,
    name: String,
    value: String,
) -> bool {
    if !budget.charge(name.len(), value.len()) {
        return false;
    }
    collection.add(name, value);
    true
}

/// Leniently expand predefined XML entities and valid numeric character
/// references in salvaged text/attribute values without ever expanding custom
/// DTD entities or failing on malformed references. Single-pass `O(N)`.
fn normalize_xml_text_lenient(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(rel) = wafi_common::find::byte(b'&', &bytes[pos..]) else {
            out.push_str(&text[pos..]);
            break;
        };
        out.push_str(&text[pos..pos + rel]);
        let amp = pos + rel;
        // Scan at most 32 bytes for `;` so bare `&` never rescans the tail.
        let search_end = (amp + 1 + 32).min(bytes.len());
        if let Some(semi_rel) = wafi_common::find::byte(b';', &bytes[amp + 1..search_end]) {
            let name = &text[amp + 1..amp + 1 + semi_rel];
            if let Some(resolved) = resolve_entity(name) {
                out.push_str(&resolved);
                pos = amp + 1 + semi_rel + 1;
                continue;
            }
        }
        out.push('&');
        pos = amp + 1;
    }
    out
}

/// Flush buffered text from any elements still open on the XML stack after a
/// mid-document syntax error or premature EOF.
#[allow(clippy::too_many_arguments)]
fn flush_open_xml_elements(
    path: &mut Vec<String>,
    local_path: &mut Vec<String>,
    has_child: &mut Vec<bool>,
    text: &mut Vec<String>,
    into_xml: bool,
    into_args: bool,
    xml: &mut HashMapCollection,
    args_post: &mut HashMapCollection,
    xml_budget: &mut ArgumentBudget,
    args_budget: &mut ArgumentBudget,
    room: &mut usize,
) {
    while let Some(collected) = text.pop() {
        let trimmed = collected.trim();
        if into_xml && !trimmed.is_empty() && !path.is_empty() {
            let name = format!("xml.{}", path.join("."));
            let _ = salvage_add(xml, xml_budget, name, trimmed.to_string());
        }
        if into_args
            && (has_child.last() == Some(&false) || !is_blank(&collected))
            && *room > 0
            && !collected.is_empty()
        {
            let name = format!("xml.{}", local_path.join("."));
            if salvage_add(args_post, args_budget, name, collected) {
                *room -= 1;
            }
        }
        path.pop();
        local_path.pop();
        has_child.pop();
    }
}

/// Leniently extract attributes from a tag's raw attribute slice after a strict
/// attribute error (unquoted value, duplicate attribute, malformed entity, etc.),
/// skipping the first `skip_count` attributes already extracted by the strict
/// loop and skipping `xmlns` / `xmlns:*` declarations. Populates both `xml`
/// (when `into_xml`) and `args_post` (when `into_args`). Single-pass `O(N)`.
#[allow(clippy::too_many_arguments)]
fn salvage_xml_attributes(
    raw: &[u8],
    xml_prefix: &str,
    args_prefix: &str,
    skip_count: usize,
    into_xml: bool,
    into_args: bool,
    xml: &mut HashMapCollection,
    args_post: &mut HashMapCollection,
    xml_budget: &mut ArgumentBudget,
    args_budget: &mut ArgumentBudget,
    room: &mut usize,
) {
    let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0);
    let mut pos = 0;
    let mut seen = 0usize;
    while pos < raw.len() {
        while pos < raw.len() && is_ws(raw[pos]) {
            pos += 1;
        }
        if pos >= raw.len() {
            break;
        }
        let key_start = pos;
        while pos < raw.len() && !is_ws(raw[pos]) && !matches!(raw[pos], b'=' | b'/' | b'>') {
            pos += 1;
        }
        let key_bytes = &raw[key_start..pos];
        if key_bytes.is_empty() {
            pos += 1;
            continue;
        }
        while pos < raw.len() && is_ws(raw[pos]) {
            pos += 1;
        }
        if raw.get(pos) != Some(&b'=') {
            continue;
        }
        pos += 1;
        while pos < raw.len() && is_ws(raw[pos]) {
            pos += 1;
        }
        if pos >= raw.len() {
            break;
        }
        let val_bytes = if raw[pos] == b'"' || raw[pos] == b'\'' {
            let quote = raw[pos];
            pos += 1;
            let start = pos;
            match wafi_common::find::byte(quote, &raw[pos..]) {
                Some(len) => {
                    pos += len + 1;
                    &raw[start..start + len]
                }
                None => {
                    pos = raw.len();
                    &raw[start..]
                }
            }
        } else {
            let start = pos;
            while pos < raw.len() && !is_ws(raw[pos]) && raw[pos] != b'>' {
                pos += 1;
            }
            &raw[start..pos]
        };
        let key = decode_name(key_bytes);
        if seen < skip_count {
            seen += 1;
            continue;
        }
        seen += 1;
        if is_namespace_declaration(&key) {
            continue;
        }
        let raw_val = crate::bytes::text_cow(val_bytes);
        let mut value = normalize_xml_text_lenient(&raw_val);
        let mut kept_any = false;
        if into_xml {
            let name = format!("{xml_prefix}.@{key}");
            let v = if into_args {
                value.clone()
            } else {
                std::mem::take(&mut value)
            };
            if salvage_add(xml, xml_budget, name, v) {
                kept_any = true;
            }
        }
        if into_args && *room > 0 {
            let name = format!("{args_prefix}.@{key}");
            if salvage_add(args_post, args_budget, name, value) {
                *room -= 1;
                kept_any = true;
            }
        }
        if !kept_any {
            break;
        }
    }
}

/// True when `slice` begins with one of XML 1.0 §2.8's four DTD markup
/// declarations (`<!ELEMENT`, `<!ATTLIST`, `<!ENTITY`, `<!NOTATION`) followed
/// by ASCII whitespace.
fn is_dtd_markup_decl(slice: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[b"<!ELEMENT", b"<!ATTLIST", b"<!ENTITY", b"<!NOTATION"];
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

/// Single-pass `O(N)` lenient XML tail scanner invoked only after
/// `crate::xml::Reader` stops on a mid-document syntax error. Extracts
/// remaining CDATA, element text (coalesced across comments and PIs), and tag
/// attributes within `xml_budget`, `args_budget`, and `room` without ever
/// expanding custom DTD entities.
#[allow(clippy::too_many_arguments)]
fn salvage_xml_tail(
    tail: &[u8],
    mut in_prolog: bool,
    into_xml: bool,
    into_args: bool,
    xml: &mut HashMapCollection,
    args_post: &mut HashMapCollection,
    xml_budget: &mut ArgumentBudget,
    args_budget: &mut ArgumentBudget,
    room: &mut usize,
    doc_text: &mut String,
    doc_text_cap: usize,
    doc_text_multi: &mut bool,
    doc_text_truncated: &mut bool,
) {
    let mut pos = 0usize;
    let mut no_more_gt = false;
    let mut no_more_comment_end = false;
    let mut no_more_pi_gt = false;
    let mut cached_pi_gt: Option<usize> = None;
    let mut no_more_decl_gt = false;
    let mut doctype_scanned_up_to = 0usize;
    let pending_cap = tail.len().saturating_mul(3).max(65_536);
    let mut pending_text = String::new();
    let flush_pending = |pending_text: &mut String,
                         xml: &mut HashMapCollection,
                         args_post: &mut HashMapCollection,
                         xml_budget: &mut ArgumentBudget,
                         args_budget: &mut ArgumentBudget,
                         room: &mut usize,
                         doc_text: &mut String,
                         doc_text_multi: &mut bool,
                         doc_text_truncated: &mut bool| {
        if pending_text.is_empty() {
            return;
        }
        let val = std::mem::take(pending_text);
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return;
        }
        if into_xml {
            let _ = salvage_add(xml, xml_budget, "xml.#salvage".into(), trimmed.to_string());
            if !doc_text.is_empty() {
                *doc_text_multi = true;
            }
            let avail = doc_text_cap.saturating_sub(doc_text.len());
            if avail > 0 {
                if val.len() <= avail {
                    doc_text.push_str(&val);
                } else {
                    let mut end = avail;
                    while end > 0 && !val.is_char_boundary(end) {
                        end -= 1;
                    }
                    doc_text.push_str(&val[..end]);
                    *doc_text_truncated = true;
                }
            } else {
                *doc_text_truncated = true;
            }
        }
        if into_args && *room > 0 && salvage_add(args_post, args_budget, "xml.#salvage".into(), val)
        {
            *room -= 1;
        }
    };
    let append_pending = |pending_text: &mut String, chunk: &str| {
        let avail = pending_cap.saturating_sub(pending_text.len());
        if avail == 0 || chunk.is_empty() {
            return;
        }
        if chunk.len() <= avail {
            pending_text.push_str(chunk);
        } else {
            let mut end = avail;
            while end > 0 && !chunk.is_char_boundary(end) {
                end -= 1;
            }
            pending_text.push_str(&chunk[..end]);
        }
    };

    while pos < tail.len() {
        if tail[pos] == b'<' && !no_more_gt {
            if tail[pos..].starts_with(b"<![CDATA[") {
                pos += 9;
                let start = pos;
                let end = match find_subslice(&tail[pos..], b"]]>") {
                    Some(rel) => {
                        pos += rel + 3;
                        start + rel
                    }
                    None => {
                        pos = tail.len();
                        tail.len()
                    }
                };
                let val = crate::bytes::text(&tail[start..end]);
                append_pending(&mut pending_text, &val);
                continue;
            }
            if tail[pos..].starts_with(b"<!--") {
                pos += 4;
                // HTML5 abrupt-closing empty comments (`<!-->` and `<!--->`)
                // close immediately rather than swallowing up to a later `-->`.
                // Keep `pending_text` open across comments so comment-split
                // payloads (`a<!--c-->lert(1)`) reassemble into one value.
                if tail[pos..].starts_with(b">") {
                    pos += 1;
                } else if tail[pos..].starts_with(b"->") {
                    pos += 2;
                } else if !no_more_comment_end {
                    match find_subslice(&tail[pos..], b"-->") {
                        Some(rel) => pos += rel + 3,
                        None => no_more_comment_end = true,
                    }
                }
                continue;
            }
            if tail[pos..].starts_with(b"<?") {
                // Close valid XML PIs (`<?...?>`) at `?>`, close HTML5 bogus
                // comments (`<?x>`) at their first `>` so `<?x><q>...</q>?>`
                // cannot swallow `<q>`, and stop at `<` before a non-`?>` `>`
                // so unclosed `<?pi <q>...</q>` never skips `<q>`. Monotonic
                // `cached_pi_gt` keeps total scanning strictly O(N).
                pos += 2;
                if !no_more_pi_gt {
                    if cached_pi_gt.is_none_or(|g| g < pos) {
                        cached_pi_gt =
                            wafi_common::find::byte(b'>', &tail[pos..]).map(|rel| pos + rel);
                    }
                    match cached_pi_gt {
                        Some(gt) => {
                            if gt > pos && tail[gt - 1] == b'?' {
                                pos = gt + 1;
                            } else if let Some(rel) = wafi_common::find::byte(b'<', &tail[pos..gt])
                            {
                                pos += rel;
                            } else {
                                pos = gt + 1;
                            }
                        }
                        None => no_more_pi_gt = true,
                    }
                }
                continue;
            }
            if tail[pos..].starts_with(b"<!") {
                flush_pending(
                    &mut pending_text,
                    xml,
                    args_post,
                    xml_budget,
                    args_budget,
                    room,
                    doc_text,
                    doc_text_multi,
                    doc_text_truncated,
                );
                if no_more_decl_gt {
                    pos += 2;
                    continue;
                }
                let is_doctype = in_prolog
                    && pos >= doctype_scanned_up_to
                    && tail.len() >= pos + 9
                    && tail[pos..pos + 9].eq_ignore_ascii_case(b"<!DOCTYPE")
                    && tail
                        .get(pos + 9)
                        .is_none_or(|&b| b.is_ascii_whitespace() || b == b'[');
                if is_doctype {
                    let mut i = pos + 9;
                    let mut quote: Option<u8> = None;
                    let mut bracket_depth = 0usize;
                    let mut in_dtd_decl = false;
                    // W3C XML 1.0 §2.8 ExternalID quote budget at `bracket_depth == 0`:
                    // 0 = before ExternalID/intSubset, 1 = 1 quote left, 2 = 2 quotes left,
                    // 3 = done.
                    let mut ext_mode: u8 = 0;
                    let mut first_quoted_gt: Option<usize> = None;
                    let mut next_pos = None;
                    while i < tail.len() {
                        if bracket_depth > 0 {
                            if !in_dtd_decl && quote.is_none() {
                                if tail[i..].starts_with(b"<!--") {
                                    // Require the very first `>` after `<!--`
                                    // to be a real `-->` close; otherwise stop
                                    // at the first `<` before `gt` (preserving
                                    // opening tags like `<q a="...">`) or at
                                    // `gt + 1`.
                                    match wafi_common::find::byte(b'>', &tail[i + 4..]) {
                                        Some(rel) => {
                                            let gt = i + 4 + rel;
                                            if rel >= 2 && &tail[gt - 2..=gt] == b"-->" {
                                                i = gt + 1;
                                                continue;
                                            }
                                            next_pos = Some(
                                                wafi_common::find::byte(b'<', &tail[i + 4..gt])
                                                    .map_or(gt + 1, |lt| i + 4 + lt),
                                            );
                                            break;
                                        }
                                        None => {
                                            no_more_comment_end = true;
                                            break;
                                        }
                                    }
                                }
                                if tail[i..].starts_with(b"<?") {
                                    match wafi_common::find::byte(b'>', &tail[i + 2..]) {
                                        Some(rel) => {
                                            let gt = i + 2 + rel;
                                            if rel >= 1 && tail[gt - 1] == b'?' {
                                                i = gt + 1;
                                                continue;
                                            }
                                            next_pos = Some(
                                                wafi_common::find::byte(b'<', &tail[i + 2..gt])
                                                    .map_or(gt + 1, |lt| i + 2 + lt),
                                            );
                                            break;
                                        }
                                        None => {
                                            no_more_pi_gt = true;
                                            break;
                                        }
                                    }
                                }
                                if is_dtd_markup_decl(&tail[i..]) {
                                    in_dtd_decl = true;
                                    i += 2;
                                    continue;
                                }
                                // W3C XML 1.0 §2.8 `intSubset ::= (markupdecl | DeclSep)*`:
                                // only whitespace, `[`, `]`, `%PEReference;`,
                                // comments, PIs, and DTD markup declarations
                                // are valid here. Bare `>` resumes at `i + 1`;
                                // any other byte (`<`, `"`, `'`, or stray text
                                // such as `1 UNION SELECT ...`) bails at `i` so
                                // subsequent text/elements are salvaged.
                                match tail[i] {
                                    b' ' | b'\t' | b'\r' | b'\n' => {
                                        i += 1;
                                        continue;
                                    }
                                    b'[' => {
                                        bracket_depth += 1;
                                        i += 1;
                                        continue;
                                    }
                                    b']' => {
                                        bracket_depth -= 1;
                                        i += 1;
                                        continue;
                                    }
                                    b'%' => {
                                        if let Some(next) = skip_xml_pe_ref(tail, i) {
                                            i = next;
                                            continue;
                                        }
                                        next_pos = Some(i);
                                        break;
                                    }
                                    b'>' => {
                                        next_pos = Some(i + 1);
                                        break;
                                    }
                                    _ => {
                                        next_pos = Some(i);
                                        break;
                                    }
                                }
                            } else if in_dtd_decl {
                                if let Some(q) = quote {
                                    if tail[i] == b'>' && first_quoted_gt.is_none() {
                                        first_quoted_gt = Some(i);
                                    }
                                    if tail[i] == q {
                                        quote = None;
                                    }
                                    i += 1;
                                    continue;
                                }
                                if tail[i] == b'>' {
                                    in_dtd_decl = false;
                                    i += 1;
                                    continue;
                                }
                                if tail[i] == b'<' {
                                    // Unclosed DTD declaration ran into `<`:
                                    // rewind to the first quoted `>` if any
                                    // (`<!ENTITY a "unclosed >' OR "1"="1"<q>`),
                                    // otherwise stop at `<`.
                                    next_pos = Some(first_quoted_gt.map_or(i, |gt| gt + 1));
                                    break;
                                }
                                if tail[i] == b'"' || tail[i] == b'\'' {
                                    quote = Some(tail[i]);
                                }
                                i += 1;
                                continue;
                            }
                        }
                        let b = tail[i];
                        if bracket_depth == 0 && quote.is_none() {
                            if ext_mode == 0
                                && i > pos + 9
                                && tail[i - 1].is_ascii_whitespace()
                                && tail.get(i + 6).is_some_and(|c| c.is_ascii_whitespace())
                            {
                                if tail[i..].starts_with(b"SYSTEM") {
                                    ext_mode = 1;
                                    i += 6;
                                    continue;
                                }
                                if tail[i..].starts_with(b"PUBLIC") {
                                    ext_mode = 2;
                                    i += 6;
                                    continue;
                                }
                            }
                            if b == b'>' {
                                next_pos = Some(i + 1);
                                break;
                            }
                            if b == b'<' {
                                next_pos = Some(first_quoted_gt.map_or(i, |gt| gt + 1));
                                break;
                            }
                        }
                        if let Some(q) = quote {
                            if b == b'>' && first_quoted_gt.is_none() {
                                first_quoted_gt = Some(i);
                            }
                            if b == q {
                                quote = None;
                                ext_mode = if ext_mode == 2 { 1 } else { 3 };
                            }
                        } else if (b == b'"' || b == b'\'') && matches!(ext_mode, 1 | 2) {
                            quote = Some(b);
                        } else if b == b'[' {
                            ext_mode = 3;
                            bracket_depth += 1;
                        } else if b == b']' && bracket_depth > 0 {
                            bracket_depth -= 1;
                        }
                        i += 1;
                    }
                    doctype_scanned_up_to = doctype_scanned_up_to.max(i);
                    match next_pos {
                        Some(np) => {
                            // If a `>` appeared inside a quoted literal within
                            // the DOCTYPE (e.g. `<!ENTITY a "unclosed ><q>...</q>">`
                            // or `<!DOCTYPE r "><q>...</q><t>"</t>`), salvage
                            // the embedded range `[gt + 1..np]` with
                            // `in_prolog = false` (non-recursive, O(N)) before
                            // continuing at `np`.
                            if let Some(gt) = first_quoted_gt {
                                if gt + 1 < np {
                                    salvage_xml_tail(
                                        &tail[gt + 1..np],
                                        false,
                                        into_xml,
                                        into_args,
                                        xml,
                                        args_post,
                                        xml_budget,
                                        args_budget,
                                        room,
                                        doc_text,
                                        doc_text_cap,
                                        doc_text_multi,
                                        doc_text_truncated,
                                    );
                                }
                            }
                            pos = np;
                        }
                        None => {
                            if let Some(gt) = first_quoted_gt {
                                pos = gt + 1;
                            } else {
                                no_more_decl_gt = true;
                                pos += 2;
                            }
                        }
                    }
                } else {
                    // Non-DOCTYPE `<!...>` (malformed/bogus declaration):
                    // never track `[` or quotes (which HTML5/lenient parsers
                    // terminate at the first `>`), and stop at non-comment/PI
                    // `<` (such as `<tag>` or `<![CDATA[`) if unclosed so
                    // subsequent elements are never swallowed.
                    let mut i = pos + 2;
                    let mut next_pos = None;
                    while i < tail.len() {
                        if tail[i] == b'>' {
                            next_pos = Some(i + 1);
                            break;
                        }
                        if tail[i] == b'<'
                            && !tail[i..].starts_with(b"<!--")
                            && !tail[i..].starts_with(b"<?")
                        {
                            next_pos = Some(i);
                            break;
                        }
                        i += 1;
                    }
                    match next_pos {
                        Some(np) => pos = np,
                        None => {
                            no_more_decl_gt = true;
                            pos += 2;
                        }
                    }
                }
                continue;
            }
            // Start or end tag: locate closing `>` (single forward scan).
            // Only enter quote mode immediately after `=` (plus optional
            // whitespace) so bare quotes in attribute-name position (`<a '>`)
            // close at `>` per HTML5 §13.2.5.33 instead of swallowing markup.
            let mut i = pos + 1;
            let mut quote: Option<u8> = None;
            let mut expect_attr_val = false;
            let mut found = None;
            while i < tail.len() {
                let b = tail[i];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'>' {
                    found = Some(i);
                    break;
                } else if b == b'=' {
                    expect_attr_val = true;
                } else if expect_attr_val && (b == b'"' || b == b'\'') {
                    quote = Some(b);
                    expect_attr_val = false;
                } else if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0) {
                    expect_attr_val = false;
                }
                i += 1;
            }
            let Some(gt) = found else {
                no_more_gt = true;
                continue;
            };
            let inside = &tail[pos + 1..gt];
            flush_pending(
                &mut pending_text,
                xml,
                args_post,
                xml_budget,
                args_budget,
                room,
                doc_text,
                doc_text_multi,
                doc_text_truncated,
            );
            pos = gt + 1;
            if !inside.starts_with(b"/") {
                in_prolog = false;
            }
            if (into_xml || into_args) && !inside.starts_with(b"/") {
                let trimmed = inside.strip_suffix(b"/").unwrap_or(inside);
                let name_end = trimmed
                    .iter()
                    .position(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0))
                    .unwrap_or(trimmed.len());
                if name_end > 0 && name_end < trimmed.len() {
                    let tag = decode_name(&trimmed[..name_end]);
                    let local_tag = tag.rsplit_once(':').map_or(tag.as_str(), |(_, l)| l);
                    let xml_prefix = format!("xml.{tag}");
                    let args_prefix = format!("xml.{local_tag}");
                    salvage_xml_attributes(
                        &trimmed[name_end..],
                        &xml_prefix,
                        &args_prefix,
                        0,
                        into_xml,
                        into_args,
                        xml,
                        args_post,
                        xml_budget,
                        args_budget,
                        room,
                    );
                }
            }
            continue;
        }
        // Plain text up to next `<` (or EOF when no more `>` exist).
        let start = pos;
        if no_more_gt {
            pos = tail.len();
        } else {
            pos += 1;
            match wafi_common::find::byte(b'<', &tail[pos..]) {
                Some(rel) => pos += rel,
                None => pos = tail.len(),
            }
        }
        let raw = crate::bytes::text_cow(&tail[start..pos]);
        let val = normalize_xml_text_lenient(&raw);
        append_pending(&mut pending_text, &val);
    }
    flush_pending(
        &mut pending_text,
        xml,
        args_post,
        xml_budget,
        args_budget,
        room,
        doc_text,
        doc_text_multi,
        doc_text_truncated,
    );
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
    fn batch5d_xml_attr_args_post_tail_coalescing_and_wide_json() {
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
    fn batch7b_sniffed_json_string_without_equals_populates_args_post_value() {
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
    fn batch5b_sniffed_json_open_form_value_preserves_subsequent_keys_and_equals() {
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
