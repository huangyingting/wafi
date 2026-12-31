//! The request body parsers: multipart, URL-encoded forms, JSON, NDJSON and
//! XML into the request's arguments, and the messages of their errors.

use super::charset::{
    XmlEncoding, has_internal_subset, is_xml_non_utf8_ascii_encoding, is_xml_space,
    validate_content_type_charset, xml_body_encoding, xml_encoding_name,
};
use super::wide::{
    decode_json_utf16_or_utf32, decode_xml_utf16_or_ucs4, detect_xml_wide_encoding,
    doctype_embedded_gt,
};
use super::xml_salvage::{
    flush_open_xml_elements, normalize_xml_text_lenient, salvage_add, salvage_xml_attributes,
    salvage_xml_tail,
};
use super::{
    ArgumentBudget, HashMapCollection, MAX_XML_DEPTH, RequestData, decode_name,
    flatten_json_body_with_budget, form_decode, has_invalid_escape, is_blank,
    is_namespace_declaration, resolve_entity,
};

impl RequestData {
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
    pub(super) fn parse_sniffed_json_body(&mut self, v2_names: bool) -> bool {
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
        // One UTF-8 byte-order mark is ignored (RFC 8259 §8.1): a reader either
        // skips it too or refuses the body, so none reads another document.
        let parse_body = parse_body
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(parse_body);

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
}

/// v3's message for a body over SecRequestBodyNoFilesLimit.
pub(super) const NO_FILES_LIMIT_EXCEEDED: &str =
    "Request body excluding files is bigger than the maximum expected.";

/// v3.0.19's `kInternalSubsetError`.
const XML_INTERNAL_SUBSET: &str = "XML: DTD internal subset is not allowed.";
const XML_ENCODING_REFUSED: &str = "XML: Unsupported character encoding.";
const JSON_ENCODING_REFUSED: &str =
    "JSON: Unsupported character encoding or malformed Content-Type.";
const XML_VERSION_REFUSED: &str = "XML: Unsupported XML version (only 1.0 is accepted).";
const XML_DOCTYPE_EMBEDDED_GT: &str = "XML: DOCTYPE declaration contains embedded '>'.";
