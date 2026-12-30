//! The request analysis IR: one lazy parse of a request into named values,
//! shared by every stage (docs/performance-architecture.md §4).
//!
//! Building an [`Ir`] costs nothing; each part is computed the first time a
//! stage asks for it and kept:
//! - [`Ir::model`]: ModSecurity v3's request model ([`crate::model`]): query
//!   arguments, cookies, body arguments, body errors and limits, exactly as
//!   the WAF engine names and values them;
//! - [`Ir::values`]: every value as a [`Value`] with its [`Source`];
//! - per value, on demand: decoded variants ([`Value::decoded`]), the byte
//!   profile ([`Value::profile`]), and prefilter marks ([`Value::mark`]).
//!
//! An `Ir` is `Sync`: stages may run on the compute pool while the request
//! waits on its own core.

use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;

use crate::decode::{self, DecodeBudget, Variant};
use crate::model::{BodyLimits, RequestData, XmlArgsMode, content_type};
use crate::profile::ByteProfile;

/// How a request is analysed: the WAF's body settings, and the decoding
/// budget. One per configuration snapshot, shared by its requests.
#[derive(Debug, Clone)]
pub struct Config {
    /// `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit`,
    /// `SecRequestBodyJsonDepthLimit`, `SecArgumentSeparator`.
    pub limits: BodyLimits,
    /// `SecJsonArgNames V2` (ModSecurity v2's JSON argument names).
    pub json_v2_names: bool,
    /// `SecParseXmlIntoArgs`.
    pub xml_args: XmlArgsMode,
    /// `SecRequestBodyUnknownArgs`: a body of a type no processor takes is
    /// parsed as JSON if it is one JSON document, else as a form (On, the
    /// default; `RequestData::parse_unknown_body`).
    pub unknown_body_args: bool,
    /// Whether the request body is analysed at all (`SecRequestBodyAccess`).
    pub body_access: bool,
    /// Limits of the decoding of each value.
    pub decode: DecodeBudget,
    /// The configuration snapshot this belongs to: part of every result
    /// cache key, so a new snapshot never sees an old verdict.
    pub snapshot: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            limits: BodyLimits::default(),
            json_v2_names: false,
            xml_args: XmlArgsMode::Off,
            unknown_body_args: true,
            body_access: true,
            decode: DecodeBudget::default(),
            snapshot: 0,
        }
    }
}

/// Which body processor reads the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Processor {
    /// Chosen from `Content-Type`, as wafi-modsec does without a
    /// `ctl:requestBodyProcessor`: multipart, XML (`*/xml`, `+xml`), JSON
    /// (`application/json`, `text/json`, `+json`), urlencoded, else the
    /// unknown-type rule ([`Config::unknown_body_args`]).
    #[default]
    Auto,
    Urlencoded,
    Multipart,
    Json,
    Xml,
    /// Newline-delimited JSON: each line a JSON document, named
    /// `ndjson.<line>.<path>` (not a ModSecurity processor; for stages).
    Ndjson,
    /// The body is not parsed into values.
    None,
}

/// The request as received: what an [`Ir`] is built from.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    /// The request target as it arrived (origin, absolute, authority or
    /// asterisk form).
    pub target: String,
    pub protocol: String,
    /// Header fields in arrival order, names as sent.
    pub headers: Vec<(String, String)>,
    /// The (decoded, de-chunked) body.
    pub body: Bytes,
    /// A body processor chosen by the caller (`ctl:requestBodyProcessor`),
    /// or [`Processor::Auto`].
    pub processor: Processor,
}

/// Where a value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The query string (`ARGS_GET`).
    Query,
    /// A urlencoded body, or a body of no known type read as one
    /// (`ARGS_POST`).
    Form,
    /// A JSON body (`ARGS_POST`, `json.` names), one of no known type
    /// sniffed as one included (with its strings' form arguments).
    Json,
    /// An XML body's leaf elements (`ARGS_POST` with `SecParseXmlIntoArgs`).
    Xml,
    /// A multipart field (`ARGS_POST`).
    Multipart,
    /// A line of an NDJSON body.
    Ndjson,
    /// A cookie (`REQUEST_COOKIES`).
    Cookie,
    /// A header field (`REQUEST_HEADERS`), name as sent.
    Header,
    /// A GraphQL argument literal or variable (`GQL_ARG:*`, `GQL_VAR:*`, #151).
    GraphQl,
    /// A gRPC Protobuf field (`GRPC_FIELD:*`, #151).
    Grpc,
}

impl Source {
    /// Whether the WAF counts it in `ARGS`.
    pub fn is_argument(self) -> bool {
        matches!(
            self,
            Source::Query
                | Source::Form
                | Source::Json
                | Source::Xml
                | Source::Multipart
                | Source::GraphQl
                | Source::Grpc
        )
    }
}

/// Room for prefilter marks: 128 bits a value, set by any stage.
const MARK_WORDS: usize = 2;

/// What the IR keeps per value besides its name and text: the caches and
/// marks stages share. Allocated for all values the first time a stage
/// uses any of them, so a request no stage decodes or marks pays nothing.
#[derive(Debug, Default)]
struct Cache {
    decoded: OnceLock<Vec<Variant>>,
    profile: OnceLock<ByteProfile>,
    marks: [AtomicU64; MARK_WORDS],
}

/// One named value of the request, borrowed from the [`Ir`].
#[derive(Clone, Copy)]
pub struct Value<'a> {
    pub source: Source,
    /// The name, as the WAF names it (`json.user.name`, a cookie's name, a
    /// header's name as sent).
    pub name: &'a str,
    /// The value as text; bytes that are not UTF-8 travel as stand-in
    /// characters ([`Value::bytes`] gives the bytes back).
    pub text: &'a str,
    /// Its position in [`Ir::values`].
    pub index: usize,
    ir: &'a Ir<'a>,
}

impl std::fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Value")
            .field("source", &self.source)
            .field("name", &self.name)
            .field("text", &self.text)
            .finish()
    }
}

impl<'a> Value<'a> {
    fn cache(&self) -> &'a Cache {
        &self.ir.caches()[self.index]
    }

    /// Where the value's bytes sit in the body, when they are a slice of it
    /// (multipart fields).
    pub fn span(&self) -> Option<Range<usize>> {
        self.ir.spans().get(self.index).cloned().flatten()
    }

    /// The value's bytes as the request carried them.
    pub fn bytes(&self) -> std::borrow::Cow<'a, [u8]> {
        if self.source == Source::Header {
            // Header values in `Ir::values` are borrowed directly from plain
            // UTF-8 `Request::headers` (preserving original name casing and
            // arrival order), not stand-in-encoded `RequestData` fields.
            std::borrow::Cow::Borrowed(self.text.as_bytes())
        } else {
            crate::bytes::request_bytes(self.text)
        }
    }

    /// The value's decoded variants (URL, HTML entities, escapes, base64 and
    /// hex runs, JSON or XML inside it, gzip and zip), each with the
    /// decodings that produced it, within the budget. Computed once per
    /// request, whichever stage asks first.
    pub fn decoded(&self, budget: &DecodeBudget) -> &'a [Variant] {
        self.cache()
            .decoded
            .get_or_init(|| decode::variants(&self.bytes(), budget))
    }

    /// The value's byte profile. Computed once.
    pub fn profile(&self) -> ByteProfile {
        *self
            .cache()
            .profile
            .get_or_init(|| ByteProfile::of(&self.bytes()))
    }

    /// Set prefilter mark `bit` (0..128).
    pub fn mark(&self, bit: usize) {
        if let Some(word) = self.cache().marks.get(bit / 64) {
            word.fetch_or(1 << (bit % 64), Ordering::Relaxed);
        }
    }

    /// Whether prefilter mark `bit` is set.
    pub fn marked(&self, bit: usize) -> bool {
        self.cache()
            .marks
            .get(bit / 64)
            .is_some_and(|word| word.load(Ordering::Relaxed) & (1 << (bit % 64)) != 0)
    }
}

/// The analysis of one request, borrowing it.
#[derive(Debug)]
pub struct Ir<'r> {
    config: Arc<Config>,
    request: &'r Request,
    processor: Processor,
    model: OnceLock<RequestData>,
    caches: OnceLock<Box<[Cache]>>,
    spans: OnceLock<Vec<Option<Range<usize>>>>,
}

impl<'r> Ir<'r> {
    /// The analysis of `request` under `config`. Nothing is parsed yet.
    pub fn new(config: Arc<Config>, request: &'r Request) -> Self {
        let processor = match request.processor {
            Processor::Auto => auto_processor(&request.headers),
            forced => forced,
        };
        Ir {
            config,
            request,
            processor,
            model: OnceLock::new(),
            caches: OnceLock::new(),
            spans: OnceLock::new(),
        }
    }

    /// The analysis of `request` whose request model the WAF engine's
    /// transaction already parsed (`wafi_modsec::Transaction::
    /// into_request_model`): the IR adopts it instead of parsing the
    /// request again. `model` must be that request's, under the settings
    /// `config` mirrors; the body processor is the one the transaction used
    /// (a `ctl:requestBodyProcessor` included).
    pub fn with_model(config: Arc<Config>, request: &'r Request, model: RequestData) -> Self {
        let mut ir = Self::new(config, request);
        ir.processor = match model.body_processor.as_str() {
            "MULTIPART" => Processor::Multipart,
            "JSON" => Processor::Json,
            "XML" => Processor::Xml,
            "URLENCODED" => Processor::Urlencoded,
            "NDJSON" => Processor::Ndjson,
            "NONE" => Processor::None,
            "" => Processor::Auto,
            _ => ir.processor,
        };
        // A fresh OnceLock: setting it cannot fail.
        let _ = ir.model.set(model);
        ir
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn request(&self) -> &'r Request {
        self.request
    }

    /// The body, a cheap clone of the request's buffer.
    pub fn body(&self) -> Bytes {
        self.request.body.clone()
    }

    /// The body processor that reads (or read) the body.
    pub fn processor(&self) -> Processor {
        self.processor
    }

    /// ModSecurity v3's request model of the request: arguments, cookies,
    /// body arguments and errors, as the WAF engine has them.
    pub fn model(&self) -> &RequestData {
        self.model.get_or_init(|| self.build_model())
    }

    /// The transaction's routing of this body ([`route`]); one plain
    /// `Content-Type` header is routed without building the media types.
    fn routing(&self) -> Routing {
        let mut cts = self
            .request
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str());
        match (cts.next(), cts.next()) {
            (Some(ct), None) if !ct.bytes().any(|b| matches!(b, b',' | b'"' | b'(' | b'\\')) => {
                Routing {
                    processor: self.processor,
                    multipart: (self.processor == Processor::Multipart)
                        .then(|| (ct.to_string(), Vec::new())),
                    // No comma, so one part and nothing folded; broken
                    // parameters (`boundary=  x`, a bare name) still count.
                    ambiguous_or_malformed: content_type::split_unquoted_commas(ct).1
                        || content_type::has_malformed_media_type_prefix(ct),
                }
            }
            _ => route(&self.request.headers),
        }
    }

    /// Whether the `Content-Type` headers are ambiguous or malformed as the
    /// WAF's transaction judges them (several headers, a folded media type,
    /// broken quoting, a media type that is not RFC 9110's `type/subtype`):
    /// a body error whichever processor reads the body.
    pub fn content_type_ambiguous(&self) -> bool {
        self.routing().ambiguous_or_malformed
    }

    fn body_source(&self) -> Source {
        if self.model().body_sniffed_json {
            return Source::Json;
        }
        match self.processor {
            Processor::Json => Source::Json,
            Processor::Xml => Source::Xml,
            Processor::Multipart => Source::Multipart,
            Processor::Ndjson => Source::Ndjson,
            _ => Source::Form,
        }
    }

    /// Every value of the request: `ARGS` (query, then body) in the WAF's
    /// order, then cookies, then header fields. Borrowed: nothing is
    /// copied or allocated to list them.
    pub fn values<'a>(&'a self) -> impl Iterator<Item = Value<'a>> + 'a {
        let model = self.model();
        let body = self.body_source();
        model
            .args_get
            .iter()
            .map(|(n, t)| (Source::Query, n, t))
            .chain(model.args_post.iter().map(move |(n, t)| (body, n, t)))
            .chain(model.cookies.iter().map(|(n, t)| (Source::Cookie, n, t)))
            .chain(
                self.request
                    .headers
                    .iter()
                    .map(|(n, v)| (Source::Header, n.as_str(), v.as_str())),
            )
            .enumerate()
            .map(move |(index, (source, name, text))| Value {
                source,
                name,
                text,
                index,
                ir: self,
            })
    }

    /// How many values there are.
    pub fn value_count(&self) -> usize {
        let m = self.model();
        m.args_get.count() + m.args_post.count() + m.cookies.count() + self.request.headers.len()
    }

    /// The values a [`Source`] gave.
    pub fn values_from<'a>(&'a self, source: Source) -> impl Iterator<Item = Value<'a>> + 'a {
        self.values().filter(move |v| v.source == source)
    }

    /// The arguments (`ARGS`), as `(name, value)` in the WAF's order
    /// (NDJSON lines are values, not arguments).
    pub fn arguments(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        let model = self.model();
        let post = (self.processor != Processor::Ndjson).then(|| model.args_post.iter());
        model.args_get.iter().chain(post.into_iter().flatten())
    }

    fn caches(&self) -> &[Cache] {
        self.caches
            .get_or_init(|| (0..self.value_count()).map(|_| Cache::default()).collect())
    }

    /// Multipart fields' spans in the body, by value position.
    fn spans(&self) -> &[Option<Range<usize>>] {
        self.spans.get_or_init(|| {
            let model = self.model();
            if self.processor != Processor::Multipart || model.multipart_args_post_spans.is_empty()
            {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(model.args_get.count() + model.args_post.count());
            out.resize(model.args_get.count(), None);
            for spans in model.multipart_args_post_spans.values() {
                out.extend(spans.iter().cloned());
            }
            out
        })
    }

    fn build_model(&self) -> RequestData {
        let mut data = RequestData::new();
        data.limits = self.config.limits;
        data.set_method(&crate::bytes::text_str(&self.request.method));
        data.set_protocol(&crate::bytes::text_str(&self.request.protocol));
        data.set_uri(&crate::bytes::text_str(&self.request.target));
        for (name, value) in &self.request.headers {
            data.add_header(
                &crate::bytes::text_str(name),
                &crate::bytes::text_str(value),
            );
        }
        if !self.config.body_access {
            return data;
        }
        // An empty body is still processed, as the transaction does: an
        // empty multipart or JSON body can be a body error.
        data.append_body(&self.request.body);
        let routing = self.routing();
        match self.processor {
            Processor::Urlencoded => data.parse_form_body_with_limit(true),
            Processor::Multipart => {
                let (ct, extras) = routing.multipart.clone().unwrap_or_else(|| {
                    // Forced by the caller with no multipart header: the
                    // first Content-Type, as the transaction does.
                    let first = self
                        .request
                        .headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                        .map_or(String::new(), |(_, v)| v.clone());
                    (first, Vec::new())
                });
                let extras: Vec<&str> = extras.iter().map(String::as_str).collect();
                data.parse_multipart_body_with_extra_cts(&ct, &extras);
                if routing.ambiguous_or_malformed {
                    data.body_error.get_or_insert_with(|| {
                        "Multipart parsing error: ambiguous or malformed Content-Type header."
                            .to_string()
                    });
                    if let Some(flags) = data.multipart.as_mut() {
                        flags.fatal = true;
                    }
                }
            }
            Processor::Json => {
                let _ = data.parse_json_body(self.config.json_v2_names);
            }
            Processor::Xml => {
                let _ = data.parse_xml_body(self.config.xml_args);
            }
            Processor::Ndjson => {
                let _ = data.parse_ndjson_body(self.config.json_v2_names);
            }
            Processor::None => {}
            Processor::Auto => {
                // Auto resolved in `new`; a type no processor takes.
                if self.config.unknown_body_args {
                    data.parse_unknown_body(self.config.json_v2_names);
                }
            }
        }
        // As the transaction: an ambiguous or malformed Content-Type with a
        // body is a body error whichever processor ran.
        if self.processor != Processor::Multipart
            && routing.ambiguous_or_malformed
            && !self.request.body.is_empty()
        {
            data.body_error.get_or_insert_with(|| {
                "Request body error: ambiguous or malformed Content-Type header.".to_string()
            });
        }
        data
    }
}

/// How wafi-modsec's transaction routes a body by its `Content-Type`
/// headers (`process_request_body`): every header, split on unquoted commas;
/// multipart if any part is, else XML, JSON, urlencoded; what the multipart
/// parser is given; and whether the headers are ambiguous or malformed
/// (several headers, a folded media type, broken quoting, a non-RFC 9110
/// media type), which is a body error.
#[derive(Debug, Default)]
struct Routing {
    processor: Processor,
    /// The multipart parser's Content-Type, and the other parts and headers
    /// it may salvage a boundary from.
    multipart: Option<(String, Vec<String>)>,
    ambiguous_or_malformed: bool,
}

fn route(headers: &[(String, String)]) -> Routing {
    let all: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .collect();
    let Some(&first) = all.first() else {
        return Routing::default();
    };
    let mut parts: Vec<&str> = Vec::new();
    let (mut malformed_quotes, mut folded) = (false, false);
    for ct in &all {
        let (p, malformed) = content_type::split_unquoted_commas(ct);
        malformed_quotes |= malformed;
        folded |= p.iter().skip(1).any(|p| content_type::is_media_type(p));
        parts.extend(p);
    }
    let malformed_prefix = all
        .iter()
        .any(|ct| content_type::has_malformed_media_type_prefix(ct));
    let ambiguous = all.len() > 1 || folded || malformed_quotes;
    let essence_is = |test: fn(&str) -> bool| {
        parts
            .iter()
            .any(|p| test(&content_type::media_type_essence(p)))
    };
    let mut routing = Routing {
        ambiguous_or_malformed: ambiguous || malformed_prefix,
        ..Routing::default()
    };
    if let Some(&mp) = parts
        .iter()
        .find(|p| content_type::is_multipart_content_type(p))
    {
        routing.processor = Processor::Multipart;
        routing.multipart = Some(if all.len() == 1 && !ambiguous {
            (first.to_string(), Vec::new())
        } else {
            let mut extras: Vec<String> = Vec::new();
            for t in parts.iter().map(|p| p.trim()).chain(all.iter().copied()) {
                if !t.is_empty() && !extras.iter().any(|e| e == t) {
                    extras.push(t.to_string());
                }
            }
            (mp.trim().to_string(), extras)
        });
    } else if essence_is(content_type::is_xml_content_type) {
        routing.processor = Processor::Xml;
    } else if essence_is(content_type::is_json_content_type) {
        routing.processor = Processor::Json;
    } else if parts
        .iter()
        .any(|p| content_type::is_urlencoded_content_type(p))
    {
        routing.processor = Processor::Urlencoded;
    } else if essence_is(|e| e == "application/x-ndjson" || e == "application/jsonl") {
        routing.processor = Processor::Ndjson;
    }
    routing
}

/// wafi-modsec's processor choice from `Content-Type` when no
/// `ctl:requestBodyProcessor` forced one (as its transaction routes:
/// [`route`]). One plain header, the common case, is decided here without
/// splitting or allocating.
fn auto_processor(headers: &[(String, String)]) -> Processor {
    let mut cts = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str());
    let Some(ct) = cts.next() else {
        return Processor::Auto;
    };
    if cts.next().is_some() || ct.bytes().any(|b| matches!(b, b',' | b'"' | b'(' | b'\\')) {
        return route(headers).processor;
    }
    let prefixed = |mime: &str| {
        ct.trim_start()
            .get(..mime.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(mime))
    };
    // The common types by prefix, with no allocation.
    const MULTIPART: &str = "multipart/form-data";
    const URLENCODED: &str = "application/x-www-form-urlencoded";
    if prefixed(MULTIPART) {
        return Processor::Multipart;
    }
    // The type whole, then the end of the media type (a parameter, space or
    // nothing): its essence is exactly that type, so no essence to build.
    let exactly = |mime: &str| {
        prefixed(mime)
            && matches!(
                ct.trim_start().as_bytes().get(mime.len()),
                None | Some(b';' | b' ' | b'\t')
            )
    };
    if exactly(URLENCODED) {
        return Processor::Urlencoded;
    }
    let essence = content_type::media_type_essence(ct);
    if essence == MULTIPART {
        Processor::Multipart
    } else if content_type::is_xml_content_type(&essence) {
        Processor::Xml
    } else if content_type::is_json_content_type(&essence) {
        Processor::Json
    } else if prefixed(URLENCODED) || essence == URLENCODED {
        Processor::Urlencoded
    } else if essence == "application/x-ndjson" || essence == "application/jsonl" {
        Processor::Ndjson
    } else {
        Processor::Auto
    }
}
