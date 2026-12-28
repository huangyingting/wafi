//! The request analysis IR: one lazy parse of a request into named values,
//! shared by every stage (docs/performance-architecture.md §4).
//!
//! Building an [`Ir`] costs nothing; each part is computed the first time a
//! stage asks for it and kept:
//! - [`Ir::model`]: ModSecurity v3's request model ([`crate::v3`]): query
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
use crate::profile::ByteProfile;
use crate::v3::{BodyLimits, RequestData, XmlArgsMode, content_type};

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
    /// parsed as a form (On, the default).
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
    /// A JSON body (`ARGS_POST`, `json.` names).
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
}

impl Source {
    /// Whether the WAF counts it in `ARGS`.
    pub fn is_argument(self) -> bool {
        matches!(
            self,
            Source::Query | Source::Form | Source::Json | Source::Xml | Source::Multipart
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
        crate::text::request_bytes(self.text)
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

    fn body_source(&self) -> Source {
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
            if self.processor != Processor::Multipart || model.multipart_value_spans.is_empty() {
                return Vec::new();
            }
            let mut spans = model.multipart_value_spans.clone();
            let mut out = vec![None; model.args_get.count()];
            for (name, _) in model.args_post.iter() {
                let at = spans.iter().position(|(n, _)| n == name);
                out.push(at.map(|at| spans.remove(at).1));
            }
            out
        })
    }

    fn build_model(&self) -> RequestData {
        let mut data = RequestData::new();
        data.limits = self.config.limits;
        data.set_method(&self.request.method);
        data.set_protocol(&self.request.protocol);
        data.set_uri(&self.request.target);
        for (name, value) in &self.request.headers {
            data.add_header(name, value);
        }
        if !self.config.body_access || self.request.body.is_empty() {
            return data;
        }
        data.append_body(&self.request.body);
        let content_type = self
            .request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map_or("", |(_, value)| value.trim_matches([' ', '\t']));
        match self.processor {
            Processor::Urlencoded => data.parse_form_body_with_limit(true),
            Processor::Multipart => {
                data.parse_multipart_body(content_type);
            }
            Processor::Json => {
                let _ = data.parse_json_body(self.config.json_v2_names);
            }
            Processor::Xml => {
                let _ = data.parse_xml_body(self.config.xml_args);
            }
            Processor::Ndjson => parse_ndjson(&mut data, self.config.json_v2_names),
            Processor::None => {}
            Processor::Auto => {
                // Auto resolved in `new`; a type no processor takes.
                if self.config.unknown_body_args {
                    data.parse_form_body_with_limit(false);
                }
            }
        }
        data
    }
}

/// wafi-modsec's processor choice from `Content-Type` when no
/// `ctl:requestBodyProcessor` forced one: the first header's media type
/// (computed once; the same tests as wafi-modsec's transaction).
fn auto_processor(headers: &[(String, String)]) -> Processor {
    let Some(ct) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
    else {
        return Processor::Auto;
    };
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

/// NDJSON: each non-empty line a JSON document, its scalars named
/// `ndjson.<line>.<path>` in `args_post`, sharing the body's argument
/// limit and byte budget.
fn parse_ndjson(data: &mut RequestData, v2_names: bool) {
    let body = std::mem::take(&mut data.body);
    for (line_no, line) in body
        .split(|&b| b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
        .enumerate()
    {
        let mut one = RequestData::new();
        one.limits = data.limits;
        one.append_body(line);
        let _ = one.parse_json_body(v2_names);
        let prefix = format!("ndjson.{line_no}");
        for (name, value) in one.args_post.iter() {
            let name = match name.strip_prefix("json") {
                Some(rest) => format!("{prefix}{rest}"),
                None => format!("{prefix}.{name}"),
            };
            data.args_post.add(name, value.to_string());
        }
        if let Some(e) = one.body_error {
            data.body_error.get_or_insert(e);
        }
    }
    data.body = body;
    data.body_processor = "NDJSON".into();
}
