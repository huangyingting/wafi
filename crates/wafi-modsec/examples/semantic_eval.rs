//! End-to-end HTTP + value-level evaluation harness for `wafi-semantic` over
//! the wafi-datasets splits (`$WAFI_DATASETS_DIR/02_splits/<split>/<slice>.jsonl.zst`,
//! Canonical HTTP v3).
//!
//! Uses the exact production `wafi_inspect::model::RequestData` parser so HTTP
//! field extraction matches `wafi-modsec` with zero parser differential, and
//! evaluates all 9 semantic languages across Low/Medium/High tiers in a single
//! multi-threaded pass.
//!
//! The numbers are the engine's on the evaluator's own field extraction, not
//! the shipped rule file's: the rule file inspects every header, and a body
//! as wafi-modsec's body processors parse it (the evaluator also parses a
//! JSON body sent as `text/plain` or without a Content-Type as JSON). The
//! raw-body check of a structured body runs the languages rule 210003 of
//! `crates/wafi-core/waf/semantic.conf` runs (read from that file).
//! `scripts/waf/semantic-eval.sh` runs it, and the rule file, over the
//! val slices and prints the tables docs/benchmarks/evaluation.md quotes.
//!
//! Usage:
//!   # Evaluate one JSONL / .jsonl.zst slice (multi-threaded):
//!   cargo run --release -p wafi-modsec --example semantic_eval -- \
//!     --eval $WAFI_DATASETS_DIR/02_splits/val/attacks_in_scope.jsonl.zst \
//!     [--no-decode] [--threads 8] [--json-out report.json] \
//!     [--detect-request] [--mutations [--mutations-out mutated.jsonl.zst]] \
//!     [--no-samples] [--holdout]
//!
//!   It stops on `locked_holdout` data (`common/holdout.rs`) unless
//!   `--holdout` is given, which only `scripts/waf/semantic-eval.sh
//!   --holdout` (a release's numbers) does; `--holdout` keeps no sample
//!   record and writes no mutation set or value dump.
//!
//!   --detect-request also runs `Engine::detect_request` (#165) on the same
//!   fields and reports, per tier, what each of its steps adds over the
//!   per-field verdict: field context (surface policies, key and key=value
//!   checks), HPP assembly, and cross-field promotion, with the time each
//!   path takes.
//!
//!   --mutations derives a mutation set from the slice (the transforms in
//!   `Mutation`, each keeping the attack's meaning) and reports retention:
//!   of the requests detected before a transform, the share still detected
//!   after it (#160).
//!
//!   # Dump deduplicated value-level slices using the exact same wafi-inspect parser:
//!   cargo run --release -p wafi-modsec --example semantic_eval -- \
//!     --dump-values <out_dir> \
//!     $WAFI_DATASETS_DIR/02_splits/train/attacks_in_scope.jsonl.zst \
//!     --benign $WAFI_DATASETS_DIR/02_splits/train/benign_hard.jsonl.zst

#[path = "common/holdout.rs"]
mod holdout;
#[path = "common/semantic_rules.rs"]
mod semantic_rules;

use semantic_rules::raw_body_doc_langs;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;
use wafi_inspect::model::{RequestData, XmlArgsMode};
use wafi_semantic::context::{Field as CtxField, Surface as CtxSurface};
use wafi_semantic::{Config, DetailedFinding, Engine, Language, LanguageSet, Tier};

const MAX_RAW_BODY_INSPECT: usize = 256 * 1024;
const BATCH_SIZE: usize = 256;
const MAX_SAMPLES_PER_BUCKET: usize = 6;
const MAX_TOTAL_SAMPLES: usize = 240;

#[derive(Debug, Clone, Deserialize, Serialize)]
struct EvalRecord {
    id: String,
    source: String,
    label: String,
    #[serde(default)]
    attack_class: String,
    #[serde(default)]
    eval_split: String,
    #[serde(default)]
    expected_langs: Vec<String>,
    #[serde(default)]
    eval_label_trust: String,
    #[serde(default)]
    construct_grade: String,
    #[serde(default)]
    is_payload_unique: bool,
    #[serde(default)]
    has_anon_hash: bool,
    method: String,
    uri: String,
    #[serde(default = "default_http_ver")]
    http_version: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_b64: Option<String>,
    /// The transform that derived this record (`--mutations-out`), if any.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    mutation: String,
}

fn default_http_ver() -> String {
    "HTTP/1.1".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Surface {
    UriPath,
    Query,
    BodyArg,
    RawBody,
    Cookie,
    Header,
}

impl Surface {
    const ALL: [Surface; 6] = [
        Surface::UriPath,
        Surface::Query,
        Surface::BodyArg,
        Surface::RawBody,
        Surface::Cookie,
        Surface::Header,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::UriPath => "uri_path",
            Self::Query => "query",
            Self::BodyArg => "body_arg",
            Self::RawBody => "raw_body",
            Self::Cookie => "cookie",
            Self::Header => "header",
        }
    }
}

struct ExtractedField {
    surface: Surface,
    key: String,
    value: Vec<u8>,
    /// Languages to run on this field (`LanguageSet::ALL` for normal fields;
    /// rule 210003's languages for structured raw bodies already flattened
    /// into `args_post`).
    langs: LanguageSet,
    /// The field as `Engine::detect_request` sees it.
    ctx_surface: CtxSurface,
    ctx_name: Option<String>,
}

fn is_inspectable_header(lower_name: &str) -> bool {
    if matches!(
        lower_name,
        "user-agent"
            | "referer"
            | "origin"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-api-version"
            | "x-real-ip"
            | "forwarded"
    ) {
        return true;
    }
    // Custom non-standard X-* headers often carry CVE/Log4j/SSRF payloads.
    lower_name.starts_with("x-")
        && !matches!(
            lower_name,
            "x-requested-with" | "x-csrf-token" | "x-xsrf-token" | "x-content-type-options"
        )
}

/// Detect unencoded `&` payload smuggling in a raw query string (e.g.
/// `q=&&%20id`, `q=&%20net%20user...`, `q=admin'%20&&%20this.password...`)
/// where standard `application/x-www-form-urlencoded` `&`-splitting would
/// sever the operator before reaching the semantic engine. Returns the raw
/// slice starting after the `=` immediately preceding the smuggled `&`,
/// skipping benign empty query separators like `a=1&&b=2`.
fn extract_raw_query_smuggle(qs: &str) -> Option<&[u8]> {
    let bytes = qs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &bytes[i + 1..];
            let smuggled = if let Some(after_double) = rest.strip_prefix(b"&") {
                // `&&` followed by ordinary `key=val` is just an empty query parameter separator.
                !starts_with_query_kv(after_double)
            } else {
                matches!(
                    rest.first(),
                    Some(b' ' | b'+' | b'/' | b';' | b'|' | b'$' | b'`' | b'(' | b'\'' | b'"')
                ) || (rest.len() >= 3
                    && rest[0] == b'%'
                    && (rest[1..3].eq_ignore_ascii_case(b"20")
                        || rest[1..3].eq_ignore_ascii_case(b"09")
                        || rest[1..3].eq_ignore_ascii_case(b"0a")
                        || rest[1..3].eq_ignore_ascii_case(b"0d")))
            };
            if smuggled {
                let start = bytes[..i]
                    .iter()
                    .rposition(|&b| b == b'=')
                    .map(|eq| eq + 1)
                    .unwrap_or(0);
                return Some(&bytes[start..]);
            }
        }
        i += 1;
    }
    None
}

fn starts_with_query_kv(rest: &[u8]) -> bool {
    let mut k = 0usize;
    while k < rest.len()
        && (rest[k].is_ascii_alphanumeric() || matches!(rest[k], b'_' | b'-' | b'.'))
    {
        k += 1;
    }
    k > 0 && rest.get(k) == Some(&b'=')
}

/// Parse an `EvalRecord` with the exact production `wafi_inspect::model::RequestData`
/// and return all extracted `(surface, key, value, langs)` slices to inspect.
fn extract_fields(rec: &EvalRecord, doc_langs: LanguageSet) -> Vec<ExtractedField> {
    let mut req = RequestData::new();
    req.set_method(&rec.method);
    req.set_protocol(&rec.http_version);
    req.set_uri(&rec.uri);

    let mut content_type = String::new();
    for (k, v) in &rec.headers {
        if k.eq_ignore_ascii_case("content-type") && content_type.is_empty() {
            content_type = v.clone();
        }
        req.add_header(k, v);
    }

    let body_bytes: Vec<u8> = if let Some(ref b64) = rec.body_b64 {
        wafi_common::base64::decode(b64.as_bytes()).unwrap_or_default()
    } else {
        rec.body.as_bytes().to_vec()
    };

    // How `detect_request` sees a parsed body argument.
    let mut body_arg_surface = CtxSurface::FormField;
    let mut body_parse_failed = false;
    if !body_bytes.is_empty() {
        req.append_body(&body_bytes);
        let ct_lower = content_type.to_ascii_lowercase();
        if ct_lower.contains("multipart/form-data") {
            body_parse_failed =
                !req.parse_multipart_body(&content_type) || req.body_error.is_some();
        } else if ct_lower.contains("application/json") || ct_lower.contains("+json") {
            body_arg_surface = CtxSurface::JsonField;
            body_parse_failed = req.parse_json_body(false).is_err();
        } else if ct_lower.contains("xml") {
            body_parse_failed = req.parse_xml_body(XmlArgsMode::Off).is_err();
        } else if ct_lower.contains("application/x-www-form-urlencoded") {
            req.parse_form_body();
        } else {
            // Sniff unstructured Content-Type as WAF body processors do on real traffic.
            let trimmed = body_bytes
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace());
            match trimmed {
                Some(b'{') | Some(b'[') => {
                    body_arg_surface = CtxSurface::JsonField;
                    body_parse_failed = req.parse_json_body(false).is_err();
                }
                Some(b'<') => {
                    body_parse_failed = req.parse_xml_body(XmlArgsMode::Off).is_err();
                }
                _ if body_bytes.contains(&b'=') && !body_bytes.contains(&b'<') => {
                    req.parse_form_body();
                }
                _ => {}
            }
        }
    }

    let mut out = Vec::with_capacity(16);

    // 1. URI path (crucial for Path Traversal / LFI and path-embedded SQLi/CMDi)
    if !req.path.is_empty() && req.path != "/" {
        out.push(ExtractedField {
            surface: Surface::UriPath,
            key: "path".to_string(),
            value: req.path.as_bytes().to_vec(),
            langs: LanguageSet::ALL,
            ctx_surface: CtxSurface::UriPath,
            ctx_name: None,
        });
    }

    // 2. Query string args (both names and values)
    for (k, v) in req.args_get.iter() {
        if !k.is_empty() {
            out.push(ExtractedField {
                surface: Surface::Query,
                key: format!("name:{k}"),
                value: k.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::QueryKey,
                ctx_name: None,
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::Query,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::QueryValue,
                ctx_name: Some(k.to_string()),
            });
        }
    }
    if let Some(smuggled) = extract_raw_query_smuggle(&req.query_string) {
        out.push(ExtractedField {
            surface: Surface::Query,
            key: "raw_query".to_string(),
            value: smuggled.to_vec(),
            langs: LanguageSet::single(Language::Shell).with(Language::NoSql),
            ctx_surface: CtxSurface::QueryValue,
            ctx_name: None,
        });
    }

    // 3. Parsed body arguments (form, JSON, multipart fields, XML text/attrs, upload filenames)
    let mut had_structured_body = false;
    for (k, v) in req.args_post.iter() {
        had_structured_body = true;
        if !k.is_empty() {
            out.push(ExtractedField {
                surface: Surface::BodyArg,
                key: format!("name:{k}"),
                value: k.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: body_arg_surface,
                ctx_name: None,
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::BodyArg,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: body_arg_surface,
                ctx_name: Some(k.to_string()),
            });
        }
    }
    for (k, v) in req.xml.iter() {
        had_structured_body = true;
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::BodyArg,
                key: format!("xml:{k}"),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::XmlBody,
                ctx_name: Some(k.to_string()),
            });
        }
    }
    for (k, v) in req.multipart_filenames.iter() {
        had_structured_body = true;
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::BodyArg,
                key: format!("filename:{k}"),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::FormField,
                ctx_name: Some(k.to_string()),
            });
        }
    }

    // 4. Raw body:
    //    - Always run rule 210003's languages (XXE DOCTYPE/ENTITY, JSON object
    //      operators, serialization streams, code tags) on raw XML/JSON bodies
    //      because flattened args discard that structure.
    //    - If no structured body processor extracted any args, or parsing failed
    //      (mirroring rule 210011 on REQBODY_ERROR != 0), inspect raw body with
    //      ALL languages.
    if !req.body.is_empty() {
        let cap = req.body.len().min(MAX_RAW_BODY_INSPECT);
        let raw_slice = &req.body[..cap];
        if !had_structured_body || body_parse_failed {
            out.push(ExtractedField {
                surface: Surface::RawBody,
                key: "body".to_string(),
                value: raw_slice.to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::RawBody,
                ctx_name: None,
            });
        } else {
            out.push(ExtractedField {
                surface: Surface::RawBody,
                key: "body_doc".to_string(),
                value: raw_slice.to_vec(),
                langs: doc_langs,
                ctx_surface: CtxSurface::RawBody,
                ctx_name: None,
            });
        }
    }

    // 5. Cookies (both names and values)
    for (k, v) in req.cookies.iter() {
        if !k.is_empty() {
            out.push(ExtractedField {
                surface: Surface::Cookie,
                key: format!("name:{k}"),
                value: k.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::Cookie,
                ctx_name: None,
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::Cookie,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::Cookie,
                ctx_name: Some(k.to_string()),
            });
        }
    }

    // 6. Inspectable headers (User-Agent, Referer, X-Forwarded-*, custom X-*)
    for (k, v) in req.headers.iter() {
        if !v.is_empty() && is_inspectable_header(k) {
            out.push(ExtractedField {
                surface: Surface::Header,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
                ctx_surface: CtxSurface::Header,
                ctx_name: Some(k.to_string()),
            });
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Aggregated statistics (single pass covers Low, Medium, and High tiers!)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Serialize)]
struct TierCounts {
    total: u64,
    any_low: u64,
    any_medium: u64,
    any_high: u64,
    exact_low: u64,
    exact_medium: u64,
    exact_high: u64,
}

impl TierCounts {
    fn record(&mut self, max_any: Option<Tier>, max_exact: Option<Tier>) {
        self.total += 1;
        if let Some(t) = max_any {
            if t >= Tier::Low {
                self.any_low += 1;
            }
            if t >= Tier::Medium {
                self.any_medium += 1;
            }
            if t >= Tier::High {
                self.any_high += 1;
            }
        }
        if let Some(t) = max_exact {
            if t >= Tier::Low {
                self.exact_low += 1;
            }
            if t >= Tier::Medium {
                self.exact_medium += 1;
            }
            if t >= Tier::High {
                self.exact_high += 1;
            }
        }
    }

    fn merge(&mut self, other: &Self) {
        self.total += other.total;
        self.any_low += other.any_low;
        self.any_medium += other.any_medium;
        self.any_high += other.any_high;
        self.exact_low += other.exact_low;
        self.exact_medium += other.exact_medium;
        self.exact_high += other.exact_high;
    }
}

/// Requests at each tier under one verdict path.
#[derive(Debug, Default, Clone, Serialize)]
struct TierHits {
    low: u64,
    medium: u64,
    high: u64,
}

impl TierHits {
    fn record(&mut self, t: Option<Tier>) {
        self.low += u64::from(t >= Some(Tier::Low));
        self.medium += u64::from(t >= Some(Tier::Medium));
        self.high += u64::from(t >= Some(Tier::High));
    }

    fn merge(&mut self, o: &Self) {
        self.low += o.low;
        self.medium += o.medium;
        self.high += o.high;
    }
}

/// A request whose `detect_request` tier differs from its per-field tier.
#[derive(Debug, Clone, Serialize)]
struct RequestDelta {
    id: String,
    source: String,
    label: String,
    per_field: String,
    detect_request: String,
    /// Which step raised (or lowered) it: `field_context`, `hpp`, `promotion`.
    step: String,
    construct: String,
    field: String,
}

const MAX_REQUEST_DELTAS: usize = 60;

/// `--detect-request`: the per-field verdict against `Engine::detect_request`
/// on the same fields (#165), split by the step that changed it. Fields with
/// their own language set (structured raw body, raw-query smuggling) are not
/// passed to `detect_request`; their tier is folded into every path alike.
#[derive(Debug, Default, Serialize)]
struct RequestStats {
    total: u64,
    /// Per-field `Engine::inspect` (the main tables' verdict).
    per_field: TierHits,
    /// `detect_request`'s field findings only: surface policies and the
    /// key / `key=value` checks of `inspect_field`.
    field_context: TierHits,
    /// Plus HPP split-payload assembly.
    with_hpp: TierHits,
    /// Plus cross-field promotion: `detect_request`'s `effective_tier`.
    detect_request: TierHits,
    /// Requests promoted Medium -> High by cross-field promotion.
    promoted: u64,
    /// Requests whose tier HPP assembly raised.
    hpp_raised: u64,
    /// Nanoseconds in per-field `inspect` and in `detect_request` (same fields).
    per_field_ns: u64,
    detect_request_ns: u64,
    deltas: Vec<RequestDelta>,
}

impl RequestStats {
    fn is_empty(&self) -> bool {
        self.total == 0
    }

    fn record(
        &mut self,
        rec: &EvalRecord,
        fields: &[ExtractedField],
        engine: &Engine,
        restricted: Option<Tier>,
        samples: bool,
    ) {
        let ctx: Vec<CtxField<'_>> = fields
            .iter()
            .filter(|f| f.langs == LanguageSet::ALL)
            .map(|f| CtxField::new(f.ctx_surface, f.ctx_name.as_deref(), &f.value))
            .collect();
        let t0 = Instant::now();
        let mut per_field = None;
        for f in &ctx {
            per_field = per_field.max(engine.inspect(f.value).best.map(|d| d.finding.tier));
        }
        let t1 = Instant::now();
        let verdict = engine.detect_request(&ctx);
        let t2 = Instant::now();
        let per_field = per_field.max(restricted);
        self.per_field_ns += (t1 - t0).as_nanos() as u64;
        self.detect_request_ns += (t2 - t1).as_nanos() as u64;

        let tier_of = |hpp: bool| {
            verdict
                .findings
                .iter()
                .filter(|f| hpp || !f.from_hpp_assembly)
                .map(|f| f.detail.finding.tier)
                .max()
                .max(restricted)
        };
        let field_context = tier_of(false);
        let with_hpp = tier_of(true);
        let request = verdict.effective_tier.max(restricted);
        self.total += 1;
        self.per_field.record(per_field);
        self.field_context.record(field_context);
        self.with_hpp.record(with_hpp);
        self.detect_request.record(request);
        self.promoted += u64::from(request > with_hpp);
        self.hpp_raised += u64::from(with_hpp > field_context);

        if samples && request != per_field && self.deltas.len() < MAX_REQUEST_DELTAS {
            let step = if request > with_hpp {
                "promotion"
            } else if with_hpp > field_context {
                "hpp"
            } else {
                "field_context"
            };
            let best = verdict
                .findings
                .iter()
                .max_by_key(|f| f.detail.finding.tier);
            self.deltas.push(RequestDelta {
                id: rec.id.clone(),
                source: rec.source.clone(),
                label: rec.label.clone(),
                per_field: per_field.map_or("none", Tier::as_str).to_string(),
                detect_request: request.map_or("none", Tier::as_str).to_string(),
                step: step.to_string(),
                construct: best
                    .map_or("none", |f| f.detail.finding.construct)
                    .to_string(),
                field: best.and_then(|f| f.field_name.clone()).unwrap_or_default(),
            });
        }
    }

    fn merge(&mut self, o: Self) {
        self.total += o.total;
        self.per_field.merge(&o.per_field);
        self.field_context.merge(&o.field_context);
        self.with_hpp.merge(&o.with_hpp);
        self.detect_request.merge(&o.detect_request);
        self.promoted += o.promoted;
        self.hpp_raised += o.hpp_raised;
        self.per_field_ns += o.per_field_ns;
        self.detect_request_ns += o.detect_request_ns;
        for d in o.deltas {
            if self.deltas.len() < MAX_REQUEST_DELTAS {
                self.deltas.push(d);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mutation retention (#160): transforms that keep an attack's meaning
// ---------------------------------------------------------------------------

/// A transform of an attack request that keeps what it does. `class` says
/// why it keeps it: `wire` changes only the encoding the parser removes,
/// `surface` moves the arguments to another place the application reads
/// them from, `language` rewrites the payload into an equivalent in its own
/// language, `decode` assumes the application decodes twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mutation {
    /// Every byte of every query and form-body value percent-encoded.
    ArgPctAll,
    /// Query and form-body values with a space re-encoded as a form: spaces
    /// as `+`, only reserved bytes percent-encoded.
    ArgPlusSpace,
    /// Query and form-body values form-encoded, then every `%` encoded
    /// again (`%2527`).
    ArgDoublePct,
    /// A body-less request's query moved, as is, into an
    /// `application/x-www-form-urlencoded` POST body.
    QueryToForm,
    /// A body-less request's query arguments (unique names) moved into a
    /// JSON object POST body.
    QueryToJson,
    /// In a JSON body, every ASCII punctuation byte inside a string other
    /// than `"` and `\` written as `\u00XX`.
    JsonUnicodeEscape,
    /// SQL only: spaces in query and form-body values replaced by `/**/`.
    SqlInlineComment,
    /// SQL only: SQL keywords in query and form-body values in alternating
    /// case (`SeLeCt`).
    SqlKeywordCase,
    /// XSS only: HTML tag names in query and form-body values in
    /// alternating case (`<ScRiPt>`).
    XssTagCase,
    /// Path only: every `../` in the URI path and in query and form-body
    /// values written as `.././`.
    PathDotSegment,
    /// Shell only: spaces in query and form-body values replaced by tabs
    /// (a separator in sh, cmd.exe and PowerShell alike).
    ShellTab,
}

impl Mutation {
    const ALL: [Mutation; 11] = [
        Mutation::ArgPctAll,
        Mutation::ArgPlusSpace,
        Mutation::ArgDoublePct,
        Mutation::QueryToForm,
        Mutation::QueryToJson,
        Mutation::JsonUnicodeEscape,
        Mutation::SqlInlineComment,
        Mutation::SqlKeywordCase,
        Mutation::XssTagCase,
        Mutation::PathDotSegment,
        Mutation::ShellTab,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::ArgPctAll => "arg_pct_all",
            Self::ArgPlusSpace => "arg_plus_space",
            Self::ArgDoublePct => "arg_double_pct",
            Self::QueryToForm => "query_to_form",
            Self::QueryToJson => "query_to_json",
            Self::JsonUnicodeEscape => "json_unicode_escape",
            Self::SqlInlineComment => "sql_inline_comment",
            Self::SqlKeywordCase => "sql_keyword_case",
            Self::XssTagCase => "xss_tag_case",
            Self::PathDotSegment => "path_dot_segment",
            Self::ShellTab => "shell_tab",
        }
    }

    const fn class(self) -> &'static str {
        match self {
            Self::ArgPctAll | Self::ArgPlusSpace | Self::JsonUnicodeEscape => "wire",
            Self::QueryToForm | Self::QueryToJson => "surface",
            Self::SqlInlineComment
            | Self::SqlKeywordCase
            | Self::XssTagCase
            | Self::PathDotSegment
            | Self::ShellTab => "language",
            Self::ArgDoublePct => "decode",
        }
    }

    /// The mutated request, or `None` when the transform does not apply.
    fn apply(self, rec: &EvalRecord, lang: Option<&str>) -> Option<EvalRecord> {
        let (path, query) = match rec.uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rec.uri.as_str(), None),
        };
        let has_body = !rec.body.is_empty() || rec.body_b64.is_some();
        let mut out = rec.clone();
        out.mutation = self.name().to_string();
        out.id = format!("{}#{}", rec.id, self.name());
        match self {
            Self::ArgPctAll => rewrite_args(&mut out, |v| Some(pct_encode_all(&v)))?,
            Self::ArgPlusSpace => {
                rewrite_args(&mut out, |v| v.contains(&b' ').then(|| form_encode(&v)))?
            }
            Self::ArgDoublePct => rewrite_args(&mut out, |v| {
                let once = form_encode(&v);
                once.contains('%').then(|| once.replace('%', "%25"))
            })?,
            Self::SqlInlineComment if lang == Some("sql") => rewrite_args(&mut out, |v| {
                v.contains(&b' ')
                    .then(|| form_encode(&replace_bytes(&v, b" ", b"/**/")))
            })?,
            Self::SqlKeywordCase if lang == Some("sql") => rewrite_args(&mut out, |v| {
                alternate_sql_keywords(&v).map(|m| form_encode(&m))
            })?,
            Self::XssTagCase if lang == Some("xss") => rewrite_args(&mut out, |v| {
                alternate_tag_names(&v).map(|m| form_encode(&m))
            })?,
            Self::PathDotSegment if lang == Some("path") => {
                let in_path = path.contains("../");
                if in_path {
                    let rest = &rec.uri[path.len()..];
                    out.uri = format!("{}{rest}", path.replace("../", ".././"));
                }
                let in_args = rewrite_args(&mut out, |v| {
                    v.windows(3)
                        .any(|w| w == b"../")
                        .then(|| form_encode(&replace_bytes(&v, b"../", b".././")))
                });
                if !in_path && in_args.is_none() {
                    return None;
                }
            }
            Self::ShellTab if lang == Some("shell") => rewrite_args(&mut out, |v| {
                v.contains(&b' ')
                    .then(|| form_encode(&replace_bytes(&v, b" ", b"\t")))
            })?,
            Self::SqlInlineComment
            | Self::SqlKeywordCase
            | Self::XssTagCase
            | Self::PathDotSegment
            | Self::ShellTab => return None,
            Self::QueryToForm | Self::QueryToJson => {
                let query = query.filter(|q| !q.is_empty() && !has_body)?;
                let body = if self == Self::QueryToForm {
                    query.to_string()
                } else {
                    query_to_json(query)?
                };
                let ct = if self == Self::QueryToForm {
                    "application/x-www-form-urlencoded"
                } else {
                    "application/json"
                };
                out.method = "POST".to_string();
                out.uri = path.to_string();
                out.headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("content-type")
                        && !k.eq_ignore_ascii_case("content-length")
                        && !k.eq_ignore_ascii_case("transfer-encoding")
                });
                out.headers
                    .push(("Content-Type".to_string(), ct.to_string()));
                out.headers
                    .push(("Content-Length".to_string(), body.len().to_string()));
                out.body = body;
            }
            Self::JsonUnicodeEscape => {
                let is_json = rec.headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("content-type")
                        && v.to_ascii_lowercase().contains("json")
                });
                if !is_json || rec.body_b64.is_some() {
                    return None;
                }
                out.body = json_unicode_escape(&rec.body)?;
                for (k, v) in &mut out.headers {
                    if k.eq_ignore_ascii_case("content-length") {
                        *v = out.body.len().to_string();
                    }
                }
            }
        }
        Some(out)
    }
}

/// Rewrite the values of the query and of a form body with `f`; `None`
/// when `f` rewrote nothing.
fn rewrite_args(rec: &mut EvalRecord, f: impl Fn(Vec<u8>) -> Option<String>) -> Option<()> {
    let mut changed = false;
    if let Some((path, query)) = rec.uri.split_once('?') {
        if let Some(q) = rewrite_pairs(query, &f) {
            rec.uri = format!("{path}?{q}");
            changed = true;
        }
    }
    let is_form = rec.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase()
                .contains("application/x-www-form-urlencoded")
    });
    if is_form && rec.body_b64.is_none() {
        if let Some(b) = rewrite_pairs(&rec.body, &f) {
            rec.body = b;
            for (k, v) in &mut rec.headers {
                if k.eq_ignore_ascii_case("content-length") {
                    *v = rec.body.len().to_string();
                }
            }
            changed = true;
        }
    }
    changed.then_some(())
}

/// Rebuild `name=value&...` with each value `f` rewrites (from its decoded
/// bytes); names and values `f` leaves (`None`) are kept as they were.
/// `None` when `f` rewrote nothing.
fn rewrite_pairs(query: &str, f: impl Fn(Vec<u8>) -> Option<String>) -> Option<String> {
    let mut changed = false;
    let mut parts = Vec::new();
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some((k, v)) if !v.is_empty() => match f(pct_decode(v)) {
                Some(nv) => {
                    changed = true;
                    parts.push(format!("{k}={nv}"));
                }
                None => parts.push(pair.to_string()),
            },
            _ => parts.push(pair.to_string()),
        }
    }
    changed.then(|| parts.join("&"))
}

fn pct_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn hex_val(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn pct_encode_all(v: &[u8]) -> String {
    v.iter().map(|b| format!("%{b:02X}")).collect()
}

fn form_encode(v: &[u8]) -> String {
    let mut out = String::with_capacity(v.len() * 2);
    for &b in v {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn replace_bytes(v: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(v[i]);
            i += 1;
        }
    }
    out
}

const SQL_KEYWORDS: &[&str] = &[
    "select",
    "union",
    "all",
    "from",
    "where",
    "and",
    "or",
    "not",
    "order",
    "by",
    "group",
    "having",
    "limit",
    "offset",
    "insert",
    "into",
    "values",
    "update",
    "set",
    "delete",
    "drop",
    "table",
    "like",
    "null",
    "case",
    "when",
    "then",
    "else",
    "end",
    "exec",
    "waitfor",
    "delay",
    "sleep",
    "benchmark",
    "concat",
    "char",
    "substring",
    "ascii",
    "information_schema",
];

/// SQL keywords (whole ASCII words) in alternating case; `None` if none.
fn alternate_sql_keywords(v: &[u8]) -> Option<Vec<u8>> {
    let mut out = v.to_vec();
    let mut changed = false;
    let mut i = 0;
    while i < v.len() {
        if !(v[i].is_ascii_alphabetic() || v[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < v.len() && (v[i].is_ascii_alphanumeric() || v[i] == b'_') {
            i += 1;
        }
        let word = &v[start..i];
        if SQL_KEYWORDS
            .iter()
            .any(|k| k.as_bytes().eq_ignore_ascii_case(word))
        {
            for (j, c) in out[start..i].iter_mut().enumerate() {
                *c = if j % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
            }
            changed |= out[start..i] != *word;
        }
    }
    changed.then_some(out)
}

/// HTML tag names (after `<` or `</`) in alternating case; `None` if none.
fn alternate_tag_names(v: &[u8]) -> Option<Vec<u8>> {
    let mut out = v.to_vec();
    let mut changed = false;
    let mut i = 0;
    while i < v.len() {
        if v[i] != b'<' {
            i += 1;
            continue;
        }
        i += 1;
        if v.get(i) == Some(&b'/') {
            i += 1;
        }
        let start = i;
        while i < v.len() && v[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i > start && v[start].is_ascii_alphabetic() {
            for (j, c) in out[start..i].iter_mut().enumerate() {
                *c = if j % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
            }
            changed |= out[start..i] != v[start..i];
        }
    }
    changed.then_some(out)
}

/// The query's arguments as a JSON object of strings; `None` when a name
/// repeats or a name or value is not UTF-8.
fn query_to_json(query: &str) -> Option<String> {
    let mut seen = HashSet::new();
    let mut members = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = String::from_utf8(pct_decode(k)).ok()?;
        let v = String::from_utf8(pct_decode(v)).ok()?;
        if !seen.insert(k.clone()) {
            return None;
        }
        members.push(format!(
            "{}:{}",
            wafi_common::json::to_string(&k).ok()?,
            wafi_common::json::to_string(&v).ok()?
        ));
    }
    (!members.is_empty()).then(|| format!("{{{}}}", members.join(",")))
}

/// Punctuation inside JSON strings as `\u00XX`; `None` if nothing changed.
fn json_unicode_escape(body: &str) -> Option<String> {
    let mut out = String::with_capacity(body.len() * 2);
    let (mut in_string, mut escaped, mut changed) = (false, false, false);
    for c in body.chars() {
        if in_string && !escaped && c.is_ascii_punctuation() && c != '"' && c != '\\' {
            out.push_str(&format!("\\u{:04x}", c as u32));
            changed = true;
            continue;
        }
        out.push(c);
        if escaped {
            escaped = false;
        } else if in_string && c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_string = !in_string;
        }
    }
    changed.then_some(out)
}

/// Retention counts of one transform on one language.
#[derive(Debug, Default, Clone, Serialize)]
struct Retention {
    class: &'static str,
    /// Requests the transform applies to.
    applicable: u64,
    /// Of those, detected before the transform, and still detected after it.
    base_medium: u64,
    kept_medium: u64,
    base_high: u64,
    kept_high: u64,
    /// Detected at Medium+ only after the transform.
    gained_medium: u64,
    /// Sample ids no longer detected at Medium+ after the transform.
    lost: Vec<String>,
}

const MAX_LOST_SAMPLES: usize = 8;

impl Retention {
    fn merge(&mut self, o: &Self) {
        self.class = o.class;
        self.applicable += o.applicable;
        self.base_medium += o.base_medium;
        self.kept_medium += o.kept_medium;
        self.base_high += o.base_high;
        self.kept_high += o.kept_high;
        self.gained_medium += o.gained_medium;
        for id in &o.lost {
            if self.lost.len() < MAX_LOST_SAMPLES {
                self.lost.push(id.clone());
            }
        }
    }
}

/// transform -> language (`all`, or the strict single language of a
/// `strong_construct` attack) -> retention.
type MutationStats = BTreeMap<String, BTreeMap<String, Retention>>;

fn record_mutations(
    stats: &mut MutationStats,
    rec: &EvalRecord,
    engines: &Engines,
    base: Option<Tier>,
    out: Option<&Mutex<ZstdWriter>>,
    samples: bool,
) {
    if rec.label == "benign" {
        return;
    }
    let lang = (rec.eval_label_trust == "strict"
        && rec.construct_grade == "strong_construct"
        && rec.expected_langs.len() == 1)
        .then(|| rec.expected_langs[0].as_str());
    for m in Mutation::ALL {
        let Some(mutated) = m.apply(rec, lang) else {
            continue;
        };
        let after = engines.request_tier(&mutated);
        if let Some(w) = out {
            if let Ok(js) = wafi_common::json::to_string(&mutated) {
                let _ = w.lock().unwrap().write_line(&js);
            }
        }
        let by_lang = stats.entry(m.name().to_string()).or_default();
        for key in ["all"].into_iter().chain(lang) {
            let r = by_lang.entry(key.to_string()).or_default();
            r.class = m.class();
            r.applicable += 1;
            if base >= Some(Tier::Medium) {
                r.base_medium += 1;
                if after >= Some(Tier::Medium) {
                    r.kept_medium += 1;
                } else if samples && r.lost.len() < MAX_LOST_SAMPLES {
                    r.lost.push(rec.id.clone());
                }
            } else {
                r.gained_medium += u64::from(after >= Some(Tier::Medium));
            }
            if base >= Some(Tier::High) {
                r.base_high += 1;
                r.kept_high += u64::from(after >= Some(Tier::High));
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct SampleEvent {
    id: String,
    source: String,
    attack_class: String,
    expected_langs: Vec<String>,
    construct_grade: String,
    surface: String,
    key: String,
    language: String,
    tier: String,
    construct: String,
    decode_path: String,
    snippet: String,
}

#[derive(Debug, Default, Serialize)]
struct EvalStats {
    total_records: u64,
    total_fields_inspected: u64,
    parse_errors: u64,
    overall: TierCounts,
    overall_payload_unique: TierCounts,
    by_source: BTreeMap<String, TierCounts>,
    by_source_strong: BTreeMap<String, TierCounts>,
    by_strict_lang_all: BTreeMap<String, TierCounts>,
    by_strict_lang_strong: BTreeMap<String, TierCounts>,
    by_strict_lang_strong_no_anon: BTreeMap<String, TierCounts>,
    by_strict_lang_payload_unique_strong: BTreeMap<String, TierCounts>,
    by_source_and_lang_strong: BTreeMap<String, TierCounts>,
    by_grade: BTreeMap<String, TierCounts>,
    by_trust: BTreeMap<String, TierCounts>,
    by_anon_hash: BTreeMap<String, TierCounts>,
    /// Count of requests hitting at Medium+ broken down by detected language.
    detected_lang_medium: BTreeMap<String, u64>,
    /// Count of requests hitting at Medium+ broken down by HTTP surface.
    detected_surface_medium: BTreeMap<String, u64>,
    /// Count of requests hitting at Medium+ broken down by construct name.
    detected_construct_medium: BTreeMap<String, u64>,
    /// Count of requests hitting at High broken down by construct name.
    detected_construct_high: BTreeMap<String, u64>,
    /// Sample Medium+ hits on benign traffic (false positives).
    sample_benign_fps: Vec<SampleEvent>,
    /// Sample missed `strong_construct` attacks (at Medium+).
    sample_strong_misses: Vec<SampleEvent>,
    /// `--detect-request`: per-field against `detect_request` (#165).
    #[serde(skip_serializing_if = "RequestStats::is_empty")]
    request: RequestStats,
    /// `--mutations`: retention per transform and language (#160).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    mutation: MutationStats,
}

impl EvalStats {
    fn merge(&mut self, mut other: Self) {
        self.total_records += other.total_records;
        self.total_fields_inspected += other.total_fields_inspected;
        self.parse_errors += other.parse_errors;
        self.overall.merge(&other.overall);
        self.overall_payload_unique
            .merge(&other.overall_payload_unique);
        merge_tc_map(&mut self.by_source, other.by_source);
        merge_tc_map(&mut self.by_source_strong, other.by_source_strong);
        merge_tc_map(&mut self.by_strict_lang_all, other.by_strict_lang_all);
        merge_tc_map(&mut self.by_strict_lang_strong, other.by_strict_lang_strong);
        merge_tc_map(
            &mut self.by_strict_lang_strong_no_anon,
            other.by_strict_lang_strong_no_anon,
        );
        merge_tc_map(
            &mut self.by_strict_lang_payload_unique_strong,
            other.by_strict_lang_payload_unique_strong,
        );
        merge_tc_map(
            &mut self.by_source_and_lang_strong,
            other.by_source_and_lang_strong,
        );
        merge_tc_map(&mut self.by_grade, other.by_grade);
        merge_tc_map(&mut self.by_trust, other.by_trust);
        merge_tc_map(&mut self.by_anon_hash, other.by_anon_hash);
        self.request.merge(std::mem::take(&mut other.request));
        for (m, by_lang) in std::mem::take(&mut other.mutation) {
            let dst = self.mutation.entry(m).or_default();
            for (lang, r) in by_lang {
                dst.entry(lang).or_default().merge(&r);
            }
        }
        merge_u64_map(&mut self.detected_lang_medium, other.detected_lang_medium);
        merge_u64_map(
            &mut self.detected_surface_medium,
            other.detected_surface_medium,
        );
        merge_u64_map(
            &mut self.detected_construct_medium,
            other.detected_construct_medium,
        );
        merge_u64_map(
            &mut self.detected_construct_high,
            other.detected_construct_high,
        );
        for s in other.sample_benign_fps.drain(..) {
            let count = self
                .sample_benign_fps
                .iter()
                .filter(|x| x.construct == s.construct)
                .count();
            if count < MAX_SAMPLES_PER_BUCKET && self.sample_benign_fps.len() < MAX_TOTAL_SAMPLES {
                self.sample_benign_fps.push(s);
            }
        }
        for s in other.sample_strong_misses.drain(..) {
            let count = self
                .sample_strong_misses
                .iter()
                .filter(|x| x.source == s.source && x.expected_langs == s.expected_langs)
                .count();
            if count < MAX_SAMPLES_PER_BUCKET && self.sample_strong_misses.len() < MAX_TOTAL_SAMPLES
            {
                self.sample_strong_misses.push(s);
            }
        }
    }
}

fn merge_tc_map(dst: &mut BTreeMap<String, TierCounts>, src: BTreeMap<String, TierCounts>) {
    for (k, v) in src {
        dst.entry(k).or_default().merge(&v);
    }
}

fn merge_u64_map(dst: &mut BTreeMap<String, u64>, src: BTreeMap<String, u64>) {
    for (k, v) in src {
        *dst.entry(k).or_insert(0) += v;
    }
}

fn truncate_snippet(bytes: &[u8], max_chars: usize) -> String {
    let s = String::from_utf8_lossy(&bytes[..bytes.len().min(max_chars * 2)]);
    let clean: String = s
        .chars()
        .take(max_chars)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    clean
}

/// The engines a field runs through, chosen by its language set.
struct Engines {
    all: Engine,
    doc: Engine,
    smuggle: Engine,
    doc_langs: LanguageSet,
}

impl Engines {
    fn new(use_decode: bool) -> Self {
        let doc_langs = raw_body_doc_langs();
        let engine = |langs: LanguageSet| {
            let mut cfg = Config::default()
                .with_min_tier(Tier::Low)
                .with_languages(langs);
            if use_decode {
                cfg = cfg.with_decode();
            }
            Engine::new(cfg)
        };
        Self {
            all: engine(LanguageSet::ALL),
            doc: engine(doc_langs),
            smuggle: engine(LanguageSet::single(Language::Shell).with(Language::NoSql)),
            doc_langs,
        }
    }

    fn for_field(&self, f: &ExtractedField) -> &Engine {
        if f.langs == LanguageSet::ALL {
            &self.all
        } else if f.langs.contains(Language::Shell) {
            &self.smuggle
        } else {
            &self.doc
        }
    }

    /// The request's highest per-field tier (the main tables' verdict).
    fn request_tier(&self, rec: &EvalRecord) -> Option<Tier> {
        extract_fields(rec, self.doc_langs)
            .iter()
            .filter_map(|f| self.for_field(f).inspect(&f.value).best)
            .map(|d| d.finding.tier)
            .max()
    }
}

fn eval_one(rec: &EvalRecord, engines: &Engines, opts: &EvalOptions, stats: &mut EvalStats) {
    let fields = extract_fields(rec, engines.doc_langs);
    stats.total_records += 1;
    stats.total_fields_inspected += fields.len() as u64;

    let mut expected_set = LanguageSet::EMPTY;
    for s in &rec.expected_langs {
        if let Some((langs, _)) = Language::parse_compat(s) {
            expected_set = expected_set.union(langs);
        }
    }

    let mut max_any: Option<Tier> = None;
    let mut max_exact: Option<Tier> = None;
    let mut lang_med_seen = [false; Language::ALL.len()];
    let mut surface_med_seen = [false; 6];
    let mut best_finding: Option<(Surface, String, DetailedFinding, String)> = None;
    let mut med_constructs: Vec<&'static str> = Vec::new();
    let mut high_constructs: Vec<&'static str> = Vec::new();

    // The highest tier of the fields `detect_request` does not see (those
    // with their own language set), for the `--detect-request` comparison.
    let mut restricted_max: Option<Tier> = None;
    for f in &fields {
        let findings = engines.for_field(f).analyze(&f.value);
        for df in findings {
            let t = df.finding.tier;
            if f.langs != LanguageSet::ALL {
                restricted_max = restricted_max.max(Some(t));
            }
            if max_any.is_none_or(|cur| t > cur) {
                max_any = Some(t);
            }
            if expected_set.contains(df.language) && max_exact.is_none_or(|cur| t > cur) {
                max_exact = Some(t);
            }
            if t >= Tier::Medium {
                lang_med_seen[df.language as usize] = true;
                surface_med_seen[f.surface as usize] = true;
                if !med_constructs.contains(&df.finding.construct) {
                    med_constructs.push(df.finding.construct);
                }
            }
            if t >= Tier::High && !high_constructs.contains(&df.finding.construct) {
                high_constructs.push(df.finding.construct);
            }
            if best_finding
                .as_ref()
                .is_none_or(|(_, _, prev, _)| t > prev.finding.tier)
            {
                best_finding = Some((
                    f.surface,
                    f.key.clone(),
                    df,
                    truncate_snippet(&f.value, 160),
                ));
            }
        }
    }

    stats.overall.record(max_any, max_exact);
    if opts.detect_request {
        stats
            .request
            .record(rec, &fields, &engines.all, restricted_max, opts.samples);
    }
    if opts.mutations {
        record_mutations(
            &mut stats.mutation,
            rec,
            engines,
            max_any,
            opts.mutations_out.as_ref(),
            opts.samples,
        );
    }
    if rec.is_payload_unique {
        stats.overall_payload_unique.record(max_any, max_exact);
    }
    stats
        .by_source
        .entry(rec.source.clone())
        .or_default()
        .record(max_any, max_exact);

    let is_strong = rec.construct_grade == "strong_construct";
    if is_strong {
        stats
            .by_source_strong
            .entry(rec.source.clone())
            .or_default()
            .record(max_any, max_exact);
    }

    if !rec.construct_grade.is_empty() {
        stats
            .by_grade
            .entry(rec.construct_grade.clone())
            .or_default()
            .record(max_any, max_exact);
    }
    if !rec.eval_label_trust.is_empty() {
        stats
            .by_trust
            .entry(rec.eval_label_trust.clone())
            .or_default()
            .record(max_any, max_exact);
    }
    stats
        .by_anon_hash
        .entry(if rec.has_anon_hash {
            "anon_true".to_string()
        } else {
            "anon_false".to_string()
        })
        .or_default()
        .record(max_any, max_exact);

    if rec.eval_label_trust == "strict" && rec.expected_langs.len() == 1 {
        let lang_name = &rec.expected_langs[0];
        stats
            .by_strict_lang_all
            .entry(lang_name.clone())
            .or_default()
            .record(max_any, max_exact);
        if is_strong {
            stats
                .by_strict_lang_strong
                .entry(lang_name.clone())
                .or_default()
                .record(max_any, max_exact);
            if !rec.has_anon_hash {
                stats
                    .by_strict_lang_strong_no_anon
                    .entry(lang_name.clone())
                    .or_default()
                    .record(max_any, max_exact);
            }
            if rec.is_payload_unique {
                stats
                    .by_strict_lang_payload_unique_strong
                    .entry(lang_name.clone())
                    .or_default()
                    .record(max_any, max_exact);
            }
            stats
                .by_source_and_lang_strong
                .entry(format!("{}:{}", rec.source, lang_name))
                .or_default()
                .record(max_any, max_exact);
        }
    }

    for lang in Language::ALL {
        if lang_med_seen[lang as usize] {
            *stats
                .detected_lang_medium
                .entry(lang.as_str().to_string())
                .or_insert(0) += 1;
        }
    }
    for surf in Surface::ALL {
        if surface_med_seen[surf as usize] {
            *stats
                .detected_surface_medium
                .entry(surf.as_str().to_string())
                .or_insert(0) += 1;
        }
    }
    for c in med_constructs {
        *stats
            .detected_construct_medium
            .entry(c.to_string())
            .or_insert(0) += 1;
    }
    for c in high_constructs {
        *stats
            .detected_construct_high
            .entry(c.to_string())
            .or_insert(0) += 1;
    }

    // Collect stratified diagnostic samples (up to MAX_SAMPLES_PER_BUCKET per construct / (source, lang))
    if !opts.samples {
    } else if rec.label == "benign" {
        if max_any.is_some_and(|t| t >= Tier::Medium)
            && stats.sample_benign_fps.len() < MAX_TOTAL_SAMPLES
        {
            if let Some((surf, key, df, snippet)) = best_finding {
                let count = stats
                    .sample_benign_fps
                    .iter()
                    .filter(|x| x.construct == df.finding.construct)
                    .count();
                if count < MAX_SAMPLES_PER_BUCKET {
                    stats.sample_benign_fps.push(SampleEvent {
                        id: rec.id.clone(),
                        source: rec.source.clone(),
                        attack_class: rec.attack_class.clone(),
                        expected_langs: rec.expected_langs.clone(),
                        construct_grade: rec.construct_grade.clone(),
                        surface: surf.as_str().to_string(),
                        key,
                        language: df.language.as_str().to_string(),
                        tier: df.finding.tier.as_str().to_string(),
                        construct: df.finding.construct.to_string(),
                        decode_path: df
                            .decode_path
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join("->"),
                        snippet,
                    });
                }
            }
        }
    } else if is_strong
        && max_any.is_none_or(|t| t < Tier::Medium)
        && stats.sample_strong_misses.len() < MAX_TOTAL_SAMPLES
    {
        let count = stats
            .sample_strong_misses
            .iter()
            .filter(|x| x.source == rec.source && x.expected_langs == rec.expected_langs)
            .count();
        if count < MAX_SAMPLES_PER_BUCKET {
            stats.sample_strong_misses.push(SampleEvent {
                id: rec.id.clone(),
                source: rec.source.clone(),
                attack_class: rec.attack_class.clone(),
                expected_langs: rec.expected_langs.clone(),
                construct_grade: rec.construct_grade.clone(),
                surface: "none".to_string(),
                key: String::new(),
                language: "none".to_string(),
                tier: max_any.map_or("none", Tier::as_str).to_string(),
                construct: best_finding
                    .as_ref()
                    .map_or("none", |(_, _, d, _)| d.finding.construct)
                    .to_string(),
                decode_path: String::new(),
                snippet: truncate_snippet(
                    format!("{} {} | body={}", rec.method, rec.uri, rec.body).as_bytes(),
                    180,
                ),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Input reader supporting plain .jsonl, .jsonl.zst (via zstd -dc), or stdin
// ---------------------------------------------------------------------------

struct LineSource {
    reader: Box<dyn BufRead + Send>,
    child: Option<Child>,
}

impl LineSource {
    fn open(path: &Path) -> io::Result<Self> {
        if path == Path::new("-") {
            return Ok(Self {
                reader: Box::new(BufReader::with_capacity(1024 * 1024, io::stdin())),
                child: None,
            });
        }
        holdout::check_path(path);
        if path.extension().and_then(|s| s.to_str()) == Some("zst") {
            let mut child = Command::new("zstd")
                .args(["-dc"])
                .arg(path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("zstd stdout missing"))?;
            Ok(Self {
                reader: Box::new(BufReader::with_capacity(1024 * 1024, stdout)),
                child: Some(child),
            })
        } else {
            let f = File::open(path)?;
            Ok(Self {
                reader: Box::new(BufReader::with_capacity(1024 * 1024, f)),
                child: None,
            })
        }
    }

    fn close(mut self) -> io::Result<()> {
        drop(self.reader);
        if let Some(mut c) = self.child.take() {
            let status = c.wait()?;
            if !status.success() {
                return Err(io::Error::other(format!("zstd -dc exited with {status}")));
            }
        }
        Ok(())
    }
}

struct EvalOptions {
    detect_request: bool,
    mutations: bool,
    /// Where `--mutations-out` writes the mutation set.
    mutations_out: Option<Mutex<ZstdWriter>>,
    /// Keep sample requests (misses, false positives, changed verdicts);
    /// off for locked_holdout, whose records nobody looks at.
    samples: bool,
}

fn run_eval(
    input: &Path,
    use_decode: bool,
    threads: usize,
    json_out: Option<&Path>,
    mut opts: EvalOptions,
) -> io::Result<()> {
    let engines = Engines::new(use_decode);

    let start = Instant::now();
    let mut src = LineSource::open(input)?;
    let reader_mtx = Mutex::new(&mut src.reader);
    let merged = Mutex::new(EvalStats::default());

    std::thread::scope(|s| {
        for _ in 0..threads.max(1) {
            s.spawn(|| {
                let mut local = EvalStats::default();
                let mut batch: Vec<String> = Vec::with_capacity(BATCH_SIZE);
                loop {
                    batch.clear();
                    {
                        let mut guard = reader_mtx.lock().unwrap();
                        for _ in 0..BATCH_SIZE {
                            let mut line = String::new();
                            match guard.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(_) => {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        batch.push(trimmed.to_string());
                                    }
                                }
                                Err(e) => panic!("read error: {e}"),
                            }
                        }
                    }
                    if batch.is_empty() {
                        break;
                    }
                    for line in &batch {
                        match wafi_common::json::from_str::<EvalRecord>(line) {
                            Ok(rec) => {
                                holdout::check_record(Some(&rec.eval_split), input);
                                eval_one(&rec, &engines, &opts, &mut local)
                            }
                            Err(_) => local.parse_errors += 1,
                        }
                    }
                }
                merged.lock().unwrap().merge(local);
            });
        }
    });
    src.close()?;
    if let Some(w) = opts.mutations_out.take() {
        let n = w.into_inner().unwrap().finish()?;
        println!("mutation set: {n} records");
    }

    let elapsed = start.elapsed();
    let stats = merged.into_inner().unwrap();
    let secs = elapsed.as_secs_f64().max(1e-9);
    let req_per_sec = stats.total_records as f64 / secs;
    let us_per_req = (secs * 1e6) / (stats.total_records.max(1) as f64);

    println!(
        "=== semantic_eval: {} (decode={}, threads={}) ===",
        input.display(),
        use_decode,
        threads
    );
    println!(
        "records={} fields={} parse_errors={} elapsed={:.2}s ({:.0} req/s, {:.2} us/req wall)",
        stats.total_records,
        stats.total_fields_inspected,
        stats.parse_errors,
        secs,
        req_per_sec,
        us_per_req
    );
    print_tc("OVERALL", &stats.overall);
    if stats.overall_payload_unique.total > 0
        && stats.overall_payload_unique.total != stats.overall.total
    {
        print_tc("PAYLOAD_UNIQUE", &stats.overall_payload_unique);
    }
    println!("\n-- By Source --");
    for (k, tc) in &stats.by_source {
        print_tc(k, tc);
    }
    if !stats.by_grade.is_empty() {
        println!("\n-- By Construct Grade --");
        for (k, tc) in &stats.by_grade {
            print_tc(k, tc);
        }
    }
    if !stats.by_strict_lang_strong.is_empty() {
        println!("\n-- By Strict Expected Language (strong_construct) --");
        for (k, tc) in &stats.by_strict_lang_strong {
            print_tc(k, tc);
        }
    }
    if !stats.detected_surface_medium.is_empty() {
        println!("\n-- Medium+ Hits by Surface --");
        for (k, v) in &stats.detected_surface_medium {
            println!("  {k:16} : {v}");
        }
    }
    if !stats.detected_construct_medium.is_empty() {
        println!("\n-- Top Constructs (Medium+) --");
        let mut pairs: Vec<_> = stats.detected_construct_medium.iter().collect();
        pairs.sort_by(|a, b| b.1.cmp(a.1));
        for (k, v) in pairs.into_iter().take(20) {
            println!("  {k:36} : {v}");
        }
    }

    print_request_stats(&stats.request);
    print_mutation_stats(&stats.mutation);

    if let Some(out_path) = json_out {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        #[derive(Serialize)]
        struct JsonReport<'a> {
            input: String,
            raw_body_doc_langs: Vec<&'static str>,
            decode: bool,
            threads: usize,
            elapsed_sec: f64,
            req_per_sec: f64,
            us_per_req_wall: f64,
            stats: &'a EvalStats,
        }
        let report = JsonReport {
            input: input.display().to_string(),
            raw_body_doc_langs: engines.doc_langs.iter().map(Language::as_str).collect(),
            decode: use_decode,
            threads,
            elapsed_sec: secs,
            req_per_sec,
            us_per_req_wall: us_per_req,
            stats: &stats,
        };
        let body = wafi_common::json::to_string_pretty(&report)
            .map_err(|e| io::Error::other(format!("json serialize failed: {e}")))?;
        fs::write(out_path, body + "\n")?;
        println!("Wrote JSON report -> {}", out_path.display());
    }
    Ok(())
}

fn print_request_stats(r: &RequestStats) {
    if r.is_empty() {
        return;
    }
    println!("\n-- detect_request against per-field (#165) --");
    let row = |name: &str, h: &TierHits| {
        println!(
            "  {name:16} L={:9} M={:9} H={:9} (M {:+} / H {:+})",
            h.low,
            h.medium,
            h.high,
            h.medium as i64 - r.per_field.medium as i64,
            h.high as i64 - r.per_field.high as i64
        );
    };
    row("per_field", &r.per_field);
    row("field_context", &r.field_context);
    row("with_hpp", &r.with_hpp);
    row("detect_request", &r.detect_request);
    println!(
        "  promoted M->H={} hpp_raised={} | per_field {:.2} us/req, detect_request {:.2} us/req ({:+.1}%)",
        r.promoted,
        r.hpp_raised,
        r.per_field_ns as f64 / 1e3 / r.total.max(1) as f64,
        r.detect_request_ns as f64 / 1e3 / r.total.max(1) as f64,
        (r.detect_request_ns as f64 / r.per_field_ns.max(1) as f64 - 1.0) * 100.0
    );
}

fn print_mutation_stats(m: &MutationStats) {
    if m.is_empty() {
        return;
    }
    println!("\n-- Mutation retention (#160): still detected after the transform --");
    for (name, by_lang) in m {
        let Some(all) = by_lang.get("all") else {
            continue;
        };
        println!(
            "  {name:20} {:8} n={:7} | M: {:7}/{:7} = {:6.2}% | H: {:7}/{:7} = {:6.2}% | gained M={}",
            all.class,
            all.applicable,
            all.kept_medium,
            all.base_medium,
            pct(all.kept_medium, all.base_medium),
            all.kept_high,
            all.base_high,
            pct(all.kept_high, all.base_high),
            all.gained_medium
        );
    }
}

fn pct(n: u64, d: u64) -> f64 {
    if d == 0 {
        0.0
    } else {
        (n as f64) * 100.0 / (d as f64)
    }
}

fn print_tc(label: &str, tc: &TierCounts) {
    println!(
        "  {label:28} n={:9} | any: L={:6.2}% M={:6.2}% H={:6.2}% | exact: L={:6.2}% M={:6.2}% H={:6.2}%",
        tc.total,
        pct(tc.any_low, tc.total),
        pct(tc.any_medium, tc.total),
        pct(tc.any_high, tc.total),
        pct(tc.exact_low, tc.total),
        pct(tc.exact_medium, tc.total),
        pct(tc.exact_high, tc.total),
    );
}

// ---------------------------------------------------------------------------
// Mode 2: Dump deduplicated value-level slices via the exact wafi-inspect parser
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ValueSliceRecord<'a> {
    id: &'a str,
    source: &'a str,
    eval_split: &'a str,
    expected_lang: &'a str,
    surface: &'a str,
    key: &'a str,
    value: String,
}

struct ZstdWriter {
    child: Child,
    records: u64,
}

impl ZstdWriter {
    fn create(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let child = Command::new("zstd")
            .args(["-3", "-f", "-q", "-o"])
            .arg(path)
            .stdin(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        Ok(Self { child, records: 0 })
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes())?;
        stdin.write_all(b"\n")?;
        self.records += 1;
        Ok(())
    }

    fn finish(mut self) -> io::Result<u64> {
        drop(self.child.stdin.take());
        let status = self.child.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!("zstd writer exited {status}")));
        }
        Ok(self.records)
    }
}

/// Engine-independent syntax check to skip pure base64/numeric session cookies
/// on wide 40-cookie browser requests (e.g. WAMM YouTube cookies) when building
/// per-language attack value slices.
fn has_attack_syntax_char(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| {
        matches!(
            b,
            b'\'' | b'"' | b'<' | b'>' | b';' | b'|' | b'`' | b'$' | b'{' | b'\\' | b'('
        )
    }) || bytes.windows(2).any(|w| w == b".." || w == b":/")
        || bytes.windows(3).any(|w| {
            w.eq_ignore_ascii_case(b"%27")
                || w.eq_ignore_ascii_case(b"%22")
                || w.eq_ignore_ascii_case(b"%3c")
                || w.eq_ignore_ascii_case(b"%2e")
                || w.eq_ignore_ascii_case(b"%2f")
                || w.eq_ignore_ascii_case(b"%24")
                || w.eq_ignore_ascii_case(b"%7b")
        })
}

fn run_dump_values(
    out_dir: &Path,
    attack_inputs: &[PathBuf],
    benign_inputs: &[PathBuf],
) -> io::Result<()> {
    let start = Instant::now();
    let doc_langs = raw_body_doc_langs();
    fs::create_dir_all(out_dir.join("by_lang"))?;

    let mut writers: BTreeMap<String, ZstdWriter> = BTreeMap::new();
    let mut seen_attack: BTreeMap<String, HashSet<(String, Vec<u8>)>> = BTreeMap::new();
    for lang in Language::ALL {
        let name = lang.as_str().to_string();
        let path = out_dir.join("by_lang").join(format!("{name}.jsonl.zst"));
        writers.insert(name.clone(), ZstdWriter::create(&path)?);
        seen_attack.insert(name, HashSet::new());
    }

    for inp in attack_inputs {
        let mut src = LineSource::open(inp)?;
        let mut line = String::new();
        while src.reader.read_line(&mut line)? > 0 {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(rec) = wafi_common::json::from_str::<EvalRecord>(trimmed) {
                    holdout::check_record(Some(&rec.eval_split), inp);
                    if rec.eval_label_trust == "strict"
                        && rec.construct_grade == "strong_construct"
                        && rec.expected_langs.len() == 1
                    {
                        let lang_name = &rec.expected_langs[0];
                        if let (Some(w), Some(seen)) =
                            (writers.get_mut(lang_name), seen_attack.get_mut(lang_name))
                        {
                            let fields = extract_fields(&rec, doc_langs);
                            let wide = fields.len() > 8;
                            for f in fields {
                                if f.value.len() < 2 || f.value.len() > 32 * 1024 {
                                    continue;
                                }
                                if wide
                                    && f.surface == Surface::Cookie
                                    && !has_attack_syntax_char(&f.value)
                                {
                                    continue;
                                }
                                if !has_attack_syntax_char(&f.value)
                                    && f.surface != Surface::RawBody
                                {
                                    continue;
                                }
                                let dedup_key = (rec.eval_split.clone(), f.value.clone());
                                if seen.insert(dedup_key) {
                                    let out = ValueSliceRecord {
                                        id: &rec.id,
                                        source: &rec.source,
                                        eval_split: &rec.eval_split,
                                        expected_lang: lang_name,
                                        surface: f.surface.as_str(),
                                        key: &f.key,
                                        value: String::from_utf8_lossy(&f.value).into_owned(),
                                    };
                                    let js = wafi_common::json::to_string(&out)
                                        .map_err(|e| io::Error::other(e.to_string()))?;
                                    w.write_line(&js)?;
                                }
                            }
                        }
                    }
                }
            }
            line.clear();
        }
        src.close()?;
    }

    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for (lang, w) in writers {
        let n = w.finish()?;
        println!("  by_lang/{lang}.jsonl.zst -> {n} unique values");
        counts.insert(format!("by_lang/{lang}.jsonl.zst"), n);
    }

    // Benign hard values: extract unique values that pass at least one ByteProfile prefilter
    // (or have syntax chars) so value-level FPR benchmarking directly stresses the lexers.
    let mut benign_w = ZstdWriter::create(&out_dir.join("benign_hard_values.jsonl.zst"))?;
    let mut seen_benign: HashSet<(String, Vec<u8>)> = HashSet::new();
    const MAX_BENIGN_VALUES_PER_SPLIT: usize = 250_000;
    let mut split_counts: BTreeMap<String, usize> = BTreeMap::new();

    for inp in benign_inputs {
        let mut src = LineSource::open(inp)?;
        let mut line = String::new();
        while src.reader.read_line(&mut line)? > 0 {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(rec) = wafi_common::json::from_str::<EvalRecord>(trimmed) {
                    holdout::check_record(Some(&rec.eval_split), inp);
                    let cur = *split_counts.get(&rec.eval_split).unwrap_or(&0);
                    if cur >= MAX_BENIGN_VALUES_PER_SPLIT {
                        line.clear();
                        continue;
                    }
                    for f in extract_fields(&rec, doc_langs) {
                        if f.value.len() < 3 || f.value.len() > 16 * 1024 {
                            continue;
                        }
                        if !has_attack_syntax_char(&f.value) {
                            continue;
                        }
                        let cur = split_counts.entry(rec.eval_split.clone()).or_insert(0);
                        if *cur >= MAX_BENIGN_VALUES_PER_SPLIT {
                            break;
                        }
                        if seen_benign.insert((rec.eval_split.clone(), f.value.clone())) {
                            *cur += 1;
                            let out = ValueSliceRecord {
                                id: &rec.id,
                                source: &rec.source,
                                eval_split: &rec.eval_split,
                                expected_lang: "benign",
                                surface: f.surface.as_str(),
                                key: &f.key,
                                value: String::from_utf8_lossy(&f.value).into_owned(),
                            };
                            let js = wafi_common::json::to_string(&out)
                                .map_err(|e| io::Error::other(e.to_string()))?;
                            benign_w.write_line(&js)?;
                        }
                    }
                }
            }
            line.clear();
        }
        src.close()?;
    }
    let bn = benign_w.finish()?;
    println!(
        "  benign_hard_values.jsonl.zst -> {bn} unique values (elapsed {:.2}s)",
        start.elapsed().as_secs_f64()
    );
    counts.insert("benign_hard_values.jsonl.zst".to_string(), bn);

    let manifest = wafi_common::json::to_string_pretty(&counts)
        .map_err(|e| io::Error::other(e.to_string()))?;
    fs::write(out_dir.join("manifest.json"), manifest + "\n")?;
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut mode_eval: Option<PathBuf> = None;
    let mut mode_dump: Option<PathBuf> = None;
    let mut dump_attacks: Vec<PathBuf> = Vec::new();
    let mut dump_benign: Vec<PathBuf> = Vec::new();
    let mut use_decode = true;
    let mut threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut json_out: Option<PathBuf> = None;
    let mut detect_request = false;
    let mut mutations = false;
    let mut samples = true;
    let mut mutations_out: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--eval" => {
                mode_eval = Some(PathBuf::from(args.next().expect("--eval requires path")));
            }
            "--dump-values" => {
                mode_dump = Some(PathBuf::from(
                    args.next().expect("--dump-values requires out_dir"),
                ));
            }
            "--benign" => {
                dump_benign.push(PathBuf::from(args.next().expect("--benign requires path")));
            }
            "--detect-request" => detect_request = true,
            "--no-samples" => samples = false,
            "--holdout" => holdout::allow(),
            "--mutations" => mutations = true,
            "--mutations-out" => {
                mutations = true;
                mutations_out = Some(PathBuf::from(
                    args.next().expect("--mutations-out requires path"),
                ));
            }
            "--no-decode" => use_decode = false,
            "--decode" => use_decode = true,
            "--threads" => {
                threads = args
                    .next()
                    .expect("--threads requires N")
                    .parse()
                    .expect("invalid --threads");
            }
            "--json-out" => {
                json_out = Some(PathBuf::from(
                    args.next().expect("--json-out requires path"),
                ));
            }
            other if !other.starts_with('-') => {
                if mode_dump.is_some() {
                    dump_attacks.push(PathBuf::from(other));
                } else if mode_eval.is_none() {
                    mode_eval = Some(PathBuf::from(other));
                } else {
                    panic!("unexpected positional argument: {other}");
                }
            }
            other => panic!("unknown argument: {other}"),
        }
    }

    if holdout::allowed() {
        if mode_dump.is_some() || mutations_out.is_some() {
            eprintln!("--holdout keeps counts only: no --dump-values or --mutations-out");
            std::process::exit(2);
        }
        samples = false;
    }
    if let Some(dir) = mode_dump {
        run_dump_values(&dir, &dump_attacks, &dump_benign)
    } else if let Some(path) = mode_eval {
        run_eval(
            &path,
            use_decode,
            threads,
            json_out.as_deref(),
            EvalOptions {
                detect_request,
                mutations,
                mutations_out: mutations_out
                    .as_deref()
                    .map(ZstdWriter::create)
                    .transpose()?
                    .map(Mutex::new),
                samples,
            },
        )
    } else {
        eprintln!(
            "Usage:\n  semantic_eval --eval <slice.jsonl.zst> [--no-decode] [--threads N] [--json-out out.json] [--detect-request] [--mutations] [--mutations-out set.jsonl.zst] [--no-samples]\n  semantic_eval --dump-values <out_dir> <attacks.jsonl.zst>... --benign <benign.jsonl.zst>..."
        );
        std::process::exit(2);
    }
}
