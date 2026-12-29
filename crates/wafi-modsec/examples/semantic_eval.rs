//! End-to-end HTTP + value-level evaluation harness for `wafi-semantic` over
//! `/data/wafi-datasets/semantic-eval/`.
//!
//! Uses the exact production `wafi_inspect::model::RequestData` parser so HTTP
//! field extraction matches `wafi-modsec` with zero parser differential, and
//! evaluates all 9 semantic languages across Low/Medium/High tiers in a single
//! multi-threaded pass.
//!
//! Usage:
//!   # Evaluate one JSONL / .jsonl.zst slice (multi-threaded):
//!   cargo run --release -p wafi-modsec --example semantic_eval -- \
//!     --eval /data/wafi-datasets/semantic-eval/dev/attacks_in_scope.jsonl.zst \
//!     [--no-decode] [--threads 8] [--json-out report.json]
//!
//!   # Dump deduplicated value-level slices using the exact same wafi-inspect parser:
//!   cargo run --release -p wafi-modsec --example semantic_eval -- \
//!     --dump-values /data/wafi-datasets/semantic-eval/value_slices \
//!     /data/wafi-datasets/semantic-eval/dev/attacks_in_scope.jsonl.zst \
//!     /data/wafi-datasets/semantic-eval/holdout/attacks_in_scope.jsonl.zst \
//!     --benign /data/wafi-datasets/semantic-eval/dev/benign_hard.jsonl.zst \
//!     --benign /data/wafi-datasets/semantic-eval/holdout/benign_hard.jsonl.zst

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;
use wafi_inspect::model::{RequestData, XmlArgsMode};
use wafi_semantic::{Config, DetailedFinding, Engine, Language, LanguageSet, Tier};

const MAX_RAW_BODY_INSPECT: usize = 256 * 1024;
const BATCH_SIZE: usize = 256;
const MAX_SAMPLES_PER_BUCKET: usize = 6;
const MAX_TOTAL_SAMPLES: usize = 240;

#[derive(Debug, Deserialize)]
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
    /// `Xml | NoSql` for structured raw bodies already flattened into `args_post`).
    langs: LanguageSet,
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
fn extract_fields(rec: &EvalRecord) -> Vec<ExtractedField> {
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

    if !body_bytes.is_empty() {
        req.append_body(&body_bytes);
        let ct_lower = content_type.to_ascii_lowercase();
        if ct_lower.contains("multipart/form-data") {
            let _ = req.parse_multipart_body(&content_type);
        } else if ct_lower.contains("application/json") || ct_lower.contains("+json") {
            let _ = req.parse_json_body(false);
        } else if ct_lower.contains("xml") {
            let _ = req.parse_xml_body(XmlArgsMode::Off);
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
                    let _ = req.parse_json_body(false);
                }
                Some(b'<') => {
                    let _ = req.parse_xml_body(XmlArgsMode::Off);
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
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::Query,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
    }
    if let Some(smuggled) = extract_raw_query_smuggle(&req.query_string) {
        out.push(ExtractedField {
            surface: Surface::Query,
            key: "raw_query".to_string(),
            value: smuggled.to_vec(),
            langs: LanguageSet::single(Language::Shell).with(Language::NoSql),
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
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::BodyArg,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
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
            });
        }
    }

    // 4. Raw body:
    //    - Always run Xml (XXE DOCTYPE/ENTITY) & NoSql (JSON object operator context)
    //      on raw XML/JSON bodies because flattened args discard DOCTYPE/object structure.
    //    - If no structured body processor extracted any args, inspect raw body with ALL languages.
    if !req.body.is_empty() {
        let cap = req.body.len().min(MAX_RAW_BODY_INSPECT);
        let raw_slice = &req.body[..cap];
        if !had_structured_body {
            out.push(ExtractedField {
                surface: Surface::RawBody,
                key: "body".to_string(),
                value: raw_slice.to_vec(),
                langs: LanguageSet::ALL,
            });
        } else {
            let doc_langs = LanguageSet::single(Language::Xml).with(Language::NoSql);
            out.push(ExtractedField {
                surface: Surface::RawBody,
                key: "body_doc".to_string(),
                value: raw_slice.to_vec(),
                langs: doc_langs,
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
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                surface: Surface::Cookie,
                key: k.to_string(),
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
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

fn eval_one(
    rec: &EvalRecord,
    engine_all: &Engine,
    engine_doc: &Engine,
    engine_smuggle: &Engine,
    stats: &mut EvalStats,
) {
    let fields = extract_fields(rec);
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

    for f in &fields {
        let eng = if f.langs == LanguageSet::ALL {
            engine_all
        } else if f.langs.contains(Language::Shell) {
            engine_smuggle
        } else {
            engine_doc
        };
        let findings = eng.analyze(&f.value);
        for df in findings {
            let t = df.finding.tier;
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
    if rec.label == "benign" {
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

fn run_eval(
    input: &Path,
    use_decode: bool,
    threads: usize,
    json_out: Option<&Path>,
) -> io::Result<()> {
    let mut cfg_all = Config::default().with_min_tier(Tier::Low);
    if use_decode {
        cfg_all = cfg_all.with_decode();
    }
    let mut cfg_doc = Config::default()
        .with_min_tier(Tier::Low)
        .with_languages(LanguageSet::single(Language::Xml).with(Language::NoSql));
    if use_decode {
        cfg_doc = cfg_doc.with_decode();
    }

    let mut cfg_smuggle = Config::default()
        .with_min_tier(Tier::Low)
        .with_languages(LanguageSet::single(Language::Shell).with(Language::NoSql));
    if use_decode {
        cfg_smuggle = cfg_smuggle.with_decode();
    }

    let engine_all = Engine::new(cfg_all);
    let engine_doc = Engine::new(cfg_doc);
    let engine_smuggle = Engine::new(cfg_smuggle);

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
                            Ok(rec) => eval_one(
                                &rec,
                                &engine_all,
                                &engine_doc,
                                &engine_smuggle,
                                &mut local,
                            ),
                            Err(_) => local.parse_errors += 1,
                        }
                    }
                }
                merged.lock().unwrap().merge(local);
            });
        }
    });
    src.close()?;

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

    if let Some(out_path) = json_out {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        #[derive(Serialize)]
        struct JsonReport<'a> {
            input: String,
            decode: bool,
            threads: usize,
            elapsed_sec: f64,
            req_per_sec: f64,
            us_per_req_wall: f64,
            stats: &'a EvalStats,
        }
        let report = JsonReport {
            input: input.display().to_string(),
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
                    if rec.eval_label_trust == "strict"
                        && rec.construct_grade == "strong_construct"
                        && rec.expected_langs.len() == 1
                    {
                        let lang_name = &rec.expected_langs[0];
                        if let (Some(w), Some(seen)) =
                            (writers.get_mut(lang_name), seen_attack.get_mut(lang_name))
                        {
                            let fields = extract_fields(&rec);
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
        println!("  value_slices/by_lang/{lang}.jsonl.zst -> {n} unique values");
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
                    let cur = *split_counts.get(&rec.eval_split).unwrap_or(&0);
                    if cur >= MAX_BENIGN_VALUES_PER_SPLIT {
                        line.clear();
                        continue;
                    }
                    for f in extract_fields(&rec) {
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
        "  value_slices/benign_hard_values.jsonl.zst -> {bn} unique values (elapsed {:.2}s)",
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

    if let Some(dir) = mode_dump {
        run_dump_values(&dir, &dump_attacks, &dump_benign)
    } else if let Some(path) = mode_eval {
        run_eval(&path, use_decode, threads, json_out.as_deref())
    } else {
        eprintln!(
            "Usage:\n  semantic_eval --eval <slice.jsonl.zst> [--no-decode] [--threads N] [--json-out out.json]\n  semantic_eval --dump-values <out_dir> <attacks.jsonl.zst>... --benign <benign.jsonl.zst>..."
        );
        std::process::exit(2);
    }
}
