//! Head-to-head evaluation of `wafi-semantic` vs OWASP CRS PL1 (Full & App-Attack)
//! and combined / semantic-confirmation hybrid policies over the wafi-datasets splits
//! (`$WAFI_DATASETS_DIR/02_splits/<split>/<slice>.jsonl.zst`).
//!
//! Usage:
//!   cargo run --release -p wafi-modsec --example crs_vs_semantic -- \
//!     --eval $WAFI_DATASETS_DIR/02_splits/val/attacks_in_scope.jsonl.zst \
//!     [--crs-dir third_party/coreruleset] [--threads 40] [--json-out report.json]
//!
//! It never reads `locked_holdout` data (`common/holdout.rs`).

#[path = "common/holdout.rs"]
mod holdout;
#[path = "common/semantic_rules.rs"]
mod semantic_rules;

use semantic_rules::raw_body_doc_langs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;
use wafi_inspect::model::{RequestData, XmlArgsMode};
use wafi_modsec::variables::Collection;
use wafi_modsec::ModSecurity;
use wafi_semantic::{Config, Engine, Language, LanguageSet, Tier};

const MAX_RAW_BODY_INSPECT: usize = 256 * 1024;
const BATCH_SIZE: usize = 128;

#[derive(Debug, Deserialize)]
struct EvalRecord {
    source: String,
    #[serde(default)]
    expected_langs: Vec<String>,
    #[serde(default)]
    construct_grade: String,
    #[serde(default)]
    is_payload_unique: bool,
    #[serde(default)]
    eval_split: Option<String>,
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

struct ExtractedField {
    value: Vec<u8>,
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
    lower_name.starts_with("x-")
        && !matches!(
            lower_name,
            "x-requested-with" | "x-csrf-token" | "x-xsrf-token" | "x-content-type-options"
        )
}

fn decode_body(rec: &EvalRecord) -> Vec<u8> {
    if let Some(ref b64) = rec.body_b64 {
        wafi_common::base64::decode(b64.as_bytes()).unwrap_or_default()
    } else {
        rec.body.as_bytes().to_vec()
    }
}

fn extract_raw_query_smuggle(qs: &str) -> Option<&[u8]> {
    let bytes = qs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &bytes[i + 1..];
            let smuggled = if let Some(after_double) = rest.strip_prefix(b"&") {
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

fn extract_fields(rec: &EvalRecord, body_bytes: &[u8]) -> Vec<ExtractedField> {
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

    let mut body_parse_failed = false;
    if !body_bytes.is_empty() {
        req.append_body(body_bytes);
        let ct_lower = content_type.to_ascii_lowercase();
        if ct_lower.contains("multipart/form-data") {
            body_parse_failed =
                !req.parse_multipart_body(&content_type) || req.body_error.is_some();
        } else if ct_lower.contains("application/json") || ct_lower.contains("+json") {
            body_parse_failed = req.parse_json_body(false).is_err();
        } else if ct_lower.contains("xml") {
            body_parse_failed = req.parse_xml_body(XmlArgsMode::Off).is_err();
        } else if ct_lower.contains("application/x-www-form-urlencoded") {
            req.parse_form_body();
        } else {
            let trimmed = body_bytes
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace());
            match trimmed {
                Some(b'{') | Some(b'[') => {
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

    if !req.path.is_empty() && req.path != "/" {
        out.push(ExtractedField {
            value: req.path.as_bytes().to_vec(),
            langs: LanguageSet::ALL,
        });
    }

    for (k, v) in req.args_get.iter() {
        if !k.is_empty() {
            out.push(ExtractedField {
                value: k.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
    }

    if let Some(smuggled) = extract_raw_query_smuggle(&req.query_string) {
        out.push(ExtractedField {
            value: smuggled.to_vec(),
            langs: LanguageSet::single(Language::Shell).with(Language::NoSql),
        });
    }

    let mut had_structured_body = false;
    for (k, v) in req.args_post.iter() {
        had_structured_body = true;
        if !k.is_empty() {
            out.push(ExtractedField {
                value: k.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
        if !v.is_empty() {
            out.push(ExtractedField {
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
    }

    if !body_bytes.is_empty() {
        let raw_slice = &body_bytes[..body_bytes.len().min(MAX_RAW_BODY_INSPECT)];
        if !had_structured_body || body_parse_failed {
            out.push(ExtractedField {
                value: raw_slice.to_vec(),
                langs: LanguageSet::ALL,
            });
        } else {
            let trimmed = raw_slice.iter().copied().find(|b| !b.is_ascii_whitespace());
            if matches!(trimmed, Some(b'<' | b'{' | b'[')) {
                out.push(ExtractedField {
                    value: raw_slice.to_vec(),
                    langs: raw_body_doc_langs(),
                });
            }
        }
    }

    for (k, v) in req.cookies.iter() {
        if !k.is_empty() && !v.is_empty() {
            out.push(ExtractedField {
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
    }

    for (k, v) in &rec.headers {
        let lower = k.to_ascii_lowercase();
        if is_inspectable_header(&lower) && !v.is_empty() {
            out.push(ExtractedField {
                value: v.as_bytes().to_vec(),
                langs: LanguageSet::ALL,
            });
        }
    }

    out
}

fn eval_semantic(
    engine: &Engine,
    doc_engine: &Engine,
    smuggle_engine: &Engine,
    rec: &EvalRecord,
    body_bytes: &[u8],
) -> (bool, bool) {
    let fields = extract_fields(rec, body_bytes);
    let mut med = false;
    for f in &fields {
        if f.value.is_empty() {
            continue;
        }
        let eng = if f.langs == LanguageSet::ALL {
            engine
        } else if f.langs.contains(Language::Shell) {
            smuggle_engine
        } else {
            doc_engine
        };
        if let Some(finding) = eng.detect(&f.value) {
            if finding.finding.tier >= Tier::High {
                return (true, true);
            }
            if finding.finding.tier >= Tier::Medium {
                med = true;
            }
        }
    }
    (med, false)
}

fn eval_crs(waf: &ModSecurity, rec: &EvalRecord, body_bytes: &[u8]) -> (bool, i32, Vec<String>) {
    let mut tx = waf.new_transaction();
    tx.set_client_addr("127.0.0.1", 40000);
    tx.set_server_addr("127.0.0.1", 443);
    let proto = if rec.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        rec.http_version.as_str()
    };
    let _ = tx.process_uri(&rec.uri, &rec.method, proto);
    let mut has_cl = false;
    for (name, value) in &rec.headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        let _ = tx.add_request_header(name, value);
    }
    if !body_bytes.is_empty() && !has_cl {
        let _ = tx.add_request_header("Content-Length", &body_bytes.len().to_string());
    }
    let _ = tx.process_request_headers();
    if !body_bytes.is_empty() {
        let slice = &body_bytes[..body_bytes.len().min(MAX_RAW_BODY_INSPECT)];
        let _ = tx.append_request_body(slice);
    }
    let _ = tx.process_request_body();
    let blocked = tx.has_intervention();
    // CRS v4 stores total inbound score in `TX:blocking_inbound_anomaly_score` (fallback to v3 `anomaly_score`).
    let score = tx
        .tx()
        .get("blocking_inbound_anomaly_score")
        .and_then(|v| v.first()?.parse::<i32>().ok())
        .unwrap_or_else(|| tx.anomaly_score());
    let rules = if blocked {
        tx.matched_rules()
            .iter()
            .filter(|id| {
                !id.starts_with("901")
                    && !id.starts_with("905")
                    && !id.starts_with("949")
                    && !id.starts_with("2000")
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    (blocked, score, rules)
}

fn load_crs(dir: &Path, app_only: bool) -> ModSecurity {
    let dir = dir
        .canonicalize()
        .unwrap_or_else(|e| panic!("cannot resolve CRS dir {}: {e}", dir.display()));
    let d = dir.display();
    let mut conf = String::from(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRequestBodyLimit 13107200\n\
         SecRequestBodyNoFilesLimit 131072\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx (?:application(?:/soap\\+|/)|text/)xml\" \"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/(?:[a-z0-9.+-]+\\+)?json\" \"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON\"\n",
    );
    conf.push_str(&format!("Include \"{d}/crs-setup.conf.example\"\n"));
    if app_only {
        for file in [
            "REQUEST-901-INITIALIZATION.conf",
            "REQUEST-905-COMMON-EXCEPTIONS.conf",
            "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
            "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
            "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
            "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
            "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf",
            "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
            "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
            "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf",
            "REQUEST-944-APPLICATION-ATTACK-JAVA.conf",
            "REQUEST-949-BLOCKING-EVALUATION.conf",
        ] {
            conf.push_str(&format!("Include \"{d}/rules/{file}\"\n"));
        }
    } else {
        conf.push_str(&format!("Include \"{d}/rules/REQUEST-*.conf\"\n"));
    }
    ModSecurity::from_string(&conf).unwrap_or_else(|e| panic!("failed to load CRS: {e}"))
}

#[derive(Debug, Default, Clone, Serialize)]
struct PolicyCounts {
    n: u64,
    sem_m: u64,
    sem_h: u64,
    crs_app: u64,
    crs_full: u64,
    union_app_sem_m: u64,
    confirm_borderline: u64,
    hybrid_boost: u64,
    // Overlap between `crs_app` and `sem_m`
    both_app_and_sem_m: u64,
    only_sem_m: u64,
    only_crs_app: u64,
    neither_app_nor_sem_m: u64,
}

impl PolicyCounts {
    fn record(
        &mut self,
        sem_m: bool,
        sem_h: bool,
        crs_app: bool,
        crs_app_score: i32,
        crs_full: bool,
    ) {
        self.n += 1;
        if sem_m {
            self.sem_m += 1;
        }
        if sem_h {
            self.sem_h += 1;
        }
        if crs_app {
            self.crs_app += 1;
        }
        if crs_full {
            self.crs_full += 1;
        }
        if crs_app || sem_m {
            self.union_app_sem_m += 1;
        }
        let confirm = crs_app_score >= 10 || (crs_app && sem_m);
        if confirm {
            self.confirm_borderline += 1;
        }
        let boost = crs_app_score >= 10 || sem_h || (crs_app && sem_m);
        if boost {
            self.hybrid_boost += 1;
        }
        match (crs_app, sem_m) {
            (true, true) => self.both_app_and_sem_m += 1,
            (false, true) => self.only_sem_m += 1,
            (true, false) => self.only_crs_app += 1,
            (false, false) => self.neither_app_nor_sem_m += 1,
        }
    }

    fn merge(&mut self, o: &Self) {
        self.n += o.n;
        self.sem_m += o.sem_m;
        self.sem_h += o.sem_h;
        self.crs_app += o.crs_app;
        self.crs_full += o.crs_full;
        self.union_app_sem_m += o.union_app_sem_m;
        self.confirm_borderline += o.confirm_borderline;
        self.hybrid_boost += o.hybrid_boost;
        self.both_app_and_sem_m += o.both_app_and_sem_m;
        self.only_sem_m += o.only_sem_m;
        self.only_crs_app += o.only_crs_app;
        self.neither_app_nor_sem_m += o.neither_app_nor_sem_m;
    }
}

#[derive(Debug, Default, Serialize)]
struct CompareStats {
    total_records: u64,
    parse_errors: u64,
    sem_cpu_ns: u64,
    crs_app_cpu_ns: u64,
    crs_full_cpu_ns: u64,
    overall: PolicyCounts,
    strong_construct: PolicyCounts,
    minimal_probe: PolicyCounts,
    payload_unique: PolicyCounts,
    by_source: BTreeMap<String, PolicyCounts>,
    by_strict_lang_strong: BTreeMap<String, PolicyCounts>,
    top_crs_app_rules: BTreeMap<String, u64>,
    top_crs_full_rules: BTreeMap<String, u64>,
}

impl CompareStats {
    fn merge(&mut self, o: Self) {
        self.total_records += o.total_records;
        self.parse_errors += o.parse_errors;
        self.sem_cpu_ns += o.sem_cpu_ns;
        self.crs_app_cpu_ns += o.crs_app_cpu_ns;
        self.crs_full_cpu_ns += o.crs_full_cpu_ns;
        self.overall.merge(&o.overall);
        self.strong_construct.merge(&o.strong_construct);
        self.minimal_probe.merge(&o.minimal_probe);
        self.payload_unique.merge(&o.payload_unique);
        for (k, v) in o.by_source {
            self.by_source.entry(k).or_default().merge(&v);
        }
        for (k, v) in o.by_strict_lang_strong {
            self.by_strict_lang_strong.entry(k).or_default().merge(&v);
        }
        for (k, v) in o.top_crs_app_rules {
            *self.top_crs_app_rules.entry(k).or_insert(0) += v;
        }
        for (k, v) in o.top_crs_full_rules {
            *self.top_crs_full_rules.entry(k).or_insert(0) += v;
        }
    }
}

enum LineReader {
    Plain(BufReader<File>),
    Zstd(Child, BufReader<std::process::ChildStdout>),
}

impl LineReader {
    fn open(path: &Path) -> io::Result<Self> {
        if path.extension().and_then(|e| e.to_str()) == Some("zst") {
            let mut child = Command::new("zstd")
                .args(["-dc", "--quiet"])
                .arg(path)
                .stdout(Stdio::piped())
                .spawn()?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("missing zstd stdout"))?;
            Ok(Self::Zstd(
                child,
                BufReader::with_capacity(256 * 1024, stdout),
            ))
        } else {
            let f = File::open(path)?;
            Ok(Self::Plain(BufReader::with_capacity(256 * 1024, f)))
        }
    }

    fn read_batch(&mut self, out: &mut Vec<String>, max: usize) -> io::Result<usize> {
        out.clear();
        let reader: &mut dyn BufRead = match self {
            Self::Plain(r) => r,
            Self::Zstd(_, r) => r,
        };
        while out.len() < max {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if !line.trim().is_empty() {
                out.push(line);
            }
        }
        Ok(out.len())
    }
}

impl Drop for LineReader {
    fn drop(&mut self) {
        if let Self::Zstd(child, _) = self {
            let _ = child.wait();
        }
    }
}

fn pct(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        (num as f64) * 100.0 / (den as f64)
    }
}

fn print_row(label: &str, c: &PolicyCounts) {
    println!(
        "  {label:<22} n={:>7} | SemM={:>6.2}% SemH={:>6.2}% | CRSApp={:>6.2}% CRSFull={:>6.2}% | Union={:>6.2}% Confirm={:>6.2}% Boost={:>6.2}% | both={:>6} +sem={:>5} +crs={:>5}",
        c.n,
        pct(c.sem_m, c.n),
        pct(c.sem_h, c.n),
        pct(c.crs_app, c.n),
        pct(c.crs_full, c.n),
        pct(c.union_app_sem_m, c.n),
        pct(c.confirm_borderline, c.n),
        pct(c.hybrid_boost, c.n),
        c.both_app_and_sem_m,
        c.only_sem_m,
        c.only_crs_app,
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut eval_path: Option<PathBuf> = None;
    let mut crs_dir = PathBuf::from("third_party/coreruleset");
    let mut json_out: Option<PathBuf> = None;
    let mut threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--eval" => {
                i += 1;
                eval_path = Some(PathBuf::from(&args[i]));
            }
            "--crs-dir" => {
                i += 1;
                crs_dir = PathBuf::from(&args[i]);
            }
            "--threads" => {
                i += 1;
                threads = args[i].parse().expect("valid --threads");
            }
            "--json-out" => {
                i += 1;
                json_out = Some(PathBuf::from(&args[i]));
            }
            other => panic!("unknown argument: {other}"),
        }
        i += 1;
    }

    let eval_path = eval_path.expect("--eval <slice.jsonl.zst> is required");
    holdout::check_path(&eval_path);
    let t_load = Instant::now();
    let crs_app = load_crs(&crs_dir, true);
    let crs_full = load_crs(&crs_dir, false);
    let sem_engine = Engine::new(Config::default().with_decode());
    let doc_engine = Engine::new(
        Config::default()
            .with_decode()
            .with_languages(raw_body_doc_langs()),
    );
    let smuggle_engine = Engine::new(
        Config::default()
            .with_decode()
            .with_languages(LanguageSet::single(Language::Shell).with(Language::NoSql)),
    );
    eprintln!(
        "Loaded CRS App ({} rules) + CRS Full ({} rules) in {:.2}s",
        crs_app.rule_count(),
        crs_full.rule_count(),
        t_load.elapsed().as_secs_f64()
    );

    let reader = Mutex::new(LineReader::open(&eval_path).expect("open eval slice"));
    let t_start = Instant::now();

    let stats = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let reader_ref = &reader;
            let sem_ref = &sem_engine;
            let doc_ref = &doc_engine;
            let smuggle_ref = &smuggle_engine;
            let app_ref = &crs_app;
            let eval_path = &eval_path;
            let full_ref = &crs_full;
            handles.push(s.spawn(move || {
                let mut local = CompareStats::default();
                let mut batch = Vec::with_capacity(BATCH_SIZE);
                loop {
                    let n = {
                        let mut guard = reader_ref.lock().unwrap();
                        guard.read_batch(&mut batch, BATCH_SIZE).unwrap()
                    };
                    if n == 0 {
                        break;
                    }
                    for line in &batch {
                        let rec: EvalRecord = match wafi_common::json::from_str(line) {
                            Ok(r) => r,
                            Err(_) => {
                                local.parse_errors += 1;
                                continue;
                            }
                        };
                        holdout::check_record(rec.eval_split.as_deref(), eval_path);
                        let body_bytes = decode_body(&rec);

                        let t0 = Instant::now();
                        let (sem_m, sem_h) =
                            eval_semantic(sem_ref, doc_ref, smuggle_ref, &rec, &body_bytes);
                        local.sem_cpu_ns += t0.elapsed().as_nanos() as u64;

                        let t1 = Instant::now();
                        let (app_blk, app_score, app_rules) = eval_crs(app_ref, &rec, &body_bytes);
                        local.crs_app_cpu_ns += t1.elapsed().as_nanos() as u64;
                        for r in app_rules {
                            *local.top_crs_app_rules.entry(r).or_insert(0) += 1;
                        }

                        let t2 = Instant::now();
                        let (full_blk, _, full_rules) = eval_crs(full_ref, &rec, &body_bytes);
                        local.crs_full_cpu_ns += t2.elapsed().as_nanos() as u64;
                        for r in full_rules {
                            *local.top_crs_full_rules.entry(r).or_insert(0) += 1;
                        }

                        local.total_records += 1;
                        local
                            .overall
                            .record(sem_m, sem_h, app_blk, app_score, full_blk);
                        if rec.construct_grade == "strong_construct" {
                            local
                                .strong_construct
                                .record(sem_m, sem_h, app_blk, app_score, full_blk);
                            if rec.expected_langs.len() == 1 {
                                local
                                    .by_strict_lang_strong
                                    .entry(rec.expected_langs[0].clone())
                                    .or_default()
                                    .record(sem_m, sem_h, app_blk, app_score, full_blk);
                            }
                        } else if rec.construct_grade == "minimal_probe" {
                            local
                                .minimal_probe
                                .record(sem_m, sem_h, app_blk, app_score, full_blk);
                        }
                        if rec.is_payload_unique {
                            local
                                .payload_unique
                                .record(sem_m, sem_h, app_blk, app_score, full_blk);
                        }
                        local
                            .by_source
                            .entry(rec.source.clone())
                            .or_default()
                            .record(sem_m, sem_h, app_blk, app_score, full_blk);
                    }
                }
                local
            }));
        }
        let mut total = CompareStats::default();
        for h in handles {
            total.merge(h.join().unwrap());
        }
        total
    });

    let elapsed = t_start.elapsed().as_secs_f64();
    let n = stats.total_records.max(1) as f64;
    let sem_us = (stats.sem_cpu_ns as f64) / 1000.0 / n;
    let app_us = (stats.crs_app_cpu_ns as f64) / 1000.0 / n;
    let full_us = (stats.crs_full_cpu_ns as f64) / 1000.0 / n;

    println!(
        "=== crs_vs_semantic: {} (threads={threads}, wall={elapsed:.2}s) ===",
        eval_path.display()
    );
    println!(
        "records={} parse_errors={} | CPU us/req: Sem={sem_us:.2} us | CRS-App={app_us:.2} us ({:.2}x) | CRS-Full={full_us:.2} us ({:.2}x)",
        stats.total_records,
        stats.parse_errors,
        app_us / sem_us.max(0.01),
        full_us / sem_us.max(0.01),
    );
    print_row("OVERALL", &stats.overall);
    if stats.strong_construct.n > 0 {
        print_row("STRONG_CONSTRUCT", &stats.strong_construct);
    }
    if stats.minimal_probe.n > 0 {
        print_row("MINIMAL_PROBE", &stats.minimal_probe);
    }
    if stats.payload_unique.n > 0 {
        print_row("PAYLOAD_UNIQUE", &stats.payload_unique);
    }
    println!("\n-- By Source --");
    for (k, v) in &stats.by_source {
        print_row(k, v);
    }
    if !stats.by_strict_lang_strong.is_empty() {
        println!("\n-- By Strict Expected Language (strong_construct) --");
        for (k, v) in &stats.by_strict_lang_strong {
            print_row(k, v);
        }
    }
    if !stats.top_crs_app_rules.is_empty() {
        println!("\n-- Top CRS-App Triggered Rule IDs (on blocked requests) --");
        let mut pairs: Vec<_> = stats.top_crs_app_rules.iter().collect();
        pairs.sort_by(|a, b| b.1.cmp(a.1));
        for (id, cnt) in pairs.into_iter().take(15) {
            println!("  {id:<12} : {cnt}");
        }
    }

    if let Some(out_path) = json_out {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        #[derive(Serialize)]
        struct Report<'a> {
            input: String,
            threads: usize,
            wall_sec: f64,
            sem_cpu_us_per_req: f64,
            crs_app_cpu_us_per_req: f64,
            crs_full_cpu_us_per_req: f64,
            stats: &'a CompareStats,
        }
        let report = Report {
            input: eval_path.display().to_string(),
            threads,
            wall_sec: elapsed,
            sem_cpu_us_per_req: sem_us,
            crs_app_cpu_us_per_req: app_us,
            crs_full_cpu_us_per_req: full_us,
            stats: &stats,
        };
        let body = wafi_common::json::to_string_pretty(&report).expect("serialize json");
        let mut f = File::create(&out_path).expect("create json-out");
        writeln!(f, "{body}").unwrap();
        println!("Wrote JSON report -> {}", out_path.display());
    }
}
