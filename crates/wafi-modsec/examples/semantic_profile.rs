//! Per-stage profiler for `wafi-semantic` over real HTTP slices.
//!
//! Measures exact single-threaded CPU time spent in `ByteProfile::of`,
//! `decode::decode_variants`, and each language analyser (`Language::ALL`) (plus
//! `maybe_matches` pass counts), and can be wrapped with `perf stat` for
//! hardware instruction counts.
//!
//! Usage:
//!   cargo run --release -p wafi-modsec --example semantic_profile -- \
//!     --eval $WAFI_DATASETS_DIR/02_splits/val/benign_hard.jsonl.zst --limit 20000
//!
//! It never reads `locked_holdout` data (`common/holdout.rs`).

use serde::Deserialize;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Instant;
use wafi_inspect::model::{RequestData, XmlArgsMode};
use wafi_semantic::decode::DecodeConfig;
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{analyser, Language};

#[path = "common/holdout.rs"]
mod holdout;

const MAX_RAW_BODY_INSPECT: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
struct EvalRecord {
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

fn extract_values(rec: &EvalRecord) -> Vec<Vec<u8>> {
    let body_bytes = decode_body(rec);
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
    if !req.path.is_empty() && req.path != "/" {
        out.push(req.path.as_bytes().to_vec());
    }
    for (k, v) in req.args_get.iter() {
        if !k.is_empty() {
            out.push(k.as_bytes().to_vec());
        }
        if !v.is_empty() {
            out.push(v.as_bytes().to_vec());
        }
    }
    let mut had_structured = false;
    for (k, v) in req.args_post.iter() {
        had_structured = true;
        if !k.is_empty() {
            out.push(k.as_bytes().to_vec());
        }
        if !v.is_empty() {
            out.push(v.as_bytes().to_vec());
        }
    }
    if !body_bytes.is_empty()
        && (!had_structured || content_type.to_ascii_lowercase().contains("xml"))
    {
        let cap = body_bytes.len().min(MAX_RAW_BODY_INSPECT);
        out.push(body_bytes[..cap].to_vec());
    }
    for (k, v) in req.cookies.iter() {
        if !k.is_empty() {
            out.push(k.as_bytes().to_vec());
        }
        if !v.is_empty() {
            out.push(v.as_bytes().to_vec());
        }
    }
    for (k, v) in &rec.headers {
        let lower = k.to_ascii_lowercase();
        if is_inspectable_header(&lower) && !v.is_empty() {
            out.push(v.as_bytes().to_vec());
        }
    }
    out
}

fn open_reader(path: &Path) -> io::Result<(Box<dyn BufRead>, Option<Child>)> {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if ext == "zst" {
        let mut child = Command::new("zstd")
            .args(["-dcq", "--no-progress"])
            .arg(path)
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().expect("piped stdout");
        Ok((
            Box::new(BufReader::with_capacity(256 * 1024, stdout)),
            Some(child),
        ))
    } else {
        Ok((
            Box::new(BufReader::with_capacity(256 * 1024, File::open(path)?)),
            None,
        ))
    }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut eval_path: Option<PathBuf> = None;
    let mut limit: usize = 10_000;
    let mut mode_engine_only = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--eval" => {
                i += 1;
                eval_path = Some(PathBuf::from(&args[i]));
            }
            "--limit" => {
                i += 1;
                limit = args[i].parse().expect("valid limit");
            }
            "--engine-only" => {
                mode_engine_only = true;
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let path = eval_path.expect("--eval required");
    holdout::check_path(&path);
    let (mut reader, mut child) = open_reader(&path)?;

    // Pre-extract all request values so profiling excludes JSONL + HTTP parsing.
    let mut requests: Vec<Vec<Vec<u8>>> = Vec::with_capacity(limit);
    let mut line = String::new();
    while requests.len() < limit {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = wafi_common::json::from_str::<EvalRecord>(trimmed) {
            holdout::check_record(rec.eval_split.as_deref(), &path);
            requests.push(extract_values(&rec));
        }
    }
    if let Some(ref mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }

    let total_reqs = requests.len();
    let total_fields: usize = requests.iter().map(|r| r.len()).sum();
    let total_bytes: usize = requests
        .iter()
        .flat_map(|r| r.iter())
        .map(|v| v.len())
        .sum();

    if mode_engine_only {
        let engine = wafi_semantic::Engine::new(wafi_semantic::Config::default().with_decode());
        let t0 = Instant::now();
        let mut hits = 0usize;
        for req in &requests {
            for val in req {
                if engine.detect(val).is_some() {
                    hits += 1;
                }
            }
        }
        let dt = t0.elapsed();
        println!(
            "engine_detect: reqs={} fields={} bytes={} hits={} elapsed_ms={:.1} us_per_req={:.2} ns_per_field={:.0}",
            total_reqs,
            total_fields,
            total_bytes,
            hits,
            dt.as_secs_f64() * 1000.0,
            dt.as_secs_f64() * 1e6 / total_reqs as f64,
            dt.as_secs_f64() * 1e9 / total_fields as f64,
        );
        return Ok(());
    }

    let dcfg = DecodeConfig::default();
    let mut profile_ns: u128 = 0;
    let mut decode_ns: u128 = 0;
    let mut variants_total: usize = 0;
    let mut variants_bytes: usize = 0;
    let mut lang_ns = [0u128; Language::ALL.len()];
    let mut lang_calls = [0usize; Language::ALL.len()];
    let mut lang_hits = [0usize; Language::ALL.len()];
    let mut total_slices = 0usize;

    let mut inspect_one = |slice: &[u8], prof: &ByteProfile| {
        total_slices += 1;
        for lang in Language::ALL {
            let a = analyser(lang);
            if a.maybe_matches(prof) {
                let idx = lang as usize;
                lang_calls[idx] += 1;
                let ta = Instant::now();
                let res = a.detect_with_profile(slice, prof);
                lang_ns[idx] += ta.elapsed().as_nanos();
                if res.is_some() {
                    lang_hits[idx] += 1;
                }
            }
        }
    };

    let t_all = Instant::now();
    for req in &requests {
        for val in req {
            if val.is_empty() {
                continue;
            }
            let tp = Instant::now();
            let raw_prof = ByteProfile::of(val);
            profile_ns += tp.elapsed().as_nanos();
            inspect_one(val, &raw_prof);
            let td = Instant::now();
            let dec = wafi_semantic::decode::decode_variants_with_profile(val, &raw_prof, &dcfg);
            decode_ns += td.elapsed().as_nanos();
            variants_total += dec.variants.len();
            for v in &dec.variants {
                variants_bytes += v.bytes.len();
                let tpv = Instant::now();
                let vprof = ByteProfile::of(&v.bytes);
                profile_ns += tpv.elapsed().as_nanos();
                inspect_one(&v.bytes, &vprof);
            }
        }
    }
    let total_ns = t_all.elapsed().as_nanos();
    let measured_ns = profile_ns + decode_ns + lang_ns.iter().sum::<u128>();

    println!(
        "reqs={} fields={} raw_bytes={} variants={} variant_bytes={} total_slices={}",
        total_reqs, total_fields, total_bytes, variants_total, variants_bytes, total_slices
    );
    println!(
        "total={:.1}ms ({:.1} us/req) | accounted={:.1}ms",
        total_ns as f64 / 1e6,
        total_ns as f64 / 1e3 / total_reqs as f64,
        measured_ns as f64 / 1e6
    );
    println!(
        "  {:12} {:9.2} ms ({:5.1}%)  us/req={:6.2}",
        "ByteProfile",
        profile_ns as f64 / 1e6,
        100.0 * profile_ns as f64 / measured_ns as f64,
        profile_ns as f64 / 1e3 / total_reqs as f64,
    );
    println!(
        "  {:12} {:9.2} ms ({:5.1}%)  us/req={:6.2}",
        "decode",
        decode_ns as f64 / 1e6,
        100.0 * decode_ns as f64 / measured_ns as f64,
        decode_ns as f64 / 1e3 / total_reqs as f64,
    );
    let mut rows: Vec<(usize, u128)> = (0..Language::ALL.len()).map(|i| (i, lang_ns[i])).collect();
    rows.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (idx, ns) in rows {
        let lang = Language::ALL[idx];
        println!(
            "  {:12} {:9.2} ms ({:5.1}%)  us/req={:6.2}  calls={:7} ({:4.1}%)  hits={}",
            lang.as_str(),
            ns as f64 / 1e6,
            100.0 * ns as f64 / measured_ns as f64,
            ns as f64 / 1e3 / total_reqs as f64,
            lang_calls[idx],
            100.0 * lang_calls[idx] as f64 / total_slices.max(1) as f64,
            lang_hits[idx],
        );
    }
    Ok(())
}
