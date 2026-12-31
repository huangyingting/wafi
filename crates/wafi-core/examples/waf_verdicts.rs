//! The WAF's verdict on each request of a wafi-datasets slice, through the
//! gateway's own rule assembly: a gateway configuration with one reverse
//! proxy site (its body limit raised so that every body is judged) and
//! `[waf] crs`, the security policy (`--policy`, default:
//! none, so the defaults), the tuning the gateway generates from them
//! (`waf_tuning::render`) and `Waf::load`, then `Waf::check_body` with the
//! site's scope and the body decoded from its `Content-Encoding`, as a
//! proxy site checks a request (a coding the gateway cannot decode is
//! refused, rule `content_coding`). It is the detection
//! regression check's measurement (scripts/waf/regression.sh,
//! docs/benchmarks/evaluation.md "The detection regression check").
//!
//!   cargo run --release -p wafi-core --example waf_verdicts -- \
//!     --crs third_party/coreruleset --eval val/benign_hard.jsonl.zst \
//!     [--policy security.toml] [--threads 48] [--holdout] > out.jsonl
//!
//! It stops on `locked_holdout` data unless `--holdout` is given, which only
//! `scripts/waf/regression.sh --totals locked_holdout` (a release's totals)
//! does (`common/holdout.rs`).
//!
//! A line: the record's `id`, `source`, `construct_grade` (`grade`),
//! `benign_hard_subtype` (`subtype`) and `eval_split`;
//! `refused`: whether the WAF's verdict refuses the request (what a site
//! whose `waf.mode` is `block` does; in `detect` it is recorded); `rules`:
//! the attack rules of the verdict. A header the gateway's HTTP parser
//! would not take (a name or value that is not valid HTTP) is left out and
//! counted (`dropped_headers`), so that the request is still judged.

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use wafi_core::config::Config;
use wafi_core::scope::ScopeKey;
use wafi_core::security::feeds::Feeds;
use wafi_core::security::policy::Policy;
use wafi_core::security::waf_tuning;
use wafi_core::waf::{RequestHead, Waf};
use wafi_http_types::HeaderMap;
use wafi_http_types::header::{HeaderName, HeaderValue};

#[path = "../../wafi-modsec/examples/common/holdout.rs"]
mod holdout;

const BATCH: usize = 64;
const SITE: &str = "web";
/// The site's body limit: larger than any body of the slices (53 MB), so
/// that every body is judged by the rules. A site's default (1 MiB) would
/// refuse the larger ones for their size, which is not a detection.
const MAX_BODY: usize = 64 << 20;

#[derive(Deserialize)]
struct Record {
    id: String,
    source: String,
    #[serde(default)]
    construct_grade: String,
    #[serde(default)]
    benign_hard_subtype: Option<String>,
    #[serde(default)]
    eval_split: Option<String>,
    method: String,
    uri: String,
    #[serde(default)]
    http_version: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_b64: Option<String>,
}

#[derive(Serialize)]
struct Line<'a> {
    id: &'a str,
    source: &'a str,
    grade: &'a str,
    subtype: Option<&'a str>,
    /// The split the dataset assigns the record (`val`, `eval_temporal`,
    /// `locked_holdout`, ...): the regression check refuses to measure a
    /// `locked_holdout` one.
    eval_split: Option<&'a str>,
    refused: bool,
    rules: Vec<String>,
    dropped_headers: usize,
}

fn run(waf: &Waf, scope: &ScopeKey, rec: &Record) -> String {
    let body = match &rec.body_b64 {
        Some(b64) => wafi_common::base64::decode(b64.as_bytes()).unwrap_or_default(),
        None => rec.body.as_bytes().to_vec(),
    };
    let mut headers = HeaderMap::new();
    let mut dropped = 0;
    let mut has_cl = false;
    for (name, value) in &rec.headers {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            dropped += 1;
            continue;
        };
        // The body as recorded, which may have been cut.
        let value = if name == wafi_http_types::header::CONTENT_LENGTH {
            has_cl = true;
            HeaderValue::from(body.len())
        } else {
            match HeaderValue::from_bytes(value.as_bytes()) {
                Ok(v) => v,
                Err(_) => {
                    dropped += 1;
                    continue;
                }
            }
        };
        if name == wafi_http_types::header::CONTENT_LENGTH && headers.contains_key(&name) {
            continue;
        }
        headers.append(name, value);
    }
    if !body.is_empty() && !has_cl {
        headers.insert(
            wafi_http_types::header::CONTENT_LENGTH,
            HeaderValue::from(body.len()),
        );
    }
    let version = if rec.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        &rec.http_version
    };
    let head = RequestHead {
        method: &rec.method,
        uri: &rec.uri,
        version,
        headers: &headers,
        authority: None,
        peer: "127.0.0.1:40000".parse().unwrap(),
        scope: Some(scope),
    };
    // The body as the WAF sees it: decoded from its Content-Encoding, as
    // the proxy does when there is one (a coding the gateway cannot decode
    // is refused).
    let inspected = if body.is_empty() {
        Ok(std::borrow::Cow::Borrowed(&body[..]))
    } else {
        wafi_core::coding::decoded(&headers, &body, MAX_BODY)
    };
    let (refused, rules) = match inspected {
        Ok(inspected) => {
            let verdict = waf.check_body(&head, &inspected);
            (
                verdict.as_ref().is_some_and(|v| !v.detect_only),
                verdict.map(|v| v.rules).unwrap_or_default(),
            )
        }
        Err(_) => (true, vec!["content_coding".to_string()]),
    };
    let line = Line {
        id: &rec.id,
        source: &rec.source,
        grade: &rec.construct_grade,
        subtype: rec.benign_hard_subtype.as_deref(),
        eval_split: rec.eval_split.as_deref(),
        refused,
        rules,
        dropped_headers: dropped,
    };
    wafi_common::json::to_string(&line).expect("serialize")
}

fn main() -> anyhow::Result<()> {
    let mut crs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/coreruleset");
    let mut eval = None;
    let mut policy = None;
    let mut threads = std::thread::available_parallelism().map_or(8, |n| n.get());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--holdout" {
            holdout::allow();
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| anyhow::anyhow!("{arg} takes a value"))?;
        match arg.as_str() {
            "--crs" => crs = PathBuf::from(value),
            "--eval" => eval = Some(PathBuf::from(value)),
            "--policy" => policy = Some(PathBuf::from(value)),
            "--threads" => threads = value.parse()?,
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    let eval = eval.ok_or_else(|| anyhow::anyhow!("--eval <slice.jsonl[.zst]>"))?;
    holdout::check_path(&eval);
    let crs = crs.canonicalize()?;
    let crs = crs.to_str().ok_or_else(|| anyhow::anyhow!("UTF-8 path"))?;
    anyhow::ensure!(!crs.contains(['"', '\\']), "CRS path with a quote");
    let config = Config::parse(&format!(
        r#"
        admin_token_file = "/unused"
        max_body_bytes = {MAX_BODY}
        [waf]
        crs = "{crs}"

        [[sites]]
        name = "{SITE}"
        kind = "proxy"
        upstreams = ["http://127.0.0.1:1"]
        "#
    ))?;
    let file = match &policy {
        Some(path) => Policy::parse(&std::fs::read_to_string(path)?)?,
        None => Policy::parse("")?,
    };
    let policy = Policy::compile(file, &Feeds::new(None), &config)?;
    let tuning = waf_tuning::render(&policy, "")?;
    let waf = Waf::load(
        config.waf.as_ref().expect("[waf]"),
        config.largest_body_limit(),
        &tuning,
    )?;
    let scope = ScopeKey::site(SITE);

    let mut child = Command::new("zstd")
        .args(["-dcf", "--quiet"])
        .arg(&eval)
        .stdout(Stdio::piped())
        .spawn()?;
    let input = Mutex::new(BufReader::new(child.stdout.take().expect("piped")));
    let out = Mutex::new(BufWriter::new(io::stdout()));
    let unparsable = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut lines = Vec::with_capacity(BATCH);
                loop {
                    lines.clear();
                    {
                        let mut input = input.lock().unwrap();
                        for _ in 0..BATCH {
                            let mut line = String::new();
                            if input.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            lines.push(line);
                        }
                    }
                    if lines.is_empty() {
                        break;
                    }
                    let mut done = Vec::with_capacity(lines.len());
                    for line in &lines {
                        match wafi_common::json::from_str::<Record>(line) {
                            Ok(rec) => {
                                holdout::check_record(rec.eval_split.as_deref(), &eval);
                                done.push(run(&waf, &scope, &rec))
                            }
                            Err(_) => {
                                unparsable.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                    let mut out = out.lock().unwrap();
                    for line in done {
                        writeln!(out, "{line}").unwrap();
                    }
                }
            });
        }
    });
    out.lock().unwrap().flush()?;
    let status = child.wait()?;
    anyhow::ensure!(status.success(), "zstd failed on {}", eval.display());
    // A record the evaluator cannot read is a schema change, not a pass.
    let unparsable = unparsable.into_inner();
    anyhow::ensure!(unparsable == 0, "{unparsable} unparsable records");
    Ok(())
}
