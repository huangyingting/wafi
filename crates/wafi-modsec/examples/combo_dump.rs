//! Per-request rule matches of a WAF configuration over a wafi-datasets
//! slice, for studying how the CRS and the semantic rules combine
//! (docs/benchmarks/evaluation.md, "Combining the CRS and the semantic rules"): every
//! request runs through the whole configuration, which should set
//! `SecRuleEngine DetectionOnly` so that no rule stops the others, and one
//! JSON line a request says what matched. Policies (thresholds, weights,
//! agreement) are then computed from the lines (scripts/waf/combo.py)
//! without running the rules again.
//!
//!   cargo run --release -p wafi-modsec --example combo_dump -- \
//!     --conf combo.conf --eval val/benign_hard.jsonl.zst [--threads 48] > out.jsonl
//!
//! A line: the record's `id`, `source`, `construct_grade`, `expected_langs`;
//! `m`: each rule that logged or scored, as `[rule id, what it added to
//! TX:inbound_anomaly_score_pl1]` (once for each value it matched); `sem`:
//! each semantic finding as `[language, tier]` (the messages of rules
//! 210001-210003, and the `tx.semlang_<language>` an eval copy of
//! semantic.conf may set), and `["*", tier]` for each `tx.semantic_<tier>`
//! set; `incomplete`: the incomplete-inspection reason; `pl1`:
//! `TX:inbound_anomaly_score_pl1`; `body_error`: the body processor's error.
//!
//! It never reads `locked_holdout` data (`common/holdout.rs`).

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use wafi_modsec::engine::SetVarChange;
use wafi_modsec::variables::Collection;
use wafi_modsec::ModSecurity;

#[path = "common/holdout.rs"]
mod holdout;

const BATCH: usize = 64;
const LANGS: [&str; 13] = [
    "sql", "lookup", "path", "xss", "shell", "template", "nosql", "ssrf", "xml", "deser", "ldap",
    "xpath", "code",
];

#[derive(Deserialize)]
struct Record {
    id: String,
    source: String,
    #[serde(default)]
    expected_langs: Vec<String>,
    #[serde(default)]
    construct_grade: String,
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
    langs: &'a [String],
    m: Vec<(String, i64)>,
    sem: Vec<(String, String)>,
    incomplete: Option<String>,
    pl1: i64,
    body_error: Option<String>,
}

fn run(waf: &ModSecurity, rec: &Record) -> String {
    // The whole body: one cut short is a JSON or multipart parse error
    // (200002) the request never had.
    let body = match &rec.body_b64 {
        Some(b64) => wafi_common::base64::decode(b64.as_bytes()).unwrap_or_default(),
        None => rec.body.as_bytes().to_vec(),
    };
    let mut tx = waf.new_transaction();
    tx.set_record_setvar_effects(true);
    tx.set_client_addr("127.0.0.1", 40000);
    tx.set_server_addr("127.0.0.1", 443);
    let proto = if rec.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        &rec.http_version
    };
    let _ = tx.process_uri(&rec.uri, &rec.method, proto);
    let mut has_cl = false;
    for (name, value) in &rec.headers {
        if name.eq_ignore_ascii_case("content-length") {
            // The body as recorded, which the dataset may have cut.
            has_cl = true;
            let _ = tx.add_request_header(name, &body.len().to_string());
            continue;
        }
        let _ = tx.add_request_header(name, value);
    }
    if !body.is_empty() && !has_cl {
        let _ = tx.add_request_header("Content-Length", &body.len().to_string());
    }
    let _ = tx.process_request_headers();
    if !body.is_empty() {
        let _ = tx.append_request_body(&body);
    }
    let _ = tx.process_request_body();
    let mut m = Vec::new();
    let mut sem = Vec::new();
    for msg in tx.messages() {
        let Some(id) = msg.rule_id.clone() else {
            continue;
        };
        if matches!(
            id.as_str(),
            "210001" | "210002" | "210003" | "210011" | "210012"
        ) {
            // `... (lang=sql tier=high)`
            let text = msg.msg.as_deref().unwrap_or("");
            if let Some(at) = text.rfind("(lang=") {
                let mut words = text[at + 6..].trim_end_matches(')').split(" tier=");
                if let (Some(lang), Some(tier)) = (words.next(), words.next()) {
                    sem.push((lang.to_string(), tier.to_string()));
                }
            }
        }
        m.push(id);
    }
    // What each rule added to the PL1 score: once for every value it
    // matched.
    let mut points: Vec<(String, i64)> = m.into_iter().map(|id| (id, 0)).collect();
    for e in tx.setvar_effects() {
        let SetVarChange::Increment(n) = e.op else {
            continue;
        };
        if e.collection == "tx" && e.key == "inbound_anomaly_score_pl1" {
            match points.iter_mut().find(|(id, _)| *id == e.rule_id) {
                Some(p) => p.1 += n,
                None => points.push((e.rule_id.clone(), n)),
            }
        }
    }
    let get = |key: &str| {
        tx.tx()
            .get(key)
            .and_then(|v| v.first().map(|s| s.to_string()))
    };
    // Each language's finding (the eval copy of semantic.conf records
    // `tx.semlang_<language>=<tier>`).
    for lang in LANGS {
        if let Some(tier) = get(&format!("semlang_{lang}")) {
            sem.push((lang.to_string(), tier));
        }
    }
    for tier in ["high", "medium", "low"] {
        if get(&format!("semantic_{tier}")).is_some() {
            sem.push(("*".to_string(), tier.to_string()));
        }
    }
    sem.sort();
    sem.dedup();
    let line = Line {
        id: &rec.id,
        source: &rec.source,
        grade: &rec.construct_grade,
        langs: &rec.expected_langs,
        m: points,
        sem,
        incomplete: get("semantic_incomplete"),
        pl1: get("inbound_anomaly_score_pl1")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        body_error: tx.request_body_error().map(str::to_string),
    };
    wafi_common::json::to_string(&line).expect("serialize")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut conf = None;
    let mut eval = None;
    let mut threads = std::thread::available_parallelism().map_or(8, |n| n.get());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--conf" => conf = Some(PathBuf::from(&args[i + 1])),
            "--eval" => eval = Some(PathBuf::from(&args[i + 1])),
            "--threads" => threads = args[i + 1].parse().expect("--threads"),
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    let conf = conf.expect("--conf <rules.conf>");
    let eval = eval.expect("--eval <slice.jsonl[.zst]>");
    holdout::check_path(&eval);
    let waf = ModSecurity::from_file(conf.to_str().expect("UTF-8 path")).expect("rules load");
    let mut child = Command::new("zstd")
        .args(["-dcf", "--quiet"])
        .arg(&eval)
        .stdout(Stdio::piped())
        .spawn()
        .expect("zstd");
    let input = Mutex::new(BufReader::new(child.stdout.take().unwrap()));
    let out = Mutex::new(BufWriter::new(io::stdout()));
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
                        let Ok(rec) = wafi_common::json::from_str::<Record>(line) else {
                            eprintln!("unparsable record");
                            continue;
                        };
                        holdout::check_record(rec.eval_split.as_deref(), &eval);
                        done.push(run(&waf, &rec));
                    }
                    let mut out = out.lock().unwrap();
                    for line in done {
                        writeln!(out, "{line}").unwrap();
                    }
                }
            });
        }
    });
    out.lock().unwrap().flush().unwrap();
    let _ = child.wait();
}
