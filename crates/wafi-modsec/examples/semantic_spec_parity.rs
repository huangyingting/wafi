//! Parity of the declarative pilot (`wafi_semantic::declarative`, specs in
//! `crates/wafi-semantic/specs/`) against the hand-written `ldap` and `xpath`
//! analysers (docs/waf/declarative-engine.md §7).
//!
//! Both run on exactly the same inputs: every field `semantic_eval` extracts
//! with the production `wafi_inspect::model::RequestData` parser, raw and
//! decoded (`wafi_semantic::decode`, default budgets). A request counts for an
//! analyser when any of its values has a finding at Medium or above.
//!
//!   cargo run --release -p wafi-modsec --example semantic_spec_parity -- \
//!     --slice <train slice .jsonl.zst> [--class ldap|xpath] [--threads N] \
//!     [--diff-out diffs.jsonl] [--limit N]
//!   cargo run --release -p wafi-modsec --example semantic_spec_parity -- \
//!     --values <one payload a line>
//!
//! `--dump-values <file>` also writes every field value (and decoded variant)
//! it judged, as a 4-byte little-endian length and the bytes, for
//! `wafi-semantic`'s `spec_cost` example (instructions per value).
//!
//! Train data only: it stops on `locked_holdout` data (`common/holdout.rs`).

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use wafi_inspect::model::{RequestData, XmlArgsMode};
use wafi_semantic::decode::{decode_variants_with_profile, DecodeConfig};
use wafi_semantic::profile::ByteProfile;
use wafi_semantic::{AnalysisOutcome, Tier};

#[path = "common/holdout.rs"]
mod holdout;

#[derive(Debug, Deserialize)]
struct EvalRecord {
    id: String,
    #[serde(default)]
    attack_class: String,
    #[serde(default)]
    orig_class: String,
    #[serde(default)]
    eval_split: Option<String>,
    method: String,
    uri: String,
    #[serde(default = "http11")]
    http_version: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_b64: Option<String>,
}

fn http11() -> String {
    "HTTP/1.1".to_string()
}

fn inspectable_header(lower: &str) -> bool {
    matches!(
        lower,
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
    ) || (lower.starts_with("x-")
        && !matches!(
            lower,
            "x-requested-with" | "x-csrf-token" | "x-xsrf-token" | "x-content-type-options"
        ))
}

/// The fields `semantic_eval` inspects with LDAP and XPath enabled.
fn fields(rec: &EvalRecord) -> Vec<Vec<u8>> {
    let mut req = RequestData::new();
    req.set_method(&rec.method);
    req.set_protocol(&rec.http_version);
    req.set_uri(&rec.uri);
    let mut ct = String::new();
    for (k, v) in &rec.headers {
        if k.eq_ignore_ascii_case("content-type") && ct.is_empty() {
            ct = v.clone();
        }
        req.add_header(k, v);
    }
    let body: Vec<u8> = match &rec.body_b64 {
        Some(b) => wafi_common::base64::decode(b.as_bytes()).unwrap_or_default(),
        None => rec.body.as_bytes().to_vec(),
    };
    if !body.is_empty() {
        req.append_body(&body);
        let l = ct.to_ascii_lowercase();
        if l.contains("multipart/form-data") {
            let _ = req.parse_multipart_body(&ct);
        } else if l.contains("application/json") || l.contains("+json") {
            let _ = req.parse_json_body(false);
        } else if l.contains("xml") {
            let _ = req.parse_xml_body(XmlArgsMode::Off);
        } else if l.contains("application/x-www-form-urlencoded") {
            req.parse_form_body();
        } else {
            match body.iter().copied().find(|b| !b.is_ascii_whitespace()) {
                Some(b'{' | b'[') => {
                    let _ = req.parse_json_body(false);
                }
                Some(b'<') => {
                    let _ = req.parse_xml_body(XmlArgsMode::Off);
                }
                _ if body.contains(&b'=') && !body.contains(&b'<') => req.parse_form_body(),
                _ => {}
            }
        }
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    if !req.path.is_empty() && req.path != "/" {
        out.push(req.path.as_bytes().to_vec());
    }
    for (k, v) in req.args_get.iter() {
        out.push(k.as_bytes().to_vec());
        out.push(v.as_bytes().to_vec());
    }
    let mut structured = false;
    for (k, v) in req.args_post.iter() {
        structured = true;
        out.push(k.as_bytes().to_vec());
        out.push(v.as_bytes().to_vec());
    }
    for (_, v) in req.xml.iter() {
        structured = true;
        out.push(v.as_bytes().to_vec());
    }
    for (_, v) in req.multipart_filenames.iter() {
        structured = true;
        out.push(v.as_bytes().to_vec());
    }
    if !req.body.is_empty() && !structured {
        out.push(req.body[..req.body.len().min(256 * 1024)].to_vec());
    }
    for (k, v) in req.cookies.iter() {
        out.push(k.as_bytes().to_vec());
        out.push(v.as_bytes().to_vec());
    }
    for (k, v) in req.headers.iter() {
        if inspectable_header(&k.to_ascii_lowercase()) {
            out.push(v.as_bytes().to_vec());
        }
    }
    out.retain(|v| !v.is_empty());
    out
}

/// One language's verdict on a request, for the old and the new analyser.
#[derive(Default, Clone)]
struct Pair {
    old: Option<(Tier, &'static str)>,
    new: Option<(Tier, &'static str)>,
    old_incomplete: bool,
    new_incomplete: bool,
    /// A value on which they differ (raw or decoded).
    diff_value: Option<Vec<u8>>,
}

fn better(cur: &mut Option<(Tier, &'static str)>, out: &AnalysisOutcome) {
    if let Some(f) = &out.finding {
        if f.tier >= Tier::Medium && cur.is_none_or(|(t, _)| f.tier > t) {
            *cur = Some((f.tier, f.construct));
        }
    }
}

fn judge_value(v: &[u8], pairs: &mut [Pair; 2]) {
    let profile = ByteProfile::of(v);
    let olds = [
        wafi_semantic::ldap::inspect_with_profile(v, &profile),
        wafi_semantic::xpath::inspect_with_profile(v, &profile),
    ];
    // Both languages together, as the engine would run them: one gate and
    // one literal scan (declarative::inspect_all).
    let mut news: [AnalysisOutcome; 2] = Default::default();
    let presence = wafi_semantic::declarative::Presence::of(v);
    wafi_semantic::declarative::inspect_all(v, &presence, |lang, o| match lang {
        wafi_semantic::Language::Ldap => news[0] = o,
        wafi_semantic::Language::XPath => news[1] = o,
        _ => {}
    });
    for (i, p) in pairs.iter_mut().enumerate() {
        let n = std::mem::take(&mut news[i]);
        let o = &olds[i];
        better(&mut p.old, o);
        better(&mut p.new, &n);
        p.old_incomplete |= o.incomplete.is_some();
        p.new_incomplete |= n.incomplete.is_some();
        let om = o.finding.as_ref().is_some_and(|f| f.tier >= Tier::Medium);
        let nm = n.finding.as_ref().is_some_and(|f| f.tier >= Tier::Medium);
        if om != nm && p.diff_value.is_none() {
            // The value around the finding (values can be long).
            let span = o
                .finding
                .as_ref()
                .filter(|_| om)
                .or(n.finding.as_ref())
                .map_or(0..v.len(), |f| f.span.clone());
            let from = span.start.saturating_sub(80);
            let to = (span.end + 80).min(v.len());
            p.diff_value = Some(v[from..to].to_vec());
        }
    }
}

static DUMP: Mutex<Option<File>> = Mutex::new(None);

fn dump_value(v: &[u8]) {
    if let Some(f) = DUMP.lock().unwrap().as_mut() {
        let _ = f.write_all(&(v.len() as u32).to_le_bytes());
        let _ = f.write_all(v);
    }
}

fn judge(values: &[Vec<u8>], decode: &DecodeConfig) -> [Pair; 2] {
    let mut pairs: [Pair; 2] = Default::default();
    for v in values {
        dump_value(v);
        judge_value(v, &mut pairs);
        let profile = ByteProfile::of(v);
        for var in decode_variants_with_profile(v, &profile, decode).variants {
            dump_value(&var.bytes);
            judge_value(&var.bytes, &mut pairs);
        }
    }
    pairs
}

#[derive(Default, Clone, Copy)]
struct Count {
    old: u64,
    new: u64,
    both: u64,
    old_high: u64,
    new_high: u64,
    /// No finding but an incomplete notice.
    old_inc: u64,
    new_inc: u64,
}

#[derive(Serialize)]
struct Diff<'a> {
    id: &'a str,
    lang: &'a str,
    old: String,
    new: String,
    value: String,
}

fn fmt(v: Option<(Tier, &str)>) -> String {
    v.map_or("-".into(), |(t, c)| format!("{} {c}", t.as_str()))
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut slice: Option<PathBuf> = None;
    let mut values: Option<PathBuf> = None;
    let mut class: Option<String> = None;
    let mut threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut diff_out: Option<PathBuf> = None;
    let mut limit = usize::MAX;
    let mut dump: Option<PathBuf> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--slice" => slice = args.next().map(PathBuf::from),
            "--values" => values = args.next().map(PathBuf::from),
            "--class" => class = args.next(),
            "--threads" => threads = args.next().and_then(|n| n.parse().ok()).unwrap_or(1),
            "--diff-out" => diff_out = args.next().map(PathBuf::from),
            "--dump-values" => dump = args.next().map(PathBuf::from),
            "--limit" => {
                limit = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(usize::MAX)
            }
            _ => {
                eprintln!("unknown argument {a}");
                std::process::exit(2);
            }
        }
    }
    let decode = DecodeConfig::default();
    if let Some(p) = &dump {
        *DUMP.lock().unwrap() = Some(File::create(p)?);
    }
    let names = ["ldap", "xpath"];
    let mut counts = [Count::default(); 2];
    let mut total = 0u64;
    let diffs = Mutex::new(Vec::<String>::new());

    let tally = |id: &str, pairs: &[Pair; 2], counts: &mut [Count; 2]| {
        for (i, p) in pairs.iter().enumerate() {
            let c = &mut counts[i];
            c.old += p.old.is_some() as u64;
            c.new += p.new.is_some() as u64;
            c.both += (p.old.is_some() && p.new.is_some()) as u64;
            c.old_high += p.old.is_some_and(|(t, _)| t == Tier::High) as u64;
            c.new_high += p.new.is_some_and(|(t, _)| t == Tier::High) as u64;
            c.old_inc += (p.old.is_none() && p.old_incomplete) as u64;
            c.new_inc += (p.new.is_none() && p.new_incomplete) as u64;
            if p.old.is_some() != p.new.is_some() {
                let d = Diff {
                    id,
                    lang: names[i],
                    old: fmt(p.old),
                    new: fmt(p.new),
                    value: String::from_utf8_lossy(&p.diff_value.clone().unwrap_or_default()[..])
                        .chars()
                        .take(600)
                        .collect(),
                };
                if let Ok(s) = wafi_common::json::to_string(&d) {
                    diffs.lock().unwrap().push(s);
                }
            }
        }
    };

    if let Some(path) = values {
        let f = BufReader::new(File::open(&path)?);
        for (n, line) in f.lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            total += 1;
            let pairs = judge(&[line.into_bytes()], &decode);
            tally(&format!("line:{}", n + 1), &pairs, &mut counts);
        }
    } else if let Some(path) = slice {
        holdout::check_path(&path);
        let path = path.as_path();
        let (tx, rx) = mpsc::sync_channel::<Vec<String>>(64);
        let rx = Mutex::new(rx);
        let (rtx, rrx) = mpsc::channel::<(String, [Pair; 2])>();
        let class = class.clone();
        std::thread::scope(|s| -> io::Result<()> {
            for _ in 0..threads.max(1) {
                let rx = &rx;
                let rtx = rtx.clone();
                let class = class.clone();
                let decode = &decode;
                s.spawn(move || loop {
                    let batch = match rx.lock().unwrap().recv() {
                        Ok(b) => b,
                        Err(_) => break,
                    };
                    for line in batch {
                        let Ok(rec) = wafi_common::json::from_str::<EvalRecord>(&line) else {
                            continue;
                        };
                        holdout::check_record(rec.eval_split.as_deref(), path);
                        if let Some(c) = &class {
                            let hay = format!("{} {}", rec.attack_class, rec.orig_class)
                                .to_ascii_lowercase();
                            if !hay.contains(c.as_str()) {
                                continue;
                            }
                        }
                        let pairs = judge(&fields(&rec), decode);
                        let _ = rtx.send((rec.id, pairs));
                    }
                });
            }
            drop(rtx);
            let reader = s.spawn(move || -> io::Result<()> {
                let mut child = Command::new("zstd")
                    .arg("-dc")
                    .arg(path)
                    .stdout(Stdio::piped())
                    .spawn()?;
                let out = child
                    .stdout
                    .take()
                    .ok_or_else(|| io::Error::other("zstd"))?;
                let mut batch = Vec::with_capacity(256);
                for line in BufReader::with_capacity(1 << 20, out).lines().take(limit) {
                    batch.push(line?);
                    if batch.len() == 256 {
                        let _ = tx.send(std::mem::take(&mut batch));
                    }
                }
                if !batch.is_empty() {
                    let _ = tx.send(batch);
                }
                drop(tx);
                let _ = child.kill();
                let _ = child.wait();
                Ok(())
            });
            for (id, pairs) in rrx {
                total += 1;
                tally(&id, &pairs, &mut counts);
            }
            reader.join().unwrap_or(Ok(()))
        })?;
    } else {
        eprintln!("--slice or --values required");
        std::process::exit(2);
    }

    println!("requests {total}");
    println!("lang   hand-written(M+/H)   pilot(M+/H)   both   only-hand   only-pilot   incomplete-no-finding(hand/pilot)");
    for (i, c) in counts.iter().enumerate() {
        println!(
            "{:<6} {:>8} / {:<8} {:>8} / {:<8} {:>6} {:>10} {:>11}   {} / {}",
            names[i],
            c.old,
            c.old_high,
            c.new,
            c.new_high,
            c.both,
            c.old - c.both,
            c.new - c.both,
            c.old_inc,
            c.new_inc
        );
    }
    if let Some(p) = diff_out {
        let mut f = File::create(Path::new(&p))?;
        for d in diffs.into_inner().unwrap() {
            writeln!(f, "{d}")?;
        }
    }
    Ok(())
}
