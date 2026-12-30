//! Evaluation harness for `wafi-semantic`: reads one payload per line from a
//! file or stdin and prints per-language match counts, construct breakdown,
//! and throughput.
//!
//! Usage:
//!   cargo run --release -p wafi-semantic --example eval -- [--decode] [--tier low|medium|high] [--langs sql,xss,...] [file]

use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::time::Instant;
use wafi_semantic::{Config, Engine, Language, LanguageSet, Tier};

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config = Config::default();
    let mut file_path: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--decode" => config = config.with_decode(),
            "--tier" => {
                let v = args.next().expect("--tier requires low|medium|high");
                config.min_tier = Tier::parse(&v).expect("invalid --tier");
            }
            "--langs" => {
                let v = args.next().expect("--langs requires comma-separated list");
                let mut set = LanguageSet::EMPTY;
                for item in v.split(',') {
                    if !item.trim().is_empty() {
                        set = set.with(Language::parse(item).expect("unknown language"));
                    }
                }
                config.languages = set;
            }
            other if !other.starts_with('-') => file_path = Some(other.to_string()),
            other => panic!("unknown argument: {other}"),
        }
    }

    let engine = Engine::new(config);
    let reader: Box<dyn BufRead> = match file_path {
        Some(path) => Box::new(io::BufReader::new(
            std::fs::File::open(&path).expect("open input file"),
        )),
        None => Box::new(io::BufReader::new(io::stdin())),
    };

    let mut total = 0usize;
    let mut matched = 0usize;
    let mut by_lang: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut by_construct: BTreeMap<&'static str, usize> = BTreeMap::new();

    let start = Instant::now();
    for line in reader.lines() {
        let line = line.expect("read line");
        total += 1;
        if let Some(df) = engine.detect(line.as_bytes()) {
            matched += 1;
            *by_lang.entry(df.language.as_str()).or_insert(0) += 1;
            *by_construct.entry(df.finding.construct).or_insert(0) += 1;
        }
    }
    let elapsed = start.elapsed();
    let pct = if total > 0 {
        (matched as f64) * 100.0 / (total as f64)
    } else {
        0.0
    };
    let us_per_val = if total > 0 {
        elapsed.as_secs_f64() * 1e6 / (total as f64)
    } else {
        0.0
    };
    println!(
        "total={total} matched={matched} ({pct:.2}%) elapsed={elapsed:.2?} ({us_per_val:.2} us/val)"
    );
    for (lang, count) in by_lang {
        println!("  lang {lang}: {count}");
    }
    for (construct, count) in by_construct {
        println!("  construct {construct}: {count}");
    }
}
