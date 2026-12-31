//! The same value in another encoding that an application reads alike is
//! judged alike (#201): a value the WAF refuses in one carrier it refuses in
//! all of them. The rules are the gateway's defaults (the CRS and the
//! semantic engine, blocking); the carriers are those of the gate's test
//! (crates/wafi-gateway/tests/it/waf_reencode.rs). No panic either.
//!
//! Parameters (query, form, multipart, JSON: all `ARGS`) are compared with
//! each other, and XML spellings (`XML:/*`) with each other: rules target
//! the two variables differently, so they are compared only in report mode.
//!
//! `WAF_REENCODE_REPORT=<dir>` records each distinct difference there (one
//! file per set of refusing carriers and rules) instead of stopping at it,
//! and compares parameters with XML too.
#![no_main]

#[path = "../../crates/wafi-gateway/tests/it/waf_reencode/carriers.rs"]
mod carriers;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::OnceLock;

use carriers::{CARRIERS, Carrier, FILE_CARRIERS, Req};
use libfuzzer_sys::fuzz_target;
use wafi_core::config::Config;
use wafi_core::scope::ScopeKey;
use wafi_core::security::feeds::Feeds;
use wafi_core::security::policy::Policy;
use wafi_core::security::waf_tuning;
use wafi_core::waf::{RequestHead, Verdict, Waf};
use wafi_http_types::HeaderMap;

/// The rules as the gateway loads them for a proxy site whose policy blocks.
fn waf() -> &'static Waf {
    static WAF: OnceLock<Waf> = OnceLock::new();
    WAF.get_or_init(|| {
        let config = Config::parse(&format!(
            "admin_token_file = \"/unused\"\n\
             [waf]\ncrs = \"{}/../third_party/coreruleset\"\n\
             [[sites]]\nname = \"app\"\nhosts = [\"app.example\"]\n\
             kind = \"proxy\"\nupstreams = [\"http://127.0.0.1:1\"]\n",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the configuration parses");
        let policy =
            Policy::parse("[defaults]\nwaf = { mode = \"block\" }\n").expect("the policy parses");
        let policy =
            Policy::compile(policy, &Feeds::new(None), &config).expect("the policy compiles");
        let tuning = waf_tuning::render(&policy, "").expect("the tuning renders");
        Waf::load(config.waf.as_ref().expect("[waf]"), 1 << 20, &tuning)
            .expect("the gateway's rules load")
    })
}

/// The refusal of `req`, as the gateway asks for it.
fn refusal(req: &Req) -> Option<Verdict> {
    let mut headers = HeaderMap::new();
    headers.insert("host", "app.example".parse().unwrap());
    headers.insert("accept", "*/*".parse().unwrap());
    headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
    if let Some(content_type) = &req.content_type {
        headers.insert("content-type", content_type.parse().unwrap());
        headers.insert("content-length", req.body.len().into());
    }
    let scope = ScopeKey::site("app");
    let head = RequestHead {
        method: if req.content_type.is_some() {
            "POST"
        } else {
            "GET"
        },
        uri: &req.uri,
        version: "HTTP/1.1",
        headers: &headers,
        authority: None,
        peer: "203.0.113.7:5000".parse().unwrap(),
        scope: Some(&scope),
    };
    waf()
        .check_body(&head, &req.body)
        .filter(|v| !v.detect_only)
}

/// The parameter carriers, and the XML ones.
fn families() -> &'static [Vec<Carrier>; 2] {
    static FAMILIES: OnceLock<[Vec<Carrier>; 2]> = OnceLock::new();
    FAMILIES.get_or_init(|| {
        let (xml, parameters) = CARRIERS
            .iter()
            .partition(|(name, _)| name.starts_with("xml"));
        [parameters, xml]
    })
}

/// The carriers tried on every input: each family's usual spelling, and a
/// few others the input chooses.
fn sample<'a>(carriers: &'a [Carrier], seed: u64) -> impl Iterator<Item = &'a Carrier> {
    let usual = ["query", "form", "multipart", "json", "xml", "file"];
    carriers.iter().enumerate().filter_map(move |(i, c)| {
        let chosen = (0..3).any(|k| (seed >> (k * 16)) as usize % carriers.len() == i);
        (chosen || usual.contains(&c.0)).then_some(c)
    })
}

/// Every carrier of `value` refused, or none. `kind` names the relation in a
/// report.
fn alike(kind: &str, carriers: &[Carrier], value: &str, seed: u64) {
    if !sample(carriers, seed).any(|(_, carry)| carry(value).is_some_and(|r| refusal(&r).is_some()))
    {
        return;
    }
    let mut refused = Vec::new();
    let mut passed = Vec::new();
    let mut rules = Vec::new();
    for (name, carry) in carriers {
        let Some(req) = carry(value) else { continue };
        match refusal(&req) {
            Some(v) => {
                refused.push(*name);
                rules.extend(v.rules);
            }
            None => passed.push(*name),
        }
    }
    if passed.is_empty() {
        return;
    }
    rules.sort();
    rules.dedup();
    let difference =
        format!("{kind}\nrules: {rules:?}\nrefused: {refused:?}\npassed: {passed:?}\n");
    let Some(dir) = std::env::var_os("WAF_REENCODE_REPORT") else {
        panic!("judged differently by its encoding:\n{difference}");
    };
    let mut hash = DefaultHasher::new();
    difference.hash(&mut hash);
    let file = std::path::Path::new(&dir).join(format!("{kind}-{:016x}", hash.finish()));
    if !file.exists() {
        let _ = std::fs::write(file.with_extension("value"), value);
        let _ = std::fs::write(file, difference);
    }
}

fuzz_target!(
    // Loaded before the first input (and its timeout).
    init: {
        waf();
    },
    |data: &[u8]| {
        let Ok(value) = std::str::from_utf8(data) else {
            return;
        };
        // Longer values only cost time: the carriers spell each byte alike.
        if value.is_empty() || value.len() > 2048 {
            return;
        }
        let mut hash = DefaultHasher::new();
        value.hash(&mut hash);
        let seed = hash.finish();
        let [parameters, xml] = families();
        alike("parameter", parameters, value, seed);
        alike("xml", xml, value, seed);
        if std::env::var_os("WAF_REENCODE_REPORT").is_some() {
            alike("parameter-and-xml", CARRIERS, value, seed);
        }
        // A file name every spelling of `filename="..."` reads alike.
        if value.len() <= 128 && !value.chars().any(|c| c.is_control() || matches!(c, '"' | '\\')) {
            alike("file-name", FILE_CARRIERS, value, seed);
        }
    }
);
