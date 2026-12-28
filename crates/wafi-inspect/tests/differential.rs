//! The IR's request model against wafi-modsec's own (`RequestData`), on the
//! same requests: the OWASP CRS regression corpus, the ModSecurity v3
//! regression suite's requests (both from `WAFI_TEST_DATA`, AGENTS.md §6;
//! skipped when unset) and generated bodies of every type, each under
//! several configurations. Argument names, values and order, cookies,
//! files, body errors, the limit flags and the multipart flags must be
//! identical: src/v3 is wafi-modsec's model moved here, and this keeps the
//! two equal until wafi-modsec reads through this crate.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use wafi_common::json::Value as Json;
use wafi_inspect::v3::{BodyLimits, XmlArgsMode};
use wafi_inspect::{Config, Ir, Processor, Request, Source};

#[derive(Clone)]
struct Case {
    origin: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn configs() -> Vec<(&'static str, Config)> {
    let base = Config::default();
    vec![
        ("default", base.clone()),
        (
            "v2-json-xml-on",
            Config {
                json_v2_names: true,
                xml_args: XmlArgsMode::On,
                ..base.clone()
            },
        ),
        (
            "xml-onlyargs-unknown-off",
            Config {
                xml_args: XmlArgsMode::OnlyArgs,
                unknown_body_args: false,
                ..base.clone()
            },
        ),
        (
            "limits",
            Config {
                limits: BodyLimits {
                    arguments: Some(3),
                    no_files: Some(40),
                    json_depth: Some(3),
                    argument_separator: Some(b';'),
                    ..BodyLimits::default()
                },
                ..base.clone()
            },
        ),
        (
            "partial",
            Config {
                limits: BodyLimits {
                    no_files: Some(25),
                    no_files_partial: true,
                    ..BodyLimits::default()
                },
                ..base
            },
        ),
    ]
}

fn modsec_mode(mode: XmlArgsMode) -> wafi_modsec::parser::XmlArgsMode {
    match mode {
        XmlArgsMode::Off => wafi_modsec::parser::XmlArgsMode::Off,
        XmlArgsMode::On => wafi_modsec::parser::XmlArgsMode::On,
        XmlArgsMode::OnlyArgs => wafi_modsec::parser::XmlArgsMode::OnlyArgs,
    }
}

/// What both models say about a request, as comparable text.
#[derive(Debug, PartialEq)]
struct Seen {
    args: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    files: Vec<(String, String)>,
    body_error: Option<String>,
    arguments_limit_reached: bool,
    urlencoded_error: bool,
    no_files_skipped: bool,
    multipart: String,
}

fn ours(case: &Case, config: &Config) -> (Seen, Processor) {
    let ir = Ir::new(
        Arc::new(config.clone()),
        Request {
            method: case.method.clone(),
            target: case.uri.clone(),
            protocol: "HTTP/1.1".into(),
            headers: case.headers.clone(),
            body: Bytes::copy_from_slice(&case.body),
            processor: Processor::Auto,
        },
    );
    let m = ir.model();
    let seen = Seen {
        args: ir
            .arguments()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        cookies: ir
            .values_from(Source::Cookie)
            .map(|v| (v.name.clone(), v.text.clone()))
            .collect(),
        files: m
            .files
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body_error: m.body_error.clone(),
        arguments_limit_reached: m.arguments_limit_reached,
        urlencoded_error: m.urlencoded_error,
        no_files_skipped: m.no_files_skipped,
        multipart: format!("{:?}", m.multipart),
    };
    (seen, ir.processor())
}

fn theirs(case: &Case, config: &Config, processor: Processor) -> Seen {
    let mut r = wafi_modsec::variables::RequestData::new();
    let l = &config.limits;
    r.limits = wafi_modsec::variables::BodyLimits {
        arguments: l.arguments,
        no_files: l.no_files,
        no_files_partial: l.no_files_partial,
        json_depth: l.json_depth,
        response_json_depth: l.response_json_depth,
        argument_separator: l.argument_separator,
    };
    r.set_method(&case.method);
    r.set_protocol("HTTP/1.1");
    r.set_uri(&case.uri);
    for (n, v) in &case.headers {
        r.add_header(n, v);
    }
    if config.body_access && !case.body.is_empty() {
        r.append_body(&case.body);
        let ct = case
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.trim_matches([' ', '\t']).to_string())
            .unwrap_or_default();
        match processor {
            Processor::Urlencoded => r.parse_form_body(),
            Processor::Multipart => {
                r.parse_multipart_body(&ct);
            }
            Processor::Json => {
                let _ = r.parse_json_body(config.json_v2_names);
            }
            Processor::Xml => {
                let _ = r.parse_xml_body(modsec_mode(config.xml_args));
            }
            Processor::Auto => {
                if config.unknown_body_args {
                    r.parse_form_body();
                }
            }
            Processor::Ndjson | Processor::None => unreachable!("filtered"),
        }
    }
    Seen {
        args: r
            .all_args()
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        cookies: r
            .cookies
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        files: r
            .files
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body_error: r.body_error.clone(),
        arguments_limit_reached: r.arguments_limit_reached,
        urlencoded_error: r.urlencoded_error,
        no_files_skipped: r.no_files_skipped,
        multipart: format!("{:?}", r.multipart),
    }
}

/// What a corpus exercised: comparisons, and how many had arguments, body
/// arguments, cookies, a body error, multipart flags.
#[derive(Debug, Default)]
struct Coverage {
    compared: usize,
    with_args: usize,
    with_body: usize,
    with_cookies: usize,
    with_error: usize,
    multipart: usize,
}

/// Compare every case under every configuration.
fn compare(cases: &[Case]) -> Coverage {
    let mut cov = Coverage::default();
    let mut compared = 0;
    let mut failures = Vec::new();
    for case in cases {
        for (label, config) in configs() {
            let (ours, processor) = ours(case, &config);
            if matches!(processor, Processor::Ndjson | Processor::None) {
                continue;
            }
            let theirs = theirs(case, &config, processor);
            compared += 1;
            cov.with_args += usize::from(!ours.args.is_empty());
            cov.with_body += usize::from(!case.body.is_empty() && !ours.args.is_empty());
            cov.with_cookies += usize::from(!ours.cookies.is_empty());
            cov.with_error += usize::from(ours.body_error.is_some());
            cov.multipart += usize::from(ours.multipart != "None");
            if ours != theirs {
                failures.push(format!(
                    "{} [{label}, {processor:?}]\n  ours:   {ours:?}\n  theirs: {theirs:?}",
                    case.origin
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {compared} differ; first:\n{}",
        failures.len(),
        failures
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    cov.compared = compared;
    cov
}

fn header_list(v: Option<&Json>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(Json::Object(map)) = v {
        for (k, v) in map.iter() {
            let text = match v {
                Json::String(s) => s.clone(),
                other => other.to_string(),
            };
            out.push((k.clone(), text));
        }
    }
    out
}

fn body_of(v: Option<&Json>, join: &str) -> Vec<u8> {
    match v {
        Some(Json::String(s)) => s.clone().into_bytes(),
        Some(Json::Array(lines)) => lines
            .iter()
            .map(|l| match l {
                Json::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(join)
            .into_bytes(),
        _ => Vec::new(),
    }
}

fn files_under(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            files_under(&p, ext, out);
        } else if p.extension().is_some_and(|x| x == ext) {
            out.push(p);
        }
    }
}

fn test_data() -> Option<PathBuf> {
    std::env::var_os("WAFI_TEST_DATA").map(PathBuf::from)
}

#[test]
fn the_crs_regression_corpus() {
    let Some(data) = test_data() else {
        eprintln!("WAFI_TEST_DATA unset: skipped");
        return;
    };
    let mut files = Vec::new();
    files_under(&data.join("crs-tests/tests/regression"), "yaml", &mut files);
    assert!(!files.is_empty(), "no CRS corpus under {}", data.display());
    let mut cases = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let Ok(doc) = wafi_common::yaml::to_json(&text) else {
            continue;
        };
        let Json::Object(doc) = doc else { continue };
        let Some(Json::Array(tests)) = doc.get("tests") else {
            continue;
        };
        for t in tests {
            let Some(Json::Array(stages)) = t.get("stages") else {
                continue;
            };
            for (i, stage) in stages.iter().enumerate() {
                let Some(input) = stage.get("input") else {
                    continue;
                };
                if input.get("encoded_request").is_some() {
                    continue;
                }
                let s = |k: &str, d: &str| match input.get(k) {
                    Some(Json::String(s)) => s.clone(),
                    _ => d.to_string(),
                };
                cases.push(Case {
                    origin: format!(
                        "{}#{}.{i}",
                        f.file_name().unwrap().to_string_lossy(),
                        t.get("test_id").map(|v| v.to_string()).unwrap_or_default()
                    ),
                    method: s("method", "GET"),
                    uri: s("uri", "/"),
                    headers: header_list(input.get("headers")),
                    body: body_of(input.get("data"), "\r\n"),
                });
            }
        }
    }
    let cov = compare(&cases);
    eprintln!("CRS corpus: {} requests, identical: {cov:?}", cases.len());
    assert!(cases.len() > 4000, "{} requests", cases.len());
    assert!(
        cov.with_body > 1000 && cov.with_cookies > 100 && cov.with_error > 10,
        "{cov:?}"
    );
}

#[test]
fn the_modsecurity_regression_suite_requests() {
    let Some(data) = test_data() else {
        eprintln!("WAFI_TEST_DATA unset: skipped");
        return;
    };
    let mut files = Vec::new();
    files_under(
        &data.join("modsecurity/test/test-cases"),
        "json",
        &mut files,
    );
    assert!(!files.is_empty());
    let mut cases = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let Ok(doc) = wafi_common::json::from_str::<Json>(&text) else {
            continue;
        };
        let list = match doc {
            Json::Array(list) => list,
            other => vec![other],
        };
        for (i, t) in list.iter().enumerate() {
            let Some(req) = t.get("request") else {
                continue;
            };
            let s = |k: &str, d: &str| match req.get(k) {
                Some(Json::String(s)) => s.clone(),
                _ => d.to_string(),
            };
            cases.push(Case {
                origin: format!("{}#{i}", f.file_name().unwrap().to_string_lossy()),
                method: s("method", "GET"),
                uri: s("uri", "/"),
                headers: header_list(req.get("headers")),
                body: body_of(req.get("body"), "\n"),
            });
        }
    }
    let cov = compare(&cases);
    eprintln!(
        "ModSecurity suite: {} requests, identical: {cov:?}",
        cases.len()
    );
    assert!(cases.len() > 500, "{} requests", cases.len());
    assert!(cov.with_body > 100 && cov.multipart > 50, "{cov:?}");
}

/// A small deterministic generator (xorshift), so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[(self.next() % items.len() as u64) as usize]
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        const ALPHABET: &[u8] = b"aZ09 =&;%+\"'<>{}[]:,.\\/\r\n\t\x00\xc3\xa9\xff#?@-_";
        (0..n)
            .map(|_| ALPHABET[(self.next() % ALPHABET.len() as u64) as usize])
            .collect()
    }
}

#[test]
fn generated_bodies_of_every_type() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut cases = Vec::new();
    for i in 0..3000 {
        let kind = i % 6;
        let (ct, body): (String, Vec<u8>) = match kind {
            0 => {
                let mut b = Vec::new();
                for _ in 0..(rng.next() % 8) {
                    b.extend(rng.bytes(4));
                    b.push(b'=');
                    b.extend(rng.bytes(6));
                    b.push(*b"&;".get((rng.next() % 2) as usize).unwrap());
                }
                ("application/x-www-form-urlencoded".into(), b)
            }
            1 => {
                let key = rng.pick(&["a", "b.c", "", "x y", "\u{e9}"]);
                let v = rng.pick(&[
                    "1",
                    "\"s\"",
                    "[1,\"x\",{\"k\":null}]",
                    "{\"n\":{\"m\":true}}",
                    "\"\\u0041\\n\"",
                ]);
                let tail = rng.pick(&["", "}", ",", "]", " trailing"]);
                (
                    "application/json".into(),
                    format!("{{\"{key}\":{v}}}{tail}").into_bytes(),
                )
            }
            2 => {
                let t = rng.pick(&[
                    "<a>x</a>",
                    "<a b=\"1\"><c>2</c><c>3</c></a>",
                    "<a><![CDATA[<x>]]></a>",
                    "<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>",
                    "<a>&lt;&#65;</a>",
                ]);
                ("application/xml".into(), t.as_bytes().to_vec())
            }
            3 => {
                let boundary = rng.pick(&["b", "----x", "\"q\""]);
                let bare = boundary.trim_matches('"');
                let mut b = Vec::new();
                for p in 0..(1 + rng.next() % 3) {
                    b.extend(
                        format!("--{bare}\r\nContent-Disposition: form-data; name=\"f{p}\"")
                            .into_bytes(),
                    );
                    if rng.next() % 3 == 0 {
                        b.extend(b"; filename=\"x.txt\"");
                    }
                    b.extend(b"\r\n\r\n");
                    b.extend(rng.bytes(8));
                    b.extend(b"\r\n");
                }
                if rng.next() % 4 != 0 {
                    b.extend(format!("--{bare}--\r\n").into_bytes());
                }
                (format!("multipart/form-data; boundary={boundary}"), b)
            }
            4 => (
                rng.pick(&["text/plain", "application/octet-stream", ""])
                    .into(),
                rng.bytes(30),
            ),
            _ => ("application/x-www-form-urlencoded".into(), rng.bytes(60)),
        };
        let mut headers = vec![("Host".to_string(), "h".to_string())];
        if !ct.is_empty() {
            headers.push(("Content-Type".into(), ct));
        }
        if i % 5 == 0 {
            headers.push((
                "Cookie".into(),
                String::from_utf8_lossy(&rng.bytes(20)).into_owned(),
            ));
        }
        let q =
            String::from_utf8_lossy(&rng.bytes(12)).replace(['#', ' ', '\r', '\n', '\t', '\0'], "");
        cases.push(Case {
            origin: format!("generated #{i}"),
            method: "POST".into(),
            uri: format!("/p?{q}"),
            headers,
            body,
        });
    }
    let cov = compare(&cases);
    eprintln!("generated: identical: {cov:?}");
    assert!(cov.compared >= 3000 * 5);
    assert!(
        cov.with_body > 5000 && cov.with_error > 500 && cov.multipart > 1000,
        "{cov:?}"
    );
}
