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
    let request = Request {
        method: case.method.clone(),
        target: case.uri.clone(),
        protocol: "HTTP/1.1".into(),
        headers: case.headers.clone(),
        body: Bytes::copy_from_slice(&case.body),
        processor: Processor::Auto,
    };
    let ir = Ir::new(Arc::new(config.clone()), &request);
    let m = ir.model();
    let seen = Seen {
        args: ir
            .arguments()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        cookies: ir
            .values_from(Source::Cookie)
            .map(|v| (v.name.to_string(), v.text.to_string()))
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
    if config.body_access {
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

/// The WAF engine configured as `config`, with one rule counting `ARGS`
/// into `tx.args` and one matching a body error. (Its matched data keeps one
/// record a rule, so it cannot list the arguments; the names and values are
/// compared at the request-model level.)
fn engine(config: &Config) -> wafi_modsec::ModSecurity {
    let mut rules = String::from("SecRuleEngine On\nSecRequestBodyAccess On\n");
    if config.json_v2_names {
        rules.push_str("SecJsonArgNames V2\n");
    }
    match config.xml_args {
        XmlArgsMode::On => rules.push_str("SecParseXmlIntoArgs On\n"),
        XmlArgsMode::OnlyArgs => rules.push_str("SecParseXmlIntoArgs OnlyArgs\n"),
        XmlArgsMode::Off => {}
    }
    if !config.unknown_body_args {
        rules.push_str("SecRequestBodyUnknownArgs Off\n");
    }
    let l = &config.limits;
    if let Some(n) = l.arguments {
        rules.push_str(&format!("SecArgumentsLimit {n}\n"));
    }
    if let Some(n) = l.no_files {
        rules.push_str(&format!("SecRequestBodyNoFilesLimit {n}\n"));
    }
    if l.no_files_partial {
        rules.push_str("SecRequestBodyLimitAction ProcessPartial\n");
    }
    if let Some(n) = l.json_depth {
        rules.push_str(&format!("SecRequestBodyJsonDepthLimit {n}\n"));
    }
    if let Some(sep) = l.argument_separator {
        rules.push_str(&format!("SecArgumentSeparator {}\n", sep as char));
    }
    rules.push_str(
        "SecRule &ARGS \"@ge 0\" \"id:9,phase:2,pass,nolog,setvar:'tx.args=%{MATCHED_VAR}'\"\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:5,phase:2,pass,log\"\n",
    );
    wafi_modsec::ModSecurity::from_string(&rules).expect("rules load")
}

/// How many arguments, and whether a body error, the WAF's transaction
/// finds: its own Content-Type routing, then its parsers.
fn through_waf(case: &Case, waf: &wafi_modsec::ModSecurity) -> (usize, bool) {
    let mut tx = waf.new_transaction();
    tx.process_uri(&case.uri, &case.method, "HTTP/1.1").unwrap();
    for (n, v) in &case.headers {
        let _ = tx.add_request_header(n, v);
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(&case.body).unwrap();
    tx.process_request_body().unwrap();
    let args = tx
        .tx()
        .values("args")
        .first()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let error = tx.matched_rules().iter().any(|id| id == "5");
    (args, error)
}

/// Whether the transaction routes this request as one plain Content-Type
/// (where its request-model calls are reproducible here); several headers
/// or commas, quotes, comments in one are compared through the engine only.
fn plainly_routed(case: &Case) -> bool {
    let cts: Vec<&str> = case
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .collect();
    cts.len() <= 1
        && !cts
            .iter()
            .any(|ct| ct.bytes().any(|b| matches!(b, b',' | b'"' | b'(' | b'\\')))
}

/// Whether the transaction treats the request's Content-Type as ambiguous
/// or malformed (a body error it adds on top of the request model's).
fn ambiguous(case: &Case, config: &Config) -> bool {
    let request = Request {
        method: case.method.clone(),
        target: case.uri.clone(),
        protocol: "HTTP/1.1".into(),
        headers: case.headers.clone(),
        body: Bytes::new(),
        processor: Processor::Auto,
    };
    Ir::new(Arc::new(config.clone()), &request).content_type_ambiguous()
}

/// Compare every case under every configuration.
fn compare(cases: &[Case]) -> Coverage {
    let mut cov = Coverage::default();
    let mut compared = 0;
    let mut failures = Vec::new();
    let configs: Vec<_> = configs()
        .into_iter()
        .map(|(label, config)| {
            let waf = engine(&config);
            (label, config, waf)
        })
        .collect();
    for case in cases {
        for (label, config, waf) in &configs {
            let (ours, processor) = ours(case, config);
            if matches!(processor, Processor::Ndjson | Processor::None) {
                continue;
            }
            // Through the whole transaction: routing and parsers.
            let (waf_args, waf_error) = through_waf(case, waf);
            if ours.args.len() != waf_args || ours.body_error.is_some() != waf_error {
                failures.push(format!(
                    "{} [{label}, {processor:?}, transaction]\n  ours:   {} arguments {:?}, error {:?}\n  theirs: {waf_args} arguments, error {waf_error}",
                    case.origin,
                    ours.args.len(),
                    ours.args,
                    ours.body_error
                ));
            }
            if !plainly_routed(case) || ambiguous(case, config) {
                compared += 1;
                continue;
            }
            let theirs = theirs(case, config, processor);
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

/// Seeds for [`mutated_edge_cases_of_every_type`]: Content-Type headers (in
/// order, several when a request sends several) and a body, chosen for the
/// corners the parsers handle specially: multipart boundaries (quoted,
/// folded, upper case, in several headers), LF-only lines, preambles,
/// folded part headers, `filename*`, transfer encodings, NUL bytes, a missing
/// final boundary, nested parts; JSON duplicates, NUL after a key, depth,
/// big numbers, lone surrogates, a BOM, trailing bytes; XML processing
/// instructions with odd targets, DOCTYPE and entities, namespaces, mixed
/// text, CDATA, unclosed tags; urlencoded NUL, bad escapes, empty names,
/// separators, PHP-style names.
fn seeds() -> Vec<(Vec<&'static str>, &'static str)> {
    const MP: &str = "multipart/form-data; boundary=b";
    vec![
        (
            vec!["application/json"],
            "{\"f\":0.0,\"g\":1.50,\"h\":1e2,\"k\"\0:\"v\",\"1\":\"payload\"}",
        ),
        (
            vec!["application/json"],
            "{\"a\0:\":\"x\",\"1\":\"payload\",\"z\":0.0}",
        ),
        (
            vec!["application/json"],
            "[0.0,-0.0,1.0e0,{\"k\":\"v\"\0,\"z\":1}]",
        ),
        (
            vec!["text/plain; boundary=x", MP],
            "--x\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\no\r\n--x--\r\n--b\r\nContent-Disposition: form-data; name=\"mp\"\r\n\r\nm\r\n--b--\r\n",
        ),
        (
            vec![MP, "application/json; boundary=x"],
            "--x\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\no\r\n--x--\r\n--b\r\nContent-Disposition: form-data; name=\"mp\"\r\n\r\nm\r\n--b--\r\n",
        ),
        (
            vec![
                "text/plain; boundary=\"q\"",
                "multipart/form-data; boundary=\"b\"",
            ],
            "--q\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--q--\r\n--b\r\nContent-Disposition: form-data; name=\"y\"\r\n\r\n2\r\n--b--\r\n",
        ),
        (
            vec![MP],
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n",
        ),
        (
            vec!["multipart/form-data; boundary=\"a;b,c\""],
            "--a;b,c\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--a;b,c--\r\n",
        ),
        (
            vec![MP],
            "--b\nContent-Disposition: form-data; name=\"lf\"\n\nonly LF\n--b--\n",
        ),
        (
            vec![MP],
            "preamble text\r\n--b\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\nx\r\n--b--\r\nepilogue",
        ),
        (
            vec![MP],
            "--b\r\nContent-Disposition: form-data;\r\n name=\"folded\"\r\n\r\nx\r\n--b--\r\n",
        ),
        (
            vec![MP],
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''na%C3%AFve.txt\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\na=3Db\r\n--b--\r\n",
        ),
        (
            vec![MP],
            "--b\r\nconten\0-extra: x\r\nContent-Disposition: form-da\0a; name=\"field1\"\r\n\r\n<script>\r\n--b--\r\n",
        ),
        (
            vec![MP],
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--b--\r\n",
        ),
        (
            vec![MP],
            "--b\r\nContent-Disposition: form-data; name=\"cut\"\r\n\r\nno final boundary",
        ),
        (
            vec![MP],
            "--b\r\nContent-Disposition: form-data; name=\"n\"\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\nContent-Disposition: attachment; filename=\"i.txt\"\r\n\r\ninner\r\n--c--\r\n--b--\r\n",
        ),
        (
            vec!["text/plain", MP],
            "--b\r\nContent-Disposition: form-data; name=\"two\"\r\n\r\nheaders\r\n--b--\r\n",
        ),
        (
            vec![MP, "text/plain"],
            "--b\r\nContent-Disposition: form-data; name=\"two\"\r\n\r\nheaders\r\n--b--\r\n",
        ),
        (
            vec!["multipart/form-data; boundary=b, text/plain"],
            "--b\r\nContent-Disposition: form-data; name=\"folded\"\r\n\r\nct\r\n--b--\r\n",
        ),
        (
            vec!["multipart/form-data; BOUNDARY = b"],
            "--b\r\nContent-Disposition: form-data; name=\"case\"\r\n\r\nx\r\n--b--\r\n",
        ),
        (
            vec!["multipart/form-data; x=\"unclosed; boundary=\"real\""],
            "--real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP\r\n--real--\r\n",
        ),
        (
            vec!["multipart/form-data; boundary=b; boundary=c"],
            "--c\r\nContent-Disposition: form-data; name=\"dup\"\r\n\r\nx\r\n--c--\r\n--b\r\nContent-Disposition: form-data; name=\"dup2\"\r\n\r\ny\r\n--b--\r\n",
        ),
        (
            vec!["application/json"],
            "{\"a\":1,\"a\":2,\"b\":{\"c\":[1,{\"d\":\"e\"}]}}",
        ),
        (vec!["application/json"], "{\"k\"\0:\"<script>\"}"),
        (vec!["application/json"], "[[[[[[[[[[1]]]]]]]]]]"),
        (
            vec!["application/json"],
            "{\"n\":1e999,\"m\":-0,\"o\":123456789012345678901234567890}",
        ),
        (
            vec!["application/json"],
            "{\"s\":\"\\ud800 lone\",\"t\":\"\\u0000\",\"u\":\"\u{e9}\"}",
        ),
        (vec!["application/json"], "\u{feff}{\"bom\":true}"),
        (vec!["application/json"], "[{\"x\":1},{\"x\":2},[]]"),
        (vec!["application/json"], "{\"\":\"\"}  garbage"),
        (vec!["application/json; charset=utf-8"], "{\"trunc\":[1,2"),
        (vec!["application/xml"], "<?x><q>1</q>?><a>t</a>"),
        (vec!["application/xml"], "<?x ><q>1</q>?><a>t</a>"),
        (
            vec!["text/xml"],
            "<?xml version=\"1.0\"?><a b=\"&lt;&amp;\">x</a>",
        ),
        (
            vec!["application/xml"],
            "<!DOCTYPE a [<!ENTITY e \"v\"><!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&e;&x;</a>",
        ),
        (
            vec!["application/soap+xml"],
            "<n:a xmlns:n=\"u\" n:b=\"1\">t<n:c>y</n:c>z</n:a>",
        ),
        (
            vec!["application/xml"],
            "<a><!-- c --><![CDATA[<x>]]><b>unclosed</a>",
        ),
        (
            vec!["application/x-www-form-urlencoded"],
            "a=%00&b=%zz&c=+&=v&&d;e=f&g=%u0041",
        ),
        (
            vec!["application/x-www-form-urlencoded"],
            "a[b]=1&a[]=2&a.c=3&a c=4&a%5Bd%5D=5",
        ),
        (
            vec!["application/x-www-form-urlencoded; charset=x"],
            "x=1&x=1&x=2&y",
        ),
        (vec![], "no=content&type=given"),
        (vec!["text/plain"], "line one\nkey=value\n"),
    ]
}

/// Seeds whose corner needs scale: enough decoy boundaries to exhaust the
/// multipart salvage's probe limit (upper-case `BOUNDARY=`, decoys in
/// non-multipart headers, quoted decoys before a shadowed quoted boundary,
/// RFC 2231 `boundary*0`/`*1` after decoy headers), and enough
/// strict-parsed floats before a NUL to drain the JSON salvage's room.
fn scaled_seeds() -> Vec<(Vec<String>, Vec<u8>)> {
    let part = |b: &str| {
        format!("--{b}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--{b}--\r\n")
            .into_bytes()
    };
    let upper: Vec<String> = (1..=32).map(|i| format!("BOUNDARY=U{i}")).collect();
    let quoted: Vec<String> = (1..=32).map(|i| format!("boundary=\"qd{i};x\"")).collect();
    let mut plain: Vec<String> = (0..35)
        .map(|i| format!("text/plain; boundary=np{i}"))
        .collect();
    plain.push("multipart/form-data; boundary=MP_REAL".into());
    let mut decoys: Vec<String> = (0..20)
        .map(|i| format!("multipart/form-data; boundary=d{i}; boundary=e{i}"))
        .collect();
    decoys.push("multipart/form-data; boundary*0=R2231_; boundary*1=REAL".into());
    let floats: Vec<String> = (0..500).map(|i| format!("\"f{i}\":0.0")).collect();
    vec![
        (
            vec![format!(
                "multipart/form-data; {}; boundary=REAL_LC; BOUNDARY=TAIL",
                upper.join("; ")
            )],
            part("REAL_LC"),
        ),
        (plain, part("MP_REAL")),
        (
            vec![format!(
                "multipart/form-data; {}; a=\"unclosed; boundary=\"real;b\"; boundary=tail",
                quoted.join("; ")
            )],
            part("real;b"),
        ),
        (decoys, part("R2231_REAL")),
        (
            vec!["application/json".into()],
            format!("{{{},\"password\0:\"v\"}}", floats.join(",")).into_bytes(),
        ),
    ]
}

/// Every seed, then thousands of mutations of them (bytes inserted,
/// deleted, duplicated or truncated, ASCII case flipped), under every
/// configuration: wafi-modsec's parsers and the copy in src/v3 must agree on
/// each. This is the alarm for a change to one that the other lacks (the
/// WAF's parsers are fixed often), and it needs no test data.
#[test]
fn mutated_edge_cases_of_every_type() {
    const SPECIAL: &[u8] = b"\r\n\0\"';,=&%{}[]<>:\\- \t\xc3\xa9\xff";
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut seeds: Vec<(Vec<String>, Vec<u8>)> = seeds()
        .into_iter()
        .map(|(cts, body)| {
            let cts = cts.into_iter().map(str::to_string).collect();
            (cts, body.as_bytes().to_vec())
        })
        .collect();
    seeds.extend(scaled_seeds());
    let mut cases = Vec::new();
    for round in 0..120 {
        for (s, (cts, body)) in seeds.iter().enumerate() {
            let mut body = body.clone();
            if round > 0 {
                for _ in 0..(1 + rng.next() % 3) {
                    let at = if body.is_empty() {
                        0
                    } else {
                        (rng.next() as usize) % body.len()
                    };
                    match rng.next() % 5 {
                        0 => body.insert(at, SPECIAL[(rng.next() as usize) % SPECIAL.len()]),
                        1 if !body.is_empty() => {
                            let end = (at + 1 + (rng.next() as usize) % 6).min(body.len());
                            body.drain(at..end);
                        }
                        2 if !body.is_empty() => {
                            let end = (at + 1 + (rng.next() as usize) % 12).min(body.len());
                            let piece = body[at..end].to_vec();
                            body.splice(at..at, piece);
                        }
                        3 => body.truncate(at),
                        _ => {
                            if let Some(b) = body.get_mut(at) {
                                if b.is_ascii_alphabetic() {
                                    *b ^= 0x20;
                                }
                            }
                        }
                    }
                }
            }
            let mut headers = vec![("Host".to_string(), "h".to_string())];
            for ct in cts {
                headers.push(("Content-Type".into(), ct.clone()));
            }
            if round % 7 == 0 {
                headers.push(("Cookie".into(), "a=1; b=%00; =c; d".into()));
            }
            cases.push(Case {
                origin: format!("seed {s}, round {round}"),
                method: "POST".into(),
                uri: "/p?q=1&r=%zz".into(),
                headers,
                body,
            });
        }
    }
    let cov = compare(&cases);
    eprintln!("mutated: {} requests, identical: {cov:?}", cases.len());
    assert!(cov.compared >= cases.len() * 4, "{cov:?}");
    assert!(cov.with_error > 1000 && cov.multipart > 2000, "{cov:?}");
}

/// The IR's choice of body processor from `Content-Type` against the WAF
/// engine's own (`REQBODY_PROCESSOR` after the request body phase), over
/// variants of every type: case, parameters, spaces and comments,
/// structured suffixes, several headers, types no processor takes. The
/// argument comparisons above take the IR's choice as given; this checks
/// the choice.
#[test]
fn the_body_processor_is_chosen_as_the_waf_chooses_it() {
    use wafi_modsec::ModSecurity;
    let waf = ModSecurity::from_string(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule REQBODY_PROCESSOR \"@streq URLENCODED\" \"id:1,phase:2,pass,log\"\n\
         SecRule REQBODY_PROCESSOR \"@streq MULTIPART\" \"id:2,phase:2,pass,log\"\n\
         SecRule REQBODY_PROCESSOR \"@streq JSON\" \"id:3,phase:2,pass,log\"\n\
         SecRule REQBODY_PROCESSOR \"@streq XML\" \"id:4,phase:2,pass,log\"\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:5,phase:2,pass,log\"",
    )
    .unwrap();
    let bases = [
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=b",
        "application/json",
        "application/xml",
        "text/xml",
        "application/soap+xml",
        "application/problem+json",
        "text/json",
        "application/x-ndjson",
        "text/plain",
        "application/octet-stream",
        "application/x-www-form-urlencoded-x",
        "application/x-www-form-urlencoded+json",
        "application/jsonx",
        "",
    ];
    let shapes: [fn(&str) -> String; 8] = [
        |b| b.to_string(),
        |b| b.to_ascii_uppercase(),
        |b| format!("  {b}"),
        |b| format!("{b}; charset=utf-8"),
        |b| format!("{b} ;charset=x"),
        |b| format!("{b}\t"),
        |b| format!("(c) {b}"),
        |b| format!("{b}(c)"),
    ];
    let mut cases: Vec<Vec<String>> = Vec::new();
    for b in bases {
        for shape in shapes {
            cases.push(vec![shape(b)]);
        }
    }
    for a in bases {
        for b in [
            "text/plain",
            "multipart/form-data; boundary=b",
            "application/json",
        ] {
            cases.push(vec![a.to_string(), b.to_string()]);
        }
    }
    let config = Arc::new(Config::default());
    let mut failures = Vec::new();
    for cts in &cases {
        let mut headers = vec![("Host".to_string(), "h".to_string())];
        for ct in cts {
            headers.push(("Content-Type".to_string(), ct.clone()));
        }
        let request = Request {
            method: "POST".into(),
            target: "/".into(),
            protocol: "HTTP/1.1".into(),
            headers: headers.clone(),
            body: Bytes::from_static(b"a=1"),
            processor: Processor::Auto,
        };
        let ir = Ir::new(config.clone(), &request);
        let our_error = ir.model().body_error.is_some();
        let ours = match ir.processor() {
            Processor::Urlencoded => "1",
            Processor::Multipart => "2",
            Processor::Json => "3",
            Processor::Xml => "4",
            Processor::Auto | Processor::Ndjson | Processor::None => "",
        };
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        for (n, v) in &headers {
            tx.add_request_header(n, v).unwrap();
        }
        tx.add_request_header("Content-Length", "3").unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"a=1").unwrap();
        tx.process_request_body().unwrap();
        let theirs = tx
            .matched_rules()
            .iter()
            .find(|id| ["1", "2", "3", "4"].contains(&id.as_str()))
            .cloned()
            .unwrap_or_default();
        let their_error = tx.matched_rules().iter().any(|id| id == "5");
        // NDJSON is the IR's own processor (the WAF has none): its parse
        // errors are its own.
        let our_error = if ir.processor() == Processor::Ndjson {
            ir.content_type_ambiguous()
        } else {
            our_error
        };
        if ours != theirs || our_error != their_error {
            failures.push(format!(
                "{cts:?}: ours {ours:?} (error {our_error}), the WAF's {theirs:?} (error {their_error})"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}
