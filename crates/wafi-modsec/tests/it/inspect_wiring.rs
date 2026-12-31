//! The inspection IR (crates/wafi-inspect) and the WAF engine's transaction
//! read requests through the same parsers (wafi-inspect's `model`, moved
//! there from this crate so there is one copy). This checks that both read
//! paths stay wired to them: on generated bodies of every type, under
//! several configurations, the IR's argument list is the transaction's
//! `ARGS` (names, values, order) and both report the same body error; and
//! both choose the same body processor for the same Content-Type headers.

use std::sync::Arc;

use bytes::Bytes;
use wafi_inspect::model::{BodyLimits, XmlArgsMode};
use wafi_inspect::{Config, Ir, Processor, Request};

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

/// The WAF engine configured as `config`, with one rule matching a body
/// error (the arguments are read with `Transaction::arguments`).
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
    rules.push_str("SecRule REQBODY_ERROR \"!@eq 0\" \"id:5,phase:2,pass,log\"\n");
    wafi_modsec::ModSecurity::from_string(&rules).expect("rules load")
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

/// The IR's arguments and body error against the transaction's, for every
/// case under every configuration.
fn compare(cases: &[Case]) -> usize {
    let configs: Vec<_> = configs()
        .into_iter()
        .map(|(label, config)| {
            let waf = engine(&config);
            (label, config, waf)
        })
        .collect();
    let mut compared = 0;
    let mut failures = Vec::new();
    for case in cases {
        for (label, config, waf) in &configs {
            let request = Request {
                method: case.method.clone(),
                target: case.uri.clone(),
                protocol: "HTTP/1.1".into(),
                headers: case.headers.clone(),
                body: Bytes::copy_from_slice(&case.body),
                processor: Processor::Auto,
            };
            let ir = Ir::new(Arc::new(config.clone()), &request);
            if matches!(ir.processor(), Processor::Ndjson | Processor::None) {
                continue;
            }
            let ours: Vec<(String, String)> = ir
                .arguments()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect();
            let our_error = ir.model().body_error.is_some();
            let mut tx = waf.new_transaction();
            tx.process_uri(&case.uri, &case.method, "HTTP/1.1").unwrap();
            for (n, v) in &case.headers {
                let _ = tx.add_request_header(n, v);
            }
            tx.process_request_headers().unwrap();
            tx.append_request_body(&case.body).unwrap();
            tx.process_request_body().unwrap();
            let theirs: Vec<(String, String)> = tx
                .arguments()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect();
            let their_error = tx.matched_rules().iter().any(|id| id == "5");
            compared += 1;
            if ours != theirs || our_error != their_error {
                failures.push(format!(
                    "{} [{label}]\n  IR:          {ours:?} (error {our_error})\n  transaction: {theirs:?} (error {their_error})",
                    case.origin
                ));
            }
            // Parse once: an IR adopting the transaction's model
            // (`Ir::with_model`) lists every value as the IR's own parse.
            let values = |ir: &Ir<'_>| -> Vec<(String, String, String)> {
                ir.values()
                    .map(|v| {
                        (
                            format!("{:?}", v.source),
                            v.name.to_string(),
                            v.text.to_string(),
                        )
                    })
                    .collect()
            };
            let adopted =
                Ir::with_model(Arc::new(config.clone()), &request, tx.into_request_model());
            if values(&adopted) != values(&ir) || adopted.model().body_error.is_some() != our_error
            {
                failures.push(format!(
                    "{} [{label}]: the adopted model differs\n  IR:      {:?}\n  adopted: {:?}",
                    case.origin,
                    values(&ir),
                    values(&adopted)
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
    compared
}

#[test]
fn the_ir_reads_the_arguments_the_transaction_reads() {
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
                    "\"p=1&q=%27+\\\"&\"",
                ]);
                let tail = rng.pick(&["", "}", ",", "]", " trailing"]);
                // Under a type no processor takes, the document is sniffed
                // (RequestData::parse_unknown_body)
                let ct = rng.pick(&["application/json", "application/json", "text/plain", ""]);
                (ct.into(), format!("{{\"{key}\":{v}}}{tail}").into_bytes())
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
    let compared = compare(&cases);
    assert!(compared >= 3000 * 4, "{compared}");
}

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

/// A request that sends a code point of the stand-ins' range (U+F780 to
/// U+F7FF, `EF 9E xx` / `EF 9F xx`: wafi_inspect::bytes) in a cookie and in
/// the target: the IR and the transaction both keep it as the stand-ins of
/// its three bytes, so both list the same cookies and arguments, and each
/// reads back as the bytes the request sent. (The inspect_ir fuzz target
/// once fed its bare model the text unescaped and saw the two differ.)
#[test]
fn stand_in_code_points_the_request_sends_read_back_as_its_bytes() {
    let waf = engine(&Config::default());
    // The fuzz target's input: the Cookie header is the lossy text of
    // `ef ef 9e 9b 9b 9b 9b`, U+FFFD U+F79B U+FFFD U+FFFD U+FFFD.
    let cookie = String::from_utf8_lossy(b"\xef\xef\x9e\x9b\x9b\x9b\x9b").into_owned();
    let target = "/p?k\u{F79B}=v\u{F7A0}";
    let headers = vec![
        ("Host".to_string(), "h".to_string()),
        ("Cookie".to_string(), format!("{cookie}; s=\u{F780}x")),
    ];
    let request = Request {
        method: "GET".into(),
        target: target.into(),
        protocol: "HTTP/1.1".into(),
        headers: headers.clone(),
        body: Bytes::new(),
        processor: Processor::Auto,
    };
    let ir = Ir::new(Arc::new(Config::default()), &request);
    let mut tx = waf.new_transaction();
    tx.process_uri(target, "GET", "HTTP/1.1").unwrap();
    for (n, v) in &headers {
        tx.add_request_header(n, v).unwrap();
    }
    tx.process_request_headers().unwrap();
    let model = tx.into_request_model();
    let ours: Vec<_> = ir.model().cookies.iter().collect();
    let theirs: Vec<_> = model.cookies.iter().collect();
    assert_eq!(ours, theirs);
    let bytes = |s: &str| wafi_inspect::bytes::request_bytes(s).into_owned();
    let sent: Vec<_> = ours.iter().map(|(n, v)| (bytes(n), bytes(v))).collect();
    assert!(
        sent.contains(&(cookie.as_bytes().to_vec(), Vec::new())),
        "{ours:?}"
    );
    assert!(
        sent.contains(&(b"s".to_vec(), "\u{F780}x".as_bytes().to_vec())),
        "{ours:?}"
    );
    let args: Vec<_> = ir.arguments().map(|(n, v)| (bytes(n), bytes(v))).collect();
    assert_eq!(
        args,
        [(
            "k\u{F79B}".as_bytes().to_vec(),
            "v\u{F7A0}".as_bytes().to_vec()
        )]
    );
    assert_eq!(
        ir.model().args_get.iter().collect::<Vec<_>>(),
        model.args_get.iter().collect::<Vec<_>>()
    );
}
