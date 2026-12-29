//! The IR's values per body type and decoder, its budgets, and hostile
//! inputs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use wafi_inspect::model::{BodyLimits, XmlArgsMode};
use wafi_inspect::{Config, Decoding, Ir, Processor, Request, Source};

fn request(target: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
    Request {
        method: if body.is_empty() { "GET" } else { "POST" }.into(),
        target: target.into(),
        protocol: "HTTP/1.1".into(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body: Bytes::copy_from_slice(body),
        processor: Processor::Auto,
    }
}

fn ir_with(config: Config, req: Request) -> Ir<'static> {
    Ir::new(Arc::new(config), Box::leak(Box::new(req)))
}

fn ir(target: &str, headers: &[(&str, &str)], body: &[u8]) -> Ir<'static> {
    ir_with(Config::default(), request(target, headers, body))
}

fn args(ir: &Ir) -> Vec<(String, String)> {
    ir.arguments()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn query_cookies_and_headers() {
    let ir = ir(
        "/p?a=1&b=%3Cx%3E&a=2&flag",
        &[("Host", "x"), ("Cookie", "s=abc; t =v; lone")],
        b"",
    );
    assert_eq!(
        args(&ir),
        pairs(&[("a", "1"), ("a", "2"), ("b", "<x>"), ("flag", "")])
    );
    let cookies: Vec<_> = ir
        .values_from(Source::Cookie)
        .map(|v| (v.name, v.text))
        .collect();
    assert!(cookies.contains(&("s", "abc")));
    assert!(cookies.contains(&("t ", "v")) && cookies.contains(&("t", "v")));
    assert!(cookies.contains(&("", "lone")));
    let headers: Vec<_> = ir.values_from(Source::Header).map(|v| v.name).collect();
    assert_eq!(headers, ["Host", "Cookie"]);
    assert_eq!(ir.processor(), Processor::Auto);
}

#[test]
fn every_body_type() {
    let form = ir(
        "/",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        b"x=1&y=a+b",
    );
    assert_eq!(form.processor(), Processor::Urlencoded);
    assert_eq!(args(&form), pairs(&[("x", "1"), ("y", "a b")]));
    assert!(
        form.values()
            .filter(|v| v.source.is_argument())
            .all(|v| v.source == Source::Form)
    );

    let json = ir(
        "/",
        &[("Content-Type", "application/json")],
        br#"{"u":{"n":"bob"},"t":["a","b"]}"#,
    );
    assert_eq!(
        args(&json),
        pairs(&[("json.u.n", "bob"), ("json.t.0", "a"), ("json.t.1", "b")])
    );
    let v2 = ir_with(
        Config {
            json_v2_names: true,
            ..Config::default()
        },
        request(
            "/",
            &[("Content-Type", "application/json")],
            br#"{"u":{"n":"bob"},"t":["a"]}"#,
        ),
    );
    assert_eq!(args(&v2), pairs(&[("u.n", "bob"), ("t.t", "a")]));

    let xml_body = b"<order><item id=\"7\">widget</item></order>";
    let xml_off = ir("/", &[("Content-Type", "application/xml")], xml_body);
    assert_eq!(xml_off.processor(), Processor::Xml);
    assert!(args(&xml_off).is_empty(), "SecParseXmlIntoArgs Off");
    let xml_on = ir_with(
        Config {
            xml_args: XmlArgsMode::On,
            ..Config::default()
        },
        request("/", &[("Content-Type", "text/xml")], xml_body),
    );
    assert_eq!(
        args(&xml_on),
        pairs(&[("xml.order.item.@id", "7"), ("xml.order.item", "widget")])
    );

    let mp = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nfile\r\n--b--\r\n";
    let multipart = ir(
        "/",
        &[("Content-Type", "multipart/form-data; boundary=b")],
        mp,
    );
    assert_eq!(args(&multipart), pairs(&[("a", "one")]));
    let a = multipart.values().find(|v| v.name == "a").unwrap();
    assert_eq!(a.source, Source::Multipart);
    let span = a.span().expect("a slice of the body");
    assert_eq!(&mp[span], b"one");

    let nd = ir(
        "/",
        &[("Content-Type", "application/x-ndjson")],
        b"{\"a\":1}\n\n{\"b\":[\"x\"]}\n",
    );
    assert_eq!(nd.processor(), Processor::Ndjson);
    assert_eq!(args(&nd).len(), 0, "NDJSON lines are not ARGS");
    let lines: Vec<_> = nd
        .values_from(Source::Ndjson)
        .map(|v| (v.name, v.text))
        .collect();
    assert_eq!(lines, [("ndjson.0.a", "1"), ("ndjson.1.b.0", "x")]);

    // A type no processor takes is read as a form (SecRequestBodyUnknownArgs
    // On) or not at all (Off).
    let plain = ir("/", &[("Content-Type", "text/plain")], b"k=v");
    assert_eq!(args(&plain), pairs(&[("k", "v")]));
    let plain_off = ir_with(
        Config {
            unknown_body_args: false,
            ..Config::default()
        },
        request("/", &[("Content-Type", "text/plain")], b"k=v"),
    );
    assert!(args(&plain_off).is_empty());
}

#[test]
fn decoded_variants_profiles_and_marks() {
    let ir = ir("/?q=%253Cscript%253E&b=JHtqbmRpOmxkYXA6Ly94L2F9", &[], b"");
    let budget = ir.config().decode;
    let q = ir.values().find(|v| v.name == "q").unwrap();
    assert_eq!(q.text, "%3Cscript%3E");
    assert!(
        q.decoded(&budget)
            .iter()
            .any(|v| v.bytes == b"<script>" && v.path == [Decoding::Url])
    );
    let b = ir.values().find(|v| v.name == "b").unwrap();
    assert!(
        b.decoded(&budget)
            .iter()
            .any(|v| v.bytes == b"${jndi:ldap://x/a}" && v.path == [Decoding::Base64])
    );
    assert!(q.profile().has(wafi_inspect::profile::Class::Percent));
    assert!(!q.marked(3));
    q.mark(3);
    q.mark(100);
    assert!(q.marked(3) && q.marked(100) && !q.marked(4));
}

#[test]
fn limits_apply_as_in_the_waf() {
    let limited = Config {
        limits: BodyLimits {
            arguments: Some(3),
            ..BodyLimits::default()
        },
        ..Config::default()
    };
    let ir = ir_with(
        limited,
        request(
            "/?a=1&b=2",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"c=3&d=4&e=5",
        ),
    );
    assert_eq!(args(&ir).len(), 3, "query and body share SecArgumentsLimit");
    assert!(ir.model().arguments_limit_reached);
    assert!(ir.model().body_error.is_some());
}

#[test]
fn hostile_bodies_stay_bounded_and_linear() {
    // Deep JSON: the depth limit stops it with a body error.
    let deep = format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000));
    let t = Instant::now();
    let ir1 = ir(
        "/",
        &[("Content-Type", "application/json")],
        deep.as_bytes(),
    );
    assert!(ir1.value_count() < 10);
    assert!(ir1.model().body_error.is_some());
    // Many values: linear in their number.
    let mut times = Vec::new();
    for n in [20_000usize, 40_000] {
        let body: String = (0..n).map(|i| format!("k{i}=v&")).collect();
        let t = Instant::now();
        let ir = ir(
            "/",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            body.as_bytes(),
        );
        assert_eq!(args(&ir).len(), n);
        let budget = ir.config().decode;
        for v in ir.values() {
            let _ = v.decoded(&budget);
            let _ = v.profile();
        }
        times.push(t.elapsed());
    }
    assert!(
        times[1] < times[0] * 4 + Duration::from_millis(50),
        "{times:?}"
    );
    // A gzip bomb inside a value: the inflation budget caps it.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut gz, &vec![b'a'; 20 << 20]).unwrap();
    let bomb = gz.finish().unwrap();
    let ir2 = ir("/", &[("Content-Type", "application/octet-stream")], &bomb);
    let budget = ir2.config().decode;
    let total: usize = ir2
        .values()
        .flat_map(|v| v.decoded(&budget).iter().map(|x| x.bytes.len()))
        .sum();
    assert!(total <= 16 * (budget.max_bytes + 4 * bomb.len()), "{total}");
    assert!(t.elapsed() < Duration::from_secs(20));
}

#[test]
fn issue126_malformed_bodies_flag_error_and_salvage_values() {
    // F-E14-1: NUL byte in multipart part header name still exposes field1.
    let mp = b"--real\r\ncontent-disposition: form-data; name=\"_charset_\"\r\n\r\nutf-8\r\n\
               --real\r\ncontent-disposition: form-data; name=\"field1\"\r\n\
               Content-Type: text/plain;charset=UTF-8\r\n\
               content-transfer-encoding: Binary\r\n\
               conten\x00-extra: something\r\n\r\n\
               <script>alert(document.cookie)</script>\r\n--real--";
    let mp_ir = ir(
        "/multipart",
        &[("Content-Type", "multipart/form-data; boundary=real")],
        mp,
    );
    assert!(mp_ir.model().body_error.is_some());
    assert!(
        mp_ir
            .values_from(Source::Multipart)
            .any(|v| v.name == "field1"
                && v.text.contains("<script>alert(document.cookie)</script>"))
    );

    // F-E14-2: NUL between JSON key and colon, replacing quote, or inside key.
    for body in [
        b"{\"field1\"\x00:\"<script>alert(document.cookie)</script>\"}".as_slice(),
        b"{\"field1\x00:\"<script>alert(document.cookie)</script>\"}",
        b"{\"f\x00eld1\":\"<script>alert(document.cookie)</script>\"}",
    ] {
        let j_ir = ir("/json", &[("Content-Type", "application/json")], body);
        assert!(j_ir.model().body_error.is_some());
        assert!(
            j_ir.values_from(Source::Json)
                .any(|v| v.text.contains("<script>alert(document.cookie)</script>")),
            "JSON salvage missed payload for {body:?}"
        );
    }

    // XML: DTD internal subset and Pass-35 HTML5 bogus-comment PI `<?x>`.
    // With default `SecParseXmlIntoArgs Off`, salvaged nodes populate `model().xml`
    // (`XML:/*`); with `XmlArgsMode::On`, they also populate `values_from(Source::Xml)`.
    for body in [
        br#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE BOOK [<!ENTITY writer "hi">]><BOOK><field1>&gt;<!--c-->&writer;' and 1=1 --</field1></BOOK>"#.as_slice(),
        br#"<?x><q>' OR 1=1 --</q>?><root/>"#,
    ] {
        let x_off = ir("/xml", &[("Content-Type", "application/xml")], body);
        assert!(x_off.model().body_error.is_some());
        assert!(
            x_off.model().xml.iter().any(|(_, v)| v.contains("1=1 --")),
            "XML salvage missed XML:/* node for {body:?}"
        );

        let x_on = ir_with(
            Config {
                xml_args: XmlArgsMode::On,
                ..Config::default()
            },
            request("/xml", &[("Content-Type", "application/xml")], body),
        );
        assert!(x_on.model().body_error.is_some());
        assert!(
            x_on.values_from(Source::Xml)
                .any(|v| v.text.contains("1=1 --")),
            "XML salvage missed Source::Xml value for {body:?}"
        );
    }

    // NDJSON: malformed line with NUL salvages AND does not drop later lines.
    let nd = b"{\"field1\"\x00:\"<script>alert(1)</script>\"}\n{\"ok\":\"' OR 1=1 --\"}\n";
    let nd_ir = ir("/nd", &[("Content-Type", "application/x-ndjson")], nd);
    assert!(nd_ir.model().body_error.is_some());
    let nd_vals: Vec<_> = nd_ir
        .values_from(Source::Ndjson)
        .map(|v| (v.name, v.text))
        .collect();
    assert!(
        nd_vals
            .iter()
            .any(|(n, v)| n.starts_with("ndjson.0.") && v.contains("<script>alert(1)</script>")),
        "missing salvaged line 0: {nd_vals:?}"
    );
    assert!(
        nd_vals
            .iter()
            .any(|(n, v)| *n == "ndjson.1.ok" && *v == "' OR 1=1 --"),
        "missing line 1 after malformed line 0: {nd_vals:?}"
    );
}

#[test]
fn json_salvage_pass2_budget_and_multipart_spans_stay_linear() {
    // Alert #6: Pass-2 JSON salvage with `\x00:` key and thousands of repeated
    // deep keys must respect the argument budget and stay fast (no O(N*D) clones).
    let mut body = b"{\"trigger\x00:\"1\"".to_vec();
    body.extend_from_slice(b",\"deep\":");
    for i in 0..40 {
        body.extend_from_slice(format!("{{\"k{i}_{}\":", "x".repeat(40)).as_bytes());
    }
    body.push(b'[');
    for i in 0..2000 {
        if i > 0 {
            body.push(b',');
        }
        body.extend_from_slice(b"\"v\"");
    }
    body.push(b']');
    body.extend_from_slice(&[b'}'; 41]);
    let t = Instant::now();
    let j_ir = ir("/json", &[("Content-Type", "application/json")], &body);
    assert!(j_ir.model().body_error.is_some());
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "JSON salvage Pass-2 took {:?}",
        t.elapsed()
    );

    // Alert #12: Ir::spans() with many multipart fields stays O(N) and maps spans accurately.
    let mut mp = Vec::new();
    for i in 0..2000 {
        mp.extend_from_slice(
            format!("--b\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nval{i}\r\n")
                .as_bytes(),
        );
    }
    mp.extend_from_slice(b"--b--\r\n");
    let mp_ir = ir(
        "/mp",
        &[("Content-Type", "multipart/form-data; boundary=b")],
        &mp,
    );
    let t = Instant::now();
    let mut count = 0usize;
    for v in mp_ir.values_from(Source::Multipart) {
        let span = v.span().expect("multipart value must have body span");
        assert_eq!(&mp[span], v.text.as_bytes());
        count += 1;
    }
    assert_eq!(count, 2000);
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "multipart span lookup took {:?}",
        t.elapsed()
    );

    // Pass-38 Alert #14: Empty fields, same-name file uploads, and
    // transfer-decoded multipart fields must stay 1-to-1 aligned with spans.
    let tricky_mp = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"x\"; filename=\"f.bin\"\r\n\r\nFILE_BYTES\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"x\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU0VDUkVU\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nREAL_FIELD\r\n",
        "--b--\r\n"
    )
    .as_bytes();
    let tricky_ir = ir(
        "/mp",
        &[("Content-Type", "multipart/form-data; boundary=b")],
        tricky_mp,
    );
    let vals: Vec<_> = tricky_ir.values_from(Source::Multipart).collect();
    assert_eq!(vals.len(), 4);
    assert_eq!(vals[0].text, "");
    assert_eq!(vals[0].span(), None, "empty field must have None span");
    assert_eq!(vals[1].text, "U0VDUkVU");
    assert_eq!(&tricky_mp[vals[1].span().unwrap()], b"U0VDUkVU");
    assert_eq!(vals[2].text, "SECRET");
    assert_eq!(&tricky_mp[vals[2].span().unwrap()], b"U0VDUkVU");
    assert_eq!(vals[3].text, "REAL_FIELD");
    assert_eq!(&tricky_mp[vals[3].span().unwrap()], b"REAL_FIELD");

    // Pass-39 Alert #13: Interleaved duplicate field names (`a`, `b`, `a`) are
    // grouped by key in `HashMapCollection`; spans must follow the same key order.
    let interleaved_mp = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nALPHA_1\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nBETA_ONLY\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nALPHA_2_LONG\r\n",
        "--b--\r\n"
    )
    .as_bytes();
    let inter_ir = ir(
        "/mp",
        &[("Content-Type", "multipart/form-data; boundary=b")],
        interleaved_mp,
    );
    let ivals: Vec<_> = inter_ir.values_from(Source::Multipart).collect();
    assert_eq!(ivals.len(), 3);
    for v in &ivals {
        let span = v.span().expect("interleaved field must have body span");
        assert_eq!(
            &interleaved_mp[span],
            v.text.as_bytes(),
            "span misaligned for field {:?} value {:?}",
            v.name,
            v.text
        );
    }
    assert_eq!(ivals[0].text, "ALPHA_1");
    assert_eq!(ivals[1].text, "ALPHA_2_LONG");
    assert_eq!(ivals[2].text, "BETA_ONLY");
}

#[test]
fn pua_standin_codepoints_preserve_utf8_and_with_model_keeps_processor() {
    use wafi_inspect::decode::{DecodeBudget, Decoding};

    // Alert 8: literal U+F780 in query and header must round-trip as valid UTF-8
    // bytes (`EF 9E 80`) and never corrupt embedded JSON decoding.
    let json_val = "{\"a\":\"\u{F780}\",\"q\":\"<script>\"}";
    let pua_ir = ir(&format!("/?j={json_val}"), &[("X-Custom", json_val)], b"");
    let q = pua_ir
        .values_from(Source::Query)
        .find(|v| v.name == "j")
        .unwrap();
    assert_eq!(q.bytes().as_ref(), json_val.as_bytes());
    assert!(
        q.decoded(&DecodeBudget::default())
            .iter()
            .any(|v| v.path == [Decoding::Json]
                && String::from_utf8_lossy(&v.bytes).contains("<script>"))
    );
    let h = pua_ir
        .values_from(Source::Header)
        .find(|v| v.name == "X-Custom")
        .unwrap();
    assert_eq!(h.bytes().as_ref(), json_val.as_bytes());
    assert!(
        h.decoded(&DecodeBudget::default())
            .iter()
            .any(|v| v.path == [Decoding::Json]
                && String::from_utf8_lossy(&v.bytes).contains("<script>"))
    );

    // Alert 9: Ir::with_model with model.body_processor == "" (unknown type parsed
    // as form args by Transaction) must NOT leave Ir::processor as Processor::Ndjson.
    let req = request(
        "/nd",
        &[("Content-Type", "application/x-ndjson")],
        b"payload=UNION+SELECT+1",
    );
    let mut model = wafi_inspect::model::RequestData::new();
    model.set_method("POST");
    model.set_uri("/nd");
    model.add_header("content-type", "application/x-ndjson");
    model.append_body(&req.body);
    model.parse_form_body_with_limit(false);
    // Transaction leaves `body_processor` empty when no body processor matched.
    assert_eq!(model.body_processor, "");
    let adopted = Ir::with_model(Arc::new(Config::default()), &req, model);
    assert_eq!(adopted.processor(), Processor::Auto);
    assert!(
        adopted
            .values_from(Source::Form)
            .any(|v| v.name == "payload" && v.text == "UNION SELECT 1"),
        "adopted model lost form values under application/x-ndjson"
    );
    assert!(
        adopted
            .arguments()
            .any(|(name, val)| name == "payload" && val == "UNION SELECT 1"),
        "adopted model lost form arguments under application/x-ndjson"
    );
}

#[test]
fn ndjson_shares_argument_limit_budget_and_charset_checks() {
    // Query args + multi-line NDJSON share one SecArgumentsLimit and stop early.
    let limited = Config {
        limits: BodyLimits {
            arguments: Some(4),
            ..BodyLimits::default()
        },
        ..Config::default()
    };
    let mut many_lines = Vec::new();
    for i in 0..10_000 {
        many_lines.extend_from_slice(format!("{{\"k\":{i}}}\n").as_bytes());
    }
    let nd_lim = ir_with(
        limited,
        request(
            "/?q=1",
            &[("Content-Type", "application/x-ndjson")],
            &many_lines,
        ),
    );
    assert_eq!(nd_lim.values_from(Source::Ndjson).count(), 3);
    assert!(nd_lim.model().arguments_limit_reached);
    assert!(nd_lim.model().body_error.is_some());

    // Body-wide ArgumentBudget stops pathological expansion across lines:
    // each line has one long outer key repeated over 60 leaves (~30 KiB per
    // line, well under a 64 KiB per-line floor, so only a shared body budget
    // catches 10 lines exceeding max(8 * body.len(), 64 KiB)).
    let big_key = "k".repeat(480);
    let leaves: String = (0..60)
        .map(|i| format!("{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let one_line = format!("{{\"{big_key}\":[{leaves}]}}\n");
    let ten_lines = one_line.repeat(10);
    let nd_budget = ir(
        "/nd",
        &[("Content-Type", "application/x-ndjson")],
        ten_lines.as_bytes(),
    );
    assert!(
        nd_budget.model().body_error.is_some(),
        "shared ArgumentBudget should reject cross-line name blowup"
    );
    assert!(nd_budget.values_from(Source::Ndjson).count() < 600);

    // SecRequestBodyNoFilesLimit applies to the whole NDJSON body, not per line.
    let no_files = Config {
        limits: BodyLimits {
            no_files: Some(20),
            ..BodyLimits::default()
        },
        ..Config::default()
    };
    let nd_nf = ir_with(
        no_files,
        request(
            "/nd",
            &[("Content-Type", "application/x-ndjson")],
            b"{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n{\"d\":4}\n",
        ),
    );
    assert!(nd_nf.model().no_files_skipped);
    assert!(nd_nf.model().body_error.is_some());

    // Non-UTF-8 charset on NDJSON Content-Type fails closed while still parsing.
    let nd_utf7 = ir(
        "/nd",
        &[("Content-Type", "application/x-ndjson; charset=utf-7")],
        b"{\"a\":\"hello\"}\n",
    );
    assert!(nd_utf7.model().body_error.is_some());
    assert_eq!(nd_utf7.values_from(Source::Ndjson).count(), 1);
}
