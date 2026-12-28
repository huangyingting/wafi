//! The IR's values per body type and decoder, its budgets, and hostile
//! inputs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use wafi_inspect::v3::{BodyLimits, XmlArgsMode};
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

fn ir_with(config: Config, req: Request) -> Ir {
    Ir::new(Arc::new(config), req)
}

fn ir(target: &str, headers: &[(&str, &str)], body: &[u8]) -> Ir {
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
        .map(|v| (v.name.as_str(), v.text.as_str()))
        .collect();
    assert!(cookies.contains(&("s", "abc")));
    assert!(cookies.contains(&("t ", "v")) && cookies.contains(&("t", "v")));
    assert!(cookies.contains(&("", "lone")));
    let headers: Vec<_> = ir
        .values_from(Source::Header)
        .map(|v| v.name.as_str())
        .collect();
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
            .iter()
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
    assert_eq!(args(&xml_on), pairs(&[("xml.order.item", "widget")]));

    let mp = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nfile\r\n--b--\r\n";
    let multipart = ir(
        "/",
        &[("Content-Type", "multipart/form-data; boundary=b")],
        mp,
    );
    assert_eq!(args(&multipart), pairs(&[("a", "one")]));
    let a = multipart.values().iter().find(|v| v.name == "a").unwrap();
    assert_eq!(a.source, Source::Multipart);
    let span = a.span.clone().expect("a slice of the body");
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
        .map(|v| (v.name.as_str(), v.text.as_str()))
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
    let q = ir.values().iter().find(|v| v.name == "q").unwrap();
    assert_eq!(q.text, "%3Cscript%3E");
    assert!(
        q.decoded(&budget)
            .iter()
            .any(|v| v.bytes == b"<script>" && v.path == [Decoding::Url])
    );
    let b = ir.values().iter().find(|v| v.name == "b").unwrap();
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
    assert!(ir1.values().len() < 10);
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
        .iter()
        .flat_map(|v| v.decoded(&budget).iter().map(|x| x.bytes.len()))
        .sum();
    assert!(total <= 16 * (budget.max_bytes + 4 * bomb.len()), "{total}");
    assert!(t.elapsed() < Duration::from_secs(20));
}
