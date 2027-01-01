//! What a content classifier reads of a request.

use std::sync::Arc;

use wafi_inspect::fields::{MAX_RAW_BODY, classifier_fields};
use wafi_inspect::{Config, Ir, Processor, Request};

fn fields(target: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<(String, String, String)> {
    let request = Request {
        method: if body.is_empty() { "GET" } else { "POST" }.into(),
        target: target.into(),
        protocol: "HTTP/1.1".into(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body: body.to_vec().into(),
        processor: Processor::Auto,
    };
    let ir = Ir::new(Arc::new(Config::default()), &request);
    classifier_fields(&ir)
        .into_iter()
        .map(|f| {
            (
                f.slot.as_str().to_string(),
                f.name.into_owned(),
                String::from_utf8_lossy(&f.value).into_owned(),
            )
        })
        .collect()
}

fn has(fields: &[(String, String, String)], slot: &str, value: &str) -> bool {
    fields.iter().any(|(s, _, v)| s == slot && v == value)
}

fn with_type(content_type: &str, body: &[u8]) -> Vec<(String, String, String)> {
    let mut all = fields("/", &[("Content-Type", content_type)], body);
    all.retain(|(slot, _, _)| slot != "header");
    all
}

#[test]
fn values_come_decoded_and_only_names_that_say_something() {
    let f = fields("/a%20b/?id=1%27--&x%27or=2&page=3", &[], b"");
    assert!(has(&f, "uri_path", "/a b/"));
    assert!(has(&f, "query", "1'--") && has(&f, "query", "x'or"));
    assert!(!has(&f, "query", "page") && !has(&f, "query", "id"));
    assert_eq!(fields("/", &[], b""), []);
    for name in ["__PROTO__[admin]", "constructor[prototype][x]"] {
        let f = fields(&format!("/?{name}=1"), &[], b"");
        assert!(has(&f, "query", name), "{f:?}");
    }
}

#[test]
fn a_dollar_in_a_name_is_read_only_as_a_query_operator() {
    for name in [
        "user[$ne]",
        "$WHERE",
        "a.$or.0.b",
        "filter[$gte]",
        "a[$$not]",
    ] {
        let f = fields(&format!("/?{name}=1"), &[], b"");
        assert!(has(&f, "query", name), "{name}: {f:?}");
    }
    for name in [
        "$schema",
        "a.$ref",
        "$filter",
        "ctl00$Main$txtName",
        "ctl00$Where",
        "$network",
        "$",
    ] {
        let f = fields(&format!("/?{name}=1"), &[], b"");
        assert!(!has(&f, "query", name), "{name}: {f:?}");
    }
}

#[test]
fn what_stands_behind_a_raw_hash_is_read() {
    let f = fields("/a?b=1#<script>", &[], b"");
    assert!(has(&f, "uri_path", "/a") && has(&f, "query", "1"));
    assert!(has(&f, "uri_path", "/a?b=1#<script>"));
}

#[test]
fn headers_that_carry_content_are_read_and_transport_headers_are_not() {
    let f = fields(
        "/",
        &[
            ("Host", "a' or 1=1"),
            ("Accept-Language", "${jndi:ldap://x}"),
            ("Cookie", "s=1' or 1; b<c=2"),
            ("Authorization", "Bearer x"),
            ("sec-ch-ua", "\"Chromium\";v=\"138\""),
            ("If-None-Match", "\"etag\""),
        ],
        b"",
    );
    assert!(has(&f, "header", "a' or 1=1") && has(&f, "header", "${jndi:ldap://x}"));
    assert!(has(&f, "cookie", "1' or 1") && has(&f, "cookie", "b<c"));
    assert_eq!(f.iter().filter(|(s, _, _)| s == "header").count(), 2);
}

#[test]
fn a_body_that_was_parsed_is_not_repeated_as_a_whole() {
    for (kind, body) in [
        (
            "application/json",
            &br#"{"user":{"$ne":null},"n":"<b>"}"#[..],
        ),
        ("application/x-www-form-urlencoded", b"n=%3Cb%3E&m=1"),
        (
            "multipart/form-data; boundary=b",
            b"--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n<b>\r\n--b--\r\n",
        ),
    ] {
        let f = with_type(kind, body);
        assert!(has(&f, "body_arg", "<b>"), "{kind}: {f:?}");
        assert!(f.iter().all(|(s, _, _)| s != "raw_body"), "{kind}: {f:?}");
    }
    let json = with_type("application/json", br#"{"user":{"$ne":null}}"#);
    assert!(has(&json, "body_arg", "json.user.$ne"));
}

#[test]
fn the_whole_body_is_read_where_its_values_do_not_tell_all() {
    let upload = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"s.php\"\r\n\r\n<?php x(); ?>\r\n--b--\r\n";
    for (kind, body) in [
        ("application/json", r#"{"a": "' or 1=1"#), // cut off: a body error
        ("text/xml", r#"<!DOCTYPE a SYSTEM "http://x/"><a>hi</a>"#),
        ("multipart/form-data; boundary=b", upload),
        ("text/plain", "a & b = c"),
        ("application/octet-stream", "\u{1}\u{2}rO0AB"),
    ] {
        let f = with_type(kind, body.as_bytes());
        assert!(has(&f, "raw_body", body), "{kind}: {f:?}");
    }
    let f = with_type("multipart/form-data; boundary=b", upload.as_bytes());
    assert!(has(&f, "body_arg", "s.php"));

    let long = vec![b'<'; MAX_RAW_BODY + 1];
    let f = with_type("application/octet-stream", &long);
    let raw = f.iter().find(|(s, _, _)| s == "raw_body").unwrap();
    assert_eq!(raw.2.len(), MAX_RAW_BODY);
}
