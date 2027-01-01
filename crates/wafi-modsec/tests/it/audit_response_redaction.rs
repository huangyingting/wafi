//! Audit-log redaction of the response side: values a rule matched in a
//! response body (raw, as an argument of a JSON or XML body, or written
//! with `\u` escapes) and response headers marked for sanitising never
//! appear in the audit log, and a response body the redactor cannot read
//! unambiguously (malformed, two content types) is logged as redacted
//! whole rather than as is.

use wafi_common::scratch::Scratch;
use wafi_modsec::ModSecurity;

const SECRET: &str = "SECRETVALUE_7f3a9c";

/// The audit log of one GET whose response has `headers` and `body`.
fn logged(rules: &str, headers: &[(&str, &str)], body: &[u8]) -> String {
    let dir = Scratch::dir("wafi-audit-response");
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecResponseBodyAccess On\n\
         SecResponseBodyMimeType text/plain text/html application/json application/xml text/xml\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABEFHZ\n{rules}",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/api", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.set_response_status(200, "HTTP/1.1");
    for (k, v) in headers {
        tx.add_response_header(k, v).unwrap();
    }
    tx.process_response_headers().unwrap();
    tx.append_response_body(body).unwrap();
    tx.process_response_body().unwrap();
    tx.process_logging().unwrap();
    String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default()).into_owned()
}

const MATCH_BODY: &str =
    "SecRule RESPONSE_BODY \"@rx SECRETVALUE_[0-9a-f]+\" \"id:1,phase:4,pass,auditlog,sanitiseMatched\"";

#[test]
fn a_matched_value_is_masked_in_every_body_type() {
    for (ct, body) in [
        ("text/plain", format!("token: {SECRET}\n")),
        ("text/html", format!("<p>{SECRET}</p>")),
        (
            "application/json",
            format!(r#"{{"token":"{SECRET}","n":1}}"#),
        ),
        ("application/xml", format!("<r><token>{SECRET}</token></r>")),
        (
            "text/xml; charset=utf-8",
            format!("<?xml version=\"1.0\"?><r a=\"{SECRET}\"/>"),
        ),
        ("", format!("\u{feff}{{\"token\":\"{SECRET}\"}}")),
    ] {
        let headers: Vec<(&str, &str)> = if ct.is_empty() {
            vec![]
        } else {
            vec![("Content-Type", ct)]
        };
        let text = logged(MATCH_BODY, &headers, body.as_bytes());
        // Without a content type the body is not inspected (nor logged).
        assert!(
            ct.is_empty() || text.contains("-E--"),
            "{ct}: no response body part\n{text}"
        );
        assert!(
            !text.contains(SECRET),
            "{ct}: the matched value was logged\n{text}"
        );
    }
}

#[test]
fn bodies_that_cannot_be_read_unambiguously_are_redacted_whole() {
    let rules = format!(
        "SecRule RESPONSE_HEADERS:Content-Type \"@contains json\" \"id:2,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON\"\n\
         SecRule RESPONSE_ARGS:json.token \"@rx .\" \"id:3,phase:4,pass,auditlog,sanitiseMatched\"\n{MATCH_BODY}"
    );
    for (what, headers, body) in [
        (
            "malformed JSON",
            vec![("Content-Type", "application/json")],
            format!(r#"{{"token":"{SECRET}", "other": "#),
        ),
        (
            "two content types",
            vec![
                ("Content-Type", "application/json"),
                ("Content-Type", "text/plain"),
            ],
            format!(r#"{{"token":"{SECRET}"}}"#),
        ),
        (
            "a content type with junk",
            vec![("Content-Type", "application/json, text/html")],
            format!(r#"{{"token":"{SECRET}"}}"#),
        ),
    ] {
        let text = logged(&rules, &headers, body.as_bytes());
        assert!(!text.contains(SECRET), "{what}: logged\n{text}");
        assert!(
            text.contains("[REDACTED]"),
            "{what}: not redacted whole\n{text}"
        );
    }
}

#[test]
fn an_escaped_value_is_masked_where_it_is_written() {
    // The JSON argument decodes to the secret; the body holds it escaped.
    let escaped: String = SECRET
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    let rules = "SecRule RESPONSE_HEADERS:Content-Type \"@contains json\" \"id:2,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON\"\n\
                 SecRule RESPONSE_ARGS:json.token \"@rx SECRETVALUE\" \"id:3,phase:4,pass,auditlog,sanitiseMatched\"";
    let body = format!(r#"{{"token":"{escaped}","keep":"visible-text"}}"#);
    let text = logged(
        rules,
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    );
    assert!(!text.contains(SECRET), "decoded secret logged\n{text}");
    assert!(!text.contains(&escaped), "escaped secret logged\n{text}");
    assert!(
        !text.contains(&escaped[..30]),
        "part of the escaped secret logged\n{text}"
    );
    assert!(
        text.contains("visible-text"),
        "the rest of the body was lost\n{text}"
    );
}

#[test]
fn sanitised_response_headers_are_masked() {
    for rules in [
        "SecAction \"id:4,phase:3,pass,nolog,sanitiseResponseHeader:X-Api-Token\"\n\
         SecAction \"id:5,phase:4,pass,auditlog\"",
        "SecRule RESPONSE_HEADERS:X-Api-Token \"@rx .\" \"id:4,phase:3,pass,auditlog,sanitiseMatched\"",
        "SecRule RESPONSE_HEADERS \"@rx SECRETVALUE\" \"id:4,phase:3,pass,auditlog,sanitiseMatched\"",
    ] {
        let text = logged(
            rules,
            &[("Content-Type", "text/plain"), ("X-Api-Token", SECRET), ("X-Other", "plain")],
            b"ok",
        );
        assert!(text.contains("-F--"), "{rules}: no response headers part\n{text}");
        assert!(!text.contains(SECRET), "{rules}: header logged\n{text}");
        assert!(text.contains("X-Other: plain"), "{rules}: other headers lost\n{text}");
    }
}
