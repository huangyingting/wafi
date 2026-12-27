//! ModSecurity's audit log (#105): serial and concurrent, native and JSON,
//! the parts asked for, `RelevantOnly` with `SecAuditLogRelevantStatus`,
//! `ctl:auditEngine` and `ctl:auditLogParts`.

use std::path::{Path, PathBuf};

use wafi_modsec::ModSecurity;

/// A directory of this test's own, empty.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wafi-audit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A POST of `body` to `uri` through `rules`, the transaction logged.
fn request(rules: &str, uri: &str, body: &str) {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.set_client_addr("192.0.2.7", 40000);
    tx.set_server_addr("198.51.100.1", 443);
    tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "shop.example").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.add_request_header("X-Custom", "a\"b").unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    let status = tx.intervention().map_or(200, |i| i.status);
    tx.set_response_status(status, "HTTP/1.1");
    tx.add_response_header("Content-Type", "text/html").unwrap();
    tx.process_response_headers().unwrap();
    tx.process_response_body().unwrap();
    tx.process_logging().unwrap();
}

fn read(path: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned()
}

const RULES: &str = r#"SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS:q "@contains attack" "id:10,phase:2,deny,status:403,msg:'Attack found',logdata:'%{MATCHED_VAR}',tag:'one',severity:2""#;

#[test]
fn a_serial_native_log_has_the_parts_asked_for() {
    let dir = scratch("native");
    let log = dir.join("audit.log");
    let rules = format!(
        "{RULES}\nSecAuditEngine RelevantOnly\nSecAuditLog {}\nSecAuditLogParts ABCFHZ\n\
         SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"\nSecAuditLogPrefix \"[waf] \"",
        log.display()
    );
    request(&rules, "/buy?x=1", "q=attack");
    let text = read(&log);
    for wanted in [
        "-A--\n",
        " 192.0.2.7 40000 198.51.100.1 443\n",
        "[waf] POST /buy?x=1 HTTP/1.1\n",
        "[waf] Host: shop.example\n",
        "[waf] X-Custom: a\"b\n",
        "-C--\n[waf] q=attack\n",
        "[waf] HTTP/1.1 403\n",
        "[waf] Content-Type: text/html\n",
        "ModSecurity: Access denied with code 403 (phase 2). Matched \"Operator `Contains' with parameter `attack' against variable `ARGS:q' (Value: `attack' )",
        "[id \"10\"]",
        "[msg \"Attack found\"]",
        "[data \"attack\"]",
        "[severity \"2\"]",
        "[tag \"one\"]",
        "[hostname \"shop.example\"]",
        "-Z--\n\n",
    ] {
        assert!(text.contains(wanted), "{wanted:?} not in\n{text}");
    }
    assert!(text
        .lines()
        .all(|l| l.is_empty() || l.starts_with("[waf] ")));
    assert!(!text.contains("-E--") && !text.contains("-K--"));
    // Not relevant, and no message: not kept.
    std::fs::write(&log, "").unwrap();
    request(&rules, "/buy", "q=fine");
    assert_eq!(read(&log), "");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_json_log_is_one_object_a_record() {
    let dir = scratch("json");
    let log = dir.join("audit.json");
    let rules = format!(
        "{RULES}\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogFormat JSON\nSecAuditLogParts ABCHZ",
        log.display()
    );
    request(&rules, "/buy", "q=attack");
    let text = read(&log);
    let record: serde_json::Value = serde_json::from_str(text.trim_end()).expect("JSON");
    let tx = &record["transaction"];
    assert_eq!(tx["client_ip"], "192.0.2.7");
    assert_eq!(tx["host_port"], 443);
    assert_eq!(tx["is_interrupted"], true);
    assert_eq!(tx["request"]["method"], "POST");
    assert_eq!(tx["request"]["body"], "q=attack");
    assert_eq!(tx["request"]["headers"]["X-Custom"], "a\"b");
    assert_eq!(tx["response"]["http_code"], 403);
    assert!(tx["producer"]["modsecurity"]
        .as_str()
        .unwrap()
        .starts_with("ModSecurity v3."));
    let message = &tx["messages"][0];
    assert_eq!(message["message"], "Attack found");
    assert_eq!(message["details"]["ruleId"], "10");
    assert_eq!(message["details"]["data"], "attack");
    assert_eq!(message["details"]["tags"][0], "one");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_concurrent_log_writes_a_file_and_an_index_line() {
    let dir = scratch("concurrent");
    let index = dir.join("index.log");
    let storage = dir.join("store");
    let rules = format!(
        "{RULES}\nSecAuditEngine On\nSecAuditLogType Concurrent\nSecAuditLog {}\n\
         SecAuditLogStorageDir {}\nSecAuditLogFileMode 0600",
        index.display(),
        storage.display()
    );
    request(&rules, "/buy", "q=attack");
    let line = read(&index);
    let fields: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(fields[0], "shop.example");
    assert!(line.contains("\"POST /buy HTTP/1.1\" 403 "), "{line}");
    let file = fields[fields.len() - 4];
    let record = std::fs::read(file).unwrap();
    assert!(file.starts_with(&storage.display().to_string()));
    assert!(fields.last().unwrap().starts_with("md5:"));
    assert!(String::from_utf8_lossy(&record).contains("-Z--"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & !0o600, 0, "{mode:o}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn ctl_turns_the_log_on_and_changes_its_parts() {
    let dir = scratch("ctl");
    let log = dir.join("audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecAuditEngine Off\nSecAuditLog {}\n\
         SecRule ARGS:q \"@streq log-me\" \"id:1,phase:2,pass,nolog,ctl:auditEngine=On,ctl:auditLogParts=-B\"",
        log.display()
    );
    request(&rules, "/", "q=other");
    assert_eq!(read(&log), "");
    request(&rules, "/", "q=log-me");
    let text = read(&log);
    assert!(text.contains("-A--") && !text.contains("-B--"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bad_directives_refuse_the_rules() {
    for line in [
        "SecAuditEngine Sometimes",
        "SecAuditLogParts ABX",
        "SecAuditLogType HTTPS",
        "SecAuditLogFormat XML",
        "SecAuditLogFileMode 0999",
        // On, but nowhere to write
        "SecAuditEngine On",
        "SecAuditEngine On\nSecAuditLogType Concurrent\nSecAuditLog /tmp/x.log",
        "SecAuditEngine On\nSecAuditLog /nonexistent/dir/audit.log",
    ] {
        assert!(ModSecurity::from_string(line).is_err(), "{line}");
    }
}

#[test]
fn audit_index_escaping_json_utf8_sanitise_and_symlink_hardening() {
    // 1. Concurrent index line escapes whitespace, quotes, backslashes, CR/LF
    //    in Host, URI, Referer, and User-Agent so line count and column layout
    //    cannot be forged.
    let dir = scratch("index-inject");
    let index = dir.join("index.log");
    let storage = dir.join("store");
    let rules = format!(
        "{RULES}\nSecAuditEngine On\nSecAuditLogType Concurrent\nSecAuditLog {}\n\
         SecAuditLogStorageDir {}",
        index.display(),
        storage.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.set_client_addr("192.0.2.7", 40000);
    tx.set_server_addr("198.51.100.1", 443);
    tx.process_uri("/buy?x=1", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "evil.example\nforged")
        .unwrap();
    tx.add_request_header("Referer", "http://a.test/x y \"quoted\"\r\nforged")
        .unwrap();
    tx.add_request_header("User-Agent", "UA\" injected\nline2")
        .unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"q=attack").unwrap();
    tx.process_request_body().unwrap();
    tx.set_response_status(403, "HTTP/1.1");
    tx.process_response_headers().unwrap();
    tx.process_response_body().unwrap();
    tx.process_logging().unwrap();

    let index_text = read(&index);
    let lines: Vec<&str> = index_text.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "index log must contain exactly one line: {index_text:?}"
    );
    assert!(
        lines[0].contains("\\x0a"),
        "LF must be escaped: {}",
        lines[0]
    );
    assert!(
        lines[0].contains("\\x22"),
        "quotes must be escaped: {}",
        lines[0]
    );
    let fields: Vec<&str> = lines[0].split_whitespace().collect();
    assert!(
        fields[fields.len() - 4].starts_with(&storage.display().to_string()),
        "record path column must remain at fields[len-4]: {fields:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 2. JSON audit log with invalid UTF-8 bytes in URI and response body must
    //    produce valid RFC 8259 UTF-8 JSON parseable by serde_json.
    let dir = scratch("json-utf8");
    let log = dir.join("audit.json");
    let rules = format!(
        "{RULES}\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogFormat JSON\nSecAuditLogParts ABCEFHZ",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.set_client_addr("192.0.2.7", 40000);
    tx.set_server_addr("198.51.100.1", 443);
    // Raw invalid UTF-8 byte 0xFF represented in URI via raw byte path.
    tx.process_uri_bytes(b"/buy/\xff\xfe?a=1", b"POST", b"HTTP/1.1")
        .unwrap();
    tx.add_request_header("Host", "shop.example").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"q=attack").unwrap();
    tx.process_request_body().unwrap();
    tx.set_response_status(403, "HTTP/1.1");
    tx.add_response_header("Content-Type", "text/plain")
        .unwrap();
    tx.process_response_headers().unwrap();
    tx.append_response_body(&[0x80, 0xFF, b'o', b'k']).unwrap();
    tx.process_response_body().unwrap();
    tx.process_logging().unwrap();

    let raw_json = std::fs::read(&log).unwrap();
    let parsed: serde_json::Value =
        serde_json::from_slice(&raw_json).expect("audit JSON with non-UTF-8 wire bytes must parse");
    assert!(parsed["transaction"]["request"]["uri"].is_string());
    assert!(parsed["transaction"]["response"]["body"].is_string());
    let _ = std::fs::remove_dir_all(&dir);

    // 3. sanitiseRequestHeader, sanitiseResponseHeader, sanitiseArg,
    //    sanitiseMatched, and sanitiseMatchedBytes mask secrets with `*`.
    let dir = scratch("sanitise");
    let log = dir.join("audit.log");
    let json_log = dir.join("audit.json");
    for (fmt, path) in [("Native", &log), ("JSON", &json_log)] {
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogFormat {fmt}\nSecAuditLogParts ABCEFHZ\n\
             SecRule REQUEST_HEADERS:Authorization \"@rx .\" \"id:1,phase:1,pass,nolog,sanitiseRequestHeader:Authorization\"\n\
             SecRule ARGS:password \"@rx .\" \"id:2,phase:2,pass,nolog,sanitiseArg:password\"\n\
             SecRule ARGS:card \"@rx [0-9]{{8}}\" \"id:3,phase:2,pass,nolog,sanitiseMatchedBytes:2/2\"\n\
             SecRule RESPONSE_HEADERS:Set-Cookie \"@rx .\" \"id:4,phase:3,pass,nolog,sanitiseResponseHeader:Set-Cookie\"",
            path.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/login?password=topsecret1", "POST", "HTTP/1.1")
            .unwrap();
        tx.add_request_header("Host", "shop.example").unwrap();
        tx.add_request_header("Authorization", "Bearer super-secret-jwt")
            .unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"password=topsecret1&card=41112222")
            .unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.add_response_header("Content-Type", "text/plain")
            .unwrap();
        tx.add_response_header("Set-Cookie", "sid=very-secret-cookie")
            .unwrap();
        tx.process_response_headers().unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(path);
        assert!(
            !text.contains("super-secret-jwt"),
            "{fmt}: Authorization secret leaked:\n{text}"
        );
        assert!(
            !text.contains("topsecret1"),
            "{fmt}: password arg secret leaked:\n{text}"
        );
        assert!(
            !text.contains("41112222"),
            "{fmt}: card matched bytes leaked:\n{text}"
        );
        assert!(
            text.contains("41****22"),
            "{fmt}: sanitiseMatchedBytes:2/2 should preserve head/tail:\n{text}"
        );
        assert!(
            !text.contains("very-secret-cookie"),
            "{fmt}: Set-Cookie secret leaked:\n{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);

    // 4. Symlink refusal (`O_NOFOLLOW`) on SecAuditLog.
    #[cfg(unix)]
    {
        let dir = scratch("symlink");
        let target = dir.join("victim.txt");
        std::fs::write(&target, "untouched").unwrap();
        let link = dir.join("audit.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let rules = format!("SecAuditEngine On\nSecAuditLog {}", link.display());
        assert!(
            ModSecurity::from_string(&rules).is_err(),
            "SecAuditLog must refuse to open a symlink target"
        );
        assert_eq!(read(&target), "untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
