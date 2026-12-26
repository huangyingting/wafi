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
