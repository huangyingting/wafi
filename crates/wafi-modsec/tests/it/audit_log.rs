//! ModSecurity's audit log (#105): serial and concurrent, native and JSON,
//! the parts asked for, `RelevantOnly` with `SecAuditLogRelevantStatus`,
//! `ctl:auditEngine` and `ctl:auditLogParts`.

use std::path::Path;

use wafi_common::scratch::Scratch;
use wafi_modsec::ModSecurity;

/// A directory of this test's own, empty.
fn scratch(name: &str) -> Scratch {
    Scratch::dir(&format!("wafi-audit-{name}"))
}

/// A POST of `body` to `uri` through `rules`, the transaction logged.
fn request(rules: &str, uri: &str, body: &str) {
    send(&ModSecurity::from_string(rules).unwrap(), uri, body);
}

fn send(waf: &ModSecurity, uri: &str, body: &str) {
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

/// Truncate an existing serial audit log in place without unlinking its inode,
/// so a long-lived `ModSecurity` instance holding an open `O_APPEND` file
/// descriptor continues writing to the visible path.
fn truncate_log(path: &Path) {
    if path.exists() {
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap();
    }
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
fn a_rotated_serial_log_is_opened_again() {
    let dir = scratch("rotated");
    let log = dir.join("audit.log");
    let rules = format!(
        "{RULES}\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogFormat JSON",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    let records = |path: &Path| read(path).lines().count();
    send(&waf, "/first", "q=1");
    // Renamed away, as `logrotate nocreate` does.
    let first = dir.join("audit.log.1");
    std::fs::rename(&log, &first).unwrap();
    send(&waf, "/second", "q=2");
    assert_eq!((records(&first), records(&log)), (1, 1));
    // Renamed, and an empty file made in its place.
    let second = dir.join("audit.log.2");
    std::fs::rename(&log, &second).unwrap();
    std::fs::write(&log, "").unwrap();
    send(&waf, "/third", "q=3");
    assert_eq!((records(&second), records(&log)), (1, 1));
    assert!(read(&log).contains("/third"));
    // Removed.
    std::fs::remove_file(&log).unwrap();
    send(&waf, "/fourth", "q=4");
    assert!(read(&log).contains("/fourth"));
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
    let record: wafi_common::json::Value =
        wafi_common::json::from_str(text.trim_end()).expect("JSON");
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
    let parsed: wafi_common::json::Value = wafi_common::json::from_slice(&raw_json)
        .expect("audit JSON with non-UTF-8 wire bytes must parse");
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

#[test]
fn sanitise_covers_every_field_and_native_record_blocks_injection() {
    // P2-10 + P2-11 + P2-12:
    //  - Unconditional/pass-only sanitise rule runs (not skipped by Initial::acts_on_tx)
    //  - match_text, message.msg, message.data, and hostname are all redacted
    //  - URL-encoded keys + SecArgumentSeparator + case-folded keys are redacted
    //  - JSON `\uXXXX` keys, `json.<path>`, nested objects/arrays, top-level arrays are redacted
    //  - Multipart form fields are redacted
    //  - REQUEST_COOKIES:<name> via sanitiseMatched is redacted in Cookie header + messages
    //  - Wire-encoded `%XX`/`+` & case-folded matched values are redacted
    let dir = scratch("pass2-sanitise");

    // (a) Pass-only sanitiseArg + match_text/msg/data/hostname redaction + URL-encoded/separator/cookie/wire-encoded.
    for fmt in ["Native", "JSON"] {
        let log = dir.join(format!("a-{fmt}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecArgumentSeparator ;\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogFormat {fmt}\nSecAuditLogParts ABCHZ\n\
             SecAction \"id:1,phase:1,pass,nolog,sanitiseArg:password,sanitiseRequestHeader:Host\"\n\
             SecRule REQUEST_COOKIES:sid \"@rx .\" \"id:2,phase:1,pass,log,sanitiseMatched,msg:'cookie %{{MATCHED_VAR}}',logdata:'%{{MATCHED_VAR}}'\"\n\
             SecRule ARGS:tok \"@rx .\" \"id:3,phase:2,pass,t:lowercase,log,sanitiseMatched,msg:'tok %{{MATCHED_VAR}}',logdata:'%{{MATCHED_VAR}}'\"\n\
             SecRule ARGS:password \"@rx .\" \"id:4,phase:2,pass,log,msg:'pw %{{ARGS.password}}',logdata:'%{{MATCHED_VAR}}'\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(
            "/login?%70assword=TopSecretPw99;tok=Wire%3DSecret+Token",
            "POST",
            "HTTP/1.1",
        )
        .unwrap();
        tx.add_request_header("Host", "secret-tenant.internal")
            .unwrap();
        tx.add_request_header("Cookie", "a=1; sid=CookieSecretXYZ; b=2")
            .unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"Password=BodySecretPw88;tok=Wire%3DSecret+Token")
            .unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.process_response_headers().unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        for secret in [
            "TopSecretPw99",
            "BodySecretPw88",
            "secret-tenant.internal",
            "CookieSecretXYZ",
            "Wire=Secret Token",
            "Wire%3DSecret+Token",
        ] {
            assert!(
                !text.contains(secret),
                "{fmt}: secret {secret:?} leaked in audit log:\n{text}"
            );
        }
    }

    // (b) JSON bodies: `\uXXXX` keys, `json.<path>`, nested objects/arrays, top-level arrays.
    for (name, body) in [
        (
            "nested",
            r#"{"user":{"pass\u0077ord":"JsonSecret1"},"auth":{"tok":"NestedSecret2","arr":["ArrSecret3"]}}"#,
        ),
        ("top_array", r#"[{"password":"TopArraySecret4"}]"#),
    ] {
        let log = dir.join(format!("json-{name}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecRule REQUEST_HEADERS:Content-Type \"^application/json\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
             SecAction \"id:2,phase:1,pass,nolog,sanitiseArg:json.user.password,sanitiseArg:auth,sanitiseArg:password\"\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Host", "api.example").unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.process_response_headers().unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        for secret in [
            "JsonSecret1",
            "NestedSecret2",
            "ArrSecret3",
            "TopArraySecret4",
        ] {
            assert!(
                !text.contains(secret),
                "JSON ({name}): secret {secret:?} leaked:\n{text}"
            );
        }
    }

    // (c) Multipart form body redaction.
    {
        let log = dir.join("multipart.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAction \"id:1,phase:1,pass,nolog,sanitiseArg:password\"\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Host", "up.example").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b9")
            .unwrap();
        tx.process_request_headers().unwrap();
        let mp = b"--b9\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nMpSecret99\r\n--b9--\r\n";
        tx.append_request_body(mp).unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.process_response_headers().unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            !text.contains("MpSecret99"),
            "multipart field secret leaked:\n{text}"
        );
    }

    // (d) P2-14: Native audit record blocks CR/LF/boundary injection in headers & Part C body.
    {
        let log = dir.join("native-inject.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCFHZ\n\
             SecAuditLogPrefix \"[waf] \"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/x", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Host", "a.example\r\nX-Forged: 1")
            .unwrap();
        tx.add_request_header("Content-Type", "text/plain").unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"line1\n---deadbeef---Z--\n---deadbeef---A--\nforged")
            .unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.process_response_headers().unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.lines()
                .all(|l| l.is_empty() || l.starts_with("[waf] ")),
            "every non-empty line in native log must carry audit prefix:\n{text}"
        );
        assert!(
            !text.contains("\nX-Forged:"),
            "header CR/LF injection must be escaped:\n{text}"
        );
        let z_lines = text.lines().filter(|l| l.ends_with("-Z--")).count();
        assert_eq!(z_lines, 1, "exactly one Part Z trailer expected:\n{text}");
    }

    // (e) P2-15 (Unix): Concurrent audit storage refuses symlinked date subdirectories.
    #[cfg(unix)]
    {
        let dir = scratch("pass2-concurrent-symlink");
        let index = dir.join("index.log");
        let storage = dir.join("store");
        let victim = dir.join("victim");
        std::fs::create_dir_all(&storage).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        // Pre-plant a symlink for today's YYYYMMDD directory inside storage.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let days = (now / 86_400) as i64;
        // Howard Hinnant civil-from-days algorithm (UTC, matching Stamp::of).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(m <= 2);
        let day_name = format!("{year:04}{m:02}{d:02}");
        std::os::unix::fs::symlink(&victim, storage.join(&day_name)).unwrap();

        let rules = format!(
            "SecRuleEngine On\nSecAuditEngine On\nSecAuditLogType Concurrent\n\
             SecAuditLog {}\nSecAuditLogStorageDir {}",
            index.display(),
            storage.display()
        );
        request(&rules, "/buy", "q=ok");
        assert!(
            std::fs::read_dir(&victim).unwrap().next().is_none(),
            "concurrent audit log must refuse symlinked date subdir and leave victim empty"
        );
    }
}

#[test]
fn sanitise_survives_multipart_urlencoded_json_and_raw_parser_differentials() {
    let dir = scratch("pass3-audit-sanitise");

    // (a) P3-7: Multipart mid-line `--b9--` decoy, folded Content-Disposition,
    //     single-quoted name='password', and earliest `\n\n` before body `\r\n\r\n`.
    {
        let log = dir.join("mp-diff.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS:password \"@rx .\" \"id:9401,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/login", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b9")
            .unwrap();
        tx.process_request_headers().unwrap();
        let mp = b"--b9\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n\
                   decoy --b9-- inline\r\n\
                   --b9\nContent-Disposition: form-data;\n name='password'\n\n\
                   MP_SECRET_A\r\n\r\nMP_SECRET_B\r\n--b9--\r\n";
        tx.append_request_body(mp).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            !text.contains("MP_SECRET_A") && !text.contains("MP_SECRET_B"),
            "multipart differential leaked secret:\n{text}"
        );
    }

    // (b) P3-8: URL-encoded `{=1&password=secret`, duplicate Content-Type
    //     (`text/plain` + multipart), and XML `body_processor == "XML"`.
    {
        let log = dir.join("form-brace.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS:password \"@rx .\" \"id:9402,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/login", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"{=1&password=BRACE_FORM_SECRET")
            .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("BRACE_FORM_SECRET"),
            "urlencoded body starting with `{{` leaked secret:\n{text}"
        );
    }
    {
        let log = dir.join("dup-ct.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS:password \"@rx .\" \"id:9403,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/login", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "text/plain").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=dup9")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"--dup9\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nDUP_CT_SECRET\r\n--dup9--\r\n",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("DUP_CT_SECRET"),
            "duplicate Content-Type leaked multipart secret:\n{text}"
        );
    }
    {
        let log = dir.join("xml-body.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecParseXmlIntoArgs On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS:xml.req.password \"@rx .\" \"id:9404,phase:2,pass,auditlog,sanitiseArg:xml.req.password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/soap", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"<req><password hint=\"XML_ATTR_SECRET\">XML_BODY_SECRET</password></req>",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("XML_BODY_SECRET") && !text.contains("XML_ATTR_SECRET"),
            "XML body secret leaked:\n{text}"
        );
    }

    // (c) P3-9: UTF-8 BOM JSON + ancestor/array sanitiseArg + >128-deep prefix fallback.
    {
        let log = dir.join("json-bom-deep.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /j\" \"id:9405,phase:2,pass,auditlog,\
             sanitiseArg:auth,sanitiseArg:passwords,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/j", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        let mut body = Vec::from(&b"\xEF\xBB\xBF"[..]);
        body.extend_from_slice(
            br#"{"auth":{"token":"BOM_AUTH_SECRET"},"passwords":["BOM_ARR_SECRET"],"deep":"#,
        );
        body.extend(std::iter::repeat_n(b'[', 135));
        body.extend(std::iter::repeat_n(b']', 135));
        body.extend_from_slice(br#","password":"DEEP_JSON_SECRET"}"#);
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("BOM_AUTH_SECRET")
                && !text.contains("BOM_ARR_SECRET")
                && !text.contains("DEEP_JSON_SECRET"),
            "JSON BOM/ancestor/deep-prefix secret leaked:\n{text}"
        );
    }

    // (d) P3-10 & P3-11: Raw pre-transform redaction (`t:removeWhitespace` +
    //     `sanitiseMatchedBytes:0/4`, `t:base64Decode` + `sanitiseMatched`) AND
    //     query parameters after `#` in `REQUEST_URI_RAW`.
    {
        let log = dir.join("transform-and-frag.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS:card \"@rx ^4111\" \"id:9406,phase:2,pass,auditlog,\
             t:removeWhitespace,sanitiseMatchedBytes:0/4\"\n\
             SecRule ARGS:b64 \"@rx ^DECODED_\" \"id:9407,phase:2,pass,auditlog,\
             t:base64Decode,sanitiseMatched\"\n\
             SecRule REQUEST_URI_RAW \"@contains fragpass\" \"id:9408,phase:1,pass,auditlog,sanitiseArg:fragpass\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/pay?a=1#&fragpass=FRAG_SECRET_99", "POST", "HTTP/1.1")
            .unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.process_request_headers().unwrap();
        // base64("DECODED_SECRET") == "REVDT0RFRF9TRUNSRVQ="
        tx.append_request_body(b"card=4111+2222+3333+4242&b64=REVDT0RFRF9TRUNSRVQ=")
            .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("4111+2222+3333") && !text.contains("4111 2222 3333"),
            "raw card PAN leaked despite t:removeWhitespace + sanitiseMatchedBytes:\n{text}"
        );
        assert!(
            text.contains("4242"),
            "sanitiseMatchedBytes:0/4 should keep trailing 4 digits:\n{text}"
        );
        assert!(
            !text.contains("REVDT0RFRF9TRUNSRVQ") && !text.contains("DECODED_SECRET"),
            "raw base64 secret leaked despite t:base64Decode + sanitiseMatched:\n{text}"
        );
        assert!(
            !text.contains("FRAG_SECRET_99"),
            "URI fragment query parameter secret leaked:\n{text}"
        );
    }
}

#[test]
fn sanitise_covers_multipart_spans_headers_xml_php_names_and_deep_json() {
    let dir = scratch("pass4-audit-sanitise");

    // P4-5: Multipart exact-span redaction covers missing `;`, comma/space/quote
    // in boundary, comma-folded Content-Type, `\n\r\n` split, premature `--b--`
    // data line, VT (`\x0b`) header folding, and malformed closing delimiter.
    for (idx, (ct, body, secret, label)) in [
        (
            "multipart/form-data boundary=b5",
            b"--b5\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP45_NO_SEMI\r\n--b5--\r\n".as_slice(),
            "P45_NO_SEMI",
            "missing semicolon before boundary",
        ),
        (
            "multipart/form-data; boundary=a,b",
            b"--a,b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP45_COMMA_B\r\n--a,b--\r\n".as_slice(),
            "P45_COMMA_B",
            "comma inside unquoted boundary",
        ),
        (
            "text/plain, multipart/form-data; boundary=fold5",
            b"--fold5\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP45_FOLD_CT\r\n--fold5--\r\n".as_slice(),
            "P45_FOLD_CT",
            "comma-folded Content-Type",
        ),
        (
            "multipart/form-data; boundary=mix5",
            b"--mix5\r\nContent-Disposition: form-data; name=\"password\"\n\r\nP45_MIX_EOL\r\n--mix5--\r\n".as_slice(),
            "P45_MIX_EOL",
            "mixed \\n\\r\\n header/body split",
        ),
        (
            "multipart/form-data; boundary=vt5",
            b"--vt5\r\nContent-Disposition: form-data;\r\n\x0bname=\"password\"\r\n\r\nP45_VT_FOLD\r\n--vt5--\r\n".as_slice(),
            "P45_VT_FOLD",
            "VT header continuation folding",
        ),
        (
            "multipart/form-data; boundary=pre5",
            b"--pre5\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n--pre5--\r\nP45_PREMATURE\r\n--pre5--\r\n".as_slice(),
            "P45_PREMATURE",
            "premature --b-- data line when !data_read",
        ),
        (
            "multipart/form-data; boundary=junk5",
            b"--junk5\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--junk5\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP45_TRAILING_JUNK\r\n--junk5--junk\r\n".as_slice(),
            "P45_TRAILING_JUNK",
            "malformed closing delimiter after password part",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let log = dir.join(format!("p45-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /mp\" \"id:9450,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/mp", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains(secret),
            "P4-5 ({label}) leaked secret {secret}:\n{text}"
        );
    }

    // P4-6: `raw_values_for_var` case-insensitive header lookup for capitalized
    // `REQUEST_HEADERS:Authorization` + `t:removeWhitespace` + `sanitiseMatched`.
    {
        let log = dir.join("p46-hdr-case.log");
        let rules = format!(
            "SecRuleEngine On\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_HEADERS:Authorization \"@rx ^Bearer\" \
             \"id:9460,phase:1,pass,auditlog,t:removeWhitespace,sanitiseMatched,msg:'hdr=%{{REQUEST_HEADERS.Authorization}}'\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/auth", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Authorization", "Bearer   TOK_P46_SECRET")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("TOK_P46_SECRET"),
            "P4-6 capitalized REQUEST_HEADERS:Authorization leaked raw value:\n{text}"
        );
    }

    // P4-7: XML quote-/comment-aware `<!DOCTYPE ...>` skip + `{elem_path}.@{attr}` matching.
    {
        let log = dir.join("p47-xml-doctype.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecParseXmlIntoArgs On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /xml\" \"id:9470,phase:2,pass,auditlog,\
             sanitiseArg:xml.req.user.@secret,sanitiseArg:xml.req.token\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        for (idx, body) in [
            b"<!DOCTYPE req SYSTEM \"http://x/a><!--\"><req><user secret=\"P47_ATTR_1\"/><token>P47_ELEM_1</token></req>".as_slice(),
            b"<!DOCTYPE req [<!-- \" ]> -->]><req><user secret=\"P47_ATTR_2\"/><token>P47_ELEM_2</token></req>".as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let sub_log = dir.join(format!("p47-{idx}.log"));
            let sub_rules = rules.replace(&log.display().to_string(), &sub_log.display().to_string());
            let sub_waf = ModSecurity::from_string(&sub_rules).unwrap();
            let mut tx = sub_waf.new_transaction();
            tx.process_uri("/xml", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", "application/xml")
                .unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
            let text = read(&sub_log);
            assert!(
                !text.contains("P47_ATTR_") && !text.contains("P47_ELEM_"),
                "P4-7 XML DOCTYPE/attr redaction leaked secret (case {idx}):\n{text}"
            );
        }
        let _ = waf;
    }

    // P4-8: Content-Type parameter substring (`text/plain; x=xml`) and empty
    // `body_processor` body starting with `{` must still redact URL-encoded args.
    for (idx, (ct, body, secret)) in [
        (
            "text/plain; x=xml",
            b"password=P48_CT_PARAM_SECRET".as_slice(),
            "P48_CT_PARAM_SECRET",
        ),
        (
            "text/plain",
            b"{=1&password=P48_EMPTY_PROC_BRACE".as_slice(),
            "P48_EMPTY_PROC_BRACE",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let log = dir.join(format!("p48-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /f\" \"id:9480,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/f", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains(secret),
            "P4-8 Content-Type/fallback dispatch leaked secret ({ct}):\n{text}"
        );
    }

    // P4-9: `XML:/*` and `XML://@*` with entity/CDATA encoding + `ARGS_PATH:` with `sanitiseMatched`.
    {
        let log = dir.join("p49-xml-matched.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule XML:/* \"@contains P49_XML\" \"id:9490,phase:2,pass,auditlog,sanitiseMatched\"\n\
             SecRule XML://@* \"@contains P49_ATTR\" \"id:9493,phase:2,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/x", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"<req><secret>P49_&#x58;ML_ENTITY</secret><cd><![CDATA[P49_XML_CDATA]]></cd><u tok=\"P49_&#65;TTR_ENT\"/></req>",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("ML_ENTITY")
                && !text.contains("&#x58;")
                && !text.contains("XML_CDATA")
                && !text.contains("TTR_ENT")
                && !text.contains("&#65;"),
            "P4-9 XML: sanitiseMatched leaked entity/CDATA-encoded secret:\n{text}"
        );
    }
    // P4-9b: `sanitiseMatchedBytes` (needle-only path, no `sanitise.args` entry)
    // redacts entity-encoded and CDATA-wrapped XML secrets via `decode_xml_with_spans`.
    {
        let log = dir.join("p49-xml-bytes.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule XML:/* \"@rx ^CARD_\" \"id:9494,phase:2,pass,auditlog,sanitiseMatchedBytes:0/4\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/xb", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"<req><c>CARD_&#x39;999_4242</c><d><![CDATA[CARD_8888_4242]]></d></req>",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("&#x39;999") && !text.contains("8888") && text.contains("4242"),
            "P4-9 XML sanitiseMatchedBytes failed on entity/CDATA:\n{text}"
        );
    }
    {
        let log = dir.join("p49-restpath.log");
        let rules = format!(
            "SecRuleEngine On\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@restpath /tokens/{{tok}}\" \"id:9491,phase:1,pass\"\n\
             SecRule ARGS_PATH:tok \"@rx .\" \"id:9492,phase:1,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/tokens/P49_PATH_TOKEN", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("P49_PATH_TOKEN"),
            "P4-9 ARGS_PATH sanitiseMatched leaked path token in URI/audit:\n{text}"
        );
    }

    // P4-10: `php_name()` aliases (`?+password=`, `user.password=`, `password%00=`)
    // and Unicode case folding (`pa%C5%BFsword=` -> `ſ` folds to `s`) for args & cookies.
    {
        let log = dir.join("p410-php-unicode.log");
        let rules = format!(
            "SecRuleEngine On\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@contains /\" \"id:94100,phase:1,pass,auditlog,\
             sanitiseArg:password,sanitiseArg:user_password\"\n\
             SecRule REQUEST_COOKIES:sid_tok \"@rx .\" \"id:94101,phase:1,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(
            "/u?+password=P410_SPACE&user.password=P410_DOT&password%00=P410_NUL&pa%C5%BFsword=P410_UNI",
            "GET",
            "HTTP/1.1",
        )
        .unwrap();
        tx.add_request_header("Cookie", "sid.tok=P410_COOKIE_DOT")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in [
            "P410_SPACE",
            "P410_DOT",
            "P410_NUL",
            "P410_UNI",
            "P410_COOKIE_DOT",
        ] {
            assert!(
                !text.contains(leaked),
                "P4-10 php_name/Unicode folding leaked {leaked}:\n{text}"
            );
        }
    }

    // P4-11: JSON `SecJsonArgNames V2` (`secrets.secrets`, `array.array`, `array.password`)
    // and path-aware fallback past depth 128 + NDJSON.
    {
        let log = dir.join("p411-v2-ndjson.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecJsonArgNames V2\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /v2\" \"id:94110,phase:2,pass,auditlog,\
             sanitiseArg:secrets.secrets,sanitiseArg:array.password,sanitiseArg:json.auth.token\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        // Case A: structured V2 `secrets.secrets`
        let mut tx = waf.new_transaction();
        tx.process_uri("/v2", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(br#"{"secrets":["P411_V2_ARR_1","P411_V2_ARR_2"]}"#)
            .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("P411_V2_ARR_1") && !text.contains("P411_V2_ARR_2"),
            "P4-11 V2 secrets.secrets leaked:\n{text}"
        );

        // Case B: NDJSON + >128 depth preserving full path `json.auth.token` and `array.array.password`
        let log_nd = dir.join("p411-ndjson.log");
        let rules_nd = rules.replace(&log.display().to_string(), &log_nd.display().to_string());
        let waf_nd = ModSecurity::from_string(&rules_nd).unwrap();
        let mut tx2 = waf_nd.new_transaction();
        tx2.process_uri("/v2", "POST", "HTTP/1.1").unwrap();
        tx2.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx2.process_request_headers().unwrap();
        let mut nd_body = Vec::new();
        nd_body.extend(std::iter::repeat_n(b'[', 135));
        nd_body.extend(std::iter::repeat_n(b']', 135));
        nd_body.extend_from_slice(
            br#"
{"auth":{"token":"P411_ND_AUTH_TOK"}}
[{"password":"P411_ND_ARR_PASS"}]"#,
        );
        tx2.append_request_body(&nd_body).unwrap();
        tx2.process_request_body().unwrap();
        tx2.process_logging().unwrap();
        let text2 = read(&log_nd);
        assert!(
            !text2.contains("P411_ND_AUTH_TOK") && !text2.contains("P411_ND_ARR_PASS"),
            "P4-11 NDJSON/deep-nesting path-aware fallback leaked:\n{text2}"
        );
    }
}

/// Audit-log redaction of multipart, XML, URI, JSON and response arguments
/// (P5-7..P5-13 below).
#[test]
fn redaction_survives_duplicate_boundaries_xml_entities_and_malformed_json() {
    let dir = scratch("pass5-audit");

    // P5-7: Multipart fallback handles duplicate `name=`, duplicate
    // `Content-Disposition`, unquoted apostrophes (`filename=Bob's.txt`),
    // and backslash-escaped single quotes (`filename='a\'b;c'`) even after an
    // early fatal multipart parser abort.
    {
        let log = dir.join("p57-mp-fallback.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /m\" \"id:9570,phase:1,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let body = concat!(
            "--b57\r\n",
            "BadHeaderWithoutColon\r\n\r\nabort\r\n",
            "--b57\r\n",
            "Content-Disposition: form-data; name=\"benign\"; name=\"password\"\r\n\r\n",
            "P57_DUP_NAME\r\n",
            "--b57\r\n",
            "Content-Disposition: form-data; name=\"benign\"\r\n",
            "Content-Disposition: form-data; name=\"password\"\r\n\r\n",
            "P57_DUP_CD\r\n",
            "--b57\r\n",
            "Content-Disposition: form-data; filename=Bob's.txt; name=\"password\"\r\n\r\n",
            "P57_UNQUOTED_APOS\r\n",
            "--b57\r\n",
            "Content-Disposition: form-data; filename='a\\'b;c'; name=\"password\"\r\n\r\n",
            "P57_ESCAPED_SQUOTE\r\n",
            "--b57--\r\n",
        );
        let mut tx = waf.new_transaction();
        tx.process_uri("/m", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b57")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for secret in [
            "P57_DUP_NAME",
            "P57_DUP_CD",
            "P57_UNQUOTED_APOS",
            "P57_ESCAPED_SQUOTE",
        ] {
            assert!(
                !text.contains(secret),
                "P5-7 multipart fallback leaked {secret}:\n{text}"
            );
        }
    }

    // P5-8: Duplicate `boundary=` parameters, multiple multipart `Content-Type`
    // headers, and conflicting cross-type `Content-Type` headers (`application/xml`
    // + `application/json`) must all redact the body.
    for (idx, (cts, body, secret)) in [
        (
            vec!["multipart/form-data; boundary=FAKE; boundary=REAL"],
            b"--REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP58_DUP_BOUNDARY\r\n--REAL--\r\n"
                .as_slice(),
            "P58_DUP_BOUNDARY",
        ),
        (
            vec![
                "multipart/form-data; boundary=B1",
                "multipart/form-data; boundary=B2",
            ],
            b"--B2\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP58_MULTI_MP_CT\r\n--B2--\r\n"
                .as_slice(),
            "P58_MULTI_MP_CT",
        ),
        (
            vec!["application/xml", "application/json"],
            br#"{"password":"P58_CONFLICT_JSON"}"#.as_slice(),
            "P58_CONFLICT_JSON",
        ),
        (
            vec!["application/json", "application/xml"],
            b"<root><password>P58_CONFLICT_XML</password></root>".as_slice(),
            "P58_CONFLICT_XML",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let log = dir.join(format!("p58-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /c\" \"id:9580,phase:1,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/c", "POST", "HTTP/1.1").unwrap();
        for ct in cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains(secret),
            "P5-8 multi/conflicting Content-Type leaked {secret} (case {idx}):\n{text}"
        );
    }

    // P5-9: XML `sanitiseMatchedBytes` with zero-padded numeric entities,
    // comment/PI-split text nodes, and XML 1.0 §3.3.3 attribute whitespace.
    {
        let log = dir.join("p59-xml-decode.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule XML:/* \"@rx ^CARD_\" \"id:9590,phase:2,pass,auditlog,sanitiseMatchedBytes:0/4\"\n\
             SecRule XML://@* \"@rx ^ATTR_\" \"id:9591,phase:2,pass,auditlog,sanitiseMatchedBytes:0/4\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/x", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"<req>\
              <a>CARD_&#00000000000057;111_4242</a>\
              <b>CARD_222Q<!--split-->333_4242</b>\
              <c>CARD_444Q<?pi split?>555_4242</c>\
              <d tok=\"ATTR_666Q\t777Q\n888_4242\"/>\
              </req>",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in [
            "&#00000000000057;",
            "111_",
            "222Q",
            "333_",
            "444Q",
            "555_",
            "666Q",
            "777Q",
            "888_",
        ] {
            assert!(
                !text.contains(leaked),
                "P5-9 XML decode_xml_with_spans leaked {leaked}:\n{text}"
            );
        }
        assert!(text.contains("4242"), "P5-9 keep_tail=4 should remain");
    }

    // P5-10: RFC 3986 URI path secret containing BOTH literal `+` and `%XX`.
    {
        let log = dir.join("p510-path-plus-pct.log");
        let rules = format!(
            "SecRuleEngine On\nSecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@restpath /users/{{email}}/reset\" \"id:95100,phase:1,pass\"\n\
             SecRule ARGS_PATH:email \"@rx .\" \"id:95101,phase:1,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/users/alice+vip%40corp.com/reset", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("alice+vip") && !text.contains("corp.com"),
            "P5-10 RFC 3986 path secret with `+` and `%40` leaked:\n{text}"
        );
    }

    // P5-11: Malformed JSON (`... trailing`) fails closed to `[REDACTED]`
    // with zero secret leakage, while valid JSON preserves V1 array indices
    // (`.0`, `.1`) without over-masking non-targeted siblings.
    {
        let log = dir.join("p511-json-arr-idx.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /j\" \"id:95110,phase:2,pass,auditlog,\
             sanitiseArg:json.passwords.0,sanitiseArg:json.users.0.token,sanitiseArg:json.pins.0\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/j", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            br#"{"passwords":["P511_PASS_0","KEEP_PASS_1"],"users":[{"token":"P511_TOK_0"},{"token":"KEEP_TOK_1"}],"pins":[987654,111222]} trailing"#,
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in ["P511_PASS_0", "P511_TOK_0", "987654"] {
            assert!(
                !text.contains(leaked),
                "P5-11 malformed JSON leaked {leaked}:\n{text}"
            );
        }
        assert!(
            text.contains("[REDACTED]"),
            "P5-11 malformed JSON should fail closed to [REDACTED]:\n{text}"
        );

        truncate_log(&log);
        let mut tx_ok = waf.new_transaction();
        tx_ok.process_uri("/j", "POST", "HTTP/1.1").unwrap();
        tx_ok
            .add_request_header("Content-Type", "application/json")
            .unwrap();
        tx_ok.process_request_headers().unwrap();
        tx_ok
            .append_request_body(
                br#"{"passwords":["P511_PASS_0","KEEP_PASS_1"],"users":[{"token":"P511_TOK_0"},{"token":"KEEP_TOK_1"}],"pins":[987654,111222]}"#,
            )
            .unwrap();
        tx_ok.process_request_body().unwrap();
        tx_ok.process_logging().unwrap();
        let text_ok = read(&log);
        for leaked in ["P511_PASS_0", "P511_TOK_0", "987654"] {
            assert!(
                !text_ok.contains(leaked),
                "P5-11 valid JSON array index leaked {leaked}:\n{text_ok}"
            );
        }
        for kept in ["KEEP_PASS_1", "KEEP_TOK_1", "111222"] {
            assert!(
                text_ok.contains(kept),
                "P5-11 valid JSON over-masked non-targeted sibling {kept}:\n{text_ok}"
            );
        }
    }

    // P5-12: Dotted nested JSON keys (`{"data":{"user.password":"..."}}`) under
    // `sanitiseArg:user.password`.
    {
        let log = dir.join("p512-dotted-json.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /d\" \"id:95120,phase:2,pass,auditlog,sanitiseArg:user.password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/d", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(br#"{"data":{"user.password":"P512_DOTTED_SECRET"}}"#)
            .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("P512_DOTTED_SECRET"),
            "P5-12 dotted nested JSON key leaked:\n{text}"
        );
    }

    // P5-13: `RESPONSE_ARGS` pre-transform secret redaction under
    // `sanitiseMatched` and `sanitiseMatchedBytes` in Part E (`RESPONSE_BODY`)
    // and Part H (`msg`/`logdata`).
    {
        let log = dir.join("p513-resp-args.log");
        let rules = format!(
            "SecRuleEngine On\nSecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCEFHZ\n\
             SecRule RESPONSE_HEADERS:Content-Type \"@contains json\" \
               \"id:95130,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON\"\n\
             SecRule RESPONSE_ARGS:json.secret \"@rx ^P513_\" \
               \"id:95131,phase:4,pass,auditlog,t:removeWhitespace,msg:'secret=%{{MATCHED_VAR}}',sanitiseMatched\"\n\
             SecRule RESPONSE_ARGS:json.card \"@rx ^P513_\" \
               \"id:95132,phase:4,pass,auditlog,t:removeWhitespace,sanitiseMatchedBytes:0/4\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/api", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.add_response_header("Content-Type", "application/json")
            .unwrap();
        tx.process_response_headers().unwrap();
        tx.append_response_body(
            br#"{"secret":"P 5 1 3 _ F U L L","card":"P 5 1 3 _ C A R D _ 9999"}"#,
        )
        .unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("P 5 1 3 _ F U L L")
                && !text.contains("P513_FULL")
                && !text.contains("C A R D")
                && !text.contains("P513_CARD")
                && text.contains("9999"),
            "P5-13 RESPONSE_ARGS pre-transform redaction failed:\n{text}"
        );
    }
}

#[test]
fn redaction_survives_conflicting_content_types_and_doctype_quoting_linearly() {
    let dir = scratch("pass6");

    // P6-4a: Absent Content-Type with JSON+form hybrid decoy (`mask_json_args`
    // must NOT destroy `&password=` needed by the URL-encoded pass).
    {
        let log = dir.join("p64a-hybrid-no-ct.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /h\" \"id:96401,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/h", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(br#"{"password":"&password=P64A_FORM_SECRET"}"#)
            .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains("P64A_FORM_SECRET"),
            "P6-4a hybrid no-CT JSON+form secret leaked:\n{text}"
        );
    }

    // P6-4b: Conflicting XML + JSON Content-Type headers — XML pass must NOT
    // destroy JSON structure or vice versa.
    {
        let log = dir.join("p64b-xml-json-conflict.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /xj\" \"id:96402,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/xj", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.add_request_header("Content-Type", "application/json")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            br#"<password>{"password":"P64B_JSON_SECRET"}</password><wrap>{"password":"P64B_TAIL_SECRET"}</wrap>"#,
        )
        .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in ["P64B_JSON_SECRET", "P64B_TAIL_SECRET"] {
            assert!(
                !text.contains(leaked),
                "P6-4b conflicting XML+JSON secret {leaked} leaked:\n{text}"
            );
        }
    }

    // P6-4c: Duplicate multipart boundaries (`boundary=B1; boundary=B2`) where
    // B1's masked part wraps B2's delimiter/headers — B1 masking must NOT hide
    // B2's part from being redacted.
    {
        let log = dir.join("p64c-dup-boundary.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /mp\" \"id:96403,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/mp", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header(
            "Content-Type",
            "multipart/form-data; boundary=B1; boundary=B2",
        )
        .unwrap();
        tx.process_request_headers().unwrap();
        let body = concat!(
            "--B1\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n",
            "P64C_B1_SECRET\r\n",
            "--B2\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n",
            "P64C_B2_INNER\r\n",
            "--B1--\r\n",
            "P64C_B2_TAIL_SECRET\r\n",
            "--B2--\r\n"
        );
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in ["P64C_B1_SECRET", "P64C_B2_INNER", "P64C_B2_TAIL_SECRET"] {
            assert!(
                !text.contains(leaked),
                "P6-4c duplicate boundary secret {leaked} leaked:\n{text}"
            );
        }
    }

    // P6-4d: Conflicting response JSON + XML Content-Type headers.
    {
        let log = dir.join("p64d-resp-conflict.log");
        let rules = format!(
            "SecRuleEngine On\nSecResponseBodyAccess On\n\
             SecResponseBodyMimeType application/json application/xml\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCEFHZ\n\
             SecRule RESPONSE_HEADERS:Content-Type \"@contains json\" \
               \"id:96404,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON\"\n\
             SecRule RESPONSE_ARGS:json.secret \"@rx .\" \
               \"id:96405,phase:4,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/resp", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.add_response_header("Content-Type", "application/json")
            .unwrap();
        tx.add_response_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_response_headers().unwrap();
        tx.append_response_body(
            br#"{"secret":"<secret>P64D_IN_JSON</secret>"}<secret>P64D_IN_XML</secret>"#,
        )
        .unwrap();
        tx.process_response_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in ["P64D_IN_JSON", "P64D_IN_XML"] {
            assert!(
                !text.contains(leaked),
                "P6-4d conflicting response JSON+XML secret {leaked} leaked:\n{text}"
            );
        }
    }

    // P6-5: Quote-aware `<!DOCTYPE` skip in `decode_xml_with_spans` when a
    // quoted SYSTEM/PUBLIC URI contains `<!--`, `<?`, or `<![CDATA[`.
    // Uses `sanitiseMatchedBytes:0/4` so `s.args` remains empty and
    // `decode_xml_with_spans` is exercised directly (no `mask_xml_args` fallback).
    for (idx, lure) in ["<!--", "<?", "<![CDATA["].iter().enumerate() {
        let log = dir.join(format!("p65-doctype-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule XML:/* \"@rx ^P65_\" \
               \"id:96501,phase:2,pass,auditlog,sanitiseMatchedBytes:0/4\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/xml", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        let body = format!(
            "<!DOCTYPE req SYSTEM \"http://example.com/{lure}\">\
             <req><secret>P65_&#x44;OC_SECRET_{idx}_9999</secret></req>"
        );
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            text.contains("[id \"96501\"]"),
            "P6-5 rule 96501 must fire for DOCTYPE `{lure}`:\n{text}"
        );
        assert!(
            !text.contains(&format!("OC_SECRET_{idx}"))
                && !text.contains("&#x44;")
                && text.contains("9999"),
            "P6-5 DOCTYPE quoted `{lure}` bypassed sanitiseMatchedBytes XML redaction:\n{text}"
        );
    }

    // P6-6: `decode_xml_with_spans` preserves raw `\r\n` / `\r` matching
    // `xml.rs` `Event::Text` and `Event::CData` nodes (alongside entity/comment/
    // split-CDATA obfuscation). Uses `sanitiseMatchedBytes:0/4` to test
    // `decode_xml_with_spans` directly.
    for (idx, xml_body, frag1, frag2) in [
        (
            0,
            "<req><secret>P66_CR1\r\n<!--c-->P66_CR2_9999</secret></req>",
            "CR1",
            "CR2",
        ),
        (
            1,
            "<req><secret><![CDATA[P66_CD1\r\n]]><![CDATA[P66_CD2_9999]]></secret></req>",
            "CD1",
            "CD2",
        ),
        (
            2,
            "<req><secret>P66_ENT1&#x0d;\nP66_ENT2_9999</secret></req>",
            "ENT1",
            "ENT2",
        ),
    ] {
        let log = dir.join(format!("p66-xml-crlf-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule XML:/* \"@rx ^P66_\" \
               \"id:96601,phase:2,pass,auditlog,sanitiseMatchedBytes:0/4\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/xml", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(xml_body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            text.contains("[id \"96601\"]"),
            "P6-6 rule 96601 must fire for case {idx}:\n{text}"
        );
        assert!(
            !text.contains(frag1) && !text.contains(frag2) && text.contains("9999"),
            "P6-6 XML CRLF secret leaked for case {idx}:\n{text}"
        );
    }

    // P6-7: Multipart header-parameter parser differentials (RFC 9110 apostrophe,
    // unclosed quote, RFC 2045 trailing CFWS comments, missing semicolon).
    for (idx, ct, disp, boundary, label) in [
        (
            0,
            "multipart/form-data; foo='a; boundary=P67_B0; bar='",
            "form-data; name=\"password\"",
            "P67_B0",
            "RFC 9110 apostrophe in Content-Type before boundary=",
        ),
        (
            1,
            "multipart/form-data; boundary=P67_B1",
            "form-data; filename='a; name=\"password\"; x='",
            "P67_B1",
            "RFC 9110 apostrophe in Content-Disposition before name=",
        ),
        (
            2,
            "multipart/form-data; boundary=P67_B2",
            "form-data; filename=\"unclosed; name=\"password\"",
            "P67_B2",
            "unclosed double quote in Content-Disposition before name=",
        ),
        (
            3,
            "multipart/form-data; boundary=\"P67_B3\" (comment)",
            "form-data; name=\"password\" (comment)",
            "P67_B3",
            "RFC 2045 trailing CFWS comments on boundary= and name=",
        ),
        (
            4,
            "multipart/form-data boundary=P67_B4; boundary=FAKE",
            "form-data name=\"other\" name=\"password\"",
            "P67_B4",
            "missing semicolons after multipart/form-data and form-data",
        ),
    ] {
        let log = dir.join(format!("p67-mp-hdr-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /up\" \"id:96700,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/up", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        let secret = format!("P67_SECRET_{idx}");
        let body = format!(
            "--{boundary}\r\nContent-Disposition: {disp}\r\n\r\n{secret}\r\n--{boundary}--\r\n"
        );
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains(&secret),
            "P6-7 multipart header differential ({label}) leaked {secret}:\n{text}"
        );
    }

    // P6-8: Linear-time O(N) audit redaction under adversarial deeply nested
    // JSON arrays/objects, unmatched XML closing tags, ultra-long dotted form
    // keys, and repeated unclosed `<!DOCTYPE "` declarations.
    {
        let log = dir.join("p68-dos.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /dos\" \"id:96800,phase:2,pass,auditlog,\
             sanitiseArg:password,sanitiseArg:array,sanitiseArg:a.b.password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        let nested_arr = format!("{}\"P68_ARR_SECRET\"{}", "[".repeat(5000), "]".repeat(5000));
        let nested_obj = format!(
            "{}\"password\":\"P68_OBJ_SECRET\"{}",
            "{".repeat(5000),
            "}".repeat(5000)
        );
        let mismatched_xml = format!(
            "{}<password>P68_XML_SECRET</password>{}",
            "<a>".repeat(5000),
            "</b>".repeat(5000)
        );
        let dotted_form = format!("{}password=P68_FORM_SECRET", "a.".repeat(25_000));
        let unclosed_decls = format!(
            "{}<password>P68_DECL_SECRET</password>",
            "<!DOCTYPE \"".repeat(5000)
        );

        let start = std::time::Instant::now();
        for (ct, body) in [
            ("application/json", nested_arr.as_bytes()),
            ("application/json", nested_obj.as_bytes()),
            ("application/xml", mismatched_xml.as_bytes()),
            ("application/x-www-form-urlencoded", dotted_form.as_bytes()),
            ("application/xml", unclosed_decls.as_bytes()),
        ] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/dos", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "P6-8 adversarial audit redaction took {elapsed:?} (expected O(N) < 2s)"
        );
        let text = read(&log);
        for leaked in ["P68_OBJ_SECRET", "P68_XML_SECRET", "P68_FORM_SECRET"] {
            assert!(
                !text.contains(leaked),
                "P6-8 adversarial payload leaked {leaked}"
            );
        }
    }
}

#[test]
fn redaction_keeps_offsets_with_empty_args_and_doctype_subsets_linearly() {
    let dir = scratch("pass7");

    // P7-6: XML `<!DOCTYPE` declarations (external PUBLIC with quoted `<!--`/`-->`,
    // internal subset `[ <!ENTITY x "-->"> ]`, and >16 unclosed `<!DOCTYPE "`
    // declarations without a fixed scan-count cap bypass).
    // Uses `ARGS_GET:probe` with `sanitiseMatchedBytes:0/4` so `s.args` stays
    // empty and `decode_xml_with_spans` is exercised directly even when
    // `variables/request.rs` refuses internal-subset/malformed DOCTYPE bodies.
    for (idx, body, probe, secret) in [
        (
            0,
            "<!DOCTYPE req [ <!ENTITY x \"-->\"> <!ELEMENT req ANY> ]>\
             <req><secret>P76_&#x45;NT_SECRET_9999</secret></req>"
                .to_string(),
            "P76_ENT_SECRET_9999",
            "NT_SECRET",
        ),
        (
            1,
            "<!DOCTYPE req [ <!ENTITY x \"<!--\"> ]>\
             <req><secret>P76_&#x43;MT_SECRET_9999</secret></req>"
                .to_string(),
            "P76_CMT_SECRET_9999",
            "MT_SECRET",
        ),
        (
            2,
            "<!DOCTYPE req PUBLIC \"<!--\" \"-->\">\
             <req><secret>P76_&#x50;UB_SECRET_9999</secret></req>"
                .to_string(),
            "P76_PUB_SECRET_9999",
            "UB_SECRET",
        ),
        (
            3,
            format!(
                "{}<req><secret>P76_&#x55;NCLOSED20_9999</secret></req>",
                "<!DOCTYPE \"".repeat(24)
            ),
            "P76_UNCLOSED20_9999",
            "NCLOSED20",
        ),
    ] {
        let log = dir.join(format!("p76-xml-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS_GET:probe \"@rx ^P76_\" \
               \"id:97601,phase:2,pass,auditlog,sanitiseMatchedBytes:0/4\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(&format!("/xml?probe={probe}"), "POST", "HTTP/1.1")
            .unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            text.contains("[id \"97601\"]"),
            "P7-6 rule 97601 must fire for case {idx}:\n{text}"
        );
        assert!(
            !text.contains(secret) && !text.contains("&#x") && text.contains("9999"),
            "P7-6 XML declaration case {idx} leaked {secret}:\n{text}"
        );
    }

    // P7-7: Zero-expansion `out.len() == raw.len()` preserves exact offsets
    // when empty targeted args/cookies (`a=`, `sid=`) precede secrets masked by
    // `sanitiseMatched` in form bodies, query strings, and `Cookie:` headers.
    {
        let log = dir.join("p77-zero-expand.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@contains /p77\" \
               \"id:97700,phase:2,pass,auditlog,sanitiseArg:a,sanitiseArg:b\"\n\
             SecRule ARGS:secret \"@rx ^P77_\" \
               \"id:97701,phase:2,pass,auditlog,sanitiseMatched\"\n\
             SecRule REQUEST_COOKIES:sid \"@rx ^$\" \
               \"id:97702,phase:1,pass,auditlog,sanitiseMatched\"\n\
             SecRule REQUEST_COOKIES:tok \"@rx ^P77_\" \
               \"id:97703,phase:1,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/p77?a=&b=&secret=P77_URI_SECRET", "POST", "HTTP/1.1")
            .unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.add_request_header("Cookie", "sid=; tok=P77_COOKIE_SECRET")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"a=&b=&secret=P77_FORM_SECRET")
            .unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        for leaked in ["P77_URI_SECRET", "P77_COOKIE_SECRET", "P77_FORM_SECRET"] {
            assert!(
                !text.contains(leaked),
                "P7-7 empty-arg placeholder shifted offsets and leaked {leaked}:\n{text}"
            );
        }
        assert!(
            text.contains("a=*&b=*&secret=**************")
                && text.contains("sid=*; tok=*****************"),
            "P7-7 expected `*` placeholders for empty targets plus full masking:\n{text}"
        );
    }

    // P7-8: Multipart header differentials (unquoted comma in boundary, leading
    // RFC 2045 CFWS comments, whitespace around `=`, literal single-quoted
    // boundary, and RFC 5987 `name*=UTF-8''password`).
    for (idx, ct, disp, boundary, label) in [
        (
            0,
            "multipart/form-data; boundary=a,b/c",
            "form-data; name=\"password\"",
            "a,b/c",
            "unquoted comma inside boundary=",
        ),
        (
            1,
            "multipart/form-data; boundary=(lead) \"P78_B1\" (trail)",
            "form-data; name=(lead) \"password\" (trail)",
            "P78_B1",
            "leading and trailing RFC 2045 CFWS comments",
        ),
        (
            2,
            "multipart/form-data boundary = P78_B2",
            "form-data name = \"password\"",
            "P78_B2",
            "whitespace around `=` with omitted semicolons",
        ),
        (
            3,
            "multipart/form-data; boundary='P78_B3'",
            "form-data; name=\"password\"",
            "'P78_B3'",
            "RFC 9110 literal single-quoted boundary token",
        ),
        (
            4,
            "multipart/form-data; boundary=P78_B4",
            "form-data; name*=UTF-8''password",
            "P78_B4",
            "RFC 5987 ext-value `name*=UTF-8''password`",
        ),
    ] {
        let log = dir.join(format!("p78-mp-{idx}.log"));
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /up\" \"id:97800,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/up", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        let secret = format!("P78_SECRET_{idx}");
        let body = format!(
            "--{boundary}\r\nContent-Disposition: {disp}\r\n\r\n{secret}\r\n--{boundary}--\r\n"
        );
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(
            !text.contains(&secret),
            "P7-8 multipart differential ({label}) leaked {secret}:\n{text}"
        );
    }

    // P7-9: `SanitiseArgMatcher` XML `@ns:token`, JSON V2 `array.array.`
    // ancestor prefix (`sanitiseArg:array.user`), and PHP `_` normalized keys
    // (`json_a_b`, `xml_req_secret`).
    {
        let log = dir.join("p79-matcher.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecJsonArgNames V2\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /m\" \"id:97900,phase:2,pass,auditlog,\
               sanitiseArg:@ns:token,sanitiseArg:array.user,\
               sanitiseArg:json_a_b,sanitiseArg:xml_req_secret\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        for (ct, body) in [
            (
                "application/xml",
                br#"<req xmlns:ns="urn:x" ns:token="P79_NS_ATTR"><secret>P79_PHP_XML</secret></req>"#
                    .as_slice(),
            ),
            (
                "application/json",
                br#"[{"user":{"secret":"P79_V2_ANCESTOR"}}]"#.as_slice(),
            ),
            (
                "application/json",
                br#"{"a":{"b":"P79_PHP_JSON"}}"#.as_slice(),
            ),
        ] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/m", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let text = read(&log);
        for leaked in [
            "P79_NS_ATTR",
            "P79_PHP_XML",
            "P79_V2_ANCESTOR",
            "P79_PHP_JSON",
        ] {
            assert!(
                !text.contains(leaked),
                "P7-9 SanitiseArgMatcher missed {leaked}:\n{text}"
            );
        }
    }

    // P7-10: Sub-second O(N) audit redaction under all 4 Pass-7 DoS payloads:
    // (1) 98 KB JSON long key + 16k array items,
    // (2) 500 KB Content-Disposition with 50,000 params,
    // (3) 500 folded Content-Type boundaries (secret on the LAST boundary),
    // (4) 180 KB XML long element name + 5,000 attributes + 10k unclosed `<!DOCTYPE [`.
    {
        let log = dir.join("p710-dos.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /dos7\" \"id:97100,phase:2,pass,auditlog,\
               sanitiseArg:password,sanitiseArg:a.b.password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        let json_dos = format!(
            "{{\"{}\":[{}],\"password\":\"P710_JSON_SECRET\"}}",
            "A".repeat(65_536),
            "0,".repeat(16_000).trim_end_matches(',')
        );
        let disp_dos = format!(
            "--b710\r\nContent-Disposition: form-data{}; name=\"password\"\r\n\r\n\
             P710_DISP_SECRET\r\n--b710--\r\n",
            ";x=1".repeat(50_000)
        );
        let boundaries_500 = (0..500)
            .map(|i| format!("multipart/form-data; boundary=B710_{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let body_last_boundary =
            "--B710_499\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n\
             P710_LAST_BOUNDARY_SECRET\r\n--B710_499--\r\n";
        let xml_long_tag = format!(
            "<{} {}/><password>P710_XML_TAG_SECRET</password>",
            "a".repeat(32_768),
            (0..5_000)
                .map(|i| format!("k{i}=\"v\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let xml_unclosed_bracket = format!(
            "{}<password>P710_XML_DECL_SECRET</password>",
            "<!DOCTYPE [".repeat(10_000)
        );

        let start = std::time::Instant::now();
        for (ct, body) in [
            ("application/json", json_dos.as_bytes()),
            ("multipart/form-data; boundary=b710", disp_dos.as_bytes()),
            (boundaries_500.as_str(), body_last_boundary.as_bytes()),
            ("application/xml", xml_long_tag.as_bytes()),
            ("application/xml", xml_unclosed_bracket.as_bytes()),
        ] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/dos7", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "P7-10 adversarial DoS suite took {elapsed:?} (expected O(N) < 2s)"
        );
        let text = read(&log);
        for leaked in [
            "P710_JSON_SECRET",
            "P710_DISP_SECRET",
            "P710_LAST_BOUNDARY_SECRET",
            "P710_XML_TAG_SECRET",
            "P710_XML_DECL_SECRET",
        ] {
            assert!(
                !text.contains(leaked),
                "P7-10 adversarial DoS payload leaked {leaked}"
            );
        }
    }
}

#[test]
fn redaction_reaches_long_ancestor_xml_attrs_and_cfws_comments_linearly() {
    let dir = scratch("pass8");

    // P8-4: XML qualified attribute suffixes must never be starved by long
    // ancestor element names (`<PaymentAuthorizationRequest><card cvv="..."/>`).
    {
        let log = dir.join("p84-xml-attr.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /p84\" \"id:98400,phase:2,pass,auditlog,\
               sanitiseArg:card.@cvv,\
               sanitiseArg:ns:card.@ns:cvv,\
               sanitiseArg:xml_paymentauthorizationrequest_card_@pin\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let body = concat!(
            "<PaymentAuthorizationRequest>",
            "<card cvv=\"P84_CVV_1\" pin=\"P84_PIN_3\"/>",
            "<VeryLongNamespaceEnvelopeElement>",
            "<ns:card ns:cvv=\"P84_CVV_2\"/>",
            "</VeryLongNamespaceEnvelopeElement>",
            "</PaymentAuthorizationRequest>"
        );
        let mut tx = waf.new_transaction();
        tx.process_uri("/p84", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        for leaked in ["P84_CVV_1", "P84_CVV_2", "P84_PIN_3"] {
            assert!(
                !text.contains(leaked),
                "P8-4 XML qualified attribute suffix leaked {leaked}:\n{text}"
            );
        }
    }

    // P8-5: XML `<!DOCTYPE` with quoted `"<!--"` + `<!` / `<!DOCTYPE` / W3C
    // internal-subset comments & PIs, plus unclosed `<!--` / `<?`, must never
    // swallow `<secret>` in `mask_xml_args` (`sanitiseArg`) OR in
    // `decode_xml_with_spans` (`sanitiseMatched` on `XML://secret/text()`).
    {
        let log_arg = dir.join("p85-xml-arg.log");
        let rules_arg = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /p85\" \"id:98501,phase:2,pass,auditlog,sanitiseArg:secret\"",
            log_arg.display()
        );
        let waf_arg = ModSecurity::from_string(&rules_arg).unwrap();
        let cases = [
            (
                "P85_DOC_BANG",
                "<!DOCTYPE req SYSTEM \"<!--\" <!><req><secret>P85_DOC_BANG</secret></req>",
            ),
            (
                "P85_DOC_NESTED",
                "<!DOCTYPE req SYSTEM \"<!--\" <!DOCTYPE><req><secret>P85_DOC_NESTED</secret></req><!-- tail -->",
            ),
            (
                "P85_DOC_CMT",
                "<!DOCTYPE req [<!-- [ \" ' -->]><req><secret>P85_DOC_CMT</secret></req>",
            ),
            (
                "P85_DOC_PI",
                "<!DOCTYPE req [<?pi [ \" ' ?>]><req><secret>P85_DOC_PI</secret></req>",
            ),
            (
                "P85_UNCLOSED_CMT",
                "<!-- unclosed <req><secret>P85_UNCLOSED_CMT</secret></req>",
            ),
            (
                "P85_UNCLOSED_PI",
                "<?pi unclosed <req><secret>P85_UNCLOSED_PI</secret></req>",
            ),
        ];
        for (_, body) in cases {
            let mut tx = waf_arg.new_transaction();
            tx.process_uri("/p85", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", "application/xml")
                .unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let text = read(&log_arg);
        for (secret, _) in cases {
            assert!(
                !text.contains(secret),
                "P8-5 mask_xml_args DOCTYPE/comment bypass leaked {secret}:\n{text}"
            );
        }

        // Independently verify `decode_xml_with_spans` via `sanitiseMatched`
        // (NO `sanitiseArg`) with XML entity-encoded secret values.
        let log_matched = dir.join("p85-xml-matched.log");
        let rules_matched = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_HEADERS:Content-Type \"@contains xml\" \"id:98510,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
             SecRule XML:/* \"@rx P85M_\" \"id:98511,phase:2,pass,auditlog,sanitiseMatched\"\n\
             SecRule ARGS_GET:probe \"@rx P85M_\" \"id:98512,phase:2,pass,auditlog,sanitiseMatched\"",
            log_matched.display()
        );
        let waf_matched = ModSecurity::from_string(&rules_matched).unwrap();
        let matched_cases = [
            (
                "P85M_BANG",
                "/p85m",
                "<!DOCTYPE req SYSTEM \"<!--\" <!><req><secret>&#80;85M_BANG</secret></req>",
            ),
            (
                "P85M_NESTED",
                "/p85m",
                "<!DOCTYPE req SYSTEM \"<!--\" <!DOCTYPE><req><secret>&#80;85M_NESTED</secret></req><!-- tail -->",
            ),
            (
                "P85M_CMT",
                "/p85m?probe=P85M_CMT",
                "<!DOCTYPE req [<!-- [ \" ' -->]><req><secret>&#80;85M_CMT</secret></req>",
            ),
            (
                "P85M_PI",
                "/p85m?probe=P85M_PI",
                "<!DOCTYPE req [<?pi [ \" ' ?>]><req><secret>&#80;85M_PI</secret></req>",
            ),
        ];
        for (_, uri, body) in matched_cases {
            let mut tx = waf_matched.new_transaction();
            tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", "application/xml")
                .unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let text_m = read(&log_matched);
        for (secret, _, _) in matched_cases {
            assert!(
                !text_m.contains(secret) && !text_m.contains("&#80;"),
                "P8-5 decode_xml_with_spans DOCTYPE bypass leaked {secret}:\n{text_m}"
            );
        }
    }

    // P8-6: Multipart RFC 2045 CFWS comments (`(a;b) boundary=...`,
    // `boundary(a=1)=...`, `name(a=1)=...`, and balanced comments containing
    // `;boundary=f1..f8` that must never evict the real boundary).
    {
        let log = dir.join("p86-mp-cfws.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /p86\" \"id:98600,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let cases = [
            (
                "multipart/form-data; (a;b) boundary=P86_B1",
                "--P86_B1\r\nContent-Disposition: form-data; (a;b) name=\"password\"\r\n\r\nP86_SEC_1\r\n--P86_B1--\r\n",
                "P86_SEC_1",
            ),
            (
                "multipart/form-data; boundary(a=1)=P86_B2",
                "--P86_B2\r\nContent-Disposition: form-data; name(a=1)=\"password\"\r\n\r\nP86_SEC_2\r\n--P86_B2--\r\n",
                "P86_SEC_2",
            ),
            (
                "multipart/form-data; (a;boundary=f1;boundary=f2;boundary=f3;boundary=f4;boundary=f5;boundary=f6;boundary=f7;boundary=f8) boundary=P86_REAL; (b;boundary=t1;boundary=t2;boundary=t3;boundary=t4;boundary=t5;boundary=t6;boundary=t7;boundary=t8) x=1",
                "--P86_REAL\r\nContent-Disposition: form-data; name*(a=1)=UTF-8''%70assword\r\n\r\nP86_SEC_3\r\n--P86_REAL--\r\n",
                "P86_SEC_3",
            ),
        ];
        for (ct, body, _) in cases {
            let mut tx = waf.new_transaction();
            tx.process_uri("/p86", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let text = read(&log);
        for (_, _, secret) in cases {
            assert!(
                !text.contains(secret),
                "P8-6 multipart RFC 2045 CFWS bypass leaked {secret}:\n{text}"
            );
        }
    }

    // P8-7: `redact_audit_text` must keep `out.len() == raw.len()` across
    // `mask_variable_value_in_place` + `targeted_secret_values()` before
    // inserting empty `*` placeholders so a partial `sanitiseMatched` hit next
    // to an empty targeted param (`a=`) never breaks full secret redaction.
    {
        let log = dir.join("p87-redact-text.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule ARGS_GET:probe \"@streq P87_PART\" \"id:98700,phase:1,pass,nolog,sanitiseMatched\"\n\
             SecRule ARGS_GET:probe_ck \"@streq P87_CK\" \"id:98701,phase:1,pass,nolog,sanitiseMatched\"\n\
             SecRule REQUEST_COOKIES:a \"@streq \" \"id:98702,phase:1,pass,nolog,sanitiseMatched\"\n\
             SecRule REQUEST_HEADERS:Cookie \"@contains note=\" \"id:98703,phase:1,pass,auditlog,\
               sanitiseArg:secret_ck,logdata:%{{MATCHED_VAR}}\"\n\
             SecRule REQUEST_BODY \"@contains note=\" \"id:98704,phase:2,pass,auditlog,\
               sanitiseArg:a,sanitiseArg:secret,logdata:%{{MATCHED_VAR}}\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(
            "/p87?probe=P87_PART&probe_ck=P87_CK&secret=P87_PART_TAIL&secret_ck=P87_CK_TAIL",
            "POST",
            "HTTP/1.1",
        )
        .unwrap();
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        tx.add_request_header("Cookie", "a=; note=P87_CK_TAIL")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"a=&note=P87_PART_TAIL").unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        let sec_h = text.split("---H--\n").nth(1).unwrap_or("");
        assert!(
            !sec_h.contains("P87_PART_TAIL")
                && !sec_h.contains("P87_CK_TAIL")
                && !sec_h.contains("_TAIL"),
            "P8-7 redact_audit_text eager `*` expansion broke secret needle redaction in Section H:\n{sec_h}"
        );
        assert!(
            sec_h.contains("a=*&note=*************") && sec_h.contains("a=*; note=***********"),
            "P8-7 must insert empty `a=*` placeholders AND redact full secrets in Section H:\n{sec_h}"
        );
    }

    // P8-8 & P8-9 (+ P8-5 XML DoS): Sub-second, low-memory O(N) redaction on:
    // (1) 200 KB JSON `{"<100KB>":[[[[...100k` (previously ~10 GB OOM via V2Names),
    // (2) 200 KB `Content-Type` with `boundary=a()()...` (100k empty CFWS comments),
    // (3) 140 KB XML with 10k `<!DOCTYPE [` + `]` + quoted `">"`.
    {
        let log = dir.join("p88-p89-dos.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /dos8\" \"id:98800,phase:2,pass,auditlog,\
               sanitiseArg:password,sanitiseArg:a.b.password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        let json_oom = format!(
            "{{\"{}\":{} \"password\":\"P88_JSON_OOM_SECRET\"}}",
            "a".repeat(100_000),
            "[".repeat(100_000)
        );
        let cfws_dos_ct = format!(
            "multipart/form-data; boundary=P89_B{}",
            "()".repeat(100_000)
        );
        let cfws_dos_body = "--P89_B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n\
             P89_CFWS_SECRET\r\n--P89_B--\r\n";
        let xml_quoted_gt_dos = format!(
            "{}{}\">\"<req><password>P85_XML_DOS_SECRET</password></req>",
            "<!DOCTYPE [".repeat(5_000),
            "]".repeat(4_999)
        );
        let xml_unbalanced_quoted_gt_dos = format!(
            "{}\">\"<password>P85_XML_DOS_SECRET_2</password>",
            "<!DOCTYPE [".repeat(10_000),
        );

        let start = std::time::Instant::now();
        for (ct, body) in [
            ("application/json", json_oom.as_bytes()),
            (cfws_dos_ct.as_str(), cfws_dos_body.as_bytes()),
            ("application/xml", xml_quoted_gt_dos.as_bytes()),
            ("application/xml", xml_unbalanced_quoted_gt_dos.as_bytes()),
        ] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/dos8", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "P8-8/P8-9/P8-5 adversarial DoS/OOM suite took {elapsed:?} (expected O(N) < 2s)"
        );
        let text = read(&log);
        for leaked in [
            "P88_JSON_OOM_SECRET",
            "P89_CFWS_SECRET",
            "P85_XML_DOS_SECRET",
            "P85_XML_DOS_SECRET_2",
        ] {
            assert!(
                !text.contains(leaked),
                "P8-8/P8-9/P8-5 adversarial DoS payload leaked {leaked}"
            );
        }
    }
}

#[test]
fn redaction_handles_namespaced_ancestors_doctype_decoys_and_unclosed_cdata() {
    let dir = scratch("pass9");

    // P9-7: `mask_xml_args` must check namespace-qualified suffix targets when
    // an ancestor carries a namespace prefix (`<ns:req><user secret="..."/>`)
    // even though the element and attribute themselves are unprefixed, and
    // restore `prefixed_ancestors` cleanly on closing tags.
    {
        let log = dir.join("p97-xml-ns-ancestor.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /p97\" \"id:99700,phase:2,pass,auditlog,\
               sanitiseArg:ns:req.user.secret,sanitiseArg:ns:req.user.@token\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();
        let body = concat!(
            "<root>",
            "<ns:req><user secret=\"P97_ATTR_SECRET\" token=\"P97_AT_SECRET\" other=\"P97_PUBLIC_OK\"/>",
            "<a:mid><user secret=\"P97_DEEP_SECRET\"/></a:mid></ns:req>",
            "<req><user secret=\"P97_OUTSIDE_OK\"/></req>",
            "</root>"
        );
        let mut tx = waf.new_transaction();
        tx.process_uri("/p97", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        for leaked in ["P97_ATTR_SECRET", "P97_AT_SECRET"] {
            assert!(
                !text.contains(leaked),
                "P9-7 unprefixed attribute under prefixed ancestor leaked {leaked}:\n{text}"
            );
        }
        assert!(
            text.contains("P97_PUBLIC_OK") && text.contains("P97_OUTSIDE_OK"),
            "P9-7 must preserve non-matching sibling/outside attributes:\n{text}"
        );
    }

    // P9-8: Malformed `<!DOCTYPE [` or `<!ELEMENT '` decoys before a real
    // `<!DOCTYPE ...>` must never starve `skip_xml_declaration_bounded`, and
    // repeated quote-parity-alternating decoys must stay strictly O(N).
    {
        let log = dir.join("p98-xml-decl-memo.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_HEADERS:Content-Type \"@contains xml\" \"id:99800,phase:1,pass,ctl:requestBodyProcessor=XML\"\n\
             SecRule REQUEST_URI \"@streq /p98\" \"id:99801,phase:2,pass,auditlog,sanitiseArg:password\"\n\
             SecRule REQUEST_HEADERS:X-Match \"@rx ^P98_ENT_\" \"id:99802,phase:2,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        // P9-8a: 5x `<!DOCTYPE [` + `<!-- ]]]]]] -->` + real `<!DOCTYPE req SYSTEM "<!--">`
        let p98a = format!(
            "{}<!-- {} --><!DOCTYPE req SYSTEM \"<!--\"><req><password>P98_DOC_SECRET</password><note>P98_&#69;NT_SECRET</note></req><!-- tail -->",
            "<!DOCTYPE [".repeat(5),
            "]".repeat(6)
        );
        // P9-8b: Sibling `20x <!ELEMENT '` starvation before real `<!DOCTYPE>`
        let p98b = format!(
            "{}<!DOCTYPE req SYSTEM \"<!--\"><req><password>P98_ELEM_SECRET</password></req>'<!-- tail -->",
            "<!ELEMENT '".repeat(20)
        );
        // P9-8c: Decoys before a real `<!DOCTYPE>` WITH internal subset (`depth == 1`)
        let p98c = format!(
            "{}<!-- {} --><!DOCTYPE req [ <!ENTITY x \"<!--\"> ]><req><password>P98_SUBSET_SECRET</password></req><!-- tail -->",
            "<!DOCTYPE [".repeat(10),
            "]".repeat(12)
        );
        // P9-8d: Large quote-parity-alternating `<!DOCTYPE [` DoS payload + real `<!DOCTYPE>`
        let p98d = format!(
            "{}<!-- {} --><!DOCTYPE req SYSTEM \"<!--\"><req><password>P98_DOS_SECRET</password></req><!-- tail -->",
            "<!DOCTYPE [ \"<!DOCTYPE [ '".repeat(1_000),
            "]".repeat(2_005)
        );

        let start = std::time::Instant::now();
        for body in [&p98a, &p98b, &p98c, &p98d] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/p98", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", "application/xml")
                .unwrap();
            tx.add_request_header("X-Match", "P98_ENT_SECRET").unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "P9-8 XML declaration memoization DoS suite took {elapsed:?} (expected O(N) < 2s)"
        );
        let text = read(&log);
        for leaked in [
            "P98_DOC_SECRET",
            "P98_&#69;NT_SECRET",
            "P98_ENT_SECRET",
            "P98_ELEM_SECRET",
            "P98_SUBSET_SECRET",
            "P98_DOS_SECRET",
        ] {
            assert!(
                !text.contains(leaked),
                "P9-8 XML declaration starvation bypass leaked {leaked}"
            );
        }
    }

    // P9-9 & P9-10: Balanced `x=(; boundary=REAL; y=)` / `x=(; name="password"; y=)`
    // and clean quoted decoys `a="x;boundary=f1"` before/after an anomalous quote
    // must never suppress or evict real multipart boundary/name redaction.
    {
        let log = dir.join("p99-p910-multipart.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /p99\" \"id:99900,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        let cases: Vec<(&str, &str, String, &str)> = vec![
            (
                "P9-9a balanced paren boundary",
                "multipart/form-data; x=(; boundary=P99_REAL; y=)",
                "--P99_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP99_CT_SECRET\r\n--P99_REAL--\r\n".into(),
                "P99_CT_SECRET",
            ),
            (
                "P9-9b balanced paren Content-Disposition name",
                "multipart/form-data; boundary=P99_CD",
                "--P99_CD\r\nContent-Disposition: form-data; x=(; name=\"password\"; y=)\r\n\r\nP99_CD_SECRET\r\n--P99_CD--\r\n".into(),
                "P99_CD_SECRET",
            ),
            (
                "P9-9c combined balanced paren CT + CD",
                "multipart/form-data; x=(; boundary=P99_BOTH; y=)",
                "--P99_BOTH\r\nContent-Disposition: form-data; x=(; name=\"password\"; y=)\r\n\r\nP99_BOTH_SECRET\r\n--P99_BOTH--\r\n".into(),
                "P99_BOTH_SECRET",
            ),
            (
                "P9-10a quoted decoys before/after unclosed quote",
                r#"multipart/form-data; a="x;boundary=f1"; b="x;boundary=f2"; c="unclosed; boundary=P910_REAL; d="x;boundary=t1"; e="x;boundary=t2""#,
                "--P910_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP910_UNCLOSED_SECRET\r\n--P910_REAL--\r\n".into(),
                "P910_UNCLOSED_SECRET",
            ),
            (
                "P9-10b quoted decoys around balanced paren boundary",
                r#"multipart/form-data; a="x;boundary=f1"; b="x;boundary=f2"; x=(; boundary=P910_BAL; y=); d="x;boundary=t1"; e="x;boundary=t2""#,
                "--P910_BAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP910_BAL_SECRET\r\n--P910_BAL--\r\n".into(),
                "P910_BAL_SECRET",
            ),
            (
                "P9-10c quoted decoys before EOF unclosed quote",
                r#"multipart/form-data; a="x;boundary=f1"; b="x;boundary=f2"; c="unclosed; boundary=P910_EOF"#,
                "--P910_EOF\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP910_EOF_SECRET\r\n--P910_EOF--\r\n".into(),
                "P910_EOF_SECRET",
            ),
        ];

        for (label, ct, body, secret) in &cases {
            let mut tx = waf.new_transaction();
            tx.process_uri("/p99", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();

            let text = read(&log);
            assert!(
                !text.contains(secret),
                "{label}: multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }

    // P9-11: Unclosed `<![CDATA[` must never jump to EOF outside a masked
    // element in `mask_xml_args` or in `decode_xml_with_spans`.
    {
        let log = dir.join("p911-unclosed-cdata.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_HEADERS:Content-Type \"@contains xml\" \"id:99110,phase:1,pass,ctl:requestBodyProcessor=XML\"\n\
             SecRule REQUEST_URI \"@streq /p911\" \"id:99111,phase:2,pass,auditlog,sanitiseArg:password\"\n\
             SecRule REQUEST_HEADERS:X-Match \"@rx ^P911_ENT_\" \"id:99112,phase:2,pass,auditlog,sanitiseMatched\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        for (body, secret) in [
            (
                "<req><![CDATA[<password>P911_ARG_SECRET</password></req>",
                "P911_ARG_SECRET",
            ),
            (
                "<password><![CDATA[P911_INSIDE_SECRET</password>",
                "P911_INSIDE_SECRET",
            ),
            (
                "<req><![CDATA[<note>P911_&#69;NT_SECRET</note></req>",
                "P911_&#69;NT_SECRET",
            ),
        ] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/p911", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", "application/xml")
                .unwrap();
            tx.add_request_header("X-Match", "P911_ENT_SECRET").unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();

            let text = read(&log);
            assert!(
                !text.contains(secret) && !text.contains("P911_ENT_SECRET"),
                "P9-11 unclosed CDATA bypass leaked {secret}:\n{text}"
            );
        }
    }
}

/// Adversarial audit redaction & CPU-DoS invariants:
/// - P10-5: Whitespace-split pseudo-parameters (`a=x boundary=p1..p8`) isolated
///   from Tier 1 so they cannot evict genuine `; boundary=REAL`.
/// - P10-6: RFC 2045 inline comment before `"` (`a=(c)"x;boundary=f1"`) stays
///   quoted in `!allow_cfws`, never flooding Tier 2 (`quoted_primary`).
/// - P10-7: Mid-token `'` / `"` in `split_unquoted_ws_spans` (`a=Bob's`,
///   `filename=Bob's.txt`, `a=foo"bar`) never swallows `name="password"`.
/// - P10-8: Trailing-garbage decoys (`a="x;boundary=f1" g`) cannot evict clean
///   recovered boundaries, and RFC 7578 non-backslash-escaping `\"`
///   (`a="x\"; boundary=REAL; y="`, `filename="c:\"; name=password; y="`) is
///   cleanly split and redacted.
/// - P10-9: Lazy sorted `-->` / `?>` tables eliminate `O(N^2)` CPU DoS on
///   `<!DOCTYPE [<![CDATA[<!--]]>...` and `<?` decoys.
/// - P10-10: Unconditional `XmlDeclMemo::mark_visited_dead` after `deep_budget`
///   exhaustion eliminates `O(N^2)` CPU DoS on repeated `<!DOCTYPE ...[[[[`.
#[test]
fn multipart_param_isolation_and_xml_declaration_scans_stay_linear() {
    let dir = scratch("pass10");

    // P10-5, P10-6, P10-7, P10-8: Multipart header parameter isolation & parity.
    {
        let log = dir.join("p10-multipart.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_URI \"@streq /p10\" \"id:101000,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        let cases: Vec<(&str, &str, String, &str)> = vec![
            (
                "P10-5 ws pseudo-param flood around genuine ; boundary=",
                "multipart/form-data; a=x boundary=p1 boundary=p2 boundary=p3 boundary=p4 boundary=p5 boundary=p6 boundary=p7 boundary=p8; boundary=P105_REAL; b=x boundary=q1 boundary=q2 boundary=q3 boundary=q4 boundary=q5 boundary=q6 boundary=q7 boundary=q8",
                "--P105_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP105_WS_SECRET\r\n--P105_REAL--\r\n".into(),
                "P105_WS_SECRET",
            ),
            (
                "P10-6a inline CFWS before quote around balanced paren boundary",
                r#"multipart/form-data; a=(c)"x;boundary=f1"; b=(c)"x;boundary=f2"; x=(; boundary=P106_REAL; y=); d=(c)"x;boundary=t1"; e=(c)"x;boundary=t2""#,
                "--P106_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP106_CFWS_SECRET\r\n--P106_REAL--\r\n".into(),
                "P106_CFWS_SECRET",
            ),
            (
                "P10-6b inline CFWS after quote around unclosed quote boundary",
                r#"multipart/form-data; a="x;boundary=f1" (c); b="x;boundary=f2" (c); c="unclosed; boundary=P106B_REAL; d="x;boundary=t1" (c); e="x;boundary=t2" (c)"#,
                "--P106B_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP106B_TAILCFWS_SECRET\r\n--P106B_REAL--\r\n".into(),
                "P106B_TAILCFWS_SECRET",
            ),
            (
                "P10-7a mid-token apostrophe in ws-delimited Content-Disposition",
                "multipart/form-data; boundary=P107A",
                "--P107A\r\nContent-Disposition: form-data a=Bob's name=\"password\"\r\n\r\nP107A_APOS_SECRET\r\n--P107A--\r\n".into(),
                "P107A_APOS_SECRET",
            ),
            (
                "P10-7b filename apostrophe in ws-delimited Content-Disposition",
                "multipart/form-data; boundary=P107B",
                "--P107B\r\nContent-Disposition: form-data filename=Bob's.txt name=\"password\"\r\n\r\nP107B_FILE_SECRET\r\n--P107B--\r\n".into(),
                "P107B_FILE_SECRET",
            ),
            (
                "P10-7c mid-token double quote in ws-delimited Content-Disposition",
                "multipart/form-data; boundary=P107C",
                "--P107C\r\nContent-Disposition: form-data a=foo\"bar name=\"password\"\r\n\r\nP107C_DQUOTE_SECRET\r\n--P107C--\r\n".into(),
                "P107C_DQUOTE_SECRET",
            ),
            (
                "P10-8a trailing garbage decoys around unclosed quote boundary",
                r#"multipart/form-data; a="x;boundary=f1" g; b="x;boundary=f2" g; c="unclosed; boundary=P108A_REAL; d="x;boundary=t1" g; e="x;boundary=t2" g"#,
                "--P108A_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP108A_GARBAGE_SECRET\r\n--P108A_REAL--\r\n".into(),
                "P108A_GARBAGE_SECRET",
            ),
            (
                "P10-8b RFC 7578 non-backslash-escaped quote in Content-Type",
                r#"multipart/form-data; a="x;boundary=f1" g; b="x;boundary=f2" g; c="x\"; boundary=P108B_REAL; y="; d="x;boundary=t1" g"#,
                "--P108B_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP108B_NOESC_CT_SECRET\r\n--P108B_REAL--\r\n".into(),
                "P108B_NOESC_CT_SECRET",
            ),
            (
                "P10-8c RFC 7578 non-backslash-escaped quote in Content-Disposition",
                "multipart/form-data; boundary=P108C",
                "--P108C\r\nContent-Disposition: form-data; filename=\"c:\\\"; name=password; y=\"\r\n\r\nP108C_NOESC_CD_SECRET\r\n--P108C--\r\n".into(),
                "P108C_NOESC_CD_SECRET",
            ),
        ];

        for (label, ct, body, secret) in &cases {
            let mut tx = waf.new_transaction();
            tx.process_uri("/p10", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();

            let text = read(&log);
            assert!(
                !text.contains(secret),
                "{label}: multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }

    // P10-9 & P10-10: XML declaration comment/PI jump tables and unconditional
    // dead-state memoization after `deep_budget` exhaustion prevent `O(N^2)`
    // CPU DoS while still redacting trailing `<password>` elements.
    {
        let log = dir.join("p10-xml-dos.log");
        let rules = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
             SecRule REQUEST_HEADERS:Content-Type \"@contains xml\" \"id:101090,phase:1,pass,ctl:requestBodyProcessor=XML\"\n\
             SecRule REQUEST_URI \"@streq /p10xml\" \"id:101091,phase:2,pass,auditlog,sanitiseArg:password\"",
            log.display()
        );
        let waf = ModSecurity::from_string(&rules).unwrap();

        let p109_comment = format!(
            "{}]]]--><password>P109_COMMENT_SECRET</password>",
            "<!DOCTYPE [<![CDATA[<!--]]>".repeat(4_000)
        );
        let p109_pi = format!(
            "{}]]]?><password>P109_PI_SECRET</password>",
            "<!DOCTYPE [<![CDATA[<?]]>".repeat(4_000)
        );
        let p1010_deep_budget = format!(
            "{}{}{}{}<password>P1010_DEEP_SECRET</password>",
            "<!DOCTYPE [[[[".repeat(16),
            "<!DOCTYPE ".repeat(4_000),
            "[".repeat(4_000),
            "]".repeat(4_000),
        );

        let start = std::time::Instant::now();
        for (body, secret) in [
            (&p109_comment, "P109_COMMENT_SECRET"),
            (&p109_pi, "P109_PI_SECRET"),
            (&p1010_deep_budget, "P1010_DEEP_SECRET"),
        ] {
            let mut tx = waf.new_transaction();
            tx.process_uri("/p10xml", "POST", "HTTP/1.1").unwrap();
            tx.add_request_header("Content-Type", "application/xml")
                .unwrap();
            tx.process_request_headers().unwrap();
            tx.append_request_body(body.as_bytes()).unwrap();
            tx.process_request_body().unwrap();
            tx.process_logging().unwrap();

            let text = read(&log);
            assert!(
                !text.contains(secret),
                "P10-9/P10-10 XML DoS payload leaked {secret}"
            );
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "P10-9/P10-10 XML declaration DoS inputs took {:?} (expected < 1s)",
            start.elapsed()
        );
    }
}

/// Adversarial multipart audit-redaction invariants:
/// - P11-A1: Non-RFC-9110 `boundary =` / `boundary(c)=` decoys and single-quoted
///   multi-variant unquoting cannot evict strict `boundary=REAL` from Tier 0
///   (`strict_primary`) or `no_escape_strict`.
/// - P11-A2: Mid-token `"` (`c=foo"bar; boundary=REAL; d=foo"bar`), trailing
///   garbage after closed quotes (`a="x; boundary=f1..f4; z" g`), and inline
///   comments containing `=` before `=` (`a(c=1)="..."`) never evict `REAL`.
/// - P11-A3: RFC 2231 extended parameters (`boundary*=`) and continuations
///   (`boundary*0`/`*1`, `name*0`/`*1`, `name*0*`/`*1*`) used by Go `net/http`
///   and Python `email` are decoded and redacted.
/// - P11-A4: Whitespace-separated empty/trailing-`=` tokens (`a=`, `a =`,
///   `a=x=`) and unclosed quotes before whitespace params (`a="x boundary=REAL`,
///   `a="x name="password"`) never swallow subsequent `boundary=` / `name=`.
#[test]
fn boundary_decoys_mid_token_quotes_and_rfc2231_cannot_evict_real_boundary() {
    let dir = scratch("pass11");
    let log = dir.join("p11-multipart.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p11\" \"id:111000,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let cases: Vec<(&str, &str, String, &str)> = vec![
        (
            "P11-A1a Tier-0 eviction attempt via space-before-= single-quoted decoys",
            "multipart/form-data; boundary ='f1'; boundary ='f2'; boundary ='f3'; boundary ='f4'; boundary=P11A1A; boundary ='t1'; boundary ='t2'; boundary ='t3'; boundary ='t4'",
            "--P11A1A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A1A_SECRET\r\n--P11A1A--\r\n".into(),
            "P11A1A_SECRET",
        ),
        (
            "P11-A1b Tier-0 eviction attempt via boundary(c)= CFWS name decoys",
            "multipart/form-data; boundary(c)=f1; boundary(c)=f2; boundary(c)=f3; boundary(c)=f4; boundary(c)=f5; boundary(c)=f6; boundary(c)=f7; boundary(c)=f8; boundary=P11A1B; boundary(c)=t1; boundary(c)=t2; boundary(c)=t3; boundary(c)=t4; boundary(c)=t5; boundary(c)=t6; boundary(c)=t7; boundary(c)=t8",
            "--P11A1B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A1B_SECRET\r\n--P11A1B--\r\n".into(),
            "P11A1B_SECRET",
        ),
        (
            "P11-A1c Tier-2 no_escape_strict protected from boundary(c)= decoys",
            "multipart/form-data; x=(; boundary(c)=f1; boundary(c)=f2; boundary=P11A1C; boundary(c)=t1; boundary(c)=t2; y=)",
            "--P11A1C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A1C_SECRET\r\n--P11A1C--\r\n".into(),
            "P11A1C_SECRET",
        ),
        (
            "P11-A2a mid-token quote + trailing-garbage quoted decoys",
            r#"multipart/form-data; a="x; boundary=f1; boundary=f2; boundary=f3; boundary=f4; z" g; c=foo"bar; boundary=P11A2A; d=foo"bar; e="x; boundary=t1; boundary=t2; boundary=t3; boundary=t4; z" g"#,
            "--P11A2A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A2A_SECRET\r\n--P11A2A--\r\n".into(),
            "P11A2A_SECRET",
        ),
        (
            "P11-A2b inline comment with '=' before real '=' does not flood anomaly_clean",
            r#"multipart/form-data; a(c=1)="x; boundary=f1; boundary=f2; boundary=f3; boundary=f4; z"; c="unclosed; boundary=P11A2B; boundary=t1; boundary=t2; boundary=t3; boundary=t4"#,
            "--P11A2B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A2B_SECRET\r\n--P11A2B--\r\n".into(),
            "P11A2B_SECRET",
        ),
        (
            "P11-A2c closed quote with trailing garbage (including '=' before closing quote) does not flood anomaly_clean",
            r#"multipart/form-data; a="x; boundary=f1; boundary=f2; boundary=f3; boundary=f4; y="g; c="unclosed; boundary=P11A2C; boundary=t1; boundary=t2; boundary=t3; boundary=t4"#,
            "--P11A2C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A2C_SECRET\r\n--P11A2C--\r\n".into(),
            "P11A2C_SECRET",
        ),
        (
            "P11-A2d cross-segment quote parity flip with inline CFWS comment before '='",
            r#"multipart/form-data; a(c=1)="x; boundary=f1; boundary=f2; boundary=f3; boundary=f4; z"; c="unclosed; boundary=P11A2D; e(c=2)="x; boundary=t1; boundary=t2; boundary=t3; boundary=t4; z""#,
            "--P11A2D\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A2D_SECRET\r\n--P11A2D--\r\n".into(),
            "P11A2D_SECRET",
        ),
        (
            "P11-A3a RFC 2231 extended boundary*=",
            "multipart/form-data; boundary*=utf-8''P11A3A_%52EAL",
            "--P11A3A_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A3A_SECRET\r\n--P11A3A_REAL--\r\n".into(),
            "P11A3A_SECRET",
        ),
        (
            "P11-A3b RFC 2231 continued boundary*0 + boundary*1",
            "multipart/form-data; boundary*0=P11A3B_; boundary*1=REAL",
            "--P11A3B_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP11A3B_SECRET\r\n--P11A3B_REAL--\r\n".into(),
            "P11A3B_SECRET",
        ),
        (
            "P11-A3c RFC 2231 continued Content-Disposition name*0 + name*1",
            "multipart/form-data; boundary=P11A3C",
            "--P11A3C\r\nContent-Disposition: form-data; name*0=\"pass\"; name*1=\"word\"\r\n\r\nP11A3C_SECRET\r\n--P11A3C--\r\n".into(),
            "P11A3C_SECRET",
        ),
        (
            "P11-A3d RFC 2231 percent-encoded Content-Disposition name*0* + name*1*",
            "multipart/form-data; boundary=P11A3D",
            "--P11A3D\r\nContent-Disposition: form-data; name*0*=utf-8''%70ass; name*1*=w%6frd\r\n\r\nP11A3D_SECRET\r\n--P11A3D--\r\n".into(),
            "P11A3D_SECRET",
        ),
        (
            "P11-A4a empty/trailing-= whitespace token before boundary= and name=",
            "multipart/form-data; a= boundary=P11A4A",
            "--P11A4A\r\nContent-Disposition: form-data; a=x= name=\"password\"\r\n\r\nP11A4A_SECRET\r\n--P11A4A--\r\n".into(),
            "P11A4A_SECRET",
        ),
        (
            "P11-A4b standalone '=' whitespace token before boundary= and name=",
            "multipart/form-data; a = boundary=P11A4B",
            "--P11A4B\r\nContent-Disposition: form-data; a = name=\"password\"\r\n\r\nP11A4B_SECRET\r\n--P11A4B--\r\n".into(),
            "P11A4B_SECRET",
        ),
        (
            "P11-A4c unclosed quote before whitespace-separated boundary= and name=",
            "multipart/form-data; a=\"x boundary=P11A4C",
            "--P11A4C\r\nContent-Disposition: form-data; a=\"x name=\"password\"\r\n\r\nP11A4C_SECRET\r\n--P11A4C--\r\n".into(),
            "P11A4C_SECRET",
        ),
    ];

    for (label, ct, body, secret) in &cases {
        let mut tx = waf.new_transaction();
        tx.process_uri("/p11", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            !text.contains(secret),
            "{label}: multipart audit redaction leaked {secret}:\n{text}"
        );
    }
}

/// Adversarial multipart audit redaction invariants:
/// - P12-8: Independent per-tier `seen` isolation (`boundary(c)=REAL` /
///   `boundary =REAL` in `cfws_relaxed_primary` can never poison `strict_primary`
///   or `rfc2231_boundaries`), plus `push_groups` variant merging across
///   multiple `Content-Type` headers (`boundary="REAL"` then `boundary='REAL'`).
/// - P12-9: Independent per-mode `seen` and separate `noesc_cfws`/`noesc_quoted`/
///   `quoted` pools so `a="x\"; boundary=f1..f2; z=\""` can never starve
///   `x=(; boundary=REAL; y=)`.
/// - P12-10: Stateless `parity_anomalous` / `tail_interior` isolation fixes all
///   `pending_reopen` bypasses (EOF, ws-split, intervening `e="ok"`, `d=" ; foo"`,
///   `d=(c)"x"`, `name=(c)"password"`, `filename=Bob"s.txt`, and decoy flooding
///   `a="x; boundary=f1..f4" g`).
/// - P12-11: RFC 2231 Go `mime.ParseMediaType` + Python `email` parity
///   (leading-zero `00`/`000` immunity, `base*N` vs `base*N*` separation,
///   >64 sections, RFC 2045 literal `'`, and empty/unsupported charset skip).
/// - P12-12: Strict RFC 9110 boundary value filtering (`boundary= f1`,
///   `boundary=(c)f1`, `boundary=f1(c)`, `boundary=" "` routed to relaxed tiers)
///   and `ws_strict` / `ws_relaxed` split.
/// - P12-13: `a= name = "password"` / `a = name = "password"` / `a= boundary = B`
///   lookahead plus strictly `O(L)` quote-agnostic multi-unclosed-quote recovery
///   (`a="x b="y name = "password"`, `a="x b="y name="my pass"`,
///   `a="x b="y boundary = "REAL"`).
#[test]
fn per_tier_boundary_pools_and_unclosed_quote_recovery_redact_secrets() {
    let dir = scratch("pass12");
    let log = dir.join("p12-multipart.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p12\" \"id:121200,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // Build 70-section RFC 2231 `name*0..name*69` spelling `"password"` (62 empty
    // prefix sections + 8 letters) and 70-section `boundary*0..boundary*69`.
    let mut name_70 = String::from("form-data");
    for i in 0..62 {
        name_70.push_str(&format!("; name*{i}=\"\""));
    }
    for (idx, ch) in "password".chars().enumerate() {
        name_70.push_str(&format!("; name*{}=\"{ch}\"", 62 + idx));
    }
    let mut ct_70 = String::from("multipart/form-data");
    for i in 0..60 {
        ct_70.push_str(&format!("; boundary*{i}=\"\""));
    }
    for (idx, ch) in "P1211C_B70".chars().enumerate() {
        ct_70.push_str(&format!("; boundary*{}=\"{ch}\"", 60 + idx));
    }

    let cases: Vec<(&str, Vec<&str>, String, &str)> = vec![
        // P12-8a: `cfws_relaxed_primary` cannot poison `strict_primary` across decoys.
        (
            "P12-8a cfws_relaxed_primary seen poisoning strict_primary",
            vec![
                "multipart/form-data; boundary(c)=f1; boundary(c)=f2; boundary(c)=P128A_REAL; boundary=P128A_REAL; boundary(c)=t1; boundary(c)=t2",
            ],
            "--P128A_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP128A_SECRET\r\n--P128A_REAL--\r\n".into(),
            "P128A_SECRET",
        ),
        // P12-8b: `cfws_relaxed_primary` cannot poison `rfc2231_boundaries`.
        (
            "P12-8b cfws_relaxed_primary seen poisoning rfc2231_boundaries",
            vec![
                "multipart/form-data; boundary =f1; boundary =f2; boundary =P128B_REAL; boundary*0=P128B_; boundary*1=REAL; boundary =t1; boundary =t2",
            ],
            "--P128B_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP128B_SECRET\r\n--P128B_REAL--\r\n".into(),
            "P128B_SECRET",
        ),
        // P12-8c: `push_groups` merges `"'P128C_REAL'"` variant from second `Content-Type` header.
        (
            "P12-8c multi-CT push_groups variant merge for single-quoted literal boundary",
            vec![
                "multipart/form-data; boundary=\"P128C_REAL\"",
                "multipart/form-data; boundary='P128C_REAL'",
            ],
            "--'P128C_REAL'\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP128C_SECRET\r\n--'P128C_REAL'--\r\n".into(),
            "P128C_SECRET",
        ),
        // P12-9: `noesc_cfws` + `noesc_quoted` cannot starve `quoted_primary`.
        (
            "P12-9 noesc_cfws/noesc_quoted isolation from quoted_primary",
            vec![
                r#"multipart/form-data; a="x\"; boundary=f1; boundary=f2; z=\""; x=(; boundary=P129_REAL; y=); p=(; boundary=t1; boundary=t2; q=)"#,
            ],
            "--P129_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP129_SECRET\r\n--P129_REAL--\r\n".into(),
            "P129_SECRET",
        ),
        // P12-10a..i: All `pending_reopen` bypasses and decoy-eviction defenses.
        (
            "P12-10a EOF after parity flip boundary",
            vec![r#"multipart/form-data; c="unclosed; boundary=P1210A_REAL; d="x"#],
            "--P1210A_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1210A_SECRET\r\n--P1210A_REAL--\r\n".into(),
            "P1210A_SECRET",
        ),
        (
            "P12-10b ws-delimited parity flip at EOF",
            vec![r#"multipart/form-data; a="x boundary=P1210B_REAL y="z"#],
            "--P1210B_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1210B_SECRET\r\n--P1210B_REAL--\r\n".into(),
            "P1210B_SECRET",
        ),
        (
            "P12-10c Content-Disposition parity flip at EOF",
            vec!["multipart/form-data; boundary=P1210C"],
            "--P1210C\r\nContent-Disposition: form-data; a=\"unclosed; name=password; filename=\"a.txt\r\n\r\nP1210C_SECRET\r\n--P1210C--\r\n".into(),
            "P1210C_SECRET",
        ),
        (
            "P12-10d intervening quoted param e=\"ok\" before stray quote",
            vec![r#"multipart/form-data; c="unclosed; boundary=P1210D_REAL; d="x; e="ok"; z""#],
            "--P1210D_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1210D_SECRET\r\n--P1210D_REAL--\r\n".into(),
            "P1210D_SECRET",
        ),
        (
            "P12-10e space right after reopening quote d=\" ; foo\"",
            vec![r#"multipart/form-data; c="unclosed; boundary=P1210E_REAL; d=" ; foo""#],
            "--P1210E_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1210E_SECRET\r\n--P1210E_REAL--\r\n".into(),
            "P1210E_SECRET",
        ),
        (
            "P12-10f CFWS before reopening quote d=(c)\"x\" and name=(c)\"password\"",
            vec![r#"multipart/form-data; c="unclosed; boundary=P1210F_REAL; d=(c)"x""#],
            "--P1210F_REAL\r\nContent-Disposition: form-data; a=\"unclosed; name=(c)\"password\"\r\n\r\nP1210F_SECRET\r\n--P1210F_REAL--\r\n".into(),
            "P1210F_SECRET",
        ),
        (
            "P12-10g non-equals stray quote filename=Bob\"s.txt in Content-Disposition",
            vec!["multipart/form-data; boundary=P1210G"],
            "--P1210G\r\nContent-Disposition: form-data; a=\"unclosed; name=password; filename=Bob\"s.txt\r\n\r\nP1210G_SECRET\r\n--P1210G--\r\n".into(),
            "P1210G_SECRET",
        ),
        (
            "P12-10h parity decoys cannot flood anomaly_clean",
            vec![
                r#"multipart/form-data; a="x; boundary=f1; boundary=f2; boundary=f3; boundary=f4; y="g"; c="unclosed; boundary=P1210H_REAL; boundary=t1; boundary=t2; boundary=t3; boundary=t4"#,
            ],
            "--P1210H_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1210H_SECRET\r\n--P1210H_REAL--\r\n".into(),
            "P1210H_SECRET",
        ),
        (
            "P12-10i trailing-garbage decoys a=\"...\" g cannot evict parity_clean",
            vec![
                r#"multipart/form-data; a="x; boundary=f1; boundary=f2; boundary=f3; boundary=f4" g; c="unclosed; boundary=P1210I_REAL; d="x; b="x; boundary=t1; boundary=t2; boundary=t3; boundary=t4" h"#,
            ],
            "--P1210I_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1210I_SECRET\r\n--P1210I_REAL--\r\n".into(),
            "P1210I_SECRET",
        ),
        // P12-11a..e: RFC 2231 Go + Python parity.
        (
            "P12-11a leading-zero section 00/000 cannot overwrite canonical 0",
            vec![
                "multipart/form-data; boundary*0=P1211A_; boundary*00=BAD1; boundary*000=BAD2; boundary*1=REAL",
            ],
            "--P1211A_REAL\r\nContent-Disposition: form-data; name*0=\"pass\"; name*00=\"x\"; name*000=\"y\"; name*1=\"word\"\r\n\r\nP1211A_SECRET\r\n--P1211A_REAL--\r\n".into(),
            "P1211A_SECRET",
        ),
        (
            "P12-11b base*0 preferred over base*0* (Go) while preserving ext-preferred",
            vec![
                "multipart/form-data; boundary*0*=utf-8''DECOY; boundary*0=P1211B_; boundary*1=REAL",
            ],
            "--P1211B_REAL\r\nContent-Disposition: form-data; name*0*=\"utf-8''decoy\"; name*0=\"pass\"; name*1=\"word\"\r\n\r\nP1211B_SECRET\r\n--P1211B_REAL--\r\n".into(),
            "P1211B_SECRET",
        ),
        (
            "P12-11c unbounded >64 RFC 2231 sections (70 sections)",
            vec![ct_70.as_str()],
            format!(
                "--P1211C_B70\r\nContent-Disposition: {name_70}\r\n\r\nP1211C_SECRET\r\n--P1211C_B70--\r\n"
            ),
            "P1211C_SECRET",
        ),
        (
            "P12-11d RFC 2045 literal single quote in RFC 2231 token section",
            vec!["multipart/form-data; boundary*0='P1211D_; boundary*1=REAL"],
            "--'P1211D_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1211D_SECRET\r\n--'P1211D_REAL--\r\n".into(),
            "P1211D_SECRET",
        ),
        (
            "P12-11e Go strict charset skip on empty/non-UTF-8 section 0*",
            vec!["multipart/form-data; boundary*0*=''DECOY; boundary*1=P1211E_REAL"],
            "--P1211E_REAL\r\nContent-Disposition: form-data; name*0*=iso-8859-1''decoy; name*1=password\r\n\r\nP1211E_SECRET\r\n--P1211E_REAL--\r\n".into(),
            "P1211E_SECRET",
        ),
        // P12-12a..b: Strict RFC 9110 boundary value filtering & ws_strict split.
        (
            "P12-12a non-strict boundary= f1 / (c)f1 / f1(c) / \" \" decoys cannot evict strict boundary=",
            vec![
                "multipart/form-data; boundary= f1; boundary= f2; boundary=(c)f3; boundary=(c)f4; boundary=f5(c); boundary=f6(c); boundary=\" \"; boundary=\"f7 \"; boundary=P1212A_REAL; boundary= t1; boundary= t2; boundary=(c)t3; boundary=(c)t4; boundary=t5(c); boundary=t6(c); boundary=\"  \"; boundary=\"t7 \"",
            ],
            "--P1212A_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1212A_SECRET\r\n--P1212A_REAL--\r\n".into(),
            "P1212A_SECRET",
        ),
        (
            "P12-12b ws_relaxed decoys cannot evict ws_strict boundary=",
            vec![
                "multipart/form-data; a=1 boundary = f1 boundary = f2 boundary=P1212B_REAL boundary = t1 boundary = t2",
            ],
            "--P1212B_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP1212B_SECRET\r\n--P1212B_REAL--\r\n".into(),
            "P1212B_SECRET",
        ),
        // P12-13a..d: Empty `a=`/`a =` before spaced `name = "password"` / `boundary =`
        // AND multi-unclosed-quote recovery.
        (
            "P12-13a empty a= before spaced name = \"password\" and boundary = B",
            vec!["multipart/form-data; a= boundary = P1213A_REAL"],
            "--P1213A_REAL\r\nContent-Disposition: form-data; a= name = \"password\"\r\n\r\nP1213A_SECRET\r\n--P1213A_REAL--\r\n".into(),
            "P1213A_SECRET",
        ),
        (
            "P12-13b standalone a = before spaced name = \"password\"",
            vec!["multipart/form-data; a = boundary = P1213B_REAL"],
            "--P1213B_REAL\r\nContent-Disposition: form-data; a = name = \"password\"\r\n\r\nP1213B_SECRET\r\n--P1213B_REAL--\r\n".into(),
            "P1213B_SECRET",
        ),
        (
            "P12-13c multiple unclosed quotes before spaced name = \"password\" and boundary = \"REAL\"",
            vec![r#"multipart/form-data; a="x b="y boundary = "P1213C_REAL""#],
            "--P1213C_REAL\r\nContent-Disposition: form-data; a=\"x b=\"y name = \"password\"\r\n\r\nP1213C_SECRET\r\n--P1213C_REAL--\r\n".into(),
            "P1213C_SECRET",
        ),
        (
            "P12-13d multiple unclosed quotes before quoted name containing space",
            vec!["multipart/form-data; boundary=P1213D_REAL"],
            "--P1213D_REAL\r\nContent-Disposition: form-data; a=\"x b=\"y name=\"password\"\r\n\r\nP1213D_SECRET\r\n--P1213D_REAL--\r\n".into(),
            "P1213D_SECRET",
        ),
    ];

    for (label, cts, body, secret) in &cases {
        let mut tx = waf.new_transaction();
        tx.process_uri("/p12", "POST", "HTTP/1.1").unwrap();
        for ct in cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            !text.contains(secret),
            "{label}: Pass-12 multipart audit redaction leaked {secret}:\n{text}"
        );
    }

    // P12-13e: Verify `sanitiseArg` with a space inside the quoted name
    // (`a="x b="y name="my pass"`) AND linear-time performance on 2,000 unclosed
    // quotes in a single segment.
    let log_sp = dir.join("p12-space-name.log");
    let rules_sp = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p12sp\" \"id:121300,phase:2,pass,auditlog,sanitiseArg:my pass\"",
        log_sp.display()
    );
    let waf_sp = ModSecurity::from_string(&rules_sp).unwrap();
    let flood_quotes = format!("{} name=\"my pass\"", "a=\"x ".repeat(2_000));
    let body_sp = format!(
        "--P1213E\r\nContent-Disposition: form-data; {flood_quotes}\r\n\r\nP1213E_SPACE_SECRET\r\n--P1213E--\r\n"
    );
    let start = std::time::Instant::now();
    let mut tx = waf_sp.new_transaction();
    tx.process_uri("/p12sp", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=P1213E")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body_sp.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "P12-13e 2000-unclosed-quote redaction took {:?} (expected O(L) < 2s)",
        start.elapsed()
    );
    let text_sp = read(&log_sp);
    assert!(
        !text_sp.contains("P1213E_SPACE_SECRET"),
        "P12-13e multi-unclosed-quote spaced name leaked secret:\n{text_sp}"
    );
}

/// Adversarial multipart audit redaction invariants:
/// - P13-A1: Linear `O(L)` complexity in `push_quote_agnostic_ws_params` on
///   `"=( ".repeat(4_000)` (no quadratic `O(L^2)` DoS via unclosed `(` comments).
/// - P13-A2: `closed_eq_anomalous` separates cleanly closed `a="...; z="` decoys
///   from genuine quote-parity flips (`a="x"; b="y; name="password"`).
/// - P13-A3: RFC 2231 charset transcoding (ISO-8859-1, Windows-1252, UTF-16BE/LE/BOM),
///   Python `email` assembly (missing section 0, gaps, duplicate-index concat,
///   mixed extended/plain stripping), `QuoteBackslashOnly` vs `Full` unescape,
///   and per-tier RFC 2231 decoding before `all_params` (decoy flood immunity).
/// - P13-A4: Exact RFC 9110 `tchar` boundary classification, `>70`-byte valid
///   strict boundaries, 4-way edge-space/leading-WS/relaxed pool isolation, and
///   exact byte-span `(ptr, len)` secondary diffing preventing cap-2 starvation
///   and duplicate-value poisoning.
#[test]
fn rfc2231_charsets_tchar_boundaries_and_unclosed_comments_stay_linear() {
    let dir = scratch("pass13");
    let log = dir.join("p13.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p13\" \"id:131000,phase:2,pass,auditlog,\
         sanitiseArg:password,sanitiseArg:passwörd,sanitiseArg:pass€,sanitiseArg:pass\\\\word\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // P13-A1: `O(L)` timing check on `"=( ".repeat(4_000)` (previously `O(L^2)` CPU DoS).
    let dos_cd = format!(
        "Content-Disposition: form-data; {}name=\"password\"",
        "=( ".repeat(4_000)
    );
    let dos_body = format!("--P13A1\r\n{dos_cd}\r\n\r\nP13A1_DOS_SECRET\r\n--P13A1--\r\n");
    let start = std::time::Instant::now();
    {
        let mut tx = waf.new_transaction();
        tx.process_uri("/p13", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=P13A1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(dos_body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "P13-A1 4000-unclosed-comment redaction took {:?} (expected O(L) < 1s)",
        start.elapsed()
    );
    let dos_text = read(&log);
    assert!(
        !dos_text.contains("P13A1_DOS_SECRET"),
        "P13-A1 unclosed-comment flood leaked secret:\n{dos_text}"
    );

    // P13-A2..A4: All redaction bypass regressions.
    let closed_decoys = (0..12)
        .map(|i| format!("d{i}=\"x; z=\""))
        .collect::<Vec<_>>()
        .join("; ");
    let rfc2231_decoys = (0..150)
        .map(|i| format!("x{i}*0=v"))
        .collect::<Vec<_>>()
        .join("; ");
    let cfws_decoys = (0..12)
        .map(|i| format!("boundary(c)=dec{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let nontchar_decoys = (0..12)
        .map(|i| format!("boundary=dec{i}@bad"))
        .collect::<Vec<_>>()
        .join("; ");
    let long_boundary = format!("P13_LONG_{}", "B".repeat(80));
    let span_decoys = (0..6)
        .map(|i| format!("boundary=top{i}"))
        .collect::<Vec<_>>()
        .join("; ");

    let cases: Vec<(&str, String, String, &str)> = vec![
        // P13-A2a: 12 cleanly closed `a="x; z="` decoys before genuine parity-flip `name="password"`.
        (
            "P13-A2a closed_eq decoy flood before parity-flip CD",
            "multipart/form-data; boundary=P13A2A".to_string(),
            format!(
                "--P13A2A\r\nContent-Disposition: form-data; {closed_decoys}; a=\"x\"; b=\"y; name=\"password\"\r\n\r\nP13A2A_SECRET\r\n--P13A2A--\r\n"
            ),
            "P13A2A_SECRET",
        ),
        // P13-A2b: 12 cleanly closed `a="x; z="` decoys before genuine parity-flip `boundary=`.
        (
            "P13-A2b closed_eq decoy flood before parity-flip CT boundary",
            format!(
                "multipart/form-data; {closed_decoys}; a=\"x\"; b=\"y; boundary=\"P13A2B\""
            ),
            "--P13A2B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP13A2B_SECRET\r\n--P13A2B--\r\n"
                .to_string(),
            "P13A2B_SECRET",
        ),
        // P13-A3a: RFC 2231 ISO-8859-1 (`passw%F6rd` -> `passwörd`).
        (
            "P13-A3a RFC 2231 ISO-8859-1 charset",
            "multipart/form-data; boundary=P13A3A".to_string(),
            "--P13A3A\r\nContent-Disposition: form-data; name*=iso-8859-1''passw%F6rd\r\n\r\nP13A3A_SECRET\r\n--P13A3A--\r\n"
                .to_string(),
            "P13A3A_SECRET",
        ),
        // P13-A3b: RFC 2231 Windows-1252 (`pass%80` -> `pass€`).
        (
            "P13-A3b RFC 2231 Windows-1252 charset",
            "multipart/form-data; boundary=P13A3B".to_string(),
            "--P13A3B\r\nContent-Disposition: form-data; name*=windows-1252''pass%80\r\n\r\nP13A3B_SECRET\r\n--P13A3B--\r\n"
                .to_string(),
            "P13A3B_SECRET",
        ),
        // P13-A3c: RFC 2231 UTF-16BE (`password`).
        (
            "P13-A3c RFC 2231 UTF-16BE charset",
            "multipart/form-data; boundary=P13A3C".to_string(),
            "--P13A3C\r\nContent-Disposition: form-data; name*=utf-16be''%00p%00a%00s%00s%00w%00o%00r%00d\r\n\r\nP13A3C_SECRET\r\n--P13A3C--\r\n"
                .to_string(),
            "P13A3C_SECRET",
        ),
        // P13-A3d: RFC 2231 UTF-16LE (`password`).
        (
            "P13-A3d RFC 2231 UTF-16LE charset",
            "multipart/form-data; boundary=P13A3D".to_string(),
            "--P13A3D\r\nContent-Disposition: form-data; name*=utf-16le''p%00a%00s%00s%00w%00o%00r%00d%00\r\n\r\nP13A3D_SECRET\r\n--P13A3D--\r\n"
                .to_string(),
            "P13A3D_SECRET",
        ),
        // P13-A3e: RFC 2231 UTF-16 with BOM (`password`).
        (
            "P13-A3e RFC 2231 UTF-16 BOM charset",
            "multipart/form-data; boundary=P13A3E".to_string(),
            "--P13A3E\r\nContent-Disposition: form-data; name*=utf-16''%FE%FF%00p%00a%00s%00s%00w%00o%00r%00d\r\n\r\nP13A3E_SECRET\r\n--P13A3E--\r\n"
                .to_string(),
            "P13A3E_SECRET",
        ),
        // P13-A3f: Python `email` RFC 2231 missing section 0 (`name*1`, `name*2`).
        (
            "P13-A3f RFC 2231 missing section 0",
            "multipart/form-data; boundary=P13A3F".to_string(),
            "--P13A3F\r\nContent-Disposition: form-data; name*1=pass; name*2=word\r\n\r\nP13A3F_SECRET\r\n--P13A3F--\r\n"
                .to_string(),
            "P13A3F_SECRET",
        ),
        // P13-A3g: Python `email` RFC 2231 gaps (`name*0`, `name*2`, `name*5`).
        (
            "P13-A3g RFC 2231 section gaps",
            "multipart/form-data; boundary=P13A3G".to_string(),
            "--P13A3G\r\nContent-Disposition: form-data; name*0=pa; name*2=ss; name*5=word\r\n\r\nP13A3G_SECRET\r\n--P13A3G--\r\n"
                .to_string(),
            "P13A3G_SECRET",
        ),
        // P13-A3h: Python `email` RFC 2231 duplicate-index concatenation (`name*0` twice).
        (
            "P13-A3h RFC 2231 duplicate-index concat",
            "multipart/form-data; boundary=P13A3H".to_string(),
            "--P13A3H\r\nContent-Disposition: form-data; name*0=pass; name*0=word\r\n\r\nP13A3H_SECRET\r\n--P13A3H--\r\n"
                .to_string(),
            "P13A3H_SECRET",
        ),
        // P13-A3i: Mixed extended section (`name*0="utf-8''pa"; name*1*=ssword`).
        (
            "P13-A3i RFC 2231 mixed extended stripping",
            "multipart/form-data; boundary=P13A3I".to_string(),
            "--P13A3I\r\nContent-Disposition: form-data; name*0=\"utf-8''pa\"; name*1*=ssword\r\n\r\nP13A3I_SECRET\r\n--P13A3I--\r\n"
                .to_string(),
            "P13A3I_SECRET",
        ),
        // P13-A3j: 150 RFC 2231 decoys before real `name*0=pass; name*1=word` (tier isolation).
        (
            "P13-A3j RFC 2231 150-decoy flood immunity",
            "multipart/form-data; boundary=P13A3J".to_string(),
            format!(
                "--P13A3J\r\nContent-Disposition: form-data; {rfc2231_decoys}; name*0=pass; name*1=word\r\n\r\nP13A3J_SECRET\r\n--P13A3J--\r\n"
            ),
            "P13A3J_SECRET",
        ),
        // P13-A3k: Quoted-string RFC 2231 `QuoteBackslashOnly` keeps `\w` (`pass\word`).
        (
            "P13-A3k RFC 2231 QuoteBackslashOnly keeps literal backslash",
            "multipart/form-data; boundary=P13A3K".to_string(),
            "--P13A3K\r\nContent-Disposition: form-data; name*0=\"pass\\w\"; name*1=\"ord\"\r\n\r\nP13A3K_SECRET\r\n--P13A3K--\r\n"
                .to_string(),
            "P13A3K_SECRET",
        ),
        // P13-A4a: `>70`-byte valid RFC 9110 `tchar` boundary behind 12 non-tchar `@` decoys.
        (
            "P13-A4a >70-byte strict boundary behind non-tchar decoys",
            format!("multipart/form-data; {nontchar_decoys}; boundary={long_boundary}"),
            format!(
                "--{long_boundary}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP13A4A_SECRET\r\n--{long_boundary}--\r\n"
            ),
            "P13A4A_SECRET",
        ),
        // P13-A4b: Quoted edge-space `boundary="P13A4B "` behind CFWS & non-tchar decoys.
        (
            "P13-A4b quoted edge-space boundary isolated from CFWS/nontchar decoys",
            format!(
                "multipart/form-data; {cfws_decoys}; {nontchar_decoys}; boundary=\"P13A4B \""
            ),
            "--P13A4B \r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP13A4B_SECRET\r\n--P13A4B --\r\n"
                .to_string(),
            "P13A4B_SECRET",
        ),
        // P13-A4c: Leading-WS `boundary= P13A4C` behind CFWS & non-tchar decoys.
        (
            "P13-A4c leading-WS boundary isolated from CFWS/nontchar decoys",
            format!(
                "multipart/form-data; {cfws_decoys}; {nontchar_decoys}; boundary= P13A4C"
            ),
            "--P13A4C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP13A4C_SECRET\r\n--P13A4C--\r\n"
                .to_string(),
            "P13A4C_SECRET",
        ),
        // P13-A4d: Span-based secondary diffing prevents top-level `rfc_cfws` params
        // from starving `noesc_cfws` cap-2 pool (`a="x\"; boundary=P13A4D; b="`).
        (
            "P13-A4d span-based secondary diffing prevents noesc_cfws cap-2 starvation",
            format!(
                "multipart/form-data; {span_decoys}; a=\"x\\\"; boundary=P13A4D; b=\""
            ),
            "--P13A4D\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP13A4D_SECRET\r\n--P13A4D--\r\n"
                .to_string(),
            "P13A4D_SECRET",
        ),
        // P13-A4e: `v3_cfws_primary` keeps real boundary inside `a='; ...; b='; boundary=P13A4E`.
        (
            "P13-A4e v3_cfws_primary keeps boundary despite surrounding single-quote flood",
            "multipart/form-data; a='; boundary=f1; boundary=f2; boundary=f3; boundary=f4; boundary=f5; b='; boundary=P13A4E; c='; boundary=t1; boundary=t2; boundary=t3; boundary=t4; boundary=t5; d='"
                .to_string(),
            "--P13A4E\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP13A4E_SECRET\r\n--P13A4E--\r\n"
                .to_string(),
            "P13A4E_SECRET",
        ),
    ];

    for (label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p13", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", &ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-13 audit log missing section C:\n{text}"
        );
        assert!(
            !text.contains(secret),
            "{label}: Pass-13 multipart audit redaction leaked {secret}:\n{text}"
        );
    }
}

#[test]
fn overlapping_boundaries_trailing_ws_decoys_and_control_separators_redact() {
    let dir = scratch("pass28");
    let log = dir.join("p28.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p28\" \"id:92801,phase:2,pass,auditlog,\
         sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let cases: Vec<(&str, String, Vec<u8>, &str)> = vec![
        // #13a: Self-overlapping multiline boundary where RFC 2046 exclusive CRLF
        // consumption skips `start == part_start` and matches the next offset.
        (
            "P28-13a self-overlapping multiline boundary exclusive-CRLF walk",
            "multipart/form-data; boundary=\"A\r\n--A\"".to_string(),
            b"--A\r\n--A\r\n--A\r\n--A\r\n--A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP28_13A_SECRET\r\n--A\r\n--A--\r\n".to_vec(),
            "P28_13A_SECRET",
        ),
        // #13b: Multiline boundary + bare `\r` followed by `X:1; name="password"`
        // inside overlapping `Content-Disposition:` (`extend_cd_header_span` mode).
        (
            "P28-13b extend_cd_header_span ignores bare CR in StrictCrlf/LfOrCrlf",
            "multipart/form-data; boundary=\"B\r\n--B\"".to_string(),
            b"--B\r\n--B\r\nX-Noise: 1\r\n--B\r\n--B\r\nContent-Disposition: form-data\rX:1; name=\"password\"\r\n\r\nP28_13B_SECRET\r\n--B\r\n--B--\r\n".to_vec(),
            "P28_13B_SECRET",
        ),
        // #14a: Extra-trailing-WS decoy closing boundary `--P28B-- \r\n` inside
        // a sensitive body must not cut off masking for zero-TW parsers.
        (
            "P28-14a decoy closing boundary with trailing space inside body",
            "multipart/form-data; boundary=P28B14A".to_string(),
            b"--P28B14A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nfirst\r\n--P28B14A-- \r\nP28_14A_SECRET\r\n--P28B14A--\r\n".to_vec(),
            "P28_14A_SECRET",
        ),
        // #14b: Extra-trailing-WS decoy opening boundary `--P28B14B \r\n` inside
        // a `Content-Disposition` header must not truncate masking under zero-TW parsers.
        (
            "P28-14b decoy opening boundary with trailing space mid-header",
            "multipart/form-data; boundary=P28B14B".to_string(),
            b"--P28B14B\r\nContent-Disposition: form-data;\r\n--P28B14B \r\n name=\"password\"\r\n\r\nP28_14B_SECRET\r\n--P28B14B--\r\n".to_vec(),
            "P28_14B_SECRET",
        ),
        // #15a: Python `str.isspace()` control separators `\x1c..\x1f` around quotes.
        (
            "P28-15a FS/GS/RS/US whitespace around quoted param value",
            "multipart/form-data; boundary=P28B15A".to_string(),
            b"--P28B15A\r\nContent-Disposition: form-data; name=\x1c\"password\"\x1f; x=1\r\n\r\nP28_15A_SECRET\r\n--P28B15A--\r\n".to_vec(),
            "P28_15A_SECRET",
        ),
        // #15b: `\x1d` inside RFC 2231 parameter key (`name\x1d*0=pass; name*1=word`).
        (
            "P28-15b FS/GS/RS/US inside RFC 2231 parameter key",
            "multipart/form-data; boundary=P28B15B".to_string(),
            b"--P28B15B\r\nContent-Disposition: form-data; name\x1d*0=pass; name*1=word\r\n\r\nP28_15B_SECRET\r\n--P28B15B--\r\n".to_vec(),
            "P28_15B_SECRET",
        ),
        // #19a: Whitespace-only line before leading-WS ` Content-Disposition:`.
        (
            "P28-19a whitespace-only line before leading-WS Content-Disposition",
            "multipart/form-data; boundary=P28B19A".to_string(),
            b"--P28B19A\r\n   \r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nP28_19A_SECRET\r\n--P28B19A--\r\n".to_vec(),
            "P28_19A_SECRET",
        ),
        // #19b: Preamble boundary + whitespace-only line + leading-WS ` Content-Disposition:`.
        (
            "P28-19b preamble boundary + ws-only line + leading-WS CD",
            "multipart/form-data; boundary=P28B19B".to_string(),
            b"junk--P28B19B\r\n\t \r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nP28_19B_SECRET\r\n--P28B19B--\r\n".to_vec(),
            "P28_19B_SECRET",
        ),
        // #20: Colon-less trailing line after unquoted `name=password` must NOT
        // prevent standard SP/HTAB parsers from seeing `name=password`.
        (
            "P28-20 colon-less trailing line after unquoted name=password",
            "multipart/form-data; boundary=P28B20".to_string(),
            b"--P28B20\r\nContent-Disposition: form-data; name=password\r\njunk_no_colon\r\n\r\nP28_20_SECRET\r\n--P28B20--\r\n".to_vec(),
            "P28_20_SECRET",
        ),
    ];

    for (label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p28", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", &ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-28 audit log missing section C:\n{text}"
        );
        assert!(
            !text.contains(secret),
            "{label}: Pass-28 multipart audit redaction leaked {secret}:\n{text}"
        );
    }

    // #16: O(N) MultipartSplitCache::find when thousands of self-overlapping
    // multiline boundaries start parts with bare `\n` before a late `\r\n\r\n`.
    {
        truncate_log(&log);
        let mut body = Vec::with_capacity(200_000);
        for _ in 0..8_000 {
            body.extend_from_slice(b"--M\n--M\n\n");
        }
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"password\"\r\n\r\nP28_16_SECRET\r\n--M\n--M--\r\n");
        let started = std::time::Instant::now();
        let mut tx = waf.new_transaction();
        tx.process_uri("/p28", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=\"M\n--M\"")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "P28-16 MultipartSplitCache took {:?} on 8000 overlapping bare-LF parts",
            elapsed
        );
        let text = read(&log);
        assert!(
            !text.contains("P28_16_SECRET"),
            "P28-16 secret leaked in O(N) cache test"
        );
    }
}

/// Adversarial audit redaction & DoS invariants (`A1`–`A10`):
/// - A1: `push_quote_agnostic_ws_params` linear `O(L)` byte budget + escaped
///   `\)` inside `(...)` prevents `O(L^2)` memory/CPU DoS while redacting head & tail.
/// - A2: `MAX_VARIANTS_PER_GROUP` + single-pass `O(|raw|)` multipart indexing
///   prevents `O(M^2)` merging and `O(K * |raw|)` body-scan DoS.
/// - A3: Isolated per-slice RFC 2231 pools (`cfws`, `quoted`, `noesc`) prevent
///   Werkzeug/Flask `rfc_quoted` continuations from being evicted.
/// - A4: Dedicated lowercase `boundary=` pool prevents uppercase `BOUNDARY=`
///   decoys from evicting PHP's preferred lowercase `boundary=`.
/// - A5: Go `mime.ParseMediaType` `isTSpecial`-only unescape in `unquote_param_values`
///   and RFC 2231 continuations (`boundary="a\/b\c"` -> `a/b\c`).
/// - A6: Strict CRLF multipart pass prevents embedded bare `\n--REAL--\n` or
///   `\n--REAL\r\n` inside a field value from truncating redaction.
/// - A7: Apache Tomcat / Commons FileUpload parity (escaped `\"` verbatim,
///   RFC 2047 `=?...?=` single & adjacent words, comma-delimited params +
///   comma RFC 2231, trimmed `name`, non-LF preamble `skipPreamble`, and strict
///   `\r\n\r\n` split after bare `\n\n`).
/// - A8: Python `email` & Werkzeug parity (UTF-32BE/LE/BOM, UTF-7, EBCDIC
///   CP037, `_`-normalized charsets, quoted boundary `.rstrip()`, `<...>`
///   angle-bracketed values, `%22` -> `"`, `%27` `SingleExt` delimiters, and
///   out-of-order RFC 2231 scan-order assembly).
/// - A9: Go Unicode whitespace (`\u{00A0}`) in `split_header_params` and
///   `parse_rfc2231_param_key`.
/// - A10: PHP `rfc1867.c` raw `strstr("boundary")` / `strstr("BOUNDARY")`
///   (`xboundary=`, `x="boundary=..."`, unclosed `"`, mixed-case decoy before
///   all-caps `BOUNDARY=`) and colon-less header continuation unfolding.
#[test]
fn multipart_parity_with_tomcat_go_python_php_and_bounded_variants() {
    let dir = scratch("pass14");
    let log = dir.join("p14-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p14\" \"id:140000,phase:2,pass,auditlog,\
           sanitiseArg:password,sanitiseArg:pass\\\"word\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let upper_decoys: String = (1..=20)
        .map(|i| format!("BOUNDARY=P14U{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let cfws_2231_decoys: String = (1..=6)
        .map(|i| format!("boundary*0=CF{i}; boundary*1=X{i}"))
        .collect::<Vec<_>>()
        .join("; ");

    let cases: Vec<(&str, String, String, &str)> = vec![
        // A3: Werkzeug `rfc_quoted` RFC 2231 continuation inside `x=(; ... )` behind CFWS decoys.
        (
            "A3 isolated rfc_quoted RFC 2231 continuation",
            format!(
                "multipart/form-data; {cfws_2231_decoys}; x=(; boundary*0=P14A3_; boundary*1=REAL; y=)"
            ),
            "--P14A3_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A3_SECRET\r\n--P14A3_REAL--\r\n"
                .to_string(),
            "P14A3_SECRET",
        ),
        // A4: 20 uppercase `BOUNDARY=` decoys before lowercase `boundary=`.
        (
            "A4 PHP lowercase boundary isolated from 20 uppercase decoys",
            format!("multipart/form-data; {upper_decoys}; boundary=P14A4_REAL"),
            "--P14A4_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A4_SECRET\r\n--P14A4_REAL--\r\n"
                .to_string(),
            "P14A4_SECRET",
        ),
        // A5a: Go `isTSpecial`-only unescape in quoted boundary (`\/` -> `/`, `\c` -> `\c`).
        (
            "A5a Go isTSpecial-only unescape in boundary",
            "multipart/form-data; boundary=\"P14\\/A5\\c\"".to_string(),
            "--P14/A5\\c\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A5A_SECRET\r\n--P14/A5\\c--\r\n"
                .to_string(),
            "P14A5A_SECRET",
        ),
        // A5b: Go `isTSpecial`-only unescape in RFC 2231 continuation.
        (
            "A5b Go isTSpecial-only unescape in RFC 2231 continuation",
            "multipart/form-data; boundary*0=\"P14\\/\"; boundary*1=\"A5\\z\"".to_string(),
            "--P14/A5\\z\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A5B_SECRET\r\n--P14/A5\\z--\r\n"
                .to_string(),
            "P14A5B_SECRET",
        ),
        // A6a: Embedded bare `\n--P14A6A--\n` inside password value must NOT truncate redaction.
        (
            "A6a strict CRLF pass defeats bare LF closing delimiter truncation",
            "multipart/form-data; boundary=P14A6A".to_string(),
            "--P14A6A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A6A_HEAD\n--P14A6A--\nP14A6A_TAIL_SECRET\r\n--P14A6A--\r\n"
                .to_string(),
            "P14A6A_TAIL_SECRET",
        ),
        // A6b: Embedded bare `\n--P14A6B\r\n` (preceded by bare LF) must NOT truncate redaction.
        (
            "A6b strict CRLF pass defeats bare-LF-prefixed CRLF delimiter truncation",
            "multipart/form-data; boundary=P14A6B".to_string(),
            "--P14A6B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A6B_HEAD\n--P14A6B\r\nP14A6B_TAIL_SECRET\r\n--P14A6B--\r\n"
                .to_string(),
            "P14A6B_TAIL_SECRET",
        ),
        // A7.1a: Tomcat keeps `\"` verbatim inside quoted boundary and name.
        (
            "A7.1a Tomcat verbatim escaped quote in boundary and name",
            "multipart/form-data; boundary=\"P14\\\"A71A\"".to_string(),
            "--P14\\\"A71A\r\nContent-Disposition: form-data; name=\"pass\\\"word\"\r\n\r\nP14A71A_SECRET\r\n--P14\\\"A71A--\r\n"
                .to_string(),
            "P14A71A_SECRET",
        ),
        // A7.1b: Tomcat RFC 2047 Base64 encoded word in `name`.
        (
            "A7.1b Tomcat RFC 2047 Base64 name",
            "multipart/form-data; boundary=P14A71B".to_string(),
            "--P14A71B\r\nContent-Disposition: form-data; name=\"=?utf-8?b?cGFzc3dvcmQ=?=\"\r\n\r\nP14A71B_SECRET\r\n--P14A71B--\r\n"
                .to_string(),
            "P14A71B_SECRET",
        ),
        // A7.1c: Tomcat adjacent RFC 2047 Q-encoded words separated by whitespace.
        (
            "A7.1c Tomcat adjacent RFC 2047 Q-encoded words",
            "multipart/form-data; boundary=P14A71C".to_string(),
            "--P14A71C\r\nContent-Disposition: form-data; name=\"=?utf-8?q?pass?= =?utf-8?q?word?=\"\r\n\r\nP14A71C_SECRET\r\n--P14A71C--\r\n"
                .to_string(),
            "P14A71C_SECRET",
        ),
        // A7.2a: Tomcat comma-delimited `multipart/form-data,boundary=REAL` + `form-data,name="password"`.
        (
            "A7.2a Tomcat comma-delimited boundary and name",
            "multipart/form-data,boundary=P14A72A".to_string(),
            "--P14A72A\r\nContent-Disposition: form-data,name=\"password\"\r\n\r\nP14A72A_SECRET\r\n--P14A72A--\r\n"
                .to_string(),
            "P14A72A_SECRET",
        ),
        // A7.2b: Tomcat comma-delimited RFC 2231 boundary continuation.
        (
            "A7.2b Tomcat comma-delimited RFC 2231 boundary",
            "multipart/form-data; x=1, boundary*0=P14A72, boundary*1=B".to_string(),
            "--P14A72B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A72B_SECRET\r\n--P14A72B--\r\n"
                .to_string(),
            "P14A72B_SECRET",
        ),
        // A7.3: Tomcat trims whitespace around extracted `name`.
        (
            "A7.3 Tomcat trimmed whitespace in field name",
            "multipart/form-data; boundary=P14A73".to_string(),
            "--P14A73\r\nContent-Disposition: form-data; name=\"  password  \"\r\n\r\nP14A73_SECRET\r\n--P14A73--\r\n"
                .to_string(),
            "P14A73_SECRET",
        ),
        // A7.4a: Tomcat `skipPreamble` non-LF preamble bytes before first `--boundary\r\n`.
        (
            "A7.4a Tomcat skipPreamble non-LF prefix before first boundary",
            "multipart/form-data; boundary=P14A74A".to_string(),
            "preamble_junk--P14A74A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A74A_SECRET\r\n--P14A74A--\r\n"
                .to_string(),
            "P14A74A_SECRET",
        ),
        // A7.4b: Tomcat strict `\r\n\r\n` header/body split after bare `\n\n` decoy.
        (
            "A7.4b Tomcat strict CRLFCRLF split ignores earlier bare LFLF",
            "multipart/form-data; boundary=P14A74B".to_string(),
            "--P14A74B\r\nX-Junk: 1\n\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A74B_SECRET\r\n--P14A74B--\r\n"
                .to_string(),
            "P14A74B_SECRET",
        ),
        // A8.1a: Python UTF-32BE (with underscore charset `utf_32_be`).
        (
            "A8.1a Python UTF-32BE with underscore charset",
            "multipart/form-data; boundary=P14A81A".to_string(),
            "--P14A81A\r\nContent-Disposition: form-data; name*=utf_32_be''%00%00%00%70%00%00%00%61%00%00%00%73%00%00%00%73%00%00%00%77%00%00%00%6f%00%00%00%72%00%00%00%64\r\n\r\nP14A81A_SECRET\r\n--P14A81A--\r\n"
                .to_string(),
            "P14A81A_SECRET",
        ),
        // A8.1b: Python UTF-32 with LE BOM.
        (
            "A8.1b Python UTF-32 with LE BOM",
            "multipart/form-data; boundary=P14A81B".to_string(),
            "--P14A81B\r\nContent-Disposition: form-data; name*=utf-32''%FF%FE%00%00%70%00%00%00%61%00%00%00%73%00%00%00%73%00%00%00%77%00%00%00%6f%00%00%00%72%00%00%00%64%00%00%00\r\n\r\nP14A81B_SECRET\r\n--P14A81B--\r\n"
                .to_string(),
            "P14A81B_SECRET",
        ),
        // A8.1c: Python UTF-7 (`+AHAAYQBzAHMAdwBvAHIAZA-` == `"password"`).
        (
            "A8.1c Python UTF-7 RFC 2231 charset",
            "multipart/form-data; boundary=P14A81C".to_string(),
            "--P14A81C\r\nContent-Disposition: form-data; name*=utf-7''+AHAAYQBzAHMAdwBvAHIAZA-\r\n\r\nP14A81C_SECRET\r\n--P14A81C--\r\n"
                .to_string(),
            "P14A81C_SECRET",
        ),
        // A8.1d: Python EBCDIC CP037 (`%97%81%A2%A2%A6%96%99%84` == `"password"`).
        (
            "A8.1d Python EBCDIC CP037 RFC 2231 charset",
            "multipart/form-data; boundary=P14A81D".to_string(),
            "--P14A81D\r\nContent-Disposition: form-data; name*=cp037''%97%81%A2%A2%A6%96%99%84\r\n\r\nP14A81D_SECRET\r\n--P14A81D--\r\n"
                .to_string(),
            "P14A81D_SECRET",
        ),
        // A8.2: Python `get_boundary().rstrip()` strips trailing spaces from quoted boundary.
        (
            "A8.2 Python get_boundary().rstrip() trailing spaces",
            "multipart/form-data; boundary=\"P14A82   \"".to_string(),
            "--P14A82\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A82_SECRET\r\n--P14A82--\r\n"
                .to_string(),
            "P14A82_SECRET",
        ),
        // A8.3a: Python `<...>` angle-bracketed boundary & name values.
        (
            "A8.3a Python angle-bracketed <...> boundary and name",
            "multipart/form-data; boundary=<P14A83A>".to_string(),
            "--P14A83A\r\nContent-Disposition: form-data; name=<password>\r\n\r\nP14A83A_SECRET\r\n--P14A83A--\r\n"
                .to_string(),
            "P14A83A_SECRET",
        ),
        // A8.3b: Werkzeug `%22` -> `"` in quoted parameter value.
        (
            "A8.3b Werkzeug %22 decoding in boundary",
            "multipart/form-data; boundary=\"P14%22A83B\"".to_string(),
            "--P14\"A83B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A83B_SECRET\r\n--P14\"A83B--\r\n"
                .to_string(),
            "P14A83B_SECRET",
        ),
        // A8.3c: RFC 2231 `SingleExt` percent-encoded `%27` delimiters (`utf-8%27%27password`).
        (
            "A8.3c RFC 2231 SingleExt percent-encoded %27 delimiters",
            "multipart/form-data; boundary=P14A83C".to_string(),
            "--P14A83C\r\nContent-Disposition: form-data; name*=utf-8%27%27password\r\n\r\nP14A83C_SECRET\r\n--P14A83C--\r\n"
                .to_string(),
            "P14A83C_SECRET",
        ),
        // A8.4: Out-of-order RFC 2231 continuations — Python scan-order assembly (`A84_P14`).
        (
            "A8.4 Python scan-order out-of-order RFC 2231 continuations",
            "multipart/form-data; boundary*1=A84_; boundary*0=P14".to_string(),
            "--A84_P14\r\nContent-Disposition: form-data; name*1=word; name*0=pass\r\n\r\nP14A84_SECRET\r\n--A84_P14--\r\n"
                .to_string(),
            "P14A84_SECRET",
        ),
        // A9: Go Unicode whitespace (`\u{00A0}`) in `split_header_params` and RFC 2231 key.
        (
            "A9 Go Unicode NBSP whitespace in header params and RFC 2231 key",
            "multipart/form-data; boundary=\u{00A0}\"P14A9\"\u{00A0}; x=1".to_string(),
            "--P14A9\r\nContent-Disposition: form-data; name\u{00A0}*=utf-8''password\r\n\r\nP14A9_SECRET\r\n--P14A9--\r\n"
                .to_string(),
            "P14A9_SECRET",
        ),
        // A10.1a: PHP `strstr("boundary")` substring `xboundary=`.
        (
            "A10.1a PHP raw strstr substring xboundary=",
            "multipart/form-data; xboundary=P14A10A".to_string(),
            "--P14A10A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A10A_SECRET\r\n--P14A10A--\r\n"
                .to_string(),
            "P14A10A_SECRET",
        ),
        // A10.1b: PHP `strstr("boundary")` inside quotes `x="boundary=P14A10B"` (literal trailing `"`).
        (
            "A10.1b PHP raw strstr inside quoted parameter value",
            "multipart/form-data; x=\"boundary=P14A10B\"".to_string(),
            "--P14A10B\"\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A10B_SECRET\r\n--P14A10B\"--\r\n"
                .to_string(),
            "P14A10B_SECRET",
        ),
        // A10.1c: PHP `strstr("BOUNDARY")` skips mixed-case `Boundary=` decoys.
        (
            "A10.1c PHP all-caps BOUNDARY skips mixed-case Boundary decoys",
            "multipart/form-data; Boundary=D1; Boundary=D2; Boundary=D3; Boundary=D4; Boundary=D5; Boundary=D6; Boundary=D7; Boundary=D8; Boundary=D9; BOUNDARY=P14A10C; Boundary=T1; Boundary=T2; Boundary=T3; Boundary=T4; Boundary=T5; Boundary=T6; Boundary=T7; Boundary=T8; Boundary=T9"
                .to_string(),
            "--P14A10C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14A10C_SECRET\r\n--P14A10C--\r\n"
                .to_string(),
            "P14A10C_SECRET",
        ),
        // A10.2: PHP colon-less header continuation unfolding (no leading space on line 2).
        (
            "A10.2 PHP colon-less header continuation unfolding",
            "multipart/form-data; boundary=P14A10D".to_string(),
            "--P14A10D\r\nContent-Disposition: form-data;\r\nname=\"password\"\r\n\r\nP14A10D_SECRET\r\n--P14A10D--\r\n"
                .to_string(),
            "P14A10D_SECRET",
        ),
    ];

    for (label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p14", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", &ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-14 audit log missing section C:\n{text}"
        );
        assert!(
            !text.contains(secret),
            "{label}: Pass-14 multipart audit redaction leaked {secret}:\n{text}"
        );
    }

    // A1 & A2 DoS invariants: bounded `O(L)` / `O(|raw|)` runtime and memory
    // while still redacting the genuine secret!
    truncate_log(&log);
    let a1_ct = format!(
        "multipart/form-data; a=\"unclosed; {} {} boundary=P14DOS_A1 {}",
        "x=(".repeat(3_000),
        "\\)".repeat(3_000),
        ")\"\"".repeat(3_000)
    );
    let a1_name_hdr = format!(
        "Content-Disposition: form-data; a=\"unclosed; {} name=\"password\" {}",
        "y=(".repeat(3_000),
        ")\"\"".repeat(3_000)
    );
    let a1_body =
        format!("--P14DOS_A1\r\n{a1_name_hdr}\r\n\r\nP14DOS_A1_SECRET\r\n--P14DOS_A1--\r\n");

    let a2_decoys: String = (1..=1_000)
        .map(|i| format!("boundary='a'!{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let a2_ct = format!("multipart/form-data; {a2_decoys}; boundary=P14DOS_A2");
    let a2_pad = "Z".repeat(256 * 1024);
    let a2_body = format!(
        "--P14DOS_A2\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP14DOS_A2_SECRET\r\n--P14DOS_A2\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{a2_pad}\r\n--P14DOS_A2--\r\n"
    );

    let start = std::time::Instant::now();
    for (ct, body) in [(&a1_ct, &a1_body), (&a2_ct, &a2_body)] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/p14", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "Pass-14 A1/A2 adversarial DoS suite took {elapsed:?} (expected O(N) < 2s)"
    );
    let text = read(&log);
    assert!(
        text.contains("-C--\n"),
        "Pass-14 A1/A2 DoS audit log missing section C:\n{text}"
    );
    for leaked in ["P14DOS_A1_SECRET", "P14DOS_A2_SECRET"] {
        assert!(
            !text.contains(leaked),
            "Pass-14 A1/A2 DoS payload leaked {leaked}"
        );
    }
}

/// Adversarial multipart audit-redaction & DoS invariants (`A1`–`A12`):
/// - A1: Whitespace-only (`" "`, `"\t"`) and trailing-space (`"REAL "`) boundaries.
/// - A2: Java Tomcat `<= 0x20` control-char trim, colon-less folded `Content-Disposition`,
///   and strict SP/HTAB header folding (preventing `\x0B` continuation spoofing).
/// - A3: Raised `MAX_VARIANTS_PER_GROUP` (64) survives >8 duplicate boundary decoys.
/// - A4: Bare-LF and bare-CR multipart bodies, non-LF preambles, and bare-CR splits.
/// - A5: First-4 + last-4 retention in `multiline_fallback` and `long_preamble_fallback`.
/// - A6: PHP `boundary= "REAL"` literal space+quote boundary extraction.
/// - A7: Outer-quote handling for `boundary="a"b` and `boundary="a""b"`.
/// - A8: Tomcat earliest-separator comma/semicolon split + full unsplit Content-Type.
/// - A9: Tomcat RFC 2047 trailing non-WS suffix discard (`=?UTF-8?B?...?=x`).
/// - A10: Strict RFC 9110 param name SP/HTAB trim & ASCII-only RFC 2045 CFWS trim.
/// - A11/A12: Strict `O(N)` RFC 2047 decoding and `<= 2*|raw|` disjoint CD-span caching.
#[test]
fn whitespace_boundaries_folded_headers_and_rfc2047_decoding_stay_linear() {
    let dir = scratch("pass15");
    let log = dir.join("p15-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p15\" \"id:99500,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // A3: 20 decoy `boundary=` parameters before the real boundary.
    let a3_decoys: String = (1..=20)
        .map(|i| format!("boundary=D{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    // A5b: 10 duplicate `boundary=` values where the 10th has a >4 KiB preamble.
    let a5b_ct = (1..=9)
        .map(|i| format!("boundary=P15A5B_D{i}"))
        .chain(std::iter::once("boundary=P15A5B_LAST".to_string()))
        .collect::<Vec<_>>()
        .join("; ");
    let a5b_preamble = "X".repeat(5_000);

    let cases: Vec<(&str, Vec<String>, String, Vec<&str>)> = vec![
        // A1a: Space-only quoted boundary `" "`.
        (
            "A1a space-only quoted boundary",
            vec!["multipart/form-data; boundary=\" \"".to_string()],
            "-- \r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A1A_SECRET\r\n-- --\r\n"
                .to_string(),
            vec!["P15A1A_SECRET"],
        ),
        // A1b: Tab-only quoted boundary `"\t"`.
        (
            "A1b tab-only quoted boundary",
            vec!["multipart/form-data; boundary=\"\t\"".to_string()],
            "--\t\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A1B_SECRET\r\n--\t--\r\n"
                .to_string(),
            vec!["P15A1B_SECRET"],
        ),
        // A1c: Trailing-space boundary `"P15A1C "` with embedded `--P15A1C\r\n` decoy inside value.
        (
            "A1c trailing-space boundary defeats shorter-prefix truncation",
            vec!["multipart/form-data; boundary=\"P15A1C \"".to_string()],
            "--P15A1C \r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A1C_HEAD\r\n--P15A1C\r\nP15A1C_TAIL_SECRET\r\n--P15A1C --\r\n"
                .to_string(),
            vec!["P15A1C_HEAD", "P15A1C_TAIL_SECRET"],
        ),
        // A2a: Java Tomcat `<= 0x20` control chars (`\x01`, `\x0B`) around `Content-Disposition`.
        (
            "A2a Java Tomcat control-char trim around Content-Disposition",
            vec!["multipart/form-data; boundary=P15A2A".to_string()],
            "--P15A2A\r\n\x01Content-Disposition\x01: form-data; name=\"password\"\r\n\r\nP15A2A_SECRET\r\n--P15A2A--\r\n"
                .to_string(),
            vec!["P15A2A_SECRET"],
        ),
        // A2b: Folded colon on continuation line (`Content-Disposition\r\n : form-data; ...`).
        (
            "A2b folded colon on continuation line",
            vec!["multipart/form-data; boundary=P15A2B".to_string()],
            "--P15A2B\r\nContent-Disposition\r\n : form-data; name=\"password\"\r\n\r\nP15A2B_SECRET\r\n--P15A2B--\r\n"
                .to_string(),
            vec!["P15A2B_SECRET"],
        ),
        // A2c: Vertical tab `\x0B` after previous header must NOT spoof folding of `Content-Disposition`.
        (
            "A2c VT control char does not spoof header folding",
            vec!["multipart/form-data; boundary=P15A2C".to_string()],
            "--P15A2C\r\nX-Other: 1\r\n\x0BContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A2C_SECRET\r\n--P15A2C--\r\n"
                .to_string(),
            vec!["P15A2C_SECRET"],
        ),
        // A3: >8 duplicate boundary decoys before real boundary.
        (
            "A3 20 duplicate boundary decoys before real boundary",
            vec![format!("multipart/form-data; {a3_decoys}; boundary=P15A3_REAL")],
            "--P15A3_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A3_SECRET\r\n--P15A3_REAL--\r\n"
                .to_string(),
            vec!["P15A3_SECRET"],
        ),
        // A4a: Bare-LF-only body with non-LF preamble junk before first `--boundary\n`.
        (
            "A4a bare-LF body with non-LF preamble junk",
            vec!["multipart/form-data; boundary=P15A4A".to_string()],
            "junk_preamble--P15A4A\nContent-Disposition: form-data; name=\"password\"\n\nP15A4A_SECRET\n--P15A4A--\n"
                .to_string(),
            vec!["P15A4A_SECRET"],
        ),
        // A4b: Bare-CR (`\r`-only) multipart body.
        (
            "A4b bare-CR multipart body",
            vec!["multipart/form-data; boundary=P15A4B".to_string()],
            "--P15A4B\rContent-Disposition: form-data; name=\"password\"\r\rP15A4B_SECRET\r--P15A4B--\r"
                .to_string(),
            vec!["P15A4B_SECRET"],
        ),
        // A5a: `multiline_fallback` retains last-wins boundary among 10 multiline boundaries.
        (
            "A5a multiline_fallback retains last boundary among 10",
            (1..=9)
                .map(|i| format!("multipart/form-data; boundary=P15A5A_{i}"))
                .chain(std::iter::once(
                    "multipart/form-data; boundary=P15A5A_LAST".to_string(),
                ))
                .collect(),
            "--P15A5A_LAST\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A5A_SECRET\r\n--P15A5A_LAST--\r\n"
                .to_string(),
            vec!["P15A5A_SECRET"],
        ),
        // A5b: `long_preamble_fallback` retains last boundary among 10 with >4 KiB preamble.
        (
            "A5b long_preamble_fallback retains last boundary with >4KiB preamble",
            vec![format!("multipart/form-data; {a5b_ct}")],
            format!(
                "{a5b_preamble}--P15A5B_LAST\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A5B_SECRET\r\n--P15A5B_LAST--\r\n"
            ),
            vec!["P15A5B_SECRET"],
        ),
        // A6: PHP `boundary= "P15A6"` (space before quote -> literal ` "P15A6"`).
        (
            "A6 PHP space-before-quote literal boundary",
            vec!["multipart/form-data; boundary= \"P15A6\"".to_string()],
            "-- \"P15A6\"\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A6_SECRET\r\n-- \"P15A6\"--\r\n"
                .to_string(),
            vec!["P15A6_SECRET"],
        ),
        // A7a: Partial outer quotes `boundary="P15A7"x` (literal `"P15A7"x`).
        (
            "A7a partial outer quotes literal boundary",
            vec!["multipart/form-data; boundary=\"P15A7\"x".to_string()],
            "--\"P15A7\"x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A7A_SECRET\r\n--\"P15A7\"x--\r\n"
                .to_string(),
            vec!["P15A7A_SECRET"],
        ),
        // A7b: Inner double quotes `boundary="P15""A7B"` (strips only outer quotes).
        (
            "A7b inner double quotes outer-strip boundary",
            vec!["multipart/form-data; boundary=\"P15\"\"A7B\"".to_string()],
            "--P15\"\"A7B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A7B_SECRET\r\n--P15\"\"A7B--\r\n"
                .to_string(),
            vec!["P15A7B_SECRET"],
        ),
        // A8a: Tomcat earliest-separator `,` before `;`.
        (
            "A8a Tomcat earliest-separator comma before semicolon",
            vec!["multipart/form-data, x=1; boundary=P15A8A".to_string()],
            "--P15A8A\r\nContent-Disposition: form-data, x=1; name=\"password\"\r\n\r\nP15A8A_SECRET\r\n--P15A8A--\r\n"
                .to_string(),
            vec!["P15A8A_SECRET"],
        ),
        // A8b: Comma inside quoted parameter in Content-Type (`x="a,b"; boundary=P15A8B`).
        (
            "A8b comma inside quoted Content-Type parameter",
            vec!["multipart/form-data; x=\"a,b\"; boundary=P15A8B".to_string()],
            "--P15A8B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15A8B_SECRET\r\n--P15A8B--\r\n"
                .to_string(),
            vec!["P15A8B_SECRET"],
        ),
        // A9: Tomcat RFC 2047 trailing non-WS suffix discard (`=?UTF-8?B?cGFzc3dvcmQ=?=x`).
        (
            "A9a Tomcat RFC 2047 trailing suffix discard",
            vec!["multipart/form-data; boundary=P15A9A".to_string()],
            "--P15A9A\r\nContent-Disposition: form-data; name=\"=?UTF-8?B?cGFzc3dvcmQ=?=junk\"\r\n\r\nP15A9A_SECRET\r\n--P15A9A--\r\n"
                .to_string(),
            vec!["P15A9A_SECRET"],
        ),
        (
            "A9b Tomcat RFC 2047 multi-word trailing suffix discard",
            vec!["multipart/form-data; boundary=P15A9B".to_string()],
            "--P15A9B\r\nContent-Disposition: form-data; name=\"=?UTF-8?Q?pass?=x =?UTF-8?Q?word?=y\"\r\n\r\nP15A9B_SECRET\r\n--P15A9B--\r\n"
                .to_string(),
            vec!["P15A9B_SECRET"],
        ),
        // A10: Strict RFC 9110 rejects `\x0Bname=other` decoy so real `name="password"` wins;
        // RFC 2045 CFWS with non-ASCII NBSP around comment does not lose `password`.
        (
            "A10 RFC 9110 control-char decoy + NBSP CFWS comment",
            vec!["multipart/form-data; boundary=P15A10".to_string()],
            "--P15A10\r\nContent-Disposition: form-data; \x0Bname=\"other\"; name=\"password\" (c)\u{00A0}\r\n\r\nP15A10_SECRET\r\n--P15A10--\r\n"
                .to_string(),
            vec!["P15A10_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p15", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-15 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-15 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }

    // A11 DoS: 128 KiB `=?` flood in RFC 2047 decoder must complete strictly in O(N) (< 2s)
    // and still redact the real `password` part.
    truncate_log(&log);
    let rfc2047_flood = "=?UTF-8?B?a".repeat(8_000);
    let a11_body = format!(
        "--P15DOS11\r\nContent-Disposition: form-data; name=\"{rfc2047_flood}\"; name=\"password\"\r\n\r\nP15DOS11_SECRET\r\n--P15DOS11--\r\n"
    );

    // A12 DoS: 16 unique `boundary=` values interleaved with long `Content-Disposition` lines
    // across a ~96 KiB body must complete strictly in `<= 2*|raw|` (< 2s) and still redact!
    let a12_ct = format!(
        "multipart/form-data; {}",
        (1..=16)
            .map(|i| format!("boundary=P15B{i}"))
            .collect::<Vec<_>>()
            .join("; ")
    );
    let mut a12_body = String::with_capacity(128 * 1024);
    let long_param = "p".repeat(256);
    for round in 0..16 {
        for b in 1..=16 {
            a12_body.push_str(&format!(
                "--P15B{b}\r\nContent-Disposition: form-data; name=\"f{round}_{b}\"; x=\"{long_param}\"\r\n\r\nv\r\n"
            ));
        }
    }
    a12_body.push_str(
        "--P15B16\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP15DOS12_SECRET\r\n--P15B16--\r\n",
    );

    let start = std::time::Instant::now();
    for (ct, body) in [
        ("multipart/form-data; boundary=P15DOS11", &a11_body),
        (a12_ct.as_str(), &a12_body),
    ] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/p15", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "Pass-15 A11/A12 adversarial DoS suite took {elapsed:?} (expected O(N) < 2s)"
    );
    let text = read(&log);
    assert!(
        text.contains("-C--\n"),
        "Pass-15 A11/A12 DoS audit log missing section C:\n{text}"
    );
    for leaked in ["P15DOS11_SECRET", "P15DOS12_SECRET"] {
        assert!(
            !text.contains(leaked),
            "Pass-15 A11/A12 DoS payload leaked {leaked}"
        );
    }
}

/// Adversarial multipart audit-redaction, panic & DoS invariants (`A16-1`..`A16-8`):
/// - A16-1: Strict CRLF boundary pass requires trailing `\r\n` on opening/preamble
///   boundaries (and `\r\n`/EOF on closing boundaries) so embedded `\r\n--B\n` /
///   `\r\n--B--\n` inside a field value never truncates strict redaction.
/// - A16-2: LF-only `\n\n` header-body split pass ignores earlier bare `\r\r`
///   fake blank lines so PHP/Go/Python LF-only parts after `\r\r` are redacted.
/// - A16-3: `skip_false` path compression flushes before non-compressible spans
///   (leading-WS, clipped, internal-blank) so a later strict/part query never
///   skips over a matching `Content-Disposition` span.
/// - A16-4: `strip_rfc2045_cfws` trims vertical tab `\x0b` around CFWS comments
///   (`boundary\x0b(c)=REAL`, `(c)\x0bboundary=REAL`, `name\x0b(c)="password"`).
/// - A16-5: `cd_spans` and `extract_multipart_field_names` preserve folded
///   ` Content-Disposition:` continuations, `\x0b`/`\x0c` folded lines containing
///   `:`, and bare `\r` or bare `\n` before `a:b` inside filenames.
/// - A16-6: `lowercase_boundary_primary` excludes `boundary(c)=`, uncommented
///   relaxed boundaries (`boundary="a"REAL`, `boundary="REAL\nB"`) get an
///   isolated `exact_relaxed_primary` pool, true round-robin across `pools`,
///   and raised `FALLBACK_HEAD_OR_TAIL_CAP` survive decoy floods.
/// - A16-7: Raw non-UTF-8 bytes (`\xFF`) inside RFC 2047 `=?...?=` charset at
///   `MAX_CHARSET_LEN` boundary MUST NOT panic (no non-char-boundary `&str` slice).
/// - A16-8: Long trailing-whitespace boundary (`"a" + " "*4096`) on a body with
///   thousands of space-padded lines completes in O(|raw|) (< 2s) and redacts.
#[test]
fn strict_crlf_pass_cfws_vertical_tab_and_rfc2047_non_utf8_never_panic() {
    let dir = scratch("pass16");
    let log = dir.join("p16-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p16\" \"id:99600,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // A16-6a: 10 `boundary(c)=...` CFWS decoys before uncommented `boundary="a"REAL`.
    let cfws_decoys: String = (1..=10)
        .map(|i| format!("boundary(c)=D{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    // A16-6b: 10 strict >256-byte head decoys before uncommented lowercase >256-byte boundary.
    let long_pad = "B".repeat(260);
    let long_head_decoys: String = (1..=10)
        .map(|i| format!("BOUNDARY={long_pad}_{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let long_real = format!("{long_pad}_REAL");

    // A16-7: Raw non-UTF-8 `\xFF` bytes inside `=?...?=` spanning `MAX_CHARSET_LEN` (64).
    // Each `\xFF` becomes 3-byte UTF-8 `U+FFFD` (`\xEF\xBF\xBD`), so 25 copies = 75 bytes,
    // guaranteeing byte offset `after_open + 64` falls strictly inside a multi-byte char!
    let mut a16_7_body: Vec<u8> = Vec::new();
    a16_7_body.extend_from_slice(b"--P16A7\r\nContent-Disposition: form-data; name=\"=?");
    a16_7_body.extend(std::iter::repeat_n(0xFFu8, 25));
    a16_7_body.extend_from_slice(
        b"?B?a?=\"; name=\"password\"\r\n\r\nP16A7_PANIC_SAFE_SECRET\r\n--P16A7--\r\n",
    );

    type AuditCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<AuditCase<'_>> = vec![
        // A16-1a: Embedded `\r\n--B\n` inside strict-CRLF part value must NOT truncate redaction.
        (
            "A16-1a strict CRLF opening boundary ignores bare-LF decoy inside value",
            vec!["multipart/form-data; boundary=P16A1A".to_string()],
            b"--P16A1A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP16A1A_HEAD\r\n--P16A1A\nP16A1A_TAIL_SECRET\r\n--P16A1A--\r\n".to_vec(),
            vec!["P16A1A_HEAD", "P16A1A_TAIL_SECRET"],
        ),
        // A16-1b: Embedded `\r\n--B--\n` inside strict-CRLF part value must NOT truncate redaction.
        (
            "A16-1b strict CRLF closing boundary ignores bare-LF closing decoy inside value",
            vec!["multipart/form-data; boundary=P16A1B".to_string()],
            b"--P16A1B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP16A1B_HEAD\r\n--P16A1B--\nP16A1B_TAIL_SECRET\r\n--P16A1B--\r\n".to_vec(),
            vec!["P16A1B_HEAD", "P16A1B_TAIL_SECRET"],
        ),
        // A16-1c: Non-LF preamble decoy `junk--B\n` before real `--B\r\n` in strict CRLF body.
        (
            "A16-1c strict CRLF preamble trie ignores bare-LF preamble decoy",
            vec!["multipart/form-data; boundary=P16A1C".to_string()],
            b"junk--P16A1C\n--P16A1C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP16A1C_SECRET\r\n--P16A1C--\r\n".to_vec(),
            vec!["P16A1C_SECRET"],
        ),
        // A16-2a: LF-only body with earlier bare `\r\r\n` decoy before `Content-Disposition` + `\n\n`.
        (
            "A16-2a LF-only blank split ignores earlier bare CR+CRLF decoy",
            vec!["multipart/form-data; boundary=P16A2A".to_string()],
            b"--P16A2A\nX-Pad: 1\r\r\nContent-Disposition: form-data; name=\"password\"\n\nP16A2A_SECRET\n--P16A2A--\n".to_vec(),
            vec!["P16A2A_SECRET"],
        ),
        // A16-2b: LF-only body with earlier bare `\r\r` decoy before `Content-Disposition` + `\n\r\n`.
        (
            "A16-2b LF-only blank split ignores earlier bare CRCR before LF+CRLF",
            vec!["multipart/form-data; boundary=P16A2B".to_string()],
            b"--P16A2B\nX-Pad: 1\r\rContent-Disposition: form-data; name=\"password\"\n\r\nP16A2B_SECRET\n--P16A2B--\n".to_vec(),
            vec!["P16A2B_SECRET"],
        ),
        // A16-3: `skip_false` must NOT jump over a leading-WS or internal-blank matching CD span.
        (
            "A16-3 skip_false path compression does not skip leading-WS CD span in later query",
            vec!["multipart/form-data; boundary=P16A3A; boundary=P16A3B".to_string()],
            b"--P16A3A\r\nContent-Disposition: form-data; name=\"safe\"\r\n--P16A3B\r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nP16A3_SECRET\r\n--P16A3A--\r\n--P16A3B--\r\n".to_vec(),
            vec!["P16A3_SECRET"],
        ),
        // A16-4: Vertical tab `\x0b` around RFC 2045 CFWS comments in `boundary` and `name`.
        (
            "A16-4 vertical tab around CFWS comments in boundary and name",
            vec!["multipart/form-data; boundary\x0b(c)=P16A4".to_string()],
            b"--P16A4\r\nContent-Disposition: form-data; (c)\x0bname\x0b(c)=\"password\"\r\n\r\nP16A4_SECRET\r\n--P16A4--\r\n".to_vec(),
            vec!["P16A4_SECRET"],
        ),
        // A16-5a: Folded continuation whose own text starts with ` Content-Disposition:`.
        (
            "A16-5a folded Content-Disposition continuation preserves open CD span",
            vec!["multipart/form-data; boundary=P16A5A".to_string()],
            b"--P16A5A\r\nContent-Disposition: form-data;\r\n Content-Disposition: foo; name=\"password\"\r\n\r\nP16A5A_SECRET\r\n--P16A5A--\r\n".to_vec(),
            vec!["P16A5A_SECRET"],
        ),
        // A16-5b: `\x0b` folded continuation containing `:` (`\x0bfilename="a:b"; name="password"`).
        (
            "A16-5b VT continuation with colon stays inside Content-Disposition",
            vec!["multipart/form-data; boundary=P16A5B".to_string()],
            b"--P16A5B\r\nContent-Disposition: form-data;\r\n\x0bfilename=\"a:b\"; name=\"password\"\r\n\r\nP16A5B_SECRET\r\n--P16A5B--\r\n".to_vec(),
            vec!["P16A5B_SECRET"],
        ),
        // A16-5c: Bare `\r` inside filename before `bar:baz"; name="password"`.
        (
            "A16-5c bare CR before colon inside filename does not truncate CD span",
            vec!["multipart/form-data; boundary=P16A5C".to_string()],
            b"--P16A5C\r\nContent-Disposition: form-data; filename=\"foo\rbar:baz\"; name=\"password\"\r\n\r\nP16A5C_SECRET\r\n--P16A5C--\r\n".to_vec(),
            vec!["P16A5C_SECRET"],
        ),
        // A16-5d: Bare `\n` inside filename before `bar:baz"; name="password"`.
        (
            "A16-5d bare LF before colon inside filename does not truncate CD span",
            vec!["multipart/form-data; boundary=P16A5D".to_string()],
            b"--P16A5D\r\nContent-Disposition: form-data; filename=\"foo\nbar:baz\"; name=\"password\"\r\n\r\nP16A5D_SECRET\r\n--P16A5D--\r\n".to_vec(),
            vec!["P16A5D_SECRET"],
        ),
        // A16-6a: 10 `boundary(c)=...` CFWS decoys cannot evict uncommented `boundary="a"REAL`.
        (
            "A16-6a CFWS decoys cannot evict uncommented relaxed boundary",
            vec![format!(
                "multipart/form-data; {cfws_decoys}; boundary=\"P16\"A6A_REAL; {cfws_decoys}"
            )],
            b"--\"P16\"A6A_REAL\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP16A6A_SECRET\r\n--\"P16\"A6A_REAL--\r\n".to_vec(),
            vec!["P16A6A_SECRET"],
        ),
        // A16-6b: 10 uppercase >256-byte decoys cannot evict lowercase >256-byte boundary with non-LF preamble.
        (
            "A16-6b round-robin + raised fallback cap preserves lowercase >256-byte boundary",
            vec![format!(
                "multipart/form-data; {long_head_decoys}; boundary={long_real}"
            )],
            format!(
                "preamble--{long_real}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP16A6B_SECRET\r\n--{long_real}--\r\n"
            )
            .into_bytes(),
            vec!["P16A6B_SECRET"],
        ),
        // A16-7: Raw non-UTF-8 bytes in RFC 2047 charset across `MAX_CHARSET_LEN` must NOT panic.
        (
            "A16-7 raw non-UTF-8 bytes at RFC 2047 MAX_CHARSET_LEN do not panic",
            vec!["multipart/form-data; boundary=P16A7".to_string()],
            a16_7_body,
            vec!["P16A7_PANIC_SAFE_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p16", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-16 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-16 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }

    // A16-8 DoS: A boundary ending in 4,096 spaces combined with a body containing
    // 2,000 space-padded lines must complete in strictly O(|raw|) (< 2s) and still
    // redact `password`.
    truncate_log(&log);
    let long_ws_boundary = format!("P16A8{}", " ".repeat(4_096));
    let a16_8_ct = format!("multipart/form-data; boundary=\"{long_ws_boundary}\"");
    let padded_line = format!("--x{}\r\n", " ".repeat(200));
    let mut a16_8_body = String::with_capacity(450 * 1024);
    a16_8_body.push_str(&format!(
        "--{long_ws_boundary}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP16A8_SECRET\r\n"
    ));
    for _ in 0..2_000 {
        a16_8_body.push_str(&padded_line);
    }
    a16_8_body.push_str(&format!("--{long_ws_boundary}--\r\n"));

    let start = std::time::Instant::now();
    let mut tx = waf.new_transaction();
    tx.process_uri("/p16", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", &a16_8_ct).unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(a16_8_body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "A16-8 trailing-WS DoS payload took {elapsed:?} (expected O(|raw|) < 2s)"
    );
    let text = read(&log);
    assert!(
        text.contains("-C--\n"),
        "A16-8 trailing-WS DoS audit log missing section C:\n{text}"
    );
    assert!(
        !text.contains("P16A8_SECRET"),
        "A16-8 trailing-WS DoS payload leaked P16A8_SECRET"
    );
}

/// Adversarial multipart audit redaction invariants (E17-1..E17-3):
/// - E17-1: A leading-WS ` Content-Disposition:` line on part 2 (immediately
///   after `--boundary\r\n`) must NEVER be absorbed as a folded continuation of
///   part 1's `Content-Disposition:` (even after a >64KB preamble).
/// - E17-2: A bare `\r` or `\n` preceding `Content-Disposition:` (e.g.
///   `X-Foo: bar\rContent-Disposition: form-data; name="password"`) must open a
///   lenient CD span while preserving CRLF-mode `filename="a\rContent-Disposition: x"; name="password"`.
/// - E17-3: Variant-fanout (e.g. single-quoted boundaries expanding into 2
///   variants) and pool flooding across >32 decoys must NEVER evict a distinct
///   pool's or lowercase >256-byte real boundary from the multiline fallback.
#[test]
fn leading_ws_disposition_bare_cr_and_variant_fanout_cannot_evict_boundary() {
    let dir = scratch("pass17");
    let log = dir.join("p17-multipart.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p17\" \"id:171700,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // E17-1b long preamble (>64 KiB) before boundary + leading-WS CD on part 2.
    let mut e17_1b_body = vec![b'x'; 70 * 1024];
    e17_1b_body.extend_from_slice(
        b"\r\n--P17E1B\r\nContent-Disposition: form-data; name=\"safe\"\r\n--P17E1B\r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nP17E1B_SECRET\r\n--P17E1B--\r\n",
    );

    // E17-3a: 10 uppercase >256-byte single-quoted decoys (20 variants!) before
    // a lowercase >256-byte real boundary with non-LF preamble.
    let e17_3a_decoys = (0..10)
        .map(|i| format!("boundary='A{i:02}{}'", "X".repeat(260)))
        .collect::<Vec<_>>()
        .join("; ");
    let e17_3a_real = format!("z{}", "y".repeat(265));

    // E17-3b: 12 strict + 12 cfws_relaxed + 12 ws_strict decoys flooding early
    // pools while the real >256-byte boundary sits in `rfc2231` / `quoted_primary`.
    let e17_3b_strict = (0..12)
        .map(|i| format!("boundary=S{i:02}{}", "A".repeat(260)))
        .collect::<Vec<_>>()
        .join("; ");
    let e17_3b_cfws = (0..12)
        .map(|i| format!("boundary(c)=C{i:02}{}", "B".repeat(260)))
        .collect::<Vec<_>>()
        .join("; ");
    let e17_3b_real = format!("q{}", "r".repeat(265));

    type Case<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<Case<'_>> = vec![
        (
            "E17-1a leading-WS Content-Disposition on part 2 not absorbed by part 1",
            vec!["multipart/form-data; boundary=P17E1A".to_string()],
            b"--P17E1A\r\nContent-Disposition: form-data; name=\"safe\"\r\n--P17E1A\r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nP17E1A_SECRET\r\n--P17E1A--\r\n".to_vec(),
            vec!["P17E1A_SECRET"],
        ),
        (
            "E17-1b >64KB preamble + leading-WS Content-Disposition on part 2",
            vec!["multipart/form-data; boundary=P17E1B".to_string()],
            e17_1b_body,
            vec!["P17E1B_SECRET"],
        ),
        (
            "E17-2a bare CR before Content-Disposition opens lenient CD span",
            vec!["multipart/form-data; boundary=P17E2A".to_string()],
            b"--P17E2A\r\nX-Foo: bar\rContent-Disposition: form-data; name=\"password\"\r\n\r\nP17E2A_SECRET\r\n--P17E2A--\r\n".to_vec(),
            vec!["P17E2A_SECRET"],
        ),
        (
            "E17-2b bare LF before Content-Disposition opens lenient CD span",
            vec!["multipart/form-data; boundary=P17E2B".to_string()],
            b"--P17E2B\r\nX-Foo: bar\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP17E2B_SECRET\r\n--P17E2B--\r\n".to_vec(),
            vec!["P17E2B_SECRET"],
        ),
        (
            "E17-2c CRLF-mode filename containing bare CR + Content-Disposition still redacted",
            vec!["multipart/form-data; boundary=P17E2C".to_string()],
            b"--P17E2C\r\nContent-Disposition: form-data; filename=\"foo\rContent-Disposition: x\"; name=\"password\"\r\n\r\nP17E2C_SECRET\r\n--P17E2C--\r\n".to_vec(),
            vec!["P17E2C_SECRET"],
        ),
        (
            "E17-3a single-quoted variant fanout cannot evict lowercase >256B fallback boundary",
            vec![format!(
                "multipart/form-data; {e17_3a_decoys}; boundary='{e17_3a_real}'"
            )],
            format!(
                "preamble--{e17_3a_real}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP17E3A_SECRET\r\n--{e17_3a_real}--\r\n"
            )
            .into_bytes(),
            vec!["P17E3A_SECRET"],
        ),
        (
            "E17-3b multi-pool decoy flood cannot evict quoted/rfc2231 >256B fallback boundary",
            vec![
                format!("multipart/form-data; {e17_3b_strict}; {e17_3b_cfws}"),
                format!("multipart/form-data; x=(; boundary={e17_3b_real}; y=)"),
            ],
            format!(
                "preamble--{e17_3b_real}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP17E3B_SECRET\r\n--{e17_3b_real}--\r\n"
            )
            .into_bytes(),
            vec!["P17E3B_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p17", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-17 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-17 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

#[test]
fn absent_decoy_boundaries_cannot_evict_real_multiline_boundary() {
    let dir = scratch("pass18");
    let log = dir.join("p18-audit.log");
    let rules = format!(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine On
SecAuditLogType Serial
SecAuditLog {}
SecAuditLogParts ABCEFHZ
SecAction "id:18001,phase:2,pass,auditlog,sanitiseArg:password"
"#,
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // E18-2a: 100 absent multiline decoy boundaries across headers/pools
    // cannot evict a real multiline boundary that actually appears in `raw`.
    let e18_2a_decoys: Vec<String> = (0..100)
        .map(|i| format!("multipart/form-data; boundary=\"D{i:03}\nX\""))
        .collect();
    let mut e18_2a_cts = e18_2a_decoys;
    e18_2a_cts.push("multipart/form-data; boundary*0=\"REAL\n\"; boundary*1=\"ML\"".to_string());

    // E18-2b: 100 absent >256-byte decoy boundaries (plus plain-text /
    // non-EOL copies inside `raw`) cannot evict a real >256-byte non-LF
    // preamble boundary.
    let e18_2b_decoys: Vec<String> = (0..100)
        .map(|i| format!("multipart/form-data; boundary=L{i:03}{}", "A".repeat(260)))
        .collect();
    let e18_2b_real = format!("real{}", "z".repeat(265));
    let mut e18_2b_cts = e18_2b_decoys;
    e18_2b_cts.push(format!("multipart/form-data; boundary='{e18_2b_real}'"));
    let e18_2b_body = format!(
        "preamble--L000{}non_eol--{e18_2b_real}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP18E2B_SECRET\r\n--{e18_2b_real}--\r\n",
        "A".repeat(260)
    );

    type Case<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<Case<'_>> = vec![
        (
            "E18-1a all-LF part 2 with embedded bare CR-CR in filename",
            vec!["multipart/form-data; boundary=P18E1A".to_string()],
            b"--P18E1A\nContent-Disposition: form-data; name=\"safe\"\n--P18E1A\nContent-Disposition: form-data; filename=\"a\r\rb\"; name=\"password\"\n\nP18E1A_SECRET\n--P18E1A--\n".to_vec(),
            vec!["P18E1A_SECRET"],
        ),
        (
            "E18-1a2 mixed-CRLF preamble + all-LF part 2 with X-Foo header and embedded CR-CR",
            vec!["multipart/form-data; boundary=P18E1A2".to_string()],
            b"preamble\r\n--P18E1A2\nContent-Disposition: form-data; name=\"safe\"\n\nbody1\n--P18E1A2\nX-Foo: 1\nContent-Disposition: form-data; filename=\"a\r\rb\"; name=\"password\"\n\nP18E1A2_SECRET\n--P18E1A2--\n".to_vec(),
            vec!["P18E1A2_SECRET"],
        ),
        (
            "E18-1b strict-CRLF leading-WS Content-Disposition on part 2 with embedded bare LF + colon",
            vec!["multipart/form-data; boundary=P18E1B".to_string()],
            b"Content-Disposition: x\r\n--P18E1B\r\n Content-Disposition: form-data; filename=\"a\nx:y\"; name=\"password\"\r\n\r\nP18E1B_SECRET\r\n--P18E1B--\r\n".to_vec(),
            vec!["P18E1B_SECRET"],
        ),
        (
            "E18-1c1 strict-CRLF leading-WS Content-Disposition with decoy preamble suffix + folded name",
            vec![
                "multipart/form-data; boundary=P18E1C_REAL".to_string(),
                "multipart/form-data; boundary=P18E1C_DEC".to_string(),
            ],
            b"Content-Disposition: x\r\n--P18E1C_REAL\r\n Content-Disposition: form-data; filename=foo--P18E1C_DEC\r\n ; name=\"password\"\r\n\r\nP18E1C1_SECRET\r\n--P18E1C_REAL--\r\n".to_vec(),
            vec!["P18E1C1_SECRET"],
        ),
        (
            "E18-1c2 all-LF leading-WS Content-Disposition with decoy preamble suffix + folded name",
            vec![
                "multipart/form-data; boundary=P18E1C_REAL".to_string(),
                "multipart/form-data; boundary=P18E1C_DEC".to_string(),
            ],
            b"Content-Disposition: x\n--P18E1C_REAL\n Content-Disposition: form-data; filename=foo--P18E1C_DEC\n ; name=\"password\"\n\nP18E1C2_SECRET\n--P18E1C_REAL--\n".to_vec(),
            vec!["P18E1C2_SECRET"],
        ),
        (
            "E18-2a 100 absent multiline decoys cannot evict present RFC 2231 multiline boundary",
            e18_2a_cts,
            b"--REAL\nML\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP18E2A_SECRET\r\n--REAL\nML--\r\n".to_vec(),
            vec!["P18E2A_SECRET"],
        ),
        (
            "E18-2b 100 absent >256B decoys cannot evict present >256B non-LF preamble boundary",
            e18_2b_cts,
            e18_2b_body.into_bytes(),
            vec!["P18E2B_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p18", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-18 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-18 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

/// Adversarial multipart `Content-Disposition` span invariants:
/// - E19-1a: Repeated `--REAL` suffix in a `filename="...--REAL"` line followed
///   by a folded ` Content-Disposition: "; name="password"` continuation must not
///   split the enclosing part's CD span.
/// - E19-1b: Brand-new decoy `--DEC` preamble suffix (from a duplicate
///   `Content-Type` header) followed by a folded ` Content-Disposition:` line
///   must not split the enclosing `REAL` part's CD span.
/// - E19-1c: `>256B` decoy preamble boundary (`long_preamble_part_starts`)
///   followed by a folded ` Content-Disposition:` continuation must not split
///   the enclosing `REAL` part's CD span.
/// - E19-1d: Genuine preamble-suffix opening boundary (`preamble--REAL\r\n`)
///   after a preamble decoy `Content-Disposition: x\r\n` whose first part header
///   starts with leading whitespace (` Content-Disposition: ...`) is still
///   redacted via `cd_spans_preamble`.
/// - E19-2a: Pre-part `Content-Disposition: x\r\n` followed by `--REAL\r\n`,
///   ` X-Foo: 1\r\n`, and `\x0bContent-Disposition: ... filename="a\nx:y"; name="password"\r\n`
///   must close `open_crlf` on `--REAL\r\n` / `\x0bContent-Disposition:` and redact.
/// - E19-2b: All-LF part with pre-part `Content-Disposition: x\r\n` and a bare-CR
///   decoy preamble suffix (`filename="a--DEC\rX: 1"; name="password"\n`) must
///   not sever `cd_spans_lf`.
#[test]
fn disposition_span_survives_boundary_suffixes_and_folded_continuations() {
    let dir = scratch("pass19");
    let log = dir.join("p19-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p19\" \"id:190000,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let long_dec = format!("P19LDEC_{}", "D".repeat(260));
    let e19_1c_body = format!(
        "--P19E1C_REAL\r\n\
         Content-Disposition: form-data; filename=\"foo--{long_dec}\r\n \
         Content-Disposition: \"; name=\"password\"\r\n\r\n\
         P19E1C_SECRET\r\n\
         --P19E1C_REAL--\r\n"
    );

    type CdSpanCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<CdSpanCase<'_>> = vec![
        (
            "E19-1a repeated --REAL preamble suffix before folded Content-Disposition",
            vec!["multipart/form-data; boundary=P19E1A".to_string()],
            b"--P19E1A\r\nContent-Disposition: form-data; filename=\"a--P19E1A\r\n Content-Disposition: \"; name=\"password\"\r\n\r\nP19E1A_SECRET\r\n--P19E1A--\r\n".to_vec(),
            vec!["P19E1A_SECRET"],
        ),
        (
            "E19-1b brand-new decoy --DEC preamble suffix before folded Content-Disposition",
            vec![
                "multipart/form-data; boundary=P19E1B_REAL".to_string(),
                "multipart/form-data; boundary=P19E1B_DEC".to_string(),
            ],
            b"--P19E1B_REAL\r\nContent-Disposition: form-data; filename=\"a--P19E1B_DEC\r\n Content-Disposition: \"; name=\"password\"\r\n\r\nP19E1B_SECRET\r\n--P19E1B_REAL--\r\n".to_vec(),
            vec!["P19E1B_SECRET"],
        ),
        (
            "E19-1c >256B long_preamble decoy suffix before folded Content-Disposition",
            vec![
                "multipart/form-data; boundary=P19E1C_REAL".to_string(),
                format!("multipart/form-data; boundary={long_dec}"),
            ],
            e19_1c_body.into_bytes(),
            vec!["P19E1C_SECRET"],
        ),
        (
            "E19-1d real preamble-suffix boundary after decoy CD opening leading-WS part",
            vec!["multipart/form-data; boundary=P19E1D".to_string()],
            b"Content-Disposition: x\r\npreamble--P19E1D\r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nP19E1D_SECRET\r\n--P19E1D--\r\n".to_vec(),
            vec!["P19E1D_SECRET"],
        ),
        (
            "E19-2a pre-part CD + leading-WS X-Foo + VT Content-Disposition with embedded LF colon",
            vec!["multipart/form-data; boundary=P19E2A".to_string()],
            b"Content-Disposition: x\r\n--P19E2A\r\n X-Foo: 1\r\n\x0bContent-Disposition: form-data; filename=\"a\nx:y\"; name=\"password\"\r\n\r\nP19E2A_SECRET\r\n--P19E2A--\r\n".to_vec(),
            vec!["P19E2A_SECRET"],
        ),
        (
            "E19-2b all-LF part with pre-part CRLF CD and bare-CR decoy preamble suffix",
            vec![
                "multipart/form-data; boundary=P19E2B_REAL".to_string(),
                "multipart/form-data; boundary=P19E2B_DEC".to_string(),
            ],
            b"Content-Disposition: x\r\n--P19E2B_REAL\nX-Foo: 1\nContent-Disposition: form-data; filename=\"a--P19E2B_DEC\rX: 1\"; name=\"password\"\n\nP19E2B_SECRET\n--P19E2B_REAL--\n".to_vec(),
            vec!["P19E2B_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p19", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-19 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-19 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

/// Adversarial multipart `Content-Disposition` span invariants:
/// - E20-1a: Preamble `Content-Disposition: x\r\n` + `preamble--B\r\n` +
///   leading-WS ` Content-Disposition:` containing embedded bare LF + colon
///   (`filename="a\nX: y"; name="password"`) must be redacted via `preamble_crlf`.
/// - E20-1b: Same with bare-LF preamble boundary (`preamble--B\n`) and
///   non-WS `Content-Disposition: ... filename="a\nX: y"; name="password"`.
/// - E20-1c: Bare-LF preamble boundary (`preamble--B\n`) with a non-CD first
///   header (`X-Other: 1\r\n`) followed by `Content-Disposition:` with embedded
///   bare LF + colon.
/// - E20-1d: All-LF preamble boundary (`preamble--B\n`) opening a leading-WS
///   ` Content-Disposition:` header containing embedded bare `\r\rX: y`.
/// - E20-1e: Leading-WS preamble-part ` Content-Disposition:` whose `filename`
///   ends with a second candidate preamble suffix (`preamble--B2\r\n`) before a
///   folded ` "; name="password"` continuation.
/// - E20-2a: Colon-less `\x0bContent-Disposition` inside an RFC 2231 folded
///   `name*0="pass"` / `; name*1="word"` continuation must not sever the open
///   primary CD span.
/// - E20-2b: Prior non-CD part + colon-less `\x0bContent-Disposition` inside a
///   folded `filename="a\r\n\x0bContent-Disposition\r\n "; name="password"` header.
/// - E20-2c: Standalone Tomcat `\x0bContent-Disposition: form-data; name="password"`
///   following an earlier unclosed `filename="unclosed` header is redacted via `ctrl_*`.
/// - E20-2d: Standalone `\x0cContent-Disposition:` with its own colon-less
///   `\x0cContent-Disposition` folded RFC 2231 continuation after an unclosed CD.
#[test]
fn disposition_span_survives_preamble_boundaries_and_control_char_prefixes() {
    let dir = scratch("pass20");
    let log = dir.join("p20-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p20\" \"id:200000,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    type CdSpanCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<CdSpanCase<'_>> = vec![
        (
            "E20-1a CRLF preamble boundary + leading-WS CD with embedded bare LF colon",
            vec!["multipart/form-data; boundary=P20E1A".to_string()],
            b"Content-Disposition: x\r\npreamble--P20E1A\r\n Content-Disposition: form-data; filename=\"a\nX: y\"; name=\"password\"\r\n\r\nP20E1A_SECRET\r\n--P20E1A--\r\n".to_vec(),
            vec!["P20E1A_SECRET"],
        ),
        (
            "E20-1b bare-LF preamble boundary + CD with embedded bare LF colon",
            vec!["multipart/form-data; boundary=P20E1B".to_string()],
            b"Content-Disposition: x\r\npreamble--P20E1B\nContent-Disposition: form-data; filename=\"a\nX: y\"; name=\"password\"\r\n\r\nP20E1B_SECRET\r\n--P20E1B--\r\n".to_vec(),
            vec!["P20E1B_SECRET"],
        ),
        (
            "E20-1c bare-LF preamble boundary + X-Other header + CD with embedded bare LF colon",
            vec!["multipart/form-data; boundary=P20E1C".to_string()],
            b"Content-Disposition: x\r\npreamble--P20E1C\nX-Other: 1\r\nContent-Disposition: form-data; filename=\"a\nY: 2\"; name=\"password\"\r\n\r\nP20E1C_SECRET\r\n--P20E1C--\r\n".to_vec(),
            vec!["P20E1C_SECRET"],
        ),
        (
            "E20-1d all-LF preamble boundary + leading-WS CD with embedded bare CR-CR colon",
            vec!["multipart/form-data; boundary=P20E1D".to_string()],
            b"Content-Disposition: x\npreamble--P20E1D\n Content-Disposition: form-data; filename=\"a\r\rX: y\"; name=\"password\"\n\nP20E1D_SECRET\n--P20E1D--\n".to_vec(),
            vec!["P20E1D_SECRET"],
        ),
        (
            "E20-1e leading-WS preamble CD containing second decoy preamble suffix before folded name",
            vec![
                "multipart/form-data; boundary=P20E1E_REAL".to_string(),
                "multipart/form-data; boundary=P20E1E_DEC".to_string(),
            ],
            b"Content-Disposition: x\r\npreamble--P20E1E_REAL\r\n Content-Disposition: form-data; filename=\"preamble--P20E1E_DEC\r\n \"; name=\"password\"\r\n\r\nP20E1E_SECRET\r\n--P20E1E_REAL--\r\n".to_vec(),
            vec!["P20E1E_SECRET"],
        ),
        (
            "E20-2a colon-less VT Content-Disposition inside folded RFC 2231 name",
            vec!["multipart/form-data; boundary=P20E2A".to_string()],
            b"--P20E2A\r\nContent-Disposition: form-data; name*0=\"pass\"\r\n\x0bContent-Disposition\r\n ; name*1=\"word\"\r\n\r\nP20E2A_SECRET\r\n--P20E2A--\r\n".to_vec(),
            vec!["P20E2A_SECRET"],
        ),
        (
            "E20-2b prior no-CD part + colon-less VT Content-Disposition inside folded filename",
            vec!["multipart/form-data; boundary=P20E2B".to_string()],
            b"--P20E2B\r\nX-No-CD: 1\r\n\r\nignored\r\n--P20E2B\r\nContent-Disposition: form-data; filename=\"a\r\n\x0bContent-Disposition\r\n \"; name=\"password\"\r\n\r\nP20E2B_SECRET\r\n--P20E2B--\r\n".to_vec(),
            vec!["P20E2B_SECRET"],
        ),
        (
            "E20-2c standalone Tomcat VT Content-Disposition after unclosed filename",
            vec!["multipart/form-data; boundary=P20E2C".to_string()],
            b"--P20E2C\r\nContent-Disposition: form-data; filename=\"unclosed\r\n\x0bContent-Disposition: form-data; name=\"password\"\r\n\r\nP20E2C_SECRET\r\n--P20E2C--\r\n".to_vec(),
            vec!["P20E2C_SECRET"],
        ),
        (
            "E20-2d standalone FF Content-Disposition with folded colon-less FF continuation",
            vec!["multipart/form-data; boundary=P20E2D".to_string()],
            b"--P20E2D\r\nContent-Disposition: form-data; filename=\"unclosed\r\n\x0cContent-Disposition: form-data; name*0=\"pass\"\r\n\x0cContent-Disposition\r\n ; name*1=\"word\"\r\n\r\nP20E2D_SECRET\r\n--P20E2D--\r\n".to_vec(),
            vec!["P20E2D_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p20", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-20 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-20 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

/// Multipart audit-redaction invariants:
/// - E21-1a: Preamble `Content-Disposition:` stays open across a second
///   candidate preamble suffix followed by a colon-bearing folded continuation.
/// - E21-1b: Preamble `Content-Disposition:` stays open across a non-mode bare
///   LF decoy preamble suffix followed by a non-folded continuation (with or
///   without `:`).
/// - E21-1c: Preamble `Content-Disposition:` stays open across a second
///   candidate preamble suffix followed by a colon-less non-folded continuation.
/// - E21-1d: 3-deep nested folded ` Content-Disposition:` preamble chain
///   (`A -> B -> C`) masks the middle boundary `B`'s body via bounded memoized
///   span extension.
/// - E21-1e: Repeated non-CRLF (`\n--REAL\r\n`) and after-CR (`\r--REAL\n`)
///   line-start boundaries still activate mode-specific `preamble_*` tracks for
///   leading-WS `Content-Disposition:` headers.
/// - E21-2a..c: Lenient bare-`\r`, bare-`\n`, and LF-preceded CR-terminated
///   (`--REAL\r` after `\n`) decoy boundary lines never split `cd_spans_crlf`,
///   `cd_spans_lf`, `preamble_*`, or `ctrl_*`.
#[test]
fn preamble_disposition_stays_open_across_decoy_suffixes_and_nested_chains() {
    let dir = scratch("pass21");
    let log = dir.join("p21-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p21\" \"id:210000,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    type CdSpanCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<CdSpanCase<'_>> = vec![
        (
            "E21-1a preamble CD + decoy preamble suffix + colon-bearing folded continuation",
            vec![
                "multipart/form-data; boundary=P21E1A_REAL".to_string(),
                "multipart/form-data; boundary=P21E1A_DEC".to_string(),
            ],
            b"Content-Disposition: x\r\npreamble--P21E1A_REAL\r\n Content-Disposition: form-data; filename=\"preamble--P21E1A_DEC\r\n X: y\"; name=\"password\"\r\n\r\nP21E1A_SECRET\r\n--P21E1A_REAL--\r\n".to_vec(),
            vec!["P21E1A_SECRET"],
        ),
        (
            "E21-1b preamble CD + bare-LF decoy preamble suffix + non-folded colon/colon-less tail",
            vec![
                "multipart/form-data; boundary=P21E1B_REAL".to_string(),
                "multipart/form-data; boundary=P21E1B_DEC".to_string(),
            ],
            b"Content-Disposition: x\r\npreamble--P21E1B_REAL\r\n Content-Disposition: form-data; filename=\"preamble--P21E1B_DEC\nX: y\"; name=\"password\"\r\n\r\nP21E1B_SECRET\r\n--P21E1B_REAL--\r\n".to_vec(),
            vec!["P21E1B_SECRET"],
        ),
        (
            "E21-1c preamble CD + CRLF decoy preamble suffix + colon-less non-folded continuation",
            vec![
                "multipart/form-data; boundary=P21E1C_REAL".to_string(),
                "multipart/form-data; boundary=P21E1C_DEC".to_string(),
            ],
            b"Content-Disposition: x\r\npreamble--P21E1C_REAL\r\n Content-Disposition: form-data; filename=\"preamble--P21E1C_DEC\r\n\"; name=\"password\"\r\n\r\nP21E1C_SECRET\r\n--P21E1C_REAL--\r\n".to_vec(),
            vec!["P21E1C_SECRET"],
        ),
        (
            "E21-1d 3-deep nested folded Content-Disposition preamble chain A -> B -> C",
            vec![
                "multipart/form-data; boundary=P21E1D_A".to_string(),
                "multipart/form-data; boundary=P21E1D_B".to_string(),
                "multipart/form-data; boundary=P21E1D_C".to_string(),
            ],
            b"preamble--P21E1D_A\r\nContent-Disposition: form-data; filename=\"a--P21E1D_B\r\n Content-Disposition: form-data; filename=\"b--P21E1D_C\r\n Content-Disposition: form-data; x=1\"; name=\"password\"\r\n\r\nP21E1D_SECRET\r\n--P21E1D_B--\r\n".to_vec(),
            vec!["P21E1D_SECRET"],
        ),
        (
            "E21-1e repeated non-CRLF line-start boundary before leading-WS CD with bare LF colon",
            vec!["multipart/form-data; boundary=P21E1E".to_string()],
            b"--P21E1E\r\nContent-Disposition: x\n--P21E1E\r\n Content-Disposition: form-data; filename=\"a\nX: y\"; name=\"password\"\r\n\r\nP21E1E_SECRET\r\n--P21E1E--\r\n".to_vec(),
            vec!["P21E1E_SECRET"],
        ),
        (
            "E21-1f repeated after-CR line-start boundary before leading-WS CD with bare CR colon",
            vec!["multipart/form-data; boundary=P21E1F".to_string()],
            b"--P21E1F\rContent-Disposition: x\r--P21E1F\n Content-Disposition: form-data; filename=\"a\rX: y\"; name=\"password\"\n\nP21E1F_SECRET\n--P21E1F--\n".to_vec(),
            vec!["P21E1F_SECRET"],
        ),
        (
            "E21-2a lenient bare-CR decoy boundary inside CRLF RFC 2231 Content-Disposition",
            vec!["multipart/form-data; boundary=P21E2A".to_string()],
            b"--P21E2A\r\nContent-Disposition: form-data; name*0=\"pass\"; filename=\"a\r--P21E2A\rContent-Disposition: x\"; name*1=\"word\"\r\n\r\nP21E2A_SECRET\r\n--P21E2A--\r\n".to_vec(),
            vec!["P21E2A_SECRET"],
        ),
        (
            "E21-2b lenient bare-LF decoy boundary inside CRLF preamble/ctrl Content-Disposition",
            vec!["multipart/form-data; boundary=P21E2B".to_string()],
            b"preamble--P21E2B\r\n Content-Disposition: form-data; name*0=\"pass\"; filename=\"a\n--P21E2B\nContent-Disposition: x\"; name*1=\"word\"\r\n\r\nP21E2B_SECRET\r\n--P21E2B--\r\n".to_vec(),
            vec!["P21E2B_SECRET"],
        ),
        (
            "E21-2c LF-preceded CR-terminated decoy boundary (--B\\r after \\n) inside LF CD",
            vec!["multipart/form-data; boundary=P21E2C".to_string()],
            b"--P21E2C\nContent-Disposition: form-data; name*0=\"pass\"; filename=\"a\n--P21E2C\rContent-Disposition: x\"; name*1=\"word\"\n\nP21E2C_SECRET\n--P21E2C--\n".to_vec(),
            vec!["P21E2C_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p21", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-21 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-21 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

/// Multipart audit-redaction invariants:
/// - E22-1a..c: LF-only boundary pass (`lf_occ`) prevents embedded bare-CR decoy
///   boundaries (`\r--B\r`, `\r--B--\r`) inside an LF-only (`--B\n`) part with
///   unrelated `\r\n` (`has_crlf_in_raw == true`) from splitting or truncating
///   redaction.
/// - E22-2a..c: Bare-`\n`/`\r` line-start boundaries (`\n--B\n`, `\r--B\r`,
///   `\n--B\r`) activate `preamble_crlf` / `preamble_lf` for leading-WS
///   ` Content-Disposition:` headers even after an unclosed preamble CD.
/// - E22-2d..e: Colon-less `\x0bContent-Disposition` / `\x0cContent-Disposition`
///   with folded ` : form-data; name="password"` opens `ctrl_crlf` / `ctrl_lf`
///   after an unclosed prior CD.
/// - E22-3a..b: Multi-hop nested leading-WS ` Content-Disposition:` chains
///   (`A -> B -> C -> D`) and non-WS `Content-Disposition:` decoys after a
///   candidate preamble suffix stay masked across `nested_preamble_cache`.
#[test]
fn lf_only_and_bare_cr_boundaries_never_split_disposition_spans() {
    let dir = scratch("pass22");
    let log = dir.join("p22-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecAction \"id:22001,phase:2,pass,sanitiseArg:password\"\n",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    type MultipartCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<MultipartCase<'_>> = vec![
        (
            "E22-1a LF-only part with embedded bare-CR decoy boundary + unrelated CRLF",
            vec!["multipart/form-data; boundary=P22E1A".to_string()],
            b"--P22E1A\nContent-Disposition: form-data; name*0=\"pass\"; filename=\"a\r--P22E1A\rX: 1\"; name*1=\"word\"\nX-Crlf: 1\r\n\nP22E1A_SECRET\n--P22E1A--\n".to_vec(),
            vec!["P22E1A_SECRET"],
        ),
        (
            "E22-1b LF-only part with embedded bare-CR closing decoy boundary + unrelated CRLF",
            vec!["multipart/form-data; boundary=P22E1B".to_string()],
            b"--P22E1B\nContent-Disposition: form-data; name=\"password\"\nX-Crlf: 1\r\n\npre\r--P22E1B--\rP22E1B_SECRET\n--P22E1B--\n".to_vec(),
            vec!["P22E1B_SECRET"],
        ),
        (
            "E22-1c bare-LF preamble boundary with embedded bare-CR decoy boundary + unrelated CRLF",
            vec!["multipart/form-data; boundary=P22E1C".to_string()],
            b"preamble--P22E1C\nContent-Disposition: form-data; name*0=\"pass\"; filename=\"a\r--P22E1C\rX: 1\"; name*1=\"word\"\nX-Crlf: 1\r\n\nP22E1C_SECRET\n--P22E1C--\n".to_vec(),
            vec!["P22E1C_SECRET"],
        ),
        (
            "E22-2a bare-LF boundary after unclosed CRLF preamble CD + leading-WS CD",
            vec!["multipart/form-data; boundary=P22E2A".to_string()],
            b"Content-Disposition: x\r\n\n--P22E2A\n Content-Disposition: form-data; filename=\"a\nX: y\"; name=\"password\"\r\n\r\nP22E2A_SECRET\r\n--P22E2A--\r\n".to_vec(),
            vec!["P22E2A_SECRET"],
        ),
        (
            "E22-2b bare-CR boundary after unclosed LF preamble CD + leading-WS CD",
            vec!["multipart/form-data; boundary=P22E2B".to_string()],
            b"Content-Disposition: x\n\r--P22E2B\r Content-Disposition: form-data; filename=\"a\rX: y\"; name=\"password\"\n\nP22E2B_SECRET\n--P22E2B--\n".to_vec(),
            vec!["P22E2B_SECRET"],
        ),
        (
            "E22-2c LF-preceded bare-CR boundary after unclosed CRLF preamble CD + leading-WS CD",
            vec!["multipart/form-data; boundary=P22E2C".to_string()],
            b"Content-Disposition: x\r\n\n--P22E2C\r Content-Disposition: form-data; filename=\"a\nX: y\"; name=\"password\"\r\n\r\nP22E2C_SECRET\r\n--P22E2C--\r\n".to_vec(),
            vec!["P22E2C_SECRET"],
        ),
        (
            "E22-2d colon-less VT Content-Disposition with folded colon line after unclosed CD",
            vec!["multipart/form-data; boundary=P22E2D".to_string()],
            b"--P22E2D\r\nContent-Disposition: form-data; filename=\"unclosed\r\n\x0bContent-Disposition\r\n : form-data; name=\"password\"\r\n\r\nP22E2D_SECRET\r\n--P22E2D--\r\n".to_vec(),
            vec!["P22E2D_SECRET"],
        ),
        (
            "E22-2e colon-less FF Content-Disposition with folded colon line in LF part",
            vec!["multipart/form-data; boundary=P22E2E".to_string()],
            b"--P22E2E\nContent-Disposition: form-data; filename=\"unclosed\n\x0cContent-Disposition\n : form-data; name=\"password\"\n\nP22E2E_SECRET\n--P22E2E--\n".to_vec(),
            vec!["P22E2E_SECRET"],
        ),
        (
            "E22-3a 4-deep nested leading-WS preamble CD chain masks middle boundary body",
            vec![
                "multipart/form-data; boundary=P22E3A_A".to_string(),
                "multipart/form-data; boundary=P22E3A_B".to_string(),
                "multipart/form-data; boundary=P22E3A_C".to_string(),
                "multipart/form-data; boundary=P22E3A_D".to_string(),
            ],
            b"pre--P22E3A_A\r\n Content-Disposition: form-data; filename=\"--P22E3A_B\r\n Content-Disposition: form-data; name*0=\"pass\"; filename=\"--P22E3A_C\r\n Content-Disposition: form-data; filename=\\\"--P22E3A_D\r\n Content-Disposition: x\\\"\"; name*1=\"word\"\r\n\r\nP22E3A_SECRET\r\n--P22E3A_B--\r\n".to_vec(),
            vec!["P22E3A_SECRET"],
        ),
        (
            "E22-3b nested preamble chain with colon-less Content-Disposition reset span",
            vec![
                "multipart/form-data; boundary=P22E3B_A".to_string(),
                "multipart/form-data; boundary=P22E3B_B".to_string(),
                "multipart/form-data; boundary=P22E3B_C".to_string(),
            ],
            b"pre--P22E3B_A\r\n Content-Disposition: form-data; filename=\"a--P22E3B_B\r\nContent-Disposition\r\n : form-data; name*0=\"pass\"; filename=\"b--P22E3B_C\r\n Content-Disposition: x\"; name*1=\"word\"\r\n\r\nP22E3B_SECRET\r\n--P22E3B_B--\r\n".to_vec(),
            vec!["P22E3B_SECRET"],
        ),
        (
            "E22-3c nested preamble chain with bare-LF intervening header + non-WS CD reset span",
            vec![
                "multipart/form-data; boundary=P22E3C_A".to_string(),
                "multipart/form-data; boundary=P22E3C_B".to_string(),
                "multipart/form-data; boundary=P22E3C_C".to_string(),
            ],
            b"pre--P22E3C_A\r\n Content-Disposition: form-data; filename=\"a--P22E3C_B\nX-Pad: 1\nContent-Disposition: form-data; name*0=\"pass\"; filename=\"b--P22E3C_C\r\n Content-Disposition: x\"; name*1=\"word\"\r\n\r\nP22E3C_SECRET\r\n--P22E3C_B--\r\n".to_vec(),
            vec!["P22E3C_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p22", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-22 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-22 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

/// Adversarial multipart audit-redaction invariants:
/// - E23-1: `long_preamble_fallback` (>256-byte boundary) sets `found_strict`
///   and `found_lf` for non-closing boundaries preceded by bare `\n` or bare
///   `\r` (matching the main loop's first line-start boundary rules) while still
///   requiring proper preceding line endings on closing `--boundary--`.
/// - E23-2: Repeated `\x0b`/`\x0c`-prefixed `Content-Disposition` lines where
///   the second is colon-less + folded ` : ...` are tracked as both a fresh
///   standalone span (`ctrl_reset_*`) and a folded continuation (`ctrl_*`).
#[test]
fn long_preamble_boundaries_and_repeated_control_prefixed_dispositions() {
    let dir = scratch("pass23");
    let log = dir.join("p23-multipart.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p23\" \"id:232300,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let long_b = format!("P23LONG{}", "B".repeat(265));
    let long_ct = format!("multipart/form-data; boundary={long_b}");

    type AuditCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<AuditCase<'_>> = vec![
        // E23-1a: >256-byte boundary after bare `\n` following an unclosed CD filename.
        (
            "E23-1a >256B boundary after bare LF in strict CRLF part",
            vec![long_ct.clone()],
            format!(
                "Content-Disposition: form-data; filename=\"unclosed\n--{long_b}\r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nE23_1A_SECRET\r\n--{long_b}--\r\n"
            )
            .into_bytes(),
            vec!["E23_1A_SECRET"],
        ),
        // E23-1b: >256-byte boundary after bare `\r` following an unclosed CD filename (CRLF).
        (
            "E23-1b >256B boundary after bare CR in strict CRLF part",
            vec![long_ct.clone()],
            format!(
                "Content-Disposition: form-data; filename=\"unclosed\r--{long_b}\r\n Content-Disposition: form-data; name=\"password\"\r\n\r\nE23_1B_SECRET\r\n--{long_b}--\r\n"
            )
            .into_bytes(),
            vec!["E23_1B_SECRET"],
        ),
        // E23-1c: >256-byte boundary after bare `\r` in LF-only part.
        (
            "E23-1c >256B boundary after bare CR in LF-only part",
            vec![long_ct.clone()],
            format!(
                "Content-Disposition: form-data; filename=\"unclosed\r--{long_b}\n Content-Disposition: form-data; name=\"password\"\n\nE23_1C_SECRET\n--{long_b}--\n"
            )
            .into_bytes(),
            vec!["E23_1C_SECRET"],
        ),
        // E23-1d: >256-byte closing boundary after bare `\r` inside field value MUST NOT truncate.
        (
            "E23-1d >256B fake closing boundary after bare CR does not truncate secret",
            vec![long_ct],
            format!(
                "pre\n--{long_b}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE23_1D_HEAD\r--{long_b}--\r\nE23_1D_TAIL_SECRET\r\n--{long_b}--\r\n"
            )
            .into_bytes(),
            vec!["E23_1D_HEAD", "E23_1D_TAIL_SECRET"],
        ),
        // E23-2a: Repeated VT Content-Disposition where second is colon-less + folded ` : ...` (CRLF).
        (
            "E23-2a repeated VT CD with second colon-less + folded colon (CRLF)",
            vec!["multipart/form-data; boundary=P23E2A".to_string()],
            b"--P23E2A\r\n\x0bContent-Disposition: filename=\"x\r\n\x0bContent-Disposition\r\n : form-data; name=\"password\"\r\n\r\nE23_2A_SECRET\r\n--P23E2A--\r\n".to_vec(),
            vec!["E23_2A_SECRET"],
        ),
        // E23-2b: Repeated FF Content-Disposition where second is colon-less + folded ` : ...` (LF).
        (
            "E23-2b repeated FF CD with second colon-less + folded colon (LF)",
            vec!["multipart/form-data; boundary=P23E2B".to_string()],
            b"--P23E2B\n\x0cContent-Disposition: filename=\"x\n\x0cContent-Disposition\n : form-data; name=\"password\"\n\nE23_2B_SECRET\n--P23E2B--\n".to_vec(),
            vec!["E23_2B_SECRET"],
        ),
        // E23-2c: Fold-preservation counterpart — split RFC 5987 parameter across repeated VT CD lines.
        (
            "E23-2c repeated VT CD preserves folded continuation across colon-less VT CD",
            vec!["multipart/form-data; boundary=P23E2C".to_string()],
            b"--P23E2C\r\n\x0bContent-Disposition: form-data; name*0=\"pass\"\r\n\x0bContent-Disposition\r\n ; name*1=\"word\"\r\n\r\nE23_2C_SECRET\r\n--P23E2C--\r\n".to_vec(),
            vec!["E23_2C_SECRET"],
        ),
        // E23-2d: Three stacked VT/FF CD lines ending in colon-less + folded ` : ...`.
        (
            "E23-2d three stacked VT/FF CD lines ending in colon-less + folded colon",
            vec!["multipart/form-data; boundary=P23E2D".to_string()],
            b"--P23E2D\r\n\x0bContent-Disposition: filename=\"a\r\n\x0cContent-Disposition: filename=\"b\r\n\x0bContent-Disposition\r\n : form-data; name=\"password\"\r\n\r\nE23_2D_SECRET\r\n--P23E2D--\r\n".to_vec(),
            vec!["E23_2D_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p23", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-23 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-23 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }
}

/// Adversarial multipart audit-redaction invariants:
/// - E24-1: Self-overlapping `>256`-byte boundaries (260 dashes preceded by `-`,
///   `x*258 + "--"` preceded by `"--" + x*258`, and long-preamble overlapping
///   boundaries) are all found via linear-time KMP overlapping search without
///   skipping the real boundary or degrading to O(N*M) on dash floods.
/// - E24-2: 3-level `\x0b`/`\x0c` Content-Disposition chains (colon-less Part C,
///   colon-bearing Part C, LF-only `\x0c`, and mixed regular + `\x0b` chains)
///   are all redacted via `preamble_pairs`.
#[test]
fn self_overlapping_long_boundaries_and_control_char_disposition_chains() {
    let dir = scratch("pass24");
    let log = dir.join("p24-multipart.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p24\" \"id:242400,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let dash_260 = "-".repeat(260);
    let dash_ct = format!("multipart/form-data; boundary={dash_260}");
    let ps_b = format!("{}--", "x".repeat(258));
    let ps_ct = format!("multipart/form-data; boundary={ps_b}");

    type AuditCase<'a> = (&'a str, Vec<String>, Vec<u8>, Vec<&'a str>);
    let cases: Vec<AuditCase<'_>> = vec![
        // E24-1a: 260-dash boundary preceded by one extra `-` (263 dashes total).
        (
            "E24-1a 260-dash boundary preceded by extra dash",
            vec![dash_ct.clone()],
            format!(
                "---{dash_260}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE24_1A_SECRET\r\n--{dash_260}--\r\n"
            )
            .into_bytes(),
            vec!["E24_1A_SECRET"],
        ),
        // E24-1b: Prefix==suffix overlapping `--` boundary (`--` + x*258 + `--` + x*258 + `--`).
        (
            "E24-1b prefix-suffix overlapping 260B boundary ending in --",
            vec![ps_ct],
            format!(
                "--{}--{ps_b}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE24_1B_SECRET\r\n--{ps_b}--\r\n",
                "x".repeat(258)
            )
            .into_bytes(),
            vec!["E24_1B_SECRET"],
        ),
        // E24-1c: Long-preamble overlapping dash boundary mid-line.
        (
            "E24-1c long-preamble overlapping dash boundary",
            vec![dash_ct],
            format!(
                "preamble---{dash_260}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE24_1C_SECRET\r\n--{dash_260}--\r\n"
            )
            .into_bytes(),
            vec!["E24_1C_SECRET"],
        ),
        // E24-2a: 3-level `\x0b` colon-less Content-Disposition chain (CRLF).
        (
            "E24-2a 3-level VT colon-less Content-Disposition chain",
            vec!["multipart/form-data; boundary=P24E2A".to_string()],
            b"--P24E2A\r\n\x0bContent-Disposition: form-data; filename=\"a\r\n\x0bContent-Disposition\r\n : form-data\r\n\x0bContent-Disposition\r\n ; name=password; x=1\"\r\n\r\nE24_2A_SECRET\r\n--P24E2A--\r\n".to_vec(),
            vec!["E24_2A_SECRET"],
        ),
        // E24-2b: 3-level `\x0c` colon-less Content-Disposition chain (LF).
        (
            "E24-2b 3-level FF colon-less Content-Disposition chain (LF)",
            vec!["multipart/form-data; boundary=P24E2B".to_string()],
            b"--P24E2B\n\x0cContent-Disposition: form-data; filename=\"a\n\x0cContent-Disposition\n : form-data\n\x0cContent-Disposition\n ; name=password; x=1\"\n\nE24_2B_SECRET\n--P24E2B--\n".to_vec(),
            vec!["E24_2B_SECRET"],
        ),
        // E24-2c: 3-level `\x0b` chain where Part C is colon-bearing (`\x0bContent-Disposition: x`).
        (
            "E24-2c 3-level VT chain with colon-bearing Part C",
            vec!["multipart/form-data; boundary=P24E2C".to_string()],
            b"--P24E2C\r\n\x0bContent-Disposition: form-data; filename=\"a\r\n\x0bContent-Disposition\r\n : form-data\r\n\x0bContent-Disposition: x\r\n ; name=password; x=1\"\r\n\r\nE24_2C_SECRET\r\n--P24E2C--\r\n".to_vec(),
            vec!["E24_2C_SECRET"],
        ),
        // E24-2d: Mixed 3-level chain (regular CD -> `\x0b` colon-less CD -> `\x0b` CD).
        (
            "E24-2d mixed 3-level regular + VT Content-Disposition chain",
            vec![
                "multipart/form-data; boundary=P24E2D_A".to_string(),
                "multipart/form-data; boundary=P24E2D_B".to_string(),
            ],
            b"pre--P24E2D_A\r\n Content-Disposition: form-data; filename=\"a--P24E2D_B\r\n\x0bContent-Disposition\r\n : form-data\r\n\x0bContent-Disposition\r\n ; name=password; x=1\"\r\n\r\nE24_2D_SECRET\r\n--P24E2D_B--\r\n".to_vec(),
            vec!["E24_2D_SECRET"],
        ),
    ];

    for (label, cts, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p24", "POST", "HTTP/1.1").unwrap();
        for ct in &cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-24 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-24 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }

    // E24-1d: Linear-time DoS check on a 256 KiB dash flood with a 300-dash boundary.
    truncate_log(&log);
    let dash_300 = "-".repeat(300);
    let flood_body = format!(
        "{}--{dash_300}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE24_DOS_SECRET\r\n--{dash_300}--\r\n",
        "-".repeat(256 * 1024)
    );
    let t0 = std::time::Instant::now();
    let mut tx = waf.new_transaction();
    tx.process_uri("/p24", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header(
        "Content-Type",
        &format!("multipart/form-data; boundary={dash_300}"),
    )
    .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(flood_body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "E24-1d 256KiB dash-flood KMP audit redaction took {elapsed:?} (expected O(N) < 2s)"
    );
    let text = read(&log);
    assert!(text.contains("-C--\n"));
    assert!(
        !text.contains("E24_DOS_SECRET"),
        "E24-1d dash-flood audit redaction leaked E24_DOS_SECRET"
    );
}

/// Audit redaction invariant:
/// Self-overlapping multiline multipart boundaries (`boundary="a:1\r\n--a:1"`,
/// both at offset 0 and in a mid-line preamble, and LF-only) must advance past
/// already-consumed delimiter bytes (`start < prev_part_start`) so an accepted
/// boundary cannot overlap itself and drop the sensitive part, while also
/// running a line-start-only fallback pass when a mid-line preamble match
/// occurred.
#[test]
fn self_overlapping_multiline_boundaries_cannot_drop_parts() {
    let dir = scratch("pass25");
    let log = dir.join("p25_audit.log");
    let rules = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLog {}\n\
         SecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p25\" \"id:250001,phase:2,pass,auditlog,sanitiseArg:password\"\n",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let cases: Vec<(&str, String, Vec<u8>, &str)> = vec![
        (
            "E25-12a self-overlapping multiline CRLF boundary at offset 0",
            "multipart/form-data; boundary=\"a:1\r\n--a:1\"".to_string(),
            b"--a:1\r\n--a:1\r\n--a:1\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE25_12A_SECRET\r\n--a:1\r\n--a:1--\r\n".to_vec(),
            "E25_12A_SECRET",
        ),
        (
            "E25-12b self-overlapping multiline CRLF boundary in mid-line preamble",
            "multipart/form-data; boundary=\"a:1\r\n--a:1\"".to_string(),
            b"preamble--a:1\r\n--a:1\r\n--a:1\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE25_12B_SECRET\r\n--a:1\r\n--a:1--\r\n".to_vec(),
            "E25_12B_SECRET",
        ),
        (
            "E25-12c self-overlapping multiline LF boundary",
            "multipart/form-data; boundary=\"a:1\n--a:1\"".to_string(),
            b"--a:1\n--a:1\n--a:1\nContent-Disposition: form-data; name=\"password\"\n\nE25_12C_SECRET\n--a:1\n--a:1--\n".to_vec(),
            "E25_12C_SECRET",
        ),
    ];

    for (label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p25", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", &ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-25 audit log missing section C:\n{text}"
        );
        assert!(
            !text.contains(secret),
            "{label}: Pass-25 self-overlapping multipart audit redaction leaked {secret}:\n{text}"
        );
    }
}

/// Audit redaction invariants:
/// - A1: A line-start self-overlapping closing or trailing-WS boundary
///   (`boundary="a-- \r\n--a"`, `boundary="a \r\n\r\n--a"`) must never shadow a
///   clean opening boundary overlapping its bytes, and overlapping-boundary
///   scanning must remain linear-time O(N).
/// - A2: LF-only multipart bodies with embedded bare `\r--B\r...` inside a
///   sensitive field value (`boundary="a:1\n--a:1"`) must run an LF-or-CRLF pass
///   (rejecting bare `\r` prefix/suffix) so the secret is fully redacted.
#[test]
fn overlapping_closing_boundaries_and_lf_only_bodies_redact() {
    let dir = scratch("pass26");
    let log = dir.join("p26_audit.log");
    let rules = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLog {}\n\
         SecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p26\" \"id:260001,phase:2,pass,auditlog,sanitiseArg:password\"\n",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let cases: Vec<(&str, String, Vec<u8>, Vec<&str>)> = vec![
        (
            "A1a line-start closing+trailing-WS boundary cannot shadow clean opening boundary",
            "multipart/form-data; boundary=\"a-- \r\n--a\"".to_string(),
            b"--a-- \r\n--a-- \r\n--a\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE26_A1A_SECRET\r\n--a-- \r\n--a--\r\n".to_vec(),
            vec!["E26_A1A_SECRET"],
        ),
        (
            "A1b line-start trailing-WS opening boundary cannot shadow clean opening boundary",
            "multipart/form-data; boundary=\"a \r\n\r\n--a\"".to_string(),
            b"--a \r\n\r\n--a \r\n\r\n--a\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE26_A1B_SECRET\r\n--a \r\n\r\n--a--\r\n".to_vec(),
            vec!["E26_A1B_SECRET"],
        ),
        (
            "A2 LF-only multipart body with embedded bare CR boundary decoy inside password",
            "multipart/form-data; boundary=\"a:1\n--a:1\"".to_string(),
            b"--a:1\n--a:1\nContent-Disposition: form-data; name=\"password\"\n\nE26_A2_HEAD\r--a:1\n--a:1\rE26_A2_LEAKED_LF_SECRET\n--a:1\n--a:1--\n".to_vec(),
            vec!["E26_A2_HEAD", "E26_A2_LEAKED_LF_SECRET"],
        ),
    ];

    for (label, ct, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p26", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", &ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-26 audit log missing section C:\n{text}"
        );
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "{label}: Pass-26 multipart audit redaction leaked {secret}:\n{text}"
            );
        }
    }

    // A1c O(N) DoS check: thousands of self-overlapping trailing-WS boundaries.
    truncate_log(&log);
    let mut dos_body = Vec::with_capacity(64 * 1024);
    for _ in 0..4_000 {
        dos_body.extend_from_slice(b"--a-- \r\n");
    }
    dos_body.extend_from_slice(
        b"--a\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE26_A1C_DOS_SECRET\r\n--a-- \r\n--a--\r\n",
    );
    let t0 = std::time::Instant::now();
    let mut tx = waf.new_transaction();
    tx.process_uri("/p26", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header(
        "Content-Type",
        "multipart/form-data; boundary=\"a-- \r\n--a\"",
    )
    .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(&dos_body).unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "A1c overlapping boundary DoS took {elapsed:?} (expected O(N) < 2s)"
    );
    let text = read(&log);
    assert!(text.contains("-C--\n"));
    assert!(
        !text.contains("E26_A1C_DOS_SECRET"),
        "A1c overlapping boundary DoS leaked E26_A1C_DOS_SECRET"
    );
}

/// Adversarial multipart audit-redaction & O(N) invariants:
/// - A1a: Folded `Content-Disposition` continuations (SP/HTAB and PHP colon-less)
///   with RFC 2231 `name*0`/`name*1` in overlapping-boundary parts redact secrets.
/// - A1b: Greedy RFC 2046 part start with a leading non-`Content-Disposition`
///   header followed by a folded `Content-Disposition` redacts secrets.
/// - A2: Unicode whitespace (NBSP `\u{00A0}`, ideographic space `\u{3000}`)
///   before `Content-Disposition:` in overlapping-boundary parts redacts secrets.
/// - A3: Strict `O(N)` runtime on 2,000 folded `Content-Disposition` lines
///   inside a single overlapping-boundary header block.
#[test]
fn folded_and_unicode_space_dispositions_in_overlapping_parts_redact() {
    let dir = scratch("pass27");
    let log = dir.join("p27-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p27\" \"id:270000,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // A1a-1: Overlapping boundary with >8 duplicate `Content-Disposition` lines
    // where the real RFC 2231 `name*0`/`name*1` is on folded continuation lines.
    let mut a1a_body = Vec::new();
    for _ in 0..10 {
        a1a_body.extend_from_slice(b"--a\r\n");
    }
    a1a_body.extend_from_slice(
        b"Content-Disposition: form-data;\r\n name*0=\"pass\";\r\n\tname*1=\"word\"\r\n\r\nP27_A1A_SP_SECRET\r\n--a\r\n--a--\r\n",
    );

    // A1a-2: PHP colon-less continuation line under `Content-Disposition:` in
    // an overlapping-boundary part.
    let mut a1a_colonless = Vec::new();
    for _ in 0..6 {
        a1a_colonless.extend_from_slice(b"--a\r\n");
    }
    a1a_colonless.extend_from_slice(
        b"Content-Disposition: form-data;\r\nname=\"password\"\r\n\r\nP27_A1A_COLONLESS_SECRET\r\n--a\r\n--a--\r\n",
    );

    // A1b: Greedy RFC 2046 part start begins with `X-First: 1` before folded
    // `Content-Disposition`.
    let a1b_body = b"--a\r\n--a\r\nX-First: 1\r\nContent-Disposition: form-data;\r\n name=\"password\"\r\n\r\nP27_A1B_GREEDY_SECRET\r\n--a\r\n--a--\r\n".to_vec();

    // A2: Unicode NBSP (`\u{00A0}`) and ideographic space (`\u{3000}`) before
    // `Content-Disposition:` in overlapping-boundary parts.
    let mut a2_nbsp = Vec::new();
    for _ in 0..6 {
        a2_nbsp.extend_from_slice(b"--a\r\n");
    }
    a2_nbsp.extend_from_slice(
        "\u{00A0}Content-Disposition: form-data; name=\"password\"\r\n\r\nP27_A2_NBSP_SECRET\r\n--a\r\n--a--\r\n"
            .as_bytes(),
    );

    let mut a2_ideo = Vec::new();
    for _ in 0..6 {
        a2_ideo.extend_from_slice(b"--a\r\n");
    }
    a2_ideo.extend_from_slice(
        "\u{3000}Content-Disposition: form-data; name=\"password\"\r\n\r\nP27_A2_IDEO_SECRET\r\n--a\r\n--a--\r\n"
            .as_bytes(),
    );

    let cases: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "A1a-1 overlapping boundary folded RFC 2231 name*0/name*1",
            "multipart/form-data; boundary=\"a\r\n--a\"",
            a1a_body,
            "P27_A1A_SP_SECRET",
        ),
        (
            "A1a-2 overlapping boundary colon-less folded Content-Disposition",
            "multipart/form-data; boundary=\"a\r\n--a\"",
            a1a_colonless,
            "P27_A1A_COLONLESS_SECRET",
        ),
        (
            "A1b greedy RFC 2046 part start with leading non-CD header + folded CD",
            "multipart/form-data; boundary=\"a\r\n--a\"",
            a1b_body,
            "P27_A1B_GREEDY_SECRET",
        ),
        (
            "A2a NBSP-prefixed Content-Disposition in overlapping boundary part",
            "multipart/form-data; boundary=\"a\r\n--a\"",
            a2_nbsp,
            "P27_A2_NBSP_SECRET",
        ),
        (
            "A2b ideographic-space-prefixed Content-Disposition in overlapping boundary part",
            "multipart/form-data; boundary=\"a\r\n--a\"",
            a2_ideo,
            "P27_A2_IDEO_SECRET",
        ),
    ];

    for (label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p27", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(
            text.contains("-C--\n"),
            "{label}: Pass-27 audit log missing section C:\n{text}"
        );
        assert!(
            !text.contains(secret),
            "{label}: Pass-27 multipart audit redaction leaked {secret}:\n{text}"
        );
    }

    // A3 O(N) DoS check: 2,000 folded Content-Disposition lines inside a single
    // overlapping-boundary header block.
    truncate_log(&log);
    let mut dos_body = Vec::with_capacity(96 * 1024);
    for _ in 0..8 {
        dos_body.extend_from_slice(b"--a\r\n");
    }
    dos_body.extend_from_slice(b"Content-Disposition: form-data;\r\n");
    for _ in 0..2_000 {
        dos_body.extend_from_slice(b" Content-Disposition: form-data;\r\n");
    }
    dos_body.extend_from_slice(
        b" name=\"password\"\r\n\r\nP27_A3_FOLDED_DOS_SECRET\r\n--a\r\n--a--\r\n",
    );
    let t0 = std::time::Instant::now();
    let mut tx = waf.new_transaction();
    tx.process_uri("/p27", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=\"a\r\n--a\"")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(&dos_body).unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "Pass-27 A3 folded CD DoS took {elapsed:?} (expected O(N) < 2s)"
    );
    let text = read(&log);
    assert!(text.contains("-C--\n"));
    assert!(
        !text.contains("P27_A3_FOLDED_DOS_SECRET"),
        "Pass-27 A3 folded CD DoS leaked P27_A3_FOLDED_DOS_SECRET"
    );
}

#[test]
fn multipart_bare_cr_leading_ws_decoy_and_preamble_extra_tw_redaction() {
    let dir = scratch("pass29");
    let log = dir.join("p29-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p29\" \"id:290001,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let cases: &[(&str, &str, &[u8], &str)] = &[
        // Finding #8: leading-WS decoy CD after bare `\r` must NOT prevent
        // a following unindented `Content-Disposition:` from opening a clean
        // `None` span in `cd_spans_lenient`.
        (
            "p29_8_bare_cr_leading_ws_decoy_before_unindented_cd",
            "multipart/form-data; boundary=b29",
            b"--b29\r\nX-Other: foo\r Content-Disposition: form-data; name=\"decoy\"\rContent-Disposition: form-data; name=\"password\"\r\n\r\nP29_8_CR_SECRET\r\n--b29--\r\n",
            "P29_8_CR_SECRET",
        ),
        (
            "p29_8_lf_leading_ws_decoy_before_unindented_cd",
            "multipart/form-data; boundary=b29",
            b"--b29\r\nX-Other: foo\n\tContent-Disposition: form-data; name=\"decoy\"\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP29_8_LF_SECRET\r\n--b29--\r\n",
            "P29_8_LF_SECRET",
        ),
        // Finding #9: preamble-suffix opening boundary combined with an
        // extra-trailing-whitespace decoy `--b29 \r\n` inside a folded
        // `Content-Disposition:` header (after an earlier decoy CD).
        (
            "p29_9_preamble_opening_with_extra_tw_decoy_folded_cd",
            "multipart/form-data; boundary=b29",
            b"Content-Disposition: form-data; name=\"decoy\"\r\npreamble--b29\r\n Content-Disposition: form-data;\r\n--b29 \r\n name=\"password\"\r\n\r\nP29_9_PREAMBLE_TW_SECRET\r\n--b29--\r\n",
            "P29_9_PREAMBLE_TW_SECRET",
        ),
        (
            "p29_9_preamble_unindented_cd_with_extra_tw_decoy",
            "multipart/form-data; boundary=b29",
            b"preamble--b29\r\nContent-Disposition: form-data;\r\n--b29 \r\n name=\"password\"\r\n\r\nP29_9_PREAMBLE_UNIND_SECRET\r\n--b29--\r\n",
            "P29_9_PREAMBLE_UNIND_SECRET",
        ),
        // Sibling: Tomcat `\x0b`-prefixed `Content-Disposition:` with extra-TW decoy.
        (
            "p29_9_ctrl_cd_with_extra_tw_decoy",
            "multipart/form-data; boundary=b29",
            b"--b29\r\n\x0bContent-Disposition: form-data;\r\n--b29 \r\n name=\"password\"\r\n\r\nP29_9_CTRL_TW_SECRET\r\n--b29--\r\n",
            "P29_9_CTRL_TW_SECRET",
        ),
    ];

    for &(label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p29", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let text = read(&log);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        assert!(
            !text.contains(secret),
            "{label}: Pass-29 multipart audit redaction leaked {secret}:\n{text}"
        );
    }
}

/// Multipart parts salvaged after part-header or Content-Type errors must
/// still record accurate `value_spans` so `sanitiseArg` redacts secrets in
/// audit section C (issue #126).
#[test]
fn salvaged_multipart_parts_are_redacted_in_audit_log() {
    let dir = scratch("issue126");
    let log = dir.join("i126.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /i126\" \"id:126001,phase:2,pass,auditlog,sanitiseArg:password\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    let cases: [(&str, &str, &[u8], &str); 4] = [
        (
            "NUL in part header name",
            "multipart/form-data; boundary=real",
            b"--real\r\nContent-Disposition: form-data; name=\"password\"\r\nconten\x00-extra: x\r\n\r\nI126_NUL_HDR_SECRET\r\n--real--\r\n",
            "I126_NUL_HDR_SECRET",
        ),
        (
            "NUL in Content-Disposition type",
            "multipart/form-data; boundary=real",
            b"--real\r\nContent-Disposition: form-da\x00a; name=\"password\"\r\n\r\nI126_NUL_CD_SECRET\r\n--real--\r\n",
            "I126_NUL_CD_SECRET",
        ),
        (
            "header error in part 1 before password in part 2",
            "multipart/form-data; boundary=real",
            b"--real\r\nconten\x00-bad: 1\r\n\r\njunk\r\n--real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nI126_PART2_SECRET\r\n--real--\r\n",
            "I126_PART2_SECRET",
        ),
        (
            "RFC 2231 boundary*0 + boundary*1 salvage",
            "multipart/form-data; boundary*0=re;boundary*1=al",
            b"--real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nI126_RFC2231_SECRET\r\n--real--\r\n",
            "I126_RFC2231_SECRET",
        ),
    ];

    for (label, ct, body, secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/i126", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let text = read(&log);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        assert!(
            !text.contains(secret),
            "{label}: salvaged multipart part leaked {secret}:\n{text}"
        );
    }
}

/// Salvaged multipart duplicate `name=`, salvaged lenient
/// JSON (single quotes, unquoted keys, comments, NUL trivia, NUL-terminated
/// keys, `\xHH`/`\X` escapes, embedded `\x00:` in values), and salvaged XML
/// (unquoted attributes, NUL tag whitespace, UTF-16LE/BE & UTF-32BE BOM/BOM-less/
/// charset bodies) must all redact targeted secrets under `sanitiseArg` and
/// `sanitiseMatched`.
#[test]
fn salvaged_multipart_json_xml_audit_redaction() {
    let dir = scratch("pass30_salvage");
    let log = dir.join("p30-audit.log");
    let rules = format!(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine On
SecAuditLogType Serial
SecAuditLog {}
SecAuditLogParts ABCEFHZ
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:30001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/xml" "id:30002,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecAction "id:30003,phase:2,pass,auditlog,sanitiseArg:password"
"#,
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // UTF-16LE BOM, BOM-less UTF-16LE, UTF-32BE BOM, and charset-hinted wide XML bodies.
    let xml_utf16le_bom_str = "<req><password>P30_U16BOM_SEC</password></req>";
    let mut xml_utf16le_bom = vec![0xFF, 0xFE];
    for u in xml_utf16le_bom_str.encode_utf16() {
        xml_utf16le_bom.extend_from_slice(&u.to_le_bytes());
    }
    let xml_utf16le_nobom_str = "<req password=P30_U16NOBOM_SEC/>";
    let mut xml_utf16le_nobom = Vec::new();
    for u in xml_utf16le_nobom_str.encode_utf16() {
        xml_utf16le_nobom.extend_from_slice(&u.to_le_bytes());
    }
    let xml_utf32be_bom_str = "<req><password>P30_U32BE_SEC</password></req>";
    let mut xml_utf32be_bom = vec![0x00, 0x00, 0xFE, 0xFF];
    for ch in xml_utf32be_bom_str.chars() {
        xml_utf32be_bom.extend_from_slice(&(ch as u32).to_be_bytes());
    }
    let xml_utf16le_ws_str = "  <req><password>P30_U16WS_SEC</password></req>";
    let mut xml_utf16le_ws = Vec::new();
    for u in xml_utf16le_ws_str.encode_utf16() {
        xml_utf16le_ws.extend_from_slice(&u.to_le_bytes());
    }

    type RedactionCase<'a> = (&'a str, &'a str, Vec<u8>, &'a str, &'a [u8]);
    let cases: Vec<RedactionCase<'_>> = vec![
        // Alert 5: duplicate `name=` in salvaged multipart part (form field + file upload).
        (
            "A30-5a: multipart NUL header + duplicate name= redacts secondary password",
            "multipart/form-data; boundary=real",
            b"--real\r\nContent-Disposition: form-da\x00a; name=\"decoy\"; name=\"password\"\r\n\r\nP30_MP_DUP1_SEC\r\n--real--\r\n".to_vec(),
            "P30_MP_DUP1_SEC",
            b"P30_MP_DUP1_SEC",
        ),
        (
            "A30-5b: multipart lenient delimiter + duplicate name= redacts secondary password",
            "multipart/form-data; boundary=real",
            b"--real   \r\nContent-Disposition: form-data; name=\"decoy\"; name=\"password\"\r\n\r\nP30_MP_DUP2_SEC\r\n--real--\r\n".to_vec(),
            "P30_MP_DUP2_SEC",
            b"P30_MP_DUP2_SEC",
        ),
        // Alert 6 (JSON): every salvaged non-strict JSON form.
        (
            "A30-6a: single-quoted JSON key/value",
            "application/json",
            br#"{'password':'P30_JSON_SQ_SEC'}"#.to_vec(),
            "P30_JSON_SQ_SEC",
            b"P30_JSON_SQ_SEC",
        ),
        (
            "A30-6b: unquoted JSON object key",
            "application/json",
            br#"{password:"P30_JSON_UNQ_SEC"}"#.to_vec(),
            "P30_JSON_UNQ_SEC",
            b"P30_JSON_UNQ_SEC",
        ),
        (
            "A30-6c: JSON with /* */ and // comments",
            "application/json",
            b"{/* comment */ \"password\": // line\n \"P30_JSON_CMT_SEC\"}".to_vec(),
            "P30_JSON_CMT_SEC",
            b"P30_JSON_CMT_SEC",
        ),
        (
            "A30-6d: JSON with NUL trivia around key/colon/value",
            "application/json",
            b"{\x00\"password\"\x00:\x00\"P30_JSON_NULTRIV_SEC\"\x00}".to_vec(),
            "P30_JSON_NULTRIV_SEC",
            b"P30_JSON_NULTRIV_SEC",
        ),
        (
            "A30-6e: JSON NUL-terminated key before colon",
            "application/json",
            b"{\"password\x00:\"P30_JSON_NULKEY_SEC\"}".to_vec(),
            "P30_JSON_NULKEY_SEC",
            b"P30_JSON_NULKEY_SEC",
        ),
        (
            "A30-6f: JSON \\x70 and \\p lenient escapes in key",
            "application/json",
            br#"{"\x70assword":"P30_JSON_XESC_SEC"}"#.to_vec(),
            "P30_JSON_XESC_SEC",
            b"P30_JSON_XESC_SEC",
        ),
        (
            "A30-6g: JSON value with embedded NUL+colon before password key",
            "application/json",
            b"/*c*/{\"note\":\"a\x00:b\",\"password\":\"P30_JSON_VALNUL_SEC\"}".to_vec(),
            "P30_JSON_VALNUL_SEC",
            b"P30_JSON_VALNUL_SEC",
        ),
        (
            "A30-6h: unrecognized Content-Type with leading comment before JSON",
            "text/plain",
            b"/* lead */ {password:'P30_JSON_NOCT_SEC'}".to_vec(),
            "P30_JSON_NOCT_SEC",
            b"P30_JSON_NOCT_SEC",
        ),
        // Alert 6 (XML): unquoted attributes, NUL tag whitespace, and UTF-16/UTF-32 wide XML.
        (
            "A30-6i: XML unquoted self-closing attribute",
            "application/xml",
            b"<req password=P30_XML_UNQ_SEC/>".to_vec(),
            "P30_XML_UNQ_SEC",
            b"P30_XML_UNQ_SEC",
        ),
        (
            "A30-6j: XML NUL tag whitespace + unquoted attribute",
            "application/xml",
            b"<req\x00password=P30_XML_NULATTR_SEC>ok</req>".to_vec(),
            "P30_XML_NULATTR_SEC",
            b"P30_XML_NULATTR_SEC",
        ),
        (
            "A30-6k: UTF-16LE BOM XML body",
            "application/xml",
            xml_utf16le_bom,
            "P30_U16BOM_SEC",
            b"P\x003\x000\x00_\x00U\x001\x006\x00B\x00O\x00M\x00_\x00S\x00E\x00C\x00",
        ),
        (
            "A30-6l: BOM-less UTF-16LE XML unquoted attribute",
            "application/xml",
            xml_utf16le_nobom,
            "P30_U16NOBOM_SEC",
            b"P\x003\x000\x00_\x00U\x001\x006\x00N\x00O\x00B\x00O\x00M\x00_\x00S\x00E\x00C\x00",
        ),
        (
            "A30-6m: UTF-32BE BOM XML body",
            "application/xml",
            xml_utf32be_bom,
            "P30_U32BE_SEC",
            b"\x00\x00\x00P\x00\x00\x003\x00\x00\x000\x00\x00\x00_\x00\x00\x00U\x00\x00\x003\x00\x00\x002\x00\x00\x00B\x00\x00\x00E\x00\x00\x00_\x00\x00\x00S\x00\x00\x00E\x00\x00\x00C",
        ),
        (
            "A30-6n: charset=utf-16le leading-space BOM-less UTF-16LE XML body",
            "application/xml; charset=utf-16le",
            xml_utf16le_ws,
            "P30_U16WS_SEC",
            b"P\x003\x000\x00_\x00U\x001\x006\x00W\x00S\x00_\x00S\x00E\x00C\x00",
        ),
    ];

    for (label, ct, body, secret_ascii, secret_wire) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p30", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();

        let raw_log = std::fs::read(&log).unwrap();
        let text = String::from_utf8_lossy(&raw_log);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        assert!(
            !text.contains(secret_ascii),
            "{label}: leaked ASCII {secret_ascii}:\n{text}"
        );
        assert!(
            !raw_log.windows(secret_wire.len()).any(|w| w == secret_wire),
            "{label}: leaked raw wire secret bytes in audit log"
        );
    }

    // Also verify `sanitiseMatched` on UTF-16LE XML (without `sanitiseArg`).
    let log_m = dir.join("p30-matched.log");
    let rules_m = format!(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine On
SecAuditLogType Serial
SecAuditLog {}
SecAuditLogParts ABCEFHZ
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/xml" "id:30011,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule XML:/* "@contains P30_WIDE_MATCHED" "id:30012,phase:2,pass,auditlog,sanitiseMatched"
"#,
        log_m.display()
    );
    let waf_m = ModSecurity::from_string(&rules_m).unwrap();
    let mut wide_body = vec![0xFF, 0xFE];
    for u in "<req><secret>P30_WIDE_MATCHED</secret></req>".encode_utf16() {
        wide_body.extend_from_slice(&u.to_le_bytes());
    }
    let mut tx = waf_m.new_transaction();
    tx.process_uri("/p30m", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/xml")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(&wide_body).unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    let raw_m = std::fs::read(&log_m).unwrap();
    let wire_needle =
        b"P\x003\x000\x00_\x00W\x00I\x00D\x00E\x00_\x00M\x00A\x00T\x00C\x00H\x00E\x00D\x00";
    assert!(
        !raw_m.windows(wire_needle.len()).any(|w| w == wire_needle),
        "A30-6o: sanitiseMatched leaked UTF-16LE XML secret bytes"
    );

    // Pass-31 Alerts 4, 6, 7, 8: RFC 9110 quoted/duplicate charset decoy on
    // wide XML, adjacent JSON primitive+comment/key swallowing & in-place `out`
    // corruption, array element `\x00:` in `mask_json_value_flat`, `pending_key`
    // after unquoted primitive, and invalid `\u`/`\x` escape key/value parity.
    let p31_log = dir.join("p31.log");
    let p31_rules = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLogParts ABCHZ\n\
         SecAuditLogType Serial\n\
         SecAuditLog {}\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/json\" \"id:31001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/xml\" \"id:31002,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecAction \"id:31003,phase:2,pass,auditlog,sanitiseArg:password,sanitiseArg:a,sanitiseArg:secrets,sanitiseArg:username,sanitiseArg:x_api_key\"\n",
        p31_log.display()
    );
    let p31_waf = ModSecurity::from_string(&p31_rules).unwrap();

    let p31_xml_str = " <req><password>P31_DEC_XML_SEC</password></req>";
    let mut p31_xml_u16le = Vec::new();
    for u in p31_xml_str.encode_utf16() {
        p31_xml_u16le.extend_from_slice(&u.to_le_bytes());
    }
    let p31_xml_wire: Vec<u8> = "P31_DEC_XML_SEC"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    let p31_cases: Vec<(&str, &str, Vec<u8>, Vec<u8>)> = vec![
        (
            "A31-4: RFC 9110 quoted decoy charset=utf-16be before real charset=utf-16le redacts UTF-16LE XML secret",
            r#"application/xml; x="a; charset=utf-16be"; charset=utf-16le"#,
            p31_xml_u16le,
            p31_xml_wire,
        ),
        (
            "A31-6a: JSON primitive immediately followed by /*comment*/\"password\" redacts secret",
            "application/json",
            br#"{"a":1/*c*/"password":"P31_PRIM_CMT_SEC"}"#.to_vec(),
            b"P31_PRIM_CMT_SEC".to_vec(),
        ),
        (
            "A31-6b: JSON primitive immediately followed by \"password\" without comma redacts secret",
            "application/json",
            br#"{"a":1"password":"P31_PRIM_NOCOMMA"}"#.to_vec(),
            b"P31_PRIM_NOCOMMA".to_vec(),
        ),
        (
            "A31-6c: JSON primitive immediately followed by NUL and \"password\" redacts secret",
            "application/json",
            b"{\"a\":1\x00\"password\":\"P31_PRIM_NUL_SEC\"}".to_vec(),
            b"P31_PRIM_NUL_SEC".to_vec(),
        ),
        (
            "A31-6d: JSON primitive followed by /* \"*/ with targeted `a` does not corrupt fallback quote parity",
            "application/json",
            br#"{"a":1/* "*/,"password":"P31_CORRUPT_SEC"}"#.to_vec(),
            b"P31_CORRUPT_SEC".to_vec(),
        ),
        (
            "A31-6e: targeted primitive `a` adjacent to quoted key with space does not corrupt quote parity",
            "application/json",
            br#"{x:1,"a":1"x y":"z","password":"P31_ADJ_STR_SEC"}"#.to_vec(),
            b"P31_ADJ_STR_SEC".to_vec(),
        ),
        (
            "A31-7a: array element containing \\x00: in mask_json_value_flat is masked (not treated as object key)",
            "application/json",
            b"{x:1,\"secrets\":[\"P31_ARR_NUL_SEC\x00:1\"]}".to_vec(),
            b"P31_ARR_NUL_SEC".to_vec(),
        ),
        (
            "A31-7b: unquoted primitive clears pending_key before comma-less NUL-terminated key",
            "application/json",
            b"{a:1 \"password\x00:\"P31_PEND_KEY_SEC\"}".to_vec(),
            b"P31_PEND_KEY_SEC".to_vec(),
        ),
        (
            "A31-8a: invalid \\u escape in key (`\\username`) matches sanitiseArg:username",
            "application/json",
            br#"{"\username":"P31_BAD_U_ESC"}"#.to_vec(),
            b"P31_BAD_U_ESC".to_vec(),
        ),
        (
            "A31-8b: invalid \\x escape in key (`\\x_api_key`) matches sanitiseArg:x_api_key",
            "application/json",
            br#"{"\x_api_key":"P31_BAD_X_ESC"}"#.to_vec(),
            b"P31_BAD_X_ESC".to_vec(),
        ),
    ];

    for (label, ct, body, wire_secret) in p31_cases {
        truncate_log(&p31_log);
        let mut tx = p31_waf.new_transaction();
        tx.process_uri("/p31", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let raw = std::fs::read(&p31_log).expect("p31 audit log written");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        assert!(
            !raw.windows(wire_secret.len())
                .any(|w| w == wire_secret.as_slice()),
            "{label}: secret leaked in audit log:\n{text}"
        );
    }

    // Alert 8b: `sanitiseMatched` parity for invalid `\u` escape inside a matched value.
    let p31_log_m = dir.join("p31_matched.log");
    let p31_rules_m = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLogParts ABCHZ\n\
         SecAuditLogType Serial\n\
         SecAuditLog {}\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/json\" \"id:31011,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
         SecRule ARGS \"@contains P31_uSER\" \"id:31012,phase:2,pass,auditlog,sanitiseMatched\"\n",
        p31_log_m.display()
    );
    let p31_waf_m = ModSecurity::from_string(&p31_rules_m).unwrap();
    let mut tx = p31_waf_m.new_transaction();
    tx.process_uri("/p31m", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/json")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(br#"{"s":"P31_\uSER_SECRET"}"#)
        .unwrap();
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    let raw_m = std::fs::read(&p31_log_m).unwrap();
    let text_m = String::from_utf8_lossy(&raw_m);
    assert!(
        text_m.contains("[REDACTED]"),
        "A31-8c: Part C did not fail closed on JSON with invalid \\u escape:\n{text_m}"
    );
    assert!(
        !raw_m.windows(b"_SECRET".len()).any(|w| w == b"_SECRET"),
        "A31-8c: sanitiseMatched leaked JSON value with invalid \\u escape:\n{text_m}"
    );

    // Pass-32 audit redaction regressions (Alerts 4, 6, 7, 8, 9).
    let p32_log = dir.join("p32.log");
    let p32_rules = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLogParts ABCHZ\n\
         SecAuditLogType Serial\n\
         SecAuditLog {}\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/json\" \"id:32001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
         SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/xml\" \"id:32002,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule REQUEST_URI \"@beginsWith /p32\" \"id:32003,phase:2,pass,auditlog,\
           sanitiseArg:password,sanitiseArg:tokens.0,sanitiseArg:users.1.password,\
           sanitiseArg:users.password,sanitiseArg:user\"\n",
        p32_log.display()
    );
    let p32_waf = ModSecurity::from_string(&p32_rules).unwrap();

    let xml_p32 = " <r><password>P32_WIDE_XML_SECRET</password></r>";
    let xml_p32_u32le: Vec<u8> = xml_p32
        .bytes()
        .flat_map(|b| (b as u32).to_le_bytes())
        .collect();
    let xml_p32_u16le: Vec<u8> = xml_p32
        .bytes()
        .flat_map(|b| (b as u16).to_le_bytes())
        .collect();
    let secret_u32le: Vec<u8> = b"P32_WIDE_XML_SECRET"
        .iter()
        .flat_map(|&b| (b as u32).to_le_bytes())
        .collect();
    let secret_u16le: Vec<u8> = b"P32_WIDE_XML_SECRET"
        .iter()
        .flat_map(|&b| (b as u16).to_le_bytes())
        .collect();

    type P32Case = (&'static str, Vec<&'static str>, Vec<u8>, Vec<u8>);
    let p32_cases: Vec<P32Case> = vec![
        (
            "A32-4a: UTF-32LE XML redaction with leading charset=utf-16le header",
            vec![
                "application/xml; charset=utf-16le",
                "application/xml; charset=utf-32le",
            ],
            xml_p32_u32le.clone(),
            secret_u32le.clone(),
        ),
        (
            "A32-4b: UTF-16LE XML redaction with unclosed quote before charset=",
            vec!["application/xml; x=\"unclosed; charset=utf-16le"],
            xml_p32_u16le.clone(),
            secret_u16le.clone(),
        ),
        (
            "A32-4c-ucs2: ISO-10646-UCS-2 XML redaction",
            vec!["application/xml; charset=ISO-10646-UCS-2"],
            xml_p32_u16le,
            secret_u16le,
        ),
        (
            "A32-4c-ucs4: ISO-10646-UCS-4 XML redaction",
            vec!["application/xml; charset=ISO-10646-UCS-4"],
            xml_p32_u32le,
            secret_u32le,
        ),
        (
            "A32-6a: double colon before JSON value (`{\"password\"::\"SECRET\"}`)",
            vec!["application/json"],
            br#"{"password"::"P32_DBL_COLON"}"#.to_vec(),
            b"P32_DBL_COLON".to_vec(),
        ),
        (
            "A32-6b: stray `]` after colon (`{\"password\":]\"SECRET\"}`)",
            vec!["application/json"],
            br#"{"password":]"P32_COL_BRKT"}"#.to_vec(),
            b"P32_COL_BRKT".to_vec(),
        ),
        (
            "A32-6c: unquoted key with double colon (`{password::\"SECRET\"}`)",
            vec!["application/json"],
            br#"{password::"P32_UNQ_COLON"}"#.to_vec(),
            b"P32_UNQ_COLON".to_vec(),
        ),
        (
            "A32-7a: stray `}` inside array does not pop Array frame",
            vec!["application/json"],
            br#"{"tokens":[},"P32_ARR_BRACE"]}"#.to_vec(),
            b"P32_ARR_BRACE".to_vec(),
        ),
        (
            "A32-7b: stray `]` inside object does not pop Object frame",
            vec!["application/json"],
            br#"{"users":{],"password":"P32_OBJ_BRKT"}}"#.to_vec(),
            b"P32_OBJ_BRKT".to_vec(),
        ),
        (
            "A32-7c: stray `}` inside masked container array does not exit early",
            vec!["application/json"],
            b"{\"user\":[},\"P32_CONT_NUL\x00:1\"]}".to_vec(),
            b"P32_CONT_NUL".to_vec(),
        ),
        (
            "A32-8a: unescaped NUL in JSON key forces fallback so salvaged password is redacted",
            vec!["application/json"],
            b"{\"a\x00:\":\",password:'P32_CTRL_LEAK'\"}".to_vec(),
            b"P32_CTRL_LEAK".to_vec(),
        ),
        (
            "A32-8b: unescaped LF and unpaired surrogate in JSON key force fallback",
            vec!["application/json"],
            b"{\"a\n\":\"1\",\"\\uD800\":\"2\",\"b\x00:\":\",password:'P32_SURR_LEAK'\"}".to_vec(),
            b"P32_SURR_LEAK".to_vec(),
        ),
        (
            "A32-8c: RFC 8259 disallowed form-feed whitespace forces fallback",
            vec!["application/json"],
            b"{\x0C\"a\":\"1\",\"b\x00:\":\",password:'P32_FF_LEAK'\"}".to_vec(),
            b"P32_FF_LEAK".to_vec(),
        ),
        (
            "A32-9a: array element followed by `:` is redacted as tokens.0, not treated as object key",
            vec!["application/json"],
            br#"{"tokens":["P32_ARR_COLON":1]}"#.to_vec(),
            b"P32_ARR_COLON".to_vec(),
        ),
        (
            "A32-9b: comma-less array element followed by `:` advances index to users.1.password",
            vec!["application/json"],
            br#"{"users":["a":{"password":"P32_ARR_IDX_SHIFT"}]}"#.to_vec(),
            b"P32_ARR_IDX_SHIFT".to_vec(),
        ),
    ];

    for (label, cts, body, wire_secret) in p32_cases {
        truncate_log(&p32_log);
        let mut tx = p32_waf.new_transaction();
        tx.process_uri("/p32", "POST", "HTTP/1.1").unwrap();
        for ct in cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let raw = std::fs::read(&p32_log).expect("p32 audit log written");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        assert!(
            !raw.windows(wire_secret.len())
                .any(|w| w == wire_secret.as_slice()),
            "{label}: secret leaked in audit log:\n{text}"
        );
    }
}

/// Audit-redaction regressions:
/// - Alert 2: Unclosed quote pairing with later quoted `boundary="real"` or
///   folded `, application/json` / `, multipart/form-data` media type still
///   redacts secrets in audit section C.
/// - Alert 5: Quote-closed JSON key containing `\x00:`
///   (`{"a\x00:":"1","password":"SECRET"}`) must not orphan `"` and invert
///   quote parity in `mask_json_flat_fallback`.
/// - Alert 6: `mask_json_flat_fallback` state parity with `json.rs`:
///   `["secret":]` must not swallow `]`, `["password":,"SECRET"]` must not
///   double-bump array index, `{"a":"b":{"password":"S"}}` must not treat `"b"`
///   as a key, and `["a";{"password":"S"}]` must not bump index on `;`.
/// - Alert 7: XML audit redaction (`mask_xml_args_ascii` AND `sanitiseMatched`
///   via `decode_xml_with_spans`) handles non-DOCTYPE `<!FOO "...">` bogus
///   declarations, out-of-prolog `<!DOCTYPE`, prolog DOCTYPE embedded `>`, and
///   HTML5 `<!-->` / `<!--->` comments.
#[test]
fn unclosed_quotes_json_nul_keys_and_bogus_xml_declarations_redact() {
    let dir = scratch("pass33_audit");
    let log = dir.join("p33.log");
    let rules = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLogType Serial\n\
         SecAuditLog {}\n\
         SecAuditLogParts ABCHZ\n\
         SecRule REQUEST_HEADERS:Content-Type \"@contains json\" \"id:33001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
         SecRule REQUEST_HEADERS:Content-Type \"@contains xml\" \"id:33002,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule REQUEST_URI \"@streq /p33\" \"id:33003,phase:2,pass,auditlog,\
             sanitiseArg:password,\
             sanitiseArg:json.users.0.secret,\
             sanitiseArg:json.users.1.password,\
             sanitiseArg:json.tokens.1,\
             sanitiseArg:xml.req.secret,\
             sanitiseArg:secret\"\n\
         SecRule XML:/* \"@rx P33_MATCHED_[A-Z]+\" \"id:33004,phase:2,pass,auditlog,sanitiseMatched\"\n",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    // (label, Content-Type headers, body, the secret the log must redact)
    type Case<'a> = (&'a str, Vec<&'a str>, Vec<u8>, Vec<u8>);
    let cases: Vec<Case> = vec![
        // Alert 2: unclosed quote shadowing quoted boundary / folded JSON CT
        (
            "A33-2-mp: unclosed quote before quoted boundary in audit redaction",
            vec![r#"multipart/form-data; x="unclosed; boundary="real""#],
            b"--real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP33_MP_QBOUND\r\n--real--\r\n".to_vec(),
            b"P33_MP_QBOUND".to_vec(),
        ),
        (
            "A33-2-folded-json: text/plain; x=\"unclosed, application/json",
            vec![r#"text/plain; x="unclosed, application/json"#],
            br#"{"password":"P33_FOLDED_JSON"}"#.to_vec(),
            b"P33_FOLDED_JSON".to_vec(),
        ),
        // Alert 5: quote-closed JSON key with `\x00:` must not invert quote parity
        (
            "A33-5a: quote-closed key with NUL+colon before string value",
            vec!["application/json"],
            b"{\"a\x00:\":\"1\",\"password\":\"P33_NUL_PARITY_1\"}".to_vec(),
            b"P33_NUL_PARITY_1".to_vec(),
        ),
        (
            "A33-5b: quote-closed key with NUL+colon before numeric value",
            vec!["application/json"],
            b"{\"a\x00:\":1,\"password\":\"P33_NUL_PARITY_2\"}".to_vec(),
            b"P33_NUL_PARITY_2".to_vec(),
        ),
        // Alert 6: mask_json_flat_fallback state-machine parity with json.rs
        (
            "A33-6a: [\"secret\":] must not swallow `]` and corrupt outer path",
            vec!["application/json"],
            br#"{"x":["secret":],"users":[{"secret":"P33_ARR_CLOSE_BRKT"}]}"#.to_vec(),
            b"P33_ARR_CLOSE_BRKT".to_vec(),
        ),
        (
            "A33-6b: [\"password\":,\"SECRET\"] must not double-increment array index",
            vec!["application/json"],
            br#"{"tokens":["password":,"P33_ARR_DBL_INC"]}"#.to_vec(),
            b"P33_ARR_DBL_INC".to_vec(),
        ),
        (
            "A33-6c: value followed by stray `:{` must not treat value as object key",
            vec!["application/json"],
            br#"{"users":{"a":"b":{"secret":"P33_VAL_COLON_OBJ"},"password":"P33_VAL_COLON_NEXT"}}"#.to_vec(),
            b"P33_VAL_COLON_NEXT".to_vec(),
        ),
        (
            "A33-6d: non-value punctuation `;` in array must not bump index",
            vec!["application/json"],
            br#"{"users":["a";{"password":"P33_ARR_SEMI"}]}"#.to_vec(),
            b"P33_ARR_SEMI".to_vec(),
        ),
        // Alert 7: XML bogus declarations, out-of-prolog DOCTYPE, prolog DOCTYPE
        // embedded `>`, HTML5 abrupt comments, and entity-encoded sanitiseMatched
        (
            "A33-7a: bogus <!FOO \"unclosed\"> cannot swallow following <secret>",
            vec!["application/xml"],
            br#"<req><!FOO "><secret>P33_XML_BOGUS_DECL</secret>"</req>"#.to_vec(),
            b"P33_XML_BOGUS_DECL".to_vec(),
        ),
        (
            "A33-7b: out-of-prolog <!DOCTYPE inside element cannot swallow <secret>",
            vec!["application/xml"],
            br#"<req><!DOCTYPE r [<!-- <secret>P33_XML_IN_ELEM_DTD</secret> -->]></req>"#.to_vec(),
            b"P33_XML_IN_ELEM_DTD".to_vec(),
        ),
        (
            "A33-7c: prolog DOCTYPE with embedded > inside <!ENTITY> redacts <secret>",
            vec!["application/xml"],
            br#"<!DOCTYPE req [<!ENTITY a "><secret>P33_XML_PROLOG_ENT</secret>">]><req/>"#.to_vec(),
            b"P33_XML_PROLOG_ENT".to_vec(),
        ),
        (
            "A33-7d: HTML5 abrupt comment <!--> cannot swallow <secret>",
            vec!["application/xml"],
            br#"<req><!--><secret>P33_XML_HTML5_CMT1</secret>--></req>"#.to_vec(),
            b"P33_XML_HTML5_CMT1".to_vec(),
        ),
        (
            "A33-7e: HTML5 abrupt comment <!---> cannot swallow <secret>",
            vec!["application/xml"],
            br#"<req><!---><secret>P33_XML_HTML5_CMT2</secret>--></req>"#.to_vec(),
            b"P33_XML_HTML5_CMT2".to_vec(),
        ),
        (
            "A33-7f: sanitiseMatched redacts entity-encoded secret inside prolog DOCTYPE",
            vec!["application/xml"],
            br#"<!DOCTYPE req [<!ENTITY a "><q>&#80;33_MATCHED_ENT</q>">]><req/>"#.to_vec(),
            b"33_MATCHED_ENT".to_vec(),
        ),
    ];

    for (label, cts, body, wire_secret) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri("/p33", "POST", "HTTP/1.1").unwrap();
        for ct in cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let raw = std::fs::read(&log).expect("p33 audit log written");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        assert!(
            !raw.windows(wire_secret.len())
                .any(|w| w == wire_secret.as_slice()),
            "{label}: secret leaked in audit log:\n{text}"
        );
    }
}

/// Audit-redaction regressions:
/// - Alert 1: Malformed prolog `<!DOCTYPE [...]>` containing bare `<secret ...>`
///   elements or bare quotes before the first `>` must stop at `<secret` so
///   both attribute values (`@token`) and element text (`secret`) are redacted
///   under `sanitiseArg` and `sanitiseMatched`.
/// - Alert 2: `find_all_multipart_content_types` must stay strictly monotonic
///   when `Content-Type` has malformed quoting + folded `multipart/form-data`
///   with comma-containing boundaries (even when `multipart_value_spans` is
///   empty via `ctl:requestBodyProcessor=JSON`).
/// - Alert 3 (audit twin): HTML5 bogus comment `<?x><secret>...</secret>?>`
///   must close at `>` rather than swallowing `<secret>` up to `?>`.
#[test]
fn malformed_doctype_folded_content_types_and_bogus_comments_redact() {
    let dir = scratch("pass34");
    let log = dir.join("p34-audit.log");
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecParseXmlIntoArgs On\n\
         SecAuditEngine On\nSecAuditLog {}\nSecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p34-json\" \"id:34000,phase:1,pass,nolog,\
         ctl:requestBodyProcessor=JSON\"\n\
         SecRule REQUEST_URI \"@beginsWith /p34\" \"id:34001,phase:2,pass,auditlog,\
         sanitiseArg:password,sanitiseArg:secret,sanitiseArg:xml.secret.@token,\
         sanitiseArg:token\"\n\
         SecRule XML:/* \"@rx P34_A1C_MATCHED\" \"id:34002,phase:2,pass,auditlog,\
         sanitiseMatched\"",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    type AuditCase<'a> = (&'a str, &'a str, &'a str, &'a [u8], &'a [&'a [u8]]);
    let cases: &[AuditCase<'_>] = &[
        // Alert 1a: bare `<secret token="...">...</secret>` inside prolog DOCTYPE subset
        (
            "A34-1a: bare element inside DOCTYPE internal subset redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r [<secret token="P34_A1A_ATTR">P34_A1A_VAL</secret>]><r/>"#,
            &[b"P34_A1A_ATTR", b"P34_A1A_VAL"],
        ),
        // Alert 1b: bare quote before `<secret>` inside prolog DOCTYPE subset
        (
            "A34-1b: bare quote before element in DOCTYPE subset redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r ["<secret token='P34_A1B_ATTR'>P34_A1B_VAL</secret>"]><r/>"#,
            &[b"P34_A1B_ATTR", b"P34_A1B_VAL"],
        ),
        // Alert 1c: entity-encoded attribute inside prolog DOCTYPE subset (`sanitiseMatched`)
        (
            "A34-1c: sanitiseMatched redacts entity-encoded attr inside DOCTYPE subset",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r [<secret token="&#80;34_A1C_MATCHED"/>]><r/>"#,
            &[b"34_A1C_MATCHED"],
        ),
        // Alert 1d: depth-0 bare `<secret>` and bare quote without SYSTEM/PUBLIC
        (
            "A34-1d: depth-0 bare element in DOCTYPE redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r <secret token="P34_A1D_ATTR">P34_A1D_VAL</secret>><r/>"#,
            &[b"P34_A1D_ATTR", b"P34_A1D_VAL"],
        ),
        (
            "A34-1e: depth-0 bare quote in DOCTYPE without SYSTEM/PUBLIC redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r "<secret token='P34_A1E_ATTR'>P34_A1E_VAL</secret>"><r/>"#,
            &[b"P34_A1E_ATTR", b"P34_A1E_VAL"],
        ),
        // Alert 2a: quoted comma in earlier CT + folded multipart with comma boundary + trailing unclosed quote
        (
            "A34-2a: folded multipart comma boundary with trailing unclosed quote (JSON ctl)",
            "/p34-json",
            r#"application/json; x="a,b", multipart/form-data; boundary=foo,bar; z="unclosed"#,
            b"--foo,bar\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP34_A2A_SECRET\r\n--foo,bar--\r\n",
            &[b"P34_A2A_SECRET"],
        ),
        // Alert 2b: earlier unclosed quote + folded multipart with quoted comma boundary
        (
            "A34-2b: earlier unclosed quote + folded multipart quoted comma boundary (JSON ctl)",
            "/p34-json",
            r#"application/json; x="unclosed, multipart/form-data; boundary="a,b""#,
            b"--a,b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP34_A2B_SECRET\r\n--a,b--\r\n",
            &[b"P34_A2B_SECRET"],
        ),
        // Alert 3 (audit twin): HTML5 bogus comment `<?x>` cannot swallow `<secret>` up to `?>`
        (
            "A34-3-audit-a: HTML5 bogus comment <?x> closes at > inside element",
            "/p34",
            "application/xml",
            br#"<req><?x><secret>P34_A3_PI_SECRET</secret>?></req>"#,
            &[b"P34_A3_PI_SECRET"],
        ),
        (
            "A34-3-audit-b: HTML5 bogus comment <?x> inside prolog DOCTYPE SYSTEM > tail",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r SYSTEM "> <?x><secret>P34_A3_DTD_PI</secret>?>"><r/>"#,
            &[b"P34_A3_DTD_PI"],
        ),
        (
            "A34-1f: unclosed comment with <secret> inside DOCTYPE subset redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r [<!-- <secret token="P34_A1F_ATTR">P34_A1F_VAL</secret>]><r/>"#,
            &[b"P34_A1F_ATTR", b"P34_A1F_VAL"],
        ),
        (
            "A34-1g: unclosed PI with <secret> inside DOCTYPE subset redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r [<?pi <secret token="P34_A1G_ATTR">P34_A1G_VAL</secret>]><r/>"#,
            &[b"P34_A1G_ATTR", b"P34_A1G_VAL"],
        ),
        (
            "A34-1h: illegal 2nd quote after SYSTEM in DOCTYPE redacts attr + text",
            "/p34",
            "application/xml",
            br#"<!DOCTYPE r SYSTEM "x" "<secret token='P34_A1H_ATTR'>P34_A1H_VAL</secret>"><r/>"#,
            &[b"P34_A1H_ATTR", b"P34_A1H_VAL"],
        ),
    ];

    for &(label, uri, ct, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let raw = std::fs::read(&log).expect("p34 audit log written");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        for &wire_secret in secrets {
            assert!(
                !raw.windows(wire_secret.len()).any(|w| w == wire_secret),
                "{label}: secret {:?} leaked in audit log:\n{text}",
                String::from_utf8_lossy(wire_secret)
            );
        }
    }
}

#[test]
fn embedded_doctype_quoted_gt_and_comma_folded_content_type_redact() {
    let dir = scratch("pass35");
    let log = dir.join("p35.log");
    let rules = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecAuditEngine On\n\
         SecAuditLog {}\n\
         SecAuditLogParts ABCHZ\n\
         SecRule REQUEST_URI \"@streq /p35\" \"id:350001,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule REQUEST_URI \"@streq /p35\" \"id:350002,phase:2,pass,auditlog,sanitiseArg:secret,sanitiseArg:token\"\n\
         SecRule XML \"@rx P35_A1_M.TCHED\" \"id:350004,phase:2,pass,auditlog,sanitiseMatched\"\n\
         SecRule REQUEST_URI \"@streq /p35-json\" \"id:350010,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
         SecRule REQUEST_URI \"@streq /p35-json\" \"id:350011,phase:2,pass,auditlog,sanitiseArg:password\"\n",
        log.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();

    type Case<'a> = (&'a str, &'a str, &'a str, &'a [u8], &'a [&'a [u8]]);
    let cases: &[Case<'_>] = &[
        // Alert #1a: embedded non-prolog DOCTYPE whose inner element secret
        // spans past the declaration's closing `]>`, verified for both
        // `sanitiseArg` (`mask_xml_args_ascii_inner`) and `sanitiseMatched`
        // (`decode_xml_with_spans_inner`).
        (
            "A35-1a: embedded DOCTYPE element spanning past ]> redacts inside and after ]>",
            "/p35",
            "application/xml",
            br#"<x><!DOCTYPE r [ <secret token="P35_A1A_ATTR">P35_A1A_INNER ]>P35_A1A_TAIL</secret></x>"#,
            &[b"P35_A1A_ATTR", b"P35_A1A_INNER", b"P35_A1A_TAIL"],
        ),
        (
            "A35-1b: sanitiseMatched redacts entity-encoded secret spanning embedded DOCTYPE ]>",
            "/p35",
            "application/xml",
            br#"<x><!DOCTYPE r [ <payload>&#80;35_A1_MATCHED ]>P35_A1B_TAIL</payload></x>"#,
            &[b"35_A1_MATCHED", b"P35_A1B_TAIL"],
        ),
        // Alert #2a: malformed DOCTYPE with quoted `>` inside `[...]` and NO
        // unquoted `>` must fall back to `first_quoted_gt` instead of scanning
        // past `<secret>` and marking the tail dead.
        (
            "A35-2a: unclosed DOCTYPE with quoted > falls back to first_quoted_gt",
            "/p35",
            "application/xml",
            br#"<!DOCTYPE r [ "foo>bar" <secret token="P35_A2A_ATTR">P35_A2A_VAL</secret>"#,
            &[b"P35_A2A_ATTR", b"P35_A2A_VAL"],
        ),
        // Alert #2b: DOCTYPE with multiple `]` and quoted `>` followed by real `]><secret>`
        (
            "A35-2b: DOCTYPE with quoted > and ] inside subset followed by real ]>",
            "/p35",
            "application/xml",
            br#"<!DOCTYPE r [ <!ENTITY a "x>y"> <!ENTITY b "]"> ]><root><secret>P35_A2B_VAL</secret></root>"#,
            &[b"P35_A2B_VAL"],
        ),
        // Alert #4: comma-folded Content-Type with an even number of quotes
        // inside the multipart segment (`a="x,y"`) followed by another comma
        // must still emit the full `ct[start_off..]` slice so the boundary
        // after the comma is redacted.
        (
            "A35-4a: comma-folded multipart with quoted-comma param (even quote count)",
            "/p35-json",
            r#"application/json, multipart/form-data; x="a,b"; boundary=P35_B4A"#,
            b"--P35_B4A\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP35_A4A_SECRET\r\n--P35_B4A--\r\n",
            &[b"P35_A4A_SECRET"],
        ),
        (
            "A35-4b: comma-folded multipart with comma boundary followed by another CT",
            "/p35-json",
            r#"text/plain, multipart/form-data; boundary=p35,b4b; z="ok""#,
            b"--p35,b4b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nP35_A4B_SECRET\r\n--p35,b4b--\r\n",
            &[b"P35_A4B_SECRET"],
        ),
    ];

    for &(label, uri, ct, body, secrets) in cases {
        truncate_log(&log);
        let mut tx = waf.new_transaction();
        tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let raw = std::fs::read(&log).expect("p35 audit log written");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("-C--\n"), "{label}: missing -C-- section");
        for &wire_secret in secrets {
            assert!(
                !raw.windows(wire_secret.len()).any(|w| w == wire_secret),
                "{label}: secret {:?} leaked in audit log:\n{text}",
                String::from_utf8_lossy(wire_secret)
            );
        }
    }

    // Alert #1c: O(N) runtime invariant for thousands of embedded `<!DOCTYPE [ ]>`
    // declarations inside an XML element (must stay well under 2 seconds).
    {
        truncate_log(&log);
        let mut body = Vec::with_capacity(64 * 1024);
        body.extend_from_slice(b"<root>");
        for _ in 0..2_500 {
            body.extend_from_slice(b"<!DOCTYPE r []>");
        }
        body.extend_from_slice(b"<secret>P35_A1C_DOS_SECRET</secret></root>");
        let t0 = std::time::Instant::now();
        let mut tx = waf.new_transaction();
        tx.process_uri("/p35", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        tx.process_logging().unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "A35-1c 2500 embedded DOCTYPEs took {elapsed:?} (expected O(N) < 2s)"
        );
        let raw = std::fs::read(&log).expect("p35 dos audit log written");
        assert!(
            !raw.windows(b"P35_A1C_DOS_SECRET".len())
                .any(|w| w == b"P35_A1C_DOS_SECRET"),
            "A35-1c secret leaked in O(N) embedded DOCTYPE test"
        );
    }
}
