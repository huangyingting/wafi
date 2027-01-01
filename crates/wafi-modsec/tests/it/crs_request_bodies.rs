//! Request bodies through the rules a WaFi reverse-proxy site runs: the
//! gateway's engine settings (crates/wafi-core/waf), the vendored OWASP CRS at
//! paranoia level 1, and the content-type tuning the gateway generates for a
//! site (wafi-core's security/waf_tuning.rs), which admits multipart and
//! XML bodies.
//!
//! What a body processor extracts decides what the CRS rules see, so these
//! check decisions, not variables: an upload a backend stores as `.php` is
//! blocked however its file name is written, a body the processors cannot
//! read in full is refused (engine.conf's 200002–200016), and what
//! browsers, curl, HTTP libraries and LLM clients send passes.

use std::path::PathBuf;
use std::sync::OnceLock;

use wafi_modsec::ModSecurity;

/// What the gateway generates for a proxy site: the CRS defaults for
/// methods and content types (as benches/crs_transaction/workload.rs).
const TUNING: &str = r#"SecAction "id:9000100,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|'""#;

/// The rules as the gateway loads them, with the request-body checks of
/// engine.conf (`strict`) or without them, to see what CRS alone does.
fn engine(strict: bool) -> &'static ModSecurity {
    static ENGINES: [OnceLock<ModSecurity>; 2] = [OnceLock::new(), OnceLock::new()];
    ENGINES[usize::from(strict)].get_or_init(|| {
        let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .canonicalize()
            .expect("the repository");
        let r = repo.display();
        let without = if strict {
            ""
        } else {
            "SecRuleRemoveById 200002-200016"
        };
        ModSecurity::from_string(&format!(
            "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
             SecRequestBodyLimit 1048576\n\
             Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
             Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
             {TUNING}\n\
             Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
             {without}\n"
        ))
        .expect("the gateway's rules load")
    })
}

/// The status the rules answer a POST with, if they block it, and the
/// detection rules that matched.
fn send(strict: bool, path: &str, content_type: &str, body: &[u8]) -> (Option<u16>, Vec<String>) {
    let mut tx = engine(strict).new_transaction();
    tx.process_uri(path, "POST", "HTTP/1.1").unwrap();
    for (name, value) in [
        ("Host", "app.test"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
        ),
        ("Accept", "*/*"),
        ("Content-Type", content_type),
        ("Content-Length", &body.len().to_string()),
    ] {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    let intervention = tx.intervention();
    let rules = tx
        .matched_rules()
        .iter()
        .chain(intervention.iter().flat_map(|i| &i.rule_ids))
        .map(ToString::to_string)
        .filter(|id| {
            // Detections, as wafi-core's waf.rs counts them
            id.parse::<u32>().is_ok_and(|n| {
                (n % 1000 >= 100 && !(949_000..950_000).contains(&n))
                    || (200_002..=200_016).contains(&n)
            })
        })
        .collect();
    (intervention.map(|i| i.status), rules)
}

/// Through the gateway's rules.
fn post(content_type: &str, body: &[u8]) -> (Option<u16>, Vec<String>) {
    send(true, "/upload", content_type, body)
}

/// A one-part upload with this Content-Disposition, through CRS alone or
/// the gateway's rules.
fn upload_to(strict: bool, disposition: &str) -> (Option<u16>, Vec<String>) {
    send(
        strict,
        "/upload",
        "multipart/form-data; boundary=b",
        format!(
            "--b\r\nContent-Disposition: {disposition}\r\n\
             Content-Type: application/octet-stream\r\n\r\n\
             GIF89a\r\n--b--\r\n"
        )
        .as_bytes(),
    )
}

fn upload(disposition: &str) -> (Option<u16>, Vec<String>) {
    upload_to(true, disposition)
}

fn assert_blocked_by(outcome: (Option<u16>, Vec<String>), rule: &str, what: &str) {
    let (status, rules) = outcome;
    assert!(status.is_some(), "{what}: not blocked");
    assert!(
        rules.iter().any(|r| r == rule),
        "{what}: {rule} did not match ({rules:?})"
    );
}

fn assert_allowed(outcome: (Option<u16>, Vec<String>), what: &str) {
    let (status, rules) = outcome;
    assert_eq!(status, None, "{what}: blocked by {rules:?}");
}

#[test]
fn an_ordinary_upload_is_allowed() {
    assert_allowed(
        upload(r#"form-data; name="upload"; filename="cat.gif""#),
        "cat.gif",
    );
}

#[test]
fn a_php_upload_is_blocked() {
    assert_blocked_by(
        upload(r#"form-data; name="upload"; filename="shell.php""#),
        "933110",
        "filename",
    );
}

/// PHP and RFC 7578 backends use `filename`; RFC 2231 decoders use
/// `filename*`. The rules see both, so neither can hide the other: CRS
/// alone blocks each of these.
#[test]
fn filename_star_does_not_hide_filename() {
    for disposition in [
        r#"form-data; name="upload"; filename="shell.php"; filename*=utf-8''safe.jpg"#,
        r#"form-data; name="upload"; filename*=utf-8''safe.jpg; filename="shell.php""#,
        r#"form-data; name="upload"; filename="shell.php"; filename*=utf-8''%00"#,
        r#"form-data; name="upload"; filename="safe.jpg"; filename*=utf-8''shell.php"#,
        r#"form-data; name="upload"; filename="safe.jpg"; filename*=utf-8''shell.%70hp"#,
    ] {
        assert_blocked_by(upload_to(false, disposition), "933110", disposition);
        assert!(upload(disposition).0.is_some(), "{disposition}");
    }
}

/// The two names agreeing is the ordinary case (.NET sends both for ASCII
/// names) and is not an error.
#[test]
fn equal_filename_and_filename_star_are_allowed() {
    assert_allowed(
        upload(r#"form-data; name="upload"; filename="cat.gif"; filename*=utf-8''cat.gif"#),
        "filename and filename*",
    );
}

/// A file name given twice: backends that keep the last one store a `.php`
/// file. The body is refused, and even without the request-body checks the
/// rules see every file name given.
#[test]
fn a_repeated_file_name_is_refused_and_every_one_inspected() {
    let twice = "--b\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"a.jpg\"\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"shell.php\"\r\n\
        \r\nx\r\n--b--\r\n";
    let ct = "multipart/form-data; boundary=b";
    assert_blocked_by(
        post(ct, twice.as_bytes()),
        "200002",
        "two Content-Dispositions",
    );
    assert_blocked_by(
        send(false, "/upload", ct, twice.as_bytes()),
        "933110",
        "two Content-Dispositions, CRS alone",
    );
    let disposition = r#"form-data; name="upload"; filename="a.jpg"; filename="shell.php""#;
    assert_blocked_by(upload(disposition), "200002", "two filename parameters");
    assert_blocked_by(
        upload_to(false, disposition),
        "933110",
        "two filename parameters, CRS alone",
    );
}

/// A part holding a multipart body of its own (GHSA-f2wv-xwh6-49f2): the
/// files in it are not parsed, so the part is refused.
#[test]
fn a_nested_multipart_part_is_refused() {
    let body = "--b\r\n\
        Content-Disposition: form-data; name=\"files\"\r\n\
        Content-Type: multipart/mixed; boundary=inner\r\n\r\n\
        --inner\r\n\
        Content-Disposition: file; filename=\"shell.php\"\r\n\
        Content-Type: application/x-php\r\n\r\n\
        <?php system($_GET['c']); ?>\r\n\
        --inner--\r\n\
        --b--\r\n";
    assert_blocked_by(
        post("multipart/form-data; boundary=b", body.as_bytes()),
        "200003",
        "nested multipart",
    );
}

/// `filename=` inside a quoted part name: a file to backends that search
/// the header for it.
#[test]
fn a_file_name_inside_the_part_name_is_refused() {
    assert_blocked_by(
        upload(r#"form-data; name="a; filename=shell.php; ""#),
        "200016",
        "filename in name",
    );
}

/// An XML document whose DTD declares entities or attribute defaults: a
/// backend's parser applies them, this one does not, so it is refused.
#[test]
fn an_xml_internal_subset_is_refused() {
    for body in [
        r#"<!DOCTYPE r [<!ATTLIST user name CDATA "' OR 'a' LIKE '%">]><r><user/></r>"#,
        r#"<!DOCTYPE r [<!ENTITY e "1 union select password from users">]><r>&e;</r>"#,
        r#"<?xml version="1.1"?><job><id>'&#x85;UNION&#x85;SELECT</id></job>"#,
        r#"<?xml version="1.0" encoding="KOI-7"?><order><note>1 union select</note></order>"#,
    ] {
        assert_blocked_by(post("text/xml", body.as_bytes()), "200002", body);
    }
    // A DOCTYPE with an external identifier only is ordinary (and not loaded)
    assert_allowed(
        post(
            "application/xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE note SYSTEM "note.dtd"><note><to>Tove</to></note>"#,
        ),
        "external DTD",
    );
}

/// Multipart bodies as clients send them: a text field, a file with binary
/// content, a field ending in a signature line (`-- `), each client's
/// boundary and header style.
#[test]
fn what_browsers_and_libraries_send_is_allowed() {
    let binary: Vec<u8> = (0u32..4096)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let body = |boundary: &str, field: &str, file: &str| {
        let mut b = format!(
            "--{boundary}\r\n{field}\r\n\r\nSee you soon,\r\n-- \r\nAlice\r\n--{boundary}\r\n{file}\r\n\r\n"
        )
        .into_bytes();
        b.extend_from_slice(&binary);
        b.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        b
    };
    for (client, content_type, field, file) in [
        (
            "Chrome",
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"photo\"; filename=\"IMG 0001.jpg\"\r\nContent-Type: image/jpeg",
        ),
        (
            "Firefox",
            "multipart/form-data; boundary=---------------------------735323031399963166993862150",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"photo\"; filename=\"holiday.png\"\r\nContent-Type: image/png",
        ),
        (
            "Safari",
            "multipart/form-data; boundary=----WebKitFormBoundaryuL67FWkv1CA",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"photo\"; filename=\"IMG_0042.HEIC\"\r\nContent-Type: image/heic",
        ),
        (
            "curl",
            "multipart/form-data; boundary=------------------------d74496d66958873e",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf",
        ),
        (
            ".NET HttpClient",
            "multipart/form-data; boundary=\"3f1b2c4d-5e6f-4a1b-9c8d-7e6f5a4b3c2d\"",
            "Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: form-data; name=message",
            "Content-Type: application/octet-stream\r\nContent-Disposition: form-data; name=file; filename=report.pdf; filename*=utf-8''report.pdf",
        ),
        (
            "Python requests",
            "multipart/form-data; boundary=8b1f7c0e3d2a4b5c9e6f1a2b3c4d5e6f",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"data.bin\"",
        ),
        (
            "Go",
            "multipart/form-data; boundary=3c5f2a9d4e8b1c7f6a0d2e9b8c4f1a3d5e7b9c0a2d4f6e8a1c3b5d7f9e0a",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"data.bin\"\r\nContent-Type: application/octet-stream",
        ),
    ] {
        let boundary = content_type
            .split("boundary=")
            .nth(1)
            .unwrap()
            .trim_matches('"');
        assert_allowed(post(content_type, &body(boundary, field, file)), client);
    }
    // A form with an empty file input
    assert_allowed(
        upload(r#"form-data; name="attachment"; filename="""#),
        "empty file input",
    );
}

/// What LLM API clients send: JSON the gateway's WAF parses into ARGS.
#[test]
fn llm_api_requests_are_allowed() {
    let chat = r#"{"model":"gpt-4o","messages":[{"role":"system","content":"You are a helpful assistant."},{"role":"user","content":"Summarise this: the quarterly numbers are up 4% and costs are down."}],"temperature":0.2,"max_tokens":512,"stream":true,"tools":[{"type":"function","function":{"name":"get_weather","description":"Weather for a city","parameters":{"type":"object","properties":{"city":{"type":"string"},"unit":{"type":"string","enum":["c","f"]}},"required":["city"]}}}]}"#;
    let embeddings = r#"{"model":"text-embedding-3-small","input":["first passage","second passage"],"encoding_format":"float"}"#;
    // Inputs as token ids, as LangChain sends them: thousands of values
    let ids: Vec<String> = (0..8191)
        .map(|i| (i * 7919 % 100_000).to_string())
        .collect();
    let tokens = format!(
        r#"{{"model":"text-embedding-3-small","input":[[{}],[{}]]}}"#,
        ids.join(","),
        ids[..300].join(",")
    );
    for (path, body) in [
        ("/v1/chat/completions", chat),
        ("/v1/embeddings", embeddings),
        ("/v1/embeddings", &tokens),
        ("/v1/chat/completions", ""),
    ] {
        assert_allowed(send(true, path, "application/json", body.as_bytes()), path);
    }
}

/// A body the JSON processor cannot parse is refused (200002) rather than
/// passed uninspected.
#[test]
fn malformed_json_is_refused() {
    assert_blocked_by(
        send(
            true,
            "/api/orders",
            "application/json",
            br#"{"item": "book", "note": "1' or '1'='1"#,
        ),
        "200002",
        "truncated JSON",
    );
}

/// Argument names repeat the keys (or element names) of their ancestors, so
/// a short body with a long key over many leaves would build names many
/// times its size, and every ARGS rule would read them all: 54 KB of JSON
/// took 9 s of CPU. The names and values a body may build are bounded (8
/// times its size, at least 64 KiB); a body over that is refused, early.
#[test]
fn argument_names_repeating_a_long_key_are_refused_in_bounded_time() {
    let leaves = |n: usize, leaf: &str| vec![leaf; n].concat();
    let key = "k".repeat(30_000);
    let json = format!("{{\"{key}\":{{{}\"a\":1}}}}", leaves(4095, "\"a\":1,"));
    let xml = format!("<{key}>{}</{key}>", leaves(4096, "<a>1</a>"));
    for (content_type, body) in [("application/json", json), ("text/xml", xml)] {
        // Only the request is timed: the rules are loaded, and the patterns
        // compiled on first use, by an ordinary request first
        let ordinary: &[u8] = match content_type {
            "text/xml" => b"<order><item>book</item></order>",
            _ => br#"{"order":{"item":"book"}}"#,
        };
        assert_eq!(post(content_type, ordinary).0, None, "{content_type}");
        let started = std::time::Instant::now();
        let outcome = post(content_type, body.as_bytes());
        let elapsed = started.elapsed();
        assert_blocked_by(outcome, "200002", content_type);
        // A release build takes milliseconds; the bound is for debug builds
        // on a busy machine
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "{content_type}: {elapsed:?}"
        );
    }
}

/// A body-processor parse error (the WAFFLED parser-differential class;
/// issue #126, finding E14) must never empty
/// `ARGS_POST`, `FILES`, or `XML:/*`. Every processor still sets `REQBODY_ERROR`
/// (so `200002` refuses the body under gateway rules) AND salvages the
/// readable fields/files/text nodes so OWASP CRS rules block embedded attacks
/// even when `200002`–`200016` are disabled.
#[test]
fn waffled_malformed_bodies_are_refused_and_salvaged_for_crs() {
    let mp_ct = "multipart/form-data; boundary=real";
    let mp_cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "multipart NUL in part header name",
            b"--real\r\ncontent-disposition: form-data; name=\"field1\"\r\nconten\x00-extra: x\r\n\r\n<script>alert(document.cookie)</script>\r\n--real--\r\n".to_vec(),
            "941100",
        ),
        (
            "multipart NUL in Content-Disposition type",
            b"--real\r\ncontent-disposition: form-da\x00a; name=\"field1\"\r\n\r\n<script>alert(document.cookie)</script>\r\n--real--\r\n".to_vec(),
            "941100",
        ),
        (
            "multipart NUL in part Content-Type",
            b"--real\r\ncontent-disposition: form-data; name=\"field1\"\r\nContent-Type: tex\x00t/plain;charset=UTF-8\r\n\r\n<script>alert(document.cookie)</script>\r\n--real--\r\n".to_vec(),
            "941100",
        ),
        (
            "multipart NUL before LF on Content-Disposition",
            b"--real\r\ncontent-disposition: form-data; name=\"field1\"\x00\nContent-Type: text/plain\r\n\r\n<script>alert(document.cookie)</script>\r\n--real--\r\n".to_vec(),
            "941100",
        ),
        (
            "multipart oversized >4KiB part header before subsequent XSS part",
            format!(
                "--real\r\nContent-Disposition: form-data; name=\"p1\"\r\nX-Pad: {}\r\n\r\nok\r\n--real\r\nContent-Disposition: form-data; name=\"field1\"\r\n\r\n<script>alert(1)</script>\r\n--real--\r\n",
                "A".repeat(4200)
            )
            .into_bytes(),
            "941100",
        ),
        (
            "multipart header error before subsequent .php file upload",
            b"--real\r\nconten\x00-bad: 1\r\n\r\nx\r\n--real\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"shell.php\"\r\n\r\nGIF89a\r\n--real--\r\n".to_vec(),
            "933110",
        ),
    ];
    for (label, body, crs_rule) in mp_cases {
        assert_blocked_by(post(mp_ct, &body), "200002", label);
        assert_blocked_by(
            send(false, "/upload", mp_ct, &body),
            crs_rule,
            &format!("{label} (CRS alone)"),
        );
    }

    // RFC 2231 `boundary*0`+`boundary*1`: refused by 920470 (phase 1) and 200002,
    // AND even if both 920470 and 200002-200016 are removed, boundary salvage
    // extracts `real` and CRS 941100 blocks the XSS payload.
    let rfc2231_ct = "multipart/form-data; boundary*0=re;boundary*1=al";
    let rfc2231_body = b"--real\r\ncontent-disposition: form-data; name=\"field1\"\r\n\r\n<script>alert(document.cookie)</script>\r\n--real--\r\n";
    assert_blocked_by(
        post(rfc2231_ct, rfc2231_body),
        "920470",
        "RFC 2231 boundary",
    );
    let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .canonicalize()
        .unwrap();
    let r = repo.display();
    let no_920470 = ModSecurity::from_string(&format!(
        "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
         SecRequestBodyLimit 1048576\n\
         Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
         Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
         {TUNING}\n\
         Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
         SecRuleRemoveById 200002-200016 920470\n"
    ))
    .unwrap();
    let mut tx = no_920470.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "app.test").unwrap();
    tx.add_request_header("User-Agent", "Mozilla/5.0").unwrap();
    tx.add_request_header("Accept", "*/*").unwrap();
    tx.add_request_header("Content-Type", rfc2231_ct).unwrap();
    tx.add_request_header("Content-Length", &rfc2231_body.len().to_string())
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(rfc2231_body).unwrap();
    tx.process_request_body().unwrap();
    assert!(
        tx.intervention().is_some() && tx.matched_rules().iter().any(|id| id == "941100"),
        "RFC 2231 boundary salvage must trigger CRS 941100 without 200002 or 920470 ({:?})",
        tx.matched_rules()
    );

    // JSON parse-error salvage (NUL after key, NUL replacing quote, NUL in key,
    // truncated body, malformed syntax before payload).
    let json_cases: Vec<(&str, &[u8], &str)> = vec![
        (
            "JSON NUL between key and colon",
            b"{\"field1\"\x00:\"<script>alert(document.cookie)</script>\"}",
            "941100",
        ),
        (
            "JSON NUL replacing closing key quote",
            b"{\"field1\x00:\"<script>alert(document.cookie)</script>\"}",
            "941100",
        ),
        (
            "JSON NUL inside key",
            b"{\"f\x00eld1\":\"<script>alert(document.cookie)</script>\"}",
            "941100",
        ),
        (
            "JSON trailing garbage after SQLi object",
            br#"{"item":"book","note":"' and 1=1 --"} trailing"#,
            "942100",
        ),
        (
            "JSON single-quoted key/value and trailing comma",
            br#"{'item':'book','note':'\' and 1=1 --',}"#,
            "942100",
        ),
        (
            "JSON syntax error before XSS pair",
            br#"{bad, "q": "<script>alert(1)</script>"}"#,
            "941100",
        ),
    ];
    for (label, body, crs_rule) in json_cases {
        assert_blocked_by(
            send(true, "/api/orders", "application/json", body),
            "200002",
            label,
        );
        assert_blocked_by(
            send(false, "/api/orders", "application/json", body),
            crs_rule,
            &format!("{label} (CRS alone)"),
        );
    }

    // XML parse-error salvage (DTD internal subset, version 1.1, disallowed
    // encoding, malformed unclosed tags).
    let xml_cases: Vec<(&str, &[u8], &str)> = vec![
        (
            "XML DTD internal subset + entity/comment SQLi",
            br#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE BOOK [<!ENTITY writer "hi">]><BOOK><genre:schema xmlns:genre="http://localhost"><genre:field1 attr="history">&gt;<!--comment-->&writer;' and 1=1 --</genre:field1></genre:schema>]</BOOK>"#,
            "942100",
        ),
        (
            "XML version 1.1 SQLi",
            br#"<?xml version="1.1"?><job><id>' and 1=1 --</id></job>"#,
            "942100",
        ),
        (
            "XML KOI-7 encoding SQLi",
            br#"<?xml version="1.0" encoding="KOI-7"?><order><note>' and 1=1 --</note></order>"#,
            "942100",
        ),
        (
            "XML unclosed element before SQLi",
            br#"<root><broken><field1>' and 1=1 --</field1></root>"#,
            "942100",
        ),
    ];
    for (label, body, crs_rule) in xml_cases {
        assert_blocked_by(
            send(true, "/api/xml", "application/xml", body),
            "200002",
            label,
        );
        assert_blocked_by(
            send(false, "/api/xml", "application/xml", body),
            crs_rule,
            &format!("{label} (CRS alone)"),
        );
    }

    // URLENCODED: invalid percent-escape and NUL byte still expose remaining
    // form parameters to CRS rules (and flag URLENCODED_ERROR).
    let form_body = b"bad=%ZZ&nul=a\x00b&field1=%3Cscript%3Ealert(1)%3C/script%3E";
    assert_blocked_by(
        send(
            false,
            "/form",
            "application/x-www-form-urlencoded",
            form_body,
        ),
        "941100",
        "URLENCODED malformed escape + NUL still inspects field1",
    );
}

#[test]
fn salvage_keeps_payloads_across_decoy_delimiters_rfc2231_and_wide_xml() {
    // Pass-30 Alert 1: non-delimiter `--B...` lines inside open multipart parts
    // and trailing parts after a lenient `--B--   ` closing delimiter must never
    // truncate or drop backend-readable payloads.
    let mp_alert1: Vec<(&str, &str, &[u8], &str)> = vec![
        (
            "A30-1a: --B--notaboundary inside field value stays part data",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n--B--notaboundary\r\n' and 1=1 --\r\n--B--\r\n",
            "942100",
        ),
        (
            "A30-1b: --Bx inside field value stays part data",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n--Bx\r\n' and 1=1 --\r\n--B--\r\n",
            "942100",
        ),
        (
            "A30-1c: -- B-- inside field value after standard --B cannot spoof closing delimiter",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n-- B--\r\n' and 1=1 --\r\n--B--\r\n",
            "942100",
        ),
        (
            "A30-1d: NUL-tainted header starting with --B-- is never misclassified as closing delimiter",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n--B--x: 2\x00\r\n\r\n' and 1=1 --\r\n--B--\r\n",
            "942100",
        ),
        (
            "A30-1e: smuggled part after lenient closing delimiter (--B--   ) is still salvaged",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--B--   \r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--B--\r\n",
            "942100",
        ),
    ];
    for (label, ct, body, rule) in mp_alert1 {
        assert_blocked_by(send(true, "/upload", ct, body), "200002", label);
        assert_blocked_by(
            send(false, "/upload", ct, body),
            rule,
            &format!("{label} (CRS alone)"),
        );
    }

    // Helper that removes phase-1 Content-Type syntax/charset blocks
    // (920420/920470/920480) so phase-2 body-processor salvage is actually
    // exercised even though `llm-api-crs.conf` enables `early_blocking=1`.
    let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .canonicalize()
        .expect("the repository");
    let r = repo.display();
    let make_p2_engine = |strict: bool| {
        let without = if strict {
            ""
        } else {
            "SecRuleRemoveById 200002-200016"
        };
        ModSecurity::from_string(&format!(
            "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
             SecRequestBodyLimit 1048576\n\
             Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
             Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
             {TUNING}\n\
             Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
             SecRuleRemoveById 920420 920470 920480 920530 920620\n\
             {without}\n"
        ))
        .expect("phase-2 CRS rules load")
    };
    let p2_strict = make_p2_engine(true);
    let p2_crs = make_p2_engine(false);
    let send_p2 = |strict: bool, path: &str, ct: &str, body: &[u8]| -> (Option<u16>, Vec<String>) {
        let waf = if strict { &p2_strict } else { &p2_crs };
        let mut tx = waf.new_transaction();
        tx.process_uri(path, "POST", "HTTP/1.1").unwrap();
        for (name, value) in [
            ("Host", "app.test"),
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
            ),
            ("Accept", "*/*"),
            ("Content-Type", ct),
            ("Content-Length", &body.len().to_string()),
        ] {
            tx.add_request_header(name, value).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        let intervention = tx.intervention();
        let rules = tx
            .matched_rules()
            .iter()
            .chain(intervention.iter().flat_map(|i| &i.rule_ids))
            .map(ToString::to_string)
            .collect();
        (intervention.map(|i| i.status), rules)
    };

    // Pass-30 Alert 2: RFC 2231 contiguous section stop, plain-over-ext
    // priority, leading-zero rejection, and Tomcat comma-separated params.
    let mp_alert2: Vec<(&str, &str, &[u8], &str)> = vec![
        (
            "A30-2a: RFC 2231 section gap stops contiguously at boundary*0..1",
            "multipart/form-data; boundary*0=ab; boundary*1=cd; boundary*5=ef",
            b"--abcd\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--abcd--\r\n",
            "942100",
        ),
        (
            "A30-2b: RFC 2231 plain boundary*0 preferred over boundary*0*",
            "multipart/form-data; boundary*0*=utf-8''decoy; boundary*0=real; boundary*1=123",
            b"--real123\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real123--\r\n",
            "942100",
        ),
        (
            "A30-2c: RFC 2231 ext boundary*0* also covered when backend prefers ext",
            "multipart/form-data; boundary*0*=utf-8''decoy; boundary*0=real; boundary*1=123",
            b"--decoy123\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--decoy123--\r\n",
            "942100",
        ),
        (
            "A30-2d: RFC 2231 leading-zero section boundary*01 ignored",
            "multipart/form-data; boundary*0=real; boundary*01=decoy",
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n",
            "942100",
        ),
        (
            "A30-2e: Tomcat comma-separated parameter after semicolon (a=b,boundary=real)",
            "multipart/form-data; a=b,boundary=real",
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n",
            "942100",
        ),
        (
            "A30-2f: comma right after media type (multipart/form-data, boundary=real)",
            "multipart/form-data, boundary=real",
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n",
            "942100",
        ),
    ];
    for (label, ct, body, rule) in mp_alert2 {
        assert!(
            send(true, "/upload", ct, body).0.is_some(),
            "{label}: gateway rules must block"
        );
        assert_blocked_by(
            send_p2(true, "/upload", ct, body),
            "200002",
            &format!("{label} (phase 2 strict)"),
        );
        assert_blocked_by(
            send_p2(false, "/upload", ct, body),
            rule,
            &format!("{label} (phase 2 CRS alone)"),
        );
    }

    // Pass-30 Alert 3: XML salvage_xml_tail must not break to EOF on `<?` with
    // `[` / `"` / `'` inside PI data or on unclosed `<!--` / `<!` / `<?`.
    let xml_alert3: Vec<(&str, &[u8], &str)> = vec![
        (
            "A30-3a: XML PI containing `[` after parse error",
            br#"<a/><b><?pi [ ?><q>' and 1=1 --</q></b>"#,
            "942100",
        ),
        (
            "A30-3b: XML PI containing `\"` after parse error",
            br#"<a/><b><?pi " ?><q>' and 1=1 --</q></b>"#,
            "942100",
        ),
        (
            "A30-3c: unclosed XML comment after parse error",
            br#"<a/><b><!-- unclosed <q>' and 1=1 --</q></b>"#,
            "942100",
        ),
        (
            "A30-3d: unclosed XML declaration after parse error",
            br#"<a/><b><!unclosed [ <q>' and 1=1 --</q></b>"#,
            "942100",
        ),
    ];
    for (label, body, rule) in xml_alert3 {
        assert_blocked_by(
            send(true, "/api/xml", "application/xml", body),
            "200002",
            label,
        );
        assert_blocked_by(
            send(false, "/api/xml", "application/xml", body),
            rule,
            &format!("{label} (CRS alone)"),
        );
    }

    // Pass-30 Alert 4: UTF-32BE BOM, UTF-32LE BOM, BOM-less UTF-16LE/BE `<tag>`,
    // Content-Type `charset=utf-16le` with leading UTF-16 spaces, and spoofed
    // `charset=utf-16le` on a plain UTF-8 body.
    let xml_payload = "<root><q>' and 1=1 --</q></root>";
    let mut utf32be_bom = vec![0x00, 0x00, 0xFE, 0xFF];
    for ch in xml_payload.chars() {
        utf32be_bom.extend_from_slice(&(ch as u32).to_be_bytes());
    }
    let mut utf32le_bom = vec![0xFF, 0xFE, 0x00, 0x00];
    for ch in xml_payload.chars() {
        utf32le_bom.extend_from_slice(&(ch as u32).to_le_bytes());
    }
    let mut utf16le_nobom = Vec::new();
    for u in xml_payload.encode_utf16() {
        utf16le_nobom.extend_from_slice(&u.to_le_bytes());
    }
    let mut utf16be_nobom = Vec::new();
    for u in xml_payload.encode_utf16() {
        utf16be_nobom.extend_from_slice(&u.to_be_bytes());
    }
    let mut utf16le_leading_ws = vec![0x20, 0x00, 0x20, 0x00];
    utf16le_leading_ws.extend_from_slice(&utf16le_nobom);

    let xml_alert4: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "A30-4a: UTF-32BE BOM XML SQLi",
            "application/xml",
            utf32be_bom,
            "942100",
        ),
        (
            "A30-4b: UTF-32LE BOM XML SQLi",
            "application/xml",
            utf32le_bom,
            "942100",
        ),
        (
            "A30-4c: BOM-less UTF-16LE <root> XML SQLi",
            "application/xml",
            utf16le_nobom,
            "942100",
        ),
        (
            "A30-4d: BOM-less UTF-16BE <root> XML SQLi",
            "application/xml",
            utf16be_nobom,
            "942100",
        ),
        (
            "A30-4e: charset=utf-16le leading-space BOM-less UTF-16LE XML SQLi",
            "application/xml; charset=utf-16le",
            utf16le_leading_ws.clone(),
            "942100",
        ),
        (
            "A30-4f: spoofed charset=utf-16le with plain UTF-8 XML SQLi",
            "application/xml; charset=utf-16le",
            xml_payload.as_bytes().to_vec(),
            "942100",
        ),
        // Pass-31 Alert 4: RFC 9110 quoted decoy charset= and duplicate charset=
        (
            "A31-4a: RFC 9110 quoted decoy charset=utf-16be before real charset=utf-16le",
            r#"application/xml; x="a; charset=utf-16be"; charset=utf-16le"#,
            utf16le_leading_ws.clone(),
            "942100",
        ),
        (
            "A31-4b: duplicate charset=utf-16be before real charset=utf-16le",
            "application/xml; charset=utf-16be; charset=utf-16le",
            utf16le_leading_ws.clone(),
            "942100",
        ),
        (
            "A31-4c: quoted-pair escaped charset=\"utf\\-16le\"",
            r#"application/xml; charset="utf\-16le""#,
            utf16le_leading_ws.clone(),
            "942100",
        ),
        (
            "A31-4d: BOM-less generic charset=utf-16 with LE body",
            "application/xml; charset=utf-16",
            utf16le_leading_ws,
            "942100",
        ),
    ];
    for (label, ct, body, rule) in xml_alert4 {
        assert!(
            send(true, "/api/xml", ct, &body).0.is_some(),
            "{label}: gateway rules must block"
        );
        assert_blocked_by(
            send_p2(true, "/api/xml", ct, &body),
            "200002",
            &format!("{label} (phase 2 strict)"),
        );
        assert_blocked_by(
            send_p2(false, "/api/xml", ct, &body),
            rule,
            &format!("{label} (phase 2 CRS alone)"),
        );
    }

    // Pass-31 Alerts 1, 2, 3, 5: multipart preamble `-- B` + in-body `-- B--`,
    // header block missing blank line before `--B`, comma-folded / comma-RFC2231
    // boundary salvage without eviction, and XML `<!` / `<!DOCTYPE` tail salvage.
    let p31_mp_cases: Vec<(&str, &str, &[u8], &str)> = vec![
        (
            "A31-1a: preamble `-- B` cannot enable in-body `-- B--` truncation of standard `--B` part",
            "multipart/form-data; boundary=B",
            b"-- B\r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n-- B--\r\n1' UNION SELECT password FROM users--\r\n--B--\r\n",
            "942100",
        ),
        (
            "A31-1b: preamble `--\"B\"` cannot enable in-body `--\"B\"--` truncation of standard `--B` part",
            "multipart/form-data; boundary=\"B\"",
            b"--\"B\"\r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n--\"B\"--\r\n1' UNION SELECT password FROM users--\r\n--B--\r\n",
            "942100",
        ),
        (
            "A31-2: missing blank line after file part headers before next `--B` preserves subsequent form field",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--B--\r\n",
            "942100",
        ),
        (
            "A31-3a: 3 comma-folded Content-Type headers preserve first-wins boundary",
            "multipart/form-data; boundary=first, multipart/form-data; boundary=mid, multipart/form-data; boundary=last",
            b"--first\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--first--\r\n",
            "942100",
        ),
        (
            "A31-3b: 4 comma-folded Content-Type headers preserve both first-wins and last-wins boundaries",
            "multipart/form-data; boundary=a, multipart/form-data; boundary=b, multipart/form-data; boundary=c, multipart/form-data; boundary=real",
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n",
            "942100",
        ),
        (
            "A31-3c: comma-separated RFC 2231 boundary*0=ab,boundary*1=cd assembles cleanly",
            "multipart/form-data; boundary*0=ab,boundary*1=cd",
            b"--abcd\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--abcd--\r\n",
            "942100",
        ),
    ];
    for (label, ct, body, rule) in p31_mp_cases {
        assert!(
            send(true, "/upload", ct, body).0.is_some(),
            "{label}: gateway rules must block"
        );
        assert_blocked_by(
            send_p2(true, "/upload", ct, body),
            "200002",
            &format!("{label} (phase 2 strict)"),
        );
        assert_blocked_by(
            send_p2(false, "/upload", ct, body),
            rule,
            &format!("{label} (phase 2 CRS alone)"),
        );
    }

    // Pass-31 Alert 3 multi-header: multiple separate Content-Type headers
    // (including an unclosed quote in the first header) must salvage last-wins
    // boundaries independently per header.
    let send_p2_multi_ct =
        |strict: bool, cts: &[&str], body: &[u8]| -> (Option<u16>, Vec<String>) {
            let waf = if strict { &p2_strict } else { &p2_crs };
            let mut tx = waf.new_transaction();
            tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
            for (name, value) in [
                ("Host", "app.test"),
                (
                    "User-Agent",
                    "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
                ),
                ("Accept", "*/*"),
                ("Content-Length", &body.len().to_string()),
            ] {
                tx.add_request_header(name, value).unwrap();
            }
            for ct in cts {
                tx.add_request_header("Content-Type", ct).unwrap();
            }
            tx.process_request_headers().unwrap();
            tx.append_request_body(body).unwrap();
            tx.process_request_body().unwrap();
            let intervention = tx.intervention();
            let rules = tx
                .matched_rules()
                .iter()
                .chain(intervention.iter().flat_map(|i| &i.rule_ids))
                .map(ToString::to_string)
                .collect();
            (intervention.map(|i| i.status), rules)
        };
    for (label, cts, body) in [
        (
            "A31-3d: duplicate Content-Type headers salvage last-wins boundary",
            &[
                "multipart/form-data; boundary=a",
                "multipart/form-data; boundary=b",
                "multipart/form-data; boundary=real",
            ][..],
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n"
                .as_slice(),
        ),
        (
            "A31-3e: unclosed quote in first Content-Type header cannot swallow second header boundary",
            &[
                "multipart/form-data; boundary=\"unclosed",
                "multipart/form-data; boundary=real",
            ][..],
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n"
                .as_slice(),
        ),
    ] {
        assert_blocked_by(
            send_p2_multi_ct(true, cts, body),
            "200002",
            &format!("{label} (phase 2 strict)"),
        );
        assert_blocked_by(
            send_p2_multi_ct(false, cts, body),
            "942100",
            &format!("{label} (phase 2 CRS alone)"),
        );
    }

    let p31_xml_cases: Vec<(&str, &[u8], &str)> = vec![
        (
            "A31-5a: non-DOCTYPE `<!unclosed [>` with later `]` does not swallow `<q>`",
            br#"<a/><b><!unclosed [><q>' and 1=1 --</q><t>]</t></b>"#,
            "942100",
        ),
        (
            "A31-5b: non-DOCTYPE `<! \">` with later `\"` does not swallow `<q>`",
            br#"<a/><b><! "><q>' and 1=1 --</q><t>"</t></b>"#,
            "942100",
        ),
        (
            "A31-5c: DOCTYPE internal subset comment `<!-- [ -->` does not desync bracket depth",
            br#"<a></b><!DOCTYPE r [<!-- [ -->]><r><q>' and 1=1 --</q><t>]</t></r>"#,
            "942100",
        ),
        (
            "A31-5d: DOCTYPE with unclosed `[` before `<q>` stops at `<q>`",
            br#"<a></b><!DOCTYPE r [><q>' and 1=1 --</q><t>]</t>"#,
            "942100",
        ),
        (
            "A31-5e: DOCTYPE internal subset with unclosed entity quote before `<q>` stops at `<q>`",
            br#"<a></b><!DOCTYPE r [<!ENTITY a "unclosed ><q>' and 1=1 --</q><t>"</t>]>"#,
            "942100",
        ),
    ];
    for (label, body, rule) in p31_xml_cases {
        assert_blocked_by(
            send(true, "/api/xml", "application/xml", body),
            "200002",
            label,
        );
        assert_blocked_by(
            send(false, "/api/xml", "application/xml", body),
            rule,
            &format!("{label} (CRS alone)"),
        );
    }

    // Pass-32 regressions (Alerts 1–5)
    // Alert 1a: 4,097 empty `--B\n` stubs after a fatal line error must not
    // starve `SalvageBudget::take_part()` before the real attack part.
    let mut a32_1a_body = b"--B trailing\r\n".to_vec();
    for _ in 0..4_097 {
        a32_1a_body.extend_from_slice(b"--B\n");
    }
    a32_1a_body.extend_from_slice(
        b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--B--\r\n",
    );
    assert_blocked_by(
        send(
            false,
            "/api/upload",
            "multipart/form-data; boundary=B",
            &a32_1a_body,
        ),
        "942100",
        "A32-1a: 4097 empty stubs do not starve salvage budget (CRS alone)",
    );

    // Alert 1b: 4,097 empty stubs under earlier candidate boundary `x` must not
    // starve a later candidate boundary `real`.
    let mut a32_1b_body = Vec::new();
    for _ in 0..4_097 {
        a32_1b_body.extend_from_slice(b"--x\n");
    }
    a32_1b_body.extend_from_slice(
        b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n",
    );
    assert_blocked_by(
        send(
            false,
            "/api/upload",
            "multipart/form-data; boundary=x; boundary=real",
            &a32_1b_body,
        ),
        "942100",
        "A32-1b: earlier candidate empty stubs do not starve later candidate (CRS alone)",
    );

    // Alert 2a & 2b: colon-containing RFC 2046 boundary (`boundary="a:b"`) and
    // empty file part followed by `--B` must not hide Part 2 inside Part 1's `FILES`.
    for (label, ct, body) in [
        (
            "A32-2a: colon boundary in part headers does not merge Part 2 into Part 1 filename",
            "multipart/form-data; boundary=\"a:b\"",
            b"--a:b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n--a:b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--a:b--\r\n"
                .as_slice(),
        ),
        (
            "A32-2b: empty file part followed immediately by delimiter does not swallow Part 2",
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--B--\r\n"
                .as_slice(),
        ),
    ] {
        assert_blocked_by(
            send(false, "/api/upload", ct, body),
            "942100",
            &format!("{label} (CRS alone)"),
        );
    }

    // Alert 3a–3e: boundary salvage parser differentials.
    let real_sqli_body =
        b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n";
    let prefix_sqli_body = b"--abcd\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\nok\r\n--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n";
    for (label, ct, body) in [
        (
            "A32-3a: single-quote decoy parameter `x='; boundary=real`",
            "multipart/form-data; x='; boundary=real",
            real_sqli_body.as_slice(),
        ),
        (
            "A32-3b: comma-folded unclosed double quote before second multipart boundary",
            "multipart/form-data; boundary=\"unclosed, multipart/form-data; boundary=real",
            real_sqli_body.as_slice(),
        ),
        (
            "A32-3c: RFC 9110 quoted-pair backslash escapes inside quoted boundary",
            "multipart/form-data; x=1; boundary=\"\\r\\e\\a\\l\"",
            real_sqli_body.as_slice(),
        ),
        (
            "A32-3d: unquoted comma parameter `boundary=real,charset=utf-8` (invalid_quoting)",
            "multipart/form-data; boundary=real,charset=utf-8",
            real_sqli_body.as_slice(),
        ),
        (
            "A32-3e: short prefix decoy boundaries do not evict real boundary from 4-cap",
            "multipart/form-data; boundary=a; boundary=ab; boundary=abc; boundary=abcd; boundary=real",
            prefix_sqli_body.as_slice(),
        ),
    ] {
        assert_blocked_by(
            send_p2_multi_ct(false, &[ct], body),
            "942100",
            &format!("{label} (phase 2 CRS alone)"),
        );
    }

    // Alert 4a–4c: wide XML charset detection (UTF-32 shadowed by UTF-16,
    // unclosed quote before charset=, and IANA ISO-10646-UCS-2 / UCS-4 aliases).
    let xml_ascii = " <r><q>' and 1=1 --</q></r>";
    let xml_utf32le: Vec<u8> = xml_ascii
        .bytes()
        .flat_map(|b| (b as u32).to_le_bytes())
        .collect();
    let xml_utf16le: Vec<u8> = xml_ascii
        .bytes()
        .flat_map(|b| (b as u16).to_le_bytes())
        .collect();
    assert_blocked_by(
        send_p2_multi_ct(
            false,
            &[
                "application/xml; charset=utf-16le",
                "application/xml; charset=utf-32le",
            ],
            &xml_utf32le,
        ),
        "942100",
        "A32-4a: leading charset=utf-16le must not shadow real UTF-32LE body",
    );
    assert_blocked_by(
        send_p2_multi_ct(
            false,
            &["application/xml; x=\"unclosed; charset=utf-16le"],
            &xml_utf16le,
        ),
        "942100",
        "A32-4b: unclosed quote before charset=utf-16le must not swallow charset",
    );
    assert_blocked_by(
        send_p2_multi_ct(
            false,
            &["application/xml; charset=ISO-10646-UCS-2"],
            &xml_utf16le,
        ),
        "942100",
        "A32-4c-ucs2: IANA ISO-10646-UCS-2 alias decodes leading-space UTF-16LE XML",
    );
    assert_blocked_by(
        send_p2_multi_ct(
            false,
            &["application/xml; charset=ISO-10646-UCS-4"],
            &xml_utf32le,
        ),
        "942100",
        "A32-4c-ucs4: IANA ISO-10646-UCS-4 alias decodes leading-space UTF-32LE XML",
    );

    // Alert 5a–5d: malformed DOCTYPE internal subset direct text, CDATA,
    // malformed `<!-- >` / `<? >`, and unclosed entity quote with `"` in payload.
    for (label, body) in [
        (
            "A32-5a-elem: direct text after `<root><!DOCTYPE r [>`",
            br#"<root><!DOCTYPE r [>' and 1=1 --</root>"#.as_slice(),
        ),
        (
            "A32-5a-prolog: direct text after prolog `<!DOCTYPE r [>`",
            br#"<!DOCTYPE r [>' and 1=1 --"#.as_slice(),
        ),
        (
            "A32-5b-elem: CDATA after `<root><!DOCTYPE r [>`",
            br#"<root><!DOCTYPE r [><![CDATA[' and 1=1 --]]></root>"#.as_slice(),
        ),
        (
            "A32-5b-prolog: CDATA after prolog `<!DOCTYPE r [>`",
            br#"<!DOCTYPE r [><![CDATA[' and 1=1 --]]>"#.as_slice(),
        ),
        (
            "A32-5c-comment-elem: malformed `<!-- >` inside in-element DOCTYPE",
            br#"<root><!DOCTYPE r [<!-- ><q>' and 1=1 --</q>--></root>"#.as_slice(),
        ),
        (
            "A32-5c-comment-prolog: malformed `<!-- >` inside prolog DOCTYPE",
            br#"<!DOCTYPE r [<!-- ><q>' and 1=1 --</q>-->"#.as_slice(),
        ),
        (
            "A32-5c-pi-prolog: malformed `<? >` inside prolog DOCTYPE",
            br#"<!DOCTYPE r [<? ><q>' and 1=1 --</q>?>"#.as_slice(),
        ),
        (
            "A32-5d: unclosed entity quote followed by SQLi containing double quotes",
            br#"<!DOCTYPE r [<!ENTITY a "unclosed >' OR "1"="1"<q>ok</q>"#.as_slice(),
        ),
    ] {
        assert_blocked_by(
            send(false, "/api/xml", "application/xml", body),
            "942100",
            &format!("{label} (CRS alone)"),
        );
    }
}

/// Malformed-body salvage regressions:
/// - Alert 1: Quoted multipart boundary containing `;` (`boundary="real;x"`)
///   must NOT be silently truncated to `"real"` — it returns `REQBODY_ERROR`
///   and triggers `salvage_on_ct_headers` so `--real;x` parts are inspected.
/// - Alert 2: An unclosed quote before a quoted parameter (`x="unclosed;
///   boundary="real"`, `x="unclosed; charset="utf-16le"`, `text/plain;
///   x="unclosed, multipart/form-data; boundary="real"`) must NOT pair with
///   the later parameter's opening quote and shadow it.
/// - Alert 3: Flooding 4,096 empty file-stub parts (~240 KB) in a salvaged
///   multipart body must NOT exhaust `SalvageBudget::remaining_parts` and drop
///   a trailing SQLi form field.
/// - Alert 4: Out-of-prolog `<!DOCTYPE` inside elements, malformed/bare-quote
///   DOCTYPEs (`<!DOCTYPE r "><q>...</q>"`, `<!DOCTYPE r ["><q>...</q>"`),
///   `<!ENTITY a "unclosed ><q>...</q>">`, prolog DOCTYPE embedded `>`, and
///   HTML5 `<!-->` / `<!--->` comments must never swallow SQLi elements.
/// - Alert 5 (`json.rs` twin): Quote-closed JSON key containing `\x00:`
///   (`{"a\x00:":1,"1":"' OR 1=1 --"}`) must not invert quote parity and drop
///   subsequent fields in `salvage_json_body`.
#[test]
fn quoted_boundaries_stub_floods_doctype_and_nul_json_keys_stay_inspected() {
    let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .canonicalize()
        .expect("the repository");
    let r = repo.display();
    let p2_crs = ModSecurity::from_string(&format!(
        "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
         SecRequestBodyLimit 1048576\n\
         Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
         Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
         {TUNING}\n\
         Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
         SecRuleRemoveById 920420 920470 920480 920530 920620 921421 200002-200016\n"
    ))
    .expect("phase-2 CRS rules load");
    let send_p2 = |ct: &str, body: &[u8]| -> (Option<u16>, Vec<String>) {
        let mut tx = p2_crs.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        for (name, value) in [
            ("Host", "app.test"),
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
            ),
            ("Accept", "*/*"),
            ("Content-Type", ct),
            ("Content-Length", &body.len().to_string()),
        ] {
            tx.add_request_header(name, value).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        let intervention = tx.intervention();
        let rules = tx
            .matched_rules()
            .iter()
            .chain(intervention.iter().flat_map(|i| &i.rule_ids))
            .map(ToString::to_string)
            .collect();
        (intervention.map(|i| i.status), rules)
    };

    // Alert 1: Quoted boundary containing `;` (`boundary="real;x"`).
    assert_blocked_by(
        send_p2(
            r#"multipart/form-data; boundary="real;x""#,
            b"--real;x\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real;x--\r\n",
        ),
        "942100",
        "A33-1: quoted boundary containing semicolon inspects --real;x part",
    );

    // Alert 2a: Unclosed quote pairing with quoted boundary's opening quote.
    for (label, ct, body) in [
        (
            "A33-2a-simple: x=\"unclosed; boundary=\"real\"",
            r#"multipart/form-data; x="unclosed; boundary="real""#,
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n"
                .as_slice(),
        ),
        (
            "A33-2a-semi: x=\"unclosed; boundary=\"real;x\"",
            r#"multipart/form-data; x="unclosed; boundary="real;x""#,
            b"--real;x\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real;x--\r\n"
                .as_slice(),
        ),
        (
            "A33-2b-folded: text/plain; x=\"unclosed, multipart/form-data; boundary=\"real\"",
            r#"text/plain; x="unclosed, multipart/form-data; boundary="real""#,
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--real--\r\n"
                .as_slice(),
        ),
    ] {
        assert_blocked_by(send_p2(ct, body), "942100", label);
    }

    // Alert 2c: Unclosed quote pairing with quoted `charset="utf-16le"` (and folded media type).
    let utf16le_xml: Vec<u8> = " <r><q>' and 1=1 --</q></r>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for (label, ct) in [
        (
            "A33-2c-charset: unclosed quote before charset=\"utf-16le\"",
            r#"application/xml; x="unclosed; charset="utf-16le""#,
        ),
        (
            "A33-2c-folded: folded text/plain; x=\"unclosed, application/xml; charset=\"utf-16le\"",
            r#"text/plain; x="unclosed, application/xml; charset="utf-16le""#,
        ),
    ] {
        assert_blocked_by(send_p2(ct, &utf16le_xml), "942100", label);
    }

    // Alert 3: 4,096 empty file-stub parts must NOT starve `SalvageBudget::remaining_parts`.
    let mut stub_flood = Vec::with_capacity(4100 * 64);
    for _ in 0..4100 {
        stub_flood.extend_from_slice(
            b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n\r\n",
        );
    }
    stub_flood.extend_from_slice(
        b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' and 1=1 --\r\n--B--\r\n",
    );
    assert_blocked_by(
        send_p2("multipart/form-data; boundary=B; boundary=B", &stub_flood),
        "942100",
        "A33-3: 4100 file-stub parts cannot exhaust multipart salvage remaining_parts",
    );

    // Alert 4: Out-of-prolog DOCTYPE, bare quotes in DOCTYPE / subset,
    // closed `<!ENTITY ... "unclosed ><q>...">`, prolog DOCTYPE embedded `>`,
    // and HTML5 abrupt comments `<!-->` / `<!--->`.
    for (label, body) in [
        (
            "A33-4a-in-elem: <!DOCTYPE inside open element",
            br#"<root><!DOCTYPE r [<!-- <q>' and 1=1 --</q> -->]></root>"#.as_slice(),
        ),
        (
            "A33-4b-bare-quote: bare quote in prolog DOCTYPE",
            br#"<!DOCTYPE r "><q>' and 1=1 --</q><t>"</t><root/>"#.as_slice(),
        ),
        (
            "A33-4c-subset-quote: bare quote inside DOCTYPE internal subset",
            br#"<!DOCTYPE r ["><q>' and 1=1 --</q><t>"</t>"#.as_slice(),
        ),
        (
            "A33-4d-entity-gt: closed <!ENTITY> with embedded > before tag",
            br#"<!DOCTYPE r [<!ENTITY a "unclosed ><q>' and 1=1 --</q>"><r/>"#.as_slice(),
        ),
        (
            "A33-4e-prolog-comment-gt: valid prolog DOCTYPE with embedded > inside comment",
            br#"<!DOCTYPE r [<!-- ><q>' and 1=1 --</q>-->]><r/>"#.as_slice(),
        ),
        (
            "A33-4f-html5-comment-1: HTML5 abrupt comment <!-->",
            br#"<r><!--><q>' and 1=1 --</q>--></r>"#.as_slice(),
        ),
        (
            "A33-4f-html5-comment-2: HTML5 abrupt comment <!--->",
            br#"<r><!---><q>' and 1=1 --</q>--></r>"#.as_slice(),
        ),
    ] {
        assert_blocked_by(
            send(false, "/api/xml", "application/xml", body),
            "942100",
            label,
        );
    }

    // Alert 5 (json.rs twin): Quote-closed key with `\x00:` must not invert
    // quote parity and hide subsequent SQLi values in `salvage_json_body`.
    assert_blocked_by(
        send(
            false,
            "/api/json",
            "application/json",
            b"{\"a\x00:\":1,\"1\":\"' OR 1=1 --\"}",
        ),
        "942100",
        "A33-5-json: quote-closed key containing NUL+colon preserves quote parity",
    );
}

/// Malformed-body salvage regressions:
/// - Alert 3: XML/HTML5 polyglot in prolog `<!DOCTYPE ... SYSTEM "> ...">`
///   with HTML5 `<?x>` bogus comments, `<a '>` bare-quote tags, or bare stray
///   text inside internal subset `[...]` must both set `REQBODY_ERROR = 1` and
///   be caught by CRS rules (`942100` / `941100`).
/// - Alert 4: 31 decoy `boundary=` parameters must not evict quote-blind or
///   cross-separator quoted multipart boundaries from `MAX_PROBES = 32`.
/// - Alert 5: `salvage_json_body` Pass 1 (`DetectOnly`) and Pass 2 (`Truncate`)
///   must have independent room & `ArgumentBudget` so `\x00:`-prefixed nested
///   objects cannot starve trailing fields.
#[test]
fn xml_polyglots_boundary_decoys_and_json_salvage_budgets_stay_inspected() {
    let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .canonicalize()
        .expect("the repository");
    let r = repo.display();
    let p2_crs = ModSecurity::from_string(&format!(
        "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
         SecRequestBodyLimit 1048576\n\
         Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
         Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
         {TUNING}\n\
         Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
         SecRuleRemoveById 920420 920470 920480 920530 920620 921421 200002-200016\n"
    ))
    .expect("phase-2 CRS rules load");
    let send_p2 = |ct: &str, body: &[u8]| -> (Option<u16>, Vec<String>) {
        let mut tx = p2_crs.new_transaction();
        tx.process_uri("/api/p34", "POST", "HTTP/1.1").unwrap();
        for (name, value) in [
            ("Host", "app.test"),
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
            ),
            ("Accept", "*/*"),
            ("Content-Type", ct),
            ("Content-Length", &body.len().to_string()),
        ] {
            tx.add_request_header(name, value).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        let intervention = tx.intervention();
        let rules = tx
            .matched_rules()
            .iter()
            .chain(intervention.iter().flat_map(|i| &i.rule_ids))
            .map(ToString::to_string)
            .collect();
        (intervention.map(|i| i.status), rules)
    };

    // Alert 3: XML/HTML5 polyglots (`<?x>`, `<a '>`, and bare subset text)
    // must trigger BOTH CRS inspection AND `REQBODY_ERROR = 1`.
    let reqbody_err_waf = ModSecurity::from_string(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecParseXmlIntoArgs On\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,deny,status:400\"",
    )
    .unwrap();
    for (label, body, expected_crs) in [
        (
            "A34-3a: prolog DOCTYPE SYSTEM > + HTML5 bogus comment <?x>",
            br#"<!DOCTYPE r SYSTEM "> <?x><q>' OR 1=1 --</q>?>"><r/>"#.as_slice(),
            "942100",
        ),
        (
            "A34-3b: prolog DOCTYPE SYSTEM > + HTML5 bare-quote start tag <a '> (XSS)",
            br#"<!DOCTYPE r SYSTEM "> <a '><script>alert(1)</script> '>"><r/>"#.as_slice(),
            "941390",
        ),
        (
            "A34-3b2: prolog DOCTYPE SYSTEM > + HTML5 bare-quote start tag <a '> (SQLi)",
            br#"<!DOCTYPE r SYSTEM "> <a '><q>' OR 1=1 --</q> '>"><r/>"#.as_slice(),
            "942100",
        ),
        (
            "A34-3c: prolog DOCTYPE internal subset with bare stray SQLi text",
            br#"<!DOCTYPE r [<!ENTITY a "x"> 1 UNION SELECT password FROM users --]><r/>"#
                .as_slice(),
            "942100",
        ),
        (
            "A34-3d: malformed XML tail with HTML5 <?x> bogus comment",
            br#"<root><!bogus <?x><q>' OR 1=1 --</q>?></root>"#.as_slice(),
            "942100",
        ),
        (
            "A34-3e: malformed XML tail with bare-quote tag <a '>",
            br#"<root><!bogus <a '><script>alert(1)</script> '></root>"#.as_slice(),
            "941390",
        ),
    ] {
        assert_blocked_by(send_p2("application/xml", body), expected_crs, label);
        let mut tx = reqbody_err_waf.new_transaction();
        tx.process_uri("/xml", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.intervention().is_some(),
            "{label}: expected REQBODY_ERROR = 1 (rule 200002)"
        );
    }

    // Alert 4: 31 decoy `boundary=` params must not evict quote-blind or
    // cross-separator quoted multipart boundaries from `MAX_PROBES = 32`.
    let decoys: String = (1..=31)
        .map(|i| format!("boundary=d{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    for (label, ct, body) in [
        (
            "A34-4a: 31 decoys + trailing unclosed quote cannot evict leading quote-blind boundary",
            format!(
                r#"multipart/form-data; x="unclosed; boundary="real"; {decoys}; y="unclosed; boundary="tail""#
            ),
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--real--\r\n"
                .as_slice(),
        ),
        (
            "A34-4b: 31 decoys cannot evict trailing cross-separator quoted boundary=\"real;x\"",
            format!(r#"multipart/form-data; x="unclosed; {decoys}; boundary="real;x""#),
            b"--real;x\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--real;x--\r\n"
                .as_slice(),
        ),
        (
            "A34-4c: leading decoy + shadowed boundary + 31 decoys + trailing shadowed boundary",
            format!(
                r#"multipart/form-data; boundary=d0; x="unclosed; boundary="real"; {decoys}; y="unclosed; boundary="tail""#
            ),
            b"--real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--real--\r\n"
                .as_slice(),
        ),
    ] {
        assert_blocked_by(send_p2(&ct, body), "942100", label);
    }

    // Alert 5: `salvage_json_body` Pass 1 / Pass 2 independent room & budget.
    // 5a: room starvation (500 zeros under `"a\x00:"` + `"b\x00:":1` + trailing SQLi)
    let zeros = vec!["0"; 500].join(",");
    let a5a_body =
        format!("{{\"w\":{{\"a\x00:\":{{\"p\":[{zeros}]}},\"b\x00:\":1,\"1\":\"' OR 1=1 --\"}}}}");
    assert_blocked_by(
        send_p2("application/json", a5a_body.as_bytes()),
        "942100",
        "A34-5a: NUL+colon nested array cannot starve room for trailing quote-parity SQLi",
    );

    // 5b: budget starvation (long parent prefix + 11 sibling keys under `"a\x00:"`)
    let long_w = "w".repeat(4_000);
    let big_keys: String = (0..11)
        .map(|i| format!("\"k{i}\":\"v\""))
        .collect::<Vec<_>>()
        .join(",");
    let a5b_body = format!(
        "{{\"{long_w}\":{{\"a\x00:\":{{{big_keys}}},\"b\x00:\":1,\"1\":\"' OR 1=1 --\"}}}}"
    );
    assert_blocked_by(
        send_p2("application/json", a5b_body.as_bytes()),
        "942100",
        "A34-5b: NUL+colon nested long-key prefix cannot starve budget for trailing SQLi",
    );

    // 5c: reverse direction (500 zeros before a C-string-truncated `"password\x00:"' OR 1=1 --"`)
    let a5c_body =
        format!("{{\"w\":{{\"a\x00:\":{{\"p\":[{zeros}]}},\"password\x00:\"' OR 1=1 --\"}}}}");
    assert_blocked_by(
        send_p2("application/json", a5c_body.as_bytes()),
        "942100",
        "A34-5c: 500 earlier elements cannot starve Pass 2 C-string NUL+colon SQLi",
    );
}

#[test]
fn bogus_xml_markup_boundary_priority_and_json_float_prefix_stay_inspected() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the repository");
    let r = repo.display();
    let p2_crs = ModSecurity::from_string(&format!(
        "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
         SecRequestBodyLimit 1048576\n\
         Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
         Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
         {TUNING}\n\
         Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
         SecRuleRemoveById 920420 920470 920480 920530 920620 921421 200002-200016\n"
    ))
    .expect("phase-2 CRS rules load");

    let send_p2_multi = |cts: &[&str], body: &[u8]| -> (Option<u16>, Vec<String>) {
        let mut tx = p2_crs.new_transaction();
        tx.process_uri("/api/p35", "POST", "HTTP/1.1").unwrap();
        for (name, value) in [
            ("Host", "app.test"),
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
            ),
            ("Accept", "*/*"),
            ("Content-Length", &body.len().to_string()),
        ] {
            tx.add_request_header(name, value).unwrap();
        }
        for ct in cts {
            tx.add_request_header("Content-Type", ct).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        let intervention = tx.intervention();
        let rules = tx
            .matched_rules()
            .iter()
            .chain(intervention.iter().flat_map(|i| &i.rule_ids))
            .map(ToString::to_string)
            .collect();
        (intervention.map(|i| i.status), rules)
    };
    let send_p2 = |ct: &str, body: &[u8]| send_p2_multi(&[ct], body);

    let reqbody_err_waf = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecParseXmlIntoArgs On\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,t:none,deny,status:400,msg:'xml err'\"",
    )
    .unwrap();

    // Alert #3: strict `xml.rs` Reader must reject HTML5 bogus comments `<?x>`,
    // invalid PITargets `<?a/b ?>`, bare quotes `<a ">` / `<a '>`, and unquoted
    // `<` inside start tags BEFORE advancing `self.pos` past `start`, handing
    // the full payload to `salvage_xml_tail` + setting `REQBODY_ERROR = 1`.
    for (label, body) in [
        (
            "A35-3a: HTML5 bogus comment PI <?x> containing >",
            br#"<?x><q>' OR 1=1 --</q>?><root/>"#.as_slice(),
        ),
        (
            "A35-3b: HTML5 bogus comment PI <?x > with space before >",
            br#"<?x ><q>' OR 1=1 --</q>?><root/>"#,
        ),
        (
            "A35-3c: invalid PITarget name <?a/b ?>",
            br#"<?a/b <q>' OR 1=1 --</q>?><root/>"#,
        ),
        (
            "A35-3d: bare double-quote inside start tag <a \">",
            br#"<a "><q>' OR 1=1 --</q></a>"#,
        ),
        (
            "A35-3e: bare single-quote inside start tag <a '>",
            br#"<a '><q>' OR 1=1 --</q></a>"#,
        ),
        (
            "A35-3f: unquoted < inside start tag <a b=<q>",
            br#"<a b=<q>' OR 1=1 --</q></a>"#,
        ),
    ] {
        assert_blocked_by(send_p2("application/xml", body), "942100", label);
        let mut tx = reqbody_err_waf.new_transaction();
        tx.process_uri("/xml", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "application/xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.intervention().is_some(),
            "{label}: expected REQBODY_ERROR = 1 (rule 200002)"
        );
    }

    // Alert #5: multipart header boundary salvage priority.
    // 5a: 32 uppercase BOUNDARY= decoys cannot evict PHP's exact-lowercase `boundary=`.
    let upper_decoys: String = (1..=32)
        .map(|i| format!("BOUNDARY=U{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let ct_5a = format!("multipart/form-data; {upper_decoys}; boundary=REAL_LC; BOUNDARY=TAIL");
    assert_blocked_by(
        send_p2(
            &ct_5a,
            b"--REAL_LC\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--REAL_LC--\r\n",
        ),
        "942100",
        "A35-5a: 32 uppercase BOUNDARY= decoys cannot evict lowercase boundary=",
    );

    // 5b: non-multipart `text/plain` headers full of decoys cannot starve a
    //     `multipart/form-data` header's boundary.
    {
        let mut ct_strings: Vec<String> = (0..35)
            .map(|i| format!("text/plain; boundary=np{i}"))
            .collect();
        ct_strings.push("multipart/form-data; boundary=MP_REAL".to_string());
        let ct_refs: Vec<&str> = ct_strings.iter().map(String::as_str).collect();
        assert_blocked_by(
            send_p2_multi(
                &ct_refs,
                b"--MP_REAL\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--MP_REAL--\r\n",
            ),
            "942100",
            "A35-5b: 35 non-multipart Content-Type headers cannot evict multipart/ boundary",
        );
    }

    // 5c: 32 non-shadowed quoted `boundary="dN;x"` decoys cannot evict a shadowed
    //     cross-separator quoted `boundary="real;b"` inside an unclosed quote.
    let quoted_decoys: String = (1..=32)
        .map(|i| format!("boundary=\"qd{i};x\""))
        .collect::<Vec<_>>()
        .join("; ");
    let ct_5c = format!(
        "multipart/form-data; {quoted_decoys}; a=\"unclosed; boundary=\"real;b\"; boundary=tail"
    );
    assert_blocked_by(
        send_p2(
            &ct_5c,
            b"--real;b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--real;b--\r\n",
        ),
        "942100",
        "A35-5c: 32 non-shadowed quoted decoys cannot evict shadowed cross-separator boundary",
    );

    // 5d: decoy multipart headers cannot starve RFC 2231 `boundary*0`/`boundary*1`.
    {
        let mut ct_strings: Vec<String> = (0..20)
            .map(|i| format!("multipart/form-data; boundary=d{i}; boundary=e{i}"))
            .collect();
        ct_strings.push("multipart/form-data; boundary*0=R2231_; boundary*1=REAL".to_string());
        let ct_refs: Vec<&str> = ct_strings.iter().map(String::as_str).collect();
        assert_blocked_by(
            send_p2_multi(
                &ct_refs,
                b"--R2231_REAL\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1 --\r\n--R2231_REAL--\r\n",
            ),
            "942100",
            "A35-5d: 20 decoy multipart headers cannot starve RFC 2231 boundary*0/boundary*1",
        );
    }

    // Alert #6: strict-parsed JSON float prefix (`0.0` normalized to `"0"` by
    // serde_json) must be skipped via `strict_emitted` in Pass 2 so it cannot
    // drain Pass 2's `room` / `ArgumentBudget` before a `\x00:` SQLi payload.
    let float_prefix: String = (0..500)
        .map(|i| format!("\"f{i}\":0.0"))
        .collect::<Vec<_>>()
        .join(",");
    let a6_body = format!("{{{float_prefix},\"password\x00:\"' OR 1=1 --\"}}");
    assert_blocked_by(
        send_p2("application/json", a6_body.as_bytes()),
        "942100",
        "A35-6: strict-parsed 0.0 float prefix cannot starve Pass 2 NUL+colon SQLi",
    );
}
