//! Tests for streaming HTTP Response-side leakage, DLP, and L2 Request–Response
//! semantic correlation (`wafi_semantic::response`, issue #147).

use wafi_semantic::response::{
    RequestTrace, ResponseCategory, ResponseConfig, ResponseFinding, ResponseScanner, inspect_body,
    inspect_headers, is_inspectable_content_type,
};
use wafi_semantic::{Language, LanguageSet, Tier};

/// Helper: feed `body` split across arbitrary chunk sizes (including 1-byte and
/// every split boundary) to verify the 256-byte tail overlap never misses a finding.
fn scan_chunked(
    cfg: &ResponseConfig,
    status: u16,
    ct: &[u8],
    body: &[u8],
    chunk_size: usize,
    trace: Option<RequestTrace<'_>>,
) -> Vec<ResponseFinding> {
    let mut out = Vec::new();
    let Some(mut scanner) = ResponseScanner::new(cfg, status, ct, trace) else {
        return out;
    };
    for chunk in body.chunks(chunk_size) {
        scanner.feed(chunk, &mut out);
    }
    scanner.finish(&mut out);
    out
}

#[test]
fn l0_content_type_gate_skips_binary_and_sse() {
    for skip in [
        b"image/png".as_slice(),
        b"image/jpeg",
        b"video/mp4",
        b"audio/mpeg",
        b"font/woff2",
        b"application/pdf",
        b"application/octet-stream",
        b"application/zip",
        b"application/gzip",
        b"text/event-stream",
        b"text/event-stream; charset=utf-8",
    ] {
        assert!(!is_inspectable_content_type(skip), "should skip {skip:?}");
        assert!(ResponseScanner::new(&ResponseConfig::default(), 200, skip, None).is_none());
    }

    for allow in [
        b"text/html; charset=utf-8".as_slice(),
        b"text/plain",
        b"application/json",
        b"application/problem+json",
        b"application/vnd.api+json",
        b"application/xml",
        b"application/soap+xml",
        b"application/javascript",
        b"",
    ] {
        assert!(
            is_inspectable_content_type(allow),
            "should inspect {allow:?}"
        );
    }
}

#[test]
fn l1_error_stack_source_os_and_cloud_metadata_leaks() {
    let cfg = ResponseConfig::default();

    let cases: &[(&str, ResponseCategory, &str)] = &[
        (
            "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
            ResponseCategory::SqlError,
            "resp.sql_error",
        ),
        (
            "ERROR:  syntax error at or near \"UNION\" LINE 1: SELECT * FROM users",
            ResponseCategory::SqlError,
            "resp.sql_error",
        ),
        (
            "ORA-00942: table or view does not exist",
            ResponseCategory::SqlError,
            "resp.sql_error",
        ),
        (
            "Traceback (most recent call last):\n  File \"/app/views.py\", line 42, in login\n    cur.execute(q)\n",
            ResponseCategory::StackTrace,
            "resp.stack_trace",
        ),
        (
            "java.lang.NullPointerException: null\n\tat com.example.Auth.login(Auth.java:88)\n\tat com.example.Web.handle(Web.java:41)\n",
            ResponseCategory::StackTrace,
            "resp.stack_trace",
        ),
        (
            "Fatal error: Uncaught Error: Call to undefined function foo() in /var/www/html/index.php on line 19",
            ResponseCategory::StackTrace,
            "resp.stack_trace",
        ),
        (
            "panic: runtime error: invalid memory address\ngoroutine 17 [running]:\nmain.handle()\n",
            ResponseCategory::StackTrace,
            "resp.stack_trace",
        ),
        (
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
            ResponseCategory::OsFileLeak,
            "resp.os_file_leak",
        ),
        (
            "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n",
            ResponseCategory::OsFileLeak,
            "resp.os_file_leak",
        ),
        (
            "APP_ENV=production\nAPP_KEY=base64:abcdef123456\nDB_PASSWORD=s3cr3tPass!\n",
            ResponseCategory::SourceLeak,
            "resp.dotenv_leak",
        ),
        (
            "<?php\nrequire_once 'config.php';\nfunction connect() { return new PDO($dsn); }\n",
            ResponseCategory::SourceLeak,
            "resp.source_leak",
        ),
        (
            "<title>phpinfo()</title><h1>PHP Version 8.2.10</h1>",
            ResponseCategory::SourceLeak,
            "resp.phpinfo_leak",
        ),
        (
            r#"{"Code":"Success","AccessKeyId":"ASIA9K2M4P7Q8R1S2T3U","SecretAccessKey":"abc","Token":"xyz"}"#,
            ResponseCategory::CloudMetadata,
            "resp.cloud_metadata",
        ),
    ];

    for &(body, want_cat, want_construct) in cases {
        // Test one-shot AND split into tiny 7-byte chunks to verify 256B tail overlap!
        for chunk_sz in [body.len().max(1), 7, 19] {
            let hits = scan_chunked(&cfg, 500, b"text/html", body.as_bytes(), chunk_sz, None);
            assert!(
                hits.iter()
                    .any(|f| f.category == want_cat && f.construct == want_construct),
                "chunk_sz={chunk_sz} missed {want_construct} on {body:?}: got {hits:?}"
            );
        }
    }
}

#[test]
fn l1_secrets_dlp_entropy_placeholder_and_jwt_exemption() {
    let cfg = ResponseConfig::default();

    // Real high-entropy credentials must trigger even when split across TCP chunks.
    let pem = concat!(
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEA7V5k9p3mQ2xR8wN4bL1fH6jK0cT7yU9vW3zA5sD8gE2nM4qP1\n",
        "-----END RSA PRIVATE KEY-----\n"
    );
    let aws_real = "aws_key=AKIA9K4M7P2Q8R5S3T6U";
    let ghp_real = "token=ghp_7k9m2p4q8r5s3t6u1v0w2x4y6z8A9B1C3D5E";
    let stripe_real = "key=sk_live_9k4M7p2Q8r5S3t6U1v0W2x4Y6z8A9B";
    let db_uri = "postgres://admin:K9mP4qR8sT2vW6xY@db.prod.internal:5432/app";

    for (label, body, want_cat) in [
        ("PEM", pem, ResponseCategory::PrivateKey),
        ("AWS", aws_real, ResponseCategory::CloudSecret),
        ("GitHub", ghp_real, ResponseCategory::CloudSecret),
        ("Stripe", stripe_real, ResponseCategory::CloudSecret),
        ("DB URI", db_uri, ResponseCategory::CloudSecret),
    ] {
        let hits = scan_chunked(&cfg, 200, b"application/json", body.as_bytes(), 5, None);
        let finding = hits
            .iter()
            .find(|f| f.category == want_cat)
            .unwrap_or_else(|| panic!("{label} missed across 5-byte chunks: {hits:?}"));
        assert!(
            finding.matched_snippet.ends_with("***[redacted]"),
            "{label} secret snippet must be redacted for safe logging: {:?}",
            finding.matched_snippet
        );
        assert!(
            !finding.matched_snippet.contains("K9mP4qR8sT2vW6xY")
                && !finding.matched_snippet.contains("7k9m2p4q8r5s3t6u"),
            "{label} leaked raw secret material in snippet: {:?}",
            finding.matched_snippet
        );
    }

    // Placeholders, docs, and login JWTs must NOT false-positive (#147).
    for benign in [
        // AWS official documentation example key
        r#"{"example": "AKIAIOSFODNN7EXAMPLE"}"#,
        // Low-entropy placeholder GitHub token
        "ghp_000000000000000000000000000000000000",
        // Documentation PEM placeholder
        "-----BEGIN PRIVATE KEY-----\nYOUR_KEY_HERE...\n-----END PRIVATE KEY-----",
        // Local dev DB URI placeholder
        "postgres://postgres:password@localhost:5432/dev",
        // Legitimate /oauth/token JWT login response (explicitly excluded by #147)
        r#"{"access_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature","token_type":"Bearer","expires_in":3600}"#,
        // Normal HTML page mentioning "49" (never run blind `{{7*7}} -> 49` matching)
        "<html><body><h1>Order #49 confirmed</h1><p>Total: $49.00</p></body></html>",
    ] {
        let hits = inspect_body(&cfg, 200, b"application/json", benign.as_bytes(), None);
        assert!(hits.is_empty(), "false positive on {benign:?}: {hits:?}");
    }
}

#[test]
fn l1_pii_opt_in_requires_semantic_context_anchor() {
    // Default config has `enable_dlp_pii = false`.
    let card_json = r#"{"credit_card":"4532015112830366"}"#;
    assert!(
        inspect_body(
            &ResponseConfig::default(),
            200,
            b"application/json",
            card_json.as_bytes(),
            None
        )
        .is_empty()
    );

    let pii_cfg = ResponseConfig {
        enable_dlp_pii: true,
        ..ResponseConfig::default()
    };

    // With card context -> detected.
    let hits = inspect_body(
        &pii_cfg,
        200,
        b"application/json",
        card_json.as_bytes(),
        None,
    );
    assert!(hits.iter().any(|f| f.category == ResponseCategory::PiiCard));

    // Standard 4-4-4-4 grouped PAN -> detected.
    let grouped = b"Payment receipt: 4532-0151-1283-0366";
    let ghits = inspect_body(&pii_cfg, 200, b"text/plain", grouped, None);
    assert!(
        ghits
            .iter()
            .any(|f| f.category == ResponseCategory::PiiCard)
    );

    // Bare 16-digit order ID that happens to pass Luhn -> NOT flagged (zero 10% Luhn collision FP!).
    let order_id = br#"{"order_tracking_number":"4532015112830366","status":"shipped"}"#;
    assert!(
        inspect_body(&pii_cfg, 200, b"application/json", order_id, None).is_empty(),
        "order ID without card context must not FP"
    );

    // Valid ISO 7064 MOD 11-2 CN resident ID with context anchor -> detected & redacted.
    let cn_id = br#"{"id_card":"11010519491231002X"}"#;
    let id_hits = inspect_body(&pii_cfg, 200, b"application/json", cn_id, None);
    let id_f = id_hits
        .iter()
        .find(|f| f.category == ResponseCategory::PiiId)
        .expect("CN ID with context anchor should match");
    assert!(id_f.matched_snippet.ends_with("***[redacted]"));
    assert!(!id_f.matched_snippet.contains("19491231002X"));

    // Invalid checksum CN ID -> NOT flagged.
    let bad_cn_id = br#"{"id_card":"110105194912310029"}"#;
    assert!(inspect_body(&pii_cfg, 200, b"application/json", bad_cn_id, None).is_empty());
}

#[test]
fn l2_request_response_correlation_and_streaming_html_xss_context() {
    let cfg = ResponseConfig::default();

    // 1. Confirmed SQLi error.
    let sql_trace = RequestTrace::new(LanguageSet::single(Language::Sql), Tier::Medium);
    let sqli_hits = inspect_body(
        &cfg,
        500,
        b"text/html",
        b"SQLSTATE[42000]: Syntax error near ''",
        Some(sql_trace),
    );
    assert!(
        sqli_hits
            .iter()
            .any(|f| f.category == ResponseCategory::ConfirmedSqli && f.tier == Tier::High)
    );

    // 2. Confirmed LFI.
    let path_trace = RequestTrace::new(LanguageSet::single(Language::Path), Tier::Low);
    let lfi_hits = inspect_body(
        &cfg,
        200,
        b"text/plain",
        b"root:x:0:0:root:/root:/bin/sh\n",
        Some(path_trace),
    );
    assert!(
        lfi_hits
            .iter()
            .any(|f| f.category == ResponseCategory::ConfirmedLfi)
    );

    // 3. Confirmed RCE command output (`id` echo).
    let shell_trace = RequestTrace::new(LanguageSet::single(Language::Shell), Tier::Medium);
    let rce_hits = scan_chunked(
        &cfg,
        200,
        b"text/plain",
        b"output: uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
        6,
        Some(shell_trace),
    );
    assert!(
        rce_hits
            .iter()
            .any(|f| f.category == ResponseCategory::ConfirmedRce)
    );

    // 4. Confirmed SSRF internal service banner (Redis / IMDS).
    let ssrf_trace = RequestTrace::new(LanguageSet::single(Language::Ssrf), Tier::Medium);
    let ssrf_hits = inspect_body(
        &cfg,
        200,
        b"text/plain",
        b"# Server\r\nredis_version:7.2.4\r\n",
        Some(ssrf_trace),
    );
    assert!(
        ssrf_hits
            .iter()
            .any(|f| f.category == ResponseCategory::ConfirmedSsrf)
    );

    // 5. L2 Reflected XSS with true streaming HTML context state machine (#147):
    let probe = b"<script>alert(1)</script>";
    let xss_trace =
        RequestTrace::new(LanguageSet::single(Language::Xss), Tier::Medium).with_xss_probe(probe);

    // 5a. Reflected raw in HTML body across chunks -> Confirmed High!
    let live_html =
        b"<html><body><div class=\"q\">Hello <script>alert(1)</script></div></body></html>";
    let xss_hits = scan_chunked(&cfg, 200, b"text/html", live_html, 9, Some(xss_trace));
    assert!(
        xss_hits
            .iter()
            .any(|f| f.category == ResponseCategory::ConfirmedReflectedXss)
    );

    // 5b. Properly HTML-escaped -> NOT flagged!
    let escaped_html = b"<html><body>Hello &lt;script&gt;alert(1)&lt;/script&gt;</body></html>";
    assert!(inspect_body(&cfg, 200, b"text/html", escaped_html, Some(xss_trace)).is_empty());

    // 5c. Inside an HTML comment opened > 512 bytes earlier (proves streaming state from byte 0,
    //     not blind ±256B slicing!) -> NOT flagged!
    let mut commented = b"<html><body><!-- ".to_vec();
    commented.extend_from_slice(&vec![b'a'; 600]);
    commented.extend_from_slice(probe);
    commented.extend_from_slice(b" --></body></html>");
    assert!(
        inspect_body(&cfg, 200, b"text/html", &commented, Some(xss_trace)).is_empty(),
        "probe inside an outer HTML comment must not trigger reflected XSS"
    );

    // 6. Phase 3 header inspection.
    let hdr_hits = inspect_headers(
        &[
            ("X-Powered-By", b"PHP/8.1.2"),
            ("X-Custom", b"ok\r\nSet-Cookie: evil=1"),
        ],
        Tier::Low,
    );
    assert_eq!(hdr_hits.len(), 2);
    assert!(hdr_hits.iter().any(|h| h.construct == "resp.header_crlf"));
    assert!(
        hdr_hits
            .iter()
            .any(|h| h.construct == "resp.version_header")
    );
}

#[test]
fn prefix_scan_budget_stops_at_max_scan_bytes() {
    let cfg = ResponseConfig {
        max_scan_bytes: 1024,
        ..ResponseConfig::default()
    };
    let mut body = vec![b'a'; 2048];
    body.extend_from_slice(b"root:x:0:0:root:/root:/bin/bash\n");
    let mut scanner = ResponseScanner::new(&cfg, 200, b"text/plain", None).unwrap();
    let mut out = Vec::new();
    scanner.feed(&body, &mut out);
    assert_eq!(scanner.scanned_bytes(), 1024);
    assert!(out.is_empty());
}
