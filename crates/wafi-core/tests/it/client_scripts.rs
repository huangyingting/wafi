//! `client_scripts` (#79): HTML pages get a report-only policy, browsers'
//! reports of it make an inventory the admin API lists, and nothing changes
//! when it is off.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::scratch::Scratch;
use wafi_core::config::Config;
use wafi_core::security::client_scripts::{self, Format};
use wafi_core::{App, admin_router, public_router};

use crate::proxy_refusals::{Answer, Script, get, response, site, upstream};

const POLICY: &str = "content-security-policy-report-only: script-src 'none' 'report-sample'; connect-src 'none'; report-uri /.wafi/csp-report";

async fn page_upstream() -> SocketAddr {
    let changing = AtomicUsize::new(0);
    let html = |extra: &str| {
        Script::reply(response(
            "text/html; charset=utf-8",
            extra,
            13,
            b"<html></html>",
        ))
    };
    let (up, _) = upstream(move |_, path| match path {
        "/checkout" => html("content-security-policy-report-only: default-src 'self'\r\n"),
        "/other" => html(""),
        // The first answer has a header the later ones have lost.
        "/checkout/changing" => match changing.fetch_add(1, Ordering::Relaxed) {
            0 => html("x-frame-options: DENY\r\n"),
            _ => html(""),
        },
        "/api" => Script::reply(response("application/json", "", 2, b"{}")),
        _ => Script::ok("from the upstream"),
    })
    .await;
    up
}

/// The public and admin addresses of a gateway with `policy`.
async fn gateway(policy: &str) -> (SocketAddr, SocketAddr, Arc<App>) {
    let up = page_upstream().await;
    let dir = Scratch::dir("wafi-csp");
    let policy_file = dir.join("policy.toml");
    std::fs::write(&policy_file, policy).unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\n[security]\npolicy_file = {:?}\n{}",
        policy_file.display().to_string(),
        site(&[up], "")
    );
    let config: Config = toml::from_str(&cfg).unwrap();
    config.validate().unwrap();
    let app = App::new(config, "test-admin".into()).unwrap();
    let gw = wafi_core::ext::Gateway::new(app.clone(), vec![]).unwrap();
    let mut addrs = Vec::new();
    for router in [public_router(gw.clone()), admin_router(gw)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        tokio::spawn(async move {
            wafi_http::router::serve(listener, router).await.unwrap();
        });
    }
    (addrs[0], addrs[1], app)
}

/// Send a request written out, and return the answer's status, head and body.
async fn send(addr: SocketAddr, request: &[u8]) -> Answer {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .ok();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    Answer {
        status: head[9..12].parse().unwrap(),
        head,
        body: raw[split + 4..].to_vec(),
    }
}

async fn report(gw: SocketAddr, content_type: &str, body: &str) -> u16 {
    let req = format!(
        "POST /.wafi/csp-report HTTP/1.1\r\nHost: app.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    send(gw, req.as_bytes()).await.status
}

async fn admin(addr: SocketAddr, path: &str) -> (u16, Value) {
    admin_as("GET", addr, path).await
}

async fn admin_as(method: &str, addr: SocketAddr, path: &str) -> (u16, Value) {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-admin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let answer = send(addr, req.as_bytes()).await;
    let value = json::from_slice(&answer.body).unwrap_or(Value::Null);
    (answer.status, value)
}

fn legacy(page: &str, directive: &str, blocked: &str) -> String {
    format!(
        r#"{{"csp-report":{{"document-uri":"{page}","violated-directive":"{directive}","blocked-uri":"{blocked}","script-sample":"alert(1)","disposition":"report"}}}}"#
    )
}

#[tokio::test]
async fn pages_report_their_scripts_and_the_inventory_lists_them() {
    let (gw, admin_addr, _app) =
        gateway("[sites.app]\nclient_scripts = { mode = \"detect\", pages = [\"/checkout*\"] }\n")
            .await;

    let checkout = get(gw, "/checkout").await;
    assert!(checkout.head.contains(POLICY), "{}", checkout.head);
    assert!(
        checkout
            .head
            .contains("content-security-policy-report-only: default-src 'self'"),
        "the upstream's policy stays: {}",
        checkout.head
    );
    // Plain HTTP: no Reporting API, which browsers would not use there.
    assert!(!checkout.head.contains("report-to"), "{}", checkout.head);
    let https = send(
        gw,
        b"GET /checkout HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        https
            .head
            .contains(&format!("{POLICY}; report-to wafi-csp"))
            && https
                .head
                .contains("reporting-endpoints: wafi-csp=\"/.wafi/csp-report\""),
        "{}",
        https.head
    );
    for path in ["/other", "/api"] {
        let answer = get(gw, path).await;
        assert!(
            !answer.head.contains("report-uri"),
            "{path}: {}",
            answer.head
        );
    }

    // The two formats browsers send.
    let cdn = legacy(
        "http://app.test/checkout",
        "script-src-elem",
        "https://cdn.test/lib.js?v=3",
    );
    assert_eq!(report(gw, "application/csp-report", &cdn).await, 204);
    let batch = r#"[{"type":"csp-violation","age":5,"url":"http://app.test/checkout","body":{"documentURL":"http://app.test/checkout","effectiveDirective":"connect-src","blockedURL":"https://collect.test/c?card=4111"}},{"type":"csp-violation","body":{"documentURL":"http://app.test/checkout","effectiveDirective":"script-src-elem","blockedURL":"inline","sample":"window.dataLayer"}}]"#;
    assert_eq!(report(gw, "application/reports+json", batch).await, 204);
    // Kept only for this host's pages that get the policy.
    for page in ["http://evil.test/checkout", "http://app.test/other"] {
        let body = legacy(page, "script-src", "https://forged.test/x.js");
        assert_eq!(report(gw, "application/csp-report", &body).await, 204);
    }

    assert_eq!(report(gw, "application/json", &cdn).await, 415);
    assert_eq!(
        report(gw, "application/csp-report", "{\"nope\":1}").await,
        400
    );
    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(20_000));
    assert_eq!(report(gw, "application/csp-report", &big).await, 413);
    assert_eq!(get(gw, "/.wafi/csp-report").await.status, 405);

    let (status, sites) = admin(admin_addr, "/admin/v1/security/client_scripts").await;
    assert_eq!(status, 200);
    assert_eq!(sites["sites"], json!(["app"]));
    let (status, inv) = admin(admin_addr, "/admin/v1/security/client_scripts?site=app").await;
    assert_eq!(status, 200, "{inv}");
    assert_eq!(inv["shared"], json!(false));
    let entries = |key: &str| {
        inv[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                assert_eq!(e["pages"], json!(["/checkout"]), "{e}");
                assert_eq!(e["few_reporters"], json!(true), "{e}");
                (
                    e["kind"].as_str().unwrap().to_string(),
                    e["value"].as_str().unwrap().to_string(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        entries("scripts"),
        [
            ("script".into(), "https://cdn.test/lib.js".into()),
            ("inline".into(), "window.dataLayer".into()),
        ]
    );
    assert_eq!(
        entries("destinations"),
        [("connect".into(), "https://collect.test/c".into())]
    );
    let (status, _) = admin(admin_addr, "/admin/v1/security/client_scripts?site=nope").await;
    assert_eq!(status, 404);

    // Cleared, the inventory starts again.
    let (status, _) = admin_as(
        "DELETE",
        admin_addr,
        "/admin/v1/security/client_scripts?site=nope",
    )
    .await;
    assert_eq!(status, 404);
    let (status, cleared) =
        admin_as("DELETE", admin_addr, "/admin/v1/security/client_scripts").await;
    assert_eq!(
        (status, &cleared["cleared"]),
        (200, &json!(["app"])),
        "{cleared}"
    );
    let (_, inv) = admin(admin_addr, "/admin/v1/security/client_scripts?site=app").await;
    assert_eq!(
        (&inv["scripts"], &inv["destinations"]),
        (&json!([]), &json!([])),
        "{inv}"
    );

    // Past its budget, one address is refused.
    let mut refused = false;
    for _ in 0..400 {
        match report(gw, "application/csp-report", &cdn).await {
            204 => {}
            429 => {
                refused = true;
                break;
            }
            other => panic!("{other}"),
        }
    }
    assert!(refused);
}

#[tokio::test]
async fn header_changes_and_flagged_destinations_make_the_summary() {
    let (gw, admin_addr, app) = gateway(
        "[sites.app]\nclient_scripts = { mode = \"detect\", pages = [\"/checkout*\"], \
         threat_hosts = [\"*.evil.test\"] }\n",
    )
    .await;
    for _ in 0..3 {
        assert_eq!(get(gw, "/checkout/changing").await.status, 200);
    }
    // Three addresses report a script from a listed host.
    let body = legacy(
        "http://app.test/checkout",
        "script-src",
        "https://cdn.evil.test/skim.js",
    );
    let (violations, _) = client_scripts::parse(Format::CspReport, body.as_bytes()).unwrap();
    for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        app.security
            .client_scripts
            .record("app", &violations, ip.parse().unwrap());
    }
    let now = wafi_common::util::unix_now() as u64;
    client_scripts::run(&app.security, now).await;
    client_scripts::run(&app.security, now + 60).await;

    let summary = "/admin/v1/security/client_scripts/summary";
    let (status, found) = admin(admin_addr, summary).await;
    assert_eq!(status, 200, "{found}");
    let site = &found["sites"][0];
    assert_eq!(
        site["counts"],
        json!({"client_script_flagged": 1, "security_headers_changed": 1}),
        "{found}"
    );
    let changes = site["changes"].to_string();
    assert!(
        changes.contains("x-frame-options: \\\"DENY\\\" -> (absent)")
            && changes.contains("host=cdn.evil.test"),
        "{changes}"
    );
    let (_, inv) = admin(admin_addr, "/admin/v1/security/client_scripts?site=app").await;
    assert_eq!(
        inv["scripts"][0]["flagged"]["list"],
        json!("threat_hosts"),
        "{inv}"
    );
    let csv = send(
        admin_addr,
        format!(
            "GET {summary}?site=app&days=1&format=csv HTTP/1.1\r\nHost: localhost\r\n\
             Authorization: Bearer test-admin\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(csv.status, 200);
    assert!(csv.head.contains("content-type: text/csv"), "{}", csv.head);
    for text in [
        "time,site,rule,page,detail",
        "client_script_flagged",
        "security_headers_changed",
    ] {
        assert!(csv.contains(text), "{text}");
    }
    for bad in ["?site=nope", "?days=0", "?days=32", "?format=xml"] {
        let (status, _) = admin(admin_addr, &format!("{summary}{bad}")).await;
        assert!(status == 400 || status == 404, "{bad}: {status}");
    }
}

#[tokio::test]
async fn off_changes_nothing() {
    let (gw, admin_addr, _app) =
        gateway("[sites.app]\nclient_scripts = { mode = \"off\" }\n").await;
    let checkout = get(gw, "/checkout").await;
    assert!(!checkout.head.contains("report-uri"), "{}", checkout.head);
    // The path is the upstream's.
    let answer = get(gw, "/.wafi/csp-report").await;
    assert!(answer.contains("from the upstream"), "{}", answer.head);
    let (_, sites) = admin(admin_addr, "/admin/v1/security/client_scripts").await;
    assert_eq!(sites["sites"], json!([]));
}
