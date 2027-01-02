//! What the proxy refuses, and what its response phase does, when an
//! upstream or a limit gets in the way: a full per-upstream bulkhead, a
//! half-open circuit breaker, upstream credentials that cannot be had, and
//! WAF and API inspection of responses that are corrupt, stall, stop short
//! or do not fit the body budget.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::config::Config;
use wafi_core::{App, public_router};

pub(crate) async fn start(toml_cfg: &str) -> (SocketAddr, Arc<App>) {
    let config: Config = toml::from_str(toml_cfg).expect("valid config");
    config.validate().expect("config validates");
    let app = App::new(config, "test-admin".into()).expect("app builds");
    let gw = wafi_core::ext::Gateway::new(app.clone(), vec![]).expect("gateway builds");
    let router = public_router(gw);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    (addr, app)
}

/// What an upstream does with one connection, after reading the request head.
#[derive(Clone)]
pub(crate) struct Script {
    delay: Duration,
    reply: Vec<u8>,
    /// Keep the connection open after the reply, sending nothing more.
    stall: bool,
}

impl Script {
    pub(crate) fn reply(reply: impl Into<Vec<u8>>) -> Self {
        Script {
            delay: Duration::ZERO,
            reply: reply.into(),
            stall: false,
        }
    }

    pub(crate) fn ok(body: &str) -> Self {
        Self::reply(response("text/plain", "", body.len(), body.as_bytes()))
    }

    fn after(mut self, ms: u64) -> Self {
        self.delay = Duration::from_millis(ms);
        self
    }

    fn then_stall(mut self) -> Self {
        self.stall = true;
        self
    }
}

pub(crate) fn response(content_type: &str, extra: &str, length: usize, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\n{extra}content-length: {length}\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn chunked(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    for piece in body.chunks(512) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// A raw upstream: connection `n` asking for `path` gets `script(n, path)`.
pub(crate) async fn upstream(
    script: impl Fn(usize, &str) -> Script + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let (script, counter) = (Arc::new(script), hits.clone());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let script = script.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&buf[..read]),
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let step = script(n, &path);
                tokio::time::sleep(step.delay).await;
                let _ = socket.write_all(&step.reply).await;
                if step.stall {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, hits)
}

pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

impl Answer {
    pub(crate) fn contains(&self, needle: &str) -> bool {
        self.body
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    /// Whether the body's framing says it is all there.
    pub(crate) fn complete(&self) -> bool {
        if self.head.contains("transfer-encoding: chunked") {
            return self.body.ends_with(b"0\r\n\r\n");
        }
        self.head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .is_none_or(|n| n.trim().parse() == Ok(self.body.len()))
    }
}

pub(crate) async fn get(gw: SocketAddr, path: &str) -> Answer {
    let mut stream = TcpStream::connect(gw).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut raw))
        .await
        .expect("the gateway ends the response")
        .ok();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a response head");
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = head[9..12].parse().unwrap();
    Answer {
        status,
        head,
        body: raw[split + 4..].to_vec(),
    }
}

/// A site over `upstreams`, with `extra` under `[[sites]]`.
pub(crate) fn site(upstreams: &[SocketAddr], extra: &str) -> String {
    let upstreams: Vec<String> = upstreams
        .iter()
        .map(|a| format!("\"http://{a}\""))
        .collect();
    format!(
        "[[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [{}]\n{extra}",
        upstreams.join(", ")
    )
}

fn upstream_refusals(app: &App) -> u64 {
    app.metrics
        .bulkhead_rejected
        .with_label_values(&["app", "upstream"])
        .get()
}

#[tokio::test]
async fn a_full_upstream_bulkhead_refuses_until_a_slot_is_free() {
    for upstream_count in [1, 2] {
        let mut addrs = Vec::new();
        let mut hits = Vec::new();
        for _ in 0..upstream_count {
            let (addr, count) = upstream(|_, _| Script::ok("done").after(600)).await;
            addrs.push(addr);
            hits.push(count);
        }
        let cfg = format!(
            "admin_token_file = \"unused\"\n{}",
            site(
                &addrs,
                "[sites.bulkhead]\nmax_upstream_in_flight = 1\nretry_after_secs = 7\n"
            )
        );
        let (gw, app) = start(&cfg).await;

        let holders: Vec<_> = (0..upstream_count)
            .map(|_| tokio::spawn(async move { get(gw, "/held").await }))
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let refused = get(gw, "/one-too-many").await;
        assert_eq!(refused.status, 503, "{upstream_count} upstreams");
        assert!(refused.head.contains("retry-after: 7"), "{}", refused.head);
        let reached: usize = hits.iter().map(|h| h.load(Ordering::SeqCst)).sum();
        assert_eq!(reached, upstream_count, "the refused request reached none");
        assert_eq!(upstream_refusals(&app), 1);

        for holder in holders {
            assert_eq!(holder.await.unwrap().status, 200);
        }
        assert_eq!(get(gw, "/after").await.status, 200);
    }
}

#[tokio::test]
async fn a_half_open_circuit_lets_one_probe_through() {
    // With and without a bulkhead: the two request paths of the proxy.
    for extra in ["", "[sites.bulkhead]\nmax_in_flight = 64\n"] {
        let (up, hits) = upstream(|n, _| match n {
            0 => Script::reply(Vec::new()),
            1 => Script::ok("recovered").after(600),
            _ => Script::ok("closed again"),
        })
        .await;
        let cfg = format!(
            "admin_token_file = \"unused\"\n[circuit]\nopen_ms = 150\n{}",
            site(&[up], extra)
        );
        let (gw, _) = start(&cfg).await;

        assert_eq!(get(gw, "/trip").await.status, 502);
        tokio::time::sleep(Duration::from_millis(250)).await;

        let probe = tokio::spawn(async move { get(gw, "/probe").await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let during = get(gw, "/during-probe").await;
        assert_eq!(during.status, 503, "{extra}");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "only the probe goes up");

        assert_eq!(probe.await.unwrap().status, 200);
        let after = get(gw, "/after").await;
        assert_eq!(
            (after.status, after.body.as_slice()),
            (200, &b"closed again"[..])
        );
    }
}

#[tokio::test]
async fn the_circuit_trips_at_its_configured_thresholds() {
    for extra in ["", "[sites.bulkhead]\nmax_in_flight = 64\n"] {
        let (up, _) = upstream(|_, path| match path {
            "/drop" => Script::reply(Vec::new()),
            "/unavailable" => {
                Script::reply("HTTP/1.1 503 Busy\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            }
            _ => Script::ok("fine"),
        })
        .await;
        let cfg = format!(
            "admin_token_file = \"unused\"\n\
             [circuit]\nopen_ms = 50\nconsecutive_failures = 3\nconsecutive_5xx = 2\n{}",
            site(&[up], extra)
        );
        let (gw, app) = start(&cfg).await;
        let base = format!("http://{up}");
        let trips = |reason: &str| {
            app.metrics
                .upstream_circuit_trips
                .with_label_values(&["app", &base, reason])
                .get()
        };

        // A success between failures starts the count again.
        for path in ["/drop", "/drop", "/ok", "/drop", "/drop"] {
            get(gw, path).await;
        }
        assert_eq!(trips("error"), 0, "{extra}: under the threshold");
        get(gw, "/drop").await;
        assert_eq!(trips("error"), 1, "{extra}: the third in a row");

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(get(gw, "/ok").await.status, 200);
        assert_eq!(get(gw, "/unavailable").await.status, 503);
        assert_eq!(trips("5xx"), 0, "{extra}");
        assert_eq!(get(gw, "/unavailable").await.status, 503);
        assert_eq!(trips("5xx"), 1, "{extra}: the second 503 in a row");
    }
}

#[tokio::test]
async fn a_request_without_upstream_credentials_is_not_sent() {
    let secret = Scratch::file("wafi-refusal-secret", "txt");
    std::fs::write(&secret, "s3cret").unwrap();
    // Never an upstream's port here: a token request would count as a hit.
    let dead = wafi_http::testing::refusing_addr();
    for extra in ["", "[sites.bulkhead]\nmax_in_flight = 64\n"] {
        let (up, hits) = upstream(|_, _| Script::ok("unauthenticated")).await;
        let auth = format!(
            "upstream_auth = {{ kind = \"oauth\", token_url = \"http://{dead}/token\", \
             client_id = \"gw\", client_secret_file = {:?} }}\n{extra}",
            secret.display().to_string()
        );
        let cfg = format!("admin_token_file = \"unused\"\n{}", site(&[up], &auth));
        let (gw, _) = start(&cfg).await;
        let answer = get(gw, "/orders").await;
        assert_eq!(answer.status, 503, "{extra}");
        assert!(!answer.contains("unauthenticated"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }
}

const LEAK: &str = "LEAK_MARKER_4711";

/// An upstream whose answers try to get `LEAK` past response inspection.
async fn leaking_upstream() -> SocketAddr {
    let (up, _) = upstream(|_, path| {
        let leak = format!("before {LEAK} after");
        match path {
            "/clean" => Script::ok("nothing to see"),
            "/leak" => Script::ok(&leak),
            "/stall-leak" => {
                Script::reply(response("text/plain", "", 100_000, leak.as_bytes())).then_stall()
            }
            "/stall-clean" => {
                Script::reply(response("text/plain", "", 100_000, b"partial")).then_stall()
            }
            "/cut-leak" => Script::reply(response("text/plain", "", 500, leak.as_bytes())),
            "/bad-gzip" => {
                let mut body = vec![0x1f, 0x8b, 0x08, 0x00];
                body.extend_from_slice(leak.as_bytes());
                Script::reply(response(
                    "text/plain",
                    "content-encoding: gzip\r\n",
                    body.len(),
                    &body,
                ))
            }
            _ => Script::ok("?"),
        }
    })
    .await;
    up
}

/// A gateway with `policy` over a site of `upstream`, the response rule for
/// `LEAK` loaded.
async fn inspecting(upstream: SocketAddr, policy: &str, extra: &str) -> (SocketAddr, Arc<App>) {
    let dir = Scratch::dir("wafi-refusal-waf");
    let rules = dir.join("rules.conf");
    std::fs::write(
        &rules,
        format!(
            "SecRuleEngine On\nSecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain application/json\n\
             SecRule RESPONSE_BODY \"@contains {LEAK}\" \"id:100001,phase:4,deny,status:500\"\n"
        ),
    )
    .unwrap();
    let policy_file = dir.join("policy.toml");
    std::fs::write(&policy_file, policy).unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\n{extra}\n[waf]\nrules = [{:?}]\n\
         [security]\npolicy_file = {:?}\n{}",
        rules.display().to_string(),
        policy_file.display().to_string(),
        site(
            &[upstream],
            "[sites.timeouts]\nfirst_byte_ms = 2000\nidle_ms = 200\n"
        )
    );
    // The rules and the policy are read while the app is built.
    start(&cfg).await
}

#[tokio::test]
async fn a_response_the_waf_cannot_read_whole_is_still_judged() {
    let up = leaking_upstream().await;
    let (gw, _) = inspecting(
        up,
        "[sites.app]\ninspect_responses = true\nwaf = { mode = \"block\" }\n",
        "",
    )
    .await;

    let clean = get(gw, "/clean").await;
    assert_eq!(clean.status, 200);
    assert!(clean.contains("nothing to see"));

    // Whole, stalled after the leak, or closed short of its length: what
    // arrived is inspected before any of it is passed on.
    for path in ["/leak", "/stall-leak", "/cut-leak"] {
        let answer = get(gw, path).await;
        assert!(answer.status >= 400, "{path}: {}", answer.status);
        assert!(!answer.contains(LEAK), "{path}");
    }

    // A clean body that stalls is not presented as complete.
    let stalled = get(gw, "/stall-clean").await;
    assert!(
        stalled.status != 200 || !stalled.complete(),
        "{} {:?}",
        stalled.status,
        stalled.head
    );

    // A compressed body that does not decompress cannot be inspected.
    let bad = get(gw, "/bad-gzip").await;
    assert_eq!(bad.status, 502);
    assert!(!bad.contains(LEAK));
}

#[tokio::test]
async fn detect_mode_passes_what_block_mode_refuses() {
    let up = leaking_upstream().await;
    let (gw, _) = inspecting(
        up,
        "[sites.app]\ninspect_responses = true\nwaf = { mode = \"detect\" }\n",
        "",
    )
    .await;
    for path in ["/leak", "/bad-gzip"] {
        let answer = get(gw, path).await;
        assert_eq!(answer.status, 200, "{path}");
        assert!(answer.contains(LEAK), "{path}");
    }
}

const EMAIL: &str = "bob.builder@example.com";

/// JSON with personal data, of about `padding` bytes more.
fn personal(padding: usize) -> String {
    format!(
        r#"{{"data":[{{"email":"{EMAIL}","note":"{}"}}]}}"#,
        "x".repeat(padding)
    )
}

/// The gateway with sensitive-data inspection in `mode` and a body budget of
/// 1 KiB, over an upstream of JSON answers holding personal data.
async fn redacting(mode: &str) -> (SocketAddr, Arc<App>) {
    let (up, _) = upstream(|_, path| match path {
        "/chunked" => Script::reply(chunked("application/json", personal(3000).as_bytes())),
        "/sized" => {
            let body = personal(100_000);
            Script::reply(response(
                "application/json",
                "",
                body.len(),
                body.as_bytes(),
            ))
        }
        "/stall" => Script::reply(response(
            "application/json",
            "",
            900,
            personal(10).as_bytes(),
        ))
        .then_stall(),
        _ => Script::ok("?"),
    })
    .await;
    let policy = format!(
        "[sites.app.api]\ndiscover = true\n[sites.app.api.sensitive_data]\nsample = 1.0\n\
         max_bytes = 200000\ndetectors = [\"default\"]\nmode = \"{mode}\"\n"
    );
    inspecting(up, &policy, "[edge]\nmax_buffered_body_bytes = 1024\n").await
}

fn memory_refusals(app: &App) -> u64 {
    app.metrics
        .bulkhead_rejected
        .with_label_values(&["app", "memory"])
        .get()
}

#[tokio::test]
async fn an_api_response_that_does_not_fit_the_budget_is_not_passed_on_unread() {
    let (gw, app) = redacting("redact").await;
    for (n, path) in ["/chunked", "/sized"].into_iter().enumerate() {
        let answer = get(gw, path).await;
        assert_eq!(answer.status, 503, "{path}");
        assert!(!answer.contains(EMAIL), "{path}");
        assert_eq!(memory_refusals(&app), n as u64 + 1, "{path}");
    }
    let stalled = get(gw, "/stall").await;
    assert!(!stalled.contains(EMAIL), "{}", stalled.status);
    assert_eq!(app.metrics.body_budget_bytes.get(), 0, "permits returned");
}

#[tokio::test]
async fn detect_mode_passes_a_response_over_the_budget_whole() {
    let (gw, app) = redacting("detect").await;
    for (path, padding) in [("/chunked", 3000), ("/sized", 100_000)] {
        let answer = get(gw, path).await;
        assert_eq!(answer.status, 200, "{path}");
        assert!(answer.complete(), "{path}: {}", answer.head);
        assert!(answer.contains(EMAIL), "{path}");
        // Nothing of the buffered beginning is lost.
        assert!(answer.body.len() >= personal(padding).len(), "{path}");
    }
    assert_eq!(app.metrics.body_budget_bytes.get(), 0, "permits returned");
}

/// The gateway with `api.response_schemas`, refusing violations when `block`,
/// over an upstream answering `/ok` as declared and `/bad` with a field no
/// schema declares.
async fn schema_checked(block: bool) -> (SocketAddr, Arc<App>) {
    let (up, _) = upstream(|_, path| {
        let (kind, body) = match path {
            "/ok" => ("application/json", r#"{"id":1}"#),
            // NDJSON, declared (`/lines`) and not (`/unlisted`).
            "/lines" | "/unlisted" => ("application/x-ndjson", "{\"id\":1}\n{\"id\":2}\n"),
            _ => ("application/json", r#"{"id":1,"password_hash":"h4sh"}"#),
        };
        Script::reply(response(kind, "", body.len(), body.as_bytes()))
    })
    .await;
    let dir = Scratch::dir("wafi-response-schema");
    let json = "application/json: {schema: {type: object, properties: {id: {type: integer}}}}";
    let operation = format!("get: {{responses: {{'200': {{content: {{{json}}}}}}}}}");
    let lines = format!(
        "get: {{responses: {{'200': {{content: {{{json}, application/x-ndjson: {{}}}}}}}}}}"
    );
    let contract = dir.join("openapi.yaml");
    std::fs::write(
        &contract,
        format!(
            "openapi: 3.0.3\ninfo: {{title: t, version: '1'}}\npaths:\n  /ok:\n    {operation}\n  \
             /bad:\n    {operation}\n  /unlisted:\n    {operation}\n  /lines:\n    {lines}\n"
        ),
    )
    .unwrap();
    let enforce = if block {
        "[sites.app.api.policy]\nresponse_schema_violation = \"block\"\n"
    } else {
        ""
    };
    let policy = format!(
        "[sites.app.api]\nopenapi = {:?}\nresponse_schemas = true\n{enforce}",
        contract.display().to_string()
    );
    inspecting(up, &policy, "").await
}

#[tokio::test]
async fn a_response_outside_its_schema_is_refused_when_enforced() {
    let (gw, _) = schema_checked(true).await;
    assert_eq!(get(gw, "/ok").await.status, 200);
    let bad = get(gw, "/bad").await;
    assert_eq!(bad.status, 502);
    assert!(!bad.contains("h4sh"));
    let (gw, _) = schema_checked(false).await;
    let bad = get(gw, "/bad").await;
    assert_eq!(bad.status, 200);
    assert!(bad.contains("h4sh"));
}

/// The response schema describes one JSON document: a declared NDJSON answer
/// is not held to it, in either mode. One the operation does not declare is.
#[tokio::test]
async fn ndjson_answers_are_not_held_to_the_json_schema() {
    for block in [true, false] {
        let (gw, app) = schema_checked(block).await;
        let lines = get(gw, "/lines").await;
        assert_eq!(lines.status, 200, "block={block}");
        assert!(lines.contains(r#"{"id":2}"#), "block={block}");
        let violations = || {
            app.security.audit.recent(20, |e| {
                e.rule.as_deref() == Some("response_schema_violation")
            })
        };
        assert!(violations().is_empty(), "{:?}", violations());
        let status = get(gw, "/unlisted").await.status;
        assert_eq!(status, if block { 502 } else { 200 });
    }
}

/// A contract deviation in an upstream's answer, detected or refused, is
/// recorded but is not the client's doing: no reputation signal.
#[tokio::test]
async fn api_findings_in_the_upstreams_answer_do_not_score_the_client() {
    let (up, _) = upstream(|_, path| {
        let reply = |status: &str, body: &str| {
            Script::reply(format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            ))
        };
        match path {
            "/secret" | "/refused" => reply("200 OK", r#"{"password":"p"}"#),
            "/status" => reply("500 Internal Server Error", "{}"),
            _ => reply("200 OK", "{}"),
        }
    })
    .await;
    let dir = Scratch::dir("wafi-answer-findings");
    let operation = "get: {responses: {'200': {content: {application/json: {schema: \
                     {type: object, properties: {password: {type: string, writeOnly: true}}}}}}}}";
    let contract = dir.join("openapi.yaml");
    std::fs::write(
        &contract,
        format!(
            "openapi: 3.0.3\ninfo: {{title: t, version: '1'}}\npaths:\n  /secret:\n    \
             {operation}\n  /refused:\n    {operation}\n  /status:\n    {operation}\n"
        ),
    )
    .unwrap();
    let policy = |enforce: &str| {
        format!(
            "[reputation.signals]\napi_violation = 3\n\n\
             [sites.app.api]\ndiscover = true\nopenapi = {:?}\n{enforce}",
            contract.display().to_string()
        )
    };
    let block = "[sites.app.api.policy]\nwrite_only_data_exposure = \"block\"\n";
    let client = std::net::IpAddr::from([127, 0, 0, 1]);
    for (enforce, path, status, rule) in [
        ("", "/secret", 200, "write_only_data_exposure"),
        ("", "/status", 500, "schema_drift"),
        (block, "/refused", 502, "write_only_data_exposure"),
    ] {
        let (gw, app) = inspecting(up, &policy(enforce), "").await;
        assert_eq!(get(gw, path).await.status, status, "{path}");
        let found = || {
            app.security
                .audit
                .recent(20, |e| e.rule.as_deref() == Some(rule))
        };
        // Some are recorded after the response.
        for _ in 0..100 {
            if !found().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!found().is_empty(), "{path}: recorded");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let score = || app.security.reputation.get(client, 3_600_000);
        assert!(score().is_none(), "{path}: {:?}", score().map(|s| s.score));
        // A request outside the contract does score.
        get(gw, "/no-such-path").await;
        for _ in 0..100 {
            if score().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(score().is_some(), "{path}: the control");
    }
}

/// A match of the WAF's response rules counts against the client and toward
/// a ban: such rules often fire on an error the client's probe provoked.
#[tokio::test]
async fn a_response_rule_match_counts_against_the_client() {
    let up = leaking_upstream().await;
    let (gw, app) = inspecting(
        up,
        "[reputation.signals]\nwaf_block = 5\n[auto_ban]\nthreshold = 1\n\
         [sites.app]\ninspect_responses = true\nwaf = { mode = \"block\" }\n",
        "",
    )
    .await;
    assert_eq!(get(gw, "/clean").await.status, 200);
    assert_eq!(get(gw, "/leak").await.status, 500);
    let client = std::net::IpAddr::from([127, 0, 0, 1]);
    let score = app.security.reputation.get(client, 3_600_000);
    assert!(score.is_some_and(|s| s.score > 4.0));
    // The block was a strike, and one is enough here.
    assert_eq!(get(gw, "/clean").await.status, 403);
}

/// A body sent to an operation that declares none is drift in the inventory
/// too, and the patch adds its `requestBody`: what to reconcile before
/// `block`.
#[tokio::test]
async fn a_body_where_none_is_declared_is_drift_in_the_inventory() {
    let (up, _) = upstream(|_, _| Script::reply(response("text/plain", "", 2, b"ok"))).await;
    let dir = Scratch::dir("wafi-undeclared-body");
    let contract = dir.join("openapi.yaml");
    std::fs::write(
        &contract,
        "openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  \
         /items:\n    get: {responses: {'200': {description: ok}}}\n  \
         /plain:\n    get: {responses: {'200': {description: ok}}}\n",
    )
    .unwrap();
    let policy = format!(
        "[sites.app.api]\ndiscover = true\nopenapi = {:?}\n",
        contract.display().to_string()
    );
    let (gw, app) = inspecting(up, &policy, "").await;
    assert_eq!(get(gw, "/plain").await.status, 200);
    let body = r#"{"q":1}"#;
    let mut stream = TcpStream::connect(gw).await.unwrap();
    let request = format!(
        "GET /items HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");

    let policy = app.security.policy.load();
    let api = policy.api("app").unwrap();
    let spec = api.current_spec();
    let now = wafi_common::util::unix_now() as u64;
    let report = api
        .inventory
        .reconcile_at(spec.as_deref(), &api.config, now);
    let endpoint = |path: &str| {
        report["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"] == path)
            .unwrap_or_else(|| panic!("{path}: {report:?}"))
    };
    assert_eq!(endpoint("/items")["lifecycle"], "drifted");
    assert_eq!(
        endpoint("/items")["drift"]["undeclared_request_body"][0],
        "application/json"
    );
    assert_eq!(endpoint("/plain")["lifecycle"], "documented_active");
    let patch = api
        .inventory
        .openapi_patch("app", spec.as_deref(), &api.config, now);
    assert!(
        patch["paths"]["/items"]["get"]["requestBody"]["content"]["application/json"].is_object(),
        "{patch:?}"
    );
    assert!(patch["paths"]["/plain"].is_null(), "{patch:?}");
}
