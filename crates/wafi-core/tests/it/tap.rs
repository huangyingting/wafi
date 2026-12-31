//! Tap sites: copies of requests another proxy serves (nginx `mirror`, Envoy
//! request mirroring) are answered 204 and judged as an inline site would,
//! without being forwarded, refused or counted against anyone.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::App;
use wafi_core::security::audit::SecurityEvent;

use crate::proxy_refusals::{Script, start, upstream};

const CLIENT: &str = "203.0.113.7";
const ATTACK: &str = "/search?q=evilpayload";

/// One request on its own connection; the response's status and text.
async fn exchange(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut raw))
        .await
        .expect("the gateway ends the response")
        .ok();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .get(9..12)
        .and_then(|s| s.parse().ok())
        .expect("status");
    (status, text)
}

/// A client's request as it reaches the gateway, inline or as the copy a
/// proxy mirrors: the original's head and body, its client in
/// `X-Forwarded-For`.
fn request(host: &str, method: &str, path: &str, body: &str) -> String {
    let body_headers = if body.is_empty() {
        String::new()
    } else {
        format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: {CLIENT}\r\n\
         User-Agent: test\r\n{body_headers}Connection: close\r\n\r\n{body}"
    )
}

async fn send(gw: SocketAddr, host: &str, method: &str, path: &str, body: &str) -> u16 {
    exchange(gw, &request(host, method, path, body)).await.0
}

async fn mirror(gw: SocketAddr, method: &str, path: &str, body: &str) -> u16 {
    send(gw, "mirror.test", method, path, body).await
}

async fn inline(gw: SocketAddr, path: &str) -> u16 {
    send(gw, "app.test", "GET", path, "").await
}

fn tapped_requests(app: &App, outcome: &str) -> u64 {
    app.metrics
        .tap_requests
        .with_label_values(&["mirror", outcome])
        .get()
}

/// Wait until `n` mirrored requests have been judged or dropped.
async fn settled(app: &App, n: u64) {
    for _ in 0..400 {
        let done: u64 = ["passed", "would_block", "error", "dropped"]
            .iter()
            .map(|o| tapped_requests(app, o))
            .sum();
        if done >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("mirrored requests were not judged");
}

fn tap_events(app: &App) -> Vec<SecurityEvent> {
    app.security.audit.recent(200, |e| e.tap)
}

const POLICY: &str = r#"
[sites.app]
waf = { mode = "block" }

[sites.mirror]
waf = { mode = "block" }

[sites.mirror.api]
discover = true

[auto_ban]
threshold = 3
window_secs = 60
ban_secs = 600

[[rules]]
name = "rare"
action = "rate_limit"
limit = { requests = 2, window_secs = 60, by = ["ip"] }
when = { path = ["/limited"] }

[[rules]]
name = "trap"
action = "ban"
ban_secs = 600
when = { path = ["/trap"] }

[[rules]]
name = "puzzle"
action = "challenge"
when = { path = ["/puzzle"] }
"#;

/// A gateway with the site `app` of `upstream` and the tap site `mirror`.
async fn gateway(upstream: SocketAddr, extra: &str) -> (SocketAddr, Arc<App>) {
    let dir = Scratch::dir("wafi-tap");
    let rules = dir.join("rules.conf");
    std::fs::write(
        &rules,
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule ARGS \"@contains evilpayload\" \"id:100001,phase:2,deny,status:403\"\n",
    )
    .unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(&policy, POLICY).unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\ntrust_loopback_forwarded_for = true\n{extra}\n\
         [waf]\nrules = [{:?}]\n\
         [security]\npolicy_file = {:?}\n\
         [[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://{upstream}\"]\n\
         [[sites]]\nname = \"mirror\"\nkind = \"tap\"\nhosts = [\"mirror.test\"]\nmax_body_bytes = 256\n",
        rules.display().to_string(),
        policy.display().to_string(),
    );
    // The rules and the policy are read while the app is built.
    start(&cfg).await
}

/// The admin API of a running app.
async fn admin(app: &Arc<App>) -> SocketAddr {
    let gw = wafi_core::ext::Gateway::new(app.clone(), vec![]).unwrap();
    let router = wafi_core::admin_router(gw);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn mirrored_requests_are_judged_and_nothing_is_refused_or_counted() {
    let (up, hits) = upstream(|_, _| Script::ok("app")).await;
    let (gw, app) = gateway(up, "").await;

    // Benign or not, the sender hears 204 and nothing reaches an upstream.
    assert_eq!(mirror(gw, "GET", "/catalog?page=2", "").await, 204);
    settled(&app, 1).await;
    assert_eq!(tapped_requests(&app, "passed"), 1);
    assert!(tap_events(&app).is_empty(), "{:?}", tap_events(&app));

    // A head rule, a body rule and the semantic rules.
    for (method, path, body) in [
        ("GET", ATTACK, ""),
        ("POST", "/form", "name=evilpayload"),
        (
            "GET",
            "/item?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20-",
            "",
        ),
        ("GET", ATTACK, ""),
        ("GET", ATTACK, ""),
    ] {
        assert_eq!(mirror(gw, method, path, body).await, 204, "{path}");
    }
    settled(&app, 6).await;
    assert_eq!(tapped_requests(&app, "would_block"), 5);
    let events = tap_events(&app);
    assert!(events.len() >= 5, "{events:?}");
    assert!(
        events
            .iter()
            .all(|e| e.action == "would_block" && e.site.as_deref() == Some("mirror")),
        "{events:?}"
    );
    assert!(events.iter().all(|e| e.client_ip == CLIENT), "{events:?}");

    // Past the auto-ban threshold, the client is not banned.
    assert_eq!(inline(gw, "/catalog").await, 200);

    // Rate limits are not counted, ban rules ban nobody and no challenge is
    // served.
    for _ in 0..5 {
        assert_eq!(mirror(gw, "GET", "/limited", "").await, 204);
    }
    assert_eq!(mirror(gw, "GET", "/trap", "").await, 204);
    let (status, answer) = exchange(gw, &request("mirror.test", "GET", "/puzzle", "")).await;
    assert_eq!(status, 204, "{answer}");
    assert!(
        !answer.to_ascii_lowercase().contains("set-cookie"),
        "{answer}"
    );
    settled(&app, 13).await;
    let actions = |rule: &str| {
        tap_events(&app)
            .into_iter()
            .filter(|e| e.rule.as_deref() == Some(rule))
            .map(|e| e.action)
            .collect::<Vec<_>>()
    };
    assert_eq!(actions("trap"), ["would_block"]);
    assert_eq!(actions("puzzle"), ["would_challenge"]);
    assert_eq!(actions("rare"), Vec::<String>::new());
    let client = CLIENT.parse().unwrap();
    assert!(app.security.ban_decision(client).is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 1, "only the inline request");

    // The inline site's limit starts from zero and is enforced as ever.
    assert_eq!(inline(gw, "/limited").await, 200);
    assert_eq!(inline(gw, "/limited").await, 200);
    assert_eq!(inline(gw, "/limited").await, 429);
    assert_eq!(inline(gw, ATTACK).await, 403);

    // A body over the site's limit, refused inline before it is read.
    let big = "a=".to_string() + &"x".repeat(1000);
    assert_eq!(mirror(gw, "POST", "/upload", &big).await, 204);
    settled(&app, 14).await;
    assert!(
        tap_events(&app)
            .iter()
            .any(|e| e.source == "body_limit" && e.status == 413 && e.action == "would_block")
    );

    // What was mirrored is in the site's API inventory.
    let admin = admin(&app).await;
    let (status, inventory) = exchange(
        admin,
        "GET /admin/v1/api/inventory?site=mirror HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Bearer test-admin\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "{inventory}");
    assert!(inventory.contains("/catalog"), "{inventory}");
}

#[tokio::test]
async fn mirrored_requests_past_the_taps_own_limit_are_dropped() {
    let (up, _) = upstream(|_, _| Script::ok("app")).await;
    let (gw, app) = gateway(up, "[tap]\nmax_in_flight = 1\n").await;

    // A sender partway through a body holds the one slot.
    let whole = request("mirror.test", "POST", "/form", "name=evilpayload");
    let (first, rest) = whole.split_at(whole.len() - 4);
    let mut slow = TcpStream::connect(gw).await.unwrap();
    slow.write_all(first.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(mirror(gw, "GET", ATTACK, "").await, 204);
    assert_eq!(tapped_requests(&app, "dropped"), 1);
    // Inline traffic has limits of its own.
    assert_eq!(inline(gw, "/catalog").await, 200);

    slow.write_all(rest.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    slow.read_to_end(&mut raw).await.unwrap();
    assert!(raw.starts_with(b"HTTP/1.1 204"));
    settled(&app, 2).await;
    assert_eq!(tapped_requests(&app, "would_block"), 1);
}
