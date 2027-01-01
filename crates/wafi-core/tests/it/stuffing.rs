//! `[account.detection]` (#67): an account under attack is answered with a
//! challenge or a delay and its owner still signs in; only an address that
//! keeps failing is refused; no user name is logged.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::json::{self, Value};
use wafi_common::scratch::Scratch;
use wafi_core::config::Config;
use wafi_core::{App, admin_router, public_router};

use crate::proxy_refusals::site;

const RIGHT: &str = "right-STUFFINGMARKER";
const VICTIM: &str = "victim-STUFFINGMARKER";
const HOME: &str = "203.0.113.1";
const BROWSER: &str = "Accept: text/html\r\n";
const DELAY: Duration = Duration::from_millis(200);

/// An application: 200 for the right password, else 401.
async fn application() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n @ 1..) = socket.read(&mut chunk).await else {
                        return;
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .map_or(0, |n| n.trim().parse().unwrap());
                    if buf.len() >= end + 4 + length {
                        break;
                    }
                }
                let right = buf.windows(RIGHT.len()).any(|w| w == RIGHT.as_bytes());
                let status = if right { "200 OK" } else { "401 Unauthorized" };
                let reply =
                    format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    addr
}

struct Gw {
    addr: SocketAddr,
    admin: SocketAddr,
    app: Arc<App>,
    dir: Scratch,
}

/// A gateway watching `POST /login` in `mode`, with low thresholds; `extra`
/// goes into `[account.detection]`, `account` and `redis` as they are.
async fn gateway(mode: &str, extra: &str, account: &str, redis: &str) -> Gw {
    let dir = Scratch::dir("wafi-stuffing");
    let path = |name: &str| format!("{:?}", dir.join(name).display().to_string());
    std::fs::create_dir(dir.join("state")).unwrap();
    let policy = format!(
        "[account]\n{account}\n\
         [account.detection]\nmode = \"{mode}\"\nwindow_secs = 86400\n\
         username_failures = 4\nusername_ips = 3\nip_usernames = 3\n\
         address_failures = 4\nstuffing_failures = 6\n\
         delay_ms = 200\nmax_delay_ms = 400\n{extra}\n\
         [[sites.app.logins]]\npath = \"/login\"\n\
         success = {{ status = [200] }}\nfailure = {{ status = [401] }}\n"
    );
    std::fs::write(dir.join("policy.toml"), policy).unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\nrequest_log = {}\n[edge]\ntrusted_proxies = [\"127.0.0.1\"]\n\
         [security]\npolicy_file = {}\nstate_dir = {}\naudit_log = {}\n{redis}\n{}",
        path("requests.jsonl"),
        path("policy.toml"),
        path("state"),
        path("audit.jsonl"),
        site(&[application().await], "")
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
    Gw {
        addr: addrs[0],
        admin: addrs[1],
        app,
        dir,
    }
}

async fn send(addr: SocketAddr, request: String) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("an answer")
        .ok();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (raw[9..12].parse().unwrap(), body.to_string())
}

impl Gw {
    /// One login from `ip`: the status and how long the answer took.
    async fn login(&self, ip: &str, user: &str, password: &str, headers: &str) -> (u16, Duration) {
        let body = format!("username={user}&password={password}");
        let request = format!(
            "POST /login HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nX-Forwarded-For: {ip}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
            body.len()
        );
        let start = Instant::now();
        let status = send(self.addr, request).await.0;
        (status, start.elapsed())
    }

    async fn status(&self, ip: &str, user: &str, password: &str) -> u16 {
        self.login(ip, user, password, "").await.0
    }

    /// Six addresses guess once each at the victim's account.
    async fn attack_the_account(&self) {
        for i in 1..=6 {
            let ip = format!("198.51.100.{i}");
            assert_eq!(self.status(&ip, VICTIM, "wrong").await, 401);
        }
    }

    fn detected(&self, detection: &str) -> u64 {
        self.app
            .metrics
            .login_detections
            .with_label_values(&["app", detection])
            .get()
    }

    fn actions(&self, action: &str, enforced: &str) -> u64 {
        self.app
            .metrics
            .login_actions
            .with_label_values(&["app", action, enforced])
            .get()
    }

    async fn admin(&self, method: &str, path: &str) -> (u16, Value) {
        let request = format!(
            "{method} /admin/v1/security/{path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-admin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (status, body) = send(self.admin, request).await;
        (status, json::from_str(&body).unwrap_or(Value::Null))
    }

    /// The log `name` once it has `marker`.
    async fn written(&self, name: &str, marker: &str) -> String {
        for _ in 0..200 {
            let text = std::fs::read_to_string(self.dir.join(name)).unwrap_or_default();
            if text.contains(marker) {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{marker} in {name}");
    }

    fn clearance(&self, ip: &str) -> String {
        let value = self.app.security.challenger.clearance(
            "app",
            ip.parse().unwrap(),
            "Mozilla/5.0",
            600,
            wafi_core::security::state::now(),
        );
        format!("{BROWSER}Cookie: wafi_clearance={value}\r\n")
    }
}

#[tokio::test]
async fn a_victim_signs_in_during_an_attack_on_their_account() {
    let gw = gateway("block", "", "", "").await;
    assert_eq!(gw.status(HOME, VICTIM, RIGHT).await, 200);
    gw.attack_the_account().await;
    assert_eq!(gw.detected("username_targeted"), 1);
    assert_eq!(gw.detected("distributed_bruteforce"), 1);

    // Where the victim signed in before: nothing.
    let delayed = gw.actions("delay", "yes");
    assert_eq!(gw.status(HOME, VICTIM, RIGHT).await, 200);
    assert_eq!(gw.actions("delay", "yes"), delayed);
    // Elsewhere, in a browser: a challenge, then in.
    let elsewhere = "203.0.113.2";
    assert_eq!(gw.login(elsewhere, VICTIM, RIGHT, BROWSER).await.0, 403);
    let cleared = gw.clearance(elsewhere);
    assert_eq!(gw.login(elsewhere, VICTIM, RIGHT, &cleared).await.0, 200);
    // Elsewhere, by a client that solves no challenge: slowed, then in.
    let (status, took) = gw.login("203.0.113.3", VICTIM, RIGHT, "").await;
    assert_eq!(status, 200);
    assert!(took >= DELAY, "{took:?}");

    // One of the attacking addresses keeps at it: it is refused, clearance
    // and right password or not.
    let attacker = "198.51.100.1";
    for _ in 0..3 {
        assert_eq!(gw.status(attacker, VICTIM, "wrong").await, 401);
    }
    assert_eq!(gw.status(attacker, VICTIM, "wrong").await, 429);
    let cleared = gw.clearance(attacker);
    assert_eq!(gw.login(attacker, VICTIM, RIGHT, &cleared).await.0, 429);
    assert_eq!(gw.detected("address_bruteforce"), 1);
    // And the victim still is not.
    assert_eq!(gw.status(HOME, VICTIM, RIGHT).await, 200);
    assert_eq!(gw.status("203.0.113.4", VICTIM, RIGHT).await, 200);

    let audit = gw.written("audit.jsonl", "login.refused").await;
    assert!(audit.contains("login.distributed_bruteforce"), "{audit}");
    assert!(audit.contains("login.suspicious_success"), "{audit}");
    let requests = gw.written("requests.jsonl", "/login").await;
    for log in [audit, requests] {
        assert!(!log.contains("STUFFINGMARKER"), "{log}");
    }
}

#[tokio::test]
async fn an_address_trying_many_accounts_is_refused_and_others_are_not() {
    let gw = gateway("block", "", "", "").await;
    let stuffer = "198.51.100.9";
    for i in 0..6 {
        assert_eq!(gw.status(stuffer, &format!("user{i}"), "wrong").await, 401);
    }
    assert_eq!(gw.detected("stuffing"), 1);
    assert_eq!(gw.status(stuffer, "user9", RIGHT).await, 429);
    assert_eq!(gw.status(HOME, "user0", RIGHT).await, 200);
}

#[tokio::test]
async fn failures_with_unreadable_credentials_count_against_the_address() {
    let gw = gateway("block", "", "", "").await;
    let ip = "198.51.100.9";
    for user in ["a", "b", "c"] {
        assert_eq!(gw.status(ip, user, "wrong").await, 401);
    }
    // A field given twice: no credentials can be read.
    for _ in 0..3 {
        assert_eq!(gw.status(ip, "d&username=e", "wrong").await, 401);
    }
    assert_eq!(gw.status(ip, "f", "wrong").await, 429);
    assert_eq!(gw.status(ip, "d&username=e", "wrong").await, 429);
}

#[tokio::test]
async fn guesses_sent_at_once_are_held_too() {
    let gw = Arc::new(gateway("block", "", "", "").await);
    let mut guesses = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let gw = gw.clone();
        guesses.spawn(async move { gw.status("198.51.100.1", VICTIM, "wrong").await });
    }
    let answers = guesses.join_all().await;
    let reached = answers.iter().filter(|s| **s == 401).count();
    assert!((1..=8).contains(&reached), "{answers:?}");
    assert_eq!(gw.status(HOME, VICTIM, RIGHT).await, 200);
}

#[tokio::test]
async fn detect_mode_records_and_enforces_nothing() {
    let gw = gateway("detect", "", "", "").await;
    let attacker = "198.51.100.1";
    for _ in 0..8 {
        assert_eq!(gw.status(attacker, VICTIM, "wrong").await, 401);
    }
    assert_eq!(gw.login(attacker, VICTIM, RIGHT, BROWSER).await.0, 200);
    assert_eq!(gw.detected("address_bruteforce"), 1);
    assert!(gw.actions("refuse", "no") > 0);
    assert_eq!(gw.actions("refuse", "yes"), 0);
}

#[tokio::test]
async fn api_block_refuses_only_an_address_that_has_failed() {
    let gw = gateway("block", "api = \"block\"", "", "").await;
    gw.attack_the_account().await;
    // A first try elsewhere passes.
    assert_eq!(gw.status("203.0.113.3", VICTIM, RIGHT).await, 200);
    let guesser = "203.0.113.5";
    assert_eq!(gw.status(guesser, VICTIM, "wrong").await, 401);
    assert_eq!(gw.status(guesser, VICTIM, RIGHT).await, 429);
    assert_eq!(gw.status("203.0.113.6", VICTIM, RIGHT).await, 200);
}

#[tokio::test]
async fn an_operator_switches_login_protection_mode() {
    let gw = gateway("block", "", "", "").await;
    let (status, view) = gw.admin("GET", "login_protection").await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["sites"][0]["active"].as_bool(), Some(false), "{view}");

    let (status, view) = gw.admin("PUT", "login_protection/app").await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["sites"][0]["by"].as_str(), Some("manual"), "{view}");
    assert_eq!(gw.login(HOME, "someone", RIGHT, BROWSER).await.0, 403);
    let (status, took) = gw.login("203.0.113.8", "other", RIGHT, "").await;
    assert_eq!(status, 200);
    assert!(took >= DELAY, "{took:?}");

    assert_eq!(gw.admin("PUT", "login_protection/nope").await.0, 404);
    let (status, view) = gw.admin("DELETE", "login_protection/app").await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["sites"][0]["active"].as_bool(), Some(false), "{view}");
    assert_eq!(
        gw.login("203.0.113.9", "third", RIGHT, BROWSER).await.0,
        200
    );
}

/// Needs a Redis server (WAFI_TEST_REDIS_URL, and WAFI_TEST_REDIS_PASSWORD
/// where it asks).
#[tokio::test]
async fn instances_sharing_redis_see_one_attack() {
    let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
        return;
    };
    let dir = Scratch::dir("wafi-stuffing-shared");
    let file = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).unwrap();
        format!("{:?}", dir.join(name).display().to_string())
    };
    let mut redis = format!(
        "[security.redis]\nurl = {url:?}\nkey_prefix = \"wafi-test-{}:\"\ntimeout_ms = 1000\n",
        wafi_common::rand::u64(..)
    );
    if let Ok(password) = std::env::var("WAFI_TEST_REDIS_PASSWORD") {
        redis.push_str(&format!("password_file = {}\n", file("pass", &password)));
    }
    let account = format!("key_file = {}", file("account.key", &"5a".repeat(32)));
    let a = gateway("block", "", &account, &redis).await;
    let b = gateway("block", "", &account, &redis).await;

    // One or two addresses per instance: neither alone sees three.
    for (gw, ip) in [(&a, "198.51.100.1"), (&b, "198.51.100.2")] {
        for _ in 0..2 {
            assert_eq!(gw.status(ip, VICTIM, "wrong").await, 401);
        }
    }
    assert_eq!(a.status("198.51.100.3", VICTIM, "wrong").await, 401);
    assert_eq!(a.detected("distributed_bruteforce"), 1);
    for gw in [&a, &b] {
        assert_eq!(gw.login(HOME, VICTIM, RIGHT, BROWSER).await.0, 403);
    }
    // One address's failures add up too: refused after four, two on each.
    for _ in 0..2 {
        assert_eq!(b.status("198.51.100.1", VICTIM, "wrong").await, 401);
    }
    assert_eq!(a.status("198.51.100.1", VICTIM, "wrong").await, 429);
}
