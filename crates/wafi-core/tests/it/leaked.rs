//! `[account.leaked_passwords]` (#66): logins with a leaked password are
//! marked for the upstream (and only by the gateway), or refused as set;
//! a lookup that fails lets them through. The range API is stood in for here;
//! no test asks Have I Been Pwned.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::App;

use crate::proxy_refusals::{site, start};

const LEAKED: &str = "password123";
const CLEAN: &str = "correct-horse-LEAKMARKER-7731";
const BANNED: &str = "Company2026!";

/// Request heads, in lower case.
type Seen = Arc<Mutex<Vec<String>>>;

fn sha1_hex(text: &str) -> String {
    wafi_common::hex::encode(wafi_modsec::transformations::sha1(text.as_bytes()))
        .to_ascii_uppercase()
}

/// Read one request (its body by `Content-Length`); the head in lower case.
async fn request(socket: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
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
            return Some(head);
        }
    }
}

/// A server answering each request with what `answer` gives for its head.
async fn server(
    answer: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let record = seen.clone();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (record, answer) = (record.clone(), answer.clone());
            tokio::spawn(async move {
                let Some(head) = request(&mut socket).await else {
                    return;
                };
                record.lock().unwrap().push(head.clone());
                match answer(&head) {
                    Some(reply) => {
                        let _ = socket.write_all(reply.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                    // Say nothing, holding the connection.
                    None => tokio::time::sleep(Duration::from_secs(30)).await,
                }
            });
        }
    });
    (addr, seen)
}

fn reply(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// The application: every login is refused, so that a leaked one signals.
async fn application() -> (SocketAddr, Seen) {
    server(|head| {
        Some(if head.starts_with("post /login") {
            reply("401 Unauthorized", "no")
        } else {
            reply("200 OK", "ok")
        })
    })
    .await
}

/// The range API: it knows [`LEAKED`], with padding.
async fn range_api(stall: bool) -> (SocketAddr, Seen) {
    let hash = sha1_hex(LEAKED);
    server(move |_| {
        let body = format!("{}:0\r\n{}:42\r\n", "0".repeat(35), &hash[5..]);
        (!stall).then(|| reply("200 OK", &body))
    })
    .await
}

struct Gw {
    addr: SocketAddr,
    app: Arc<App>,
    dir: Scratch,
}

/// A gateway with `account` (the settings of `[account.leaked_passwords]`)
/// over `upstream`.
async fn gateway(upstream: SocketAddr, waf: bool, account: &str) -> Gw {
    let dir = Scratch::dir("wafi-leaked");
    let path = |name: &str| format!("{:?}", dir.join(name).display().to_string());
    std::fs::create_dir(dir.join("state")).unwrap();
    let policy = format!(
        "[account.leaked_passwords]\n{account}\n\
         [[sites.app.logins]]\npath = \"/login\"\n\
         success = {{ status = [200] }}\nfailure = {{ status = [401] }}\n\
         [[sites.app.logins]]\npath = \"/signup\"\nkind = \"signup\"\n\
         success = {{ status = [200] }}\nfailure = {{ status = [409] }}\n\
         [[sites.app.logins]]\npath = \"/password\"\nkind = \"change_password\"\n\
         success = {{ status = [200] }}\nfailure = {{ status = [409] }}\n\
         [reputation]\n"
    );
    std::fs::write(dir.join("policy.toml"), policy).unwrap();
    let cfg = format!(
        "admin_token_file = \"unused\"\nrequest_log = {}\n[security]\npolicy_file = {}\nstate_dir = {}\naudit_log = {}\n{}{}",
        path("requests.jsonl"),
        path("policy.toml"),
        path("state"),
        path("audit.jsonl"),
        if waf { "[waf]\nsemantic = true\n" } else { "" },
        site(&[upstream], "")
    );
    let (addr, app) = start(&cfg).await;
    Gw { addr, app, dir }
}

fn hibp(range: SocketAddr, extra: &str) -> String {
    format!("source = \"hibp\"\nurl = \"http://{range}\"\n{extra}")
}

/// `method path` with `headers` and a form body; the status and the whole
/// answer.
async fn send(gw: &Gw, method_path: &str, headers: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(gw.addr).await.unwrap();
    let request = format!(
        "{method_path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("an answer")
        .ok();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    (raw[9..12].parse().unwrap(), raw)
}

async fn login(gw: &Gw, password: &str, headers: &str) -> (u16, String) {
    let body = format!("username=ann&password={password}");
    send(gw, "POST /login", headers, &body).await
}

fn counted(app: &App, kind: &str, action: &str) -> u64 {
    app.metrics
        .leaked_passwords
        .with_label_values(&["app", kind, action])
        .get()
}

fn last(seen: &Seen) -> String {
    seen.lock().unwrap().last().cloned().expect("a request")
}

fn marked(head: &str) -> bool {
    head.contains("leaked-password") || head.contains("leaked_password")
}

async fn leaked_logins_are_marked(waf: bool) {
    let (up, seen) = application().await;
    let (range, asked) = range_api(false).await;
    let gw = gateway(up, waf, &hibp(range, "")).await;

    assert_eq!(login(&gw, LEAKED, "").await.0, 401);
    assert!(
        last(&seen).contains("wafi-leaked-password: 1"),
        "{}",
        last(&seen)
    );
    let hash = sha1_hex(LEAKED).to_ascii_lowercase();
    let head = last(&asked);
    assert!(
        head.starts_with(&format!("get /range/{} http/1.1", &hash[..5])),
        "{head}"
    );
    assert!(head.contains("add-padding: true"), "{head}");
    assert!(!head.contains(&hash[5..]), "{head}");

    // Cached: not asked again.
    assert_eq!(login(&gw, LEAKED, "").await.0, 401);
    assert_eq!(asked.lock().unwrap().len(), 1);

    // A client's own mark is removed, in any spelling and on any path.
    let forged = "Wafi-Leaked-Password: 1\r\nwafi_leaked_password: 1\r\n";
    assert_eq!(login(&gw, CLEAN, forged).await.0, 401);
    assert!(!marked(&last(&seen)), "{}", last(&seen));
    assert_eq!(send(&gw, "GET /page", forged, "").await.0, 200);
    assert!(!marked(&last(&seen)), "{}", last(&seen));
    // Naming it in `Connection` does not remove the gateway's.
    let nominated = "Connection: Wafi-Leaked-Password\r\n";
    assert_eq!(login(&gw, LEAKED, nominated).await.0, 401);
    assert!(
        last(&seen).contains("wafi-leaked-password: 1"),
        "{}",
        last(&seen)
    );

    assert_eq!(counted(&gw.app, "login", "header"), 3);
    // Each leaked login the application refused signals.
    let signals = gw
        .app
        .metrics
        .reputation_signals
        .with_label_values(&["account:leaked_attempt"])
        .get();
    assert_eq!(signals, 3);

    let audit = written(&gw, "audit.jsonl", "leaked_password", 3).await;
    let requests = written(&gw, "requests.jsonl", "/page", 1).await;
    for log in [&audit, &requests] {
        for secret in [LEAKED, CLEAN, "LEAKMARKER"] {
            assert!(!log.contains(secret), "{secret} in {log}");
        }
    }
}

/// The log `name` once it has `n` lines of `marker`.
async fn written(gw: &Gw, name: &str, marker: &str, n: usize) -> String {
    for _ in 0..200 {
        let text = std::fs::read_to_string(gw.dir.join(name)).unwrap_or_default();
        if text.lines().filter(|l| l.contains(marker)).count() >= n {
            return text;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{n} lines of {marker} in {name}");
}

#[tokio::test]
async fn leaked_logins_are_marked_without_the_waf() {
    leaked_logins_are_marked(false).await;
}

#[tokio::test]
async fn leaked_logins_are_marked_with_the_waf() {
    leaked_logins_are_marked(true).await;
}

#[tokio::test]
async fn a_failed_lookup_lets_the_login_through() {
    let (up, seen) = application().await;
    let (range, _) = range_api(true).await;
    let banned = Scratch::file("wafi-banned", "txt");
    std::fs::write(&banned, format!("{BANNED}\n")).unwrap();
    let extra = format!(
        "timeout_ms = 200\nextra_files = [{:?}]",
        banned.display().to_string()
    );
    let gw = gateway(up, false, &hibp(range, &extra)).await;
    assert_eq!(login(&gw, LEAKED, "").await.0, 401);
    assert!(!marked(&last(&seen)), "{}", last(&seen));
    let errors = gw.app.metrics.leaked_check_errors.clone();
    assert_eq!(errors.with_label_values(&["timeout"]).get(), 1);
    // The banned list needs no lookup.
    assert_eq!(login(&gw, "Company2026%21", "").await.0, 401);
    assert!(
        last(&seen).contains("wafi-leaked-password: 1"),
        "{}",
        last(&seen)
    );
    assert_eq!(errors.with_label_values(&["timeout"]).get(), 1);
}

#[tokio::test]
async fn block_and_reject_refuse_before_the_upstream() {
    let (up, seen) = application().await;
    let (range, _) = range_api(false).await;
    let extra = "action = \"block\"\nnew_password = \"reject\"";
    let gw = gateway(up, false, &hibp(range, extra)).await;
    let (status, answer) = login(&gw, LEAKED, "").await;
    assert_eq!(status, 403, "{answer}");
    assert!(answer.contains("data breach"), "{answer}");
    let body = format!("username=ann&password={LEAKED}");
    let (status, answer) = send(&gw, "POST /signup", "", &body).await;
    assert_eq!(status, 422, "{answer}");
    // A password change names its user by the session, not the body.
    let body = format!("password={LEAKED}");
    let (status, answer) = send(&gw, "POST /password", "", &body).await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(counted(&gw.app, "change_password", "reject"), 1);
    assert_eq!(seen.lock().unwrap().len(), 0);
    assert_eq!(login(&gw, CLEAN, "").await.0, 401);
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(counted(&gw.app, "login", "block"), 1);
    assert_eq!(counted(&gw.app, "signup", "reject"), 1);
    let audit = written(&gw, "audit.jsonl", "leaked_password", 3).await;
    assert!(!audit.contains(LEAKED), "{audit}");
}

#[tokio::test]
async fn a_challenge_passes_a_client_with_a_clearance() {
    let (up, seen) = application().await;
    let (range, _) = range_api(false).await;
    let gw = gateway(up, false, &hibp(range, "action = \"challenge\"")).await;
    let (status, page) = login(&gw, LEAKED, "Accept: text/html\r\n").await;
    assert_eq!(status, 403);
    assert!(
        page.contains("text/html") && page.contains("<script"),
        "{page}"
    );
    let (status, answer) = login(&gw, LEAKED, "Accept: application/json\r\n").await;
    assert_eq!(status, 403);
    assert!(
        answer
            .to_ascii_lowercase()
            .contains("x-wafi-challenge-required"),
        "{answer}"
    );
    assert_eq!(seen.lock().unwrap().len(), 0);
    let clearance = gw.app.security.challenger.clearance(
        "app",
        "127.0.0.1".parse().unwrap(),
        "Mozilla/5.0",
        600,
        wafi_core::security::state::now(),
    );
    let cookie = format!("Cookie: wafi_clearance={clearance}\r\n");
    assert_eq!(login(&gw, LEAKED, &cookie).await.0, 401);
    assert!(
        last(&seen).contains("wafi-leaked-password: 1"),
        "{}",
        last(&seen)
    );
    assert_eq!(counted(&gw.app, "login", "challenge"), 2);
}

#[tokio::test]
async fn an_index_file_is_searched_without_the_network() {
    let dir = Scratch::dir("wafi-pwned-index");
    std::fs::write(dir.join("pwned.txt"), format!("{}:9\n", sha1_hex(LEAKED))).unwrap();
    let index = dir.join("pwned.bin");
    wafi_core::security::leaked::build_index(&dir.join("pwned.txt"), &index).unwrap();
    let (up, seen) = application().await;
    let account = format!(
        "source = \"file\"\nfile = {:?}\nheader = \"X-Pwned\"\naction = \"log\"",
        index.display().to_string()
    );
    let gw = gateway(up, false, &account).await;
    assert_eq!(login(&gw, LEAKED, "X-Pwned: 1\r\n").await.0, 401);
    // Logged only, and the client's mark removed.
    assert!(!last(&seen).contains("x-pwned"), "{}", last(&seen));
    assert_eq!(counted(&gw.app, "login", "log"), 1);
    assert_eq!(login(&gw, CLEAN, "").await.0, 401);
    assert_eq!(counted(&gw.app, "login", "log"), 1);
}
