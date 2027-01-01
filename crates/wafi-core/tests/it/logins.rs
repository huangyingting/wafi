//! `[[sites.<name>.logins]]` (#65): credentials read from each body format,
//! the outcome judged from the application's answer, bodies forwarded as they
//! came, and no password or user name in any log.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::logging::Filter;
use wafi_common::scratch::Scratch;
use wafi_core::App;

use crate::proxy_refusals::{site, start};

const PASSWORD: &str = "Sup3rSecretPw-LOGINMARKER";
const WRONG: &str = "Wr0ngGuessPw-LOGINMARKER";
const USER: &str = "Alice.Marker@Example.com";

type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// An application: it records each body it gets and answers by it.
async fn application() -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let record = seen.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let record = record.clone();
            tokio::spawn(async move {
                let _ = serve(socket, record).await;
            });
        }
    });
    (addr, seen)
}

async fn serve(mut socket: TcpStream, record: Seen) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let (path, body) = loop {
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
        let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
        let rest = &buf[end + 4..];
        let body = if head.contains("transfer-encoding: chunked") {
            dechunk(rest)
        } else {
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |n| n.trim().parse().unwrap());
            (rest.len() >= length).then(|| rest[..length].to_vec())
        };
        if let Some(body) = body {
            break (path, body);
        }
    };
    let right = contains(&body, PASSWORD);
    record.lock().unwrap().push((path.clone(), body));
    let (status, extra) = match path.trim_end_matches('/') {
        "/api/login" if right => ("200 OK", "set-cookie: session=abc; HttpOnly\r\n"),
        "/api/login" => ("401 Unauthorized", ""),
        "/form-login" if right => (
            "302 Found",
            "location: /home\r\nset-cookie: session=abc\r\n",
        ),
        "/form-login" => ("302 Found", "location: /login?error=1\r\n"),
        "/signup" => ("201 Created", ""),
        "/oauth/token" if right => ("200 OK", ""),
        "/oauth/token" => ("400 Bad Request", ""),
        _ => ("200 OK", ""),
    };
    let reply =
        format!("HTTP/1.1 {status}\r\n{extra}content-length: 2\r\nconnection: close\r\n\r\nok");
    socket.write_all(reply.as_bytes()).await?;
    socket.shutdown().await
}

/// The data of a chunked body, once its last chunk is here.
fn dechunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let size =
            usize::from_str_radix(std::str::from_utf8(&rest[..line]).ok()?.trim(), 16).ok()?;
        rest = &rest[line + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

async fn send(gw: SocketAddr, path: &str, content_type: &str, body: &[u8], chunked: bool) -> u16 {
    let mut stream = TcpStream::connect(gw).await.unwrap();
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_string()
    } else {
        format!("Content-Length: {}", body.len())
    };
    let method = if body.is_empty() { "GET" } else { "POST" };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: app.test\r\nContent-Type: {content_type}\r\nUser-Agent: Mozilla/5.0\r\n{framing}\r\nConnection: close\r\n\r\n"
    );
    let mut request = head.into_bytes();
    if chunked {
        for piece in body.chunks(8000) {
            request.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            request.extend_from_slice(piece);
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"0\r\n\r\n");
    } else {
        request.extend_from_slice(body);
    }
    stream.write_all(&request).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("an answer")
        .ok();
    String::from_utf8_lossy(raw.get(9..12).expect("a status line"))
        .parse()
        .unwrap()
}

const POLICY: &str = r#"
[[sites.app.logins]]
path = "/api/login"
username = "$.email"
password = "$.password"
success = { status = [200], set_cookie = "session" }
failure = { status = [401, 403] }

[[sites.app.logins]]
path = "/form-login"
success = { status = [302], set_cookie = "session" }
failure = { location = "/login?error*" }

[[sites.app.logins]]
path = "/signup"
kind = "signup"
success = { status = [201] }
failure = { status = [409] }

[[sites.app.logins]]
path = "/oauth/token"
oauth_password_grant = true
success = { status = [200] }
failure = { status = [400, 401] }
"#;

struct Gw {
    addr: SocketAddr,
    app: Arc<App>,
    dir: Scratch,
}

async fn gateway(upstream: SocketAddr, waf: bool, account: &str) -> Gw {
    gateway_of(upstream, waf, &format!("{account}{POLICY}")).await
}

async fn gateway_of(upstream: SocketAddr, waf: bool, policy: &str) -> Gw {
    let dir = Scratch::dir("wafi-logins");
    let path = |name: &str| format!("{:?}", dir.join(name).display().to_string());
    std::fs::create_dir(dir.join("state")).unwrap();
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

fn count(app: &App, kind: &str, outcome: &str) -> u64 {
    app.metrics
        .logins
        .with_label_values(&["app", kind, outcome])
        .get()
}

/// The lines of `file` once `n` of them hold `marker`.
async fn lines(file: &std::path::Path, marker: &str, n: usize) -> String {
    for _ in 0..200 {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        if text.lines().filter(|l| l.contains(marker)).count() >= n {
            return text;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{n} lines of {marker} in {}", file.display());
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn logins_are_judged_and_nothing_secret_is_logged(waf: bool) {
    let traced = Sink::default();
    let writer = traced.clone();
    let logger = wafi_common::logging::builder()
        .filter(Filter::level(tracing::Level::TRACE))
        .ansi(false)
        .writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(logger);

    let (up, seen) = application().await;
    let gw = gateway(up, waf, "").await;

    let json = |email: &str, password: &str| {
        format!("{{\"email\":\"{email}\",\"password\":\"{password}\"}}")
    };
    let form = |password: &str| format!("username={USER}&password={password}&next=%2F");
    let multipart = format!(
        "--XX\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\n{USER}\r\n\
         --XX\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{PASSWORD}\r\n\
         --XX--\r\n"
    );
    const JSON: &str = "application/json";
    const FORM: &str = "application/x-www-form-urlencoded";
    // Too long to read: forwarded whole, outcome unknown.
    let long = format!("{}&pad={}", form(PASSWORD), "a".repeat(300 * 1024));
    let spaced = format!("  {} ", USER.to_ascii_lowercase());
    let requests: Vec<(&str, &str, String, bool, u16)> = vec![
        ("/api/login", JSON, json(USER, PASSWORD), false, 200),
        ("/api/login", JSON, json(&spaced, WRONG), true, 401),
        ("/form-login", FORM, form(PASSWORD), false, 302),
        ("/form-login/", FORM, form(WRONG), false, 302),
        (
            "/signup",
            "multipart/form-data; boundary=XX",
            multipart,
            false,
            201,
        ),
        (
            "/oauth/token",
            FORM,
            format!("grant_type=password&username={USER}&password={PASSWORD}"),
            false,
            200,
        ),
        (
            "/oauth/token",
            FORM,
            "grant_type=client_credentials".into(),
            false,
            400,
        ),
        ("/form-login", FORM, long, true, 302),
        ("/other", FORM, form(WRONG), false, 200),
    ];
    for (i, (path, content_type, body, chunked, status)) in requests.iter().enumerate() {
        let got = send(gw.addr, path, content_type, body.as_bytes(), *chunked).await;
        assert_eq!(got, *status, "request {i} {path}");
        let (to, received) = seen.lock().unwrap()[i].clone();
        assert_eq!(to, *path, "request {i}");
        assert_eq!(received, body.as_bytes(), "request {i}: forwarded changed");
    }
    // A request without a body is no login.
    assert_eq!(send(gw.addr, "/api/login", JSON, b"", false).await, 401);

    for (kind, outcome, n) in [
        ("login", "success", 3),
        ("login", "failure", 2),
        ("signup", "success", 1),
        ("login", "unknown", 1),
        ("signup", "failure", 0),
    ] {
        assert_eq!(count(&gw.app, kind, outcome), n, "{kind} {outcome}");
    }
    let events = gw.app.security.audit.recent(100, |e| e.source == "login");
    let details: Vec<&str> = events.iter().filter_map(|e| e.detail.as_deref()).collect();
    assert_eq!(details.len(), 7, "{details:?}");
    let hmacs: std::collections::BTreeSet<&str> = details
        .iter()
        .filter_map(|d| d.split("user=").nth(1))
        .filter(|u| *u != "-")
        .collect();
    assert_eq!(hmacs.len(), 1, "one user, however spelled: {details:?}");

    let audit = lines(&gw.dir.join("audit.jsonl"), "\"login\"", 7).await;
    let requests_log = lines(&gw.dir.join("requests.jsonl"), "endpoint", 10).await;
    let traced = String::from_utf8_lossy(&traced.0.lock().unwrap()).into_owned();
    let metrics = gw.app.metrics.registry.render();
    let recent = format!("{events:?}");
    for (name, log) in [
        ("audit", &audit),
        ("requests", &requests_log),
        ("trace", &traced),
        ("metrics", &metrics),
        ("recent", &recent),
    ] {
        let lower = log.to_ascii_lowercase();
        for secret in [PASSWORD, WRONG, USER, "alice"] {
            assert!(
                !lower.contains(&secret.to_ascii_lowercase()),
                "{secret} in the {name} log"
            );
        }
    }
    let key = gw.dir.join("state").join("account.key");
    let text = std::fs::read_to_string(&key).expect("the deployment's key");
    assert_eq!(text.trim().len(), 64);
}

#[tokio::test]
async fn without_the_waf_the_body_is_read_ahead() {
    logins_are_judged_and_nothing_secret_is_logged(false).await;
}

#[tokio::test]
async fn with_the_waf_its_buffered_body_is_read() {
    logins_are_judged_and_nothing_secret_is_logged(true).await;
}

#[tokio::test]
async fn log_usernames_writes_the_name_but_never_the_password() {
    let (up, _) = application().await;
    let gw = gateway(up, false, "[account]\nlog_usernames = true\n").await;
    let body = format!("username={USER}&password={WRONG}");
    let got = send(
        gw.addr,
        "/form-login",
        "application/x-www-form-urlencoded",
        body.as_bytes(),
        false,
    )
    .await;
    assert_eq!(got, 302);
    let audit = lines(&gw.dir.join("audit.jsonl"), "\"login\"", 1).await;
    assert!(audit.contains(USER), "{audit}");
    assert!(!audit.contains(WRONG), "{audit}");
}

/// `unreadable`: `block` refuses what the gateway cannot read before the
/// application sees it, `detect` records it, and by default it passes.
async fn unreadable_logins_are_refused_where_asked(waf: bool) {
    let (up, seen) = application().await;
    let policy = POLICY
        .replacen(
            "password = \"$.password\"\n",
            "password = \"$.password\"\nunreadable = \"block\"\n",
            1,
        )
        .replacen(
            "path = \"/form-login\"\n",
            "path = \"/form-login\"\nunreadable = \"detect\"\n",
            1,
        );
    let gw = gateway_of(up, waf, &policy).await;
    const JSON: &str = "application/json";
    let good = format!("{{\"email\":\"{USER}\",\"password\":\"{PASSWORD}\"}}");
    assert_eq!(
        send(gw.addr, "/api/login", JSON, good.as_bytes(), false).await,
        200
    );
    let twice = good.replacen('{', "{\"password\":\"x\",", 1);
    let no_password = format!("{{\"email\":\"{USER}\"}}");
    for (path, content_type, body) in [
        ("/api/login", JSON, twice.as_str()),
        ("/api/login", "text/plain", good.as_str()),
        ("/api/login", JSON, no_password.as_str()),
        ("/api/login", JSON, "{"),
        ("/api/login?password=x", JSON, good.as_str()),
    ] {
        let status = send(gw.addr, path, content_type, body.as_bytes(), false).await;
        assert_eq!(status, 400, "{path} {content_type} {body}");
    }
    // A POST without a body.
    let mut stream = TcpStream::connect(gw.addr).await.unwrap();
    stream
        .write_all(
            b"POST /api/login?email=a&password=b HTTP/1.1\r\nHost: app.test\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    assert_eq!(&answer[9..12], b"400");
    assert_eq!(seen.lock().unwrap().len(), 1, "only the readable one");

    // Detect and off forward what they cannot read.
    for path in ["/form-login", "/signup"] {
        let status = send(gw.addr, path, "text/plain", b"nonsense", false).await;
        assert!(status == 302 || status == 201, "{path}: {status}");
    }
    assert_eq!(seen.lock().unwrap().len(), 3);

    let events = gw
        .app
        .security
        .audit
        .recent(100, |e| e.rule.as_deref() == Some("login.unreadable"));
    let of = |action: &str| events.iter().filter(|e| e.action == action).count();
    assert_eq!((of("block"), of("detect")), (6, 1), "{events:?}");
}

#[tokio::test]
async fn unreadable_logins_without_the_waf() {
    unreadable_logins_are_refused_where_asked(false).await;
}

#[tokio::test]
async fn unreadable_logins_with_the_waf() {
    unreadable_logins_are_refused_where_asked(true).await;
}
