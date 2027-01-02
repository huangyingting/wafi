//! The edge product: the core and authentication, without the LLM API. Its
//! binary checks configurations and serves proxy sites.

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_wafi-edge");

fn temp_dir() -> wafi_common::scratch::Scratch {
    let dir = wafi_common::scratch::Scratch::dir("wafi-edge");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "admin-token").unwrap();
    std::fs::write(dir.join("keys.json"), "{\"keys\":[]}").unwrap();
    dir
}

fn check(dir: &Path, body: &str) -> (bool, String) {
    let config = dir.join("edge.toml");
    std::fs::write(
        &config,
        format!(
            "admin_token_file = \"{}/admin.token\"\n{body}",
            dir.display()
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["check", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn checks_what_the_edge_serves() {
    let dir = temp_dir();
    let proxy =
        "[[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:9\"]\n";
    // Sites are proxies by default here.
    let (ok, out) = check(&dir, proxy);
    assert!(ok, "{out}");
    assert!(out.contains("site app: app.test -> reverse proxy"), "{out}");
    // Authentication is part of the edge.
    let (ok, out) = check(
        &dir,
        &format!(
            "keys_file = \"{}/keys.json\"\n{proxy}auth = {{ exclude_paths = [\"/health\"] }}\n",
            dir.display()
        ),
    );
    assert!(ok, "{out}");
    assert!(
        out.contains("authentication") && out.contains("api keys: 0 enabled"),
        "{out}"
    );
    // The LLM API is not.
    let (ok, out) = check(&dir, &format!("{proxy}[[models]]\nname = \"m\"\n"));
    assert!(!ok && out.contains("unknown field `models`"), "{out}");
    let (ok, out) = check(
        &dir,
        "[[sites]]\nname = \"llm\"\nhosts = [\"llm.test\"]\nkind = \"llm\"\n",
    );
    assert!(
        !ok && out.contains("kind llm is not served by wafi-edge"),
        "{out}"
    );
    // Nor in a route of a proxy site.
    let (ok, out) = check(
        &dir,
        &format!("{proxy}[[sites.routes]]\npath = \"/ai/\"\nkind = \"llm\"\nstrip_prefix = true\n"),
    );
    assert!(
        !ok && out.contains("route /ai/: kind llm is not served by wafi-edge"),
        "{out}"
    );
    // Sites are named.
    let (ok, out) = check(
        &dir,
        "[[sites]]\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:9\"]\n",
    );
    assert!(!ok && out.contains("missing field `name`"), "{out}");

    let version = Command::new(BIN).arg("version").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("wafi-edge {} (core, auth, wasm)", env!("CARGO_PKG_VERSION"))
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn check_reports_rules_that_cannot_work() {
    let dir = temp_dir();
    let rules = dir.join("custom.conf");
    let config = format!(
        "[waf]\nsemantic = false\nrules = [\"{}\"]\n",
        rules.display()
    );
    std::fs::write(
        &rules,
        "SecRul ARGS \"@contains a\" \"id:1001,phase:2,deny\"\n",
    )
    .unwrap();
    let (ok, out) = check(&dir, &config);
    assert!(!ok && out.contains("unknown directive SecRul"), "{out}");
    std::fs::write(
        &rules,
        "SecRule ARGS \"@rx (?<=a\" \"id:1002,phase:2,deny\"\n",
    )
    .unwrap();
    let (ok, out) = check(&dir, &config);
    assert!(ok, "{out}");
    assert!(
        out.contains("rule 1002") && out.contains("can never match"),
        "{out}"
    );
    let file = dir.join("edge.toml");
    let strict = Command::new(BIN)
        .args(["check", "--strict", "--config"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(!strict.status.success(), "{strict:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn waf_test_shows_what_the_rules_make_of_a_request() {
    let dir = temp_dir();
    let d = dir.display().to_string();
    std::fs::write(
        dir.join("security.toml"),
        "[defaults]\nwaf = { mode = \"block\" }\n",
    )
    .unwrap();
    let crs = concat!(env!("CARGO_MANIFEST_DIR"), "/../../third_party/coreruleset");
    let config = format!(
        "[security]\npolicy_file = \"{d}/security.toml\"\n[waf]\ncrs = \"{crs}\"\n\
         [[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:9\"]\n"
    );
    let (ok, out) = check(&dir, &config);
    assert!(ok, "{out}");
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(["waf", "test", "--host", "app.test", "--config"])
            .arg(dir.join("edge.toml"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let out = run(&["--body", "q=1' UNION SELECT password FROM users--"]);
    for expected in [
        "site app",
        "waf.mode = block",
        "POST /",
        "942100",
        "210002",
        "ARGS:q = ",
        "tx.inbound_anomaly_score_pl1 +5",
        "semantic finding: ARGS:q sql.",
        "blocking_inbound_anomaly_score: ",
        "verdict: refused with 403",
    ] {
        assert!(out.contains(expected), "{expected}: {out}");
    }
    assert!(!out.contains("901001"), "{out}");
    let out = run(&["--path", "/?q=books", "--header", "User-Agent: curl/8"]);
    assert!(out.contains("verdict: passes"), "{out}");
    let all = run(&["--all"]);
    assert!(all.contains("901001") || all.contains("901"), "{all}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn check_reports_body_limits_by_route() {
    let dir = temp_dir();
    let d = dir.display().to_string();
    let site =
        "[[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:9\"]\n";
    let route = "[[sites.routes]]\npath = \"/upload/\"\nupstreams = [\"http://127.0.0.1:9\"]\nmax_body_bytes = 536870912\n";
    let (ok, out) = check(&dir, &format!("{site}{route}"));
    assert!(ok, "{out}");
    assert!(
        out.contains("site app route /upload/: request bodies up to 536870912 bytes")
            && out.contains("above edge.max_buffered_body_bytes (268435456)"),
        "{out}"
    );
    let explain = |path: &str| {
        let out = Command::new(BIN)
            .args(["check", "--config"])
            .arg(dir.join("edge.toml"))
            .args(["--explain", "app.test", path])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let out = explain("/upload/a");
    assert!(
        out.contains("max_body_bytes = 536870912    # the route's"),
        "{out}"
    );
    let out = explain("/");
    assert!(
        out.contains("max_body_bytes = 1048576    # gateway.toml's"),
        "{out}"
    );
    // The floor holds for a route's limit too.
    std::fs::write(
        dir.join("security.toml"),
        "[floor]\nmax_body_bytes = 2097152\n",
    )
    .unwrap();
    let policy = format!("[security]\npolicy_file = \"{d}/security.toml\"\n");
    let (ok, out) = check(&dir, &format!("{policy}{site}{route}"));
    assert!(
        !ok && out.contains("route /upload/: max_body_bytes = 536870912 is above the floor's"),
        "{out}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_query_does_not_change_the_route_a_command_reports() {
    let dir = temp_dir();
    let d = dir.display().to_string();
    std::fs::write(
        dir.join("security.toml"),
        "[defaults]\nwaf = { mode = \"block\" }\n\
         [sites.app.routes.\"/search\"]\nwaf = { mode = \"detect\" }\n",
    )
    .unwrap();
    let config = format!(
        "[security]\npolicy_file = \"{d}/security.toml\"\n[waf]\n\
         [[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:9\"]\n\
         [[sites.routes]]\npath = \"/search\"\nupstreams = [\"http://127.0.0.1:9\"]\n"
    );
    let (ok, out) = check(&dir, &config);
    assert!(ok, "{out}");
    let path = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    for args in [
        &["waf", "test", "--host", "app.test", "--path", path][..],
        &["check", "--explain", "app.test", path],
    ] {
        let out = Command::new(BIN)
            .args(args)
            .args(["--config"])
            .arg(dir.join("edge.toml"))
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        assert!(out.contains("/search") && out.contains("detect"), "{out}");
        assert!(!out.contains("refused with"), "{out}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn serves_proxy_sites() {
    let upstream = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let app = wafi_http::router::Router::new()
            .fallback(|uri: wafi_http_types::Uri| async move { format!("upstream saw {uri}") });
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
        addr
    };
    let dir = temp_dir();
    let config = dir.join("edge.toml");
    let client = reqwest::Client::new();
    let mut started = None;
    // Another test may take a port before the gateway does: try again.
    for _ in 0..3 {
        let (port, admin) = (free_port(), free_port());
        std::fs::write(
            &config,
            format!(
                "listen = \"127.0.0.1:{port}\"\nadmin_listen = \"127.0.0.1:{admin}\"\nadmin_token_file = \"{d}/admin.token\"\nkeys_file = \"{d}/keys.json\"\n\n[security]\nstate_dir = \"{d}/state\"\n\n[[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://{upstream}\"]\n\n[[sites]]\nname = \"private\"\nhosts = [\"private.test\"]\nupstreams = [\"http://{upstream}\"]\nauth = {{}}\n",
                d = dir.display()
            ),
        )
        .unwrap();
        let mut gateway = Running(
            Command::new(BIN)
                .args(["serve", "--config"])
                .arg(&config)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let url = format!("http://127.0.0.1:{port}/hello?x=1");
        // A debug binary under a loaded test run may take a while to listen.
        for _ in 0..300 {
            if gateway.0.try_wait().unwrap().is_some() {
                break;
            }
            if let Ok(r) = client.get(&url).header("host", "app.test").send().await {
                started = Some((gateway, port, admin, r));
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if started.is_some() {
            break;
        }
    }
    let (_gateway, port, admin, response) = started.expect("wafi-edge did not start");
    let url = format!("http://127.0.0.1:{port}/hello?x=1");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "upstream saw /hello?x=1");
    let private = client
        .get(&url)
        .header("host", "private.test")
        .send()
        .await
        .unwrap();
    assert_eq!(private.status(), 401);
    // The LLM API's paths are nothing special here.
    let models = client
        .get(format!("http://127.0.0.1:{port}/v1/models"))
        .header("host", "unknown.test")
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 421, "no site for that host");
    let metrics = client
        .get(format!("http://127.0.0.1:{admin}/metrics"))
        .bearer_auth("admin-token")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("wafi_gateway_site_requests_total"));
    assert!(
        !metrics.contains("wafi_gateway_tokens_total"),
        "no LLM metrics"
    );
    drop(_gateway);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Every finished request runs the WAF's logging phase, which writes the
/// ModSecurity audit log: refused ones, and those whose response status is
/// relevant.
#[tokio::test]
async fn writes_the_modsecurity_audit_log() {
    let upstream = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let app =
            wafi_http::router::Router::new().fallback(|uri: wafi_http_types::Uri| async move {
                let status = match uri.path() {
                    "/boom" => wafi_http_types::StatusCode::INTERNAL_SERVER_ERROR,
                    _ => wafi_http_types::StatusCode::OK,
                };
                (status, "answer")
            });
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
        addr
    };
    let dir = temp_dir();
    let d = dir.display().to_string();
    std::fs::write(
        dir.join("audit.conf"),
        format!(
            "SecAuditEngine RelevantOnly\nSecAuditLogRelevantStatus \"^5\"\n\
             SecAuditLogParts ABFHZ\nSecAuditLog {d}/audit.log\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("security.toml"),
        "[defaults]\nwaf = { mode = \"block\" }\n",
    )
    .unwrap();
    let config = dir.join("edge.toml");
    let client = reqwest::Client::new();
    let mut started = None;
    for _ in 0..3 {
        let port = free_port();
        std::fs::write(
            &config,
            format!(
                "listen = \"127.0.0.1:{port}\"\nadmin_listen = \"127.0.0.1:{admin}\"\n\
                 admin_token_file = \"{d}/admin.token\"\n[security]\nstate_dir = \"{d}/state\"\n\
                 policy_file = \"{d}/security.toml\"\n[waf]\nrules = [\"{d}/audit.conf\"]\n\
                 [[sites]]\nname = \"app\"\nupstreams = [\"http://{upstream}\"]\n",
                admin = free_port(),
            ),
        )
        .unwrap();
        let mut gateway = Running(
            Command::new(BIN)
                .args(["serve", "--config"])
                .arg(&config)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        for _ in 0..600 {
            if gateway.0.try_wait().unwrap().is_some() {
                break;
            }
            let url = format!("http://127.0.0.1:{port}/unremarkable");
            if client.get(&url).send().await.is_ok() {
                started = Some((gateway, port));
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if started.is_some() {
            break;
        }
    }
    let (_gateway, port) = started.expect("wafi-edge did not start");
    let base = format!("http://127.0.0.1:{port}");
    let sqli = "q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    let form = "application/x-www-form-urlencoded";
    for (request, status) in [
        (client.get(format!("{base}/boom")), 500),
        (client.get(format!("{base}/refused-get?{sqli}")), 403),
        (
            client
                .post(format!("{base}/refused-post"))
                .header("content-type", form)
                .body(sqli),
            403,
        ),
        (client.get(format!("{base}/fine")), 200),
    ] {
        assert_eq!(request.send().await.unwrap().status(), status);
    }
    // Written as each request is done with, which may follow its response.
    let mut log = String::new();
    for _ in 0..100 {
        log = std::fs::read_to_string(dir.join("audit.log")).unwrap_or_default();
        if log.matches("-Z--").count() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(log.matches("-A--").count(), 3, "{log}");
    for expected in ["GET /boom ", "GET /refused-get?", "POST /refused-post "] {
        assert!(log.contains(expected), "{expected}: {log}");
    }
    assert!(log.contains("HTTP/1.1 500"), "{log}");
    assert!(
        !log.contains("/fine") && !log.contains("/unremarkable"),
        "{log}"
    );
    drop(_gateway);
    std::fs::remove_dir_all(dir).unwrap();
}
