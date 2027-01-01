//! Two gateways as two regions with a Redis server each, region B's a
//! replica of region A's: what B gets from A, what its own changes do on a
//! read-only replica, a cut replication link, the loss of region A with B's
//! Redis promoted, and A's return as B's replica. Starts `redis-server`
//! processes of its own, never the shared test servers; skipped without
//! `redis-server` (a failure in strict mode).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wafi_common::json::Value;
use wafi_common::scratch::Scratch;
use wafi_core::redis::{Client, Target};
use wafi_http::router::Router;

const BIN: &str = env!("CARGO_BIN_EXE_wafi-gateway");
/// `[security.redis] resync_secs`: how long a missed announcement stays missed.
const RESYNC: u64 = 2;
const PATIENCE: Duration = Duration::from_secs(60);
const POLICY: &str = r#"
[[rules]]
name = "login"
action = "rate_limit"
limit = { requests = 4, window_secs = 86400 }
when = { path = ["/login"] }

[[rules]]
name = "attack"
action = "block"
when = { path = ["/attack"] }

[auto_ban]
threshold = 3
window_secs = 86400
ban_secs = 600

[sites.default.api]
discover = true
"#;

/// An API contract with one operation at `path`.
fn contract(path: &str) -> String {
    format!(
        "openapi: 3.0.3\ninfo: {{title: t, version: \"1\"}}\npaths:\n  {path}:\n    get:\n      responses:\n        \"200\": {{description: ok}}\n"
    )
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Every expectation is checked and printed; the test fails at the end.
#[derive(Default)]
struct Checks(Vec<String>);

impl Checks {
    fn check(&mut self, ok: bool, what: impl Into<String>) {
        let what = what.into();
        eprintln!("{} {what}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            self.0.push(what);
        }
    }

    /// Whether `check` came true within `limit`, and after how long.
    async fn within<F, Fut>(&mut self, what: &str, limit: Duration, check: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        let started = Instant::now();
        while !check().await {
            if started.elapsed() > limit {
                return self.check(false, format!("{what} (not within {limit:?})"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let took = started.elapsed().as_millis();
        self.check(true, format!("{what} (after {took} ms)"));
    }
}

struct Redis {
    port: u16,
    process: Child,
}

impl Drop for Redis {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Redis {
    /// A server of its own, a replica of the one on `primary` if given.
    async fn start(dir: &Path, primary: Option<u16>) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        // Another process may take the port first: try again.
        for _ in 0..3 {
            let port = free_port();
            let mut command = Command::new("redis-server");
            command
                .args(["--bind", "127.0.0.1", "--daemonize", "no"])
                .args(["--save", "", "--appendonly", "no"])
                .args(["--repl-diskless-sync", "yes"])
                .args(["--repl-diskless-sync-delay", "0"])
                .args(["--repl-ping-replica-period", "1", "--repl-timeout", "5"])
                // Small, so that a cut link needs a full resync, which
                // replays no announcement.
                .args(["--repl-backlog-size", "16kb"])
                .args(["--port", &port.to_string(), "--dir"])
                .arg(dir)
                .arg("--logfile")
                .arg(dir.join("redis.log"));
            if let Some(primary) = primary {
                command.args(["--replicaof", "127.0.0.1", &primary.to_string()]);
            }
            let process = command
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut redis = Self { port, process };
            let started = Instant::now();
            while redis.process.try_wait().unwrap().is_none() {
                if redis.client().await.is_ok() {
                    return redis;
                }
                assert!(started.elapsed() < PATIENCE, "redis-server did not answer");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        panic!("redis-server did not start");
    }

    async fn client(&self) -> anyhow::Result<Client> {
        let target = Target::parse(&format!("redis://127.0.0.1:{}", self.port))?;
        let client = Client::connect(
            &target,
            None,
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await?;
        client.cmd(&[b"PING"]).await?;
        Ok(client)
    }

    async fn cmd(&self, args: &[&str]) -> wafi_core::redis::Value {
        let args: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
        self.client().await.unwrap().cmd(&args).await.unwrap()
    }

    async fn replication(&self) -> String {
        self.cmd(&["INFO", "replication"])
            .await
            .text()
            .unwrap()
            .unwrap_or_default()
    }

    /// Whether this replica has its primary's data and follows it.
    async fn synced(&self) -> bool {
        let info = self.replication().await;
        info.contains("master_link_status:up") && info.contains("master_sync_in_progress:0")
    }

    async fn replicate(&self, primary: Option<u16>) {
        match primary {
            Some(port) => {
                self.cmd(&["REPLICAOF", "127.0.0.1", &port.to_string()])
                    .await
            }
            None => self.cmd(&["REPLICAOF", "NO", "ONE"]).await,
        };
    }

    /// The fields of a shared table.
    async fn fields(&self, table: &str) -> Vec<String> {
        let map = self
            .client()
            .await
            .unwrap()
            .hgetall(&format!("wafi:{table}"))
            .await
            .unwrap();
        let mut fields: Vec<String> = map.into_keys().collect();
        fields.sort();
        fields
    }

    async fn full_syncs(&self) -> u64 {
        let info = self.cmd(&["INFO", "stats"]).await.text().unwrap().unwrap();
        info.lines()
            .find_map(|l| l.strip_prefix("sync_full:"))
            .and_then(|n| n.trim().parse().ok())
            .unwrap()
    }

    /// The `default` site's shared API contract, as JSON.
    async fn contract(&self) -> String {
        let client = self.client().await.unwrap();
        let all = client.hgetall("wafi:api_contracts").await.unwrap();
        all.get("default").cloned().unwrap_or_default()
    }

    async fn has(&self, table: &str, field: &str) -> bool {
        self.fields(table).await.iter().any(|f| f == field)
    }

    async fn subscribed(&self) -> bool {
        let reply = self.cmd(&["PUBSUB", "NUMSUB", "wafi:bans:events"]).await;
        matches!(reply, wafi_core::redis::Value::Array(items)
            if items.last() != Some(&wafi_core::redis::Value::Int(0)))
    }
}

/// The replication link, so that it can be cut.
struct Link {
    port: u16,
    up: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Link {
    async fn to(target: u16) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let up = Arc::new(AtomicBool::new(true));
        let open: Arc<Mutex<Vec<tokio::task::AbortHandle>>> = Arc::default();
        let (up2, open2) = (up.clone(), open.clone());
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                if !up2.load(Ordering::SeqCst) {
                    continue;
                }
                let task = tokio::spawn(async move {
                    let Ok(mut outbound) =
                        tokio::net::TcpStream::connect(("127.0.0.1", target)).await
                    else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                });
                open2.lock().unwrap().push(task.abort_handle());
            }
        });
        Self { port, up, open }
    }

    fn cut(&self) {
        self.up.store(false, Ordering::SeqCst);
        for task in self.open.lock().unwrap().drain(..) {
            task.abort();
        }
    }

    fn restore(&self) {
        self.up.store(true, Ordering::SeqCst);
    }
}

struct Gateway {
    dir: PathBuf,
    listen: u16,
    admin: u16,
    health: u16,
    redis: u16,
    origin: SocketAddr,
    process: Option<Child>,
    http: reqwest::Client,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Gateway {
    async fn new(dir: PathBuf, origin: SocketAddr, redis: u16) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.token"), "admin").unwrap();
        std::fs::write(dir.join("security.toml"), POLICY).unwrap();
        let http = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        // Another test may take a port before the gateway does: try again.
        for _ in 0..3 {
            let mut gateway = Self {
                dir: dir.clone(),
                listen: free_port(),
                admin: free_port(),
                health: free_port(),
                redis,
                origin,
                process: None,
                http: http.clone(),
            };
            if gateway.start().await {
                return gateway;
            }
        }
        panic!("the gateway did not start: {}", log(&dir));
    }

    /// Start the process; false if it ended before it answered its probe.
    async fn start(&mut self) -> bool {
        std::fs::write(
            self.dir.join("gateway.toml"),
            format!(
                r#"admin_token_file = "{dir}/admin.token"
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
health_listen = "127.0.0.1:{health}"

[edge]
trusted_proxies = ["127.0.0.1"]

[security]
policy_file = "{dir}/security.toml"
state_dir = "{dir}/state"

[security.redis]
url = "redis://127.0.0.1:{redis}"
timeout_ms = 1000
resync_secs = {RESYNC}

[[sites]]
name = "default"
kind = "proxy"
upstreams = ["http://{origin}"]
"#,
                dir = self.dir.display(),
                listen = self.listen,
                admin = self.admin,
                health = self.health,
                redis = self.redis,
                origin = self.origin,
            ),
        )
        .unwrap();
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("gateway.log"))
            .unwrap();
        let mut process = Command::new(BIN)
            .args(["serve", "--config"])
            .arg(self.dir.join("gateway.toml"))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        let started = Instant::now();
        while !self.healthy().await {
            if process.try_wait().unwrap().is_some() {
                return false;
            }
            assert!(started.elapsed() < PATIENCE, "{}", self::log(&self.dir));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.process = Some(process);
        true
    }

    /// As a region dies: no drain.
    fn kill(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }

    async fn healthy(&self) -> bool {
        let url = format!("http://127.0.0.1:{}/health", self.health);
        matches!(self.http.get(url).send().await, Ok(r) if r.status() == 200)
    }

    async fn status(&self, path: &str, ip: &str) -> u16 {
        self.http
            .get(format!("http://127.0.0.1:{}{path}", self.listen))
            .header("x-forwarded-for", ip)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    async fn refuses(&self, path: &str, ip: &str) -> bool {
        self.status(path, ip).await == 403
    }

    async fn admin(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<String>,
    ) -> (u16, String) {
        let mut request = self
            .http
            .request(method, format!("http://127.0.0.1:{}{path}", self.admin))
            .bearer_auth("admin");
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.text().await.unwrap())
    }

    async fn ban(&self, ip: &str) -> u16 {
        let path = format!("/admin/v1/security/bans/{ip}");
        let body = r#"{"secs": 600, "reason": "test"}"#.to_string();
        self.admin(reqwest::Method::PUT, &path, Some(body)).await.0
    }

    async fn unban(&self, ip: &str) -> u16 {
        let path = format!("/admin/v1/security/bans/{ip}");
        self.admin(reqwest::Method::DELETE, &path, None).await.0
    }

    async fn patch(&self, id: &str, path: &str) -> u16 {
        let body = format!(r#"{{"id": "{id}", "mode": "block", "when": {{"path": ["{path}"]}}}}"#);
        self.admin(
            reqwest::Method::POST,
            "/admin/v1/security/patches",
            Some(body),
        )
        .await
        .0
    }

    async fn publish(&self, policy: String) -> u16 {
        self.admin(
            reqwest::Method::POST,
            "/admin/v1/security/policy?stage=all",
            Some(policy),
        )
        .await
        .0
    }

    async fn put_contract(&self, path: &str) -> u16 {
        let url = "/admin/v1/api/contract?site=default";
        self.admin(reqwest::Method::PUT, url, Some(contract(path)))
            .await
            .0
    }

    async fn has_contract(&self, path: &str) -> bool {
        let url = "/admin/v1/api/contract?site=default";
        let (_, body) = self.admin(reqwest::Method::GET, url, None).await;
        body.contains(path)
    }

    async fn under_attack(&self) -> bool {
        let (_, body) = self
            .admin(
                reqwest::Method::GET,
                "/admin/v1/security/under_attack",
                None,
            )
            .await;
        let value: Value = wafi_common::json::from_str(&body).unwrap();
        value["on"].as_bool() == Some(true)
    }

    async fn metric(&self, name: &str) -> f64 {
        let (_, body) = self.admin(reqwest::Method::GET, "/metrics", None).await;
        body.lines()
            .filter(|l| !l.starts_with('#'))
            .find(|l| {
                l.split([' ', '{'])
                    .next()
                    .is_some_and(|n| n.ends_with(name))
            })
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(f64::NAN)
    }

    fn redis_warnings(&self) -> usize {
        log(&self.dir)
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("Redis"))
            .count()
    }
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("gateway.log")).unwrap_or_default()
}

async fn origin() -> SocketAddr {
    let router = Router::new().fallback(|| async { "ok" });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_region_on_a_replica_redis_takes_over_and_fails_back() {
    if Command::new("redis-server")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_err()
    {
        wafi_common::test_env::missing("redis-server is not installed");
        return;
    }
    let started = Instant::now();
    let dir = Scratch::dir("wafi-redis-replica");
    let origin = origin().await;
    let soon = Duration::from_secs(5);
    let resync = Duration::from_secs(3 * RESYNC);
    let mut c = Checks::default();

    let redis_a = Redis::start(&dir.join("redis-a"), None).await;
    let link = Link::to(redis_a.port).await;
    let redis_b = Redis::start(&dir.join("redis-b"), Some(link.port)).await;
    c.within("B's Redis follows A's", PATIENCE, || redis_b.synced())
        .await;
    let mut a = Gateway::new(dir.join("a"), origin, redis_a.port).await;
    let b = Gateway::new(dir.join("b"), origin, redis_b.port).await;
    c.within("A subscribed", PATIENCE, || redis_a.subscribed())
        .await;
    c.within("B subscribed", PATIENCE, || redis_b.subscribed())
        .await;

    eprintln!("== 1: what reaches B, and B's own changes, on a read-only replica");
    let banned_in_a = "198.51.100.1";
    a.ban(banned_in_a).await;
    c.within("A's ban reaches B", soon, || b.refuses("/", banned_in_a))
        .await;
    a.patch("from-a", "/patched").await;
    c.within("A's virtual patch reaches B", soon, || {
        b.refuses("/patched", "198.51.100.2")
    })
    .await;
    let v2 = format!(
        "{POLICY}\n[[rules]]\nname = \"v2\"\naction = \"block\"\nwhen = {{ path = [\"/v2\"] }}\n"
    );
    c.check(a.publish(v2.clone()).await == 200, "A publishes a policy");
    c.within("A's policy version reaches B", PATIENCE, || {
        b.refuses("/v2", "198.51.100.3")
    })
    .await;
    a.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/under_attack",
        Some(r#"{"secs": 600}"#.into()),
    )
    .await;
    c.within("A's under-attack mode reaches B", soon, || b.under_attack())
        .await;
    a.admin(
        reqwest::Method::DELETE,
        "/admin/v1/security/under_attack",
        None,
    )
    .await;
    c.within("and its end", soon, || async { !b.under_attack().await })
        .await;

    c.check(a.put_contract("/from-a").await == 200, "A takes a contract");
    c.within("A's API contract reaches B", soon, || {
        b.has_contract("/from-a")
    })
    .await;

    let login = "198.51.100.4";
    for _ in 0..4 {
        c.check(a.status("/login", login).await == 200, "A counts a login");
    }
    c.check(
        a.status("/login", login).await == 429,
        "A's fifth is refused",
    );
    let in_b: Vec<u16> = {
        let mut all = Vec::new();
        for _ in 0..5 {
            all.push(b.status("/login", login).await);
        }
        all
    };
    c.check(
        in_b == [200, 200, 200, 200, 429],
        format!("B counts the same client apart, and limits it: {in_b:?}"),
    );

    let banned_in_b = "198.51.100.5";
    let status = b.ban(banned_in_b).await;
    c.check(status == 200, format!("B bans a client: {status}"));
    c.check(b.refuses("/", banned_in_b).await, "B refuses it");
    c.check(!a.refuses("/", banned_in_b).await, "A does not get B's ban");

    let auto_banned = "198.51.100.6";
    for _ in 0..3 {
        b.status("/attack", auto_banned).await;
    }
    c.within("B auto-bans a client", soon, || b.refuses("/", auto_banned))
        .await;

    let lifted_in_b = "198.51.100.7";
    a.ban(lifted_in_b).await;
    c.within("A's second ban reaches B", soon, || {
        b.refuses("/", lifted_in_b)
    })
    .await;
    let status = b.unban(lifted_in_b).await;
    c.check(status == 204, format!("B lifts A's ban: {status}"));
    c.check(!b.refuses("/", lifted_in_b).await, "B lets the client in");

    let status = b.patch("from-b", "/from-b").await;
    c.check(
        status == 503,
        format!("B's virtual patch is refused: {status}"),
    );
    let status = b.publish(v2.clone()).await;
    c.check(
        status == 503,
        format!("B's policy publish is refused: {status}"),
    );
    let status = b.put_contract("/from-b").await;
    c.check(status == 200, format!("B takes a contract: {status}"));

    tokio::time::sleep(resync).await;
    c.check(
        b.has_contract("/from-b").await,
        "B's contract is kept through a resync",
    );
    c.check(
        b.refuses("/", banned_in_b).await,
        "B's own ban is kept through a resync",
    );
    c.check(
        b.refuses("/", auto_banned).await,
        "B's auto-ban is kept through a resync",
    );
    c.check(
        !b.refuses("/", lifted_in_b).await,
        "B's unban is kept through a resync",
    );
    c.check(b.healthy().await, "B stays healthy");
    let errors = b.metric("security_redis_errors_total").await;
    let unshared = b.metric("security_redis_unshared_changes").await;
    let warnings = b.redis_warnings();
    let secs = started.elapsed().as_secs() as usize;
    c.check(errors > 0.0, format!("B counts Redis errors: {errors}"));
    c.check(
        unshared >= 4.0,
        format!("B's metric shows its unshared changes: {unshared}"),
    );
    c.check(
        warnings <= secs / 10 + 3,
        format!("B warns at most every 10 s: {warnings} lines in {secs} s"),
    );

    eprintln!("== 2: the replication link cut, then restored");
    let full_before = redis_a.full_syncs().await;
    link.cut();
    c.within("B's Redis sees the link down", PATIENCE, || async {
        redis_b
            .replication()
            .await
            .contains("master_link_status:down")
    })
    .await;
    let during_cut = "198.51.100.8";
    a.ban(during_cut).await;
    a.patch("during-cut", "/cut").await;
    a.put_contract("/during-cut").await;
    let filler = "x".repeat(100_000);
    redis_a.cmd(&["SET", "filler", &filler]).await;
    tokio::time::sleep(resync).await;
    c.check(
        !b.refuses("/", during_cut).await,
        "B does not have A's new ban while cut",
    );
    c.check(
        b.refuses("/", banned_in_a).await,
        "B keeps A's earlier ban while cut",
    );
    c.check(b.healthy().await, "B stays healthy while cut");
    link.restore();
    c.within("B gets the ban made during the cut", PATIENCE, || {
        b.refuses("/", during_cut)
    })
    .await;
    c.within("B gets the patch made during the cut", PATIENCE, || {
        b.refuses("/cut", "198.51.100.9")
    })
    .await;
    c.within("and the contract made during the cut", PATIENCE, || {
        b.has_contract("/during-cut")
    })
    .await;
    c.check(
        redis_a.full_syncs().await > full_before,
        "the link came back with a full resync",
    );

    eprintln!("== 3: region A dies; B's Redis is promoted");
    a.kill();
    drop(redis_a);
    link.cut();
    c.check(
        b.status("/", "198.51.100.10").await == 200,
        "B still serves",
    );
    c.check(b.refuses("/", banned_in_a).await, "B keeps A's ban");
    c.check(b.refuses("/", during_cut).await, "and A's later ban");
    c.check(b.healthy().await, "B stays healthy without A");
    redis_b.replicate(None).await;
    c.within(
        "B's unshared ban reaches its promoted Redis",
        PATIENCE,
        || redis_b.has("bans", banned_in_b),
    )
    .await;
    c.within("and its auto-ban", soon, || {
        redis_b.has("bans", auto_banned)
    })
    .await;
    c.within("and its unban", soon, || async {
        !redis_b.has("bans", lifted_in_b).await
    })
    .await;
    // B's contract is older than the one A took during the cut.
    c.check(
        redis_b.contract().await.contains("/during-cut"),
        "B keeps A's newer contract",
    );
    let status = b.patch("after", "/after").await;
    c.check(status == 200, format!("B publishes a patch now: {status}"));
    c.check(b.refuses("/after", "198.51.100.11").await, "and applies it");
    let after_promotion = "198.51.100.12";
    b.ban(after_promotion).await;
    c.check(
        redis_b.has("bans", after_promotion).await,
        "B's new ban is shared",
    );
    let unshared = b.metric("security_redis_unshared_changes").await;
    c.check(
        unshared == 0.0,
        format!("nothing unshared left: {unshared}"),
    );

    eprintln!("== 4: A returns as B's replica, then fails back");
    let redis_a = Redis::start(&dir.join("redis-a-again"), Some(redis_b.port)).await;
    c.within("A's Redis follows B's", PATIENCE, || redis_a.synced())
        .await;
    a.redis = redis_a.port;
    c.check(a.start().await, "A starts again");
    for (ip, what) in [
        (banned_in_a, "A's own ban"),
        (banned_in_b, "B's ban made while A was up"),
        (after_promotion, "B's ban made while A was down"),
        (auto_banned, "B's auto-ban"),
    ] {
        c.within(&format!("A refuses {what}"), soon, || a.refuses("/", ip))
            .await;
    }
    c.within("A does not bring back the ban B lifted", soon, || async {
        !a.refuses("/", lifted_in_b).await
    })
    .await;
    c.within("A has B's patch", soon, || {
        a.refuses("/after", "198.51.100.13")
    })
    .await;
    c.within("and the latest contract", soon, || {
        a.has_contract("/during-cut")
    })
    .await;
    c.check(
        redis_a.fields("bans").await == redis_b.fields("bans").await,
        "both Redis servers hold the same bans",
    );

    redis_a.replicate(None).await;
    redis_b.replicate(Some(redis_a.port)).await;
    c.within("B's Redis follows A's again", PATIENCE, || redis_b.synced())
        .await;
    let after_failback = "198.51.100.14";
    a.ban(after_failback).await;
    c.within("A's ban reaches B after the failback", PATIENCE, || {
        b.refuses("/", after_failback)
    })
    .await;
    tokio::time::sleep(resync).await;
    for ip in [banned_in_a, banned_in_b, after_promotion, after_failback] {
        c.check(
            a.refuses("/", ip).await && b.refuses("/", ip).await,
            format!("both refuse {ip} at the end"),
        );
    }
    c.check(
        redis_a.fields("bans").await == redis_b.fields("bans").await,
        "no split brain: the same bans in both",
    );
    eprintln!("== done in {:?}", started.elapsed());
    assert!(
        c.0.is_empty(),
        "{} failed: {:#?}\n--- B's log\n{}",
        c.0.len(),
        c.0,
        log(&b.dir)
    );
}
