//! Two gateways as two regions behind a DNS-based traffic manager, as
//! processes with `health_listen`; a stand-in for the manager's HTTP probe
//! (priority routing) sends clients to the first healthy one. A region
//! whose origin fails, or that drains for shutdown, is taken out, and put
//! back when it can serve again.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wafi_common::scratch::Scratch;
use wafi_http::router::{Router, get};
use wafi_http_types::StatusCode;

const BIN: &str = env!("CARGO_BIN_EXE_wafi-gateway");

/// The probe's consecutive failures that take a region out, and its pace.
const FAILURES: u32 = 2;
const EVERY: Duration = Duration::from_millis(200);
const PATIENCE: Duration = Duration::from_secs(60);

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

/// A region's origin, answering its name; `/healthz` fails while `up` is off.
async fn origin(name: &'static str) -> (SocketAddr, Arc<AtomicBool>) {
    let up = Arc::new(AtomicBool::new(true));
    let flag = up.clone();
    let router = Router::new()
        .route(
            "/healthz",
            get(move || {
                let up = flag.load(Ordering::SeqCst);
                async move {
                    if up {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        )
        .route(
            "/slow",
            get(move || async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                name
            }),
        )
        .fallback(move || async move { name });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    (addr, up)
}

struct Region {
    dir: PathBuf,
    origin: SocketAddr,
    listen: u16,
    health: u16,
    process: Option<Child>,
}

impl Drop for Region {
    fn drop(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}

impl Region {
    /// A gateway on ports that were free, in front of `origin`.
    async fn new(dir: PathBuf, origin: SocketAddr) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.token"), "admin").unwrap();
        // Another test may take a port before the gateway does: try again.
        for _ in 0..3 {
            let held: Vec<std::net::TcpListener> = (0..3)
                .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
                .collect();
            let port = |i: usize| held[i].local_addr().unwrap().port();
            let mut region = Self {
                dir: dir.clone(),
                origin,
                listen: port(0),
                health: port(2),
                process: None,
            };
            region.configure(port(1));
            drop(held);
            if region.start().await {
                return region;
            }
        }
        panic!("the gateway did not start: {}", log(&dir));
    }

    fn configure(&self, admin: u16) {
        std::fs::write(
            self.dir.join("gateway.toml"),
            format!(
                r#"admin_token_file = "{token}"
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
health_listen = "127.0.0.1:{health}"

[timeouts]
shutdown_drain_ms = 20000

[[sites]]
name = "default"
kind = "proxy"
upstreams = ["http://{origin}"]

[sites.health_check]
path = "/healthz"
interval_secs = 1
timeout_ms = 2000
fails = 1
passes = 1
"#,
                token = self.dir.join("admin.token").display(),
                listen = self.listen,
                health = self.health,
                origin = self.origin,
            ),
        )
        .unwrap();
    }

    /// Start the process; false if it ended before it answered its probe.
    async fn start(&mut self) -> bool {
        let log = std::fs::File::create(self.dir.join("gateway.log")).unwrap();
        let mut process = Command::new(BIN)
            .args(["serve", "--config"])
            .arg(self.dir.join("gateway.toml"))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        let started = Instant::now();
        while probe(self.health).await != Some(200) {
            if process.try_wait().unwrap().is_some() {
                return false;
            }
            assert!(started.elapsed() < PATIENCE, "{}", self::log(&self.dir));
            tokio::time::sleep(EVERY).await;
        }
        self.process = Some(process);
        true
    }

    async fn get(&self, path: &str) -> String {
        let response = client()
            .get(format!("http://127.0.0.1:{}{path}", self.listen))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{}", log(&self.dir));
        response.text().await.unwrap()
    }
}

fn log(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("gateway.log")).unwrap_or_default()
}

/// The status of `GET /health`; `None` if nothing answered.
async fn probe(port: u16) -> Option<u16> {
    let response = client()
        .get(format!("http://127.0.0.1:{port}/health"))
        .send()
        .await;
    response.ok().map(|r| r.status().as_u16())
}

/// The stand-in traffic manager: priority routing over the regions.
#[derive(Default)]
struct Manager {
    failures: [u32; 2],
}

impl Manager {
    /// Probe until the manager would answer with region `want`.
    async fn until(&mut self, regions: &[Region; 2], want: usize) {
        let started = Instant::now();
        loop {
            for (failures, region) in self.failures.iter_mut().zip(regions) {
                if probe(region.health).await == Some(200) {
                    *failures = 0;
                } else {
                    *failures += 1;
                }
            }
            let answer = self.failures.iter().position(|&f| f < FAILURES);
            if answer == Some(want) {
                return;
            }
            assert!(
                started.elapsed() < PATIENCE,
                "region {want} not chosen: {:?}; {}",
                self.failures,
                log(&regions[0].dir)
            );
            tokio::time::sleep(EVERY).await;
        }
    }
}

#[tokio::test]
async fn a_failed_region_is_taken_out_and_put_back() {
    let dir = Scratch::dir("wafi-failover");
    let (east, east_up) = origin("japaneast").await;
    let (south, _) = origin("southeastasia").await;
    let mut regions = [
        Region::new(dir.join("japaneast"), east).await,
        Region::new(dir.join("southeastasia"), south).await,
    ];
    let mut manager = Manager::default();
    manager.until(&regions, 0).await;
    assert_eq!(regions[0].get("/").await, "japaneast");

    // Its origin fails its health checks: out, then back.
    east_up.store(false, Ordering::SeqCst);
    manager.until(&regions, 1).await;
    assert_eq!(regions[1].get("/").await, "southeastasia");
    east_up.store(true, Ordering::SeqCst);
    manager.until(&regions, 0).await;
    assert_eq!(regions[0].get("/").await, "japaneast");

    // Shutting down: unhealthy while it finishes the requests in flight.
    let in_flight = {
        let url = format!("http://127.0.0.1:{}/slow", regions[0].listen);
        tokio::spawn(async move { client().get(url).send().await.unwrap().text().await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut draining = regions[0].process.take().unwrap();
    let status = Command::new("kill")
        .args(["-TERM", &draining.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let asked = Instant::now();
    while probe(regions[0].health).await != Some(503) {
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "not unhealthy while draining: {}",
            log(&regions[0].dir)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    manager.until(&regions, 1).await;
    assert_eq!(regions[1].get("/").await, "southeastasia");
    assert_eq!(in_flight.await.unwrap().unwrap(), "japaneast");
    let exited = tokio::task::spawn_blocking(move || draining.wait().unwrap())
        .await
        .unwrap();
    assert!(exited.success(), "{exited}");

    // Started again: back.
    assert!(regions[0].start().await, "{}", log(&regions[0].dir));
    manager.until(&regions, 0).await;
    assert_eq!(regions[0].get("/").await, "japaneast");
}
