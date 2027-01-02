//! Request bodies on the LLM API: the site's size limit, the process-wide
//! body memory budget, and the key's concurrency cap before a body is read.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::future::BoxFuture;
use wafi_core::config::{Config, Edge, Site, SiteKind, SiteRoute};
use wafi_core::ext::{Extension, Filter, FilterContext, FilterStream};
use wafi_core::{App, public_router};
use wafi_gateway::{Settings, build_parts};
use wafi_http::router::Response;
use wafi_llm::config::{LlmConfig, StaticPool};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// A filter that wants request bodies, as a plugin with `request_body` does.
struct Reader;

impl Extension for Reader {
    fn name(&self) -> &'static str {
        "reader"
    }

    fn filters(&self, site: &wafi_core::sites::Site) -> anyhow::Result<Vec<Arc<dyn Filter>>> {
        Ok(if site.name == "filtered" {
            vec![Arc::new(Reader)]
        } else {
            Vec::new()
        })
    }
}

impl Filter for Reader {
    fn name(&self) -> &str {
        "reader"
    }

    fn wants_request_body(&self) -> bool {
        true
    }

    fn begin(&self, _ctx: &FilterContext) -> anyhow::Result<Box<dyn FilterStream>> {
        Ok(Box::new(Reader))
    }
}

impl FilterStream for Reader {
    fn request<'a>(
        &'a mut self,
        _parts: &'a mut wafi_http_types::request::Parts,
        _body: Option<&'a mut Bytes>,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        Box::pin(async { Ok(None) })
    }

    fn response<'a>(
        &'a mut self,
        _parts: &'a mut wafi_http_types::response::Parts,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        Box::pin(async { Ok(None) })
    }
}

struct Gateway {
    addr: SocketAddr,
    secret: String,
    app: Arc<App>,
}

/// LLM sites `small.test` (4 KiB bodies), `large.test` (3 MiB),
/// `filtered.test` (behind a filter that reads bodies), `plain.test` and
/// `routed.test` (4 KiB, 16 KiB on its chat route), all under the global
/// limit of 1 MiB.
async fn gateway(budget: usize, max_concurrency: u32, ttft_ms: u64) -> Gateway {
    let mock = MockArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        model: "m".into(),
        api_key_file: None,
        ttft_ms,
        tokens_per_second: 1000,
        default_max_tokens: 3,
        max_running: 16,
        node_id: "n".into(),
    };
    let backend = serve(wafi_mock_llm::router(MockState::new(mock, None))).await;
    let site = |name: &str, max_body_bytes| Site {
        name: name.into(),
        hosts: vec![format!("{name}.test")],
        kind: SiteKind::new("llm"),
        max_body_bytes,
        ..Default::default()
    };
    let mut routed = site("routed", Some(4096));
    routed.routes = vec![SiteRoute {
        path: "/v1/chat/".into(),
        max_body_bytes: Some(16 << 10),
        ..Default::default()
    }];
    let config = Config {
        sites: vec![
            routed,
            site("small", Some(4096)),
            site("large", Some(3 << 20)),
            site("filtered", None),
            site("plain", None),
        ],
        edge: Edge {
            max_buffered_body_bytes: budget,
            ..Default::default()
        },
        ..Config::default()
    };
    let (entry, secret) = new_key("t", 10_000, 100_000_000, max_concurrency, None);
    let running = build_parts(Settings {
        llm: LlmConfig {
            pools: vec![StaticPool {
                name: "m".into(),
                backends: vec![format!("http://{backend}")],
            }],
            ..Default::default()
        },
        ..Settings::new(config, KeyStore::from_entries(vec![entry]))
    })
    .unwrap();
    let app = running.gateway.app.clone();
    let mut extensions = running.gateway.extensions.clone();
    extensions.push(Arc::new(Reader));
    let gateway = wafi_core::ext::Gateway::new(app.clone(), extensions).unwrap();
    Gateway {
        addr: serve(public_router(gateway)).await,
        secret,
        app,
    }
}

/// A chat request of exactly `len` bytes (padded with white space).
fn chat(len: usize) -> String {
    let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]"#;
    format!("{body}{}}}", " ".repeat(len - body.len() - 1))
}

impl Gateway {
    /// A connection with the head of a request declaring `len` body bytes,
    /// and `body` as far as it goes.
    async fn open(&self, host: &str, len: usize, body: &str) -> TcpStream {
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        let head = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
            self.secret
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        stream
    }

    async fn post(&self, host: &str, len: usize) -> (u16, String) {
        answer(self.open(host, len, &chat(len)).await).await
    }

    async fn holds(&self, bytes: usize) {
        for _ in 0..500 {
            if self.app.body_budget.used_bytes() == bytes {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "the body budget holds {} bytes, not {bytes}",
            self.app.body_budget.used_bytes()
        );
    }
}

async fn answer(mut stream: TcpStream) -> (u16, String) {
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
        .await
        .expect("no answer")
        .unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[tokio::test]
async fn a_routes_body_limit_holds_on_llm_sites() {
    let gw = gateway(0, 8, 1).await;
    assert_eq!(gw.post("routed.test", 16 << 10).await.0, 200);
    let (status, body) = gw.post("routed.test", (16 << 10) + 1).await;
    assert_eq!(status, 413, "{body}");
    let events = gw
        .app
        .security
        .audit
        .recent(10, |e| e.source == "body_limit");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].route.as_deref(), Some("/v1/chat/"));
}

#[tokio::test]
async fn a_sites_body_limit_holds_on_llm_sites() {
    let gw = gateway(0, 8, 1).await;
    assert_eq!(gw.post("small.test", 4096).await.0, 200);
    let (status, body) = gw.post("small.test", 4097).await;
    assert_eq!(status, 413, "{body}");
    // Above the global limit, on the site that allows it.
    assert_eq!(gw.post("large.test", 2 << 20).await.0, 200);
    let (status, body) = gw.post("plain.test", 2 << 20).await;
    assert_eq!(status, 413, "{body}");
}

#[tokio::test]
async fn llm_bodies_are_held_against_the_body_budget() {
    let gw = gateway(64 * 1024, 8, 1500).await;
    // While it arrives.
    let body = chat(40_000);
    let mut first = gw.open("plain.test", 40_000, &body[..30_000]).await;
    gw.holds(30_000).await;
    let (status, text) = gw.post("plain.test", 40_000).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("memory_budget"), "{text}");
    // And while the backend works on it.
    first.write_all(&body.as_bytes()[30_000..]).await.unwrap();
    gw.holds(40_000).await;
    assert_eq!(gw.post("plain.test", 40_000).await.0, 503);
    assert_eq!(answer(first).await.0, 200);
    gw.holds(0).await;
    assert_eq!(gw.post("plain.test", 40_000).await.0, 200);
}

#[tokio::test]
async fn bodies_read_for_filters_are_held_against_the_budget() {
    let gw = gateway(64 * 1024, 8, 1).await;
    let body = chat(40_000);
    let _first = gw.open("filtered.test", 40_000, &body[..30_000]).await;
    gw.holds(30_000).await;
    let (status, text) = gw.post("filtered.test", 40_000).await;
    assert_eq!(status, 503, "{text}");
}

#[tokio::test]
async fn a_key_at_its_concurrency_cap_is_refused_before_its_body_is_read() {
    let gw = gateway(0, 1, 1).await;
    let body = chat(1000);
    let mut first = gw.open("plain.test", 1000, &body[..500]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // No body at all: the answer must not wait for one.
    let (status, text) = answer(gw.open("plain.test", 1000, "").await).await;
    assert_eq!(status, 429, "{text}");
    assert!(text.contains("concurrency_limit"), "{text}");
    first.write_all(&body.as_bytes()[500..]).await.unwrap();
    assert_eq!(answer(first).await.0, 200);
}

/// A body that breaks off (the client gone, or chunks malformed) is not one
/// over the limit: 400, and no `body_limit` event, whether the LLM API reads
/// it or a filter.
#[tokio::test]
async fn a_broken_off_body_is_not_recorded_as_over_the_limit() {
    let gw = gateway(0, 8, 1).await;
    for host in ["plain.test", "filtered.test"] {
        let head = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n",
            gw.secret
        );
        let mut stream = TcpStream::connect(gw.addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(b"1\r\n{\r\nnot a size\r\n").await.unwrap();
        let (status, text) = answer(stream).await;
        assert_eq!(status, 400, "{host}: {text}");

        // The client stops sending part way.
        let body = chat(1000);
        let mut stream = gw.open(host, 1000, &body[..500]).await;
        stream.shutdown().await.unwrap();
        let (status, text) = answer(stream).await;
        assert!(status == 400 || status == 0, "{host}: {text}");
    }
    gw.holds(0).await;
    let events = gw
        .app
        .security
        .audit
        .recent(10, |e| e.source == "body_limit");
    assert!(events.is_empty(), "{events:?}");
}
