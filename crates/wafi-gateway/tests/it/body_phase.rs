//! The edge guard leaves the WAF's body phase, where CRS judges the query,
//! to whatever reads the body: a request that declares one, or whose stream
//! has not ended. Where the gateway answers without reading it (a redirect,
//! the LLM API's other routes, the cache, a filter), the phase runs too, and
//! once: on a cached site as everywhere.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use wafi_auth::keys::KeyStore;
use wafi_common::future::BoxFuture;
use wafi_core::config::{Cache, Config, Redirect, Site, SiteKind};
use wafi_core::ext::{Extension, Filter, FilterContext, FilterStream};
use wafi_core::public_router;
use wafi_core::waf::WafConfig;
use wafi_gateway::{Settings, build_parts};
use wafi_http::router::{IntoResponse, Response};

const ATTACK: &str = "id=1%27%20OR%20%271%27%3D%271%20UNION%20SELECT%20password%20FROM%20users--";

/// Answers requests for `/local` itself.
struct Local;

impl Extension for Local {
    fn name(&self) -> &'static str {
        "local"
    }

    fn filters(&self, _site: &wafi_core::sites::Site) -> anyhow::Result<Vec<Arc<dyn Filter>>> {
        Ok(vec![Arc::new(Local)])
    }
}

impl Filter for Local {
    fn name(&self) -> &str {
        "local"
    }

    fn begin(&self, _ctx: &FilterContext) -> anyhow::Result<Box<dyn FilterStream>> {
        Ok(Box::new(Local))
    }
}

impl FilterStream for Local {
    fn request<'a>(
        &'a mut self,
        parts: &'a mut wafi_http_types::request::Parts,
        _body: Option<&'a mut Bytes>,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        // A request the filter changes is judged as changed, still once.
        if parts.headers.contains_key("x-change") {
            parts
                .headers
                .insert("x-changed", wafi_http_types::HeaderValue::from_static("1"));
        }
        let local = (parts.uri.path() == "/local").then(|| "local".into_response());
        Box::pin(async { Ok(local) })
    }

    fn response<'a>(
        &'a mut self,
        _parts: &'a mut wafi_http_types::response::Parts,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        Box::pin(async { Ok(None) })
    }
}

/// Sites `llm.test` (the LLM API) and `app.test` (a proxy with a redirect,
/// a cache that leaves the query out of its keys, and [`Local`]), the WAF
/// blocking.
async fn gateway() -> SocketAddr {
    let crs = WafConfig {
        crs: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/coreruleset")),
        semantic: false,
        before_crs: Vec::new(),
        rules: vec![],
    };
    gateway_with(crs, "block", Arc::default()).await.0
}

/// [`gateway`] with these rules and WAF mode. The upstream counts its
/// requests in `served`; what it says of `/stale` is stale at once.
async fn gateway_with(
    waf: WafConfig,
    mode: &str,
    served: Arc<AtomicUsize>,
) -> (SocketAddr, Arc<wafi_core::ext::Gateway>) {
    let upstream = {
        let answer = move |req: wafi_http::router::Request| {
            served.fetch_add(1, Ordering::SeqCst);
            let control = if req.uri().path() == "/stale" {
                "max-age=0, stale-while-revalidate=60"
            } else {
                "max-age=60"
            };
            async move { ([("cache-control", control)], "upstream") }
        };
        let router = wafi_http::router::Router::new().fallback(answer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
        addr
    };
    let dir = wafi_common::scratch::Scratch::dir("wafi-body-phase");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.toml");
    let text = format!("[defaults]\nwaf = {{ mode = \"{mode}\" }}\n");
    std::fs::write(&policy, text).unwrap();
    let mut cache = Cache {
        max_bytes: 1 << 20,
        max_entry_bytes: 1 << 16,
        default_ttl_secs: 60,
        stale_if_error_secs: 0,
        stale_while_revalidate_secs: 0,
        key: Default::default(),
        lock_timeout_ms: 1_000,
        honor_client_no_cache: false,
    };
    cache.key.ignore_query = vec!["*".into()];
    let mut config = Config {
        sites: vec![
            Site {
                name: "llm".into(),
                hosts: vec!["llm.test".into()],
                kind: SiteKind::new("llm"),
                ..Default::default()
            },
            Site {
                name: "app".into(),
                hosts: vec!["app.test".into()],
                kind: SiteKind::proxy(),
                upstreams: vec![format!("http://{upstream}")],
                redirects: vec![Redirect {
                    path: Some("/old".into()),
                    regex: None,
                    to: "/new".into(),
                    status: 307,
                }],
                cache: Some(cache),
                ..Default::default()
            },
        ],
        waf: Some(waf),
        ..Config::default()
    };
    config.security.policy_file = Some(policy);
    let running = build_parts(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    let mut extensions = running.gateway.extensions.clone();
    extensions.push(Arc::new(Local));
    let gateway = wafi_core::ext::Gateway::new(running.gateway.app.clone(), extensions).unwrap();
    let router = public_router(gateway.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    // Kept for the test process's life: the gateway read it as it started.
    std::mem::forget(dir);
    (addr, gateway)
}

/// What answers without reading a body: host, path, status of a clean query.
const ANSWERED: &[(&str, &str, u16)] = &[
    ("llm.test", "/healthz", 200),
    ("app.test", "/old", 307),
    ("app.test", "/cached", 200),
    ("app.test", "/local", 200),
];

/// A `POST` with a body (CRS refuses a `GET` with one by itself: 920170).
/// The other two paths answer only `GET`.
#[tokio::test]
async fn a_request_declaring_a_body_is_judged_by_its_query() {
    let gw = gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let send = async |target: String| {
        client
            .post(format!("http://{gw}{target}"))
            .header("host", "app.test")
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    let (mut got, mut want) = (Vec::new(), Vec::new());
    for &(_, path, clean) in ANSWERED.iter().filter(|a| a.1 == "/old" || a.1 == "/local") {
        got.push((path, send(format!("{path}?q=1")).await));
        got.push((path, send(format!("{path}?{ATTACK}")).await));
        want.extend([(path, clean), (path, 403)]);
    }
    assert_eq!(got, want);
}

#[tokio::test]
async fn a_request_whose_stream_has_not_ended_is_judged_by_its_query() {
    let gw = gateway().await;
    let stream = tokio::net::TcpStream::connect(gw).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    // Headers, then the stream's end after `ends`, or a body that never comes.
    let mut send = async |host: &str, target: String, ends: Option<u64>| {
        let body: std::pin::Pin<
            Box<
                dyn futures_util::Stream<Item = Result<hyper::body::Frame<Bytes>, std::io::Error>>
                    + Send,
            >,
        > = match ends {
            Some(ms) => Box::pin(futures_util::StreamExt::filter_map(
                futures_util::stream::once(tokio::time::sleep(std::time::Duration::from_millis(
                    ms,
                ))),
                |()| std::future::ready(None),
            )),
            None => Box::pin(futures_util::stream::pending()),
        };
        let request = hyper::Request::get(format!("http://{host}{target}"))
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .body(http_body_util1::StreamBody::new(body))
            .unwrap();
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sender.send_request(request),
        )
        .await
        .expect("answered without the body")
        .unwrap();
        response.status().as_u16()
    };
    // The cache holds an answer for `/cached`.
    assert_eq!(send("app.test", "/cached".into(), Some(0)).await, 200);
    let (mut got, mut want) = (Vec::new(), Vec::new());
    for &(host, path, clean) in ANSWERED {
        // The cache answers only a request that turns out to have no body.
        let ends = (path == "/cached").then_some(100);
        got.push((path, send(host, format!("{path}?q=1"), ends).await));
        got.push((path, send(host, format!("{path}?{ATTACK}"), ends).await));
        want.extend([(path, clean), (path, 403)]);
    }
    assert_eq!(got, want);
}

/// Rules of the body phase, matching `?probe=1` and a client's
/// `Accept-Encoding` naming `deflate`: in detect mode, each evaluation of the
/// phase that matches adds one match.
const PROBE: &str = "SecRuleEngine On\n\
    SecRule ARGS:probe \"@streq 1\" \"id:9000001,phase:2,deny,status:403,log\"\n\
    SecRule REQUEST_HEADERS:Accept-Encoding \"@contains deflate\" \
    \"id:9000002,phase:2,deny,status:403,log\"\n";

fn matches(gateway: &wafi_core::ext::Gateway) -> u64 {
    gateway
        .render_metrics()
        .lines()
        .find_map(|line| line.strip_prefix("wafi_gateway_waf_matches_total{mode=\"detect\"} "))
        .map_or(0, |n| n.parse().unwrap())
}

/// A request on a cached site is judged once, whether the cache answers it,
/// passes it on or refreshes behind it.
#[tokio::test]
async fn a_request_on_a_cached_site_is_judged_once() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-body-phase-once");
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("probe.conf");
    std::fs::write(&rules, PROBE).unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let waf = WafConfig {
        crs: None,
        semantic: false,
        before_crs: Vec::new(),
        rules: vec![rules],
    };
    let (addr, gateway) = gateway_with(waf, "detect", served.clone()).await;

    // With a body (HTTP/1.1): passed to the upstream.
    let client = reqwest::Client::new();
    for (method, change) in [("GET", false), ("GET", true), ("HEAD", false)] {
        let before = matches(&gateway);
        let mut request = client
            .request(
                method.parse().unwrap(),
                format!("http://{addr}/body?probe=1"),
            )
            .header("host", "app.test")
            .body("text");
        if change {
            request = request.header("x-change", "1");
        }
        assert_eq!(request.send().await.unwrap().status(), 200);
        assert_eq!(matches(&gateway) - before, 1, "{method} with a body");
    }

    // The cache rewrites `Accept-Encoding`; the rules read what was sent.
    let before = matches(&gateway);
    let request = client
        .get(format!("http://{addr}/coded"))
        .header("host", "app.test")
        .header("accept-encoding", "gzip, deflate")
        .body("text");
    assert_eq!(request.send().await.unwrap().status(), 200);
    assert_eq!(
        matches(&gateway) - before,
        1,
        "the client's Accept-Encoding"
    );

    // HTTP/2, the stream ending after the headers: without a body the cache
    // may answer; with one it passes on.
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let mut send = async |path: &str, body: &'static str, change: bool| {
        let mut request = http1::Request::get(format!("http://app.test{path}"));
        if path.starts_with("/coded") {
            request = request.header("accept-encoding", "gzip, deflate");
        }
        if change {
            request = request.header("x-change", "1");
        }
        let (response, mut stream) = sender
            .send_request(request.body(()).unwrap(), false)
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stream.send_data(Bytes::from(body), true).unwrap();
        response.await.unwrap().status().as_u16()
    };
    for (what, path, body, change, upstream) in [
        ("a miss", "/page?probe=1", "", false, 1),
        ("a hit", "/page?probe=1", "", false, 0),
        ("a hit of a changed request", "/page?probe=1", "", true, 0),
        ("a miss of a changed request", "/other?probe=1", "", true, 1),
        ("a body", "/page?probe=1", "text", false, 1),
        ("a miss, stale at once", "/stale?probe=1", "", false, 1),
        // Answered from the cache and refreshed behind.
        ("a stale hit", "/stale?probe=1", "", false, 1),
        ("the client's Accept-Encoding", "/coded/1", "", false, 1),
    ] {
        let (before, upstream_before) = (matches(&gateway), served.load(Ordering::SeqCst));
        assert_eq!(send(path, body, change).await, 200, "{what}");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while served.load(Ordering::SeqCst) - upstream_before < upstream {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}: the upstream was not asked"));
        assert_eq!(
            served.load(Ordering::SeqCst) - upstream_before,
            upstream,
            "{what}"
        );
        assert_eq!(matches(&gateway) - before, 1, "{what}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
