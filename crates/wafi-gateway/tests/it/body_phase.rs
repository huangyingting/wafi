//! The edge guard leaves the WAF's body phase, where CRS judges the query,
//! to whatever reads the body: a request that declares one, or whose stream
//! has not ended. Where the gateway answers without reading it (a redirect,
//! the LLM API's other routes, the cache, a filter), the phase runs too.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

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
    let upstream = {
        let router = wafi_http::router::Router::new().fallback(|| async { "upstream" });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
        addr
    };
    let dir = wafi_common::scratch::Scratch::dir("wafi-body-phase");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(&policy, "[defaults]\nwaf = { mode = \"block\" }\n").unwrap();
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
        waf: Some(WafConfig {
            crs: Some(
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/coreruleset"),
            ),
            semantic: false,
            before_crs: Vec::new(),
            rules: vec![],
        }),
        ..Config::default()
    };
    config.security.policy_file = Some(policy);
    let running = build_parts(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    let mut extensions = running.gateway.extensions.clone();
    extensions.push(Arc::new(Local));
    let gateway = wafi_core::ext::Gateway::new(running.gateway.app.clone(), extensions).unwrap();
    let router = public_router(gateway);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    // Kept for the test process's life: the gateway read it as it started.
    std::mem::forget(dir);
    addr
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
