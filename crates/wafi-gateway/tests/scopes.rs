//! A request is served by the route the edge guard resolved before the WAF
//! looked at it (#175): the scope it carries (site name, route path) is the
//! route whose upstream or handler answers, however its path is spelled.
//! A module's route (`kind = "llm"`) under a proxy site is served by the
//! module, its prefix taken off, while the site's other paths go to its
//! upstreams.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::future::BoxFuture;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::config::{Config, Site, SiteKind, SiteRoute};
use wafi_core::ext::{Extension, Filter, FilterContext, FilterStream};
use wafi_core::public_router;
use wafi_core::scope::ScopeKey;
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

/// An upstream that answers with its name and the target it got.
async fn upstream(name: &'static str) -> SocketAddr {
    let echo = move |uri: wafi_http_types::Uri| async move {
        wafi_http::router::Json(json!({"upstream": name, "uri": uri.to_string()}))
    };
    serve(wafi_http::router::Router::new().fallback(echo)).await
}

async fn mock_backend() -> SocketAddr {
    let args = MockArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        model: "llama".into(),
        api_key_file: None,
        ttft_ms: 5,
        tokens_per_second: 1000,
        default_max_tokens: 3,
        max_running: 16,
        node_id: "a".into(),
    };
    serve(wafi_mock_llm::router(MockState::new(args, None))).await
}

/// The scopes requests carry when the site's filters see them (after the
/// edge guard, before the site serves them).
#[derive(Default)]
struct Seen(Mutex<Vec<Option<ScopeKey>>>);

struct Recorder(Arc<Seen>);

impl Extension for Recorder {
    fn name(&self) -> &'static str {
        "recorder"
    }

    fn filters(&self, _site: &wafi_core::sites::Site) -> anyhow::Result<Vec<Arc<dyn Filter>>> {
        Ok(vec![Arc::new(RecordFilter(self.0.clone()))])
    }
}

struct RecordFilter(Arc<Seen>);

impl Filter for RecordFilter {
    fn name(&self) -> &str {
        "recorder"
    }

    fn begin(&self, _ctx: &FilterContext) -> anyhow::Result<Box<dyn FilterStream>> {
        Ok(Box::new(RecordStream(self.0.clone())))
    }
}

struct RecordStream(Arc<Seen>);

impl FilterStream for RecordStream {
    fn request<'a>(
        &'a mut self,
        parts: &'a mut wafi_http_types::request::Parts,
        _body: Option<&'a mut Bytes>,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        let scope = parts.extensions.get::<ScopeKey>().cloned();
        self.0.0.lock().unwrap().push(scope);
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
    /// With the recorder (which takes requests off the fast path).
    seen: Option<Arc<Seen>>,
}

/// Site `app`: `/ai/` the LLM API (prefix stripped), `/admin/` and
/// `/api/v1` upstreams of their own, everything else the site's.
async fn gateway(record: bool) -> Gateway {
    let (root, admin, v1, backend) = (
        upstream("root").await,
        upstream("admin").await,
        upstream("v1").await,
        mock_backend().await,
    );
    let route = |path: &str, upstream: SocketAddr| SiteRoute {
        path: path.into(),
        upstreams: vec![format!("http://{upstream}")],
        ..Default::default()
    };
    let config = Config {
        sites: vec![Site {
            name: "app".into(),
            hosts: vec!["app.test".into()],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{root}")],
            routes: vec![
                SiteRoute {
                    path: "/ai/".into(),
                    kind: SiteKind::new("llm"),
                    strip_prefix: true,
                    ..Default::default()
                },
                route("/admin/", admin),
                route("/api/v1", v1),
            ],
            ..Default::default()
        }],
        ..Config::default()
    };
    let (entry, secret) = new_key("test", 10_000, 10_000_000, 32, None);
    let running = build_parts(Settings {
        llm: LlmConfig {
            pools: vec![StaticPool {
                name: "llama".into(),
                backends: vec![format!("http://{backend}")],
            }],
            ..Default::default()
        },
        ..Settings::new(config, KeyStore::from_entries(vec![entry]))
    })
    .unwrap();
    let (gateway, seen) = if record {
        let seen = Arc::new(Seen::default());
        let mut extensions = running.gateway.extensions.clone();
        extensions.push(Arc::new(Recorder(seen.clone())));
        let gateway =
            wafi_core::ext::Gateway::new(running.gateway.app.clone(), extensions).unwrap();
        (gateway, Some(seen))
    } else {
        (running.gateway, None)
    };
    Gateway {
        addr: serve(public_router(gateway)).await,
        secret,
        seen,
    }
}

/// A request sent as written (HTTP clients normalize paths): status and
/// body.
async fn raw(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    (status, body)
}

fn dechunk(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if size == 0 || rest.len() < size {
            break;
        }
        out.push_str(&rest[..size]);
        body = rest[size..].trim_start_matches("\r\n");
    }
    out
}

async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    raw(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"),
    )
    .await
}

/// Path spellings and the route (by its path; None: the site's own
/// upstream) and upstream that must serve them.
const SPELLINGS: &[(&str, Option<&str>, &str)] = &[
    ("/api/v1", Some("/api/v1"), "v1"),
    ("/api/v1/users", Some("/api/v1"), "v1"),
    // Trailing slash; a prefix's boundary.
    ("/api/v1/", Some("/api/v1"), "v1"),
    ("/api/v1x", None, "root"),
    ("/api/v1x/users", None, "root"),
    ("/admin", None, "root"),
    ("/admin/", Some("/admin/"), "admin"),
    // Prefixes are compared as written: other cases are other paths.
    ("/API/v1/users", None, "root"),
    ("/api/V1/users", None, "root"),
    ("/Admin/panel", None, "root"),
    // Empty and dot segments.
    ("//api/v1/users", Some("/api/v1"), "v1"),
    ("/api//v1/users", Some("/api/v1"), "v1"),
    ("/api/./v1/users", Some("/api/v1"), "v1"),
    ("/x/../api/v1/users", Some("/api/v1"), "v1"),
    ("/api/v1/../../admin/panel", Some("/admin/"), "admin"),
    ("/admin/../api/v1/users", Some("/api/v1"), "v1"),
    ("/admin/..", None, "root"),
    // Encoded dots and slashes.
    (
        "/api/v1/%2e%2e/%2e%2e/admin/panel",
        Some("/admin/"),
        "admin",
    ),
    (
        "/api/v1/%2E%2E/%2E%2E/admin/panel",
        Some("/admin/"),
        "admin",
    ),
    ("/admin/%2e%2e/api/v1/users", Some("/api/v1"), "v1"),
    ("/api%2fv1/users", Some("/api/v1"), "v1"),
    ("/api%2Fv1/users", Some("/api/v1"), "v1"),
    ("/admin%2fpanel", Some("/admin/"), "admin"),
    ("/api/v1%2f..%2f..%2fadmin/panel", Some("/admin/"), "admin"),
    ("/api\\v1/users", Some("/api/v1"), "v1"),
    // Parameters (`..;` as Tomcat reads it).
    ("/api/v1/..;/..;/admin/panel", Some("/admin/"), "admin"),
    ("/api/v1;jsessionid=1/users", Some("/api/v1"), "v1"),
    ("/admin;x=1/panel", Some("/admin/"), "admin"),
    ("/api/v1/..%3b/..%3b/admin/panel", Some("/admin/"), "admin"),
    // Overlong UTF-8 dots are not dots.
    (
        "/api/v1/%c0%ae%c0%ae/%c0%ae%c0%ae/admin/panel",
        Some("/api/v1"),
        "v1",
    ),
    ("/admin/%c0%ae%c0%ae/api/v1/users", Some("/admin/"), "admin"),
    // Double encoding is decoded once.
    (
        "/api/v1/%252e%252e/%252e%252e/admin/panel",
        Some("/api/v1"),
        "v1",
    ),
];

#[tokio::test]
async fn the_route_served_is_the_route_resolved() {
    for record in [false, true] {
        let gw = gateway(record).await;
        for (path, route, upstream) in SPELLINGS {
            let (status, body) = get(gw.addr, path).await;
            assert_eq!(status, 200, "{path} (recorded {record}): {body}");
            let answer: Value = json::from_str(&body).unwrap();
            assert_eq!(answer["upstream"], *upstream, "{path}: {body}");
            // The upstream gets a path of the route (it would resolve it
            // there too).
            let got = answer["uri"].as_str().unwrap();
            if let Some(prefix) = route {
                let prefix = prefix.trim_end_matches('/');
                assert!(
                    got == prefix || got.starts_with(&format!("{prefix}/")),
                    "{path}: the {upstream} upstream got {got}"
                );
            }
            if let Some(seen) = &gw.seen {
                let scope = seen.0.lock().unwrap().pop().flatten();
                let expected = match route {
                    Some(route) => ScopeKey::route("app", *route),
                    None => ScopeKey::site("app"),
                };
                assert_eq!(scope, Some(expected), "{path}");
            }
        }
    }
}

#[tokio::test]
async fn a_module_route_under_a_proxy_site() {
    let gw = gateway(true).await;
    let seen = gw.seen.clone().unwrap();
    let http = reqwest::Client::new();
    let chat = |path: &'static str, key: Option<String>| {
        let mut request = http
            .post(format!("http://{}{path}", gw.addr))
            .header("host", "app.test")
            .json(&json!({"model": "llama", "messages": [{"role": "user", "content": "hi"}]}));
        if let Some(key) = key {
            request = request.bearer_auth(key);
        }
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            (
                status,
                response.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };

    // An OpenAI chat completion through the LLM API, below its prefix.
    let (status, body) = chat("/ai/v1/chat/completions", Some(gw.secret.clone())).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["object"], "chat.completion", "{body}");
    assert_eq!(
        seen.0.lock().unwrap().pop().flatten(),
        Some(ScopeKey::route("app", "/ai/"))
    );
    // Its authentication and refusals are the LLM API's (in its format),
    // whatever the site's.
    let (status, body) = chat("/ai/v1/chat/completions", None).await;
    assert_eq!(status, 401, "{body}");
    assert!(body["error"]["code"].is_string(), "{body}");
    let (status, body) = chat("/ai/v1/chat/completions", Some("sk-wrong".into())).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"]["code"], "invalid_api_key", "{body}");
    // Its public paths, below the prefix, need no key.
    let (status, body) = get(gw.addr, "/ai/healthz").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    let models: Value = http
        .get(format!("http://{}/ai/v1/models", gw.addr))
        .header("host", "app.test")
        .bearer_auth(&gw.secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models["data"][0]["id"], "llama", "{models}");

    // The site's other paths go to its upstreams, without a key: the same
    // path outside the prefix is the site's.
    let (status, body) = chat("/v1/chat/completions", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["upstream"], "root", "{body}");
    assert_eq!(body["uri"], "/v1/chat/completions", "{body}");
    assert_eq!(
        seen.0.lock().unwrap().pop().flatten(),
        Some(ScopeKey::site("app"))
    );
    // So is a path that leaves the prefix, and one that only looks like it.
    for path in ["/ai/../v1/models", "/ai%2f..%2fv1/models", "/ai"] {
        let (status, body) = get(gw.addr, path).await;
        assert_eq!(status, 200, "{path}: {body}");
        let answer: Value = json::from_str(&body).unwrap();
        assert_eq!(answer["upstream"], "root", "{path}: {body}");
    }
    // And a spelling that stays below it is the API's.
    let (status, body) = get(gw.addr, "/x/../ai/./healthz").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    assert_eq!(
        seen.0.lock().unwrap().pop().flatten(),
        Some(ScopeKey::route("app", "/ai/"))
    );
}

#[test]
fn module_routes_are_checked() {
    let check = |site: &str| {
        let config = format!(
            "admin_token_file = \"/unused\"\n[[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nkind = \"proxy\"\nupstreams = [\"http://127.0.0.1:1\"]\n{site}"
        );
        wafi_gateway::install();
        Config::parse(&config).and_then(|c| c.validate())
    };
    let llm = "[[sites.routes]]\npath = \"/ai/\"\nkind = \"llm\"\nstrip_prefix = true\n";
    check(llm).unwrap();
    for (extra, error) in [
        (
            "upstreams = [\"http://127.0.0.1:2\"]\n",
            "llm routes are served by their module",
        ),
        ("root = \"/tmp\"\n", "llm routes are served by their module"),
        (
            "lb = { policy = \"least_conn\" }\n",
            "llm routes are served by their module",
        ),
        (
            "[sites.routes.headers.request]\nset = { \"X-A\" = \"b\" }\n",
            "llm routes are served by their module",
        ),
    ] {
        let e = format!("{:#}", check(&format!("{llm}{extra}")).unwrap_err());
        assert!(e.contains(error), "{extra}: {e}");
    }
    // A proxy route needs upstreams; a kind must be served.
    let e = format!(
        "{:#}",
        check("[[sites.routes]]\npath = \"/x/\"\nkind = \"proxy\"\n").unwrap_err()
    );
    assert!(e.contains("a proxy route needs upstreams"), "{e}");
    let e = format!(
        "{:#}",
        check("[[sites.routes]]\npath = \"/x/\"\nkind = \"ftp\"\n").unwrap_err()
    );
    assert!(e.contains("route /x/: kind ftp is not served"), "{e}");
    // The routes of an LLM site are its own.
    let e = format!(
        "{:#}",
        Config::parse(
            "admin_token_file = \"/unused\"\n[[sites]]\nname = \"api\"\nkind = \"llm\"\n[[sites.routes]]\npath = \"/x/\"\nupstreams = [\"http://127.0.0.1:1\"]\n"
        )
        .and_then(|c| c.validate())
        .unwrap_err()
    );
    assert!(
        e.contains("route /x/: the routes of llm sites are llm routes"),
        "{e}"
    );
}
