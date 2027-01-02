//! A route's own `max_body_bytes`: a large upload route without raising the
//! limit of the rest of its site. Above it 413, recorded as an event; below it
//! the whole body is still inspected.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafi_auth::keys::KeyStore;
use wafi_common::future::BoxFuture;
use wafi_core::config::{Config, Edge, Site, SiteKind, SiteRoute};
use wafi_core::ext::{Extension, Filter, FilterContext, FilterStream};
use wafi_core::waf::WafConfig;
use wafi_core::{App, public_router};
use wafi_gateway::{Settings, build_parts};
use wafi_http::router::Response;

/// A plugin that reads request bodies, on the site `filtered`.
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

const SITE_LIMIT: usize = 4 << 10;
const ROUTE_LIMIT: usize = 64 << 10;

/// Sites `app.test` and `filtered.test` take 4 KiB bodies, 64 KiB below
/// `/upload/`; the upstream answers with the length it got.
async fn gateway(mode: &str, budget: usize) -> (SocketAddr, Arc<App>) {
    let upstream = {
        let router = wafi_http::router::Router::new()
            .fallback(|body: Bytes| async move { body.len().to_string() });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    };
    let dir = wafi_common::scratch::Scratch::dir("wafi-route-body-limit");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!("[defaults]\nwaf = {{ mode = \"{mode}\" }}\n"),
    )
    .unwrap();
    let site = |name: &str| Site {
        name: name.into(),
        hosts: vec![format!("{name}.test")],
        kind: SiteKind::proxy(),
        max_body_bytes: Some(SITE_LIMIT),
        upstreams: vec![upstream.clone()],
        routes: vec![SiteRoute {
            path: "/upload/".into(),
            upstreams: vec![upstream.clone()],
            max_body_bytes: Some(ROUTE_LIMIT),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut config = Config {
        sites: vec![site("app"), site("filtered")],
        edge: Edge {
            max_buffered_body_bytes: budget,
            ..Default::default()
        },
        waf: Some(WafConfig {
            crs: None,
            semantic: true,
            before_crs: Vec::new(),
            rules: vec![],
        }),
        ..Config::default()
    };
    config.security.policy_file = Some(policy);
    let running = build_parts(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    let app = running.gateway.app.clone();
    let mut extensions = running.gateway.extensions.clone();
    extensions.push(Arc::new(Reader));
    let gateway = wafi_core::ext::Gateway::new(app.clone(), extensions).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gateway);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    // Kept for the test process's life: the gateway read it as it started.
    std::mem::forget(dir);
    (addr, app)
}

const BOUNDARY: &str = "multipart/form-data; boundary=B";

/// A file of `size` bytes, then the field `q`.
fn upload(size: usize, q: &str) -> Vec<u8> {
    format!(
        "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n{}\r\n--B\r\n\
         Content-Disposition: form-data; name=\"q\"\r\n\r\n{q}\r\n--B--\r\n",
        "a ".repeat(size / 2)
    )
    .into_bytes()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut e, data).unwrap();
    e.finish().unwrap()
}

/// `POST path` with `body`, its length declared.
async fn post(
    addr: SocketAddr,
    host: &str,
    path: &str,
    (content_type, encoding): (&str, Option<&str>),
    body: Vec<u8>,
) -> (u16, String) {
    let mut request = reqwest::Client::new()
        .post(format!("http://{addr}{path}"))
        .header("host", host)
        .header("content-type", content_type)
        .body(body);
    if let Some(encoding) = encoding {
        request = request.header("content-encoding", encoding);
    }
    let response = request.send().await.unwrap();
    (response.status().as_u16(), response.text().await.unwrap())
}

/// The same in chunks, no length declared: the limit is met while reading.
async fn post_chunked(addr: SocketAddr, host: &str, path: &str, body: &[u8]) -> u16 {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut read, mut write) = stream.into_split();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {BOUNDARY}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    let body = body.to_vec();
    let sent = tokio::spawn(async move {
        write.write_all(head.as_bytes()).await?;
        for chunk in body.chunks(1000) {
            write
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
            write.write_all(chunk).await?;
            write.write_all(b"\r\n").await?;
        }
        write.write_all(b"0\r\n\r\n").await?;
        std::io::Result::Ok(write)
    });
    let mut answer = vec![0; 12];
    read.read_exact(&mut answer).await.unwrap();
    // A refusal may end the connection while the body is still going.
    let _ = sent.await.unwrap();
    String::from_utf8_lossy(&answer[9..]).parse().unwrap()
}

/// The same over HTTP/2, no length declared.
async fn post_h2(addr: SocketAddr, host: &str, path: &str, body: Vec<u8>) -> u16 {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    let frame = Ok::<_, std::io::Error>(hyper::body::Frame::data(Bytes::from(body)));
    let request = hyper::Request::post(format!("http://{host}{path}"))
        .header("content-type", BOUNDARY)
        .body(http_body_util1::StreamBody::new(
            futures_util::stream::iter([frame]),
        ))
        .unwrap();
    sender
        .send_request(request)
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// The events of refusals for size, oldest first: site, route.
fn refusals(app: &App) -> Vec<(String, Option<String>)> {
    let mut events = app.security.audit.recent(100, |e| e.source == "body_limit");
    events.reverse();
    events
        .into_iter()
        .map(|e| {
            assert_eq!((e.status, e.action.as_str()), (413, "block"), "{e:?}");
            (e.site.unwrap(), e.route)
        })
        .collect()
}

#[tokio::test]
async fn a_routes_limit_holds_on_its_route_alone() {
    let (addr, app) = gateway("block", 0).await;
    let form = (BOUNDARY, None);
    let large = upload(40_000, "books");
    // Above the site's limit, on the route that takes it: forwarded whole.
    let (status, got) = post(addr, "app.test", "/upload/a", form, large.clone()).await;
    assert_eq!((status, got), (200, large.len().to_string()));
    assert_eq!(
        post_chunked(addr, "app.test", "/upload/a", &large).await,
        200
    );
    assert_eq!(
        post_h2(addr, "app.test", "/upload/a", large.clone()).await,
        200
    );
    // ... and inspected whole: an attack after the file is refused.
    let attack = upload(40_000, "1' UNION SELECT password FROM users--");
    let (status, _) = post(addr, "app.test", "/upload/a", form, attack).await;
    assert_eq!(status, 403);
    assert!(refusals(&app).is_empty());

    // Above the route's limit, declared or not.
    let over = upload(ROUTE_LIMIT, "books");
    let (status, _) = post(addr, "app.test", "/upload/a", form, over.clone()).await;
    assert_eq!(status, 413);
    assert_eq!(
        post_chunked(addr, "app.test", "/upload/a", &over).await,
        413
    );
    assert_eq!(
        post_h2(addr, "app.test", "/upload/a", over.clone()).await,
        413
    );
    // The rest of the site keeps the site's limit.
    let (status, _) = post(addr, "app.test", "/other", form, upload(SITE_LIMIT, "b")).await;
    assert_eq!(status, 413);
    // A plugin reads no more than the route takes either.
    assert_eq!(
        post_chunked(addr, "filtered.test", "/upload/a", &large).await,
        200
    );
    assert_eq!(
        post_chunked(addr, "filtered.test", "/upload/a", &over).await,
        413
    );
    let upload_route = Some("/upload/".to_string());
    assert_eq!(
        refusals(&app),
        [
            ("app".to_string(), upload_route.clone()),
            ("app".to_string(), upload_route.clone()),
            ("app".to_string(), upload_route.clone()),
            ("app".to_string(), None),
            ("filtered".to_string(), upload_route),
        ]
    );

    // A compressed body is held to the limit as it decodes.
    let coded = (BOUNDARY, Some("gzip"));
    let (status, _) = post(addr, "app.test", "/upload/a", coded, gzip(&large)).await;
    assert_eq!(status, 200);
    let (status, _) = post(addr, "app.test", "/upload/a", coded, gzip(&over)).await;
    assert_eq!(status, 413);
}

/// With the WAF off a body streams through, and the route's limit still ends it.
#[tokio::test]
async fn a_streamed_body_stops_at_the_routes_limit() {
    let (addr, app) = gateway("off", 0).await;
    let large = upload(40_000, "b");
    assert_eq!(
        post_chunked(addr, "app.test", "/upload/a", &large).await,
        200
    );
    let over = upload(ROUTE_LIMIT, "b");
    assert_eq!(
        post_chunked(addr, "app.test", "/upload/a", &over).await,
        413
    );
    assert_eq!(
        refusals(&app),
        [("app".to_string(), Some("/upload/".to_string()))]
    );
}

/// The budget for buffered bodies holds under a route's larger limit.
#[tokio::test]
async fn the_buffer_budget_holds_under_a_routes_limit() {
    let (addr, _) = gateway("block", 16 << 10).await;
    let form = (BOUNDARY, None);
    let (status, _) = post(addr, "app.test", "/upload/a", form, upload(40_000, "b")).await;
    assert_eq!(status, 503);
}
