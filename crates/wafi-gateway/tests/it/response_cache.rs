//! What the shared response cache stores and serves, over HTTP/1.1,
//! HTTP/2 and HTTP/3: a request with a body never fills it (the key holds
//! none of the body), and response header rules and CORS are computed for
//! each request served, never stored.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use wafi_core::config::{Config, Site, SiteKind, Tls};
use wafi_core::ext::Gateway;
use wafi_http::router::IntoResponse;
use wafi_http_types::{HeaderMap, StatusCode};

use crate::identity_headers::{gateway, h3_client, listen, serve};

/// Answers `body=<what it was sent>`; `/etag` must be revalidated each time
/// and `/bare` says nothing of caching.
async fn upstream() -> SocketAddr {
    let app = |req: wafi_http::router::Request| async move {
        let path = req.uri().path().to_owned();
        let conditional = req.headers().contains_key("if-none-match");
        let accepted = req
            .headers()
            .get("accept-encoding")
            .map_or("", |v| v.to_str().unwrap())
            .to_owned();
        let body = wafi_http::body::to_bytes(req.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = format!("body={}", String::from_utf8_lossy(&body));
        if path.starts_with("/etag") {
            let status = if conditional {
                StatusCode::NOT_MODIFIED
            } else {
                StatusCode::OK
            };
            return (
                status,
                [("cache-control", "max-age=0"), ("etag", "\"v1\"")],
                if conditional { String::new() } else { text },
            )
                .into_response();
        }
        if path.starts_with("/vary") {
            return (
                [
                    ("cache-control", "public, max-age=60"),
                    ("vary", "accept-encoding"),
                ],
                format!("accept-encoding={accepted}"),
            )
                .into_response();
        }
        if path.starts_with("/bare") {
            return (StatusCode::OK, text).into_response();
        }
        ([("cache-control", "public, max-age=60")], text).into_response()
    };
    serve(wafi_http::router::Router::new().fallback(app)).await
}

struct Answer {
    headers: BTreeMap<String, String>,
    body: String,
}

impl Answer {
    fn new(status: u16, headers: &HeaderMap, body: &[u8]) -> Self {
        assert_eq!(status, 200, "{headers:?}");
        Self {
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
                .collect(),
            body: String::from_utf8_lossy(body).into_owned(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn hit(&self) -> bool {
        self.header("cache-status")
            .is_some_and(|v| v.contains("; hit"))
    }
}

type H3 = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// One gateway and a client of each version.
struct Clients {
    addr: SocketAddr,
    h2: h2::client::SendRequest<Bytes>,
    h3: H3,
}

const VERSIONS: [&str; 3] = ["h1", "h2", "h3"];

/// How a request's body is sent.
#[derive(Clone, Copy)]
enum Sent {
    /// No body; the request ends with its headers.
    Nothing,
    /// No body, but the request ends after its headers (HTTP/2, HTTP/3).
    EndsLater,
    /// A body: with `Content-Length` over HTTP/1.1, undeclared otherwise.
    Body(&'static str),
    /// A body in chunks (HTTP/1.1).
    Chunked(&'static str),
}

impl Clients {
    async fn get(
        &mut self,
        version: &str,
        path: &str,
        headers: &[(&str, &str)],
        send: Sent,
    ) -> Answer {
        tokio::time::timeout(
            Duration::from_secs(10),
            self.exchange(version, path, headers, send),
        )
        .await
        .unwrap_or_else(|_| panic!("{version} {path}: no answer"))
    }

    async fn exchange(
        &mut self,
        version: &str,
        path: &str,
        headers: &[(&str, &str)],
        send: Sent,
    ) -> Answer {
        match version {
            "h1" => self.h1(path, headers, send).await,
            "h2" => {
                let mut request = http1::Request::get(format!("http://site.test{path}"));
                for (name, value) in headers {
                    request = request.header(*name, *value);
                }
                let end = matches!(send, Sent::Nothing);
                let mut client = self.h2.clone().ready().await.unwrap();
                let (response, mut stream) =
                    client.send_request(request.body(()).unwrap(), end).unwrap();
                match send {
                    Sent::Nothing => {}
                    Sent::EndsLater => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        stream.send_data(Bytes::new(), true).unwrap();
                    }
                    Sent::Body(body) | Sent::Chunked(body) => {
                        stream
                            .send_data(Bytes::from_static(body.as_bytes()), true)
                            .unwrap();
                    }
                }
                let response = response.await.unwrap();
                let (parts, mut body) = response.into_parts();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                    data.extend_from_slice(&chunk);
                }
                let headers = parts
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        (
                            wafi_http_types::HeaderName::from_bytes(k.as_str().as_bytes()).unwrap(),
                            wafi_http_types::HeaderValue::from_bytes(v.as_bytes()).unwrap(),
                        )
                    })
                    .collect();
                Answer::new(parts.status.as_u16(), &headers, &data)
            }
            _ => {
                let mut request = http1::Request::get(format!("https://site.test{path}"));
                for (name, value) in headers {
                    request = request.header(*name, *value);
                }
                let mut stream = self
                    .h3
                    .send_request(request.body(()).unwrap())
                    .await
                    .unwrap();
                match send {
                    Sent::Nothing => {}
                    Sent::EndsLater => tokio::time::sleep(Duration::from_millis(50)).await,
                    Sent::Body(body) | Sent::Chunked(body) => {
                        stream
                            .send_data(Bytes::from_static(body.as_bytes()))
                            .await
                            .unwrap();
                    }
                }
                stream.finish().await.unwrap();
                let response = stream.recv_response().await.unwrap();
                let mut data = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                }
                let headers = response
                    .headers()
                    .iter()
                    .map(|(k, v)| {
                        (
                            wafi_http_types::HeaderName::from_bytes(k.as_str().as_bytes()).unwrap(),
                            wafi_http_types::HeaderValue::from_bytes(v.as_bytes()).unwrap(),
                        )
                    })
                    .collect();
                Answer::new(response.status().as_u16(), &headers, &data)
            }
        }
    }

    async fn h1(&self, path: &str, headers: &[(&str, &str)], send: Sent) -> Answer {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut request =
            format!("GET {path} HTTP/1.1\r\nhost: site.test\r\nconnection: close\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        match send {
            Sent::Nothing | Sent::EndsLater => request.push_str("\r\n"),
            Sent::Body(body) => {
                request.push_str(&format!("content-length: {}\r\n\r\n{body}", body.len()));
            }
            Sent::Chunked(body) => request.push_str(&format!(
                "transfer-encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            )),
        }
        let mut stream = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let raw = String::from_utf8(raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap()[9..12].parse().unwrap();
        let mut headers = HeaderMap::new();
        let mut chunked = false;
        for line in lines {
            let (name, value) = line.split_once(": ").unwrap();
            let name = name.to_ascii_lowercase();
            chunked |= name == "transfer-encoding";
            headers.append(
                wafi_http_types::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let mut body = body.to_string();
        if chunked {
            let mut rest = body.as_str();
            let mut whole = String::new();
            while let Some((size, after)) = rest.split_once("\r\n") {
                let size = usize::from_str_radix(size, 16).unwrap();
                if size == 0 {
                    break;
                }
                whole.push_str(&after[..size]);
                rest = &after[size + 2..];
            }
            body = whole;
        }
        Answer::new(status, &headers, body.as_bytes())
    }
}

/// A caching site `site.test` with `extra` settings, behind all three
/// versions.
async fn start(extra: impl FnOnce(&mut Site)) -> (Arc<Gateway>, Clients) {
    let up = upstream().await;
    let mut site = Site {
        name: "site".into(),
        hosts: vec!["site.test".into()],
        kind: SiteKind::proxy(),
        upstreams: vec![format!("http://{up}")],
        cache: Some(toml::from_str("").unwrap()),
        ..Default::default()
    };
    extra(&mut site);
    let dir = wafi_common::scratch::Scratch::dir("wafi-response-cache");
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let gw = gateway(Config {
        sites: vec![site],
        tls: Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
            certificates: Vec::new(),
        }),
        http3: true,
        ..Config::default()
    })
    .await;
    let addr = listen(&gw).await;
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (h2, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let tls = wafi_core::edge::tls_config(&gw.app).unwrap().unwrap();
    tokio::spawn(wafi_core::http3::serve(
        gw.app.clone(),
        wafi_core::public_router(gw.clone()),
        socket,
        tls.config,
        stopped,
    ));
    let h3 = h3_client(generated.cert.der().clone(), udp).await;
    (gw, Clients { addr, h2, h3 })
}

#[tokio::test]
async fn a_get_with_a_body_does_not_fill_the_shared_cache() {
    let (_gw, mut clients) = start(|_| {}).await;
    for version in VERSIONS {
        for (kind, send) in [
            ("length", Sent::Body("mine")),
            ("chunked", Sent::Chunked("mine")),
        ] {
            let path = format!("/{version}/{kind}");
            let first = clients.get(version, &path, &[], send).await;
            assert_eq!(first.body, "body=mine", "{path}");
            let next = clients.get(version, &path, &[], Sent::Nothing).await;
            assert_eq!(next.body, "body=", "{path}: the body shaped the entry");
            // Nor is it answered from the cache.
            let again = clients.get(version, &path, &[], send).await;
            assert_eq!(again.body, "body=mine", "{path}");
            assert!(!again.hit(), "{path}");
            assert!(
                clients.get(version, &path, &[], Sent::Nothing).await.hit(),
                "{path}"
            );
        }
        // A request that only ends after its headers has no body.
        let path = format!("/{version}/later");
        clients.get(version, &path, &[], Sent::EndsLater).await;
        let next = clients.get(version, &path, &[], Sent::EndsLater).await;
        assert!(next.hit(), "{path}: {:?}", next.headers);
    }
}

/// Browsers and libraries spell `Accept-Encoding` many ways: one variant for
/// each set of codings the gateway knows, not for each spelling.
#[tokio::test]
async fn spellings_of_accept_encoding_share_a_variant() {
    let (_gw, mut clients) = start(|_| {}).await;
    let mixed = [
        (Some("gzip, deflate, br, zstd"), "zstd, br, gzip"),
        (Some("gzip, deflate, br"), "br, gzip"),
        (Some("zstd, br, gzip"), "zstd, br, gzip"),
        (Some("br;q=1.0, gzip;q=0.8, *;q=0"), "br, gzip"),
        (Some("gzip"), "gzip"),
        (Some("gzip, deflate"), "gzip"),
        (Some("x-own, gzip;q=0.5"), "gzip"),
        (Some("br, gzip, deflate"), "br, gzip"),
        (Some("deflate"), "identity"),
        (None, "identity"),
    ];
    let mut misses = 0;
    for round in 0..3 {
        for version in VERSIONS {
            for (sent, canonical) in mixed {
                let headers: Vec<_> = sent.map(|v| ("accept-encoding", v)).into_iter().collect();
                let answer = clients.get(version, "/vary", &headers, Sent::Nothing).await;
                assert_eq!(
                    answer.body,
                    format!("accept-encoding={canonical}"),
                    "{version} {round} {sent:?}"
                );
                misses += usize::from(!answer.hit());
            }
        }
    }
    assert_eq!(misses, 4);
}

#[tokio::test]
async fn response_rules_are_computed_for_each_request_served() {
    let (_gw, mut clients) = start(|site| {
        site.headers = toml::from_str(
            "[response]\n\
             set = { x-request = \"{request_id}\", x-method = \"{method}\" }\n\
             default = { cache-control = \"max-age=60\" }\n\
             add = { x-added = \"once\" }\n",
        )
        .unwrap();
        site.cors = Some(toml::from_str("allow_origins = [\"*\"]").unwrap());
    })
    .await;
    for version in VERSIONS {
        // Stored, revalidated (`/etag`), and stored because of a rule
        // (`/bare`).
        for path in ["/page", "/etag", "/bare"] {
            let path = format!("{path}/{version}");
            let first = clients.get(version, &path, &[], Sent::Nothing).await;
            let second = clients
                .get(
                    version,
                    &path,
                    &[("origin", "https://a.example")],
                    Sent::Nothing,
                )
                .await;
            let third = clients.get(version, &path, &[], Sent::Nothing).await;
            assert!(second.hit() && third.hit(), "{path}: {:?}", second.headers);
            let ids: Vec<_> = [&first, &second, &third]
                .map(|a| a.header("x-request").unwrap())
                .into();
            assert!(
                ids[0] != ids[1] && ids[1] != ids[2],
                "{path}: another request's id served: {ids:?}"
            );
            assert_eq!(first.header("access-control-allow-origin"), None, "{path}");
            assert_eq!(
                second.header("access-control-allow-origin"),
                Some("*"),
                "{path}: CORS headers of the request that filled the cache"
            );
            assert_eq!(third.header("access-control-allow-origin"), None, "{path}");
            for answer in [&first, &second, &third] {
                assert_eq!(answer.header("x-added"), Some("once"), "{path}");
                assert_eq!(answer.body, "body=", "{path}");
            }
        }
    }
}
