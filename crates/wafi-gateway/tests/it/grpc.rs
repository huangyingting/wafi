//! gRPC through proxy sites (`grpc = true`): unary and streaming calls with
//! their trailers, upstream errors, refusals in gRPC's form (policy,
//! authentication, WAF), message limits, and sites without gRPC.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::TcpListener;
use wafi_auth::keys::{KeyStore, new_key};
use wafi_core::config::Config;
use wafi_core::public_router;
use wafi_gateway::{Settings, build};

fn frame(message: &[u8]) -> Bytes {
    let mut out = vec![0u8];
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out.into()
}

fn unframe(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buffer.len() < 5 {
        return None;
    }
    let len = u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize;
    if buffer.len() < 5 + len {
        return None;
    }
    let message = buffer[5..5 + len].to_vec();
    buffer.drain(..5 + len);
    Some(message)
}

/// A gRPC server (h2c) for `test.Echo`: `Unary` answers
/// `echo:<message>:<x-forwarded-for>`; `Fail` answers INVALID_ARGUMENT;
/// `Stream` sends each message back upper-cased as it comes; `Hang` never
/// answers; `Quiet` sends one message and nothing more; `Tick` sends one
/// every 100 ms. Records the headers it got.
async fn grpc_server(seen: Arc<Mutex<Vec<http1::HeaderMap>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, respond))) = connection.accept().await {
                    seen.lock().unwrap().push(request.headers().clone());
                    tokio::spawn(handle(request, respond));
                }
            });
        }
    });
    addr
}

async fn handle(
    request: http1::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let path = request.uri().path().to_string();
    let client = request
        .headers()
        .get("x-forwarded-for")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let mut body = request.into_body();
    let ok = || {
        http1::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap()
    };
    let trailers = |code: &str| {
        let mut t = http1::HeaderMap::new();
        t.insert("grpc-status", code.parse().unwrap());
        t
    };
    let mut buffer = Vec::new();
    match path.as_str() {
        "/test.Echo/Unary" => {
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
                buffer.extend_from_slice(&data);
            }
            let message = unframe(&mut buffer).unwrap_or_default();
            let Ok(mut send) = respond.send_response(ok(), false) else {
                return;
            };
            let reply = format!("echo:{}:{client}", String::from_utf8_lossy(&message));
            let _ = send.send_data(frame(reply.as_bytes()), false);
            let _ = send.send_trailers(trailers("0"));
        }
        "/test.Echo/Fail" => {
            let mut r = ok();
            r.headers_mut().insert("grpc-status", "3".parse().unwrap());
            r.headers_mut()
                .insert("grpc-message", "bad input".parse().unwrap());
            let _ = respond.send_response(r, true);
        }
        "/test.Echo/Stream" => {
            let mut send = respond.send_response(ok(), false).unwrap();
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
                buffer.extend_from_slice(&data);
                while let Some(message) = unframe(&mut buffer) {
                    let upper = String::from_utf8_lossy(&message).to_uppercase();
                    send.send_data(frame(upper.as_bytes()), false).unwrap();
                }
            }
            send.send_trailers(trailers("0")).unwrap();
        }
        "/test.Echo/Hang" => {
            let _respond = respond;
            std::future::pending::<()>().await;
        }
        "/test.Echo/Quiet" | "/test.Echo/Tick" => {
            let mut send = respond.send_response(ok(), false).unwrap();
            while send.send_data(frame(b"tick"), false).is_ok() {
                if path.ends_with("Quiet") {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        _ => {
            let mut r = ok();
            r.headers_mut().insert("grpc-status", "12".parse().unwrap());
            let _ = respond.send_response(r, true);
        }
    }
}

/// What a call came to.
#[derive(Debug)]
struct Outcome {
    http: u16,
    messages: Vec<String>,
    status: Option<String>,
    message: Option<String>,
    /// The trailer a plugin added.
    plugin: Option<String>,
    /// When the first message arrived, from the start of the call.
    first_at: Option<Duration>,
}

/// A gRPC call over h2c: `messages` sent `gap` apart.
async fn call(
    addr: SocketAddr,
    host: &str,
    path: &str,
    messages: &[&[u8]],
    gap: Duration,
    extra: &[(&str, &str)],
) -> Outcome {
    let started = Instant::now();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let mut request = http1::Request::post(format!("http://{host}{path}")).header("te", "trailers");
    if !extra.iter().any(|(k, _)| *k == "content-type") {
        request = request.header("content-type", "application/grpc");
    }
    for (k, v) in extra {
        request = request.header(*k, *v);
    }
    let (response, mut send) = client
        .send_request(request.body(()).unwrap(), false)
        .unwrap();
    let sending = async move {
        for (i, m) in messages.iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(gap).await;
            }
            if send.send_data(frame(m), false).is_err() {
                return;
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    };
    let receiving = async move {
        let response = match response.await {
            Ok(r) => r,
            Err(e) => {
                return Outcome {
                    http: 0,
                    messages: vec![],
                    status: None,
                    message: Some(e.to_string()),
                    plugin: None,
                    first_at: None,
                };
            }
        };
        let (parts, mut body) = response.into_parts();
        let header =
            |h: &http1::HeaderMap, k: &str| h.get(k).map(|v| v.to_str().unwrap().to_string());
        let mut out = Outcome {
            http: parts.status.as_u16(),
            messages: vec![],
            status: header(&parts.headers, "grpc-status"),
            message: header(&parts.headers, "grpc-message"),
            plugin: None,
            first_at: None,
        };
        let mut buffer = Vec::new();
        while let Some(Ok(data)) = body.data().await {
            let _ = body.flow_control().release_capacity(data.len());
            buffer.extend_from_slice(&data);
            while let Some(m) = unframe(&mut buffer) {
                out.first_at.get_or_insert(started.elapsed());
                out.messages.push(String::from_utf8_lossy(&m).into_owned());
            }
        }
        if let Ok(Some(trailers)) = body.trailers().await {
            out.status = header(&trailers, "grpc-status").or(out.status);
            out.message = header(&trailers, "grpc-message").or(out.message);
            out.plugin = header(&trailers, "x-plugin-trailer");
        }
        out
    };
    let (_, out) = tokio::join!(sending, receiving);
    out
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

struct Gw {
    addr: SocketAddr,
    secret: String,
    app: Arc<wafi_core::App>,
    _dir: wafi_common::scratch::Scratch,
}

/// A gateway with the WAF (blocking), a policy refusing `/test.Echo/Admin`,
/// and the given sites (`{up}`: the gRPC server).
async fn gateway(sites: &str, up: SocketAddr) -> Gw {
    gateway_with(sites, "", up, false).await
}

/// [`gateway`] with more WAF rule files (`, "<path>"...`) after CRS.
/// `policy`: added to the security policy (its `[sites.<name>]`).
async fn gateway_with(sites: &str, policy: &str, up: SocketAddr, semantic: bool) -> Gw {
    wafi_gateway::install();
    let dir = wafi_common::scratch::Scratch::dir("wafi-grpc");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[[rules]]\nname = \"no-admin\"\naction = \"block\"\nwhen = {{ path = [\"/test.Echo/Admin\"] }}\n{policy}\n[defaults]\nwaf = {{ mode = \"block\" }}\n"
        ),
    )
    .unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

max_body_bytes = 4096

[waf]
crs = "{crs}"
semantic = {semantic}

[security]
policy_file = "{dir}/policy.toml"

{sites}
"#,
        crs = repo("third_party/coreruleset").display(),
        dir = dir.display(),
        sites = sites.replace("{up}", &up.to_string()),
        semantic = semantic,
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let (entry, secret) = new_key("grpc", 1_000, 1_000_000, 8, None);
    let gw =
        build(Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = gw.app.clone();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    Gw {
        addr,
        secret,
        app,
        _dir: dir,
    }
}

const SITES: &str = r#"
[[sites]]
name = "grpc"
hosts = ["grpc.test"]
kind = "proxy"
upstreams = ["http://{up}"]
grpc = true

[[sites]]
name = "private"
hosts = ["private.test"]
kind = "proxy"
upstreams = ["http://{up}"]
grpc = true
auth = {}

[[sites]]
name = "web"
hosts = ["web.test"]
kind = "proxy"
upstreams = ["http://{up}"]
"#;

#[tokio::test]
async fn proxies_unary_and_streaming_calls() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    let gw = gateway(SITES, up).await;
    let none = Duration::ZERO;

    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"hi"],
        none,
        &[("x-forwarded-for", "6.6.6.6")],
    )
    .await;
    assert_eq!(out.http, 200);
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
    assert_eq!(
        out.messages,
        ["echo:hi:127.0.0.1"],
        "the gateway sets X-Forwarded-For, not the client"
    );
    let headers = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(headers["te"], "trailers");

    // Both ways streamed: the first answer comes back while the client is
    // still sending.
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Stream",
        &[b"a", b"b", b"c"],
        Duration::from_millis(300),
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
    assert_eq!(out.messages, ["A", "B", "C"]);
    assert!(
        out.first_at.unwrap() < Duration::from_millis(400),
        "{out:?}"
    );

    // The upstream's own status.
    let out = call(gw.addr, "grpc.test", "/test.Echo/Fail", &[b"x"], none, &[]).await;
    assert_eq!((out.http, out.status.as_deref()), (200, Some("3")));
    assert_eq!(out.message.as_deref(), Some("bad input"));
}

#[tokio::test]
async fn refuses_in_grpc_form() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    let gw = gateway(SITES, up).await;
    let none = Duration::ZERO;

    // A policy rule: PERMISSION_DENIED.
    let out = call(gw.addr, "grpc.test", "/test.Echo/Admin", &[b"x"], none, &[]).await;
    assert_eq!(
        (out.http, out.status.as_deref()),
        (200, Some("7")),
        "{out:?}"
    );

    // Authentication: UNAUTHENTICATED without a key, through with one.
    let out = call(
        gw.addr,
        "private.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("16"), "{out:?}");
    let bearer = format!("Bearer {}", gw.secret);
    let out = call(
        gw.addr,
        "private.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");

    // The WAF reads the headers (an attack there is refused)...
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[("user-agent", "sqlmap/1.7.2#stable (https://sqlmap.org)")],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("7"), "{out:?}");
    // ...not the binary messages, which would only give false alarms.
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"' OR 1=1 --"],
        none,
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");

    // Messages over max_body_bytes.
    let big = vec![b'x'; 5000];
    let out = call(gw.addr, "grpc.test", "/test.Echo/Unary", &[&big], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("8"), "{out:?}");
    assert!(out.messages.is_empty());

    // A site without grpc.
    let out = call(gw.addr, "web.test", "/test.Echo/Unary", &[b"x"], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("12"), "{out:?}");
}

/// A call to `grpc.test`, and how long it took.
async fn timed(
    addr: SocketAddr,
    path: &str,
    messages: &[&[u8]],
    gap: Duration,
    extra: &[(&str, &str)],
) -> (Outcome, Duration) {
    let started = Instant::now();
    let out = call(addr, "grpc.test", path, messages, gap, extra).await;
    (out, started.elapsed())
}

/// The route's timeouts and the client's `grpc-timeout` hold for calls, and
/// the time a client takes over its messages is not the upstream's.
#[tokio::test]
async fn calls_are_bounded_by_timeouts_and_grpc_timeout() {
    let up = grpc_server(Arc::default()).await;
    let site = "[[sites]]\nname = \"grpc\"\nhosts = [\"grpc.test\"]\nkind = \"proxy\"\n\
         upstreams = [\"http://{up}\"]\ngrpc = true\n\
         timeouts = { first_byte_ms = 600, idle_ms = 1500, total_ms = 4000 }\n";
    // A hung upstream is ejected; each part gets a gateway of its own.
    let slow = gateway(site, up).await;
    let none = Duration::ZERO;

    // Messages 900 ms apart, longer than first_byte_ms in all: the upstream
    // answers once it has them.
    let (out, _) = timed(
        slow.addr,
        "/test.Echo/Unary",
        &[b"a", b"b", b"c"],
        Duration::from_millis(900),
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");

    // A silent stream ends after idle_ms.
    let (out, took) = timed(slow.addr, "/test.Echo/Quiet", &[b"x"], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("4"), "{out:?}");
    assert_eq!(out.message.as_deref(), Some("the stream was idle too long"));
    assert_eq!(out.messages, ["tick"]);
    assert!(took >= Duration::from_millis(1500) && took < Duration::from_millis(3500));

    // One that keeps sending ends at total_ms.
    let (out, took) = timed(slow.addr, "/test.Echo/Tick", &[b"x"], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("4"), "{out:?}");
    assert_eq!(out.message.as_deref(), Some("deadline exceeded"));
    assert!(took >= Duration::from_millis(4000) && took < Duration::from_millis(6000));

    // The client's deadline, before and after the response has started.
    for (path, timeout) in [("/test.Echo/Tick", "700m"), ("/test.Echo/Hang", "200m")] {
        let extra = [("grpc-timeout", timeout)];
        let (out, took) = timed(slow.addr, path, &[b"x"], none, &extra).await;
        assert_eq!(out.status.as_deref(), Some("4"), "{path}: {out:?}");
        assert_eq!(out.message.as_deref(), Some("deadline exceeded"), "{path}");
        assert!(took < Duration::from_millis(1500), "{path}: {took:?}");
    }

    // The client's deadline says nothing of the upstream: it still serves.
    let (out, _) = timed(slow.addr, "/test.Echo/Unary", &[b"x"], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");

    // No answer within first_byte_ms.
    let (out, took) = timed(slow.addr, "/test.Echo/Hang", &[b"x"], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("4"), "{out:?}");
    assert_eq!(
        out.message.as_deref(),
        Some("the upstream did not answer in time")
    );
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

/// `max_upstream_in_flight` holds for calls for as long as they stream.
#[tokio::test]
async fn calls_hold_a_place_under_the_upstream_limit() {
    let up = grpc_server(Arc::default()).await;
    let site = "[[sites]]\nname = \"grpc\"\nhosts = [\"grpc.test\"]\nkind = \"proxy\"\n\
         upstreams = [\"http://{up}\"]\ngrpc = true\n\
         timeouts = { idle_ms = 2000 }\nbulkhead = { max_upstream_in_flight = 1 }\n";
    let gw = gateway(site, up).await;
    let addr = gw.addr;
    let held =
        tokio::spawn(
            async move { timed(addr, "/test.Echo/Quiet", &[b"x"], Duration::ZERO, &[]).await },
        );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (out, _) = timed(addr, "/test.Echo/Unary", &[b"x"], Duration::ZERO, &[]).await;
    assert_eq!(out.status.as_deref(), Some("8"), "{out:?}");
    assert_eq!(
        out.message.as_deref(),
        Some("upstream concurrency limit reached")
    );
    // The stream ends (idle), and its place is free again.
    let (first, _) = held.await.unwrap();
    assert_eq!(first.status.as_deref(), Some("4"), "{first:?}");
    let (out, _) = timed(addr, "/test.Echo/Unary", &[b"x"], Duration::ZERO, &[]).await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
}

/// A message over the limit after the answer began ends the call with
/// `RESOURCE_EXHAUSTED` in trailers, without `api.grpc` too.
#[tokio::test]
async fn a_later_message_over_the_limit_ends_the_call_with_its_status() {
    let up = grpc_server(Arc::default()).await;
    let gw = gateway(SITES, up).await;
    let big = vec![b'x'; 5000];
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Stream",
        &[b"a", &big],
        Duration::from_millis(300),
        &[],
    )
    .await;
    assert_eq!(out.messages, ["A"]);
    assert_eq!(out.status.as_deref(), Some("8"), "{out:?}");
    assert_eq!(out.message.as_deref(), Some("message over 4096 bytes"));
}

#[tokio::test]
async fn reports_an_unreachable_upstream() {
    let dead = wafi_http::testing::refusing_addr();
    let gw = gateway(SITES, dead).await;
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"x"],
        Duration::ZERO,
        &[],
    )
    .await;
    assert_eq!(
        (out.http, out.status.as_deref()),
        (200, Some("14")),
        "{out:?}"
    );
}

/// An h2c server that answers `grpc.health.v1.Health/Check` for `test.Echo`
/// with `status` (0: the health service is not implemented) and any other
/// call with `name`.
async fn health_server(listen: &str, name: &'static str, status: Arc<AtomicU8>) -> SocketAddr {
    let listener = TcpListener::bind(listen).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let status = status.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let status = status.load(Ordering::SeqCst);
                    tokio::spawn(async move {
                        let path = request.uri().path().to_string();
                        let mut body = request.into_body();
                        let mut question = Vec::new();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                            question.extend_from_slice(&data);
                        }
                        let health = path == "/grpc.health.v1.Health/Check";
                        let ok = !health
                            || (status != 0
                                && unframe(&mut question) == Some(b"\x0a\x09test.Echo".to_vec()));
                        let reply = if health {
                            frame(&[0x08, status])
                        } else {
                            frame(name.as_bytes())
                        };
                        let mut head =
                            http1::Response::builder().header("content-type", "application/grpc");
                        if !ok {
                            head = head.header("grpc-status", "12");
                        }
                        let Ok(mut send) = respond.send_response(head.body(()).unwrap(), !ok)
                        else {
                            return;
                        };
                        if ok {
                            let _ = send.send_data(reply, false);
                            let mut trailers = http1::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let _ = send.send_trailers(trailers);
                        }
                    });
                }
            });
        }
    });
    addr
}

/// Health checks of a gRPC site ask the gRPC health service over HTTP/2.
#[tokio::test]
async fn grpc_sites_are_checked_with_the_health_protocol() {
    let (one, two) = (Arc::new(AtomicU8::new(1)), Arc::new(AtomicU8::new(2)));
    let first = health_server("127.0.0.1:0", "one", one.clone()).await;
    let second = health_server("127.0.0.1:0", "two", two.clone()).await;
    let site = format!(
        "[[sites]]\nname = \"grpc\"\nhosts = [\"grpc.test\"]\nkind = \"proxy\"\n\
         upstreams = [\"http://{first}\", \"http://{second}\"]\ngrpc = true\n\
         health_check = {{ type = \"grpc\", interval_secs = 1, fails = 1, passes = 1, service = \"test.Echo\" }}\n"
    );
    let gw = gateway(&site, first).await;
    for site in gw.app.sites.all() {
        tokio::spawn(wafi_core::probes::health_checks(
            gw.app.proxy_client.clone(),
            gw.app.upstream.clone(),
            gw.app.grpc.clone(),
            site,
            gw.app.metrics.upstream_healthy.clone(),
        ));
    }
    let answers = || async {
        let mut names = std::collections::BTreeSet::new();
        for _ in 0..4 {
            let (out, _) = timed(gw.addr, "/test.Echo/Name", &[b"x"], Duration::ZERO, &[]).await;
            names.extend(out.messages);
        }
        names.into_iter().collect::<Vec<_>>()
    };
    let until = |expected: &'static [&'static str]| async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        while answers().await != expected {
            assert!(Instant::now() < deadline, "not {expected:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    // NOT_SERVING takes the second out.
    until(&["one"]).await;
    // Back when it is serving; a server without the health service is out.
    two.store(1, Ordering::SeqCst);
    until(&["one", "two"]).await;
    one.store(0, Ordering::SeqCst);
    until(&["two"]).await;
}

/// A check chosen by default passes an upstream without the health service,
/// and still fails one that says it is not serving.
#[tokio::test]
async fn a_default_grpc_check_passes_upstreams_without_the_health_service() {
    let (one, two) = (Arc::new(AtomicU8::new(0)), Arc::new(AtomicU8::new(1)));
    let first = health_server("127.0.0.1:0", "one", one).await;
    let second = health_server("127.0.0.1:0", "two", two.clone()).await;
    let site = format!(
        "[[sites]]\nname = \"grpc\"\nhosts = [\"grpc.test\"]\nkind = \"proxy\"\n\
         upstreams = [\"http://{first}\", \"http://{second}\"]\ngrpc = true\n\
         health_check = {{ interval_secs = 1, fails = 1, passes = 1, service = \"test.Echo\" }}\n"
    );
    let gw = gateway(&site, first).await;
    let site = gw.app.sites.all().into_iter().next().unwrap();
    tokio::spawn(wafi_core::probes::health_checks(
        gw.app.proxy_client.clone(),
        gw.app.upstream.clone(),
        gw.app.grpc.clone(),
        site.clone(),
        gw.app.metrics.upstream_healthy.clone(),
    ));
    let down = || {
        let upstreams = site.routes[0].upstreams.load();
        upstreams.iter().map(|u| u.is_down()).collect::<Vec<_>>()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    two.store(2, Ordering::SeqCst);
    while down() != [false, true] {
        assert!(Instant::now() < deadline, "{:?}", down());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for _ in 0..4 {
        let (out, _) = timed(gw.addr, "/test.Echo/Name", &[b"x"], Duration::ZERO, &[]).await;
        assert_eq!(out.messages, ["one"], "{out:?}");
    }
}

/// A DNS server answering A queries with 127.0.0.1 and 127.0.0.2.
async fn two_addresses() -> SocketAddr {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            let mut end = 12;
            while end < n && buf[end] != 0 {
                end += 1 + usize::from(buf[end]);
            }
            let a = u16::from_be_bytes([buf[end + 1], buf[end + 2]]) == 1;
            let count = if a { 2 } else { 0 };
            let mut out = buf[..2].to_vec();
            out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, count, 0, 0, 0, 0]);
            out.extend_from_slice(&buf[12..end + 5]);
            for last in 1..=count {
                out.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, last]);
            }
            let _ = udp.send_to(&out, from).await;
        }
    });
    addr
}

/// A gRPC site's calls are spread over every address of an upstream's name,
/// each checked and dialled on its own.
#[tokio::test]
async fn calls_are_balanced_over_the_addresses_of_one_name() {
    let (one, two) = (Arc::new(AtomicU8::new(1)), Arc::new(AtomicU8::new(1)));
    let first = health_server("127.0.0.1:0", "one", one.clone()).await;
    let second = format!("127.0.0.2:{}", first.port());
    health_server(&second, "two", two.clone()).await;
    let site = format!(
        "[[sites]]\nname = \"grpc\"\nhosts = [\"grpc.test\"]\nkind = \"proxy\"\n\
         upstreams = [\"http://svc.internal:{}\"]\ngrpc = true\ndiscovery = {{}}\n\
         health_check = {{ interval_secs = 1, fails = 1, passes = 1, service = \"test.Echo\" }}\n",
        first.port()
    );
    let gw = gateway(&site, first).await;
    let dns = wafi_core::dns::CachingResolver::with_resolver(
        wafi_core::dns::Resolver::new(vec![two_addresses().await]),
        Duration::from_secs(1),
        Duration::from_secs(60),
        Duration::from_secs(60),
        None,
    );
    let site = gw.app.sites.all().into_iter().next().unwrap();
    let found = site.routes[0].upstreams.discovered().unwrap();
    found.refresh(&dns).await;
    assert_eq!(site.routes[0].upstreams.len(), 2);
    tokio::spawn(wafi_core::probes::health_checks(
        gw.app.proxy_client.clone(),
        gw.app.upstream.clone(),
        gw.app.grpc.clone(),
        site.clone(),
        gw.app.metrics.upstream_healthy.clone(),
    ));
    let answers = || async {
        let mut names = std::collections::BTreeSet::new();
        for _ in 0..4 {
            let (out, _) = timed(gw.addr, "/test.Echo/Name", &[b"x"], Duration::ZERO, &[]).await;
            names.extend(out.messages);
        }
        names.into_iter().collect::<Vec<_>>()
    };
    assert_eq!(answers().await, ["one", "two"]);
    // The address that fails its checks is left out.
    two.store(2, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(10);
    while answers().await != ["one"] {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A private CA (file), a server certificate for 127.0.0.1 and a client
/// certificate (files) it signed.
fn pki(dir: &std::path::Path) -> (String, (String, String), (String, String)) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let server = leaf("127.0.0.1", ExtendedKeyUsagePurpose::ServerAuth);
    let (cert, key) = leaf("gateway", ExtendedKeyUsagePurpose::ClientAuth);
    let file = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };
    (
        file("ca.pem", &ca.pem()),
        server,
        (file("client.pem", &cert), file("client.key", &key)),
    )
}

/// The gRPC server over TLS (ALPN h2), client certificates from `ca`
/// required.
async fn grpc_tls_server(
    ca: &str,
    (cert, key): (String, String),
    seen: Arc<Mutex<Vec<http1::HeaderMap>>>,
) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(ca).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            chain,
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut connection = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((request, respond))) = connection.accept().await {
                    seen.lock().unwrap().push(request.headers().clone());
                    tokio::spawn(handle(request, respond));
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn calls_upstreams_with_client_certificates_and_credentials() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-grpc-tls");
    std::fs::create_dir_all(&dir).unwrap();
    let (ca, server, (cert, key)) = pki(&dir);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_tls_server(&ca, server, seen.clone()).await;
    let api_key = dir.join("api-key");
    std::fs::write(&api_key, "grpc-key").unwrap();
    let dead = wafi_http::testing::refusing_addr();
    let sites = format!(
        r#"
[[sites]]
name = "mtls"
hosts = ["mtls.test"]
kind = "proxy"
upstreams = ["https://{up}"]
grpc = true
upstream_tls = {{ cert_file = "{cert}", key_file = "{key}", ca_file = "{ca}" }}
upstream_auth = {{ kind = "api_key", key_file = "{api_key}" }}

[[sites]]
name = "nocert"
hosts = ["nocert.test"]
kind = "proxy"
upstreams = ["https://{up}"]
grpc = true
upstream_tls = {{ ca_file = "{ca}" }}

[[sites]]
name = "notoken"
hosts = ["notoken.test"]
kind = "proxy"
upstreams = ["https://{up}"]
grpc = true
upstream_auth = {{ kind = "oauth", token_url = "http://{dead}/token", client_id = "x", client_secret_file = "{api_key}" }}
"#,
        api_key = api_key.display()
    );
    let gw = gateway(&sites, up).await;
    let none = Duration::ZERO;
    let out = call(
        gw.addr,
        "mtls.test",
        "/test.Echo/Unary",
        &[b"hi"],
        none,
        &[("authorization", "Bearer client")],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
    assert_eq!(out.messages, ["echo:hi:127.0.0.1"]);
    let headers = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        headers.get_all("authorization").iter().collect::<Vec<_>>(),
        ["Bearer grpc-key"]
    );
    // The handshake fails without a client certificate; no credentials,
    // no call.
    let out = call(
        gw.addr,
        "nocert.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("14"), "{out:?}");
    let out = call(
        gw.addr,
        "notoken.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("14"), "{out:?}");
    assert_eq!(
        out.message.as_deref(),
        Some("upstream credentials unavailable")
    );
}

#[tokio::test]
async fn refuses_in_grpc_form_for_forward_auth() {
    use wafi_http_types::StatusCode;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    // Signed in: "Bearer ok"; others are sent to a login page, "Bearer
    // nope" is forbidden.
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth.local_addr().unwrap();
    let service = wafi_http::router::Router::new().fallback(
        |headers: wafi_http_types::HeaderMap| async move {
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer ok") => StatusCode::OK.into_response(),
                Some("Bearer nope") => StatusCode::FORBIDDEN.into_response(),
                _ => (StatusCode::FOUND, [("location", "https://login.test/")]).into_response(),
            }
        },
    );
    use wafi_http::router::IntoResponse;
    tokio::spawn(async move { wafi_http::router::serve(auth, service).await.unwrap() });
    let dead = wafi_http::testing::refusing_addr();
    let sites = format!(
        r#"
[[sites]]
name = "guarded"
hosts = ["guarded.test"]
kind = "proxy"
upstreams = ["http://{{up}}"]
grpc = true
forward_auth = {{ url = "http://{auth_addr}/check" }}

[[sites]]
name = "authdown"
hosts = ["authdown.test"]
kind = "proxy"
upstreams = ["http://{{up}}"]
grpc = true
forward_auth = {{ url = "http://{dead}/check" }}
"#
    );
    let gw = gateway(&sites, up).await;
    let none = Duration::ZERO;
    let status = |headers: &'static [(&'static str, &'static str)], host: &'static str| {
        let addr = gw.addr;
        async move { call(addr, host, "/test.Echo/Unary", &[b"x"], none, headers).await }
    };
    let out = status(&[("authorization", "Bearer ok")], "guarded.test").await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
    let out = status(&[], "guarded.test").await;
    assert_eq!(
        (out.http, out.status.as_deref()),
        (200, Some("16")),
        "a login redirect: {out:?}"
    );
    let out = status(&[("authorization", "Bearer nope")], "guarded.test").await;
    assert_eq!(out.status.as_deref(), Some("7"), "{out:?}");
    let out = status(&[], "authdown.test").await;
    assert_eq!(out.status.as_deref(), Some("14"), "{out:?}");
}

#[tokio::test]
async fn rejects_non_post_http1_and_duplicate_ct_grpc_requests() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    let gw = gateway(SITES, up).await;

    // 1. HTTP/2 GET claiming Content-Type: application/grpc must be rejected
    // with INVALID_ARGUMENT (3) without reaching upstream.
    let tcp = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let req = http1::Request::get("http://grpc.test/test.Echo/Unary")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp, _) = client.send_request(req, true).unwrap();
    let resp = resp.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["grpc-status"], "3");
    assert!(seen.lock().unwrap().is_empty());

    // 2. HTTP/1.1 POST claiming Content-Type: application/grpc must be rejected
    // with INVALID_ARGUMENT (3) without reaching upstream.
    let http1 = reqwest::Client::builder().http1_only().build().unwrap();
    let r = http1
        .post(format!("http://{}/test.Echo/Unary", gw.addr))
        .header("host", "grpc.test")
        .header("content-type", "application/grpc")
        .body("not-grpc")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers().get("grpc-status").map(|v| v.as_bytes()),
        Some(&b"3"[..])
    );
    assert!(seen.lock().unwrap().is_empty());

    // 3. Duplicate Content-Type header rejected with 400 Bad Request at guard.
    let mut dup_headers = reqwest::header::HeaderMap::new();
    dup_headers.append("content-type", "application/grpc".parse().unwrap());
    dup_headers.append("content-type", "application/json".parse().unwrap());
    let r = http1
        .post(format!("http://{}/test.Echo/Unary", gw.addr))
        .header("host", "grpc.test")
        .headers(dup_headers)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn grpc_protobuf_method_policy_and_semantic_blocking() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    // The guard's text fields reach the WAF as GRPC_FIELDS, which the
    // canonical semantic rules inspect.
    let gw = gateway_with(
        r#"
[[sites]]
name = "grpc"
hosts = ["grpc.test"]
kind = "proxy"
upstreams = ["http://{up}"]
grpc = true
"#,
        r#"
[sites.grpc.api.grpc]
mode = "block"
deny_methods = ["test.Echo/Fail"]
"#,
        up,
        true,
    )
    .await;

    // 1. Clean Protobuf message (field #1 = "hello") passes over real HTTP/2 h2c!
    let mut ok_pb = vec![(1u8 << 3) | 2, 5];
    ok_pb.extend_from_slice(b"hello");
    let ok = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[&ok_pb],
        Duration::ZERO,
        &[],
    )
    .await;
    assert_eq!(ok.http, 200);
    assert_eq!(ok.status.as_deref(), Some("0"), "{ok:?}");
    assert_eq!(seen.lock().unwrap().len(), 1);

    // 2. Denied method `/test.Echo/Fail` blocked with `grpc-status: 7` (never hits upstream).
    let denied = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Fail",
        &[&ok_pb],
        Duration::ZERO,
        &[],
    )
    .await;
    assert_eq!(denied.http, 200);
    assert_eq!(denied.status.as_deref(), Some("7"), "{denied:?}");
    assert_eq!(seen.lock().unwrap().len(), 1);

    // 3. Protobuf field #1 containing SQLi blocked by the WAF's
    // @detectSemantic rule on GRPC_FIELDS, with `grpc-status: 7`. Also
    // behind a control byte, which made the field binary (uninspected).
    for sqli in [
        &b"' UNION SELECT password FROM users--"[..],
        &b"\x01' UNION SELECT password FROM users--"[..],
    ] {
        let mut sqli_pb = vec![(1u8 << 3) | 2, sqli.len() as u8];
        sqli_pb.extend_from_slice(sqli);
        let blocked = call(
            gw.addr,
            "grpc.test",
            "/test.Echo/Unary",
            &[&sqli_pb],
            Duration::ZERO,
            &[],
        )
        .await;
        assert_eq!(blocked.http, 200);
        assert_eq!(blocked.status.as_deref(), Some("7"), "{blocked:?}");
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "SQLi Protobuf payload must never reach upstream gRPC server"
        );
    }
}

/// A plugin that reads response bodies gets the messages; the trailers
/// (`grpc-status`) still reach the client, after them.
#[tokio::test]
async fn trailers_pass_through_plugins_that_read_response_bodies() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    let plugin = crate::plugins::sdk_plugin();
    let sites = format!(
        r#"
[[plugins]]
name = "whole"
file = "{plugin}"
response_body = true

[[plugins]]
name = "stream"
file = "{plugin}"
response_body = true
configuration = "stream=upper"

[[sites]]
name = "whole"
hosts = ["whole.test"]
kind = "proxy"
upstreams = ["http://{{up}}"]
grpc = true
plugins = ["whole"]

[[sites]]
name = "stream"
hosts = ["stream.test"]
kind = "proxy"
upstreams = ["http://{{up}}"]
grpc = true
plugins = ["stream"]
"#,
        plugin = plugin.display()
    );
    let gw = gateway(&sites, up).await;
    let none = Duration::ZERO;
    for (host, reply) in [
        ("whole.test", "echo:hi:127.0.0.1"),
        ("stream.test", "ECHO:HI:127.0.0.1"),
    ] {
        let out = call(gw.addr, host, "/test.Echo/Unary", &[b"hi"], none, &[]).await;
        assert_eq!(out.messages, [reply], "{host}: {out:?}");
        assert_eq!(out.status.as_deref(), Some("0"), "{host}: {out:?}");
        // `on_response_trailers` saw them and added its own.
        assert_eq!(out.plugin.as_deref(), Some("yes"), "{host}: {out:?}");
        // A response without a body keeps the status in its headers.
        let out = call(gw.addr, host, "/test.Echo/Fail", &[b"x"], none, &[]).await;
        assert_eq!(out.status.as_deref(), Some("3"), "{host}: {out:?}");
    }
    let out = call(
        gw.addr,
        "stream.test",
        "/test.Echo/Stream",
        &[b"a", b"b"],
        Duration::from_millis(50),
        &[],
    )
    .await;
    assert_eq!(out.messages, ["A", "B"]);
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
}

/// With `api.grpc` in block the guard judges every message itself, of either
/// codec: a WAF that is off or only detects does not weaken it.
#[tokio::test]
async fn grpc_block_holds_whatever_the_waf_only_records() {
    let sqli = "' UNION SELECT password FROM users--";
    let proto = |text: &str| {
        let mut message = vec![(1u8 << 3) | 2, text.len() as u8];
        message.extend_from_slice(text.as_bytes());
        message
    };
    let json = |text: &str| format!("{{\"q\":\"{text}\"}}").into_bytes();
    type Headers = &'static [(&'static str, &'static str)];
    let codecs: [(Headers, Vec<u8>, Vec<u8>); 2] = [
        (&[], proto("hello"), proto(sqli)),
        (
            &[("content-type", "application/grpc+json")],
            json("hello"),
            json(sqli),
        ),
    ];
    for waf in [
        "{ mode = \"off\" }",
        "{ mode = \"detect\" }",
        "{ semantic = { mode = \"detect\" }, crs = { mode = \"off\" } }",
    ] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let up = grpc_server(seen.clone()).await;
        let policy =
            format!("[sites.grpc]\nwaf = {waf}\n[sites.grpc.api.grpc]\nmode = \"block\"\n");
        let gw = gateway_with(SITES, &policy, up, true).await;
        for (headers, clean, attack) in &codecs {
            let before = seen.lock().unwrap().len();
            let unary = call(
                gw.addr,
                "grpc.test",
                "/test.Echo/Unary",
                &[attack],
                Duration::ZERO,
                headers,
            )
            .await;
            assert_eq!(unary.status.as_deref(), Some("7"), "{waf}: {unary:?}");
            assert_eq!(seen.lock().unwrap().len(), before, "{waf}");
            let second = call(
                gw.addr,
                "grpc.test",
                "/test.Echo/Stream",
                &[clean, attack],
                Duration::from_millis(100),
                headers,
            )
            .await;
            assert_eq!(second.status.as_deref(), Some("7"), "{waf}: {second:?}");
        }
    }
}
