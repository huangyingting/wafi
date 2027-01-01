//! End-to-end tests: real gateway and mock backends on loopback sockets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use wafi_auth::config::{AuthConfig, AuthLockout};
use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::config::{Circuit, Config, Edge, Timeouts};
use wafi_core::{admin_router, public_router};
use wafi_gateway::{Settings, build_parts};
use wafi_llm::config::{LlmConfig, RequestLimits};
use wafi_llm::node_table::{GatewayNode, NodeTable, RouteState};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

const BACKEND_KEY: &str = "backend-secret";
const ADMIN_TOKEN: &str = "admin-secret";

async fn spawn_mock(
    node_id: &str,
    model: &str,
    tokens_per_second: u64,
) -> (SocketAddr, Arc<MockState>) {
    let args = MockArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        model: model.into(),
        api_key_file: None,
        ttft_ms: 20,
        tokens_per_second,
        default_max_tokens: 4,
        max_running: 64,
        node_id: node_id.into(),
    };
    let state = MockState::new(args, Some(BACKEND_KEY.into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = wafi_mock_llm::router(state.clone());
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    (addr, state)
}

struct Gateway {
    url: String,
    admin_url: String,
    secret: String,
    llm: Arc<wafi_llm::Llm>,
    settings: Settings,
    http: reqwest::Client,
}

async fn spawn_gateway(lockout_failures: u32) -> Gateway {
    spawn_gateway_coalescing(lockout_failures, 0).await
}

/// A gateway whose streamed completions coalesce writes over `coalesce_ms`.
async fn spawn_gateway_coalescing(lockout_failures: u32, coalesce_ms: u64) -> Gateway {
    spawn_gateway_with(lockout_failures, |llm| llm.stream_coalesce_ms = coalesce_ms).await
}

/// A gateway with `tweak` applied to the LLM API's settings, its background
/// tasks (the node metrics poller) running.
async fn spawn_gateway_with(lockout_failures: u32, tweak: impl FnOnce(&mut LlmConfig)) -> Gateway {
    let (entry, secret) = new_key("test", 10_000, 10_000_000, 64, None);
    let keys = KeyStore::from_entries(vec![entry]);
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        admin_token_file: "unused".into(),
        request_log: None,
        trust_loopback_forwarded_for: true,
        max_body_bytes: 64 * 1024,
        timeouts: Timeouts {
            connect_ms: 500,
            first_byte_ms: 2_000,
            idle_ms: 2_000,
            total_ms: 20_000,
            ..Timeouts::default()
        },
        circuit: Circuit {
            open_ms: 5_000,
            ..Circuit::default()
        },
        tls: None,
        edge: Edge::default(),
        waf: None,
        ..Config::default()
    };
    let settings = Settings {
        auth: AuthConfig {
            auth_lockout: AuthLockout {
                max_failures: lockout_failures,
                window_secs: 60,
                block_secs: 60,
            },
            ..Default::default()
        },
        llm: LlmConfig {
            max_concurrent_requests: 128,
            max_attempts: 2,
            stream_coalesce_ms: 0,
            request_limits: RequestLimits::default(),
            ..Default::default()
        },
        backend_key: Some(BACKEND_KEY.into()),
        admin_token: ADMIN_TOKEN.into(),
        ..Settings::new(config, keys)
    };
    let mut settings = settings;
    tweak(&mut settings.llm);
    let running = build_parts(settings.clone()).unwrap();
    wafi_core::ext::Extension::spawn_tasks(&*running.llm);
    let app = running.gateway;
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", public.local_addr().unwrap());
    let admin_url = format!("http://{}", admin.local_addr().unwrap());
    let public_app = public_router(app.clone());
    tokio::spawn(async move { wafi_http::router::serve(public, public_app).await.unwrap() });
    let admin_app = admin_router(app.clone());
    tokio::spawn(async move { wafi_http::router::serve(admin, admin_app).await.unwrap() });
    Gateway {
        url,
        admin_url,
        secret,
        llm: running.llm,
        settings,
        http: reqwest::Client::new(),
    }
}

fn node(id: &str, addr: SocketAddr, model: &str, state: RouteState) -> GatewayNode {
    GatewayNode {
        id: id.into(),
        region: "test".into(),
        model: model.into(),
        base_url: format!("http://{addr}"),
        state,
    }
}

impl Gateway {
    async fn put_nodes(&self, version: u64, nodes: Vec<GatewayNode>) -> reqwest::StatusCode {
        self.http
            .put(format!("{}/admin/v1/nodes", self.admin_url))
            .bearer_auth(ADMIN_TOKEN)
            .json(&NodeTable { version, nodes })
            .send()
            .await
            .unwrap()
            .status()
    }

    fn chat(&self, body: Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(&self.secret)
            .json(&body)
    }

    async fn metrics(&self) -> String {
        self.http
            .get(format!("{}/metrics", self.admin_url))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn non_streaming_request_is_proxied_with_usage() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    assert_eq!(
        gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
            .await,
        200
    );
    let resp = gw.chat(json!({"model": "m", "messages": [{"role": "user", "content": "a b c"}], "max_tokens": 3})).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("x-request-id"));
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["usage"]["prompt_tokens"], 3);
    assert_eq!(body["usage"]["completion_tokens"], 3);
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(r#"wafi_gateway_tokens_total{kind="completion",model="m"} 3"#),
        "{metrics}"
    );
}

async fn collect_stream(resp: reqwest::Response) -> String {
    let mut out = String::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        out.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
    }
    out
}

#[tokio::test]
async fn streaming_hides_injected_usage_but_counts_tokens() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 5}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let text = collect_stream(resp).await;
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert!(!text.contains("\"usage\":{"), "usage chunk leaked: {text}");
    assert_eq!(text.matches("n1-t").count(), 5);
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(r#"wafi_gateway_tokens_total{kind="completion",model="m"} 5"#),
        "{metrics}"
    );
}

#[tokio::test]
async fn streaming_forwards_usage_when_requested() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 2, "stream_options": {"include_usage": true}}))
        .send()
        .await
        .unwrap();
    let text = collect_stream(resp).await;
    assert!(text.contains("\"completion_tokens\":2"), "{text}");
}

#[tokio::test]
async fn rejects_bad_keys_and_locks_out_ip() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(3).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let bad = || {
        gw.http
            .post(format!("{}/v1/chat/completions", gw.url))
            .bearer_auth("sk-wafi-nope")
            .json(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
    };
    for _ in 0..3 {
        assert_eq!(bad().send().await.unwrap().status(), 401);
    }
    // Blocked now, even with a valid key from the same IP.
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn unknown_model_and_bad_body() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    assert_eq!(
        gw.chat(json!({"model": "other", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let resp = gw
        .http
        .post(format!("{}/v1/chat/completions", gw.url))
        .bearer_auth(&gw.secret)
        .header("content-type", "application/json")
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let huge = "x".repeat(100 * 1024);
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": huge}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
}

#[tokio::test]
async fn retries_dead_backend_before_first_byte() {
    let (live, _) = spawn_mock("live", "m", 1000).await;
    let dead = wafi_http::testing::refusing_addr();
    let gw = spawn_gateway(20).await;
    gw.put_nodes(
        1,
        vec![
            node("dead", dead, "m", RouteState::Ready),
            node("live", live, "m", RouteState::Ready),
        ],
    )
    .await;
    // Each request picks one of two idle nodes at random: enough of them that
    // the dead one is tried.
    for _ in 0..40 {
        let resp = gw
            .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(collect_stream(resp).await.contains("live-t0"));
    }
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(
            r#"wafi_gateway_upstream_attempts_total{node="dead",outcome="connect_error"}"#
        ),
        "{metrics}"
    );
}

#[tokio::test]
async fn draining_nodes_get_no_new_requests() {
    let (a, _) = spawn_mock("a", "m", 1000).await;
    let (b, _) = spawn_mock("b", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(
        1,
        vec![
            node("a", a, "m", RouteState::Draining),
            node("b", b, "m", RouteState::Ready),
        ],
    )
    .await;
    for _ in 0..10 {
        let body: Value = gw
            .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            body["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .starts_with("b-t0")
        );
    }
}

#[tokio::test]
async fn in_flight_stream_survives_drain() {
    let (a, _) = spawn_mock("a", "m", 20).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("a", a, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 10}))
        .send()
        .await
        .unwrap();
    // Drain while the stream is running; it must still complete.
    assert_eq!(
        gw.put_nodes(2, vec![node("a", a, "m", RouteState::Draining)])
            .await,
        200
    );
    let text = collect_stream(resp).await;
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert_eq!(
        gw.chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
}

#[tokio::test]
async fn client_disconnect_aborts_backend_generation() {
    let (a, mock) = spawn_mock("a", "m", 10).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("a", a, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 500}))
        .send()
        .await
        .unwrap();
    let mut stream = resp.bytes_stream();
    stream.next().await.unwrap().unwrap();
    drop(stream);
    for _ in 0..50 {
        if mock.aborted() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        mock.aborted(),
        1,
        "backend kept generating after the client left"
    );
    assert_eq!(gw.llm.nodes.nodes()[0].inflight(), 0);
}

#[tokio::test]
async fn restarted_gateway_restores_the_last_node_table() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let file = wafi_common::scratch::Scratch::file("wafi-table", "json");
    let _ = std::fs::remove_file(&file);
    let settings = Settings {
        llm: LlmConfig {
            node_table_file: Some(file.to_path_buf()),
            ..Default::default()
        },
        admin_token: ADMIN_TOKEN.into(),
        ..Settings::new(Config::default(), KeyStore::from_entries(vec![]))
    };
    let first = build_parts(settings.clone()).unwrap().gateway;
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_url = format!("http://{}", admin.local_addr().unwrap());
    let router = admin_router(first);
    tokio::spawn(async move { wafi_http::router::serve(admin, router).await.unwrap() });
    let status = reqwest::Client::new()
        .put(format!("{admin_url}/admin/v1/nodes"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&NodeTable {
            version: 7,
            nodes: vec![node("n1", addr, "m", RouteState::Ready)],
        })
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 200);
    for _ in 0..50 {
        if file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A new process with the same config routes immediately.
    let second = build_parts(settings).unwrap().llm;
    assert_eq!(second.nodes.version(), 7);
    assert_eq!(second.nodes.select("m", &[]).unwrap().id, "n1");
    std::fs::remove_file(file).unwrap();
}

#[tokio::test]
async fn admin_api_requires_token_and_rejects_stale_tables() {
    let gw = spawn_gateway(20).await;
    let unauth = gw
        .http
        .get(format!("{}/admin/v1/nodes", gw.admin_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(gw.put_nodes(10, vec![]).await, 200);
    assert_eq!(gw.put_nodes(9, vec![]).await, 409);
}

#[tokio::test]
async fn backend_auth_failure_is_not_reported_as_client_401() {
    let (a, _) = spawn_mock("a", "m", 1000).await;
    let (entry, secret) = new_key("test", 1000, 1_000_000, 8, None);
    let gw = spawn_gateway(20).await;
    // Same gateway, but a separate App whose backend key is wrong.
    let running = build_parts(Settings {
        keys: KeyStore::from_entries(vec![entry]),
        backend_key: Some("wrong".into()),
        ..gw.settings.clone()
    })
    .unwrap();
    let app = running.gateway;
    running
        .llm
        .nodes
        .update(NodeTable {
            version: 1,
            nodes: vec![node("a", a, "m", RouteState::Ready)],
        })
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = public_router(app);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    let resp = gw
        .http
        .post(format!("{url}/v1/chat/completions"))
        .bearer_auth(secret)
        .json(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

#[tokio::test]
async fn models_endpoint_lists_routable_models() {
    let (a, _) = spawn_mock("a", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("a", a, "m", RouteState::Ready)])
        .await;
    let body: Value = gw
        .http
        .get(format!("{}/v1/models", gw.url))
        .bearer_auth(&gw.secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["data"][0]["id"], "m");
}

/// A backend that answers a streamed completion with one event, then either
/// goes silent (`stall`) or breaks its chunked framing.
async fn spawn_faulty_stream(stall: bool) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let _ = socket.read(&mut buf).await;
                let event =
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
                    event.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                if stall {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else {
                    let _ = socket.write_all(b"zz\r\nnot a chunk\r\n").await;
                }
            });
        }
    });
    addr
}

/// A stream the backend stops feeding (silent past the idle timeout) or
/// breaks ends with an error event naming why, and frees the node's slot;
/// with writes coalesced too.
#[tokio::test]
async fn a_stream_the_backend_stops_feeding_ends_with_an_error_event() {
    for (stall, code, coalesce_ms) in [
        (true, "timeout", 0),
        (false, "upstream_error", 0),
        (true, "timeout", 100),
        (false, "upstream_error", 100),
    ] {
        let addr = spawn_faulty_stream(stall).await;
        let gw = spawn_gateway_coalescing(20, coalesce_ms).await;
        gw.put_nodes(1, vec![node("a", addr, "m", RouteState::Ready)])
            .await;
        let resp = gw
            .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = collect_stream(resp).await;
        assert!(body.contains("\"content\":\"hi\""), "{code}: {body}");
        assert!(
            body.contains(&format!("\"code\":\"{code}\"")),
            "{code}: {body}"
        );
        assert_eq!(gw.llm.nodes.nodes()[0].inflight(), 0, "{code}");
    }
}

/// The chunks of a streamed answer as they reach the client, each with when
/// it arrived (since the request was sent).
async fn timed_chunks(gw: &Gateway, body: Value) -> Vec<(Duration, String)> {
    let start = std::time::Instant::now();
    let resp = gw.chat(body).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let mut chunks = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        chunks.push((start.elapsed(), text));
    }
    chunks
}

/// Coalesced writes carry whole events, every one, in order: the SSE event
/// boundaries are the backend's, only fewer writes carry them.
#[tokio::test]
async fn coalesced_stream_keeps_every_event_whole_and_in_order() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway_coalescing(20, 50).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let chunks = timed_chunks(
        &gw,
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 40}),
    )
    .await;
    // 40 tokens a millisecond apart, in 50 ms windows: a few writes.
    assert!(chunks.len() < 10, "{} writes", chunks.len());
    let text: String = chunks.iter().map(|(_, t)| t.as_str()).collect();
    let events: Vec<&str> = text.split_terminator("\n\n").collect();
    assert_eq!(events.last(), Some(&"data: [DONE]"), "{text}");
    for (i, event) in events[..events.len() - 1].iter().enumerate() {
        assert!(event.starts_with("data: {"), "{event}");
        let json: Value = json::from_str(&event["data: ".len()..]).unwrap();
        assert_eq!(
            json["choices"][0]["delta"]["content"],
            format!("n1-t{i} "),
            "{text}"
        );
    }
    assert_eq!(events.len(), 41, "{text}");
}

/// The first token is never held for the window, nor is a token after a
/// spell longer than it; tokens closer together wait at most the window.
#[tokio::test]
async fn coalescing_does_not_hold_the_first_token_or_a_slow_stream() {
    // 20 ms to the first token, then one every 20 ms; a 100 ms window.
    let (addr, _) = spawn_mock("n1", "m", 50).await;
    let gw = spawn_gateway_coalescing(20, 100).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let chunks = timed_chunks(
        &gw,
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 3}),
    )
    .await;
    // The first token went alone, at once; the other two (and the end)
    // waited for the window after it and went together.
    assert_eq!(chunks[0].1.matches("n1-t").count(), 1, "{chunks:?}");
    assert!(chunks[0].1.contains("n1-t0 "), "{chunks:?}");
    assert!(
        chunks[1].1.contains("n1-t1 ") && chunks[1].1.contains("n1-t2 "),
        "{chunks:?}"
    );
    let held = chunks[1].0 - chunks[0].0;
    assert!(held >= Duration::from_millis(90), "{held:?}");

    // One token every 200 ms, slower than the window: each goes alone.
    let (addr, _) = spawn_mock("n2", "m", 5).await;
    let gw = spawn_gateway_coalescing(20, 100).await;
    gw.put_nodes(1, vec![node("n2", addr, "m", RouteState::Ready)])
        .await;
    let chunks = timed_chunks(
        &gw,
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 3}),
    )
    .await;
    for i in 0..3 {
        assert!(
            chunks
                .iter()
                .any(|(_, c)| c.matches("n2-t").count() == 1 && c.contains(&format!("n2-t{i} "))),
            "token {i} not alone: {chunks:?}"
        );
    }
}

/// Which of the nodes answered a chat with `prompt`.
async fn answered_by(gw: &Gateway, prompt: &str) -> &'static str {
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": prompt}], "stream": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = collect_stream(resp).await;
    ["n1", "n2"]
        .into_iter()
        .find(|n| text.contains(&format!("{n}-t0")))
        .unwrap_or_else(|| panic!("{text}"))
}

#[tokio::test]
async fn a_node_failing_its_health_checks_is_passed_over() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use wafi_http::router::{Router, get, post};
    // A node that still answers completions, but says it is not well.
    let (well, asked) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (health, count) = (well.clone(), asked.clone());
    let sick = Router::new()
        .route(
            "/health",
            get(move || async move {
                match health.load(Ordering::SeqCst) {
                    true => wafi_http_types::StatusCode::OK,
                    false => wafi_http_types::StatusCode::SERVICE_UNAVAILABLE,
                }
            }),
        )
        .route(
            "/v1/chat/completions",
            post(move || async move {
                count.fetch_add(1, Ordering::SeqCst);
                wafi_http::router::Json(json!({"choices": []}))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let n1 = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, sick).await.unwrap() });
    let (n2, _) = spawn_mock("n2", "m", 1000).await;
    let gw = spawn_gateway_with(20, |llm| {
        llm.pool_health_check = Some(wafi_llm::config::PoolHealthCheck {
            interval_ms: 100,
            fails: 1,
            passes: 1,
            ..Default::default()
        });
    })
    .await;
    gw.put_nodes(
        1,
        vec![
            node("n1", n1, "m", RouteState::Ready),
            node("n2", n2, "m", RouteState::Ready),
        ],
    )
    .await;
    let healthy = async |value: &str| {
        for _ in 0..200 {
            let metrics = gw.metrics().await;
            if metrics.lines().any(|l| {
                l.starts_with("wafi_gateway_node_healthy{")
                    && l.contains("node=\"n1\"")
                    && l.ends_with(value)
            }) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    };
    assert!(healthy(" 0").await);
    for i in 0..16 {
        assert_eq!(answered_by(&gw, &format!("question {i}")).await, "n2");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    well.store(true, Ordering::SeqCst);
    assert!(healthy(" 1").await);
}

#[tokio::test]
async fn a_prompt_prefix_stays_on_one_node() {
    let (n1, _) = spawn_mock("n1", "m", 1000).await;
    let (n2, _) = spawn_mock("n2", "m", 1000).await;
    let gw = spawn_gateway_with(20, |llm| {
        llm.prefix_affinity = Some(Default::default());
    })
    .await;
    gw.put_nodes(
        1,
        vec![
            node("n1", n1, "m", RouteState::Ready),
            node("n2", n2, "m", RouteState::Ready),
        ],
    )
    .await;
    let home = answered_by(&gw, "the same question").await;
    for _ in 0..12 {
        assert_eq!(answered_by(&gw, "the same question").await, home);
    }
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..32 {
        seen.insert(answered_by(&gw, &format!("question {i}")).await);
    }
    assert_eq!(seen.len(), 2, "different prompts spread");
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(r#"wafi_gateway_prefix_affinity_total{result="preferred"}"#),
        "{metrics}"
    );
}

#[tokio::test]
async fn a_node_with_a_queue_of_its_own_is_passed_over() {
    let (n1, busy) = spawn_mock("n1", "m", 1000).await;
    let (n2, _) = spawn_mock("n2", "m", 1000).await;
    busy.set_load(50, 900);
    let gw = spawn_gateway_with(20, |llm| {
        llm.load_aware_routing = Some(wafi_llm::config::LoadAwareRouting { interval_ms: 100 });
    })
    .await;
    gw.put_nodes(
        1,
        vec![
            node("n1", n1, "m", RouteState::Ready),
            node("n2", n2, "m", RouteState::Ready),
        ],
    )
    .await;
    // Until both nodes have been scraped.
    let scraped = |metrics: &str, node: &str, value: &str| {
        metrics.lines().any(|l| {
            l.starts_with("wafi_gateway_node_waiting_requests{")
                && l.contains(&format!("node=\"{node}\""))
                && l.ends_with(value)
        })
    };
    let mut metrics = String::new();
    for _ in 0..200 {
        metrics = gw.metrics().await;
        if scraped(&metrics, "n1", " 50") && scraped(&metrics, "n2", " 0") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(scraped(&metrics, "n1", " 50"), "{metrics}");
    for i in 0..16 {
        assert_eq!(answered_by(&gw, &format!("question {i}")).await, "n2");
    }
}
