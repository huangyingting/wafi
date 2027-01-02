//! `/v1/embeddings` and `/v1/responses` end to end: authentication, model
//! access, usage, what is refused, and the guards.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::config::{Config, SecurityConfig};
use wafi_core::public_router;
use wafi_gateway::{Settings, build};
use wafi_llm::config::{LlmConfig, ModelRoute, Price, Provider, StaticPool, Strategy, Target};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

struct Gateway {
    base: String,
    secret: String,
    _dir: wafi_common::scratch::Scratch,
}

impl Gateway {
    async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.secret)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn usage(&self) -> Value {
        reqwest::Client::new()
            .get(format!("{}/v1/usage", self.base))
            .bearer_auth(&self.secret)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

/// A gateway over a mock backend serving `m`, with `policy`; its one key may
/// use `m` only.
async fn gateway(policy: &str) -> Gateway {
    let dir = wafi_common::scratch::Scratch::dir("wafi-llm-endpoints");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.toml"), policy).unwrap();
    let mock = MockState::new(
        MockArgs {
            listen: "127.0.0.1:0".parse().unwrap(),
            model: "m".into(),
            api_key_file: None,
            ttft_ms: 1,
            tokens_per_second: 1000,
            default_max_tokens: 4,
            max_running: 8,
            node_id: "n".into(),
        },
        None,
    );
    let backend = serve(wafi_mock_llm::router(mock)).await;
    let (entry, secret) = new_key("t", 1000, 1_000_000, 8, Some(vec!["m".into()]));
    let config = Config {
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            ..Default::default()
        },
        ..Config::default()
    };
    let app = build(Settings {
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
    Gateway {
        base: format!("http://{}", serve(public_router(app)).await),
        secret,
        _dir: dir,
    }
}

#[tokio::test]
async fn embeddings_and_responses_are_served_and_counted() {
    let gw = gateway("").await;
    for path in ["/v1/embeddings", "/openai/deployments/m/embeddings"] {
        let response = gw
            .post(path, &json!({"model": "m", "input": ["one two", "three"]}))
            .await;
        assert_eq!(response.status(), 200, "{path}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["data"][1]["index"], 1);
    }
    let response = gw
        .post("/v1/responses", &json!({"model": "m", "input": "a b c"}))
        .await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["output"][0]["content"][0]["text"], "a b c");

    let stream = gw
        .post(
            "/openai/v1/responses",
            &json!({"model": "m", "input": "a b", "stream": true}),
        )
        .await;
    assert_eq!(stream.status(), 200);
    let text = stream.text().await.unwrap();
    assert!(text.contains("event: response.completed"), "{text}");

    let day = gw.usage().await["usage"]["day"].clone();
    assert_eq!(day["requests"], 4, "{day}");
    // 3 + 3 tokens embedded, 3 in the response and 2 in the stream.
    assert_eq!(day["prompt_tokens"], 11, "{day}");
    assert_eq!(day["completion_tokens"], 5, "{day}");
}

#[tokio::test]
async fn they_keep_the_chat_endpoints_access_rules() {
    let gw = gateway("").await;
    for path in ["/v1/embeddings", "/v1/responses"] {
        let anonymous = reqwest::Client::new()
            .post(format!("{}{path}", gw.base))
            .json(&json!({"model": "m", "input": "x"}))
            .send()
            .await
            .unwrap();
        assert_eq!(anonymous.status(), 401, "{path}");
        let other = gw
            .post(path, &json!({"model": "other", "input": "x"}))
            .await;
        assert_eq!(other.status(), 404, "{path}");
    }
    for body in [
        json!({"model": "m", "input": "x", "previous_response_id": "resp_other"}),
        json!({"model": "m", "input": "x", "store": true}),
        json!({"model": "m", "input": "x", "tools": [{"type": "web_search"}]}),
        json!({"model": "m", "input": [{"type": "item_reference", "id": "msg_other"}]}),
    ] {
        let response = gw.post("/v1/responses", &body).await;
        assert_eq!(response.status(), 400, "{body}");
    }
}

#[tokio::test]
async fn the_guards_cover_them() {
    let gw = gateway(
        "[defaults.llm]\ninput = { secrets = \"block\", pii = \"redact\" }\n\
         output = { secrets = \"block\", pii = \"redact\" }\n",
    )
    .await;
    let key = "AKIAIOSFODNN7EXAMPLE";
    for (path, body) in [
        (
            "/v1/embeddings",
            json!({"model": "m", "input": ["ok", key]}),
        ),
        ("/v1/embeddings", json!({"model": "m", "input": [1, 2, 3]})),
        ("/v1/responses", json!({"model": "m", "input": key})),
        (
            "/v1/responses",
            json!({"model": "m", "instructions": key, "input": "hi"}),
        ),
    ] {
        let response = gw.post(path, &body).await;
        assert_eq!(response.status(), 400, "{path} {body}");
    }
    // The mock answers with its input: what reached it was redacted.
    let response = gw
        .post(
            "/v1/responses",
            &json!({"model": "m", "input": "write to jane.doe@example.com"}),
        )
        .await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["output"][0]["content"][0]["text"],
        "write to [REDACTED:email]"
    );
    let embedded = gw
        .post("/v1/embeddings", &json!({"model": "m", "input": "hello"}))
        .await;
    assert_eq!(embedded.status(), 200);
    // A stream of Responses events cannot be inspected.
    let stream = gw
        .post(
            "/v1/responses",
            &json!({"model": "m", "input": "x", "stream": true}),
        )
        .await;
    assert_eq!(stream.status(), 400);
    let body: Value = stream.json().await.unwrap();
    assert_eq!(body["error"]["code"], "streaming_not_inspectable");
}

/// A provider that answers every request with `status`, counting them.
async fn failing(status: u16) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let router = wafi_http::router::Router::new().route(
        "/v1/chat/completions",
        wafi_http::router::post(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            async move { wafi_http_types::StatusCode::from_u16(status).unwrap() }
        }),
    );
    (format!("http://{}/v1", serve(router).await), hits)
}

fn provider(name: &str, base_url: String) -> Provider {
    Provider {
        name: name.into(),
        base_url,
        auth: Default::default(),
        headers: Default::default(),
    }
}

fn target(provider: &str, price: Option<Price>) -> Target {
    Target {
        pool: None,
        provider: Some(provider.into()),
        model: Some("m".into()),
        weight: 1,
        price,
    }
}

#[tokio::test]
async fn an_overloaded_provider_is_passed_over_and_the_other_is_paid_for() {
    let (bad, hits) = failing(529).await;
    let mock = MockState::new(
        MockArgs {
            listen: "127.0.0.1:0".parse().unwrap(),
            model: "m".into(),
            api_key_file: None,
            ttft_ms: 1,
            tokens_per_second: 1000,
            default_max_tokens: 4,
            max_running: 8,
            node_id: "n".into(),
        },
        None,
    );
    let good = format!("http://{}/v1", serve(wafi_mock_llm::router(mock)).await);
    let (entry, secret) = new_key("t", 1000, 1_000_000, 8, None);
    let app = build(Settings {
        llm: LlmConfig {
            providers: vec![provider("bad", bad), provider("good", good)],
            models: vec![ModelRoute {
                name: "chat".into(),
                strategy: Strategy::Priority,
                targets: vec![
                    target("bad", None),
                    target(
                        "good",
                        Some(Price {
                            input_per_million: 2.0,
                            output_per_million: 10.0,
                        }),
                    ),
                ],
            }],
            ..Default::default()
        },
        ..Settings::new(Config::default(), KeyStore::from_entries(vec![entry]))
    })
    .unwrap();
    let gw = Gateway {
        base: format!("http://{}", serve(public_router(app)).await),
        secret,
        _dir: wafi_common::scratch::Scratch::dir("wafi-llm-fallback"),
    };
    for _ in 0..2 {
        let response = gw
            .post(
                "/v1/chat/completions",
                &json!({"model": "chat", "max_tokens": 5,
                    "messages": [{"role": "user", "content": "a b c"}]}),
            )
            .await;
        assert_eq!(response.status(), 200);
    }
    // Tried once; while its circuit is open the next request goes past it.
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    // 2 x (3 input tokens at 2 + 5 output tokens at 10) per million.
    let day = gw.usage().await["usage"]["day"].clone();
    assert_eq!(day["cost"].as_f64(), Some(112.0 / 1e6), "{day}");
    assert_eq!(
        day["models"]["chat"]["cost"].as_f64(),
        Some(112.0 / 1e6),
        "{day}"
    );
}

/// A provider that refuses one caller's request and asks to wait (its limit
/// counting `max_tokens`, say) is still asked for the next caller's when the
/// model has no other target; the refusal says to wait as long.
#[tokio::test]
async fn one_callers_refused_request_does_not_refuse_the_others() {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let router = wafi_http::router::Router::new().route(
        "/v1/chat/completions",
        wafi_http::router::post(move |body: String| {
            seen.fetch_add(1, Ordering::Relaxed);
            async move {
                let large = body.contains("16000");
                (
                    wafi_http_types::StatusCode::from_u16(if large { 429 } else { 200 }).unwrap(),
                    [("retry-after", if large { "60" } else { "0" })],
                    r#"{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
                )
            }
        }),
    );
    let upstream = format!("http://{}/v1", serve(router).await);
    let (a, a_secret) = new_key("a", 1000, 1_000_000, 8, None);
    let (b, b_secret) = new_key("b", 1000, 1_000_000, 8, None);
    let app = build(Settings {
        llm: LlmConfig {
            providers: vec![provider("p", upstream)],
            models: vec![ModelRoute {
                name: "chat".into(),
                strategy: Strategy::Priority,
                targets: vec![target("p", None)],
            }],
            ..Default::default()
        },
        ..Settings::new(Config::default(), KeyStore::from_entries(vec![a, b]))
    })
    .unwrap();
    let base = format!("http://{}", serve(public_router(app)).await);
    let post = async |secret: &str, max_tokens: u32| {
        let response = reqwest::Client::new()
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth(secret)
            .json(&json!({"model": "chat", "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap();
        let retry = response
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap().to_owned());
        (response.status().as_u16(), retry)
    };
    assert_eq!(post(&b_secret, 5).await.0, 200);
    assert_eq!(post(&a_secret, 16000).await, (429, Some("60".into())));
    assert_eq!(post(&b_secret, 5).await.0, 200);
    assert_eq!(hits.load(Ordering::Relaxed), 3);
}
