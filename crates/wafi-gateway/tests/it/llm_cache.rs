//! `[llm_cache]` end to end: what is answered from it, what never is, and
//! that one caller's answer never reaches another.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::config::{Config, SecurityConfig};
use wafi_core::ext;
use wafi_core::public_router;
use wafi_gateway::{Settings, build};
use wafi_http::router::{IntoResponse, Json, Router, post};
use wafi_llm::config::{CacheConfig, CacheEndpoint, LlmConfig, StaticPool};

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// A backend whose every answer names the request it was: `answer N`.
async fn backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let (chats, embeddings) = (calls.clone(), calls.clone());
    let router = Router::new()
        .route(
            "/v1/chat/completions",
            post(move || {
                let n = chats.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    Json(json!({"id": format!("r{n}"), "object": "chat.completion",
                        "choices": [{"index": 0, "finish_reason": "stop",
                            "message": {"role": "assistant", "content": format!("answer {n}")}}],
                        "usage": {"prompt_tokens": 3, "completion_tokens": 2}}))
                    .into_response()
                }
            }),
        )
        .route(
            "/v1/embeddings",
            post(move || {
                let n = embeddings.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    Json(json!({"object": "list",
                        "data": [{"object": "embedding", "index": 0, "embedding": [n]}],
                        "usage": {"prompt_tokens": 3, "total_tokens": 3}}))
                    .into_response()
                }
            }),
        );
    (serve(router).await, calls)
}

struct Gateway {
    gateway: Arc<ext::Gateway>,
    base: String,
    keys: [String; 2],
    calls: Arc<AtomicUsize>,
    dir: wafi_common::scratch::Scratch,
}

struct Answer {
    status: u16,
    cache: Option<String>,
    body: Value,
}

impl Gateway {
    async fn send(&self, key: usize, path: &str, body: &Value, control: Option<&str>) -> Answer {
        let mut request = reqwest::Client::new()
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.keys[key])
            .json(body);
        if let Some(control) = control {
            request = request.header("cache-control", control);
        }
        let response = request.send().await.unwrap();
        Answer {
            status: response.status().as_u16(),
            cache: response
                .headers()
                .get("x-wafi-cache")
                .map(|v| v.to_str().unwrap().to_string()),
            body: response.json().await.unwrap(),
        }
    }

    async fn chat(&self, key: usize, body: &Value) -> (Option<String>, String) {
        let answer = self.send(key, "/v1/chat/completions", body, None).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        (answer.cache, content(&answer.body))
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    async fn usage(&self, key: usize) -> Value {
        reqwest::Client::new()
            .get(format!("{}/v1/usage", self.base))
            .bearer_auth(&self.keys[key])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

fn content(body: &Value) -> String {
    body["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn ask(text: &str) -> Value {
    json!({"model": "m", "temperature": 0, "messages": [{"role": "user", "content": text}]})
}

async fn gateway(policy: &str, cache: Option<CacheConfig>) -> Gateway {
    let dir = wafi_common::scratch::Scratch::dir("wafi-llm-cache");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.toml"), policy).unwrap();
    let (backend, calls) = backend().await;
    let (first, first_secret) = new_key("a", 1000, 1_000_000, 8, None);
    let (second, second_secret) = new_key("b", 1000, 1_000_000, 8, None);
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
            llm_cache: cache,
            ..Default::default()
        },
        ..Settings::new(config, KeyStore::from_entries(vec![first, second]))
    })
    .unwrap();
    Gateway {
        base: format!("http://{}", serve(public_router(app.clone())).await),
        gateway: app,
        keys: [first_secret, second_secret],
        calls,
        dir,
    }
}

fn cache_config() -> CacheConfig {
    CacheConfig {
        max_bytes: 1 << 20,
        max_entry_bytes: 16 << 10,
        ttl_secs: 60,
        endpoints: vec![CacheEndpoint::Chat, CacheEndpoint::Embeddings],
        nondeterministic: false,
    }
}

#[tokio::test]
async fn a_repeated_request_is_answered_without_the_backend_or_tokens() {
    let gw = gateway("", Some(cache_config())).await;
    let first = gw.chat(0, &ask("hello")).await;
    assert_eq!(first, (Some("miss".into()), "answer 1".into()));
    let second = gw.chat(0, &ask("hello")).await;
    assert_eq!(second, (Some("hit".into()), "answer 1".into()));
    assert_eq!(gw.calls(), 1);

    // The longest window: a minute may turn over during the test.
    let month = &gw.usage(0).await["usage"]["month"];
    assert_eq!(month["requests"], 2);
    assert_eq!(month["cached_requests"], 1);
    assert_eq!(month["prompt_tokens"], 3);
    assert_eq!(month["completion_tokens"], 2);

    let input = json!({"model": "m", "input": "hello"});
    let miss = gw.send(0, "/v1/embeddings", &input, None).await;
    let hit = gw.send(0, "/v1/embeddings", &input, None).await;
    assert_eq!(
        (miss.cache, hit.cache),
        (Some("miss".into()), Some("hit".into()))
    );
    assert_eq!(miss.body, hit.body);
    assert_eq!(gw.calls(), 2);
}

#[tokio::test]
async fn another_caller_never_gets_the_answer() {
    let gw = gateway("", Some(cache_config())).await;
    assert_eq!(gw.chat(0, &ask("hello")).await.1, "answer 1");
    assert_eq!(
        gw.chat(1, &ask("hello")).await,
        (Some("miss".into()), "answer 2".into())
    );
    assert_eq!(
        gw.chat(1, &ask("hello")).await,
        (Some("hit".into()), "answer 2".into())
    );
    assert_eq!(
        gw.chat(0, &ask("hello")).await,
        (Some("hit".into()), "answer 1".into())
    );
    assert_eq!(gw.calls(), 2);
}

#[tokio::test]
async fn requests_that_may_be_answered_differently_are_not_kept() {
    let gw = gateway("", Some(cache_config())).await;
    let mut sampled = ask("hello");
    sampled["temperature"] = json!(0.7);
    let mut defaulted = ask("hello");
    defaulted.as_object_mut().unwrap().remove("temperature");
    let mut stored = ask("hello");
    stored["store"] = json!(true);
    for (i, body) in [sampled, defaulted, stored].iter().enumerate() {
        assert_eq!(gw.chat(0, body).await.0, None, "{i}");
        assert_eq!(gw.chat(0, body).await.0, None, "{i}");
    }
    assert_eq!(gw.calls(), 6);

    // A change to any field the backend gets is another request.
    gw.chat(0, &ask("hello")).await;
    let mut longer = ask("hello");
    longer["max_tokens"] = json!(5);
    assert_eq!(gw.chat(0, &longer).await.0, Some("miss".into()));
}

#[tokio::test]
async fn client_cache_control_is_honoured() {
    let gw = gateway("", Some(cache_config())).await;
    let path = "/v1/chat/completions";
    let unstored = gw.send(0, path, &ask("q"), Some("no-store")).await;
    assert_eq!(unstored.cache, Some("bypass".into()));
    assert_eq!(
        gw.chat(0, &ask("q")).await,
        (Some("miss".into()), "answer 2".into())
    );
    // `no-cache` asks the backend again, and the new answer replaces the old.
    let fresh = gw.send(0, path, &ask("q"), Some("no-cache")).await;
    assert_eq!(
        (fresh.cache, content(&fresh.body)),
        (Some("bypass".into()), "answer 3".into())
    );
    assert_eq!(
        gw.chat(0, &ask("q")).await,
        (Some("hit".into()), "answer 3".into())
    );
}

#[tokio::test]
async fn a_refused_request_or_a_new_policy_is_not_answered_from_the_cache() {
    let gw = gateway("", Some(cache_config())).await;
    let secret = ask("my key is AKIAIOSFODNN7EXAMPLE");
    assert_eq!(gw.chat(0, &secret).await.0, Some("miss".into()));
    assert_eq!(gw.chat(0, &secret).await.0, Some("hit".into()));

    // The policy now refuses secrets: the kept answer is not served.
    std::fs::write(
        gw.dir.join("policy.toml"),
        "[defaults.llm]\ninput = { secrets = \"block\" }\n",
    )
    .unwrap();
    gw.gateway.app.security.reload(false).await.unwrap();
    let refused = gw.send(0, "/v1/chat/completions", &secret, None).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(refused.cache, None);

    // A changed output policy starts over, even for the same request.
    assert_eq!(gw.chat(0, &ask("hello")).await.0, Some("miss".into()));
    assert_eq!(gw.chat(0, &ask("hello")).await.0, Some("hit".into()));
    std::fs::write(
        gw.dir.join("policy.toml"),
        "[defaults.llm]\noutput = { secrets = \"block\" }\n",
    )
    .unwrap();
    gw.gateway.app.security.reload(false).await.unwrap();
    assert_eq!(gw.chat(0, &ask("hello")).await.0, Some("miss".into()));
}

#[tokio::test]
async fn nothing_is_kept_without_the_setting() {
    let gw = gateway("", None).await;
    assert_eq!(gw.chat(0, &ask("hello")).await, (None, "answer 1".into()));
    assert_eq!(gw.chat(0, &ask("hello")).await, (None, "answer 2".into()));
}
