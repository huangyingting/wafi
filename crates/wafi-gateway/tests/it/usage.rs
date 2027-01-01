//! `GET /v1/usage`: each caller's own limits and usage, the same on gateways
//! sharing Redis. The shared test needs `WAFI_TEST_REDIS_URL` (and
//! `WAFI_TEST_REDIS_PASSWORD` if it requires one).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use wafi_auth::keys::{KeyEntry, KeyStore, new_key};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::config::Config;
use wafi_core::public_router;
use wafi_core::security::shared::RedisConfig;
use wafi_gateway::{Settings, build_parts};
use wafi_llm::config::{LlmConfig, StaticPool};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

const BACKEND_KEY: &str = "backend-secret";

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// A pool of one mock backend serving `model`.
async fn pool(model: &str, tokens_per_second: u64) -> StaticPool {
    let args = MockArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        model: model.into(),
        api_key_file: None,
        ttft_ms: 10,
        tokens_per_second,
        default_max_tokens: 4,
        max_running: 64,
        node_id: model.into(),
    };
    let state = MockState::new(args, Some(BACKEND_KEY.into()));
    let addr = serve(wafi_mock_llm::router(state)).await;
    StaticPool {
        name: model.into(),
        backends: vec![format!("http://{addr}")],
    }
}

/// A gateway with these keys and pools, its background tasks running.
async fn gateway(keys: &[KeyEntry], pools: Vec<StaticPool>, redis: Option<RedisConfig>) -> String {
    let mut config = Config::default();
    config.security.redis = redis;
    let running = build_parts(Settings {
        llm: LlmConfig {
            pools,
            ..Default::default()
        },
        backend_key: Some(BACKEND_KEY.into()),
        ..Settings::new(config, KeyStore::from_entries(keys.to_vec()))
    })
    .unwrap();
    wafi_core::ext::Extension::spawn_tasks(&*running.llm);
    format!("http://{}", serve(public_router(running.gateway)).await)
}

async fn chat(base: &str, secret: &str, model: &str, stream: bool) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(secret)
        .json(
            &json!({"model": model, "stream": stream, "max_tokens": if stream { 40 } else { 3 },
            "messages": [{"role": "user", "content": "a b c"}]}),
        )
        .send()
        .await
        .unwrap()
}

async fn usage(base: &str, secret: &str) -> Value {
    let response = reqwest::Client::new()
        .get(format!("{base}/v1/usage"))
        .bearer_auth(secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.json().await.unwrap()
}

/// The usage once `done` holds of it (flushes and readings take a second).
async fn usage_when(base: &str, secret: &str, done: impl Fn(&Value) -> bool) -> Value {
    let started = Instant::now();
    loop {
        let report = usage(base, secret).await;
        if done(&report) {
            return report;
        }
        assert!(started.elapsed() < Duration::from_secs(15), "{report}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn a_caller_sees_its_own_limits_and_usage_only() {
    let (a, secret_a) = new_key("team-a", 100, 100_000, 8, Some(vec!["m".into()]));
    let (b, secret_b) = new_key("team-b", 200, 200_000, 9, None);
    let base = gateway(&[a.clone(), b.clone()], vec![pool("m", 1000).await], None).await;
    for secret in [&secret_a, &secret_a, &secret_b] {
        assert_eq!(chat(&base, secret, "m", false).await.status(), 200);
    }

    let report = usage(&base, &secret_a).await;
    assert_eq!(report["object"], "usage");
    assert_eq!(report["key"]["id"], a.id.as_str());
    assert_eq!(report["limits"]["requests_per_minute"], 100);
    assert_eq!(report["limits"]["tokens_per_minute"], 100_000);
    assert_eq!(report["limits"]["max_concurrency"], 8);
    assert_eq!(report["limits"]["models"], json!(["m"]));
    assert_eq!(report["source"], "local");
    assert_eq!(report["concurrency"], 0);
    let day = &report["usage"]["day"];
    assert_eq!(day["requests"], 2);
    assert_eq!(day["prompt_tokens"], 6);
    assert_eq!(day["completion_tokens"], 6);
    assert_eq!(day["total_tokens"], 12);
    assert_eq!(day["models"]["m"]["requests"], 2);
    let text = report.to_string();
    assert!(!text.contains(&b.id) && !text.contains("team-b"), "{text}");

    let other = usage(&base, &secret_b).await;
    assert_eq!(other["limits"]["models"], Value::Null);
    assert_eq!(other["usage"]["day"]["requests"], 1);

    for auth in [None, Some("sk-wafi-wrong")] {
        let mut request = reqwest::Client::new().get(format!("{base}/v1/usage"));
        if let Some(secret) = auth {
            request = request.bearer_auth(secret);
        }
        assert_eq!(request.send().await.unwrap().status(), 401);
    }
}

fn test_redis(dir: &std::path::Path, url: String) -> RedisConfig {
    let password_file = std::env::var("WAFI_TEST_REDIS_PASSWORD").ok().map(|p| {
        std::fs::write(dir.join("redis.pass"), p).unwrap();
        dir.join("redis.pass")
    });
    RedisConfig {
        ca_file: None,
        cert_file: None,
        key_file: None,
        url,
        password_file,
        sentinel_password_file: None,
        managed_identity_object_id: None,
        managed_identity_client_id: None,
        key_prefix: format!("wafi-test-{}:", wafi_common::rand::u64(..)),
        timeout_ms: 1000,
        resync_secs: 30,
        collections_sync_ms: 0,
    }
}

#[tokio::test]
async fn gateways_sharing_redis_hold_one_quota() {
    let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
        return;
    };
    let dir = wafi_common::scratch::Scratch::dir("wafi-quota");
    std::fs::create_dir_all(&dir).unwrap();
    let redis = test_redis(&dir, url);
    let (requests, by_requests) = new_key("requests", 3, 100_000, 8, None);
    let (tokens, by_tokens) = new_key("tokens", 100, 6, 8, None);
    let keys = [requests, tokens];
    let pools = vec![pool("m", 1000).await];
    let one = gateway(&keys, pools.clone(), Some(redis.clone())).await;
    let two = gateway(&keys, pools, Some(redis)).await;

    // Three requests a minute between them, not at each.
    for base in [&one, &two, &one] {
        assert_eq!(chat(base, &by_requests, "m", false).await.status(), 200);
    }
    for base in [&two, &one] {
        let refused = chat(base, &by_requests, "m", false).await;
        assert_eq!(refused.status(), 429);
        assert!(refused.headers().contains_key("retry-after"));
    }
    assert_eq!(
        usage(&two, &by_requests).await["limits"]["enforced"],
        "shared"
    );

    // The tokens one used count at the other: 6 of 6 a minute.
    let first = chat(&one, &by_tokens, "m", false).await;
    assert_eq!(first.status(), 200);
    first.bytes().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(chat(&two, &by_tokens, "m", false).await.status(), 429);
}

#[tokio::test]
async fn a_gateway_whose_redis_is_gone_keeps_its_own_quota() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-quota-down");
    std::fs::create_dir_all(&dir).unwrap();
    // Nothing listens there.
    let redis = test_redis(&dir, "redis://127.0.0.1:1".into());
    let (key, secret) = new_key("team", 2, 100_000, 8, None);
    let base = gateway(&[key], vec![pool("m", 1000).await], Some(redis)).await;
    for _ in 0..2 {
        assert_eq!(chat(&base, &secret, "m", false).await.status(), 200);
    }
    assert_eq!(chat(&base, &secret, "m", false).await.status(), 429);
}

#[tokio::test]
async fn gateways_sharing_redis_report_the_same_totals() {
    let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
        return;
    };
    let dir = wafi_common::scratch::Scratch::dir("wafi-usage");
    std::fs::create_dir_all(&dir).unwrap();
    let password_file = std::env::var("WAFI_TEST_REDIS_PASSWORD").ok().map(|p| {
        std::fs::write(dir.join("redis.pass"), p).unwrap();
        dir.join("redis.pass")
    });
    let redis = RedisConfig {
        url,
        ca_file: None,
        cert_file: None,
        key_file: None,
        password_file,
        sentinel_password_file: None,
        managed_identity_object_id: None,
        managed_identity_client_id: None,
        key_prefix: format!("wafi-test-{}:", wafi_common::rand::u64(..)),
        timeout_ms: 1000,
        resync_secs: 30,
        collections_sync_ms: 0,
    };
    let (a, secret_a) = new_key("team-a", 100, 100_000, 8, None);
    let (b, secret_b) = new_key("team-b", 100, 100_000, 8, None);
    let keys = [a, b];
    let pools = vec![pool("m", 1000).await, pool("slow", 4).await];
    let one = gateway(&keys, pools.clone(), Some(redis.clone())).await;
    let two = gateway(&keys, pools, Some(redis)).await;
    for (base, secret) in [
        (&one, &secret_a),
        (&one, &secret_a),
        (&two, &secret_a),
        (&one, &secret_b),
    ] {
        assert_eq!(chat(base, secret, "m", false).await.status(), 200);
    }

    // Both counts: a request reaches Redis at admission, its tokens at its end.
    let all = |r: &Value| {
        r["source"] == "shared"
            && r["usage"]["day"]["requests"] == 3
            && r["usage"]["day"]["total_tokens"] == 18
    };
    let first = usage_when(&one, &secret_a, all).await;
    let second = usage_when(&two, &secret_a, all).await;
    for report in [&first, &second] {
        assert_eq!(report["usage"]["day"]["prompt_tokens"], 9, "{report}");
        assert_eq!(report["usage"]["day"]["completion_tokens"], 9, "{report}");
        assert_eq!(report["usage"]["month"]["total_tokens"], 18, "{report}");
    }
    assert_eq!(first["usage"]["day"], second["usage"]["day"]);
    let other = usage_when(&two, &secret_b, |r| r["usage"]["day"]["total_tokens"] == 6).await;
    assert_eq!(other["usage"]["day"]["requests"], 1, "{other}");

    // A stream open on one gateway is in flight on the other too.
    let stream = chat(&one, &secret_a, "slow", true).await;
    assert_eq!(stream.status(), 200);
    let mut body = stream.bytes_stream();
    body.next().await.unwrap().unwrap();
    let seen = usage_when(&two, &secret_a, |r| r["concurrency"] == 1).await;
    assert_eq!(seen["usage"]["day"]["requests"], 4, "{seen}");
    drop(body);
    usage_when(&two, &secret_a, |r| r["concurrency"] == 0).await;
    usage_when(&one, &secret_a, |r| r["concurrency"] == 0).await;
}

#[tokio::test]
async fn a_gateway_that_cannot_reach_redis_reports_its_own() {
    // Bound and never listening: connections to it are refused.
    let reserved = tokio::net::TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let redis = RedisConfig {
        url: format!("redis://{}", reserved.local_addr().unwrap()),
        ca_file: None,
        cert_file: None,
        key_file: None,
        password_file: None,
        sentinel_password_file: None,
        managed_identity_object_id: None,
        managed_identity_client_id: None,
        key_prefix: "wafi-test:".into(),
        timeout_ms: 300,
        resync_secs: 30,
        collections_sync_ms: 0,
    };
    let (a, secret) = new_key("team-a", 100, 100_000, 8, None);
    let base = gateway(&[a], vec![pool("m", 1000).await], Some(redis)).await;
    assert_eq!(chat(&base, &secret, "m", false).await.status(), 200);
    let report = usage(&base, &secret).await;
    assert_eq!(report["source"], "local", "{report}");
    assert_eq!(report["shared_unavailable"], true, "{report}");
    assert_eq!(report["usage"]["day"]["requests"], 1);
    assert_eq!(report["usage"]["day"]["total_tokens"], 6);
}
