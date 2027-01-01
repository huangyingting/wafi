//! BOLA counting, sequence steps and issued object IDs across instances that
//! share Redis: a client that spreads its requests over them is still one. Needs a Redis server
//! (WAFI_TEST_REDIS_URL, and WAFI_TEST_REDIS_PASSWORD where it asks).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::config::Config;
use wafi_core::{App, public_router};

async fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0; 4096];
                let _ = socket.read(&mut head).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    addr
}

async fn instance(dir: &Scratch, name: &str, redis: &str, upstream: SocketAddr) -> SocketAddr {
    let cfg = format!(
        "admin_token_file = \"unused\"\n[edge]\ntrusted_proxies = [\"127.0.0.1\"]\n\
         [security]\npolicy_file = {:?}\nstate_dir = {:?}\n{redis}\n\
         [[sites]]\nname = \"app\"\nhosts = [\"app.test\"]\nupstreams = [\"http://{upstream}\"]\n",
        dir.join("policy.toml").display().to_string(),
        dir.join(name).display().to_string(),
    );
    let config: Config = toml::from_str(&cfg).unwrap();
    config.validate().unwrap();
    let app: Arc<App> = App::new(config, "t".into()).unwrap();
    let gw = wafi_core::ext::Gateway::new(app, vec![]).unwrap();
    gw.spawn_tasks();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// The status of `GET /orders/<id>` from one client.
async fn order(gateway: SocketAddr, id: u32) -> u16 {
    request(gateway, &format!("/orders/{id}")).await
}

/// The status of `GET <path>` from one client.
async fn request(gateway: SocketAddr, path: &str) -> u16 {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nhost: app.test\r\nx-forwarded-for: 198.51.100.77\r\n\
         connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    String::from_utf8_lossy(&answer[9..12]).parse().unwrap()
}

#[tokio::test]
async fn instances_count_a_clients_objects_together() {
    let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
        return;
    };
    let dir = Scratch::dir("wafi-shared-bola");
    std::fs::write(
        dir.join("policy.toml"),
        "[sites.app.api]\ndiscover = true\n[sites.app.api.bola]\nmode = \"block\"\n\
         window_secs = 600\ndistinct_ids = 6\nsequential_hits = 1000\nadaptive_baseline = false\n",
    )
    .unwrap();
    let mut redis = format!(
        "[security.redis]\nurl = {url:?}\nkey_prefix = \"wafi-test-{}:\"\ntimeout_ms = 1000\n",
        wafi_common::rand::u64(..)
    );
    if let Ok(password) = std::env::var("WAFI_TEST_REDIS_PASSWORD") {
        let file = dir.join("redis.pass");
        std::fs::write(&file, password).unwrap();
        redis.push_str(&format!(
            "password_file = {:?}\n",
            file.display().to_string()
        ));
    }
    let up = upstream().await;
    let a = instance(&dir, "a", &redis, up).await;
    let b = instance(&dir, "b", &redis, up).await;

    // Four objects on each instance: neither alone sees six.
    for (gateway, id) in [a, b]
        .into_iter()
        .cycle()
        .zip([104, 911, 377, 650, 233, 808, 519, 742])
    {
        let status = order(gateway, id).await;
        assert!(status == 200 || status == 403, "{status}");
        // Counted after the response.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for gateway in [a, b] {
        assert_eq!(order(gateway, 995).await, 403, "blocked on both");
    }
}

/// An upstream answering JSON: `?page=2` lists object 42, anything else 41.
async fn listing_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0; 4096];
                let n = socket.read(&mut head).await.unwrap_or(0);
                let id = if head[..n].windows(6).any(|w| w == b"page=2") {
                    42
                } else {
                    41
                };
                let body = format!("{{\"id\": {id}}}");
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
            });
        }
    });
    addr
}

/// A client whose requests are spread over two instances keeps its sequence
/// steps and the object IDs it was given.
#[tokio::test]
async fn instances_share_sequence_steps_and_issued_ids() {
    let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
        return;
    };
    let dir = Scratch::dir("wafi-shared-sessions");
    let contract = dir.join("openapi.yaml");
    std::fs::write(
        &contract,
        "openapi: 3.0.3
info: {title: t, version: '1'}
paths:
  /cart: {get: {}}
  /checkout: {get: {x-wafi-requires: ['GET /cart']}}
  /orders: {get: {parameters: [{name: page, in: query}]}}
  /orders/{id}: {get: {parameters: [{name: id, in: path, required: true}]}}
",
    )
    .unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[sites.app.api]\nopenapi = {:?}\n[sites.app.api.policy]\nsequence_violation = \"block\"\n\
             [sites.app.api.bola]\nmode = \"block\"\nprovenance = true\nwindow_secs = 600\n\
             distinct_ids = 1000\nsequential_hits = 1000\nadaptive_baseline = false\n",
            contract.display().to_string()
        ),
    )
    .unwrap();
    let mut redis = format!(
        "[security.redis]\nurl = {url:?}\nkey_prefix = \"wafi-test-{}:\"\ntimeout_ms = 1000\n",
        wafi_common::rand::u64(..)
    );
    if let Ok(password) = std::env::var("WAFI_TEST_REDIS_PASSWORD") {
        let file = dir.join("redis.pass");
        std::fs::write(&file, password).unwrap();
        redis.push_str(&format!(
            "password_file = {:?}\n",
            file.display().to_string()
        ));
    }
    let up = listing_upstream().await;
    let a = instance(&dir, "a", &redis, up).await;
    let b = instance(&dir, "b", &redis, up).await;
    // Shared state is written after the response.
    let get = |gateway, path: &'static str| async move {
        let status = request(gateway, path).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        status
    };

    assert_eq!(get(b, "/checkout").await, 403);
    assert_eq!(get(a, "/cart").await, 200);
    assert_eq!(get(b, "/checkout").await, 200);

    // Each instance listed one object: both are issued on the other.
    assert_eq!(get(a, "/orders?page=1").await, 200);
    assert_eq!(get(b, "/orders?page=2").await, 200);
    for _ in 0..2 {
        assert_eq!(get(b, "/orders/41").await, 200);
        assert_eq!(get(a, "/orders/42").await, 200);
    }
    // One neither issued is flagged on the instance that sees it.
    assert_eq!(get(b, "/orders/99").await, 200);
    assert_eq!(get(b, "/orders/99").await, 403);
}
