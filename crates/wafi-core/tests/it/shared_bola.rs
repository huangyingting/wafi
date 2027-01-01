//! BOLA counting across instances that share Redis: a client that spreads
//! its probing over them is still counted as one. Needs a Redis server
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
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    let request = format!(
        "GET /orders/{id} HTTP/1.1\r\nhost: app.test\r\nx-forwarded-for: 198.51.100.77\r\n\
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
