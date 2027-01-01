//! The health endpoint: healthy while it can serve, unhealthy while it
//! drains or a proxy site has no usable upstream, and nothing more said.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use wafi_core::App;
use wafi_core::config::Config;

async fn start(config: &str) -> (SocketAddr, Arc<App>) {
    let config: Config = toml::from_str(config).expect("valid config");
    config.validate().expect("config validates");
    let app = App::new(config, "test-admin".into()).expect("app builds");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = wafi_core::health::router(app.clone());
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    (addr, app)
}

async fn probe(addr: SocketAddr, path: &str) -> (u16, String) {
    let client = wafi_http::client::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let response = client
        .get(format!("http://{addr}{path}"))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

#[tokio::test]
async fn unhealthy_when_a_site_has_no_usable_upstream_or_it_drains() {
    let config = r#"
        admin_token_file = "unused"
        [[sites]]
        name = "app"
        hosts = ["app.test"]
        upstreams = ["http://127.0.0.1:9", "http://127.0.0.1:19"]
        [[sites]]
        name = "other"
        hosts = ["other.test"]
        upstreams = ["http://127.0.0.1:29"]
    "#;
    let (addr, app) = start(config).await;
    let ok = (200, "healthy\n".to_string());
    let not = (503, "unhealthy\n".to_string());
    assert_eq!(probe(addr, "/health").await, ok);
    assert_eq!(probe(addr, "/other").await.0, 404);

    let upstreams = |name: &str| {
        app.sites
            .all()
            .into_iter()
            .find(|site| site.name == name)
            .unwrap()
            .routes
            .iter()
            .flat_map(|route| route.upstreams.load().to_vec())
            .collect::<Vec<_>>()
    };
    let (pair, single) = (upstreams("app"), upstreams("other"));
    // One of two down: the site still serves.
    pair[0].set_down(true);
    assert_eq!(probe(addr, "/health").await, ok);
    pair[1].set_down(true);
    assert_eq!(probe(addr, "/health").await, not);
    pair[1].set_down(false);
    // An open circuit on a site's only upstream.
    single[0].trip(Duration::from_secs(60));
    assert_eq!(probe(addr, "/health").await, not);
    let (addr, app) = start(config).await;
    assert_eq!(probe(addr, "/health").await, ok);
    app.stopping.send_replace(true);
    assert_eq!(probe(addr, "/health").await, not);
}

#[test]
fn health_listen_needs_an_address_of_its_own() {
    let config: Config = toml::from_str(
        "admin_token_file = \"unused\"\nhealth_listen = \"127.0.0.1:9901\"\nadmin_listen = \"127.0.0.1:9901\"\n",
    )
    .unwrap();
    assert!(config.validate().is_err());
}
