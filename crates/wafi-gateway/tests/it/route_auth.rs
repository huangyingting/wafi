//! Per-route authentication (`[sites.auth.routes."<path>"]`): a route
//! narrows who its site accepts, by credential and by role, however its path
//! is spelled.

use std::net::SocketAddr;
use std::sync::Arc;

use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::json;
use wafi_core::config::Config;
use wafi_core::ext::Gateway;
use wafi_gateway::{Settings, build};

use crate::site_sso::{Provider, upstream};

async fn gateway(idp: &Provider, up: SocketAddr, keys: Arc<KeyStore>) -> SocketAddr {
    wafi_gateway::install();
    let b = &idp.base;
    let config = Config::parse(&format!(
        r#"
admin_token_file = "/unused"

[[oauth]]
name = "idp"
issuer = "{b}"
jwks_url = "{b}/keys"
audiences = ["wafi"]

[[sites]]
name = "app"
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://{up}"]

  [[sites.routes]]
  path = "/admin"
  upstreams = ["http://{up}"]

  [sites.auth]
  [sites.auth.routes."/admin"]
  api_keys = false
  require_roles = ["admin"]
"#
    ))
    .unwrap();
    config.validate().unwrap();
    let gw: Arc<Gateway> = build(Settings::from_config(config, keys).unwrap()).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let app = gw.app.clone();
    tokio::spawn(async move {
        wafi_core::edge::serve_public(app, wafi_core::public_service(gw), listener, None, stopped)
            .await
            .unwrap()
    });
    addr
}

#[tokio::test]
async fn a_route_narrows_who_the_site_accepts() {
    let idp = Provider::start().await;
    let token = |roles: &[&str]| {
        let now = wafi_common::util::unix_now() as i64;
        let claims = json!({"iss": idp.base, "aud": "wafi", "sub": "ann",
            "roles": roles, "iat": now, "exp": now + 600});
        idp.key
            .sign("ES256", json!({"typ": "JWT", "kid": "k"}), &claims)
            .unwrap()
    };
    let (user, admin) = (token(&["user"]), token(&["admin"]));
    let (entry, key) = new_key("probe", 60, 1000, 4, None);
    let gw = gateway(&idp, upstream().await, KeyStore::from_entries(vec![entry])).await;
    let client = reqwest::Client::new();
    let status = |path: &'static str, bearer: Option<String>| {
        let mut request = client
            .get(format!("http://{gw}{path}"))
            .header("host", "app.test");
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        async move { request.send().await.unwrap().status().as_u16() }
    };
    for path in ["/", "/other"] {
        assert_eq!(status(path, Some(user.clone())).await, 200, "{path}");
        assert_eq!(status(path, Some(key.clone())).await, 200, "{path}");
    }
    for path in ["/admin", "/admin/users", "/%61dmin/users", "/x/../admin"] {
        assert_eq!(status(path, None).await, 401, "{path}");
        assert_eq!(status(path, Some(user.clone())).await, 403, "{path}");
        assert_eq!(status(path, Some(key.clone())).await, 401, "{path}");
        assert_eq!(status(path, Some(admin.clone())).await, 200, "{path}");
    }
}
