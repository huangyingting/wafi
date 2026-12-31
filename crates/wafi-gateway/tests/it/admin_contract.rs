//! Replacing a site's OpenAPI contract through the admin API
//! (`PUT /admin/v1/api/contract?site=`): only the admin (or a security
//! admin) may, and what is uploaded cannot hurt the gateway: oversized,
//! alias-bomb, deeply nested or non-OpenAPI documents are refused quickly
//! and the contract in force stays; a valid one takes effect at once.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use wafi_auth::keys::KeyStore;
use wafi_common::json::Value;
use wafi_common::scratch::Scratch;
use wafi_core::admin_router;
use wafi_core::config::{Config, SecurityConfig, Site, SiteKind};
use wafi_gateway::{Settings, build};

const TOKEN: &str = "admin-token";

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

struct Admin {
    url: String,
    _dir: Scratch,
    http: reqwest::Client,
}

async fn admin() -> Admin {
    let dir = Scratch::dir("wafi-admin-contract");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        "[sites.app.api]\ndiscover = true\n",
    )
    .unwrap();
    let config = Config {
        sites: vec![Site {
            name: "app".into(),
            hosts: vec!["app.test".into()],
            kind: SiteKind::proxy(),
            upstreams: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        }],
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: Some(dir.join("audit.jsonl")),
            state_dir: Some(dir.join("state")),
            redis: None,
            exporters: vec![],
            redact: Default::default(),
            policy_channel: Default::default(),
        },
        ..Config::default()
    };
    let mut settings = Settings::new(config, KeyStore::from_entries(vec![]));
    settings.admin_token = TOKEN.into();
    let gw = build(settings).unwrap();
    gw.spawn_tasks();
    Admin {
        url: format!("http://{}", serve(admin_router(gw.clone())).await),
        _dir: dir,
        http: reqwest::Client::new(),
    }
}

impl Admin {
    async fn put(&self, site: &str, body: String, token: Option<&str>) -> (u16, Value, Duration) {
        let started = Instant::now();
        let mut req = self
            .http
            .put(format!("{}/admin/v1/api/contract?site={site}", self.url))
            .body(body);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        let text = r.text().await.unwrap_or_default();
        (
            status,
            wafi_common::json::from_str(&text).unwrap_or(Value::Null),
            started.elapsed(),
        )
    }

    async fn contract(&self) -> Value {
        let r = self
            .http
            .get(format!("{}/admin/v1/api/contract?site=app", self.url))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        r.json().await.unwrap_or(Value::Null)
    }
}

const CONTRACT: &str = r#"openapi: 3.0.3
info:
  title: shop
  version: "1"
paths:
  /orders/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
      responses:
        "200":
          description: ok
"#;

#[tokio::test]
async fn only_admins_replace_the_contract() {
    let a = admin().await;
    for token in [None, Some("wrong"), Some("")] {
        let (status, ..) = a.put("app", CONTRACT.into(), token).await;
        assert_eq!(status, 401, "{token:?}");
    }
    let (status, answer, _) = a.put("app", CONTRACT.into(), Some(TOKEN)).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["operations"], 1);
    assert!(a.contract().await.to_string().contains("/orders/{id}"));
    // A site without API protection, or none at all.
    for site in ["nope", "", "app%00"] {
        let (status, ..) = a.put(site, CONTRACT.into(), Some(TOKEN)).await;
        assert!((400..500).contains(&status), "{site}: {status}");
    }
}

#[tokio::test]
async fn hostile_documents_are_refused_and_the_contract_stays() {
    let a = admin().await;
    assert_eq!(a.put("app", CONTRACT.into(), Some(TOKEN)).await.0, 200);
    let before = a.contract().await;

    let mut laughs = String::from(
        "a: &a [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n",
    );
    for i in 1..12 {
        let prev = (b'a' + (i - 1) as u8) as char;
        let name = (b'a' + i as u8) as char;
        laughs.push_str(&format!("{name}: &{name} [*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev}]\n"));
    }
    let deep_yaml = format!(
        "openapi: 3.0.3\nx: {}1{}\n",
        "[".repeat(20_000),
        "]".repeat(20_000)
    );
    let deep_json = format!(
        "{{\"openapi\":\"3.0.3\",\"x\":{}1{}}}",
        "[".repeat(20_000),
        "]".repeat(20_000)
    );
    let cases: Vec<(&str, String)> = vec![
        (
            "more than 4 MiB",
            format!("{CONTRACT}x-pad: \"{}\"\n", "x".repeat(4 * 1024 * 1024)),
        ),
        ("a YAML alias bomb", laughs),
        ("deep YAML nesting", deep_yaml),
        ("deep JSON nesting", deep_json),
        ("not a mapping", "[1, 2, 3]".into()),
        (
            "Swagger 2.0",
            "swagger: \"2.0\"\ninfo: {title: t, version: \"1\"}\npaths: {}\n".into(),
        ),
        ("broken JSON", "{\"openapi\": \"3.0.3\", \"paths\": ".into()),
        ("broken YAML", "openapi: 3.0.3\npaths:\n  /a: [\n".into()),
        (
            "paths of the wrong type",
            "openapi: 3.0.3\ninfo: {title: t, version: \"1\"}\npaths: 7\n".into(),
        ),
        ("empty", String::new()),
    ];
    for (what, body) in cases {
        let (status, answer, took) = a.put("app", body, Some(TOKEN)).await;
        assert!((400..500).contains(&status), "{what}: {status} {answer}");
        assert!(took < Duration::from_secs(5), "{what}: took {took:?}");
        assert_eq!(a.contract().await, before, "{what}: the contract changed");
    }
}
