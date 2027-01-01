//! The admin API's feeds for the XDP guard: `ip_sets/{name}` (an
//! `[ip_sets]` entry as CIDR blocks) and `geo_networks` (the networks of
//! countries and ASNs from the geo databases). Only the admin may read
//! them; names and query values are taken strictly; what comes back is
//! valid, merged CIDR blocks.

use std::net::SocketAddr;
use std::path::PathBuf;

use wafi_auth::keys::KeyStore;
use wafi_common::json::Value;
use wafi_common::scratch::Scratch;
use wafi_core::admin_router;
use wafi_core::config::{Config, SecurityConfig};
use wafi_gateway::{Settings, build};

const TOKEN: &str = "admin-token";

/// maxmind/MaxMind-DB's test databases. Without them the test skips, or
/// fails in strict mode.
fn maxmind() -> Option<PathBuf> {
    let root = wafi_common::test_env::require("WAFI_TEST_DATA")?;
    let dir = PathBuf::from(root).join("maxmind-db/test-data");
    if !dir.is_dir() {
        wafi_common::test_env::missing(&format!("no {}", dir.display()));
        return None;
    }
    Some(dir)
}

async fn admin(geo: &str) -> (String, Scratch) {
    let dir = Scratch::dir("wafi-admin-feeds");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        format!(
            "[ip_sets.office]\naddresses = [\"203.0.113.0/25\", \"203.0.113.128/25\", \"198.51.100.7\", \"2001:db8::/32\"]\n{geo}"
        ),
    )
    .unwrap();
    let config = Config {
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: None,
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let router = admin_router(gw);
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), dir)
}

async fn get(base: &str, path: &str, token: Option<&str>) -> (u16, Value) {
    let mut req = reqwest::Client::new().get(format!("{base}{path}"));
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let r = req.send().await.unwrap();
    let status = r.status().as_u16();
    let text = r.text().await.unwrap_or_default();
    (
        status,
        wafi_common::json::from_str(&text).unwrap_or(Value::Null),
    )
}

fn cidrs(v: &Value) -> Vec<String> {
    v["cidrs"]
        .as_array()
        .map(|a| a.iter().map(|c| c.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn ip_sets_are_served_to_the_admin_as_merged_cidrs() {
    let (base, _dir) = admin("").await;
    for token in [None, Some("wrong"), Some("")] {
        assert_eq!(
            get(&base, "/admin/v1/security/ip_sets/office", token)
                .await
                .0,
            401,
            "{token:?}"
        );
        assert_eq!(
            get(&base, "/admin/v1/security/geo_networks?asns=1", token)
                .await
                .0,
            401,
            "{token:?}"
        );
    }
    let (status, set) = get(&base, "/admin/v1/security/ip_sets/office", Some(TOKEN)).await;
    assert_eq!(status, 200);
    let mut got = cidrs(&set);
    got.sort();
    assert_eq!(
        got,
        ["198.51.100.7/32", "2001:db8::/32", "203.0.113.0/24"],
        "{set}"
    );
    for name in ["nope", "office%00", "..%2foffice", "OFFICE", "office%20"] {
        let (status, _) = get(
            &base,
            &format!("/admin/v1/security/ip_sets/{name}"),
            Some(TOKEN),
        )
        .await;
        assert!((400..500).contains(&status), "{name}: {status}");
    }
}

#[tokio::test]
async fn geo_networks_take_strict_queries() {
    let (base, _dir) = admin("").await;
    for query in [
        "asns=abc",
        "asns=1,-2",
        "asns=99999999999",
        "asns=1;2",
        "asns=0x10",
    ] {
        let (status, _) = get(
            &base,
            &format!("/admin/v1/security/geo_networks?{query}"),
            Some(TOKEN),
        )
        .await;
        assert_eq!(status, 400, "{query}");
    }
    // Without the databases a lookup is a conflict, not an empty answer.
    for query in ["countries=GB", "asns=1221"] {
        let (status, _) = get(
            &base,
            &format!("/admin/v1/security/geo_networks?{query}"),
            Some(TOKEN),
        )
        .await;
        assert_eq!(status, 409, "{query}");
    }
    // Nothing asked: nothing answered.
    let (status, body) = get(&base, "/admin/v1/security/geo_networks", Some(TOKEN)).await;
    assert_eq!((status, cidrs(&body).len()), (200, 0));
}

#[tokio::test]
async fn geo_networks_come_from_the_databases() {
    let Some(data) = maxmind() else {
        return;
    };
    let geo = format!(
        "[geo]\ncountry_database = \"{}\"\nasn_database = \"{}\"\n",
        data.join("GeoIP2-Country-Test.mmdb").display(),
        data.join("GeoLite2-ASN-Test.mmdb").display()
    );
    let (base, _dir) = admin(&geo).await;
    for query in [
        "countries=GB",
        "countries=gb",
        "countries=%20GB%20,",
        "asns=1221",
    ] {
        let (status, body) = get(
            &base,
            &format!("/admin/v1/security/geo_networks?{query}"),
            Some(TOKEN),
        )
        .await;
        assert_eq!(status, 200, "{query}");
        let found = cidrs(&body);
        assert!(!found.is_empty(), "{query}: {body}");
        for c in &found {
            assert!(
                c.parse::<wafi_common::cidr::IpNet>().is_ok(),
                "{query}: {c}"
            );
        }
    }
    let (status, body) = get(
        &base,
        "/admin/v1/security/geo_networks?countries=XX,ZZ",
        Some(TOKEN),
    )
    .await;
    assert_eq!((status, cidrs(&body).len()), (200, 0));
}
