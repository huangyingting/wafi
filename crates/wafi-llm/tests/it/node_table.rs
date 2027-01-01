//! The node table the controller pushes (`PUT /admin/v1/nodes`) and the
//! copy the gateway keeps on disk: a table with one unsafe backend is
//! refused whole, an older table never replaces a newer one, nodes cannot
//! pose as configured static backends, and a saved table that is corrupt
//! or unsafe is not restored.

use std::sync::Arc;

use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::Extension;
use wafi_http::Body;
use wafi_http::router::Router;
use wafi_http_types::Request;
use wafi_llm::Llm;
use wafi_llm::config::LlmConfig;

fn llm(config: LlmConfig) -> Arc<Llm> {
    let app_config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
    let app = App::new(app_config, "admin-test-secret".into()).unwrap();
    Llm::new(app, config, None).unwrap()
}

async fn call(routes: &Router, method: &str, body: Option<String>) -> (u16, Value) {
    let mut req = Request::builder().method(method).uri("/admin/v1/nodes");
    if body.is_some() {
        req = req.header("content-type", "application/json");
    }
    let response = routes
        .clone()
        .oneshot(
            req.body(body.map(Body::from).unwrap_or_else(Body::empty))
                .unwrap(),
        )
        .await;
    let status = response.status().as_u16();
    let bytes = wafi_http::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn node(id: &str, url: &str) -> Value {
    json!({"id": id, "region": "sea", "model": "m", "base_url": url, "state": "ready"})
}

fn table(version: u64, nodes: Vec<Value>) -> Option<String> {
    Some(json!({"version": version, "nodes": nodes}).to_string())
}

fn ids(listing: &Value) -> Vec<String> {
    listing["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn an_unsafe_node_refuses_the_whole_table() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-llm-nodes");
    std::fs::create_dir_all(&dir).unwrap();
    let saved = dir.join("nodes.json");
    let config = LlmConfig {
        node_table_file: Some(saved.clone()),
        ..Default::default()
    };
    let gw = llm(config.clone());
    let routes = gw.admin_routes().unwrap();
    let good = vec![
        node("n1", "http://10.1.0.4:8000"),
        node("n2", "https://node2.example.com"),
    ];
    assert_eq!(call(&routes, "PUT", table(5, good.clone())).await.0, 200);
    let (status, listing) = call(&routes, "GET", None).await;
    assert_eq!(status, 200);
    assert_eq!(listing["version"], 5);
    assert_eq!(ids(&listing), ["n1", "n2"]);

    // One unsafe backend among good ones: nothing of the table is taken.
    for bad in [
        "http://169.254.169.254",
        "http://[fd00:ec2::254]",
        "http://metadata.google.internal",
        "http://user:pw@10.1.0.4:8000",
        "http://10.1.0.4:8000/v1",
        "http://10.1.0.4:8000?x=1",
        "http://10.1.0.4:0",
        "file:///etc/passwd",
        "gopher://10.1.0.4:70",
        "http://0.0.0.0:8000",
        "not a url",
    ] {
        let mut nodes = good.clone();
        nodes.push(node("evil", bad));
        let (status, answer) = call(&routes, "PUT", table(6, nodes)).await;
        assert_eq!(status, 400, "{bad}: {answer}");
        assert_eq!(answer["error"], "invalid_node");
        assert_eq!(answer["node_id"], "evil");
    }
    for (id, model) in [("", "m"), ("n3", "")] {
        let mut nodes = good.clone();
        nodes.push(json!({"id": id, "region": "r", "model": model, "base_url": "http://10.1.0.5", "state": "ready"}));
        assert_eq!(call(&routes, "PUT", table(6, nodes)).await.0, 400);
    }
    let (_, listing) = call(&routes, "GET", None).await;
    assert_eq!(
        (listing["version"].as_u64(), ids(&listing)),
        (Some(5), vec!["n1".into(), "n2".into()])
    );

    // Older tables never replace a newer one.
    let (status, answer) = call(
        &routes,
        "PUT",
        table(4, vec![node("old", "http://10.9.9.9")]),
    )
    .await;
    assert_eq!((status, answer["current"].as_u64()), (409, Some(5)));
    // Malformed tables are refused by the extractor.
    for body in [
        "{",
        "{\"version\": -1, \"nodes\": []}",
        "{\"version\": 7}",
        "[]",
    ] {
        let status = call(&routes, "PUT", Some(body.to_string())).await.0;
        assert!((400..500).contains(&status), "{body}: {status}");
    }

    // The accepted table was saved; a restarted gateway serves it.
    let restarted = llm(config.clone());
    let (_, listing) = call(&restarted.admin_routes().unwrap(), "GET", None).await;
    assert_eq!(ids(&listing), ["n1", "n2"]);

    // A saved table that is corrupt, or holds an unsafe node (edited on
    // disk), is not restored.
    for content in [
        "{ not json".to_string(),
        json!({"version": 9, "nodes": [node("evil", "http://169.254.169.254")]}).to_string(),
    ] {
        std::fs::write(&saved, content).unwrap();
        let restarted = llm(config.clone());
        let (_, listing) = call(&restarted.admin_routes().unwrap(), "GET", None).await;
        assert!(ids(&listing).is_empty(), "{listing}");
    }
}

#[tokio::test]
async fn pushed_nodes_cannot_pose_as_static_backends() {
    let config: LlmConfig =
        toml::from_str("[[pools]]\nname = \"local\"\nbackends = [\"http://10.2.0.1:8000\"]\n")
            .unwrap();
    let gw = llm(config);
    let routes = gw.admin_routes().unwrap();
    let (_, before) = call(&routes, "GET", None).await;
    let static_ids = ids(&before);
    assert_eq!(static_ids.len(), 1);
    assert!(static_ids[0].starts_with("static:"), "{static_ids:?}");
    // A pushed node with a static ID (and an unsafe URL) is ignored, the
    // configured one kept as it was.
    let pushed = vec![
        json!({"id": static_ids[0], "region": "x", "model": "local", "base_url": "http://169.254.169.254", "state": "ready"}),
        node("n1", "http://10.1.0.4:8000"),
    ];
    assert_eq!(call(&routes, "PUT", table(1, pushed)).await.0, 200);
    let (_, after) = call(&routes, "GET", None).await;
    let nodes = after["nodes"].as_array().unwrap();
    let static_node = nodes.iter().find(|n| n["id"] == static_ids[0]).unwrap();
    assert_eq!(static_node["base_url"], "http://10.2.0.1:8000");
    assert_eq!(nodes.len(), 2);
}
