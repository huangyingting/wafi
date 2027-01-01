//! Active health checks of pool nodes (`[pool_health_check]`): each ready node
//! is asked `GET <path>` on a schedule, and one that fails `fails` times in a
//! row is taken only when no other is left, until `passes` probes succeed.

use std::sync::{Arc, Weak};
use std::time::Duration;

use wafi_http::client::Client;

use crate::Llm;
use crate::config::PoolHealthCheck;
use crate::nodes::NodeRuntime;

/// Nodes probed at the same time.
const CONCURRENT_PROBES: usize = 32;

async fn answers(client: &Client, url: String, key: Option<&str>) -> bool {
    let mut request = client.get(url);
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    request
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}

/// Probe every ready node once. Returns the nodes that did not answer.
pub async fn probe_all(
    client: &Client,
    nodes: Vec<Arc<NodeRuntime>>,
    key: Option<&str>,
    check: &PoolHealthCheck,
) -> Vec<Arc<NodeRuntime>> {
    let timeout = Duration::from_millis(check.timeout_ms);
    let mut nodes: Vec<_> = nodes.into_iter().filter(|n| n.is_ready()).collect();
    let mut failed = Vec::new();
    while !nodes.is_empty() {
        let batch = nodes.split_off(nodes.len().saturating_sub(CONCURRENT_PROBES));
        let probes = batch.into_iter().map(|node| async move {
            let url = format!("{}{}", node.base_url, check.path);
            let ok = tokio::time::timeout(timeout, answers(client, url, key))
                .await
                .unwrap_or(false);
            (node, ok)
        });
        for (node, ok) in wafi_common::future::join_all(probes).await {
            node.probed(ok, check.fails, check.passes);
            if !ok {
                failed.push(node);
            }
        }
    }
    failed
}

/// Probe the nodes every `interval_ms` while the gateway lives.
pub(crate) async fn poll(llm: Weak<Llm>, check: PoolHealthCheck) {
    let mut tick = tokio::time::interval(Duration::from_millis(check.interval_ms));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(llm) = llm.upgrade() else {
            return;
        };
        let failed = probe_all(
            &llm.app.client,
            llm.nodes.nodes(),
            llm.backend_key.as_deref(),
            &check,
        )
        .await;
        for node in failed {
            llm.metrics
                .node_probe_failures
                .with_label_values(&[node.id.as_str()])
                .inc();
        }
    }
}
