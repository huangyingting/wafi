//! The node table of the dynamic backend pool API: the gateway's routable
//! LLM backends ("nodes"), set at run time by an orchestrator through
//! `PUT /admin/v1/nodes` on the admin listener (`docs/gateway.md`,
//! "Dynamic backend pool API"). spotkeeper, a manager of Azure Spot VM
//! capacity, is one such orchestrator; these types are the JSON contract,
//! and clients keep their own copy of it.

use serde::{Deserialize, Serialize};

/// How the gateway may use a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteState {
    /// Accepts new requests.
    Ready,
    /// Finishing in-flight requests only (the orchestrator is taking it
    /// away, for example after an eviction notice).
    Draining,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayNode {
    pub id: String,
    pub region: String,
    pub model: String,
    /// Base URL of the OpenAI-compatible backend, without the `/v1` suffix.
    pub base_url: String,
    pub state: RouteState,
}

/// The complete set of routable nodes. The orchestrator always sends the
/// whole table; the gateway rejects versions older than the one it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTable {
    pub version: u64,
    pub nodes: Vec<GatewayNode>,
}
