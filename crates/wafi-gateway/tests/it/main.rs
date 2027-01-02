//! wafi-gateway's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate").

/// Held for their whole run by the tests that point the gateway at a mock
/// Azure Instance Metadata Service: `WAFI_IMDS_ENDPOINT` is read on every
/// token fetch, and under `cargo test` these tests share one process.
static IMDS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

mod admin_auth;
mod admin_contract;
mod admin_tls;
mod admin_xdp_feeds;
mod api_response_inspection;
mod body_phase;
mod client_gone;
mod crs_update;
mod edge;
mod edge_security;
mod export;
mod failover;
mod grpc;
mod grpc_framing;
mod grpc_web;
mod h2_response_framing;
mod identity_headers;
mod llm_body_limits;
mod llm_cache;
mod llm_endpoints;
mod llm_guard;
mod modules;
mod plugins;
mod proxy;
mod proxying;
mod redis_replica;
mod refusal_page;
mod response_cache;
mod route_auth;
mod route_body_limit;
mod routing;
mod scopes;
mod security;
mod shared_state;
mod shipped;
mod shutdown;
mod site_sso;
mod sites;
mod udp_reload;
mod upstream_auth;
mod usage;
mod waf_reencode;
mod websocket_hostile;
