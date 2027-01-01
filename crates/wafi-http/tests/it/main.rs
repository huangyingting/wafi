//! wafi-http's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate").

mod client;
mod cross_version;
mod h1_client_bodies;
mod h1_client_gone;
mod h1_response_framing;
mod h1_security;
mod h2_client;
mod h2_data_queues;
mod h2_server_security;
mod h3_response_framing;
mod h3_server;
mod router_catch_all;
mod router_security;
mod server_timers;
mod work;
