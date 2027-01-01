//! wafi-core's integration tests in one binary: one module per test file
//! (docs/development/testing.md, "One test binary per crate"). The
//! conformance runners (`tests/ext_*.rs`) are binaries of their own.

mod api_auth_schemes;
mod api_contract_responses;
mod api_security;
mod client_scripts;
mod client_uploads;
mod cve_rules;
mod dns_validation;
mod gateway_endpoints;
mod health;
mod http_redirect;
mod json_limits;
mod leaked;
mod logins;
mod mmdb_crafted;
mod mysql_policy;
mod operational_hardening;
mod overload;
mod postgres_policy;
mod protocols;
mod proxy_features;
mod proxy_refusals;
mod redis_limits;
mod redis_policy;
mod response_leaks;
mod schema_recursion;
mod security_invariants;
mod shared_bola;
mod slow_upstream_resilience;
mod starttls;
mod structured_bodies;
mod stuffing;
mod tap;
mod tcp;
mod udp;
mod work;
mod zstd_frames;
