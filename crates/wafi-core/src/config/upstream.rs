//! Upstreams: credentials sent to them, TLS to them, health checks,
//! timeouts, circuit breaking and the connection pool.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::ensure;
use serde::Deserialize;

/// Credentials the gateway sends to upstreams, in place of whatever the
/// client sent in that header (Envoy's credential injector, nginx's
/// `proxy_set_header Authorization`). Secrets come from files, re-read when
/// they change.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpstreamAuth {
    /// A static key or token.
    ApiKey {
        key_file: PathBuf,
        /// The header it goes in.
        #[serde(default = "default_credential_header")]
        header: String,
        /// Put before the key with a space; `Bearer` by default in
        /// `Authorization`, nothing elsewhere. `""` for the bare key.
        scheme: Option<String>,
    },
    /// OAuth 2.0 client credentials grant (RFC 6749 §4.4): the gateway gets
    /// an access token from `token_url`, caches it, renews it before it
    /// expires, and sends it as `Authorization: Bearer`.
    Oauth {
        token_url: String,
        client_id: String,
        /// `client_secret_basic` and `client_secret_post`.
        client_secret_file: Option<PathBuf>,
        /// Space-separated scopes.
        scope: Option<String>,
        /// More form parameters of the token request (`audience` for
        /// Auth0, `resource` for Entra v1 endpoints, ...).
        #[serde(default)]
        params: BTreeMap<String, String>,
        /// How the client authenticates to the token endpoint:
        /// `client_secret_basic` (HTTP Basic, the RFC's default),
        /// `client_secret_post` (in the form), or `private_key_jwt` (a JWT
        /// signed with `private_key_file`, RFC 7523; no shared secret).
        #[serde(default)]
        client_auth: ClientAuth,
        /// `private_key_jwt`: the signing key (PEM: PKCS#8, PKCS#1 RSA or
        /// SEC1 EC), re-read when it changes.
        private_key_file: Option<PathBuf>,
        /// `private_key_jwt`: the key's certificate; its thumbprints go in
        /// the JWT header (`x5t`, `x5t#S256`), as Microsoft Entra ID needs.
        certificate_file: Option<PathBuf>,
        /// `private_key_jwt`: `kid` in the JWT header.
        key_id: Option<String>,
        /// `private_key_jwt`: RS256 (RSA keys), ES256 (P-256), ES384
        /// (P-384) or EdDSA (Ed25519) by default; PS256 and others on
        /// request.
        signing_alg: Option<String>,
        /// `private_key_jwt`: the JWT's audience; the token endpoint by
        /// default (Auth0 wants its issuer URL).
        assertion_audience: Option<String>,
        /// Sender-constrained tokens (DPoP, RFC 9449): each token is bound
        /// to a key of the gateway, and every request carries a proof
        /// signed with it, so a stolen token is useless elsewhere.
        #[serde(default)]
        dpop: bool,
    },
    /// An Entra token of the VM's managed identity for `resource` (Azure
    /// services, apps behind Entra), as `Authorization: Bearer`.
    ManagedIdentity {
        resource: String,
        /// A user-assigned identity.
        client_id: Option<String>,
    },
}

/// `upstream_tls` of a TCP proxy: on or off, or with settings.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum TcpUpstreamTls {
    On(bool),
    With(UpstreamTls),
}

impl Default for TcpUpstreamTls {
    fn default() -> Self {
        Self::On(false)
    }
}

impl UpstreamTls {
    pub(super) fn check(&self) -> anyhow::Result<()> {
        ensure!(
            self.cert_file.is_some() == self.key_file.is_some(),
            "upstream_tls: cert_file and key_file go together"
        );
        ensure!(
            self.cert_file.is_some() || self.ca_file.is_some(),
            "upstream_tls: set cert_file and key_file, ca_file, or both"
        );
        for file in [&self.cert_file, &self.key_file, &self.ca_file]
            .into_iter()
            .flatten()
        {
            ensure!(
                file.is_file(),
                "upstream_tls: {} is not a file",
                file.display()
            );
        }
        Ok(())
    }
}

impl TcpUpstreamTls {
    pub fn enabled(&self) -> bool {
        matches!(self, Self::On(true) | Self::With(_))
    }

    pub fn settings(&self) -> Option<&UpstreamTls> {
        match self {
            Self::With(tls) => Some(tls),
            Self::On(_) => None,
        }
    }
}

fn default_credential_header() -> String {
    "authorization".into()
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    #[default]
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
}

/// Algorithms `private_key_jwt` signs with.
pub const SIGNING_ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// TLS to `https://` upstreams beyond the defaults (the system's roots, no
/// client certificate): nginx's `proxy_ssl_certificate` and
/// `proxy_ssl_trusted_certificate`, Caddy's `tls_client_auth` and
/// `tls_trusted_ca_certs`. Read at start and on reload.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// Client certificate (PEM, with its chain) and key (mutual TLS).
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// CA certificates (PEM) trusted for the upstreams' certificates,
    /// instead of the system's roots (a private CA).
    pub ca_file: Option<PathBuf>,
}

/// `discovery`: every address of each upstream's name is an upstream of its
/// own, looked up again as the records expire (`crate::discovery`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Discovery {
    /// Bounds on the wait between lookups, around the records' TTL.
    pub min_refresh_secs: u64,
    pub max_refresh_secs: u64,
    /// Addresses used per name.
    pub max_addresses: usize,
    /// How long the addresses found last are kept while lookups fail.
    pub max_stale_secs: u64,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            min_refresh_secs: 5,
            max_refresh_secs: 300,
            max_addresses: 32,
            max_stale_secs: 3600,
        }
    }
}

impl Discovery {
    pub(super) fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.min_refresh_secs >= 1 && self.max_refresh_secs >= self.min_refresh_secs,
            "discovery: 1 <= min_refresh_secs <= max_refresh_secs"
        );
        anyhow::ensure!(
            (1..=256).contains(&self.max_addresses),
            "discovery.max_addresses: 1 to 256"
        );
        Ok(())
    }
}

/// What an active health check asks an upstream.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthProtocol {
    /// GET `path`: a 2xx or 3xx passes.
    Http,
    /// `grpc.health.v1.Health/Check` of `service` over HTTP/2: `SERVING`
    /// passes.
    Grpc,
}

/// Active health checks of a proxy site's upstreams.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// Default: `grpc` for a gRPC site's check without a `path`, `http`
    /// otherwise.
    #[serde(rename = "type")]
    pub protocol: Option<HealthProtocol>,
    /// HTTP checks: requested with GET on every upstream (default `/`).
    pub path: Option<String>,
    /// gRPC checks: the service asked about (empty: the server).
    #[serde(default)]
    pub service: String,
    /// HTTP checks: the statuses that pass (default: any 2xx or 3xx).
    #[serde(default)]
    pub expected_status: Vec<u16>,
    #[serde(default = "default_health_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_health_timeout")]
    pub timeout_ms: u64,
    /// Consecutive failures that take an upstream out.
    #[serde(default = "default_health_count")]
    pub fails: u32,
    /// Consecutive successes that bring it back.
    #[serde(default = "default_health_count")]
    pub passes: u32,
}

impl HealthCheck {
    /// What is asked, for a site that forwards gRPC (`grpc_site`) or not:
    /// what `type` says; else a gRPC site whose check names no `path` is
    /// asked the health protocol.
    pub fn protocol(&self, grpc_site: bool) -> HealthProtocol {
        self.protocol
            .unwrap_or(if grpc_site && self.path.is_none() {
                HealthProtocol::Grpc
            } else {
                HealthProtocol::Http
            })
    }

    /// What an HTTP check asks for.
    pub fn path(&self) -> &str {
        self.path.as_deref().unwrap_or("/")
    }

    pub(super) fn check(&self, grpc_site: bool) -> anyhow::Result<()> {
        ensure!(
            self.path().starts_with('/'),
            "health_check.path must start with /"
        );
        ensure!(
            self.interval_secs >= 1,
            "health_check.interval_secs must be at least 1"
        );
        ensure!(
            self.fails >= 1 && self.passes >= 1,
            "health_check fails and passes must be at least 1"
        );
        match self.protocol(grpc_site) {
            HealthProtocol::Grpc => {
                ensure!(grpc_site, "health_check type \"grpc\" needs grpc = true");
                ensure!(
                    self.path() == "/",
                    "health_check.path is for HTTP checks: type = \"grpc\" takes none"
                );
                ensure!(
                    self.service.len() <= 256,
                    "health_check.service is at most 256 bytes"
                );
                ensure!(
                    self.expected_status.is_empty(),
                    "health_check.expected_status is for HTTP checks"
                );
            }
            HealthProtocol::Http => {
                ensure!(
                    self.service.is_empty(),
                    "health_check.service is for gRPC checks"
                );
                ensure!(
                    self.expected_status.len() <= 64
                        && self.expected_status.iter().all(|s| (200..=599).contains(s)),
                    "health_check.expected_status: at most 64 statuses from 200 to 599"
                );
            }
        }
        Ok(())
    }
}

fn default_health_interval() -> u64 {
    10
}
fn default_health_timeout() -> u64 {
    2_000
}
fn default_health_count() -> u32 {
    2
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub connect_ms: u64,
    /// Until response headers and, for streams, the first chunk arrive.
    pub first_byte_ms: u64,
    /// Longest silence between stream chunks (`0` = disabled).
    pub idle_ms: u64,
    /// Hard wall-clock deadline for an entire proxied request (`0` = disabled).
    pub total_ms: u64,
    /// Maximum time to write a request body to an upstream (`0` = disabled).
    pub write_ms: u64,
    /// At shutdown or reload: how long the requests and streams in flight
    /// may go on before their connections are closed. Clients that have
    /// sent nothing are closed at once; connections waiting for a request
    /// (idle keep-alive, a handshake under way) after a 2 s grace (or this,
    /// if shorter). Global only.
    pub shutdown_drain_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: 3_000,
            first_byte_ms: 60_000,
            idle_ms: 60_000,
            total_ms: 1_800_000,
            write_ms: 0,
            shutdown_drain_ms: 30_000,
        }
    }
}

impl Timeouts {
    pub fn connect(&self) -> Duration {
        Duration::from_millis(self.connect_ms)
    }
    pub fn first_byte(&self) -> Duration {
        Duration::from_millis(self.first_byte_ms)
    }
    pub fn idle(&self) -> Duration {
        Duration::from_millis(self.idle_ms)
    }
    pub fn idle_opt(&self) -> Option<Duration> {
        (self.idle_ms > 0).then(|| Duration::from_millis(self.idle_ms))
    }
    pub fn total(&self) -> Duration {
        Duration::from_millis(self.total_ms)
    }
    pub fn total_opt(&self) -> Option<Duration> {
        (self.total_ms > 0).then(|| Duration::from_millis(self.total_ms))
    }
    pub fn write_opt(&self) -> Option<Duration> {
        (self.write_ms > 0).then(|| Duration::from_millis(self.write_ms))
    }
    pub fn shutdown_drain(&self) -> Duration {
        Duration::from_millis(self.shutdown_drain_ms)
    }
}

/// Passive circuit breaking and outlier eviction for upstreams.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Circuit {
    /// How long an ejected upstream stays out of rotation.
    pub open_ms: u64,
    /// Consecutive transport/timeout failures required before tripping the
    /// circuit (`1` trips immediately on the first error).
    pub consecutive_failures: u32,
    /// Consecutive 502/503/504 upstream responses required before tripping
    /// (`0` disables 5xx-only passive ejection unless retried).
    pub consecutive_5xx: u32,
    /// Maximum percentage of a route's upstreams that may be ejected at once
    /// (`0..=100`; e.g. `50` keeps at least half the pool serving during
    /// partial outages).
    pub max_ejection_percent: u8,
    /// Gradual traffic ramp-up window after an ejected upstream recovers
    /// (`0` = immediate full weight).
    pub slow_start_ms: u64,
}

impl Default for Circuit {
    fn default() -> Self {
        Self {
            open_ms: 10_000,
            consecutive_failures: 1,
            consecutive_5xx: 0,
            max_ejection_percent: 100,
            slow_start_ms: 0,
        }
    }
}

impl Circuit {
    /// True when only legacy 1-failure trip semantics are active (keeps the
    /// zero-overhead reverse-proxy fast path active).
    #[inline]
    pub fn is_simple(&self) -> bool {
        self.consecutive_failures <= 1
            && self.consecutive_5xx == 0
            && self.max_ejection_percent >= 100
            && self.slow_start_ms == 0
    }
}

/// Upstream HTTP/1.1 connection pool lifecycle and TCP liveness settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamPoolConfig {
    /// Evict idle pooled upstream connections after this many milliseconds.
    pub idle_timeout_ms: u64,
    /// Maximum idle connections retained per upstream origin per worker thread.
    pub max_idle_per_origin: usize,
    /// Maximum wall-clock lifetime of a pooled upstream connection (`0` = unlimited).
    pub max_lifetime_ms: u64,
    /// TCP keepalive idle probe time on upstream sockets (`0` = OS default).
    pub tcp_keepalive_ms: u64,
    /// Linux `TCP_USER_TIMEOUT` on upstream sockets (`0` = OS default).
    pub tcp_user_timeout_ms: u64,
    /// How long a request waits for an upstream that refuses, resets or does
    /// not answer its connection (nothing was sent, so any method may wait):
    /// the connection is tried again with backoff until this much time has
    /// passed. Covers an upstream restarting; a dead one still fails after
    /// it. `0` fails at once, as before.
    pub connect_patience_ms: u64,
}

impl Default for UpstreamPoolConfig {
    fn default() -> Self {
        Self {
            idle_timeout_ms: 90_000,
            max_idle_per_origin: 1024,
            max_lifetime_ms: 300_000,
            tcp_keepalive_ms: 60_000,
            tcp_user_timeout_ms: 30_000,
            connect_patience_ms: 5_000,
        }
    }
}

impl UpstreamPoolConfig {
    pub fn policy(&self) -> crate::upstream_pool::PoolPolicy {
        crate::upstream_pool::PoolPolicy {
            idle_timeout: Duration::from_millis(self.idle_timeout_ms),
            max_idle_per_origin: self.max_idle_per_origin,
            max_conn_lifetime: (self.max_lifetime_ms > 0)
                .then(|| Duration::from_millis(self.max_lifetime_ms)),
            tcp_keepalive: (self.tcp_keepalive_ms > 0)
                .then(|| Duration::from_millis(self.tcp_keepalive_ms)),
            tcp_user_timeout: (self.tcp_user_timeout_ms > 0)
                .then(|| Duration::from_millis(self.tcp_user_timeout_ms)),
            connect_patience: Duration::from_millis(self.connect_patience_ms),
        }
    }
}
