//! Layer-4 listeners: UDP and TCP proxies, their protocol inspectors'
//! policies, load balancing and TLS.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde::Deserialize;

use super::default_true;
use super::upstream::TcpUpstreamTls;

/// A UDP listener forwarding datagrams to upstreams.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpProxy {
    /// Names it in logs and metrics.
    pub name: String,
    pub listen: SocketAddr,
    /// `host:port`, in turn for new sessions.
    pub upstreams: Vec<String>,
    /// A session ends after this long without a datagram either way.
    #[serde(default = "default_udp_idle")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_udp_sessions")]
    pub max_sessions: usize,
    /// Sessions one source may hold (IPv6: per /64), so one client cannot
    /// take them all. (Forged sources are each their own: a full table
    /// closes the oldest session never continued after a reply.)
    #[serde(default = "default_udp_sessions_per_source")]
    pub max_sessions_per_source: usize,
    /// Datagrams per second from one source (IPv6: per /64); 0: no limit.
    #[serde(default)]
    pub packets_per_second_per_source: u32,
    /// Sources allowed (addresses, CIDR); everyone when empty.
    #[serde(default)]
    pub allow: Vec<String>,
    /// `raw` (default): datagrams as they are; `dns`: only DNS queries.
    #[serde(default)]
    pub protocol: UdpProtocol,
    /// With `protocol = "dns"`.
    #[serde(default)]
    pub dns: Option<DnsPolicy>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpProtocol {
    #[default]
    Raw,
    Dns,
}

/// What a `protocol = "dns"` listener limits.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsPolicy {
    /// Answer `ANY` queries `REFUSED` (zone transfers always are).
    pub refuse_any: bool,
    /// A larger reply is cut to a truncated one, so the client asks over
    /// TCP (0: no limit).
    pub max_response_bytes: u16,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            refuse_any: true,
            max_response_bytes: 1232,
        }
    }
}

fn default_udp_idle() -> u64 {
    60
}
fn default_udp_sessions() -> usize {
    100_000
}
fn default_udp_sessions_per_source() -> usize {
    64
}

/// A TCP listener forwarding connections to upstreams (layer 4).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpProxy {
    /// Names it in logs, metrics and hand-overs.
    pub name: String,
    pub listen: SocketAddr,
    /// `host:port`, in turn (round robin; the next when one refuses).
    #[serde(default)]
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub tls: TcpTls,
    /// `tls = "terminate"`: the names its certificate covers (from ACME,
    /// as for sites).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// `tls = "passthrough"`: upstreams by the name the client asks for
    /// (SNI; `*.example.com` matches one label); others go to `upstreams`.
    #[serde(default)]
    pub routes: BTreeMap<String, Vec<String>>,
    /// Connect to upstreams with TLS: `true` (checked against the
    /// system's roots), or the settings of sites' `upstream_tls` (client
    /// certificate, private CA).
    #[serde(default)]
    pub upstream_tls: TcpUpstreamTls,
    /// Send upstreams a PROXY protocol v2 header with the client address.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Accept an inbound PROXY protocol v1/v2 header from `edge.trusted_proxies`
    /// to recover the real client IP before allowlist, ban, SNI, or TLS stages.
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    /// Load-balancing policy across TCP upstreams (`round_robin`, `least_conn`,
    /// `ip_hash`, `first`). `least_conn` is recommended for long-lived DB/SSH.
    #[serde(default)]
    pub lb: TcpLbPolicy,
    /// `tls = "terminate"`: clients must present a certificate of
    /// `[client_certs]`.
    #[serde(default)]
    pub require_client_cert: bool,
    /// Clients allowed (addresses, CIDR); everyone when empty. Bans apply
    /// either way.
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default = "default_tcp_connections")]
    pub max_connections: usize,
    #[serde(default = "default_tcp_connections_per_ip")]
    pub max_connections_per_ip: usize,
    /// Per-upstream active connection bulkhead (`0` = unlimited). When one
    /// upstream reaches this cap, new connections spill to an idle peer.
    #[serde(default)]
    pub max_upstream_connections: usize,
    /// Per-IP new connection rate limit per minute (`0` = unlimited). Protects
    /// DB/SSH backends against connection storms and brute-force floods.
    #[serde(default)]
    pub connections_per_minute_per_ip: u32,
    #[serde(default = "default_tcp_connect_timeout")]
    pub connect_timeout_ms: u64,
    /// Maximum time to wait for a single write chunk to flush (`0` = disabled).
    /// Prevents slow-read clients or stalled upstreams from pinning sessions.
    #[serde(default = "default_tcp_write_timeout")]
    pub write_timeout_ms: u64,
    /// Silence in both directions after which a connection is closed.
    #[serde(default = "default_tcp_idle")]
    pub idle_timeout_secs: u64,
    /// Hard wall-clock cap on a single TCP session (`0` = unlimited). Defeats
    /// trickle keepalives and forces periodic re-authentication when needed.
    #[serde(default)]
    pub max_session_secs: u64,
    /// TCP keepalive idle probe interval on both client and upstream sockets
    /// (`0` = disabled). Reaps half-open dead peers promptly.
    #[serde(default = "default_tcp_keepalive")]
    pub tcp_keepalive_secs: u64,
    /// Linux `TCP_USER_TIMEOUT` on client and upstream sockets (`0` = disabled).
    #[serde(default = "default_tcp_user_timeout")]
    pub tcp_user_timeout_ms: u64,
    /// Passive circuit-breaker ejection window after consecutive upstream
    /// connect failures (`0` = disabled).
    #[serde(default = "default_tcp_circuit_open")]
    pub circuit_open_ms: u64,
    /// Consecutive connect failures required to eject a TCP upstream.
    #[serde(default = "default_tcp_circuit_failures")]
    pub circuit_consecutive_failures: u32,
    /// Per-direction relay buffer size in bytes (clamped to 4 KiB..256 KiB).
    #[serde(default = "default_tcp_relay_buffer")]
    pub relay_buffer_bytes: usize,
    /// After a reload or stop, how long open connections may go on
    /// (default: `[timeouts] shutdown_drain_ms`).
    #[serde(default)]
    pub drain_secs: Option<u64>,
    /// Protocol-aware L4.5 engine (`raw`, `postgres`, `mysql`, `redis`, `ssh`).
    /// `raw` (default) adds zero inspection overhead.
    #[serde(default)]
    pub protocol: TcpProtocol,
    /// Policy rules, allowlists, blocked commands, and slow-command thresholds
    /// applied when `protocol != "raw"`.
    #[serde(default)]
    pub protocol_policy: ProtocolPolicy,
    /// Stream filters (proxy-wasm plugins), in order.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Active health checks of the upstreams (none by default; the passive
    /// circuit breaker applies either way).
    #[serde(default)]
    pub health_check: Option<TcpHealthCheck>,
}

/// Active health checks of a `[[tcp]]` listener's upstreams: each is
/// connected to (with TLS when `upstream_tls` is set), on a schedule.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpHealthCheck {
    #[serde(default = "default_check_interval")]
    pub interval_secs: u64,
    /// For the whole check: connect, handshake, send and reply.
    #[serde(default = "default_check_timeout")]
    pub timeout_ms: u64,
    /// Consecutive failures that take an upstream out.
    #[serde(default = "default_check_count")]
    pub fails: u32,
    /// Consecutive successes that bring it back.
    #[serde(default = "default_check_count")]
    pub passes: u32,
    /// Sent once connected (e.g. "PING\r\n").
    #[serde(default)]
    pub send: String,
    /// The reply must start with this (e.g. "+PONG"); empty: none is read.
    #[serde(default)]
    pub expect: String,
}

fn default_check_interval() -> u64 {
    10
}
fn default_check_timeout() -> u64 {
    2_000
}
fn default_check_count() -> u32 {
    2
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpProtocol {
    #[default]
    Raw,
    Postgres,
    Mysql,
    Redis,
    Ssh,
    Mongodb,
    Mqtt,
}

impl TcpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Redis => "redis",
            Self::Ssh => "ssh",
            Self::Mongodb => "mongodb",
            Self::Mqtt => "mqtt",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolPolicy {
    /// Allowed database usernames (empty = allow all). Applies to Postgres/MySQL.
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// Allowed database/schema names (empty = allow all). Applies to Postgres/MySQL.
    #[serde(default)]
    pub allowed_databases: Vec<String>,
    /// Blocked commands or leading SQL verbs (case-insensitive), e.g.
    /// `["FLUSHALL", "CONFIG", "KEYS"]` for Redis or `["DROP", "TRUNCATE"]`
    /// for Postgres/MySQL.
    #[serde(default)]
    pub blocked_commands: Vec<String>,
    /// Read-only enforcement: blocks mutating SQL verbs (Postgres/MySQL) or
    /// mutating Redis commands while keeping the client session usable.
    #[serde(default)]
    pub read_only: bool,
    /// Redis: lets Lua scripts and functions through while `blocked_commands`
    /// is set; a script can then run any command, including blocked ones.
    /// Without it, `blocked_commands` also refuses `EVAL`, `EVALSHA`,
    /// `EVAL_RO`, `EVALSHA_RO`, `FCALL`, `FCALL_RO`, `SCRIPT LOAD`,
    /// `FUNCTION LOAD` and `FUNCTION RESTORE`. `read_only` refuses the
    /// writing ones either way.
    #[serde(default)]
    pub allow_scripts: bool,
    /// Slow query/command threshold in milliseconds (`0` = disabled).
    #[serde(default)]
    pub slow_command_ms: u64,
    /// Maximum failed AUTH responses per Redis session before closing (`0` = unlimited).
    #[serde(default)]
    pub max_auth_failures: u32,
    /// PostgreSQL: reply `'N'` to client `SSLRequest` packets so the client
    /// proceeds with a cleartext `StartupMessage` inside the gateway tunnel,
    /// enabling full database routing and SQL policy inspection. Automatically
    /// enforced whenever any policy (`allowed_users`, `allowed_databases`,
    /// `read_only`, `blocked_commands`) or `tcp.routes` entry is configured.
    #[serde(default)]
    pub postgres_reject_ssl: bool,
    /// SSH: require `SSH-2.0-` client banner prefix (rejects SSH-1.x / malformed).
    #[serde(default = "default_true")]
    pub ssh_require_v2: bool,
    /// SSH: allowed client banner substrings (empty = allow all SSH-2.0 clients).
    #[serde(default)]
    pub ssh_allowed_clients: Vec<String>,
    /// SSH: blocked client banner substrings (case-insensitive).
    #[serde(default)]
    pub ssh_blocked_clients: Vec<String>,
    /// SSH: timeout in milliseconds to receive the client banner line.
    #[serde(default = "default_ssh_banner_timeout_ms")]
    pub ssh_banner_timeout_ms: u64,
    /// SSH: tarpit delay in milliseconds before closing a rejected SSH client (`0` = immediate).
    #[serde(default)]
    pub ssh_tarpit_ms: u64,
    /// MongoDB: the largest client message read (a larger one is refused).
    #[serde(default = "default_mongodb_max_message")]
    pub mongodb_max_message_bytes: u64,
    /// MQTT: topic filters clients may publish to (empty = any).
    #[serde(default)]
    pub mqtt_publish_topics: Vec<String>,
    /// MQTT: topic filters clients may subscribe to (empty = any).
    #[serde(default)]
    pub mqtt_subscribe_topics: Vec<String>,
}

impl Default for ProtocolPolicy {
    fn default() -> Self {
        Self {
            allowed_users: Vec::new(),
            allowed_databases: Vec::new(),
            blocked_commands: Vec::new(),
            read_only: false,
            allow_scripts: false,
            slow_command_ms: 0,
            max_auth_failures: 0,
            postgres_reject_ssl: false,
            ssh_require_v2: true,
            ssh_allowed_clients: Vec::new(),
            ssh_blocked_clients: Vec::new(),
            ssh_banner_timeout_ms: default_ssh_banner_timeout_ms(),
            ssh_tarpit_ms: 0,
            mongodb_max_message_bytes: default_mongodb_max_message(),
            mqtt_publish_topics: Vec::new(),
            mqtt_subscribe_topics: Vec::new(),
        }
    }
}

fn default_mongodb_max_message() -> u64 {
    16 * 1024 * 1024
}

fn default_ssh_banner_timeout_ms() -> u64 {
    5_000
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpLbPolicy {
    #[default]
    RoundRobin,
    LeastConn,
    IpHash,
    First,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpTls {
    /// Bytes as they come.
    #[default]
    None,
    /// The gateway terminates TLS (its certificates) and forwards plain
    /// bytes (or TLS again with `upstream_tls`).
    Terminate,
    /// TLS passes through untouched, routed by the name in the
    /// ClientHello.
    Passthrough,
}

fn default_tcp_connections() -> usize {
    10_000
}
fn default_tcp_connections_per_ip() -> usize {
    100
}
fn default_tcp_connect_timeout() -> u64 {
    5_000
}
fn default_tcp_write_timeout() -> u64 {
    30_000
}
fn default_tcp_idle() -> u64 {
    600
}
fn default_tcp_keepalive() -> u64 {
    60
}
fn default_tcp_user_timeout() -> u64 {
    30_000
}
fn default_tcp_circuit_open() -> u64 {
    10_000
}
fn default_tcp_circuit_failures() -> u32 {
    3
}
fn default_tcp_relay_buffer() -> usize {
    32 * 1024
}

/// `host:port` (IPv6 hosts in brackets) with a port.
pub fn host_port(spec: &str) -> Option<(&str, u16)> {
    let (host, port) = spec.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some((host, port))
}
