//! The public listener: the XDP guard, TLS and ACME, the security policy's
//! file, and the connection-level protections.

use std::path::PathBuf;

use serde::Deserialize;

use super::default_true;

/// XDP guard: drops banned and block-listed sources and SYN floods in the
/// network driver, before the kernel's TCP stack or the gateway see them.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Xdp {
    /// Network interface carrying the public traffic (e.g. eth0).
    pub interface: String,
    /// native (in the driver), generic (in the kernel stack; any device),
    /// or auto: native when the driver supports it.
    #[serde(default)]
    pub mode: XdpAttach,
    /// New TCP connections (SYNs) per second per source (IPv6: per /64);
    /// 0 turns the limit off.
    #[serde(default = "default_syn_per_second")]
    pub syn_per_second: u32,
    /// SYNs a source may send at once beyond the rate.
    #[serde(default = "default_syn_burst")]
    pub syn_burst: u32,
    /// `[ip_sets]` of the security policy dropped outright (e.g. Spamhaus
    /// DROP). The gateway's bans always are.
    #[serde(default)]
    pub deny_ip_sets: Vec<String>,
    /// Sources never dropped (operators, monitoring); `edge.trusted_proxies`
    /// are added.
    #[serde(default)]
    pub allow: Vec<String>,
    /// How often bans and IP sets are copied into the kernel.
    #[serde(default = "default_xdp_sync")]
    pub sync_secs: u64,
    /// Drop TCP SYNs to ports the gateway does not listen on (`listen`,
    /// `http_redirect_listen`, `[[tcp]]`, `open_ports`): scans and floods
    /// of random ports never reach the stack. Replies to the gateway's own
    /// connections are not SYNs, and pass.
    #[serde(default)]
    pub drop_closed_ports: bool,
    /// More ports open to new connections (SSH, say).
    #[serde(default)]
    pub open_ports: Vec<u16>,
    /// While a listener's SYN queue is full (a SYN flood, spoofed sources
    /// included), answer SYNs with SYN cookies in the driver.
    #[serde(default = "default_true")]
    pub syn_cookies: bool,
    /// QUIC handshake packets per second per source to the HTTP/3 port
    /// (with `http3`); 0 turns the limit off.
    #[serde(default = "default_quic_per_second")]
    pub quic_per_second: u32,
    #[serde(default = "default_quic_burst")]
    pub quic_burst: u32,
    /// Datagrams per second per source to the `[[udp]]` proxies' ports; 0
    /// turns the limit off.
    #[serde(default)]
    pub udp_per_second: u32,
    #[serde(default = "default_quic_burst")]
    pub udp_burst: u32,
    /// Countries (ISO codes) dropped outright, from the security policy's
    /// `[geo]` databases.
    #[serde(default)]
    pub deny_countries: Vec<String>,
    /// Networks (AS numbers) dropped outright.
    #[serde(default)]
    pub deny_asns: Vec<u32>,
    /// Where the guard's counters are written, for the gateway's metrics.
    #[serde(default = "default_xdp_stats")]
    pub stats_file: PathBuf,
}

fn default_quic_per_second() -> u32 {
    50
}

fn default_quic_burst() -> u32 {
    100
}

fn default_xdp_stats() -> PathBuf {
    "/run/wafi-xdp/stats.json".into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdpAttach {
    #[default]
    Auto,
    Native,
    Generic,
}

fn default_syn_per_second() -> u32 {
    50
}
fn default_syn_burst() -> u32 {
    100
}
fn default_xdp_sync() -> u64 {
    2
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "mode", rename_all = "snake_case")]
// One per process, read at start: boxing ACME's settings would buy nothing.
#[allow(clippy::large_enum_variant)]
pub enum Tls {
    /// Certificates from an ACME CA (Let's Encrypt by default). Every
    /// site's hostnames get their own certificate; `domains` adds one more
    /// (for the default site; `*.example.com` needs DNS-01).
    Acme {
        #[serde(default)]
        domains: Vec<String>,
        contact: Option<String>,
        cache_dir: PathBuf,
        /// false uses the Let's Encrypt staging directory.
        #[serde(default = "default_true")]
        production: bool,
        /// A different ACME CA (e.g. a private one); overrides `production`.
        directory_url: Option<String>,
        /// PEM CA bundle trusted for `directory_url` (private CAs).
        directory_ca_file: Option<PathBuf>,
        /// How the CA checks control of a name: tls-alpn-01 (on the HTTPS
        /// port), http-01 (needs `http_redirect_listen` on port 80) or
        /// dns-01 (a TXT record through `dns`; wildcards, and hosts the CA
        /// cannot reach).
        #[serde(default)]
        challenge: AcmeChallenge,
        /// The DNS provider for dns-01.
        dns: Option<Box<DnsProvider>>,
        /// Resolvers that must see the TXT record before the CA is asked to
        /// check it (host:port); the system's by default.
        #[serde(default)]
        dns_resolvers: Vec<String>,
        #[serde(default = "default_dns_propagation")]
        dns_propagation_timeout_secs: u64,
        /// Certificates issued during the TLS handshake for names not known
        /// in advance (customers' own domains, say), as Caddy's on-demand
        /// TLS.
        on_demand: Option<OnDemandTls>,
        /// External account binding, for CAs that require one (ZeroSSL,
        /// Google Trust Services, most commercial CAs).
        eab: Option<Box<ExternalAccountBinding>>,
        /// A certificate profile the CA offers (Let's Encrypt:
        /// `classic`, `tlsserver`, `shortlived`).
        profile: Option<String>,
        /// A second CA, tried when issuance at the first fails.
        fallback: Option<Box<FallbackCa>>,
        /// Own certificates beside ACME's, chosen by their DNS names; ACME
        /// orders none for a name one of them has.
        #[serde(default)]
        certificates: Vec<CertificateFiles>,
    },
    /// Certificate and key from PEM files.
    Files {
        /// Also served for names no certificate has.
        cert_file: PathBuf,
        key_file: PathBuf,
        /// More certificates, chosen by their DNS names.
        #[serde(default)]
        certificates: Vec<CertificateFiles>,
    },
}

/// A certificate (chain) and its key, PEM files.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum AcmeChallenge {
    #[default]
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
}

/// Where dns-01 TXT records are written.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "provider", rename_all = "snake_case")]
pub enum DnsProvider {
    /// An Azure DNS zone, with the VM's managed identity (DNS Zone
    /// Contributor on the zone) or a bearer token file.
    Azure {
        subscription: String,
        resource_group: String,
        zone: String,
        /// A user-assigned identity's client ID.
        managed_identity_client_id: Option<String>,
        /// A bearer token instead of the managed identity.
        token_file: Option<PathBuf>,
        /// Overridable for tests and sovereign clouds.
        management_url: Option<String>,
    },
    /// A Cloudflare zone, with an API token allowed Zone.DNS:Edit.
    Cloudflare {
        zone_id: String,
        api_token_file: PathBuf,
        api_url: Option<String>,
    },
    /// Any other DNS: a command run as `<command...> present|cleanup <fqdn>
    /// <value>` (an RFC 2136 nsupdate script, a lego or acme.sh hook, ...).
    Exec { command: Vec<String> },
}

/// The account at the CA that a new ACME account is bound to (RFC 8555
/// §7.3.4): the key identifier and MAC key the CA handed out.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAccountBinding {
    pub kid: String,
    /// A file with the MAC key, base64url as CAs give it.
    pub hmac_key_file: PathBuf,
}

/// Another ACME CA, for when the first fails.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackCa {
    pub directory_url: String,
    pub directory_ca_file: Option<PathBuf>,
    pub eab: Option<ExternalAccountBinding>,
    pub profile: Option<String>,
}

/// Who may get a certificate on demand: names matching `allow`
/// (`*.example.com` matches one label), or names a service at `ask`
/// approves (GET `ask?domain=<name>` answering 2xx), as in Caddy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnDemandTls {
    #[serde(default)]
    pub allow: Vec<String>,
    pub ask: Option<String>,
    /// New certificates per minute at most (a CA's rate limits are the
    /// operator's to keep).
    #[serde(default = "default_on_demand_rate")]
    pub per_minute: u32,
}

fn default_dns_propagation() -> u64 {
    180
}
fn default_on_demand_rate() -> u32 {
    10
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Policy file, reloaded when it (or a file it references) changes.
    pub policy_file: Option<PathBuf>,
    /// JSON lines, one per security decision.
    pub audit_log: Option<PathBuf>,
    /// Bans and downloaded IP lists survive restarts here.
    pub state_dir: Option<PathBuf>,
    /// Share rate-limit counters and bans between gateway instances.
    pub redis: Option<crate::security::shared::RedisConfig>,
    /// Send security events to SIEMs (Azure Monitor / Sentinel, Splunk,
    /// any HTTP collector).
    #[serde(default)]
    pub exporters: Vec<crate::security::export::ExporterConfig>,
    /// Secrets kept out of the audit log and the exporters besides the
    /// built-in names.
    #[serde(default)]
    pub redact: crate::security::audit::RedactConfig,
    /// Published policy versions this instance applies: `all`, or `canary`
    /// (also the canary versions, before they are promoted).
    #[serde(default)]
    pub policy_channel: crate::security::distribution::Stage,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredHeader {
    pub name: String,
    /// Accepted values (exact match).
    pub values: Vec<String>,
}

/// The oldest TLS version the listeners accept.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub enum TlsVersion {
    #[default]
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

/// Connection-level protections applied before any request is parsed.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Edge {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Pre-authentication request budget per client IP (0: none).
    pub requests_per_minute_per_ip: u32,
    pub tls_handshake_timeout_ms: u64,
    /// Slow-header (slowloris) protection.
    pub header_read_timeout_ms: u64,
    /// Slow-body protection.
    pub body_read_timeout_ms: u64,
    /// Limits request line plus headers for HTTP/1.
    pub max_header_bytes: usize,
    pub http2_max_concurrent_streams: u32,
    /// Close connections without a request in flight for this long (HTTP/2
    /// clients otherwise keep them forever by answering PINGs). 5 s while
    /// the listener is at 80% of `max_connections`.
    pub idle_timeout_ms: u64,
    /// Serve HTTPS/HTTP connections on one single-threaded runtime per core
    /// (as nginx's workers): a connection, and the upstream connections its
    /// requests use, stay on one core. Otherwise one work-stealing runtime.
    pub per_core_runtime: bool,
    /// Hand TLS 1.3 connections to the kernel after the handshake (kTLS):
    /// the kernel encrypts and decrypts their records, and bodies can be
    /// sent without a copy through user space. Needs the `tls` kernel
    /// module (`modprobe tls`); connections stay with rustls without it, or
    /// for ciphers the kernel does not take. See `ktls.rs`.
    pub ktls: bool,
    /// WAF inspections of a request or response body at least this long, and
    /// the LLM guard's checks of such a prompt or answer, run on the compute
    /// pool (`compute_threads`) rather than inline, so that a large body does
    /// not hold up the other connections of its core. 0 keeps every
    /// inspection inline.
    pub waf_offload_bytes: usize,
    /// Threads of the compute pool, which runs the CPU work too long for a
    /// connection's core: large WAF inspections, body decompression and
    /// schema checks (`crate::compute`). 0: half the cores, at least one.
    /// Read at start-up; a reload does not resize it.
    pub compute_threads: usize,
    /// Jobs the compute pool holds (waiting or running) before it sheds
    /// further work (503). 0: 64 a thread.
    pub compute_max_jobs: usize,
    /// Bytes of work one client may always have on the compute pool; past
    /// it, while other clients wait too, a client may hold at most an equal
    /// share, and its further work is shed (503) rather than queued ahead
    /// of everyone else's. 0: 1 MiB.
    pub compute_key_floor_bytes: usize,
    /// A request body sent with a Content-Encoding may decode, past 1 MiB,
    /// to at most this many times its size as sent; over it the request is
    /// refused (413), as over the body limit. Forms and JSON compress 3 to
    /// 20 times, a decompression bomb a thousand or more; raise it for
    /// sites that receive highly repetitive bodies. 0: no cap but the body
    /// limit.
    pub max_decompression_ratio: usize,
    /// The oldest version HTTPS and TLS-terminating TCP listeners accept:
    /// "1.2" or "1.3" (HTTP/3 is always 1.3).
    pub tls_min_version: TlsVersion,
    /// TLS session resumption by session tickets (TLS 1.3; stateless, their
    /// keys kept only in memory and rotated every few hours; 0-RTT stays
    /// off), so a returning client skips the full handshake.
    pub tls_session_tickets: bool,
    /// Sessions kept for resumption by session ID (TLS 1.2, and TLS 1.3
    /// with tickets off); 0 keeps none.
    pub tls_session_cache: usize,
    /// TLS 1.3 session tickets sent after each handshake (1–8; rustls's
    /// default is 2). Each costs a key derivation and an encryption; one
    /// suffices for a client that reconnects one connection at a time, more
    /// let a client open several resumed connections at once.
    pub tls_tickets_per_connection: usize,
    /// Choose AES-128-GCM over AES-256-GCM when the client offers both
    /// (with TLS 1.3, AES-128-GCM's key schedule is SHA-256, which CPUs
    /// accelerate, instead of SHA-384), unless the client's first choice is
    /// ChaCha20-Poly1305 (a device without AES instructions), whose order is
    /// then kept. Both suites are in every safe default set; false keeps the
    /// client's order always (for a policy requiring AES-256). Default true:
    /// a new connection from an OpenSSL client (AES-256 first) costs 14% less
    /// CPU (2026-12-28, docs/gateway.md).
    pub tls_prefer_aes128: bool,
    /// Close connections whose client has not taken response data for this
    /// long (slow-read attacks hold upstream connections otherwise).
    pub send_timeout_ms: u64,
    /// HTTP/2: the response bytes a second a client must take, over each
    /// `send_timeout_ms`, while it is what holds a response back (its flow
    /// control windows or socket); a window opened a byte at a time fails
    /// it. 0: any progress will do.
    pub min_send_rate: u32,
    /// HTTP/1.1: after refusing a request before its body was read (an upload
    /// over the limit, a WAF refusal), how long the rest is read and discarded
    /// before the close, so that the client gets the response instead of a
    /// reset (nginx's `lingering_time`); at most 30 s, 0: close at once.
    pub lingering_close_ms: u64,
    /// Requests a connection serves before it is closed gracefully (HTTP/1.1
    /// `Connection: close`, HTTP/2 and HTTP/3 GOAWAY; requests in flight
    /// finish), so long-lived clients spread over gateways again; 0: no cap.
    /// nginx's `keepalive_requests` is 1000.
    pub max_requests_per_connection: u64,
    /// How long a connection takes new requests before it is closed the same
    /// way; 0: no cap. nginx's `keepalive_time` is 1 h.
    pub max_connection_age_ms: u64,
    /// Close WebSockets with no traffic either way for this long.
    pub websocket_idle_timeout_ms: u64,
    /// Proxies or CDNs in front of the gateway (addresses or CIDRs). For
    /// their connections the client address comes from `client_ip_header`
    /// and the per-IP connection cap does not apply.
    pub trusted_proxies: Vec<String>,
    /// e.g. x-forwarded-for, cf-connecting-ip, x-azure-clientip.
    pub client_ip_header: String,
    /// The HTTP, HTTPS and redirect listeners read a PROXY protocol v1 or
    /// v2 header first (an L4 load balancer's), and take only connections
    /// from `trusted_proxies`; the client address is the header's. HTTP/3
    /// (UDP) has none.
    pub accept_proxy_protocol: bool,
    /// Refuse requests without this header value (e.g. Azure Front Door's
    /// X-Azure-FDID), so the origin cannot be reached around the proxy.
    pub require_header: Option<RequiredHeader>,
    /// Process-wide cap on concurrently buffered HTTP request bodies (bytes;
    /// `0` = unlimited). Prevents many slow uploads from exhausting gateway RAM.
    pub max_buffered_body_bytes: usize,
    /// Process-wide soft file descriptor admission budget across L7 + L4
    /// listeners (`0` = auto-detect from `RLIMIT_NOFILE` minus safety headroom).
    pub max_open_fds: usize,
    /// Soft RSS memory watermark in bytes (`0` = monitor only). When exceeded,
    /// response caches are evicted across sites to reclaim memory.
    pub rss_soft_limit_bytes: u64,
    /// Hard RSS memory watermark in bytes (`0` = disabled). When exceeded,
    /// non-exempt incoming HTTP requests (`503`) and new L4 TCP sessions shed
    /// before the kernel OOM killer triggers.
    pub rss_hard_limit_bytes: u64,
    /// Graduated actions under CPU, descriptor, connection and memory
    /// pressure (`crate::overload`); absent: none.
    pub overload: Option<crate::overload::OverloadConfig>,
}

impl Default for Edge {
    fn default() -> Self {
        Self {
            max_connections: 20_000,
            max_connections_per_ip: 256,
            requests_per_minute_per_ip: 1_200,
            tls_handshake_timeout_ms: 10_000,
            header_read_timeout_ms: 10_000,
            body_read_timeout_ms: 30_000,
            max_header_bytes: 32 * 1024,
            http2_max_concurrent_streams: 128,
            idle_timeout_ms: 60_000,
            per_core_runtime: true,
            ktls: false,
            waf_offload_bytes: 16 * 1024,
            compute_threads: 0,
            compute_max_jobs: 0,
            compute_key_floor_bytes: 0,
            max_decompression_ratio: crate::coding::DEFAULT_MAX_RATIO,
            tls_min_version: TlsVersion::default(),
            tls_session_tickets: true,
            tls_session_cache: 10_000,
            tls_tickets_per_connection: 2,
            tls_prefer_aes128: true,
            send_timeout_ms: 60_000,
            min_send_rate: 240,
            lingering_close_ms: 5_000,
            max_requests_per_connection: 0,
            max_connection_age_ms: 0,
            websocket_idle_timeout_ms: 600_000,
            trusted_proxies: Vec::new(),
            client_ip_header: "x-forwarded-for".into(),
            accept_proxy_protocol: false,
            require_header: None,
            max_buffered_body_bytes: 256 * 1024 * 1024,
            max_open_fds: 0,
            rss_soft_limit_bytes: 0,
            rss_hard_limit_bytes: 0,
            overload: None,
        }
    }
}
