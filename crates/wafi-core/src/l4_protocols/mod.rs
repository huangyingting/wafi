//! Protocol-aware Layer-4.5 proxy engines for PostgreSQL, MySQL, Redis,
//! MongoDB, MQTT and SSH.
//!
//! When a `[[tcp]]` listener configures `protocol = "raw"` (the default), this
//! module is never invoked and raw L4 relays pay zero overhead. When set to
//! `postgres`, `mysql`, `redis`, or `ssh`, this module provides:
//!
//! * **Pre-connect handshake inspection** (PostgreSQL `SSLRequest` /
//!   `StartupMessage`, SSH-2.0 banner validation & tarpit) before touching an
//!   upstream backend — enabling database-name routing and blocking abusive
//!   peers before upstream sockets are consumed.
//! * **Streaming incremental wire-protocol framing** with strict per-frame
//!   memory bounds (`MAX_INSPECT_FRAME`) so large `COPY`/BLOB/bulk payloads
//!   stream through without buffering unbounded RAM.
//! * **Policy enforcement with real wire-protocol errors** (PostgreSQL
//!   `ErrorResponse` + `ReadyForQuery`, MySQL `ERR_Packet`, pipeline-safe Redis
//!   RESP `-ERR`) so blocked commands keep healthy client sessions alive.
//! * **Low-cardinality Prometheus metrics & structured audit events** for
//!   commands, blocks, upstream errors, and slow queries/commands.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{ProtocolPolicy, TcpProtocol};
use crate::metrics::Metrics;

pub mod dns;
mod mongodb;
mod mqtt;
mod mysql;
mod postgres;
mod redis;
mod sql_lex;
mod ssh;

pub(crate) use mqtt::filter_valid as mqtt_filter_valid;
pub use mysql::mysql_err_packet;
pub use postgres::pg_error_response;
pub use sql_lex::{SqlDialect, sql_statement_verbs, sql_statement_verbs_for};

use mongodb::MongoInspector;
use mqtt::MqttInspector;
use mysql::MysqlInspector;
use postgres::pre_connect_postgres;
use redis::{RedisInspector, is_redis_read_only};
use sql_lex::is_sql_read_only;
use ssh::pre_connect_ssh;

/// Maximum wire frame buffered in memory for inspection (1 MiB).
/// Larger frames (e.g., Postgres COPY / MySQL BLOB / Redis bulk values) stream
/// through in skip-mode without accumulating RAM.
const MAX_INSPECT_FRAME: usize = 1024 * 1024;
const MAX_PENDING_TIMESTAMPS: usize = 1024;
const MAX_TRACKED_PG_OBJECTS: usize = 1024;

/// Compiled, case-normalized protocol policy shared across connections on one
/// `[[tcp]]` listener.
pub struct CompiledProtocolPolicy {
    pub protocol: TcpProtocol,
    pub listener: String,
    pub allowed_users: Vec<String>,
    pub allowed_databases: Vec<String>,
    /// Uppercase blocked commands / SQL verbs.
    pub blocked_commands: Vec<String>,
    pub read_only: bool,
    /// Redis: let scripts and functions through despite `blocked_commands`.
    pub allow_scripts: bool,
    pub slow_command_ms: u64,
    pub max_auth_failures: u32,
    pub postgres_reject_ssl: bool,
    /// True when the owning `[[tcp]]` listener defines named `routes` pools
    /// (e.g., PostgreSQL database routing), requiring inspection of startup
    /// handshakes rather than fail-open native SSL passthrough.
    pub has_routes: bool,
    /// PostgreSQL: the client's side is in the clear and the server's is TLS,
    /// so the server's offer of SCRAM channel binding is taken out.
    pub(crate) hide_channel_binding: bool,
    pub ssh_require_v2: bool,
    pub ssh_allowed_clients: Vec<String>,
    pub ssh_blocked_clients: Vec<String>,
    pub ssh_banner_timeout: Duration,
    pub ssh_tarpit: Duration,
    pub mongodb_max_message: usize,
    pub mqtt_publish_topics: Vec<String>,
    pub mqtt_subscribe_topics: Vec<String>,
}

impl CompiledProtocolPolicy {
    pub fn compile(listener: &str, protocol: TcpProtocol, raw: &ProtocolPolicy) -> Arc<Self> {
        Self::compile_with_routes(listener, protocol, raw, false)
    }

    pub fn compile_with_routes(
        listener: &str,
        protocol: TcpProtocol,
        raw: &ProtocolPolicy,
        has_routes: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            protocol,
            listener: listener.to_string(),
            allowed_users: raw.allowed_users.clone(),
            allowed_databases: raw.allowed_databases.clone(),
            blocked_commands: raw
                .blocked_commands
                .iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect(),
            read_only: raw.read_only,
            allow_scripts: raw.allow_scripts,
            slow_command_ms: raw.slow_command_ms,
            max_auth_failures: raw.max_auth_failures,
            postgres_reject_ssl: raw.postgres_reject_ssl,
            has_routes,
            hide_channel_binding: false,
            ssh_require_v2: raw.ssh_require_v2,
            ssh_allowed_clients: raw
                .ssh_allowed_clients
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            ssh_blocked_clients: raw
                .ssh_blocked_clients
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            ssh_banner_timeout: Duration::from_millis(raw.ssh_banner_timeout_ms.max(100)),
            ssh_tarpit: Duration::from_millis(raw.ssh_tarpit_ms),
            mongodb_max_message: usize::try_from(raw.mongodb_max_message_bytes)
                .unwrap_or(usize::MAX),
            mqtt_publish_topics: raw.mqtt_publish_topics.clone(),
            mqtt_subscribe_topics: raw.mqtt_subscribe_topics.clone(),
        })
    }

    #[inline]
    fn user_allowed(&self, user: &str) -> bool {
        self.allowed_users.is_empty() || self.allowed_users.iter().any(|u| u == user)
    }

    #[inline]
    fn database_allowed(&self, db: &str) -> bool {
        self.allowed_databases.is_empty() || self.allowed_databases.iter().any(|d| d == db)
    }

    #[inline]
    fn has_sql_policy(&self) -> bool {
        self.read_only || !self.blocked_commands.is_empty()
    }

    #[inline]
    fn has_mysql_policy(&self) -> bool {
        !self.allowed_users.is_empty()
            || !self.allowed_databases.is_empty()
            || self.has_sql_policy()
    }

    #[inline]
    fn must_reject_postgres_ssl(&self) -> bool {
        self.postgres_reject_ssl
            || !self.allowed_users.is_empty()
            || !self.allowed_databases.is_empty()
            || self.has_sql_policy()
            || self.has_routes
    }

    #[inline]
    fn has_redis_policy(&self) -> bool {
        self.read_only || !self.blocked_commands.is_empty() || self.max_auth_failures > 0
    }

    /// Whether the MongoDB inspector has anything to enforce (without it,
    /// bytes pass as they are).
    #[inline]
    fn has_mongodb_policy(&self) -> bool {
        !self.allow_scripts
            || self.read_only
            || !self.blocked_commands.is_empty()
            || !self.allowed_users.is_empty()
            || !self.allowed_databases.is_empty()
            || self.max_auth_failures > 0
    }

    #[inline]
    fn sql_verb_blocked(&self, verb_upper: &str) -> bool {
        if self.blocked_commands.iter().any(|b| b == verb_upper) {
            return true;
        }
        // In read-only mode, fail closed via an explicit allowlist of safe
        // read-only / transaction verbs so newly added, administrative, or
        // dynamic verbs (PREPARE, EXECUTE, SET, SHUTDOWN, KILL, FLUSH, etc.)
        // cannot bypass read-only enforcement.
        if self.read_only && !is_sql_read_only(verb_upper) {
            return true;
        }
        // Dynamic SQL execution (`PREPARE`/`EXECUTE`/`DO`) can execute
        // arbitrary SQL built at runtime (e.g., `PREPARE s FROM @q`), which
        // inherently bypasses static `blocked_commands` filtering.
        if !self.blocked_commands.is_empty() && matches!(verb_upper, "PREPARE" | "EXECUTE" | "DO") {
            return true;
        }
        false
    }

    #[inline]
    fn redis_cmd_blocked(&self, cmd_upper: &str) -> bool {
        if self.blocked_commands.iter().any(|b| b == cmd_upper) {
            return true;
        }
        if self.read_only && !is_redis_read_only(cmd_upper) {
            return true;
        }
        // A Lua script or function runs any command server-side, blocked ones
        // included (`redis.call('FLUSH'..'ALL')`), so a block list cannot hold
        // while scripts pass, unless the operator opts in.
        self.redis_scripts_refused()
            && matches!(
                cmd_upper,
                "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO"
            )
    }

    /// `SCRIPT LOAD`, `FUNCTION LOAD` and `FUNCTION RESTORE` load code that a
    /// later call runs; refused with the scripts themselves.
    #[inline]
    fn redis_code_load_blocked(&self, cmd_upper: &str, subcmd_upper: Option<&str>) -> bool {
        self.redis_scripts_refused()
            && matches!(
                (cmd_upper, subcmd_upper),
                ("SCRIPT", Some("LOAD")) | ("FUNCTION", Some("LOAD" | "RESTORE"))
            )
    }

    #[inline]
    fn redis_scripts_refused(&self) -> bool {
        !self.blocked_commands.is_empty() && !self.allow_scripts
    }
}

/// Outcome of the optional pre-connect handshake stage (before touching any
/// upstream backend).
pub enum PreConnectOutcome {
    /// Proceed to connect to upstream. `route_key` (if `Some`) selects a named
    /// pool from `tcp.routes` (e.g., Postgres database name); `prefetched`
    /// contains exact client wire bytes already read that must be flushed to
    /// the upstream immediately after connect.
    Continue {
        route_key: Option<String>,
        prefetched: Bytes,
        inspector: Box<dyn ProtocolInspector>,
    },
    /// Rejected during pre-connect handshake (upstream was never contacted).
    Blocked(&'static str),
    /// The client closed before saying anything to refuse, as a health
    /// probe does.
    Gone,
}

/// Action produced by a [`ProtocolInspector`] for one chunk of stream traffic.
#[derive(Default)]
pub struct InspectAction {
    /// Bytes to forward to the opposite peer (upstream for client chunks,
    /// client for upstream chunks).
    pub forward: Bytes,
    /// Optional synthetic wire reply sent back to the *client* (e.g.,
    /// PostgreSQL `ErrorResponse`, MySQL `ERR_Packet`, Redis `-ERR`).
    pub reply_to_client: Bytes,
    /// Close the connection immediately after flushing `forward` / `reply_to_client`.
    pub close: bool,
    /// Optional outcome label override when closing due to policy/auth block.
    pub close_outcome: Option<&'static str>,
}

/// Streaming per-connection protocol state machine.
pub trait ProtocolInspector: Send {
    fn on_client(&mut self, data: &[u8]) -> InspectAction;
    fn on_upstream(&mut self, data: &[u8]) -> InspectAction;
    /// When `true`, all remaining traffic can be relayed untouched without
    /// framing overhead (e.g., SSH after banner inspection, or TLS-upgraded
    /// Postgres/MySQL connections).
    fn is_passthrough(&self) -> bool {
        false
    }
}

struct PassthroughInspector;
impl ProtocolInspector for PassthroughInspector {
    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }
    fn on_upstream(&mut self, data: &[u8]) -> InspectAction {
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }
    fn is_passthrough(&self) -> bool {
        true
    }
}

/// Lightweight `Clone`-able handle to the 4 protocol Prometheus counters and
/// to one connection's refusals.
#[derive(Clone)]
pub struct ProtocolMetrics {
    pub commands: wafi_common::metrics::IntCounterVec,
    pub blocked: Blocked,
    pub errors: wafi_common::metrics::IntCounterVec,
    pub slow_commands: wafi_common::metrics::IntCounterVec,
}

impl ProtocolMetrics {
    /// The handle of one connection.
    pub fn from_metrics(m: &Metrics) -> Self {
        Self {
            commands: m.protocol_commands.clone(),
            blocked: Blocked {
                counter: m.protocol_blocked.clone(),
                refusals: Refusals::default(),
            },
            errors: m.protocol_errors.clone(),
            slow_commands: m.protocol_slow_commands.clone(),
        }
    }

    /// What was refused since the last call, for the security log.
    pub fn take_refusals(&self) -> Vec<Refusal> {
        std::mem::take(&mut *self.blocked.refusals.lock())
    }

    /// The server refused a login for what may not be the client's doing:
    /// recorded only.
    pub(crate) fn login_refused(&self, protocol: &'static str) {
        self.blocked.refusals.push(Refusal {
            protocol: protocol.into(),
            reason: "login_refused".into(),
            auth_failure: false,
            scored: false,
        });
    }

    /// The server refused the client's credentials.
    pub(crate) fn auth_failed(&self, protocol: &'static str) {
        self.blocked.refusals.push(Refusal {
            protocol: protocol.into(),
            reason: "auth_failed".into(),
            auth_failure: true,
            scored: true,
        });
    }
}

/// One refused command, statement, connection or login.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub protocol: String,
    /// The `reason` label of `wafi_gateway_protocol_blocked_total`, or
    /// `auth_failed` or `login_refused`.
    pub reason: String,
    pub auth_failure: bool,
    /// Whether it counts against the client: not what the server did, nor
    /// what the client may not be to blame for.
    pub scored: bool,
}

/// Refusals kept between two [`ProtocolMetrics::take_refusals`]; one read of
/// many refused commands reports no more.
const MAX_REFUSALS: usize = 16;

#[derive(Clone, Default)]
struct Refusals(Arc<Mutex<Vec<Refusal>>>);

impl Refusals {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Refusal>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push(&self, refusal: Refusal) {
        let mut all = self.lock();
        if all.len() < MAX_REFUSALS {
            all.push(refusal);
        }
    }
}

/// `wafi_gateway_protocol_blocked_total`: counting a refusal also records it
/// for the security log.
#[derive(Clone)]
pub struct Blocked {
    counter: wafi_common::metrics::IntCounterVec,
    refusals: Refusals,
}

impl Blocked {
    /// The counter of `[listener, protocol, reason]`.
    pub fn with_label_values<'a>(&'a self, labels: &[&'a str; 3]) -> Block<'a> {
        Block {
            to: self,
            labels: *labels,
        }
    }
}

pub struct Block<'a> {
    to: &'a Blocked,
    labels: [&'a str; 3],
}

impl Block<'_> {
    pub fn inc(&self) {
        self.record(true);
    }

    /// [`inc`](Self::inc) for what the client is not to blame for.
    pub(crate) fn inc_unscored(&self) {
        self.record(false);
    }

    fn record(&self, scored: bool) {
        self.to.counter.with_label_values(&self.labels).inc();
        let [_, protocol, reason] = self.labels;
        self.to.refusals.push(Refusal {
            protocol: protocol.into(),
            reason: reason.into(),
            auth_failure: reason == "auth_failures",
            scored,
        });
    }
}

/// Run protocol-specific pre-connect inspection on `client` (before selecting
/// or dialing an upstream) and return the per-session [`ProtocolInspector`].
pub async fn pre_connect<S>(
    client: &mut S,
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    handshake_timeout: Duration,
) -> anyhow::Result<PreConnectOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match policy.protocol {
        TcpProtocol::Raw => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(PassthroughInspector),
        }),
        TcpProtocol::Postgres => {
            pre_connect_postgres(client, peer, policy, metrics, handshake_timeout).await
        }
        TcpProtocol::Mysql => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(MysqlInspector::new(peer, policy, metrics)),
        }),
        TcpProtocol::Redis => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(RedisInspector::new(peer, policy, metrics)),
        }),
        TcpProtocol::Ssh => pre_connect_ssh(client, peer, policy, metrics).await,
        TcpProtocol::Mongodb => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: if policy.has_mongodb_policy() {
                Box::new(MongoInspector::new(peer, policy, metrics))
            } else {
                Box::new(PassthroughInspector)
            },
        }),
        TcpProtocol::Mqtt => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(MqttInspector::new(peer, policy, metrics)),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::mysql::{
        MYSQL_CLIENT_COMPRESS, MYSQL_CLIENT_PROTOCOL_41, MYSQL_CLIENT_QUERY_ATTRIBUTES,
        MYSQL_CLIENT_SECURE_CONNECTION, MYSQL_CLIENT_SSL, MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM,
        MYSQL_FORBIDDEN_WITH_POLICY, mysql_set_changes_charset_unsafely,
    };
    use super::postgres::{
        PostgresInspector, is_safe_pg_client_encoding, pg_options_contains_blocked_guc,
        postgres_changes_encoding_unsafely,
    };
    use super::redis::parse_redis_inline_cmd;
    use super::sql_lex::{extract_mysql_use_databases, extract_sql_identifiers, inspect_sql_verbs};
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn ssl_upgrade_rejected_for_mysql_and_postgres_under_policy_or_routes() {
        // Postgres: must_reject_postgres_ssl automatically engages when any policy or route exists,
        // even if postgres_reject_ssl was left at its default (false).
        let bare = ProtocolPolicy::default();
        let no_policy_no_routes = CompiledProtocolPolicy::compile_with_routes(
            "pg-bare",
            TcpProtocol::Postgres,
            &bare,
            false,
        );
        assert!(!no_policy_no_routes.must_reject_postgres_ssl());

        let with_routes = CompiledProtocolPolicy::compile_with_routes(
            "pg-routed",
            TcpProtocol::Postgres,
            &bare,
            true,
        );
        assert!(with_routes.must_reject_postgres_ssl());

        let with_ro = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                postgres_reject_ssl: false,
                ..Default::default()
            },
        );
        assert!(with_ro.must_reject_postgres_ssl());

        // MySQL: server greeting caps have SSL/COMPRESS/ZSTD/QUERY_ATTRIBUTES stripped,
        // and a client SSLRequest packet is rejected rather than entering TlsBypass.
        let mysql_policy = CompiledProtocolPolicy::compile(
            "mysql-ssl",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33061".parse().unwrap();
        let mut insp =
            MysqlInspector::new(peer, mysql_policy, ProtocolMetrics::from_metrics(&metrics));

        // Build a synthetic MySQL v10 Initial Handshake packet advertising all forbidden caps.
        let caps: u32 = MYSQL_CLIENT_SSL
            | MYSQL_CLIENT_COMPRESS
            | MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM
            | MYSQL_CLIENT_QUERY_ATTRIBUTES
            | MYSQL_CLIENT_SECURE_CONNECTION;
        let mut payload = Vec::new();
        payload.push(0x0a); // protocol v10
        payload.extend_from_slice(b"8.0.36\0");
        payload.extend_from_slice(&1u32.to_le_bytes()); // conn id
        payload.extend_from_slice(&[1u8; 8]); // auth-plugin-data-part-1
        payload.push(0); // filler
        payload.extend_from_slice(&(caps as u16).to_le_bytes()); // cap_low
        payload.push(45); // charset
        payload.extend_from_slice(&2u16.to_le_bytes()); // status
        payload.extend_from_slice(&((caps >> 16) as u16).to_le_bytes()); // cap_high
        payload.push(21); // auth_plugin_data_len
        payload.extend_from_slice(&[0u8; 10]); // reserved
        let mut greeting = vec![payload.len() as u8, 0, 0, 0];
        greeting.extend_from_slice(&payload);

        let up = insp.on_upstream(&greeting);
        assert_eq!(up.forward.len(), greeting.len());
        let nul_pos = 4 + 1 + b"8.0.36".len();
        let cap_low_off = nul_pos + 1 + 4 + 8 + 1;
        let cap_high_off = cap_low_off + 2 + 1 + 2;
        let out_low = u16::from_le_bytes([up.forward[cap_low_off], up.forward[cap_low_off + 1]]);
        let out_high = u16::from_le_bytes([up.forward[cap_high_off], up.forward[cap_high_off + 1]]);
        let out_caps = (out_low as u32) | ((out_high as u32) << 16);
        assert_eq!(out_caps & MYSQL_FORBIDDEN_WITH_POLICY, 0);
        assert_ne!(out_caps & MYSQL_CLIENT_SECURE_CONNECTION, 0);

        // Client still attempts 32-byte SSLRequest -> must be rejected and closed.
        let mut ssl_req = vec![32, 0, 0, 1];
        ssl_req.extend_from_slice(&MYSQL_CLIENT_SSL.to_le_bytes());
        ssl_req.extend_from_slice(&[0u8; 28]);
        let act = insp.on_client(&ssl_req);
        assert!(act.close);
        assert!(act.forward.is_empty());
        assert_eq!(act.reply_to_client[4], 0xff);
        assert!(!insp.is_passthrough());
    }

    #[tokio::test]
    async fn pg_encoding_options_explain_mysql_table_into_and_redis_nul_blocked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pg_policy = CompiledProtocolPolicy::compile(
            "pg-ro-p4",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:54325".parse().unwrap();

        // Alert 2: unsafe `client_encoding` in StartupMessage blocked, UTF8 allowed.
        for bad_enc in ["SJIS", "BIG5", "GBK", "UHC", "JOHAB"] {
            let mut body = Vec::new();
            body.extend_from_slice(&196_608u32.to_be_bytes());
            for (pk, pv) in [
                ("user", "ro"),
                ("database", "app"),
                ("client_encoding", bad_enc),
            ] {
                body.extend_from_slice(pk.as_bytes());
                body.push(0);
                body.extend_from_slice(pv.as_bytes());
                body.push(0);
            }
            body.push(0);
            let mut startup = ((4 + body.len()) as u32).to_be_bytes().to_vec();
            startup.extend_from_slice(&body);
            let (mut client_end, mut server_end) = tokio::io::duplex(4096);
            client_end.write_all(&startup).await.unwrap();
            let outcome = pre_connect_postgres(
                &mut server_end,
                peer,
                pg_policy.clone(),
                pmetrics.clone(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked("protocol_blocked")),
                "client_encoding={bad_enc} must be blocked"
            );
            let mut resp = [0u8; 256];
            let n = client_end.read(&mut resp).await.unwrap();
            assert!(n > 0 && resp[0] == b'E');
        }
        assert!(is_safe_pg_client_encoding("UTF8"));
        assert!(is_safe_pg_client_encoding("UTF-8"));
        assert!(is_safe_pg_client_encoding("SQL_ASCII"));

        // Alert 2b: non-UTF-8 raw bytes (e.g. SJIS 0x81 0x5c before `'`) in 'Q' and 'P' blocked.
        let mut insp = PostgresInspector::new_ready(
            peer,
            "ro".into(),
            "app".into(),
            pg_policy.clone(),
            pmetrics.clone(),
        );
        let mut q_payload = b"SELECT E'".to_vec();
        q_payload.extend_from_slice(&[0x81, 0x5c]);
        q_payload.extend_from_slice(b"'; DROP TABLE users; --'\0");
        let mut q_frame = vec![b'Q'];
        q_frame.extend_from_slice(&((4 + q_payload.len()) as u32).to_be_bytes());
        q_frame.extend_from_slice(&q_payload);
        let act = insp.on_client(&q_frame);
        assert!(
            act.forward.is_empty()
                && !act.reply_to_client.is_empty()
                && act.reply_to_client[0] == b'E'
        );

        // Alert 3: vertical tab `\x0b` splitting & bundled getopt flags (`-ec`, `-e-`).
        for bad_opts in [
            "-c application_name=x\x0b-c\x0bdefault_transaction_read_only=off",
            "-ec default_transaction_read_only=off",
            "-ecrole=admin",
            "-e-standard_conforming_strings=off",
            "-c client_encoding=SJIS",
            "-c",
        ] {
            assert!(
                pg_options_contains_blocked_guc(bad_opts),
                "options `{bad_opts:?}` must be blocked"
            );
        }

        // Alert 4: `EXPLAIN ANALYZE WITH RECURSIVE ... SEARCH/CYCLE ... DELETE/UPDATE`.
        for q in [
            "EXPLAIN ANALYZE WITH RECURSIVE t(x) AS (SELECT 1) SEARCH DEPTH FIRST BY x SET ord DELETE FROM users",
            "EXPLAIN (ANALYZE, BUFFERS) WITH RECURSIVE t(x) AS (SELECT 1) CYCLE x SET is_cycle USING path UPDATE users SET admin=true",
        ] {
            let verbs = sql_statement_verbs_for(q, SqlDialect::Postgres);
            assert!(
                verbs.iter().any(|v| pg_policy.sql_verb_blocked(v)),
                "query `{q}` must be blocked under read_only; got {verbs:?}"
            );
        }

        // Alert 5: MySQL 8.0 `TABLE ... INTO OUTFILE` / `DUMPFILE` and `VALUES ... INTO`.
        let mysql_policy = CompiledProtocolPolicy::compile(
            "mysql-ro-p4",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        for q in [
            "TABLE users INTO OUTFILE '/var/lib/mysql-files/dump.txt'",
            "TABLE users INTO DUMPFILE '/tmp/pwn'",
            "VALUES ROW(1, 2) INTO OUTFILE '/tmp/v'",
        ] {
            let verbs = sql_statement_verbs_for(q, SqlDialect::Mysql);
            assert!(
                verbs.iter().any(|v| mysql_policy.sql_verb_blocked(v)),
                "query `{q}` must be blocked under read_only; got {verbs:?}"
            );
        }

        // Alert 6: Redis inline NUL-byte smuggling rejected.
        assert!(parse_redis_inline_cmd(b"FLUSHALL\x00").is_err());
        assert!(parse_redis_inline_cmd(b"MONITOR\x00extra").is_err());
        assert!(parse_redis_inline_cmd(b"\x00PING").is_err());
        let redis_policy = CompiledProtocolPolicy::compile(
            "redis-block-p4",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                blocked_commands: vec!["FLUSHALL".into()],
                ..Default::default()
            },
        );
        let mut r_insp = RedisInspector::new(peer, redis_policy, pmetrics);
        let r_act = r_insp.on_client(b"FLUSHALL\x00\r\n");
        assert!(r_act.close && r_act.forward.is_empty());
    }

    #[test]
    fn pg_mysql_identifier_lexer_pipelining_and_parameter_status_guards() {
        let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let metrics = Metrics::new();

        // 1. Dialect-accurate identifier extraction catches PG nested comments,
        //    dollar-quoted bodies, and Unicode U&"..." identifiers.
        let pg_idents = extract_sql_identifiers(
            "/* outer /* inner */ */ SET client_encoding = 'GBK'",
            SqlDialect::Postgres,
        )
        .unwrap();
        assert!(pg_idents.iter().any(|id| id == "client_encoding"));
        assert!(postgres_changes_encoding_unsafely(
            "SELECT U&\"s\\0065t_config\"('client_encoding','GBK',false)"
        ));
        assert!(postgres_changes_encoding_unsafely(
            "SELECT $$safe$$; SET client_encoding = 'GBK'"
        ));

        // 2. PG encoding/escape mutation via set_config(), DO, and SET standard_conforming_strings.
        let pg_ro = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        for sql in [
            "SELECT set_config('client_encoding', 'GBK', false)",
            "DO $$ BEGIN PERFORM set_config('client_encoding','SJIS',false); END $$",
            "SET standard_conforming_strings = off",
            "SET backslash_quote = on",
        ] {
            let mut insp = PostgresInspector::new_ready(
                peer,
                "u".into(),
                "db".into(),
                pg_ro.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let mut frame = vec![b'Q'];
            let body = [sql.as_bytes(), b"\0"].concat();
            frame.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            frame.extend_from_slice(&body);
            let d = insp.on_client(&frame);
            assert!(
                d.forward.is_empty() && d.reply_to_client.first() == Some(&b'E'),
                "PG must reject unsafe GUC mutation without forwarding: {sql}"
            );
        }

        // 3. PG pipelining guard: second Query while awaiting ReadyForQuery after safe SET closes.
        let pg_no_drop = CompiledProtocolPolicy::compile(
            "pg-no-drop",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mk_q = |sql: &str| {
            let body = [sql.as_bytes(), b"\0"].concat();
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mut pipelined = mk_q("SET client_encoding = 'UTF8'");
        pipelined.extend_from_slice(&mk_q("SELECT 1"));
        let d = insp.on_client(&pipelined);
        assert!(
            d.close,
            "pipelined query behind SET client_encoding must close"
        );
        assert!(
            d.forward.is_empty(),
            "close decision must not forward bytes upstream"
        );

        // 4. PG upstream ParameterStatus standard_conforming_strings=off and backslash_quote=on close.
        for ps_body in [
            b"standard_conforming_strings\0off\0".as_slice(),
            b"backslash_quote\0on\0".as_slice(),
        ] {
            let mut insp = PostgresInspector::new(
                peer,
                "u".into(),
                "db".into(),
                pg_ro.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let mut ps = vec![b'S'];
            ps.extend_from_slice(&((4 + ps_body.len()) as u32).to_be_bytes());
            ps.extend_from_slice(ps_body);
            let up = insp.on_upstream(&ps);
            assert!(up.close && up.forward.is_empty());
        }

        // 5. MySQL conditional comment and backslash-escaped string encoding mutation blocked.
        let mysql_ro = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        for sql in [
            "/*!50000 SET NAMES gbk */",
            "SELECT 'a\\''; SET character_set_client = gbk",
        ] {
            let mut insp = MysqlInspector::new(
                peer,
                mysql_ro.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
            let len = payload.len();
            let mut pkt = vec![
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                0,
            ];
            pkt.extend_from_slice(&payload);
            let d = insp.on_client(&pkt);
            assert!(
                d.close && d.forward.is_empty(),
                "MySQL must close on encoding bypass: {sql}"
            );
        }
    }

    #[test]
    fn pg_quote_continuation_pipelined_barriers_and_mysql_ansi_quotes() {
        let peer: SocketAddr = "127.0.0.1:4445".parse().unwrap();
        let metrics = Metrics::new();

        // 1. PG multiline escape-string continuation (`quotecontinue`) inherits `<xe>`
        //    backslash escaping across newline + comment while subsequent ordinary literals do not.
        let pg_cont_sql = "SELECT E'a' -- c\n 'b\\'\"' , 'c\\' ; DROP TABLE t; -- \"'";
        let verbs = sql_statement_verbs_for(pg_cont_sql, SqlDialect::Postgres);
        assert!(
            verbs.iter().any(|v| v == "DROP"),
            "PG quotecontinue must detect DROP after newline-continued E'...' literal: {verbs:?}"
        );
        let pg_cont_enc = "SELECT E'a'\n'b\\'\"', 'c\\'; SET client_encoding = 'GBK'; -- \"'";
        assert!(
            postgres_changes_encoding_unsafely(pg_cont_enc),
            "PG quotecontinue must detect hidden SET client_encoding"
        );

        // 2. PG pipelined ReadyForQuery ('Z'): first 'Z' from earlier benign query must NOT
        //    clear param_barrier_syncs armed by a second pipelined SET query.
        let pg_no_drop = CompiledProtocolPolicy::compile(
            "pg-no-drop",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        let mk_q = |sql: &str| {
            let body = [sql.as_bytes(), b"\0"].concat();
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_ready = || vec![b'Z', 0, 0, 0, 5, b'I'];
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut batch = mk_q("SELECT 1");
        batch.extend_from_slice(&mk_q("SET client_encoding = 'UTF8'"));
        let d1 = insp.on_client(&batch);
        assert!(!d1.close && d1.forward.len() == batch.len());
        // Upstream sends first 'Z' (for SELECT 1); barrier for SET must remain active!
        let _ = insp.on_upstream(&mk_ready());
        let d2 = insp.on_client(&mk_q("SELECT 2"));
        assert!(
            d2.close && d2.forward.is_empty(),
            "query after only 1st ReadyForQuery must close while SET is still in flight"
        );

        // 3. PG extended-query Parse + Sync -> ReadyForQuery, then Bind + Execute + Query pipeline.
        let mut insp_ext = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mk_parse = |stmt: &str, sql: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut f = vec![b'P'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_bind = |portal: &str, stmt: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            let mut f = vec![b'B'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_exec = |portal: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            let mut f = vec![b'E'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_sync = || vec![b'S', 0, 0, 0, 4];

        let mut prep = mk_parse("s1", "SET client_encoding = 'UTF8'");
        prep.extend_from_slice(&mk_sync());
        let r_prep = insp_ext.on_client(&prep);
        assert!(!r_prep.close);
        let _ = insp_ext.on_upstream(&mk_ready());

        // Now Bind + Execute(s1) + pipelined Query must close without forwarding!
        let mut exec_pipe = mk_bind("p1", "s1");
        exec_pipe.extend_from_slice(&mk_exec("p1"));
        exec_pipe.extend_from_slice(&mk_q("SELECT 2"));
        let r_exec = insp_ext.on_client(&exec_pipe);
        assert!(
            r_exec.close && r_exec.forward.is_empty(),
            "pipelined Query behind extended Execute of state-changing prepared stmt must close"
        );

        // 4. MySQL ANSI_QUOTES asymmetric quoting (`"` escapes off, `'` escapes on)
        //    and double-quoted system variables / USE databases.
        let ansi_sql = "SELECT \"a\\\" , 'b\\''; DROP TABLE t; -- ' \"";
        let mysql_verbs = sql_statement_verbs_for(ansi_sql, SqlDialect::Mysql);
        assert!(
            mysql_verbs.iter().any(|v| v == "DROP"),
            "MySQL ANSI_QUOTES asymmetric quoting must detect DROP: {mysql_verbs:?}"
        );
        let ansi_use = "SELECT \"a\\\" , 'b\\''; USE \"secret_db\"; -- ' \"";
        let mysql_dbs = extract_mysql_use_databases(ansi_use);
        assert!(
            mysql_dbs.iter().any(|d| d == "secret_db"),
            "MySQL ANSI_QUOTES USE extraction must find double-quoted secret_db: {mysql_dbs:?}"
        );
        assert!(
            mysql_set_changes_charset_unsafely("SET \"character_set_client\" = 'gbk'"),
            "MySQL ANSI_QUOTES double-quoted system variable must be detected"
        );
        assert!(
            mysql_set_changes_charset_unsafely("SET \"sql_mode\" = 'ANSI_QUOTES'"),
            "MySQL ANSI_QUOTES double-quoted sql_mode must be detected"
        );
    }

    #[test]
    fn vertical_tab_bare_cr_protocol41_downgrade_and_pg_extended_query_barriers() {
        let peer: SocketAddr = "127.0.0.1:54399".parse().unwrap();
        let metrics = Metrics::new();

        // 1. Vertical tab (0x0B) whitespace must not bypass SQL verb or USE extraction.
        for dialect in [SqlDialect::Postgres, SqlDialect::Mysql] {
            let verbs = sql_statement_verbs_for("\x0bDROP TABLE users", dialect);
            assert!(
                verbs.iter().any(|v| v == "DROP"),
                "0x0B leading whitespace must not hide DROP in {dialect:?}: {verbs:?}"
            );
            let verbs2 = sql_statement_verbs_for("SELECT 1;\x0bDELETE FROM users", dialect);
            assert!(
                verbs2.iter().any(|v| v == "DELETE"),
                "0x0B after semicolon must not hide DELETE in {dialect:?}: {verbs2:?}"
            );
        }
        let vt_use = extract_mysql_use_databases("\x0bUSE\x0bsecret_db");
        assert!(
            vt_use.iter().any(|d| d == "secret_db"),
            "0x0B around USE must extract secret_db: {vt_use:?}"
        );
        // Unexpected ASCII control bytes outside quotes/comments fail closed.
        assert!(inspect_sql_verbs("\x01SELECT 1", SqlDialect::Postgres, true).is_err());

        // 2. PostgreSQL `--` comments terminate on bare CR (`\r`, 0x0D) as well as LF.
        let cr_verbs = sql_statement_verbs_for(
            "SELECT 1; -- comment\rDROP TABLE users",
            SqlDialect::Postgres,
        );
        assert!(
            cr_verbs.iter().any(|v| v == "DROP"),
            "PG bare CR must end `--` comment and expose DROP: {cr_verbs:?}"
        );
        assert!(
            postgres_changes_encoding_unsafely("SELECT 1; -- comment\rSET client_encoding = 'GBK'"),
            "PG bare CR after `--` must expose SET client_encoding"
        );

        // 3. PostgreSQL startup ReadyForQuery ('Z') barrier and server-confirmed Extended Query state.
        let pg_no_drop = CompiledProtocolPolicy::compile(
            "pg-wave10a",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        let mk_q = |sql: &str| {
            let body = [sql.as_bytes(), b"\0"].concat();
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_parse = |stmt: &str, sql: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut f = vec![b'P'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_bind = |portal: &str, stmt: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            let mut f = vec![b'B'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_exec = |portal: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            let mut f = vec![b'E'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_close = |target: u8, name: &str| {
            let mut body = vec![target];
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            let mut f = vec![b'C'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_sync = || vec![b'S', 0, 0, 0, 4];
        let mk_ready = || vec![b'Z', 0, 0, 0, 5, b'I'];
        let mk_err = || vec![b'E', 0, 0, 0, 5, 0];
        let mk_close_ok = || vec![b'3', 0, 0, 0, 4];

        // 3a. Premature query before startup ReadyForQuery ('Z') is rejected.
        let mut insp_pre = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let pre = insp_pre.on_client(&mk_q("SELECT 1"));
        assert!(
            pre.close && pre.forward.is_empty(),
            "query before startup ReadyForQuery must fail closed"
        );

        // 3b. Duplicate named Parse/Bind and error-ignored Close must NOT evict state-changing stmt.
        let mut insp = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        // Feed startup ReadyForQuery.
        assert!(!insp.on_upstream(&mk_ready()).close);
        // Prepare state-changing named statement "s1" + Sync -> ParseComplete + ReadyForQuery.
        let mut step1 = mk_parse("s1", "SET client_encoding = 'UTF8'");
        step1.extend_from_slice(&mk_sync());
        assert!(!insp.on_client(&step1).close);
        assert!(!insp.on_upstream(&[b'1', 0, 0, 0, 4]).close);
        assert!(!insp.on_upstream(&mk_ready()).close);

        // Duplicate named Parse("s1", "SELECT 1") fails on server (42P05) + trailing Close('S', "s1")
        // is ignored in error-ignore mode until Sync -> server returns ErrorResponse + ReadyForQuery.
        let mut step2 = mk_parse("s1", "SELECT 1");
        step2.extend_from_slice(&mk_close(b'S', "s1"));
        step2.extend_from_slice(&mk_sync());
        assert!(!insp.on_client(&step2).close);
        assert!(!insp.on_upstream(&mk_err()).close);
        assert!(!insp.on_upstream(&mk_ready()).close);

        // "s1" is still alive on server -> Bind + Execute + Sync + pipelined SELECT must close!
        let mut step3 = mk_bind("p1", "s1");
        step3.extend_from_slice(&mk_exec("p1"));
        step3.extend_from_slice(&mk_sync());
        step3.extend_from_slice(&mk_q("SELECT 2"));
        let r3 = insp.on_client(&step3);
        assert!(
            r3.close && r3.forward.is_empty(),
            "state-changing s1 must stay tracked after failed duplicate Parse and error-ignored Close"
        );

        // 3c. Server-confirmed CloseComplete ('3') DOES clear "s1" so subsequent Bind+Exec+Q succeeds.
        let mut insp2 = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut p1 = mk_parse("s1", "SET client_encoding = 'UTF8'");
        p1.extend_from_slice(&mk_sync());
        assert!(!insp2.on_client(&p1).close);
        let _ = insp2.on_upstream(&[b'1', 0, 0, 0, 4]);
        let _ = insp2.on_upstream(&mk_ready());
        let mut c1 = mk_close(b'S', "s1");
        c1.extend_from_slice(&mk_sync());
        assert!(!insp2.on_client(&c1).close);
        let _ = insp2.on_upstream(&mk_close_ok());
        let _ = insp2.on_upstream(&mk_ready());
        let mut benign = mk_parse("s1", "SELECT 1");
        benign.extend_from_slice(&mk_bind("p1", "s1"));
        benign.extend_from_slice(&mk_exec("p1"));
        benign.extend_from_slice(&mk_sync());
        benign.extend_from_slice(&mk_q("SELECT 2"));
        assert!(!insp2.on_client(&benign).close);

        // 4. MySQL HandshakeResponse320 downgrade (missing MYSQL_CLIENT_PROTOCOL_41) is rejected.
        let mysql_policy = CompiledProtocolPolicy::compile(
            "mysql-proto41",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                allowed_users: vec!["ro_user".into()],
                ..Default::default()
            },
        );
        let mut m_insp =
            MysqlInspector::new(peer, mysql_policy, ProtocolMetrics::from_metrics(&metrics));
        let _ = m_insp.on_upstream(&[7, 0, 0, 0, 0x0a, b'8', 0, 0, 0, 0, 0]);
        // 32+ byte packet lacking MYSQL_CLIENT_PROTOCOL_41 (0x0200), padded to bypass length check.
        let mut hs320 = Vec::new();
        let flags320: u32 = MYSQL_CLIENT_SECURE_CONNECTION; // missing MYSQL_CLIENT_PROTOCOL_41!
        hs320.extend_from_slice(&flags320.to_le_bytes());
        hs320.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs320.push(45);
        hs320.extend_from_slice(&[0u8; 23]);
        hs320.extend_from_slice(b"ro_user\0\0");
        let mut pkt320 = vec![hs320.len() as u8, 0, 0, 1];
        pkt320.extend_from_slice(&hs320);
        let m_act = m_insp.on_client(&pkt320);
        assert!(
            m_act.close && m_act.forward.is_empty(),
            "MySQL handshake missing CLIENT_PROTOCOL_41 must fail closed"
        );
    }

    #[test]
    fn explain_describe_refresh_bypasses_and_redis_auth_lockout() {
        let peer: SocketAddr = "127.0.0.1:4447".parse().unwrap();
        let metrics = Metrics::new();

        // 1. MySQL EXPLAIN/DESCRIBE/DESC ANALYZE & FORMAT=TREE & FOR SCHEMA bypasses blocked.
        let mysql_ro = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mysql_block = CompiledProtocolPolicy::compile(
            "mysql-block",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                blocked_commands: vec!["DELETE".into(), "UPDATE".into()],
                ..Default::default()
            },
        );
        for sql in [
            "EXPLAIN ANALYZE FORMAT=TREE DELETE t1 FROM users AS t1 JOIN users AS t2 ON t1.id = t2.id",
            "EXPLAIN ANALYZE FORMAT=TREE UPDATE users AS t1 JOIN users AS t2 ON t1.id = t2.id SET t1.role = 'admin'",
            "DESC ANALYZE DELETE t1 FROM users AS t1 JOIN users AS t2 ON t1.id = t2.id",
            "DESCRIBE ANALYZE UPDATE users AS t1 JOIN users AS t2 ON t1.id = t2.id SET t1.role = 'admin'",
            "EXPLAIN FOR SCHEMA orders DELETE FROM users",
        ] {
            let verbs = sql_statement_verbs_for(sql, SqlDialect::Mysql);
            assert!(
                verbs.iter().any(|v| mysql_ro.sql_verb_blocked(v)),
                "MySQL read_only must block: {sql} (verbs={verbs:?})"
            );
            assert!(
                verbs.iter().any(|v| mysql_block.sql_verb_blocked(v)),
                "MySQL blocked_commands must block: {sql} (verbs={verbs:?})"
            );
        }
        // Benign DESCRIBE/EXPLAIN still allowed under read_only.
        for benign in [
            "DESCRIBE users",
            "DESC users id",
            "EXPLAIN FORMAT=JSON SELECT * FROM users",
            "EXPLAIN SELECT update_count FROM stats",
        ] {
            let verbs = sql_statement_verbs_for(benign, SqlDialect::Mysql);
            assert!(
                verbs.iter().all(|v| !mysql_ro.sql_verb_blocked(v)),
                "benign MySQL EXPLAIN/DESCRIBE must stay allowed: {benign} (verbs={verbs:?})"
            );
        }

        // 2. PostgreSQL EXPLAIN (ANALYZE) REFRESH MATERIALIZED VIEW blocked.
        let pg_ro = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let pg_block = CompiledProtocolPolicy::compile(
            "pg-block",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["REFRESH".into()],
                ..Default::default()
            },
        );
        for sql in [
            "EXPLAIN (ANALYZE) REFRESH MATERIALIZED VIEW public.mv WITH NO DATA",
            "EXPLAIN ANALYZE REFRESH MATERIALIZED VIEW public.mv",
            "REFRESH MATERIALIZED VIEW public.mv",
        ] {
            let verbs = sql_statement_verbs_for(sql, SqlDialect::Postgres);
            assert!(
                verbs.iter().any(|v| pg_ro.sql_verb_blocked(v)),
                "PG read_only must block: {sql} (verbs={verbs:?})"
            );
            assert!(
                verbs.iter().any(|v| pg_block.sql_verb_blocked(v)),
                "PG blocked_commands must block: {sql} (verbs={verbs:?})"
            );
        }
        let pg_benign_verbs = sql_statement_verbs_for(
            "EXPLAIN (BUFFERS, FORMAT JSON) SELECT 1",
            SqlDialect::Postgres,
        );
        assert!(pg_benign_verbs.iter().all(|v| !pg_ro.sql_verb_blocked(v)));

        // 3. Redis max_auth_failures cannot be bypassed via:
        //    (a) pipelined AUTH + SUBSCRIBE,
        //    (b) excessive pipelined AUTH bursts,
        //    (c) MULTI / AUTH / EXEC,
        //    (d) UNSUBSCRIBE c1..cN + AUTH,
        //    (e) CLIENT REPLY OFF + AUTH,
        //    (f) RESP3 out-of-band push `>` frame before -WRONGPASS.
        let redis_policy = CompiledProtocolPolicy::compile(
            "redis-auth",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                read_only: true,
                max_auth_failures: 2,
                ..Default::default()
            },
        );

        // (a) Pipelined 2x AUTH + SUBSCRIBE: upstream must still count both -WRONGPASS and close.
        let mut r1 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let c1 = r1.on_client(b"AUTH g1\r\nAUTH g2\r\nSUBSCRIBE ch\r\n");
        assert!(!c1.close);
        let u1 = r1.on_upstream(b"-WRONGPASS bad\r\n-WRONGPASS bad\r\n");
        assert!(
            u1.close,
            "pipelined AUTH + SUBSCRIBE must still enforce max_auth_failures"
        );

        // (b) Pipelining more than max_auth_failures AUTH attempts closes immediately on client side.
        let mut r2 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let c2 = r2.on_client(b"AUTH g1\r\nAUTH g2\r\nAUTH g3\r\n");
        assert!(c2.close);

        // (c) MULTI + AUTH blocked immediately.
        let mut r3 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r3.on_client(b"MULTI\r\n").close);
        let c3 = r3.on_client(b"AUTH admin guess\r\n");
        assert!(c3.close && c3.forward.is_empty());

        // (d) UNSUBSCRIBE c1 c2 + AUTH blocked immediately.
        let mut r4 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r4.on_client(b"UNSUBSCRIBE c1 c2\r\n").close);
        let c4 = r4.on_client(b"AUTH admin guess\r\n");
        assert!(c4.close && c4.forward.is_empty());

        // (e) CLIENT REPLY OFF + AUTH blocked immediately (when CLIENT allowed).
        let redis_auth_only = CompiledProtocolPolicy::compile(
            "redis-auth-only",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                max_auth_failures: 2,
                ..Default::default()
            },
        );
        let mut r5 = RedisInspector::new(
            peer,
            redis_auth_only.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r5.on_client(b"CLIENT REPLY OFF\r\n").close);
        let c5 = r5.on_client(b"AUTH admin guess\r\n");
        assert!(c5.close && c5.forward.is_empty());

        // (f) RESP3 push frame `>` does not consume pending AUTH slot.
        let mut r6 = RedisInspector::new(
            peer,
            redis_auth_only,
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r6.on_client(b"AUTH g1\r\nAUTH g2\r\n").close);
        let u6 = r6
            .on_upstream(b">2\r\n$10\r\ninvalidate\r\n*0\r\n-WRONGPASS bad\r\n-WRONGPASS bad\r\n");
        assert!(
            u6.close,
            "RESP3 push frame must not consume AUTH slot and bypass lockout"
        );
    }

    #[test]
    fn pg_name_limits_quoted_explain_mysql_binlog_opcodes_and_redis_streamed_bulk() {
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();

        // 1. PostgreSQL: NAMEDATALEN (>63B) rejected on Parse, Bind, Execute, Close;
        //    oversized Close (>1MiB) fails closed; replication startup param blocked.
        let pg_pol = CompiledProtocolPolicy::compile(
            "pg-p13",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut pg = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_pol.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let long_name = "a".repeat(64);
        let mut parse_frame = vec![b'P'];
        let mut body = Vec::new();
        body.extend_from_slice(long_name.as_bytes());
        body.push(0);
        body.extend_from_slice(b"SELECT 1\0");
        body.extend_from_slice(&0u16.to_be_bytes());
        parse_frame.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
        parse_frame.extend_from_slice(&body);
        assert!(
            pg.on_client(&parse_frame).close,
            "PG Parse stmt name > 63 bytes must fail closed"
        );

        let mut pg_close = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_pol.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut huge_close = vec![b'C'];
        huge_close.extend_from_slice(&((MAX_INSPECT_FRAME + 16) as u32).to_be_bytes());
        assert!(
            pg_close.on_client(&huge_close).close,
            "oversized PG Close frame must fail closed"
        );

        // PG StartupMessage with replication=database must be rejected under allowed_databases or SQL policy.
        let pg_db_pol = CompiledProtocolPolicy::compile(
            "pg-db",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                allowed_databases: vec!["app".into()],
                ..Default::default()
            },
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (mut client_end, mut proxy_end) = tokio::io::duplex(4096);
            let mut startup_body = Vec::new();
            startup_body.extend_from_slice(&196_608u32.to_be_bytes());
            startup_body.extend_from_slice(b"user\0u\0database\0app\0replication\0database\0\0");
            let mut startup_frame = ((4 + startup_body.len()) as u32).to_be_bytes().to_vec();
            startup_frame.extend_from_slice(&startup_body);
            client_end.write_all(&startup_frame).await.unwrap();
            let outcome = pre_connect_postgres(
                &mut proxy_end,
                peer,
                pg_db_pol,
                ProtocolMetrics::from_metrics(&metrics),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked(_)),
                "PG replication=database startup param must be rejected"
            );
        });

        // 2. SQL lexer: PostgreSQL quoted EXPLAIN ("analyze") / U&"..." & MariaDB ANALYZE DML.
        let pg_q = sql_statement_verbs_for(
            "EXPLAIN (\"analyze\") DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(pg_q.contains(&"ANALYZE".to_string()), "got {pg_q:?}");
        assert!(pg_q.contains(&"DELETE".to_string()), "got {pg_q:?}");

        let pg_u = sql_statement_verbs_for(
            "EXPLAIN (U&\"anal\\0079ze\") DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(pg_u.contains(&"ANALYZE".to_string()), "got {pg_u:?}");
        assert!(pg_u.contains(&"DELETE".to_string()), "got {pg_u:?}");

        let maria =
            sql_statement_verbs_for("ANALYZE FORMAT=JSON DELETE FROM users", SqlDialect::Mysql);
        assert!(maria.contains(&"DELETE".to_string()), "got {maria:?}");
        let maria_tbl = sql_statement_verbs_for("ANALYZE TABLE users", SqlDialect::Mysql);
        assert_eq!(maria_tbl, vec!["ANALYZE"]);

        // 3. MySQL post-auth binary opcode allowlist blocks COM_BINLOG_DUMP (0x12) & COM_CLONE (0x21).
        let my_pol = CompiledProtocolPolicy::compile(
            "my-p13",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut my = MysqlInspector::new(peer, my_pol, ProtocolMetrics::from_metrics(&metrics));
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut pkt = vec![hs.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&hs);
        assert!(!my.on_client(&pkt).close);
        let _ = my.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        for bad_op in [0x12u8, 0x13, 0x15, 0x1e, 0x21, 0x22] {
            let frame = [1u8, 0, 0, 0, bad_op];
            let act = my.on_client(&frame);
            assert!(
                act.forward.is_empty() && act.reply_to_client[4] == 0xff,
                "MySQL opcode 0x{bad_op:02x} must be blocked"
            );
        }
        // Safe allowlisted COM_PING (0x0e) stays allowed.
        let ping = [1u8, 0, 0, 0, 0x0e];
        let ping_act = my.on_client(&ping);
        assert_eq!(ping_act.forward.as_ref(), &ping);

        // 4. Redis streaming upstream framer handles >1MiB bulk INSIDE array in O(1) memory,
        //    and 1-byte trickle client+upstream frames parse identically without O(N²).
        let rd_pol = CompiledProtocolPolicy::compile(
            "rd-p13",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                read_only: true,
                max_auth_failures: 1,
                ..Default::default()
            },
        );
        let mut rd = RedisInspector::new(peer, rd_pol, ProtocolMetrics::from_metrics(&metrics));
        // Feed client command 1 byte at a time: GET big + AUTH bad
        let client_wire = b"*2\r\n$3\r\nGET\r\n$3\r\nbig\r\n*2\r\n$4\r\nAUTH\r\n$3\r\nbad\r\n";
        let mut forwarded_c = Vec::new();
        for b in client_wire {
            let act = rd.on_client(&[*b]);
            assert!(!act.close);
            forwarded_c.extend_from_slice(&act.forward);
        }
        assert_eq!(forwarded_c, client_wire);

        // Upstream sends *1\r\n followed by a 2 MiB bulk string inside the array,
        // streamed in chunks, followed by -WRONGPASS for the pipelined AUTH.
        let big_len = 2 * 1024 * 1024;
        let hdr = format!("*1\r\n${big_len}\r\n");
        let a_hdr = rd.on_upstream(hdr.as_bytes());
        assert!(!a_hdr.close);
        assert_eq!(a_hdr.forward.as_ref(), hdr.as_bytes());
        assert!(
            rd.upstream_buf.is_empty(),
            "header must stream without buffering"
        );
        let chunk = vec![b'x'; 65_536];
        for _ in 0..(big_len / chunk.len()) {
            let a = rd.on_upstream(&chunk);
            assert!(!a.close);
            assert_eq!(a.forward.len(), chunk.len());
            assert!(
                rd.upstream_buf.is_empty(),
                "bulk payload must stream in O(1) memory"
            );
        }
        let tail = rd.on_upstream(b"\r\n-WRONGPASS invalid\r\n");
        assert!(
            tail.close,
            "AUTH failure right after streamed >1MiB array reply must still trigger lockout"
        );
    }

    #[test]
    fn oversized_pg_bind_and_mysql_frames_keep_alignment_and_opcode_allowlist() {
        let peer: SocketAddr = "127.0.0.1:41414".parse().unwrap();
        let metrics = crate::metrics::Metrics::new();

        // 1. PostgreSQL: oversized (>1MiB) Bind under SQL policy must still
        //    push to `pending_bind_clears` so its BindComplete does not shift
        //    the queue and prematurely clear a later Bind's pending clear.
        let pg_pol = CompiledProtocolPolicy::compile(
            "pg-p14",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut pg = PostgresInspector::new(
            peer,
            "app".into(),
            "mydb".into(),
            pg_pol,
            ProtocolMetrics::from_metrics(&metrics),
        );
        // ReadyForQuery ('Z', len=5, 'I') so post-auth framing is active.
        assert!(!pg.on_upstream(b"Z\x00\x00\x00\x05I").close);

        // Send an oversized Bind header (declared len = MAX_INSPECT_FRAME + 64).
        let big_len = (MAX_INSPECT_FRAME + 64) as u32;
        let mut big_bind = Vec::with_capacity(64);
        big_bind.push(b'B');
        big_bind.extend_from_slice(&big_len.to_be_bytes());
        big_bind.extend_from_slice(b"p1\0s1\0\0\0\0\0\0\0");
        let act = pg.on_client(&big_bind);
        assert!(!act.close, "oversized Bind may stream in skip mode");
        assert_eq!(
            pg.pending_bind_clears.len(),
            1,
            "oversized Bind must record a pending_bind_clears slot"
        );
        assert!(
            pg.has_unsynced_ext_ops,
            "oversized Bind must mark unsynced extended ops"
        );
        // Drain the rest of the oversized Bind payload.
        let remaining = (big_len as usize + 1) - big_bind.len();
        let drain_chunk = vec![b'a'; remaining];
        assert!(!pg.on_client(&drain_chunk).close);
        // Upstream replies BindComplete ('2', len=4) -> consumes the oversized Bind's slot.
        assert!(!pg.on_upstream(b"2\x00\x00\x00\x04").close);
        assert!(pg.pending_bind_clears.is_empty());

        // Oversized Execute/Describe/Sync/Flush must fail closed (never skip-mode).
        for tag in *b"EDSHQPCF" {
            let mut pg2 = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                CompiledProtocolPolicy::compile(
                    "pg-p14-ctl",
                    TcpProtocol::Postgres,
                    &ProtocolPolicy {
                        read_only: true,
                        ..Default::default()
                    },
                ),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!pg2.on_upstream(b"Z\x00\x00\x00\x05I").close);
            let mut big_ctl = Vec::new();
            big_ctl.push(tag);
            big_ctl.extend_from_slice(&((MAX_INSPECT_FRAME + 32) as u32).to_be_bytes());
            big_ctl.extend_from_slice(&[0u8; 32]);
            let a = pg2.on_client(&big_ctl);
            assert!(
                a.close && a.forward.is_empty(),
                "oversized PG control frame '{}' must fail closed",
                tag as char
            );
        }

        // 2. MySQL: oversized (>1MiB) post-auth frames must enforce the opcode
        //    allowlist (only 0x17 COM_STMT_EXECUTE and 0x18 COM_STMT_SEND_LONG_DATA
        //    may stream oversized under policy; 0x12/0x13/0x15/0x1e/0x21 must block).
        let my_pol = CompiledProtocolPolicy::compile(
            "my-p14",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut hs_pkt = vec![hs.len() as u8, 0, 0, 1];
        hs_pkt.extend_from_slice(&hs);

        let oversized_len: u32 = (MAX_INSPECT_FRAME + 64) as u32;
        let len_le = oversized_len.to_le_bytes();
        for bad_op in [0x03u8, 0x12, 0x13, 0x15, 0x16, 0x1e, 0x21] {
            let mut my = MysqlInspector::new(
                peer,
                my_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!my.on_client(&hs_pkt).close);
            let _ = my.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
            let hdr = [len_le[0], len_le[1], len_le[2], 0, bad_op, 0, 0, 0];
            let a = my.on_client(&hdr);
            assert!(
                a.close && a.forward.is_empty(),
                "oversized MySQL opcode 0x{bad_op:02x} must fail closed"
            );
        }
        // Oversized COM_STMT_SEND_LONG_DATA (0x18) is allowed to stream.
        let mut my_ok = MysqlInspector::new(peer, my_pol, ProtocolMetrics::from_metrics(&metrics));
        assert!(!my_ok.on_client(&hs_pkt).close);
        let _ = my_ok.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        let ok_hdr = [len_le[0], len_le[1], len_le[2], 0, 0x18, 1, 0, 0, 0, 0, 0];
        let a_ok = my_ok.on_client(&ok_hdr);
        assert!(
            !a_ok.close && a_ok.forward.as_ref() == ok_hdr,
            "oversized COM_STMT_SEND_LONG_DATA (0x18) should be allowed to stream"
        );
    }

    #[test]
    fn exhaustive_256_opcode_and_tag_sweep_mysql_and_postgres() {
        let peer: SocketAddr = "127.0.0.1:41415".parse().unwrap();
        let metrics = crate::metrics::Metrics::new();

        // ── 1. Exhaustive MySQL 0x00..=0xFF sweep (normal + oversized) ──────
        let my_pol = CompiledProtocolPolicy::compile(
            "my-sweep",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut hs_pkt = vec![hs.len() as u8, 0, 0, 1];
        hs_pkt.extend_from_slice(&hs);

        let make_mysql = || {
            let mut my = MysqlInspector::new(
                peer,
                my_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!my.on_client(&hs_pkt).close);
            let _ = my.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
            my
        };

        // Explicit normal-size safe read-only / connection-control opcodes.
        // Note: 0x03 (COM_QUERY) & 0x16 (COM_STMT_PREPARE) are tested with a
        // write statement ("INSERT INTO t VALUES (1)") so they MUST also block;
        // 0x17 (COM_STMT_EXECUTE) is tested with an unknown stmt_id so it fails
        // closed too unless prepared.
        let allowed_normal_mysql: &[u8] = &[
            0x01, // COM_QUIT
            0x02, // COM_INIT_DB (valid db name)
            0x04, // COM_FIELD_LIST
            0x09, // COM_STATISTICS
            0x0e, // COM_PING
            0x11, // COM_CHANGE_USER (ACL + safe charset checked, resets auth state)
            0x17, // COM_STMT_EXECUTE (executes only statements vetted by COM_STMT_PREPARE 0x16)
            0x18, // COM_STMT_SEND_LONG_DATA
            0x19, // COM_STMT_CLOSE
            0x1a, // COM_STMT_RESET
            0x1b, // COM_SET_OPTION (toggles multi-statements; parser inspects all `;`-separated statements)
            0x1c, // COM_STMT_FETCH
            0x1f, // COM_RESET_CONNECTION
        ];
        // Explicit oversized (> MAX_INSPECT_FRAME) allowlist under read_only policy.
        let allowed_oversized_mysql: &[u8] = &[
            0x17, // COM_STMT_EXECUTE (only when prepared stmt_id is known/safe or checked)
            0x18, // COM_STMT_SEND_LONG_DATA
        ];

        let oversized_len: u32 = (MAX_INSPECT_FRAME + 64) as u32;
        let len_le = oversized_len.to_le_bytes();

        for op in 0x00u8..=0xFF {
            // Normal frame with write-like payload (or minimal valid payload).
            let mut my = make_mysql();
            let payload: Vec<u8> = match op {
                0x03 | 0x16 => {
                    let mut v = vec![op];
                    v.extend_from_slice(b"INSERT INTO t VALUES (1)");
                    v
                }
                0x02 => vec![op, b'd', b'b'],
                _ => vec![op, 1, 0, 0, 0, 0, 0, 0, 0],
            };
            let mut pkt = vec![payload.len() as u8, 0, 0, 0];
            pkt.extend_from_slice(&payload);
            let act = my.on_client(&pkt);
            if !allowed_normal_mysql.contains(&op) {
                assert!(
                    act.forward.is_empty() && (act.close || !act.reply_to_client.is_empty()),
                    "MySQL normal opcode 0x{op:02x} bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    act.close,
                    act.forward.len(),
                    act.reply_to_client.len()
                );
            }

            // Oversized frame (> MAX_INSPECT_FRAME).
            let mut my_big = make_mysql();
            let hdr = [len_le[0], len_le[1], len_le[2], 0, op, 9, 0, 0, 0, 0, 0];
            let act_big = my_big.on_client(&hdr);
            if !allowed_oversized_mysql.contains(&op) {
                assert!(
                    act_big.forward.is_empty()
                        && (act_big.close || !act_big.reply_to_client.is_empty()),
                    "MySQL oversized opcode 0x{op:02x} bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    act_big.close,
                    act_big.forward.len(),
                    act_big.reply_to_client.len()
                );
            }
        }

        // Verify MySQL 0x11 (COM_CHANGE_USER) STILL blocks unsafe GBK charset (28).
        {
            let mut m = make_mysql();
            let mut payload = vec![0x11u8];
            payload.extend_from_slice(b"app\0"); // user
            payload.push(0); // auth_len = 0
            payload.extend_from_slice(b"mydb\0"); // db
            payload.extend_from_slice(&28u16.to_le_bytes()); // GBK (unsafe multibyte charset)
            let mut pkt = Vec::with_capacity(4 + payload.len());
            let len = payload.len();
            pkt.push((len & 0xff) as u8);
            pkt.push(((len >> 8) & 0xff) as u8);
            pkt.push(((len >> 16) & 0xff) as u8);
            pkt.push(0);
            pkt.extend_from_slice(&payload);
            let act = m.on_client(&pkt);
            assert!(
                act.forward.is_empty() && (act.close || !act.reply_to_client.is_empty()),
                "MySQL COM_CHANGE_USER with unsafe GBK charset 28 must be blocked"
            );
        }

        // ── 2. Exhaustive PostgreSQL 0x00..=0xFF tag sweep (normal + oversized) ─
        let pg_pol = CompiledProtocolPolicy::compile(
            "pg-sweep",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let make_pg = || {
            let mut pg = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                pg_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!pg.on_upstream(b"Z\x00\x00\x00\x05I").close);
            pg
        };

        // Normal PG frontend tags allowed with minimal benign/framing payload
        // under read_only policy (Note: 'Q' and 'P' are tested with INSERT SQL
        // so they MUST block; 'E' with unknown portal, 'F' function call, 'd'/'c'/'f'
        // CopyData outside COPY must block).
        let allowed_normal_pg: &[u8] = &[
            b'B', // Bind
            b'C', // Close
            b'D', // Describe
            b'E', // Execute (if empty/benign)
            b'H', // Flush
            b'S', // Sync
            b'X', // Terminate
        ];
        // Oversized (> MAX_INSPECT_FRAME) PG frontend tags: ONLY 'B' (Bind) may
        // enter skip mode (with pending_bind_clears alignment); EVERY other tag
        // 0x00..=0xFF MUST fail closed!
        let allowed_oversized_pg: &[u8] = b"B";

        for tag in 0x00u8..=0xFF {
            // Normal frame
            let mut pg = make_pg();
            let mut body: Vec<u8> = match tag {
                b'Q' => b"INSERT INTO t VALUES (1)\0".to_vec(),
                b'P' => b"s1\0INSERT INTO t VALUES (1)\0\x00\x00".to_vec(),
                _ => vec![0u8; 8],
            };
            let len = (body.len() + 4) as u32;
            let mut frame = Vec::with_capacity(5 + body.len());
            frame.push(tag);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.append(&mut body);
            let act = pg.on_client(&frame);
            if !allowed_normal_pg.contains(&tag) {
                assert!(
                    act.forward.is_empty() && (act.close || !act.reply_to_client.is_empty()),
                    "PG normal tag 0x{tag:02x} ({:?}) bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    tag as char,
                    act.close,
                    act.forward.len(),
                    act.reply_to_client.len()
                );
            }

            // Oversized frame
            let mut pg_big = make_pg();
            let mut big_frame = Vec::with_capacity(37);
            big_frame.push(tag);
            big_frame.extend_from_slice(&((MAX_INSPECT_FRAME + 64) as u32).to_be_bytes());
            big_frame.extend_from_slice(&[0u8; 32]);
            let act_big = pg_big.on_client(&big_frame);
            if !allowed_oversized_pg.contains(&tag) {
                assert!(
                    act_big.forward.is_empty()
                        && (act_big.close || !act_big.reply_to_client.is_empty()),
                    "PG oversized tag 0x{tag:02x} ({:?}) bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    tag as char,
                    act_big.close,
                    act_big.forward.len(),
                    act_big.reply_to_client.len()
                );
            }
        }

        // Verify PG pre-auth 'p' (PasswordMessage) IS still allowed before ReadyForQuery,
        // and non-read-only policies allowing COPY still permit 'd'/'c'/'f' (including oversized 'd').
        {
            let mut pg_pre = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                pg_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let pw = b"p\x00\x00\x00\x09pass\0";
            let act_pw = pg_pre.on_client(pw);
            assert!(
                !act_pw.close && act_pw.forward.as_ref() == pw,
                "PG pre-auth PasswordMessage 'p' must remain allowed"
            );
            // Any non-auth tag before ReadyForQuery must fail closed.
            let bad_pre = b"Z\x00\x00\x00\x05I";
            let act_bad = pg_pre.on_client(bad_pre);
            assert!(act_bad.close && act_bad.forward.is_empty());

            let copy_pol = CompiledProtocolPolicy::compile(
                "pg-copy",
                TcpProtocol::Postgres,
                &ProtocolPolicy {
                    blocked_commands: vec!["DROP".into()],
                    ..Default::default()
                },
            );
            let mut pg_copy = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                copy_pol,
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!pg_copy.on_upstream(b"Z\x00\x00\x00\x05I").close);
            let copy_data = b"d\x00\x00\x00\x08row\n";
            assert!(!pg_copy.on_client(copy_data).close);
            let mut big_copy = Vec::with_capacity(37);
            big_copy.push(b'd');
            big_copy.extend_from_slice(&((MAX_INSPECT_FRAME + 64) as u32).to_be_bytes());
            big_copy.extend_from_slice(&[b'a'; 32]);
            assert!(!pg_copy.on_client(&big_copy).close);
        }
    }
}
