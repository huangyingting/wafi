use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::sql_lex::{
    SqlDialect, extract_sql_identifiers, inspect_sql_verbs, is_c_space, sql_verb_bucket,
};
use super::{
    CompiledProtocolPolicy, InspectAction, MAX_INSPECT_FRAME, MAX_PENDING_TIMESTAMPS,
    MAX_TRACKED_PG_OBJECTS, PassthroughInspector, PreConnectOutcome, ProtocolInspector,
    ProtocolMetrics,
};

/// Refusals held for a message boundary, at most.
const MAX_QUEUED_REPLIES: usize = 64 * 1024;

// ============================================================================
// PostgreSQL Wire Protocol v3
// ============================================================================

const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
const PG_GSSENC_REQUEST_CODE: u32 = 80_877_104;
const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102;
const PG_PROTOCOL_V3: u32 = 196_608; // 3.0

/// Replicate PostgreSQL's `pg_split_opts()` (`src/backend/utils/init/postinit.c`):
/// split an `options` StartupMessage value on unescaped C `isspace()` bytes
/// while unescaping backslash-escaped characters (`\x` -> `x`).
fn pg_split_opts(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < len {
        while i < len && is_c_space(bytes[i]) {
            i += 1;
        }
        if i >= len {
            break;
        }
        let mut tok = Vec::new();
        while i < len && !is_c_space(bytes[i]) {
            if bytes[i] == b'\\' {
                i += 1;
                if i < len {
                    tok.push(bytes[i]);
                    i += 1;
                }
            } else {
                tok.push(bytes[i]);
                i += 1;
            }
        }
        tokens.push(String::from_utf8_lossy(&tok).into_owned());
    }
    tokens
}

/// Allow only UTF-8 / SQL_ASCII client encodings under a SQL policy so
/// multibyte encodings with `0x5C` trailing bytes (SJIS, BIG5, GBK, UHC,
/// JOHAB) cannot smuggle quotes past `E'...'` lexing.
pub(super) fn is_safe_pg_client_encoding(val: &str) -> bool {
    let norm: String = val
        .trim()
        .bytes()
        .filter(|b| !matches!(b, b'-' | b'_'))
        .map(|b| b.to_ascii_lowercase() as char)
        .collect();
    matches!(norm.as_str(), "utf8" | "unicode" | "sqlascii")
}

fn is_blocked_pg_startup_guc(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "standard_conforming_strings"
            | "backslash_quote"
            | "default_transaction_read_only"
            | "transaction_read_only"
            | "session_authorization"
            | "role"
            | "search_path"
            | "session_preload_libraries"
            | "local_preload_libraries"
            | "replication"
    )
}

/// Inspect a PostgreSQL StartupMessage `options` parameter after running
/// PostgreSQL's exact `pg_split_opts()` C-`isspace` backslash-unescaping
/// tokenizer.
///
/// Only permits explicit `-c name=value`, `-cname=value`, and `--name=value`
/// forms for safe GUCs; fails closed on bundled `getopt()` flags (such as
/// `-ec ...` or `-e-...`), unknown flags, trailing `-c` without an argument,
/// blocked security GUCs, or unsafe `client_encoding` values.
pub(super) fn pg_options_contains_blocked_guc(val: &str) -> bool {
    let tokens = pg_split_opts(val);
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        let assignment = if tok == "-c" {
            i += 1;
            match tokens.get(i) {
                Some(v) => v.as_str(),
                None => return true,
            }
        } else if let Some(rest) = tok.strip_prefix("-c") {
            rest
        } else if let Some(rest) = tok.strip_prefix("--") {
            if rest.is_empty() {
                return true;
            }
            rest
        } else {
            // Fail closed on bundled getopt switches (`-ec...`, `-e-...`),
            // unknown switches, or bare positional tokens.
            return true;
        };
        let (guc_raw, guc_val) = assignment.split_once('=').unwrap_or((assignment, ""));
        let guc_norm = guc_raw.trim().to_ascii_lowercase().replace('-', "_");
        if guc_norm.is_empty()
            || is_blocked_pg_startup_guc(&guc_norm)
            || (guc_norm == "client_encoding" && !is_safe_pg_client_encoding(guc_val))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Build a valid PostgreSQL v3 `ErrorResponse` (`'E'`) wire message.
pub fn pg_error_response(severity: &str, sqlstate: &str, message: &str) -> Bytes {
    let body_len =
        (1 + severity.len() + 1) + (1 + sqlstate.len() + 1) + (1 + message.len() + 1) + 1;
    let total_len = (4 + body_len) as u32;
    let mut buf = BytesMut::with_capacity(1 + 4 + body_len);
    buf.put_u8(b'E');
    buf.put_u32(total_len);
    buf.put_u8(b'S');
    buf.put_slice(severity.as_bytes());
    buf.put_u8(0);
    buf.put_u8(b'C');
    buf.put_slice(sqlstate.as_bytes());
    buf.put_u8(0);
    buf.put_u8(b'M');
    buf.put_slice(message.as_bytes());
    buf.put_u8(0);
    buf.put_u8(0);
    buf.freeze()
}

/// Build `ErrorResponse` followed by `ReadyForQuery('I')` so the client's
/// session stays synchronized after an inline SimpleQuery block.
fn pg_query_rejected_reply(message: &str) -> Bytes {
    let err = pg_error_response("ERROR", "42501", message);
    let mut buf = BytesMut::with_capacity(err.len() + 6);
    buf.put_slice(&err);
    buf.put_slice(&[b'Z', 0, 0, 0, 5, b'I']);
    buf.freeze()
}

pub(super) async fn pre_connect_postgres<S>(
    client: &mut S,
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    timeout: Duration,
) -> anyhow::Result<PreConnectOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + timeout;
    let mut seen_ssl = false;
    let mut seen_gss = false;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                .inc();
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        };
        let mut hdr = [0u8; 8];
        // The first byte apart: a client that closes before one has sent
        // nothing to refuse.
        let read = tokio::time::timeout(rem, async {
            if matches!(client.read(&mut hdr[..1]).await, Ok(0) | Err(_)) {
                return Ok(false);
            }
            client.read_exact(&mut hdr[1..]).await.map(|_| true)
        })
        .await;
        match read {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Ok(PreConnectOutcome::Gone),
            Ok(Err(_)) | Err(_) => {
                metrics
                    .blocked
                    .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                    .inc();
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            }
        }
        let msg_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        if !(8..=16_384).contains(&msg_len) {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                .inc();
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "08P01",
                    "invalid startup packet length",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        // GSSENCRequest (PostgreSQL 12+ libpq sends this before SSLRequest when
        // gssencmode=prefer): reply 'N' once so the client proceeds cleanly.
        if msg_len == 8 && code == PG_GSSENC_REQUEST_CODE && !seen_gss {
            seen_gss = true;
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            };
            if !matches!(
                tokio::time::timeout(rem, client.write_all(b"N")).await,
                Ok(Ok(()))
            ) {
                return Ok(PreConnectOutcome::Gone);
            }
            continue;
        }

        // SSLRequest: client asks whether server supports TLS upgrade.
        if msg_len == 8 && code == PG_SSL_REQUEST_CODE && !seen_ssl {
            seen_ssl = true;
            if policy.must_reject_postgres_ssl() {
                // Reply 'N' (no SSL) so the client sends its cleartext StartupMessage next
                // (required whenever any policy or database routing is active; use gateway
                // `tls = "terminate"` for encrypted client sessions).
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
                };
                if !matches!(
                    tokio::time::timeout(rem, client.write_all(b"N")).await,
                    Ok(Ok(()))
                ) {
                    return Ok(PreConnectOutcome::Gone);
                }
                continue;
            }
            // Pass SSLRequest through to upstream (only when no policy or routes exist).
            return Ok(PreConnectOutcome::Continue {
                route_key: None,
                prefetched: Bytes::copy_from_slice(&hdr),
                inspector: Box::new(PassthroughInspector),
            });
        }

        // Read the remaining body of the startup/cancel packet.
        let mut raw = vec![0u8; msg_len];
        raw[..8].copy_from_slice(&hdr);
        if msg_len > 8 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                metrics
                    .blocked
                    .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                    .inc();
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            };
            match tokio::time::timeout(rem, client.read_exact(&mut raw[8..])).await {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => {
                    metrics
                        .blocked
                        .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                        .inc();
                    return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
                }
            }
        }

        if msg_len == 16 && code == PG_CANCEL_REQUEST_CODE {
            return Ok(PreConnectOutcome::Continue {
                route_key: None,
                prefetched: Bytes::from(raw),
                inspector: Box::new(PassthroughInspector),
            });
        }

        if code != PG_PROTOCOL_V3 {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "unsupported_version"])
                .inc();
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "0A000",
                    "unsupported PostgreSQL protocol version",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        // Parse NUL-terminated key/value pairs in StartupMessage.
        let mut user = String::new();
        let mut database = String::new();
        let mut blocked_startup_param: Option<String> = None;
        let mut iter = raw[8..].split(|&b| b == 0);
        while let Some(k) = iter.next() {
            if k.is_empty() {
                break;
            }
            let Some(v) = iter.next() else {
                break;
            };
            let key = String::from_utf8_lossy(k);
            let val = String::from_utf8_lossy(v);
            if key == "user" {
                user = val.into_owned();
            } else if key == "database" {
                database = val.into_owned();
            } else {
                let key_l = key.to_ascii_lowercase();
                if key_l == "replication"
                    && (policy.has_sql_policy() || !policy.allowed_databases.is_empty())
                    && !matches!(
                        val.trim().to_ascii_lowercase().as_str(),
                        "false" | "off" | "no" | "0"
                    )
                {
                    blocked_startup_param = Some("replication".into());
                } else if policy.has_sql_policy() {
                    if is_blocked_pg_startup_guc(&key_l) {
                        blocked_startup_param = Some(key_l);
                    } else if key_l == "client_encoding" && !is_safe_pg_client_encoding(&val) {
                        blocked_startup_param = Some("client_encoding".into());
                    } else if key_l == "options" && pg_options_contains_blocked_guc(&val) {
                        blocked_startup_param = Some("options".into());
                    }
                }
            }
        }
        if database.is_empty() {
            database = user.clone();
        }
        if let Some(param) = blocked_startup_param {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "startup_param"])
                .inc();
            tracing::warn!(
                listener = %policy.listener,
                protocol = "postgres",
                %peer,
                %user,
                %database,
                %param,
                "blocked PostgreSQL session startup parameter by gateway policy"
            );
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "42501",
                    &format!("startup parameter '{param}' is not allowed by gateway policy"),
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        if !policy.user_allowed(&user) {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "user"])
                .inc();
            tracing::warn!(
                listener = %policy.listener,
                protocol = "postgres",
                %peer,
                %user,
                %database,
                "blocked PostgreSQL user by gateway policy"
            );
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "28000",
                    "user is not allowed by gateway policy",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }
        if !policy.database_allowed(&database) {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "database"])
                .inc();
            tracing::warn!(
                listener = %policy.listener,
                protocol = "postgres",
                %peer,
                %user,
                %database,
                "blocked PostgreSQL database by gateway policy"
            );
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "3D000",
                    "database is not allowed by gateway policy",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        tracing::info!(
            listener = %policy.listener,
            protocol = "postgres",
            %peer,
            %user,
            %database,
            "PostgreSQL session accepted"
        );
        let route_key = (!database.is_empty()).then_some(database.clone());
        return Ok(PreConnectOutcome::Continue {
            route_key,
            prefetched: Bytes::from(raw),
            inspector: Box::new(PostgresInspector::new(
                peer, user, database, policy, metrics,
            )),
        });
    }
}

pub(super) struct PostgresInspector {
    peer: SocketAddr,
    user: String,
    database: String,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client_buf: BytesMut,
    client_skip: usize,
    upstream_buf: BytesMut,
    upstream_skip: usize,
    /// Refusals waiting for a server message to end.
    queued: BytesMut,
    pending_queries: VecDeque<Instant>,
    /// True only after the server has sent its initial post-startup
    /// `ReadyForQuery` (`'Z'`). Rejects premature client queries under active
    /// SQL policy and prevents the startup `'Z'` from decrementing barriers.
    seen_startup_ready: bool,
    /// The server's bytes not yet sent on, while its first authentication
    /// request is still to come and loses its channel binding offer.
    binding_held: Option<BytesMut>,
    /// Exact count of forwarded `Simple Query` (`'Q'`) and `Sync` (`'S'`)
    /// frames awaiting a server `ReadyForQuery` (`'Z'`).
    in_flight_ready: usize,
    /// Monotonic epoch incremented on each forwarded `'Q'` / `'S'` (`client`)
    /// and each post-startup upstream `'Z'` (`upstream`) so `ErrorResponse`
    /// (`'E'`) discards only pending removals belonging to the aborted cycle.
    client_ready_epoch: u64,
    upstream_ready_epoch: u64,
    /// True after any Extended Query message (`P`/`B`/`E`/`D`/`C`/`H`) until
    /// `Sync` (`'S'`) closes the batch; blocks interleaved Simple Query (`'Q'`)
    /// that PostgreSQL would silently skip under `ignore_till_sync`.
    pub(super) has_unsynced_ext_ops: bool,
    /// Number of upstream `'Z'` frames that must arrive before the most recent
    /// forwarded state-changing query/Sync has completed (including any prior
    /// in-flight queries ahead of it in the pipeline).
    param_barrier_syncs: usize,
    /// Set when an extended-query `Execute` (`'E'`) runs a portal bound to a
    /// potentially state-changing prepared statement until its trailing `Sync`
    /// (`'S'`) transfers the barrier into `param_barrier_syncs`.
    awaiting_sync_for_param: bool,
    /// Generation counter for monotonic state-changing object tracking.
    next_obj_gen: u64,
    /// Prepared statement names (wire bytes) whose `Parse` SQL may mutate
    /// session parameters -> generation at which they were marked.
    state_changing_stmts: std::collections::HashMap<Vec<u8>, u64>,
    /// Portal names (wire bytes) currently bound to a statement in
    /// `state_changing_stmts` -> generation at which they were marked.
    state_changing_portals: std::collections::HashMap<Vec<u8>, u64>,
    /// Server-confirmed unnamed-statement overwrite queue (`Parse` -> `'1'`).
    pending_parse_clears: VecDeque<(u64, Option<u64>)>,
    /// Server-confirmed unnamed-portal overwrite queue (`Bind` -> `'2'`).
    pub(super) pending_bind_clears: VecDeque<(u64, Option<u64>)>,
    /// Server-confirmed `Close` queue (`Close` -> `'3'`).
    pending_closes: VecDeque<(u64, u8, Vec<u8>, u64)>,
}

const MAX_PENDING_PG_EXT_OPS: usize = 4096;

impl PostgresInspector {
    /// Where in `data` the server message already partly forwarded ends (0
    /// if none is), when `data` holds its end.
    fn message_end(&self, data: &[u8]) -> Option<usize> {
        if self.upstream_skip > 0 {
            return Some(self.upstream_skip).filter(|&end| end <= data.len());
        }
        let have = self.upstream_buf.len();
        if have == 0 {
            return Some(0);
        }
        let mut header = [0; 5];
        for (i, byte) in header.iter_mut().enumerate() {
            *byte = match self.upstream_buf.get(i) {
                Some(&b) => b,
                None => *data.get(i - have)?,
            };
        }
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        (len >= 4)
            .then(|| (len + 1).checked_sub(have))
            .flatten()
            .filter(|&end| end <= data.len())
    }

    pub(super) fn new(
        peer: SocketAddr,
        user: String,
        database: String,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        let binding_held = policy.hide_channel_binding.then(BytesMut::new);
        Self {
            peer,
            user,
            database,
            policy,
            metrics,
            client_buf: BytesMut::new(),
            client_skip: 0,
            upstream_buf: BytesMut::new(),
            upstream_skip: 0,
            queued: BytesMut::new(),
            pending_queries: VecDeque::new(),
            seen_startup_ready: false,
            binding_held,
            in_flight_ready: 0,
            client_ready_epoch: 0,
            upstream_ready_epoch: 0,
            has_unsynced_ext_ops: false,
            param_barrier_syncs: 0,
            awaiting_sync_for_param: false,
            next_obj_gen: 0,
            state_changing_stmts: std::collections::HashMap::new(),
            state_changing_portals: std::collections::HashMap::new(),
            pending_parse_clears: VecDeque::new(),
            pending_bind_clears: VecDeque::new(),
            pending_closes: VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn new_ready(
        peer: SocketAddr,
        user: String,
        database: String,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        let mut insp = Self::new(peer, user, database, policy, metrics);
        insp.seen_startup_ready = true;
        insp
    }

    fn discard_pending_epoch(&mut self, epoch: u64) {
        while self
            .pending_parse_clears
            .front()
            .is_some_and(|(e, _)| *e == epoch)
        {
            self.pending_parse_clears.pop_front();
        }
        while self
            .pending_bind_clears
            .front()
            .is_some_and(|(e, _)| *e == epoch)
        {
            self.pending_bind_clears.pop_front();
        }
        while self
            .pending_closes
            .front()
            .is_some_and(|(e, _, _, _)| *e == epoch)
        {
            self.pending_closes.pop_front();
        }
    }

    fn discard_pending_before(&mut self, epoch: u64) {
        while self
            .pending_parse_clears
            .front()
            .is_some_and(|(e, _)| *e < epoch)
        {
            self.pending_parse_clears.pop_front();
        }
        while self
            .pending_bind_clears
            .front()
            .is_some_and(|(e, _)| *e < epoch)
        {
            self.pending_bind_clears.pop_front();
        }
        while self
            .pending_closes
            .front()
            .is_some_and(|(e, _, _, _)| *e < epoch)
        {
            self.pending_closes.pop_front();
        }
    }

    #[inline]
    fn param_barrier_active(&self) -> bool {
        self.param_barrier_syncs > 0 || self.awaiting_sync_for_param
    }

    fn inspect_sql(&mut self, sql: &str, track_ready: bool) -> Result<bool, String> {
        let enforce = self.policy.has_sql_policy();
        if enforce && self.param_barrier_active() {
            return Err("PIPELINED_DURING_STATE_CHANGE".to_string());
        }
        let verbs = inspect_sql_verbs(sql, SqlDialect::Postgres, enforce)
            .map_err(|reason| reason.to_string())?;
        for verb in &verbs {
            if self.policy.sql_verb_blocked(verb) {
                return Err(verb.clone());
            }
        }
        if enforce && postgres_changes_encoding_unsafely(sql) {
            return Err("UNSAFE_ENCODING_CHANGE".to_string());
        }
        let may_change_params = enforce && pg_query_may_change_session_params(&verbs, sql);
        let bucket = verbs.first().map(|v| sql_verb_bucket(v)).unwrap_or("other");
        self.metrics
            .commands
            .with_label_values(&[self.policy.listener.as_str(), "postgres", bucket])
            .inc();
        if track_ready && self.pending_queries.len() < MAX_PENDING_TIMESTAMPS {
            self.pending_queries.push_back(Instant::now());
        }
        Ok(may_change_params)
    }

    fn close_blocked(&self, category: &str, msg: &str) -> InspectAction {
        self.metrics
            .blocked
            .with_label_values(&[self.policy.listener.as_str(), "postgres", category])
            .inc();
        InspectAction {
            forward: Bytes::new(),
            reply_to_client: pg_error_response("FATAL", "42501", msg),
            close: true,
            close_outcome: Some("protocol_blocked"),
        }
    }

    /// Refuse a frame that does not parse (a protocol violation, `08P01`),
    /// whatever the policy, and close (#185).
    fn bad_frame(&self) -> InspectAction {
        self.metrics
            .blocked
            .with_label_values(&[self.policy.listener.as_str(), "postgres", "bad_frame"])
            .inc();
        InspectAction {
            forward: Bytes::new(),
            reply_to_client: pg_error_response("FATAL", "08P01", "malformed PostgreSQL wire frame"),
            close: true,
            close_outcome: Some("protocol_blocked"),
        }
    }
}

/// `message`, an `AuthenticationSASL`, without `SCRAM-SHA-256-PLUS`: a client
/// in the clear refuses to be offered it.
fn without_scram_plus(message: &[u8]) -> Bytes {
    const SASL: [u8; 4] = 10u32.to_be_bytes();
    let Some(mechanisms) = message.get(9..).filter(|_| message[5..9] == SASL) else {
        return Bytes::copy_from_slice(message);
    };
    let mut body = SASL.to_vec();
    for name in mechanisms.split(|&b| b == 0) {
        if !name.is_empty() && name != b"SCRAM-SHA-256-PLUS" {
            body.extend_from_slice(name);
            body.push(0);
        }
    }
    body.push(0);
    let mut out = BytesMut::with_capacity(5 + body.len());
    out.put_u8(b'R');
    out.put_u32(4 + body.len() as u32);
    out.put_slice(&body);
    out.freeze()
}

impl PostgresInspector {
    /// What goes on to the client of `data` while the server's first
    /// authentication request is awaited: whole messages, that one without
    /// its offer of channel binding.
    fn without_channel_binding(&mut self, data: &[u8]) -> Bytes {
        let Some(held) = self.binding_held.as_mut() else {
            return Bytes::copy_from_slice(data);
        };
        held.put_slice(data);
        let mut out = BytesMut::new();
        while held.len() >= 5 {
            let len = u32::from_be_bytes([held[1], held[2], held[3], held[4]]) as usize;
            let total = len.saturating_add(1);
            let framed = (4..=MAX_INSPECT_FRAME).contains(&len);
            if framed && held.len() < total {
                break;
            }
            // Notices and version negotiation may come first.
            if framed && matches!(held[0], b'N' | b'v') {
                out.put_slice(&held.split_to(total));
                continue;
            }
            if framed && held[0] == b'R' {
                out.put_slice(&without_scram_plus(&held.split_to(total)));
            }
            out.put_slice(held);
            self.binding_held = None;
            break;
        }
        out.freeze()
    }
}

impl ProtocolInspector for PostgresInspector {
    fn on_client(&mut self, mut data: &[u8]) -> InspectAction {
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        if self.client_skip > 0 {
            let take = self.client_skip.min(data.len());
            forward.put_slice(&data[..take]);
            self.client_skip -= take;
            data = &data[take..];
        }
        self.client_buf.put_slice(data);

        while self.client_buf.len() >= 5 {
            let msg_type = self.client_buf[0];
            let msg_len = u32::from_be_bytes([
                self.client_buf[1],
                self.client_buf[2],
                self.client_buf[3],
                self.client_buf[4],
            ]) as usize;
            if msg_len < 4 {
                return self.bad_frame();
            }
            let total = 1 + msg_len;
            if total > MAX_INSPECT_FRAME {
                if self.policy.has_sql_policy() {
                    // Before the server emits startup ReadyForQuery, reject all
                    // oversized frames (valid auth frames 'p'/'X' fit well under 1 MiB).
                    if !self.seen_startup_ready {
                        return self.close_blocked(
                            "premature_query",
                            "Oversized PostgreSQL frame sent before server ReadyForQuery",
                        );
                    }
                    // Allowlist-only skip-mode: ONLY COPY data ('d', when COPY is
                    // permitted by policy) and benign Bind ('B' when no parameter
                    // barrier or state-changing objects are tracked) may stream
                    // oversized payloads. Every other tag 0x00..=0xFF fails closed.
                    let allow_oversized = (msg_type == b'd'
                        && !self.policy.sql_verb_blocked("COPY"))
                        || (msg_type == b'B'
                            && !self.param_barrier_active()
                            && self.state_changing_stmts.is_empty()
                            && self.state_changing_portals.is_empty());
                    if !allow_oversized {
                        return self.close_blocked(
                            "oversized_query",
                            "PostgreSQL frame exceeds gateway inspection size limit",
                        );
                    }
                    // Keep pending_bind_clears and unsynced-batch tracking aligned
                    // with PostgreSQL's BindComplete reply when an oversized Bind
                    // streams through in skip-mode.
                    if msg_type == b'B' {
                        if self.pending_bind_clears.len() >= MAX_PENDING_PG_EXT_OPS {
                            return self.close_blocked(
                                "command",
                                "too many pipelined PostgreSQL Bind frames",
                            );
                        }
                        self.has_unsynced_ext_ops = true;
                        self.pending_bind_clears
                            .push_back((self.client_ready_epoch, None));
                    }
                }
                // Permitted oversized frames (or passthrough when no SQL policy is
                // active) stream through in skip-mode.
                let avail = self.client_buf.len();
                forward.put_slice(&self.client_buf.split());
                self.client_skip = total.saturating_sub(avail);
                break;
            }
            if self.client_buf.len() < total {
                break;
            }
            let frame = self.client_buf.split_to(total);
            let payload = &frame[5..];
            // Every field of the message, whatever the policy (#185).
            if !crate::l4_wire::pg_frontend_frame_ok(msg_type, payload) {
                return self.bad_frame();
            }

            if self.policy.has_sql_policy()
                && !self.seen_startup_ready
                && !matches!(msg_type, b'p' | b'X')
            {
                return self.close_blocked(
                    "premature_query",
                    "PostgreSQL frame sent before server ReadyForQuery",
                );
            }

            match msg_type {
                b'Q' => {
                    if self.policy.has_sql_policy() && self.has_unsynced_ext_ops {
                        return self.close_blocked(
                            "command",
                            "Simple Query interleaved in unsynced Extended Query batch",
                        );
                    }
                    // Simple Query: NUL-terminated SQL string.
                    let sql_bytes = payload.split(|&b| b == 0).next().unwrap_or(payload);
                    let inspected = if self.policy.has_sql_policy() {
                        match std::str::from_utf8(sql_bytes) {
                            Ok(sql) => self.inspect_sql(sql, true),
                            Err(_) => Err("NON_UTF8_QUERY".to_string()),
                        }
                    } else {
                        Ok(false)
                    };
                    match inspected {
                        Ok(may_change_params) => {
                            self.in_flight_ready = self.in_flight_ready.saturating_add(1);
                            self.client_ready_epoch = self.client_ready_epoch.wrapping_add(1);
                            if may_change_params {
                                self.param_barrier_syncs = self.in_flight_ready;
                            }
                            forward.put_slice(&frame);
                        }
                        Err(verb) => {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "postgres",
                                    "command",
                                ])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "postgres",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                %verb,
                                "blocked PostgreSQL query by gateway policy"
                            );
                            let msg = format!("SQL command '{verb}' blocked by gateway policy");
                            // If upstream queries are already in flight, never
                            // interleave a synthetic ReadyForQuery ahead of
                            // upstream's response — fail closed without
                            // forwarding earlier frames from this batch.
                            if self.in_flight_ready > 0
                                || !self.pending_queries.is_empty()
                                || !forward.is_empty()
                            {
                                reply.put_slice(&pg_error_response("FATAL", "42501", &msg));
                                return InspectAction {
                                    forward: Bytes::new(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            // Between server messages only: a notification
                            // may be arriving while no query is in flight.
                            let rejected = pg_query_rejected_reply(&msg);
                            if self.upstream_buf.is_empty() && self.upstream_skip == 0 {
                                reply.put_slice(&rejected);
                            } else if self.queued.len() + rejected.len() <= MAX_QUEUED_REPLIES {
                                self.queued.put_slice(&rejected);
                            } else {
                                return InspectAction {
                                    forward: Bytes::new(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                        }
                    }
                }
                b'P' => {
                    // Extended Parse: stmt_name\0 query\0 ...
                    // Do not push to `pending_queries` here — PostgreSQL sends
                    // `ReadyForQuery` ('Z') on `Sync` ('S'), not per `Parse`.
                    let mut parts = payload.split(|&b| b == 0);
                    let stmt_name = parts.next().unwrap_or(&[]);
                    let sql_bytes = parts.next().unwrap_or(&[]);
                    // PostgreSQL silently truncates statement/portal names at
                    // NAMEDATALEN - 1 (63 bytes); rejecting longer names under
                    // active SQL policy prevents truncation-aliasing desync and
                    // bounds tracked-object memory.
                    if self.policy.has_sql_policy() && stmt_name.len() > 63 {
                        return self.close_blocked(
                            "command",
                            "PostgreSQL prepared statement name exceeds 63-byte NAMEDATALEN limit",
                        );
                    }
                    let inspected = if self.policy.has_sql_policy() {
                        match std::str::from_utf8(sql_bytes) {
                            Ok(sql) => self.inspect_sql(sql, false),
                            Err(_) => Err("NON_UTF8_QUERY".to_string()),
                        }
                    } else {
                        Ok(false)
                    };
                    match inspected {
                        Ok(may_change_params) => {
                            if self.policy.has_sql_policy() {
                                self.has_unsynced_ext_ops = true;
                                if self.pending_parse_clears.len() >= MAX_PENDING_PG_EXT_OPS {
                                    return self.close_blocked(
                                        "command",
                                        "too many pipelined PostgreSQL Parse frames",
                                    );
                                }
                                if may_change_params {
                                    if !self.state_changing_stmts.contains_key(stmt_name)
                                        && self.state_changing_stmts.len() >= MAX_TRACKED_PG_OBJECTS
                                    {
                                        return self.close_blocked(
                                            "command",
                                            "too many tracked PostgreSQL prepared statements",
                                        );
                                    }
                                    self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                                    self.state_changing_stmts
                                        .insert(stmt_name.to_vec(), self.next_obj_gen);
                                    self.pending_parse_clears
                                        .push_back((self.client_ready_epoch, None));
                                } else if stmt_name.is_empty() {
                                    // Only the unnamed statement can be overwritten by Parse;
                                    // duplicate named Parses fail (42P05) leaving the old
                                    // statement alive, and even unnamed overwrites must wait
                                    // for server ParseComplete ('1') in case an earlier frame
                                    // put the pipeline into error-ignore mode.
                                    self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                                    self.pending_parse_clears.push_back((
                                        self.client_ready_epoch,
                                        Some(self.next_obj_gen),
                                    ));
                                } else {
                                    self.pending_parse_clears
                                        .push_back((self.client_ready_epoch, None));
                                }
                            }
                            forward.put_slice(&frame);
                        }
                        Err(verb) => {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "postgres",
                                    "command",
                                ])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "postgres",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                %verb,
                                "blocked PostgreSQL extended Parse by gateway policy"
                            );
                            let msg = format!("SQL command '{verb}' blocked by gateway policy");
                            reply.put_slice(&pg_error_response("FATAL", "42501", &msg));
                            return InspectAction {
                                forward: Bytes::new(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    }
                }
                b'B' => {
                    // Extended Bind: portal_name\0 stmt_name\0 ...
                    if self.policy.has_sql_policy() {
                        self.has_unsynced_ext_ops = true;
                        if self.param_barrier_active() {
                            return self.close_blocked(
                                "command",
                                "SQL command 'PIPELINED_DURING_STATE_CHANGE' blocked by gateway policy",
                            );
                        }
                        if self.pending_bind_clears.len() >= MAX_PENDING_PG_EXT_OPS {
                            return self.close_blocked(
                                "command",
                                "too many pipelined PostgreSQL Bind frames",
                            );
                        }
                        let mut parts = payload.split(|&b| b == 0);
                        let portal_name = parts.next().unwrap_or(&[]);
                        let stmt_name = parts.next().unwrap_or(&[]);
                        if portal_name.len() > 63 || stmt_name.len() > 63 {
                            return self.close_blocked(
                                "command",
                                "PostgreSQL Bind identifier exceeds 63-byte NAMEDATALEN limit",
                            );
                        }
                        if self.state_changing_stmts.contains_key(stmt_name) {
                            if !self.state_changing_portals.contains_key(portal_name)
                                && self.state_changing_portals.len() >= MAX_TRACKED_PG_OBJECTS
                            {
                                return self.close_blocked(
                                    "command",
                                    "too many tracked PostgreSQL portals",
                                );
                            }
                            self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                            self.state_changing_portals
                                .insert(portal_name.to_vec(), self.next_obj_gen);
                            self.pending_bind_clears
                                .push_back((self.client_ready_epoch, None));
                        } else if portal_name.is_empty() {
                            self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                            self.pending_bind_clears
                                .push_back((self.client_ready_epoch, Some(self.next_obj_gen)));
                        } else {
                            self.pending_bind_clears
                                .push_back((self.client_ready_epoch, None));
                        }
                    }
                    forward.put_slice(&frame);
                }
                b'E' => {
                    // Extended Execute: portal_name\0 max_rows:u32
                    if self.policy.has_sql_policy() {
                        self.has_unsynced_ext_ops = true;
                        if self.param_barrier_active() {
                            return self.close_blocked(
                                "command",
                                "SQL command 'PIPELINED_DURING_STATE_CHANGE' blocked by gateway policy",
                            );
                        }
                        let portal_name = payload.split(|&b| b == 0).next().unwrap_or(&[]);
                        if portal_name.len() > 63 {
                            return self.close_blocked(
                                "command",
                                "PostgreSQL portal name exceeds 63-byte NAMEDATALEN limit",
                            );
                        }
                        if self.state_changing_portals.contains_key(portal_name) {
                            self.awaiting_sync_for_param = true;
                        }
                    }
                    forward.put_slice(&frame);
                }
                b'C' => {
                    // Extended Close: target_type ('S' | 'P') name\0
                    // Defer untracking until server CloseComplete ('3') so
                    // error-ignored Close frames never evict state-changing objects.
                    if self.policy.has_sql_policy() {
                        if payload.len() < 2 {
                            return self
                                .close_blocked("command", "malformed PostgreSQL Close frame");
                        }
                        self.has_unsynced_ext_ops = true;
                        if self.pending_closes.len() >= MAX_PENDING_PG_EXT_OPS {
                            return self.close_blocked(
                                "command",
                                "too many pipelined PostgreSQL Close frames",
                            );
                        }
                        let target = payload[0];
                        let name = payload[1..].split(|&b| b == 0).next().unwrap_or(&[]);
                        if name.len() > 63 {
                            return self.close_blocked(
                                "command",
                                "PostgreSQL Close identifier exceeds 63-byte NAMEDATALEN limit",
                            );
                        }
                        self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                        self.pending_closes.push_back((
                            self.client_ready_epoch,
                            target,
                            name.to_vec(),
                            self.next_obj_gen,
                        ));
                    }
                    forward.put_slice(&frame);
                }
                b'F' => {
                    // Fast-Path FunctionCall invokes arbitrary server functions
                    // directly by OID (e.g., set_config, lo_write, lo_export)
                    // without SQL text; block whenever a SQL policy is active.
                    if self.policy.has_sql_policy() {
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "postgres",
                            peer = %self.peer,
                            user = %self.user,
                            database = %self.database,
                            "blocked PostgreSQL fast-path FunctionCall by gateway policy"
                        );
                        return self.close_blocked(
                            "function_call",
                            "PostgreSQL fast-path FunctionCall is blocked by gateway policy",
                        );
                    }
                    forward.put_slice(&frame);
                }
                b'D' | b'H' => {
                    if self.policy.has_sql_policy() {
                        self.has_unsynced_ext_ops = true;
                    }
                    forward.put_slice(&frame);
                }
                b'S' => {
                    // Extended query Sync: triggers one ReadyForQuery ('Z') from server.
                    self.has_unsynced_ext_ops = false;
                    self.in_flight_ready = self.in_flight_ready.saturating_add(1);
                    self.client_ready_epoch = self.client_ready_epoch.wrapping_add(1);
                    if self.awaiting_sync_for_param {
                        self.awaiting_sync_for_param = false;
                        self.param_barrier_syncs = self.in_flight_ready;
                    }
                    if self.pending_queries.len() < MAX_PENDING_TIMESTAMPS {
                        self.pending_queries.push_back(Instant::now());
                    }
                    forward.put_slice(&frame);
                }
                b'X' => {
                    // Terminate
                    forward.put_slice(&frame);
                }
                b'p' => {
                    // PasswordMessage / SASLInitialResponse / SASLResponse / GSSResponse
                    // is only valid during startup authentication (before ReadyForQuery).
                    if self.policy.has_sql_policy() && self.seen_startup_ready {
                        return self.close_blocked(
                            "command",
                            "PostgreSQL auth message 'p' rejected after startup",
                        );
                    }
                    forward.put_slice(&frame);
                }
                b'd' | b'c' | b'f' => {
                    // CopyData ('d'), CopyDone ('c'), CopyFail ('f'): only allowed when
                    // COPY is permitted by SQL policy.
                    if self.policy.has_sql_policy() && self.policy.sql_verb_blocked("COPY") {
                        return self.close_blocked(
                            "command",
                            "PostgreSQL COPY stream frame blocked by gateway policy",
                        );
                    }
                    forward.put_slice(&frame);
                }
                other => {
                    if self.policy.has_sql_policy() {
                        let msg = format!(
                            "PostgreSQL frontend tag 0x{other:02x} blocked by gateway policy"
                        );
                        return self.close_blocked("command", &msg);
                    }
                    forward.put_slice(&frame);
                }
            }
        }

        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            close: false,
            close_outcome: None,
        }
    }

    fn on_upstream(&mut self, mut data: &[u8]) -> InspectAction {
        // Upstream bytes are always forwarded immediately for minimum latency;
        // we inspect framing on the side for errors and slow-query latency.
        let forward = match self.message_end(data) {
            _ if self.binding_held.is_some() => self.without_channel_binding(data),
            Some(end) if !self.queued.is_empty() => {
                let mut out = BytesMut::with_capacity(data.len() + self.queued.len());
                out.put_slice(&data[..end]);
                out.put_slice(&self.queued.split());
                out.put_slice(&data[end..]);
                out.freeze()
            }
            _ => Bytes::copy_from_slice(data),
        };

        if self.upstream_skip > 0 {
            let take = self.upstream_skip.min(data.len());
            self.upstream_skip -= take;
            data = &data[take..];
        }
        self.upstream_buf.put_slice(data);

        while self.upstream_buf.len() >= 5 {
            let msg_type = self.upstream_buf[0];
            let msg_len = u32::from_be_bytes([
                self.upstream_buf[1],
                self.upstream_buf[2],
                self.upstream_buf[3],
                self.upstream_buf[4],
            ]) as usize;
            if msg_len < 4 {
                // The server's framing is lost: where later frames start, and
                // with them its state, cannot be known however the reads fall.
                self.upstream_buf.clear();
                self.upstream_skip = usize::MAX;
                if self.policy.has_sql_policy() {
                    self.metrics
                        .blocked
                        .with_label_values(&[
                            self.policy.listener.as_str(),
                            "postgres",
                            "bad_upstream_frame",
                        ])
                        .inc_unscored();
                    return InspectAction {
                        forward: Bytes::new(),
                        reply_to_client: pg_error_response(
                            "FATAL",
                            "08P01",
                            "malformed PostgreSQL wire frame from the server",
                        ),
                        close: true,
                        close_outcome: Some("protocol_blocked"),
                    };
                }
                break;
            }
            let total = 1 + msg_len;
            if total > MAX_INSPECT_FRAME {
                let avail = self.upstream_buf.len();
                self.upstream_buf.clear();
                self.upstream_skip = total.saturating_sub(avail);
                break;
            }
            if self.upstream_buf.len() < total {
                break;
            }
            let frame = self.upstream_buf.split_to(total);
            match msg_type {
                b'S' if self.policy.has_sql_policy() => {
                    // ParameterStatus: name\0value\0 — if the server reports an
                    // unsafe `client_encoding` or disables
                    // `standard_conforming_strings` / enables `backslash_quote`
                    // (whether at startup, via ALTER ROLE, or via runtime
                    // SET/set_config), terminate immediately so SQL lexing
                    // cannot desync.
                    let payload = &frame[5..];
                    let mut parts = payload.split(|&b| b == 0);
                    let name = parts
                        .next()
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .unwrap_or("");
                    let value = parts
                        .next()
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .unwrap_or("");
                    let unsafe_param = (name.eq_ignore_ascii_case("client_encoding")
                        && !is_safe_pg_client_encoding(value))
                        || (name.eq_ignore_ascii_case("standard_conforming_strings")
                            && !value.eq_ignore_ascii_case("on"))
                        || (name.eq_ignore_ascii_case("backslash_quote")
                            && value.eq_ignore_ascii_case("on"));
                    if unsafe_param {
                        // Reported before the session began, it is the
                        // server's own setting (the client's were checked
                        // in its startup message); later, the client's SET.
                        let blocked = self.metrics.blocked.with_label_values(&[
                            self.policy.listener.as_str(),
                            "postgres",
                            "unsafe_encoding",
                        ]);
                        if self.seen_startup_ready {
                            blocked.inc();
                        } else {
                            blocked.inc_unscored();
                        }
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "postgres",
                            peer = %self.peer,
                            user = %self.user,
                            database = %self.database,
                            param = %name,
                            value = %value,
                            "terminated PostgreSQL session due to unsafe server ParameterStatus"
                        );
                        return InspectAction {
                            forward: Bytes::new(),
                            reply_to_client: pg_error_response(
                                "FATAL",
                                "0A000",
                                "unsafe PostgreSQL session parameter blocked by gateway policy",
                            ),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                }
                b'1' => {
                    // ParseComplete: safe to clear unnamed statement only if
                    // not subsequently marked state-changing.
                    if self
                        .pending_parse_clears
                        .front()
                        .is_some_and(|(e, _)| *e == self.upstream_ready_epoch)
                        && let Some((_, Some(clear_gen))) = self.pending_parse_clears.pop_front()
                        && self
                            .state_changing_stmts
                            .get(b"".as_slice())
                            .is_some_and(|&g| g < clear_gen)
                    {
                        self.state_changing_stmts.remove(b"".as_slice());
                    }
                }
                b'2' => {
                    // BindComplete: safe to clear unnamed portal only if not
                    // subsequently marked state-changing.
                    if self
                        .pending_bind_clears
                        .front()
                        .is_some_and(|(e, _)| *e == self.upstream_ready_epoch)
                        && let Some((_, Some(clear_gen))) = self.pending_bind_clears.pop_front()
                        && self
                            .state_changing_portals
                            .get(b"".as_slice())
                            .is_some_and(|&g| g < clear_gen)
                    {
                        self.state_changing_portals.remove(b"".as_slice());
                    }
                }
                b'3' => {
                    // CloseComplete: remove tracked statement/portal only if
                    // not recreated as state-changing after the Close.
                    if self
                        .pending_closes
                        .front()
                        .is_some_and(|(e, _, _, _)| *e == self.upstream_ready_epoch)
                        && let Some((_, target, name, clear_gen)) = self.pending_closes.pop_front()
                    {
                        match target {
                            b'S' if self
                                .state_changing_stmts
                                .get(&name)
                                .is_some_and(|&g| g < clear_gen) =>
                            {
                                self.state_changing_stmts.remove(&name);
                            }
                            b'P' if self
                                .state_changing_portals
                                .get(&name)
                                .is_some_and(|&g| g < clear_gen) =>
                            {
                                self.state_changing_portals.remove(&name);
                            }
                            _ => {}
                        }
                    }
                }
                b'E' => {
                    // ErrorResponse puts PostgreSQL into error-ignore mode until
                    // Sync ('S'); discard any unacknowledged clears/closes in
                    // the current ready epoch so ignored frames cannot evict
                    // state-changing objects.
                    self.discard_pending_epoch(self.upstream_ready_epoch);
                    self.metrics
                        .errors
                        .with_label_values(&[self.policy.listener.as_str(), "postgres"])
                        .inc();
                    // Refused before the session began. 28P01 is a wrong
                    // password. 28000 is also what the server's own rules
                    // (pg_hba) answer, the gateway's address among what
                    // they turn away: recorded, not held against the client.
                    if !self.seen_startup_ready {
                        let mut fields = frame[5..].split(|&b| b == 0);
                        match fields.find(|f| matches!(*f, b"C28P01" | b"C28000")) {
                            Some(b"C28P01") => self.metrics.auth_failed("postgres"),
                            Some(_) => self.metrics.login_refused("postgres"),
                            None => {}
                        }
                    }
                }
                b'Z' => {
                    if !self.seen_startup_ready {
                        self.seen_startup_ready = true;
                        continue;
                    }
                    self.in_flight_ready = self.in_flight_ready.saturating_sub(1);
                    self.param_barrier_syncs = self.param_barrier_syncs.saturating_sub(1);
                    self.upstream_ready_epoch = self.upstream_ready_epoch.wrapping_add(1);
                    self.discard_pending_before(self.upstream_ready_epoch);
                    if let Some(started) = self.pending_queries.pop_front() {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        if self.policy.slow_command_ms > 0
                            && elapsed_ms >= self.policy.slow_command_ms
                        {
                            self.metrics
                                .slow_commands
                                .with_label_values(&[self.policy.listener.as_str(), "postgres"])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "postgres",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                elapsed_ms,
                                "slow PostgreSQL query detected"
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        InspectAction {
            forward,
            ..Default::default()
        }
    }
}

fn pg_query_may_change_session_params(verbs: &[String], sql: &str) -> bool {
    if verbs.iter().any(|v| {
        matches!(
            v.as_str(),
            "SET" | "RESET" | "DISCARD" | "CALL" | "DO" | "EXECUTE"
        )
    }) {
        return true;
    }
    let upper = sql.to_ascii_uppercase();
    upper.contains("CLIENT_ENCODING")
        || upper.contains("SET_CONFIG")
        || upper.contains("STANDARD_CONFORMING_STRINGS")
        || upper.contains("BACKSLASH_QUOTE")
}

/// Returns `true` if a PostgreSQL SQL statement attempts to mutate
/// `client_encoding`, `standard_conforming_strings`, or `backslash_quote` at
/// runtime (via `SET`, `RESET`, `ALTER`, `DO`, or `set_config(...)` — the
/// latter being usable inside `SELECT` even under `read_only = true`). Allows
/// only single-clause `SET [SESSION|LOCAL] client_encoding (=|TO) <safe>` and
/// `SET NAMES <safe>` where `<safe>` passes [`is_safe_pg_client_encoding`].
pub(super) fn postgres_changes_encoding_unsafely(sql: &str) -> bool {
    let sql = sql.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim();
    let upper = sql.to_ascii_uppercase();
    // Fail closed on PostgreSQL Unicode-escaped identifiers (`U&"..."`), which
    // can spell `set_config` / `client_encoding` without ASCII substrings.
    if upper.contains("U&\"") {
        return true;
    }
    let mentions = upper.contains("CLIENT_ENCODING")
        || upper.contains("SET_CONFIG")
        || upper.contains("STANDARD_CONFORMING_STRINGS")
        || upper.contains("BACKSLASH_QUOTE")
        || (upper.contains("RESET") && upper.contains("ALL"))
        || (upper.contains("SET") && upper.contains("NAMES"));
    if !mentions {
        return false;
    }
    // Check strict single-clause safe allowlist (no comments, commas, `$`, or `;`):
    //   SET [SESSION|LOCAL] client_encoding (=|TO) '<safe>'
    //   SET NAMES '<safe>'
    if !sql.contains(';')
        && !sql.contains("/*")
        && !sql.contains("--")
        && !sql.contains(',')
        && !sql.contains('$')
    {
        let norm = sql.replace('=', " = ");
        let tokens: Vec<String> = norm
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c| matches!(c, '\'' | '"'))
                    .to_ascii_lowercase()
            })
            .collect();
        let safe_set = match tokens.as_slice() {
            [s, n, enc] if s == "set" && n == "names" && is_safe_pg_client_encoding(enc) => true,
            [s, ce, op, enc]
                if s == "set"
                    && ce == "client_encoding"
                    && (op == "to" || op == "=")
                    && is_safe_pg_client_encoding(enc) =>
            {
                true
            }
            [s, scope, ce, op, enc]
                if s == "set"
                    && (scope == "session" || scope == "local")
                    && ce == "client_encoding"
                    && (op == "to" || op == "=")
                    && is_safe_pg_client_encoding(enc) =>
            {
                true
            }
            _ => false,
        };
        if safe_set {
            return false;
        }
    }
    // Scan bare and double-quoted identifiers with the same dialect-accurate
    // lexer rules as `sql_lex_verbs` (comments, dollar-quotes, and dual
    // `standard_conforming_strings` on/off passes). Fail closed on unterminated
    // literals/comments, any `set_config`/`DO` mentioning sensitive GUCs, or
    // any `SET`/`RESET`/`ALTER` touching sensitive encoding/quoting GUCs.
    let Ok(idents) = extract_sql_identifiers(sql, SqlDialect::Postgres) else {
        return true;
    };
    if idents.iter().any(|id| id == "set_config" || id == "do") {
        return true;
    }
    let has_mutator = idents
        .iter()
        .any(|id| id == "set" || id == "reset" || id == "alter");
    if !has_mutator {
        return false;
    }
    if sql.contains(';') || sql.contains("/*") || sql.contains("--") {
        return true;
    }
    idents.iter().any(|id| {
        matches!(
            id.as_str(),
            "client_encoding" | "names" | "standard_conforming_strings" | "backslash_quote" | "all"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::sql_statement_verbs_for;
    use super::*;
    use crate::config::{ProtocolPolicy, TcpProtocol};
    use crate::metrics::Metrics;

    #[test]
    fn pg_error_response_wire_format_is_valid() {
        let err = pg_error_response("ERROR", "42501", "blocked");
        assert_eq!(err[0], b'E');
        let declared_len = u32::from_be_bytes([err[1], err[2], err[3], err[4]]) as usize;
        assert_eq!(declared_len + 1, err.len());
        assert_eq!(*err.last().unwrap(), 0);
    }

    /// A refusal that keeps the session waits for the server message being
    /// received (a notification, say) to end.
    #[test]
    fn postgres_refusals_go_between_server_messages() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("pg-async", TcpProtocol::Postgres, &raw);
        let mut notification = vec![b'A', 0, 0, 0, 12, 0, 0, 0, 7];
        notification.extend_from_slice(b"c\0x\0");
        let query = b"Q\0\0\0\x12DELETE FROM t\0";
        let rejected = pg_query_rejected_reply("SQL command 'DELETE' blocked by gateway policy");
        for cut in 1..notification.len() {
            let mut insp = PostgresInspector::new_ready(
                "127.0.0.1:1".parse().unwrap(),
                "app".into(),
                "shop".into(),
                policy.clone(),
                ProtocolMetrics::from_metrics(&Metrics::new()),
            );
            let mut got = insp.on_upstream(&notification[..cut]).forward.to_vec();
            let refused = insp.on_client(query);
            assert!(!refused.close && refused.forward.is_empty());
            assert!(refused.reply_to_client.is_empty(), "cut {cut}");
            got.extend_from_slice(&insp.on_upstream(&notification[cut..]).forward);
            assert_eq!(
                got,
                [&notification[..], &rejected[..]].concat(),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn postgres_malformed_server_frame_closes_only_under_a_policy() {
        let bad = b"Z\0\0\0\x01junk";
        for (read_only, closes) in [(true, true), (false, false)] {
            let raw = ProtocolPolicy {
                read_only,
                ..Default::default()
            };
            let policy =
                CompiledProtocolPolicy::compile("pg-bad-server", TcpProtocol::Postgres, &raw);
            let mut insp = PostgresInspector::new(
                "127.0.0.1:1".parse().unwrap(),
                "app".into(),
                "shop".into(),
                policy,
                ProtocolMetrics::from_metrics(&Metrics::new()),
            );
            assert_eq!(insp.on_upstream(bad).close, closes);
        }
    }

    #[test]
    fn postgres_dollar_in_identifier_and_unterminated_dollar_quote() {
        // `$` inside an unquoted identifier must NOT open a dollar-quoted literal.
        let cte = sql_statement_verbs_for(
            "WITH a$$ AS (DELETE FROM users RETURNING *) SELECT * FROM a$$",
            SqlDialect::Postgres,
        );
        assert!(cte.contains(&"DELETE".to_string()), "got {cte:?}");

        let semi =
            sql_statement_verbs_for("SELECT 1 AS a$$; DROP TABLE users;", SqlDialect::Postgres);
        assert!(semi.contains(&"DROP".to_string()), "got {semi:?}");

        // Parameter placeholder `$1` must NOT start a dollar-quote tag.
        let param = sql_statement_verbs_for("SELECT $1; DROP TABLE users;", SqlDialect::Postgres);
        assert!(param.contains(&"DROP".to_string()), "got {param:?}");

        // Valid dollar-quoted string still masks keywords inside the literal.
        let valid_dq = sql_statement_verbs_for(
            "SELECT $tag$ ; DROP TABLE users $tag$",
            SqlDialect::Postgres,
        );
        assert_eq!(valid_dq, vec!["SELECT"]);

        // Unterminated dollar-quote fails closed when SQL policy is active.
        assert!(
            inspect_sql_verbs("SELECT $$ ; DROP TABLE users", SqlDialect::Postgres, true).is_err()
        );

        let policy = CompiledProtocolPolicy::compile(
            "pg-dq",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let sql = b"SELECT 1 AS a$$; DROP TABLE users;\0";
        let mut q = vec![b'Q'];
        q.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
        q.extend_from_slice(sql);
        let act = insp.on_client(&q);
        assert!(act.forward.is_empty());
        assert_eq!(act.reply_to_client[0], b'E');
    }

    #[test]
    fn postgres_fails_closed_on_corrupt_length_and_pipelined_blocked_query() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("pg-sec", TcpProtocol::Postgres, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // Pipelined SELECT followed immediately by blocked DELETE must close cleanly
        // rather than interleaving synthetic ErrorResponse before SELECT's DataRow.
        let mut batch = Vec::new();
        for sql in [b"SELECT 1\0".as_slice(), b"DELETE FROM t\0".as_slice()] {
            batch.push(b'Q');
            batch.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
            batch.extend_from_slice(sql);
        }
        let act = insp.on_client(&batch);
        assert!(act.close);

        // Corrupt length < 4 fails closed.
        let mut insp2 = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let corrupt = [b'Q', 0, 0, 0, 2];
        let act2 = insp2.on_client(&corrupt);
        assert!(act2.close);
    }

    #[tokio::test]
    async fn postgres_standard_conforming_strings_off_blocked() {
        // 1. Dual-pass Postgres lexer catches standard_conforming_strings=off breakout
        //    while still permitting legitimate strings containing trailing backslashes.
        let breakout =
            sql_statement_verbs_for("SELECT '\\''; DROP TABLE users; --'", SqlDialect::Postgres);
        assert!(breakout.contains(&"DROP".to_string()), "got {breakout:?}");

        let legitimate = inspect_sql_verbs("SELECT 'C:\\'", SqlDialect::Postgres, true).unwrap();
        assert_eq!(legitimate, vec!["SELECT"]);

        // 2. pre_connect_postgres rejects StartupMessage overriding
        //    standard_conforming_strings directly or via `options`.
        let policy = CompiledProtocolPolicy::compile(
            "pg-scs",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:54322".parse().unwrap();

        for (k, v) in [
            ("standard_conforming_strings", "off"),
            ("options", "-c standard_conforming_strings=off"),
            ("backslash_quote", "on"),
            ("default_transaction_read_only", "off"),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&196_608u32.to_be_bytes());
            for (pk, pv) in [("user", "ro"), ("database", "app"), (k, v)] {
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
                policy.clone(),
                pmetrics.clone(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked("protocol_blocked")),
                "startup param {k}={v} must be blocked"
            );
            let mut resp = [0u8; 256];
            let n = client_end.read(&mut resp).await.unwrap();
            assert!(n > 0 && resp[0] == b'E');
        }
    }

    #[test]
    fn postgres_fastpath_cte_search_cycle_and_select_into_blocked() {
        // 1. PostgreSQL Fast-Path FunctionCall ('F') blocked under any SQL policy.
        let policy = CompiledProtocolPolicy::compile(
            "pg-fp",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:54323".parse().unwrap();
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        // 'F' message: len=16, oid=2078 (set_config), 0 arg formats, 0 args, result fmt 0.
        let mut fp = vec![b'F'];
        fp.extend_from_slice(&14u32.to_be_bytes());
        fp.extend_from_slice(&2078u32.to_be_bytes());
        fp.extend_from_slice(&0u16.to_be_bytes());
        fp.extend_from_slice(&0u16.to_be_bytes());
        fp.extend_from_slice(&0u16.to_be_bytes());
        let act = insp.on_client(&fp);
        assert!(act.close && act.forward.is_empty());
        assert_eq!(act.reply_to_client[0], b'E');

        // 2. PostgreSQL 14+ CTE SEARCH / CYCLE clauses must not mask outer mutating verbs.
        let cte_search = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<2) SEARCH DEPTH FIRST BY n SET ord DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(
            cte_search.contains(&"DELETE".to_string()),
            "got {cte_search:?}"
        );

        let cte_cycle = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1) CYCLE n SET is_cycle TO varchar(1) 'Y' DEFAULT varchar(1) 'N' USING \"path\" UPDATE users SET admin=true",
            SqlDialect::Postgres,
        );
        assert!(
            cte_cycle.contains(&"UPDATE".to_string()),
            "got {cte_cycle:?}"
        );

        // 3. SELECT ... INTO blocked under read_only in both Postgres and MySQL.
        let pg_into =
            sql_statement_verbs_for("SELECT * INTO pwn_tbl FROM users", SqlDialect::Postgres);
        assert!(
            pg_into.iter().any(|v| policy.sql_verb_blocked(v)),
            "got {pg_into:?}"
        );

        let mysql_outfile = sql_statement_verbs_for(
            "SELECT 'shell' INTO OUTFILE '/tmp/pwn.php'",
            SqlDialect::Mysql,
        );
        assert!(
            mysql_outfile.iter().any(|v| policy.sql_verb_blocked(v)),
            "got {mysql_outfile:?}"
        );
    }

    #[test]
    fn postgres_cte_search_cycle_set_column_and_unicode_ident_blocked() {
        // Unreserved keyword `set` used as a column name in SEARCH BY list.
        let set_col = sql_statement_verbs_for(
            "WITH RECURSIVE t(a, set) AS (SELECT 1, 2) SEARCH DEPTH FIRST BY a, set SET ord DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(
            set_col.contains(&"DELETE".to_string()),
            "SEARCH BY `set` column must not mask outer DELETE; got {set_col:?}"
        );

        // Unicode delimited identifier `U&"..." UESCAPE '!'` inside SEARCH / CYCLE.
        let unicode_ident = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1) SEARCH BREADTH FIRST BY n SET U&\"ord\" UESCAPE '!' UPDATE users SET admin=true",
            SqlDialect::Postgres,
        );
        assert!(
            unicode_ident.contains(&"UPDATE".to_string()),
            "U&\"...\" UESCAPE must not mask outer UPDATE; got {unicode_ident:?}"
        );

        // Quoted identifier containing embedded whitespace or escaped quote in CYCLE USING.
        let cycle_unicode = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1) CYCLE n SET U&\"c\" TO 'Y' DEFAULT 'N' USING U&\"p\" INSERT INTO audit VALUES (1)",
            SqlDialect::Postgres,
        );
        assert!(
            cycle_unicode.contains(&"INSERT".to_string()),
            "CYCLE with U&\"...\" must not mask outer INSERT; got {cycle_unicode:?}"
        );

        // Benign recursive CTE with SEARCH + SELECT remains read-only.
        let policy = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let benign = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<5) SEARCH DEPTH FIRST BY n SET ord SELECT * FROM t",
            SqlDialect::Postgres,
        );
        assert!(
            benign.iter().all(|v| !policy.sql_verb_blocked(v)),
            "benign CTE SEARCH + SELECT must pass read_only; got {benign:?}"
        );
    }

    #[tokio::test]
    async fn postgres_startup_options_backslash_escape_blocked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let policy = CompiledProtocolPolicy::compile(
            "pg-ro-opts",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:54324".parse().unwrap();

        // Backslash-escaped GUC names that PostgreSQL's `pg_split_opts()` unescapes.
        for opts in [
            r"-c default\_transaction\_read\_only=off",
            r"-c def\ault_transaction_read_only=off",
            r"--standard\_conforming\_strings=off",
            r"-c\ standard_conforming_strings=off",
            r"--default-transaction-read-only=off",
            r"-c ro\le=superuser",
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&196_608u32.to_be_bytes());
            for (pk, pv) in [("user", "ro"), ("database", "app"), ("options", opts)] {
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
                policy.clone(),
                pmetrics.clone(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked("protocol_blocked")),
                "backslash-escaped StartupMessage options `{opts}` must be blocked"
            );
            let mut resp = [0u8; 256];
            let n = client_end.read(&mut resp).await.unwrap();
            assert!(n > 0 && resp[0] == b'E');
        }

        // Benign StartupMessage options still pass.
        assert!(!pg_options_contains_blocked_guc(
            "-c statement_timeout=5000"
        ));
        assert!(!pg_options_contains_blocked_guc(
            "-c application_name=bi\\ tool"
        ));
        assert!(!pg_options_contains_blocked_guc("-c client_encoding=UTF8"));
    }

    #[test]
    fn postgres_blocks_runtime_encoding_mutation_and_unsafe_parameter_status() {
        let policy = CompiledProtocolPolicy::compile(
            "pg-enc",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:54329".parse().unwrap();

        let make_query = |sql: &str| {
            let mut body = sql.as_bytes().to_vec();
            body.push(0);
            let mut frame = vec![b'Q'];
            frame.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            frame.extend_from_slice(&body);
            frame
        };

        // 1. Runtime SET/RESET/set_config/U&"" attempts are blocked.
        for bad_sql in [
            "SET client_encoding = 'GBK'",
            "SET NAMES 'GBK'",
            "SET standard_conforming_strings = off",
            "SET backslash_quote = on",
            "RESET client_encoding",
            "RESET ALL",
            "SELECT set_config('client_encoding', 'GBK', false)",
            "SELECT pg_catalog.set_config('standard_conforming_strings', 'off', false)",
            "SELECT U&\"\\0073et_config\"('client_encoding', 'GBK', false)",
        ] {
            let mut insp = PostgresInspector::new_ready(
                peer,
                "u".into(),
                "db".into(),
                policy.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let act = insp.on_client(&make_query(bad_sql));
            assert!(
                act.forward.is_empty() && !act.reply_to_client.is_empty(),
                "Postgres must block runtime encoding mutation: {bad_sql}"
            );
        }

        // 2. Safe SET client_encoding = 'UTF8' and normal SELECT mentioning
        //    a column named `client_encoding` remain allowed.
        for ok_sql in ["SELECT a, client_encoding FROM pg_settings", "SELECT 1"] {
            let mut insp = PostgresInspector::new_ready(
                peer,
                "u".into(),
                "db".into(),
                policy.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let act = insp.on_client(&make_query(ok_sql));
            assert!(
                !act.forward.is_empty() && act.reply_to_client.is_empty(),
                "Postgres must allow benign query: {ok_sql}"
            );
        }
        assert!(!postgres_changes_encoding_unsafely(
            "SET client_encoding = 'UTF8';"
        ));
        assert!(!postgres_changes_encoding_unsafely("SET NAMES 'UTF8'"));

        // 3. Upstream ParameterStatus reporting unsafe client_encoding terminates session.
        let mut insp = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            policy,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let ps_body = b"client_encoding\0GBK\0";
        let mut ps = vec![b'S'];
        ps.extend_from_slice(&((4 + ps_body.len()) as u32).to_be_bytes());
        ps.extend_from_slice(ps_body);
        let up = insp.on_upstream(&ps);
        assert!(
            up.close,
            "unsafe upstream ParameterStatus must close session"
        );
        assert!(up.forward.is_empty());
        assert_eq!(up.reply_to_client[0], b'E');

        // Safe upstream ParameterStatus (`UTF8`) passes through cleanly.
        let mut insp_ok = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            CompiledProtocolPolicy::compile(
                "pg-enc-ok",
                TcpProtocol::Postgres,
                &ProtocolPolicy {
                    read_only: true,
                    ..Default::default()
                },
            ),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let ps_ok_body = b"client_encoding\0UTF8\0";
        let mut ps_ok = vec![b'S'];
        ps_ok.extend_from_slice(&((4 + ps_ok_body.len()) as u32).to_be_bytes());
        ps_ok.extend_from_slice(ps_ok_body);
        let up_ok = insp_ok.on_upstream(&ps_ok);
        assert!(!up_ok.close && up_ok.forward.as_ref() == ps_ok.as_slice());
    }
}
