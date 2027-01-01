use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};

use super::sql_lex::{
    SqlDialect, extract_mysql_use_databases_checked, extract_sql_identifiers, inspect_sql_verbs,
    sql_verb_bucket,
};
use super::{
    CompiledProtocolPolicy, InspectAction, MAX_INSPECT_FRAME, ProtocolInspector, ProtocolMetrics,
};

// ============================================================================
// MySQL Wire Protocol v10
// ============================================================================

const MYSQL_CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
pub(super) const MYSQL_CLIENT_COMPRESS: u32 = 0x0000_0020;
pub(super) const MYSQL_CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
pub(super) const MYSQL_CLIENT_SSL: u32 = 0x0000_0800;
pub(super) const MYSQL_CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const MYSQL_CLIENT_PLUGIN_AUTH_LENENC: u32 = 0x0020_0000;
pub(super) const MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM: u32 = 0x0400_0000;
pub(super) const MYSQL_CLIENT_QUERY_ATTRIBUTES: u32 = 0x0800_0000;

/// Client capability flags that would alter wire framing or encrypt traffic
/// beneath the gateway inspector; stripped from server greetings and rejected
/// in `HandshakeResponse41` whenever any MySQL policy is active.
pub(super) const MYSQL_FORBIDDEN_WITH_POLICY: u32 = MYSQL_CLIENT_SSL
    | MYSQL_CLIENT_COMPRESS
    | MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM
    | MYSQL_CLIENT_QUERY_ATTRIBUTES;

/// Clear `CLIENT_SSL`, `CLIENT_COMPRESS`, `CLIENT_ZSTD_COMPRESSION_ALGORITHM`,
/// and `CLIENT_QUERY_ATTRIBUTES` from a MySQL v10 server Initial Handshake
/// packet (`seq_id == 0`, `protocol_version == 0x0a`) in place so standard
/// clients negotiate inspectable cleartext framing (clients needing TLS use
/// gateway `tls = "terminate"`).
fn strip_mysql_server_greeting_caps(frame: &mut [u8]) {
    if frame.len() < 6 || frame[3] != 0 || frame[4] != 0x0a {
        return;
    }
    let Some(nul_rel) = frame[5..].iter().position(|&b| b == 0) else {
        return;
    };
    let pos = 5 + nul_rel + 1;
    // 4B connection_id + 8B auth_part_1 + 1B filler = 13 bytes -> capability_flags_1 at pos+13..pos+15
    if frame.len() >= pos + 15 {
        let lo = u16::from_le_bytes([frame[pos + 13], frame[pos + 14]]);
        let masked_lo = lo & !((MYSQL_FORBIDDEN_WITH_POLICY & 0xffff) as u16);
        let bytes = masked_lo.to_le_bytes();
        frame[pos + 13] = bytes[0];
        frame[pos + 14] = bytes[1];
    }
    // +1B charset + 2B status_flags -> capability_flags_2 at pos+18..pos+20
    if frame.len() >= pos + 20 {
        let hi = u16::from_le_bytes([frame[pos + 18], frame[pos + 19]]);
        let masked_hi = hi & !(((MYSQL_FORBIDDEN_WITH_POLICY >> 16) & 0xffff) as u16);
        let bytes = masked_hi.to_le_bytes();
        frame[pos + 18] = bytes[0];
        frame[pos + 19] = bytes[1];
    }
}

/// Allowlist of MySQL/MariaDB client character-set collation IDs whose wire
/// encoding cannot swallow ASCII delimiters (`'`, `"`, `\`, `` ` ``) as the
/// trailing byte of a multibyte character. Excludes `big5`, `sjis`, `cp932`,
/// `gb2312`, `gbk`, `gb18030` (248..=254), `euckr`, `ucs2`, `utf16`, `utf32`.
fn is_safe_mysql_charset(collation_id: u16) -> bool {
    matches!(
        collation_id,
        0 // unspecified / server default
        | 5 | 8 | 15 | 31 | 47 | 48 | 49 | 94 // latin1_*
        | 11 | 65 // ascii_*
        | 63 // binary
        | 33 | 83 | 192..=215 | 223 // utf8mb3_*
        | 45 | 46 | 224..=247 | 255..=309 // utf8mb4_* (excludes 248..=254 gb18030)
    )
}

/// Returns `true` if a MySQL `SET` query attempts to change the client
/// character set, collation, or lexer-affecting `sql_mode` to an unsafe value
/// (even when `read_only = false` and only `blocked_commands` /
/// `allowed_databases` is active). Allows ONLY single-clause
/// `SET NAMES <safe> [COLLATE <col>]` / `SET CHARACTER SET <safe>` /
/// `SET CHARSET <safe>` (no commas, comments, `=`, `:=`, or `@`) where `<safe>`
/// is utf8/utf8mb3/utf8mb4/ascii/latin1/binary/default.
pub(super) fn mysql_set_changes_charset_unsafely(sql: &str) -> bool {
    let sql = sql.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim();
    let upper = sql.to_ascii_uppercase();
    let mentions_sensitive = upper.contains("NAMES")
        || upper.contains("CHARSET")
        || upper.contains("CHARACTER")
        || upper.contains("COLLATION")
        || upper.contains("SQL_MODE");
    if !mentions_sensitive {
        return false;
    }
    // Reject comments or multi-statements outright.
    if sql.contains(';') || sql.contains("/*") || sql.contains("--") || sql.contains('#') {
        return true;
    }
    // Strict allowlist for simple single-clause `SET NAMES` / `SET CHARSET` /
    // `SET CHARACTER SET` (no comma-chained assignments, `=`, `:=`, or `@`).
    if !sql.contains(',') && !sql.contains('=') && !sql.contains(':') && !sql.contains('@') {
        let tokens: Vec<String> = sql
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c: char| matches!(c, '\'' | '"' | '`'))
                    .to_ascii_lowercase()
            })
            .collect();
        let is_safe_name = |name: &str| {
            matches!(
                name,
                "utf8" | "utf8mb3" | "utf8mb4" | "ascii" | "latin1" | "binary" | "default"
            )
        };
        let allowed = match tokens.as_slice() {
            [s, n, cs] if s == "set" && (n == "names" || n == "charset") && is_safe_name(cs) => {
                true
            }
            [s, n, cs, col, _]
                if s == "set" && n == "names" && is_safe_name(cs) && col == "collate" =>
            {
                true
            }
            [s, ch, s2, cs]
                if s == "set" && ch == "character" && s2 == "set" && is_safe_name(cs) =>
            {
                true
            }
            _ => false,
        };
        if allowed {
            return false;
        }
    }
    // Tokenize all bare and backtick-quoted identifiers across `,`, `=`, `:=`,
    // `@@`, `PERSIST`, `PERSIST_ONLY`, `SESSION`, `GLOBAL`, `LOCAL`, and `.`.
    // Fail closed on unterminated literals or any sensitive system variable.
    let Ok(idents) = extract_sql_identifiers(sql, SqlDialect::Mysql) else {
        return true;
    };
    idents.iter().any(|id| {
        matches!(
            id.as_str(),
            "names"
                | "charset"
                | "character"
                | "character_set_client"
                | "character_set_connection"
                | "character_set_results"
                | "character_set_database"
                | "character_set_server"
                | "character_set_system"
                | "collation_connection"
                | "collation_database"
                | "collation_server"
                | "sql_mode"
        )
    })
}

/// Parse `COM_CHANGE_USER` (`0x11`) payload (`&payload[1..]`) to extract the
/// requested `(user, database, charset)` so re-authentication cannot bypass ACLs
/// or switch to an unsafe multibyte client character set.
/// Always reads the 1-byte length-prefixed `auth_response` matching MySQL 8+/9+
/// (`parse_com_change_user_packet`) and verifies bounds strictly.
fn parse_mysql_change_user(rest: &[u8]) -> Option<(String, String, u16)> {
    let nul = rest.iter().position(|&b| b == 0)?;
    let user = String::from_utf8_lossy(&rest[..nul]).into_owned();
    let mut pos = nul + 1;
    let auth_len = *rest.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(auth_len)?;
    if pos > rest.len() {
        return None;
    }
    let (database, charset) = if pos < rest.len() {
        let db_slice = &rest[pos..];
        let db_end = db_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(db_slice.len());
        let db = String::from_utf8_lossy(&db_slice[..db_end]).into_owned();
        let cs = if db_end < db_slice.len() && db_end + 1 + 2 <= db_slice.len() {
            u16::from_le_bytes([db_slice[db_end + 1], db_slice[db_end + 2]])
        } else {
            0
        };
        (db, cs)
    } else {
        (String::new(), 0)
    };
    Some((user, database, charset))
}

/// Build a valid MySQL v4.1+ `ERR_Packet`.
pub fn mysql_err_packet(seq_id: u8, code: u16, sqlstate: &[u8; 5], message: &str) -> Bytes {
    let payload_len = 1 + 2 + 1 + 5 + message.len();
    let mut buf = BytesMut::with_capacity(4 + payload_len);
    buf.put_u8((payload_len & 0xff) as u8);
    buf.put_u8(((payload_len >> 8) & 0xff) as u8);
    buf.put_u8(((payload_len >> 16) & 0xff) as u8);
    buf.put_u8(seq_id);
    buf.put_u8(0xff);
    buf.put_u16_le(code);
    buf.put_u8(b'#');
    buf.put_slice(sqlstate);
    buf.put_slice(message.as_bytes());
    buf.freeze()
}

fn read_mysql_lenenc_int(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    match first {
        0..=0xfa => Some((first as usize, 1)),
        0xfc if data.len() >= 3 => Some((u16::from_le_bytes([data[1], data[2]]) as usize, 3)),
        0xfd if data.len() >= 4 => {
            let v = (data[1] as usize) | ((data[2] as usize) << 8) | ((data[3] as usize) << 16);
            Some((v, 4))
        }
        0xfe if data.len() >= 9 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[1..9]);
            Some((u64::from_le_bytes(b) as usize, 9))
        }
        _ => None,
    }
}

fn parse_mysql_handshake_response(payload: &[u8]) -> Option<(String, String, u8)> {
    // 4B client_flags + 4B max_packet + 1B charset + 23B reserved = 32 bytes
    if payload.len() < 32 {
        return None;
    }
    let flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let charset = payload[8];
    let rest = &payload[32..];
    let nul = rest.iter().position(|&b| b == 0)?;
    let user = String::from_utf8_lossy(&rest[..nul]).into_owned();
    let mut pos = nul + 1;

    // Skip auth response bytes matching MySQL 8+/9+ (`parse_client_handshake_packet`):
    // lenenc when `CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA` is set, otherwise
    // unconditionally 1-byte length-prefixed (never NUL-scanning, which desyncs
    // against servers that ignore cleared `CLIENT_SECURE_CONNECTION`).
    if flags & MYSQL_CLIENT_PLUGIN_AUTH_LENENC != 0 {
        let (auth_len, hdr_len) = read_mysql_lenenc_int(rest.get(pos..)?)?;
        pos = pos.checked_add(hdr_len)?.checked_add(auth_len)?;
    } else {
        let auth_len = *rest.get(pos)? as usize;
        pos = pos.checked_add(1)?.checked_add(auth_len)?;
    }
    if pos > rest.len() {
        return None;
    }

    let database = if flags & MYSQL_CLIENT_CONNECT_WITH_DB != 0 && pos < rest.len() {
        let db_slice = &rest[pos..];
        let db_end = db_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(db_slice.len());
        String::from_utf8_lossy(&db_slice[..db_end]).into_owned()
    } else {
        String::new()
    };
    Some((user, database, charset))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MysqlPhase {
    Handshake,
    /// Client sent HandshakeResponse41 / COM_CHANGE_USER / auth continuation;
    /// awaiting server reply (OK_Packet, ERR_Packet, AuthSwitchRequest, or
    /// AuthMoreData). No client frames are permitted until the server requests
    /// another round, preventing pipelined COM_QUERY smuggling during auth.
    AuthWaitServer,
    /// Server requested one more auth round (AuthSwitchRequest `0xfe` or
    /// non-fast-auth AuthMoreData `0x01`); exactly one client continuation
    /// packet (with `seq_id != 0`) is forwarded before returning to
    /// `AuthWaitServer`.
    AuthWaitClient,
    Authenticated,
    TlsBypass,
}

pub(super) struct MysqlInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    phase: MysqlPhase,
    seen_server_greeting: bool,
    user: String,
    database: String,
    client_buf: BytesMut,
    client_skip: usize,
    upstream_buf: BytesMut,
    upstream_skip: usize,
    pending_cmd_started: Option<Instant>,
}

impl MysqlInspector {
    pub(super) fn new(
        peer: SocketAddr,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        Self {
            peer,
            policy,
            metrics,
            phase: MysqlPhase::Handshake,
            seen_server_greeting: false,
            user: String::new(),
            database: String::new(),
            client_buf: BytesMut::new(),
            client_skip: 0,
            upstream_buf: BytesMut::new(),
            upstream_skip: 0,
            pending_cmd_started: None,
        }
    }
}

impl ProtocolInspector for MysqlInspector {
    fn is_passthrough(&self) -> bool {
        !self.policy.has_mysql_policy()
            && self.phase == MysqlPhase::TlsBypass
            && self.client_buf.is_empty()
            && self.upstream_buf.is_empty()
    }

    fn on_client(&mut self, mut data: &[u8]) -> InspectAction {
        if self.phase == MysqlPhase::TlsBypass {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        if self.client_skip > 0 {
            let take = self.client_skip.min(data.len());
            forward.put_slice(&data[..take]);
            self.client_skip -= take;
            data = &data[take..];
        }
        self.client_buf.put_slice(data);

        while self.client_buf.len() >= 4 {
            let payload_len = (self.client_buf[0] as usize)
                | ((self.client_buf[1] as usize) << 8)
                | ((self.client_buf[2] as usize) << 16);
            let seq_id = self.client_buf[3];
            let total = 4 + payload_len;
            if total > MAX_INSPECT_FRAME {
                // Never fail open on oversized handshakes, auth frames, or
                // SQL/DB/admin command frames when any MySQL policy is active.
                if matches!(
                    self.phase,
                    MysqlPhase::Handshake | MysqlPhase::AuthWaitServer | MysqlPhase::AuthWaitClient
                ) && self.policy.has_mysql_policy()
                {
                    self.metrics
                        .blocked
                        .with_label_values(&[
                            self.policy.listener.as_str(),
                            "mysql",
                            "oversized_handshake",
                        ])
                        .inc();
                    reply.put_slice(&mysql_err_packet(
                        seq_id.wrapping_add(1),
                        1045,
                        b"28000",
                        "MySQL handshake exceeds gateway inspection size limit",
                    ));
                    return InspectAction {
                        forward: forward.freeze(),
                        reply_to_client: reply.freeze(),
                        close: true,
                        close_outcome: Some("protocol_blocked"),
                    };
                }
                if self.phase == MysqlPhase::Authenticated && self.policy.has_mysql_policy() {
                    if let Some(&cmd) = self.client_buf.get(4) {
                        // Mirror the post-auth binary opcode allowlist: under
                        // active SQL or database policy, ONLY binary prepared-
                        // statement parameter frames (COM_STMT_EXECUTE 0x17 and
                        // COM_STMT_SEND_LONG_DATA 0x18) may legitimately exceed
                        // MAX_INSPECT_FRAME and stream in skip-mode. All other
                        // opcodes (including COM_BINLOG_DUMP, COM_TABLE_DUMP,
                        // COM_CLONE, etc.) fail closed to prevent padding
                        // bypasses.
                        let allow_oversized = if self.policy.has_sql_policy()
                            || !self.policy.allowed_databases.is_empty()
                        {
                            matches!(cmd, 0x17 | 0x18)
                        } else {
                            !matches!(
                                cmd,
                                0x02 | 0x03 | 0x05 | 0x06 | 0x07 | 0x08 | 0x0c | 0x0d | 0x11 | 0x16
                            )
                        };
                        if !allow_oversized {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "mysql",
                                    "oversized_query",
                                ])
                                .inc();
                            reply.put_slice(&mysql_err_packet(
                                seq_id.wrapping_add(1),
                                1142,
                                b"42000",
                                "Query exceeds gateway inspection size limit",
                            ));
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    } else {
                        // Wait for byte 4 (command opcode) before deciding.
                        break;
                    }
                }
                let avail = self.client_buf.len();
                forward.put_slice(&self.client_buf.split());
                self.client_skip = total.saturating_sub(avail);
                break;
            }
            if self.client_buf.len() < total {
                break;
            }
            let frame = self.client_buf.split_to(total);
            let payload = &frame[4..];

            match self.phase {
                MysqlPhase::Handshake => {
                    if payload.len() == 32 {
                        let flags =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if flags & MYSQL_CLIENT_SSL != 0 {
                            if self.policy.has_mysql_policy() {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "ssl_upgrade",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    "blocked native MySQL SSLRequest upgrade under active policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1045,
                                    b"28000",
                                    "Native MySQL SSL upgrade is disabled by gateway policy; use gateway TLS termination",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            // No policy active: forward native MySQL SSLRequest untouched.
                            self.phase = MysqlPhase::TlsBypass;
                            forward.put_slice(&frame);
                            forward.put_slice(&self.client_buf.split());
                            break;
                        }
                    }
                    if payload.len() >= 32 {
                        let flags =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if self.policy.has_mysql_policy()
                            && ((flags & MYSQL_FORBIDDEN_WITH_POLICY != 0)
                                || (flags & MYSQL_CLIENT_SECURE_CONNECTION == 0)
                                || (flags & MYSQL_CLIENT_PROTOCOL_41 == 0))
                        {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "mysql",
                                    "unsupported_capability",
                                ])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "mysql",
                                peer = %self.peer,
                                flags,
                                "blocked MySQL client with incompatible capability flags under policy"
                            );
                            reply.put_slice(&mysql_err_packet(
                                seq_id.wrapping_add(1),
                                1045,
                                b"28000",
                                "Unsupported MySQL capability flags under gateway policy",
                            ));
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    }
                    match parse_mysql_handshake_response(payload) {
                        Some((user, db, charset)) => {
                            if (self.policy.has_sql_policy()
                                || !self.policy.allowed_databases.is_empty())
                                && !is_safe_mysql_charset(u16::from(charset))
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "charset",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    %user,
                                    charset,
                                    "blocked unsafe MySQL client character set by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1115,
                                    b"42000",
                                    "Unsupported MySQL client character set blocked by gateway policy",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            if !self.policy.user_allowed(&user) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "user",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    %user,
                                    database = %db,
                                    "blocked MySQL user by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1045,
                                    b"28000",
                                    "Access denied for user by gateway policy",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            if !db.is_empty() && !self.policy.database_allowed(&db) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "database",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    %user,
                                    database = %db,
                                    "blocked MySQL database by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1044,
                                    b"42000",
                                    "Access denied for database by gateway policy",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            self.user = user;
                            self.database = db;
                            tracing::info!(
                                listener = %self.policy.listener,
                                protocol = "mysql",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                "MySQL handshake inspected"
                            );
                        }
                        None => {
                            if self.policy.has_mysql_policy() {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "bad_handshake",
                                    ])
                                    .inc();
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1045,
                                    b"28000",
                                    "Unsupported or malformed MySQL handshake",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                        }
                    }
                    // Wait for server reply (OK_Packet / AuthSwitchRequest /
                    // AuthMoreData) before permitting another client packet so
                    // pipelined COM_QUERY frames cannot bypass inspection.
                    self.phase = MysqlPhase::AuthWaitServer;
                    forward.put_slice(&frame);
                }
                MysqlPhase::AuthWaitServer => {
                    if self.policy.has_mysql_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "mysql",
                                "pipelined_auth",
                            ])
                            .inc();
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "mysql",
                            peer = %self.peer,
                            user = %self.user,
                            database = %self.database,
                            seq_id,
                            "blocked pipelined MySQL client packet while awaiting server auth response"
                        );
                        reply.put_slice(&mysql_err_packet(
                            seq_id.wrapping_add(1),
                            1045,
                            b"28000",
                            "Pipelined client packet not allowed during MySQL authentication",
                        ));
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: reply.freeze(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    forward.put_slice(&frame);
                }
                MysqlPhase::AuthWaitClient => {
                    if self.policy.has_mysql_policy() && seq_id == 0 {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "mysql",
                                "pipelined_auth",
                            ])
                            .inc();
                        reply.put_slice(&mysql_err_packet(
                            1,
                            1045,
                            b"28000",
                            "Unexpected command packet during MySQL authentication",
                        ));
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: reply.freeze(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    // Forward exactly one auth continuation packet, then wait
                    // for the server's next auth reply before allowing more.
                    self.phase = MysqlPhase::AuthWaitServer;
                    forward.put_slice(&frame);
                }
                MysqlPhase::Authenticated => {
                    let cmd = payload.first().copied().unwrap_or(0);
                    // Every field of the command, whatever the policy (#185).
                    if payload.is_empty() || !crate::l4_wire::mysql_command_ok(cmd, &payload[1..]) {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "mysql",
                                "bad_frame",
                            ])
                            .inc();
                        reply.put_slice(&mysql_err_packet(
                            seq_id.wrapping_add(1),
                            1835,
                            b"HY000",
                            "Malformed communication packet",
                        ));
                        return InspectAction {
                            forward: Bytes::new(),
                            reply_to_client: reply.freeze(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    match cmd {
                        // COM_INIT_DB
                        0x02 => {
                            let db = match std::str::from_utf8(&payload[1..]) {
                                Ok(s) => s.to_string(),
                                Err(_) if !self.policy.allowed_databases.is_empty() => {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "database",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1044,
                                        b"42000",
                                        "Database access denied by gateway policy",
                                    ));
                                    continue;
                                }
                                Err(_) => String::from_utf8_lossy(&payload[1..]).into_owned(),
                            };
                            if !self.policy.database_allowed(&db) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "database",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %db,
                                    "blocked MySQL COM_INIT_DB by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1044,
                                    b"42000",
                                    "Database access denied by gateway policy",
                                ));
                                continue;
                            }
                            self.database = db;
                            self.pending_cmd_started = Some(Instant::now());
                            forward.put_slice(&frame);
                        }
                        // COM_CHANGE_USER (re-authentication / database switch)
                        0x11 => match parse_mysql_change_user(&payload[1..]) {
                            Some((user, db, charset)) => {
                                if (self.policy.has_sql_policy()
                                    || !self.policy.allowed_databases.is_empty())
                                    && !is_safe_mysql_charset(charset)
                                {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "charset",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1115,
                                        b"42000",
                                        "Unsupported MySQL client character set blocked by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                if !self.policy.user_allowed(&user) {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "user",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1045,
                                        b"28000",
                                        "Access denied for user by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                if !db.is_empty() && !self.policy.database_allowed(&db) {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "database",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1044,
                                        b"42000",
                                        "Access denied for database by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                self.user = user;
                                if !db.is_empty() {
                                    self.database = db;
                                }
                                self.phase = MysqlPhase::AuthWaitServer;
                                forward.put_slice(&frame);
                            }
                            None => {
                                if self.policy.has_mysql_policy() {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "bad_change_user",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1045,
                                        b"28000",
                                        "Malformed COM_CHANGE_USER rejected by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                forward.put_slice(&frame);
                            }
                        },
                        // DDL & administrative binary opcodes:
                        // COM_CREATE_DB (0x05), COM_DROP_DB (0x06), COM_REFRESH (0x07),
                        // COM_SHUTDOWN (0x08), COM_PROCESS_KILL (0x0c), COM_DEBUG (0x0d)
                        0x05 | 0x06 | 0x07 | 0x08 | 0x0c | 0x0d => {
                            let verb = match cmd {
                                0x05 => "CREATE",
                                0x06 => "DROP",
                                0x07 => "FLUSH",
                                0x08 => "SHUTDOWN",
                                0x0c => "KILL",
                                _ => "DEBUG",
                            };
                            if self.policy.sql_verb_blocked(verb) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "command",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %self.database,
                                    opcode = cmd,
                                    verb,
                                    "blocked MySQL administrative opcode by gateway policy"
                                );
                                let msg =
                                    format!("MySQL command '{verb}' blocked by gateway policy");
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1142,
                                    b"42000",
                                    &msg,
                                ));
                                continue;
                            }
                            self.pending_cmd_started = Some(Instant::now());
                            forward.put_slice(&frame);
                        }
                        // COM_QUERY (0x03) or COM_STMT_PREPARE (0x16)
                        0x03 | 0x16 => {
                            let strict_utf8 = self.policy.has_sql_policy()
                                || !self.policy.allowed_databases.is_empty();
                            let sql_owned: std::borrow::Cow<'_, str> =
                                match std::str::from_utf8(&payload[1..]) {
                                    Ok(s) => std::borrow::Cow::Borrowed(s),
                                    Err(_) if strict_utf8 => {
                                        self.metrics
                                            .blocked
                                            .with_label_values(&[
                                                self.policy.listener.as_str(),
                                                "mysql",
                                                "command",
                                            ])
                                            .inc();
                                        reply.put_slice(&mysql_err_packet(
                                            seq_id.wrapping_add(1),
                                            1142,
                                            b"42000",
                                            "SQL query 'NON_UTF8_QUERY' blocked by gateway policy",
                                        ));
                                        continue;
                                    }
                                    Err(_) => String::from_utf8_lossy(&payload[1..]),
                                };
                            let sql: &str = &sql_owned;
                            if !self.policy.allowed_databases.is_empty() {
                                match extract_mysql_use_databases_checked(sql) {
                                    Ok(dbs) => {
                                        if let Some(denied_db) = dbs
                                            .into_iter()
                                            .find(|db| !self.policy.database_allowed(db))
                                        {
                                            self.metrics
                                                .blocked
                                                .with_label_values(&[
                                                    self.policy.listener.as_str(),
                                                    "mysql",
                                                    "database",
                                                ])
                                                .inc();
                                            tracing::warn!(
                                                listener = %self.policy.listener,
                                                protocol = "mysql",
                                                peer = %self.peer,
                                                user = %self.user,
                                                database = %denied_db,
                                                "blocked MySQL USE database by gateway policy"
                                            );
                                            reply.put_slice(&mysql_err_packet(
                                                seq_id.wrapping_add(1),
                                                1044,
                                                b"42000",
                                                "Database access denied by gateway policy",
                                            ));
                                            continue;
                                        }
                                    }
                                    Err(reason) => {
                                        self.metrics
                                            .blocked
                                            .with_label_values(&[
                                                self.policy.listener.as_str(),
                                                "mysql",
                                                "database",
                                            ])
                                            .inc();
                                        let msg = format!(
                                            "SQL query '{reason}' blocked by gateway policy"
                                        );
                                        reply.put_slice(&mysql_err_packet(
                                            seq_id.wrapping_add(1),
                                            1044,
                                            b"42000",
                                            &msg,
                                        ));
                                        continue;
                                    }
                                }
                            }
                            let verbs = match inspect_sql_verbs(
                                sql,
                                SqlDialect::Mysql,
                                self.policy.has_sql_policy(),
                            ) {
                                Ok(v) => v,
                                Err(reason) => {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "command",
                                        ])
                                        .inc();
                                    let msg =
                                        format!("SQL query '{reason}' blocked by gateway policy");
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1142,
                                        b"42000",
                                        &msg,
                                    ));
                                    continue;
                                }
                            };
                            if strict_utf8
                                && verbs.iter().any(|v| v == "SET")
                                && mysql_set_changes_charset_unsafely(sql)
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "charset",
                                    ])
                                    .inc();
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1115,
                                    b"42000",
                                    "Unsafe MySQL character set or sql_mode change blocked by gateway policy",
                                ));
                                continue;
                            }
                            if let Some(blocked) =
                                verbs.iter().find(|v| self.policy.sql_verb_blocked(v))
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "command",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %self.database,
                                    verb = %blocked,
                                    "blocked MySQL query by gateway policy"
                                );
                                let msg =
                                    format!("SQL command '{blocked}' blocked by gateway policy");
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1142,
                                    b"42000",
                                    &msg,
                                ));
                                continue;
                            }
                            let bucket =
                                verbs.first().map(|v| sql_verb_bucket(v)).unwrap_or("other");
                            self.metrics
                                .commands
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "mysql",
                                    bucket,
                                ])
                                .inc();
                            self.pending_cmd_started = Some(Instant::now());
                            forward.put_slice(&frame);
                        }
                        // Explicitly allowlisted safe post-auth MySQL binary opcodes:
                        // COM_QUIT (0x01), COM_STATISTICS (0x09), COM_PING (0x0e),
                        // COM_STMT_EXECUTE (0x17), COM_STMT_SEND_LONG_DATA (0x18),
                        // COM_STMT_CLOSE (0x19), COM_STMT_RESET (0x1a),
                        // COM_SET_OPTION (0x1b), COM_STMT_FETCH (0x1c),
                        // COM_RESET_CONNECTION (0x1f).
                        0x01 | 0x09 | 0x0e | 0x17 | 0x18 | 0x19 | 0x1a | 0x1b | 0x1c | 0x1f => {
                            forward.put_slice(&frame);
                        }
                        // Block all remaining/unknown binary opcodes (e.g.,
                        // COM_BINLOG_DUMP 0x12, COM_TABLE_DUMP 0x13,
                        // COM_REGISTER_SLAVE 0x15, COM_BINLOG_DUMP_GTID 0x1e,
                        // COM_CLONE 0x21, COM_DELAYED_INSERT 0x10,
                        // COM_SUBSCRIBE_GROUP_REPLICATION_STREAM 0x22) whenever
                        // SQL policies or allowed_databases are active.
                        other => {
                            if self.policy.has_sql_policy()
                                || !self.policy.allowed_databases.is_empty()
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "command",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %self.database,
                                    opcode = other,
                                    "blocked non-allowlisted MySQL binary opcode by gateway policy"
                                );
                                let msg = format!(
                                    "MySQL binary opcode 0x{other:02x} blocked by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1142,
                                    b"42000",
                                    &msg,
                                ));
                                continue;
                            }
                            forward.put_slice(&frame);
                        }
                    }
                }
                MysqlPhase::TlsBypass => forward.put_slice(&frame),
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
        if self.phase == MysqlPhase::TlsBypass {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }

        // Before the server's Initial Handshake Packet (v10) is forwarded to
        // the client, strip capability flags (SSL, compression, query
        // attributes) that would undermine active gateway policies.
        let mut greeting_forward = BytesMut::new();
        let buffering_greeting = !self.seen_server_greeting && self.policy.has_mysql_policy();
        let passthrough_forward = if buffering_greeting {
            None
        } else {
            Some(Bytes::copy_from_slice(data))
        };

        if self.upstream_skip > 0 {
            let take = self.upstream_skip.min(data.len());
            self.upstream_skip -= take;
            data = &data[take..];
        }
        self.upstream_buf.put_slice(data);

        while self.upstream_buf.len() >= 4 {
            let payload_len = (self.upstream_buf[0] as usize)
                | ((self.upstream_buf[1] as usize) << 8)
                | ((self.upstream_buf[2] as usize) << 16);
            let total = 4 + payload_len;
            if total > MAX_INSPECT_FRAME {
                let avail = self.upstream_buf.len();
                self.seen_server_greeting = true;
                // While the greeting is held back, nothing in this read has
                // reached the client yet, the greeting itself or not.
                if buffering_greeting {
                    greeting_forward.put_slice(&self.upstream_buf.split());
                } else {
                    self.upstream_buf.clear();
                }
                self.upstream_skip = total.saturating_sub(avail);
                break;
            }
            if self.upstream_buf.len() < total {
                break;
            }
            let mut frame = self.upstream_buf.split_to(total);
            if !self.seen_server_greeting {
                self.seen_server_greeting = true;
                if self.policy.has_mysql_policy() {
                    strip_mysql_server_greeting_caps(&mut frame);
                }
            }
            if buffering_greeting {
                greeting_forward.put_slice(&frame);
            }
            let first = frame.get(4).copied().unwrap_or(0);
            if self.phase == MysqlPhase::AuthWaitServer {
                if first == 0x00 {
                    self.phase = MysqlPhase::Authenticated;
                } else if first == 0xfe
                    || (first == 0x01 && !(payload_len == 2 && frame.get(5) == Some(&0x03)))
                {
                    // Server issued AuthSwitchRequest (0xfe) or AuthMoreData
                    // (0x01, excluding caching_sha2_password FAST_AUTH_SUCCESS
                    // `0x01 0x03` which is followed directly by OK_Packet).
                    self.phase = MysqlPhase::AuthWaitClient;
                }
            }
            if first == 0xff {
                self.metrics
                    .errors
                    .with_label_values(&[self.policy.listener.as_str(), "mysql"])
                    .inc();
                // ER_ACCESS_DENIED_ERROR while authenticating.
                if self.phase == MysqlPhase::AuthWaitServer
                    && frame.get(5..7) == Some(&1045u16.to_le_bytes()[..])
                {
                    self.metrics.auth_failed("mysql");
                }
            }
            if let Some(started) = self.pending_cmd_started.take() {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                if self.policy.slow_command_ms > 0 && elapsed_ms >= self.policy.slow_command_ms {
                    self.metrics
                        .slow_commands
                        .with_label_values(&[self.policy.listener.as_str(), "mysql"])
                        .inc();
                    tracing::warn!(
                        listener = %self.policy.listener,
                        protocol = "mysql",
                        peer = %self.peer,
                        user = %self.user,
                        database = %self.database,
                        elapsed_ms,
                        "slow MySQL query detected"
                    );
                }
            }
        }

        // If the greeting finished inside this chunk and trailing incomplete
        // bytes arrived after it, forward them so nothing stalls in `upstream_buf`.
        let forward = match passthrough_forward {
            Some(b) => b,
            None => {
                if self.seen_server_greeting && !self.upstream_buf.is_empty() {
                    greeting_forward.put_slice(&self.upstream_buf);
                }
                greeting_forward.freeze()
            }
        };

        InspectAction {
            forward,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::sql_lex::extract_mysql_use_databases;
    use super::super::sql_statement_verbs_for;
    use super::*;
    use crate::config::{ProtocolPolicy, TcpProtocol};
    use crate::metrics::Metrics;

    #[test]
    fn mysql_handshake_parser_extracts_user_and_db() {
        let mut pkt = Vec::new();
        let flags = MYSQL_CLIENT_CONNECT_WITH_DB | MYSQL_CLIENT_SECURE_CONNECTION;
        pkt.extend_from_slice(&flags.to_le_bytes());
        pkt.extend_from_slice(&16_777_216u32.to_le_bytes());
        pkt.push(45); // utf8mb4
        pkt.extend_from_slice(&[0u8; 23]);
        pkt.extend_from_slice(b"app_ro\0");
        pkt.push(4); // auth len = 4
        pkt.extend_from_slice(&[1, 2, 3, 4]);
        pkt.extend_from_slice(b"analytics\0");

        let (user, db, charset) = parse_mysql_handshake_response(&pkt).unwrap();
        assert_eq!(user, "app_ro");
        assert_eq!(db, "analytics");
        assert_eq!(charset, 45);
    }

    #[test]
    fn mysql_rejects_forbidden_caps_oversized_handshake_change_user_and_admin_opcodes() {
        let make_hs = |flags: u32, user: &[u8], db: Option<&[u8]>| {
            let mut hs = Vec::new();
            hs.extend_from_slice(&flags.to_le_bytes());
            hs.extend_from_slice(&16_777_216u32.to_le_bytes());
            hs.push(45);
            hs.extend_from_slice(&[0u8; 23]);
            hs.extend_from_slice(user);
            hs.push(0);
            hs.push(0); // auth len = 0
            if let Some(d) = db {
                hs.extend_from_slice(d);
                hs.push(0);
            }
            let len = hs.len();
            let mut pkt = vec![
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                1,
            ];
            pkt.extend_from_slice(&hs);
            pkt
        };

        let policy = CompiledProtocolPolicy::compile(
            "mysql-harden",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                allowed_users: vec!["ro_user".into()],
                allowed_databases: vec!["appdb".into()],
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33062".parse().unwrap();

        // 1. Forbidden client capabilities (QUERY_ATTRIBUTES, COMPRESS, ZSTD) fail closed.
        for bad_flag in [
            MYSQL_CLIENT_QUERY_ATTRIBUTES,
            MYSQL_CLIENT_COMPRESS,
            MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM,
        ] {
            let mut insp = MysqlInspector::new(
                peer,
                policy.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let pkt = make_hs(
                MYSQL_CLIENT_SECURE_CONNECTION | MYSQL_CLIENT_CONNECT_WITH_DB | bad_flag,
                b"ro_user",
                Some(b"appdb"),
            );
            let act = insp.on_client(&pkt);
            assert!(act.close, "flag {bad_flag:#x} must close");
            assert!(act.forward.is_empty());
            assert_eq!(act.reply_to_client[4], 0xff);
        }

        // 2. Oversized HandshakeResponse41 during AwaitingHandshake must fail closed (not skip!).
        let mut insp_big = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let big_len: usize = MAX_INSPECT_FRAME + 100;
        let hdr = [
            (big_len & 0xff) as u8,
            ((big_len >> 8) & 0xff) as u8,
            ((big_len >> 16) & 0xff) as u8,
            1,
        ];
        let act_big = insp_big.on_client(&hdr);
        assert!(act_big.close);
        assert!(act_big.forward.is_empty());
        assert_eq!(act_big.reply_to_client[4], 0xff);

        // 3. Authenticated session: admin binary opcodes (0x05..0x0d) blocked, and COM_CHANGE_USER enforced.
        let mut insp = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let ok_hs = make_hs(
            MYSQL_CLIENT_PROTOCOL_41
                | MYSQL_CLIENT_SECURE_CONNECTION
                | MYSQL_CLIENT_CONNECT_WITH_DB,
            b"ro_user",
            Some(b"appdb"),
        );
        assert!(!insp.on_client(&ok_hs).close);
        // Server greeting + OK_Packet transitions to Authenticated.
        let _ = insp.on_upstream(&[7, 0, 0, 0, 0x0a, b'8', 0, 0, 0, 0, 0]);
        let _ = insp.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);

        for opcode in [0x05u8, 0x06, 0x07, 0x08, 0x0c, 0x0d] {
            let pkt = [5u8, 0, 0, 0, opcode, b'd', b'b', 0, 0];
            let act = insp.on_client(&pkt);
            assert!(act.forward.is_empty(), "opcode {opcode:#x} must be blocked");
            assert_eq!(act.reply_to_client[4], 0xff);
        }

        // COM_CHANGE_USER (0x11) to disallowed user -> blocked and closed!
        let mut cu = vec![0x11u8];
        cu.extend_from_slice(b"admin\0");
        cu.push(0); // auth len
        cu.extend_from_slice(b"appdb\0");
        let mut cu_pkt = vec![cu.len() as u8, 0, 0, 0];
        cu_pkt.extend_from_slice(&cu);
        let cu_act = insp.on_client(&cu_pkt);
        assert!(cu_act.close);
        assert!(cu_act.forward.is_empty());
        assert_eq!(cu_act.reply_to_client[4], 0xff);

        // COM_CHANGE_USER (0x11) to disallowed database -> blocked and closed!
        let mut insp_cu2 =
            MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        assert!(!insp_cu2.on_client(&ok_hs).close);
        let _ = insp_cu2.on_upstream(&[7, 0, 0, 0, 0x0a, b'8', 0, 0, 0, 0, 0]);
        let _ = insp_cu2.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        let mut cu2 = vec![0x11u8];
        cu2.extend_from_slice(b"ro_user\0");
        cu2.push(0);
        cu2.extend_from_slice(b"secret_db\0");
        let mut cu2_pkt = vec![cu2.len() as u8, 0, 0, 0];
        cu2_pkt.extend_from_slice(&cu2);
        let cu2_act = insp_cu2.on_client(&cu2_pkt);
        assert!(cu2_act.close);
        assert!(cu2_act.forward.is_empty());
        assert_eq!(cu2_act.reply_to_client[4], 0xff);
    }

    #[test]
    fn mysql_sql_parser_closes_prepare_dash_backslash_mariadb_and_admin_bypasses() {
        // 1. MySQL `--` requires whitespace/control/EOF after `--`; `--0` is unary negation!
        let dash = sql_statement_verbs_for("SELECT 1--0; DROP TABLE users", SqlDialect::Mysql);
        assert!(dash.contains(&"DROP".to_string()), "got {dash:?}");
        assert_eq!(
            extract_mysql_use_databases("SELECT 1--0; USE secret_db"),
            vec!["secret_db"]
        );

        // 2. Dual-pass backslash scanning catches NO_BACKSLASH_ESCAPES breakout while keeping safe strings clean.
        let bs = sql_statement_verbs_for("SELECT '\\'; DROP TABLE users; -- '", SqlDialect::Mysql);
        assert!(bs.contains(&"DROP".to_string()), "got {bs:?}");
        let safe_bs = sql_statement_verbs_for("SELECT 'hello\\\\world'", SqlDialect::Mysql);
        assert_eq!(safe_bs, vec!["SELECT"]);

        // 3. MariaDB /*M!...*/ executable comments are inspected just like MySQL /*! ... */.
        let mariadb = sql_statement_verbs_for("/*M!100301 DROP TABLE users */", SqlDialect::Mysql);
        assert!(mariadb.contains(&"DROP".to_string()), "got {mariadb:?}");

        // 4. Dynamic PREPARE/EXECUTE blocked under both read_only AND explicit blocked_commands.
        let ro_policy = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let drop_only_policy = CompiledProtocolPolicy::compile(
            "mysql-drop",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        for verb in ["PREPARE", "EXECUTE", "DO"] {
            assert!(
                ro_policy.sql_verb_blocked(verb),
                "{verb} blocked in read_only"
            );
            assert!(
                drop_only_policy.sql_verb_blocked(verb),
                "{verb} blocked when blocked_commands is non-empty"
            );
        }

        // 5. Administrative / session-mutating MySQL verbs blocked in read_only, safe read verbs allowed.
        for blocked in [
            "SET",
            "SHUTDOWN",
            "KILL",
            "FLUSH",
            "PURGE",
            "RESET",
            "INSTALL",
            "UNINSTALL",
            "HANDLER",
            "BINLOG",
            "REPLICA",
            "SLAVE",
        ] {
            assert!(
                ro_policy.sql_verb_blocked(blocked),
                "{blocked} must be blocked in read_only"
            );
        }
        assert!(
            sql_statement_verbs_for("START REPLICA", SqlDialect::Mysql)
                .iter()
                .any(|v| ro_policy.sql_verb_blocked(v))
        );
        assert!(
            !sql_statement_verbs_for("START TRANSACTION", SqlDialect::Mysql)
                .iter()
                .any(|v| ro_policy.sql_verb_blocked(v))
        );
        for allowed in [
            "SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "BEGIN", "COMMIT", "ROLLBACK",
        ] {
            assert!(
                !ro_policy.sql_verb_blocked(allowed),
                "{allowed} must be allowed in read_only"
            );
        }
    }

    #[test]
    fn mysql_waits_for_ok_packet_before_authenticated_phase() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("mysql-auth", TcpProtocol::Mysql, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
        let mut insp = MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));

        // Valid minimal HandshakeResponse41.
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
        let a1 = insp.on_client(&pkt);
        assert!(!a1.close);

        // Server sends AuthSwitchRequest (0xfe) -> enters AuthWaitClient;
        // multi-round AuthSwitchResponse starting with byte 0x03 must NOT be misparsed as COM_QUERY!
        let _ = insp.on_upstream(&[6, 0, 0, 2, 0xfe, b'p', b'l', b'g', 0, 0]);
        let auth_more = [5u8, 0, 0, 3, 0x03, b'D', b'R', b'O', b'P'];
        let a2 = insp.on_client(&auth_more);
        assert_eq!(a2.forward.as_ref(), &auth_more);
        assert!(a2.reply_to_client.is_empty());

        // Server sends OK_Packet (0x00) -> enters Authenticated; now COM_QUERY DROP is blocked!
        let _ = insp.on_upstream(&[7, 0, 0, 4, 0x00, 0, 0, 2, 0, 0, 0]);
        let mut drop_q = vec![11, 0, 0, 0, 0x03];
        drop_q.extend_from_slice(b"DROP TABLE");
        let a3 = insp.on_client(&drop_q);
        assert!(a3.forward.is_empty());
        assert_eq!(a3.reply_to_client[4], 0xff);
    }

    #[test]
    fn mysql_rejects_pipelined_commands_during_auth() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("mysql-pipe", TcpProtocol::Mysql, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33334".parse().unwrap();

        let make_hs = || {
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
            pkt
        };
        let make_drop = || {
            let mut q = vec![17, 0, 0, 0, 0x03];
            q.extend_from_slice(b"DROP TABLE users");
            q
        };

        // 1. HandshakeResponse41 + pipelined COM_QUERY in one TCP write -> blocked & closed.
        let mut insp = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut combined = make_hs();
        combined.extend_from_slice(&make_drop());
        let act = insp.on_client(&combined);
        assert!(
            act.close,
            "pipelined COM_QUERY after HandshakeResponse41 must close"
        );
        assert_eq!(act.reply_to_client[4], 0xff);
        // Only the HandshakeResponse41 frame may have been buffered before rejection; DROP must NEVER be forwarded.
        assert!(!act.forward.windows(4).any(|w| w == b"DROP"));

        // 2. After AuthSwitchRequest (0xfe), client sends [auth_resp(seq=3), DROP(seq=0)] -> blocked!
        let mut insp2 = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!insp2.on_client(&make_hs()).close);
        let _ = insp2.on_upstream(&[6, 0, 0, 2, 0xfe, b'p', b'l', b'g', 0, 0]);
        let mut auth_plus_drop = vec![3, 0, 0, 3, b'p', b'w', 0];
        auth_plus_drop.extend_from_slice(&make_drop());
        let act2 = insp2.on_client(&auth_plus_drop);
        assert!(
            act2.close,
            "pipelined command after auth continuation must close"
        );
        assert!(!act2.forward.windows(4).any(|w| w == b"DROP"));

        // 3. In AuthWaitClient, a packet with seq_id == 0 (new command) is rejected.
        let mut insp3 = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!insp3.on_client(&make_hs()).close);
        let _ = insp3.on_upstream(&[6, 0, 0, 2, 0xfe, b'p', b'l', b'g', 0, 0]);
        let act3 = insp3.on_client(&make_drop());
        assert!(act3.close && act3.forward.is_empty());

        // 4. caching_sha2_password FAST_AUTH_SUCCESS (0x01 0x03) stays in AuthWaitServer (expects OK next).
        let mut insp4 = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!insp4.on_client(&make_hs()).close);
        let _ = insp4.on_upstream(&[2, 0, 0, 2, 0x01, 0x03]);
        let act4 = insp4.on_client(&make_drop());
        assert!(act4.close && act4.forward.is_empty());

        // 5. Authenticated -> COM_CHANGE_USER + pipelined COM_QUERY in one write -> blocked!
        let mut insp5 = MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        assert!(!insp5.on_client(&make_hs()).close);
        let _ = insp5.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        let mut cu = vec![10, 0, 0, 0, 0x11];
        cu.extend_from_slice(b"app\0\x00db\0\x2d");
        cu.extend_from_slice(&make_drop());
        let act5 = insp5.on_client(&cu);
        assert!(act5.close && !act5.forward.windows(4).any(|w| w == b"DROP"));
    }

    #[test]
    fn mysql_secure_connection_parser_desync_prevented() {
        // Craft HandshakeResponse41 with CLIENT_SECURE_CONNECTION cleared and a
        // NUL-smuggled decoy database inside the 1-byte length-prefixed auth data.
        let mut hs = Vec::new();
        hs.extend_from_slice(&MYSQL_CLIENT_CONNECT_WITH_DB.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        let auth_payload = b"\x00allowed_db\x00";
        hs.push(auth_payload.len() as u8);
        hs.extend_from_slice(auth_payload);
        hs.extend_from_slice(b"secret_db\0");

        // Parser must match MySQL 8+/9+ 1-byte length prefix and see `secret_db`.
        let (user, db, _) = parse_mysql_handshake_response(&hs).unwrap();
        assert_eq!(user, "app");
        assert_eq!(db, "secret_db");

        // Same for COM_CHANGE_USER.
        let mut cu = Vec::new();
        cu.extend_from_slice(b"app\0");
        cu.push(auth_payload.len() as u8);
        cu.extend_from_slice(auth_payload);
        cu.extend_from_slice(b"secret_db\0");
        let (cu_user, cu_db, _) = parse_mysql_change_user(&cu).unwrap();
        assert_eq!(cu_user, "app");
        assert_eq!(cu_db, "secret_db");

        // Under active policy, HandshakeResponse41 omitting CLIENT_SECURE_CONNECTION is rejected.
        let policy = CompiledProtocolPolicy::compile(
            "mysql-acl",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                allowed_databases: vec!["allowed_db".into()],
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33335".parse().unwrap();
        let mut insp = MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        let mut pkt = vec![hs.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&hs);
        let act = insp.on_client(&pkt);
        assert!(act.close && act.forward.is_empty());
        assert_eq!(act.reply_to_client[4], 0xff);
    }

    #[test]
    fn mysql_mixed_version_conditional_comments_swept_and_malformed_blocked() {
        let policy = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                allowed_databases: vec!["app".into()],
                ..Default::default()
            },
        );

        // Mixed-version string-quote smuggling: high version (`99999`) is NOT
        // executed by MySQL 8.x while `50000` IS executed.
        let quote_smuggle = "SELECT /*!99999 ' */ /*!50000 ; DROP TABLE users -- */ /*!99999 ' */";
        let verbs = inspect_sql_verbs(quote_smuggle, SqlDialect::Mysql, true)
            .expect("valid version thresholds");
        assert!(
            verbs.iter().any(|v| v == "DROP"),
            "mixed-version quote smuggling must expose DROP; got {verbs:?}"
        );

        // Mixed-version statement-prefix smuggling: `/*!99999 SELECT */` is skipped
        // on real MySQL 8.x while `/*!50000 DROP TABLE users */` executes as statement 1.
        let prefix_smuggle = "/*!99999 SELECT */ /*!50000 DROP TABLE users */";
        let verbs2 = inspect_sql_verbs(prefix_smuggle, SqlDialect::Mysql, true)
            .expect("valid version thresholds");
        assert!(
            verbs2.iter().any(|v| v == "DROP"),
            "mixed-version prefix smuggling must expose DROP; got {verbs2:?}"
        );

        // MariaDB `/*M!` mixed-version and cross-engine `/*!` + `/*M!` interaction.
        let maria_smuggle = "/*M!999999 ' */ /*M!100000 ; DELETE FROM users -- */ /*M!999999 ' */";
        let verbs3 = inspect_sql_verbs(maria_smuggle, SqlDialect::Mysql, true)
            .expect("valid mariadb thresholds");
        assert!(
            verbs3.iter().any(|v| v == "DELETE"),
            "mixed-version MariaDB smuggling must expose DELETE; got {verbs3:?}"
        );
        let cross_smuggle = "/*!99999 ' */ /*M!100000 ; DELETE FROM users -- */ /*!99999 ' */";
        let verbs4 = inspect_sql_verbs(cross_smuggle, SqlDialect::Mysql, true)
            .expect("valid cross-engine thresholds");
        assert!(
            verbs4.iter().any(|v| v == "DELETE"),
            "cross-engine MySQL/MariaDB smuggling must expose DELETE; got {verbs4:?}"
        );

        // Mixed-version `USE` smuggling across allowed_databases.
        let use_smuggle = "/*!99999 SELECT ' */ /*!50000 USE secret; */ /*!99999 ' */";
        let dbs =
            extract_mysql_use_databases_checked(use_smuggle).expect("valid version thresholds");
        assert!(
            dbs.iter().any(|d| d.eq_ignore_ascii_case("secret")),
            "mixed-version USE smuggling must expose `secret`; got {dbs:?}"
        );

        // Malformed 4-digit or 7-digit version tags fail closed (`Err`).
        assert!(inspect_sql_verbs("/*!5000 DROP TABLE users */", SqlDialect::Mysql, true).is_err());
        assert!(
            inspect_sql_verbs("/*!1234567 DROP TABLE users */", SqlDialect::Mysql, true).is_err()
        );
        assert!(extract_mysql_use_databases_checked("/*!5000 USE secret */").is_err());

        // Benign versioned hints still pass cleanly under read_only!
        let benign = inspect_sql_verbs(
            "SELECT /*!40001 SQL_NO_CACHE */ /*!50000 id */ FROM users",
            SqlDialect::Mysql,
            true,
        )
        .unwrap();
        assert!(
            benign.iter().all(|v| !policy.sql_verb_blocked(v)),
            "benign MySQL hints must remain allowed; got {benign:?}"
        );
    }

    #[test]
    fn mysql_multibyte_charset_and_non_utf8_query_blocked() {
        let mysql_packet = |seq: u8, payload: &[u8]| -> Vec<u8> {
            let len = payload.len();
            let mut out = vec![
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                seq,
            ];
            out.extend_from_slice(payload);
            out
        };
        let policy = CompiledProtocolPolicy::compile(
            "mysql-ro-p5",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                allowed_databases: vec!["app".into()],
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:33061".parse().unwrap();

        // 1. HandshakeResponse41 requesting GBK (28), SJIS (13), BIG5 (1), GB18030 (248) is blocked.
        for bad_cs in [1u8, 13, 28, 95, 248] {
            let mut insp = MysqlInspector::new(peer, policy.clone(), pmetrics.clone());
            let greeting = mysql_packet(0, &[10, b'8', b'.', b'0', 0]);
            let _ = insp.on_upstream(&greeting);

            let mut hs = Vec::new();
            // PROTOCOL_41 too: without it the capability check refuses the
            // handshake before the character set is looked at.
            let flags = MYSQL_CLIENT_PROTOCOL_41
                | MYSQL_CLIENT_SECURE_CONNECTION
                | MYSQL_CLIENT_CONNECT_WITH_DB;
            hs.extend_from_slice(&flags.to_le_bytes());
            hs.extend_from_slice(&16_777_216u32.to_le_bytes());
            hs.push(bad_cs);
            hs.extend_from_slice(&[0u8; 23]);
            hs.extend_from_slice(b"app\0");
            hs.push(0);
            hs.extend_from_slice(b"app\0");
            let act = insp.on_client(&mysql_packet(1, &hs));
            assert!(
                act.close && act.forward.is_empty() && !act.reply_to_client.is_empty(),
                "MySQL HandshakeResponse41 with unsafe charset {bad_cs} must be blocked"
            );
            // Refused for the character set (ER_UNKNOWN_CHARACTER_SET).
            let err = &act.reply_to_client;
            assert_eq!(
                (err[4], u16::from_le_bytes([err[5], err[6]])),
                (0xff, 1115),
                "charset {bad_cs} refused for another reason"
            );
        }

        // 2. Valid UTF8MB4 handshake succeeds, then non-UTF-8 COM_QUERY (GBK 0x81 0x60) is blocked.
        let mut insp = MysqlInspector::new(peer, policy.clone(), pmetrics.clone());
        let _ = insp.on_upstream(&mysql_packet(0, &[10, b'8', b'.', b'0', 0]));
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41
            | MYSQL_CLIENT_SECURE_CONNECTION
            | MYSQL_CLIENT_CONNECT_WITH_DB;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45); // utf8mb4_general_ci
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        hs.extend_from_slice(b"app\0");
        let act = insp.on_client(&mysql_packet(1, &hs));
        assert!(!act.close && !act.forward.is_empty());
        let _ = insp.on_upstream(&mysql_packet(2, &[0x00, 0, 0, 2, 0, 0, 0])); // OK_Packet

        let mut gbk_q = vec![0x03]; // COM_QUERY
        gbk_q.extend_from_slice(b"SELECT ");
        gbk_q.extend_from_slice(&[0x81, 0x60]);
        gbk_q.extend_from_slice(b"; DROP TABLE users; -- `");
        let q_act = insp.on_client(&mysql_packet(0, &gbk_q));
        assert!(
            q_act.forward.is_empty() && !q_act.reply_to_client.is_empty(),
            "non-UTF-8 MySQL COM_QUERY must fail closed"
        );

        // 3. COM_CHANGE_USER switching charset to GBK (28) is blocked.
        let mut cu = vec![0x11];
        cu.extend_from_slice(b"app\0");
        cu.push(0);
        cu.extend_from_slice(b"app\0");
        cu.extend_from_slice(&28u16.to_le_bytes());
        let cu_act = insp.on_client(&mysql_packet(0, &cu));
        assert!(
            cu_act.close && cu_act.forward.is_empty(),
            "COM_CHANGE_USER with unsafe charset must be blocked"
        );

        // 4. `SET NAMES gbk` / `SET sql_mode='ANSI_QUOTES'` blocked even when read_only=false,
        // while `SET NAMES utf8mb4` remains allowed.
        assert!(mysql_set_changes_charset_unsafely("SET NAMES gbk"));
        assert!(mysql_set_changes_charset_unsafely("SET CHARACTER SET sjis"));
        assert!(mysql_set_changes_charset_unsafely(
            "SET @@character_set_client = 'gbk'"
        ));
        assert!(mysql_set_changes_charset_unsafely(
            "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'"
        ));
        assert!(!mysql_set_changes_charset_unsafely("SET NAMES utf8mb4"));
        assert!(!mysql_set_changes_charset_unsafely(
            "SET NAMES 'utf8mb4' COLLATE utf8mb4_unicode_ci"
        ));
    }

    #[test]
    fn mysql_set_guard_blocks_comma_walrus_backticks_and_persist() {
        // Comma-chained without spaces, walrus `:=`, inner backticks, PERSIST,
        // and collation variables must all fail closed.
        for bad in [
            "SET @a=1,character_set_client=gbk",
            "SET @a:=1,@@session.sql_mode:='NO_BACKSLASH_ESCAPES'",
            "SET @@`session`.`character_set_client` = 'gbk'",
            "SET PERSIST sql_mode = 'ANSI_QUOTES'",
            "SET PERSIST_ONLY character_set_connection = 'sjis'",
            "SET collation_connection = 'gbk_chinese_ci'",
            "SET NAMES utf8mb4, sql_mode = 'ANSI_QUOTES'",
            "SET @x = 'unterminated, character_set_client = gbk",
        ] {
            assert!(
                mysql_set_changes_charset_unsafely(bad),
                "MySQL SET guard must block: {bad}"
            );
        }
        // Safe single-clause SET NAMES (including trailing semicolon) and
        // unrelated user variables remain permitted.
        for good in [
            "SET NAMES utf8mb4;",
            "SET CHARACTER SET utf8;",
            "SET @usernames = 'alice'",
        ] {
            assert!(
                !mysql_set_changes_charset_unsafely(good),
                "MySQL SET guard must allow: {good}"
            );
        }
    }

    fn read_only_inspector(name: &str, slow_command_ms: u64) -> MysqlInspector {
        let raw = ProtocolPolicy {
            read_only: true,
            slow_command_ms,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile(name, TcpProtocol::Mysql, &raw);
        let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
        let metrics = Metrics::new();
        MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics))
    }

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() as u32).to_le_bytes();
        let mut p = vec![len[0], len[1], len[2], seq];
        p.extend_from_slice(payload);
        p
    }

    fn handshake_response() -> Vec<u8> {
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        let mut hs = flags.to_le_bytes().to_vec();
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0\0");
        packet(1, &hs)
    }

    const OK: &[u8] = &[0x00, 0, 0, 2, 0, 0, 0];

    fn authenticated(name: &str, slow_command_ms: u64) -> MysqlInspector {
        let mut insp = read_only_inspector(name, slow_command_ms);
        assert!(!insp.on_client(&handshake_response()).close);
        let _ = insp.on_upstream(&packet(2, OK));
        insp
    }

    #[test]
    fn mysql_greeting_split_across_reads_is_stripped_once() {
        // Protocol 10, version, connection id, auth data, filler, then the
        // capability flags, every one offered.
        let mut greeting = vec![0x0a];
        greeting.extend_from_slice(b"8.0.0\0");
        greeting.extend_from_slice(&[1, 0, 0, 0]);
        greeting.extend_from_slice(b"abcdefgh\0");
        let caps_at = greeting.len();
        greeting.extend_from_slice(&[0xff, 0xff, 45, 2, 0, 0xff, 0xff]);
        let greeting = packet(0, &greeting);
        let rest = packet(1, b"\x00more");
        let wire = [greeting.clone(), rest.clone()].concat();

        let flags = |forwarded: &[u8]| {
            let at = 4 + caps_at;
            u32::from(u16::from_le_bytes([forwarded[at], forwarded[at + 1]]))
                | u32::from(u16::from_le_bytes([forwarded[at + 5], forwarded[at + 6]])) << 16
        };
        for cut in 1..wire.len() {
            let mut insp = read_only_inspector("mysql-greeting", 0);
            let mut out = insp.on_upstream(&wire[..cut]).forward.to_vec();
            out.extend_from_slice(&insp.on_upstream(&wire[cut..]).forward);
            assert_eq!(out.len(), wire.len(), "cut {cut}");
            assert_eq!(flags(&out) & MYSQL_FORBIDDEN_WITH_POLICY, 0, "cut {cut}");
            assert_eq!(&out[greeting.len()..], &rest[..], "cut {cut}");
        }
    }

    #[test]
    fn mysql_auth_waits_through_more_data_and_errors() {
        // caching_sha2_password: fast-auth success is followed by OK, so the
        // client may not speak; full authentication asks for its password.
        let mut insp = read_only_inspector("mysql-more-data", 0);
        assert!(!insp.on_client(&handshake_response()).close);
        let _ = insp.on_upstream(&packet(2, &[0x01, 0x04]));
        let password = packet(3, b"secret\0");
        let a = insp.on_client(&password);
        assert_eq!(a.forward.as_ref(), &password[..]);
        let _ = insp.on_upstream(&packet(4, &[0x01, 0x03]));
        let a = insp.on_client(&packet(5, b"\x03SELECT 1"));
        assert!(a.close && a.forward.is_empty());

        // An error during authentication authenticates nothing.
        let mut insp = read_only_inspector("mysql-auth-err", 0);
        assert!(!insp.on_client(&handshake_response()).close);
        let _ = insp.on_upstream(&packet(2, &[0xff, 0x15, 0x04, b'#']));
        assert_eq!(
            insp.metrics
                .errors
                .with_label_values(&["mysql-auth-err", "mysql"])
                .get(),
            1
        );
        let a = insp.on_client(&packet(0, b"\x03SELECT 1"));
        assert!(a.close && a.forward.is_empty());
    }

    #[test]
    fn mysql_replies_stay_aligned_after_an_oversized_frame() {
        let mut insp = authenticated("mysql-big-reply", 0);
        let big = packet(1, &vec![0u8; MAX_INSPECT_FRAME + 1]);
        let err = packet(2, &[0xff, 0x15, 0x04]);
        let wire = [big, err].concat();
        let mut out = Vec::new();
        for chunk in wire.chunks(65_537) {
            out.extend_from_slice(&insp.on_upstream(chunk).forward);
        }
        assert_eq!(out, wire);
        assert_eq!(
            insp.metrics
                .errors
                .with_label_values(&["mysql-big-reply", "mysql"])
                .get(),
            1
        );
    }

    #[test]
    fn mysql_oversized_packet_read_with_the_greeting_reaches_the_client() {
        let mut insp = read_only_inspector("mysql-greet-big", 0);
        let mut read = packet(0, b"\x0a8.0\0");
        read.extend_from_slice(&[0xff, 0xff, 0xff, 1, b'a', b'b', b'c']);
        let sent = insp.on_upstream(&read).forward;
        assert_eq!(sent.len(), read.len());
        assert!(sent.ends_with(b"abc"));
        assert_eq!(&insp.on_upstream(b"more").forward[..], b"more");
    }

    #[test]
    fn mysql_slow_queries_are_counted_from_the_reply() {
        let slow = |insp: &MysqlInspector| {
            insp.metrics
                .slow_commands
                .with_label_values(&["mysql-slow", "mysql"])
                .get()
        };
        let mut insp = authenticated("mysql-slow", 20);
        assert!(!insp.on_client(&packet(0, b"\x03SELECT 1")).close);
        let _ = insp.on_upstream(&packet(1, OK));
        assert_eq!(slow(&insp), 0);
        assert!(!insp.on_client(&packet(0, b"\x03SELECT 2")).close);
        std::thread::sleep(std::time::Duration::from_millis(30));
        let _ = insp.on_upstream(&packet(1, OK));
        assert_eq!(slow(&insp), 1);
        // A reply with no command waiting counts nothing.
        let _ = insp.on_upstream(&packet(2, OK));
        assert_eq!(slow(&insp), 1);
    }
}
