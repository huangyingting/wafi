use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};

use super::{
    CompiledProtocolPolicy, InspectAction, MAX_INSPECT_FRAME, MAX_PENDING_TIMESTAMPS,
    ProtocolInspector, ProtocolMetrics,
};

// ============================================================================
// Redis RESP2 / RESP3 Wire Protocol (Pipeline-Safe)
// ============================================================================

/// Explicit read-only Redis command allowlist used when `read_only = true` so
/// newly added, module, administrative, or write-capable commands (such as
/// `BITFIELD`, `GEORADIUS` with `STORE`, `ZREMRANGEBY*`, `ZRANGESTORE`,
/// `LINSERT`, `CLUSTER`, `CLIENT`, `PUBLISH`, `MONITOR`, `SYNC`, `RESTORE-ASKING`)
/// fail closed automatically.
pub(super) fn is_redis_read_only(cmd: &str) -> bool {
    matches!(
        cmd,
        // Connection / auth / session / server introspection
        "PING"
            | "ECHO"
            | "QUIT"
            | "SELECT"
            | "AUTH"
            | "HELLO"
            | "RESET"
            | "READONLY"
            | "ROLE"
            | "TIME"
            | "INFO"
            | "DBSIZE"
            | "LASTSAVE"
            | "LOLWUT"
            | "COMMAND"
            // Pub/Sub receive & introspection (PUBLISH / SPUBLISH excluded)
            | "SUBSCRIBE"
            | "UNSUBSCRIBE"
            | "PSUBSCRIBE"
            | "PUNSUBSCRIBE"
            | "SSUBSCRIBE"
            | "SUNSUBSCRIBE"
            | "PUBSUB"
            // Transactions (each queued command is individually enforced)
            | "MULTI"
            | "EXEC"
            | "DISCARD"
            | "WATCH"
            | "UNWATCH"
            // Strings
            | "GET"
            | "MGET"
            | "STRLEN"
            | "GETRANGE"
            | "SUBSTR"
            | "GETBIT"
            | "BITCOUNT"
            | "BITPOS"
            | "BITFIELD_RO"
            | "LCS"
            // Generic key inspection
            | "EXISTS"
            | "TYPE"
            | "TTL"
            | "PTTL"
            | "EXPIRETIME"
            | "PEXPIRETIME"
            | "OBJECT"
            | "SCAN"
            | "RANDOMKEY"
            | "DUMP"
            | "KEYS"
            // Hashes
            | "HGET"
            | "HMGET"
            | "HGETALL"
            | "HEXISTS"
            | "HKEYS"
            | "HVALS"
            | "HLEN"
            | "HSTRLEN"
            | "HSCAN"
            | "HRANDFIELD"
            // Lists
            | "LRANGE"
            | "LINDEX"
            | "LLEN"
            | "LPOS"
            // Sets
            | "SMEMBERS"
            | "SISMEMBER"
            | "SMISMEMBER"
            | "SCARD"
            | "SRANDMEMBER"
            | "SINTER"
            | "SINTERCARD"
            | "SUNION"
            | "SDIFF"
            | "SSCAN"
            // Sorted sets
            | "ZRANGE"
            | "ZREVRANGE"
            | "ZRANGEBYSCORE"
            | "ZREVRANGEBYSCORE"
            | "ZRANGEBYLEX"
            | "ZREVRANGEBYLEX"
            | "ZCARD"
            | "ZCOUNT"
            | "ZLEXCOUNT"
            | "ZSCORE"
            | "ZMSCORE"
            | "ZRANK"
            | "ZREVRANK"
            | "ZSCAN"
            | "ZRANDMEMBER"
            | "ZINTER"
            | "ZINTERCARD"
            | "ZUNION"
            | "ZDIFF"
            // HyperLogLog
            | "PFCOUNT"
            // Streams
            | "XLEN"
            | "XRANGE"
            | "XREVRANGE"
            | "XREAD"
            | "XINFO"
            | "XPENDING"
            // Geo (strictly read-only variants; GEORADIUS/GEORADIUSBYMEMBER excluded)
            | "GEOPOS"
            | "GEODIST"
            | "GEOHASH"
            | "GEOSEARCH"
            | "GEORADIUS_RO"
            | "GEORADIUSBYMEMBER_RO"
            // Read-only scripting & sorting
            | "EVAL_RO"
            | "EVALSHA_RO"
            | "FCALL_RO"
            | "SORT_RO"
    )
}

fn redis_cmd_bucket(cmd: &str) -> &'static str {
    match cmd {
        "GET" | "MGET" | "HGET" | "HGETALL" | "HMGET" | "LRANGE" | "SMEMBERS" | "ZRANGE"
        | "EXISTS" | "TTL" | "PTTL" | "TYPE" | "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN" => "read",
        "SET" | "MSET" | "SETEX" | "PSETEX" | "SETNX" | "HSET" | "HMSET" | "LPUSH" | "RPUSH"
        | "SADD" | "ZADD" | "INCR" | "DECR" | "EXPIRE" | "PEXPIRE" | "XADD" => "write",
        "DEL" | "UNLINK" | "HDEL" | "SREM" | "ZREM" | "LPOP" | "RPOP" => "del",
        "AUTH" | "HELLO" | "ACL" => "auth",
        "PING" | "ECHO" | "QUIT" | "SELECT" | "CLIENT" => "session",
        "EVAL" | "EVALSHA" | "FCALL" | "SCRIPT" => "script",
        "FLUSHALL" | "FLUSHDB" | "CONFIG" | "SHUTDOWN" | "DEBUG" | "INFO" | "KEYS" | "MONITOR" => {
            "admin"
        }
        _ => "other",
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Where the line at the start of `buf` ends, once it has all come. One of
/// `max` bytes or more (without its CRLF) is refused, however it arrived.
fn line_end(buf: &[u8], max: usize) -> Result<Option<usize>, ()> {
    line_end_from(buf, 0, max)
}

/// [`line_end`] when no CRLF begins in the first `seen` bytes.
fn line_end_from(buf: &[u8], seen: usize, max: usize) -> Result<Option<usize>, ()> {
    let seen = seen.min(buf.len());
    match find_crlf(&buf[seen..]).map(|end| seen + end) {
        Some(end) if end < max => Ok(Some(end)),
        Some(_) => Err(()),
        None if buf.len() > max => Err(()),
        None => Ok(None),
    }
}

/// A length as Redis reads it (`string2ll`): no `+`, no leading zero.
fn redis_integer(line: &[u8]) -> Result<i64, ()> {
    let digits = line.strip_prefix(b"-").unwrap_or(line);
    let canonical =
        digits.iter().all(u8::is_ascii_digit) && (digits.first() != Some(&b'0') || line == b"0");
    if !canonical {
        return Err(());
    }
    std::str::from_utf8(line)
        .map_err(|_| ())?
        .parse()
        .map_err(|_| ())
}

/// A command name fit for an error line or a log: the client chose its
/// bytes, CR and LF among them if it likes.
fn shown(cmd: &str) -> String {
    cmd.chars()
        .take(64)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

#[inline]
fn is_redis_inline_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse the first token of a Redis inline command using Redis's exact
/// byte-level `sdssplitargs()` quoting and escape rules (`\xHH`, `\n\r\t\b\a`,
/// `\<char>`, `"..."`, `'...'`). Operates directly on raw bytes so non-UTF-8
/// binary arguments later on the line never collapse the command token.
///
/// Parse one Redis inline token starting at `*pos`, matching Redis's
/// `sdssplitargs` double-quoted (`\"`, `\xHH`, `\n`..) and single-quoted rules.
fn parse_redis_inline_token(trimmed: &[u8], pos: &mut usize) -> Result<Option<String>, ()> {
    let mut i = *pos;
    while i < trimmed.len() && is_redis_inline_space(trimmed[i]) {
        i += 1;
    }
    if i >= trimmed.len() {
        *pos = i;
        return Ok(None);
    }

    let mut token = Vec::new();
    let mut inq = false;
    let mut insq = false;

    while i < trimmed.len() {
        let b = trimmed[i];
        if inq {
            if b == b'\\' {
                if i + 3 < trimmed.len()
                    && trimmed[i + 1] == b'x'
                    && let (Some(hi), Some(lo)) =
                        (hex_nibble(trimmed[i + 2]), hex_nibble(trimmed[i + 3]))
                {
                    token.push((hi << 4) | lo);
                    i += 4;
                    continue;
                }
                if i + 1 >= trimmed.len() {
                    return Err(());
                }
                let esc = match trimmed[i + 1] {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 0x08,
                    b'a' => 0x07,
                    other => other,
                };
                token.push(esc);
                i += 2;
            } else if b == b'"' {
                // Redis `sdssplitargs` rejects non-whitespace immediately after closing `"`.
                if i + 1 < trimmed.len() && !is_redis_inline_space(trimmed[i + 1]) {
                    return Err(());
                }
                inq = false;
                i += 1;
                break;
            } else {
                token.push(b);
                i += 1;
            }
        } else if insq {
            if b == b'\\' && i + 1 < trimmed.len() && trimmed[i + 1] == b'\'' {
                token.push(b'\'');
                i += 2;
            } else if b == b'\'' {
                if i + 1 < trimmed.len() && !is_redis_inline_space(trimmed[i + 1]) {
                    return Err(());
                }
                insq = false;
                i += 1;
                break;
            } else {
                token.push(b);
                i += 1;
            }
        } else if is_redis_inline_space(b) {
            break;
        } else if b == b'"' {
            inq = true;
            i += 1;
        } else if b == b'\'' {
            insq = true;
            i += 1;
        } else {
            token.push(b);
            i += 1;
        }
    }

    if inq || insq {
        return Err(());
    }
    *pos = i;
    Ok(Some(String::from_utf8_lossy(&token).to_ascii_uppercase()))
}

/// Returns `Ok(None)` only for whitespace-only lines (ignored by Redis),
/// `Ok(Some((UPPERCASE_CMD, optional_uppercase_subcmd)))` for a valid command,
/// or `Err(())` for malformed inline quoting or embedded NUL bytes.
pub(super) fn parse_redis_inline_cmd(
    trimmed: &[u8],
) -> Result<Option<(String, Option<String>)>, ()> {
    // Redis passes inline lines to C `sdssplitargs(const char *)`, which stops
    // at the first raw NUL byte (`0x00`). Reject any inline command carrying a
    // raw NUL byte so `FLUSHALL\x00\r\n` or `\x00CMD\r\n` cannot smuggle
    // commands or desync pipelined reply counts.
    if trimmed.contains(&0) {
        return Err(());
    }
    let mut pos = 0;
    let Some(cmd) = parse_redis_inline_token(trimmed, &mut pos)? else {
        return Ok(None);
    };
    let subcmd = parse_redis_inline_token(trimmed, &mut pos)?;
    Ok(Some((cmd, subcmd)))
}

/// Incremental cursor so `RedisInspector::on_client` parses both inline and
/// multibulk RESP2 client commands in strict O(N) total time even under
/// 1-byte-at-a-time trickle framing (no O(N²) re-scanning or repeated `String`
/// allocations).
#[derive(Debug)]
enum RedisClientScan {
    Inline {
        scanned: usize,
    },
    Multibulk {
        pos: usize,
        parsed_args: usize,
        total_args: usize,
        /// If a bulk header `$N\r\n` has already been validated, stores
        /// `(data_start, frame_end)` so subsequent chunks check `buf.len()` in O(1).
        pending_bulk: Option<(usize, usize)>,
        cmd_span: Option<(usize, usize)>,
        subcmd_span: Option<(usize, usize)>,
    },
}

/// A length or count line (`*N`, `$N`), without its CRLF, is shorter than
/// this, from either side.
const MAX_LENGTH_LINE: usize = 64;

/// Incrementally parse one complete RESP2 client command (multibulk `*N\r\n...`
/// or inline `CMD arg\r\n`) from `buf`, advancing `scan` monotonically.
/// Returns `Ok(Some((total_bytes, Some((uppercase_cmd, optional_subcmd)))))`,
/// `Ok(Some((total_bytes, None)))` for a blank inline line or empty multibulk,
/// `Ok(None)` if incomplete, or `Err(())` if malformed / oversized.
#[allow(clippy::type_complexity)]
fn parse_redis_command_incremental(
    buf: &[u8],
    scan: &mut Option<RedisClientScan>,
) -> Result<Option<(usize, Option<(String, Option<String>)>)>, ()> {
    if buf.is_empty() {
        return Ok(None);
    }

    if scan.is_none() {
        if buf[0] != b'*' {
            *scan = Some(RedisClientScan::Inline { scanned: 0 });
        } else {
            let Some(first_crlf) = line_end(buf, MAX_LENGTH_LINE)? else {
                return Ok(None);
            };
            let count = redis_integer(&buf[1..first_crlf])?;
            if count <= 0 {
                return Ok(Some((first_crlf + 2, None)));
            }
            let count = count as usize;
            if count > 100_000 {
                return Err(());
            }
            *scan = Some(RedisClientScan::Multibulk {
                pos: first_crlf + 2,
                parsed_args: 0,
                total_args: count,
                pending_bulk: None,
                cmd_span: None,
                subcmd_span: None,
            });
        }
    }

    let res = match scan.as_mut() {
        Some(RedisClientScan::Inline { scanned }) => {
            if let Some(rel_nl) = buf[*scanned..].iter().position(|&b| b == b'\n') {
                let nl = *scanned + rel_nl;
                if nl + 1 > MAX_INSPECT_FRAME {
                    Err(())
                } else {
                    let line = &buf[..nl];
                    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
                    parse_redis_inline_cmd(trimmed).map(|cmd| Some((nl + 1, cmd)))
                }
            } else {
                *scanned = buf.len();
                if buf.len() > MAX_INSPECT_FRAME {
                    Err(())
                } else {
                    Ok(None)
                }
            }
        }
        Some(RedisClientScan::Multibulk {
            pos,
            parsed_args,
            total_args,
            pending_bulk,
            cmd_span,
            subcmd_span,
        }) => (|| {
            while *parsed_args < *total_args {
                if let Some((data_start, end)) = *pending_bulk {
                    if buf.len() < end {
                        return Ok(None);
                    }
                    if &buf[end - 2..end] != b"\r\n" {
                        return Err(());
                    }
                    let data_end = end - 2;
                    if *parsed_args == 0 {
                        *cmd_span = Some((data_start, data_end));
                    } else if *parsed_args == 1 {
                        *subcmd_span = Some((data_start, data_end));
                    }
                    *pos = end;
                    *parsed_args += 1;
                    *pending_bulk = None;
                    continue;
                }

                if *pos >= buf.len() {
                    return Ok(None);
                }
                if buf[*pos] != b'$' {
                    return Err(());
                }
                let Some(rel_crlf) = line_end(&buf[*pos..], MAX_LENGTH_LINE)? else {
                    return Ok(None);
                };
                let bulk_len = redis_integer(&buf[*pos + 1..*pos + rel_crlf])?;
                let data_start = *pos + rel_crlf + 2;
                // Redis takes no null argument in a request.
                let bulk_len = usize::try_from(bulk_len).map_err(|_| ())?;
                let end = data_start.saturating_add(bulk_len).saturating_add(2);
                if end > MAX_INSPECT_FRAME {
                    return Err(());
                }
                if buf.len() < end {
                    *pending_bulk = Some((data_start, end));
                    return Ok(None);
                }
                if &buf[end - 2..end] != b"\r\n" {
                    return Err(());
                }
                let data_end = end - 2;
                if *parsed_args == 0 {
                    *cmd_span = Some((data_start, data_end));
                } else if *parsed_args == 1 {
                    *subcmd_span = Some((data_start, data_end));
                }
                *pos = end;
                *parsed_args += 1;
            }
            let frame_len = *pos;
            let cmd = cmd_span
                .map(|(s, e)| String::from_utf8_lossy(&buf[s..e]).to_ascii_uppercase())
                .unwrap_or_default();
            let subcmd =
                subcmd_span.map(|(s, e)| String::from_utf8_lossy(&buf[s..e]).to_ascii_uppercase());
            Ok(Some((frame_len, Some((cmd, subcmd)))))
        })(),
        None => unreachable!(),
    };
    if res.is_err() || matches!(res, Ok(Some(_))) {
        *scan = None;
    }
    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RespContainer {
    /// RESP2/RESP3 aggregate (`*`, `~`, `>`, `%`) expecting `remaining` items.
    Aggregate { remaining: usize },
    /// RESP3 attribute prefix (`|N\r\n`): `attr_remaining` key/val items
    /// precede the single wrapped reply.
    Attribute { attr_remaining: usize },
}

#[derive(Debug, PartialEq, Eq)]
enum RedisReplyStep {
    /// Top-level reply finished.
    Complete { is_err: bool, is_push: bool },
    /// Consumed a header/element; more elements remain for the current reply.
    Progress,
    /// More upstream bytes are needed.
    NeedMore,
}

/// Whether an error reply to `AUTH` or `HELLO` says nothing of the
/// credentials: a command, version or argument the server does not take, a
/// server with no password, or one that cannot answer now. Any other error
/// counts as a refused login (fail closed).
fn judges_no_login(error: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 8] = [
        b"ERR unknown command",
        b"ERR wrong number of arguments",
        b"ERR syntax error",
        b"ERR max number of clients",
        b"NOPROTO",
        b"LOADING",
        b"BUSY",
        b"MASTERDOWN",
    ];
    // Redis 6 and later, and before.
    const NO_PASSWORD: [&[u8]; 2] = [b"without any password configured", b"no password is set"];
    let starts = |prefix: &&[u8]| {
        error
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    let head = &error[..error.len().min(200)];
    PREFIXES.iter().any(starts)
        || NO_PASSWORD
            .iter()
            .any(|text| head.windows(text.len()).any(|w| w == *text))
}

/// Streaming O(N)-time, O(1)-memory RESP2/RESP3 server-reply framer.
///
/// Forwards every header line and bulk payload immediately without buffering
/// full arrays/maps or re-scanning already-seen prefixes on partial TCP reads.
#[derive(Debug, Default)]
struct RedisReplyFramer {
    stack: Vec<RespContainer>,
    /// Remaining bytes (payload + trailing `\r\n`) of an active bulk string
    /// (`$`, `!`, `=`) streamed directly through without buffering.
    skip: usize,
    /// True while a bulk string payload is in flight.
    in_bulk: bool,
    /// True after consuming at least one header of the current top-level reply.
    in_reply: bool,
    /// Top-level reply error (`-` / `!`) and push (`>`) classification.
    top_is_err: bool,
    top_is_push: bool,
    /// The last top-level error judged no credentials ([`judges_no_login`]).
    no_login: bool,
    /// How much of an unfinished status line has been searched for its end,
    /// so that a line arriving in pieces is searched once.
    line_seen: usize,
}

impl RedisReplyFramer {
    const MAX_DEPTH: usize = 16;

    fn is_idle(&self) -> bool {
        !self.in_reply && !self.in_bulk && self.stack.is_empty()
    }

    fn complete_one(&mut self) -> Option<(bool, bool)> {
        loop {
            match self.stack.last_mut() {
                None => {
                    self.in_reply = false;
                    let res = (self.top_is_err, self.top_is_push);
                    self.top_is_err = false;
                    self.top_is_push = false;
                    return Some(res);
                }
                Some(RespContainer::Aggregate { remaining }) => {
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.stack.pop();
                        continue;
                    }
                    return None;
                }
                Some(RespContainer::Attribute { attr_remaining }) => {
                    *attr_remaining -= 1;
                    if *attr_remaining == 0 {
                        // Attribute key/value pairs are done; the wrapped
                        // reply follows immediately at the enclosing level.
                        self.stack.pop();
                    }
                    return None;
                }
            }
        }
    }

    /// Consume up to `self.skip` bytes of an in-flight bulk payload straight
    /// from `data` into `forward`, validating the trailing `\r\n`.
    /// Returns `(consumed_bytes, optional_completed_top_level_reply)`.
    #[allow(clippy::type_complexity)]
    fn consume_bulk_bytes(
        &mut self,
        data: &[u8],
        forward: &mut BytesMut,
    ) -> Result<(usize, Option<(bool, bool)>), ()> {
        if !self.in_bulk {
            return Ok((0, None));
        }
        let take = self.skip.min(data.len());
        if take > 0 {
            let new_skip = self.skip - take;
            if new_skip <= 1 {
                if self.skip >= 2 && new_skip <= 1 {
                    let cr_idx = take - (2 - new_skip);
                    if data[cr_idx] != b'\r' {
                        return Err(());
                    }
                }
                if new_skip == 0 && data[take - 1] != b'\n' {
                    return Err(());
                }
            }
            forward.put_slice(&data[..take]);
            self.skip = new_skip;
        }
        if self.skip == 0 {
            self.in_bulk = false;
            return Ok((take, self.complete_one()));
        }
        Ok((take, None))
    }

    /// Advance the framer by one RESP header/element from `buf`, immediately
    /// moving consumed bytes to `forward`.
    fn step(&mut self, buf: &mut BytesMut, forward: &mut BytesMut) -> Result<RedisReplyStep, ()> {
        if self.in_bulk {
            let (consumed, done) = self.consume_bulk_bytes(buf, forward)?;
            if consumed > 0 {
                let _ = buf.split_to(consumed);
            }
            return Ok(match done {
                Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                None if self.in_bulk => RedisReplyStep::NeedMore,
                None => RedisReplyStep::Progress,
            });
        }

        if buf.is_empty() {
            return Ok(RedisReplyStep::NeedMore);
        }

        let prefix = buf[0];
        let at_top = self.stack.is_empty();
        match prefix {
            // Simple line replies: +OK, -ERR, :123, _ (null), #t/#f, ,1.23, (bignum
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => {
                let Some(crlf) = line_end_from(buf, self.line_seen, MAX_INSPECT_FRAME)? else {
                    // The last byte may be the CR of the ending still coming.
                    self.line_seen = buf.len().saturating_sub(1);
                    return Ok(RedisReplyStep::NeedMore);
                };
                self.line_seen = 0;
                if at_top {
                    self.top_is_err = prefix == b'-';
                    self.top_is_push = false;
                    self.no_login = prefix == b'-' && judges_no_login(&buf[1..crlf]);
                }
                self.in_reply = true;
                let line = buf.split_to(crlf + 2);
                forward.put_slice(&line);
                Ok(match self.complete_one() {
                    Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                    None => RedisReplyStep::Progress,
                })
            }
            // Bulk strings ($), blob errors (!), verbatim strings (=)
            b'$' | b'!' | b'=' => {
                let Some(crlf) = line_end(buf, MAX_LENGTH_LINE)? else {
                    return Ok(RedisReplyStep::NeedMore);
                };
                let len_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
                let n: i64 = len_str.parse().map_err(|_| ())?;
                if at_top {
                    self.top_is_err = prefix == b'!';
                    self.top_is_push = false;
                    self.no_login = false;
                }
                self.in_reply = true;
                let header = buf.split_to(crlf + 2);
                forward.put_slice(&header);
                if n < 0 {
                    return Ok(match self.complete_one() {
                        Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                        None => RedisReplyStep::Progress,
                    });
                }
                let payload_and_crlf = usize::try_from(n)
                    .ok()
                    .and_then(|v| v.checked_add(2))
                    .ok_or(())?;
                self.skip = payload_and_crlf;
                self.in_bulk = true;
                let (consumed, done) = self.consume_bulk_bytes(buf, forward)?;
                if consumed > 0 {
                    let _ = buf.split_to(consumed);
                }
                Ok(match done {
                    Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                    None if self.in_bulk => RedisReplyStep::NeedMore,
                    None => RedisReplyStep::Progress,
                })
            }
            // RESP3 attribute prefix (`|N\r\n` + 2*N key/val elements + wrapped reply).
            b'|' => {
                let Some(crlf) = line_end(buf, MAX_LENGTH_LINE)? else {
                    return Ok(RedisReplyStep::NeedMore);
                };
                let count_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
                let count: i64 = count_str.parse().map_err(|_| ())?;
                if count < 0 {
                    return Err(());
                }
                let items = usize::try_from(count)
                    .ok()
                    .and_then(|v| v.checked_mul(2))
                    .ok_or(())?;
                if items > 0 && self.stack.len() >= Self::MAX_DEPTH {
                    return Err(());
                }
                self.in_reply = true;
                let header = buf.split_to(crlf + 2);
                forward.put_slice(&header);
                if items > 0 {
                    self.stack.push(RespContainer::Attribute {
                        attr_remaining: items,
                    });
                }
                Ok(RedisReplyStep::Progress)
            }
            // Aggregate replies: arrays (*), sets (~), pushes (>), maps (% = 2*N)
            b'*' | b'~' | b'>' | b'%' => {
                let Some(crlf) = line_end(buf, MAX_LENGTH_LINE)? else {
                    return Ok(RedisReplyStep::NeedMore);
                };
                let count_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
                let count: i64 = count_str.parse().map_err(|_| ())?;
                if at_top {
                    self.top_is_err = false;
                    self.top_is_push = prefix == b'>';
                }
                self.in_reply = true;
                if count <= 0 {
                    let header = buf.split_to(crlf + 2);
                    forward.put_slice(&header);
                    return Ok(match self.complete_one() {
                        Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                        None => RedisReplyStep::Progress,
                    });
                }
                let count_u = usize::try_from(count).map_err(|_| ())?;
                let items = if prefix == b'%' {
                    count_u.checked_mul(2).ok_or(())?
                } else {
                    count_u
                };
                if self.stack.len() >= Self::MAX_DEPTH {
                    return Err(());
                }
                let header = buf.split_to(crlf + 2);
                forward.put_slice(&header);
                self.stack
                    .push(RespContainer::Aggregate { remaining: items });
                Ok(RedisReplyStep::Progress)
            }
            _ => Err(()),
        }
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum RedisReplyParse {
    Complete {
        len: usize,
        is_err: bool,
        is_push: bool,
    },
    Incomplete,
}

#[cfg(test)]
fn parse_redis_reply(buf: &[u8], _depth: usize) -> Result<RedisReplyParse, ()> {
    let mut framer = RedisReplyFramer::default();
    let mut input = BytesMut::from(buf);
    let mut out = BytesMut::new();
    loop {
        match framer.step(&mut input, &mut out)? {
            RedisReplyStep::Complete { is_err, is_push } => {
                return Ok(RedisReplyParse::Complete {
                    len: out.len(),
                    is_err,
                    is_push,
                });
            }
            RedisReplyStep::Progress => continue,
            RedisReplyStep::NeedMore => return Ok(RedisReplyParse::Incomplete),
        }
    }
}

enum RedisReplySlot {
    Upstream {
        started: Instant,
        is_auth: bool,
    },
    Synthetic(Bytes),
    /// Marker queued when a client transitions to unframed streaming/variable-reply
    /// mode (Pub/Sub, MONITOR, SYNC/PSYNC, CLIENT REPLY) while earlier upstream
    /// replies (such as pipelined AUTH attempts) are still pending. `on_upstream`
    /// keeps framing until every prior slot is accounted for, then enters unframed mode.
    EnterUnframed,
}

pub(super) struct RedisInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client_buf: BytesMut,
    client_scan: Option<RedisClientScan>,
    pub(super) upstream_buf: BytesMut,
    reply_framer: RedisReplyFramer,
    reply_queue: VecDeque<RedisReplySlot>,
    auth_failures: u32,
    pending_auth_cmds: u32,
    /// True while inside a client-side `MULTI` transaction (cleared on `EXEC`,
    /// `DISCARD`, or `RESET`). Prevents queueing `AUTH`/`HELLO` inside `MULTI`
    /// where Redis replies `+QUEUED` and wraps `-WRONGPASS` inside `EXEC`'s array.
    in_multi: bool,
    /// Only used when NO Redis security policy is configured.
    passthrough: bool,
    /// True on the client side as soon as any streaming/variable-reply command
    /// (Pub/Sub, MONITOR, SYNC/PSYNC, CLIENT REPLY) has been forwarded under
    /// active policy, preventing any subsequent `AUTH`/`HELLO` brute-forcing.
    client_entered_unframed: bool,
    /// True on the upstream side once all pending replies prior to entering
    /// unframed mode have been parsed and accounted for: messages are no
    /// longer matched to commands, only followed so that a refusal goes
    /// between two of them.
    upstream_unframed: bool,
    /// An unframed stream that can no longer be followed (a replication
    /// stream, say): relayed as it is, and a refusal closes the session.
    upstream_raw: bool,
}

impl RedisInspector {
    pub(super) fn new(
        peer: SocketAddr,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        Self {
            peer,
            policy,
            metrics,
            client_buf: BytesMut::new(),
            client_scan: None,
            upstream_buf: BytesMut::new(),
            reply_framer: RedisReplyFramer::default(),
            reply_queue: VecDeque::new(),
            auth_failures: 0,
            pending_auth_cmds: 0,
            in_multi: false,
            passthrough: false,
            client_entered_unframed: false,
            upstream_unframed: false,
            upstream_raw: false,
        }
    }

    /// Whether what the client has been sent ends with a whole server message.
    fn at_reply_boundary(&self) -> bool {
        !self.upstream_raw && self.reply_framer.is_idle()
    }

    /// Closes the session, telling the client why only where that does not
    /// land inside a server message.
    fn refuse_and_close(
        &self,
        forward: BytesMut,
        mut reply: BytesMut,
        error: &[u8],
    ) -> InspectAction {
        if self.at_reply_boundary() {
            reply.put_slice(error);
        }
        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            close: true,
            close_outcome: Some("protocol_blocked"),
        }
    }

    /// An unframed stream whose messages can no longer be told apart: relayed
    /// as it is from here on. A refusal still waiting has nowhere to go, so
    /// the session closes.
    fn lose_framing(&mut self, mut forward: BytesMut, rest: &[u8]) -> InspectAction {
        self.upstream_raw = true;
        let close = self
            .reply_queue
            .drain(..)
            .any(|slot| matches!(slot, RedisReplySlot::Synthetic(_)));
        forward.put_slice(&self.upstream_buf.split());
        forward.put_slice(rest);
        InspectAction {
            forward: forward.freeze(),
            close,
            close_outcome: close.then_some("protocol_blocked"),
            ..Default::default()
        }
    }

    fn flush_ready_slots(&mut self, forward: &mut BytesMut) {
        while let Some(front) = self.reply_queue.front() {
            match front {
                RedisReplySlot::Synthetic(_) => {
                    if let Some(RedisReplySlot::Synthetic(err)) = self.reply_queue.pop_front() {
                        forward.put_slice(&err);
                    }
                }
                RedisReplySlot::EnterUnframed => {
                    self.reply_queue.pop_front();
                    self.upstream_unframed = true;
                    // The refusals waiting go at this reply boundary.
                    while let Some(slot) = self.reply_queue.pop_front() {
                        if let RedisReplySlot::Synthetic(err) = slot {
                            forward.put_slice(&err);
                        }
                    }
                    break;
                }
                RedisReplySlot::Upstream { .. } => break,
            }
        }
    }

    fn record_upstream_reply(&mut self, is_err: bool) -> bool {
        if is_err {
            self.metrics
                .errors
                .with_label_values(&[self.policy.listener.as_str(), "redis"])
                .inc();
        }
        // A reply nobody asked for leaves a queued refusal where it is.
        if matches!(
            self.reply_queue.front(),
            Some(RedisReplySlot::Upstream { .. })
        ) && let Some(RedisReplySlot::Upstream { started, is_auth }) =
            self.reply_queue.pop_front()
        {
            if is_auth {
                self.pending_auth_cmds = self.pending_auth_cmds.saturating_sub(1);
            }
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if self.policy.slow_command_ms > 0 && elapsed_ms >= self.policy.slow_command_ms {
                self.metrics
                    .slow_commands
                    .with_label_values(&[self.policy.listener.as_str(), "redis"])
                    .inc();
                tracing::warn!(
                    listener = %self.policy.listener,
                    protocol = "redis",
                    peer = %self.peer,
                    elapsed_ms,
                    "slow Redis command detected"
                );
            }
            let refused_login = is_auth && is_err && !self.reply_framer.no_login;
            if refused_login {
                self.metrics.auth_failed("redis");
            }
            if refused_login && self.policy.max_auth_failures > 0 {
                self.auth_failures = self.auth_failures.saturating_add(1);
                if self.auth_failures >= self.policy.max_auth_failures {
                    self.metrics
                        .blocked
                        .with_label_values(&[
                            self.policy.listener.as_str(),
                            "redis",
                            "auth_failures",
                        ])
                        .inc();
                    tracing::warn!(
                        listener = %self.policy.listener,
                        protocol = "redis",
                        peer = %self.peer,
                        failures = self.auth_failures,
                        "closing Redis session after excessive AUTH failures"
                    );
                    return true;
                }
            }
        }
        false
    }
}

impl ProtocolInspector for RedisInspector {
    fn is_passthrough(&self) -> bool {
        !self.policy.has_redis_policy()
            && self.passthrough
            && self.reply_queue.is_empty()
            && self.client_buf.is_empty()
            && self.upstream_buf.is_empty()
    }

    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        if self.passthrough && !self.policy.has_redis_policy() {
            // With whatever was cut short in the read that switched over.
            let forward = if self.client_buf.is_empty() {
                Bytes::copy_from_slice(data)
            } else {
                self.client_scan = None;
                self.client_buf.put_slice(data);
                self.client_buf.split().freeze()
            };
            return InspectAction {
                forward,
                ..Default::default()
            };
        }
        self.client_buf.put_slice(data);
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        loop {
            // Passthrough forwards what is left, a command cut short included.
            if self.passthrough && !self.policy.has_redis_policy() {
                self.client_scan = None;
                forward.put_slice(&self.client_buf.split());
                break;
            }
            match parse_redis_command_incremental(&self.client_buf, &mut self.client_scan) {
                Ok(Some((frame_len, maybe_cmd))) => {
                    let frame = self.client_buf.split_to(frame_len);
                    let Some((cmd, subcmd)) = maybe_cmd else {
                        forward.put_slice(&frame);
                        continue;
                    };
                    if self.policy.redis_cmd_blocked(&cmd)
                        || self.policy.redis_code_load_blocked(&cmd, subcmd.as_deref())
                    {
                        self.metrics
                            .blocked
                            .with_label_values(&[self.policy.listener.as_str(), "redis", "command"])
                            .inc();
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "redis",
                            peer = %self.peer,
                            command = %shown(&cmd),
                            "blocked Redis command by gateway policy"
                        );
                        let err = Bytes::from(format!(
                            "-ERR command '{}' blocked by gateway policy\r\n",
                            shown(&cmd)
                        ));
                        // Preserve exact pipeline reply ordering: emit immediately
                        // only when no reply is pending ahead of it and no server
                        // message is partly sent to the client.
                        if self.reply_queue.is_empty() && self.at_reply_boundary() {
                            reply.put_slice(&err);
                        } else if !self.upstream_raw
                            && self.reply_queue.len() < MAX_PENDING_TIMESTAMPS
                        {
                            self.reply_queue.push_back(RedisReplySlot::Synthetic(err));
                        } else {
                            // Never silently drop a synthetic reply (which would desync
                            // the client pipeline); close cleanly instead.
                            return self.refuse_and_close(
                                forward,
                                reply,
                                b"-ERR pipeline depth limit exceeded\r\n",
                            );
                        }
                    } else {
                        let is_auth = matches!(cmd.as_str(), "AUTH" | "HELLO");
                        if is_auth && self.policy.max_auth_failures > 0 {
                            // Never allow AUTH/HELLO after entering streaming/variable-reply
                            // mode, inside a MULTI transaction (where +QUEUED/EXEC masks
                            // -WRONGPASS), or pipelined beyond the remaining lockout budget.
                            if self.client_entered_unframed {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "redis",
                                        "auth_after_pubsub",
                                    ])
                                    .inc();
                                return self.refuse_and_close(
                                    forward,
                                    reply,
                                    b"-ERR AUTH/HELLO not allowed after entering streaming mode\r\n",
                                );
                            }
                            if self.in_multi {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "redis",
                                        "auth_in_multi",
                                    ])
                                    .inc();
                                return self.refuse_and_close(
                                    forward,
                                    reply,
                                    b"-ERR AUTH/HELLO not allowed inside MULTI transaction\r\n",
                                );
                            }
                            if self.auth_failures.saturating_add(self.pending_auth_cmds)
                                >= self.policy.max_auth_failures
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "redis",
                                        "auth_failures",
                                    ])
                                    .inc();
                                return self.refuse_and_close(
                                    forward,
                                    reply,
                                    b"-ERR too many concurrent AUTH/HELLO attempts\r\n",
                                );
                            }
                        }
                        match cmd.as_str() {
                            "MULTI" => self.in_multi = true,
                            "EXEC" | "DISCARD" | "RESET" => self.in_multi = false,
                            _ => {}
                        }
                        let bucket = redis_cmd_bucket(&cmd);
                        self.metrics
                            .commands
                            .with_label_values(&[self.policy.listener.as_str(), "redis", bucket])
                            .inc();
                        // Pub/Sub (including multi-reply *UNSUBSCRIBE), MONITOR,
                        // SYNC/PSYNC, and CLIENT REPLY OFF/SKIP break strict 1:1
                        // command-to-reply framing. When any Redis policy is active,
                        // NEVER disable client-side command enforcement and NEVER
                        // discard pending upstream replies (such as pipelined AUTH):
                        // queue an EnterUnframed barrier until earlier slots drain.
                        let enters_unframed = matches!(
                            cmd.as_str(),
                            "SUBSCRIBE"
                                | "PSUBSCRIBE"
                                | "SSUBSCRIBE"
                                | "UNSUBSCRIBE"
                                | "PUNSUBSCRIBE"
                                | "SUNSUBSCRIBE"
                                | "MONITOR"
                                | "SYNC"
                                | "PSYNC"
                        ) || (cmd == "CLIENT"
                            && subcmd.as_deref() == Some("REPLY"));
                        if enters_unframed {
                            if self.policy.has_redis_policy() {
                                self.client_entered_unframed = true;
                                if !self.upstream_unframed {
                                    if self.reply_queue.is_empty() && self.reply_framer.is_idle() {
                                        self.upstream_unframed = true;
                                    } else if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                                        if !matches!(
                                            self.reply_queue.back(),
                                            Some(RedisReplySlot::EnterUnframed)
                                        ) {
                                            self.reply_queue
                                                .push_back(RedisReplySlot::EnterUnframed);
                                        }
                                    } else {
                                        return self.refuse_and_close(
                                            forward,
                                            reply,
                                            b"-ERR pipeline depth limit exceeded\r\n",
                                        );
                                    }
                                }
                            } else {
                                self.passthrough = true;
                            }
                        } else if !self.client_entered_unframed {
                            if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                                if is_auth {
                                    self.pending_auth_cmds =
                                        self.pending_auth_cmds.saturating_add(1);
                                }
                                self.reply_queue.push_back(RedisReplySlot::Upstream {
                                    started: Instant::now(),
                                    is_auth,
                                });
                            } else {
                                return self.refuse_and_close(
                                    forward,
                                    reply,
                                    b"-ERR pipeline depth limit exceeded\r\n",
                                );
                            }
                        }
                        forward.put_slice(&frame);
                    }
                }
                Ok(None) => break,
                Err(()) => {
                    // When any Redis policy is active, NEVER fail open into
                    // passthrough on malformed/oversized client frames (a client
                    // could otherwise send `*bad\r\n` to disable inspection).
                    if self.policy.has_redis_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "bad_frame",
                            ])
                            .inc();
                        return self.refuse_and_close(
                            forward,
                            reply,
                            b"-ERR malformed or oversized Redis frame rejected by gateway policy\r\n",
                        );
                    }
                    self.passthrough = true;
                    forward.put_slice(&self.client_buf.split());
                    break;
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
        if self.passthrough || self.upstream_raw {
            let mut forward = BytesMut::with_capacity(data.len() + self.upstream_buf.len());
            while let Some(slot) = self.reply_queue.pop_front() {
                if let RedisReplySlot::Synthetic(err) = slot {
                    forward.put_slice(&err);
                }
            }
            if !self.upstream_buf.is_empty() {
                forward.put_slice(&self.upstream_buf.split());
            }
            forward.put_slice(data);
            return InspectAction {
                forward: forward.freeze(),
                ..Default::default()
            };
        }
        let mut forward = BytesMut::with_capacity(data.len());
        let mut close = false;
        let mut close_outcome = None;

        // Fast path: stream an in-flight bulk payload straight from `data`
        // without copying through `self.upstream_buf`.
        if self.reply_framer.in_bulk {
            match self.reply_framer.consume_bulk_bytes(data, &mut forward) {
                Ok((consumed, done)) => {
                    data = &data[consumed..];
                    if let Some((is_err, is_push)) = done {
                        if !is_push && self.record_upstream_reply(is_err) {
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: Bytes::new(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                        self.flush_ready_slots(&mut forward);
                    }
                    if self.reply_framer.in_bulk {
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: Bytes::new(),
                            close: false,
                            close_outcome: None,
                        };
                    }
                }
                Err(()) => {
                    if self.upstream_unframed {
                        return self.lose_framing(forward, data);
                    }
                    if self.policy.has_redis_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "bad_upstream_frame",
                            ])
                            .inc_unscored();
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: Bytes::new(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    self.passthrough = true;
                    forward.put_slice(data);
                    return InspectAction {
                        forward: forward.freeze(),
                        reply_to_client: Bytes::new(),
                        close: false,
                        close_outcome: None,
                    };
                }
            }
        }

        self.upstream_buf.put_slice(data);

        // Drain any synthetic replies or EnterUnframed marker sitting at the head
        // ONLY at a clean top-level reply boundary.
        if self.reply_framer.is_idle() {
            self.flush_ready_slots(&mut forward);
        }

        loop {
            match self.reply_framer.step(&mut self.upstream_buf, &mut forward) {
                Ok(RedisReplyStep::Complete { is_err, is_push }) => {
                    if !is_push && self.record_upstream_reply(is_err) {
                        close = true;
                        close_outcome = Some("protocol_blocked");
                        break;
                    }
                    self.flush_ready_slots(&mut forward);
                }
                Ok(RedisReplyStep::Progress) => continue,
                Ok(RedisReplyStep::NeedMore) => break,
                Err(()) => {
                    // A stream of messages nothing was asked for one by one.
                    if self.upstream_unframed {
                        return self.lose_framing(forward, &[]);
                    }
                    // When any Redis policy is active, NEVER drop out of client
                    // inspection on malformed or unframed upstream replies (e.g.
                    // RESP3 streamed aggregates or excessive nesting); fail closed!
                    if self.policy.has_redis_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "bad_upstream_frame",
                            ])
                            .inc_unscored();
                        close = true;
                        close_outcome = Some("protocol_blocked");
                        break;
                    }
                    self.passthrough = true;
                    forward.put_slice(&self.upstream_buf.split());
                    while let Some(slot) = self.reply_queue.pop_front() {
                        if let RedisReplySlot::Synthetic(err) = slot {
                            forward.put_slice(&err);
                        }
                    }
                    break;
                }
            }
        }

        InspectAction {
            forward: forward.freeze(),
            reply_to_client: Bytes::new(),
            close,
            close_outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProtocolPolicy, TcpProtocol};
    use crate::metrics::Metrics;

    fn inspector(name: &str, raw: &ProtocolPolicy) -> RedisInspector {
        let policy = CompiledProtocolPolicy::compile(name, TcpProtocol::Redis, raw);
        let metrics = ProtocolMetrics::from_metrics(&Metrics::new());
        RedisInspector::new("127.0.0.1:12345".parse().unwrap(), policy, metrics)
    }

    /// What the client is sent when a blocked command arrives in the middle
    /// of a server message of an unframed stream.
    #[test]
    fn redis_refusals_go_between_the_messages_of_an_unframed_stream() {
        let raw = ProtocolPolicy {
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        let message = b"*3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$5\r\nhello\r\n";
        let monitor = b"+1339518083.107412 [0 127.0.0.1:60866] \"keys\" \"*\"\r\n";
        for (command, server) in [
            (&b"SUBSCRIBE c\r\n"[..], &message[..]),
            (b"MONITOR\r\n", monitor),
        ] {
            for cut in 1..server.len() {
                let mut insp = inspector("redis-unframed", &raw);
                insp.on_client(command);
                let mut got = insp.on_upstream(&server[..cut]).forward.to_vec();
                let refused = insp.on_client(b"FLUSHALL\r\n");
                assert!(refused.forward.is_empty() && !refused.close);
                got.extend_from_slice(&refused.reply_to_client);
                got.extend_from_slice(&insp.on_upstream(&server[cut..]).forward);
                let err = b"-ERR command 'FLUSHALL' blocked by gateway policy\r\n";
                // Before the message if none of it had reached the client yet,
                // else after it: never inside.
                let after = [server, err].concat();
                let before = [&err[..], server].concat();
                assert!(got == after || got == before, "cut {cut}: {got:?}");
            }
        }
    }

    #[test]
    fn redis_a_stream_that_cannot_be_followed_closes_on_a_refusal() {
        let raw = ProtocolPolicy {
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        // A replication stream: the snapshot has no CRLF after it.
        let mut insp = inspector("redis-sync", &raw);
        insp.on_client(b"SYNC\r\n");
        let sent = insp.on_upstream(b"$5\r\nREDIS*1\r\n$4\r\nPING\r\n");
        assert_eq!(&sent.forward[..], b"$5\r\nREDIS*1\r\n$4\r\nPING\r\n");
        let refused = insp.on_client(b"FLUSHALL\r\n");
        assert!(refused.close && refused.reply_to_client.is_empty());

        // A refusal already waiting when the stream is lost closes too.
        let mut insp = inspector("redis-sync-waiting", &raw);
        insp.on_client(b"SYNC\r\n");
        insp.on_upstream(b"$5\r\nRE");
        assert!(!insp.on_client(b"FLUSHALL\r\n").close);
        let lost = insp.on_upstream(b"DIS*1\r\n");
        assert!(lost.close);
        assert_eq!(&lost.forward[..], b"DIS*1\r\n");
    }

    #[test]
    fn redis_request_lengths_are_read_as_redis_reads_them() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        for bad in [
            &b"*2\r\n$3\r\nGET\r\n$-1\r\n"[..],
            b"*1\r\n$-1\r\n",
            b"*1\r\n$+4\r\nPING\r\n",
            b"*1\r\n$04\r\nPING\r\n",
            b"*+1\r\n$4\r\nPING\r\n",
            b"*01\r\n$4\r\nPING\r\n",
        ] {
            let mut insp = inspector("redis-lengths", &raw);
            let action = insp.on_client(bad);
            assert!(action.close && action.forward.is_empty(), "{bad:?}");
        }
        // A null or empty multibulk is skipped, as Redis skips it.
        let mut insp = inspector("redis-empty", &raw);
        let action = insp.on_client(b"*-1\r\n*0\r\n*1\r\n$4\r\nPING\r\n");
        assert!(!action.close);
    }

    #[test]
    fn redis_a_refused_command_name_cannot_add_lines_to_the_reply() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        for command in [
            &b"*1\r\n$9\r\nX\r\n+OK\r\nY\r\n"[..],
            b"\"X\\r\\n+OK\\r\\nY\"\r\n",
        ] {
            let mut insp = inspector("redis-name", &raw);
            let reply = insp.on_client(command).reply_to_client;
            assert_eq!(
                &reply[..],
                b"-ERR command 'X??+OK??Y' blocked by gateway policy\r\n"
            );
        }
    }

    #[test]
    fn redis_passthrough_keeps_a_command_cut_short_when_it_started() {
        let mut insp = inspector("redis-cut", &ProtocolPolicy::default());
        let mut sent = insp.on_client(b"SUBSCRIBE c\r\nPI").forward.to_vec();
        assert_eq!(sent, b"SUBSCRIBE c\r\nPI");
        sent.extend_from_slice(&insp.on_client(b"NG\r\n").forward);
        sent.extend_from_slice(&insp.on_client(b"QUIT\r\n").forward);
        assert_eq!(sent, b"SUBSCRIBE c\r\nPING\r\nQUIT\r\n");
    }

    #[test]
    fn redis_refusals_keep_their_place_however_the_replies_arrive() {
        let raw = ProtocolPolicy {
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        let replies: &[u8] = b"$1\r\nv\r\n*1\r\n+subscribed\r\n";
        let mut got = Vec::new();
        for reads in [vec![replies], vec![&replies[..7], &replies[7..]]] {
            let mut insp = inspector("redis-order", &raw);
            insp.on_client(b"GET k\r\nSUBSCRIBE c\r\nFLUSHALL\r\n");
            let mut out = Vec::new();
            for read in reads {
                out.extend_from_slice(&insp.on_upstream(read).forward);
            }
            got.push(out);
        }
        assert_eq!(got[0], got[1]);
        assert!(got[0].starts_with(b"$1\r\nv\r\n-ERR command 'FLUSHALL'"));
    }

    #[test]
    fn redis_length_lines_are_bounded_however_they_arrive() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        for long in [
            format!("*{:070}\r\n$4\r\nPING\r\n", 1),
            format!("*1\r\n${:070}\r\nPING\r\n", 4),
        ] {
            let mut whole = inspector("redis-long", &raw);
            assert!(whole.on_client(long.as_bytes()).close, "{long:?}");
            let mut split = inspector("redis-long", &raw);
            assert!(
                long.bytes().any(|b| split.on_client(&[b]).close),
                "{long:?}"
            );
        }
    }

    #[test]
    fn redis_reply_lines_are_bounded_however_they_arrive() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        for long in [
            format!("${:070}\r\nPONG\r\n", 4),
            format!("*{:070}\r\n+a\r\n", 1),
            format!("|{:070}\r\n+k\r\n+v\r\n+a\r\n", 1),
            format!("+{}\r\n", "a".repeat(MAX_INSPECT_FRAME)),
        ] {
            let mut whole = inspector("redis-reply-long", &raw);
            assert!(whole.on_upstream(long.as_bytes()).close, "{}", &long[..8]);
            let mut split = inspector("redis-reply-long", &raw);
            assert!(
                long.as_bytes()
                    .chunks(long.len() / 16 + 1)
                    .chain([&b""[..]])
                    .any(|read| split.on_upstream(read).close),
                "{}",
                &long[..8]
            );
        }
    }

    #[test]
    fn redis_refusal_waits_for_a_server_frame_partly_sent() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        // A push, and a reply nobody asked for, cut before their last item.
        for (head, tail) in [
            (&b">2\r\n$10\r\ninvalidate\r\n"[..], &b"*-1\r\n"[..]),
            (&b"*2\r\n+a\r\n"[..], &b"+b\r\n"[..]),
        ] {
            let mut insp = inspector("redis-midframe", &raw);
            let mut out = insp.on_upstream(head).forward.to_vec();
            let refused = insp.on_client(b"FLUSHALL\r\n");
            assert!(refused.forward.is_empty());
            out.extend_from_slice(&refused.reply_to_client);
            out.extend_from_slice(&insp.on_upstream(tail).forward);
            let frame = [head, tail].concat();
            assert!(out.starts_with(&frame), "{out:?}");
            assert!(out[frame.len()..].starts_with(b"-ERR command 'FLUSHALL'"));
        }
    }

    #[test]
    fn redis_pipeline_preserves_exact_reply_ordering_with_blocked_commands() {
        let raw = ProtocolPolicy {
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-test", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let mut insp = RedisInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));

        // Pipeline: PING, FLUSHALL (blocked!), GET k
        let pipeline =
            b"*1\r\n$4\r\nPING\r\n*1\r\n$8\r\nFLUSHALL\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n";
        let act = insp.on_client(pipeline);
        // Only PING and GET should be forwarded to Redis; FLUSHALL must NOT be forwarded!
        assert_eq!(
            act.forward.as_ref(),
            b"*1\r\n$4\r\nPING\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"
        );
        // Because PING is still in flight, the synthetic -ERR must wait behind +PONG!
        assert!(act.reply_to_client.is_empty());

        // Upstream responds +PONG then $3\r\nval\r\n -> client must receive +PONG, -ERR, $3\r\nval\r\n!
        let up = insp.on_upstream(b"+PONG\r\n$3\r\nval\r\n");
        let s = std::str::from_utf8(&up.forward).unwrap();
        assert!(
            s.starts_with(
                "+PONG\r\n-ERR command 'FLUSHALL' blocked by gateway policy\r\n$3\r\nval\r\n"
            ),
            "unexpected pipelined reply order: {s:?}"
        );
        assert_eq!(
            metrics
                .protocol_blocked
                .with_label_values(&["redis-test", "redis", "command"])
                .get(),
            1
        );
    }

    #[test]
    fn redis_fails_closed_on_malformed_frames_and_unquotes_inline_and_handles_resp3_attrs() {
        let raw = ProtocolPolicy {
            read_only: true,
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-sec", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:22222".parse().unwrap();
        let mut insp = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // Inline quoted command cannot bypass blocked list.
        let quoted = insp.on_client(b"\"FLUSHALL\"\r\n");
        assert!(quoted.forward.is_empty());
        assert!(String::from_utf8_lossy(&quoted.reply_to_client).contains("blocked"));

        // Newly added mutating commands blocked under read_only.
        for cmd in ["SETBIT", "PFADD", "BLPOP", "ZINTERSTORE", "BITOP"] {
            assert!(
                policy.redis_cmd_blocked(cmd),
                "{cmd} must be blocked in read_only"
            );
        }

        // Malformed frame under active policy must FAIL CLOSED (not passthrough!).
        let bad = insp.on_client(b"*notanumber\r\n");
        assert!(bad.close);
        assert!(!insp.is_passthrough());
        assert!(bad.forward.is_empty());

        // RESP3 attribute reply parses cleanly.
        let resp3 = b"|1\r\n+ttl\r\n:3600\r\n+OK\r\n";
        assert_eq!(
            parse_redis_reply(resp3, 0),
            Ok(RedisReplyParse::Complete {
                len: resp3.len(),
                is_err: false,
                is_push: false,
            })
        );
    }

    #[test]
    fn redis_subscribe_and_upstream_errors_never_disable_client_enforcement() {
        let raw = ProtocolPolicy {
            read_only: true,
            blocked_commands: vec!["FLUSHALL".into()],
            max_auth_failures: 2,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-pubsub", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:63791".parse().unwrap();
        let mut insp = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // 1. SUBSCRIBE enters upstream_unframed, NEVER passthrough!
        let sub = insp.on_client(b"SUBSCRIBE ch\r\n");
        assert!(!sub.close);
        assert!(!insp.is_passthrough());
        assert_eq!(sub.forward.as_ref(), b"SUBSCRIBE ch\r\n");

        // Subsequent UNSUBSCRIBE + FLUSHALL MUST STILL BE BLOCKED!
        let unsub_flush = insp.on_client(b"UNSUBSCRIBE\r\nFLUSHALL\r\n");
        assert_eq!(unsub_flush.forward.as_ref(), b"UNSUBSCRIBE\r\n");
        assert!(String::from_utf8_lossy(&unsub_flush.reply_to_client).contains("FLUSHALL"));

        // AUTH after entering streaming mode cannot bypass max_auth_failures.
        let auth_after = insp.on_client(b"AUTH guess1\r\n");
        assert!(auth_after.close);
        assert!(auth_after.forward.is_empty());

        // 2. Malformed/unframed upstream reply under active policy must FAIL CLOSED (not passthrough!).
        let mut insp2 = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let _ = insp2.on_client(b"PING\r\n");
        let bad_up = insp2.on_upstream(b"$?\r\n");
        assert!(bad_up.close);
        assert!(!insp2.is_passthrough());

        // 3. Large top-level bulk reply (> MAX_INSPECT_FRAME) streams cleanly while preserving framing.
        let mut insp3 = RedisInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        let pipe = b"*2\r\n$3\r\nGET\r\n$3\r\nbig\r\n*1\r\n$8\r\nFLUSHALL\r\n";
        let c = insp3.on_client(pipe);
        assert_eq!(c.forward.as_ref(), b"*2\r\n$3\r\nGET\r\n$3\r\nbig\r\n");
        assert!(c.reply_to_client.is_empty());

        let big_len = MAX_INSPECT_FRAME + 16;
        let header = format!("${big_len}\r\n");
        let u1 = insp3.on_upstream(header.as_bytes());
        assert!(!u1.close);
        assert_eq!(u1.forward.as_ref(), header.as_bytes());
        // Deliver remaining body + \r\n -> synthetic -ERR for FLUSHALL flushes right after!
        let mut body = vec![b'a'; big_len];
        body.extend_from_slice(b"\r\n");
        let u2 = insp3.on_upstream(&body);
        assert!(!u2.close);
        assert!(u2.forward.starts_with(&body));
        assert!(
            String::from_utf8_lossy(&u2.forward[body.len()..]).contains("FLUSHALL"),
            "synthetic blocked reply must flush after streamed large bulk"
        );
        assert!(!insp3.is_passthrough());
    }

    /// A server that refuses `HELLO` itself, or is loading, judged no
    /// password: no failed login, and no lockout.
    #[test]
    fn errors_that_judge_no_credentials_are_no_failed_login() {
        let raw = ProtocolPolicy {
            max_auth_failures: 1,
            ..Default::default()
        };
        for error in [
            &b"-ERR unknown command 'HELLO', with args beginning with: '3'\r\n"[..],
            b"-NOPROTO unsupported protocol version\r\n",
            b"-ERR AUTH <password> called without any password configured for the default user\r\n",
            b"-ERR Client sent AUTH, but no password is set\r\n",
            b"-ERR wrong number of arguments for 'auth' command\r\n",
            b"-LOADING Redis is loading the dataset in memory\r\n",
        ] {
            let mut insp = inspector("redis-no-login", &raw);
            assert!(!insp.on_client(b"AUTH pw\r\n").forward.is_empty());
            let action = insp.on_upstream(error);
            assert!(!action.close, "{error:?}");
            assert!(insp.metrics.take_refusals().is_empty(), "{error:?}");
        }
        for error in [
            &b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"[..],
            b"-ERR invalid password\r\n",
            b"-ERR something a server of its own says\r\n",
        ] {
            let mut insp = inspector("redis-login", &raw);
            assert!(!insp.on_client(b"AUTH pw\r\n").forward.is_empty());
            assert!(insp.on_upstream(error).close, "{error:?}");
            assert!(
                insp.metrics.take_refusals().iter().all(|r| r.scored),
                "{error:?}"
            );
        }
        // The server's own malformed reply closes, and scores nobody.
        let mut insp = inspector("redis-upstream", &raw);
        assert!(!insp.on_client(b"PING\r\n").forward.is_empty());
        assert!(insp.on_upstream(b"?\r\n").close);
        let refused = insp.metrics.take_refusals();
        assert!(
            matches!(&refused[..], [r] if r.reason == "bad_upstream_frame" && !r.scored),
            "{refused:?}"
        );
    }

    #[test]
    fn redis_inline_commands_split_like_sdssplitargs_and_read_only_allowlist() {
        let raw = ProtocolPolicy {
            read_only: true,
            blocked_commands: vec!["FLUSHALL".into()],
            max_auth_failures: 1,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-inline", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:63792".parse().unwrap();
        let mut insp = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // Non-UTF-8 binary payload in argument must NOT bypass inline command extraction!
        let non_utf8 = insp.on_client(b"SET pwned \xff\xfe\r\n");
        assert!(non_utf8.forward.is_empty());
        assert!(String::from_utf8_lossy(&non_utf8.reply_to_client).contains("SET"));

        // Hex escape and backslash escape inside double-quoted inline command token.
        let hex_esc = insp.on_client(b"\"\\x46LUSHALL\"\r\n");
        assert!(hex_esc.forward.is_empty());
        assert!(String::from_utf8_lossy(&hex_esc.reply_to_client).contains("FLUSHALL"));

        let bs_esc = insp.on_client(b"\"\\F\\L\\U\\S\\H\\A\\L\\L\"\r\n");
        assert!(bs_esc.forward.is_empty());
        assert!(String::from_utf8_lossy(&bs_esc.reply_to_client).contains("FLUSHALL"));

        // Escaped AUTH is tracked for max_auth_failures!
        let auth_esc = insp.on_client(b"\"\\x41UTH\" wrong\r\n");
        assert!(!auth_esc.forward.is_empty());
        let auth_err = insp.on_upstream(b"-WRONGPASS invalid\r\n");
        assert!(auth_err.close);

        // Unterminated quote and malformed multibulk CRLF fail closed under policy.
        let mut insp_q = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(insp_q.on_client(b"\"FLUSHALL\r\n").close);

        let mut insp_mb = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(insp_mb.on_client(b"*1\r\n$3\r\nGETXX").close);

        // Read-only allowlist blocks omitted mutating/admin commands and permits safe reads.
        for blocked in [
            "ZREMRANGEBYRANK",
            "ZREMRANGEBYSCORE",
            "LINSERT",
            "BITFIELD",
            "GEOADD",
            "GEORADIUS",
            "CLIENT",
            "PUBLISH",
            "SPUBLISH",
            "CLUSTER",
            "MONITOR",
            "SYNC",
            "RESTORE-ASKING",
            "ZRANGESTORE",
            "EVAL",
        ] {
            assert!(
                policy.redis_cmd_blocked(blocked),
                "{blocked} must be blocked under read_only"
            );
        }
        for allowed in [
            "GET",
            "MGET",
            "HGETALL",
            "ZRANGE",
            "BITFIELD_RO",
            "GEORADIUS_RO",
            "PING",
            "SCAN",
            "SUBSCRIBE",
        ] {
            assert!(
                !policy.redis_cmd_blocked(allowed),
                "{allowed} should be allowed under read_only"
            );
        }
        // Read-only scripts pass `read_only` alone, but not a block list
        // (a script could run a blocked read such as KEYS) unless opted in.
        assert!(policy.redis_cmd_blocked("EVAL_RO"));
        for raw in [
            ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
            ProtocolPolicy {
                read_only: true,
                blocked_commands: vec!["KEYS".into()],
                allow_scripts: true,
                ..Default::default()
            },
        ] {
            let policy = CompiledProtocolPolicy::compile("redis-ro", TcpProtocol::Redis, &raw);
            assert!(!policy.redis_cmd_blocked("EVAL_RO"));
            assert!(policy.redis_cmd_blocked("EVAL"));
        }
    }
}
