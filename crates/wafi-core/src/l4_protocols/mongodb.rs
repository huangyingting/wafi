//! MongoDB wire protocol inspection.
//!
//! Client messages are read whole (at most `mongodb_max_message_bytes`) and
//! parsed strictly; server replies stream through. With the inspector on:
//!
//! * server-side JavaScript (`$where`, `$function`, `$accumulator`, code
//!   values, `mapReduce`, `eval`) is refused unless `allow_scripts`;
//! * `blocked_commands`, `read_only`, `allowed_databases`, `allowed_users`
//!   and `max_auth_failures` apply, a refusal answered with an error and the
//!   session kept;
//! * compression is not negotiated (a compressed message cannot be read), and
//!   anything not understood (an unknown opcode or section, a document that
//!   does not parse, legacy operations other than the handshake) closes the
//!   connection.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, BytesMut};

use super::{CompiledProtocolPolicy, InspectAction, ProtocolInspector, ProtocolMetrics};

const HEADER: usize = 16;
const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;
const CHECKSUM_PRESENT: u32 = 1;
const MORE_TO_COME: u32 = 1 << 1;
const EXHAUST_ALLOWED: u32 = 1 << 16;
/// BSON documents nest at most this deep (the server's limit).
const MAX_DEPTH: usize = 100;
/// A server reply to an authentication step is read up to this size.
const MAX_AUTH_REPLY: usize = 64 * 1024;
const MAX_PENDING_AUTH: usize = 16;
/// Refusals waiting for the server's current message to end.
const MAX_QUEUED_REPLIES: usize = 64 * 1024;

/// A message that does not parse as the protocol defines it.
#[derive(Debug, PartialEq, Eq)]
struct Bad;

#[derive(Clone, Copy)]
struct Element<'a> {
    name: &'a [u8],
    kind: u8,
    value: &'a [u8],
}

/// Error codes of an authentication reply that say what the server is doing,
/// not that the credentials are wrong: unreachable or timed out (6, 7, 50,
/// 89, 262, 9001), shutting down (91, 11600), or no primary (189, 10107,
/// 11602, 13435, 13436).
const SERVER_STATE_ERRORS: [u32; 13] = [
    6, 7, 50, 89, 91, 189, 262, 9001, 10107, 11600, 11602, 13435, 13436,
];

const DOCUMENT: u8 = 0x03;
const ARRAY: u8 = 0x04;
const STRING: u8 = 0x02;
const BINARY: u8 = 0x05;
const CODE: u8 = 0x0d;
const CODE_WITH_SCOPE: u8 = 0x0f;

fn le_i32(bytes: &[u8]) -> Result<i32, Bad> {
    bytes
        .get(..4)
        .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(Bad)
}

fn length(bytes: &[u8]) -> Result<usize, Bad> {
    usize::try_from(le_i32(bytes)?).map_err(|_| Bad)
}

/// The length of a NUL-terminated string at the start of `bytes`, the NUL
/// included.
fn cstring(bytes: &[u8]) -> Result<usize, Bad> {
    bytes.iter().position(|&b| b == 0).map(|n| n + 1).ok_or(Bad)
}

/// The length of a BSON string (length, bytes, NUL).
fn string_len(bytes: &[u8]) -> Result<usize, Bad> {
    let n = length(bytes)?;
    let end = n.checked_add(4).ok_or(Bad)?;
    if n == 0 || end > bytes.len() || bytes[end - 1] != 0 {
        return Err(Bad);
    }
    Ok(end)
}

/// The length of the document at the start of `bytes`.
fn document_len(bytes: &[u8]) -> Result<usize, Bad> {
    let n = length(bytes)?;
    if n < 5 || n > bytes.len() || bytes[n - 1] != 0 {
        return Err(Bad);
    }
    Ok(n)
}

fn value_len(kind: u8, bytes: &[u8]) -> Result<usize, Bad> {
    let n = match kind {
        0x01 | 0x09 | 0x11 | 0x12 => 8,
        STRING | CODE | 0x0e => string_len(bytes)?,
        DOCUMENT | ARRAY => document_len(bytes)?,
        BINARY => length(bytes)?.checked_add(5).ok_or(Bad)?,
        0x06 | 0x0a | 0x7f | 0xff => 0,
        0x07 => 12,
        0x08 => {
            if *bytes.first().ok_or(Bad)? > 1 {
                return Err(Bad);
            }
            1
        }
        0x0b => {
            let pattern = cstring(bytes)?;
            pattern + cstring(&bytes[pattern..])?
        }
        0x0c => string_len(bytes)?.checked_add(12).ok_or(Bad)?,
        CODE_WITH_SCOPE => {
            let total = length(bytes)?;
            let body = bytes.get(4..total).ok_or(Bad)?;
            let code = string_len(body)?;
            if document_len(&body[code..])? != body.len() - code {
                return Err(Bad);
            }
            total
        }
        0x10 => 4,
        0x13 => 16,
        _ => return Err(Bad),
    };
    if n > bytes.len() {
        return Err(Bad);
    }
    Ok(n)
}

/// The elements of one document (`doc` is exactly the document).
struct Elements<'a> {
    rest: &'a [u8],
    failed: bool,
}

fn elements(doc: &[u8]) -> Result<Elements<'_>, Bad> {
    if document_len(doc)? != doc.len() {
        return Err(Bad);
    }
    Ok(Elements {
        rest: &doc[4..doc.len() - 1],
        failed: false,
    })
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<Element<'a>, Bad>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        let element = (|| {
            let kind = self.rest[0];
            let name_len = cstring(&self.rest[1..])?;
            let name = &self.rest[1..name_len];
            let after = &self.rest[1 + name_len..];
            let len = value_len(kind, after)?;
            let element = Element {
                name,
                kind,
                value: &after[..len],
            };
            self.rest = &after[len..];
            Ok(element)
        })();
        self.failed = element.is_err();
        Some(element)
    }
}

/// What a walk over a command finds.
#[derive(Default)]
struct Findings {
    /// Server-side JavaScript.
    script: bool,
    /// A `$out` or `$merge` aggregation stage.
    writes: bool,
    /// A database other than the allowed ones, named by a pipeline stage.
    foreign_database: bool,
}

/// Every element of `doc` and of the documents in it, iteratively.
fn walk(doc: &[u8], policy: &CompiledProtocolPolicy, findings: &mut Findings) -> Result<(), Bad> {
    // (document, depth, inside a stage that names other namespaces)
    let mut stack = vec![(doc, 0usize, false)];
    while let Some((doc, depth, in_stage)) = stack.pop() {
        for element in elements(doc)? {
            let element = element?;
            if matches!(element.name, b"$where" | b"$function" | b"$accumulator")
                || matches!(element.kind, CODE | CODE_WITH_SCOPE)
            {
                findings.script = true;
            }
            if matches!(element.name, b"$out" | b"$merge") {
                findings.writes = true;
            }
            let stage = in_stage
                || matches!(
                    element.name,
                    b"$out" | b"$merge" | b"$lookup" | b"$unionWith" | b"$graphLookup"
                );
            if in_stage
                && element.name == b"db"
                && !policy.allowed_databases.is_empty()
                && !text(&element)
                    .is_some_and(|db| policy.allowed_databases.iter().any(|d| d.as_bytes() == db))
            {
                findings.foreign_database = true;
            }
            if matches!(element.kind, DOCUMENT | ARRAY) {
                if depth >= MAX_DEPTH {
                    return Err(Bad);
                }
                stack.push((element.value, depth + 1, stage));
            }
        }
    }
    Ok(())
}

/// The bytes of a string value, without its length and NUL.
fn text<'a>(element: &Element<'a>) -> Option<&'a [u8]> {
    (element.kind == STRING).then(|| &element.value[4..element.value.len() - 1])
}

fn find<'a>(doc: &'a [u8], name: &[u8]) -> Result<Option<Element<'a>>, Bad> {
    for element in elements(doc)? {
        let element = element?;
        if element.name == name {
            return Ok(Some(element));
        }
    }
    Ok(None)
}

/// The top-level fields of a command: refused when a name repeats, which
/// servers may read differently.
fn fields(doc: &[u8]) -> Result<Vec<Element<'_>>, Bad> {
    let fields = elements(doc)?.collect::<Result<Vec<_>, _>>()?;
    let mut names: Vec<&[u8]> = fields.iter().map(|e| e.name).collect();
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(Bad);
    }
    Ok(fields)
}

fn is_handshake(name: &[u8]) -> bool {
    matches!(
        name,
        b"hello"
            | b"isMaster"
            | b"ismaster"
            | b"ping"
            | b"buildInfo"
            | b"buildinfo"
            | b"getnonce"
            | b"saslStart"
            | b"saslContinue"
            | b"authenticate"
            | b"logout"
            | b"endSessions"
    )
}

/// Commands that change nothing (an aggregation's `$out` and `$merge` are
/// checked on their own).
fn is_read_only(name: &[u8]) -> bool {
    is_handshake(name)
        || matches!(
            name,
            b"find"
                | b"getMore"
                | b"aggregate"
                | b"count"
                | b"distinct"
                | b"listCollections"
                | b"listDatabases"
                | b"listIndexes"
                | b"collStats"
                | b"dbStats"
                | b"connectionStatus"
                | b"killCursors"
                | b"startSession"
                | b"refreshSessions"
                | b"commitTransaction"
                | b"abortTransaction"
                | b"explain"
        )
}

fn is_script_command(name: &[u8]) -> bool {
    matches!(
        name,
        b"mapReduce" | b"mapreduce" | b"eval" | b"$eval" | b"group"
    )
}

/// Whether `command` is one of `blocked`, or does what one of them does:
/// `bulkWrite` inserts, updates and deletes; `applyOps` does anything.
fn is_blocked(command: &[u8], blocked: &[String]) -> bool {
    let named = |name: &[u8]| {
        blocked
            .iter()
            .any(|b| b.as_bytes().eq_ignore_ascii_case(name))
    };
    named(command)
        || match command {
            b"bulkWrite" => [&b"insert"[..], b"update", b"delete"]
                .iter()
                .any(|op| named(op)),
            b"applyOps" => !blocked.is_empty(),
            _ => false,
        }
}

fn command_class(name: &[u8]) -> &'static str {
    match name {
        b"find" | b"getMore" | b"aggregate" | b"count" | b"distinct" => "read",
        b"insert" | b"update" | b"delete" | b"findAndModify" | b"findandmodify" | b"bulkWrite" => {
            "write"
        }
        b"saslStart" | b"saslContinue" | b"authenticate" => "auth",
        _ if is_handshake(name) => "handshake",
        _ => "other",
    }
}

/// The user an authentication command names, when its mechanism carries one.
fn auth_user(fields: &[Element<'_>]) -> Result<Option<Vec<u8>>, Bad> {
    let value = |name: &[u8]| fields.iter().find(|e| e.name == name);
    let mechanism = value(b"mechanism").and_then(text).unwrap_or_default();
    let payload = match value(b"payload") {
        Some(e) if e.kind == BINARY => Some(&e.value[5..]),
        Some(e) => text(e),
        None => None,
    };
    Ok(match mechanism {
        b"SCRAM-SHA-1" | b"SCRAM-SHA-256" => payload.and_then(scram_user),
        b"PLAIN" => payload.and_then(plain_user),
        b"MONGODB-X509" => value(b"user").and_then(text).map(<[u8]>::to_vec),
        _ => None,
    })
}

/// The name in a SCRAM client-first message (`n,,n=user,r=nonce`).
fn scram_user(payload: &[u8]) -> Option<Vec<u8>> {
    let mut parts = payload.split(|&b| b == b',');
    let binding = parts.next()?;
    let authzid = parts.next()?;
    if !matches!(binding, b"n" | b"y") || !authzid.is_empty() {
        return None;
    }
    let mut name = parts.next()?.strip_prefix(b"n=")?;
    let mut user = Vec::with_capacity(name.len());
    while let Some((&b, rest)) = name.split_first() {
        if b == b'=' {
            user.push(match rest.get(..2)? {
                b"2C" => b',',
                b"3D" => b'=',
                _ => return None,
            });
            name = &rest[2..];
        } else {
            user.push(b);
            name = rest;
        }
    }
    parts.next()?.strip_prefix(b"r=")?;
    Some(user)
}

/// The name in a PLAIN message (`authzid NUL user NUL password`).
fn plain_user(payload: &[u8]) -> Option<Vec<u8>> {
    let mut parts = payload.split(|&b| b == 0);
    let authzid = parts.next()?;
    let user = parts.next()?;
    parts.next()?;
    (parts.next().is_none() && (authzid.is_empty() || authzid == user)).then(|| user.to_vec())
}

/// `doc` without its element `name`.
fn without(doc: &[u8], name: &[u8]) -> Result<Vec<u8>, Bad> {
    let mut out = vec![0; 4];
    for element in elements(doc)? {
        let element = element?;
        if element.name != name {
            out.push(element.kind);
            out.extend_from_slice(element.name);
            out.push(0);
            out.extend_from_slice(element.value);
        }
    }
    out.push(0);
    let len = i32::try_from(out.len()).map_err(|_| Bad)?;
    out[..4].copy_from_slice(&len.to_le_bytes());
    Ok(out)
}

fn push_element(doc: &mut Vec<u8>, kind: u8, name: &str, value: &[u8]) {
    doc.push(kind);
    doc.extend_from_slice(name.as_bytes());
    doc.push(0);
    doc.extend_from_slice(value);
}

fn bson_string(s: &str) -> Vec<u8> {
    let mut out = (s.len() as i32 + 1).to_le_bytes().to_vec();
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    out
}

/// An `OP_MSG` error reply to request `to`.
fn error_reply(to: i32, code: i32, code_name: &str, message: &str) -> Vec<u8> {
    let mut doc = vec![0; 4];
    push_element(&mut doc, 0x01, "ok", &0f64.to_le_bytes());
    push_element(&mut doc, STRING, "errmsg", &bson_string(message));
    push_element(&mut doc, 0x10, "code", &code.to_le_bytes());
    push_element(&mut doc, STRING, "codeName", &bson_string(code_name));
    doc.push(0);
    let len = doc.len() as i32;
    doc[..4].copy_from_slice(&len.to_le_bytes());
    let mut out = Vec::with_capacity(HEADER + 5 + doc.len());
    for word in [(HEADER + 5 + doc.len()) as i32, 0, to, OP_MSG, 0] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.push(0);
    out.extend_from_slice(&doc);
    out
}

/// What to do with a client message.
enum Verdict {
    Forward,
    /// Forward these bytes instead.
    Rewrite(Vec<u8>),
    /// Refuse where no error can be answered: close.
    Close(&'static str),
    /// Refuse, answering with an error.
    Refuse {
        reason: &'static str,
        code: i32,
        code_name: &'static str,
        message: &'static str,
    },
}

fn unauthorized(reason: &'static str, message: &'static str) -> Verdict {
    Verdict::Refuse {
        reason,
        code: 13,
        code_name: "Unauthorized",
        message,
    }
}

pub(crate) struct MongoInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client: BytesMut,
    /// An allowed user has started to authenticate.
    authenticating: bool,
    /// Request IDs of authentication steps whose replies are awaited.
    pending_auth: VecDeque<i32>,
    auth_failures: u32,
    /// Server framing: a partial header, what is left of the current
    /// message, and a copy of a reply to read.
    server_header: Vec<u8>,
    server_left: usize,
    capture: Option<Vec<u8>>,
    queued: BytesMut,
}

impl MongoInspector {
    pub(crate) fn new(
        peer: SocketAddr,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        Self {
            peer,
            policy,
            metrics,
            client: BytesMut::new(),
            authenticating: false,
            pending_auth: VecDeque::new(),
            auth_failures: 0,
            server_header: Vec::with_capacity(HEADER),
            server_left: 0,
            capture: None,
            queued: BytesMut::new(),
        }
    }

    fn record_block(&self, reason: &'static str) {
        self.metrics
            .blocked
            .with_label_values(&[self.policy.listener.as_str(), "mongodb", reason])
            .inc();
        tracing::warn!(
            listener = %self.policy.listener,
            protocol = "mongodb",
            peer = %self.peer,
            reason,
            "blocked by gateway policy"
        );
    }

    fn at_server_boundary(&self) -> bool {
        self.server_left == 0 && self.server_header.is_empty()
    }

    /// The policy's verdict on a command of `kind` 0 body and `sequences`.
    fn command(
        &mut self,
        request: i32,
        body: &[u8],
        sequences: &[(&[u8], &[u8])],
    ) -> Result<Verdict, Bad> {
        let fields = fields(body)?;
        let name = fields.first().ok_or(Bad)?.name;
        let policy = self.policy.clone();
        self.metrics
            .commands
            .with_label_values(&[policy.listener.as_str(), "mongodb", command_class(name)])
            .inc();

        let mut findings = Findings::default();
        walk(body, &policy, &mut findings)?;
        for &(_, doc) in sequences {
            walk(doc, &policy, &mut findings)?;
        }
        if !policy.allow_scripts && (findings.script || is_script_command(name)) {
            return Ok(unauthorized(
                "script",
                "server-side JavaScript is refused by gateway policy",
            ));
        }
        // An explained command is checked as itself too.
        let explained = match (name, fields.first()) {
            (b"explain", Some(e)) if e.kind == DOCUMENT => {
                elements(e.value)?.next().transpose()?.map(|e| e.name)
            }
            (b"explain", _) => Some(&b""[..]),
            _ => None,
        };
        for command in std::iter::once(name).chain(explained) {
            if is_blocked(command, &policy.blocked_commands) {
                return Ok(unauthorized("command", "command blocked by gateway policy"));
            }
        }
        if policy.read_only
            && (!is_read_only(name)
                || explained.is_some_and(|c| !is_read_only(c) || c == b"explain")
                || findings.writes
                || !sequences.is_empty())
        {
            return Ok(unauthorized(
                "read_only",
                "writes are refused: the gateway is read-only",
            ));
        }

        let handshake = is_handshake(name);
        if !policy.allowed_databases.is_empty() && !handshake {
            let allowed = |db: &[u8]| policy.allowed_databases.iter().any(|d| d.as_bytes() == db);
            let db = fields.iter().find(|e| e.name == b"$db").and_then(text);
            // `renameCollection` names whole namespaces.
            let renames_elsewhere = name == b"renameCollection"
                && fields
                    .iter()
                    .filter(|e| e.name == b"renameCollection" || e.name == b"to")
                    .any(|e| {
                        !text(e)
                            .and_then(|ns| ns.split(|&b| b == b'.').next())
                            .is_some_and(allowed)
                    });
            // `bulkWrite` names its collections' databases apart.
            if !db.is_some_and(allowed)
                || findings.foreign_database
                || renames_elsewhere
                || name == b"bulkWrite"
            {
                return Ok(unauthorized(
                    "database",
                    "database not allowed by gateway policy",
                ));
            }
        }

        let speculative = fields.iter().find(|e| e.name == b"speculativeAuthenticate");
        let authenticates = matches!(name, b"saslStart" | b"authenticate");
        if !policy.allowed_users.is_empty() {
            let named = if authenticates {
                Some(auth_user(&fields)?)
            } else if let Some(e) = speculative {
                if e.kind != DOCUMENT {
                    return Err(Bad);
                }
                Some(auth_user(&self::fields(e.value)?)?)
            } else {
                None
            };
            match named {
                Some(user) => {
                    let allowed = user
                        .is_some_and(|u| policy.allowed_users.iter().any(|a| a.as_bytes() == u));
                    if !allowed {
                        return Ok(Verdict::Refuse {
                            reason: "user",
                            code: 18,
                            code_name: "AuthenticationFailed",
                            message: "user not allowed by gateway policy",
                        });
                    }
                    self.authenticating = true;
                }
                None if !handshake && !self.authenticating => {
                    return Ok(unauthorized(
                        "user",
                        "authenticate as an allowed user first",
                    ));
                }
                None => {}
            }
        }

        if policy.max_auth_failures > 0
            && matches!(name, b"saslStart" | b"saslContinue" | b"authenticate")
        {
            let waiting = u32::try_from(self.pending_auth.len()).unwrap_or(u32::MAX);
            if self.pending_auth.len() >= MAX_PENDING_AUTH
                || self.auth_failures.saturating_add(waiting) >= policy.max_auth_failures
            {
                return Ok(unauthorized(
                    "auth_failures",
                    "too many authentication attempts",
                ));
            }
            self.pending_auth.push_back(request);
        }
        Ok(Verdict::Forward)
    }

    /// One whole client message.
    fn message(&mut self, message: &[u8]) -> Result<Verdict, Bad> {
        let request = le_i32(&message[4..])?;
        let opcode = le_i32(&message[12..])?;
        let body = &message[HEADER..];
        match opcode {
            OP_MSG => self.op_msg(request, body),
            OP_QUERY => self.op_query(request, body),
            _ => Err(Bad),
        }
    }

    fn op_msg(&mut self, request: i32, body: &[u8]) -> Result<Verdict, Bad> {
        let flags = u32::from_le_bytes(le_i32(body)?.to_le_bytes());
        // Unknown bits in the low half must be understood or refused.
        if flags & 0xffff & !(CHECKSUM_PRESENT | MORE_TO_COME) != 0
            || flags & !0xffff & !EXHAUST_ALLOWED != 0
        {
            return Err(Bad);
        }
        let end = if flags & CHECKSUM_PRESENT != 0 {
            body.len().checked_sub(4).ok_or(Bad)?
        } else {
            body.len()
        };
        let mut rest = body.get(4..end).ok_or(Bad)?;
        let mut command = None;
        let mut sequences: Vec<(&[u8], &[u8])> = Vec::new();
        while let Some((&kind, after)) = rest.split_first() {
            match kind {
                0 => {
                    let len = document_len(after)?;
                    if command.replace(&after[..len]).is_some() {
                        return Err(Bad);
                    }
                    rest = &after[len..];
                }
                1 => {
                    let size = length(after)?;
                    let section = after.get(4..size).ok_or(Bad)?;
                    let name_len = cstring(section)?;
                    let name = &section[..name_len - 1];
                    let mut docs = &section[name_len..];
                    while !docs.is_empty() {
                        let len = document_len(docs)?;
                        sequences.push((name, &docs[..len]));
                        docs = &docs[len..];
                    }
                    rest = &after[size..];
                }
                _ => return Err(Bad),
            }
        }
        let command = command.ok_or(Bad)?;
        // A sequence adds a field: it may not repeat one of the body's.
        for &(name, _) in &sequences {
            if find(command, name)?.is_some() {
                return Err(Bad);
            }
        }
        let verdict = self.command(request, command, &sequences)?;
        let verdict = match verdict {
            Verdict::Forward if is_hello(command)? && find(command, b"compression")?.is_some() => {
                // Rewritten without compression, and without the checksum.
                let doc = without(command, b"compression")?;
                if !sequences.is_empty() {
                    return Err(Bad);
                }
                let mut out = Vec::with_capacity(HEADER + 5 + doc.len());
                for word in [(HEADER + 5 + doc.len()) as i32, request, 0, OP_MSG] {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                out.extend_from_slice(&(flags & !CHECKSUM_PRESENT).to_le_bytes());
                out.push(0);
                out.extend_from_slice(&doc);
                Verdict::Rewrite(out)
            }
            Verdict::Refuse { reason, .. } if flags & MORE_TO_COME != 0 => {
                // No reply is expected: the write is dropped.
                self.record_block(reason);
                Verdict::Rewrite(Vec::new())
            }
            other => other,
        };
        Ok(verdict)
    }

    /// The legacy query: only the handshake uses it still.
    fn op_query(&mut self, request: i32, body: &[u8]) -> Result<Verdict, Bad> {
        let namespace_len = cstring(body.get(4..).ok_or(Bad)?)?;
        let namespace = &body[4..4 + namespace_len - 1];
        let at = 4 + namespace_len + 8;
        let rest = body.get(at..).ok_or(Bad)?;
        let len = document_len(rest)?;
        let (query, selector) = rest.split_at(len);
        if !selector.is_empty() && document_len(selector)? != selector.len() {
            return Err(Bad);
        }
        if !namespace.ends_with(b".$cmd") || !is_hello(query)? {
            return Err(Bad);
        }
        match self.command(request, query, &[])? {
            Verdict::Forward if find(query, b"compression")?.is_some() => {
                let doc = without(query, b"compression")?;
                let mut out = Vec::with_capacity(HEADER + at + doc.len() + selector.len());
                let total = HEADER + at + doc.len() + selector.len();
                for word in [total as i32, request, 0, OP_QUERY] {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                out.extend_from_slice(&body[..at]);
                out.extend_from_slice(&doc);
                out.extend_from_slice(selector);
                Ok(Verdict::Rewrite(out))
            }
            // A legacy query's error needs the legacy reply: close instead.
            Verdict::Refuse { reason, .. } => Ok(Verdict::Close(reason)),
            verdict => Ok(verdict),
        }
    }

    /// Whether a server reply to an authentication step reports success.
    /// Whether an authentication command's reply accepts (`Some(true)`) or
    /// refuses the credentials; `None` when the server's state, not the
    /// credentials, failed it.
    fn reply_ok(message: &[u8]) -> Result<Option<bool>, Bad> {
        let body = message.get(HEADER..).ok_or(Bad)?;
        let doc = match le_i32(message.get(12..).ok_or(Bad)?)? {
            // flags, section kind 0, the document.
            OP_MSG if body.get(4) == Some(&0) => body.get(5..),
            // flags, cursor (8), starting from, number returned, documents.
            OP_REPLY => body.get(20..),
            _ => None,
        }
        .ok_or(Bad)?;
        let len = document_len(doc)?;
        let ok = find(&doc[..len], b"ok")?.ok_or(Bad)?;
        let accepted = match ok.kind {
            0x01 => ok.value == 1f64.to_le_bytes(),
            0x08 => ok.value == [1],
            0x10 => ok.value == 1i32.to_le_bytes(),
            0x12 => ok.value == 1i64.to_le_bytes(),
            _ => false,
        };
        if !accepted && let Some(code) = find(&doc[..len], b"code")? {
            let code = match (code.kind, code.value) {
                (0x01, &[a, b, c, d, e, f, g, h]) => f64::from_le_bytes([a, b, c, d, e, f, g, h]),
                (0x10, &[a, b, c, d]) => f64::from(i32::from_le_bytes([a, b, c, d])),
                (0x12, &[a, b, c, d, e, f, g, h]) => {
                    i64::from_le_bytes([a, b, c, d, e, f, g, h]) as f64
                }
                _ => 0.0,
            };
            if SERVER_STATE_ERRORS
                .iter()
                .any(|&known| f64::from(known) == code)
            {
                return Ok(None);
            }
        }
        Ok(Some(accepted))
    }

    /// Close on what the server sent wrong: recorded, not held against the
    /// client.
    fn close_upstream(&self, out: BytesMut) -> InspectAction {
        self.metrics
            .blocked
            .with_label_values(&[
                self.policy.listener.as_str(),
                "mongodb",
                "bad_upstream_frame",
            ])
            .inc_unscored();
        tracing::warn!(
            listener = %self.policy.listener,
            protocol = "mongodb",
            peer = %self.peer,
            "malformed message from the server"
        );
        InspectAction {
            forward: out.freeze(),
            close: true,
            close_outcome: Some("protocol_blocked"),
            ..Default::default()
        }
    }

    fn close(&self, out: BytesMut, reply: BytesMut, reason: &'static str) -> InspectAction {
        self.record_block(reason);
        InspectAction {
            forward: out.freeze(),
            reply_to_client: reply.freeze(),
            close: true,
            close_outcome: Some("protocol_blocked"),
        }
    }
}

fn is_hello(doc: &[u8]) -> Result<bool, Bad> {
    Ok(elements(doc)?
        .next()
        .transpose()?
        .is_some_and(|e| matches!(e.name, b"hello" | b"isMaster" | b"ismaster")))
}

impl ProtocolInspector for MongoInspector {
    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        self.client.put_slice(data);
        let mut forward = BytesMut::new();
        let mut reply = BytesMut::new();
        while self.client.len() >= HEADER {
            let size = length(&self.client).unwrap_or(0);
            if size < HEADER {
                return self.close(forward, reply, "bad_frame");
            }
            if size > self.policy.mongodb_max_message {
                return self.close(forward, reply, "too_large");
            }
            if self.client.len() < size {
                break;
            }
            let message = self.client.split_to(size);
            match self.message(&message) {
                Ok(Verdict::Forward) => forward.put_slice(&message),
                Ok(Verdict::Rewrite(bytes)) => forward.put_slice(&bytes),
                Ok(Verdict::Close(reason)) => return self.close(forward, reply, reason),
                Ok(Verdict::Refuse {
                    reason,
                    code,
                    code_name,
                    message: text,
                }) => {
                    self.record_block(reason);
                    let request = le_i32(&message[4..]).unwrap_or_default();
                    let error = error_reply(request, code, code_name, text);
                    // Never inside a server message still streaming.
                    if self.at_server_boundary() {
                        reply.put_slice(&error);
                    } else if self.queued.len() + error.len() <= MAX_QUEUED_REPLIES {
                        self.queued.put_slice(&error);
                    } else {
                        return self.close(forward, reply, "command");
                    }
                }
                Err(Bad) => return self.close(forward, reply, "bad_frame"),
            }
        }
        if self.client.is_empty() && self.client.capacity() > 64 * 1024 {
            self.client = BytesMut::new();
        }
        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            ..Default::default()
        }
    }

    fn on_upstream(&mut self, data: &[u8]) -> InspectAction {
        let mut out = BytesMut::with_capacity(data.len() + self.queued.len());
        let mut rest = data;
        while !rest.is_empty() {
            let taken;
            if self.server_left == 0 {
                taken = rest.len().min(HEADER - self.server_header.len());
                self.server_header.extend_from_slice(&rest[..taken]);
                out.put_slice(&rest[..taken]);
                rest = &rest[taken..];
                if self.server_header.len() < HEADER {
                    continue;
                }
                let size = length(&self.server_header).unwrap_or(0);
                if size < HEADER {
                    return self.close_upstream(out);
                }
                self.server_left = size - HEADER;
                let to = le_i32(&self.server_header[8..]).unwrap_or_default();
                if let Some(at) = self.pending_auth.iter().position(|&id| id == to) {
                    self.pending_auth.remove(at);
                    if size > MAX_AUTH_REPLY {
                        return self.close_upstream(out);
                    }
                    self.capture = Some(self.server_header.clone());
                }
                self.server_header.clear();
            } else {
                taken = rest.len().min(self.server_left);
                if let Some(capture) = &mut self.capture {
                    capture.extend_from_slice(&rest[..taken]);
                }
                out.put_slice(&rest[..taken]);
                rest = &rest[taken..];
                self.server_left -= taken;
            }
            if self.server_left > 0 || !self.server_header.is_empty() {
                continue;
            }
            // The message is whole.
            if let Some(capture) = self.capture.take() {
                match Self::reply_ok(&capture) {
                    Ok(Some(true) | None) => {}
                    Ok(Some(false)) => {
                        self.metrics.auth_failed("mongodb");
                        self.auth_failures = self.auth_failures.saturating_add(1);
                        if self.auth_failures >= self.policy.max_auth_failures {
                            return self.close(out, BytesMut::new(), "auth_failures");
                        }
                    }
                    Err(Bad) => return self.close_upstream(out),
                }
            }
            if !self.queued.is_empty() {
                out.put_slice(&self.queued.split());
            }
        }
        InspectAction {
            forward: out.freeze(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
#[path = "mongodb_tests.rs"]
mod tests;
