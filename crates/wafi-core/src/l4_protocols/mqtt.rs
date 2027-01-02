//! MQTT 3.1.1 and 5.0 inspection.
//!
//! The client must start with CONNECT; every client packet is parsed strictly
//! (publish payloads stream through after their header) and anything not
//! understood closes the connection. Enforced:
//!
//! * `allowed_users`: the CONNECT user name (refused with CONNACK);
//! * `mqtt_publish_topics`: topics PUBLISH and the will may use, MQTT 5 topic
//!   aliases followed (a refused publish closes the connection, MQTT 3.1.1
//!   having no error for it);
//! * `mqtt_subscribe_topics`: what SUBSCRIBE filters may match (refused with
//!   SUBACK failures, the session kept);
//! * `read_only`: no PUBLISH and no will.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, BytesMut};

use super::{CompiledProtocolPolicy, InspectAction, ProtocolInspector, ProtocolMetrics};

const CONNECT: u8 = 1;
const CONNACK: u8 = 2;
const PUBLISH: u8 = 3;
const SUBSCRIBE: u8 = 8;
const UNSUBSCRIBE: u8 = 10;
const AUTH: u8 = 15;
/// A client packet other than PUBLISH, read whole.
const MAX_CONTROL: usize = 256 * 1024;
/// A PUBLISH's topic, packet identifier and properties.
const MAX_PUBLISH_HEADER: usize = 128 * 1024;
/// The topics held for MQTT 5 aliases, together.
const MAX_ALIAS_BYTES: usize = 64 * 1024;
const MAX_QUEUED_REPLIES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct Bad;

/// The fixed header at the start of `bytes`: type, flags, its own length and
/// the remaining length. `None` while incomplete.
fn fixed_header(bytes: &[u8]) -> Result<Option<(u8, u8, usize, usize)>, Bad> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    match varint(&bytes[1..])? {
        Some((remaining, used)) => Ok(Some((first >> 4, first & 0x0f, 1 + used, remaining))),
        None => Ok(None),
    }
}

/// A variable byte integer: its value and length; `None` while incomplete.
fn varint(bytes: &[u8]) -> Result<Option<(usize, usize)>, Bad> {
    let mut value = 0;
    for i in 0..4 {
        let Some(&b) = bytes.get(i) else {
            return Ok(None);
        };
        value |= usize::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    Err(Bad)
}

/// A reader over a packet's bytes; running out is malformed.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        if n > self.rest.len() {
            return Err(Bad);
        }
        let (head, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Bad> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Bad> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn binary(&mut self) -> Result<&'a [u8], Bad> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    /// A UTF-8 string without U+0000.
    fn string(&mut self) -> Result<&'a str, Bad> {
        let s = std::str::from_utf8(self.binary()?).map_err(|_| Bad)?;
        if s.contains('\0') {
            return Err(Bad);
        }
        Ok(s)
    }

    fn varint(&mut self) -> Result<usize, Bad> {
        let (value, used) = varint(self.rest)?.ok_or(Bad)?;
        self.take(used)?;
        Ok(value)
    }

    /// MQTT 5 properties, each checked; the topic alias if one is there.
    fn properties(&mut self) -> Result<Option<u16>, Bad> {
        let len = self.varint()?;
        let mut properties = Reader {
            rest: self.take(len)?,
        };
        let mut alias = None;
        while !properties.rest.is_empty() {
            match properties.varint()? {
                0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2a => {
                    properties.u8()?;
                }
                0x13 | 0x21 | 0x22 => {
                    properties.u16()?;
                }
                0x23 => {
                    if alias.replace(properties.u16()?).is_some() {
                        return Err(Bad);
                    }
                }
                0x02 | 0x11 | 0x18 | 0x27 => {
                    properties.take(4)?;
                }
                0x0b => {
                    properties.varint()?;
                }
                0x03 | 0x08 | 0x12 | 0x15 | 0x1a | 0x1c | 0x1f => {
                    properties.string()?;
                }
                0x09 | 0x16 => {
                    properties.binary()?;
                }
                0x26 => {
                    properties.string()?;
                    properties.string()?;
                }
                _ => return Err(Bad),
            }
        }
        Ok(alias)
    }
}

/// Whether `filter` is a well-formed topic filter: `+` a whole level, `#`
/// only the last.
pub(crate) fn filter_valid(filter: &str) -> bool {
    if filter.is_empty() || filter.len() > 65_535 || filter.contains('\0') {
        return false;
    }
    let mut levels = filter.split('/').peekable();
    while let Some(level) = levels.next() {
        if level.contains(['+', '#']) && level.len() != 1 {
            return false;
        }
        if level == "#" && levels.peek().is_some() {
            return false;
        }
    }
    true
}

/// Whether `allowed` matches every topic `filter` (or topic name) matches.
fn covers(allowed: &str, filter: &str) -> bool {
    // A first-level wildcard does not match topics starting with `$`.
    if filter.starts_with('$') && (allowed.starts_with('+') || allowed.starts_with('#')) {
        return false;
    }
    let mut allowed = allowed.split('/');
    let mut filter = filter.split('/');
    loop {
        match (allowed.next(), filter.next()) {
            (Some("#"), _) => return true,
            (Some("+"), Some(level)) if level != "#" => {}
            (Some(a), Some(f)) if a == f && f != "+" && f != "#" => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// The filter a shared subscription (`$share/group/filter`) reads.
fn subscribed(filter: &str) -> Result<&str, Bad> {
    let filter = match filter.strip_prefix("$share/") {
        Some(rest) => {
            let (group, filter) = rest.split_once('/').ok_or(Bad)?;
            if group.is_empty() || group.contains(['+', '#']) {
                return Err(Bad);
            }
            filter
        }
        None => filter,
    };
    if !filter_valid(filter) {
        return Err(Bad);
    }
    Ok(filter)
}

fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    let mut n = body.len();
    loop {
        let byte = (n % 128) as u8;
        n /= 128;
        out.push(if n > 0 { byte | 0x80 } else { byte });
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// What to do with a client packet.
enum Verdict {
    Forward,
    /// Answer instead of forwarding.
    Reply(Vec<u8>, &'static str),
    /// Answer (if anything) and close.
    Close(Vec<u8>, &'static str),
}

pub(crate) struct MqttInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client: BytesMut,
    /// Payload bytes of a PUBLISH still to forward.
    skip: usize,
    /// The protocol level, once CONNECT was read.
    level: Option<u8>,
    aliases: HashMap<u16, String>,
    alias_bytes: usize,
    /// Server framing: a partial fixed header and what is left of the packet.
    server_header: Vec<u8>,
    server_left: usize,
    /// Whether the server's first packet has begun.
    server_greeted: bool,
    /// In the server's CONNACK: body bytes before its return code.
    connack_code_after: Option<usize>,
    queued: BytesMut,
}

impl MqttInspector {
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
            skip: 0,
            level: None,
            aliases: HashMap::new(),
            alias_bytes: 0,
            server_header: Vec::with_capacity(5),
            server_left: 0,
            server_greeted: false,
            connack_code_after: None,
            queued: BytesMut::new(),
        }
    }

    fn record_block(&self, reason: &'static str) {
        self.metrics
            .blocked
            .with_label_values(&[self.policy.listener.as_str(), "mqtt", reason])
            .inc();
        tracing::warn!(
            listener = %self.policy.listener,
            protocol = "mqtt",
            peer = %self.peer,
            reason,
            "blocked by gateway policy"
        );
    }

    fn count(&self, command: &str) {
        self.metrics
            .commands
            .with_label_values(&[self.policy.listener.as_str(), "mqtt", command])
            .inc();
    }

    fn may_publish(&self, topic: &str) -> bool {
        !self.policy.read_only
            && (self.policy.mqtt_publish_topics.is_empty()
                || self
                    .policy
                    .mqtt_publish_topics
                    .iter()
                    .any(|a| covers(a, topic)))
    }

    fn connect(&mut self, body: &[u8]) -> Result<Verdict, Bad> {
        let mut r = Reader { rest: body };
        if r.string()? != "MQTT" {
            return Err(Bad);
        }
        let level = r.u8()?;
        if !matches!(level, 4 | 5) {
            return Err(Bad);
        }
        let flags = r.u8()?;
        let will = flags & 0x04 != 0;
        let (has_password, has_username) = (flags & 0x40 != 0, flags & 0x80 != 0);
        if flags & 0x01 != 0
            || (!will && flags & 0x38 != 0)
            || flags & 0x18 == 0x18
            || (level == 4 && has_password && !has_username)
        {
            return Err(Bad);
        }
        r.u16()?;
        if level == 5 {
            r.properties()?;
        }
        r.string()?;
        let mut will_topic = None;
        if will {
            if level == 5 {
                r.properties()?;
            }
            let topic = r.string()?;
            if topic.is_empty() || topic.contains(['+', '#']) {
                return Err(Bad);
            }
            will_topic = Some(topic);
            r.binary()?;
        }
        let user = if has_username {
            Some(r.string()?)
        } else {
            None
        };
        if has_password {
            r.binary()?;
        }
        if !r.rest.is_empty() {
            return Err(Bad);
        }
        self.level = Some(level);
        let refused = || {
            if level == 5 {
                packet(0x20, &[0, 0x87, 0])
            } else {
                packet(0x20, &[0, 5])
            }
        };
        let users = &self.policy.allowed_users;
        if !users.is_empty() && !user.is_some_and(|u| users.iter().any(|a| a == u)) {
            return Ok(Verdict::Close(refused(), "user"));
        }
        if will_topic.is_some_and(|t| !self.may_publish(t)) {
            return Ok(Verdict::Close(refused(), "will_topic"));
        }
        self.count("connect");
        Ok(Verdict::Forward)
    }

    /// The variable header of a PUBLISH: its length and the verdict.
    fn publish(&mut self, flags: u8, header: &[u8]) -> Result<(usize, Verdict), Bad> {
        let mut r = Reader { rest: header };
        let qos = flags >> 1 & 3;
        let mut topic = r.string()?;
        if qos > 0 && r.u16()? == 0 {
            return Err(Bad);
        }
        let alias = if self.level == Some(5) {
            r.properties()?
        } else {
            None
        };
        let used = header.len() - r.rest.len();
        if topic.contains(['+', '#']) {
            return Err(Bad);
        }
        let stored;
        match alias {
            Some(0) => return Err(Bad),
            Some(alias) if topic.is_empty() => {
                stored = self.aliases.get(&alias).ok_or(Bad)?.clone();
                topic = &stored;
            }
            _ if topic.is_empty() => return Err(Bad),
            _ => {}
        }
        if !self.may_publish(topic) {
            let reason = if self.policy.read_only {
                "read_only"
            } else {
                "publish_topic"
            };
            return Ok((used, Verdict::Close(Vec::new(), reason)));
        }
        if let Some(alias) = alias {
            let old = self.aliases.get(&alias).map_or(0, String::len);
            self.alias_bytes = self.alias_bytes - old + topic.len();
            if self.alias_bytes > MAX_ALIAS_BYTES {
                return Err(Bad);
            }
            self.aliases.insert(alias, topic.to_string());
        }
        self.count("publish");
        Ok((used, Verdict::Forward))
    }

    fn subscribe(&mut self, body: &[u8]) -> Result<Verdict, Bad> {
        let mut r = Reader { rest: body };
        let id = r.u16()?;
        if id == 0 {
            return Err(Bad);
        }
        let v5 = self.level == Some(5);
        if v5 {
            r.properties()?;
        }
        let allowed = &self.policy.mqtt_subscribe_topics;
        let mut refused = false;
        let mut count = 0;
        while !r.rest.is_empty() {
            let filter = subscribed(r.string()?)?;
            let options = r.u8()?;
            let reserved = if v5 { 0xc0 } else { 0xfc };
            if options & reserved != 0 || options & 3 == 3 || options & 0x30 == 0x30 {
                return Err(Bad);
            }
            refused |= !allowed.is_empty() && !allowed.iter().any(|a| covers(a, filter));
            count += 1;
        }
        if count == 0 {
            return Err(Bad);
        }
        if refused {
            let mut answer = id.to_be_bytes().to_vec();
            if v5 {
                answer.push(0);
            }
            let code = if v5 { 0x87 } else { 0x80 };
            answer.resize(answer.len() + count, code);
            return Ok(Verdict::Reply(packet(0x90, &answer), "subscribe_topic"));
        }
        self.count("subscribe");
        Ok(Verdict::Forward)
    }

    /// A whole client packet other than PUBLISH.
    fn control(&mut self, kind: u8, flags: u8, body: &[u8]) -> Result<Verdict, Bad> {
        let expected = match kind {
            6 | SUBSCRIBE | UNSUBSCRIBE => 2,
            _ => 0,
        };
        if flags != expected {
            return Err(Bad);
        }
        match (kind, self.level) {
            (CONNECT, None) => self.connect(body),
            (_, None) | (CONNECT, _) => Err(Bad),
            (SUBSCRIBE, _) => self.subscribe(body),
            (UNSUBSCRIBE, Some(level)) => {
                let mut r = Reader { rest: body };
                if r.u16()? == 0 {
                    return Err(Bad);
                }
                if level == 5 {
                    r.properties()?;
                }
                if r.rest.is_empty() {
                    return Err(Bad);
                }
                while !r.rest.is_empty() {
                    subscribed(r.string()?)?;
                }
                Ok(Verdict::Forward)
            }
            // PUBACK, PUBREC, PUBREL, PUBCOMP, PINGREQ, DISCONNECT.
            (4..=7 | 12 | 14, _) | (AUTH, Some(5)) => Ok(Verdict::Forward),
            _ => Err(Bad),
        }
    }

    fn close(&self, forward: BytesMut, reply: BytesMut, reason: &'static str) -> InspectAction {
        self.record_block(reason);
        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            close: true,
            close_outcome: Some("protocol_blocked"),
        }
    }

    /// Close on what the server sent wrong: recorded, not held against the
    /// client.
    fn close_upstream(&self, out: BytesMut) -> InspectAction {
        self.metrics
            .blocked
            .with_label_values(&[self.policy.listener.as_str(), "mqtt", "bad_upstream_frame"])
            .inc_unscored();
        tracing::warn!(
            listener = %self.policy.listener,
            protocol = "mqtt",
            peer = %self.peer,
            "malformed packet from the server"
        );
        InspectAction {
            forward: out.freeze(),
            close: true,
            close_outcome: Some("protocol_blocked"),
            ..Default::default()
        }
    }

    fn at_server_boundary(&self) -> bool {
        self.server_left == 0 && self.server_header.is_empty()
    }

    fn answer(&mut self, reply: &mut BytesMut, bytes: &[u8]) -> bool {
        // Never inside a server packet still streaming.
        if self.at_server_boundary() {
            reply.put_slice(bytes);
        } else if self.queued.len() + bytes.len() <= MAX_QUEUED_REPLIES {
            self.queued.put_slice(bytes);
        } else {
            return false;
        }
        true
    }

    /// Reads the next client packet: `Ok(false)` when more bytes are needed.
    fn next_packet(
        &mut self,
        forward: &mut BytesMut,
        reply: &mut BytesMut,
    ) -> Result<bool, &'static str> {
        let bad = |_: Bad| "bad_frame";
        let Some((kind, flags, header, remaining)) = fixed_header(&self.client).map_err(bad)?
        else {
            return Ok(false);
        };
        let (used, verdict) = if kind == PUBLISH {
            if self.level.is_none() || flags >> 1 & 3 == 3 {
                return Err("bad_frame");
            }
            let have = (self.client.len() - header).min(remaining);
            let prefix = &self.client[header..header + have.min(MAX_PUBLISH_HEADER)];
            // Parsed again as bytes arrive until the variable header is whole.
            match publish_header_len(flags, self.level, prefix).map_err(bad)? {
                Some(len) if len <= MAX_PUBLISH_HEADER => {
                    let prefix = self.client[header..header + len].to_vec();
                    let (used, verdict) = self.publish(flags, &prefix).map_err(bad)?;
                    (header + used, verdict)
                }
                None if have < remaining && have < MAX_PUBLISH_HEADER => return Ok(false),
                _ => return Err("bad_frame"),
            }
        } else {
            if remaining > MAX_CONTROL {
                return Err("too_large");
            }
            if self.client.len() < header + remaining {
                return Ok(false);
            }
            let body = self.client[header..header + remaining].to_vec();
            (
                header + remaining,
                self.control(kind, flags, &body).map_err(bad)?,
            )
        };
        let bytes = self.client.split_to(used);
        match verdict {
            Verdict::Forward => {
                forward.put_slice(&bytes);
                if kind == PUBLISH {
                    self.skip = header + remaining - used;
                }
            }
            Verdict::Reply(answer, reason) => {
                self.record_block(reason);
                if !self.answer(reply, &answer) {
                    return Err("subscribe_topic");
                }
            }
            Verdict::Close(answer, reason) => {
                if !answer.is_empty() {
                    self.answer(reply, &answer);
                }
                return Err(reason);
            }
        }
        Ok(true)
    }
}

/// The length of a PUBLISH's variable header, once `bytes` hold it.
fn publish_header_len(flags: u8, level: Option<u8>, bytes: &[u8]) -> Result<Option<usize>, Bad> {
    let mut at = match bytes.get(..2) {
        Some(b) => 2 + usize::from(u16::from_be_bytes([b[0], b[1]])),
        None => return Ok(None),
    };
    if flags >> 1 & 3 > 0 {
        at += 2;
    }
    if level == Some(5) {
        let Some((len, used)) = bytes.get(at..).map(varint).transpose()?.flatten() else {
            return Ok(None);
        };
        at += used + len;
    }
    Ok((at <= bytes.len()).then_some(at))
}

impl ProtocolInspector for MqttInspector {
    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        let mut forward = BytesMut::new();
        let mut reply = BytesMut::new();
        let mut data = data;
        loop {
            if self.skip > 0 {
                let payload = self.skip.min(self.client.len());
                if payload > 0 {
                    forward.put_slice(&self.client.split_to(payload));
                    self.skip -= payload;
                }
                let direct = self.skip.min(data.len());
                forward.put_slice(&data[..direct]);
                data = &data[direct..];
                self.skip -= direct;
                if self.skip > 0 {
                    break;
                }
            }
            if !data.is_empty() {
                self.client.put_slice(data);
                data = &[];
            }
            match self.next_packet(&mut forward, &mut reply) {
                Ok(true) => {}
                Ok(false) => break,
                Err(reason) => return self.close(forward, reply, reason),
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
            if self.server_left == 0 {
                self.server_header.push(rest[0]);
                out.put_u8(rest[0]);
                rest = &rest[1..];
                match fixed_header(&self.server_header) {
                    Ok(Some((kind, _, _, remaining))) => {
                        if !self.server_greeted && kind == CONNACK && remaining >= 2 {
                            self.connack_code_after = Some(1);
                        }
                        self.server_greeted = true;
                        self.server_left = remaining;
                        self.server_header.clear();
                    }
                    Ok(None) => continue,
                    Err(Bad) => return self.close_upstream(out),
                }
            } else {
                let taken = rest.len().min(self.server_left);
                if let Some(after) = self.connack_code_after {
                    self.connack_code_after = after.checked_sub(taken);
                    // Bad user name or password, or not authorized (3.1.1, 5).
                    if let Some(4 | 5 | 0x86 | 0x87) = rest[..taken].get(after) {
                        self.metrics.auth_failed("mqtt");
                    }
                }
                out.put_slice(&rest[..taken]);
                rest = &rest[taken..];
                self.server_left -= taken;
            }
            if self.at_server_boundary() && !self.queued.is_empty() {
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
#[path = "mqtt_tests.rs"]
mod tests;
