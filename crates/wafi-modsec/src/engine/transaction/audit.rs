//! The audit log record of a transaction, as v3 writes it
//! (`Transaction::toOldAuditLogFormat`, `toJSON` and
//! `toOldAuditLogFormatIndex` in `src/transaction.cc`, `RuleMessage::log`
//! in `src/rule_message.cc`), handed to the rule set's
//! [`AuditLog`](crate::engine::audit::AuditLog) (#105).

use super::Transaction;
use crate::engine::audit::{json_escape, AuditLog, AuditLogFormat, Stamp};
use crate::engine::control::AuditEngineMode;
use crate::engine::intervention::{limit_to, to_hex_if_needed, RuleMessage};
use crate::engine::ruleset::{CompiledRule, RuleEngineMode};
use crate::parser::OperatorName;

/// The platform v3's `whoAmI` names.
const PLATFORM: &str = if cfg!(target_os = "linux") {
    "Linux"
} else if cfg!(target_os = "macos") {
    "MacOSX"
} else if cfg!(target_os = "freebsd") {
    "FreeBSD"
} else if cfg!(target_os = "openbsd") {
    "OpenBSD"
} else if cfg!(target_os = "netbsd") {
    "NetBSD"
} else if cfg!(windows) {
    "Windows"
} else {
    "Linux"
};

/// v3's name for an operator, as its match message writes it.
fn operator_name(name: OperatorName) -> String {
    match name {
        OperatorName::StreQ => "StrEq".into(),
        OperatorName::DetectSqli => "DetectSQLi".into(),
        OperatorName::DetectXss => "DetectXSS".into(),
        OperatorName::ValidateDtd => "ValidateDTD".into(),
        OperatorName::VerifyCc => "VerifyCC".into(),
        OperatorName::VerifySsn => "VerifySSN".into(),
        OperatorName::VerifyCpf => "VerifyCPF".into(),
        OperatorName::VerifySvnr => "VerifySVNR".into(),
        OperatorName::Pmf => "PmFromFile".into(),
        OperatorName::IpMatchF => "IpMatchFromFile".into(),
        other => format!("{other:?}"),
    }
}

/// `"` as `\"` (v3's `escapeQuotes`).
fn escape_quotes(text: &str) -> String {
    text.replace('"', "\\\"")
}

fn bytes(text: &str) -> std::borrow::Cow<'_, [u8]> {
    crate::bytes::request_bytes(text)
}

/// The headers as sent, for the audit log.
#[derive(Debug, Default)]
pub(crate) struct AuditHeaders {
    request: Vec<(String, String)>,
    response: Vec<(String, String)>,
}

impl Transaction {
    /// Keep a header as sent (`name` in its case), when the rule set has an
    /// audit log; its value blanks trimmed, as the collection keeps it.
    pub(super) fn keep_audit_header(&mut self, request: bool, name: &str, value: &str) {
        if self.ruleset.audit_log().is_none() {
            return;
        }
        let headers = self.audit_headers.get_or_insert_with(Default::default);
        let list = if request {
            &mut headers.request
        } else {
            &mut headers.response
        };
        list.push((
            name.to_string(),
            value.trim_matches([' ', '\t']).to_string(),
        ));
    }

    /// The request's (or the response's) headers as sent.
    fn sent_headers(&self, request: bool) -> Vec<(&str, &str)> {
        match &self.audit_headers {
            Some(headers) => {
                let list = if request {
                    &headers.request
                } else {
                    &headers.response
                };
                list.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
            }
            None if request => self.request.headers.iter().collect(),
            None => self.response.headers.iter().collect(),
        }
    }

    /// Write this transaction to the rule set's audit log, if it has one
    /// and the transaction is one to keep (`AuditLog::saveIfRelevant`).
    pub(crate) fn write_audit_log(&self) {
        let Some(audit) = self.ruleset.audit_log() else {
            return;
        };
        let engine = self.controls.audit_engine().unwrap_or(audit.engine);
        if engine == AuditEngineMode::Off {
            return;
        }
        let messages = self.messages();
        let any_for_audit = messages.iter().any(|m| !m.no_audit_log);
        let status = self.returned_status();
        if engine == AuditEngineMode::RelevantOnly && !audit.is_relevant(status) && !any_for_audit {
            return;
        }
        let parts = self.audit_log_parts(&audit.parts);
        let has = |letter: char| parts.contains(letter);
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .saturating_sub(
                self.request
                    .started
                    .map_or(0, |started| started.elapsed().as_secs()),
            );
        let stamp = Stamp::of(secs);
        let record = match audit.format {
            AuditLogFormat::Json => self.json_record(audit, &has, &stamp, status, messages),
            AuditLogFormat::Native => self.native_record(audit, &has, &stamp, status, messages),
        };
        audit.write(
            &record,
            &self.request.unique_id,
            &stamp,
            |file, size, md5| self.index_line(&stamp, status, file, size, md5),
        );
    }

    /// The status v3 logs (`m_httpCodeReturned`): the response's, else the
    /// intervention's, else 200.
    fn returned_status(&self) -> u16 {
        match self.response.status {
            0 => self.intervention.as_ref().map_or(200, |i| i.status),
            status => status,
        }
    }

    /// The HTTP version without `HTTP/` (`1.1`).
    fn http_version(&self) -> &str {
        let protocol = self.request.protocol.as_str();
        protocol.strip_prefix("HTTP/").unwrap_or(protocol)
    }

    fn host_name(&self) -> String {
        self.request
            .headers
            .values("host")
            .first()
            .cloned()
            .unwrap_or_default()
    }

    /// The rule behind `message`, if it is known.
    fn rule_of(&self, message: &RuleMessage) -> Option<&CompiledRule> {
        let (phase, index) = message.rule_at.0?;
        self.ruleset.rules_for_phase(phase).get(index)
    }

    /// v3's `m_match` for `message`: what its rule's operator matched,
    /// with the variable and value of its rule's first match.
    fn match_text(&self, message: &RuleMessage) -> String {
        let Some(rule) = self.rule_of(message) else {
            return String::new();
        };
        match rule.operator_spec.name {
            OperatorName::DetectSqli => return "detected SQLi using libinjection.".into(),
            OperatorName::DetectXss => return "detected XSS using libinjection.".into(),
            OperatorName::UnconditionalMatch if rule.variables.is_empty() => {
                return String::new();
            }
            _ => {}
        }
        let matched = self
            .matched_data()
            .iter()
            .find(|d| d.rule_id.is_some() && d.rule_id == message.rule_id);
        let (key, value) = matched.map_or(("", ""), |d| (d.variable.as_str(), d.value.as_str()));
        let key = escape_quotes(&to_hex_if_needed(&bytes(key), false));
        let value = escape_quotes(&String::from_utf8_lossy(&limit_to(
            100,
            to_hex_if_needed(&bytes(value), false).as_bytes(),
        )));
        let param = String::from_utf8_lossy(&limit_to(200, rule.operator_spec.argument.as_bytes()))
            .into_owned();
        format!(
            "Matched \"Operator `{}' with parameter `{param}' against variable `{key}' (Value: `{value}' )",
            operator_name(rule.operator_spec.name)
        )
    }

    /// v3's `RuleMessage::log(rm, 0, code)`: one line of printable ASCII.
    fn message_line(&self, message: &RuleMessage, status: u16) -> String {
        let rule = self.rule_of(message);
        let disruptive = self.intervention.as_ref().is_some_and(|i| {
            message.rule_id.is_some()
                && i.rule_ids
                    .iter()
                    .any(|id| Some(id) == message.rule_id.as_ref())
        });
        let mut line = if disruptive {
            let phase = rule.map_or(0, |r| r.phase.number());
            format!("ModSecurity: Access denied with code {status} (phase {phase}). ")
        } else {
            "ModSecurity: Warning. ".to_string()
        };
        line.push_str(&self.match_text(message));
        let (file, number) = rule
            .and_then(|r| r.source.clone())
            .map_or((String::new(), 0), |(file, line)| (file.to_string(), line));
        line.push_str(&format!(" [file \"{file}\"] [line \"{number}\"] "));
        line.push_str(&message.log_line());
        let uri = String::from_utf8_lossy(&limit_to(200, &bytes(&self.request.path))).into_owned();
        line.push_str(&format!(
            " [hostname \"{}\"] [uri \"{}\"] [unique_id \"{}\"] [ref \"\"]",
            escape_quotes(&self.host_name()),
            escape_quotes(&uri),
            escape_quotes(&self.request.unique_id)
        ));
        to_hex_if_needed(&bytes(&line), false)
    }

    fn native_record(
        &self,
        audit: &AuditLog,
        has: &dyn Fn(char) -> bool,
        stamp: &Stamp,
        status: u16,
        messages: &[RuleMessage],
    ) -> Vec<u8> {
        const ALPHANUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let boundary: String = (0..8)
            .map(|_| char::from(ALPHANUM[wafi_common::rand::usize(..ALPHANUM.len())]))
            .collect();
        let trailer = format!("-{boundary}--");
        let prefix = audit.prefix.as_bytes();
        let mut out = Vec::with_capacity(4096);
        let line = |out: &mut Vec<u8>, text: &[u8]| {
            out.extend_from_slice(prefix);
            out.extend_from_slice(text);
            out.push(b'\n');
        };
        let header = |out: &mut Vec<u8>, part: char| {
            out.extend_from_slice(prefix);
            out.extend_from_slice(format!("--{trailer}-{part}--\n").as_bytes());
        };
        let request = &self.request;
        header(&mut out, 'A');
        line(
            &mut out,
            format!(
                "{} {} {} {} {} {}",
                stamp.bracketed(),
                request.unique_id,
                request.client_ip,
                request.client_port,
                request.server_addr,
                request.server_port
            )
            .as_bytes(),
        );
        if has('B') {
            header(&mut out, 'B');
            let method = if request.method.is_empty() {
                "-"
            } else {
                request.method.as_str()
            };
            let mut first = method.as_bytes().to_vec();
            first.push(b' ');
            first.extend_from_slice(&bytes(&request.uri_raw));
            first.extend_from_slice(format!(" HTTP/{}", self.http_version()).as_bytes());
            line(&mut out, &first);
            for (name, value) in self.sent_headers(true) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&bytes(value));
                line(&mut out, &text);
            }
            line(&mut out, b"");
        }
        if has('C') && !request.body.is_empty() {
            header(&mut out, 'C');
            line(&mut out, &request.body);
            line(&mut out, b"");
        }
        if has('D') {
            header(&mut out, 'D');
            line(&mut out, b"");
        }
        if has('E') && !self.response.body.is_empty() {
            header(&mut out, 'E');
            line(
                &mut out,
                to_hex_if_needed(&self.response.body, false).as_bytes(),
            );
            line(&mut out, b"");
        }
        if has('F') {
            header(&mut out, 'F');
            line(
                &mut out,
                format!("HTTP/{} {status}", self.http_version()).as_bytes(),
            );
            for (name, value) in self.sent_headers(false) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&bytes(value));
                line(&mut out, &text);
            }
        }
        line(&mut out, b"");
        if has('G') {
            header(&mut out, 'G');
            out.push(b'\n');
        }
        if has('H') {
            header(&mut out, 'H');
            for message in messages {
                line(&mut out, self.message_line(message, status).as_bytes());
            }
            line(&mut out, b"");
        }
        for part in ['I', 'J', 'K'] {
            if has(part) {
                header(&mut out, part);
                line(&mut out, b"");
            }
        }
        out.extend_from_slice(prefix);
        out.extend_from_slice(format!("--{trailer}-Z--\n\n").as_bytes());
        out
    }

    fn json_record(
        &self,
        _audit: &AuditLog,
        has: &dyn Fn(char) -> bool,
        stamp: &Stamp,
        status: u16,
        messages: &[RuleMessage],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        let string = |out: &mut Vec<u8>, value: &[u8]| {
            out.push(b'"');
            json_escape(out, value);
            out.push(b'"');
        };
        let key = |out: &mut Vec<u8>, name: &str| {
            if !matches!(out.last(), Some(b'{' | b'[')) {
                out.push(b',');
            }
            string(out, name.as_bytes());
            out.push(b':');
        };
        let field = |out: &mut Vec<u8>, name: &str, value: &[u8]| {
            key(out, name);
            string(out, value);
        };
        let request = &self.request;
        out.extend_from_slice(b"{");
        key(&mut out, "transaction");
        out.push(b'{');
        field(&mut out, "client_ip", request.client_ip.as_bytes());
        field(&mut out, "time_stamp", stamp.asctime().as_bytes());
        field(&mut out, "server_id", server_id().as_bytes());
        key(&mut out, "client_port");
        out.extend_from_slice(request.client_port.to_string().as_bytes());
        field(&mut out, "host_ip", request.server_addr.as_bytes());
        key(&mut out, "host_port");
        out.extend_from_slice(request.server_port.to_string().as_bytes());
        field(&mut out, "unique_id", request.unique_id.as_bytes());
        key(&mut out, "is_interrupted");
        let interrupted = self.intervention.is_some() && self.engine_mode() == RuleEngineMode::On;
        out.extend_from_slice(if interrupted { b"true" } else { b"false" });
        key(&mut out, "request");
        out.push(b'{');
        let method = if request.method.is_empty() {
            "-"
        } else {
            request.method.as_str()
        };
        field(&mut out, "method", method.as_bytes());
        field(&mut out, "http_version", self.http_version().as_bytes());
        field(&mut out, "hostname", self.host_name().as_bytes());
        field(&mut out, "uri", &bytes(&request.uri_raw));
        if has('C') {
            field(
                &mut out,
                "body",
                to_hex_if_needed(&request.body, false).as_bytes(),
            );
        }
        if has('B') {
            key(&mut out, "headers");
            out.push(b'{');
            for (name, value) in self.sent_headers(true) {
                key(&mut out, &to_hex_if_needed(&bytes(name), false));
                string(&mut out, to_hex_if_needed(&bytes(value), false).as_bytes());
            }
            out.push(b'}');
        }
        out.push(b'}');
        key(&mut out, "response");
        out.push(b'{');
        if has('E') {
            field(&mut out, "body", &self.response.body);
        }
        key(&mut out, "http_code");
        out.extend_from_slice(status.to_string().as_bytes());
        if has('F') {
            key(&mut out, "headers");
            out.push(b'{');
            for (name, value) in self.sent_headers(false) {
                key(&mut out, &String::from_utf8_lossy(&bytes(name)));
                string(&mut out, &bytes(value));
            }
            out.push(b'}');
        }
        out.push(b'}');
        if has('H') {
            key(&mut out, "producer");
            out.push(b'{');
            field(
                &mut out,
                "modsecurity",
                format!("ModSecurity v3.0.19-wafi ({PLATFORM})").as_bytes(),
            );
            field(&mut out, "connector", b"");
            let state = match self.engine_mode() {
                RuleEngineMode::On => "Enabled",
                RuleEngineMode::DetectionOnly => "DetectionOnly",
                RuleEngineMode::Off => "Disabled",
            };
            field(&mut out, "secrules_engine", state.as_bytes());
            key(&mut out, "components");
            out.push(b'[');
            for (n, component) in self.ruleset.components().iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                string(&mut out, component.as_bytes());
            }
            out.push(b']');
            out.push(b'}');
            key(&mut out, "messages");
            out.push(b'[');
            for (n, message) in messages.iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                let rule = self.rule_of(message);
                out.push(b'{');
                field(
                    &mut out,
                    "message",
                    &bytes(message.msg.as_deref().unwrap_or("")),
                );
                key(&mut out, "details");
                out.push(b'{');
                field(&mut out, "match", &bytes(&self.match_text(message)));
                field(&mut out, "reference", b"");
                field(
                    &mut out,
                    "ruleId",
                    message.rule_id.as_deref().unwrap_or("0").as_bytes(),
                );
                let (file, line) = rule
                    .and_then(|r| r.source.clone())
                    .map_or((String::new(), 0), |(file, line)| (file.to_string(), line));
                field(&mut out, "file", file.as_bytes());
                field(&mut out, "lineNumber", line.to_string().as_bytes());
                field(
                    &mut out,
                    "data",
                    to_hex_if_needed(&bytes(message.data.as_deref().unwrap_or("")), false)
                        .as_bytes(),
                );
                field(
                    &mut out,
                    "severity",
                    message.severity.unwrap_or(0).to_string().as_bytes(),
                );
                field(
                    &mut out,
                    "ver",
                    &bytes(message.ver.as_deref().unwrap_or("")),
                );
                field(
                    &mut out,
                    "rev",
                    &bytes(message.rev.as_deref().unwrap_or("")),
                );
                key(&mut out, "tags");
                out.push(b'[');
                for (n, tag) in message.tags.iter().enumerate() {
                    if n > 0 {
                        out.push(b',');
                    }
                    string(&mut out, &bytes(tag));
                }
                out.push(b']');
                field(
                    &mut out,
                    "maturity",
                    message.maturity.unwrap_or(0).to_string().as_bytes(),
                );
                field(
                    &mut out,
                    "accuracy",
                    message.accuracy.unwrap_or(0).to_string().as_bytes(),
                );
                out.push(b'}');
                out.push(b'}');
            }
            out.push(b']');
        }
        out.push(b'}');
        out.push(b'}');
        out.push(b'\n');
        out
    }

    /// v3's `toOldAuditLogFormatIndex`: the index line of a concurrent
    /// log's record.
    fn index_line(&self, stamp: &Stamp, status: u16, file: &str, size: usize, md5: &str) -> String {
        let dash = |s: String| if s.is_empty() { "-".to_string() } else { s };
        let header = |name: &str| {
            self.request
                .headers
                .values(name)
                .first()
                .cloned()
                .unwrap_or_default()
        };
        let request = &self.request;
        format!(
            "{} {} - {} \"{} {} HTTP/{}\" {} {} {} \"{}\" {} {} {} 0 {:.6} md5:{}\n",
            dash(self.host_name()),
            dash(request.client_ip.clone()),
            stamp.bracketed(),
            dash(request.method.clone()),
            request.uri_raw,
            self.http_version(),
            status,
            self.response.body.len(),
            dash(header("referer")),
            dash(header("user-agent")),
            request.unique_id,
            dash(header("referer")),
            file,
            size as f64,
            md5
        )
    }
}

/// An id for this host, as v3's `server_id` (the hash of the host name).
fn server_id() -> String {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
        crate::transformations::digest::sha1(host.trim().as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
    .clone()
}
