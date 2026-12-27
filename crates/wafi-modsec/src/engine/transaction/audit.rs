//! The audit log record of a transaction, as v3 writes it
//! (`Transaction::toOldAuditLogFormat`, `toJSON` and
//! `toOldAuditLogFormatIndex` in `src/transaction.cc`, `RuleMessage::log`
//! in `src/rule_message.cc`), handed to the rule set's
//! [`AuditLog`](crate::engine::audit::AuditLog) (#105).

use std::collections::HashSet;

use super::Transaction;
use crate::actions::SanitiseOp;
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

/// What `sanitise*` actions asked this transaction to mask with `*` when
/// writing its audit record.
#[derive(Debug, Default)]
pub(crate) struct AuditSanitise {
    request_headers: HashSet<String>,
    response_headers: HashSet<String>,
    args: HashSet<String>,
    /// Matched raw byte slices with `(keep_head, keep_tail)` unmasked bytes.
    matched_values: Vec<(Vec<u8>, usize, usize)>,
}

impl AuditSanitise {
    fn mask_header_value(&self, request: bool, name: &str, raw: &[u8]) -> Vec<u8> {
        let lower = name.to_ascii_lowercase();
        let targeted = if request {
            self.request_headers.contains(&lower)
        } else {
            self.response_headers.contains(&lower)
        };
        if targeted {
            return vec![b'*'; raw.len().max(1)];
        }
        self.mask_matched_slices(raw)
    }

    fn mask_uri(&self, raw: &[u8]) -> Vec<u8> {
        let mut out = if self.args.is_empty() {
            raw.to_vec()
        } else if let Some(q) = raw.iter().position(|&b| b == b'?') {
            let mut buf = Vec::with_capacity(raw.len());
            buf.extend_from_slice(&raw[..=q]);
            let rest = &raw[q + 1..];
            let (query, frag) = match rest.iter().position(|&b| b == b'#') {
                Some(f) => (&rest[..f], &rest[f..]),
                None => (rest, &[][..]),
            };
            buf.extend_from_slice(&mask_urlencoded_args(query, &self.args));
            buf.extend_from_slice(frag);
            buf
        } else {
            raw.to_vec()
        };
        out = self.mask_matched_slices(&out);
        out
    }

    fn mask_request_body(&self, raw: &[u8], content_type: Option<&str>) -> Vec<u8> {
        let mut out = if self.args.is_empty() {
            raw.to_vec()
        } else {
            let ct = content_type.unwrap_or("").to_ascii_lowercase();
            if ct.contains("json") || raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
                mask_json_args(raw, &self.args)
            } else {
                mask_urlencoded_args(raw, &self.args)
            }
        };
        out = self.mask_matched_slices(&out);
        out
    }

    fn mask_matched_slices(&self, raw: &[u8]) -> Vec<u8> {
        if self.matched_values.is_empty() || raw.is_empty() {
            return raw.to_vec();
        }
        let mut out = raw.to_vec();
        for (needle, keep_head, keep_tail) in &self.matched_values {
            if needle.is_empty() || needle.len() > out.len() {
                continue;
            }
            let nlen = needle.len();
            let (head, tail) = if keep_head.saturating_add(*keep_tail) >= nlen {
                (0, 0)
            } else {
                (*keep_head, *keep_tail)
            };
            let mut i = 0;
            while i + nlen <= out.len() {
                if &out[i..i + nlen] == needle.as_slice() {
                    for b in &mut out[i + head..i + nlen - tail] {
                        *b = b'*';
                    }
                    i += nlen;
                } else {
                    i += 1;
                }
            }
        }
        out
    }
}

/// Mask `name=value` values in a query string or `application/x-www-form-urlencoded` body.
fn mask_urlencoded_args(raw: &[u8], args: &HashSet<String>) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for (idx, part) in raw.split(|&b| b == b'&').enumerate() {
        if idx > 0 {
            out.push(b'&');
        }
        if let Some(eq) = part.iter().position(|&b| b == b'=') {
            let key = &part[..eq];
            let val = &part[eq + 1..];
            let key_str = String::from_utf8_lossy(key);
            if args.contains(key_str.as_ref()) {
                out.extend_from_slice(key);
                out.push(b'=');
                out.resize(out.len() + val.len().max(1), b'*');
            } else {
                out.extend_from_slice(part);
            }
        } else {
            out.extend_from_slice(part);
        }
    }
    out
}

/// Mask `"key": "value"` / `"key": literal` values for targeted keys in JSON bodies.
fn mask_json_args(raw: &[u8], args: &HashSet<String>) -> Vec<u8> {
    let mut out = raw.to_vec();
    let mut i = 0;
    while i < out.len() {
        if out[i] != b'"' {
            i += 1;
            continue;
        }
        let key_start = i + 1;
        let Some(key_end) = find_json_string_end(&out, key_start) else {
            break;
        };
        let key = String::from_utf8_lossy(&out[key_start..key_end]).into_owned();
        let mut j = key_end + 1;
        while j < out.len() && out[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < out.len() && out[j] == b':' {
            j += 1;
            while j < out.len() && out[j].is_ascii_whitespace() {
                j += 1;
            }
            if args.contains(&key) && j < out.len() {
                if out[j] == b'"' {
                    if let Some(val_end) = find_json_string_end(&out, j + 1) {
                        for b in &mut out[j + 1..val_end] {
                            *b = b'*';
                        }
                        i = val_end + 1;
                        continue;
                    }
                } else if !matches!(out[j], b'{' | b'[') {
                    let val_start = j;
                    while j < out.len()
                        && !matches!(out[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                    {
                        j += 1;
                    }
                    for b in &mut out[val_start..j] {
                        *b = b'*';
                    }
                    i = j;
                    continue;
                }
            }
        }
        i = key_end + 1;
    }
    out
}

fn find_json_string_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[i] == b'\\' {
            escaped = true;
        } else if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Escape an unquoted space-delimited field for the concurrent audit index
/// line so whitespace, quotes, backslashes, control chars, or non-ASCII bytes
/// can never shift column offsets or inject extra lines.
fn escape_index_token(text: &str) -> String {
    let raw = bytes(text);
    if raw.is_empty() {
        return "-".to_string();
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_ref() {
        if b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\' {
            use std::fmt::Write;
            let _ = write!(out, "\\x{b:02x}");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Escape a double-quoted field (`"user-agent"`) for the concurrent audit index
/// line so quotes, backslashes, CR/LF, and control chars cannot break quoting
/// or inject lines.
fn escape_index_quoted(text: &str) -> String {
    let raw = bytes(text);
    if raw.is_empty() {
        return "-".to_string();
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_ref() {
        if !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\' {
            use std::fmt::Write;
            let _ = write!(out, "\\x{b:02x}");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

impl Transaction {
    /// Record `sanitise*` actions from a rule that just matched.
    pub(super) fn record_sanitise(&mut self, ops: &[SanitiseOp]) {
        let sanitise = self.sanitise.get_or_insert_with(Default::default);
        for op in ops {
            match op {
                SanitiseOp::RequestHeader(name) => {
                    sanitise.request_headers.insert(name.to_ascii_lowercase());
                }
                SanitiseOp::ResponseHeader(name) => {
                    sanitise.response_headers.insert(name.to_ascii_lowercase());
                }
                SanitiseOp::Arg(name) => {
                    sanitise.args.insert(name.clone());
                }
                SanitiseOp::Matched => {
                    for (var_name, value) in &self.matched_vars {
                        if let Some(hdr) = var_name.strip_prefix("REQUEST_HEADERS:") {
                            sanitise.request_headers.insert(hdr.to_ascii_lowercase());
                        } else if let Some(hdr) = var_name.strip_prefix("RESPONSE_HEADERS:") {
                            sanitise.response_headers.insert(hdr.to_ascii_lowercase());
                        } else if let Some(arg) = var_name
                            .strip_prefix("ARGS:")
                            .or_else(|| var_name.strip_prefix("ARGS_GET:"))
                            .or_else(|| var_name.strip_prefix("ARGS_POST:"))
                        {
                            sanitise.args.insert(arg.to_string());
                        }
                        let raw = bytes(value).into_owned();
                        if !raw.is_empty() {
                            sanitise.matched_values.push((raw, 0, 0));
                        }
                    }
                }
                SanitiseOp::MatchedBytes(first, last) => {
                    for (_, value) in &self.matched_vars {
                        let raw = bytes(value).into_owned();
                        if !raw.is_empty() {
                            sanitise.matched_values.push((raw, *first, *last));
                        }
                    }
                }
            }
        }
    }

    fn audit_uri(&self) -> Vec<u8> {
        let raw = bytes(&self.request.uri_raw);
        match &self.sanitise {
            Some(s) => s.mask_uri(&raw),
            None => raw.into_owned(),
        }
    }

    fn audit_header_value(&self, request: bool, name: &str, value: &str) -> Vec<u8> {
        let raw = bytes(value);
        match &self.sanitise {
            Some(s) => s.mask_header_value(request, name, &raw),
            None => raw.into_owned(),
        }
    }

    fn audit_request_body(&self) -> Vec<u8> {
        match &self.sanitise {
            Some(s) => {
                let ct = self
                    .request
                    .headers
                    .values("content-type")
                    .first()
                    .map(String::as_str);
                s.mask_request_body(&self.request.body, ct)
            }
            None => self.request.body.clone(),
        }
    }

    fn audit_response_body(&self) -> Vec<u8> {
        match &self.sanitise {
            Some(s) => s.mask_matched_slices(&self.response.body),
            None => self.response.body.clone(),
        }
    }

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
            first.extend_from_slice(&self.audit_uri());
            first.extend_from_slice(format!(" HTTP/{}", self.http_version()).as_bytes());
            line(&mut out, &first);
            for (name, value) in self.sent_headers(true) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&self.audit_header_value(true, name, value));
                line(&mut out, &text);
            }
            line(&mut out, b"");
        }
        if has('C') && !request.body.is_empty() {
            header(&mut out, 'C');
            line(&mut out, &self.audit_request_body());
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
                to_hex_if_needed(&self.audit_response_body(), false).as_bytes(),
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
                text.extend_from_slice(&self.audit_header_value(false, name, value));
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
        field(&mut out, "uri", &self.audit_uri());
        if has('C') {
            field(
                &mut out,
                "body",
                to_hex_if_needed(&self.audit_request_body(), false).as_bytes(),
            );
        }
        if has('B') {
            key(&mut out, "headers");
            out.push(b'{');
            for (name, value) in self.sent_headers(true) {
                key(&mut out, &to_hex_if_needed(&bytes(name), false));
                let val = self.audit_header_value(true, name, value);
                string(&mut out, to_hex_if_needed(&val, false).as_bytes());
            }
            out.push(b'}');
        }
        out.push(b'}');
        key(&mut out, "response");
        out.push(b'{');
        if has('E') {
            field(&mut out, "body", &self.audit_response_body());
        }
        key(&mut out, "http_code");
        out.extend_from_slice(status.to_string().as_bytes());
        if has('F') {
            key(&mut out, "headers");
            out.push(b'{');
            for (name, value) in self.sent_headers(false) {
                key(&mut out, &String::from_utf8_lossy(&bytes(name)));
                let val = self.audit_header_value(false, name, value);
                string(&mut out, &val);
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
    /// log's record. Every request-derived field is escaped so whitespace,
    /// quotes, backslashes, or control characters cannot inject forged lines
    /// or shift column positions for `mlogc` / index parsers.
    fn index_line(&self, stamp: &Stamp, status: u16, file: &str, size: usize, md5: &str) -> String {
        let header = |name: &str| {
            let raw = self
                .request
                .headers
                .values(name)
                .first()
                .cloned()
                .unwrap_or_default();
            if raw.is_empty() {
                raw
            } else {
                String::from_utf8_lossy(&self.audit_header_value(true, name, &raw)).into_owned()
            }
        };
        let uri = String::from_utf8_lossy(&self.audit_uri()).into_owned();
        let referer = escape_index_token(&header("referer"));
        let request = &self.request;
        format!(
            "{} {} - {} \"{} {} HTTP/{}\" {} {} {} \"{}\" {} {} {} 0 {:.6} md5:{}\n",
            escape_index_token(&self.host_name()),
            escape_index_token(&request.client_ip),
            stamp.bracketed(),
            escape_index_token(&request.method),
            escape_index_token(&uri),
            escape_index_token(self.http_version()),
            status,
            self.response.body.len(),
            referer,
            escape_index_quoted(&header("user-agent")),
            escape_index_token(&request.unique_id),
            referer,
            escape_index_token(file),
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
