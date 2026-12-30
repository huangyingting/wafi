//! The audit log record of a transaction, as v3 writes it
//! (`Transaction::toOldAuditLogFormat`, `toJSON` and
//! `toOldAuditLogFormatIndex` in `src/transaction.cc`, `RuleMessage::log`
//! in `src/rule_message.cc`), handed to the rule set's
//! [`AuditLog`](crate::engine::audit::AuditLog) (#105).

mod redact;
mod structured;

pub(crate) use redact::AuditSanitise;
use redact::{
    cookie_matches_sanitise, insert_empty_placeholders, mask_needle_in_bytes, same_key_or_php,
    xml_xpath_to_arg_key, SanitiseArgMatcher,
};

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
        OperatorName::DetectSqli2 => "DetectSQLi2".into(),
        OperatorName::DetectXss2 => "DetectXSS2".into(),
        OperatorName::DetectLookup => "DetectLookup".into(),
        OperatorName::DetectPath => "DetectPath".into(),
        OperatorName::DetectRce => "DetectRCE".into(),
        OperatorName::DetectSsti => "DetectSSTI".into(),
        OperatorName::DetectNosql => "DetectNoSQL".into(),
        OperatorName::DetectSsrf => "DetectSSRF".into(),
        OperatorName::DetectXxe => "DetectXXE".into(),
        OperatorName::DetectDeser => "DetectDeser".into(),
        OperatorName::DetectLdap => "DetectLDAP".into(),
        OperatorName::DetectXpath => "DetectXPath".into(),
        OperatorName::DetectCode => "DetectCode".into(),
        OperatorName::DetectSemantic => "DetectSemantic".into(),
        OperatorName::DetectResponseLeak => "DetectResponseLeak".into(),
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

/// Neutralize CR, LF, NUL, and control characters on a single native audit log
/// line (Parts A, B, F) so attacker-controlled values can never forge new
/// headers or section boundary markers (`--<boundary>-X--`).
fn escape_native_line(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for &b in raw {
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            use std::fmt::Write;
            let mut tmp = String::with_capacity(4);
            let _ = write!(tmp, "\\x{b:02x}");
            out.extend_from_slice(tmp.as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// Escape an unquoted space-delimited field for the concurrent audit index line.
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

/// Escape a double-quoted field (`"user-agent"`) for the concurrent audit index line.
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
    /// Collect raw pre-transformation values for a matched variable name so
    /// `sanitiseMatched` and `sanitiseMatchedBytes` still redact the original
    /// wire value when structural transforms ran.
    fn raw_values_for_var(&self, var_name: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut push_non_empty = |v: &str| {
            let raw = bytes(v).into_owned();
            if !raw.is_empty() {
                out.push(raw);
            }
        };
        let (prefix, key) = match var_name.split_once(':') {
            Some((p, k)) => (p.to_ascii_uppercase(), Some(k)),
            None => (var_name.to_ascii_uppercase(), None),
        };
        match (prefix.as_str(), key) {
            ("REQUEST_HEADERS", Some(k)) => {
                for v in self.request.headers.values(&k.to_ascii_lowercase()) {
                    push_non_empty(v);
                }
            }
            ("RESPONSE_HEADERS", Some(k)) => {
                for v in self.response.headers.values(&k.to_ascii_lowercase()) {
                    push_non_empty(v);
                }
            }
            ("ARGS", Some(k)) => {
                for (ak, av) in self
                    .request
                    .args_get
                    .iter()
                    .chain(self.request.args_post.iter())
                    .chain(self.request.args_path.iter())
                {
                    if same_key_or_php(ak, k) {
                        push_non_empty(av);
                    }
                }
            }
            ("ARGS_GET", Some(k)) => {
                for (ak, av) in self.request.args_get.iter() {
                    if same_key_or_php(ak, k) {
                        push_non_empty(av);
                    }
                }
            }
            ("ARGS_POST", Some(k)) => {
                for (ak, av) in self.request.args_post.iter() {
                    if same_key_or_php(ak, k) {
                        push_non_empty(av);
                    }
                }
            }
            ("ARGS_PATH", Some(k)) => {
                for (ak, av) in self.request.args_path.iter() {
                    if same_key_or_php(ak, k) {
                        push_non_empty(av);
                    }
                }
            }
            ("XML" | "REQUEST_XML", Some(k)) => {
                let target = xml_xpath_to_arg_key(k);
                for (xk, xv) in self.request.xml.iter() {
                    if crate::variables::same_key(xk, &target) {
                        push_non_empty(xv);
                    }
                }
            }
            ("RESPONSE_ARGS", Some(k)) => {
                if let Some(proc) = self.response.processor.as_deref() {
                    for (ak, av) in proc.args.iter() {
                        if same_key_or_php(ak, k) {
                            push_non_empty(av);
                        }
                    }
                }
            }
            ("RESPONSE_XML", Some(k)) => {
                if let Some(proc) = self.response.processor.as_deref() {
                    let target = xml_xpath_to_arg_key(k);
                    for (xk, xv) in proc.xml.iter() {
                        if crate::variables::same_key(xk, &target) {
                            push_non_empty(xv);
                        }
                    }
                }
            }
            ("REQUEST_COOKIES", Some(k)) => {
                for (ck, cv) in self.request.cookies.iter() {
                    if same_key_or_php(ck, k) {
                        push_non_empty(cv);
                    }
                }
            }
            ("REQUEST_URI" | "REQUEST_URI_RAW", None) => push_non_empty(&self.request.uri_raw),
            ("QUERY_STRING", None) => push_non_empty(&self.request.query_string),
            ("REQUEST_BODY", None) if !self.request.body.is_empty() => {
                out.push(self.request.body.clone());
            }
            ("RESPONSE_BODY", None) if !self.response.body.is_empty() => {
                out.push(self.response.body.clone());
            }
            _ => {}
        }
        out
    }

    /// Record `sanitise*` actions from a rule that just matched.
    pub(super) fn record_sanitise(&mut self, ops: &[SanitiseOp]) {
        let mut raw_matched: Vec<(Vec<u8>, usize, usize)> = Vec::new();
        for op in ops {
            let keep = match op {
                SanitiseOp::Matched => Some((0, 0)),
                SanitiseOp::MatchedBytes(first, last) => Some((*first, *last)),
                _ => None,
            };
            if let Some((first, last)) = keep {
                for (var_name, value) in
                    crate::engine::text::MatchedVars::new(&self.matched_vars, &self.texts).iter()
                {
                    let post = bytes(value).into_owned();
                    if !post.is_empty() {
                        raw_matched.push((post, first, last));
                    }
                    for raw in self.raw_values_for_var(var_name) {
                        raw_matched.push((raw, first, last));
                    }
                }
            }
        }
        let sanitise = self.sanitise.get_or_insert_with(Default::default);
        for op in ops {
            match op {
                SanitiseOp::RequestHeader(name) => {
                    sanitise.insert_request_header(name);
                }
                SanitiseOp::ResponseHeader(name) => {
                    sanitise.insert_response_header(name);
                }
                SanitiseOp::Arg(name) => {
                    sanitise.insert_arg(name);
                }
                SanitiseOp::Matched => {
                    for (var_name, _) in
                        crate::engine::text::MatchedVars::new(&self.matched_vars, &self.texts)
                            .iter()
                    {
                        sanitise.record_matched_var(var_name);
                    }
                }
                SanitiseOp::MatchedBytes(_, _) => {}
            }
        }
        for (needle, first, last) in raw_matched {
            sanitise.push_matched_value(needle, first, last);
        }
    }

    fn audit_arg_separator(&self) -> u8 {
        self.request.limits.argument_separator.unwrap_or(b'&')
    }

    fn audit_content_types(&self) -> &[String] {
        self.request.headers.values("content-type")
    }

    fn audit_uri(&self) -> Vec<u8> {
        let raw = bytes(&self.request.uri_raw);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let mut out = raw.to_vec();
        let empty_positions = s.mask_uri_in_place(&raw, &mut out, self.audit_arg_separator());
        if !s.args().is_empty() && self.request.args_path.iter().next().is_some() {
            let matcher = SanitiseArgMatcher::new(s.args());
            for (k, v) in self.request.args_path.iter() {
                if matcher.matches(k) {
                    let val = bytes(v);
                    if !val.is_empty() {
                        mask_needle_in_bytes(&raw, &mut out, &val, 0, 0);
                    }
                }
            }
        }
        insert_empty_placeholders(out, &empty_positions)
    }

    fn audit_path(&self) -> Vec<u8> {
        let raw = bytes(&self.request.path);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let mut out = raw.to_vec();
        s.mask_matched_slices_in_place(&raw, &mut out);
        if !s.args().is_empty() && self.request.args_path.iter().next().is_some() {
            let matcher = SanitiseArgMatcher::new(s.args());
            for (k, v) in self.request.args_path.iter() {
                if matcher.matches(k) {
                    let val = bytes(v);
                    if !val.is_empty() {
                        mask_needle_in_bytes(&raw, &mut out, &val, 0, 0);
                    }
                }
            }
        }
        out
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
            Some(s) => s.mask_request_body(
                &self.request,
                &self.request.body,
                self.audit_content_types(),
                self.audit_arg_separator(),
            ),
            None => self.request.body.clone(),
        }
    }

    fn audit_response_processor(&self) -> &str {
        self.response
            .processor
            .as_deref()
            .map_or("", |p| p.name.as_str())
    }

    fn audit_response_content_types(&self) -> &[String] {
        self.response.headers.values("content-type")
    }

    fn audit_response_body(&self) -> Vec<u8> {
        match &self.sanitise {
            Some(s) => s.mask_response_body(
                &self.response,
                &self.response.body,
                self.audit_response_processor(),
                self.audit_response_content_types(),
            ),
            None => self.response.body.clone(),
        }
    }

    /// Collect concrete secret values of any header, argument, XML node, or
    /// cookie targeted by `sanitise*` actions on this transaction, longest
    /// first, so rule messages (`msg`, `logdata`, `match`) never leak them.
    fn targeted_secret_values(&self) -> Vec<Vec<u8>> {
        let Some(s) = &self.sanitise else {
            return Vec::new();
        };
        let mut secrets: Vec<Vec<u8>> = Vec::new();
        for hdr in s.request_headers() {
            for val in self.request.headers.values(hdr) {
                let raw = bytes(val).into_owned();
                if !raw.is_empty() {
                    secrets.push(raw);
                }
            }
        }
        for hdr in s.response_headers() {
            for val in self.response.headers.values(hdr) {
                let raw = bytes(val).into_owned();
                if !raw.is_empty() {
                    secrets.push(raw);
                }
            }
        }
        if !s.args().is_empty() {
            let matcher = SanitiseArgMatcher::new(s.args());
            for (k, v) in self
                .request
                .args_get
                .iter()
                .chain(self.request.args_post.iter())
                .chain(self.request.args_path.iter())
                .chain(self.request.xml.iter())
            {
                if matcher.matches(k) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        secrets.push(raw);
                    }
                }
            }
        }
        if !s.response_args().is_empty() {
            if let Some(proc) = self.response.processor.as_deref() {
                let matcher = SanitiseArgMatcher::new(s.response_args());
                for (k, v) in proc.args.iter().chain(proc.xml.iter()) {
                    if matcher.matches(k) {
                        let raw = bytes(v).into_owned();
                        if !raw.is_empty() {
                            secrets.push(raw);
                        }
                    }
                }
            }
        }
        if !s.cookies().is_empty() {
            for (k, v) in self.request.cookies.iter() {
                if cookie_matches_sanitise(k, s.cookies()) {
                    let raw = bytes(v).into_owned();
                    if !raw.is_empty() {
                        secrets.push(raw);
                    }
                }
            }
        }
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        secrets
    }

    fn redact_audit_text(&self, text: &str, exact_var: Option<&str>) -> Vec<u8> {
        let raw = bytes(text);
        let Some(s) = &self.sanitise else {
            return raw.into_owned();
        };
        let (mut out, empty_positions) = if let Some(var) = exact_var {
            s.mask_variable_value_in_place(
                var,
                &raw,
                &self.request,
                self.audit_content_types(),
                self.audit_arg_separator(),
                &self.response,
                self.audit_response_processor(),
                self.audit_response_content_types(),
            )
        } else {
            (s.mask_matched_slices(&raw), Vec::new())
        };
        if out.len() == raw.len() {
            for secret in self.targeted_secret_values() {
                if raw.eq_ignore_ascii_case(&secret) || out.eq_ignore_ascii_case(&secret) {
                    return vec![b'*'; out.len().max(1)];
                }
                if secret.len() >= 3 {
                    mask_needle_in_bytes(&raw, &mut out, &secret, 0, 0);
                }
            }
        }
        insert_empty_placeholders(out, &empty_positions)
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

    fn returned_status(&self) -> u16 {
        match self.response.status {
            0 => self.intervention.as_ref().map_or(200, |i| i.status),
            status => status,
        }
    }

    fn http_version(&self) -> &str {
        let protocol = self.request.protocol.as_str();
        protocol.strip_prefix("HTTP/").unwrap_or(protocol)
    }

    fn host_name(&self) -> String {
        let raw = self
            .request
            .headers
            .values("host")
            .first()
            .cloned()
            .unwrap_or_default();
        if raw.is_empty() {
            raw
        } else {
            String::from_utf8_lossy(&self.audit_header_value(true, "host", &raw)).into_owned()
        }
    }

    fn rule_of(&self, message: &RuleMessage) -> Option<&CompiledRule> {
        let (phase, index) = message.rule_at.0?;
        self.ruleset.rules_for_phase(phase).get(index)
    }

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
        let (raw_key, raw_value) =
            matched.map_or(("", ""), |d| (d.variable.as_str(), d.value.as_str()));
        let key = escape_quotes(&to_hex_if_needed(&bytes(raw_key), false));
        let masked_value = self.redact_audit_text(
            raw_value,
            if raw_key.is_empty() {
                None
            } else {
                Some(raw_key)
            },
        );
        let value = escape_quotes(&String::from_utf8_lossy(&limit_to(
            100,
            to_hex_if_needed(&masked_value, false).as_bytes(),
        )));
        let param = String::from_utf8_lossy(&limit_to(200, rule.operator_spec.argument.as_bytes()))
            .into_owned();
        format!(
            "Matched \"Operator `{}' with parameter `{param}' against variable `{key}' (Value: `{value}' )",
            operator_name(rule.operator_spec.name)
        )
    }

    fn redacted_message_log_line(&self, message: &RuleMessage) -> String {
        if self.sanitise.is_none() {
            return message.log_line();
        }
        let mut copy = message.clone();
        if let Some(msg) = &message.msg {
            let redacted = self.redact_audit_text(msg, None);
            copy.msg = Some(crate::bytes::text(&redacted));
        }
        if let Some(data) = &message.data {
            let redacted = self.redact_audit_text(data, None);
            copy.data = Some(crate::bytes::text(&redacted));
        }
        copy.log_line()
    }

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
        line.push_str(&self.redacted_message_log_line(message));
        let uri = String::from_utf8_lossy(&limit_to(200, &self.audit_path())).into_owned();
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
        let prefix = audit.prefix.as_bytes();
        let append_line = |buf: &mut Vec<u8>, text: &[u8]| {
            buf.extend_from_slice(prefix);
            buf.extend_from_slice(text);
            buf.push(b'\n');
        };
        let append_safe_line = |buf: &mut Vec<u8>, text: &[u8]| {
            append_line(buf, &escape_native_line(text));
        };

        let mut sections: Vec<(char, Vec<u8>)> = Vec::with_capacity(11);
        let request = &self.request;
        {
            let mut body = Vec::new();
            append_safe_line(
                &mut body,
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
            sections.push(('A', body));
        }
        if has('B') {
            let mut body = Vec::new();
            let method = if request.method.is_empty() {
                "-"
            } else {
                request.method.as_str()
            };
            let mut first = method.as_bytes().to_vec();
            first.push(b' ');
            first.extend_from_slice(&self.audit_uri());
            first.extend_from_slice(format!(" HTTP/{}", self.http_version()).as_bytes());
            append_safe_line(&mut body, &first);
            for (name, value) in self.sent_headers(true) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&self.audit_header_value(true, name, value));
                append_safe_line(&mut body, &text);
            }
            append_line(&mut body, b"");
            sections.push(('B', body));
        }
        if has('C') && !request.body.is_empty() {
            let mut body = Vec::new();
            append_line(
                &mut body,
                to_hex_if_needed(&self.audit_request_body(), false).as_bytes(),
            );
            append_line(&mut body, b"");
            sections.push(('C', body));
        }
        if has('D') {
            let mut body = Vec::new();
            append_line(&mut body, b"");
            sections.push(('D', body));
        }
        if has('E') && !self.response.body.is_empty() {
            let mut body = Vec::new();
            append_line(
                &mut body,
                to_hex_if_needed(&self.audit_response_body(), false).as_bytes(),
            );
            append_line(&mut body, b"");
            sections.push(('E', body));
        }
        if has('F') {
            let mut body = Vec::new();
            append_safe_line(
                &mut body,
                format!("HTTP/{} {status}", self.http_version()).as_bytes(),
            );
            for (name, value) in self.sent_headers(false) {
                let mut text = bytes(name).into_owned();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&self.audit_header_value(false, name, value));
                append_safe_line(&mut body, &text);
            }
            append_line(&mut body, b"");
            sections.push(('F', body));
        } else if let Some((_, last)) = sections.last_mut() {
            append_line(last, b"");
        }
        if has('G') {
            sections.push(('G', vec![b'\n']));
        }
        if has('H') {
            let mut body = Vec::new();
            for message in messages {
                append_line(&mut body, self.message_line(message, status).as_bytes());
            }
            append_line(&mut body, b"");
            sections.push(('H', body));
        }
        for part in ['I', 'J', 'K'] {
            if has(part) {
                let mut body = Vec::new();
                append_line(&mut body, b"");
                sections.push((part, body));
            }
        }

        // Generate a CSPRNG boundary guaranteed not to collide with any byte
        // sequence inside the serialized record sections.
        let boundary = loop {
            let candidate = wafi_common::rand::csprng_alnum(8);
            let needle = candidate.as_bytes();
            if sections
                .iter()
                .all(|(_, body)| wafi_common::find::sub(body, needle).is_none())
            {
                break candidate;
            }
        };
        let trailer = format!("-{boundary}--");
        let mut out = Vec::with_capacity(4096);
        for (part, body) in sections {
            out.extend_from_slice(prefix);
            out.extend_from_slice(format!("--{trailer}-{part}--\n").as_bytes());
            out.extend_from_slice(&body);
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
                let redacted_msg =
                    self.redact_audit_text(message.msg.as_deref().unwrap_or(""), None);
                field(&mut out, "message", &redacted_msg);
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
                let redacted_data =
                    self.redact_audit_text(message.data.as_deref().unwrap_or(""), None);
                field(
                    &mut out,
                    "data",
                    to_hex_if_needed(&redacted_data, false).as_bytes(),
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
