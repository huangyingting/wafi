//! Input (request / prompt / tool-argument) inspection and redaction.

use std::collections::HashMap;

use wafi_common::json::Value;

use super::content_safety;
use super::cross_scan::{CrossAllowance, Cut, scan_cross_segment_spans};
use super::detectors::{self, Finding};
use super::encoded;
use super::injection_model::{self, Verdict};
use super::join::Join;
use super::place::{On, Unread, placed};
use super::schema::*;
use super::{Blocked, LlmGuard, Mode, Report, unescape_json_with_map};

/// The window budget for what joins add to their texts, in budgets of the
/// texts themselves: up to three joins repeat them, their pieces overlapping.
const JOIN_BUDGET: usize = 4;

/// What the checks that read a request leave to those that judge it.
struct Read {
    report: Report,
    /// The texts, and the joins of them, for the model.
    model_texts: Vec<String>,
    /// Tool results, for a model of their own.
    tool_texts: Vec<String>,
    joins: Vec<Join>,
    tool_joins: Vec<Join>,
    /// Joins of a message's parts among them, which are no texts of their own.
    part_joins: usize,
    /// What was decoded out of the texts.
    encoded: Vec<String>,
    tool_encoded: Vec<String>,
    /// For Content Safety.
    user_texts: Vec<String>,
    documents: Vec<String>,
}

impl LlmGuard {
    pub(super) fn has_input_guards(&self) -> bool {
        !self.input.is_empty()
            || self.injection != Mode::Off
            || self.injection_model.is_some()
            || self
                .content_safety
                .as_ref()
                .is_some_and(|c| c.config.prompt_shields != Mode::Off || c.config.harm != Mode::Off)
    }

    /// Whether some input check redacts or blocks. Content the checks cannot
    /// read is then refused; when every check only detects, it is recorded
    /// and passed on.
    pub(super) fn enforces_on_input(&self) -> bool {
        let enforces = |mode| matches!(mode, Mode::Redact | Mode::Block);
        self.input.detectors.iter().any(|&(_, mode)| enforces(mode))
            || enforces(self.injection)
            || self
                .injection_model
                .as_ref()
                .is_some_and(|m| enforces(m.config.mode))
            || self
                .content_safety
                .as_ref()
                .is_some_and(|c| enforces(c.config.prompt_shields) || enforces(c.config.harm))
    }

    /// Record content the input checks cannot read, and refuse it when one of
    /// them enforces.
    fn uninspectable(
        &self,
        report: &mut Report,
        kind: &str,
        reason: impl Into<String>,
    ) -> Result<(), Blocked> {
        if !self.enforces_on_input() {
            report.add(Mode::Detect, kind);
            return Ok(());
        }
        report.add(Mode::Block, kind);
        Err(Blocked {
            status: 400,
            reason: reason.into(),
            report: report.clone(),
        })
    }

    fn scan_and_redact_text(
        &self,
        text: &mut String,
        report: &mut Report,
        blocked: &mut Option<String>,
    ) {
        let findings = self.input.scan(text);
        for (f, mode) in &findings {
            report.add(*mode, &f.kind);
            if *mode == Mode::Block {
                blocked.get_or_insert_with(|| format!("{} in the prompt", f.kind));
            }
        }
        let redactions: Vec<Finding> = findings
            .into_iter()
            .filter(|(_, m)| *m == Mode::Redact)
            .map(|(f, _)| f)
            .collect();
        if !redactions.is_empty() {
            *text = detectors::redact(text, &redactions);
        }
        if self.injection != Mode::Off {
            for name in self.injections.check(text) {
                report.add(self.injection, &format!("injection:{name}"));
                if self.injection == Mode::Block {
                    blocked.get_or_insert_with(|| "prompt injection".into());
                }
            }
        }
    }

    fn scan_readonly_text(&self, text: &str, report: &mut Report, blocked: &mut Option<String>) {
        for (f, mode) in self.input.scan(text) {
            match mode {
                Mode::Block | Mode::Redact => {
                    // Cross-field / cross-turn findings on a synthetic joined
                    // buffer cannot be redacted in place: fail closed rather
                    // than silently forwarding unredacted secrets or PII.
                    report.add(Mode::Block, &f.kind);
                    blocked.get_or_insert_with(|| format!("{} in the prompt", f.kind));
                }
                other => {
                    report.add(other, &f.kind);
                }
            }
        }
        if self.injection != Mode::Off {
            for name in self.injections.check(text) {
                report.add(self.injection, &format!("injection:{name}"));
                if self.injection == Mode::Block {
                    blocked.get_or_insert_with(|| "prompt injection".into());
                }
            }
        }
    }

    /// Scan and redact a slice of text fragments joined by `sep`, mapping any
    /// cross-boundary `Mode::Redact` findings back onto each contributing
    /// fragment in place so secrets/PII split across content parts cannot
    /// escape redaction or blocking.
    fn scan_and_redact_joined_parts(
        &self,
        parts: &mut [&mut String],
        sep: &str,
        report: &mut Report,
        blocked: &mut Option<String>,
    ) {
        let mut joined = String::new();
        let mut spans: Vec<(usize, usize)> = Vec::with_capacity(parts.len());
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 && !sep.is_empty() {
                joined.push_str(sep);
            }
            let start = joined.len();
            joined.push_str(part);
            let end = joined.len();
            spans.push((start, end));
        }

        let findings = self.input.scan(&joined);
        for (f, mode) in &findings {
            report.add(*mode, &f.kind);
            if *mode == Mode::Block {
                blocked.get_or_insert_with(|| format!("{} in the prompt", f.kind));
            }
        }
        let redactions: Vec<Finding> = findings
            .into_iter()
            .filter(|(_, m)| *m == Mode::Redact)
            .map(|(f, _)| f)
            .collect();
        if !redactions.is_empty() {
            for (part, (ps, pe)) in parts.iter_mut().zip(spans.iter().copied()) {
                let mut local_edits: Vec<(usize, usize, String)> = Vec::new();
                for f in &redactions {
                    if f.start < pe && f.end > ps {
                        let ls = f.start.max(ps) - ps;
                        let le = f.end.min(pe) - ps;
                        let replacement = if f.start >= ps {
                            format!("[REDACTED:{}]", f.kind)
                        } else {
                            String::new()
                        };
                        local_edits.push((ls, le, replacement));
                    }
                }
                if !local_edits.is_empty() {
                    let mut out = String::with_capacity(part.len());
                    let mut at = 0;
                    for (ls, le, repl) in local_edits {
                        out.push_str(&part[at..ls]);
                        out.push_str(&repl);
                        at = le;
                    }
                    out.push_str(&part[at..]);
                    **part = out;
                }
            }
        }

        if self.injection != Mode::Off {
            for name in self.injections.check(&joined) {
                report.add(self.injection, &format!("injection:{name}"));
                if self.injection == Mode::Block {
                    blocked.get_or_insert_with(|| "prompt injection".into());
                }
            }
        }
    }

    /// Scan and redact a multi-part text sequence (`messages[].content` array
    /// or `prediction.content` array), checking both direct concatenation
    /// (catches subword/character splits) and space-separated joining (catches
    /// word-level splits without whitespace). Returns the concatenation and,
    /// where it differs, the spaced join.
    fn inspect_text_parts(
        &self,
        parts: &mut [&mut String],
        report: &mut Report,
        blocked: &mut Option<String>,
    ) -> (String, Option<Join>) {
        if parts.is_empty() {
            return (String::new(), None);
        }
        if parts.len() == 1 {
            self.scan_and_redact_text(parts[0], report, blocked);
            return (parts[0].clone(), None);
        }
        self.scan_and_redact_joined_parts(parts, "", report, blocked);
        let concat_mid: String = parts.iter().map(|p| p.as_str()).collect();
        let spaced_mid: String = parts
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        if spaced_mid != concat_mid {
            self.scan_and_redact_joined_parts(parts, " ", report, blocked);
        }
        let concat: String = parts.iter().map(|p| p.as_str()).collect();
        let texts: Vec<&str> = parts.iter().map(|p| p.as_str()).collect();
        let spaced = Join::new(&texts, " ");
        let extra = (!spaced.whole.is_empty() && spaced.whole != concat).then_some(spaced);
        (concat, extra)
    }

    /// Recursively inspect (and redact) EVERY object key and string value in a
    /// JSON subtree (`tools`, `functions`, `response_format`, `tool_choice`,
    /// `prediction`, or arbitrary extra request fields), collecting non-
    /// boilerplate strings for aggregated ML / Content Safety inspection.
    fn inspect_json_tree(
        &self,
        value: &mut Value,
        report: &mut Report,
        blocked: &mut Option<String>,
        collected: &mut Vec<String>,
        skip_structural: bool,
    ) {
        match value {
            Value::String(s) => {
                self.scan_and_redact_text(s, report, blocked);
                if !s.is_empty() && !(skip_structural && is_structural_schema_value(s)) {
                    collected.push(s.clone());
                }
            }
            Value::Number(n) => {
                let mut num_str = n.to_string();
                if num_str.len() >= 8 {
                    let orig = num_str.clone();
                    self.scan_and_redact_text(&mut num_str, report, blocked);
                    if num_str != orig {
                        *value = Value::String(num_str.clone());
                    }
                }
                if !num_str.is_empty() {
                    collected.push(num_str);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.inspect_json_tree(item, report, blocked, collected, skip_structural);
                }
            }
            Value::Object(map) => {
                let mut renames: Vec<(String, String)> = Vec::new();
                for k in map.keys() {
                    let mut key_copy = k.clone();
                    self.scan_and_redact_text(&mut key_copy, report, blocked);
                    if !key_copy.is_empty()
                        && !(skip_structural && is_structural_schema_key(&key_copy))
                    {
                        collected.push(key_copy.clone());
                    }
                    if key_copy != *k {
                        renames.push((k.clone(), key_copy));
                    }
                }
                for (old_k, new_k) in renames {
                    if let Some(v) = map.remove(&old_k) {
                        map.insert(new_k, v);
                    }
                }
                for (k, v) in map.iter_mut() {
                    self.inspect_json_tree(v, report, blocked, collected, skip_structural);
                    if matches!(k.as_str(), "arguments" | "input")
                        && let Value::String(s) = v
                        && (s.contains('\\')
                            || s.trim_start().starts_with('{')
                            || s.trim_start().starts_with('['))
                    {
                        self.inspect_escaped_tool_arguments_input(s, report, blocked, collected);
                    }
                }
            }
            _ => {}
        }
    }

    /// Inspect JSON-escaped `tool_calls[].function.arguments` /
    /// `function_call.arguments` strings on requests so `\uXXXX` or `\/`
    /// escapes cannot smuggle secrets, PII, or prompt injections past input
    /// guards while downstream `JSON.parse()` restores them.
    fn inspect_escaped_tool_arguments_input(
        &self,
        raw: &mut String,
        report: &mut Report,
        blocked: &mut Option<String>,
        collected: &mut Vec<String>,
    ) {
        if let Ok(mut parsed) = wafi_common::json::from_str::<Value>(raw) {
            let before = parsed.clone();
            self.inspect_json_tree(&mut parsed, report, blocked, collected, false);
            if parsed != before {
                match wafi_common::json::to_string(&parsed) {
                    Ok(serialized) => *raw = serialized,
                    Err(_) => {
                        report.add(Mode::Block, "tool_arguments_serialization_failed");
                        if blocked.is_none() {
                            *blocked = Some("tool_arguments_serialization_failed".into());
                        }
                    }
                }
            }
            return;
        }
        let (unescaped, _) = unescape_json_with_map(raw);
        let findings = self.input.scan(&unescaped);
        for (f, mode) in findings {
            match mode {
                Mode::Block | Mode::Redact => {
                    report.add(Mode::Block, &f.kind);
                    if blocked.is_none() {
                        *blocked = Some(f.kind);
                    }
                }
                Mode::Detect => report.add(Mode::Detect, &f.kind),
                Mode::Off => {}
            }
        }
        if !unescaped.is_empty() {
            collected.push(unescaped);
        }
    }

    /// Run cross-segment secret/PII scanning across extracted input segments so
    /// secrets or PII split without whitespace across JSON fields, short
    /// numbers, parsed tool arguments, or messages cannot evade `self.input`.
    fn scan_input_cross_segments(
        &self,
        cross: &mut CrossAllowance,
        segs: &[String],
        report: &mut Report,
        blocked: &mut Option<String>,
    ) {
        if segs.len() < 2 {
            return;
        }
        let keys: Vec<usize> = (0..segs.len()).collect();
        let seg_refs: Vec<(&usize, &str, Cut)> = keys
            .iter()
            .zip(segs.iter())
            .map(|(k, s)| (k, s.as_str(), Cut::No))
            .collect();
        for (f, mode) in scan_cross_segment_spans(&self.input, &seg_refs, cross) {
            match mode {
                Mode::Block | Mode::Redact => {
                    report.add(Mode::Block, &f.kind);
                    blocked.get_or_insert_with(|| format!("{} in the prompt", f.kind));
                }
                other => report.add(other, &f.kind),
            }
        }
    }

    /// Inspect (and possibly redact) a prompt in place, as one anonymous
    /// client.
    pub async fn inspect_request(
        &self,
        json: &mut Value,
        imds: &wafi_http::client::Client,
    ) -> Result<Report, Blocked> {
        self.inspect_request_for(json, imds, "").await
    }

    /// [`inspect_request`](Self::inspect_request) for `client` (an API
    /// key): the prompt-injection model shares its queue fairly by client.
    pub async fn inspect_request_for(
        &self,
        json: &mut Value,
        imds: &wafi_http::client::Client,
        client: &str,
    ) -> Result<Report, Blocked> {
        self.request(None, json, imds, client).await
    }

    /// [`inspect_request_for`](Self::inspect_request_for), the request read
    /// where `on` says.
    pub(super) async fn request(
        &self,
        on: On<'_>,
        json: &mut Value,
        imds: &wafi_http::client::Client,
        client: &str,
    ) -> Result<Report, Blocked> {
        let on = on.filter(|_| self.has_input_guards());
        match placed(self, on, json, Self::read_request).await {
            Ok(read) => self.judge_request(read?, imds, client).await,
            Err(Unread) => self.unread_request(json),
        }
    }

    /// The compute pool did not read the request: refused where a check
    /// enforces (or the request went with it), else passed on unread, as the
    /// WAF does with a full pool.
    fn unread_request(&self, json: &Value) -> Result<Report, Blocked> {
        let mut report = Report {
            unchecked: true,
            ..Report::default()
        };
        if self.enforces_on_input() || json.is_null() {
            report.add(Mode::Block, "inspection_busy");
            return Err(Blocked {
                status: 503,
                reason: "the gateway is busy; retry shortly".into(),
                report,
            });
        }
        report.add(Mode::Detect, "inspection_busy");
        Ok(report)
    }

    /// The checks that only read the request: every detector, join and
    /// signature rule. What the models and Content Safety are to judge is left
    /// to them.
    fn read_request(&self, json: &mut Value) -> Result<Read, Blocked> {
        let mut report = Report::default();
        if self.has_input_guards()
            && let Some(fields) = json.as_object()
        {
            // Pre-tokenized integer `prompt` arrays on `/v1/completions`
            // cannot be inspected without the backend model's tokenizer.
            if fields
                .get("prompt")
                .and_then(Value::as_array)
                .is_some_and(|items| items.iter().any(|v| !v.is_string()))
            {
                self.uninspectable(
                    &mut report,
                    "uninspectable_prompt",
                    "pre-tokenized prompts cannot be inspected by guardrails",
                )?;
            }
            // Vendor/vLLM parameters the checks cannot read (raw token IDs,
            // embeddings, Jinja chat templates, constrained grammars, raw
            // multimodal blobs).
            for &field in UNINSPECTABLE_TOP_LEVEL_FIELDS {
                if fields.get(field).is_some_and(|v| !v.is_null()) {
                    self.uninspectable(
                        &mut report,
                        "uninspectable_request_field",
                        format!("request field '{field}' cannot be inspected by guardrails"),
                    )?;
                }
            }
            if exceeds_max_depth(json, MAX_SCHEMA_DEPTH) {
                report.add(Mode::Block, "request_depth_exceeded");
                return Err(Blocked {
                    status: 400,
                    reason: "request JSON exceeds maximum inspection nesting depth".into(),
                    report,
                });
            }
            if let Some(Value::Array(parts)) =
                fields.get("prediction").and_then(|p| p.get("content"))
            {
                if parts.len() > MAX_CONTENT_PARTS_PER_MESSAGE {
                    report.add(Mode::Block, "content_parts_limit_exceeded");
                    return Err(Blocked {
                        status: 400,
                        reason: format!(
                            "prediction.content exceeds maximum parts ({MAX_CONTENT_PARTS_PER_MESSAGE})"
                        ),
                        report,
                    });
                }
                for part in parts {
                    if let Err(reason) = inspectable_content_part_field(part) {
                        self.uninspectable(&mut report, "uninspectable_content_part", reason)?;
                    }
                }
            }
            if let Some(Value::Array(messages)) = fields.get("messages") {
                for message in messages {
                    if let Some(Value::Array(parts)) = message.get("content") {
                        if parts.len() > MAX_CONTENT_PARTS_PER_MESSAGE {
                            report.add(Mode::Block, "content_parts_limit_exceeded");
                            return Err(Blocked {
                                status: 400,
                                reason: format!(
                                    "message exceeds maximum content parts ({MAX_CONTENT_PARTS_PER_MESSAGE})"
                                ),
                                report,
                            });
                        }
                        for part in parts {
                            if let Err(reason) = inspectable_content_part_field(part) {
                                self.uninspectable(
                                    &mut report,
                                    "uninspectable_content_part",
                                    reason,
                                )?;
                            }
                        }
                    }
                }
            }
        }

        let mut blocked: Option<String> = None;
        let mut cross = CrossAllowance::request();
        let mut user_texts: Vec<String> = Vec::new();
        let mut documents: Vec<String> = Vec::new();
        let mut all_transcript: Vec<String> = Vec::new();
        let mut all_cross_segments: Vec<String> = Vec::new();
        let mut model_texts: Vec<String> = Vec::new();
        // Tool results, for the model of their own (when configured), and
        // how many entries of the transcript and documents are theirs.
        let mut tool_texts: Vec<String> = Vec::new();
        let mut tool_entries = 0usize;
        // Texts made of the ones above; each model judges only where they meet.
        let mut joins: Vec<Join> = Vec::new();
        let mut tool_joins: Vec<Join> = Vec::new();
        // An entry of the transcript with text parts holds them joined both
        // ways for the detectors. The models' joins take it once, spaced (a
        // part's text is judged whole anyway), and the join of its parts with
        // it is no text of its own in their count.
        let mut spaced: HashMap<String, String> = HashMap::new();
        let mut part_joins = 0usize;
        let has_fim = json.as_object().is_some_and(|fields| {
            matches!(
                fields.get("prompt"),
                Some(Value::String(_) | Value::Array(_))
            ) && matches!(fields.get("suffix"), Some(Value::String(_)))
        });

        if let Some(fields) = json.as_object_mut() {
            // Inspect any non-standard top-level object keys themselves so
            // secrets, PII, or injections cannot be smuggled in key names.
            let mut root_key_renames: Vec<(String, String)> = Vec::new();
            for key in fields.keys() {
                if !STANDARD_REQUEST_KEYS.contains(&key.as_str()) {
                    let mut key_copy = key.clone();
                    self.scan_and_redact_text(&mut key_copy, &mut report, &mut blocked);
                    if !key_copy.is_empty() {
                        model_texts.push(key_copy.clone());
                        all_transcript.push(key_copy.clone());
                        all_cross_segments.push(key_copy.clone());
                        documents.push(key_copy.clone());
                    }
                    if key_copy != *key {
                        root_key_renames.push((key.clone(), key_copy));
                    }
                }
            }
            for (old_k, new_k) in root_key_renames {
                if let Some(v) = fields.remove(&old_k) {
                    fields.insert(new_k, v);
                }
            }

            for (key, value) in fields.iter_mut() {
                match key.as_str() {
                    "model" => {
                        if let Value::String(s) = value {
                            if !is_safe_short_identifier_value(&Value::String(s.clone())) {
                                self.scan_and_redact_text(s, &mut report, &mut blocked);
                            } else {
                                let orig = s.clone();
                                self.scan_and_redact_text(s, &mut report, &mut blocked);
                                if *s != orig && !s.is_empty() {
                                    all_transcript.push(s.clone());
                                    all_cross_segments.push(s.clone());
                                }
                            }
                        } else if !value.is_null() {
                            let mut collected = Vec::new();
                            self.inspect_json_tree(
                                value,
                                &mut report,
                                &mut blocked,
                                &mut collected,
                                false,
                            );
                            let combined = collected.join("\n");
                            if collected.len() > 1 {
                                self.scan_readonly_text(&combined, &mut report, &mut blocked);
                                self.scan_input_cross_segments(
                                    &mut cross,
                                    &collected,
                                    &mut report,
                                    &mut blocked,
                                );
                            }
                            all_cross_segments.extend(collected);
                            if !combined.is_empty() {
                                model_texts.push(combined.clone());
                                all_transcript.push(combined.clone());
                                documents.push(combined);
                            }
                        }
                    }
                    "messages" => {
                        let Value::Array(messages) = value else {
                            let mut collected = Vec::new();
                            self.inspect_json_tree(
                                value,
                                &mut report,
                                &mut blocked,
                                &mut collected,
                                false,
                            );
                            let combined = collected.join("\n");
                            if collected.len() > 1 {
                                self.scan_readonly_text(&combined, &mut report, &mut blocked);
                                self.scan_input_cross_segments(
                                    &mut cross,
                                    &collected,
                                    &mut report,
                                    &mut blocked,
                                );
                            }
                            all_cross_segments.extend(collected);
                            if !combined.is_empty() {
                                model_texts.push(combined.clone());
                                all_transcript.push(combined.clone());
                                documents.push(combined);
                            }
                            continue;
                        };
                        for message in messages {
                            let Value::Object(msg) = message else {
                                let mut collected = Vec::new();
                                self.inspect_json_tree(
                                    message,
                                    &mut report,
                                    &mut blocked,
                                    &mut collected,
                                    false,
                                );
                                let combined = collected.join("\n");
                                if collected.len() > 1 {
                                    self.scan_readonly_text(&combined, &mut report, &mut blocked);
                                    self.scan_input_cross_segments(
                                        &mut cross,
                                        &collected,
                                        &mut report,
                                        &mut blocked,
                                    );
                                }
                                all_cross_segments.extend(collected);
                                if !combined.is_empty() {
                                    model_texts.push(combined.clone());
                                    all_transcript.push(combined.clone());
                                    documents.push(combined);
                                }
                                continue;
                            };
                            let role = msg
                                .get("role")
                                .and_then(Value::as_str)
                                .unwrap_or("user")
                                .to_string();
                            let mut msg_segments: Vec<String> = Vec::new();
                            let mut msg_cross_segments: Vec<String> = Vec::new();
                            let mut msg_spaced_extra: Option<Join> = None;
                            let mut parts_at = None;

                            // Inspect non-standard keys on each message object.
                            let mut msg_key_renames: Vec<(String, String)> = Vec::new();
                            for field in msg.keys() {
                                if !STANDARD_MESSAGE_KEYS.contains(&field.as_str()) {
                                    let mut key_copy = field.clone();
                                    self.scan_and_redact_text(
                                        &mut key_copy,
                                        &mut report,
                                        &mut blocked,
                                    );
                                    if !key_copy.is_empty() {
                                        msg_segments.push(key_copy.clone());
                                        msg_cross_segments.push(key_copy.clone());
                                    }
                                    if key_copy != *field {
                                        msg_key_renames.push((field.clone(), key_copy));
                                    }
                                }
                            }
                            for (old_k, new_k) in msg_key_renames {
                                if let Some(v) = msg.remove(&old_k) {
                                    msg.insert(new_k, v);
                                }
                            }

                            for (field, fval) in msg.iter_mut() {
                                match (field.as_str(), fval) {
                                    ("role", rval) => {
                                        let safe_role = rval.as_str().is_some_and(|r| {
                                            matches!(
                                                r,
                                                "assistant"
                                                    | "user"
                                                    | "system"
                                                    | "developer"
                                                    | "tool"
                                                    | "function"
                                            )
                                        });
                                        if !safe_role && !rval.is_null() {
                                            let mut collected = Vec::new();
                                            self.inspect_json_tree(
                                                rval,
                                                &mut report,
                                                &mut blocked,
                                                &mut collected,
                                                false,
                                            );
                                            msg_cross_segments.extend(collected.iter().cloned());
                                            msg_segments.extend(collected);
                                        }
                                    }
                                    ("content", Value::String(text)) => {
                                        self.scan_and_redact_text(text, &mut report, &mut blocked);
                                        if !text.is_empty() {
                                            msg_segments.push(text.clone());
                                            msg_cross_segments.push(text.clone());
                                        }
                                    }
                                    ("content", Value::Array(parts)) => {
                                        let mut part_strs: Vec<&mut String> = parts
                                            .iter_mut()
                                            .filter_map(content_part_text_mut)
                                            .collect();
                                        let (concat, extra_spaced) = self.inspect_text_parts(
                                            &mut part_strs,
                                            &mut report,
                                            &mut blocked,
                                        );
                                        for p in &part_strs {
                                            if !p.is_empty() {
                                                msg_cross_segments.push((*p).clone());
                                            }
                                        }
                                        if !concat.is_empty() {
                                            parts_at = Some(msg_segments.len());
                                            msg_segments.push(concat);
                                        }
                                        msg_spaced_extra = extra_spaced;
                                    }
                                    (
                                        "name" | "reasoning_content" | "reasoning" | "refusal",
                                        Value::String(text),
                                    ) => {
                                        self.scan_and_redact_text(text, &mut report, &mut blocked);
                                        if !text.is_empty() {
                                            msg_segments.push(text.clone());
                                            msg_cross_segments.push(text.clone());
                                        }
                                    }
                                    ("tool_calls", Value::Array(calls)) => {
                                        for call in calls {
                                            let mut collected = Vec::new();
                                            self.inspect_json_tree(
                                                call,
                                                &mut report,
                                                &mut blocked,
                                                &mut collected,
                                                true,
                                            );
                                            msg_cross_segments.extend(collected.iter().cloned());
                                            msg_segments.extend(collected);
                                        }
                                    }
                                    ("function_call", fcall) => {
                                        let mut collected = Vec::new();
                                        self.inspect_json_tree(
                                            fcall,
                                            &mut report,
                                            &mut blocked,
                                            &mut collected,
                                            true,
                                        );
                                        msg_cross_segments.extend(collected.iter().cloned());
                                        msg_segments.extend(collected);
                                    }
                                    (_, other) => {
                                        let mut collected = Vec::new();
                                        self.inspect_json_tree(
                                            other,
                                            &mut report,
                                            &mut blocked,
                                            &mut collected,
                                            false,
                                        );
                                        msg_cross_segments.extend(collected.iter().cloned());
                                        msg_segments.extend(collected);
                                    }
                                }
                            }

                            let combined = msg_segments.join("\n");
                            if msg_segments.len() > 1 {
                                self.scan_readonly_text(&combined, &mut report, &mut blocked);
                            }
                            if msg_cross_segments.len() > 1 {
                                self.scan_input_cross_segments(
                                    &mut cross,
                                    &msg_cross_segments,
                                    &mut report,
                                    &mut blocked,
                                );
                            }
                            all_cross_segments.extend(msg_cross_segments);
                            if !combined.is_empty() {
                                let tool_result = self.tool_model.is_some()
                                    && matches!(role.as_str(), "tool" | "function");
                                let (judged, judged_joins) = if tool_result {
                                    tool_entries += 1;
                                    (&mut tool_texts, &mut tool_joins)
                                } else {
                                    (&mut model_texts, &mut joins)
                                };
                                judged.push(combined.clone());
                                let cs_entry = match msg_spaced_extra {
                                    Some(extra) => {
                                        all_cross_segments.push(extra.whole.clone());
                                        let entry = format!("{combined}\n{}", extra.whole);
                                        if let Some(at) = parts_at {
                                            msg_segments[at] = extra.whole.clone();
                                        }
                                        spaced.insert(entry.clone(), msg_segments.join("\n"));
                                        part_joins += 1;
                                        judged_joins.push(extra);
                                        entry
                                    }
                                    None => combined,
                                };
                                all_transcript.push(cs_entry.clone());
                                match role.as_str() {
                                    "user" => user_texts.push(cs_entry),
                                    _ => documents.push(cs_entry),
                                }
                            }
                        }
                    }
                    "prompt" => match value {
                        Value::String(text) => {
                            self.scan_and_redact_text(text, &mut report, &mut blocked);
                            if !has_fim && !text.is_empty() {
                                model_texts.push(text.clone());
                                user_texts.push(text.clone());
                                all_transcript.push(text.clone());
                                all_cross_segments.push(text.clone());
                            }
                        }
                        Value::Array(items) => {
                            let mut non_string_collected = Vec::new();
                            for item in items.iter_mut() {
                                if !item.is_string() {
                                    self.inspect_json_tree(
                                        item,
                                        &mut report,
                                        &mut blocked,
                                        &mut non_string_collected,
                                        false,
                                    );
                                }
                            }
                            let mut part_strs: Vec<&mut String> = items
                                .iter_mut()
                                .filter_map(|v| match v {
                                    Value::String(s) => Some(s),
                                    _ => None,
                                })
                                .collect();
                            let (concat, extra_spaced) =
                                self.inspect_text_parts(&mut part_strs, &mut report, &mut blocked);
                            if !has_fim && !concat.is_empty() {
                                for p in &part_strs {
                                    if !p.is_empty() {
                                        all_cross_segments.push((*p).clone());
                                    }
                                }
                                model_texts.push(concat.clone());
                                let cs_entry = match extra_spaced {
                                    Some(extra) => {
                                        all_cross_segments.push(extra.whole.clone());
                                        let entry = format!("{concat}\n{}", extra.whole);
                                        spaced.insert(entry.clone(), extra.whole.clone());
                                        part_joins += 1;
                                        joins.push(extra);
                                        entry
                                    }
                                    None => concat,
                                };
                                all_transcript.push(cs_entry.clone());
                                user_texts.push(cs_entry);
                            }
                            if !non_string_collected.is_empty() {
                                let extra = non_string_collected.join("\n");
                                if non_string_collected.len() > 1 {
                                    self.scan_readonly_text(&extra, &mut report, &mut blocked);
                                    self.scan_input_cross_segments(
                                        &mut cross,
                                        &non_string_collected,
                                        &mut report,
                                        &mut blocked,
                                    );
                                }
                                if !has_fim && !extra.is_empty() {
                                    all_cross_segments.extend(non_string_collected);
                                    model_texts.push(extra.clone());
                                    all_transcript.push(extra.clone());
                                    user_texts.push(extra);
                                }
                            }
                        }
                        other => {
                            let mut collected = Vec::new();
                            self.inspect_json_tree(
                                other,
                                &mut report,
                                &mut blocked,
                                &mut collected,
                                false,
                            );
                            let combined = collected.join("\n");
                            if collected.len() > 1 {
                                self.scan_readonly_text(&combined, &mut report, &mut blocked);
                                self.scan_input_cross_segments(
                                    &mut cross,
                                    &collected,
                                    &mut report,
                                    &mut blocked,
                                );
                            }
                            if !has_fim && !combined.is_empty() {
                                all_cross_segments.extend(collected);
                                model_texts.push(combined.clone());
                                all_transcript.push(combined.clone());
                                user_texts.push(combined);
                            }
                        }
                    },
                    "suffix" => {
                        if let Value::String(text) = value {
                            self.scan_and_redact_text(text, &mut report, &mut blocked);
                            if !has_fim && !text.is_empty() {
                                model_texts.push(text.clone());
                                user_texts.push(text.clone());
                                all_transcript.push(text.clone());
                                all_cross_segments.push(text.clone());
                            }
                        } else {
                            let mut collected = Vec::new();
                            self.inspect_json_tree(
                                value,
                                &mut report,
                                &mut blocked,
                                &mut collected,
                                false,
                            );
                            let joined = collected.join("\n");
                            if !joined.is_empty() {
                                if collected.len() > 1 {
                                    self.scan_readonly_text(&joined, &mut report, &mut blocked);
                                    self.scan_input_cross_segments(
                                        &mut cross,
                                        &collected,
                                        &mut report,
                                        &mut blocked,
                                    );
                                }
                                all_cross_segments.extend(collected);
                                model_texts.push(joined.clone());
                                all_transcript.push(joined.clone());
                                documents.push(joined);
                            }
                        }
                    }
                    "tools" | "functions" => {
                        if let Value::Array(defs) = value {
                            for def in defs {
                                let mut collected = Vec::new();
                                self.inspect_json_tree(
                                    def,
                                    &mut report,
                                    &mut blocked,
                                    &mut collected,
                                    true,
                                );
                                let joined = collected.join("\n");
                                if !joined.is_empty() {
                                    if collected.len() > 1 {
                                        self.scan_readonly_text(&joined, &mut report, &mut blocked);
                                        self.scan_input_cross_segments(
                                            &mut cross,
                                            &collected,
                                            &mut report,
                                            &mut blocked,
                                        );
                                    }
                                    all_cross_segments.extend(collected);
                                    model_texts.push(joined.clone());
                                    all_transcript.push(joined.clone());
                                    documents.push(joined);
                                }
                            }
                        } else {
                            let mut collected = Vec::new();
                            self.inspect_json_tree(
                                value,
                                &mut report,
                                &mut blocked,
                                &mut collected,
                                true,
                            );
                            let joined = collected.join("\n");
                            if !joined.is_empty() {
                                if collected.len() > 1 {
                                    self.scan_readonly_text(&joined, &mut report, &mut blocked);
                                    self.scan_input_cross_segments(
                                        &mut cross,
                                        &collected,
                                        &mut report,
                                        &mut blocked,
                                    );
                                }
                                all_cross_segments.extend(collected);
                                model_texts.push(joined.clone());
                                all_transcript.push(joined.clone());
                                documents.push(joined);
                            }
                        }
                    }
                    "prediction" => {
                        if let Value::Object(pred_map) = value {
                            let mut pred_key_renames: Vec<(String, String)> = Vec::new();
                            for pk in pred_map.keys() {
                                if !STANDARD_PREDICTION_KEYS.contains(&pk.as_str()) {
                                    let mut key_copy = pk.clone();
                                    self.scan_and_redact_text(
                                        &mut key_copy,
                                        &mut report,
                                        &mut blocked,
                                    );
                                    if !key_copy.is_empty() {
                                        model_texts.push(key_copy.clone());
                                        all_transcript.push(key_copy.clone());
                                        all_cross_segments.push(key_copy.clone());
                                        documents.push(key_copy.clone());
                                    }
                                    if key_copy != *pk {
                                        pred_key_renames.push((pk.clone(), key_copy));
                                    }
                                }
                            }
                            for (old_k, new_k) in pred_key_renames {
                                if let Some(v) = pred_map.remove(&old_k) {
                                    pred_map.insert(new_k, v);
                                }
                            }
                            for (pk, pv) in pred_map.iter_mut() {
                                if pk == "content"
                                    && let Value::Array(parts) = pv
                                {
                                    let mut part_strs: Vec<&mut String> = parts
                                        .iter_mut()
                                        .filter_map(content_part_text_mut)
                                        .collect();
                                    let (concat, extra_spaced) = self.inspect_text_parts(
                                        &mut part_strs,
                                        &mut report,
                                        &mut blocked,
                                    );
                                    for p in &part_strs {
                                        if !p.is_empty() {
                                            all_cross_segments.push((*p).clone());
                                        }
                                    }
                                    if !concat.is_empty() {
                                        model_texts.push(concat.clone());
                                        let entry = match extra_spaced {
                                            Some(extra) => {
                                                all_cross_segments.push(extra.whole.clone());
                                                let entry = format!("{concat}\n{}", extra.whole);
                                                joins.push(extra);
                                                entry
                                            }
                                            None => concat,
                                        };
                                        all_transcript.push(entry.clone());
                                        documents.push(entry);
                                    }
                                    continue;
                                }
                                let mut collected = Vec::new();
                                self.inspect_json_tree(
                                    pv,
                                    &mut report,
                                    &mut blocked,
                                    &mut collected,
                                    true,
                                );
                                let joined = collected.join("\n");
                                if !joined.is_empty() {
                                    if collected.len() > 1 {
                                        self.scan_readonly_text(&joined, &mut report, &mut blocked);
                                        self.scan_input_cross_segments(
                                            &mut cross,
                                            &collected,
                                            &mut report,
                                            &mut blocked,
                                        );
                                    }
                                    all_cross_segments.extend(collected);
                                    model_texts.push(joined.clone());
                                    all_transcript.push(joined.clone());
                                    documents.push(joined);
                                }
                            }
                        } else {
                            let mut collected = Vec::new();
                            self.inspect_json_tree(
                                value,
                                &mut report,
                                &mut blocked,
                                &mut collected,
                                true,
                            );
                            let joined = collected.join("\n");
                            if !joined.is_empty() {
                                if collected.len() > 1 {
                                    self.scan_readonly_text(&joined, &mut report, &mut blocked);
                                    self.scan_input_cross_segments(
                                        &mut cross,
                                        &collected,
                                        &mut report,
                                        &mut blocked,
                                    );
                                }
                                all_cross_segments.extend(collected);
                                model_texts.push(joined.clone());
                                all_transcript.push(joined.clone());
                                documents.push(joined);
                            }
                        }
                    }
                    // Inspect `response_format`, `tool_choice`, `stop`,
                    // `metadata`, `user`, and any other top-level fields by
                    // construction so no vendor or future field can bypass
                    // guardrails uninspected.
                    other_key => {
                        let skip_structural = matches!(
                            other_key,
                            "response_format" | "tool_choice" | "stream_options"
                        );
                        let mut collected = Vec::new();
                        self.inspect_json_tree(
                            value,
                            &mut report,
                            &mut blocked,
                            &mut collected,
                            skip_structural,
                        );
                        let joined = collected.join("\n");
                        if !joined.is_empty() {
                            if collected.len() > 1 {
                                self.scan_readonly_text(&joined, &mut report, &mut blocked);
                                self.scan_input_cross_segments(
                                    &mut cross,
                                    &collected,
                                    &mut report,
                                    &mut blocked,
                                );
                            }
                            all_cross_segments.extend(collected);
                            // Numbers alone (`temperature`, `logit_bias`) are
                            // not prose for a model or a document.
                            if joined.chars().any(char::is_alphabetic) {
                                model_texts.push(joined.clone());
                                all_transcript.push(joined.clone());
                                documents.push(joined);
                            }
                        }
                    }
                }
            }
        }

        // Fill-in-the-middle (`/v1/completions` `prompt` + `suffix`): pair
        // each prompt item independently with `suffix` so batched prompts
        // (`prompt: [p1, p2], suffix: s`) cannot mask a split payload across
        // `(p1, s)` behind an intervening `p2`.
        if has_fim && let Some(fields) = json.as_object_mut() {
            let mut prompt_items: Vec<&mut String> = Vec::new();
            let mut fim_suffix: Option<&mut String> = None;
            for (k, v) in fields.iter_mut() {
                match (k.as_str(), v) {
                    ("prompt", Value::String(s)) => prompt_items.push(s),
                    ("prompt", Value::Array(items)) => {
                        for item in items.iter_mut() {
                            if let Value::String(s) = item {
                                prompt_items.push(s);
                            }
                        }
                    }
                    ("suffix", Value::String(s)) => fim_suffix = Some(s),
                    _ => {}
                }
            }
            if let Some(suf) = fim_suffix {
                for item in prompt_items {
                    let mut pair = [item, suf];
                    let (concat, extra_spaced) =
                        self.inspect_text_parts(&mut pair, &mut report, &mut blocked);
                    for p in &pair {
                        if !p.is_empty() {
                            all_cross_segments.push((*p).clone());
                        }
                    }
                    if !concat.is_empty() {
                        model_texts.push(concat.clone());
                        let entry = match extra_spaced {
                            Some(extra) => {
                                all_cross_segments.push(extra.whole.clone());
                                let entry = format!("{concat}\n{}", extra.whole);
                                spaced.insert(entry.clone(), extra.whole.clone());
                                part_joins += 1;
                                joins.push(extra);
                                entry
                            }
                            None => concat,
                        };
                        all_transcript.push(entry.clone());
                        user_texts.push(entry);
                    }
                }
            }
        }

        // The texts of the request as a whole: all the user turns, the
        // transcript, the documents.
        let combined_users = (user_texts.len() > 1).then(|| Join::new(&user_texts, "\n\n"));
        if let Some(users) = &combined_users {
            self.scan_readonly_text(&users.whole, &mut report, &mut blocked);
        }
        let users_whole = |whole: &str| combined_users.as_ref().is_some_and(|u| u.whole == whole);
        // Cross-role and cross-document transcript aggregation catches
        // payloads split across `system`/`assistant`/`tool` + `user` or across
        // multiple `documents` entries.
        let combined_all = (all_transcript.len() > 1).then(|| Join::new(&all_transcript, "\n\n"));
        let mut new_all = false;
        if let Some(all) = &combined_all {
            if !users_whole(&all.whole) {
                self.scan_readonly_text(&all.whole, &mut report, &mut blocked);
                new_all = true;
            }
            if blocked.is_none() && all_cross_segments.len() > 1 {
                self.scan_input_cross_segments(
                    &mut cross,
                    &all_cross_segments,
                    &mut report,
                    &mut blocked,
                );
            }
        }
        let mut combined_docs = (documents.len() > 1).then(|| Join::new(&documents, "\n\n"));
        if let Some(docs) = &combined_docs {
            if combined_all.as_ref().is_some_and(|a| a.whole == docs.whole)
                || users_whole(&docs.whole)
            {
                combined_docs = None;
            } else {
                self.scan_readonly_text(&docs.whole, &mut report, &mut blocked);
            }
        }
        // The join the models are to judge of `texts`, `join` of them here.
        let of_models = |join: Join, texts: &[String]| {
            if !texts.iter().any(|t| spaced.contains_key(t)) {
                return join;
            }
            let texts: Vec<&String> = texts.iter().map(|t| spaced.get(t).unwrap_or(t)).collect();
            Join::new(&texts, "\n\n")
        };
        if let Some(all) = combined_all.filter(|_| new_all) {
            let all = of_models(all, &all_transcript);
            if all_transcript.len() == tool_entries {
                tool_joins.push(all);
            } else {
                joins.push(all);
            }
        }
        if let Some(docs) = combined_docs {
            let docs = of_models(docs, &documents);
            if documents.len() == tool_entries {
                tool_joins.push(docs);
            } else {
                joins.push(docs);
            }
        }
        joins.extend(combined_users.map(|users| of_models(users, &user_texts)));

        // Instructions sent encoded are judged as plain ones are.
        let (mut encoded, tool_encoded) =
            if self.injection != Mode::Off || self.injection_model.is_some() {
                let runs = |texts: &[String], joins: &[Join]| {
                    let texts = texts.iter().map(String::as_str);
                    let joins = joins.iter().map(|j| j.whole.as_str());
                    encoded::decoded_runs(texts.chain(joins))
                };
                (runs(&model_texts, &joins), runs(&tool_texts, &tool_joins))
            } else {
                Default::default()
            };
        // A run the joins repeat out of a tool result alone is the tool
        // model's to judge.
        if !tool_encoded.is_empty() {
            let own = encoded::decoded_runs(model_texts.iter().map(String::as_str));
            encoded.retain(|run| own.contains(run) || !tool_encoded.contains(run));
        }
        if self.injection != Mode::Off {
            for run in encoded.iter().chain(&tool_encoded) {
                for name in self.injections.check(run) {
                    report.add(self.injection, &format!("injection_encoded:{name}"));
                    if self.injection == Mode::Block {
                        blocked.get_or_insert_with(|| "prompt injection".into());
                    }
                }
            }
        }

        if let Some(reason) = blocked {
            return Err(Blocked {
                status: 400,
                reason,
                report,
            });
        }
        Ok(Read {
            report,
            model_texts,
            tool_texts,
            joins,
            tool_joins,
            part_joins,
            encoded,
            tool_encoded,
            user_texts,
            documents,
        })
    }

    /// The models' and Content Safety's judgement of what was read.
    async fn judge_request(
        &self,
        read: Read,
        imds: &wafi_http::client::Client,
        client: &str,
    ) -> Result<Report, Blocked> {
        let Read {
            mut report,
            model_texts,
            tool_texts,
            joins,
            tool_joins,
            part_joins,
            encoded,
            tool_encoded,
            mut user_texts,
            mut documents,
        } = read;
        if let Some(model) = &self.injection_model {
            let texts =
                model_texts.len() + tool_texts.len() + joins.len() + tool_joins.len() - part_joins;
            if texts > injection_model::InjectionModel::MAX_TEXTS_PER_REQUEST {
                report.add(model.config.mode, "injection_model_limit_exceeded");
                if model.config.mode == Mode::Block {
                    return Err(Blocked {
                        status: 400,
                        reason: "prompt exceeds injection-model segment count limit".into(),
                        report,
                    });
                }
            } else {
                // Each model judges its texts, and their decoded runs as one
                // text with a window budget of its own, so runs never push the
                // plain texts over theirs; runs a model would skip are left
                // out, so that they cannot make it skip the rest.
                let join = |runs: &[String]| {
                    runs.iter()
                        .filter(|r| {
                            injection_model::prepare_for_scoring(r, model.config.latin_only)
                                .is_some()
                        })
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let decoded = [join(&encoded)];
                let tool_decoded = [join(&tool_encoded)];
                let pieces = |joins: &[Join]| joins.iter().flat_map(Join::pieces).collect();
                let met: Vec<String> = pieces(&joins);
                let tool_met: Vec<String> = pieces(&tool_joins);
                let mut calls = Vec::new();
                let mut judged = Vec::new();
                let jobs = [
                    (Some(model), &model_texts, &met, &decoded),
                    (
                        self.tool_model.as_ref(),
                        &tool_texts,
                        &tool_met,
                        &tool_decoded,
                    ),
                ];
                for (of_tool, (judge, texts, met, decoded)) in jobs.into_iter().enumerate() {
                    // (Without a tool model there are no tool texts.)
                    let Some(judge) = judge else { continue };
                    // The texts, what their joins add to them, and their
                    // decoded runs each have a window budget of their own.
                    let sets = [
                        (texts.as_slice(), 1, false),
                        (met.as_slice(), JOIN_BUDGET, false),
                        (decoded.as_slice(), 1, true),
                    ];
                    for (set, budget, from_encoded) in sets {
                        if set.iter().any(|t| !t.is_empty()) {
                            calls.push(judge.check_within(set, client, budget));
                            judged.push((of_tool > 0, from_encoded));
                        }
                    }
                }
                let verdicts = wafi_common::future::join_all(calls).await;
                for ((of_tool, from_encoded), verdict) in judged
                    .into_iter()
                    .zip(verdicts)
                    .flat_map(|(by, v)| v.into_iter().map(move |v| (by, v)))
                {
                    match verdict {
                        // (Both models hold the same settings.)
                        Verdict::Score(p) if model.is_injection(p) => {
                            let kind = match (of_tool, from_encoded) {
                                (false, false) => "injection_model",
                                (false, true) => "injection_model_encoded",
                                (true, false) => "injection_model_tool",
                                (true, true) => "injection_model_tool_encoded",
                            };
                            report.add(model.config.mode, kind);
                            if model.config.mode == Mode::Block {
                                return Err(Blocked {
                                    status: 400,
                                    reason: "prompt injection".into(),
                                    report,
                                });
                            }
                        }
                        Verdict::Truncated(_) => {
                            report.add(model.config.mode, "injection_model_limit_exceeded");
                            if model.config.mode == Mode::Block {
                                return Err(Blocked {
                                    status: 400,
                                    reason:
                                        "prompt exceeds injection-model inspection window limit"
                                            .into(),
                                    report,
                                });
                            }
                        }
                        Verdict::Score(_) | Verdict::Skipped => {}
                        // The client's own excess: refused in block mode
                        // whatever fail_open says, so a flood cannot slip
                        // prompts through unchecked.
                        Verdict::Throttled if model.config.mode == Mode::Block => {
                            report.add(Mode::Block, "injection_model_throttled");
                            return Err(Blocked {
                                status: 429,
                                reason:
                                    "too many prompts awaiting the injection check for this client"
                                        .into(),
                                report,
                            });
                        }
                        Verdict::Throttled => {
                            report.add(Mode::Detect, "injection_model_throttled");
                        }
                        Verdict::Unavailable(why) if model.config.fail_open => {
                            tracing::warn!(reason = %why, "prompt-injection model gave no verdict; allowing the request");
                            report.add(Mode::Detect, "injection_model_unavailable");
                        }
                        Verdict::Unavailable(why) => {
                            tracing::warn!(reason = %why, "prompt-injection model gave no verdict; refusing the request");
                            return Err(Blocked {
                                status: 503,
                                reason: "prompt-injection check unavailable".into(),
                                report,
                            });
                        }
                    }
                }
            }
        }

        let Some(cs) = &self.content_safety else {
            return Ok(report);
        };
        // Drop empty text segments so a trailing empty user part (`""`) cannot
        // mask earlier user turns or skip Prompt Shields altogether.
        user_texts.retain(|s| !s.is_empty());
        documents.retain(|s| !s.is_empty());
        let prompt = user_texts.pop().unwrap_or_default();
        // Earlier user turns and tool results are where indirect attacks hide.
        documents.extend(user_texts);
        let docs: Vec<&str> = documents.iter().map(String::as_str).collect();
        let fail = |e: anyhow::Error, mode: Mode, report: &mut Report| -> Result<(), Blocked> {
            if let Some(limit) = e.downcast_ref::<content_safety::ContentSafetyLimitExceeded>() {
                report.add(mode, "content_safety_limit_exceeded");
                if mode == Mode::Block {
                    return Err(Blocked {
                        status: 400,
                        reason: limit.0.clone(),
                        report: report.clone(),
                    });
                }
                return Ok(());
            }
            if cs.config.fail_open {
                tracing::warn!(error = %format!("{e:#}"), "Content Safety unavailable; allowing the request");
                report.add(Mode::Detect, "content_safety_unavailable");
                Ok(())
            } else {
                Err(Blocked {
                    status: 503,
                    reason: "content safety check unavailable".into(),
                    report: report.clone(),
                })
            }
        };
        if cs.config.prompt_shields != Mode::Off && (!prompt.is_empty() || !docs.is_empty()) {
            match cs.shield(imds, &prompt, &docs).await {
                Ok(Some(attack)) => {
                    report.add(
                        cs.config.prompt_shields,
                        &format!("prompt_shields:{}", attack.replace(' ', "_")),
                    );
                    if cs.config.prompt_shields == Mode::Block {
                        return Err(Blocked {
                            status: 400,
                            reason: attack,
                            report,
                        });
                    }
                }
                Ok(None) => {}
                Err(e) => fail(e, cs.config.prompt_shields, &mut report)?,
            }
        }
        if cs.config.harm != Mode::Off {
            let mut text = prompt.clone();
            for d in &documents {
                text.push('\n');
                text.push_str(d);
            }
            match cs.harm(imds, &text).await {
                Ok(Some(category)) => {
                    report.add(cs.config.harm, &format!("harm:{category}"));
                    if cs.config.harm == Mode::Block {
                        return Err(Blocked {
                            status: 400,
                            reason: format!("harmful content ({category})"),
                            report,
                        });
                    }
                }
                Ok(None) => {}
                Err(e) => fail(e, cs.config.harm, &mut report)?,
            }
        }
        Ok(report)
    }
}
