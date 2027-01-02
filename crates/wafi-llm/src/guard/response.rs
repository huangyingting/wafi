//! Non-streaming output (completion) inspection and extra-field JSON scanning.

use wafi_common::json::Value;

use super::content_safety;
use super::cross_scan::{CrossAllowance, Cut, scan_cross_segment_spans, tool_arg_cross_segments};
use super::detectors::{self, Finding};
use super::place::{On, Unread, placed};
use super::schema::*;
use super::{
    ExtraStreamSink, LlmGuard, Mode, OutputSink, Report, is_tool_arg_name, unescape_json_with_map,
};

/// What reading an answer left to Content Safety and to the checks across its
/// choices.
struct Answer {
    report: Report,
    cross: CrossAllowance,
    choices: Vec<Choice>,
    has_choices: bool,
    /// The fields beside the choices: whether one is refused, their text, and
    /// what of them is joined with the choices.
    extra_blocked: bool,
    extra_text: String,
    extra_keys: Vec<String>,
    top_id_keys: Vec<String>,
    top_id_segments: Vec<(usize, String)>,
    top_extra_segments: Vec<(usize, String)>,
    cross_response_blocked: bool,
    /// Content Safety's verdict on `extra_text`.
    extra_harm: Option<anyhow::Result<Option<String>>>,
}

struct Choice {
    block: bool,
    /// Its texts, for Content Safety.
    text: String,
    segments: Vec<(usize, String)>,
    harm: Option<anyhow::Result<Option<String>>>,
}

impl LlmGuard {
    pub(super) fn scan_output_object_keys<S: OutputSink>(
        &self,
        map: &mut wafi_common::json::Map,
        skip: impl Fn(&str) -> bool,
        report: &mut Report,
        blocked: &mut bool,
        collected: &mut S,
    ) {
        let mut renames: Vec<(String, String)> = Vec::new();
        for k in map.keys() {
            if skip(k.as_str()) {
                continue;
            }
            let findings = self.output.scan(k);
            for (f, mode) in &findings {
                report.add(*mode, &f.kind);
                *blocked |= *mode == Mode::Block;
            }
            let redactions: Vec<Finding> = findings
                .into_iter()
                .filter(|(_, m)| *m == Mode::Redact)
                .map(|(f, _)| f)
                .collect();
            let new_k = if redactions.is_empty() {
                k.clone()
            } else {
                detectors::redact(k, &redactions)
            };
            if !new_k.is_empty() {
                collected.push_key(&new_k);
            }
            if new_k != *k {
                renames.push((k.clone(), new_k));
            }
        }
        for (old_k, new_k) in renames {
            if let Some(v) = map.remove(&old_k) {
                map.insert(new_k, v);
            }
        }
    }

    /// Recursively inspect every field inside a choice object that is not
    /// already handled by `choice_texts` / `message_texts` (including Azure
    /// RAG `context.citations`, `reasoning_details`, object-typed tool
    /// arguments, nested `content[]` parts, and cross-shape sibling fields like
    /// `choice.text` on chat completions or `choice.message` on streams).
    pub(super) fn scan_choice_extra_fields<S: OutputSink>(
        &self,
        choice: &mut Value,
        primary_field: &str,
        report: &mut Report,
        block: &mut bool,
        all: &mut S,
    ) {
        let Some(obj) = choice.as_object_mut() else {
            self.scan_output_json_tree_keyed("", choice, report, block, all);
            return;
        };
        self.scan_output_object_keys(
            obj,
            |k| SAFE_CHOICE_METADATA_KEYS.contains(&k) || k == primary_field,
            report,
            block,
            all,
        );
        for (k, v) in obj.iter_mut() {
            match k.as_str() {
                "index" if v.is_null() || v.as_u64().is_some_and(|i| i <= MAX_SAFE_INDEX) => {
                    continue;
                }
                "finish_reason"
                    if v.is_null()
                        || v.as_str().is_some_and(|s| SAFE_FINISH_REASONS.contains(&s)) =>
                {
                    continue;
                }
                "logprobs" | "token_ids" if v.is_null() => continue,
                "content_filter_results" if v.is_null() || is_safe_filter_results(v) => continue,
                _ => {}
            }
            if k == primary_field {
                if primary_field == "text" {
                    if !v.is_string() {
                        self.scan_output_json_tree_keyed(k, v, report, block, all);
                    }
                } else {
                    self.scan_message_extra_fields(v, report, block, all);
                }
            } else {
                self.scan_output_json_tree_keyed(k, v, report, block, all);
            }
        }
    }

    pub(super) fn scan_message_extra_fields<S: OutputSink>(
        &self,
        message: &mut Value,
        report: &mut Report,
        block: &mut bool,
        all: &mut S,
    ) {
        let Some(fields) = message.as_object_mut() else {
            self.scan_output_json_tree_keyed("message", message, report, block, all);
            return;
        };
        self.scan_output_object_keys(
            fields,
            |k| {
                matches!(
                    k,
                    "role" | "tool_calls" | "function_call" | "audio" | "annotations"
                ) || MESSAGE_TEXTS.contains(&k)
            },
            report,
            block,
            all,
        );
        for (k, v) in fields.iter_mut() {
            match k.as_str() {
                "role" => {
                    let safe_role = v.as_str().is_some_and(|r| {
                        matches!(
                            r,
                            "assistant" | "user" | "system" | "developer" | "tool" | "function"
                        )
                    });
                    if !safe_role && !v.is_null() {
                        self.scan_output_json_tree_keyed("role", v, report, block, all);
                    }
                }
                name if MESSAGE_TEXTS.contains(&name) => {
                    if v.is_string() || v.is_null() {
                        continue;
                    }
                    if name == "content"
                        && let Value::Array(parts) = v
                    {
                        for part in parts.iter_mut() {
                            if let Value::Object(map) = part {
                                self.scan_output_object_keys(
                                    map,
                                    |k| {
                                        matches!(
                                            k,
                                            "type" | "text" | "refusal" | "thinking" | "transcript"
                                        )
                                    },
                                    report,
                                    block,
                                    all,
                                );
                                for (pk, pv) in map.iter_mut() {
                                    if pk == "type"
                                        && (pv.is_null()
                                            || pv.as_str().is_some_and(|s| {
                                                SAFE_CONTENT_PART_TYPES.contains(&s)
                                            }))
                                    {
                                        continue;
                                    }
                                    if matches!(
                                        pk.as_str(),
                                        "text" | "refusal" | "thinking" | "transcript"
                                    ) && pv.is_string()
                                    {
                                        continue;
                                    }
                                    let key = format!("content_part.{pk}");
                                    self.scan_output_json_tree_keyed(&key, pv, report, block, all);
                                }
                            } else {
                                self.scan_output_json_tree_keyed(
                                    "content_part",
                                    part,
                                    report,
                                    block,
                                    all,
                                );
                            }
                        }
                    } else {
                        self.scan_output_json_tree_keyed(name, v, report, block, all);
                    }
                }
                "tool_calls" => {
                    if let Value::Array(calls) = v {
                        for call in calls.iter_mut() {
                            if let Value::Object(cm) = call {
                                self.scan_output_object_keys(
                                    cm,
                                    |k| {
                                        matches!(k, "id" | "index" | "type" | "function" | "custom")
                                    },
                                    report,
                                    block,
                                    all,
                                );
                                for (ck, cv) in cm.iter_mut() {
                                    match ck.as_str() {
                                        "id" if cv.is_string() || cv.is_null() => {}
                                        "index"
                                            if cv.is_null()
                                                || cv
                                                    .as_u64()
                                                    .is_some_and(|i| i <= MAX_SAFE_INDEX) => {}
                                        "type"
                                            if cv.is_null()
                                                || matches!(
                                                    cv.as_str(),
                                                    Some("function" | "custom")
                                                ) => {}
                                        "function" => {
                                            if let Value::Object(fm) = cv {
                                                self.scan_output_object_keys(
                                                    fm,
                                                    |k| matches!(k, "name" | "arguments"),
                                                    report,
                                                    block,
                                                    all,
                                                );
                                                for (fk, fv) in fm.iter_mut() {
                                                    if matches!(fk.as_str(), "name" | "arguments")
                                                        && (fv.is_string() || fv.is_null())
                                                    {
                                                        continue;
                                                    }
                                                    let key = format!("tool_calls.function.{fk}");
                                                    self.scan_output_json_tree_keyed(
                                                        &key, fv, report, block, all,
                                                    );
                                                }
                                            } else if !cv.is_null() {
                                                self.scan_output_json_tree_keyed(
                                                    "tool_calls.function",
                                                    cv,
                                                    report,
                                                    block,
                                                    all,
                                                );
                                            }
                                        }
                                        "custom" => {
                                            if let Value::Object(cust) = cv {
                                                self.scan_output_object_keys(
                                                    cust,
                                                    |k| matches!(k, "name" | "input"),
                                                    report,
                                                    block,
                                                    all,
                                                );
                                                for (fk, fv) in cust.iter_mut() {
                                                    if matches!(fk.as_str(), "name" | "input")
                                                        && (fv.is_string() || fv.is_null())
                                                    {
                                                        continue;
                                                    }
                                                    let key = format!("tool_calls.custom.{fk}");
                                                    self.scan_output_json_tree_keyed(
                                                        &key, fv, report, block, all,
                                                    );
                                                }
                                            } else if !cv.is_null() {
                                                self.scan_output_json_tree_keyed(
                                                    "tool_calls.custom",
                                                    cv,
                                                    report,
                                                    block,
                                                    all,
                                                );
                                            }
                                        }
                                        _ => {
                                            let key = format!("tool_calls.{ck}");
                                            self.scan_output_json_tree_keyed(
                                                &key, cv, report, block, all,
                                            );
                                        }
                                    }
                                }
                            } else {
                                self.scan_output_json_tree_keyed(
                                    "tool_calls",
                                    call,
                                    report,
                                    block,
                                    all,
                                );
                            }
                        }
                    } else if !v.is_null() {
                        self.scan_output_json_tree_keyed("tool_calls", v, report, block, all);
                    }
                }
                "function_call" => {
                    if let Value::Object(fm) = v {
                        self.scan_output_object_keys(
                            fm,
                            |k| matches!(k, "name" | "arguments"),
                            report,
                            block,
                            all,
                        );
                        for (fk, fv) in fm.iter_mut() {
                            if matches!(fk.as_str(), "name" | "arguments")
                                && (fv.is_string() || fv.is_null())
                            {
                                continue;
                            }
                            let key = format!("function_call.{fk}");
                            self.scan_output_json_tree_keyed(&key, fv, report, block, all);
                        }
                    } else if !v.is_null() {
                        self.scan_output_json_tree_keyed("function_call", v, report, block, all);
                    }
                }
                "audio" => {
                    if let Value::Object(am) = v {
                        self.scan_output_object_keys(
                            am,
                            |k| matches!(k, "id" | "expires_at" | "transcript" | "data"),
                            report,
                            block,
                            all,
                        );
                        for (ak, av) in am.iter_mut() {
                            if (ak == "expires_at"
                                && (av.is_null()
                                    || av.as_u64().is_some_and(|t| t <= MAX_SAFE_TIMESTAMP)))
                                || (ak == "id" && (av.is_string() || av.is_null()))
                                || (ak == "transcript" && (av.is_string() || av.is_null()))
                                || (ak == "data" && (av.is_null() || av.as_str() == Some("")))
                            {
                                continue;
                            }
                            let key = format!("audio.{ak}");
                            self.scan_output_json_tree_keyed(&key, av, report, block, all);
                        }
                    } else if !v.is_null() {
                        self.scan_output_json_tree_keyed("audio", v, report, block, all);
                    }
                }
                "annotations" => {
                    if let Value::Array(anns) = v {
                        for ann in anns.iter_mut() {
                            if let Value::Object(am) = ann {
                                self.scan_output_object_keys(
                                    am,
                                    |k| matches!(k, "type" | "url_citation" | "text"),
                                    report,
                                    block,
                                    all,
                                );
                                for (ak, av) in am.iter_mut() {
                                    if ak == "type" {
                                        if !(av.is_null()
                                            || av.as_str().is_some_and(|s| {
                                                SAFE_ANNOTATION_TYPES.contains(&s)
                                            }))
                                        {
                                            self.scan_output_json_tree_keyed(
                                                "annotations.type",
                                                av,
                                                report,
                                                block,
                                                all,
                                            );
                                        }
                                        continue;
                                    }
                                    if ak == "text" && (av.is_string() || av.is_null()) {
                                        continue;
                                    }
                                    if ak == "url_citation"
                                        && let Value::Object(cit) = av
                                    {
                                        self.scan_output_object_keys(
                                            cit,
                                            |k| {
                                                matches!(
                                                    k,
                                                    "url" | "title" | "start_index" | "end_index"
                                                )
                                            },
                                            report,
                                            block,
                                            all,
                                        );
                                        for (ck, cv) in cit.iter_mut() {
                                            if (matches!(ck.as_str(), "url" | "title")
                                                && (cv.is_string() || cv.is_null()))
                                                || (matches!(
                                                    ck.as_str(),
                                                    "start_index" | "end_index"
                                                ) && (cv.is_null()
                                                    || cv
                                                        .as_u64()
                                                        .is_some_and(|i| i <= 10_000_000)))
                                            {
                                                continue;
                                            }
                                            let key = format!("annotations.url_citation.{ck}");
                                            self.scan_output_json_tree_keyed(
                                                &key, cv, report, block, all,
                                            );
                                        }
                                        continue;
                                    }
                                    let key = format!("annotations.{ak}");
                                    self.scan_output_json_tree_keyed(&key, av, report, block, all);
                                }
                            } else {
                                self.scan_output_json_tree_keyed(
                                    "annotations",
                                    ann,
                                    report,
                                    block,
                                    all,
                                );
                            }
                        }
                    } else if !v.is_null() {
                        self.scan_output_json_tree_keyed("annotations", v, report, block, all);
                    }
                }
                _ => {
                    self.scan_output_json_tree_keyed(k, v, report, block, all);
                }
            }
        }
    }

    /// Recursively scan/redact output strings and object keys in non-standard
    /// response fields (or parsed JSON tool arguments) so alternative schemas
    /// and escaped JSON strings cannot leak secrets or PII unfiltered.
    pub(super) fn scan_output_json_tree<S: OutputSink>(
        &self,
        value: &mut Value,
        report: &mut Report,
        blocked: &mut bool,
        collected: &mut S,
    ) {
        self.scan_output_json_tree_keyed("", value, report, blocked, collected);
    }

    pub(super) fn scan_output_json_tree_keyed<S: OutputSink>(
        &self,
        field_key: &str,
        value: &mut Value,
        report: &mut Report,
        blocked: &mut bool,
        collected: &mut S,
    ) {
        let mut _modified = false;
        self.scan_output_json_tree_tracked(
            field_key,
            value,
            report,
            blocked,
            collected,
            &mut _modified,
        );
    }

    pub(super) fn scan_output_json_tree_tracked<S: OutputSink>(
        &self,
        field_key: &str,
        value: &mut Value,
        report: &mut Report,
        blocked: &mut bool,
        collected: &mut S,
        modified: &mut bool,
    ) {
        match value {
            Value::String(text) => {
                let findings = self.output.scan(text);
                for (f, mode) in &findings {
                    report.add(*mode, &f.kind);
                    *blocked |= *mode == Mode::Block;
                }
                let redactions: Vec<Finding> = findings
                    .into_iter()
                    .filter(|(_, m)| *m == Mode::Redact)
                    .map(|(f, _)| f)
                    .collect();
                if !redactions.is_empty() {
                    let redacted = detectors::redact(text, &redactions);
                    if redacted != *text {
                        *text = redacted;
                        *modified = true;
                    }
                }
                if !text.is_empty() {
                    collected.push_value(field_key, text);
                }
            }
            Value::Number(n) => {
                let num_str = n.to_string();
                let mut tracked = num_str.clone();
                if num_str.len() >= 8 {
                    let findings = self.output.scan(&num_str);
                    for (f, mode) in &findings {
                        report.add(*mode, &f.kind);
                        *blocked |= *mode == Mode::Block;
                    }
                    let redactions: Vec<Finding> = findings
                        .into_iter()
                        .filter(|(_, m)| *m == Mode::Redact)
                        .map(|(f, _)| f)
                        .collect();
                    if !redactions.is_empty() {
                        let redacted = detectors::redact(&num_str, &redactions);
                        if redacted != num_str {
                            *value = Value::String(redacted.clone());
                            tracked = redacted;
                            *modified = true;
                        }
                    }
                }
                if !tracked.is_empty() {
                    collected.push_value(field_key, &tracked);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.scan_output_json_tree_tracked(
                        field_key, item, report, blocked, collected, modified,
                    );
                }
            }
            Value::Object(map) => {
                let mut renames: Vec<(String, String)> = Vec::new();
                for k in map.keys() {
                    let findings = self.output.scan(k);
                    for (f, mode) in &findings {
                        report.add(*mode, &f.kind);
                        *blocked |= *mode == Mode::Block;
                    }
                    let redactions: Vec<Finding> = findings
                        .into_iter()
                        .filter(|(_, m)| *m == Mode::Redact)
                        .map(|(f, _)| f)
                        .collect();
                    let new_k = if redactions.is_empty() {
                        k.clone()
                    } else {
                        detectors::redact(k, &redactions)
                    };
                    if !new_k.is_empty() {
                        collected.push_key(&new_k);
                    }
                    if new_k != *k {
                        renames.push((k.clone(), new_k));
                    }
                }
                for (old_k, new_k) in renames {
                    if let Some(v) = map.remove(&old_k) {
                        map.insert(new_k, v);
                        *modified = true;
                    }
                }
                for (k, v) in map.iter_mut() {
                    let child_key = if field_key.is_empty() {
                        k.clone()
                    } else {
                        format!("{field_key}.{k}")
                    };
                    self.scan_output_json_tree_tracked(
                        child_key.as_str(),
                        v,
                        report,
                        blocked,
                        collected,
                        modified,
                    );
                }
            }
            _ => {}
        }
    }

    /// Inspect a non-streamed completion in place. Blocked choices are
    /// emptied with finish_reason "content_filter", as Azure OpenAI does.
    pub async fn inspect_completion(
        &self,
        json: &mut Value,
        imds: &wafi_http::client::Client,
    ) -> Report {
        // Read inline, no answer goes unread.
        self.completion(None, json, imds).await.unwrap_or_default()
    }

    /// [`inspect_completion`](Self::inspect_completion), the answer read where
    /// `on` says. `Err` when the pool did not read it and it is to be refused.
    pub(super) async fn completion(
        &self,
        on: On<'_>,
        json: &mut Value,
        imds: &wafi_http::client::Client,
    ) -> Result<Report, Unread> {
        let on = on.filter(|_| self.inspects_output());
        let check_harm = self
            .content_safety
            .as_ref()
            .filter(|c| c.config.check_output);
        let Some(cs) = check_harm else {
            let read = placed(self, on, json, |guard, json| {
                let answer = guard.read_completion(json);
                guard.finish_completion(json, answer)
            });
            return read.await.or_else(|Unread| self.unread_answer(json));
        };
        let answer = placed(self, on, json, Self::read_completion).await;
        let Ok(mut answer) = answer else {
            return self.unread_answer(json);
        };
        for choice in &mut answer.choices {
            if !choice.block && !choice.text.is_empty() {
                choice.harm = Some(cs.harm(imds, &choice.text).await);
            }
        }
        if !answer.extra_blocked && !answer.extra_text.is_empty() {
            answer.extra_harm = Some(cs.harm(imds, &answer.extra_text).await);
        }
        let finished = placed(self, on, json, |guard, json| {
            guard.finish_completion(json, answer)
        });
        finished.await.or_else(|Unread| self.unread_answer(json))
    }

    /// The compute pool did not read the answer: refused where a check
    /// enforces (or the answer went with it), else passed on, as the WAF does
    /// with a full pool.
    pub(super) fn unread_answer(&self, json: &Value) -> Result<Report, Unread> {
        let enforces = self
            .output
            .detectors
            .iter()
            .any(|&(_, mode)| matches!(mode, Mode::Block | Mode::Redact))
            || self
                .content_safety
                .as_ref()
                .is_some_and(|c| c.config.check_output && matches!(c.config.harm, Mode::Block));
        if enforces || json.is_null() {
            return Err(Unread);
        }
        let mut report = Report {
            unchecked: true,
            ..Report::default()
        };
        report.add(Mode::Detect, "inspection_busy");
        Ok(report)
    }

    /// What one Content Safety verdict on an answer's text makes of it.
    fn judge_harm(
        &self,
        harm: anyhow::Result<Option<String>>,
        report: &mut Report,
        block: &mut bool,
    ) {
        let fail_open = self
            .content_safety
            .as_ref()
            .is_some_and(|c| c.config.fail_open);
        match harm {
            Ok(Some(category)) => {
                report.add(Mode::Block, &format!("harm:{category}"));
                *block = true;
            }
            Ok(None) => {}
            Err(e) => {
                if e.downcast_ref::<content_safety::ContentSafetyLimitExceeded>()
                    .is_some()
                {
                    tracing::warn!(error = %format!("{e:#}"), "completion exceeded Content Safety limit; withholding");
                    *block = true;
                    report.add(Mode::Block, "content_safety_limit_exceeded");
                } else {
                    tracing::warn!(error = %format!("{e:#}"), "Content Safety unavailable for a completion");
                    if !fail_open {
                        *block = true;
                        report.add(Mode::Block, "content_safety_unavailable");
                    } else {
                        report.unchecked = true;
                    }
                }
            }
        }
    }

    /// Every check of an answer that only reads it: each choice and the fields
    /// beside them.
    fn read_completion(&self, json: &mut Value) -> Answer {
        let mut report = Report::default();
        let mut cross = CrossAllowance::request();
        drop_top_level_logprobs(json);
        let has_choices = json.get("choices").and_then(Value::as_array).is_some();

        let mut choices = Vec::new();
        for (choice, chat) in completion_texts(json) {
            drop_logprobs(choice);
            let mut block = false;
            if chat
                && choice
                    .get("message")
                    .is_some_and(has_uninspectable_output_audio)
            {
                report.add(Mode::Block, "uninspectable_output_audio");
                block = true;
            }
            let mut all = String::new();
            let mut choice_segments: Vec<(usize, String)> = Vec::new();
            let mut next_seg_id = 0usize;
            for (name, text) in choice_texts(choice, chat) {
                let findings = self.output.scan(text);
                for (f, mode) in &findings {
                    report.add(*mode, &f.kind);
                    block |= *mode == Mode::Block;
                }
                let redactions: Vec<Finding> = findings
                    .into_iter()
                    .filter(|(_, m)| *m == Mode::Redact)
                    .map(|(f, _)| f)
                    .collect();
                if !redactions.is_empty() {
                    *text = detectors::redact(text, &redactions);
                }
                if is_tool_arg_name(&name) {
                    if let Ok(mut parsed) = wafi_common::json::from_str::<Value>(text) {
                        let mut modified = false;
                        let mut tool_sink = ExtraStreamSink::default();
                        self.scan_output_json_tree_tracked(
                            "",
                            &mut parsed,
                            &mut report,
                            &mut block,
                            &mut tool_sink,
                            &mut modified,
                        );
                        if !tool_sink.text.is_empty() {
                            if !all.is_empty() {
                                all.push('\n');
                            }
                            all.push_str(&tool_sink.text);
                        }
                        if !block {
                            for (_, val) in tool_sink.values {
                                if !val.is_empty() {
                                    choice_segments.push((next_seg_id, val));
                                    next_seg_id += 1;
                                }
                            }
                            for key in tool_sink.keys {
                                if !key.is_empty() {
                                    choice_segments.push((next_seg_id, key));
                                    next_seg_id += 1;
                                }
                            }
                        }
                        if modified && !block {
                            match wafi_common::json::to_string(&parsed) {
                                Ok(serialized) => *text = serialized,
                                Err(_) => {
                                    report.add(Mode::Block, "tool_arguments_serialization_failed");
                                    block = true;
                                }
                            }
                        }
                    } else {
                        if text.contains('\\') {
                            let (unescaped, _) = unescape_json_with_map(text);
                            for (f, mode) in self.output.scan(&unescaped) {
                                match mode {
                                    Mode::Block | Mode::Redact => {
                                        report.add(Mode::Block, &f.kind);
                                        block = true;
                                    }
                                    Mode::Detect => report.add(Mode::Detect, &f.kind),
                                    Mode::Off => {}
                                }
                            }
                            if !unescaped.is_empty() {
                                if !all.is_empty() {
                                    all.push('\n');
                                }
                                all.push_str(&unescaped);
                                choice_segments.push((next_seg_id, unescaped));
                                next_seg_id += 1;
                            }
                        }
                        if !block {
                            for piece in tool_arg_cross_segments(text) {
                                if !piece.is_empty() {
                                    choice_segments.push((next_seg_id, piece));
                                    next_seg_id += 1;
                                }
                            }
                        }
                    }
                }
                if !text.is_empty() {
                    if !all.is_empty() {
                        all.push('\n');
                    }
                    all.push_str(text);
                    choice_segments.push((next_seg_id, text.clone()));
                    next_seg_id += 1;
                }
            }
            if !block {
                let primary = if chat { "message" } else { "text" };
                let mut extra_sink = ExtraStreamSink::default();
                self.scan_choice_extra_fields(
                    choice,
                    primary,
                    &mut report,
                    &mut block,
                    &mut extra_sink,
                );
                if !extra_sink.text.is_empty() {
                    if !all.is_empty() {
                        all.push('\n');
                    }
                    all.push_str(&extra_sink.text);
                }
                if !block {
                    for (_, val) in extra_sink.values {
                        if !val.is_empty() {
                            choice_segments.push((next_seg_id, val));
                            next_seg_id += 1;
                        }
                    }
                    for key in extra_sink.keys {
                        if !key.is_empty() {
                            choice_segments.push((next_seg_id, key));
                            next_seg_id += 1;
                        }
                    }
                }
            }
            // Catch secrets or PII split across distinct sibling fields (values,
            // keys, or JSON-escaped tool arguments) of the same choice, even
            // when surrounded by benign alphanumeric fields that would
            // otherwise mask word boundaries.
            if !block {
                let seg_refs: Vec<(usize, &str, Cut)> = choice_segments
                    .iter()
                    .map(|(id, s)| (*id, s.as_str(), Cut::No))
                    .collect();
                for (f, mode) in scan_cross_segment_spans(&self.output, &seg_refs, &mut cross) {
                    match mode {
                        Mode::Block | Mode::Redact => {
                            report.add(Mode::Block, &f.kind);
                            block = true;
                        }
                        Mode::Detect => report.add(Mode::Detect, &f.kind),
                        Mode::Off => {}
                    }
                }
            }
            choices.push(Choice {
                block,
                text: all,
                segments: choice_segments,
                harm: None,
            });
        }

        // Inspect any non-standard top-level output fields (and handle
        // non-`choices` response shapes) so alternative schemas cannot pass
        // through output guardrails uninspected.
        let mut extra_blocked = false;
        let mut top_sink = ExtraStreamSink::default();
        let mut extra_keys: Vec<String> = Vec::new();
        let mut top_id_keys: Vec<String> = Vec::new();
        let mut top_id_segments: Vec<(usize, String)> = Vec::new();
        let mut top_extra_segments: Vec<(usize, String)> = Vec::new();
        let mut next_top_seg_id = 0usize;
        if let Some(obj) = json.as_object_mut() {
            self.scan_output_object_keys(
                obj,
                |k| SAFE_RESPONSE_METADATA_KEYS.contains(&k),
                &mut report,
                &mut extra_blocked,
                &mut top_sink,
            );
            for (k, v) in obj.iter_mut() {
                if is_safe_response_metadata_value(k.as_str(), v) {
                    continue;
                }
                if matches!(k.as_str(), "id" | "model" | "system_fingerprint")
                    && is_safe_short_identifier_value(v)
                {
                    let mut id_sink = ExtraStreamSink::default();
                    let mut id_blocked = false;
                    self.scan_output_json_tree(v, &mut report, &mut id_blocked, &mut id_sink);
                    if id_blocked {
                        extra_blocked = true;
                        extra_keys.push(k.clone());
                    } else {
                        top_id_keys.push(k.clone());
                        for (_, val) in id_sink.values {
                            if !val.is_empty() {
                                top_id_segments.push((next_top_seg_id, val));
                                next_top_seg_id += 1;
                            }
                        }
                    }
                    continue;
                }
                extra_keys.push(k.clone());
                self.scan_output_json_tree(v, &mut report, &mut extra_blocked, &mut top_sink);
            }
        } else {
            self.scan_output_json_tree(json, &mut report, &mut extra_blocked, &mut top_sink);
        }
        for (_, val) in top_sink.values {
            if !val.is_empty() {
                top_extra_segments.push((next_top_seg_id, val));
                next_top_seg_id += 1;
            }
        }
        for key in top_sink.keys {
            if !key.is_empty() {
                top_extra_segments.push((next_top_seg_id, key));
                next_top_seg_id += 1;
            }
        }
        let mut cross_response_blocked = false;
        if !extra_blocked && (top_id_segments.len() + top_extra_segments.len()) >= 2 {
            let top_refs: Vec<(usize, &str, Cut)> = top_id_segments
                .iter()
                .chain(top_extra_segments.iter())
                .map(|(id, s)| (*id, s.as_str(), Cut::No))
                .collect();
            for (f, mode) in scan_cross_segment_spans(&self.output, &top_refs, &mut cross) {
                match mode {
                    Mode::Block | Mode::Redact => {
                        report.add(Mode::Block, &f.kind);
                        extra_blocked = true;
                        cross_response_blocked = true;
                    }
                    Mode::Detect => report.add(Mode::Detect, &f.kind),
                    Mode::Off => {}
                }
            }
        }
        Answer {
            report,
            cross,
            choices,
            has_choices,
            extra_blocked,
            extra_text: top_sink.text,
            extra_keys,
            top_id_keys,
            top_id_segments,
            top_extra_segments,
            cross_response_blocked,
            extra_harm: None,
        }
    }

    /// Withhold what the checks refused of an answer read, and judge what is
    /// left of it across its choices.
    fn finish_completion(&self, json: &mut Value, answer: Answer) -> Report {
        let Answer {
            mut report,
            mut cross,
            choices,
            has_choices,
            mut extra_blocked,
            extra_text: _,
            extra_keys,
            top_id_keys,
            top_id_segments,
            top_extra_segments,
            mut cross_response_blocked,
            extra_harm,
        } = answer;
        let mut response_segments: Vec<(usize, String)> = Vec::new();
        let mut next_resp_seg_id = 0usize;
        for ((choice, chat), read) in completion_texts(json).into_iter().zip(choices) {
            let mut block = read.block;
            if let Some(harm) = read.harm {
                self.judge_harm(harm, &mut report, &mut block);
            }
            if block {
                withhold(choice, chat);
            } else {
                for (_, s) in read.segments {
                    response_segments.push((next_resp_seg_id, s));
                    next_resp_seg_id += 1;
                }
            }
        }
        if !extra_blocked {
            for (_, s) in top_extra_segments {
                response_segments.push((next_resp_seg_id, s));
                next_resp_seg_id += 1;
            }
        }
        // Surviving top-level identifiers (`id`, `model`, `system_fingerprint`)
        // remain on the response when unrelated `extra_keys` are stripped, so
        // they must ALWAYS be cross-scanned against one another and against all
        // surviving `choices` regardless of `extra_blocked`.
        for (_, s) in top_id_segments {
            response_segments.push((next_resp_seg_id, s));
            next_resp_seg_id += 1;
        }
        if response_segments.len() >= 2 {
            let resp_refs: Vec<(usize, &str, Cut)> = response_segments
                .iter()
                .map(|(id, s)| (*id, s.as_str(), Cut::No))
                .collect();
            for (f, mode) in scan_cross_segment_spans(&self.output, &resp_refs, &mut cross) {
                match mode {
                    Mode::Block | Mode::Redact => {
                        report.add(Mode::Block, &f.kind);
                        extra_blocked = true;
                        cross_response_blocked = true;
                    }
                    Mode::Detect => report.add(Mode::Detect, &f.kind),
                    Mode::Off => {}
                }
            }
        }
        if let Some(harm) = extra_harm.filter(|_| !extra_blocked) {
            self.judge_harm(harm, &mut report, &mut extra_blocked);
        }
        if cross_response_blocked {
            for (choice, chat) in completion_texts(json) {
                withhold(choice, chat);
            }
        }
        if extra_blocked {
            if has_choices && let Some(obj) = json.as_object_mut() {
                for k in extra_keys {
                    obj.remove(&k);
                }
                if cross_response_blocked {
                    for k in top_id_keys {
                        obj.remove(&k);
                    }
                }
            } else {
                *json = wafi_common::json!({
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": ""},
                        "finish_reason": "content_filter"
                    }]
                });
            }
        }
        report
    }
}
