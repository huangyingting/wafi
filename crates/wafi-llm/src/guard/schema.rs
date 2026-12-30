//! Request, response, message, and choice JSON schema constants and accessors.

use wafi_common::json::Value;

/// Maximum number of content parts permitted in a single message's `content`
/// array so callers cannot fragment prompts across thousands of parts.
pub(crate) const MAX_CONTENT_PARTS_PER_MESSAGE: usize = 64;

/// Maximum JSON nesting depth inspected in schema/request subtrees; deeper
/// payloads fail closed when input guardrails are active.
pub(super) const MAX_SCHEMA_DEPTH: usize = 64;

/// Top-level vendor/backend fields (e.g. vLLM pre-tokenized inputs, Jinja
/// chat templates, constrained-decoding grammars, raw multimodal blobs) that
/// cannot be reliably inspected by text guardrails and therefore fail closed
/// whenever any input guardrail is configured.
pub(super) const UNINSPECTABLE_TOP_LEVEL_FIELDS: &[&str] = &[
    "prompt_token_ids",
    "prompt_embeds",
    "chat_template",
    "chat_template_kwargs",
    "guided_json",
    "guided_regex",
    "guided_choice",
    "guided_grammar",
    "guided_decoding_backend",
    "structured_outputs",
    "multi_modal_data",
    "documents",
    "mm_processor_kwargs",
    "media_io_kwargs",
    "extra_body",
];

pub(super) fn exceeds_max_depth(value: &Value, remaining: usize) -> bool {
    if remaining == 0 {
        return matches!(value, Value::Object(_) | Value::Array(_));
    }
    match value {
        Value::Object(map) => map.values().any(|v| exceeds_max_depth(v, remaining - 1)),
        Value::Array(items) => items.iter().any(|v| exceeds_max_depth(v, remaining - 1)),
        _ => false,
    }
}

/// Structural JSON Schema / OpenAI wire keys that carry no caller prose on
/// their own; they are still scanned by `input.scan`/`injections.check` but
/// omitted from aggregated ML/Content-Safety document text to avoid diluting
/// prose with schema boilerplate.
pub(super) fn is_structural_schema_key(key: &str) -> bool {
    matches!(
        key,
        "type"
            | "properties"
            | "items"
            | "prefixItems"
            | "additionalProperties"
            | "patternProperties"
            | "required"
            | "description"
            | "title"
            | "default"
            | "const"
            | "enum"
            | "examples"
            | "pattern"
            | "$comment"
            | "$defs"
            | "definitions"
            | "$schema"
            | "$id"
            | "$ref"
            | "anyOf"
            | "oneOf"
            | "allOf"
            | "not"
            | "if"
            | "then"
            | "else"
            | "dependentSchemas"
            | "dependentRequired"
            | "function"
            | "parameters"
            | "json_schema"
            | "schema"
            | "strict"
            | "name"
            | "format"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "minLength"
            | "maxLength"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "content"
            | "include_usage"
    )
}

pub(super) fn is_structural_schema_value(val: &str) -> bool {
    matches!(
        val,
        "object"
            | "string"
            | "number"
            | "integer"
            | "boolean"
            | "array"
            | "null"
            | "function"
            | "json_schema"
            | "json_object"
            | "text"
            | "content"
            | "auto"
            | "none"
    )
}

/// Validate a single `messages[].content` part object when input guardrails
/// are active; returns the inspectable field name (`"text"` or `"refusal"`), or
/// `Err(reason)` if the part is uninspectable (e.g. image/audio/file/unknown).
pub(super) fn inspectable_content_part_field(part: &Value) -> Result<&'static str, &'static str> {
    let Some(map) = part.as_object() else {
        return Err("message content parts must be JSON objects");
    };
    let part_type = match map.get("type") {
        None => None,
        Some(Value::String(t)) => Some(t.as_str()),
        Some(_) => return Err("message content part 'type' must be a string"),
    };
    match part_type {
        None | Some("text" | "input_text" | "output_text") => {
            if !matches!(map.get("text"), Some(Value::String(_))) {
                return Err("text content part must contain a string 'text' field");
            }
            if !map.keys().all(|k| matches!(k.as_str(), "type" | "text")) {
                return Err("text content part contains uninspectable fields");
            }
            Ok("text")
        }
        Some("refusal") => {
            if !matches!(map.get("refusal"), Some(Value::String(_))) {
                return Err("refusal content part must contain a string 'refusal' field");
            }
            if !map.keys().all(|k| matches!(k.as_str(), "type" | "refusal")) {
                return Err("refusal content part contains uninspectable fields");
            }
            Ok("refusal")
        }
        Some(_) => Err("non-text multimodal content parts cannot be inspected by guardrails"),
    }
}

pub(super) fn content_part_text_mut(part: &mut Value) -> Option<&mut String> {
    let map = part.as_object_mut()?;
    let key = if map.get("text").is_some_and(Value::is_string) {
        "text"
    } else if map.get("refusal").is_some_and(Value::is_string) {
        "refusal"
    } else {
        return None;
    };
    match map.get_mut(key) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

/// Standard top-level keys of an OpenAI / Azure OpenAI completion request.
/// Any non-standard top-level key is itself scanned/redacted as untrusted
/// input so callers cannot smuggle PII, secrets, or prompt injections in
/// object property names.
pub(super) const STANDARD_REQUEST_KEYS: &[&str] = &[
    "model",
    "messages",
    "prompt",
    "suffix",
    "tools",
    "functions",
    "prediction",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "best_of",
    "temperature",
    "top_p",
    "presence_penalty",
    "frequency_penalty",
    "stop",
    "logprobs",
    "top_logprobs",
    "prompt_logprobs",
    "response_format",
    "tool_choice",
    "parallel_tool_calls",
    "seed",
    "user",
    "metadata",
    "logit_bias",
    "service_tier",
    "store",
    "reasoning_effort",
    "modalities",
    "audio",
    "echo",
    "web_search_options",
];

pub(super) const STANDARD_MESSAGE_KEYS: &[&str] = &[
    "role",
    "content",
    "name",
    "reasoning_content",
    "reasoning",
    "refusal",
    "tool_calls",
    "function_call",
    "tool_call_id",
    "audio",
];

pub(super) const STANDARD_PREDICTION_KEYS: &[&str] = &["type", "content"];

/// Top-level response metadata keys that carry protocol framing rather than
/// model-generated prose.
pub(super) const SAFE_RESPONSE_METADATA_KEYS: &[&str] = &[
    "id",
    "object",
    "created",
    "model",
    "choices",
    "usage",
    "system_fingerprint",
    "service_tier",
    "prompt_filter_results",
];

/// Fields of a chat message (or a streamed delta) that carry generated
/// text besides tool calls.
pub(super) const MESSAGE_TEXTS: &[&str] = &[
    "content",
    "reasoning_content",
    "reasoning",
    "thinking",
    "refusal",
];

/// Standard OpenAI/compatible `finish_reason` framing literals.
pub(super) const SAFE_FINISH_REASONS: &[&str] = &[
    "stop",
    "length",
    "tool_calls",
    "content_filter",
    "function_call",
];

/// Standard OpenAI/compatible `content[].type` framing literals.
pub(super) const SAFE_CONTENT_PART_TYPES: &[&str] = &[
    "text",
    "output_text",
    "refusal",
    "thinking",
    "audio",
    "image_url",
    "input_text",
    "input_audio",
];

/// Standard OpenAI/compatible `annotations[].type` framing literals.
pub(super) const SAFE_ANNOTATION_TYPES: &[&str] = &["url_citation", "file_citation", "file_path"];

/// Choice-level metadata keys that carry framing rather than generated prose.
/// Values of these keys are still type/allowlist-validated in
/// `scan_choice_extra_fields`.
pub(super) const SAFE_CHOICE_METADATA_KEYS: &[&str] = &[
    "index",
    "finish_reason",
    "logprobs",
    "token_ids",
    "content_filter_results",
];

/// Maximum Unix timestamp accepted as a safe metadata integer (`created`,
/// `audio.expires_at`): year 2100 (10 digits), strictly shorter than 12–19
/// digit numeric PII (credit cards, Aadhaar, NIK, national IDs).
pub(super) const MAX_SAFE_TIMESTAMP: u64 = 4_102_444_800;

/// Maximum safe token count integer inside `usage` (100M = 9 digits, strictly
/// shorter than numeric PII formats).
pub(super) const MAX_SAFE_USAGE_TOKENS: u64 = 100_000_000;

/// Maximum safe array/position index in framing metadata (`choice.index`,
/// `tool_calls[].index`, `prompt_index`).
pub(super) const MAX_SAFE_INDEX: u64 = 1_000_000;

/// Standard OpenAI / Azure OpenAI / Anthropic / vLLM numeric token-usage keys.
/// Any non-standard key inside `"usage"` causes `is_numeric_usage_value` to
/// return `false` so `"usage"` is scanned (keys and values) by output guards.
pub(super) const STANDARD_USAGE_KEYS: &[&str] = &[
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "input_tokens",
    "output_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
    "prompt_tokens_details",
    "completion_tokens_details",
    "input_tokens_details",
    "output_tokens_details",
    "prompt_cache_hit_tokens",
    "prompt_cache_miss_tokens",
    "cached_tokens",
    "audio_tokens",
    "text_tokens",
    "image_tokens",
    "reasoning_tokens",
    "accepted_prediction_tokens",
    "rejected_prediction_tokens",
    "ephemeral_5m_input_tokens",
    "ephemeral_1h_input_tokens",
    "web_search_requests",
    "server_tool_use",
    "cache_creation",
];

pub(super) fn is_safe_response_metadata_value(key: &str, value: &Value) -> bool {
    match key {
        "choices" => value.is_array(),
        "created" => value.is_null() || value.as_u64().is_some_and(|t| t <= MAX_SAFE_TIMESTAMP),
        "object" => {
            value.is_null()
                || value.as_str().is_some_and(|s| {
                    matches!(
                        s,
                        "chat.completion"
                            | "chat.completion.chunk"
                            | "text_completion"
                            | "completion"
                            | "list"
                    )
                })
        }
        "service_tier" => {
            value.is_null()
                || value.as_str().is_some_and(|s| {
                    matches!(s, "auto" | "default" | "flex" | "scale" | "priority")
                })
        }
        "usage" => value.is_null() || (value.is_object() && is_numeric_usage_value(value)),
        "prompt_filter_results" => value.is_null() || is_safe_filter_results(value),
        _ => false,
    }
}

pub(super) fn is_numeric_usage_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Number(n) => n.as_u64().is_some_and(|v| v <= MAX_SAFE_USAGE_TOKENS),
        Value::Object(map) => map
            .iter()
            .all(|(k, v)| STANDARD_USAGE_KEYS.contains(&k.as_str()) && is_numeric_usage_value(v)),
        _ => false,
    }
}

pub(super) fn is_safe_filter_results(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) => true,
        Value::Number(n) => n.as_u64().is_some_and(|v| v <= MAX_SAFE_INDEX),
        Value::String(s) => matches!(s.as_str(), "safe" | "low" | "medium" | "high"),
        Value::Array(items) => items.iter().all(is_safe_filter_results),
        Value::Object(map) => map.iter().all(|(k, v)| {
            matches!(
                k.as_str(),
                "hate"
                    | "self_harm"
                    | "sexual"
                    | "violence"
                    | "jailbreak"
                    | "profanity"
                    | "protected_material_text"
                    | "protected_material_code"
                    | "filtered"
                    | "detected"
                    | "severity"
                    | "prompt_index"
                    | "content_filter_results"
            ) && is_safe_filter_results(v)
        }),
    }
}

pub(super) fn is_safe_short_identifier_value(value: &Value) -> bool {
    value.is_null()
        || value.as_str().is_some_and(|s| {
            s.len() <= 128
                && !s.bytes().any(|b| b.is_ascii_whitespace())
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/')
                })
        })
}

pub(super) fn has_uninspectable_output_audio(message: &Value) -> bool {
    message
        .get("audio")
        .and_then(|a| a.get("data"))
        .is_some_and(|d| !d.is_null() && d.as_str() != Some(""))
}

/// Mutable views of the generated texts in a chat message or delta, each
/// under a name that stays the same across a stream's chunks: the text
/// fields, array content parts, audio transcript, annotations, tool-call
/// names/arguments, and legacy function-call name/arguments.
pub(super) fn message_texts(message: &mut Value) -> Vec<(String, &mut String)> {
    let mut out = Vec::new();
    let Value::Object(fields) = message else {
        return out;
    };
    for (field, value) in fields.iter_mut() {
        match (field.as_str(), value) {
            (name, Value::String(text)) if MESSAGE_TEXTS.contains(&name) => {
                out.push((name.to_string(), text));
            }
            ("content", Value::Array(parts)) => {
                for (i, part) in parts.iter_mut().enumerate() {
                    if let Value::Object(map) = part {
                        for (k, v) in map.iter_mut() {
                            if let Value::String(text) = v
                                && matches!(
                                    k.as_str(),
                                    "text" | "refusal" | "thinking" | "transcript"
                                )
                            {
                                out.push((format!("content_part:{i}:{k}"), text));
                            }
                        }
                    }
                }
            }
            ("tool_calls", Value::Array(calls)) => {
                for (position, call) in calls.iter_mut().enumerate() {
                    let index = call
                        .get("index")
                        .and_then(Value::as_u64)
                        .unwrap_or(position as u64);
                    if let Value::Object(call_map) = call {
                        for (ck, cv) in call_map.iter_mut() {
                            match (ck.as_str(), cv) {
                                ("id", Value::String(id)) => {
                                    out.push((format!("tool_id:{index}"), id));
                                }
                                ("function", Value::Object(func)) => {
                                    for (k, v) in func.iter_mut() {
                                        match (k.as_str(), v) {
                                            ("name", Value::String(name)) => {
                                                out.push((format!("tool_name:{index}"), name));
                                            }
                                            ("arguments", Value::String(arguments)) => {
                                                out.push((format!("tool:{index}"), arguments));
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                ("custom", Value::Object(custom)) => {
                                    for (k, v) in custom.iter_mut() {
                                        match (k.as_str(), v) {
                                            ("name", Value::String(name)) => {
                                                out.push((
                                                    format!("tool_custom_name:{index}"),
                                                    name,
                                                ));
                                            }
                                            ("input", Value::String(input)) => {
                                                out.push((format!("tool_custom:{index}"), input));
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            ("function_call", Value::Object(call)) => {
                for (k, v) in call.iter_mut() {
                    match (k.as_str(), v) {
                        ("name", Value::String(name)) => {
                            out.push(("function_call_name".into(), name));
                        }
                        ("arguments", Value::String(arguments)) => {
                            out.push(("function_call".into(), arguments));
                        }
                        _ => {}
                    }
                }
            }
            ("audio", Value::Object(audio)) => {
                for (ak, av) in audio.iter_mut() {
                    match (ak.as_str(), av) {
                        ("id", Value::String(id)) => {
                            out.push(("audio_id".into(), id));
                        }
                        ("transcript", Value::String(transcript)) => {
                            out.push(("audio_transcript".into(), transcript));
                        }
                        _ => {}
                    }
                }
            }
            ("annotations", Value::Array(anns)) => {
                for (i, ann) in anns.iter_mut().enumerate() {
                    if let Value::Object(map) = ann {
                        for (k, v) in map.iter_mut() {
                            match (k.as_str(), v) {
                                ("url_citation", Value::Object(cit)) => {
                                    for (ck, cv) in cit.iter_mut() {
                                        if matches!(ck.as_str(), "url" | "title")
                                            && let Value::String(text) = cv
                                        {
                                            out.push((
                                                format!("annotation:{i}:url_citation:{ck}"),
                                                text,
                                            ));
                                        }
                                    }
                                }
                                ("text", Value::String(text)) => {
                                    out.push((format!("annotation:{i}:text"), text));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Put `text` in a message or delta under its name (see
/// [`message_texts`]), creating the field when it is not there.
pub(super) fn set_message_text(message: &mut Value, name: &str, text: String) {
    if !message.is_object() {
        *message = Value::Object(Default::default());
    }
    if let Some(index) = name.strip_prefix("tool:") {
        let index: u64 = index.parse().unwrap_or(0);
        if !message["tool_calls"].is_array() {
            message["tool_calls"] = Value::Array(Vec::new());
        }
        let calls = message["tool_calls"].as_array_mut().expect("an array");
        let position = calls
            .iter()
            .position(|c| c.get("index").and_then(Value::as_u64) == Some(index));
        let call = match position {
            Some(p) => &mut calls[p],
            None => {
                calls.push(wafi_common::json!({"index": index, "function": {}}));
                calls.last_mut().expect("just pushed")
            }
        };
        call["function"]["arguments"] = Value::String(text);
    } else if let Some(index) = name.strip_prefix("tool_custom:") {
        let index: u64 = index.parse().unwrap_or(0);
        if !message["tool_calls"].is_array() {
            message["tool_calls"] = Value::Array(Vec::new());
        }
        let calls = message["tool_calls"].as_array_mut().expect("an array");
        let position = calls
            .iter()
            .position(|c| c.get("index").and_then(Value::as_u64) == Some(index));
        let call = match position {
            Some(p) => &mut calls[p],
            None => {
                calls.push(wafi_common::json!({"index": index, "custom": {}}));
                calls.last_mut().expect("just pushed")
            }
        };
        if !call["custom"].is_object() {
            call["custom"] = Value::Object(Default::default());
        }
        call["custom"]["input"] = Value::String(text);
    } else if let Some(index) = name.strip_prefix("tool_custom_name:") {
        let index: u64 = index.parse().unwrap_or(0);
        if text.is_empty() {
            if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut)
                && let Some(call) = calls
                    .iter_mut()
                    .find(|c| c.get("index").and_then(Value::as_u64) == Some(index))
                && let Some(custom) = call.get_mut("custom").and_then(Value::as_object_mut)
            {
                custom.remove("name");
            }
            return;
        }
        if !message["tool_calls"].is_array() {
            message["tool_calls"] = Value::Array(Vec::new());
        }
        let calls = message["tool_calls"].as_array_mut().expect("an array");
        let position = calls
            .iter()
            .position(|c| c.get("index").and_then(Value::as_u64) == Some(index));
        let call = match position {
            Some(p) => &mut calls[p],
            None => {
                calls.push(wafi_common::json!({"index": index, "custom": {}}));
                calls.last_mut().expect("just pushed")
            }
        };
        if !call["custom"].is_object() {
            call["custom"] = Value::Object(Default::default());
        }
        call["custom"]["name"] = Value::String(text);
    } else if let Some(index) = name.strip_prefix("tool_id:") {
        let index: u64 = index.parse().unwrap_or(0);
        if text.is_empty() {
            if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut)
                && let Some(call) = calls
                    .iter_mut()
                    .find(|c| c.get("index").and_then(Value::as_u64) == Some(index))
                && let Some(obj) = call.as_object_mut()
            {
                obj.remove("id");
            }
            return;
        }
        if !message["tool_calls"].is_array() {
            message["tool_calls"] = Value::Array(Vec::new());
        }
        let calls = message["tool_calls"].as_array_mut().expect("an array");
        let position = calls
            .iter()
            .position(|c| c.get("index").and_then(Value::as_u64) == Some(index));
        let call = match position {
            Some(p) => &mut calls[p],
            None => {
                calls.push(wafi_common::json!({"index": index}));
                calls.last_mut().expect("just pushed")
            }
        };
        call["id"] = Value::String(text);
    } else if let Some(index) = name.strip_prefix("tool_name:") {
        let index: u64 = index.parse().unwrap_or(0);
        if text.is_empty() {
            if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut)
                && let Some(call) = calls
                    .iter_mut()
                    .find(|c| c.get("index").and_then(Value::as_u64) == Some(index))
                && let Some(func) = call.get_mut("function").and_then(Value::as_object_mut)
            {
                func.remove("name");
            }
            return;
        }
        if !message["tool_calls"].is_array() {
            message["tool_calls"] = Value::Array(Vec::new());
        }
        let calls = message["tool_calls"].as_array_mut().expect("an array");
        let position = calls
            .iter()
            .position(|c| c.get("index").and_then(Value::as_u64) == Some(index));
        let call = match position {
            Some(p) => &mut calls[p],
            None => {
                calls.push(wafi_common::json!({"index": index, "function": {}}));
                calls.last_mut().expect("just pushed")
            }
        };
        call["function"]["name"] = Value::String(text);
    } else if name == "function_call" {
        message["function_call"]["arguments"] = Value::String(text);
    } else if name == "function_call_name" {
        if text.is_empty() {
            if let Some(fc) = message
                .get_mut("function_call")
                .and_then(Value::as_object_mut)
            {
                fc.remove("name");
            }
            return;
        }
        message["function_call"]["name"] = Value::String(text);
    } else if name == "audio_id" {
        if !message["audio"].is_object() {
            message["audio"] = Value::Object(Default::default());
        }
        message["audio"]["id"] = Value::String(text);
    } else if name == "audio_transcript" {
        if !message["audio"].is_object() {
            message["audio"] = Value::Object(Default::default());
        }
        message["audio"]["transcript"] = Value::String(text);
    } else if let Some(rest) = name.strip_prefix("content_part:")
        && let Some((idx_str, field)) = rest.split_once(':')
        && let Ok(idx) = idx_str.parse::<usize>()
    {
        if !message["content"].is_array() {
            message["content"] = Value::Array(Vec::new());
        }
        let parts = message["content"].as_array_mut().expect("an array");
        while parts.len() <= idx {
            parts.push(Value::Object(Default::default()));
        }
        if !parts[idx].is_object() {
            parts[idx] = Value::Object(Default::default());
        }
        parts[idx][field] = Value::String(text);
    } else if let Some(rest) = name.strip_prefix("annotation:")
        && let Some((idx_str, field)) = rest.split_once(':')
        && let Ok(idx) = idx_str.parse::<usize>()
    {
        if !message["annotations"].is_array() {
            message["annotations"] = Value::Array(Vec::new());
        }
        let anns = message["annotations"].as_array_mut().expect("an array");
        while anns.len() <= idx {
            anns.push(Value::Object(Default::default()));
        }
        if !anns[idx].is_object() {
            anns[idx] = Value::Object(Default::default());
        }
        if let Some(ck) = field.strip_prefix("url_citation:") {
            if !anns[idx]["url_citation"].is_object() {
                anns[idx]["url_citation"] = Value::Object(Default::default());
            }
            anns[idx]["url_citation"][ck] = Value::String(text);
        } else {
            anns[idx][field] = Value::String(text);
        }
    } else {
        message[name] = Value::String(text);
    }
}

/// Log probabilities and raw token IDs repeat the generated tokens and their
/// likeliest alternatives, so they would carry whatever the filters take out
/// of the text: with output protection on they are not passed on.
pub(super) fn drop_logprobs(choice: &mut Value) {
    if let Some(choice) = choice.as_object_mut() {
        if choice.get("logprobs").is_some_and(|l| !l.is_null()) {
            choice.insert("logprobs".into(), Value::Null);
        }
        choice.remove("prompt_logprobs");
        choice.remove("token_ids");
        choice.remove("prompt_token_ids");
        for sub in ["message", "delta"] {
            if let Some(obj) = choice.get_mut(sub).and_then(Value::as_object_mut) {
                obj.remove("token_ids");
                obj.remove("prompt_token_ids");
            }
        }
    }
}

pub(super) fn drop_top_level_logprobs(json: &mut Value) {
    if let Some(obj) = json.as_object_mut() {
        obj.remove("prompt_logprobs");
        obj.remove("prompt_token_ids");
        obj.remove("token_ids");
    }
}

/// Request parameters asking for log probabilities or raw token IDs
/// (see [`drop_logprobs`]).
pub(super) const LOGPROB_PARAMS: &[&str] = &[
    "logprobs",
    "top_logprobs",
    "prompt_logprobs",
    "return_token_ids",
    "return_tokens_as_token_ids",
];

/// Mutable views of completion choices: (choice, chat).
pub(super) fn completion_texts(json: &mut Value) -> Vec<(&mut Value, bool)> {
    let mut out = Vec::new();
    if let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            let chat = choice.get("message").is_some();
            out.push((choice, chat));
        }
    }
    out
}

/// The generated texts of a choice (see [`message_texts`]).
pub(super) fn choice_texts(choice: &mut Value, chat: bool) -> Vec<(String, &mut String)> {
    if chat {
        return choice
            .get_mut("message")
            .map(message_texts)
            .unwrap_or_default();
    }
    match choice.get_mut("text") {
        Some(Value::String(text)) => vec![("text".into(), text)],
        _ => Vec::new(),
    }
}

pub(super) fn canonical_choice_index(choice: &Value) -> Value {
    Value::Number(
        choice
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .into(),
    )
}

/// Empty a blocked choice: rebuild with canonical framing keys only so no text,
/// untrusted `role`/`index`, non-object `message`, tool call, audio, annotation,
/// citation context, or vendor extension can leak.
pub(super) fn withhold(choice: &mut Value, chat: bool) {
    let index = canonical_choice_index(choice);
    if chat {
        let mut message = wafi_common::json::Map::new();
        message.insert("role".into(), Value::String("assistant".into()));
        if let Some(existing) = choice.get("message").and_then(Value::as_object) {
            for &field in MESSAGE_TEXTS {
                if existing.contains_key(field) {
                    message.insert(field.into(), Value::String(String::new()));
                }
            }
        }
        message.insert("content".into(), Value::String(String::new()));
        *choice = wafi_common::json!({
            "index": index,
            "message": Value::Object(message),
            "finish_reason": "content_filter",
        });
    } else {
        *choice = wafi_common::json!({
            "index": index,
            "text": "",
            "finish_reason": "content_filter",
        });
    }
}

/// Empty a blocked streaming choice's `delta` (or `text`) with canonical framing
/// only so untrusted `index`, `role`, non-object `delta`, non-string `text`, or
/// sibling/vendor-extension fields cannot leak when stopping early.
pub(super) fn clear_stream_choice(choice: &mut Value, chat: bool) {
    let index = canonical_choice_index(choice);
    if chat {
        let mut delta = wafi_common::json::Map::new();
        if choice
            .get("delta")
            .and_then(|d| d.get("role"))
            .and_then(Value::as_str)
            == Some("assistant")
        {
            delta.insert("role".into(), Value::String("assistant".into()));
        }
        *choice = wafi_common::json!({
            "index": index,
            "delta": Value::Object(delta),
            "finish_reason": "content_filter",
        });
    } else {
        *choice = wafi_common::json!({
            "index": index,
            "text": "",
            "finish_reason": "content_filter",
        });
    }
}
