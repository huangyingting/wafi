//! Positive validation of `/v1/embeddings` and `/v1/responses` requests.
//!
//! The Responses API can reach state held by the backend (stored responses,
//! conversations, files, prompt templates) and tools the backend runs itself
//! (web and file search, code, MCP servers). The gateway shares one backend
//! credential between callers and cannot inspect any of that, so all of it is
//! refused: only what the request itself carries reaches the model.

use wafi_common::json::{Map, Value};

use crate::config::RequestLimits;
use crate::guard::MAX_CONTENT_PARTS_PER_MESSAGE;
use crate::validate::{Invalid, fail, optional_bool, optional_number, optional_uint};

/// Inputs in one embeddings request (OpenAI's limit).
const MAX_EMBEDDING_INPUTS: usize = 2048;

fn token_ids(items: &[Value]) -> bool {
    !items.is_empty() && items.iter().all(Value::is_u64)
}

fn model(body: &Map) -> Result<(), Invalid> {
    match body.get("model") {
        Some(Value::String(m)) if !m.is_empty() && m.len() <= 256 => Ok(()),
        _ => fail("'model' must be a non-empty string"),
    }
}

/// A field that must be absent or null.
fn absent(body: &Map, field: &str, why: &str) -> Result<(), Invalid> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(_) => fail(format!("'{field}' is not supported: {why}")),
    }
}

pub(crate) fn validate_embeddings(body: &Map) -> Result<(), Invalid> {
    model(body)?;
    let ok = match body.get("input") {
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(items)) if !items.is_empty() => {
            if items.len() > MAX_EMBEDDING_INPUTS && !token_ids(items) {
                return fail(format!("at most {MAX_EMBEDDING_INPUTS} inputs are allowed"));
            }
            items
                .iter()
                .all(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                || token_ids(items)
                || items
                    .iter()
                    .all(|v| v.as_array().is_some_and(|ids| token_ids(ids)))
        }
        _ => false,
    };
    if !ok {
        return fail("'input' must be a string, a list of strings, or token IDs");
    }
    for field in ["messages", "prompt", "suffix"] {
        absent(body, field, "send the text as 'input'")?;
    }
    match body.get("encoding_format") {
        None | Some(Value::Null) => {}
        Some(Value::String(f)) if f == "float" || f == "base64" => {}
        Some(_) => return fail("'encoding_format' must be 'float' or 'base64'"),
    }
    optional_uint(body, "dimensions", 1, 65_536)?;
    match body.get("stream") {
        None | Some(Value::Null | Value::Bool(false)) => Ok(()),
        Some(_) => fail("embeddings cannot be streamed"),
    }
}

/// An object holding no key outside `allowed`.
fn only_keys(map: &Map, allowed: &[&str], at: &str) -> Result<(), Invalid> {
    match map.keys().find(|k| !allowed.contains(&k.as_str())) {
        None => Ok(()),
        Some(k) => fail(format!(
            "{at}: field '{}' is not supported",
            k.chars().take(64).collect::<String>()
        )),
    }
}

fn required_str(map: &Map, field: &str, at: &str) -> Result<(), Invalid> {
    match map.get(field) {
        Some(Value::String(_)) => Ok(()),
        _ => fail(format!("{at}.{field} must be a string")),
    }
}

fn optional_str(map: &Map, field: &str, at: &str) -> Result<(), Invalid> {
    match map.get(field) {
        None | Some(Value::Null | Value::String(_)) => Ok(()),
        Some(_) => fail(format!("{at}.{field} must be a string")),
    }
}

/// The content parts of a message or a tool's output.
fn parts(parts: &[Value], at: &str) -> Result<(), Invalid> {
    if parts.len() > MAX_CONTENT_PARTS_PER_MESSAGE {
        return fail(format!(
            "{at} allows at most {MAX_CONTENT_PARTS_PER_MESSAGE} parts"
        ));
    }
    for part in parts {
        let Value::Object(part) = part else {
            return fail(format!("{at} parts must be objects"));
        };
        let allowed: &[&str] = match part.get("type").and_then(Value::as_str) {
            Some("input_text") => &["type", "text"],
            Some("output_text") => &["type", "text", "annotations", "logprobs"],
            Some("refusal") => &["type", "refusal"],
            // A file or image ID names something uploaded to the backend,
            // possibly by another caller: only inline data and URLs.
            Some("input_image") => &["type", "image_url", "detail"],
            Some("input_file") => &["type", "file_data", "file_url", "filename"],
            _ => return fail(format!("{at}: unsupported content part type")),
        };
        only_keys(part, allowed, at)?;
    }
    Ok(())
}

fn item(item: &Value, i: usize) -> Result<(), Invalid> {
    let at = format!("input[{i}]");
    let Value::Object(map) = item else {
        return fail(format!("{at} must be an object"));
    };
    optional_str(map, "id", &at)?;
    match map.get("status") {
        None | Some(Value::Null) => {}
        Some(Value::String(s))
            if matches!(s.as_str(), "in_progress" | "completed" | "incomplete") => {}
        Some(_) => return fail(format!("{at}.status is invalid")),
    }
    let kind = match map.get("type") {
        None => "message",
        Some(Value::String(kind)) => kind,
        Some(_) => return fail(format!("{at}.type must be a string")),
    };
    match kind {
        "message" => {
            only_keys(map, &["type", "id", "status", "role", "content"], &at)?;
            match map.get("role").and_then(Value::as_str) {
                Some("system" | "developer" | "user" | "assistant") => {}
                _ => return fail(format!("{at}.role is invalid")),
            }
            match map.get("content") {
                Some(Value::String(_)) => Ok(()),
                Some(Value::Array(content)) => parts(content, &format!("{at}.content")),
                _ => fail(format!("{at}.content must be a string or an array")),
            }
        }
        "function_call" => {
            only_keys(
                map,
                &["type", "id", "status", "call_id", "name", "arguments"],
                &at,
            )?;
            required_str(map, "call_id", &at)?;
            required_str(map, "name", &at)?;
            required_str(map, "arguments", &at)
        }
        "custom_tool_call" => {
            only_keys(
                map,
                &["type", "id", "status", "call_id", "name", "input"],
                &at,
            )?;
            required_str(map, "call_id", &at)?;
            required_str(map, "name", &at)?;
            required_str(map, "input", &at)
        }
        "function_call_output" | "custom_tool_call_output" => {
            only_keys(map, &["type", "id", "status", "call_id", "output"], &at)?;
            required_str(map, "call_id", &at)?;
            match map.get("output") {
                Some(Value::String(_)) => Ok(()),
                Some(Value::Array(output)) => parts(output, &format!("{at}.output")),
                _ => fail(format!("{at}.output must be a string or an array")),
            }
        }
        "reasoning" => {
            only_keys(
                map,
                &[
                    "type",
                    "id",
                    "status",
                    "summary",
                    "content",
                    "encrypted_content",
                ],
                &at,
            )?;
            optional_str(map, "encrypted_content", &at)?;
            for (field, kind) in [("summary", "summary_text"), ("content", "reasoning_text")] {
                match map.get(field) {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(texts)) if texts.len() <= MAX_CONTENT_PARTS_PER_MESSAGE => {
                        for text in texts {
                            let ok = text.as_object().is_some_and(|t| {
                                t.get("type").and_then(Value::as_str) == Some(kind)
                                    && t.get("text").is_some_and(Value::is_string)
                                    && t.len() == 2
                            });
                            if !ok {
                                return fail(format!("{at}.{field} is invalid"));
                            }
                        }
                    }
                    Some(_) => return fail(format!("{at}.{field} is invalid")),
                }
            }
            Ok(())
        }
        // `item_reference` and the items of tools the backend runs.
        _ => fail(format!("{at}: unsupported item type")),
    }
}

/// Only tools the caller runs: the backend's own act outside the gateway.
fn caller_tool(tool: &Value) -> bool {
    matches!(
        tool.get("type").and_then(Value::as_str),
        Some("function" | "custom")
    )
}

pub(crate) fn validate_responses(body: &Map, limits: &RequestLimits) -> Result<(), Invalid> {
    model(body)?;
    match body.get("input") {
        Some(Value::String(s)) if !s.is_empty() => {}
        Some(Value::Array(items)) if !items.is_empty() => {
            if items.len() > limits.max_messages {
                return fail(format!(
                    "at most {} input items are allowed",
                    limits.max_messages
                ));
            }
            for (i, value) in items.iter().enumerate() {
                item(value, i)?;
            }
        }
        _ => return fail("'input' must be a non-empty string or array"),
    }
    match body.get("instructions") {
        None | Some(Value::Null | Value::String(_)) => {}
        Some(_) => return fail("'instructions' must be a string"),
    }
    let stored = "the gateway does not keep responses or conversations";
    absent(body, "previous_response_id", stored)?;
    absent(body, "conversation", stored)?;
    absent(
        body,
        "prompt",
        "stored prompt templates cannot be inspected",
    )?;
    for field in ["messages", "suffix"] {
        absent(body, field, "not a Responses API field")?;
    }
    for field in ["store", "background"] {
        match body.get(field) {
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(_) => return fail(format!("'{field}' must be false: {stored}")),
        }
    }
    match body.get("include") {
        None | Some(Value::Null) => {}
        Some(Value::Array(include)) if include.is_empty() => {}
        Some(_) => return fail("'include' is not supported"),
    }
    match body.get("tools") {
        None | Some(Value::Null) => {}
        Some(Value::Array(tools)) if tools.iter().all(caller_tool) => {}
        Some(_) => return fail("'tools' may only hold 'function' and 'custom' tools"),
    }
    match body.get("tool_choice") {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) if matches!(c.as_str(), "auto" | "none" | "required") => {}
        Some(choice) if caller_tool(choice) => {}
        Some(_) => return fail("'tool_choice' is not supported"),
    }
    match body.get("truncation") {
        None | Some(Value::Null) => {}
        Some(Value::String(t)) if t == "auto" || t == "disabled" => {}
        Some(_) => return fail("'truncation' must be 'auto' or 'disabled'"),
    }
    optional_bool(body, "stream")?;
    if let Some(options) = body.get("stream_options")
        && !(options.is_object() || options.is_null())
    {
        return fail("'stream_options' must be an object");
    }
    optional_uint(body, "max_output_tokens", 1, limits.max_output_tokens)?;
    optional_uint(body, "max_tokens", 1, limits.max_output_tokens)?;
    optional_uint(body, "n", 1, limits.max_n)?;
    optional_uint(body, "max_tool_calls", 1, 1024)?;
    optional_uint(body, "top_logprobs", 0, limits.max_logprobs)?;
    optional_number(body, "temperature", 0.0, 2.0)?;
    optional_number(body, "top_p", 0.0, 1.0)
}

/// Whether a backend's answer is vectors and nothing else.
pub(crate) fn is_embeddings_answer(value: &Value) -> bool {
    let vector = |v: &Value| match v {
        Value::Array(numbers) => numbers.iter().all(Value::is_number),
        Value::String(base64) => base64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
        _ => false,
    };
    let Some(map) = value.as_object() else {
        return false;
    };
    map.keys().all(|k| {
        matches!(
            k.as_str(),
            "object" | "data" | "model" | "usage" | "id" | "created"
        )
    }) && map
        .get("data")
        .and_then(Value::as_array)
        .is_some_and(|data| {
            data.iter().all(|entry| {
                entry.as_object().is_some_and(|e| {
                    e.keys()
                        .all(|k| matches!(k.as_str(), "object" | "index" | "embedding"))
                        && e.get("embedding").is_some_and(vector)
                })
            })
        })
}

#[cfg(test)]
mod tests {
    use crate::config::RequestLimits;
    use crate::validate::{Endpoint, validate};
    use wafi_common::json;
    use wafi_common::json::Value;

    fn check(endpoint: Endpoint, v: Value) -> bool {
        validate(endpoint, v.as_object().unwrap(), &RequestLimits::default()).is_ok()
    }

    #[test]
    fn embeddings_take_text_or_token_ids() {
        for input in [
            json!("a"),
            json!(["a", "b"]),
            json!([1, 2, 3]),
            json!([[1], [2, 3]]),
        ] {
            let body = json!({"model": "m", "input": input});
            assert!(check(Endpoint::Embeddings, body.clone()), "{body}");
        }
        for body in [
            json!({"model": "m"}),
            json!({"model": "m", "input": []}),
            json!({"model": "m", "input": ["a", 1]}),
            json!({"model": "m", "input": [{"x": 1}]}),
            json!({"model": "m", "input": "a", "stream": true}),
            json!({"model": "m", "input": "a", "messages": []}),
            json!({"model": "m", "input": "a", "encoding_format": "hex"}),
            json!({"model": "m", "input": vec!["a"; 2049]}),
        ] {
            assert!(!check(Endpoint::Embeddings, body.clone()), "{body}");
        }
    }

    #[test]
    fn responses_carry_everything_in_the_request() {
        let good = [
            json!({"model": "m", "input": "hi", "store": false, "include": []}),
            json!({"model": "m", "instructions": "Be brief.", "input": [
                {"role": "user", "content": "hi"},
                {"type": "message", "role": "assistant", "id": "msg_1", "status": "completed",
                 "content": [{"type": "output_text", "text": "yes", "annotations": []}]},
                {"type": "function_call", "call_id": "c1", "name": "f", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "c1", "output": "42"},
                {"type": "reasoning", "summary": [{"type": "summary_text", "text": "x"}]}
            ], "tools": [{"type": "function", "name": "f", "parameters": {}}],
              "tool_choice": {"type": "function", "name": "f"}, "max_output_tokens": 10}),
        ];
        for body in good {
            assert!(check(Endpoint::Responses, body.clone()), "{body}");
        }
        let bad = [
            json!({"model": "m"}),
            json!({"model": "m", "input": "x", "previous_response_id": "resp_1"}),
            json!({"model": "m", "input": "x", "conversation": "conv_1"}),
            json!({"model": "m", "input": "x", "prompt": {"id": "pmpt_1"}}),
            json!({"model": "m", "input": "x", "store": true}),
            json!({"model": "m", "input": "x", "background": true}),
            json!({"model": "m", "input": "x", "include": ["reasoning.encrypted_content"]}),
            json!({"model": "m", "input": "x", "max_output_tokens": 1_000_000}),
            json!({"model": "m", "input": "x", "tools": [{"type": "web_search"}]}),
            json!({"model": "m", "input": "x", "tools": [{"type": "mcp", "server_url": "http://x"}]}),
            json!({"model": "m", "input": "x", "tool_choice": {"type": "file_search"}}),
            json!({"model": "m", "input": [{"type": "item_reference", "id": "msg_1"}]}),
            json!({"model": "m", "input": [{"role": "user", "content": "x", "file_id": "f"}]}),
            json!({"model": "m", "input": [{"role": "user", "content": [
                {"type": "input_file", "file_id": "file-1"}]}]}),
            json!({"model": "m", "input": [{"role": "user", "content": [
                {"type": "input_image", "file_id": "file-1"}]}]}),
        ];
        for body in bad {
            assert!(!check(Endpoint::Responses, body.clone()), "{body}");
        }
    }
}
