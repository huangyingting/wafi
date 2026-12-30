//! Completions in shapes the output guard sees rarely: tool calls that are
//! not lists or not objects, custom tools with extra fields, legacy
//! function calls as strings, audio and annotations with text in them,
//! and personal data in key names. Whatever the shape, a secret never
//! reaches the client and a redacted value is gone from the body.

use wafi_common::json;
use wafi_common::json::Value;
use wafi_llm::guard::{LlmConfig, LlmGuard};

const SECRET: &str = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB";
const EMAIL: &str = "alice.wonder@example.com";

fn guard(toml_cfg: &str) -> LlmGuard {
    LlmGuard::compile(&toml::from_str::<LlmConfig>(toml_cfg).unwrap()).unwrap()
}

fn choice(message: Value) -> Value {
    json!({"id": "c", "object": "chat.completion", "choices": [
        {"index": 0, "message": message, "finish_reason": "stop"}]})
}

fn shapes(p: &str) -> Vec<(&'static str, Value)> {
    vec![
        (
            "tool_calls as an object",
            choice(json!({"role": "assistant", "tool_calls": {"x": p}})),
        ),
        (
            "a tool call that is a string",
            choice(json!({"role": "assistant", "tool_calls": [p]})),
        ),
        (
            "a tool call's function as a string",
            choice(
                json!({"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": p}]}),
            ),
        ),
        (
            "a custom tool's extra field",
            choice(
                json!({"role": "assistant", "tool_calls": [{"id": "c1", "type": "custom", "custom": {"name": "x", "input": "ok", "note": p}}]}),
            ),
        ),
        (
            "a custom tool as a string",
            choice(
                json!({"role": "assistant", "tool_calls": [{"id": "c1", "type": "custom", "custom": p}]}),
            ),
        ),
        (
            "an unknown tool call field",
            choice(
                json!({"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}, "extra": p}]}),
            ),
        ),
        (
            "function_call as a string",
            choice(json!({"role": "assistant", "function_call": p})),
        ),
        (
            "audio transcript",
            choice(
                json!({"role": "assistant", "content": null, "audio": {"id": "a1", "expires_at": 1, "transcript": p, "data": ""}}),
            ),
        ),
        (
            "an unknown audio field",
            choice(json!({"role": "assistant", "content": null, "audio": {"id": "a1", "note": p}})),
        ),
        (
            "audio as a string",
            choice(json!({"role": "assistant", "content": "ok", "audio": p})),
        ),
        (
            "an annotation's title",
            choice(
                json!({"role": "assistant", "content": "ok", "annotations": [
                {"type": "url_citation", "url_citation": {"start_index": 0, "end_index": 2, "url": "https://example.com", "title": p}}]}),
            ),
        ),
        (
            "annotations as an object",
            choice(json!({"role": "assistant", "content": "ok", "annotations": {"a": p}})),
        ),
        (
            "an annotation that is a string",
            choice(json!({"role": "assistant", "content": "ok", "annotations": [p]})),
        ),
        (
            "a key in the message",
            choice(json!({"role": "assistant", "content": "ok", "meta": {p: 1}})),
        ),
        (
            "a choice that is not an object",
            json!({"id": "c", "object": "chat.completion", "choices": [p]}),
        ),
        (
            "a text completion",
            json!({"id": "c", "object": "text_completion", "choices": [{"index": 0, "text": p}]}),
        ),
        (
            "a text completion's unknown field",
            json!({"id": "c", "object": "text_completion", "choices": [{"index": 0, "text": "ok", "extra": {"x": p}}]}),
        ),
    ]
}

#[tokio::test]
async fn secrets_never_reach_the_client_in_any_shape() {
    let g = guard("[output]\nsecrets = \"block\"\n");
    let imds = wafi_http::client::Client::new();
    let mut leaked = Vec::new();
    for (shape, mut body) in shapes(SECRET) {
        let report = g.inspect_completion(&mut body, &imds).await;
        if body.to_string().contains(SECRET) {
            leaked.push(format!("{shape}: {}", report.summary()));
        }
    }
    assert!(
        leaked.is_empty(),
        "sent to the client:\n{}",
        leaked.join("\n")
    );
    // Clean completions of the same shapes stay as they were (apart from
    // what the guard strips by construction).
    for (shape, mut body) in shapes("the weather is fine") {
        let report = g.inspect_completion(&mut body, &imds).await;
        assert!(
            !report.findings.iter().any(|f| f.contains("secret")),
            "{shape}: {}",
            report.summary()
        );
    }
}

#[tokio::test]
async fn redacted_values_are_gone_in_any_shape() {
    let g = guard("[output]\npii = \"redact\"\n");
    let imds = wafi_http::client::Client::new();
    let mut leaked = Vec::new();
    for (shape, mut body) in shapes(EMAIL) {
        let report = g.inspect_completion(&mut body, &imds).await;
        if body.to_string().contains(EMAIL) {
            leaked.push(format!("{shape}: {}", report.summary()));
        }
    }
    assert!(
        leaked.is_empty(),
        "sent to the client:\n{}",
        leaked.join("\n")
    );
    // A key holding the address is renamed, its value kept.
    let mut body = choice(json!({"role": "assistant", "content": "ok", "meta": {EMAIL: 7}}));
    g.inspect_completion(&mut body, &imds).await;
    let text = body.to_string();
    assert!(!text.contains(EMAIL) && text.contains("REDACTED"), "{text}");
}
