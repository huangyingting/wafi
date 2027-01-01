//! The LLM guard's walk of a request a caller sends
//! (`LlmGuard::inspect_api_request_for`). The first byte picks the endpoint
//! and whether the canary is blocked or redacted, the rest is the JSON body,
//! validated first as the gateway does. No panic; a request that passes holds
//! the canary in none of its strings or keys.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use wafi_common::json::{self, Value};
use wafi_llm::config::RequestLimits;
use wafi_llm::guard::{LlmConfig, LlmGuard};
use wafi_llm::validate::{Endpoint, validate};

static GUARDS: LazyLock<[LlmGuard; 2]> = LazyLock::new(|| {
    ["block", "redact"].map(|mode| {
        let config: LlmConfig = json::from_str(&format!(
            r#"{{"input": {{"injection": "block"}},
                 "patterns": [{{"name": "canary", "regex": "WAFICANARY[0-9]{{8}}", "mode": "{mode}"}}]}}"#
        ))
        .unwrap();
        LlmGuard::compile(&config).unwrap()
    })
});

fn canary(text: &str) -> bool {
    text.match_indices("WAFICANARY").any(|(at, found)| {
        text.as_bytes()
            .get(at + found.len()..at + found.len() + 8)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
    })
}

fn holds_canary(value: &Value) -> bool {
    match value {
        Value::String(s) => canary(s),
        Value::Array(items) => items.iter().any(holds_canary),
        Value::Object(map) => map.iter().any(|(k, v)| canary(k) || holds_canary(v)),
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let [pick, body @ ..] = data else {
        return;
    };
    let Ok(mut body) = json::from_slice::<Value>(body) else {
        return;
    };
    let endpoint = [
        Endpoint::Chat,
        Endpoint::Completion,
        Endpoint::Embeddings,
        Endpoint::Responses,
    ][usize::from(pick % 4)];
    let Some(fields) = body.as_object() else {
        return;
    };
    if validate(endpoint, fields, &RequestLimits::default()).is_err() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let guard = &GUARDS[usize::from(pick / 4 % 2)];
    let client = wafi_http::client::Client::new();
    let passed = runtime
        .block_on(guard.inspect_api_request_for(endpoint, &mut body, &client, ""))
        .is_ok();
    assert!(!passed || !holds_canary(&body), "passed: {body}");
});
