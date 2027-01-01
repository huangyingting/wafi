//! A model backend's event stream through the output filter (`SseProcessor`
//! with a `StreamFilter`). The first byte picks block or redact, chat or text
//! completions, and whether the rest is the stream itself or a script of
//! events; the second the size of the chunks it arrives in. No panic; the
//! canary is nowhere in what is released, nor in any choice's joined text.
#![no_main]

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use libfuzzer_sys::fuzz_target;
use wafi_common::json::{self, Value};
use wafi_llm::guard::{LlmConfig, LlmGuard};
use wafi_llm::sse::SseProcessor;

const CANARY: &str = "WAFICANARY12345678";

static GUARDS: LazyLock<[Arc<LlmGuard>; 2]> = LazyLock::new(|| {
    ["block", "redact"].map(|mode| {
        let config: LlmConfig = json::from_str(&format!(
            r#"{{"patterns": [{{"name": "canary", "regex": "WAFICANARY[0-9]{{8}}", "mode": "{mode}"}}]}}"#
        ))
        .unwrap();
        Arc::new(LlmGuard::compile(&config).unwrap())
    })
});

fn canary(text: &str) -> bool {
    text.match_indices("WAFICANARY").any(|(at, found)| {
        text.as_bytes()
            .get(at + found.len()..at + found.len() + 8)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
    })
}

/// A piece of model text: the canary whole or in parts, or one character.
fn piece(byte: u8, out: &mut String) {
    match byte {
        0 => out.push_str(CANARY),
        1 => out.push_str(&CANARY[..7]),
        2 => out.push_str(&CANARY[7..]),
        3 => out.push_str(&CANARY[..17]),
        4 => out.push_str(&CANARY[17..]),
        _ => out.push(char::from(b' ' + byte % 95)),
    }
}

/// Events from a script of `[kind, length, pieces]`.
fn events(mut script: &[u8], chat: bool) -> Vec<u8> {
    let mut out = Vec::new();
    while let [kind, len, rest @ ..] = script {
        let (pieces, rest) = rest.split_at(usize::from(*len % 16).min(rest.len()));
        script = rest;
        let mut text = String::new();
        pieces.iter().for_each(|&b| piece(b, &mut text));
        let index = u64::from(kind / 8 % 2);
        let quoted = json::to_string(&text).unwrap();
        let delta = match kind % 6 {
            0 => format!(r#""content":{quoted}"#),
            1 => format!(r#""reasoning_content":{quoted}"#),
            2 => format!(r#""tool_calls":[{{"index":0,"function":{{"arguments":{quoted}}}}}]"#),
            3 => {
                out.extend_from_slice(format!(": {text}\n\n").as_bytes());
                continue;
            }
            4 => {
                out.extend_from_slice(format!("id: {text}\n").as_bytes());
                continue;
            }
            _ => {
                out.extend_from_slice(format!("data: {text}\n\n").as_bytes());
                continue;
            }
        };
        let choice = if chat {
            format!(r#"{{"index":{index},"delta":{{{delta}}}}}"#)
        } else {
            format!(r#"{{"index":{index},"text":{quoted}}}"#)
        };
        out.extend_from_slice(
            format!("data: {{\"id\":\"c\",\"choices\":[{choice}]}}\n\n").as_bytes(),
        );
    }
    out.extend_from_slice(b"data: [DONE]\n\n");
    out
}

/// Each choice's texts as a client joins them.
fn join(released: &str) -> BTreeMap<(u64, &'static str), String> {
    let mut joined = BTreeMap::<_, String>::new();
    for data in released.lines().filter_map(|l| l.strip_prefix("data: ")) {
        let Ok(event) = json::from_str::<Value>(data) else {
            continue;
        };
        for choice in event["choices"].as_array().into_iter().flatten() {
            let index = choice["index"].as_u64().unwrap_or(0);
            let delta = &choice["delta"];
            let arguments = delta["tool_calls"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c["function"]["arguments"].as_str());
            let texts = [
                ("content", delta["content"].as_str()),
                ("reasoning", delta["reasoning_content"].as_str()),
                ("text", choice["text"].as_str()),
            ];
            for (field, text) in texts {
                if let Some(text) = text {
                    joined.entry((index, field)).or_default().push_str(text);
                }
            }
            for text in arguments {
                joined
                    .entry((index, "arguments"))
                    .or_default()
                    .push_str(text);
            }
        }
    }
    joined
}

fuzz_target!(|data: &[u8]| {
    let [pick, step, rest @ ..] = data else {
        return;
    };
    let chat = pick & 2 == 0;
    let stream = if pick & 4 == 0 {
        events(rest, chat)
    } else {
        rest.to_vec()
    };
    let mut processor = SseProcessor::new(false);
    processor.filter = GUARDS[usize::from(pick & 1)].stream_filter(chat);
    assert!(processor.filter.is_some());
    let mut released = Vec::new();
    for chunk in stream.chunks(usize::from(*step) + 1) {
        if let Some(out) = processor.push(chunk) {
            released.extend_from_slice(&out);
        }
    }
    if let Some(out) = processor.finish() {
        released.extend_from_slice(&out);
    }
    let released = String::from_utf8_lossy(&released);
    assert!(!canary(&released), "released: {released}");
    for (choice, text) in join(&released) {
        assert!(
            !canary(&text),
            "choice {choice:?} joins to {text:?}: {released}"
        );
    }
});
