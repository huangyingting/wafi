//! The streamed-completion processor (`SseProcessor`) between a model
//! backend and the client: the same events whatever the chunking, every
//! WHATWG line ending, the usage chunk the gateway asks for kept from
//! clients that did not, usage that cannot be spoofed from inside the
//! model's text, and time linear in the stream's length.

use bytes::Bytes;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_llm::sse::{SseProcessor, Usage};

/// A completion stream as vLLM sends it, with `include_usage`: token
/// chunks with `"usage":null`, then the usage chunk with no choices.
fn stream(tokens: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for t in tokens {
        let event = json!({"id": "c1", "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"content": t}}], "usage": null});
        out.extend_from_slice(format!("data: {event}\n\n").as_bytes());
    }
    let usage =
        json!({"id": "c1", "choices": [], "usage": {"prompt_tokens": 11, "completion_tokens": 22}});
    out.extend_from_slice(format!("data: {usage}\n\ndata: [DONE]\n\n").as_bytes());
    out
}

/// Everything the processor forwards for `input` cut into `chunks`.
fn run(input: &[u8], cuts: &[usize], forward_usage: bool) -> (Vec<u8>, Option<Usage>) {
    let mut sse = SseProcessor::new(forward_usage);
    let mut out = Vec::new();
    let mut start = 0;
    for &cut in cuts.iter().chain(std::iter::once(&input.len())) {
        let cut = cut.clamp(start, input.len());
        if let Some(b) = sse.push(&input[start..cut]) {
            out.extend_from_slice(&b);
        }
        start = cut;
    }
    if let Some(b) = sse.finish() {
        out.extend_from_slice(&b);
    }
    (out, sse.usage)
}

fn data_events(out: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(out)
        .split("\n\n")
        .filter_map(|e| e.strip_prefix("data: ").map(str::to_string))
        .collect()
}

#[test]
fn output_does_not_depend_on_the_chunking() {
    let input = stream(&["Hel", "lo", ", ", "wörld", "\n\n", "data: [DONE]"]);
    let (whole, usage) = run(&input, &[], false);
    assert_eq!(
        usage,
        Some(Usage {
            prompt_tokens: 11,
            completion_tokens: 22
        })
    );
    // Every split point, and byte by byte.
    for cut in 0..input.len() {
        assert_eq!(run(&input, &[cut], false).0, whole, "cut at {cut}");
    }
    let every: Vec<usize> = (1..input.len()).collect();
    let (bytewise, usage) = run(&input, &every, false);
    assert_eq!(bytewise, whole);
    assert_eq!(usage.unwrap().completion_tokens, 22);
    // push_bytes (the zero-copy path) agrees with push.
    for step in [1, 2, 3, 7, 64, 1000] {
        let mut sse = SseProcessor::new(false);
        let mut out = Vec::new();
        for piece in input.chunks(step) {
            if let Some(b) = sse.push_bytes(Bytes::copy_from_slice(piece)) {
                out.extend_from_slice(&b);
            }
        }
        if let Some(b) = sse.finish() {
            out.extend_from_slice(&b);
        }
        assert_eq!(out, whole, "push_bytes in {step}-byte chunks");
    }
}

#[test]
fn the_usage_chunk_is_hidden_unless_asked_for() {
    let input = stream(&["a", "b"]);
    let (hidden, usage) = run(&input, &[], false);
    let events = data_events(&hidden);
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(events.iter().all(|e| !e.contains("prompt_tokens")));
    assert_eq!(events.last().unwrap(), "[DONE]");
    assert_eq!(usage.unwrap().prompt_tokens, 11);
    let (shown, usage) = run(&input, &[], true);
    assert_eq!(data_events(&shown).len(), 4);
    assert!(String::from_utf8_lossy(&shown).contains("\"completion_tokens\":22"));
    assert_eq!(usage.unwrap().completion_tokens, 22);
}

#[test]
fn model_text_cannot_set_the_usage() {
    // The model writes something that looks like a usage object: it is a
    // string inside the delta, escaped, and changes nothing.
    let spoof = r#"{"usage": {"prompt_tokens": 0, "completion_tokens": 0}} "usage":{"completion_tokens":1}"#;
    let mut input = Vec::new();
    let event = json!({"choices": [{"index": 0, "delta": {"content": spoof}}], "usage": null});
    input.extend_from_slice(format!("data: {event}\n\n").as_bytes());
    let (out, usage) = run(&input, &[], false);
    assert_eq!(usage, None);
    assert_eq!(data_events(&out).len(), 1, "the token chunk is forwarded");
    // The real usage chunk after it still counts, and a later one with
    // choices (some backends put usage on the last token chunk) too.
    let tail = json!({"choices": [{"index": 0, "delta": {}}], "usage": {"prompt_tokens": 3, "completion_tokens": 4}});
    input.extend_from_slice(format!("data: {tail}\n\n").as_bytes());
    let (out, usage) = run(&input, &[], false);
    assert_eq!(
        usage,
        Some(Usage {
            prompt_tokens: 3,
            completion_tokens: 4
        })
    );
    assert_eq!(
        data_events(&out).len(),
        2,
        "a usage chunk with choices is forwarded"
    );
}

#[test]
fn every_line_ending_ends_an_event() {
    let event = r#"{"choices":[{"index":0,"delta":{"content":"x"}}]}"#;
    for ending in ["\n\n", "\r\r", "\r\n\r\n", "\n\r\n", "\r\n\n", "\n\r"] {
        let input = format!("data: {event}{ending}data: [DONE]{ending}");
        let (out, _) = run(input.as_bytes(), &[], false);
        assert_eq!(out, input.as_bytes(), "ending {ending:?}");
        // Split inside the ending: a lone `\r` may be half of `\r\n`.
        for cut in 0..input.len() {
            assert_eq!(
                run(input.as_bytes(), &[cut], false).0,
                input.as_bytes(),
                "{ending:?} cut {cut}"
            );
        }
    }
    // An unterminated last event is flushed at the end.
    let (out, _) = run(b"data: {\"choices\":[]}", &[], false);
    assert_eq!(out, b"data: {\"choices\":[]}");
}

#[test]
fn a_leading_byte_order_mark_is_dropped_once() {
    let body = stream(&["x"]);
    let mut input = b"\xEF\xBB\xBF".to_vec();
    input.extend_from_slice(&body);
    let (plain, _) = run(&body, &[], false);
    for cut in 0..6 {
        assert_eq!(run(&input, &[cut], false).0, plain, "cut {cut}");
    }
    // Only one, and only at the very start.
    let mut twice = b"\xEF\xBB\xBF\xEF\xBB\xBF".to_vec();
    twice.extend_from_slice(&body);
    assert_ne!(run(&twice, &[], false).0, plain);
    // A stream of fewer bytes than a BOM still ends.
    assert_eq!(run(b"\xEF\xBB", &[1], false).0, b"\xEF\xBB");
    assert_eq!(run(b"", &[], false).0, b"");
}

#[test]
fn completion_tokens_are_estimated_when_usage_never_comes() {
    // A stream cut off before its usage chunk (client gone, timeout): the
    // estimate grows with the output, so the key is still charged.
    let mut sse = SseProcessor::new(false);
    let long = "y".repeat(4000);
    for _ in 0..10 {
        let event = json!({"choices": [{"index": 0, "delta": {"content": long}}]});
        sse.push(format!("data: {event}\n\n").as_bytes());
    }
    assert!(sse.usage.is_none());
    assert!(
        sse.estimated_completion_tokens() >= 10 * 900,
        "{}",
        sse.estimated_completion_tokens()
    );
}

/// Seconds to push `event_len` bytes of one event in `step`-byte chunks.
fn push_time(event_len: usize, step: usize) -> f64 {
    let payload = Value::String("z".repeat(event_len));
    let input = format!("data: {payload}\n\n");
    let mut sse = SseProcessor::new(false);
    let started = std::time::Instant::now();
    for piece in input.as_bytes().chunks(step) {
        sse.push(piece);
    }
    assert!(sse.finish().is_none());
    started.elapsed().as_secs_f64()
}

#[test]
fn one_long_event_in_small_chunks_takes_linear_time() {
    let small = push_time(64 * 1024, 16);
    let large = push_time(512 * 1024, 16);
    assert!(
        large < small * 8.0 * 3.0 + 0.05,
        "8x the input took {:.1}x the time ({small:.3}s -> {large:.3}s)",
        large / small.max(1e-6)
    );
}
