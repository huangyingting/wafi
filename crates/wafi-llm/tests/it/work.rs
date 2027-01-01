//! The streamed-completion processor's work stays linear in the stream,
//! however the upstream's reads cut it (`wafi_common::work`).

use std::hint::black_box;
use std::sync::Arc;

use wafi_common::work::{CountingAllocator, assert_linear};
use wafi_llm::guard::{LlmConfig, LlmGuard};
use wafi_llm::sse::SseProcessor;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const PIECE: usize = 64;

fn guard() -> Arc<LlmGuard> {
    let config = "[output]\nsecrets = \"block\"\npii = \"redact\"\n";
    Arc::new(LlmGuard::compile(&toml::from_str::<LlmConfig>(config).unwrap()).unwrap())
}

/// Token events until there are `n` bytes, then the end of the stream.
fn tokens(n: usize) -> Vec<u8> {
    let event =
        b"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"word \"}}]}\n\n";
    let mut out = event.repeat(n / event.len() + 1);
    out.extend_from_slice(b"data: [DONE]\n\n");
    out
}

/// One comment line of `n` bytes, then the end of the stream.
fn long_line(n: usize) -> Vec<u8> {
    [b": ".as_slice(), &vec![b'a'; n], b"\n\ndata: [DONE]\n\n"].concat()
}

fn feed(mut sse: SseProcessor, data: &[u8], piece: usize) {
    for part in data.chunks(piece) {
        black_box(sse.push(part));
    }
    black_box(sse.finish());
    assert!(!sse.stopped());
}

#[test]
fn a_stream_without_output_protection() {
    for (what, input) in [
        ("streamed tokens", tokens as fn(usize) -> Vec<u8>),
        ("a long event", long_line),
    ] {
        assert_linear(what, 64 * 1024, PIECE, input, |data, piece| {
            feed(SseProcessor::new(false), data, piece);
        });
    }
}

#[test]
fn a_stream_with_output_protection() {
    let guard = guard();
    assert_linear("guarded tokens", 16 * 1024, PIECE, tokens, |data, piece| {
        let mut sse = SseProcessor::new(false);
        sse.filter = guard.stream_filter(true);
        feed(sse, data, piece);
    });
}
