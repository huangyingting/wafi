//! `wafi_common::zstd` against `zstd` 0.14.4 (libzstd 1.5.7) decoding as
//! the gateway did (`zstd::stream::read::Decoder` with `window_log_max`,
//! read 8 KiB at a time): equal output, or both refusing with the same kind
//! (input truncated, or invalid), the output before the refusal included.
//! The comparison tests/zstd.rs and the fuzz target make.
//!
//! Deliberate differences (crates/wafi-common/src/zstd/mod.rs), where only
//! we refuse: legacy frames; a match reaching past the window; a content
//! size exceeded or not met, checked block by block; one of four Huffman
//! streams without its start marker or not used up exactly; a compressed
//! block of no bytes (libzstd skips it when streaming); an RLE block in a
//! frame of no content (libzstd takes it in one pass); too many
//! steps that produce nothing (empty blocks, empty or skippable frames: a
//! leaky bucket of 64), which cost CPU and yield no output.
//! Where only libzstd refuses: a window over the cap in a frame whose
//! content size is within it.

use std::io::{self, Read};

use wafi_common::zstd::{self as ours, Error, Limits};

/// What a decoder made of an input: its output (up to [`CAP`]), and how it
/// ended (None: cleanly; Some(true): input truncated; Some(false): invalid).
#[derive(Debug, PartialEq)]
struct Outcome {
    out: Vec<u8>,
    end: Option<bool>,
}

const CAP: usize = 4 << 20;

fn drain(mut r: impl Read, chunk: usize) -> (Outcome, Option<io::Error>) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        if out.len() >= CAP {
            // Reads end at different places past the cap.
            out.truncate(CAP);
            return (Outcome { out, end: None }, None);
        }
        match r.read(&mut buf) {
            Ok(0) => return (Outcome { out, end: None }, None),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => {
                let end = Some(e.kind() == io::ErrorKind::UnexpectedEof);
                return (Outcome { out, end }, Some(e));
            }
        }
    }
}

/// Ours, its error, and the input left where it stopped.
fn ours(data: &[u8], wlog: u32) -> (Outcome, Option<Error>, &[u8]) {
    let mut d = ours::Decoder::new(
        data,
        Limits {
            max_window: 1 << wlog,
        },
    );
    let (o, e) = drain(&mut d, 8192);
    let e = e.map(|e| {
        *e.into_inner()
            .and_then(|i| i.downcast::<Error>().ok())
            .expect("our error")
    });
    (o, e, d.remaining())
}

/// libzstd as the gateway used it, read `chunk` bytes at a time, and the
/// message of its error.
fn theirs(data: &[u8], wlog: u32, chunk: usize) -> (Outcome, String) {
    let Ok(mut d) = zstd::stream::read::Decoder::with_buffer(data) else {
        let o = Outcome {
            out: Vec::new(),
            end: Some(false),
        };
        return (o, "init".into());
    };
    d.window_log_max(wlog).unwrap();
    let (o, e) = drain(d, chunk);
    (o, e.map(|e| e.to_string()).unwrap_or_default())
}

/// Ours against libzstd on `data` with a window cap of `1 << wlog`,
/// allowing the deliberate differences.
///
/// Read 8 KiB at a time (as crates/wafi-core/src/coding.rs reads), libzstd
/// decodes a frame whose content fits the buffer in one pass, with other
/// rules (no window cap, all or nothing). And its reader drops what a
/// `read` produced when that call ends in an error (it decodes the next
/// block after filling the buffer). So on a difference it is read again a
/// byte at a time: streaming, as ours does, losing at most that byte.
pub fn compare(data: &[u8], wlog: u32) -> Result<(), String> {
    let (o, err, rest) = ours(data, wlog);
    let (mut t, mut why) = theirs(data, wlog, 8192);
    if o == t {
        return Ok(());
    }
    if t.end.is_some() || o.end.is_some() {
        (t, why) = theirs(data, wlog, 1);
    }
    if o.end == t.end
        && (o.out == t.out
            || t.end.is_some() && o.out.starts_with(&t.out) && o.out.len() <= t.out.len() + 1)
    {
        return Ok(());
    }
    // Only we refuse, for one of the documented reasons; what came before
    // the refusal agrees.
    let deliberate = match &err {
        Some(Error::UnknownFrame) => is_legacy(rest),
        Some(Error::Corrupt(why)) => [
            // Of one byte libzstd refuses it too.
            "compressed block under 2 bytes",
            "RLE block in an empty frame",
            "match offset before the window",
            "frame content size mismatch",
            "Huffman stream not used up exactly",
            "Huffman stream without its start marker",
            "too many empty blocks",
        ]
        .contains(why),
        _ => false,
    };
    if deliberate && t.out.starts_with(&o.out) {
        return Ok(());
    }
    // Only libzstd refuses: a window over the cap in a frame whose content
    // size is within it.
    if why.contains("too much memory") && o.out.starts_with(&t.out) {
        return Ok(());
    }
    let short = |x: &Outcome| format!("{} bytes, end {:?}", x.out.len(), x.end);
    Err(format!(
        "ours {} ({err:?}), theirs {} ({why}), first difference at {:?}",
        short(&o),
        short(&t),
        o.out.iter().zip(&t.out).position(|(a, b)| a != b)
    ))
}

/// Whether `rest` starts with a legacy (v0.1–0.7) frame, which libzstd
/// decodes and we refuse.
fn is_legacy(rest: &[u8]) -> bool {
    rest.get(..4).is_some_and(|m| {
        let m = u32::from_le_bytes(m.try_into().unwrap());
        m == 0xFD2F_B51E || (0xFD2F_B522..=0xFD2F_B527).contains(&m)
    })
}
