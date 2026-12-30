//! zstd request bodies (`Content-Encoding: zstd`) built by hand, frame by
//! frame, as an attacker would: the frame walk that runs before the
//! decoder refuses legacy formats, truncated and overlong headers,
//! oversized blocks, and floods of empty blocks, tiny frames or skippable
//! frames that would make the decoder burn CPU, all quickly; real zstd
//! output decodes as before.

use std::time::{Duration, Instant};

use wafi_core::coding::decoded;
use wafi_http_types::{HeaderMap, HeaderValue};

const MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();
const SKIPPABLE: [u8; 4] = 0x184D_2A50u32.to_le_bytes();

fn zstd_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("content-encoding", HeaderValue::from_static("zstd"));
    h
}

/// A frame header: single segment, one content-size byte.
fn frame_start(content_size: u8) -> Vec<u8> {
    let mut f = MAGIC.to_vec();
    f.push(0x20);
    f.push(content_size);
    f
}

/// A block header: `last`, `kind` (0 raw, 1 RLE, 2 compressed), `size`.
fn block(last: bool, kind: u32, size: u32) -> [u8; 3] {
    let v = (size << 3) | (kind << 1) | u32::from(last);
    [v as u8, (v >> 8) as u8, (v >> 16) as u8]
}

fn decode(body: &[u8]) -> (Result<usize, String>, Duration) {
    let started = Instant::now();
    let r = decoded(&zstd_headers(), body, 16 << 20)
        .map(|d| d.len())
        .map_err(|e| format!("{e:?}"));
    (r, started.elapsed())
}

#[test]
fn real_zstd_decodes() {
    let text = "the quick brown fox ".repeat(5000);
    let body = zstd::stream::encode_all(text.as_bytes(), 3).unwrap();
    assert_eq!(decode(&body).0, Ok(text.len()));
    // Two frames back to back, and a skippable frame between them.
    let mut two = body.clone();
    two.extend_from_slice(&SKIPPABLE);
    two.extend_from_slice(&4u32.to_le_bytes());
    two.extend_from_slice(b"skip");
    two.extend_from_slice(&body);
    assert_eq!(decode(&two).0, Ok(2 * text.len()));
    // A hand-made frame: one raw block, one RLE block.
    let mut f = frame_start(8);
    f.extend_from_slice(&block(false, 0, 3));
    f.extend_from_slice(b"abc");
    f.extend_from_slice(&block(true, 1, 5));
    f.push(b'z');
    assert_eq!(decode(&f).0, Ok(8));
}

#[test]
fn malformed_frames_are_refused() {
    let valid = zstd::stream::encode_all(&b"hello world"[..], 1).unwrap();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("a magic number alone", MAGIC.to_vec()),
        ("a frame header cut short", frame_start(0)[..5].to_vec()),
        ("no blocks", frame_start(0)),
        ("a block header cut short", {
            let mut f = frame_start(0);
            f.extend_from_slice(&block(true, 0, 0)[..2]);
            f
        }),
        ("a raw block longer than the data", {
            let mut f = frame_start(9);
            f.extend_from_slice(&block(true, 0, 9));
            f.extend_from_slice(b"abc");
            f
        }),
        ("a block beyond the 128 KiB maximum", {
            let mut f = frame_start(0);
            f.extend_from_slice(&block(true, 1, 200_000));
            f.push(b'x');
            f
        }),
        ("the reserved block type", {
            let mut f = frame_start(1);
            f.extend_from_slice(&block(true, 3, 1));
            f.push(b'x');
            f
        }),
        ("a skippable frame longer than the data", {
            let mut f = SKIPPABLE.to_vec();
            f.extend_from_slice(&u32::MAX.to_le_bytes());
            f
        }),
        (
            "a skippable frame header cut short",
            SKIPPABLE[..].iter().chain(&[1u8, 0]).copied().collect(),
        ),
        ("garbage after a valid frame", {
            let mut f = valid.clone();
            f.extend_from_slice(b"\x00\x01\x02garbage");
            f
        }),
        ("not zstd at all", b"plain text body".to_vec()),
    ];
    for legacy in 0xFD2F_B521u32..=0xFD2F_B527 {
        let mut f = legacy.to_le_bytes().to_vec();
        f.extend_from_slice(&[0u8; 32]);
        cases.push(("a legacy (pre-v0.8) frame", f));
    }
    for (what, body) in cases {
        let (r, took) = decode(&body);
        assert!(r.is_err(), "{what}: decoded to {r:?}");
        assert!(took < Duration::from_millis(500), "{what}: {took:?}");
    }
}

#[test]
fn floods_of_tiny_pieces_are_refused_quickly() {
    // Empty raw blocks: each costs the decoder a block, the attacker 3 bytes.
    let mut empty_blocks = frame_start(0);
    for _ in 0..20_000 {
        empty_blocks.extend_from_slice(&block(false, 0, 0));
    }
    empty_blocks.extend_from_slice(&block(true, 0, 0));
    // Minimal frames, one after another.
    let mut frames = Vec::new();
    for _ in 0..20_000 {
        frames.extend_from_slice(&frame_start(0));
        frames.extend_from_slice(&block(true, 0, 0));
    }
    // Empty skippable frames.
    let mut skippable = Vec::new();
    for _ in 0..20_000 {
        skippable.extend_from_slice(&SKIPPABLE);
        skippable.extend_from_slice(&0u32.to_le_bytes());
    }
    // One-byte RLE blocks: each a block for the decoder.
    let mut rle = frame_start(0);
    for _ in 0..20_000 {
        rle.extend_from_slice(&block(false, 1, 1));
        rle.push(b'a');
    }
    rle.extend_from_slice(&block(true, 0, 0));
    for (what, body) in [
        ("20,000 empty blocks", empty_blocks),
        ("20,000 empty frames", frames),
        ("20,000 skippable frames", skippable),
    ] {
        let (r, took) = decode(&body);
        assert!(r.is_err(), "{what}: decoded to {r:?}");
        assert!(took < Duration::from_millis(500), "{what}: {took:?}");
    }
    // Non-empty RLE blocks are ordinary data, whatever their number, and
    // decode in time linear in their count.
    let (r, took) = decode(&rle);
    assert!(
        took < Duration::from_secs(2),
        "RLE blocks: {took:?} ({r:?})"
    );
}
