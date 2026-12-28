//! `wafi_common::zstd` against `zstd` 0.14.4 (libzstd 1.5.7), decoding as
//! the gateway did (`zstd::stream::read::Decoder` with `window_log_max`):
//! frames from the reference encoder at every level, window and checksum
//! setting, concatenated and with skippable frames; the same with edits;
//! random bytes behind the magic number; and, with `WAFI_TEST_DATA`, the
//! zstd project's golden decompression files. Equal output, or both refused
//! with the same kind (truncated input or invalid), the output before the
//! refusal included.
//!
//! Deliberate differences (crates/wafi-common/src/zstd/mod.rs), where only
//! we refuse: legacy frames; a match reaching past the window; a content
//! size exceeded or not met, checked block by block; a Huffman stream not
//! used up exactly. Where only libzstd refuses: a window over the cap in a
//! frame whose content size is within it.

use std::io::{self, Read, Write};

use wafi_common::zstd::{self as ours, Error, Limits};
use wafi_compare::{self as compare, Rng, each};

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

/// Ours against libzstd on `data`, allowing the deliberate differences.
///
/// Read 8 KiB at a time (as crates/wafi-core/src/coding.rs reads), libzstd
/// decodes a frame whose content fits the buffer in one pass, with other
/// rules (no window cap, all or nothing). And its reader drops what a
/// `read` produced when that call ends in an error (it decodes the next
/// block after filling the buffer). So on a difference it is read again a
/// byte at a time: streaming, as ours does, losing at most that byte.
fn check(data: &[u8], wlog: u32) -> Result<(), String> {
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
            "match offset before the window",
            "frame content size mismatch",
            "Huffman stream not used up exactly",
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

fn compress(rng: &mut Rng, data: &[u8]) -> Vec<u8> {
    // The slowest levels only on small data (they take a second a MB).
    let levels = if data.len() < 20_000 { 9 } else { 7 };
    let level = [-7, -1, 1, 3, 5, 9, 15, 19, 22][rng.usize(..levels)];
    let mut enc = zstd::stream::Encoder::new(Vec::new(), level).unwrap();
    enc.include_checksum(rng.bool()).unwrap();
    enc.include_contentsize(rng.bool()).unwrap();
    if rng.bool() {
        enc.set_pledged_src_size(Some(data.len() as u64)).unwrap();
    }
    if rng.u8(..3) == 0 {
        enc.window_log(rng.u32(10..=20)).unwrap();
    }
    if rng.u8(..4) == 0 {
        enc.long_distance_matching(true).unwrap();
    }
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Data to compress, up to 600 KB (`big`) or 100 KB.
fn data(rng: &mut Rng, big: bool) -> Vec<u8> {
    let len = match rng.u8(..if big { 10 } else { 9 }) {
        0..=3 => rng.usize(0..200),
        4..=6 => rng.usize(200..5000),
        7..=8 => rng.usize(5000..100_000),
        _ => rng.usize(100_000..600_000),
    };
    match rng.u8(..4) {
        0 => compare::bytes(rng, len),
        1 => compare::text(rng, len).into_bytes(),
        2 => compare::from_alphabet(rng, b"ACGT", len),
        _ => {
            // Repetitive with variations: long matches, repeat offsets.
            let n = rng.usize(1..300);
            let unit = compare::text(rng, n).into_bytes();
            let mut v = Vec::with_capacity(len);
            while v.len() < len {
                v.extend_from_slice(&unit);
                if rng.u8(..4) == 0 {
                    v.push(rng.u8(..));
                }
            }
            v.truncate(len);
            v
        }
    }
}

fn skippable(rng: &mut Rng, out: &mut Vec<u8>) {
    out.extend_from_slice(&(0x184D_2A50u32 + rng.u32(..16)).to_le_bytes());
    let n = rng.usize(..40);
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.extend(compare::bytes(rng, n));
}

/// One or more frames, sometimes with skippable frames between them.
fn frames(rng: &mut Rng, big: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.usize(1..=3) {
        if rng.u8(..5) == 0 {
            skippable(rng, &mut out);
        }
        let d = data(rng, big);
        out.extend(compress(rng, &d));
    }
    if rng.u8(..8) == 0 {
        skippable(rng, &mut out);
    }
    out
}

/// Frames to edit and cut: compressing is the slow part, so a pool made
/// once and picked from, with the zstd project's corpus when fetched (its
/// generator uses modes libzstd's encoder rarely does).
fn pooled(rng: &mut Rng) -> Vec<u8> {
    static POOL: std::sync::OnceLock<Vec<Vec<u8>>> = std::sync::OnceLock::new();
    let pool = POOL.get_or_init(|| {
        let mut rng = compare::rng("zstd pool");
        let mut pool: Vec<_> = (0..300).map(|_| frames(&mut rng, false)).collect();
        if let Some(root) = std::env::var_os("WAFI_TEST_DATA") {
            let dir = std::path::Path::new(&root).join("zstd");
            for f in walk(&dir) {
                if f.extension().is_some_and(|e| e == "zst")
                    && let Ok(d) = std::fs::read(&f)
                    && d.len() < 300_000
                {
                    pool.push(d);
                }
            }
        }
        pool
    });
    pool[rng.usize(..pool.len())].clone()
}

fn wlog(rng: &mut Rng) -> u32 {
    [10, 17, 22, 23, 27][rng.usize(..5)]
}

#[test]
fn valid_frames_decode_alike() {
    each(
        "zstd valid",
        400,
        |rng, _| (frames(rng, true), wlog(rng)),
        |(d, w)| check(d, *w),
    );
}

/// Bytes worth planting: header bits, block types, magic numbers.
const INTERESTING: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x20, 0x24, 0x40, 0x80, 0xC0, 0xE0, 0xFF, 0x7F, 0x28,
    0xB5, 0x2F, 0xFD, 0x50, 0x2A, 0x4D, 0x18,
];

#[test]
fn edited_frames_are_refused_alike() {
    each(
        "zstd edited",
        4000,
        |rng, _| {
            let f = pooled(rng);
            let mut f = compare::mutate(rng, &f, INTERESTING);
            // Edits near the start hit the headers more often.
            if rng.bool() && f.len() > 20 {
                let i = rng.usize(..20.min(f.len()));
                f[i] = INTERESTING[rng.usize(..INTERESTING.len())];
            }
            (f, wlog(rng))
        },
        |(d, w)| check(d, *w),
    );
}

#[test]
fn random_frames_are_refused_alike() {
    each(
        "zstd random",
        20_000,
        |rng, _| {
            let mut f = 0xFD2F_B528u32.to_le_bytes().to_vec();
            if rng.u8(..8) == 0 {
                f.clear();
                skippable(rng, &mut f);
            }
            let n = rng.usize(..300);
            f.extend(compare::bytes(rng, n));
            (f, wlog(rng))
        },
        |(d, w)| check(d, *w),
    );
}

#[test]
fn truncated_frames_end_alike() {
    each(
        "zstd truncated",
        1000,
        |rng, _| {
            let f = pooled(rng);
            let cut = rng.usize(..=f.len());
            (f[..cut].to_vec(), wlog(rng))
        },
        |(d, w)| check(d, *w),
    );
}

/// The zstd project's golden decompression files (v1.5.7) and frames from
/// its decodecorpus generator, which uses every block, literals and
/// sequences mode: fetched by `scripts/testdata/fetch.sh zstd` into
/// `$WAFI_TEST_DATA/zstd`. Generated frames must also decode to the
/// original the generator wrote.
#[test]
fn zstd_project_corpus() {
    let Some(root) = compare::data_dir("WAFI_TEST_DATA") else {
        return;
    };
    let dir = root.join("zstd");
    let mut files: Vec<_> = walk(&dir)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "zst"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no .zst files under {}", dir.display());
    let mut failures = Vec::new();
    let mut originals = 0;
    for f in &files {
        let data = std::fs::read(f).unwrap();
        for w in [10, 17, 23, 27] {
            if let Err(e) = check(&data, w) {
                failures.push(format!("{} (wlog {w}): {e}", f.display()));
            }
        }
        // decodecorpus/z/z000123.zst was made from decodecorpus/o/z000123.
        let name = f.file_name().unwrap().to_str().unwrap();
        if let Some(n) = name.strip_suffix(".zst")
            && let Some(o) = f.parent().and_then(|z| z.parent())
            && let Ok(want) = std::fs::read(o.join("o").join(n))
        {
            originals += 1;
            match ours::decode_all(
                &data,
                Limits {
                    max_window: 1 << 27,
                },
                usize::MAX,
            ) {
                Ok(got) if got == want => {}
                other => failures.push(format!(
                    "{}: not the original ({:?})",
                    f.display(),
                    other.map(|g| g.len())
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    eprintln!(
        "{} files agree, {originals} decode to their originals",
        files.len()
    );
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
