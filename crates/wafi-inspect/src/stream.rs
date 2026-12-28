//! Inspection of a body as it arrives (docs/performance-architecture.md
//! §4): the body is cut into chunks a stage understands (SSE events, NDJSON
//! lines, multipart parts, or raw slices), each passed to the streaming
//! stages with bounded per-stage state, while the non-streaming stages get
//! the buffered body at the end, within the body limit.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use crate::cascade::{Cascade, Outcome, Verdict, VerdictPolicy};
use crate::stage::{Findings, Stage, StageCtx, Tier};

/// How a body is cut into chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framing {
    /// `text/event-stream`: events end at a blank line.
    Sse,
    /// NDJSON: one document a line.
    Ndjson,
    /// `multipart/form-data` with this boundary: one chunk a part.
    Multipart(String),
    /// No structure: each piece as it arrived.
    Raw,
}

/// A unit of a streamed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chunk {
    /// An SSE event: its `event:` name (empty if none) and the `data:`
    /// lines joined by `\n`.
    Event { event: String, data: Bytes },
    /// An NDJSON line (without its newline).
    Line(Bytes),
    /// A multipart part: its header block and its content.
    Part { headers: Bytes, content: Bytes },
    /// Raw bytes.
    Raw(Bytes),
}

/// Limits of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// The longest event, line or part buffered; a longer one is cut into
    /// pieces of this size (so a stage never holds more).
    pub max_chunk: usize,
    /// The most body buffered for the non-streaming stages; past it they
    /// see nothing more and [`Session::finish`] reports it.
    pub max_buffered: usize,
}

impl Default for StreamLimits {
    fn default() -> Self {
        StreamLimits {
            max_chunk: 64 * 1024,
            max_buffered: 1 << 20,
        }
    }
}

/// Cuts a byte stream into [`Chunk`]s, holding at most one unfinished chunk
/// (bounded by `max_chunk`).
#[derive(Debug)]
pub struct Splitter {
    framing: Framing,
    max_chunk: usize,
    pending: BytesMut,
    /// Multipart: whether the first boundary was seen.
    in_part: bool,
}

impl Splitter {
    pub fn new(framing: Framing, max_chunk: usize) -> Self {
        Splitter {
            framing,
            max_chunk: max_chunk.max(1),
            pending: BytesMut::new(),
            in_part: false,
        }
    }

    /// The chunks completed by `bytes`.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Chunk> {
        if self.framing == Framing::Raw {
            return bytes
                .chunks(self.max_chunk)
                .map(|c| Chunk::Raw(Bytes::copy_from_slice(c)))
                .collect();
        }
        self.pending.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some((end, skip)) = self.boundary() {
            let piece = self.pending.split_to(end).freeze();
            let _ = self.pending.split_to(skip);
            if let Some(chunk) = self.chunk(piece) {
                out.push(chunk);
            }
        }
        // Bound what is held: an over-long unit is passed on in pieces.
        while self.pending.len() > self.max_chunk {
            let piece = self.pending.split_to(self.max_chunk).freeze();
            out.push(match self.framing {
                Framing::Multipart(_) if self.in_part => Chunk::Part {
                    headers: Bytes::new(),
                    content: piece,
                },
                _ => Chunk::Raw(piece),
            });
        }
        out
    }

    /// What is left at the end of the stream.
    pub fn finish(&mut self) -> Vec<Chunk> {
        let rest = std::mem::take(&mut self.pending).freeze();
        if rest.is_empty() || rest.iter().all(u8::is_ascii_whitespace) {
            return Vec::new();
        }
        self.chunk(rest).into_iter().collect()
    }

    /// Where the next complete unit ends in `pending`, and how many bytes
    /// of separator follow it.
    fn boundary(&mut self) -> Option<(usize, usize)> {
        let p = &self.pending[..];
        match &self.framing {
            Framing::Sse => {
                // A blank line: \n\n, \r\n\r\n or \r\r.
                (0..p.len()).find_map(|i| {
                    if p[i..].starts_with(b"\r\n\r\n") {
                        Some((i, 4))
                    } else if p[i..].starts_with(b"\n\n") || p[i..].starts_with(b"\r\r") {
                        Some((i, 2))
                    } else {
                        None
                    }
                })
            }
            Framing::Ndjson => p.iter().position(|&b| b == b'\n').map(|i| (i, 1)),
            Framing::Multipart(boundary) => {
                let delimiter = format!("--{boundary}");
                let d = delimiter.as_bytes();
                let at = p.windows(d.len()).position(|w| w == d)?;
                // The delimiter line ends with CRLF (or LF), or `--` at the end.
                let after = at + d.len();
                let rest = &p[after..];
                let line_end = if rest.starts_with(b"--") || rest.starts_with(b"\r\n") {
                    2
                } else if rest.starts_with(b"\n") {
                    1
                } else if rest.len() < 2 {
                    return None;
                } else {
                    0
                };
                // Content ends before the CRLF preceding the delimiter.
                let mut end = at;
                if p[..end].ends_with(b"\r\n") {
                    end -= 2;
                } else if p[..end].ends_with(b"\n") {
                    end -= 1;
                }
                let skip = after + line_end - end;
                if !self.in_part {
                    // The preamble: dropped.
                    self.in_part = true;
                    let _ = self.pending.split_to(after + line_end);
                    return self.boundary();
                }
                Some((end, skip))
            }
            Framing::Raw => None,
        }
    }

    fn chunk(&self, piece: Bytes) -> Option<Chunk> {
        match &self.framing {
            Framing::Sse => {
                let mut event = String::new();
                let mut data: Vec<u8> = Vec::new();
                for line in piece.split(|&b| b == b'\n') {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if let Some(v) = line.strip_prefix(b"data:") {
                        if !data.is_empty() {
                            data.push(b'\n');
                        }
                        data.extend_from_slice(v.strip_prefix(b" ").unwrap_or(v));
                    } else if let Some(v) = line.strip_prefix(b"event:") {
                        event = String::from_utf8_lossy(v.trim_ascii()).into_owned();
                    }
                }
                Some(Chunk::Event {
                    event,
                    data: data.into(),
                })
            }
            Framing::Ndjson => {
                let line =
                    piece.slice(..piece.strip_suffix(b"\r").map_or(piece.len(), <[u8]>::len));
                (!line.iter().all(u8::is_ascii_whitespace)).then_some(Chunk::Line(line))
            }
            Framing::Multipart(_) => {
                let split = piece
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| (i, 4))
                    .or_else(|| piece.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
                Some(match split {
                    Some((i, n)) => Chunk::Part {
                        headers: piece.slice(..i),
                        content: piece.slice(i + n..),
                    },
                    None => Chunk::Part {
                        headers: Bytes::new(),
                        content: piece,
                    },
                })
            }
            Framing::Raw => Some(Chunk::Raw(piece)),
        }
    }
}

/// One stream's inspection: streaming stages per chunk, the others on the
/// buffered body at the end.
pub struct Session {
    splitter: Splitter,
    limits: StreamLimits,
    policy: VerdictPolicy,
    streaming: Vec<(Arc<dyn Stage>, Box<dyn std::any::Any + Send>)>,
    buffered: BytesMut,
    over_buffer: bool,
    verdict: Verdict,
}

impl Session {
    /// A session for a body framed as `framing`, its streaming stages taken
    /// from `stages` (the others run at [`Session::finish`]).
    pub fn new(
        framing: Framing,
        limits: StreamLimits,
        policy: VerdictPolicy,
        stages: &[Arc<dyn Stage>],
    ) -> Self {
        let streaming = stages
            .iter()
            .filter(|s| s.streaming())
            .map(|s| (s.clone(), s.stream_state().0))
            .collect();
        Session {
            splitter: Splitter::new(framing, limits.max_chunk),
            limits,
            policy,
            streaming,
            buffered: BytesMut::new(),
            over_buffer: false,
            verdict: Verdict::empty(),
        }
    }

    /// Feed the next bytes. `Some(verdict)` once a streaming stage has
    /// decided to block: the rest of the stream need not be read.
    pub fn push(&mut self, bytes: &[u8]) -> Option<&Verdict> {
        if self.buffered.len() + bytes.len() <= self.limits.max_buffered {
            self.buffered.extend_from_slice(bytes);
        } else {
            self.over_buffer = true;
        }
        let chunks = self.splitter.push(bytes);
        self.inspect(&chunks)
    }

    /// The end of the stream: the remaining chunk, then the verdict so far.
    /// Non-streaming stages are for the caller to run on [`Session::body`]
    /// through a [`Cascade`] (an IR is built from the buffered body).
    pub fn finish(&mut self) -> &Verdict {
        let chunks = self.splitter.finish();
        let _ = self.inspect(&chunks);
        &self.verdict
    }

    /// The buffered body (at most `max_buffered` bytes), and whether more
    /// arrived than was kept.
    pub fn body(&self) -> (Bytes, bool) {
        (Bytes::copy_from_slice(&self.buffered), self.over_buffer)
    }

    fn inspect(&mut self, chunks: &[Chunk]) -> Option<&Verdict> {
        for chunk in chunks {
            for (stage, state) in &mut self.streaming {
                if self.verdict.outcome == Outcome::Block {
                    return Some(&self.verdict);
                }
                let ctx = StageCtx {
                    tier_so_far: self.verdict.highest,
                    score_so_far: self.verdict.score,
                };
                let findings: Findings = stage.inspect_chunk(chunk, state.as_mut(), &ctx);
                if !self.verdict.ran.iter().any(|id| id == stage.id()) {
                    self.verdict.ran.push(stage.id().to_string());
                }
                self.verdict.add_findings(&self.policy, findings);
            }
        }
        (self.verdict.outcome == Outcome::Block).then_some(&self.verdict)
    }
}

impl Verdict {
    /// An empty verdict (allow, nothing found).
    pub fn empty() -> Self {
        Verdict {
            outcome: Outcome::Allow,
            score: 0.0,
            highest: None,
            findings: Vec::new(),
            ran: Vec::new(),
            skipped: Vec::new(),
            cache_hits: 0,
        }
    }

    /// Fold `findings` in under `policy`.
    pub fn add_findings(&mut self, policy: &VerdictPolicy, findings: Findings) {
        for f in findings {
            self.score += match f.tier {
                Tier::Low => policy.low,
                Tier::Medium => policy.medium,
                Tier::High => policy.high,
            } * f.confidence.clamp(0.0, 1.0);
            self.highest = self.highest.max(Some(f.tier));
            if policy.block_tier.is_some_and(|t| f.tier >= t) {
                self.outcome = Outcome::Block;
            }
            self.findings.push(f);
        }
        if self.score >= policy.block_score {
            self.outcome = Outcome::Block;
        }
    }

    /// Merge a later verdict (the non-streaming stages') into this one.
    pub fn merge(&mut self, policy: &VerdictPolicy, other: Verdict) {
        self.ran.extend(other.ran);
        self.skipped.extend(other.skipped);
        self.cache_hits += other.cache_hits;
        self.add_findings(policy, other.findings);
    }
}

/// Run the whole cascade over a streamed body: streaming stages chunk by
/// chunk, then the cascade (its non-streaming stages) on an IR of the
/// buffered body. A convenience for callers that have the chunks at hand.
pub fn inspect_stream<'a>(
    framing: Framing,
    limits: StreamLimits,
    cascade: &Cascade,
    stages: &[Arc<dyn Stage>],
    pieces: impl IntoIterator<Item = &'a [u8]>,
    config: Arc<crate::ir::Config>,
    build_request: impl FnOnce(Bytes) -> crate::ir::Request,
) -> Verdict {
    let mut session = Session::new(framing, limits, *cascade.policy(), stages);
    for piece in pieces {
        if session.push(piece).is_some() {
            return session.verdict.clone();
        }
    }
    let _ = session.finish();
    let mut verdict = session.verdict.clone();
    if verdict.outcome == Outcome::Block {
        return verdict;
    }
    let (body, _) = session.body();
    let request = build_request(body);
    let rest = cascade.run(&crate::ir::Ir::new(config, &request));
    verdict.merge(cascade.policy(), rest);
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(chunks: &[Chunk]) -> Vec<String> {
        chunks
            .iter()
            .map(|c| match c {
                Chunk::Event { event, data } => {
                    format!("{event}:{}", String::from_utf8_lossy(data))
                }
                Chunk::Line(l) => String::from_utf8_lossy(l).into_owned(),
                Chunk::Part { headers, content } => format!(
                    "[{}]{}",
                    String::from_utf8_lossy(headers),
                    String::from_utf8_lossy(content)
                ),
                Chunk::Raw(r) => format!("raw:{}", String::from_utf8_lossy(r)),
            })
            .collect()
    }

    #[test]
    fn sse_events_across_pieces() {
        let mut s = Splitter::new(Framing::Sse, 1024);
        let mut got = s.push(b"data: hel");
        assert!(got.is_empty());
        got.extend(s.push(b"lo\ndata: world\n\nevent: done\r\ndata: x\r\n\r\n"));
        got.extend(s.finish());
        assert_eq!(data(&got), [":hello\nworld", "done:x"]);
    }

    #[test]
    fn ndjson_lines() {
        let mut s = Splitter::new(Framing::Ndjson, 1024);
        let mut got = s.push(b"{\"a\":1}\n\n{\"b\"");
        got.extend(s.push(b":2}\r\n{\"c\":3}"));
        got.extend(s.finish());
        assert_eq!(data(&got), ["{\"a\":1}", "{\"b\":2}", "{\"c\":3}"]);
    }

    #[test]
    fn multipart_parts() {
        let body = b"preamble\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\ntwo\r\n--b--\r\n";
        let mut s = Splitter::new(Framing::Multipart("b".into()), 1024);
        let mut got = Vec::new();
        for piece in body.chunks(7) {
            got.extend(s.push(piece));
        }
        got.extend(s.finish());
        let got = data(&got);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].ends_with("one") && got[0].contains("name=\"a\""));
        assert!(got[1].ends_with("two"));
    }

    #[test]
    fn held_bytes_stay_bounded() {
        let mut s = Splitter::new(Framing::Ndjson, 100);
        let mut total = 0;
        for _ in 0..1000 {
            for c in s.push(&[b'x'; 77]) {
                if let Chunk::Raw(r) = c {
                    assert!(r.len() <= 100);
                    total += r.len();
                }
            }
            assert!(s.pending.len() <= 100);
        }
        assert!(total > 0);
    }
}
