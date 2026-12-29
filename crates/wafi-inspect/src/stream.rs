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
    /// Multipart: whether the closing `--boundary--` delimiter was seen.
    mp_done: bool,
    /// Multipart: whether the current part's header block was already emitted
    /// by an over-long flush.
    mp_part_continued: bool,
    /// SSE: where the search for the end of the pending event resumes, so a
    /// long event arriving in many pieces is scanned once, not once per
    /// piece.
    scanned: usize,
    /// SSE: carried `event:` name across `max_chunk` flushes of one event.
    sse_event: String,
    /// SSE: true when `pending` begins mid-line after a `max_chunk` flush.
    sse_mid_line: bool,
    /// SSE: when `sse_mid_line` is true, whether that split line is a `data:` line.
    sse_in_data: bool,
    /// SSE: true when the previous flush ended immediately after a line break
    /// (so a leading line break in `pending` is the event-terminating blank line).
    sse_line_ended: bool,
}

impl Splitter {
    pub fn new(framing: Framing, max_chunk: usize) -> Self {
        Splitter {
            framing,
            max_chunk: max_chunk.max(1),
            pending: BytesMut::new(),
            in_part: false,
            mp_done: false,
            mp_part_continued: false,
            scanned: 0,
            sse_event: String::new(),
            sse_mid_line: false,
            sse_in_data: false,
            sse_line_ended: false,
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
        if self.mp_done {
            return Vec::new();
        }
        self.pending.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some((end, skip)) = self.boundary() {
            let piece = self.pending.split_to(end).freeze();
            let _ = self.pending.split_to(skip);
            self.scanned = 0;
            if let Some(chunk) = self.chunk(piece) {
                out.push(chunk);
            }
            if self.mp_done {
                self.pending.clear();
                return out;
            }
        }
        // Bound what is held: an over-long unit is passed on in framed pieces
        // without tearing delimiters or dropping field continuations.
        while self.pending.len() > self.max_chunk {
            match &self.framing {
                Framing::Multipart(boundary) => {
                    // Keep enough trailing bytes so a delimiter line
                    // (`\r\n--{boundary}--\r\n`) straddling the flush is never torn.
                    let keep = boundary
                        .len()
                        .saturating_add(8)
                        .min(self.max_chunk.saturating_sub(1));
                    let cut = (self.pending.len() - keep).min(self.max_chunk).max(1);
                    let piece = self.pending.split_to(cut).freeze();
                    self.scanned = 0;
                    if self.in_part
                        && let Some(chunk) = self.multipart_piece(piece, false)
                    {
                        out.push(chunk);
                    }
                    // Otherwise still in preamble before first boundary: drop.
                }
                Framing::Sse => {
                    if let Some(chunk) = self.flush_sse_partial() {
                        out.push(chunk);
                    }
                }
                Framing::Ndjson => {
                    let piece = self.pending.split_to(self.max_chunk).freeze();
                    self.scanned = 0;
                    out.push(Chunk::Line(piece));
                }
                Framing::Raw => unreachable!(),
            }
        }
        out
    }

    /// What is left at the end of the stream.
    pub fn finish(&mut self) -> Vec<Chunk> {
        if self.mp_done {
            self.pending.clear();
            return Vec::new();
        }
        let mut rest = std::mem::take(&mut self.pending).freeze();
        if let Framing::Multipart(boundary) = &self.framing {
            if !self.in_part || self.mp_done {
                return Vec::new();
            }
            // Strip a closing `--{boundary}--` at EOF with no trailing newline.
            let close_delim = format!("--{boundary}--");
            let cd = close_delim.as_bytes();
            let mut trimmed_end = rest.len();
            while trimmed_end > 0 && matches!(rest[trimmed_end - 1], b' ' | b'\t' | b'\r' | b'\n') {
                trimmed_end -= 1;
            }
            if trimmed_end >= cd.len() && &rest[trimmed_end - cd.len()..trimmed_end] == cd {
                let start = trimmed_end - cd.len();
                if start == 0 || rest[start - 1] == b'\n' {
                    let mut end = start;
                    if rest[..end].ends_with(b"\r\n") {
                        end -= 2;
                    } else if rest[..end].ends_with(b"\n") {
                        end -= 1;
                    }
                    rest = rest.slice(..end);
                    self.mp_done = true;
                }
            }
        }
        if rest.is_empty() || rest.iter().all(u8::is_ascii_whitespace) {
            return Vec::new();
        }
        self.chunk(rest).into_iter().collect()
    }

    /// Flush one `<= max_chunk` slice of an over-long SSE event while
    /// preserving `event:` and mid-line `data:` continuation state.
    fn flush_sse_partial(&mut self) -> Option<Chunk> {
        // Prefer cutting on the last complete line terminator within `max_chunk`.
        let limit = self.max_chunk.min(self.pending.len());
        let mut cut = None;
        let mut i = 0;
        while i < limit {
            match self.pending[i] {
                b'\n' => {
                    cut = Some(i + 1);
                    i += 1;
                }
                b'\r' => {
                    if i + 1 < limit && self.pending[i + 1] == b'\n' {
                        cut = Some(i + 2);
                        i += 2;
                    } else if i + 1 < self.pending.len() && self.pending[i + 1] != b'\n' {
                        cut = Some(i + 1);
                        i += 1;
                    } else {
                        break;
                    }
                }
                _ => i += 1,
            }
        }
        self.scanned = 0;
        if let Some(end) = cut {
            let piece = self.pending.split_to(end).freeze();
            let chunk = self.parse_sse_lines(&piece, true, false);
            self.sse_line_ended = true;
            chunk
        } else {
            // Single line longer than `max_chunk`: avoid splitting a `\r\n`.
            let split = if limit > 1 && self.pending[limit - 1] == b'\r' {
                limit - 1
            } else {
                limit
            };
            let piece = self.pending.split_to(split).freeze();
            let chunk = self.parse_sse_lines(&piece, false, false);
            self.sse_line_ended = false;
            chunk
        }
    }

    fn parse_sse_lines(
        &mut self,
        piece: &[u8],
        ended_with_nl: bool,
        complete: bool,
    ) -> Option<Chunk> {
        let mut data: Vec<u8> = Vec::new();
        let mut lines = sse_lines(piece).peekable();
        if self.sse_mid_line
            && let Some(first) = lines.next()
        {
            let has_more = lines.peek().is_some();
            if self.sse_in_data {
                data.extend_from_slice(first);
            }
            if has_more || ended_with_nl || complete {
                self.sse_mid_line = false;
                self.sse_in_data = false;
            }
        }
        while let Some(line) = lines.next() {
            let is_last = lines.peek().is_none();
            if let Some(v) = line.strip_prefix(b"data:") {
                if !data.is_empty() {
                    data.push(b'\n');
                }
                data.extend_from_slice(v.strip_prefix(b" ").unwrap_or(v));
                if is_last && !ended_with_nl && !complete {
                    self.sse_mid_line = true;
                    self.sse_in_data = true;
                }
            } else if let Some(v) = line.strip_prefix(b"event:") {
                self.sse_event = String::from_utf8_lossy(v.trim_ascii()).into_owned();
                if is_last && !ended_with_nl && !complete {
                    self.sse_mid_line = true;
                    self.sse_in_data = false;
                }
            } else if is_last && !ended_with_nl && !complete {
                self.sse_mid_line = true;
                self.sse_in_data = false;
            }
        }
        if complete {
            let event = std::mem::take(&mut self.sse_event);
            self.sse_mid_line = false;
            self.sse_in_data = false;
            self.sse_line_ended = false;
            if piece.is_empty() && data.is_empty() && event.is_empty() {
                return None;
            }
            Some(Chunk::Event {
                event,
                data: data.into(),
            })
        } else if !data.is_empty() {
            Some(Chunk::Event {
                event: self.sse_event.clone(),
                data: data.into(),
            })
        } else {
            None
        }
    }

    fn multipart_piece(&mut self, piece: Bytes, complete: bool) -> Option<Chunk> {
        let was_continued = self.mp_part_continued;
        if complete {
            self.mp_part_continued = false;
        }
        if was_continued {
            return Some(Chunk::Part {
                headers: Bytes::new(),
                content: piece,
            });
        }
        let split = piece
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| piece.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
        if !complete {
            self.mp_part_continued = true;
        }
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

    /// Where the next complete unit ends in `pending`, and how many bytes
    /// of separator follow it.
    fn boundary(&mut self) -> Option<(usize, usize)> {
        let p = &self.pending[..];
        match &self.framing {
            Framing::Sse => {
                if self.sse_line_ended && !p.is_empty() {
                    if p.starts_with(b"\r\n") {
                        return Some((0, 2));
                    } else if p[0] == b'\n' {
                        return Some((0, 1));
                    } else if p[0] == b'\r' {
                        if p.len() == 1 {
                            return None;
                        }
                        return Some((0, 1));
                    } else {
                        self.sse_line_ended = false;
                    }
                }
                let (end, resume) = sse_event_end(p, self.scanned);
                self.scanned = resume;
                end
            }
            Framing::Ndjson => p.iter().position(|&b| b == b'\n').map(|i| (i, 1)),
            Framing::Multipart(boundary) => {
                if self.mp_done || boundary.is_empty() {
                    return None;
                }
                let delimiter = format!("--{boundary}");
                let d = delimiter.as_bytes();
                let mut search = 0;
                while search + d.len() <= p.len() {
                    let rel = p[search..].windows(d.len()).position(|w| w == d)?;
                    let at = search + rel;
                    // RFC 2046 §5.1.1: a boundary delimiter line must begin at
                    // byte 0 or immediately after a line break (LF/CRLF).
                    if at > 0 && p[at - 1] != b'\n' {
                        search = at + 1;
                        continue;
                    }
                    let after = at + d.len();
                    let rest = &p[after..];
                    let (is_close, line_end) = if rest.starts_with(b"--") {
                        let mut k = 2;
                        while rest.get(k).is_some_and(|&b| b == b' ' || b == b'\t') {
                            k += 1;
                        }
                        if rest[k..].starts_with(b"\r\n") {
                            (true, k + 2)
                        } else if rest[k..].starts_with(b"\n") {
                            (true, k + 1)
                        } else if k == rest.len() || (k + 1 == rest.len() && rest[k] == b'\r') {
                            return None;
                        } else {
                            // Non-LWSP text after `--{boundary}--` is not a valid close delimiter.
                            search = at + 1;
                            continue;
                        }
                    } else {
                        let mut k = 0;
                        while rest.get(k).is_some_and(|&b| b == b' ' || b == b'\t') {
                            k += 1;
                        }
                        if rest[k..].starts_with(b"\r\n") {
                            (false, k + 2)
                        } else if rest[k..].starts_with(b"\n") {
                            (false, k + 1)
                        } else if k == rest.len()
                            || (k + 1 == rest.len()
                                && (rest[k] == b'\r' || (k == 0 && rest[k] == b'-')))
                        {
                            return None;
                        } else {
                            // E.g. `--boundaryX` or inline text: not a delimiter.
                            search = at + 1;
                            continue;
                        }
                    };
                    // Content ends before the CRLF/LF preceding the delimiter.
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
                        if is_close {
                            self.mp_done = true;
                            self.pending.clear();
                            return None;
                        }
                        let _ = self.pending.split_to(after + line_end);
                        return self.boundary();
                    }
                    if is_close {
                        self.mp_done = true;
                    }
                    return Some((end, skip));
                }
                None
            }
            Framing::Raw => None,
        }
    }

    fn chunk(&mut self, piece: Bytes) -> Option<Chunk> {
        match &self.framing {
            Framing::Sse => self.parse_sse_lines(&piece, true, true),
            Framing::Ndjson => {
                let line =
                    piece.slice(..piece.strip_suffix(b"\r").map_or(piece.len(), <[u8]>::len));
                (!line.iter().all(u8::is_ascii_whitespace)).then_some(Chunk::Line(line))
            }
            Framing::Multipart(_) => self.multipart_piece(piece, true),
            Framing::Raw => Some(Chunk::Raw(piece)),
        }
    }
}

/// The end of the first SSE event in `buf`, searching from `from`: a blank
/// line, i.e. two line terminators in a row, each CRLF, LF or CR (WHATWG
/// HTML, server-sent events), mixed ones included (`\r\n\n`, `\n\r\n`).
/// Returns where the event ends and how many terminator bytes follow, or
/// `None` if no complete blank line is there yet (a CR at the end may be
/// the start of a CRLF), and where the next search may resume.
fn sse_event_end(buf: &[u8], from: usize) -> (Option<(usize, usize)>, usize) {
    // The length of the line terminator at `at`; `None` if it cannot be
    // told yet (a CR at the end of what has arrived).
    let terminator = |at: usize| -> Option<usize> {
        match buf[at] {
            b'\n' => Some(1),
            b'\r' if at + 1 >= buf.len() => None,
            b'\r' if buf[at + 1] == b'\n' => Some(2),
            _ => Some(1),
        }
    };
    let mut i = from;
    loop {
        let Some(at) = buf[i..].iter().position(|&b| b == b'\n' || b == b'\r') else {
            return (None, buf.len());
        };
        i += at;
        let Some(first) = terminator(i) else {
            return (None, i);
        };
        let next = i + first;
        if next >= buf.len() {
            return (None, i);
        }
        if buf[next] == b'\n' || buf[next] == b'\r' {
            let Some(second) = terminator(next) else {
                return (None, i);
            };
            return (Some((i, first + second)), 0);
        }
        i = next;
    }
}

/// An SSE event's lines, split on CRLF, LF or CR.
fn sse_lines(event: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = event;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.iter().position(|&b| b == b'\n' || b == b'\r') {
            Some(at) => {
                let line = &rest[..at];
                let len = if rest[at] == b'\r' && rest.get(at + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                rest = &rest[at + len..];
                Some(line)
            }
            None => {
                let line = rest;
                rest = &[];
                Some(line)
            }
        }
    })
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
        if !self.over_buffer {
            let room = self.limits.max_buffered.saturating_sub(self.buffered.len());
            if bytes.len() <= room {
                self.buffered.extend_from_slice(bytes);
            } else {
                // Keep a contiguous prefix up to `max_buffered` and stop
                // buffering — never splice later chunks past a dropped chunk.
                self.buffered.extend_from_slice(&bytes[..room]);
                self.over_buffer = true;
            }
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
    let (body, over_buffer) = session.body();
    let request = build_request(body);
    let rest = cascade.run(&crate::ir::Ir::new(config, &request));
    verdict.merge(cascade.policy(), rest);
    if over_buffer && verdict.outcome != Outcome::Block {
        // Non-streaming stages only saw the `max_buffered` prefix; fail closed
        // instead of silently allowing uninspected tail bytes.
        verdict.add_findings(
            cascade.policy(),
            vec![crate::stage::Finding {
                kind: "stream:buffer_overflow".into(),
                tier: Tier::High,
                confidence: 1.0,
                evidence: crate::stage::Evidence {
                    source: None,
                    name: None,
                    span: None,
                    path: Vec::new(),
                    excerpt: "streamed body exceeded max_buffered".into(),
                },
            }],
        );
        verdict.outcome = Outcome::Block;
    }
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
    fn sse_events_end_at_any_pair_of_line_terminators() {
        // WHATWG: each line ends with CRLF, LF or CR; a blank line ends the
        // event, whatever terminators make it up.
        let terminators: [&[u8]; 3] = [b"\r\n", b"\n", b"\r"];
        for first in terminators {
            for second in terminators {
                if first == b"\r" && second == b"\n" {
                    // CR then LF is one terminator (CRLF), not two.
                    continue;
                }
                let mut stream = b"data: a".to_vec();
                stream.extend_from_slice(first);
                stream.extend_from_slice(second);
                stream.extend_from_slice(b"data: b");
                stream.extend_from_slice(first);
                stream.extend_from_slice(b"data: c");
                stream.extend_from_slice(second);
                stream.extend_from_slice(first);
                // Whole, and cut at every byte: the same events.
                let mut whole = Splitter::new(Framing::Sse, 1024);
                let mut expected = whole.push(&stream);
                expected.extend(whole.finish());
                assert_eq!(data(&expected), [":a", ":b\nc"], "{first:?} {second:?}");
                for cut in 0..=stream.len() {
                    let mut s = Splitter::new(Framing::Sse, 1024);
                    let mut got = s.push(&stream[..cut]);
                    got.extend(s.push(&stream[cut..]));
                    got.extend(s.finish());
                    assert_eq!(got, expected, "{first:?} {second:?} cut at {cut}");
                }
                let mut s = Splitter::new(Framing::Sse, 1024);
                let mut got = Vec::new();
                for b in &stream {
                    got.extend(s.push(std::slice::from_ref(b)));
                }
                got.extend(s.finish());
                assert_eq!(got, expected, "{first:?} {second:?} byte by byte");
            }
        }
    }

    #[test]
    fn a_long_sse_event_in_many_pieces_is_scanned_once() {
        // The search resumes where it stopped: no rescans of the pending
        // bytes, so the work grows linearly with the event.
        let mut s = Splitter::new(Framing::Sse, 1 << 20);
        let line = b"data: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
        for _ in 0..10_000 {
            assert!(s.push(line).is_empty());
            assert!(s.scanned + 64 >= s.pending.len());
        }
        let got = s.push(b"\n");
        assert_eq!(got.len(), 1);
        assert_eq!(s.scanned, 0);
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
                if let Chunk::Line(r) = c {
                    assert!(r.len() <= 100);
                    total += r.len();
                } else {
                    panic!("expected Chunk::Line for over-long NDJSON, got {c:?}");
                }
            }
            assert!(s.pending.len() <= 100);
        }
        assert!(total > 0);
    }

    #[test]
    fn overlong_sse_preserves_data_continuation_and_event_name() {
        let mut s = Splitter::new(Framing::Sse, 32);
        let mut payload = b"event: chat\ndata: ".to_vec();
        payload.extend_from_slice(&[b'A'; 50]);
        payload.extend_from_slice(b"EVIL_SQLI\n\n");
        let mut chunks = s.push(&payload);
        chunks.extend(s.finish());
        assert!(
            chunks
                .iter()
                .all(|c| matches!(c, Chunk::Event { event, .. } if event == "chat")),
            "all chunks of overlong SSE event must stay Chunk::Event with event name: {chunks:?}"
        );
        let joined: String = chunks
            .iter()
            .map(|c| match c {
                Chunk::Event { data, .. } => String::from_utf8_lossy(data).into_owned(),
                _ => unreachable!(),
            })
            .collect();
        assert!(
            joined.contains("EVIL_SQLI"),
            "tail payload after max_chunk flush was lost: {joined:?}"
        );
    }

    #[test]
    fn multipart_ignores_inline_boundary_handles_straddling_and_drops_epilogue() {
        // Inline `--b`, `--bX`, and `--b--junk` must NOT split or prematurely close parts.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nhello --b world\r\n--bX\r\n--b--junk\r\nstill-x\r\n--b\r\nContent-Disposition: form-data; name=\"y\"\r\n\r\nSECOND_PART\r\n--b--\r\nEPILOGUE_IGNORED";
        let mut s = Splitter::new(Framing::Multipart("b".into()), 24);
        let mut got = Vec::new();
        for piece in body.chunks(5) {
            got.extend(s.push(piece));
        }
        got.extend(s.finish());
        assert!(
            got.iter().all(|c| matches!(c, Chunk::Part { .. })),
            "multipart must not emit Raw chunks: {got:?}"
        );
        let all_content: String = got
            .iter()
            .map(|c| match c {
                Chunk::Part { content, .. } => String::from_utf8_lossy(content).into_owned(),
                _ => unreachable!(),
            })
            .collect();
        assert!(all_content.contains("hello --b world"));
        assert!(all_content.contains("still-x"));
        assert!(all_content.contains("SECOND_PART"));
        assert!(!all_content.contains("EPILOGUE_IGNORED"));

        // Over-long preamble + delimiter straddling max_chunk must still parse the part.
        let mut big = vec![b'P'; 80];
        big.extend_from_slice(
            b"\r\n--bound123\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\nPAYLOAD\r\n--bound123--",
        );
        let mut s = Splitter::new(Framing::Multipart("bound123".into()), 64);
        let mut got = Vec::new();
        for piece in big.chunks(19) {
            got.extend(s.push(piece));
        }
        got.extend(s.finish());
        assert!(
            !got.is_empty() && got.iter().all(|c| matches!(c, Chunk::Part { .. })),
            "straddling boundary emitted non-Part chunks: {got:?}"
        );
        let joined: String = got
            .iter()
            .map(|c| match c {
                Chunk::Part { content, .. } => String::from_utf8_lossy(content).into_owned(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(joined, "PAYLOAD", "straddling boundary lost part: {got:?}");
    }

    #[test]
    fn session_buffer_keeps_contiguous_prefix_and_inspect_stream_fails_closed() {
        let limits = StreamLimits {
            max_chunk: 16,
            max_buffered: 20,
        };
        let mut sess = Session::new(Framing::Raw, limits, VerdictPolicy::default(), &[]);
        sess.push(b"0123456789"); // 10 bytes
        sess.push(b"ABCDEFGHIJKLMNOP"); // exceeds 20 -> keeps first 10 ("ABCDEFGHIJ"), sets over_buffer
        sess.push(b"ZZ"); // must NOT be spliced in after overflow
        let (buf, over) = sess.body();
        assert!(over);
        assert_eq!(&buf[..], b"0123456789ABCDEFGHIJ");

        // inspect_stream must fail closed when buffered body overflowed max_buffered.
        let cascade = Cascade::new(VerdictPolicy::default());
        let v = inspect_stream(
            Framing::Raw,
            limits,
            &cascade,
            &[],
            [b"0123456789".as_slice(), b"ABCDEFGHIJKLMNOP", b"ZZ"],
            Arc::new(crate::ir::Config::default()),
            |body| crate::ir::Request {
                method: "POST".into(),
                target: "/".into(),
                body,
                ..Default::default()
            },
        );
        assert_eq!(v.outcome, Outcome::Block);
        assert!(
            v.findings
                .iter()
                .any(|f| f.kind == "stream:buffer_overflow")
        );
    }
}
