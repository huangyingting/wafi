//! Cross-segment and cross-bucket boundary scanning helpers.

use std::collections::HashSet;
use std::hash::{BuildHasher, Hash, RandomState};
use std::ops::Range;

use wafi_common::json::Value;

use super::detectors::{self, Class, Finding};
use super::stitch;
use super::{Mode, Stage, unescape_json_with_map};

/// Head and tail boundary slices retained per stream bucket so neither
/// forward (`prev_tail + next_head`) nor reverse (`next_tail + prev_head`)
/// cross-choice/cross-bucket splits can be lost to eviction or long prose.
#[derive(Clone, Debug)]
pub(super) struct BucketEdge {
    pub(super) head: String,
    pub(super) tail: String,
}

pub(super) const MAX_CROSS_PIECES: usize = 64;
pub(super) const MAX_CROSS_PIECE_BYTES: usize = 512;
pub(super) const MAX_TRACKED_CROSS_BUCKETS: usize = 128;
pub(super) const MAX_TOOL_JSON_PIECES: usize = 1024;
pub(super) const CROSS_EDGE_BYTES: usize = 512;
/// Bytes the scans across texts may read over all the calls for one request or
/// response, on partial matches and candidates; what they read besides is
/// linear in the body.
pub(super) const CROSS_SCAN_BYTES: usize = 16 << 20;
/// A stream scans once a chunk, and everything a scan reads is drawn on its
/// allowance. That starts with this and grows with each event and each byte of
/// text, so what a stream's scans read is linear in the stream; one scan takes
/// no more than `STREAM_CALL_BYTES` of it.
const STREAM_START_BYTES: usize = 64 << 20;
const STREAM_EVENT_BYTES: usize = 2 << 20;
const STREAM_TEXT_BYTES: usize = 8 << 10;
const STREAM_CALL_BYTES: usize = 16 << 20;
/// Of what stands on either side of a new text, how much is joined with it.
const JOIN_CONTEXT_BYTES: usize = 4096;
/// What judging a candidate costs beside its bytes: every detector is set to
/// work on it.
const CANDIDATE_BYTES: usize = 256;
/// Of the text a match starts in, what is read again to confirm it.
const CONFIRM_BYTES: usize = 4096;
/// Read past a match's end when confirming it: the detectors look at what
/// follows.
const CONTEXT_BYTES: usize = 64;

/// The segments of a stream's last scan: the next one looks again only where
/// there is something else.
#[derive(Default)]
struct Seen {
    /// Keyed anew for each stream, so that no text can be made to pass for one
    /// already read.
    hasher: RandomState,
    hashes: HashSet<u64>,
}

impl Seen {
    /// Which of `segments` the last scan did not have; now it had all of them.
    fn fresh<K: Hash>(&mut self, segments: &[(&K, &str)], cuts: &[Cut]) -> Vec<bool> {
        let hashes: Vec<u64> = segments
            .iter()
            .zip(cuts)
            .map(|s| self.hasher.hash_one(s))
            .collect();
        let fresh = hashes.iter().map(|h| !self.hashes.contains(h)).collect();
        self.hashes = hashes.into_iter().collect();
        fresh
    }
}

/// Whether a segment is a window on a longer text, and which end was cut off.
/// A cut end is next to nothing: such a window is only stitched with its other
/// end towards the other segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Cut {
    No,
    /// The end of a text: only ever first.
    Start,
    /// The beginning of a text: only ever last.
    End,
}

/// What is left to read for a request, response or stream.
#[derive(Default)]
pub(super) struct CrossAllowance {
    pub(super) bytes: usize,
    per_call: usize,
    /// A limit was reached: later calls only scan their texts joined.
    pub(super) spent: bool,
    /// Of a stream.
    seen: Option<Seen>,
    /// Bytes drawn so far.
    pub(super) scanned: usize,
}

impl CrossAllowance {
    pub fn request() -> Self {
        Self {
            bytes: CROSS_SCAN_BYTES,
            per_call: usize::MAX,
            ..Self::default()
        }
    }

    pub fn stream() -> Self {
        Self {
            bytes: STREAM_START_BYTES,
            per_call: STREAM_CALL_BYTES,
            seen: Some(Seen::default()),
            ..Self::default()
        }
    }

    /// A stream had another event.
    pub fn event(&mut self) {
        self.bytes = self.bytes.saturating_add(STREAM_EVENT_BYTES);
    }

    /// A stream brought `len` more bytes of text.
    pub fn received(&mut self, len: usize) {
        self.bytes = self
            .bytes
            .saturating_add(len.saturating_mul(STREAM_TEXT_BYTES));
    }

    /// The finding for a scan that could not cover every split: refused
    /// where a detector redacts or blocks, recorded where all only detect.
    fn limit_reached(&mut self, stage: &Stage) -> (Finding, Mode) {
        self.spent = true;
        let enforced = stage
            .detectors
            .iter()
            .any(|&(_, mode)| matches!(mode, Mode::Block | Mode::Redact));
        let finding = Finding {
            start: 0,
            end: 0,
            kind: "cross_segment_scan_limit_exceeded".to_string(),
            class: Class::Secret,
        };
        (finding, if enforced { Mode::Block } else { Mode::Detect })
    }
}

pub(super) fn tail_bytes_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

pub(super) fn head_bytes_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn push_bounded_edge(buf: &mut Vec<BucketEdge>, piece: &str) -> bool {
    if piece.is_empty() {
        return true;
    }
    let edge = BucketEdge {
        head: head_bytes_utf8(piece, MAX_CROSS_PIECE_BYTES).to_string(),
        tail: tail_bytes_utf8(piece, MAX_CROSS_PIECE_BYTES).to_string(),
    };
    if buf
        .iter()
        .any(|prev| prev.head == edge.head && prev.tail == edge.tail)
    {
        return true;
    }
    if buf.len() >= MAX_CROSS_PIECES {
        return false;
    }
    buf.push(edge);
    true
}

/// Recursively extract string keys, string values, and numeric literals
/// (regardless of digit count) from a parsed JSON value for cross-segment
/// scanning.
pub(super) fn collect_json_value_segments(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if !s.is_empty() {
                out.push(s.clone());
            }
        }
        Value::Number(n) => {
            let s = n.to_string();
            if !s.is_empty() {
                out.push(s);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_value_segments(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !k.is_empty() {
                    out.push(k.clone());
                }
                collect_json_value_segments(v, out);
            }
        }
        _ => {}
    }
}

pub(super) fn is_json_number_fragment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
}

/// Project a pending stream segment to the text `release()` could actually emit
/// (truncating before any local `Mode::Block` span and redacting local
/// `Mode::Redact` spans) so an unsplit local match (such as a `Mode::Redact`
/// email or a `Mode::Block` PEM header matching to `\z`) cannot greedily cross
/// into an adjacent bucket or `pinned_meta` and trigger a false cross-segment
/// block while still cross-scanning every safe prefix that could be emitted.
pub(super) fn sanitize_pending_for_cross_scan(stage: &Stage, text: &str) -> String {
    let findings = stage.scan(text);
    let prefix = if let Some(min_block) = findings
        .iter()
        .filter(|(_, mode)| *mode == Mode::Block)
        .map(|(f, _)| f.start)
        .min()
    {
        let cut = stage.earliest_crossing_span(text, min_block);
        &text[..cut]
    } else {
        text
    };
    let redactions: Vec<Finding> = findings
        .into_iter()
        .filter_map(|(f, mode)| (mode == Mode::Redact && f.end <= prefix.len()).then_some(f))
        .collect();
    if redactions.is_empty() {
        prefix.to_string()
    } else {
        detectors::redact(prefix, &redactions)
    }
}

/// The strings and numbers of streamed tool arguments, followed from one
/// release to the next, so that a value arriving in pieces stays one piece.
#[derive(Clone, Debug)]
pub(super) struct ArgTokens {
    /// JSON arguments; else free text, split only at quotes.
    json: bool,
    in_string: bool,
    escaped: bool,
    /// The digits of a `\u` escape so far, and how many.
    unicode: Option<(u32, u8)>,
    /// The token being read: its first and last bytes.
    head: String,
    tail: String,
}

impl ArgTokens {
    pub fn new(json: bool) -> Self {
        Self {
            json,
            in_string: false,
            escaped: false,
            unicode: None,
            head: String::new(),
            tail: String::new(),
        }
    }

    /// The token still open.
    pub fn open(&self) -> Option<BucketEdge> {
        (!self.head.is_empty()).then(|| BucketEdge {
            head: self.head.clone(),
            tail: tail_bytes_utf8(&self.tail, CROSS_EDGE_BYTES).to_string(),
        })
    }

    /// The first and last bytes of the token still open, borrowed.
    pub fn open_windows(&self) -> Option<(&str, &str)> {
        let tail = tail_bytes_utf8(&self.tail, CROSS_EDGE_BYTES);
        (!self.head.is_empty()).then_some((self.head.as_str(), tail))
    }

    /// Forget what the open token holds, keeping where it stands.
    pub fn forget_open(&mut self) {
        self.head.clear();
        self.tail.clear();
    }

    fn push(&mut self, c: char) {
        if self.head.len() + c.len_utf8() <= CROSS_EDGE_BYTES {
            self.head.push(c);
        }
        self.tail.push(c);
        // Cut now and then, not with every character.
        if self.tail.len() > 2 * CROSS_EDGE_BYTES {
            self.tail = tail_bytes_utf8(&self.tail, CROSS_EDGE_BYTES).to_string();
        }
    }

    fn finish(&mut self, done: &mut Vec<BucketEdge>) {
        if let Some(token) = self.open()
            && !(self.json && matches!(token.head.as_str(), "true" | "false" | "null"))
        {
            done.push(token);
        }
        self.forget_open();
    }

    /// Read on, returning the tokens finished.
    pub fn feed(&mut self, fragment: &str) -> Vec<BucketEdge> {
        let mut done = Vec::new();
        for c in fragment.chars() {
            if let Some((value, digits)) = self.unicode.take() {
                match c.to_digit(16) {
                    Some(digit) if digits == 3 => {
                        let decoded = char::from_u32(value * 16 + digit);
                        self.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
                        continue;
                    }
                    Some(digit) => {
                        self.unicode = Some((value * 16 + digit, digits + 1));
                        continue;
                    }
                    None => self.push(char::REPLACEMENT_CHARACTER),
                }
            }
            if self.escaped {
                self.escaped = false;
                match c {
                    'u' => self.unicode = Some((0, 0)),
                    'n' => self.push('\n'),
                    't' => self.push('\t'),
                    'r' => self.push('\r'),
                    'b' => self.push('\u{8}'),
                    'f' => self.push('\u{c}'),
                    other => self.push(other),
                }
                continue;
            }
            match c {
                '\\' => self.escaped = true,
                '"' => {
                    self.finish(&mut done);
                    self.in_string = !self.in_string;
                }
                '{' | '}' | '[' | ']' | ':' | ',' if self.json && !self.in_string => {
                    self.finish(&mut done);
                }
                c if c.is_ascii_whitespace() && self.json && !self.in_string => {
                    self.finish(&mut done);
                }
                c => self.push(c),
            }
        }
        done
    }
}

/// Decompose a tool-argument payload (valid JSON, partial/streamed JSON
/// fragment, or raw `\uXXXX`-escaped string) into decoded string segments so
/// JSON punctuation (`{"a":"...","b":"..."}`) and escape sequences never hide
/// cross-segment secret splits.
pub(super) fn tool_arg_cross_segments(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    if let Ok(val) = wafi_common::json::from_str::<Value>(raw) {
        let mut parsed_out = Vec::new();
        collect_json_value_segments(&val, &mut parsed_out);
        if !parsed_out.is_empty() {
            return parsed_out;
        }
    }
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut escaped = false;
    let mut push_piece = |slice: &str| {
        if slice.is_empty() {
            return;
        }
        let decoded = if slice.contains('\\') {
            unescape_json_with_map(slice).0
        } else {
            slice.to_string()
        };
        let has_json_struct_punct = decoded
            .bytes()
            .any(|b| matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b','));
        let tokens: Vec<&str> = decoded
            .split(|c: char| {
                c.is_ascii_whitespace() || matches!(c, '{' | '}' | '[' | ']' | ':' | ',')
            })
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return;
        }
        if has_json_struct_punct
            && tokens
                .iter()
                .all(|t| is_json_number_fragment(t) || matches!(*t, "true" | "false" | "null"))
        {
            for t in tokens {
                if is_json_number_fragment(t) {
                    out.push(t.to_string());
                }
            }
            return;
        }
        let trimmed = decoded.trim();
        if trimmed != decoded && is_json_number_fragment(trimmed) {
            out.push(trimmed.to_string());
            return;
        }
        out.push(decoded);
    };
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            push_piece(&raw[start..i]);
            start = i + 1;
        }
    }
    push_piece(&raw[start..]);
    out
}

fn blocking(hits: &[(Finding, Mode)]) -> bool {
    hits.iter()
        .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
}

/// Whether a text is a number and no more: digits with spaces, hyphens, dots
/// and a leading `+`, as a JSON number or a string of digits is.
pub(super) fn only_a_number(text: &str) -> bool {
    let text = text.trim_start();
    text.strip_prefix('+')
        .unwrap_or(text)
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b' ' | b'-' | b'.'))
}

/// Judge the texts of `order` joined, adding one of each kind of finding that
/// takes in more than one key. One whose texts are each [only a
/// number](only_a_number) is recorded and no more: numbers that stand apart
/// add up to card and identity numbers by chance. With `end`, a match is known
/// to reach no further than that into the last text, and only what is near it
/// is read. Returns the bytes read.
fn judge<K: PartialEq>(
    stage: &Stage,
    segments: &[(&K, &str)],
    order: &[usize],
    end: Option<usize>,
    hits: &mut Vec<(Finding, Mode)>,
) -> usize {
    let mut joined = String::new();
    let mut ranges = Vec::with_capacity(order.len());
    for (position, &i) in order.iter().enumerate() {
        let mut text = segments[i].1;
        if let Some(end) = end {
            if position == 0 {
                text = tail_bytes_utf8(text, CONFIRM_BYTES);
            } else if position + 1 == order.len() {
                text = head_bytes_utf8(text, end + CONTEXT_BYTES);
            }
        }
        let start = joined.len();
        joined.push_str(text);
        ranges.push((start, joined.len(), i));
    }
    // The texts a match takes in, by their ranges.
    let taken = |start: usize, end: usize| {
        let first = ranges.partition_point(|&(_, to, _)| to <= start);
        let count = ranges[first..].partition_point(|&(from, _, _)| from < end);
        &ranges[first..first + count]
    };
    let text_of = |&(_, _, i): &(usize, usize, usize)| segments[i];
    let more_than_one_key = |texts: &[(usize, usize, usize)]| {
        texts
            .iter()
            .any(|range| text_of(range).0 != text_of(&texts[0]).0)
    };
    // A join of numbers alone ranks as recorded where matches overlap: it must
    // not take the place of one that is to be enforced.
    let applies = |finding: &Finding, mode: Mode| {
        let texts = taken(finding.start, finding.end);
        let numbers = texts.iter().all(|range| only_a_number(text_of(range).1));
        if numbers && more_than_one_key(texts) {
            Mode::Detect
        } else {
            mode
        }
    };
    for (finding, mode) in stage.scan_as(&joined, applies) {
        let reported = |(f, m): &(Finding, Mode)| *m == mode && f.kind == finding.kind;
        if more_than_one_key(taken(finding.start, finding.end)) && !hits.iter().any(reported) {
            hits.push((finding, mode));
        }
    }
    joined.len()
}

/// The stretches of `segments` to join: each one `again`, with
/// [`JOIN_CONTEXT_BYTES`] of what stands on either side.
fn join_runs<K>(segments: &[(&K, &str)], again: &[bool]) -> Vec<Range<usize>> {
    let mut joined = again.to_vec();
    let mut spread = |order: &mut dyn Iterator<Item = usize>| {
        let mut context = 0usize;
        for i in order {
            if again[i] {
                context = JOIN_CONTEXT_BYTES;
            } else if context > 0 {
                joined[i] = true;
                context = context.saturating_sub(segments[i].1.len());
            }
        }
    };
    spread(&mut (0..segments.len()));
    spread(&mut (0..segments.len()).rev());
    let mut at = 0;
    joined
        .chunk_by(|a, b| a == b)
        .filter_map(|same| {
            let run = at..at + same.len();
            at = run.end;
            same[0].then_some(run)
        })
        .collect()
}

/// The segments to read: those with text, but of a long run that are each only
/// a number (token IDs, a list of readings) only the [`stitch::REACH`] at
/// either end. That is all that is near enough to anything else to be enforced
/// with it; what those between add up to among themselves would only be
/// recorded.
fn read_of<K>(segments: &[(K, &str, Cut)]) -> Vec<usize> {
    let mut read = Vec::new();
    let mut numbers = 0;
    for (i, (_, text, _)) in segments.iter().enumerate() {
        if text.is_empty() {
            continue;
        }
        numbers = if only_a_number(text) { numbers + 1 } else { 0 };
        read.push(i);
        if numbers > 2 * stitch::REACH {
            read.remove(read.len() - 1 - stitch::REACH);
            numbers -= 1;
        }
    }
    read
}

/// Findings that take in at least two of `segments` with distinct keys `K`,
/// whatever order they are read in: a secret or personal data split across
/// fields, messages or a stream's texts.
///
/// The texts are first judged joined, forwards and backwards. Every other
/// order is found through the detectors' automata (`stitch`), which reads each
/// text once and carries partial matches into the others. Both draw on
/// `allowance`; if that runs out a `cross_segment_scan_limit_exceeded` finding
/// is returned (see [`CrossAllowance::limit_reached`]). A stream's scan looks
/// only at what its last one did not have. Without detectors nothing is
/// scanned.
pub(super) fn scan_cross_segment_spans<K: PartialEq + Hash>(
    stage: &Stage,
    segments: &[(K, &str, Cut)],
    allowance: &mut CrossAllowance,
) -> Vec<(Finding, Mode)> {
    scan_reordered_spans(stage, segments, segments.len(), allowance)
}

/// The same where the segments from `reordered` on were read before, in
/// another order, so they are joined again.
pub(super) fn scan_reordered_spans<K: PartialEq + Hash>(
    stage: &Stage,
    segments: &[(K, &str, Cut)],
    reordered: usize,
    allowance: &mut CrossAllowance,
) -> Vec<(Finding, Mode)> {
    if stage.is_empty() {
        return Vec::new();
    }
    let read = read_of(segments);
    let reordered = read.partition_point(|&i| i < reordered);
    let (segs, cuts): (Vec<(&K, &str)>, Vec<Cut>) = read
        .iter()
        .map(|&i| {
            let (key, text, cut) = &segments[i];
            ((key, *text), *cut)
        })
        .unzip();
    if segs.len() < 2 || segs.iter().all(|(k, _)| *k == segs[0].0) {
        return Vec::new();
    }
    // A stream holds what it was sent before, and scans with each chunk: there
    // the joins and each text's own run are paid for too.
    let linear = allowance.seen.is_some();
    let fresh = match &mut allowance.seen {
        Some(seen) => seen.fresh(&segs, &cuts),
        None => vec![true; segs.len()],
    };
    let again: Vec<bool> = fresh
        .iter()
        .enumerate()
        .map(|(i, &fresh)| fresh || i >= reordered)
        .collect();

    let mut hits = Vec::new();
    let given = allowance.bytes.min(allowance.per_call);
    let mut left = given;
    let mut complete = true;
    for run in join_runs(&segs, &again) {
        if linear && !allowance.spent {
            let bytes: usize = segs[run.clone()].iter().map(|(_, s)| s.len()).sum();
            let Some(rest) = left.checked_sub(2 * bytes) else {
                (left, complete) = (0, false);
                break;
            };
            left = rest;
        }
        let forward: Vec<usize> = run.clone().collect();
        let reverse: Vec<usize> = run.rev().collect();
        judge(stage, &segs, &forward, None, &mut hits);
        judge(stage, &segs, &reverse, None, &mut hits);
    }

    if complete && !blocking(&hits) && !allowance.spent {
        let mut judged = HashSet::new();
        // Whether a finding of the detector's kind stands in `mode`.
        let found = |hits: &[(Finding, Mode)], detector: usize, mode: Mode| {
            hits.iter()
                .any(|(f, m)| *m == mode && f.kind == stage.detectors[detector].0.name)
        };
        complete = stitch::stitch(
            &stage.splits,
            &segs,
            &cuts,
            &fresh,
            linear,
            &mut left,
            |detector, order, end| {
                let read = if judged.insert((order.to_vec(), end)) {
                    CANDIDATE_BYTES + judge(stage, &segs, order, Some(end), &mut hits)
                } else {
                    0
                };
                // A record from numbers alone does not settle a detector
                // that blocks or redacts: another split may be enforced.
                let mode = stage.detectors[detector].1;
                stitch::Judged {
                    settled: found(&hits, detector, mode),
                    numbers_recorded: mode != Mode::Detect && found(&hits, detector, Mode::Detect),
                    done: blocking(&hits),
                    read,
                }
            },
        );
    }
    let drawn = given - left;
    allowance.bytes = allowance.bytes.saturating_sub(drawn);
    allowance.scanned = allowance.scanned.saturating_add(drawn);
    if !complete && !blocking(&hits) {
        hits.push(allowance.limit_reached(stage));
    }
    hits
}

pub(super) fn trim_rolling_tail(buf: &mut String, max_chars: usize) {
    let char_count = buf.chars().count();
    if char_count > max_chars {
        let drop_chars = char_count - max_chars;
        if let Some((byte_idx, _)) = buf.char_indices().nth(drop_chars) {
            buf.drain(..byte_idx);
        }
    }
}
