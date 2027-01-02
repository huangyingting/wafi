//! Streaming completion (SSE chunk) filter with holdback and cross-chunk scanning.

use std::collections::BTreeMap;

use wafi_common::json::Value;

use super::content_safety;
use super::cross_scan::*;
use super::detectors::{self, Finding};
use super::schema::*;
use super::{
    ExtraStreamSink, LlmGuard, Mode, OutputSink, Report, is_tool_arg_name,
    trailing_incomplete_json_escape, unescape_json_with_map,
};

/// Characters always held back, so spaced numbers (cards, phones, IDs)
/// are complete before release.
pub(super) const HOLD: usize = 60;
/// An unbroken run (token, JWT, key) is held until a delimiter arrives, up
/// to this size; exceeding it fails closed instead of releasing uninspected
/// bytes.
pub(super) const MAX_RUN: usize = 16 * 1024;

pub(super) fn is_stream_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '{' | '}' | '[' | ']' | ',' | ';' | '<' | '>'
        )
}

/// Find the byte offset of the last stream delimiter + its width (`0` if none).
pub(super) fn last_run_start(pending: &str) -> usize {
    pending
        .char_indices()
        .rev()
        .find(|(_, c)| is_stream_delimiter(*c))
        .map_or(0, |(i, c)| i + c.len_utf8())
}

/// Clamp a candidate release cut offset so it never splits an incomplete PEM
/// header, a potential spaced IBAN, or any detected finding (whether Block,
/// Redact, or Log).
pub(super) fn clamp_release_cut(
    pending: &str,
    mut cut: usize,
    findings: &[(Finding, Mode)],
) -> usize {
    cut = cut.min(pending.len());
    while !pending.is_char_boundary(cut) {
        cut -= 1;
    }
    // Hold back any incomplete PEM private-key header spanning spaces before `cut`.
    let pem_window_start = pending.floor_char_boundary(cut.saturating_sub(128));
    if let Some(rel) = pending[pem_window_start..cut].rfind("-----BEGIN") {
        cut = cut.min(pem_window_start + rel);
    }
    // Hold back any potential spaced IBAN (`[A-Z]{2}\d{2}` + up to 64 bytes)
    // within the tail preceding `cut`.
    let iban_window_start = pending.floor_char_boundary(cut.saturating_sub(68));
    let tail = &pending.as_bytes()[iban_window_start..cut];
    if tail.len() >= 4 {
        for i in 0..=tail.len() - 4 {
            if tail[i].is_ascii_uppercase()
                && tail[i + 1].is_ascii_uppercase()
                && tail[i + 2].is_ascii_digit()
                && tail[i + 3].is_ascii_digit()
            {
                cut = cut.min(iban_window_start + i);
                break;
            }
        }
    }
    while !pending.is_char_boundary(cut) {
        cut -= 1;
    }
    // Never split a match (or a match that may still be growing). Iterate to a
    // fixed point so overlapping findings cannot expose a partial span.
    loop {
        let mut changed = false;
        for (f, _) in findings {
            if f.start < cut && f.end > cut {
                cut = f.start;
                changed = true;
            }
            if f.end == pending.len() && f.start < cut {
                cut = f.start;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    cut
}

/// Byte offset up to which `pending` can be released, or `None` when an
/// unbroken run exceeds `MAX_RUN` and the stream must fail closed.
pub(super) fn release_point(pending: &str, findings: &[(Finding, Mode)]) -> Option<usize> {
    let run_start = last_run_start(pending);
    if pending.len() - run_start > MAX_RUN {
        return None;
    }
    let mut cut = pending.len().saturating_sub(HOLD).min(run_start);
    // Never release mid-word or without a trailing stream delimiter: if `cut`
    // lands inside a token (e.g. a trailing space falls within `HOLD`), pull
    // `cut` back to the preceding delimiter boundary so partial tokens cannot
    // leak across chunks or mask word boundaries.
    if cut > 0 && cut < pending.len() {
        cut = pending.floor_char_boundary(cut);
        let prev_is_delim = pending[..cut]
            .chars()
            .next_back()
            .is_some_and(is_stream_delimiter);
        if !prev_is_delim {
            cut = last_run_start(&pending[..cut]);
        }
    }
    if pending.len() - cut > MAX_RUN + HOLD {
        return None;
    }
    // Also check PEM/IBAN patterns anchored near the end of `pending` (beyond
    // `cut`) whose prefix may start before `cut`.
    let pem_tail_start = pending.floor_char_boundary(pending.len().saturating_sub(128));
    if let Some(rel) = pending[pem_tail_start..].rfind("-----BEGIN") {
        cut = cut.min(pem_tail_start + rel);
    }
    let iban_tail_start = pending.floor_char_boundary(pending.len().saturating_sub(68));
    let tail = &pending.as_bytes()[iban_tail_start..];
    if tail.len() >= 4 {
        for i in 0..=tail.len() - 4 {
            if tail[i].is_ascii_uppercase()
                && tail[i + 1].is_ascii_uppercase()
                && tail[i + 2].is_ascii_digit()
                && tail[i + 3].is_ascii_digit()
            {
                cut = cut.min(iban_tail_start + i);
                break;
            }
        }
    }
    Some(clamp_release_cut(pending, cut, findings))
}

/// Rolling cross-chunk window kept for non-standard streaming fields and SSE
/// control metadata so split secrets/PII cannot bypass chunk-local scanning.
pub(super) const CROSS_CHUNK_TAIL_CHARS: usize = 512;
/// Maximum number of distinct non-standard JSON field keys tracked with
/// dedicated per-field cross-chunk rolling tails per stream.
pub(super) const MAX_TRACKED_EXTRA_FIELDS: usize = 64;

pub(super) const MAX_PENDING_BUCKETS: usize = 128;

/// The windows of a token or text: the whole as one segment, or its end and
/// its beginning.
fn push_edge<'a>(
    segs: &mut Vec<((u64, String), &'a str, Cut)>,
    key: (u64, String),
    edge: &'a BucketEdge,
) {
    // A text kept whole is one segment; of a longer one, the two windows,
    // each cut at the end it does not share with the text.
    let whole = edge.head == edge.tail;
    let (start, end) = if whole {
        (Cut::No, Cut::No)
    } else {
        (Cut::Start, Cut::End)
    };
    if !edge.tail.is_empty() {
        segs.push((key.clone(), edge.tail.as_str(), start));
    }
    if !edge.head.is_empty() && !whole {
        segs.push((key, edge.head.as_str(), end));
    }
}

/// Whether the text is a function's JSON arguments, whose strings and numbers
/// are joined with other texts one by one and not as the JSON they stand in.
fn is_json_args(name: &str) -> bool {
    is_tool_arg_name(name) && !name.starts_with("tool_custom:")
}

/// Filters streamed completion chunks (`data: {...}` events).
pub struct StreamFilter {
    guard: std::sync::Arc<LlmGuard>,
    chat: bool,
    /// Text not yet released, per choice and text (see [`message_texts`]).
    pending: BTreeMap<(u64, String), String>,
    /// Arrival order of pending buckets so cross-bucket scans follow wire order.
    bucket_order: Vec<(u64, String)>,
    /// The last chunk, for building a flush chunk.
    template: Option<Value>,
    /// A block-level finding ended the stream.
    pub stopped: bool,
    pub report: Report,
    /// Text released since Content Safety last saw the stream; empty without
    /// an output check.
    released: String,
    /// Rolling cross-event tails per SSE control field (`event`, `id`, `comment`).
    sse_control_tails: BTreeMap<String, String>,
    /// Non-evicting extra JSON string value edges `(head, tail)` (deduplicated,
    /// up to `MAX_CROSS_PIECES`, failing closed if exceeded) so intervening
    /// extra fields cannot evict an earlier prefix/suffix and both forward and
    /// reverse cross-chunk/cross-bucket splits are detected.
    extra_values_pieces: Vec<BucketEdge>,
    /// Non-evicting extra JSON object key edges `(head, tail)`.
    extra_keys_pieces: Vec<BucketEdge>,
    /// Dedicated per-field rolling tails for extra JSON string values.
    extra_field_tails: BTreeMap<String, String>,
    /// Pinned stream-invariant top-level identifiers (`id`, `model`,
    /// `system_fingerprint`); mutating them mid-stream fails closed so they
    /// cannot be used to smuggle cross-chunk secrets.
    pinned_meta: BTreeMap<String, String>,
    /// Non-evicting per-bucket boundary edges `(head, tail)` retained for the
    /// lifetime of the stream (up to `MAX_TRACKED_CROSS_BUCKETS`, failing
    /// closed if exceeded) so intervening prose or choices cannot evict an
    /// earlier choice's released secret prefix/suffix.
    cross_bucket_edges: BTreeMap<(u64, String), BucketEdge>,
    /// Non-evicting decoded JSON string/number segments extracted from released
    /// streaming tool arguments `(base_bucket_key, sub_id, BucketEdge)` (up to
    /// `MAX_TOOL_JSON_PIECES`, failing closed if exceeded): storing both
    /// leading (`head`) and trailing (`tail`) slices covers both forward and
    /// reverse-order splits; pre-redaction `scan_ordered_buckets` keys by
    /// `base_bucket_key` so same-bucket `Mode::Redact` tokens are redacted
    /// before cross-scanning, while post-redaction `release()` keys by
    /// `(base_bucket_key.0, "...#j{sub_id}")` so cross-chunk and intra-tool
    /// JSON splits are caught before emission.
    tool_json_pieces: Vec<((u64, String), usize, BucketEdge)>,
    /// Where each tool's released arguments stand: the token still open.
    tool_args: BTreeMap<(u64, String), ArgTokens>,
    /// Choice indices that have already emitted a non-null `finish_reason` or
    /// been flushed; any subsequent non-empty delta, extra field, or repeat
    /// `finish_reason` fails closed.
    finished_choices: std::collections::BTreeSet<u64>,
    /// Set once `flush()` has been called (e.g. on `data: [DONE]`); any
    /// subsequent chunk or SSE control line fails closed.
    flushed: bool,
    /// Set when a cross-bucket finding fired during the current chunk/flush so
    /// all earlier buckets in that chunk are wiped before emission.
    cross_bucket_blocked: bool,
    /// Whether the scans across fields have reached a limit.
    cross: CrossAllowance,
}

impl StreamFilter {
    pub(super) fn new(guard: std::sync::Arc<LlmGuard>, chat: bool) -> Self {
        Self {
            guard,
            chat,
            pending: BTreeMap::new(),
            bucket_order: Vec::new(),
            template: None,
            stopped: false,
            report: Report::default(),
            released: String::new(),
            sse_control_tails: BTreeMap::new(),
            extra_values_pieces: Vec::new(),
            extra_keys_pieces: Vec::new(),
            extra_field_tails: BTreeMap::new(),
            pinned_meta: BTreeMap::new(),
            cross_bucket_edges: BTreeMap::new(),
            tool_json_pieces: Vec::new(),
            tool_args: BTreeMap::new(),
            finished_choices: std::collections::BTreeSet::new(),
            flushed: false,
            cross_bucket_blocked: false,
            cross: CrossAllowance::stream(),
        }
    }

    /// Inspect an SSE control line (`event:`, `id:`, or `comment`), both
    /// individually and across consecutive events via a rolling tail, and feed
    /// its value into `self.released` for Content Safety. Returns `false` if
    /// output guardrails matched a Block/Redact finding (failing closed).
    pub(crate) fn inspect_sse_control_line(&mut self, field: &str, value: &str) -> bool {
        if self.flushed {
            self.fail_closed("post_done_stream_chunk");
            return false;
        }
        let mut safe = true;
        let tail = self.sse_control_tails.entry(field.to_string()).or_default();
        tail.push_str(value);
        trim_rolling_tail(tail, CROSS_CHUNK_TAIL_CHARS);
        let combined = tail.clone();
        for text in [value, combined.as_str()] {
            for (f, mode) in self.guard.output.scan(text) {
                match mode {
                    Mode::Block | Mode::Redact => {
                        self.report.add(Mode::Block, &f.kind);
                        self.stopped = true;
                        safe = false;
                    }
                    Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                    Mode::Off => {}
                }
            }
            if !safe {
                return false;
            }
        }
        self.keep_released(value);
        true
    }

    /// Keep released text for Content Safety's next look: nothing else reads
    /// it, so without an output check none is held.
    fn keep_released(&mut self, text: &str) {
        if text.is_empty() || !self.checks_harm() {
            return;
        }
        if !self.released.is_empty() {
            self.released.push('\n');
        }
        self.released.push_str(text);
    }

    /// Bytes of stream text the filter holds.
    #[cfg(test)]
    pub(super) fn held_bytes(&self) -> usize {
        let edge = |e: &BucketEdge| e.head.len() + e.tail.len();
        let named =
            |m: &BTreeMap<String, String>| m.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
        self.released.len()
            + self.pending.values().map(String::len).sum::<usize>()
            + named(&self.sse_control_tails)
            + named(&self.extra_field_tails)
            + named(&self.pinned_meta)
            + self.extra_values_pieces.iter().map(edge).sum::<usize>()
            + self.extra_keys_pieces.iter().map(edge).sum::<usize>()
            + self.cross_bucket_edges.values().map(edge).sum::<usize>()
            + self
                .tool_json_pieces
                .iter()
                .map(|(_, _, e)| edge(e))
                .sum::<usize>()
            + self
                .tool_args
                .values()
                .map(|a| a.open().map_or(0, |e| edge(&e)))
                .sum::<usize>()
    }

    fn scan_cross_chunk_tail(&mut self, text: &str) -> bool {
        for (f, mode) in self.guard.output.scan(text) {
            match mode {
                Mode::Block | Mode::Redact => {
                    self.report.add(Mode::Block, &f.kind);
                    self.stopped = true;
                    return false;
                }
                Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                Mode::Off => {}
            }
        }
        true
    }

    /// Feed non-standard streaming JSON keys and values into non-evicting edge
    /// lists and per-field rolling tails, then cross-scan them against each
    /// other and against all tracked stream buckets/metadata so secrets or PII
    /// split across consecutive chunks, extra fields, and choice deltas fail
    /// closed.
    fn record_extra_sink(&mut self, sink: &ExtraStreamSink) -> bool {
        let mut saw_any = false;
        let keys = sink.keys.iter().map(String::len);
        let values = sink.values.iter().map(|(_, v)| v.len());
        self.cross.received(keys.chain(values).sum());
        for k in &sink.keys {
            if !k.is_empty() {
                if !push_bounded_edge(&mut self.extra_keys_pieces, k) {
                    self.fail_closed("too_many_extra_stream_pieces");
                    return false;
                }
                saw_any = true;
            }
        }
        for (field, val) in &sink.values {
            if !val.is_empty() {
                if !push_bounded_edge(&mut self.extra_values_pieces, val) {
                    self.fail_closed("too_many_extra_stream_pieces");
                    return false;
                }
                saw_any = true;
            }
            if !field.is_empty() {
                if !self.extra_field_tails.contains_key(field)
                    && self.extra_field_tails.len() >= MAX_TRACKED_EXTRA_FIELDS
                {
                    self.fail_closed("too_many_extra_stream_fields");
                    return false;
                }
                let entry = self.extra_field_tails.entry(field.clone()).or_default();
                entry.push_str(val);
                trim_rolling_tail(entry, CROSS_CHUNK_TAIL_CHARS);
                let field_snapshot = entry.clone();
                if !self.scan_cross_chunk_tail(&field_snapshot) {
                    return false;
                }
            }
        }
        if saw_any {
            let pending_keys: Vec<(u64, String)> = self.pending.keys().cloned().collect();
            let mut owned_pending: Vec<((u64, String), String)> = Vec::new();
            self.push_pending_cross_segments(&pending_keys, None, &mut owned_pending);
            let mut cross = std::mem::take(&mut self.cross);
            let mut segs: Vec<((u64, String), &str, Cut)> = Vec::new();
            self.push_tracked_cross_segments(None, &mut segs);
            for (pk, val) in &owned_pending {
                segs.push((pk.clone(), val.as_str(), Cut::No));
            }
            let hits = scan_cross_segment_spans(&self.guard.output, &segs, &mut cross);
            self.cross = cross;
            for (f, mode) in hits {
                match mode {
                    Mode::Block | Mode::Redact => {
                        self.report.add(Mode::Block, &f.kind);
                        self.stopped = true;
                        self.cross_bucket_blocked = true;
                        return false;
                    }
                    Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                    Mode::Off => {}
                }
            }
        }
        true
    }

    /// Bytes the scans across fields have drawn so far.
    #[cfg(test)]
    pub(super) fn cross_scanned(&self) -> usize {
        self.cross.scanned
    }

    /// Halt the stream fail-closed with an audit reason.
    pub(crate) fn fail_closed(&mut self, reason: &str) {
        self.stopped = true;
        self.report.add(Mode::Block, reason);
    }

    /// Release what is safe of a pending text (all of it when `last`),
    /// redacted.
    fn release(&mut self, index: u64, name: &str, last: bool) -> String {
        let key = (index, name.to_string());
        let pending = self.pending.remove(&key).unwrap_or_default();
        let findings = self.guard.output.scan(&pending);
        let is_tool_arg = is_tool_arg_name(name);
        let decoded = if is_tool_arg && pending.contains('\\') {
            let (unescaped, byte_map) = unescape_json_with_map(&pending);
            let dec_findings = self.guard.output.scan(&unescaped);
            let mapped: Vec<(Finding, Mode)> = dec_findings
                .iter()
                .map(|(df, mode)| {
                    let raw_start = byte_map.get(df.start).copied().unwrap_or(pending.len());
                    let raw_end = byte_map.get(df.end).copied().unwrap_or(pending.len());
                    (
                        Finding {
                            start: raw_start,
                            end: raw_end,
                            kind: df.kind.clone(),
                            class: df.class,
                        },
                        *mode,
                    )
                })
                .collect();
            Some((unescaped, byte_map, dec_findings, mapped))
        } else {
            None
        };
        let mut all_findings = findings.clone();
        if let Some((_, _, _, ref mapped)) = decoded {
            all_findings.extend(mapped.iter().cloned());
        }

        let mut buffer_exceeded = false;
        let mut cut = if last {
            pending.len()
        } else {
            let raw_rp = release_point(&pending, &all_findings);
            let dec_rp = decoded
                .as_ref()
                .map(|(unescaped, byte_map, dec_findings, _)| {
                    release_point(unescaped, dec_findings)
                        .map(|u_cut| byte_map.get(u_cut).copied().unwrap_or(pending.len()))
                });
            match (raw_rp, dec_rp) {
                (Some(raw_cut), None) => {
                    let c = if is_tool_arg {
                        trailing_incomplete_json_escape(&pending[..raw_cut])
                    } else {
                        raw_cut
                    };
                    clamp_release_cut(&pending, c, &all_findings)
                }
                (Some(raw_cut), Some(Some(mapped_dec_cut))) => {
                    let c =
                        trailing_incomplete_json_escape(&pending[..raw_cut.min(mapped_dec_cut)]);
                    clamp_release_cut(&pending, c, &all_findings)
                }
                _ => {
                    // Fail closed when an unbroken non-delimiter run exceeds
                    // MAX_RUN (in either raw or JSON-decoded form) so an
                    // attacker cannot push a secret past the holdback boundary
                    // with padding. Clamp the prefix cut so no Redact/Block
                    // finding or incomplete PEM/IBAN crossing the run boundary
                    // leaks unredacted.
                    self.stopped = true;
                    buffer_exceeded = true;
                    self.report.add(Mode::Block, "stream_buffer_exceeded");
                    let mut safe =
                        clamp_release_cut(&pending, last_run_start(&pending), &all_findings);
                    if let Some((unescaped, byte_map, dec_findings, _)) = decoded.as_ref() {
                        let u_safe =
                            clamp_release_cut(unescaped, last_run_start(unescaped), dec_findings);
                        if let Some(&raw_safe) = byte_map.get(u_safe) {
                            safe = safe.min(raw_safe);
                        }
                    }
                    safe
                }
            }
        };
        // A blocked span ends the stream; pull `cut` back before any enclosing
        // raw Redact/Block span (such as a PEM private key containing a blocked
        // email) or incomplete header so unredacted bytes never leak.
        if let Some((f, _)) = all_findings
            .iter()
            .filter(|(_, m)| *m == Mode::Block)
            .min_by_key(|(f, _)| f.start)
        {
            self.stopped = true;
            self.report.add(Mode::Block, &f.kind);
            cut = if buffer_exceeded {
                cut.min(f.start)
            } else {
                f.start
            };
        }
        if self.stopped {
            cut = self.guard.output.earliest_crossing_span(&pending, cut);
            if let Some((ref unescaped, ref byte_map, ref dec_findings, _)) = decoded
                && let Some(u_cut) = byte_map.iter().position(|&raw_pos| raw_pos >= cut)
            {
                let u_safe = self.guard.output.earliest_crossing_span(unescaped, u_cut);
                let u_safe = clamp_release_cut(unescaped, u_safe, dec_findings);
                if let Some(&raw_safe) = byte_map.get(u_safe) {
                    cut = cut.min(raw_safe);
                }
            }
            cut = clamp_release_cut(&pending, cut, &all_findings);
        }
        let (out, rest) = pending.split_at(cut);
        let mut redactions = Vec::new();
        for (f, mode) in &findings {
            if f.end <= cut {
                self.report.add(*mode, &f.kind);
                if *mode == Mode::Redact {
                    redactions.push(f.clone());
                }
            }
        }
        let mut fail_closed_tool_escape: Option<String> = None;
        if let Some((_, _, _, ref mapped)) = decoded {
            for (mf, mode) in mapped {
                if mf.end <= cut {
                    if *mode == Mode::Redact {
                        let already_covered = redactions
                            .iter()
                            .any(|r| r.start <= mf.start && r.end >= mf.end);
                        if !already_covered {
                            let overlaps = redactions
                                .iter()
                                .any(|r| mf.start < r.end && r.start < mf.end);
                            if !overlaps
                                && mf.start < mf.end
                                && !out[mf.start..mf.end].contains('"')
                            {
                                self.report.add(Mode::Redact, &mf.kind);
                                redactions.push(mf.clone());
                            } else if fail_closed_tool_escape.is_none() {
                                fail_closed_tool_escape = Some(mf.kind.clone());
                            }
                        }
                    } else if *mode == Mode::Detect {
                        self.report.add(Mode::Detect, &mf.kind);
                    }
                }
            }
        }
        if let Some(kind) = fail_closed_tool_escape {
            self.stopped = true;
            self.report.add(Mode::Block, &kind);
            return String::new();
        }
        redactions.sort_by_key(|f| f.start);
        let text = detectors::redact(out, &redactions);
        // Belt-and-suspenders fail-closed post-check for escaped tool
        // arguments: if any Block/Redact finding still survives after
        // JSON-unescaping `text`, withhold the chunk and stop the stream.
        if is_tool_arg && text.contains('\\') {
            let (unescaped_out, _) = unescape_json_with_map(&text);
            for (f, mode) in self.guard.output.scan(&unescaped_out) {
                match mode {
                    Mode::Block | Mode::Redact => {
                        self.stopped = true;
                        self.report.add(Mode::Block, &f.kind);
                        return String::new();
                    }
                    Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                    Mode::Off => {}
                }
            }
        }
        if !text.is_empty() {
            // Decompose tool-argument payloads (unescaped + JSON string pieces)
            // so JSON punctuation or `\uXXXX` escapes cannot hide intra-tool or
            // cross-bucket/cross-metadata splits.
            let mut args = is_tool_arg.then(|| {
                let json = !name.starts_with("tool_custom:");
                let state = self.tool_args.get(&key).cloned();
                state.unwrap_or_else(|| ArgTokens::new(json))
            });
            // The tokens this text finishes, and the one it leaves open.
            let tool_pieces = args.as_mut().map(|a| a.feed(&text)).unwrap_or_default();
            let open = args.as_ref().and_then(ArgTokens::open);
            let decoded_text = if is_tool_arg && text.contains('\\') {
                unescape_json_with_map(&text).0
            } else {
                text.clone()
            };

            let pending_keys: Vec<(u64, String)> = self.pending.keys().cloned().collect();
            let mut owned_pending: Vec<((u64, String), String)> = Vec::new();
            self.push_pending_cross_segments(&pending_keys, Some(&key), &mut owned_pending);
            let mut cross = std::mem::take(&mut self.cross);
            let mut segs: Vec<((u64, String), &str, Cut)> = Vec::new();
            self.push_tracked_cross_segments(Some(&key), &mut segs);
            for (pk, val) in &owned_pending {
                segs.push((pk.clone(), val.as_str(), Cut::No));
            }
            for (sub_i, token) in tool_pieces.iter().chain(&open).enumerate() {
                let sub_key = (index, format!("{name}#rel{sub_i}"));
                push_edge(&mut segs, sub_key, token);
            }
            let is_token = |t: &BucketEdge| t.head == decoded_text && t.tail == decoded_text;
            if !decoded_text.is_empty()
                && !is_json_args(name)
                && !tool_pieces.iter().chain(&open).any(is_token)
            {
                segs.push((key.clone(), decoded_text.as_str(), Cut::No));
            }
            let hits = scan_cross_segment_spans(&self.guard.output, &segs, &mut cross);
            self.cross = cross;
            for (f, mode) in hits {
                match mode {
                    Mode::Block | Mode::Redact => {
                        self.stopped = true;
                        self.cross_bucket_blocked = true;
                        self.report.add(Mode::Block, &f.kind);
                        return String::new();
                    }
                    Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                    Mode::Off => {}
                }
            }
            if !self.record_cross_bucket_edge(key.clone(), &decoded_text, &tool_pieces) {
                return String::new();
            }
            if let Some(args) = args {
                self.tool_args.insert(key.clone(), args);
            }
        }
        if !rest.is_empty() && !self.stopped {
            self.pending.insert(key.clone(), rest.to_string());
        } else {
            self.bucket_order.retain(|k| k != &key);
        }
        self.keep_released(&text);
        text
    }

    fn record_cross_bucket_edge(
        &mut self,
        key: (u64, String),
        decoded_text: &str,
        tool_pieces: &[BucketEdge],
    ) -> bool {
        if !decoded_text.is_empty() {
            if let Some(edge) = self.cross_bucket_edges.get_mut(&key) {
                if edge.head.len() < CROSS_EDGE_BYTES {
                    edge.head.push_str(decoded_text);
                    let capped_head = head_bytes_utf8(&edge.head, CROSS_EDGE_BYTES).to_string();
                    edge.head = capped_head;
                }
                edge.tail.push_str(decoded_text);
                let capped_tail = tail_bytes_utf8(&edge.tail, CROSS_EDGE_BYTES).to_string();
                edge.tail = capped_tail;
            } else {
                if self.cross_bucket_edges.len() >= MAX_TRACKED_CROSS_BUCKETS {
                    self.stopped = true;
                    self.cross_bucket_blocked = true;
                    self.report.add(Mode::Block, "too_many_stream_buckets");
                    return false;
                }
                self.cross_bucket_edges.insert(
                    key.clone(),
                    BucketEdge {
                        head: head_bytes_utf8(decoded_text, CROSS_EDGE_BYTES).to_string(),
                        tail: tail_bytes_utf8(decoded_text, CROSS_EDGE_BYTES).to_string(),
                    },
                );
            }
        }
        for edge in tool_pieces {
            let edge = edge.clone();
            let already = self.tool_json_pieces.iter().any(|(pk, _, prev)| {
                pk == &key && prev.head == edge.head && prev.tail == edge.tail
            });
            if already {
                continue;
            }
            if self.tool_json_pieces.len() >= MAX_TOOL_JSON_PIECES {
                self.stopped = true;
                self.cross_bucket_blocked = true;
                self.report.add(Mode::Block, "too_many_tool_json_segments");
                return false;
            }
            let sub_idx = self.tool_json_pieces.len();
            self.tool_json_pieces.push((key.clone(), sub_idx, edge));
        }
        true
    }

    fn push_tracked_cross_segments<'a>(
        &'a self,
        skip_bucket_edge: Option<&(u64, String)>,
        segs: &mut Vec<((u64, String), &'a str, Cut)>,
    ) {
        for (k, v) in &self.pinned_meta {
            if !v.is_empty() {
                segs.push(((u64::MAX, format!("meta:{k}")), v.as_str(), Cut::No));
            }
        }
        for (i, edge) in self.extra_keys_pieces.iter().enumerate() {
            push_edge(segs, (u64::MAX - 1, format!("ek:{i}")), edge);
        }
        for (i, edge) in self.extra_values_pieces.iter().enumerate() {
            push_edge(segs, (u64::MAX - 1, format!("ev:{i}")), edge);
        }
        for (pk, edge) in &self.cross_bucket_edges {
            if skip_bucket_edge != Some(pk) && !is_json_args(&pk.1) {
                push_edge(segs, pk.clone(), edge);
            }
        }
        for (pk, state) in &self.tool_args {
            if skip_bucket_edge == Some(pk) {
                continue;
            }
            if let Some((head, tail)) = state.open_windows() {
                let open_key = (pk.0, format!("{}#open", pk.1));
                let (start, end) = if head == tail {
                    (Cut::No, Cut::No)
                } else {
                    (Cut::Start, Cut::End)
                };
                if !tail.is_empty() {
                    segs.push((open_key.clone(), tail, start));
                }
                if head != tail {
                    segs.push((open_key, head, end));
                }
            }
        }
        for (pk, sub_id, edge) in &self.tool_json_pieces {
            push_edge(segs, (pk.0, format!("{}#j{sub_id}", pk.1)), edge);
        }
    }

    fn push_pending_cross_segments(
        &self,
        ordered: &[(u64, String)],
        skip_bucket: Option<&(u64, String)>,
        out: &mut Vec<((u64, String), String)>,
    ) {
        for key in ordered {
            if skip_bucket == Some(key) {
                continue;
            }
            let Some(val) = self.pending.get(key) else {
                continue;
            };
            if val.is_empty() {
                continue;
            }
            if is_tool_arg_name(&key.1) {
                // What is pending, read from where the released text left off;
                // the released part of an open token is tracked already.
                let json = !key.1.starts_with("tool_custom:");
                let mut state = self.tool_args.get(key).cloned();
                let state = state.get_or_insert_with(|| ArgTokens::new(json));
                state.forget_open();
                let mut tokens = state.feed(val);
                tokens.extend(state.open());
                let mut pieces: Vec<String> = Vec::new();
                for token in tokens {
                    if token.head != token.tail {
                        pieces.push(token.head);
                    }
                    pieces.push(token.tail);
                }
                if pieces.is_empty() {
                    let decoded = if val.contains('\\') {
                        unescape_json_with_map(val).0
                    } else {
                        val.clone()
                    };
                    let sanitized = sanitize_pending_for_cross_scan(&self.guard.output, &decoded);
                    if !sanitized.is_empty() {
                        out.push((key.clone(), sanitized));
                    }
                } else {
                    for (sub_i, piece) in pieces.into_iter().enumerate() {
                        let sanitized = sanitize_pending_for_cross_scan(&self.guard.output, &piece);
                        if !sanitized.is_empty() {
                            out.push(((key.0, format!("{}#p{sub_i}", key.1)), sanitized));
                        }
                    }
                }
            } else {
                let sanitized = sanitize_pending_for_cross_scan(&self.guard.output, val);
                if !sanitized.is_empty() {
                    out.push((key.clone(), sanitized));
                }
            }
        }
    }

    fn check_pinned_meta(&mut self) -> bool {
        if self.pinned_meta.is_empty() {
            return true;
        }
        // Scan pinned metadata against already-emitted / extra surfaces only;
        // unreleased single-bucket `pending` holdbacks (such as mid-token
        // `"alice@example.c"` before `"om"` arrives) are cross-scanned against
        // `pinned_meta` in `release()` once releasable and in
        // `scan_ordered_buckets()` whenever 2+ buckets are pending together.
        let mut cross = std::mem::take(&mut self.cross);
        let mut segs: Vec<((u64, String), &str, Cut)> = Vec::new();
        self.push_tracked_cross_segments(None, &mut segs);
        let hits = scan_cross_segment_spans(&self.guard.output, &segs, &mut cross);
        self.cross = cross;
        for (f, mode) in hits {
            match mode {
                Mode::Block | Mode::Redact => {
                    self.stopped = true;
                    self.cross_bucket_blocked = true;
                    self.report.add(Mode::Block, &f.kind);
                    return false;
                }
                Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                Mode::Off => {}
            }
        }
        true
    }

    fn record_bucket_order(&mut self, key: (u64, String)) {
        if !self.bucket_order.contains(&key) {
            self.bucket_order.push(key);
        }
    }

    fn clear_choice_pending(&mut self, index: u64) {
        self.pending.retain(|(i, _), _| *i != index);
        self.bucket_order.retain(|(i, _)| *i != index);
    }

    fn clear_all_pending(&mut self) {
        self.pending.clear();
        self.bucket_order.clear();
    }

    /// Scan the pending buckets in `ordered` with all that is tracked;
    /// `reordered` when they were just scanned in another order.
    fn scan_ordered_buckets(&mut self, ordered: &[(u64, String)], reordered: bool) -> bool {
        if ordered.len() < 2 {
            return true;
        }
        let mut owned_pending: Vec<((u64, String), String)> = Vec::new();
        self.push_pending_cross_segments(ordered, None, &mut owned_pending);
        let mut cross = std::mem::take(&mut self.cross);
        let mut segs: Vec<((u64, String), &str, Cut)> = Vec::new();
        self.push_tracked_cross_segments(None, &mut segs);
        let tracked = segs.len();
        for (pk, val) in &owned_pending {
            segs.push((pk.clone(), val.as_str(), Cut::No));
        }
        let from = if reordered { tracked } else { segs.len() };
        let hits = scan_reordered_spans(&self.guard.output, &segs, from, &mut cross);
        self.cross = cross;
        for (f, mode) in hits {
            match mode {
                Mode::Block | Mode::Redact => {
                    self.stopped = true;
                    self.cross_bucket_blocked = true;
                    self.report.add(Mode::Block, &f.kind);
                    return false;
                }
                Mode::Detect => self.report.add(Mode::Detect, &f.kind),
                Mode::Off => {}
            }
        }
        true
    }

    fn check_cross_bucket(&mut self) -> bool {
        let wire: Vec<(u64, String)> = self
            .bucket_order
            .iter()
            .filter(|k| self.pending.contains_key(*k))
            .cloned()
            .collect();
        if !self.scan_ordered_buckets(&wire, false) {
            return false;
        }
        let canon: Vec<(u64, String)> = self.pending.keys().cloned().collect();
        canon == wire || self.scan_ordered_buckets(&canon, true)
    }

    /// The names of the texts pending for a choice, in wire arrival order.
    fn pending_names(&self, index: u64) -> Vec<String> {
        let mut names: Vec<String> = self
            .bucket_order
            .iter()
            .filter(|(i, _)| *i == index)
            .filter(|k| self.pending.contains_key(*k))
            .map(|(_, name)| name.clone())
            .collect();
        for (i, name) in self.pending.keys() {
            if *i == index && !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    }

    /// Strip any non-standard / unheld fields from a streamed choice (and its
    /// `delta` / `text` payload) after `scan_choice_extra_fields` has inspected
    /// them, so every emitted string in a guarded SSE stream is either held back
    /// by `StreamFilter::pending`, pinned stream-invariant, or in a fixed protocol
    /// allowlist — eliminating `(N-1)+1` pre-detection leakage on covert channels.
    fn strip_unheld_stream_choice(choice: &mut Value, chat: bool) {
        let Some(obj) = choice.as_object_mut() else {
            return;
        };
        obj.retain(|k, v| match k.as_str() {
            "index" => v.is_null() || v.as_u64().is_some_and(|i| i <= MAX_SAFE_INDEX),
            "finish_reason" => {
                v.is_null() || v.as_str().is_some_and(|s| SAFE_FINISH_REASONS.contains(&s))
            }
            "logprobs" => v.is_null(),
            "content_filter_results" => v.is_null() || is_safe_filter_results(v),
            "delta" if chat => v.is_object() || v.is_null(),
            "text" if !chat => v.is_string() || v.is_null(),
            _ => false,
        });
        if !chat {
            return;
        }
        let Some(delta) = obj.get_mut("delta").and_then(Value::as_object_mut) else {
            return;
        };
        delta.retain(|k, v| match k.as_str() {
            "role" => {
                v.is_null()
                    || v.as_str().is_some_and(|r| {
                        matches!(
                            r,
                            "assistant" | "user" | "system" | "developer" | "tool" | "function"
                        )
                    })
            }
            name if MESSAGE_TEXTS.contains(&name) => {
                v.is_string() || v.is_null() || (name == "content" && v.is_array())
            }
            "tool_calls" | "annotations" => v.is_array() || v.is_null(),
            "function_call" | "audio" => v.is_object() || v.is_null(),
            _ => false,
        });
        if let Some(Value::Array(parts)) = delta.get_mut("content") {
            parts.retain_mut(|part| {
                let Some(map) = part.as_object_mut() else {
                    return false;
                };
                map.retain(|pk, pv| match pk.as_str() {
                    "type" => {
                        pv.is_null()
                            || pv
                                .as_str()
                                .is_some_and(|s| SAFE_CONTENT_PART_TYPES.contains(&s))
                    }
                    "text" | "refusal" | "thinking" | "transcript" => {
                        pv.is_string() || pv.is_null()
                    }
                    _ => false,
                });
                !map.is_empty()
            });
        }
        if let Some(Value::Array(calls)) = delta.get_mut("tool_calls") {
            calls.retain_mut(|call| {
                let Some(cm) = call.as_object_mut() else {
                    return false;
                };
                cm.retain(|ck, cv| match ck.as_str() {
                    "id" => cv.is_string() || cv.is_null(),
                    "index" => cv.is_null() || cv.as_u64().is_some_and(|i| i <= MAX_SAFE_INDEX),
                    "type" => cv.is_null() || matches!(cv.as_str(), Some("function" | "custom")),
                    "function" | "custom" => cv.is_object() || cv.is_null(),
                    _ => false,
                });
                if let Some(Value::Object(fm)) = cm.get_mut("function") {
                    fm.retain(|fk, fv| {
                        matches!(fk.as_str(), "name" | "arguments")
                            && (fv.is_string() || fv.is_null())
                    });
                }
                if let Some(Value::Object(cust)) = cm.get_mut("custom") {
                    cust.retain(|fk, fv| {
                        matches!(fk.as_str(), "name" | "input") && (fv.is_string() || fv.is_null())
                    });
                }
                !cm.is_empty()
            });
        }
        if let Some(Value::Object(fm)) = delta.get_mut("function_call") {
            fm.retain(|fk, fv| {
                matches!(fk.as_str(), "name" | "arguments") && (fv.is_string() || fv.is_null())
            });
        }
        if let Some(Value::Object(am)) = delta.get_mut("audio") {
            am.retain(|ak, av| match ak.as_str() {
                "id" | "transcript" => av.is_string() || av.is_null(),
                "expires_at" => {
                    av.is_null() || av.as_u64().is_some_and(|t| t <= MAX_SAFE_TIMESTAMP)
                }
                "data" => av.is_null() || av.as_str() == Some(""),
                _ => false,
            });
        }
        if let Some(Value::Array(anns)) = delta.get_mut("annotations") {
            anns.retain_mut(|ann| {
                let Some(am) = ann.as_object_mut() else {
                    return false;
                };
                am.retain(|ak, av| match ak.as_str() {
                    "type" => {
                        av.is_null()
                            || av
                                .as_str()
                                .is_some_and(|s| SAFE_ANNOTATION_TYPES.contains(&s))
                    }
                    "url_citation" => av.is_object() || av.is_null(),
                    "text" => av.is_string() || av.is_null(),
                    _ => false,
                });
                if let Some(Value::Object(cit)) = am.get_mut("url_citation") {
                    cit.retain(|ck, cv| match ck.as_str() {
                        "url" | "title" => cv.is_string() || cv.is_null(),
                        "start_index" | "end_index" => {
                            cv.is_null() || cv.as_u64().is_some_and(|i| i <= 10_000_000)
                        }
                        _ => false,
                    });
                }
                !am.is_empty()
            });
        }
    }

    /// Rewrite one chunk; false to drop it.
    pub fn chunk(&mut self, json: &mut Value) -> bool {
        if self.stopped {
            return false;
        }
        if self.flushed {
            self.fail_closed("post_done_stream_chunk");
            return false;
        }
        self.cross_bucket_blocked = false;
        self.cross.event();
        drop_top_level_logprobs(json);

        // Scan any non-standard top-level fields (and non-`choices` JSON SSE
        // payloads) so alternative chunk shapes cannot bypass output filters.
        let mut extra_blocked = false;
        let mut extra_sink = ExtraStreamSink::default();
        let mut non_array_choices = false;
        let mut mutated_meta = false;
        let mut strip_top_keys: Vec<String> = Vec::new();
        if let Some(obj) = json.as_object_mut() {
            if let Some(c) = obj.get("choices")
                && !c.is_array()
            {
                non_array_choices = true;
            }
            self.guard.scan_output_object_keys(
                obj,
                |k| SAFE_RESPONSE_METADATA_KEYS.contains(&k),
                &mut self.report,
                &mut extra_blocked,
                &mut extra_sink,
            );
            for (k, v) in obj.iter_mut() {
                if is_safe_response_metadata_value(k.as_str(), v) {
                    continue;
                }
                if matches!(k.as_str(), "id" | "model" | "system_fingerprint")
                    && is_safe_short_identifier_value(v)
                {
                    if let Value::String(raw_id) = v {
                        let raw_clone = raw_id.clone();
                        if let Some(prev) = self.pinned_meta.get(k) {
                            if prev != &raw_clone {
                                mutated_meta = true;
                                extra_sink.push_value(k, prev);
                                extra_sink.push_value(k, &raw_clone);
                            }
                        } else {
                            self.pinned_meta.insert(k.clone(), raw_clone);
                        }
                    }
                    let mut ignored_text = String::new();
                    self.guard.scan_output_json_tree_keyed(
                        k,
                        v,
                        &mut self.report,
                        &mut extra_blocked,
                        &mut ignored_text,
                    );
                    continue;
                }
                strip_top_keys.push(k.clone());
                self.guard.scan_output_json_tree_keyed(
                    k,
                    v,
                    &mut self.report,
                    &mut extra_blocked,
                    &mut extra_sink,
                );
            }
            for k in &strip_top_keys {
                obj.remove(k);
            }
        } else {
            return false;
        }
        if extra_blocked || !self.record_extra_sink(&extra_sink) {
            self.stopped = true;
            return false;
        }
        if mutated_meta {
            self.fail_closed("mutated_stream_metadata");
            return false;
        }
        if non_array_choices {
            self.fail_closed("non_array_choices");
            return false;
        }
        if !self.check_pinned_meta() {
            return false;
        }
        self.keep_released(&extra_sink.text);

        let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) else {
            return json.get("usage").is_some_and(Value::is_object);
        };
        if choices.is_empty() {
            return true; // usage chunk
        }
        let chat = self.chat;
        let mut released_in_chunk = 0usize;
        for choice in choices.iter_mut() {
            drop_logprobs(choice);
            let index = choice.get("index").and_then(Value::as_u64).unwrap_or(0);
            if self.stopped {
                self.clear_choice_pending(index);
                clear_stream_choice(choice, chat);
                continue;
            }
            if chat
                && (choice
                    .get("delta")
                    .is_some_and(has_uninspectable_output_audio)
                    || choice
                        .get("message")
                        .is_some_and(has_uninspectable_output_audio))
            {
                self.stopped = true;
                self.report.add(Mode::Block, "uninspectable_output_audio");
                self.clear_choice_pending(index);
                clear_stream_choice(choice, chat);
                continue;
            }
            let primary = if chat { "delta" } else { "text" };
            let mut choice_extra_blocked = false;
            let mut choice_extra_sink = ExtraStreamSink::default();
            self.guard.scan_choice_extra_fields(
                choice,
                primary,
                &mut self.report,
                &mut choice_extra_blocked,
                &mut choice_extra_sink,
            );
            if choice_extra_blocked || !self.record_extra_sink(&choice_extra_sink) {
                self.stopped = true;
                self.clear_choice_pending(index);
                clear_stream_choice(choice, chat);
                continue;
            }
            self.keep_released(&choice_extra_sink.text);
            Self::strip_unheld_stream_choice(choice, chat);
            let finished = choice.get("finish_reason").is_some_and(|f| !f.is_null());
            // This chunk's texts join what is pending.
            let mut present = Vec::new();
            let mut had_non_empty_text = false;
            let texts = if chat {
                choice
                    .get_mut("delta")
                    .map(message_texts)
                    .unwrap_or_default()
            } else {
                match choice.get_mut("text") {
                    Some(Value::String(text)) => vec![("text".to_string(), text)],
                    _ => Vec::new(),
                }
            };
            for (_, text) in &texts {
                if !text.is_empty() {
                    had_non_empty_text = true;
                    break;
                }
            }
            if self.finished_choices.contains(&index)
                && (had_non_empty_text || !choice_extra_sink.text.is_empty() || finished)
            {
                self.stopped = true;
                self.cross_bucket_blocked = true;
                self.report.add(Mode::Block, "post_finish_stream_delta");
                self.clear_all_pending();
                clear_stream_choice(choice, chat);
                continue;
            }
            for (name, text) in texts {
                let key = (index, name.clone());
                self.record_bucket_order(key.clone());
                let text = std::mem::take(text);
                self.cross.received(text.len());
                self.pending.entry(key).or_default().push_str(&text);
                present.push(name);
            }
            if self.pending.len() > MAX_PENDING_BUCKETS {
                self.stopped = true;
                self.cross_bucket_blocked = true;
                self.report.add(Mode::Block, "too_many_stream_buckets");
                self.clear_all_pending();
                clear_stream_choice(choice, chat);
                continue;
            }
            if !self.check_cross_bucket() {
                self.clear_all_pending();
                clear_stream_choice(choice, chat);
                continue;
            }
            if finished {
                self.finished_choices.insert(index);
            }
            for name in self.pending_names(index) {
                if self.stopped {
                    // Nothing more is released after a block.
                    let key = (index, name);
                    self.pending.remove(&key);
                    self.bucket_order.retain(|k| k != &key);
                    continue;
                }
                let text = self.release(index, &name, finished);
                if self.stopped && released_in_chunk > 0 {
                    // Another bucket or choice already wrote text into this
                    // chunk before a sibling bucket blocked: wipe every bucket
                    // in the chunk rather than leaking a split suffix.
                    self.cross_bucket_blocked = true;
                } else if !text.is_empty() {
                    released_in_chunk += 1;
                }
                if !present.contains(&name) && text.is_empty() {
                    continue;
                }
                if chat {
                    set_message_text(&mut choice["delta"], &name, text);
                } else {
                    choice["text"] = Value::String(text);
                }
            }
        }
        if self.stopped {
            for choice in choices.iter_mut() {
                if self.cross_bucket_blocked {
                    clear_stream_choice(choice, chat);
                    continue;
                }
                let index = canonical_choice_index(choice);
                if chat {
                    let mut delta = wafi_common::json::Map::new();
                    if let Some(existing) = choice.get("delta").and_then(Value::as_object) {
                        if existing.get("role").and_then(Value::as_str) == Some("assistant") {
                            delta.insert("role".into(), Value::String("assistant".into()));
                        }
                        for &field in MESSAGE_TEXTS {
                            if let Some(Value::String(s)) = existing.get(field) {
                                delta.insert(field.into(), Value::String(s.clone()));
                            }
                        }
                    }
                    *choice = wafi_common::json!({
                        "index": index,
                        "delta": Value::Object(delta),
                        "finish_reason": "content_filter",
                    });
                } else {
                    let text = choice
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    *choice = wafi_common::json!({
                        "index": index,
                        "text": text,
                        "finish_reason": "content_filter",
                    });
                }
            }
        }
        let mut template = json.clone();
        template["choices"] = Value::Array(Vec::new());
        self.template = Some(template);
        true
    }

    /// Text still held back when the stream ends without finish reasons.
    pub fn flush(&mut self) -> Option<Value> {
        if self.stopped {
            return None;
        }
        self.flushed = true;
        if self.pending.is_empty() {
            return None;
        }
        self.cross_bucket_blocked = false;
        let chat = self.chat;
        let mut keys: Vec<(u64, String)> = self
            .bucket_order
            .iter()
            .filter(|k| self.pending.contains_key(*k))
            .cloned()
            .collect();
        for key in self.pending.keys() {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        let mut choice_indices = Vec::new();
        for (index, _) in &keys {
            if !choice_indices.contains(index) {
                choice_indices.push(*index);
            }
            self.finished_choices.insert(*index);
        }
        let mut choices: BTreeMap<u64, Value> = BTreeMap::new();
        if !self.check_cross_bucket() {
            self.clear_all_pending();
            let index = choice_indices.first().copied().unwrap_or(0);
            let mut blocked = if chat {
                wafi_common::json!({"index": index, "delta": {}, "finish_reason": "content_filter"})
            } else {
                wafi_common::json!({"index": index, "text": "", "finish_reason": "content_filter"})
            };
            clear_stream_choice(&mut blocked, chat);
            choices.insert(index, blocked);
        }
        if !self.stopped {
            let mut released_in_flush = 0usize;
            for (index, name) in keys {
                if self.stopped {
                    break;
                }
                let text = self.release(index, &name, true);
                if self.stopped && released_in_flush > 0 {
                    self.cross_bucket_blocked = true;
                } else if !text.is_empty() {
                    released_in_flush += 1;
                }
                let choice = choices.entry(index).or_insert_with(|| {
                    if chat {
                        wafi_common::json!({"index": index, "delta": {}, "finish_reason": null})
                    } else {
                        wafi_common::json!({"index": index, "text": "", "finish_reason": null})
                    }
                });
                if chat {
                    set_message_text(&mut choice["delta"], &name, text);
                } else {
                    choice["text"] = Value::String(text);
                }
            }
        }
        let mut choices: Vec<Value> = choices.into_values().collect();
        if self.stopped {
            for choice in &mut choices {
                if self.cross_bucket_blocked {
                    clear_stream_choice(choice, chat);
                } else {
                    choice["finish_reason"] = Value::String("content_filter".into());
                }
            }
        }
        let mut chunk = self
            .template
            .clone()
            .unwrap_or_else(|| wafi_common::json!({}));
        chunk["choices"] = Value::Array(choices);
        Some(chunk)
    }

    /// Whether Content Safety checks this stream, and the text released
    /// since it last did once there is at least a window of it (or any at
    /// all when `last`).
    pub fn harm_window(&mut self, last: bool) -> Option<String> {
        let cs = self
            .guard
            .content_safety
            .as_ref()
            .filter(|c| c.config.check_output)?;
        let enough = self.released.len() >= cs.config.output_window_chars;
        ((enough || last) && !self.released.is_empty()).then(|| std::mem::take(&mut self.released))
    }

    /// Whether streamed output is held for Content Safety.
    pub fn checks_harm(&self) -> bool {
        self.guard
            .content_safety
            .as_ref()
            .is_some_and(|c| c.config.check_output)
    }

    /// Analyze a window of released text; `Err` with the chunk that ends
    /// the stream when it is harmful (or cannot be checked and must be).
    pub async fn check_harm(
        &mut self,
        imds: &wafi_http::client::Client,
        text: &str,
    ) -> Result<(), Value> {
        let Some(cs) = self.guard.content_safety.as_ref() else {
            return Ok(());
        };
        let kind = match cs.harm(imds, text).await {
            Ok(None) => return Ok(()),
            Ok(Some(category)) => format!("harm:{category}"),
            Err(e) => {
                if e.downcast_ref::<content_safety::ContentSafetyLimitExceeded>()
                    .is_some()
                {
                    tracing::warn!(error = %format!("{e:#}"), "streamed completion exceeded Content Safety limit; ending stream");
                    "content_safety_limit_exceeded".into()
                } else {
                    tracing::warn!(error = %format!("{e:#}"), "Content Safety unavailable for a streamed completion");
                    if cs.config.fail_open {
                        self.report.add(Mode::Detect, "content_safety_unavailable");
                        return Ok(());
                    }
                    "content_safety_unavailable".into()
                }
            }
        };
        self.report.add(Mode::Block, &kind);
        self.stopped = true;
        let indexes: std::collections::BTreeSet<u64> =
            self.pending.keys().map(|(i, _)| *i).collect();
        self.pending.clear();
        let indexes = if indexes.is_empty() {
            vec![0]
        } else {
            indexes.into_iter().collect()
        };
        let mut chunk = self
            .template
            .clone()
            .unwrap_or_else(|| wafi_common::json!({}));
        chunk["choices"] = Value::Array(
            indexes
                .into_iter()
                .map(|index| {
                    if self.chat {
                        wafi_common::json!({"index": index, "delta": {}, "finish_reason": "content_filter"})
                    } else {
                        wafi_common::json!({"index": index, "text": "", "finish_reason": "content_filter"})
                    }
                })
                .collect(),
        );
        Err(chunk)
    }
}
