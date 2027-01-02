//! Cross-segment and cross-bucket boundary scanning helpers.

use wafi_common::json::Value;

use super::detectors::{self, Class, Finding};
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
pub(super) const MAX_TOOL_JSON_PIECES: usize = 128;
pub(super) const CROSS_EDGE_BYTES: usize = 512;
/// What the combinatorial passes may scan over all the calls for one request or
/// response: more than one call's passes together, so a single large scan is
/// not cut short, and fixed, so the total does not grow with the calls.
const CROSS_SCAN_BYTES: usize = 64 << 20;
/// What each event of a stream, and each byte of its text, adds to the
/// stream's allowance.
const CROSS_SCAN_PER_EVENT: usize = 2 << 20;
const CROSS_SCAN_PER_BYTE: usize = 8 << 10;

/// Whether a segment is a window on a longer text, and which end was cut off.
/// A cut end is next to nothing: such a window is only scanned with its other
/// end towards the other segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Cut {
    No,
    /// The end of a text: only ever first.
    Start,
    /// The beginning of a text: only ever last.
    End,
}

/// What is left of [`CROSS_SCAN_BYTES`] for a request, response or stream.
#[derive(Clone, Copy, Debug)]
pub(super) struct CrossAllowance {
    bytes: usize,
    /// A limit was reached: later calls only scan their texts joined whole.
    spent: bool,
    /// Bytes given to the detectors by the scans across fields.
    pub scanned: usize,
    /// Whether the pass over five segments or fewer counts too: a stream
    /// repeats it with every chunk.
    every_pass: bool,
}

impl CrossAllowance {
    pub fn request() -> Self {
        Self {
            bytes: CROSS_SCAN_BYTES,
            spent: false,
            scanned: 0,
            every_pass: false,
        }
    }

    /// A stream scans again with each chunk: its allowance grows with its
    /// [events](Self::event) and the text they bring, so the total stays
    /// linear in what the stream is.
    pub fn stream() -> Self {
        Self {
            every_pass: true,
            ..Self::request()
        }
    }

    pub fn event(&mut self) {
        self.bytes = self.bytes.saturating_add(CROSS_SCAN_PER_EVENT);
    }

    pub fn received(&mut self, len: usize) {
        self.bytes = self
            .bytes
            .saturating_add(len.saturating_mul(CROSS_SCAN_PER_BYTE));
    }

    /// The finding for a scan that could not cover every combination: refused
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

/// Scan cross-segment combinations of `segments` in chunked `Stage::scan`
/// passes, returning findings that cross at least two segments with distinct
/// keys `K`. A segment [cut](Cut) at one end is only scanned with that end
/// outwards, except in the two concatenations of all of them. Surrounding each
/// sequence with `\n\0\n` isolates boundaries so leading/trailing benign
/// alphanumeric fields cannot mask word boundaries.
///
/// Each pass owns a dedicated streaming budget so large benign fields or
/// contiguous sub-slices can never starve ordered pair detection, and all of
/// them draw on `allowance`. A pass that cannot finish gives a
/// `cross_segment_scan_limit_exceeded` finding (see
/// [`CrossAllowance::limit_reached`]). Without detectors nothing is scanned.
pub(super) fn scan_cross_segment_spans<K: PartialEq>(
    stage: &Stage,
    segments: &[(K, &str, Cut)],
    allowance: &mut CrossAllowance,
) -> Vec<(Finding, Mode)> {
    if stage.is_empty() {
        return Vec::new();
    }
    let (segs, cuts): (Vec<(&K, &str)>, Vec<Cut>) = segments
        .iter()
        .filter(|(_, s, _)| !s.is_empty())
        .map(|(k, s, cut)| ((k, *s), *cut))
        .unzip();
    if segs.len() < 2 {
        return Vec::new();
    }
    let first_key = segs[0].0;
    if !segs.iter().any(|(k, _)| *k != first_key) {
        return Vec::new();
    }

    const CHUNK_FLUSH_BYTES: usize = 64 * 1024;
    const MAX_PAIRS_SCAN_BYTES: usize = 8 * 1024 * 1024;
    const MAX_CONTIG_SCAN_BYTES: usize = 2 * 1024 * 1024;
    const MAX_TRIPLES_SCAN_BYTES: usize = 8 * 1024 * 1024;
    const MAX_QUADS_SCAN_BYTES: usize = 8 * 1024 * 1024;
    const BOUNDARY_SLICE_BYTES: usize = 512;
    const PAIR_SLICE_BYTES: usize = 512;
    const TRIPLE_SLICE_BYTES: usize = 128;
    const QUAD_SLICE_BYTES: usize = 128;
    const MAX_MID_BYTES: usize = 512;
    const MAX_TRIPLE_MID_BYTES: usize = 128;
    const MAX_QUAD_MID_BYTES: usize = 64;

    struct BatchScanner<'a> {
        /// Of each segment; empty: none is cut.
        cuts: &'a [Cut],
        batch: String,
        ranges: Vec<(usize, usize, usize)>,
        total_bytes: usize,
        max_total_bytes: Option<usize>,
        budget_exceeded: bool,
        hits: Vec<(Finding, Mode)>,
    }

    impl<'a> BatchScanner<'a> {
        fn new(max_total_bytes: Option<usize>, cuts: &'a [Cut]) -> Self {
            Self {
                cuts,
                batch: String::with_capacity(CHUNK_FLUSH_BYTES.min(8192)),
                ranges: Vec::new(),
                total_bytes: 0,
                max_total_bytes,
                budget_exceeded: false,
                hits: Vec::new(),
            }
        }

        fn has_blocking_hit(&self) -> bool {
            self.hits
                .iter()
                .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
        }

        fn flush<K: PartialEq>(&mut self, stage: &Stage, segs: &[(&K, &str)]) {
            if self.batch.is_empty() {
                return;
            }
            for (f, mode) in stage.scan(&self.batch) {
                let start_idx = self.ranges.partition_point(|&(_, e, _)| e <= f.start);
                let mut first_touched: Option<&K> = None;
                let mut crosses = false;
                for &(s, e, seg_idx) in &self.ranges[start_idx..] {
                    if s >= f.end {
                        break;
                    }
                    if s < f.end && f.start < e {
                        let k = segs[seg_idx].0;
                        match first_touched {
                            None => first_touched = Some(k),
                            Some(prev) if prev != k => {
                                crosses = true;
                                break;
                            }
                            Some(_) => {}
                        }
                    }
                }
                // One of each kind is reported, however many there are.
                if crosses
                    && !self
                        .hits
                        .iter()
                        .any(|(g, m)| *m == mode && g.kind == f.kind)
                {
                    self.hits.push((f, mode));
                }
            }
            self.batch.clear();
            self.ranges.clear();
        }

        fn push_seq<K: PartialEq>(
            &mut self,
            stage: &Stage,
            segs: &[(&K, &str)],
            seq: &[usize],
            slice_limit: Option<usize>,
        ) -> bool {
            if self.has_blocking_hit() {
                return false;
            }
            if seq.len() < 2 {
                return true;
            }
            let end = seq.len() - 1;
            let cut_inwards = |(pos, &i): (usize, &usize)| match self.cuts.get(i) {
                Some(Cut::Start) => pos != 0,
                Some(Cut::End) => pos != end,
                _ => false,
            };
            if seq.iter().enumerate().any(cut_inwards) {
                return true;
            }
            // Skip sequences whose segments all share the exact same key `K`.
            let k0 = segs[seq[0]].0;
            if !seq[1..].iter().any(|&idx| segs[idx].0 != k0) {
                return true;
            }
            if let Some(cap) = self.max_total_bytes
                && self.total_bytes >= cap
            {
                self.budget_exceeded = true;
                return false;
            }
            let before = self.batch.len();
            if !self.batch.is_empty() {
                self.batch.push_str("\n\0\n");
            }
            let last = seq.len() - 1;
            for (pos, &m) in seq.iter().enumerate() {
                let text = segs[m].1;
                let piece = match slice_limit {
                    Some(limit) if pos == 0 => tail_bytes_utf8(text, limit),
                    Some(limit) if pos == last => head_bytes_utf8(text, limit),
                    _ => text,
                };
                let start = self.batch.len();
                self.batch.push_str(piece);
                let end = self.batch.len();
                if end > start {
                    self.ranges.push((start, end, m));
                }
            }
            self.total_bytes = self
                .total_bytes
                .saturating_add(self.batch.len().saturating_sub(before));
            if self.batch.len() >= CHUNK_FLUSH_BYTES {
                self.flush(stage, segs);
                if self.has_blocking_hit() {
                    return false;
                }
            }
            true
        }
    }

    fn dedup_indices<K: PartialEq>(
        segs: &[(&K, &str)],
        cuts: &[Cut],
        max_copies: usize,
    ) -> Vec<usize> {
        let mut seen: std::collections::HashMap<(&str, Cut), Vec<usize>> =
            std::collections::HashMap::new();
        let mut out = Vec::with_capacity(segs.len());
        for (idx, (k, s)) in segs.iter().enumerate() {
            let entry = seen.entry((*s, cuts[idx])).or_default();
            if entry.len() < max_copies && !entry.iter().any(|&prev| segs[prev].0 == *k) {
                entry.push(idx);
                out.push(idx);
            }
        }
        out
    }

    let n = segs.len();
    let forward: Vec<usize> = (0..n).collect();
    let reverse: Vec<usize> = (0..n).rev().collect();
    let mut hits = Vec::new();

    // Pass 1: Unbounded full forward and reverse concatenations in their own
    // pass so long multiline secrets (e.g. PEM blocks) are covered without
    // consuming the bounded combinatorial budgets below.
    let mut pass1 = BatchScanner::new(None, &[]);
    pass1.push_seq(stage, &segs, &forward, None);
    pass1.push_seq(stage, &segs, &reverse, None);
    pass1.flush(stage, &segs);
    allowance.scanned += pass1.total_bytes;
    hits.extend(pass1.hits);
    if hits
        .iter()
        .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
    {
        return hits;
    }

    if allowance.spent {
        return hits;
    }

    // Pass 2 (n <= 5): Cover every permutation of length 2..=n (at most 320
    // sequences) so arbitrary BTreeMap key ordering cannot hide non-contiguous
    // splits across up to 5 sibling fields.
    if n <= 5 {
        let cap = allowance.every_pass.then_some(allowance.bytes);
        let mut perm_scan = BatchScanner::new(cap, &cuts);
        let mut perm: Vec<usize> = Vec::with_capacity(n);
        let mut used = [false; 5];
        fn visit_perms<K: PartialEq>(
            n: usize,
            used: &mut [bool; 5],
            perm: &mut Vec<usize>,
            f: &mut impl FnMut(&[usize]) -> bool,
        ) -> bool {
            if perm.len() >= 2 && !f(perm) {
                return false;
            }
            if perm.len() == n {
                return true;
            }
            for i in 0..n {
                if !used[i] {
                    used[i] = true;
                    perm.push(i);
                    let cont = visit_perms::<K>(n, used, perm, f);
                    perm.pop();
                    used[i] = false;
                    if !cont {
                        return false;
                    }
                }
            }
            true
        }
        visit_perms::<K>(n, &mut used, &mut perm, &mut |seq| {
            perm_scan.push_seq(stage, &segs, seq, Some(BOUNDARY_SLICE_BYTES))
        });
        perm_scan.flush(stage, &segs);
        allowance.scanned += perm_scan.total_bytes;
        if allowance.every_pass {
            allowance.bytes = allowance.bytes.saturating_sub(perm_scan.total_bytes);
        }
        let perm_budget_exceeded = perm_scan.budget_exceeded;
        hits.extend(perm_scan.hits);
        if perm_budget_exceeded
            && !hits
                .iter()
                .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
        {
            hits.push(allowance.limit_reached(stage));
        }
        return hits;
    }

    // Pass 3 (n > 5): All ordered pairs FIRST with a dedicated 4 MiB streaming
    // budget over deduplicated segments (up to 2 distinct-key copies per unique
    // string), failing closed if the pair budget itself is exhausted.
    // Which segments may open, sit inside and close a sequence.
    let opens = |idxs: &[usize]| -> Vec<usize> {
        let open = |&i: &usize| cuts[i] != Cut::End;
        idxs.iter().copied().filter(open).collect()
    };
    let closes = |idxs: &[usize]| -> Vec<usize> {
        let close = |&i: &usize| cuts[i] != Cut::Start;
        idxs.iter().copied().filter(close).collect()
    };
    let inside = |idxs: &[usize], longest: usize| -> Vec<usize> {
        let fits = |&i: &usize| cuts[i] == Cut::No && segs[i].1.len() <= longest;
        idxs.iter().copied().filter(fits).collect()
    };

    let pair_idxs = dedup_indices(&segs, &cuts, 2);
    let pair_ends = closes(&pair_idxs);
    let mut pair_scan = BatchScanner::new(Some(MAX_PAIRS_SCAN_BYTES.min(allowance.bytes)), &cuts);
    'pairs: for &i in &opens(&pair_idxs) {
        for &j in &pair_ends {
            if i == j {
                continue;
            }
            if !pair_scan.push_seq(stage, &segs, &[i, j], Some(PAIR_SLICE_BYTES)) {
                break 'pairs;
            }
        }
    }
    pair_scan.flush(stage, &segs);
    allowance.bytes = allowance.bytes.saturating_sub(pair_scan.total_bytes);
    allowance.scanned += pair_scan.total_bytes;
    let pair_budget_exceeded = pair_scan.budget_exceeded;
    hits.extend(pair_scan.hits);
    if hits
        .iter()
        .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
    {
        return hits;
    }
    if pair_budget_exceeded {
        hits.push(allowance.limit_reached(stage));
        return hits;
    }

    // Pass 4: Contiguous forward and reverse sub-slices of length >= 3
    // (length 2 pairs were already exhaustively covered in Pass 3).
    let mut contig_scan =
        BatchScanner::new(Some(MAX_CONTIG_SCAN_BYTES.min(allowance.bytes)), &cuts);
    for order in [&forward, &reverse] {
        'outer: for i in 0..n {
            let mut mid_bytes = 0usize;
            for j in (i + 2)..n {
                if i == 0 && j == n - 1 {
                    continue;
                }
                mid_bytes = mid_bytes.saturating_add(segs[order[j - 1]].1.len());
                if mid_bytes > MAX_MID_BYTES {
                    break;
                }
                if !contig_scan.push_seq(stage, &segs, &order[i..=j], Some(BOUNDARY_SLICE_BYTES)) {
                    break 'outer;
                }
            }
        }
    }
    contig_scan.flush(stage, &segs);
    allowance.bytes = allowance.bytes.saturating_sub(contig_scan.total_bytes);
    allowance.scanned += contig_scan.total_bytes;
    let contig_budget_exceeded = contig_scan.budget_exceeded;
    hits.extend(contig_scan.hits);
    if hits
        .iter()
        .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
    {
        return hits;
    }
    if contig_budget_exceeded {
        hits.push(allowance.limit_reached(stage));
        return hits;
    }

    // Pass 5: Non-contiguous 3-field splits `[i, j, k]` over deduplicated
    // segments (up to 3 distinct-key copies per unique string), failing closed
    // if the triple budget is exhausted by benign padding.
    let triple_idxs = dedup_indices(&segs, &cuts, 3);
    let triple_mids = inside(&triple_idxs, MAX_TRIPLE_MID_BYTES);
    let triple_ends = closes(&triple_idxs);
    let mut triple_scan =
        BatchScanner::new(Some(MAX_TRIPLES_SCAN_BYTES.min(allowance.bytes)), &cuts);
    'triples: for &i in &opens(&triple_idxs) {
        for &j in &triple_mids {
            if j == i {
                continue;
            }
            for &k in &triple_ends {
                if k == i || k == j {
                    continue;
                }
                if !triple_scan.push_seq(stage, &segs, &[i, j, k], Some(TRIPLE_SLICE_BYTES)) {
                    break 'triples;
                }
            }
        }
    }
    triple_scan.flush(stage, &segs);
    allowance.bytes = allowance.bytes.saturating_sub(triple_scan.total_bytes);
    allowance.scanned += triple_scan.total_bytes;
    let triple_budget_exceeded = triple_scan.budget_exceeded;
    hits.extend(triple_scan.hits);
    if hits
        .iter()
        .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
    {
        return hits;
    }
    if triple_budget_exceeded {
        hits.push(allowance.limit_reached(stage));
        return hits;
    }

    // Pass 6: Non-contiguous 4-field splits over deduplicated segments,
    // failing closed if the quad budget is exhausted by benign padding.
    let quad_idxs = dedup_indices(&segs, &cuts, 4);
    let quad_mids = inside(&quad_idxs, MAX_QUAD_MID_BYTES);
    let quad_ends = closes(&quad_idxs);
    if quad_mids.len() >= 2 {
        let mut quad_scan =
            BatchScanner::new(Some(MAX_QUADS_SCAN_BYTES.min(allowance.bytes)), &cuts);
        'quads: for &a in &opens(&quad_idxs) {
            for &b in &quad_mids {
                if b == a {
                    continue;
                }
                for &c in &quad_mids {
                    if c == a || c == b {
                        continue;
                    }
                    for &d in &quad_ends {
                        if d == a || d == b || d == c {
                            continue;
                        }
                        if !quad_scan.push_seq(stage, &segs, &[a, b, c, d], Some(QUAD_SLICE_BYTES))
                        {
                            break 'quads;
                        }
                    }
                }
            }
        }
        quad_scan.flush(stage, &segs);
        allowance.bytes = allowance.bytes.saturating_sub(quad_scan.total_bytes);
        allowance.scanned += quad_scan.total_bytes;
        let quad_budget_exceeded = quad_scan.budget_exceeded;
        hits.extend(quad_scan.hits);
        if hits
            .iter()
            .any(|(_, m)| matches!(m, Mode::Block | Mode::Redact))
        {
            return hits;
        }
        if quad_budget_exceeded {
            hits.push(allowance.limit_reached(stage));
            return hits;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_calls_for_a_request_share_one_allowance() {
        let config: super::super::LlmConfig = toml::from_str("").unwrap();
        let input: super::super::StageConfig = toml::from_str("secrets = \"detect\"").unwrap();
        let stage = Stage::compile(&input, &config, super::super::Scope::Input).unwrap();
        // Short texts, few enough for one call to finish within its passes.
        let texts: Vec<String> = (0..16).map(|i| format!("short message {i}")).collect();
        let segments: Vec<(usize, &str, Cut)> = texts
            .iter()
            .enumerate()
            .map(|(i, text)| (i, text.as_str(), Cut::No))
            .collect();

        let mut allowance = CrossAllowance::request();
        let mut used = Vec::new();
        let mut limits = 0;
        for _ in 0..500 {
            let before = allowance.bytes;
            let hits = scan_cross_segment_spans(&stage, &segments, &mut allowance);
            used.push(before - allowance.bytes);
            limits += hits.len();
        }
        assert!(used[0] > 1 << 20 && used[0] < 8 << 20, "{}", used[0]);
        // The first call past the allowance says so; later ones scan nothing
        // more than their texts joined whole.
        assert!(allowance.spent);
        assert_eq!(limits, 1);
        assert_eq!(used.iter().sum::<usize>(), CROSS_SCAN_BYTES);
        assert!(used[used.len() - 100..].iter().all(|&bytes| bytes == 0));

        // A stream's calls are per chunk: each event adds to its allowance,
        // and without new events it runs out like a request's.
        let mut stream = CrossAllowance::stream();
        for _ in 0..100 {
            stream.event();
            stream.event();
            assert!(scan_cross_segment_spans(&stage, &segments, &mut stream).is_empty());
        }
        assert!(!stream.spent);
        while !stream.spent {
            scan_cross_segment_spans(&stage, &segments, &mut stream);
            assert!(stream.scanned < 1 << 30);
        }
    }
}
