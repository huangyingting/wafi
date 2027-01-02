//! The combinatorial scan the automata replaced, kept as what they must not
//! find less than.

use super::Mode;
use super::cross_scan::{head_bytes_utf8, tail_bytes_utf8};
use super::detectors::{Class, Finding};
use super::stage::Stage;

/// What the combinatorial passes may scan over all the calls for one request or
/// response: more than one call's passes together, so a single large scan is
/// not cut short, and fixed, so the total does not grow with the calls.
const CROSS_SCAN_BYTES: usize = 64 << 20;

/// What is left of [`CROSS_SCAN_BYTES`] for a request, response or stream.
#[derive(Clone, Copy, Debug)]
pub(super) struct OracleAllowance {
    bytes: usize,
    /// A limit was reached: later calls only scan their texts joined whole.
    spent: bool,
}

impl OracleAllowance {
    pub fn request() -> Self {
        Self {
            bytes: CROSS_SCAN_BYTES,
            spent: false,
        }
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

/// Scan cross-segment combinations of `segments` in chunked `Stage::scan`
/// passes, returning findings that cross at least two segments with distinct
/// keys `K`. Surrounding each sequence with `\n\0\n` isolates boundaries so
/// leading/trailing benign alphanumeric fields cannot mask word boundaries.
///
/// Each pass owns a dedicated streaming budget so large benign fields or
/// contiguous sub-slices can never starve ordered pair detection, and all of
/// them draw on `allowance`. A pass that cannot finish gives a
/// `cross_segment_scan_limit_exceeded` finding (see
/// [`OracleAllowance::limit_reached`]). Without detectors nothing is scanned.
pub(super) fn oracle_scan<K: PartialEq>(
    stage: &Stage,
    segments: &[(K, &str)],
    allowance: &mut OracleAllowance,
) -> Vec<(Finding, Mode)> {
    if stage.is_empty() {
        return Vec::new();
    }
    let segs: Vec<(&K, &str)> = segments
        .iter()
        .filter(|(_, s)| !s.is_empty())
        .map(|(k, s)| (k, *s))
        .collect();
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

    struct BatchScanner {
        batch: String,
        ranges: Vec<(usize, usize, usize)>,
        total_bytes: usize,
        max_total_bytes: Option<usize>,
        budget_exceeded: bool,
        hits: Vec<(Finding, Mode)>,
    }

    impl BatchScanner {
        fn new(max_total_bytes: Option<usize>) -> Self {
            Self {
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

    fn dedup_indices<K: PartialEq>(segs: &[(&K, &str)], max_copies: usize) -> Vec<usize> {
        let mut seen: std::collections::HashMap<&str, Vec<usize>> =
            std::collections::HashMap::new();
        let mut out = Vec::with_capacity(segs.len());
        for (idx, (k, s)) in segs.iter().enumerate() {
            let entry = seen.entry(*s).or_default();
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
    let mut pass1 = BatchScanner::new(None);
    pass1.push_seq(stage, &segs, &forward, None);
    pass1.push_seq(stage, &segs, &reverse, None);
    pass1.flush(stage, &segs);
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
        let mut perm_scan = BatchScanner::new(None);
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
        hits.extend(perm_scan.hits);
        return hits;
    }

    // Pass 3 (n > 5): All ordered pairs FIRST with a dedicated 4 MiB streaming
    // budget over deduplicated segments (up to 2 distinct-key copies per unique
    // string), failing closed if the pair budget itself is exhausted.
    let pair_idxs = dedup_indices(&segs, 2);
    let mut pair_scan = BatchScanner::new(Some(MAX_PAIRS_SCAN_BYTES.min(allowance.bytes)));
    'pairs: for &i in &pair_idxs {
        for &j in &pair_idxs {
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
    let mut contig_scan = BatchScanner::new(Some(MAX_CONTIG_SCAN_BYTES.min(allowance.bytes)));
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
    let triple_idxs = dedup_indices(&segs, 3);
    let mut triple_scan = BatchScanner::new(Some(MAX_TRIPLES_SCAN_BYTES.min(allowance.bytes)));
    'triples: for &i in &triple_idxs {
        for &j in &triple_idxs {
            if j == i || segs[j].1.len() > MAX_TRIPLE_MID_BYTES {
                continue;
            }
            for &k in &triple_idxs {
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
    let quad_idxs = dedup_indices(&segs, 4);
    let quad_mids: Vec<usize> = quad_idxs
        .iter()
        .copied()
        .filter(|&i| segs[i].1.len() <= MAX_QUAD_MID_BYTES)
        .collect();
    if quad_mids.len() >= 2 {
        let mut quad_scan = BatchScanner::new(Some(MAX_QUADS_SCAN_BYTES.min(allowance.bytes)));
        'quads: for &a in &quad_idxs {
            for &b in &quad_mids {
                if b == a {
                    continue;
                }
                for &c in &quad_mids {
                    if c == a || c == b {
                        continue;
                    }
                    for &d in &quad_idxs {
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
