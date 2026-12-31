//! Bounded iterative decoder for Step 1 of the semantic pipeline
//! (`docs/waf/semantic-engine.md`, issue #115).
//!
//! Produces deduplicated decoded variants using breadth-first search (no
//! recursion) under strict depth, variant-count, total-byte, and total-work
//! budgets. Each variant records the sequence of decodings that produced it.

use std::collections::VecDeque;
use std::ops::Range;

use crate::profile::{ByteClass, ByteProfile, find_byte, find_byte2, position_in};

/// One decoding transformation applied to produce a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeStep {
    /// `%XX`, `%uXXXX`, and `+` (form space).
    Url,
    /// HTML character references (`&lt;`, `&#60;`, `&#x3c;`, etc.).
    HtmlEntity,
    /// `\uXXXX`, `\u{XXXXX}`, and `\xXX` escapes.
    UnicodeEscape,
    /// Contiguous Base64 runs that decode to predominantly printable text.
    Base64,
    /// Contiguous hex runs (`0x...` or even-length hex) that decode to printable text.
    Hex,
}

impl DecodeStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::HtmlEntity => "html_entity",
            Self::UnicodeEscape => "unicode_escape",
            Self::Base64 => "base64",
            Self::Hex => "hex",
        }
    }
}

/// A decoded variant of an input value, with provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub bytes: Vec<u8>,
    pub path: Vec<DecodeStep>,
}

/// Budgets for bounded decoding of a single value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeConfig {
    /// Maximum number of decoding layers applied in sequence.
    pub max_depth: usize,
    /// Maximum number of distinct decoded variants retained.
    pub max_variants: usize,
    /// Base byte budget across all retained variants (plus 4x input length).
    pub max_bytes: usize,
    /// Base work budget in bytes read across decoders (plus 16x input length).
    pub max_work: usize,
    /// Minimum length of a Base64 or hex run before attempting text decoding.
    pub min_encoded_run: usize,
}

impl Default for DecodeConfig {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_variants: 16,
            max_bytes: 32 * 1024,
            max_work: 128 * 1024,
            min_encoded_run: 16,
        }
    }
}

/// Result of bounded decoding, including whether budgets were exhausted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeResult {
    pub variants: Vec<Variant>,
    /// `ByteProfile` of each variant (same index), computed once by the
    /// decoder for its own step checks and reused by the engine (#167).
    pub profiles: Vec<ByteProfile>,
    /// Where each variant (same index) differs from the raw input, or
    /// `None` when its changes were too many to keep (more than
    /// [`max_tracked_changes`] in one step). The engine reads a variant of
    /// a binary value only around its changes (#171).
    pub changes: Vec<Option<Changes>>,
    pub over_budget: bool,
}

/// Where a variant differs from the raw input and from the variant it was
/// decoded from: sorted, disjoint ranges of the variant's bytes that a
/// decoding replaced (every other byte was copied unchanged). A range may
/// also cover a few unchanged bytes between two changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    /// Every decoding of the variant's path.
    pub all: Vec<Range<usize>>,
    /// The last decoding's alone.
    pub last: Vec<Range<usize>>,
    /// The index of the variant it was decoded from (`None`: the raw input).
    pub parent: Option<usize>,
}

impl Changes {
    fn new(parent: Option<(usize, &Changes)>, splices: &[Splice]) -> Self {
        Self {
            all: compose_changes(parent.map_or(&[][..], |(_, c)| &c.all), splices),
            last: compose_changes(&[], splices),
            parent: parent.map(|(k, _)| k),
        }
    }
}

/// The most changed ranges a decoding step keeps for a value of `len`
/// bytes (one range per 32 bytes, at least 64): more make the variant's
/// changes unknown, and the engine reads it whole.
pub fn max_tracked_changes(len: usize) -> usize {
    len / 32 + 64
}

/// Changes closer than this are kept as one range.
const CHANGE_GAP: usize = 16;

/// The changed ranges of a step's output: the outputs of its `splices`, and
/// the `parent`'s changed ranges carried through the step (a bound inside a
/// splice moves out to the splice's edge).
fn compose_changes(parent: &[Range<usize>], splices: &[Splice]) -> Vec<Range<usize>> {
    let fwd = |pos: usize, is_end: bool| {
        let k = splices.partition_point(|sp| sp.src_end <= pos);
        match splices.get(k) {
            Some(sp) if sp.src_start < pos => {
                if is_end {
                    sp.dst_end
                } else {
                    sp.dst_start
                }
            }
            _ => match k.checked_sub(1).map(|p| splices[p]) {
                Some(prev) => prev.dst_end + (pos - prev.src_end),
                None => pos,
            },
        }
    };
    let carried = parent.iter().map(|r| fwd(r.start, false)..fwd(r.end, true));
    let own = splices.iter().map(|sp| sp.dst_start..sp.dst_end);
    let mut all: Vec<Range<usize>> = carried.chain(own).collect();
    all.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(all.len());
    for r in all {
        match merged.last_mut() {
            Some(last) if r.start <= last.end + CHANGE_GAP => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    merged
}

/// One region a decoding step replaced: `src_start..src_end` of the step's
/// input became `dst_start..dst_end` of its output. The bytes between two
/// splices are copied unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Splice {
    pub src_start: usize,
    pub src_end: usize,
    pub dst_start: usize,
    pub dst_end: usize,
}

/// How a variant was made from the raw input: the splices of each decoding
/// step, in `Variant::path` order, each in ascending order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpanMap {
    steps: Vec<Vec<Splice>>,
}

impl SpanMap {
    /// The splices of each step, outermost (first decoded) first.
    pub fn steps(&self) -> &[Vec<Splice>] {
        &self.steps
    }

    /// Map `span` of the variant to the raw input. A bound inside a decoded
    /// region moves out to that region's edge, so the raw span covers every
    /// encoded byte the variant span came from.
    pub fn to_raw(&self, span: std::ops::Range<usize>) -> std::ops::Range<usize> {
        let (mut start, mut end) = (span.start, span.end.max(span.start));
        for splices in self.steps.iter().rev() {
            start = map_back(splices, start, false);
            end = map_back(splices, end, true).max(start);
        }
        start..end
    }

    /// The raw offset variant byte `pos` was copied from, when every step
    /// copied it unchanged (`None` when a step decoded it).
    pub fn copied_from(&self, pos: usize) -> Option<usize> {
        let mut pos = pos;
        for splices in self.steps.iter().rev() {
            let k = splices.partition_point(|sp| sp.dst_end <= pos);
            if let Some(sp) = splices.get(k)
                && sp.dst_start <= pos
            {
                return None;
            }
            pos = map_back(splices, pos, false);
        }
        Some(pos)
    }
}

/// Map an offset of a step's output back to its input. An offset inside a
/// decoded region maps to the region's start, or its end for an end bound.
fn map_back(splices: &[Splice], pos: usize, is_end: bool) -> usize {
    // The first splice not wholly before `pos`.
    let k = splices.partition_point(|sp| sp.dst_end <= pos);
    if let Some(sp) = splices.get(k)
        && sp.dst_start < pos
    {
        return if is_end { sp.src_end } else { sp.src_start };
    }
    match k.checked_sub(1).map(|p| splices[p]) {
        Some(prev) => prev.src_end + (pos - prev.dst_end),
        None => pos,
    }
}

/// A step's output and the splices it made.
pub(crate) struct Decoded {
    bytes: Vec<u8>,
    splices: Vec<Splice>,
    /// The splices were too many to track (`Out::track`).
    overflow: bool,
}

/// A step's output, made at the first replacement (a step that replaces
/// nothing returns `None`), recording each replacement as a [`Splice`].
#[derive(Default)]
struct Out {
    buf: Option<Vec<u8>>,
    splices: Vec<Splice>,
    /// Keep the splices exactly (only [`span_map`] needs them).
    record: bool,
    /// Otherwise keep at most this many, those closer than [`CHANGE_GAP`]
    /// joined (the search for variants: [`DecodeResult::changes`]); 0: none.
    track: usize,
    /// More than `track` splices: they are dropped.
    overflow: bool,
}

impl Out {
    #[inline]
    fn as_mut(&mut self) -> Option<&mut Vec<u8>> {
        self.buf.as_mut()
    }

    /// Replace `input[src]` by `bytes`; everything before `src` not yet in
    /// the output is copied first.
    fn put(&mut self, input: &[u8], src: std::ops::Range<usize>, bytes: &[u8]) {
        let buf = self.buf.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(input.len());
            v.extend_from_slice(&input[..src.start]);
            v
        });
        let dst_start = buf.len();
        buf.extend_from_slice(bytes);
        let splice = Splice {
            src_start: src.start,
            src_end: src.end,
            dst_start,
            dst_end: buf.len(),
        };
        if self.record {
            self.splices.push(splice);
        } else if self.track > 0 && !self.overflow {
            // The bytes between two splices are copied unchanged, so a
            // joined splice still maps its edges exactly.
            let n = self.splices.len();
            match self.splices.last_mut() {
                Some(last) if splice.src_start <= last.src_end + CHANGE_GAP => {
                    last.src_end = splice.src_end;
                    last.dst_end = splice.dst_end;
                }
                _ if n < self.track => self.splices.push(splice),
                _ => {
                    self.overflow = true;
                    self.splices = Vec::new();
                }
            }
        }
    }

    fn finish(self) -> Option<Decoded> {
        let (splices, overflow) = (self.splices, self.overflow);
        self.buf.map(|bytes| Decoded {
            bytes,
            splices,
            overflow,
        })
    }
}

/// Decode `input` iteratively under `config`.
pub fn decode_variants(input: &[u8], config: &DecodeConfig) -> DecodeResult {
    if input.is_empty() || config.max_depth == 0 || config.max_variants == 0 {
        return DecodeResult {
            variants: Vec::new(),
            profiles: Vec::new(),
            changes: Vec::new(),
            over_budget: false,
        };
    }
    let profile = ByteProfile::of(input);
    decode_variants_with_profile(input, &profile, config)
}

#[inline]
fn step_maybe_applicable(step: DecodeStep, profile: &ByteProfile, min_run: usize) -> bool {
    match step {
        DecodeStep::Url => profile.has_any(ByteClass::Percent as u32 | ByteClass::Plus as u32),
        DecodeStep::HtmlEntity => profile.has(ByteClass::Amp),
        DecodeStep::UnicodeEscape => profile.has_any(
            ByteClass::Backslash as u32
                | ByteClass::Nul as u32
                | ByteClass::High as u32
                | ByteClass::Plus as u32,
        ),
        DecodeStep::Base64 | DecodeStep::Hex => {
            profile.len >= min_run
                && profile.has_any(
                    ByteClass::Lower as u32 | ByteClass::Upper as u32 | ByteClass::Digit as u32,
                )
        }
    }
}

/// Decode `input` iteratively under `config`, reusing a precomputed [`ByteProfile`].
pub fn decode_variants_with_profile(
    input: &[u8],
    raw_profile: &ByteProfile,
    config: &DecodeConfig,
) -> DecodeResult {
    if input.is_empty() || config.max_depth == 0 || config.max_variants == 0 {
        return DecodeResult {
            variants: Vec::new(),
            profiles: Vec::new(),
            changes: Vec::new(),
            over_budget: false,
        };
    }

    let mut bytes_left = config
        .max_bytes
        .saturating_add(input.len().saturating_mul(4));
    let mut work_left = config
        .max_work
        .saturating_add(input.len().saturating_mul(16));
    let mut out: Vec<Variant> = Vec::new();
    let mut profiles: Vec<ByteProfile> = Vec::new();
    let mut changes: Vec<Option<Changes>> = Vec::new();
    let track = max_tracked_changes(input.len());
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut over_budget = false;

    const STEPS: [DecodeStep; 5] = [
        DecodeStep::Url,
        DecodeStep::HtmlEntity,
        DecodeStep::UnicodeEscape,
        DecodeStep::Base64,
        DecodeStep::Hex,
    ];

    // Phase 1: Seed depth-1 across ALL 5 steps from original `input` before
    // expanding deeper homogeneous chains so a multi-layer decoy encoding
    // cannot starve unrelated depth-1 encodings (#158, #161).
    let mut seeded: Vec<(usize, DecodeStep)> = Vec::with_capacity(STEPS.len());
    for step in STEPS {
        if out.len() >= config.max_variants || bytes_left == 0 {
            over_budget = true;
            break;
        }
        if input.len() > work_left {
            work_left = 0;
            over_budget = true;
            break;
        }
        work_left -= input.len();

        if !step_maybe_applicable(step, raw_profile, config.min_encoded_run) {
            continue;
        }
        let Some(Decoded {
            bytes: decoded,
            splices,
            overflow,
        }) = apply_step_with_profile(
            step,
            input,
            raw_profile,
            config.min_encoded_run,
            false,
            track,
        )
        else {
            continue;
        };
        if decoded.is_empty() || decoded == input {
            continue;
        }
        if decoded.len() > bytes_left {
            over_budget = true;
            continue;
        }
        if out.iter().any(|v| v.bytes == decoded) {
            continue;
        }
        bytes_left -= decoded.len();
        let cur_idx = out.len();
        profiles.push(ByteProfile::of(&decoded));
        changes.push((!overflow).then(|| Changes::new(None, &splices)));
        out.push(Variant {
            bytes: decoded,
            path: vec![step],
        });
        seeded.push((cur_idx, step));
        if config.max_depth > 1 {
            queue.push_back(cur_idx);
        }
    }

    // Phase 2: Follow homogeneous repeated decodings (`Url -> Url -> ...`,
    // `Base64 -> Base64 -> ...`) up to `max_depth`.
    for (mut cur_idx, step) in seeded {
        while out[cur_idx].path.len() < config.max_depth {
            if out.len() >= config.max_variants || bytes_left == 0 {
                over_budget = true;
                break;
            }
            let plen = out[cur_idx].bytes.len();
            if plen > work_left {
                work_left = 0;
                over_budget = true;
                break;
            }
            let pprof = profiles[cur_idx];
            if !step_maybe_applicable(step, &pprof, config.min_encoded_run) {
                break;
            }
            work_left -= plen;
            let Some(Decoded {
                bytes: next_dec,
                splices,
                overflow,
            }) = apply_step_with_profile(
                step,
                &out[cur_idx].bytes,
                &pprof,
                config.min_encoded_run,
                false,
                track,
            )
            else {
                break;
            };
            if next_dec.is_empty() || next_dec == input || next_dec == out[cur_idx].bytes {
                break;
            }
            if next_dec.len() > bytes_left {
                over_budget = true;
                break;
            }
            if out.iter().any(|v| v.bytes == next_dec) {
                break;
            }
            let mut path = out[cur_idx].path.clone();
            path.push(step);
            bytes_left -= next_dec.len();
            let carried = match (&changes[cur_idx], overflow) {
                (Some(parent), false) => Some(Changes::new(Some((cur_idx, parent)), &splices)),
                _ => None,
            };
            changes.push(carried);
            cur_idx = out.len();
            profiles.push(ByteProfile::of(&next_dec));
            out.push(Variant {
                bytes: next_dec,
                path,
            });
            if out[cur_idx].path.len() < config.max_depth {
                queue.push_back(cur_idx);
            }
        }
        // Detect depth-limit exhaustion (including cross-step layers like
        // `url^4(base64(...))`) when the deepest homogeneous variant still decodes (#158, #161).
        if out[cur_idx].path.len() >= config.max_depth
            && !over_budget
            && leaf_has_further_decode(
                &out[cur_idx].bytes,
                &profiles[cur_idx],
                &STEPS,
                config.min_encoded_run,
                &mut work_left,
            )
        {
            over_budget = true;
        }
    }

    // Phase 3: BFS cross-step combinations across layers 1..max_depth.
    while let Some(idx) = queue.pop_front() {
        let depth = out[idx].path.len();
        if depth >= config.max_depth {
            continue;
        }
        let parent_len = out[idx].bytes.len();
        let parent_profile = profiles[idx];
        let last_step = out[idx].path.last().copied();
        for step in STEPS {
            if Some(step) == last_step && out[idx].path.iter().all(|&s| s == step) {
                // Homogeneous continuation already expanded above.
                continue;
            }
            if out.len() >= config.max_variants || bytes_left == 0 {
                over_budget = true;
                break;
            }
            if parent_len > work_left {
                work_left = 0;
                over_budget = true;
                break;
            }
            work_left -= parent_len;

            if !step_maybe_applicable(step, &parent_profile, config.min_encoded_run) {
                continue;
            }
            let Some(Decoded {
                bytes: decoded,
                splices,
                overflow,
            }) = apply_step_with_profile(
                step,
                &out[idx].bytes,
                &parent_profile,
                config.min_encoded_run,
                false,
                track,
            )
            else {
                continue;
            };
            if decoded.is_empty() || decoded == input || decoded == out[idx].bytes {
                continue;
            }
            if decoded.len() > bytes_left {
                over_budget = true;
                continue;
            }
            if out.iter().any(|v| v.bytes == decoded) {
                continue;
            }
            let mut path = out[idx].path.clone();
            path.push(step);
            bytes_left -= decoded.len();
            let carried = match (&changes[idx], overflow) {
                (Some(parent), false) => Some(Changes::new(Some((idx, parent)), &splices)),
                _ => None,
            };
            changes.push(carried);
            let next_idx = out.len();
            profiles.push(ByteProfile::of(&decoded));
            out.push(Variant {
                bytes: decoded,
                path,
            });
            if depth + 1 < config.max_depth {
                queue.push_back(next_idx);
            } else if !over_budget
                && leaf_has_further_decode(
                    &out[next_idx].bytes,
                    &profiles[next_idx],
                    &STEPS,
                    config.min_encoded_run,
                    &mut work_left,
                )
            {
                over_budget = true;
            }
        }
        if over_budget && (out.len() >= config.max_variants || work_left == 0 || bytes_left == 0) {
            break;
        }
    }

    DecodeResult {
        variants: out,
        profiles,
        changes,
        over_budget,
    }
}

/// Probe whether a depth-`max_depth` decoded leaf still decodes under any step
/// (or hits `work_left` budget while probing), preventing cross-step silent-clean bypasses.
fn leaf_has_further_decode(
    leaf: &[u8],
    lprof: &ByteProfile,
    steps: &[DecodeStep],
    min_encoded_run: usize,
    work_left: &mut usize,
) -> bool {
    for &probe_step in steps {
        if !step_maybe_applicable(probe_step, lprof, min_encoded_run) {
            continue;
        }
        if leaf.len() > *work_left {
            *work_left = 0;
            return true;
        }
        *work_left -= leaf.len();
        if let Some(Decoded { bytes: more, .. }) =
            apply_step_with_profile(probe_step, leaf, lprof, min_encoded_run, false, 0)
            && !more.is_empty()
            && more != leaf
        {
            return true;
        }
    }
    false
}

/// Apply one decoding step; `record` keeps its [`Splice`]s (only
/// [`span_map`] needs them, so the search does not pay for them).
fn apply_step_with_profile(
    step: DecodeStep,
    input: &[u8],
    profile: &ByteProfile,
    min_run: usize,
    record: bool,
    track: usize,
) -> Option<Decoded> {
    let out = Out {
        record,
        track,
        ..Out::default()
    };
    match step {
        DecodeStep::Url => decode_url(input, out),
        DecodeStep::HtmlEntity => html_entities(input, out),
        DecodeStep::UnicodeEscape => decode_unicode_escapes_with_profile(input, profile, out),
        DecodeStep::Base64 => decode_base64_runs(input, min_run, out),
        DecodeStep::Hex => decode_hex_runs(input, min_run, out),
    }
}

/// Replay `path` on `input`, recording where each step's output came from:
/// the variant the decoder made for that path, with its [`SpanMap`]. A
/// finding's span on a variant maps back to the raw value with it (#167);
/// the replay runs only for findings, so the search stays as cheap.
pub fn span_map(
    input: &[u8],
    path: &[DecodeStep],
    config: &DecodeConfig,
) -> Option<(Vec<u8>, SpanMap)> {
    let mut bytes = input.to_vec();
    let mut steps = Vec::with_capacity(path.len());
    for &step in path {
        let profile = ByteProfile::of(&bytes);
        let d = apply_step_with_profile(step, &bytes, &profile, config.min_encoded_run, true, 0)?;
        steps.push(d.splices);
        bytes = d.bytes;
    }
    Some((bytes, SpanMap { steps }))
}

#[inline]
fn ensure_out<'a>(
    out: &'a mut Option<Vec<u8>>,
    input: &[u8],
    prefix_end: usize,
) -> &'a mut Vec<u8> {
    out.get_or_insert_with(|| {
        let mut v = Vec::with_capacity(input.len());
        v.extend_from_slice(&input[..prefix_end]);
        v
    })
}

const HEX_LUT: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0xff,
        };
        i += 1;
    }
    t
};

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    let v = HEX_LUT[b as usize];
    if v == 0xff { None } else { Some(v) }
}

fn decode_url(input: &[u8], mut out: Out) -> Option<Decoded> {
    let mut i = 0;
    while i < input.len() {
        // Bytes up to the next `%` or `+` pass through unchanged.
        let j = find_byte2(&input[i..], b'%', b'+').map_or(input.len(), |k| i + k);
        if let Some(v) = out.as_mut() {
            v.extend_from_slice(&input[i..j]);
        }
        i = j;
        if i == input.len() {
            break;
        }
        match input[i] {
            b'+' => {
                out.put(input, i..i + 1, b" ");
                i += 1;
            }
            b'%' if i + 5 < input.len()
                && (input[i + 1] == b'u' || input[i + 1] == b'U')
                && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                    hex_val(input[i + 2]),
                    hex_val(input[i + 3]),
                    hex_val(input[i + 4]),
                    hex_val(input[i + 5]),
                ) =>
            {
                let cp =
                    ((d0 as u32) << 12) | ((d1 as u32) << 8) | ((d2 as u32) << 4) | (d3 as u32);
                if let Some(ch) = char::from_u32(cp) {
                    let mut buf = [0u8; 4];
                    out.put(input, i..i + 6, ch.encode_utf8(&mut buf).as_bytes());
                    i += 6;
                } else {
                    if let Some(v) = out.as_mut() {
                        v.push(b'%');
                    }
                    i += 1;
                }
            }
            b'%' if i + 2 < input.len() => match (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.put(input, i..i + 3, &[(hi << 4) | lo]);
                    i += 3;
                }
                _ => {
                    if let Some(v) = out.as_mut() {
                        v.push(b'%');
                    }
                    i += 1;
                }
            },
            b => {
                if let Some(v) = out.as_mut() {
                    v.push(b);
                }
                i += 1;
            }
        }
    }
    out.finish()
}

pub(crate) fn decode_html_entities(input: &[u8]) -> Option<Vec<u8>> {
    html_entities(input, Out::default()).map(|d| d.bytes)
}

fn html_entities(input: &[u8], mut out: Out) -> Option<Decoded> {
    let mut i = 0;
    while i < input.len() {
        // Bytes up to the next `&` pass through unchanged.
        let j = find_byte(&input[i..], b'&').map_or(input.len(), |k| i + k);
        if let Some(v) = out.as_mut() {
            v.extend_from_slice(&input[i..j]);
        }
        i = j;
        if i == input.len() {
            break;
        }
        if i + 2 < input.len() && input[i + 1] == b'#' {
            let (is_hex, start) = if input[i + 2] == b'x' || input[i + 2] == b'X' {
                (true, i + 3)
            } else {
                (false, i + 2)
            };
            let mut j = start;
            // Skip unlimited leading zeros (`&#00000000106;` / `&#x0000006a;`)
            // in O(N) so zero-padding never truncates significant digits.
            let mut saw_zero = false;
            while j < input.len() && input[j] == b'0' {
                saw_zero = true;
                j += 1;
            }
            let mut val: u32 = 0;
            let mut digits = 0usize;
            while j < input.len() && digits < 8 {
                let d = if is_hex {
                    hex_val(input[j])
                } else if input[j].is_ascii_digit() {
                    Some(input[j] - b'0')
                } else {
                    None
                };
                match d {
                    Some(d) => {
                        val = val
                            .saturating_mul(if is_hex { 16 } else { 10 })
                            .saturating_add(d as u32);
                        digits += 1;
                        j += 1;
                    }
                    None => break,
                }
            }
            if digits > 0 || saw_zero {
                // Consume any overflow digits past 8 significant digits and
                // invalidate out-of-range code points.
                let mut overflowed = false;
                while j < input.len()
                    && ((is_hex && hex_val(input[j]).is_some())
                        || (!is_hex && input[j].is_ascii_digit()))
                {
                    overflowed = true;
                    j += 1;
                }
                if j < input.len() && input[j] == b';' {
                    j += 1;
                }
                if !overflowed && let Some(ch) = char::from_u32(val) {
                    let mut buf = [0u8; 4];
                    out.put(input, i..j, ch.encode_utf8(&mut buf).as_bytes());
                    i = j;
                    continue;
                }
            }
        } else {
            // Named entity up to 12 ASCII letters.
            let mut j = i + 1;
            while j < input.len() && j - (i + 1) < 12 && input[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j > i + 1 {
                let name = &input[i + 1..j];
                let has_semi = j < input.len() && input[j] == b';';
                let decoded: Option<&[u8]> = if name.eq_ignore_ascii_case(b"lt") {
                    Some(b"<")
                } else if name.eq_ignore_ascii_case(b"gt") {
                    Some(b">")
                } else if name.eq_ignore_ascii_case(b"quot") {
                    Some(b"\"")
                } else if name.eq_ignore_ascii_case(b"apos") {
                    Some(b"'")
                } else if name.eq_ignore_ascii_case(b"amp") {
                    Some(b"&")
                } else if has_semi && name.eq_ignore_ascii_case(b"colon") {
                    Some(b":")
                } else if has_semi && name.eq_ignore_ascii_case(b"tab") {
                    Some(b"\t")
                } else if has_semi && name.eq_ignore_ascii_case(b"newline") {
                    Some(b"\n")
                } else if has_semi && name.eq_ignore_ascii_case(b"lpar") {
                    Some(b"(")
                } else if has_semi && name.eq_ignore_ascii_case(b"rpar") {
                    Some(b")")
                } else if has_semi && name.eq_ignore_ascii_case(b"sol") {
                    Some(b"/")
                } else if has_semi && name.eq_ignore_ascii_case(b"bsol") {
                    Some(b"\\")
                } else if has_semi && name.eq_ignore_ascii_case(b"semi") {
                    Some(b";")
                } else if has_semi && name.eq_ignore_ascii_case(b"equals") {
                    Some(b"=")
                } else if has_semi && name.eq_ignore_ascii_case(b"comma") {
                    Some(b",")
                } else if has_semi && name.eq_ignore_ascii_case(b"quest") {
                    Some(b"?")
                } else if has_semi && name.eq_ignore_ascii_case(b"num") {
                    Some(b"#")
                } else if has_semi
                    && (name.eq_ignore_ascii_case(b"lbrace") || name.eq_ignore_ascii_case(b"lcub"))
                {
                    Some(b"{")
                } else if has_semi
                    && (name.eq_ignore_ascii_case(b"rbrace") || name.eq_ignore_ascii_case(b"rcub"))
                {
                    Some(b"}")
                } else if has_semi
                    && (name.eq_ignore_ascii_case(b"lbrack") || name.eq_ignore_ascii_case(b"lsqb"))
                {
                    Some(b"[")
                } else if has_semi
                    && (name.eq_ignore_ascii_case(b"rbrack") || name.eq_ignore_ascii_case(b"rsqb"))
                {
                    Some(b"]")
                } else if has_semi && name.eq_ignore_ascii_case(b"period") {
                    Some(b".")
                } else if has_semi && name.eq_ignore_ascii_case(b"dollar") {
                    Some(b"$")
                } else if has_semi && name.eq_ignore_ascii_case(b"percnt") {
                    Some(b"%")
                } else if has_semi
                    && (name.eq_ignore_ascii_case(b"ast") || name.eq_ignore_ascii_case(b"midast"))
                {
                    Some(b"*")
                } else if has_semi && name.eq_ignore_ascii_case(b"plus") {
                    Some(b"+")
                } else if has_semi && name.eq_ignore_ascii_case(b"minus") {
                    Some(b"-")
                } else if has_semi
                    && (name.eq_ignore_ascii_case(b"vert") || name.eq_ignore_ascii_case(b"verbar"))
                {
                    Some(b"|")
                } else if has_semi && name.eq_ignore_ascii_case(b"hat") {
                    Some(b"^")
                } else if has_semi && name.eq_ignore_ascii_case(b"grave") {
                    Some(b"`")
                } else if has_semi && name.eq_ignore_ascii_case(b"tilde") {
                    Some(b"~")
                } else if has_semi && name.eq_ignore_ascii_case(b"excl") {
                    Some(b"!")
                } else if has_semi && name.eq_ignore_ascii_case(b"commat") {
                    Some(b"@")
                } else if has_semi && name.eq_ignore_ascii_case(b"lowbar") {
                    Some(b"_")
                } else if has_semi && name.eq_ignore_ascii_case(b"nbsp") {
                    Some(b" ")
                } else {
                    None
                };
                if let Some(rep) = decoded {
                    let end = if has_semi { j + 1 } else { j };
                    out.put(input, i..end, rep);
                    i = end;
                    continue;
                }
            }
        }
        if let Some(v) = out.as_mut() {
            v.push(b'&');
        }
        i += 1;
    }
    out.finish()
}

/// The bytes an escaped code point decodes to: its ASCII confusable, else UTF-8.
fn escaped_bytes(cp: u32, ch: char, buf: &mut [u8; 4]) -> &[u8] {
    match map_confusable_cp(cp) {
        Some(ascii) => {
            buf[0] = ascii;
            &buf[..1]
        }
        None => ch.encode_utf8(buf).as_bytes(),
    }
}

fn map_confusable_cp(cp: u32) -> Option<u8> {
    match cp {
        0xff01..=0xff5e => Some((cp - 0xfee0) as u8),
        0x2215 | 0x2044 => Some(b'/'),
        0x2216 => Some(b'\\'),
        // IDNA / WHATWG URL dot confusables (`。`, `｡`, `︒`).
        0x3002 | 0xff61 | 0xfe12 => Some(b'.'),
        // Circled Latin letters and digits (`ⓛⓞⓒⓐⓛⓗⓞⓢⓣ`, `①②⑦`).
        0x24b6..=0x24cf => Some(b'A' + (cp - 0x24b6) as u8),
        0x24d0..=0x24e9 => Some(b'a' + (cp - 0x24d0) as u8),
        0x2460..=0x2468 => Some(b'1' + (cp - 0x2460) as u8),
        0x24ea => Some(b'0'),
        _ => None,
    }
}

/// End of a run of at least four UTF-16 or UTF-32 code units holding
/// printable ASCII (`<\0s\0`, `\0<\0s`, `<\0\0\0s\0\0\0`) that starts at `start`.
/// Each attempt reads a bounded number of units past a failing one, and a run
/// found is consumed whole, so a scan over every start stays linear.
fn nul_interleaved_run_end(input: &[u8], start: usize) -> Option<usize> {
    const MIN_UNITS: usize = 4;
    let printable = |b: u8| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n');
    for width in [2usize, 4] {
        for big_endian in [false, true] {
            let mut units = 0usize;
            let mut k = start;
            while k + width <= input.len() {
                let unit = &input[k..k + width];
                let (ch, zeros) = if big_endian {
                    (unit[width - 1], &unit[..width - 1])
                } else {
                    (unit[0], &unit[1..])
                };
                if !printable(ch) || zeros.iter().any(|&z| z != 0) {
                    break;
                }
                units += 1;
                k += width;
            }
            if units >= MIN_UNITS {
                return Some(k);
            }
        }
    }
    None
}

/// The bytes that can start a replacement of [`decode_unicode_escapes_with_profile`]:
/// a UTF-7 shift, the lead bytes of the overlong and confusable forms, and `\`.
/// Every other byte is copied as it is.
const ESCAPE_LEADS: [bool; 256] = {
    let mut table = [false; 256];
    let leads = [b'+', b'\\', 0xc0, 0xc1, 0xe0, 0xe2, 0xe3, 0xef, 0xf0];
    let mut k = 0;
    while k < leads.len() {
        table[leads[k] as usize] = true;
        k += 1;
    }
    table
};

fn decode_unicode_escapes_with_profile(
    input: &[u8],
    profile: &ByteProfile,
    mut out: Out,
) -> Option<Decoded> {
    let has_bs = profile.has(ByteClass::Backslash);
    let has_nul = profile.has(ByteClass::Nul);
    let has_high = profile.has(ByteClass::High);
    let has_plus = profile.has(ByteClass::Plus);
    if !has_bs && !has_nul && !has_high && !has_plus {
        return None;
    }

    // UTF-16 / UTF-32 NUL-interleaved ASCII (e.g. `\0\0\0<\0\0\0s\0\0\0v\0\0\0g`),
    // found per segment rather than by the share of NULs in the whole value, so
    // ASCII padding around a segment cannot switch the decoding off (#158).
    if has_nul && input.len() >= 8 {
        let mut i = 0usize;
        while i < input.len() {
            if let Some(end) = nul_interleaved_run_end(input, i) {
                let text: Vec<u8> = input[i..end].iter().copied().filter(|&b| b != 0).collect();
                out.put(input, i..end, &text);
                i = end;
            } else {
                // A run's first unit holds a NUL at its first or second
                // byte, so the next start to try is the byte before the
                // next NUL: the bytes up to it are copied as they are.
                let next = match find_byte(&input[i + 1..], 0) {
                    Some(k) => (i + k).max(i + 1),
                    None => input.len(),
                };
                if let Some(v) = out.as_mut() {
                    v.extend_from_slice(&input[i..next]);
                }
                i = next;
            }
        }
        if out.buf.is_some() {
            return out.finish();
        }
    }

    // Pre-check whether octal escape decoding (`\074\163...`) is warranted:
    // require >= 3 three-digit octal sequences so benign `\1` backrefs never decode.
    let decode_octal = has_bs && {
        let mut oct_count = 0usize;
        let mut k = 0usize;
        while k + 3 < input.len() && oct_count < 3 {
            let Some(skip) = find_byte(&input[k..input.len() - 3], b'\\') else {
                break;
            };
            k += skip;
            if matches!(input[k + 1], b'0'..=b'3')
                && matches!(input[k + 2], b'0'..=b'7')
                && matches!(input[k + 3], b'0'..=b'7')
            {
                oct_count += 1;
                k += 4;
            } else {
                k += 1;
            }
        }
        oct_count >= 3
    };

    let mut i = 0;
    while i < input.len() {
        let j = position_in(&ESCAPE_LEADS, &input[i..]).map_or(input.len(), |k| i + k);
        if let Some(v) = out.as_mut() {
            v.extend_from_slice(&input[i..j]);
        }
        i = j;
        let Some(&b) = input.get(i) else {
            break;
        };
        // RFC 2152 UTF-7 shift sequences (`+<modified-b64>-`, e.g. `+ADw-` or full
        // `+ADwAcwBjAHIAaQBwAHQAPg-...-` UTF-16BE blocks) (#161).
        if has_plus
            && b == b'+'
            && i + 3 < input.len()
            && is_b64_data_char(input[i + 1])
            && let Some((utf7_bytes, next_i)) = decode_utf7_segment(input, i)
        {
            out.put(input, i..next_i, &utf7_bytes);
            i = next_i;
            continue;
        }
        // Raw 2-byte overlong UTF-8 (`0xC0`/`0xC1` + `0x80..=0xBF` -> ASCII `0x00..=0x7F`).
        if has_high
            && (b == 0xc0 || b == 0xc1)
            && i + 1 < input.len()
            && (input[i + 1] & 0xc0) == 0x80
        {
            let cp = ((b as u32 & 0x1f) << 6) | (input[i + 1] as u32 & 0x3f);
            if (0x20..=0x7e).contains(&cp) {
                out.put(input, i..i + 2, &[cp as u8]);
                i += 2;
                continue;
            }
        }
        // Raw 4-byte overlong UTF-8 (`0xF0 0x80 0x80..0x81 0x80..0xBF` -> ASCII `0x20..=0x7E`).
        if has_high
            && b == 0xf0
            && i + 3 < input.len()
            && input[i + 1] == 0x80
            && (input[i + 2] == 0x80 || input[i + 2] == 0x81)
            && (input[i + 3] & 0xc0) == 0x80
        {
            let cp = ((input[i + 2] as u32 & 0x3f) << 6) | (input[i + 3] as u32 & 0x3f);
            if (0x20..=0x7e).contains(&cp) {
                out.put(input, i..i + 4, &[cp as u8]);
                i += 4;
                continue;
            }
        }
        // Raw 3-byte overlong UTF-8 (`0xE0 0x80..0x81 0x80..0xBF`) & fullwidth/slash confusables.
        if has_high && b >= 0xe0 && i + 2 < input.len() {
            let (b0, b1, b2) = (b, input[i + 1], input[i + 2]);
            if b0 == 0xe0 && (b1 == 0x80 || b1 == 0x81) && (b2 & 0xc0) == 0x80 {
                let cp = ((b1 as u32 & 0x3f) << 6) | (b2 as u32 & 0x3f);
                if (0x20..=0x7e).contains(&cp) {
                    out.put(input, i..i + 3, &[cp as u8]);
                    i += 3;
                    continue;
                }
            } else if matches!(b0, 0xe2 | 0xe3 | 0xef) && (b1 & 0xc0) == 0x80 && (b2 & 0xc0) == 0x80
            {
                let cp =
                    ((b0 as u32 & 0x0f) << 12) | ((b1 as u32 & 0x3f) << 6) | (b2 as u32 & 0x3f);
                if let Some(ch) = map_confusable_cp(cp) {
                    out.put(input, i..i + 3, &[ch]);
                    i += 3;
                    continue;
                }
            }
        }
        if has_bs && b == b'\\' && i + 1 < input.len() {
            match input[i + 1] {
                b'x' | b'X' if i + 3 < input.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(input[i + 2]), hex_val(input[i + 3])) {
                        out.put(input, i..i + 4, &[(hi << 4) | lo]);
                        i += 4;
                        continue;
                    }
                }
                b'u' | b'U' => {
                    if i + 2 < input.len() && input[i + 2] == b'{' {
                        let mut j = i + 3;
                        // ECMA-262 allows arbitrary leading zeros in `\u{00000061}`.
                        let mut saw_zero = false;
                        while j < input.len() && input[j] == b'0' {
                            saw_zero = true;
                            j += 1;
                        }
                        let mut cp: u32 = 0;
                        let mut digits = 0usize;
                        while j < input.len() && digits < 6 {
                            if let Some(d) = hex_val(input[j]) {
                                cp = (cp << 4) | (d as u32);
                                digits += 1;
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        if (digits > 0 || saw_zero)
                            && j < input.len()
                            && input[j] == b'}'
                            && let Some(ch) = char::from_u32(cp)
                        {
                            let mut buf = [0u8; 4];
                            out.put(input, i..j + 1, escaped_bytes(cp, ch, &mut buf));
                            i = j + 1;
                            continue;
                        }
                    } else if i + 5 < input.len()
                        && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                            hex_val(input[i + 2]),
                            hex_val(input[i + 3]),
                            hex_val(input[i + 4]),
                            hex_val(input[i + 5]),
                        )
                    {
                        let cp = ((d0 as u32) << 12)
                            | ((d1 as u32) << 8)
                            | ((d2 as u32) << 4)
                            | (d3 as u32);
                        if let Some(ch) = char::from_u32(cp) {
                            let mut buf = [0u8; 4];
                            out.put(input, i..i + 6, escaped_bytes(cp, ch, &mut buf));
                            i += 6;
                            continue;
                        }
                    }
                }
                b'0'..=b'3'
                    if decode_octal
                        && i + 3 < input.len()
                        && matches!(input[i + 2], b'0'..=b'7')
                        && matches!(input[i + 3], b'0'..=b'7') =>
                {
                    let val = ((input[i + 1] - b'0') << 6)
                        | ((input[i + 2] - b'0') << 3)
                        | (input[i + 3] - b'0');
                    out.put(input, i..i + 4, &[val]);
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(v) = out.as_mut() {
            v.push(b);
        }
        i += 1;
    }
    out.finish()
}

const B64_LUT: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => 64,
            _ => 0xff,
        };
        i += 1;
    }
    t
};

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    let v = B64_LUT[b as usize];
    if v < 64 { Some(v) } else { None }
}

#[inline]
fn is_b64_data_char(b: u8) -> bool {
    B64_LUT[b as usize] < 64
}

/// Decode one RFC 2152 UTF-7 modified-Base64 shift segment starting at `input[pos] == b'+'`.
/// Requires every decoded UTF-16BE code unit to be printable ASCII/whitespace and at least
/// one to be active syntax punctuation (`<`, `>`, `'`, `"`, `(`, `)`, `/`, `;`, `{`, `}`, `=`, `$`).
fn decode_utf7_segment(input: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    let mut j = pos + 1;
    let max_end = (pos + 1 + 256).min(input.len());
    while j < max_end && is_b64_data_char(input[j]) && !matches!(input[j], b'-' | b'_') {
        j += 1;
    }
    let b64_len = j - (pos + 1);
    if b64_len < 3 || input.get(j) != Some(&b'-') {
        return None;
    }
    let raw = decode_base64_slice_min(&input[pos + 1..j], 3)?;
    if raw.len() < 2 {
        return None;
    }
    // Truncate trailing zero-padding byte from modified Base64.
    let pairs = raw.len() / 2;
    if raw.len() % 2 == 1 && raw[raw.len() - 1] != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(pairs);
    let mut has_active_punct = false;
    for k in 0..pairs {
        let hi = raw[k * 2];
        let lo = raw[k * 2 + 1];
        if hi != 0 || !is_printable_text_byte(lo) {
            return None;
        }
        if matches!(
            lo,
            b'<' | b'>' | b'\'' | b'"' | b'(' | b')' | b'/' | b';' | b'{' | b'}' | b'=' | b'$'
        ) {
            has_active_punct = true;
        }
        out.push(lo);
    }
    if has_active_punct && !out.is_empty() {
        Some((out, j + 1))
    } else {
        None
    }
}

pub(crate) fn decode_base64_slice(src: &[u8]) -> Option<Vec<u8>> {
    decode_base64_slice_min(src, 4)
}

fn decode_base64_slice_min(src: &[u8], min_len: usize) -> Option<Vec<u8>> {
    // Strip trailing '=' padding.
    let trimmed = {
        let end = src.iter().rposition(|&b| b != b'=')?;
        &src[..=end]
    };
    if trimmed.len() < min_len || trimmed.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= trimmed.len() {
        let a = b64_val(trimmed[i])?;
        let b = b64_val(trimmed[i + 1])?;
        let c = b64_val(trimmed[i + 2])?;
        let d = b64_val(trimmed[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match trimmed.len() - i {
        0 => {}
        2 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            let c = b64_val(trimmed[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }
    Some(out)
}

#[inline]
fn is_printable_text_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\r' || b == b'\n'
}

#[inline]
fn is_binary_ctrl_byte(b: u8) -> bool {
    (b < 0x20 && b != b'\t' && b != b'\r' && b != b'\n') || b == 0x7f
}

/// Count non-ASCII bytes belonging to valid UTF-8 multibyte sequences in `buf`.
/// When `allow_trailing_partial` is true (for the 12-byte pre-check prefix), up to
/// 3 trailing bytes of a valid incomplete UTF-8 sequence at the end of `buf` are
/// also counted so a multibyte char straddling byte 12 is not falsely rejected.
fn count_valid_utf8_multibyte(buf: &[u8], allow_trailing_partial: bool) -> usize {
    let mut count = 0usize;
    let mut k = 0usize;
    while k < buf.len() {
        let b = buf[k];
        if b < 0x80 {
            k += 1;
            continue;
        }
        let seq_len = if (0xC2..=0xDF).contains(&b) {
            2
        } else if (0xE0..=0xEF).contains(&b) {
            3
        } else if (0xF0..=0xF4).contains(&b) {
            4
        } else {
            k += 1;
            continue;
        };
        if k + seq_len <= buf.len() {
            if std::str::from_utf8(&buf[k..k + seq_len]).is_ok() {
                count += seq_len;
                k += seq_len;
                continue;
            }
            k += 1;
        } else if allow_trailing_partial && buf[k + 1..].iter().all(|&c| (0x80..=0xBF).contains(&c))
        {
            count += buf.len() - k;
            break;
        } else {
            break;
        }
    }
    count
}

fn decode_base64_text(src: &[u8]) -> Option<Vec<u8>> {
    let end = src.iter().rposition(|&b| b != b'=')?;
    let trimmed = &src[..=end];
    if trimmed.len() < 4 || trimmed.len() % 4 == 1 {
        return None;
    }
    // Zero-allocation pre-check on the first 4 groups (12 decoded bytes):
    // rejects binary/random tokens, UUIDs, and hashes without allocating,
    // while accepting UTF-16LE/BE NUL-interleaved ASCII (`PowerShell -enc`),
    // valid UTF-8 multibyte text, and payloads with a lone control/NUL byte (#161).
    let mut stack = [0u8; 12];
    let mut stack_len = 0usize;
    let mut printable = 0usize;
    let mut nuls = 0usize;
    let mut non_nul_ctrl = 0usize;
    let mut i = 0usize;
    let pre_limit = trimmed.len().min(16);
    while i + 4 <= pre_limit {
        let a = b64_val(trimmed[i])?;
        let b = b64_val(trimmed[i + 1])?;
        let c = b64_val(trimmed[i + 2])?;
        let d = b64_val(trimmed[i + 3])?;
        let bytes = [(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d];
        for b0 in bytes {
            if b0 == 0 {
                nuls += 1;
            } else if is_binary_ctrl_byte(b0) {
                non_nul_ctrl += 1;
            } else if is_printable_text_byte(b0) {
                printable += 1;
            }
            stack[stack_len] = b0;
            stack_len += 1;
        }
        i += 4;
        // The check below is certain to reject once a byte is neither NUL
        // nor printable (so not UTF-16) and two control bytes or two NULs
        // are seen: stop decoding the prefix early. (Other non-printable
        // bytes may still count as UTF-8 text, so they decide nothing yet.)
        let not_text = stack_len - nuls - printable;
        if not_text > 0 && (non_nul_ctrl > 1 || nuls > 1) {
            return None;
        }
    }
    let looks_utf16 =
        nuls >= 4 && non_nul_ctrl == 0 && printable >= 4 && nuls + printable == stack_len;
    let pre_utf8 = if printable < stack_len && !looks_utf16 {
        count_valid_utf8_multibyte(&stack[..stack_len], true)
    } else {
        0
    };
    if !looks_utf16 && (non_nul_ctrl > 1 || nuls > 1 || printable + pre_utf8 + 2 < stack_len) {
        return None;
    }

    let total_cap = (trimmed.len() * 3) / 4;
    let mut out = Vec::with_capacity(total_cap);
    out.extend_from_slice(&stack[..stack_len]);
    let max_ctrl = (total_cap / 20).max(1);
    while i + 4 <= trimmed.len() {
        let a = b64_val(trimmed[i])?;
        let b = b64_val(trimmed[i + 1])?;
        let c = b64_val(trimmed[i + 2])?;
        let d = b64_val(trimmed[i + 3])?;
        for b0 in [(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d] {
            if b0 == 0 {
                nuls += 1;
            } else if is_binary_ctrl_byte(b0) {
                non_nul_ctrl += 1;
                if non_nul_ctrl > max_ctrl {
                    return None;
                }
            } else if is_printable_text_byte(b0) {
                printable += 1;
            }
            if !looks_utf16 && nuls + non_nul_ctrl > max_ctrl {
                return None;
            }
            out.push(b0);
        }
        i += 4;
    }
    match trimmed.len() - i {
        0 => {}
        2 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            let b0 = (a << 2) | (b >> 4);
            if b0 == 0 {
                nuls += 1;
            } else if is_binary_ctrl_byte(b0) {
                non_nul_ctrl += 1;
            } else if is_printable_text_byte(b0) {
                printable += 1;
            }
            out.push(b0);
        }
        3 => {
            let a = b64_val(trimmed[i])?;
            let b = b64_val(trimmed[i + 1])?;
            let c = b64_val(trimmed[i + 2])?;
            for b0 in [(a << 2) | (b >> 4), (b << 4) | (c >> 2)] {
                if b0 == 0 {
                    nuls += 1;
                } else if is_binary_ctrl_byte(b0) {
                    non_nul_ctrl += 1;
                } else if is_printable_text_byte(b0) {
                    printable += 1;
                }
                out.push(b0);
            }
        }
        _ => return None,
    }

    if out.is_empty() {
        return None;
    }
    // UTF-16LE / UTF-16BE NUL-interleaved ASCII inside Base64 -> strip NULs.
    let non_nuls = out.len() - nuls;
    if looks_utf16
        && non_nuls >= 4
        && non_nul_ctrl == 0
        && nuls * 10 >= out.len() * 4
        && printable * 20 >= non_nuls * 17
    {
        return Some(out.into_iter().filter(|&b| b != 0).collect());
    }
    let total_ctrl = nuls + non_nul_ctrl;
    let utf8_extra = if printable < out.len() {
        count_valid_utf8_multibyte(&out, false)
    } else {
        0
    };
    if total_ctrl <= max_ctrl
        && (printable + utf8_extra) * 20 >= out.len() * 18
        && (out.len() >= 12 || total_ctrl == 0)
    {
        if total_ctrl > 0 {
            // Strip stray control/NUL padding so analysers see clean payload text.
            return Some(
                out.into_iter()
                    .filter(|&b| b != 0 && !is_binary_ctrl_byte(b))
                    .collect(),
            );
        }
        Some(out)
    } else {
        None
    }
}

/// Try decoding a maximal Base64 run directly; if that fails and the run
/// contains path/token delimiters (`/`, `-`, `_`), split on those delimiters
/// so `/api/<b64>`, `tok-<b64>`, and multi-segment paths all decode in O(N) (#161).
fn decode_b64_run_or_subruns(run: &[u8], min_run: usize) -> Option<Vec<u8>> {
    if let Some(dec) = decode_base64_text(run) {
        return Some(dec);
    }
    if !run.iter().any(|&b| matches!(b, b'/' | b'-' | b'_')) {
        return None;
    }
    let mut out: Option<Vec<u8>> = None;
    let mut pos = 0usize;
    let mut front_tail_probes = 0usize;
    // Track up to 4 most recent delimiter positions (run offset, out len) so if
    // a deeply prefixed path (`/a/b/c/d/e/f/<b64-with-slash>`) leaves an
    // undecoded suffix after the first 4 delimiters, we can still decode the
    // contiguous suffix without losing earlier decoded segments.
    let mut tail_ring: [(usize, usize); 4] = [(0, 0); 4];
    let mut tail_ring_len = 0usize;
    let mut had_undecoded_tail = false;
    while pos < run.len() {
        if matches!(run[pos], b'/' | b'-' | b'_') {
            if let Some(v) = out.as_mut() {
                v.push(run[pos]);
            }
            pos += 1;
            continue;
        }
        let seg_start = pos;
        while pos < run.len() && !matches!(run[pos], b'/' | b'-' | b'_') {
            pos += 1;
        }
        let seg = &run[seg_start..pos];
        let has_more_delims = pos < run.len();
        if seg_start > 0 && has_more_delims {
            let out_len_here = out.as_ref().map_or(seg_start, Vec::len);
            if front_tail_probes < 4 {
                front_tail_probes += 1;
                let tail = &run[seg_start..];
                if tail.len() >= min_run
                    && let Some(dec) = decode_base64_text(tail)
                {
                    ensure_out(&mut out, run, seg_start).extend_from_slice(&dec);
                    return out;
                }
            } else {
                if tail_ring_len < 4 {
                    tail_ring[tail_ring_len] = (seg_start, out_len_here);
                    tail_ring_len += 1;
                } else {
                    tail_ring.rotate_left(1);
                    tail_ring[3] = (seg_start, out_len_here);
                }
            }
        }
        if seg.len() >= min_run
            && let Some(dec) = decode_base64_text(seg)
        {
            ensure_out(&mut out, run, seg_start).extend_from_slice(&dec);
            had_undecoded_tail = false;
            continue;
        }
        had_undecoded_tail = true;
        if let Some(v) = out.as_mut() {
            v.extend_from_slice(seg);
        }
    }
    if had_undecoded_tail && tail_ring_len > 0 {
        for &(start, out_len_here) in tail_ring[..tail_ring_len].iter().rev() {
            let tail = &run[start..];
            if tail.len() >= min_run
                && let Some(dec) = decode_base64_text(tail)
            {
                if let Some(v) = out.as_mut() {
                    v.truncate(out_len_here);
                    v.extend_from_slice(&dec);
                } else {
                    ensure_out(&mut out, run, start).extend_from_slice(&dec);
                }
                return out;
            }
        }
    }
    out
}

/// Fold MIME-wrapped Base64 (`\r`/`\n` line breaks inside Base64 lines) when
/// no single contiguous run decoded (#161).
fn decode_mime_wrapped_base64(input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    if !input.contains(&b'\n') || input.len() < min_run || input.len() > 64 * 1024 {
        return None;
    }
    let mut folded = Vec::with_capacity(input.len());
    let mut lines = 0usize;
    for line in input.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.iter().all(|&b| is_b64_data_char(b) || b == b'=') {
            return None;
        }
        lines += 1;
        folded.extend_from_slice(trimmed);
    }
    if lines >= 2 && folded.len() >= min_run {
        decode_base64_text(&folded)
    } else {
        None
    }
}

fn decode_base64_runs(input: &[u8], min_run: usize, mut out: Out) -> Option<Decoded> {
    if input.len() < min_run || min_run == 0 {
        return None;
    }
    let mut i = 0usize;
    // A run of `min_run` bytes, its padding among them, has at least this
    // many data characters, so it covers one of every such stride of bytes.
    let stride = min_run.saturating_sub(2).max(1);
    // Bytes of `input` already in the output.
    let mut copied = 0usize;

    // Scan Base64 runs where `=` is ONLY allowed as 1–2 trailing padding bytes
    // (never gluing `data=` onto a following Base64 value, #161).
    while i + stride <= input.len() {
        let probe = i + stride - 1;
        if !is_b64_data_char(input[probe]) {
            i = probe + 1;
            continue;
        }
        let mut start = probe;
        while start > i && is_b64_data_char(input[start - 1]) {
            start -= 1;
        }
        i = probe + 1;
        while i < input.len() && is_b64_data_char(input[i]) {
            i += 1;
        }
        // Consume up to 2 trailing `=` padding characters belonging to this run.
        let mut pad = 0usize;
        while i < input.len() && input[i] == b'=' && pad < 2 {
            i += 1;
            pad += 1;
        }
        let run = &input[start..i];
        if run.len() >= min_run
            && let Some(decoded) = decode_b64_run_or_subruns(run, min_run)
        {
            if let Some(v) = out.as_mut() {
                v.extend_from_slice(&input[copied..start]);
            }
            out.put(input, start..i, &decoded);
            copied = i;
        }
    }
    if let Some(v) = out.as_mut() {
        v.extend_from_slice(&input[copied..]);
        return out.finish();
    }
    // The folded lines decode as one value: one splice for all of it.
    let bytes = decode_mime_wrapped_base64(input, min_run)?;
    let splices = vec![Splice {
        src_start: 0,
        src_end: input.len(),
        dst_start: 0,
        dst_end: bytes.len(),
    }];
    Some(Decoded {
        bytes,
        splices,
        overflow: false,
    })
}

fn decode_hex_text(run: &[u8], has_prefix: bool) -> Option<Vec<u8>> {
    // Zero-allocation pre-check on the first 12 decoded bytes (24 hex chars).
    let mut stack = [0u8; 12];
    let mut stack_len = 0usize;
    let mut printable = 0usize;
    let mut alpha = 0usize;
    let mut k = 0usize;
    let pre_limit = run.len().min(24);
    while k < pre_limit {
        let byte = (hex_val(run[k])? << 4) | hex_val(run[k + 1])?;
        if is_binary_ctrl_byte(byte) {
            return None;
        }
        printable += usize::from(is_printable_text_byte(byte));
        alpha += usize::from(byte.is_ascii_alphabetic());
        stack[stack_len] = byte;
        stack_len += 1;
        k += 2;
    }
    let mut out = Vec::with_capacity(run.len() / 2);
    out.extend_from_slice(&stack[..stack_len]);
    while k < run.len() {
        let byte = (hex_val(run[k])? << 4) | hex_val(run[k + 1])?;
        if is_binary_ctrl_byte(byte) {
            return None;
        }
        printable += usize::from(is_printable_text_byte(byte));
        alpha += usize::from(byte.is_ascii_alphabetic());
        out.push(byte);
        k += 2;
    }
    if !out.is_empty()
        && printable * 20 >= out.len() * 19
        && (has_prefix || alpha >= 3 || holds_encoding(&out))
    {
        Some(out)
    } else {
        None
    }
}

/// Whether `text` is itself encoded: a character reference, a numeric escape
/// or a percent triplet, which need hold no letter of their own (#161).
/// Plain digits are not, so a decimal number is not read as hex.
fn holds_encoding(text: &[u8]) -> bool {
    text.windows(2)
        .any(|w| w == b"&#" || (w[0] == b'\\' && w[1].is_ascii_digit()))
        || text
            .windows(3)
            .any(|w| w[0] == b'%' && is_hex(w[1]) && is_hex(w[2]))
}

#[inline]
fn is_hex(b: u8) -> bool {
    HEX_LUT[b as usize] != 0xff
}

/// Exact check for whether a maximal hex run at `start` had an unconsumed `0x`/`0X` prefix
/// under the left-to-right greedy scanner.
fn hex_run_has_prefix(input: &[u8], start: usize) -> bool {
    if start < 2 || input[start - 2] != b'0' || (input[start - 1] | 0x20) != b'x' {
        return false;
    }
    let mut p = start - 2;
    let mut consumed = false;
    while p > 0 {
        if is_hex(input[p - 1]) {
            return false;
        }
        if p >= 2 && input[p - 2] == b'0' && (input[p - 1] | 0x20) == b'x' {
            consumed = !consumed;
            p -= 2;
        } else {
            break;
        }
    }
    !consumed
}

/// Decode runs of >= 8 whitespace-separated 2-digit hex pairs (`3c 73 63 72 ...`) (#161).
fn decode_spaced_hex_runs(input: &[u8], mut out: Out) -> Option<Decoded> {
    if input.len() < 23 || !input.contains(&b' ') {
        return None;
    }
    let mut i = 0usize;
    while i < input.len() {
        // A run's first pair is followed by a space: skip to the next such.
        let next = input
            .get(i + 2..)
            .and_then(|rest| find_byte(rest, b' '))
            .map_or(input.len(), |k| i + k);
        if let Some(v) = out.as_mut() {
            v.extend_from_slice(&input[i..next]);
        }
        i = next;
        if i >= input.len() {
            break;
        }
        if i + 2 < input.len()
            && is_hex(input[i])
            && is_hex(input[i + 1])
            && input[i + 2] == b' '
            && (i == 0 || !is_hex(input[i - 1]))
        {
            let run_start = i;
            let mut decoded = Vec::new();
            let mut printable = 0usize;
            let mut alpha = 0usize;
            let mut bad = false;
            let mut j = i;
            while j + 1 < input.len() && is_hex(input[j]) && is_hex(input[j + 1]) {
                let next_ok = j + 2 == input.len() || input[j + 2] == b' ';
                if !next_ok {
                    break;
                }
                let byte = (HEX_LUT[input[j] as usize] << 4) | HEX_LUT[input[j + 1] as usize];
                if is_binary_ctrl_byte(byte) {
                    bad = true;
                    break;
                }
                printable += usize::from(is_printable_text_byte(byte));
                alpha += usize::from(byte.is_ascii_alphabetic());
                decoded.push(byte);
                j += 2;
                if j < input.len() && input[j] == b' ' {
                    j += 1;
                }
            }
            if !bad
                && decoded.len() >= 8
                && printable * 20 >= decoded.len() * 19
                && (alpha >= 3 || holds_encoding(&decoded))
            {
                out.put(input, run_start..j, &decoded);
                i = j;
                continue;
            }
            // Advance past the rejected run (and any bad binary hex pair) so
            // repeated non-matching hex pairs cannot trigger O(N^2) rescanning.
            if bad && j + 1 < input.len() {
                j += 2;
                if j < input.len() && input[j] == b' ' {
                    j += 1;
                }
            }
            if j > run_start {
                if let Some(v) = out.as_mut() {
                    v.extend_from_slice(&input[run_start..j]);
                }
                i = j;
                continue;
            }
        }
        if let Some(v) = out.as_mut() {
            v.push(input[i]);
        }
        i += 1;
    }
    out.finish()
}

fn decode_hex_runs(input: &[u8], min_run: usize, mut out: Out) -> Option<Decoded> {
    if input.len() < min_run || min_run == 0 {
        return None;
    }
    let mut i = 0usize;

    // Stride-skipping fast scan while nothing has decoded yet.
    // Invariant: i == 0 || !is_hex(input[i - 1]).
    while i + min_run <= input.len() {
        let probe = i + min_run - 1;
        if !is_hex(input[probe]) {
            i = probe + 1;
            continue;
        }
        let mut start = probe;
        while start > i && is_hex(input[start - 1]) {
            start -= 1;
        }
        let mut end = probe + 1;
        while end < input.len() && is_hex(input[end]) {
            end += 1;
        }
        let run = &input[start..end];
        if run.len() >= min_run && run.len().is_multiple_of(2) {
            let prefix = hex_run_has_prefix(input, start);
            if let Some(decoded) = decode_hex_text(run, prefix) {
                let copy_until = if prefix { start - 2 } else { start };
                out.put(input, copy_until..end, &decoded);
                i = end;
                break;
            }
        }
        i = end + 1;
    }

    if out.buf.is_none() {
        return decode_spaced_hex_runs(input, out);
    }
    while i < input.len() {
        let prefix = i + 2 < input.len()
            && input[i] == b'0'
            && (input[i + 1] == b'x' || input[i + 1] == b'X');
        let start = if prefix { i + 2 } else { i };
        if start < input.len() && is_hex(input[start]) {
            let mut j = start;
            while j < input.len() && is_hex(input[j]) {
                j += 1;
            }
            let run = &input[start..j];
            if run.len() >= min_run
                && run.len().is_multiple_of(2)
                && let Some(decoded) = decode_hex_text(run, prefix)
            {
                out.put(input, i..j, &decoded);
                i = j;
                continue;
            }
            if let Some(v) = out.as_mut() {
                v.extend_from_slice(&input[i..j]);
            }
            i = j;
        } else {
            if let Some(v) = out.as_mut() {
                v.push(input[i]);
            }
            i += 1;
        }
    }
    out.finish()
}
