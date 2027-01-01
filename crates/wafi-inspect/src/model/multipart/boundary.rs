//! The boundary: read from the Content-Type as v3 does, and the salvage of
//! candidate boundaries from every Content-Type header and the body.

use super::parser::is_space;
use super::salvage::{
    SalvageBudget, decode_lenient_ext_value, is_lenient_delimiter, salvage_lines, trim_ascii_slice,
};
use super::{Multipart, MultipartFlags};

/// `count_boundary_params`: occurrences of `boundary` (any case) with an `=`
/// somewhere after them.
fn boundary_params(s: &str) -> usize {
    let lower = s.to_ascii_lowercase();
    lower
        .match_indices("boundary")
        .filter(|(i, _)| lower[i + 8..].contains('='))
        .count()
}

/// RFC 2046's boundary characters, as v3 checks them: a space, not last.
fn boundary_characters_valid(b: &str) -> bool {
    let bytes = b.as_bytes();
    bytes.iter().enumerate().all(|(i, &c)| {
        c.is_ascii_alphanumeric()
            || b"'()+_,-./:=?".contains(&c)
            || (c == b' ' && i + 1 < bytes.len())
    })
}

/// `gap` past a leading `; charset=token` parameter.
fn after_charset(gap: &str) -> Option<&str> {
    let rest = gap.trim_start_matches([' ', '\t']).strip_prefix(';')?;
    let rest = rest.trim_start_matches([' ', '\t']);
    let (name, value) = rest.split_at_checked("charset=".len())?;
    if !name.eq_ignore_ascii_case("charset=") {
        return None;
    }
    let end = value.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.:".contains(c)))?;
    (end > 0).then(|| &value[end..])
}

/// The boundary, from the Content-Type, with v3's checks and flags.
pub(super) fn boundary(ct: &str, flags: &mut MultipartFlags) -> Result<String, String> {
    const MIME: &str = "multipart/form-data";
    if ct.len() > 1024 {
        return Err("Multipart: Invalid boundary in C-T (length).".into());
    }
    if !ct
        .as_bytes()
        .get(..MIME.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(MIME.as_bytes()))
    {
        return Err("Multipart: Invalid MIME type.".into());
    }
    if boundary_params(ct) > 1 {
        return Err("Multipart: Multiple boundary parameters in C-T.".into());
    }
    let Some(at) = ct.find("boundary") else {
        return Err(if boundary_params(ct) > 0 {
            "Multipart: Invalid boundary in C-T (case sensitivity).".into()
        } else {
            "Multipart: Boundary not found in C-T.".into()
        });
    };
    if at < MIME.len() {
        return Err("Multipart: Invalid boundary in C-T (malformed).".into());
    }
    // Only whitespace and one `;` between the media type and the parameter,
    // after at most one `charset` with a token value (Apache HttpClient writes
    // it first): every reader takes the same boundary from such a header, and
    // a `boundary` inside the value is refused above.
    let gap = &ct[MIME.len()..at];
    let mut semicolon = false;
    for c in after_charset(gap).unwrap_or(gap).bytes() {
        match c {
            b';' if !semicolon => semicolon = true,
            c if is_space(c) => {}
            _ => return Err("Multipart: Invalid boundary in C-T (malformed).".into()),
        }
    }
    if !semicolon {
        flags.missing_semicolon = true;
    }
    let after = at + "boundary".len();
    let Some(eq) = ct[after..].find('=') else {
        return Err("Multipart: Invalid boundary in C-T (malformed).".into());
    };
    for c in ct[after..after + eq].bytes() {
        if is_space(c) {
            flags.boundary_whitespace = true;
        } else {
            return Err("Multipart: Invalid boundary in C-T (parameter name).".into());
        }
    }
    let value = &ct[after + eq + 1..];
    if value.bytes().next().is_some_and(is_space) {
        flags.boundary_whitespace = true;
    }
    let mut b = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        flags.boundary_quoted = true;
        &value[1..value.len() - 1]
    } else if value.starts_with('"') || value.ends_with('"') {
        return Err("Multipart: Invalid boundary in C-T (quote).".into());
    } else {
        value
    };
    if boundary_params(b) != 0 {
        return Err("Multipart: Invalid boundary in C-T (content).".into());
    }
    if !boundary_characters_valid(b) {
        // A parameter after an unquoted boundary (`boundary=x; charset=utf-8`).
        // Never truncate an already-quoted boundary at `;` (`boundary="real;x"`),
        // because RFC 9110 parsers treat `;` inside quotes as part of the
        // boundary; returning `Err` sets `REQBODY_ERROR` and invokes
        // `salvage_on_ct_headers` to inspect both `"real;x"` and `"real"`.
        if !flags.boundary_quoted {
            if let Some(semicolon) = b.find(';') {
                b = &b[..semicolon];
            }
        }
        if !boundary_characters_valid(b) {
            return Err("Multipart: Invalid boundary in C-T (characters).".into());
        }
    }
    // Unquoted, only letters, digits, `+`, `_`, `-` and `.` are safe: a
    // backend that ends an unquoted value at a tspecial or a blank, or that
    // strips single quotes, uses another boundary (GHSA-28fm-c3cp-5cjf)
    if !flags.boundary_quoted
        && !b
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+_-.".contains(&c))
    {
        flags.invalid_quoting = true;
    }
    if b.is_empty() {
        return Err("Multipart: Invalid boundary in C-T (empty).".into());
    }
    Ok(b.to_string())
}

/// Leniently extract candidate boundaries from one or more `Content-Type`
/// headers that actually occur in `body` (skipping `skip` when already parsed
/// strictly) and salvage their parts for inspection while keeping `mp.flags.fatal`
/// and `mp.error` untouched.
pub(super) fn salvage_on_ct_headers<S: AsRef<str>>(
    content_types: &[S],
    skip: Option<&str>,
    body: &[u8],
    mp: &mut Multipart,
) {
    if body.is_empty() || content_types.is_empty() {
        return;
    }
    let candidates = salvage_boundaries_from_headers(content_types, skip, body);
    if candidates.is_empty() {
        return;
    }
    // Give each candidate boundary (capped at 4) its own fresh budget so
    // decoy stubs under an earlier candidate cannot starve a later candidate.
    for candidate in candidates {
        let mut budget = SalvageBudget::new(body.len());
        salvage_lines(candidate.as_bytes(), body, 0, None, mp, &mut budget, false);
    }
}

/// True iff `body` contains a line-level non-closing part delimiter
/// `--<boundary>` (start-of-body or immediately after `\n`, optional trailing
/// LWSP, NOT closing `--<boundary>--`). Used to filter candidate boundaries so
/// short prefix tokens and closing-only preamble decoys (`--d--`) cannot evict
/// real boundaries.
fn body_has_delimiter(body: &[u8], boundary: &[u8]) -> bool {
    let delimiter = [b"--", boundary].concat();
    let finder = wafi_common::find::Finder::new(&delimiter);
    let mut pos = 0;
    while let Some(rel) = finder.find(&body[pos..]) {
        let idx = pos + rel;
        let at_line_start = idx == 0 || body[idx - 1] == b'\n';
        if at_line_start {
            let line_end =
                wafi_common::find::byte(b'\n', &body[idx..]).map_or(body.len(), |r| idx + r);
            let content = body[idx..line_end]
                .strip_suffix(b"\r")
                .unwrap_or(&body[idx..line_end]);
            if is_lenient_delimiter(content, boundary, false) == Some(false) {
                return true;
            }
        }
        pos = idx + 1;
    }
    false
}

struct BoundaryPass {
    direct: Vec<String>,
    quoted: Vec<String>,
    lowercase: Vec<String>,
    plain_sections: [Option<Vec<u8>>; 64],
    ext_sections: [Option<Vec<u8>>; 64],
}

impl BoundaryPass {
    fn new() -> Self {
        Self {
            direct: Vec::new(),
            quoted: Vec::new(),
            lowercase: Vec::new(),
            plain_sections: std::array::from_fn(|_| None),
            ext_sections: std::array::from_fn(|_| None),
        }
    }

    fn assemble_rfc2231(&self, out: &mut Vec<String>) {
        // Assemble contiguous RFC 2231 `boundary*0`, `boundary*1`, ... stopping
        // at the first missing index (RFC 2231 §3 / Go `mime.ParseMediaType`),
        // trying plain-preferred first and ext-preferred second if they differ.
        for prefer_plain in [true, false] {
            let mut assembled = Vec::new();
            for idx in 0..64 {
                let chosen = if prefer_plain {
                    self.plain_sections[idx]
                        .as_deref()
                        .map(|raw| (false, raw))
                        .or_else(|| self.ext_sections[idx].as_deref().map(|raw| (true, raw)))
                } else {
                    self.ext_sections[idx]
                        .as_deref()
                        .map(|raw| (true, raw))
                        .or_else(|| self.plain_sections[idx].as_deref().map(|raw| (false, raw)))
                };
                let Some((is_ext, raw)) = chosen else {
                    break;
                };
                if is_ext {
                    if idx == 0 {
                        assembled.extend_from_slice(&decode_lenient_ext_value(raw));
                    } else {
                        assembled.extend_from_slice(&wafi_common::percent::decode(raw));
                    }
                } else {
                    assembled.extend_from_slice(raw);
                }
                if assembled.len() > 256 {
                    break;
                }
            }
            let clean = trim_ascii_slice(&assembled);
            if !clean.is_empty() && clean.len() <= 256 {
                let s = crate::bytes::text(clean);
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
}

/// Extract up to 4 deduplicated candidate boundary tokens from one or more
/// `Content-Type` headers that actually occur in `body` (`--<candidate>`),
/// skipping `skip` if already parsed strictly. Each header is scanned
/// independently in both semicolon-only and comma+semicolon passes so unclosed
/// quotes, comma-folded headers, and Tomcat comma-separated RFC 2231 sections
/// never evict first/last boundaries or corrupt section slots, and candidates
/// are filtered against `body` before applying the 4-candidate cap.
fn is_multipart_ct_prefix(ct: &str) -> bool {
    ct.trim_start()
        .as_bytes()
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"multipart/"))
}

fn salvage_boundaries_from_headers<S: AsRef<str>>(
    content_types: &[S],
    skip: Option<&str>,
    body: &[u8],
) -> Vec<String> {
    // Bound header scanning while prioritizing `multipart/...` declarations
    // ahead of non-multipart headers (e.g. `text/plain` decoys) and keeping
    // both leading (first-wins) and trailing (last-wins) headers.
    let mut mp_indices: Vec<usize> = Vec::new();
    let mut other_indices: Vec<usize> = Vec::new();
    for (idx, ct) in content_types.iter().enumerate() {
        if is_multipart_ct_prefix(ct.as_ref()) {
            mp_indices.push(idx);
        } else {
            other_indices.push(idx);
        }
    }
    let select_ends = |indices: &[usize], cap: usize, out: &mut Vec<usize>| {
        if cap == 0 || indices.is_empty() {
            return;
        }
        if indices.len() <= cap {
            out.extend_from_slice(indices);
        } else {
            let head = cap / 2;
            let tail = cap - head;
            out.extend_from_slice(&indices[..head]);
            out.extend_from_slice(&indices[indices.len() - tail..]);
        }
    };
    let mut header_indices: Vec<usize> = Vec::with_capacity(content_types.len().min(32));
    select_ends(&mp_indices, 32, &mut header_indices);
    let rem = 32usize.saturating_sub(header_indices.len());
    select_ends(&other_indices, rem, &mut header_indices);

    struct HeaderBoundaryPasses {
        is_multipart: bool,
        semi: BoundaryPass,
        comma: BoundaryPass,
        qb_semi: BoundaryPass,
        qb_comma: BoundaryPass,
    }

    const MAX_CT_SCAN_BYTES: usize = 64 * 1024;
    const CT_HEAD_TAIL_BYTES: usize = 32 * 1024;

    let mut passes: Vec<HeaderBoundaryPasses> = Vec::with_capacity(header_indices.len());
    for idx in header_indices {
        let ct = content_types[idx].as_ref();
        let is_multipart = is_multipart_ct_prefix(ct);
        let raw_bytes = ct.as_bytes();
        // Scan up to 64 KiB directly (covering HTTP/1.1 16 KiB and HTTP/2 64 KiB
        // header limits); if a header exceeds 64 KiB, scan both the leading
        // 32 KiB (first-wins) and trailing 32 KiB (last-wins) so large earlier
        // padding parameters can never truncate away a trailing `boundary=`.
        let slices: [&[u8]; 2] = if raw_bytes.len() <= MAX_CT_SCAN_BYTES {
            [raw_bytes, &[]]
        } else {
            let tail_start = raw_bytes.len() - CT_HEAD_TAIL_BYTES;
            [&raw_bytes[..CT_HEAD_TAIL_BYTES], &raw_bytes[tail_start..]]
        };

        let mut semi_pass = BoundaryPass::new();
        let mut comma_pass = BoundaryPass::new();
        let mut qb_semi = BoundaryPass::new();
        let mut qb_comma = BoundaryPass::new();

        for bytes in slices {
            if bytes.is_empty() {
                continue;
            }
            collect_boundary_params(
                bytes,
                false,
                false,
                &mut semi_pass.direct,
                &mut semi_pass.lowercase,
                &mut semi_pass.plain_sections,
                &mut semi_pass.ext_sections,
            );
            collect_boundary_params(
                bytes,
                true,
                false,
                &mut comma_pass.direct,
                &mut comma_pass.lowercase,
                &mut comma_pass.plain_sections,
                &mut comma_pass.ext_sections,
            );
            if bytes.contains(&b'\'') {
                collect_boundary_params(
                    bytes,
                    false,
                    true,
                    &mut semi_pass.direct,
                    &mut semi_pass.lowercase,
                    &mut semi_pass.plain_sections,
                    &mut semi_pass.ext_sections,
                );
                collect_boundary_params(
                    bytes,
                    true,
                    true,
                    &mut comma_pass.direct,
                    &mut comma_pass.lowercase,
                    &mut comma_pass.plain_sections,
                    &mut comma_pass.ext_sections,
                );
            }
            if bytes.contains(&b'"') || bytes.contains(&b'\'') {
                collect_boundary_params_quote_blind(
                    bytes,
                    false,
                    &mut qb_semi.direct,
                    &mut qb_semi.quoted,
                    &mut qb_semi.lowercase,
                    &mut qb_semi.plain_sections,
                    &mut qb_semi.ext_sections,
                );
                collect_boundary_params_quote_blind(
                    bytes,
                    true,
                    &mut qb_comma.direct,
                    &mut qb_comma.quoted,
                    &mut qb_comma.lowercase,
                    &mut qb_comma.plain_sections,
                    &mut qb_comma.ext_sections,
                );
            }
        }

        passes.push(HeaderBoundaryPasses {
            is_multipart,
            semi: semi_pass,
            comma: comma_pass,
            qb_semi,
            qb_comma,
        });
    }

    const MAX_PROBES_PER_BUCKET: usize = 32;
    struct ProbeBuckets {
        first: Vec<String>,
        last: Vec<String>,
        lowercase: Vec<String>,
        rfc2231: Vec<String>,
        other: Vec<String>,
    }
    let mut buckets = ProbeBuckets {
        first: Vec::new(),
        last: Vec::new(),
        lowercase: Vec::new(),
        rfc2231: Vec::new(),
        other: Vec::new(),
    };
    let push_bucket = |bucket: &mut Vec<String>, cand: &str| {
        if skip == Some(cand) {
            return;
        }
        if bucket.len() < MAX_PROBES_PER_BUCKET && !bucket.iter().any(|existing| existing == cand) {
            bucket.push(cand.to_string());
        }
    };

    let (mp_passes, other_passes): (Vec<&HeaderBoundaryPasses>, Vec<&HeaderBoundaryPasses>) =
        passes.iter().partition(|p| p.is_multipart);

    let collect_group = |group: &[&HeaderBoundaryPasses], buckets: &mut ProbeBuckets| {
        if group.is_empty() {
            return;
        }
        // 1. First-wins across headers (quote-aware, quote-blind, shadowed-only
        //    direct & quoted) and exact-lowercase `boundary=` for PHP parity.
        if let Some(first) = group.iter().find_map(|p| p.semi.direct.first()) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| p.comma.direct.first()) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| p.qb_semi.direct.first()) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| p.qb_comma.direct.first()) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| p.qb_semi.quoted.first()) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| p.qb_comma.quoted.first()) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group
            .iter()
            .find_map(|p| p.qb_semi.direct.iter().find(|c| !p.semi.direct.contains(c)))
        {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| {
            p.qb_comma
                .direct
                .iter()
                .find(|c| !p.comma.direct.contains(c))
        }) {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group
            .iter()
            .find_map(|p| p.qb_semi.quoted.iter().find(|c| !p.semi.direct.contains(c)))
        {
            push_bucket(&mut buckets.first, first);
        }
        if let Some(first) = group.iter().find_map(|p| {
            p.qb_comma
                .quoted
                .iter()
                .find(|c| !p.comma.direct.contains(c))
        }) {
            push_bucket(&mut buckets.first, first);
        }
        for first in [
            group.iter().find_map(|p| p.semi.lowercase.first()),
            group.iter().find_map(|p| p.comma.lowercase.first()),
            group.iter().find_map(|p| p.qb_semi.lowercase.first()),
            group.iter().find_map(|p| p.qb_comma.lowercase.first()),
        ]
        .into_iter()
        .flatten()
        {
            push_bucket(&mut buckets.lowercase, first);
        }

        // 2. Last-wins across headers (quote-aware, quote-blind, shadowed-only
        //    direct & quoted, and exact-lowercase `boundary=`).
        if let Some(last) = group.iter().rev().find_map(|p| p.semi.direct.last()) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| p.comma.direct.last()) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| p.qb_semi.direct.last()) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| p.qb_comma.direct.last()) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| p.qb_semi.quoted.last()) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| p.qb_comma.quoted.last()) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| {
            p.qb_semi
                .direct
                .iter()
                .rev()
                .find(|c| !p.semi.direct.contains(c))
        }) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| {
            p.qb_comma
                .direct
                .iter()
                .rev()
                .find(|c| !p.comma.direct.contains(c))
        }) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| {
            p.qb_semi
                .quoted
                .iter()
                .rev()
                .find(|c| !p.semi.direct.contains(c))
        }) {
            push_bucket(&mut buckets.last, last);
        }
        if let Some(last) = group.iter().rev().find_map(|p| {
            p.qb_comma
                .quoted
                .iter()
                .rev()
                .find(|c| !p.comma.direct.contains(c))
        }) {
            push_bucket(&mut buckets.last, last);
        }
        for last in [
            group.iter().rev().find_map(|p| p.semi.lowercase.last()),
            group.iter().rev().find_map(|p| p.comma.lowercase.last()),
            group.iter().rev().find_map(|p| p.qb_semi.lowercase.last()),
            group.iter().rev().find_map(|p| p.qb_comma.lowercase.last()),
        ]
        .into_iter()
        .flatten()
        {
            push_bucket(&mut buckets.lowercase, last);
        }

        // 3. RFC 2231 assembled boundaries (first and last headers prioritized
        //    ahead of per-header decoys so multi-header floods cannot starve them).
        let mut rfc2231 = Vec::new();
        let assemble_all = |p: &HeaderBoundaryPasses, out: &mut Vec<String>| {
            p.semi.assemble_rfc2231(out);
            p.comma.assemble_rfc2231(out);
            p.qb_semi.assemble_rfc2231(out);
            p.qb_comma.assemble_rfc2231(out);
        };
        if let Some(p) = group.first() {
            assemble_all(p, &mut rfc2231);
        }
        if group.len() > 1 {
            if let Some(p) = group.last() {
                assemble_all(p, &mut rfc2231);
            }
        }
        for p in group.iter().skip(1).take(group.len().saturating_sub(2)) {
            assemble_all(p, &mut rfc2231);
        }
        for cand in &rfc2231 {
            push_bucket(&mut buckets.rfc2231, cand);
        }

        // 4. Per-header first/last slots so an earlier header full of decoys
        //    cannot starve a later header in the same group.
        for p in group {
            for cand in [
                p.semi.direct.first(),
                p.semi.direct.last(),
                p.qb_semi.quoted.first(),
                p.qb_semi.quoted.last(),
                p.qb_semi.lowercase.first(),
                p.qb_semi.lowercase.last(),
            ]
            .into_iter()
            .flatten()
            {
                push_bucket(&mut buckets.other, cand);
            }
        }

        // 5. Remaining candidates from headers in this group.
        for p in group {
            for cand in &p.qb_comma.quoted {
                push_bucket(&mut buckets.other, cand);
            }
            for cand in &p.qb_semi.quoted {
                push_bucket(&mut buckets.other, cand);
            }
            for cand in &p.comma.direct {
                push_bucket(&mut buckets.other, cand);
            }
            for cand in &p.semi.direct {
                push_bucket(&mut buckets.other, cand);
            }
            for cand in &p.qb_comma.direct {
                push_bucket(&mut buckets.other, cand);
            }
            for cand in &p.qb_semi.direct {
                push_bucket(&mut buckets.other, cand);
            }
        }
    };

    // Always prioritize `multipart/...` declarations before non-multipart
    // headers so decoys in `text/plain` headers/parts can never evict a real
    // multipart boundary.
    collect_group(&mp_passes, &mut buckets);
    collect_group(&other_passes, &mut buckets);

    // Filter against `body` at non-closing line-delimiter granularity while
    // reserving dedicated slots for first-wins, last-wins, exact-lowercase
    // (`boundary=` for PHP parity), and RFC 2231 assembled candidates so
    // preamble decoys under one parser dialect can never evict another.
    const MAX_SALVAGE_BOUNDARIES: usize = 6;
    let mut out: Vec<String> = Vec::with_capacity(MAX_SALVAGE_BOUNDARIES);
    let mut checked_misses: Vec<String> = Vec::new();
    let mut try_push = |cand: &str, out: &mut Vec<String>| -> bool {
        if out.iter().any(|existing| existing == cand) {
            return true;
        }
        if checked_misses.iter().any(|miss| miss == cand) {
            return false;
        }
        if body_has_delimiter(body, cand.as_bytes()) {
            out.push(cand.to_string());
            true
        } else {
            checked_misses.push(cand.to_string());
            false
        }
    };

    for bucket in [
        &buckets.first,
        &buckets.last,
        &buckets.lowercase,
        &buckets.rfc2231,
    ] {
        if out.len() >= MAX_SALVAGE_BOUNDARIES {
            break;
        }
        for cand in bucket {
            if try_push(cand, &mut out) {
                break;
            }
        }
    }

    for bucket in [
        &buckets.first,
        &buckets.last,
        &buckets.lowercase,
        &buckets.rfc2231,
        &buckets.other,
    ] {
        for cand in bucket {
            if out.len() >= MAX_SALVAGE_BOUNDARIES {
                break;
            }
            let _ = try_push(cand, &mut out);
        }
        if out.len() >= MAX_SALVAGE_BOUNDARIES {
            break;
        }
    }
    out
}

fn push_direct_candidate(direct: &mut Vec<String>, raw: &[u8]) {
    let clean = trim_ascii_slice(raw);
    if !clean.is_empty() && clean.len() <= 256 {
        let s = crate::bytes::text(clean);
        if !direct.contains(&s) {
            direct.push(s);
        }
    }
}

fn collect_boundary_params(
    bytes: &[u8],
    split_commas: bool,
    allow_single_quote: bool,
    direct: &mut Vec<String>,
    lowercase: &mut Vec<String>,
    plain_sections: &mut [Option<Vec<u8>>; 64],
    ext_sections: &mut [Option<Vec<u8>>; 64],
) {
    let is_sep = |b: u8| b == b';' || (split_commas && b == b',');
    // Advance past the media type token (`multipart/form-data`, etc.) up to the
    // first parameter separator or ASCII whitespace.
    let mut p = 0;
    while p < bytes.len() && !is_sep(bytes[p]) && !is_space(bytes[p]) {
        p += 1;
    }

    // Latch once an unclosed quote scans to EOF so repeated unclosed quotes
    // stay strictly O(N) while still recovering subsequent `; boundary=` or
    // comma-folded `, multipart/form-data; boundary=` parameters.
    let mut no_more_dquote = false;
    let mut no_more_squote = false;

    while p < bytes.len() {
        while p < bytes.len() && (is_sep(bytes[p]) || is_space(bytes[p]) || bytes[p] == 0) {
            p += 1;
        }
        if p >= bytes.len() {
            break;
        }
        let name_start = p;
        while p < bytes.len() && bytes[p] != b'=' && !is_sep(bytes[p]) {
            p += 1;
        }
        if p >= bytes.len() || bytes[p] != b'=' {
            if p < bytes.len() && is_sep(bytes[p]) {
                p += 1;
            }
            continue;
        }
        let raw_name: Vec<u8> = bytes[name_start..p]
            .iter()
            .copied()
            .filter(|&b| b != 0)
            .collect();
        let name = trim_ascii_slice(&raw_name);
        p += 1; // skip '='
        while p < bytes.len() && (is_space(bytes[p]) || bytes[p] == 0) {
            p += 1;
        }
        let mut val = Vec::new();
        let mut alt_val: Option<Vec<u8>> = None;
        let is_quote_opener = p < bytes.len()
            && ((bytes[p] == b'"' && !no_more_dquote)
                || (allow_single_quote && bytes[p] == b'\'' && !no_more_squote));
        if is_quote_opener {
            let quote = bytes[p];
            let after_open = p + 1;
            let mut q = after_open;
            let mut closed = false;
            let mut unescaped = Vec::new();
            let mut literal_bs = Vec::new();
            let mut has_rfc_qpair = false;
            while q < bytes.len() {
                if bytes[q] == b'\\' && q + 1 < bytes.len() {
                    let next = bytes[q + 1];
                    // RFC 9110 §5.6.4 quoted-pair: `\` + (HTAB / SP / VCHAR / obs-text).
                    let is_qpair = next == b'\t' || (0x20..=0x7E).contains(&next) || next >= 0x80;
                    if is_qpair {
                        unescaped.push(next);
                        if next == quote || next == b'\\' {
                            literal_bs.push(next);
                        } else {
                            literal_bs.push(b'\\');
                            literal_bs.push(next);
                            has_rfc_qpair = true;
                        }
                        q += 2;
                        continue;
                    }
                    unescaped.push(bytes[q]);
                    literal_bs.push(bytes[q]);
                    q += 1;
                } else if bytes[q] == quote {
                    q += 1;
                    closed = true;
                    break;
                } else {
                    unescaped.push(bytes[q]);
                    literal_bs.push(bytes[q]);
                    q += 1;
                }
            }
            if closed {
                val = unescaped;
                if has_rfc_qpair {
                    alt_val = Some(literal_bs);
                }
                p = q;
                while p < bytes.len() && !is_sep(bytes[p]) {
                    p += 1;
                }
            } else {
                // Unclosed quote: do not let it swallow later `; boundary=` or
                // comma-folded `, multipart/form-data; boundary=` entries.
                if quote == b'"' {
                    no_more_dquote = true;
                } else {
                    no_more_squote = true;
                }
                p = after_open;
                while p < bytes.len() && !is_sep(bytes[p]) {
                    p += 1;
                }
                val.extend_from_slice(trim_ascii_slice(&bytes[after_open..p]));
            }
        } else {
            let val_start = p;
            while p < bytes.len() && !is_sep(bytes[p]) {
                p += 1;
            }
            val.extend_from_slice(trim_ascii_slice(&bytes[val_start..p]));
            // Unquoted values in lenient backends may strip surrounding `'...'`
            // or truncate at whitespace / `(` / `,`.
            if !allow_single_quote
                && val.len() >= 2
                && val.first() == Some(&b'\'')
                && val.last() == Some(&b'\'')
            {
                alt_val = Some(val[1..val.len() - 1].to_vec());
            } else if let Some(cut) = val
                .iter()
                .position(|&b| is_space(b) || b == b',' || b == b'(')
            {
                if cut > 0 {
                    alt_val = Some(val[..cut].to_vec());
                }
            }
        }
        if p < bytes.len() && is_sep(bytes[p]) {
            p += 1;
        }

        if name.eq_ignore_ascii_case(b"boundary") {
            push_direct_candidate(direct, &val);
            if let Some(ref alt) = alt_val {
                push_direct_candidate(direct, alt);
            }
            if name == b"boundary" {
                push_direct_candidate(lowercase, &val);
                if let Some(ref alt) = alt_val {
                    push_direct_candidate(lowercase, alt);
                }
            }
        } else if name.eq_ignore_ascii_case(b"boundary*") {
            let decoded = decode_lenient_ext_value(&val);
            push_direct_candidate(direct, &decoded);
            if let Some(ref alt) = alt_val {
                let decoded_alt = decode_lenient_ext_value(alt);
                push_direct_candidate(direct, &decoded_alt);
            }
        } else if name.len() > 9 && name[..9].eq_ignore_ascii_case(b"boundary*") {
            let tail = &name[9..];
            let (digits, is_ext) = match tail.strip_suffix(b"*") {
                Some(d) => (d, true),
                None => (tail, false),
            };
            // Reject RFC 2231 leading zeros (e.g. `01`); allow `0` and `1..63`.
            let valid_index = !digits.is_empty()
                && digits.iter().all(u8::is_ascii_digit)
                && (digits.len() == 1 || digits[0] != b'0');
            if valid_index {
                if let Ok(digits_str) = std::str::from_utf8(digits) {
                    if let Ok(idx) = digits_str.parse::<usize>() {
                        if idx < 64 {
                            let slot = if is_ext {
                                &mut ext_sections[idx]
                            } else {
                                &mut plain_sections[idx]
                            };
                            if slot.is_none() {
                                *slot = Some(val);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn record_boundary_param(
    name: &[u8],
    val: &[u8],
    alt_val: Option<&[u8]>,
    direct: &mut Vec<String>,
    plain_sections: &mut [Option<Vec<u8>>; 64],
    ext_sections: &mut [Option<Vec<u8>>; 64],
) {
    if name.eq_ignore_ascii_case(b"boundary") {
        push_direct_candidate(direct, val);
        if let Some(alt) = alt_val {
            push_direct_candidate(direct, alt);
        }
    } else if name.eq_ignore_ascii_case(b"boundary*") {
        let decoded = decode_lenient_ext_value(val);
        push_direct_candidate(direct, &decoded);
        if let Some(alt) = alt_val {
            let decoded_alt = decode_lenient_ext_value(alt);
            push_direct_candidate(direct, &decoded_alt);
        }
    } else if name.len() > 9 && name[..9].eq_ignore_ascii_case(b"boundary*") {
        let tail = &name[9..];
        let (digits, is_ext) = match tail.strip_suffix(b"*") {
            Some(d) => (d, true),
            None => (tail, false),
        };
        // Reject RFC 2231 leading zeros (e.g. `01`); allow `0` and `1..63`.
        let valid_index = !digits.is_empty()
            && digits.iter().all(u8::is_ascii_digit)
            && (digits.len() == 1 || digits[0] != b'0');
        if valid_index {
            if let Ok(digits_str) = std::str::from_utf8(digits) {
                if let Ok(idx) = digits_str.parse::<usize>() {
                    if idx < 64 {
                        let slot = if is_ext {
                            &mut ext_sections[idx]
                        } else {
                            &mut plain_sections[idx]
                        };
                        if slot.is_none() {
                            *slot = Some(val.to_vec());
                        }
                    }
                }
            }
        }
    }
}

/// Quote-blind parameter scan splitting directly on `;` (and `,` when
/// `split_commas` is true) so an unclosed quote in an earlier parameter can
/// never pair with a later quoted `boundary="real"` and shadow it. When a
/// `boundary*` parameter itself opens with `"` or `'`, also extracts its
/// bounded quoted-string value (up to 512 bytes, strictly O(N)) so quoted
/// boundaries containing `;` or `,` (e.g. `x="unclosed; boundary="real;x"`)
/// are recovered alongside the separator-delimited segment.
fn collect_boundary_params_quote_blind(
    bytes: &[u8],
    split_commas: bool,
    direct: &mut Vec<String>,
    quoted: &mut Vec<String>,
    lowercase: &mut Vec<String>,
    plain_sections: &mut [Option<Vec<u8>>; 64],
    ext_sections: &mut [Option<Vec<u8>>; 64],
) {
    let is_sep = |b: u8| b == b';' || (split_commas && b == b',');
    let mut p = 0;
    while p < bytes.len() && !is_sep(bytes[p]) && !is_space(bytes[p]) {
        p += 1;
    }

    while p < bytes.len() {
        while p < bytes.len() && (is_sep(bytes[p]) || is_space(bytes[p]) || bytes[p] == 0) {
            p += 1;
        }
        if p >= bytes.len() {
            break;
        }
        let seg_start = p;
        while p < bytes.len() && !is_sep(bytes[p]) {
            p += 1;
        }
        let seg_end = p;
        if p < bytes.len() && is_sep(bytes[p]) {
            p += 1;
        }

        let seg = &bytes[seg_start..seg_end];
        let Some(eq) = wafi_common::find::byte(b'=', seg) else {
            continue;
        };
        let raw_name: Vec<u8> = seg[..eq].iter().copied().filter(|&b| b != 0).collect();
        let name = trim_ascii_slice(&raw_name);
        let is_boundary = name.eq_ignore_ascii_case(b"boundary")
            || (name.len() >= 9 && name[..9].eq_ignore_ascii_case(b"boundary*"));
        if !is_boundary {
            continue;
        }

        let mut val_off = seg_start + eq + 1;
        while val_off < seg_end && (is_space(bytes[val_off]) || bytes[val_off] == 0) {
            val_off += 1;
        }
        let raw_seg_val = trim_ascii_slice(&bytes[val_off..seg_end]);
        let stripped = if raw_seg_val.len() >= 2
            && ((raw_seg_val[0] == b'"' && raw_seg_val[raw_seg_val.len() - 1] == b'"')
                || (raw_seg_val[0] == b'\'' && raw_seg_val[raw_seg_val.len() - 1] == b'\''))
        {
            &raw_seg_val[1..raw_seg_val.len() - 1]
        } else if raw_seg_val
            .first()
            .is_some_and(|&c| c == b'"' || c == b'\'')
        {
            trim_ascii_slice(&raw_seg_val[1..])
        } else {
            raw_seg_val
        };

        // If the boundary value opens with `"` or `'`, try a bounded (<=512 B)
        // RFC 9110 quoted-string read across separators so `boundary="real;x"`
        // after an unclosed quote is also recovered without advancing `p`.
        if let Some(&quote @ (b'"' | b'\'')) = bytes.get(val_off) {
            let max_end = (val_off + 1 + 512).min(bytes.len());
            let mut q = val_off + 1;
            let mut closed = false;
            let mut unescaped = Vec::new();
            let mut literal_bs = Vec::new();
            let mut has_rfc_qpair = false;
            while q < max_end {
                if bytes[q] == b'\\' && q + 1 < max_end {
                    let next = bytes[q + 1];
                    let is_qpair = next == b'\t' || (0x20..=0x7E).contains(&next) || next >= 0x80;
                    if is_qpair {
                        unescaped.push(next);
                        if next == quote || next == b'\\' {
                            literal_bs.push(next);
                        } else {
                            literal_bs.push(b'\\');
                            literal_bs.push(next);
                            has_rfc_qpair = true;
                        }
                        q += 2;
                        continue;
                    }
                    unescaped.push(bytes[q]);
                    literal_bs.push(bytes[q]);
                    q += 1;
                } else if bytes[q] == quote {
                    closed = true;
                    break;
                } else {
                    unescaped.push(bytes[q]);
                    literal_bs.push(bytes[q]);
                    q += 1;
                }
            }
            if closed {
                record_boundary_param(
                    name,
                    &unescaped,
                    has_rfc_qpair.then_some(literal_bs.as_slice()),
                    quoted,
                    plain_sections,
                    ext_sections,
                );
                if name == b"boundary" {
                    push_direct_candidate(lowercase, &unescaped);
                    if has_rfc_qpair {
                        push_direct_candidate(lowercase, &literal_bs);
                    }
                }
            }
        }

        let alt = stripped
            .iter()
            .position(|&b| is_space(b) || b == b',' || b == b'(')
            .filter(|&cut| cut > 0)
            .map(|cut| &stripped[..cut]);
        record_boundary_param(name, stripped, alt, direct, plain_sections, ext_sections);
        if name == b"boundary" {
            push_direct_candidate(lowercase, stripped);
            if let Some(a) = alt {
                push_direct_candidate(lowercase, a);
            }
        }
    }
}
