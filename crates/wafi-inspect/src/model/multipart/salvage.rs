//! The bounded salvage of parts after a part-header error: lenient
//! delimiters, part headers and Content-Disposition (RFC 2231 sections).

use super::parser::{Current, Ending, chomp, is_space, trim_start};
use super::transfer::transfer_decoded;
use super::{Multipart, Part};

/// Bounds CPU and memory consumed by lenient multipart salvage so hostile
/// bodies stay strictly `O(N)`.
pub(super) struct SalvageBudget {
    remaining_bytes: usize,
    remaining_parts: usize,
}

impl SalvageBudget {
    pub(super) fn new(body_len: usize) -> Self {
        Self {
            remaining_bytes: body_len.saturating_mul(2).max(4096),
            // Every emitted part requires at least a delimiter line and a
            // `Content-Disposition` header (>= 31 wire bytes), so scaling the
            // part cap to `body_len / 16 + 64` stays strictly O(N) while
            // preventing 4,096 empty file stubs or tiny fields from starving
            // later form fields within `SecRequestBodyLimit`.
            remaining_parts: body_len.saturating_div(16).saturating_add(64),
        }
    }

    fn take_part(&mut self) -> bool {
        if self.remaining_parts == 0 {
            return false;
        }
        self.remaining_parts -= 1;
        true
    }

    fn take_bytes(&mut self, n: usize) -> usize {
        let take = n.min(self.remaining_bytes);
        self.remaining_bytes -= take;
        take
    }
}

/// Upper bounds on per-part salvaged `Content-Disposition` header storage so a
/// DoS body with many malformed header lines stays linear and bounded.
const MAX_SALVAGE_HEADERS: usize = 64;
const MAX_SALVAGE_HEADER_BYTES: usize = 16 * 1024;
const MAX_SALVAGE_CTE_BYTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SalvageLastHeader {
    None,
    ContentDisposition,
    PendingParamlessCd,
    ContentTransferEncoding,
}

fn classify_cte(val: &[u8]) -> (bool, bool) {
    let clean: Vec<u8> = val.iter().copied().filter(|&b| b != 0).collect();
    let trimmed = trim_ascii_slice(&clean);
    (
        trimmed.eq_ignore_ascii_case(b"base64"),
        trimmed.eq_ignore_ascii_case(b"quoted-printable"),
    )
}

pub(super) struct SalvagePart {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    header_bytes: usize,
    last_header: SalvageLastHeader,
    pending_paramless_cd: Vec<u8>,
    saw_paramless_cd: bool,
    pending_cte: Vec<u8>,
    saw_base64: bool,
    saw_quoted_printable: bool,
    name: String,
    given_filenames: Vec<Vec<u8>>,
    value: Vec<u8>,
    raw_value_start: Option<usize>,
    raw_value_end: usize,
    held: Ending,
    pub(super) in_headers: bool,
}

impl SalvagePart {
    pub(super) fn new() -> Self {
        Self {
            headers: Vec::new(),
            header_bytes: 0,
            last_header: SalvageLastHeader::None,
            pending_paramless_cd: Vec::new(),
            saw_paramless_cd: false,
            pending_cte: Vec::new(),
            saw_base64: false,
            saw_quoted_printable: false,
            name: String::new(),
            given_filenames: Vec::new(),
            value: Vec::new(),
            raw_value_start: None,
            raw_value_end: 0,
            held: Ending::None,
            in_headers: true,
        }
    }

    fn record_cte_flags(&mut self, val: &[u8]) {
        let (b64, qp) = classify_cte(val);
        self.saw_base64 |= b64;
        self.saw_quoted_printable |= qp;
    }

    fn push_cd_header(&mut self, name: &[u8], value: &[u8]) {
        if wafi_common::find::byte(b';', value).is_none() {
            // Parameterless `Content-Disposition: form-data` cannot carry any
            // `name`/`filename` parameters; hold a single bounded copy in case
            // the next line is a folded continuation (` ; name="q"`), without
            // spending `MAX_SALVAGE_HEADERS` / `MAX_SALVAGE_HEADER_BYTES`.
            self.saw_paramless_cd = true;
            self.pending_paramless_cd.clear();
            let take = value.len().min(256);
            self.pending_paramless_cd.extend_from_slice(&value[..take]);
            self.last_header = SalvageLastHeader::PendingParamlessCd;
            return;
        }
        if self.headers.len() >= MAX_SALVAGE_HEADERS
            || self.header_bytes >= MAX_SALVAGE_HEADER_BYTES
        {
            self.last_header = SalvageLastHeader::None;
            return;
        }
        let room = MAX_SALVAGE_HEADER_BYTES.saturating_sub(self.header_bytes);
        if name.len() >= room {
            self.last_header = SalvageLastHeader::None;
            return;
        }
        let val_take = value.len().min(room - name.len());
        self.header_bytes += name.len() + val_take;
        self.headers
            .push((name.to_vec(), value[..val_take].to_vec()));
        self.last_header = SalvageLastHeader::ContentDisposition;
    }

    pub(super) fn from_current(c: Current, held: Ending) -> Self {
        let mut part = Self {
            headers: Vec::new(),
            header_bytes: 0,
            last_header: SalvageLastHeader::None,
            pending_paramless_cd: Vec::new(),
            saw_paramless_cd: false,
            pending_cte: Vec::new(),
            saw_base64: false,
            saw_quoted_printable: false,
            name: c.name,
            given_filenames: c.given_filenames,
            value: c.value,
            raw_value_start: c.raw_value_start,
            raw_value_end: c.raw_value_end,
            held,
            in_headers: c.in_headers,
        };
        for (k, v) in c.headers {
            if k.eq_ignore_ascii_case(b"content-disposition") {
                part.push_cd_header(&k, &v);
            } else if k.eq_ignore_ascii_case(b"content-transfer-encoding") {
                part.record_cte_flags(&v);
                part.pending_cte.clear();
                let take = v.len().min(MAX_SALVAGE_CTE_BYTES);
                part.pending_cte.extend_from_slice(&v[..take]);
                part.last_header = SalvageLastHeader::ContentTransferEncoding;
            } else {
                part.last_header = SalvageLastHeader::None;
            }
        }
        part
    }

    pub(super) fn push_header_line(&mut self, line: &[u8]) {
        // Folded header continuation (leading whitespace).
        if line.first().is_some_and(|&c| is_space(c)) {
            let rest = chomp(trim_start(line));
            if rest.is_empty() {
                return;
            }
            match self.last_header {
                SalvageLastHeader::ContentDisposition => {
                    if self.header_bytes < MAX_SALVAGE_HEADER_BYTES
                        && let Some((_, val)) = self.headers.last_mut()
                    {
                        let room = MAX_SALVAGE_HEADER_BYTES.saturating_sub(self.header_bytes);
                        if room > 1 {
                            let take = rest.len().min(room - 1);
                            val.push(b' ');
                            val.extend_from_slice(&rest[..take]);
                            self.header_bytes += 1 + take;
                        }
                    }
                }
                SalvageLastHeader::PendingParamlessCd => {
                    let room = 512usize.saturating_sub(self.pending_paramless_cd.len());
                    if room > 1 {
                        let take = rest.len().min(room - 1);
                        self.pending_paramless_cd.push(b' ');
                        self.pending_paramless_cd.extend_from_slice(&rest[..take]);
                    }
                    if wafi_common::find::byte(b';', &self.pending_paramless_cd).is_some() {
                        let promoted = std::mem::take(&mut self.pending_paramless_cd);
                        self.push_cd_header(b"content-disposition", &promoted);
                    }
                }
                SalvageLastHeader::ContentTransferEncoding => {
                    let room = MAX_SALVAGE_CTE_BYTES.saturating_sub(self.pending_cte.len());
                    if room > 1 {
                        let take = rest.len().min(room - 1);
                        self.pending_cte.push(b' ');
                        self.pending_cte.extend_from_slice(&rest[..take]);
                        let cte_snapshot = self.pending_cte.clone();
                        self.record_cte_flags(&cte_snapshot);
                    }
                }
                SalvageLastHeader::None => {}
            }
            return;
        }
        let Some(colon) = wafi_common::find::byte(b':', line) else {
            self.last_header = SalvageLastHeader::None;
            return;
        };
        // Strip NULs from the header name so `Content-Disposition` /
        // `Content-Transfer-Encoding` are recognized even when a NUL precedes `:`.
        let name: Vec<u8> = line[..colon].iter().copied().filter(|&b| b != 0).collect();
        let name = trim_ascii_slice(&name);
        if name.is_empty() {
            self.last_header = SalvageLastHeader::None;
            return;
        }
        let value = chomp(trim_start(&line[colon + 1..]));
        if name.eq_ignore_ascii_case(b"content-disposition") {
            self.push_cd_header(name, value);
        } else if name.eq_ignore_ascii_case(b"content-transfer-encoding") {
            // Decouple `Content-Transfer-Encoding` from `self.headers` so
            // repeated `Content-Transfer-Encoding: 8bit` lines (ignored by Go,
            // Python, PHP, and busboy per RFC 7578 §4.7) can never starve the
            // `Content-Disposition` budget.
            self.record_cte_flags(value);
            self.pending_cte.clear();
            let take = value.len().min(MAX_SALVAGE_CTE_BYTES);
            self.pending_cte.extend_from_slice(&value[..take]);
            self.last_header = SalvageLastHeader::ContentTransferEncoding;
        } else {
            self.last_header = SalvageLastHeader::None;
        }
    }

    pub(super) fn push_data_line(
        &mut self,
        content: &[u8],
        line_start: usize,
        ending: Ending,
        budget: &mut SalvageBudget,
    ) {
        let held_bytes = self.held.bytes();
        let held_take = budget.take_bytes(held_bytes.len());
        if held_take > 0 {
            self.value.extend_from_slice(&held_bytes[..held_take]);
        }
        let data_take = budget.take_bytes(content.len());
        if data_take > 0 {
            self.value.extend_from_slice(&content[..data_take]);
        }
        if self.raw_value_start.is_none() {
            self.raw_value_start = Some(line_start);
        }
        self.raw_value_end = line_start + content.len();
        self.held = ending;
    }

    pub(super) fn finish(self, mp: &mut Multipart, budget: &mut SalvageBudget) {
        let mut names: Vec<String> = Vec::new();
        if !self.name.is_empty() {
            names.push(self.name);
        }
        let mut plain_filenames: Vec<String> = Vec::new();
        let mut star_filenames: Vec<String> = Vec::new();
        let mut cd_without_plain_filename = 0usize;
        let mut saw_empty_filename = false;
        let mut lenient_plain_filename = false;
        for (hdr, val) in &self.headers {
            if !hdr.eq_ignore_ascii_case(b"content-disposition") {
                continue;
            }
            let mut hdr_has_plain_filename = false;
            salvage_content_disposition(
                val,
                &mut names,
                &mut plain_filenames,
                &mut star_filenames,
                &mut hdr_has_plain_filename,
                &mut saw_empty_filename,
                &mut lenient_plain_filename,
            );
            if !hdr_has_plain_filename {
                cd_without_plain_filename += 1;
            }
        }
        for f in &self.given_filenames {
            if !f.is_empty() {
                let s = crate::bytes::text(f);
                if !plain_filenames.contains(&s) {
                    plain_filenames.push(s);
                }
            }
        }

        // Empty/unnamed boundary stubs (`--B\n` repeated 5,000 times) emit
        // nothing and must not starve `SalvageBudget::take_part()` before real
        // named parts or file uploads appear.
        if names.is_empty() && plain_filenames.is_empty() && star_filenames.is_empty() {
            return;
        }
        if !budget.take_part() {
            return;
        }

        let mut all_filenames = Vec::new();
        for f in star_filenames.iter().chain(plain_filenames.iter()) {
            if !f.is_empty() && !all_filenames.contains(f) {
                all_filenames.push(f.clone());
            }
        }

        let primary_name = names.first().cloned().unwrap_or_default();

        let raw_value_span = self
            .raw_value_start
            .filter(|&start| self.raw_value_end > start)
            .map(|start| start..self.raw_value_end);
        // Record raw value spans for audit redaction under EVERY distinct
        // non-empty `name` extracted from the part (not only `primary_name`)
        // so duplicate `name=` parameters cannot bypass `sanitiseArg`.
        if let Some(span) = &raw_value_span {
            for name in &names {
                if !name.is_empty() {
                    mp.value_spans.push((name.clone(), span.clone()));
                }
            }
        }

        // File upload with a non-empty `filename`: expose in `FILES` (matching
        // `close_part` and legacy `salvage`). When the part is ambiguous
        // (duplicate `Content-Disposition` headers, explicit `filename=""`,
        // leniently parsed malformed `filename` syntax such as `filename\0=`
        // or `filename = `, or duplicate `name=`), backends disagree on whether
        // it is a file or a form field, so emit BOTH views.
        if !plain_filenames.is_empty() {
            let ambiguous_file = saw_empty_filename
                || cd_without_plain_filename > 0
                || self.saw_paramless_cd
                || lenient_plain_filename
                || names.len() > 1;
            if !ambiguous_file {
                mp.parts.push(Part {
                    name: primary_name,
                    filenames: all_filenames,
                    value: self.value,
                    raw_value_span,
                });
                return;
            }
            mp.parts.push(Part {
                name: primary_name.clone(),
                filenames: all_filenames,
                value: self.value.clone(),
                raw_value_span: raw_value_span.clone(),
            });
        } else if !star_filenames.is_empty() {
            // `filename*` / RFC 2231 `filename*0..` without `filename`: expose
            // filename in `FILES` for RFC 2231 backends AND keep the part value
            // as a form field for PHP/v3.
            mp.parts.push(Part {
                name: primary_name.clone(),
                filenames: star_filenames,
                value: Vec::new(),
                raw_value_span: None,
            });
        }

        if names.is_empty() {
            return;
        }

        let mut decoded_views: Vec<Vec<u8>> = Vec::new();
        if self.saw_base64 {
            let hdr = [(b"content-transfer-encoding".to_vec(), b"base64".to_vec())];
            for v in transfer_decoded(&hdr, &self.value) {
                if !decoded_views.contains(&v) {
                    decoded_views.push(v);
                }
            }
        }
        if self.saw_quoted_printable {
            let hdr = [(
                b"content-transfer-encoding".to_vec(),
                b"quoted-printable".to_vec(),
            )];
            for v in transfer_decoded(&hdr, &self.value) {
                if !decoded_views.contains(&v) {
                    decoded_views.push(v);
                }
            }
        }
        // Emit under at most two distinct `name` values (first and last when
        // duplicate `name` parameters disagree across backends).
        let emit_names: Vec<String> = if names.len() <= 2 {
            names
        } else {
            vec![names[0].clone(), names[names.len() - 1].clone()]
        };
        for name in emit_names {
            if !decoded_views.is_empty() {
                mp.parts.push(Part {
                    name: name.clone(),
                    filenames: Vec::new(),
                    value: self.value.clone(),
                    raw_value_span: raw_value_span.clone(),
                });
                for decoded in &decoded_views {
                    if budget.take_bytes(decoded.len()) == decoded.len() {
                        mp.parts.push(Part {
                            name: name.clone(),
                            filenames: Vec::new(),
                            value: decoded.clone(),
                            raw_value_span: raw_value_span.clone(),
                        });
                    }
                }
            } else {
                mp.parts.push(Part {
                    name,
                    filenames: Vec::new(),
                    value: self.value.clone(),
                    raw_value_span: raw_value_span.clone(),
                });
            }
        }
    }
}

pub(super) fn trim_ascii_slice(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0))
        .unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0))
        .map_or(start, |i| i + 1);
    &s[start..end]
}

/// Whether `content` (line without trailing `\r\n`/`\n`) is a lenient boundary
/// delimiter `--<boundary>` (or `--<boundary>--`), tolerating RFC 2046 §5.1.1
/// trailing LWSP and trailing NULs. Quoted or whitespace-prefixed delimiters
/// (`--"<boundary>"`, `-- <boundary>`) are only accepted when
/// `allow_quoted_or_ws` is true (i.e. when no standard `--<boundary>` was seen).
/// Non-whitespace trailing text is ALWAYS rejected (RFC 2046 body text).
/// Returns `Some(is_final)`.
pub(super) fn is_lenient_delimiter(
    content: &[u8],
    boundary: &[u8],
    allow_quoted_or_ws: bool,
) -> Option<bool> {
    if boundary.is_empty() || !content.starts_with(b"--") {
        return None;
    }
    let trimmed = chomp(content);
    let mut rest = &trimmed[2..];
    if allow_quoted_or_ws {
        while let Some(&b) = rest.first() {
            if is_space(b) {
                rest = &rest[1..];
            } else {
                break;
            }
        }
    }
    let quoted = allow_quoted_or_ws && rest.first() == Some(&b'"');
    if quoted {
        rest = &rest[1..];
    }
    if !rest.starts_with(boundary) {
        return None;
    }
    let mut tail = &rest[boundary.len()..];
    if quoted {
        if let Some(t) = tail.strip_prefix(b"\"") {
            tail = t;
        }
    }
    let is_final = if let Some(t) = tail.strip_prefix(b"--") {
        tail = t;
        true
    } else {
        false
    };
    if trim_ascii_slice(tail).is_empty() {
        Some(is_final)
    } else {
        None
    }
}

/// Linearly scan `body[start_pos..]` from `initial_part`, salvaging parts into
/// `mp` without touching any v3 flags or metadata collections. Continues past
/// closing `--<boundary>--` lines so trailing smuggled parts remain visible.
pub(super) fn salvage_lines(
    boundary: &[u8],
    body: &[u8],
    start_pos: usize,
    mut current: Option<SalvagePart>,
    mp: &mut Multipart,
    budget: &mut SalvageBudget,
    allow_quoted_or_ws: bool,
) {
    let mut pos = start_pos;
    while let Some(i) = wafi_common::find::byte(b'\n', &body[pos..]) {
        let line_start = pos;
        let line = &body[pos..=pos + i];
        pos += i + 1;
        let (content, ending) = match line.strip_suffix(b"\r\n") {
            Some(c) => (c, Ending::Crlf),
            None => (&line[..line.len() - 1], Ending::Lf),
        };
        if let Some(is_final) = is_lenient_delimiter(content, boundary, allow_quoted_or_ws) {
            if let Some(part) = current.take() {
                part.finish(mp, budget);
            }
            current = if is_final {
                None
            } else {
                Some(SalvagePart::new())
            };
            continue;
        }
        if let Some(part) = current.as_mut() {
            if part.in_headers {
                if content.is_empty() || content.iter().all(|&b| b == b'\r') {
                    part.in_headers = false;
                } else {
                    part.push_header_line(content);
                }
            } else {
                part.push_data_line(content, line_start, ending, budget);
            }
        }
    }
    let rest = &body[pos..];
    if let Some(mut part) = current.take() {
        if !rest.is_empty()
            && is_lenient_delimiter(rest, boundary, allow_quoted_or_ws).is_none()
            && !part.in_headers
        {
            part.push_data_line(rest, pos, Ending::None, budget);
        }
        part.finish(mp, budget);
    }
}

/// Parse an RFC 2231 continuation parameter name `<base>*<0..63>[*]`.
/// Returns `(section_index, is_extended, has_leading_zero)`.
fn parse_rfc2231_section(param: &[u8], base: &[u8]) -> Option<(usize, bool, bool)> {
    if param.len() <= base.len() + 1 || !param[..base.len()].eq_ignore_ascii_case(base) {
        return None;
    }
    if param[base.len()] != b'*' {
        return None;
    }
    let rest = &param[base.len() + 1..];
    let (digits, is_ext) = match rest.strip_suffix(b"*") {
        Some(d) => (d, true),
        None => (rest, false),
    };
    if digits.is_empty() || digits.len() > 2 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let has_leading_zero = digits.len() > 1 && digits[0] == b'0';
    let idx: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    (idx < 64).then_some((idx, is_ext, has_leading_zero))
}

struct Rfc2231Slots {
    canon_first_plain: [Option<Vec<u8>>; 64],
    canon_first_ext: [Option<Vec<u8>>; 64],
    canon_last_plain: [Option<Vec<u8>>; 64],
    canon_last_ext: [Option<Vec<u8>>; 64],
    lenient_first_plain: [Option<Vec<u8>>; 64],
    lenient_first_ext: [Option<Vec<u8>>; 64],
    has_conflict: bool,
}

impl Rfc2231Slots {
    fn new() -> Self {
        Self {
            canon_first_plain: std::array::from_fn(|_| None),
            canon_first_ext: std::array::from_fn(|_| None),
            canon_last_plain: std::array::from_fn(|_| None),
            canon_last_ext: std::array::from_fn(|_| None),
            lenient_first_plain: std::array::from_fn(|_| None),
            lenient_first_ext: std::array::from_fn(|_| None),
            has_conflict: false,
        }
    }

    fn insert(&mut self, idx: usize, is_ext: bool, has_leading_zero: bool, value: Vec<u8>) {
        if value.len() > 256 {
            return;
        }
        let lf = if is_ext {
            &mut self.lenient_first_ext[idx]
        } else {
            &mut self.lenient_first_plain[idx]
        };
        if lf.is_none() {
            *lf = Some(value.clone());
        } else {
            self.has_conflict = true;
        }
        if has_leading_zero {
            self.has_conflict = true;
            return;
        }
        let cf = if is_ext {
            &mut self.canon_first_ext[idx]
        } else {
            &mut self.canon_first_plain[idx]
        };
        let cl = if is_ext {
            &mut self.canon_last_ext[idx]
        } else {
            &mut self.canon_last_plain[idx]
        };
        if cf.is_none() {
            *cf = Some(value.clone());
        } else {
            self.has_conflict = true;
        }
        *cl = Some(value);
    }

    fn assemble(&self, out: &mut Vec<String>) {
        assemble_rfc2231_sections(&self.canon_first_plain, &self.canon_first_ext, out);
        if self.has_conflict {
            assemble_rfc2231_sections(&self.canon_last_plain, &self.canon_last_ext, out);
            assemble_rfc2231_sections(&self.lenient_first_plain, &self.lenient_first_ext, out);
        }
    }
}

/// Assemble contiguous RFC 2231 `<param>*0`, `<param>*1`, ... sections.
fn assemble_rfc2231_sections(
    plain_sections: &[Option<Vec<u8>>; 64],
    ext_sections: &[Option<Vec<u8>>; 64],
    out: &mut Vec<String>,
) {
    for prefer_plain in [true, false] {
        let mut assembled = Vec::new();
        for idx in 0..64 {
            let chosen = if prefer_plain {
                plain_sections[idx]
                    .as_deref()
                    .map(|raw| (false, raw))
                    .or_else(|| ext_sections[idx].as_deref().map(|raw| (true, raw)))
            } else {
                ext_sections[idx]
                    .as_deref()
                    .map(|raw| (true, raw))
                    .or_else(|| plain_sections[idx].as_deref().map(|raw| (false, raw)))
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

/// Leniently extract `name`, `filename`, `filename*`, and RFC 2231 `name*` /
/// `name*0..63` / `filename*0..63` parameters from a `Content-Disposition`
/// value, ignoring whatever disposition token precedes the first `;` and
/// tolerating NUL bytes, whitespace around `=`, single or double quotes,
/// unquoted tokens, unknown parameters, and repeated parameters.
fn salvage_content_disposition(
    v: &[u8],
    names: &mut Vec<String>,
    plain_filenames: &mut Vec<String>,
    star_filenames: &mut Vec<String>,
    hdr_has_plain_filename: &mut bool,
    saw_empty_filename: &mut bool,
    lenient_plain_filename: &mut bool,
) {
    let Some(first_semi) = wafi_common::find::byte(b';', v) else {
        return;
    };
    let header_had_nul = v.contains(&0);
    let disp_raw = &v[..first_semi];
    let disp_strict =
        !disp_raw.contains(&0) && trim_ascii_slice(disp_raw).eq_ignore_ascii_case(b"form-data");
    let mut name_slots = Rfc2231Slots::new();
    let mut file_slots = Rfc2231Slots::new();
    let mut p = first_semi + 1;
    while p < v.len() {
        while p < v.len() && matches!(v[p], b' ' | b'\t' | b'\r' | b'\n' | b';' | 0) {
            p += 1;
        }
        if p >= v.len() {
            break;
        }
        let param_start = p;
        while p < v.len() && v[p] != b'=' && v[p] != b';' {
            p += 1;
        }
        let raw_param_slice = &v[param_start..p];
        let param_had_nul = raw_param_slice.contains(&0);
        let ws_before_eq = raw_param_slice
            .last()
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0));
        let param_raw: Vec<u8> = raw_param_slice
            .iter()
            .copied()
            .filter(|&b| b != 0)
            .collect();
        let param = trim_ascii_slice(&param_raw);
        if p >= v.len() || v[p] != b'=' {
            if p < v.len() && v[p] == b';' {
                p += 1;
            }
            continue;
        }
        p += 1; // skip '='
        let ws_after_eq = p < v.len() && matches!(v[p], b' ' | b'\t' | 0);
        while p < v.len() && matches!(v[p], b' ' | b'\t' | 0) {
            p += 1;
        }
        let mut value = Vec::new();
        let mut single_quoted = false;
        let mut unclosed_quote = false;
        let mut unquoted = false;
        if p < v.len() && (v[p] == b'"' || v[p] == b'\'') {
            let quote = v[p];
            single_quoted = quote == b'\'';
            let mut saw_close = false;
            p += 1;
            while p < v.len() {
                if v[p] == b'\\' && p + 1 < v.len() {
                    if v[p + 1] == quote || v[p + 1] == b'\\' {
                        p += 1;
                    }
                    value.push(v[p]);
                    p += 1;
                } else if v[p] == quote {
                    p += 1;
                    saw_close = true;
                    break;
                } else {
                    value.push(v[p]);
                    p += 1;
                }
            }
            unclosed_quote = !saw_close;
            // Advance to next ';' (skipping trailing whitespace/NULs like
            // `name="field1"\x00`).
            while p < v.len() && v[p] != b';' {
                p += 1;
            }
        } else {
            unquoted = true;
            let val_start = p;
            while p < v.len() && v[p] != b';' {
                p += 1;
            }
            value.extend_from_slice(trim_ascii_slice(&v[val_start..p]));
        }
        if p < v.len() && v[p] == b';' {
            p += 1;
        }

        if param.eq_ignore_ascii_case(b"name") {
            let s = crate::bytes::text(&value);
            if !s.is_empty() && !names.contains(&s) {
                names.push(s);
            }
        } else if param.eq_ignore_ascii_case(b"name*") {
            let decoded = decode_lenient_ext_value(&value);
            let s = crate::bytes::text(&decoded);
            if !s.is_empty() && !names.contains(&s) {
                names.push(s);
            }
        } else if let Some((idx, is_ext, has_lz)) = parse_rfc2231_section(param, b"name") {
            name_slots.insert(idx, is_ext, has_lz, value);
        } else if param.eq_ignore_ascii_case(b"filename") {
            let s = crate::bytes::text(&value);
            if s.is_empty() {
                *saw_empty_filename = true;
            } else {
                *hdr_has_plain_filename = true;
                if !disp_strict
                    || header_had_nul
                    || param_had_nul
                    || ws_before_eq
                    || ws_after_eq
                    || param != b"filename"
                    || single_quoted
                    || unclosed_quote
                    || unquoted
                    || value.contains(&0)
                {
                    *lenient_plain_filename = true;
                }
                if !plain_filenames.contains(&s) {
                    plain_filenames.push(s);
                }
            }
        } else if param.eq_ignore_ascii_case(b"filename*") {
            let decoded = decode_lenient_ext_value(&value);
            let s = crate::bytes::text(&decoded);
            if !s.is_empty() && !star_filenames.contains(&s) {
                star_filenames.push(s);
            }
        } else if let Some((idx, is_ext, has_lz)) = parse_rfc2231_section(param, b"filename") {
            file_slots.insert(idx, is_ext, has_lz, value);
        }
    }
    name_slots.assemble(names);
    file_slots.assemble(star_filenames);
}

/// Lenient RFC 8187 / RFC 2231 `charset'lang'percent-encoded` decoder.
pub(super) fn decode_lenient_ext_value(raw: &[u8]) -> Vec<u8> {
    let payload = if let Some(q1) = wafi_common::find::byte(b'\'', raw) {
        if let Some(q2) = wafi_common::find::byte(b'\'', &raw[q1 + 1..]) {
            &raw[q1 + 1 + q2 + 1..]
        } else {
            raw
        }
    } else {
        raw
    };
    wafi_common::percent::decode(payload).into_owned()
}
