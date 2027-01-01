//! The body read line by line: parts, their headers, and the strict flags.

use super::disposition::{content_disposition, disposition_error, file_names};
use super::salvage::{SalvageBudget, SalvagePart, is_lenient_delimiter, salvage_lines};
use super::transfer::transfer_decoded;
use super::{MAX_HEADER, Multipart, MultipartFlags, PART_HEADERS_NAME_LIMIT, Part};

/// C's `isspace`: space, and tab through carriage return.
pub(super) fn is_space(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

/// The bytes before the first NUL: v3 compares boundary lines as C strings.
fn until_nul(s: &[u8]) -> &[u8] {
    wafi_common::find::byte(0, s).map_or(s, |i| &s[..i])
}

/// `s` without its trailing CRs and LFs (v3's `chomp`).
pub(super) fn chomp(s: &[u8]) -> &[u8] {
    let n = s
        .iter()
        .rev()
        .take_while(|&&c| c == b'\r' || c == b'\n')
        .count();
    &s[..s.len() - n]
}

/// How a line ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ending {
    Crlf,
    Lf,
    /// Nothing held (no data line before).
    None,
}

impl Ending {
    pub(super) fn bytes(self) -> &'static [u8] {
        match self {
            Ending::Crlf => b"\r\n",
            Ending::Lf => b"\n",
            Ending::None => b"",
        }
    }
}

/// The part being read.
#[derive(Default)]
pub(super) struct Current {
    pub(super) name: String,
    /// Whether each parameter was given, whatever its value: a repeat is a
    /// duplicate even after an empty first value
    pub(super) has_name: bool,
    pub(super) has_filename: bool,
    pub(super) has_filename_star: bool,
    pub(super) filename: Vec<u8>,
    /// `filename*`, decoded
    pub(super) filename_star: Vec<u8>,
    pub(super) filename_charset: String,
    pub(super) filename_language: String,
    /// Every `filename` and decoded `filename*` value the Content-Disposition
    /// gave, repeats included, for a part whose headers are rejected
    pub(super) given_filenames: Vec<Vec<u8>>,
    /// (name, value), the value folded lines joined
    pub(super) headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The header names, lower case, once there are many: a part may have
    /// thousands, and each new one is checked against the others
    names: Option<std::collections::HashSet<Vec<u8>>>,
    /// The header that a folded line continues
    last_header: Option<usize>,
    /// The header line being read, for `MULTIPART_PART_HEADERS`
    last_line: Vec<u8>,
    /// It was folded: it is then `Name: value`, made when it is complete
    /// (once, not per folded line)
    last_line_folded: bool,
    /// The header lines read
    lines: Vec<Vec<u8>>,
    pub(super) value: Vec<u8>,
    /// Byte offset inside the raw request body where this part's value begins
    /// (`None` if no data line has been read yet) and ends (exclusive).
    pub(super) raw_value_start: Option<usize>,
    pub(super) raw_value_end: usize,
    pub(super) in_headers: bool,
    /// A file part (a non-empty `filename`), whose content is not counted
    /// toward `SecRequestBodyNoFilesLimit`
    is_file: bool,
}

impl Current {
    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }

    /// Whether a header of this name (any case) was given.
    fn has_header(&self, name: &[u8]) -> bool {
        match &self.names {
            Some(names) => names.contains(&name.to_ascii_lowercase()),
            None => self
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name)),
        }
    }

    fn add_header(&mut self, name: &[u8], value: &[u8]) {
        const INDEXED: usize = 16;
        if let Some(names) = &mut self.names {
            names.insert(name.to_ascii_lowercase());
        } else if self.headers.len() == INDEXED {
            let mut names: std::collections::HashSet<Vec<u8>> = self
                .headers
                .iter()
                .map(|(n, _)| n.to_ascii_lowercase())
                .collect();
            names.insert(name.to_ascii_lowercase());
            self.names = Some(names);
        }
        self.headers.push((name.to_vec(), value.to_vec()));
        self.last_header = Some(self.headers.len() - 1);
    }

    /// The header line read so far is complete.
    fn end_line(&mut self) {
        if std::mem::take(&mut self.last_line_folded) {
            if let Some((name, value)) = self.last_header.map(|i| &self.headers[i]) {
                self.last_line = [name.as_slice(), b": ", value.as_slice()].concat();
            }
        }
        if !self.last_line.is_empty() {
            self.lines.push(std::mem::take(&mut self.last_line));
        }
    }
}

pub(super) struct Parser<'a> {
    boundary: &'a [u8],
    /// `--` and the boundary, anywhere in a line
    finder: wafi_common::find::Finder,
    mp: &'a mut Multipart,
    current: Option<Current>,
    boundaries: usize,
    complete: bool,
    /// The previous data line's ending, which belongs to the content only if
    /// another data line follows (before a delimiter it is the delimiter's)
    held: Ending,
    /// The previous line ended in LF alone (v3's `m_crlf_state_buf_end == 2`)
    after_lf: bool,
    /// The part's data has begun (v3's `m_mpp_substate_part_data_read`)
    data_read: bool,
    /// `unmatched_boundary` was set before the first delimiter, where it is
    /// not part data and stays 1
    unmatched_in_preamble: bool,
    /// The part name copies `MULTIPART_PART_HEADERS` holds, in bytes
    name_copies: usize,
    /// `SecRequestBodyNoFilesLimit`: with it, the name copies count toward
    /// it rather than toward [`PART_HEADERS_NAME_LIMIT`]
    no_files_limit: Option<usize>,
    /// Start offset of a real boundary delimiter skipped by v3's
    /// `!self.data_read && self.boundaries > 0` check (for example a colon
    /// boundary `boundary="a:b"` in part headers, or an empty file part
    /// immediately followed by `--<boundary>`).
    open_skipped_start: Option<usize>,
    /// Disjoint `(start, end)` ranges of `body` swallowed after a skipped
    /// delimiter up to the next strict delimiter resync, salvaged at completion
    /// without duplicating strictly parsed parts.
    skipped_ranges: Vec<(usize, usize)>,
}

/// Why `Parser::line` stopped strict v3 parsing on a line, guiding
/// `Parser::salvage_from` so normal body/header lines are never misclassified
/// as boundary delimiters.
#[derive(Copy, Clone, Eq, PartialEq)]
enum LineFail {
    /// `Parser::delimiter` rejected trailing bytes after `--<boundary>`.
    Delimiter,
    /// `Parser::line` rejected `--"<boundary>` or `-- <boundary>`.
    QuotedOrWsBoundary,
    /// `Parser::header` or `MAX_HEADER` failed on a non-blank header line.
    Header,
    /// `Parser::end_of_headers` failed on the blank line ending part headers.
    EndOfHeaders,
}

impl<'a> Parser<'a> {
    pub(super) fn new(
        boundary: &'a str,
        mp: &'a mut Multipart,
        no_files_limit: Option<usize>,
    ) -> Self {
        let delimiter = [b"--", boundary.as_bytes()].concat();
        Parser {
            boundary: boundary.as_bytes(),
            finder: wafi_common::find::Finder::new(&delimiter),
            mp,
            current: None,
            boundaries: 0,
            complete: false,
            held: Ending::None,
            after_lf: false,
            data_read: false,
            unmatched_in_preamble: false,
            name_copies: 0,
            no_files_limit,
            open_skipped_start: None,
            skipped_ranges: Vec::new(),
        }
    }

    pub(super) fn run(mut self, body: &[u8]) {
        if body.is_empty() {
            // v3 checks for a final boundary only once it has seen data
            return;
        }
        let mut pos = 0;
        while let Some(i) = wafi_common::find::byte(b'\n', &body[pos..]) {
            let line_start = pos;
            let line = &body[pos..=pos + i];
            pos += i + 1;
            if let Err(fail) = self.line(line, line_start) {
                self.salvage_from(body, line_start, pos, fail);
                return;
            }
            if self.complete {
                self.mp.flags.data_after |= pos < body.len();
                self.salvage_skipped_ranges(body);
                return;
            }
        }
        self.finish(&body[pos..], pos);
        if let Some(skip_start) = self.open_skipped_start.take() {
            self.skipped_ranges.push((skip_start, body.len()));
        }
        self.salvage_skipped_ranges(body);
    }

    /// Salvage parts from disjoint slices where strict v3 skipped a real
    /// boundary delimiter because `!self.data_read && self.boundaries > 0`.
    fn salvage_skipped_ranges(&mut self, body: &[u8]) {
        if self.skipped_ranges.is_empty() {
            return;
        }
        let ranges = std::mem::take(&mut self.skipped_ranges);
        let mut budget = SalvageBudget::new(body.len());
        for (start, end) in ranges {
            if start < end && end <= body.len() {
                salvage_lines(
                    self.boundary,
                    &body[..end],
                    start,
                    None,
                    self.mp,
                    &mut budget,
                    false,
                );
            }
        }
    }

    /// The boundary-like line was not this body's: noted, and kept at 1 when
    /// it comes before the first delimiter.
    fn unmatched(&mut self) {
        self.mp.flags.unmatched_boundary = 1;
        if self.boundaries == 0 {
            self.unmatched_in_preamble = true;
        }
    }

    /// One line, its LF included; `Err(LineFail)` when strict parsing must stop.
    fn line(&mut self, line: &[u8], line_start: usize) -> Result<(), LineFail> {
        let (content, ending) = match line.strip_suffix(b"\r\n") {
            Some(c) => (c, Ending::Crlf),
            None => (&line[..line.len() - 1], Ending::Lf),
        };
        let b = self.boundary;
        let mut delimiter = false;
        // Any line starting with `--` is tested, however short
        // (GHSA-7q3j-r64m-8gqp)
        if line.starts_with(b"--") {
            let c = until_nul(line);
            if c[2..].starts_with(b) {
                if self.after_lf {
                    self.mp.flags.lf_line = true;
                }
                if !self.data_read && self.boundaries > 0 {
                    // A delimiter where the part's data should begin: v3
                    // does not take it as one
                    self.mp.flags.invalid_part = true;
                    if is_lenient_delimiter(content, b, false).is_some() {
                        self.open_skipped_start.get_or_insert(line_start);
                    }
                } else {
                    if !self.delimiter(line, &content[2 + b.len()..], ending) {
                        return Err(LineFail::Delimiter);
                    }
                    if let Some(skip_start) = self.open_skipped_start.take() {
                        self.skipped_ranges.push((skip_start, line_start));
                    }
                    delimiter = true;
                }
            } else {
                // It looks like a boundary but is not this body's
                if self.mp.flags.boundary_quoted && c.get(2) == Some(&b'"') && c[3..].starts_with(b)
                {
                    self.mp.fatal("Multipart: Invalid boundary (quotes).");
                    return Err(LineFail::QuotedOrWsBoundary);
                }
                let ws = c[2..].iter().take_while(|&&c| is_space(c)).count();
                if ws > 0 && c[2 + ws..].starts_with(b) {
                    self.mp.fatal("Multipart: Invalid boundary (whitespace).");
                    return Err(LineFail::QuotedOrWsBoundary);
                }
                self.unmatched();
            }
        }
        // `--` and the boundary inside a line: a backend that does not need
        // a line break before a delimiter splits the part there
        // (GHSA-2292-qq94-gv8r)
        if !delimiter && self.finder.find(&line[1..]).is_some() {
            self.unmatched();
            self.mp.flags.invalid_part = true;
        }
        if !delimiter {
            match self.current.as_mut() {
                // Before the first boundary: ignored, and flagged
                None => self.mp.flags.data_before = true,
                Some(current) if current.in_headers => {
                    if line.len() > MAX_HEADER {
                        self.mp.flags.invalid_part = true;
                        self.mp.fatal(format!(
                            "Multipart: Part header line over {MAX_HEADER} bytes long"
                        ));
                        return Err(LineFail::Header);
                    }
                    if let Err(e) = self.header(line) {
                        self.mp.flags.invalid_part = true;
                        self.mp.fatal(e);
                        let fail = if line == b"\r\n" || line == b"\n" {
                            LineFail::EndOfHeaders
                        } else {
                            LineFail::Header
                        };
                        return Err(fail);
                    }
                }
                Some(current) => {
                    if !current.is_file {
                        self.mp.no_files_length += self.held.bytes().len() + content.len();
                    }
                    current.value.extend_from_slice(self.held.bytes());
                    current.value.extend_from_slice(content);
                    if current.raw_value_start.is_none() {
                        current.raw_value_start = Some(line_start);
                    }
                    current.raw_value_end = line_start + content.len();
                    self.data_read = true;
                    self.held = ending;
                }
            }
        }
        self.after_lf = ending == Ending::Lf;
        Ok(())
    }

    /// A line holding the boundary; `rest` is what follows it before the
    /// line ending.
    fn delimiter(&mut self, line: &[u8], rest: &[u8], ending: Ending) -> bool {
        let is_final = rest.starts_with(b"--");
        let rest = if is_final { &rest[2..] } else { rest };
        // The boundary must end its line
        if !rest.is_empty() {
            self.mp.fatal(format!(
                "Multipart: Invalid boundary: {}",
                crate::bytes::text(until_nul(line))
            ));
            return false;
        }
        match ending {
            Ending::Crlf => self.mp.flags.crlf_line = true,
            _ => self.mp.flags.lf_line = true,
        }
        self.close_part();
        self.next_part(is_final);
        true
    }

    /// After a delimiter: the next part, or the end.
    fn next_part(&mut self, is_final: bool) {
        if is_final {
            self.complete = true;
        } else {
            self.current = Some(Current {
                in_headers: true,
                ..Current::default()
            });
            self.data_read = false;
        }
        // The line that looked like a boundary was followed by a delimiter,
        // so it was most likely part data starting with `--`
        if self.mp.flags.unmatched_boundary == 1 && !self.unmatched_in_preamble {
            self.mp.flags.unmatched_boundary = 2;
        }
        self.boundaries += 1;
        self.held = Ending::None;
    }

    /// v3's `process_boundary`: the part read so far is kept if it has a name.
    fn close_part(&mut self) {
        let Some(c) = self.current.take() else {
            return;
        };
        // Each entry copies the part name. They count toward
        // SecRequestBodyNoFilesLimit when it is set, else on their own
        // toward v3's default (GHSA-rhcj-369w-cjx7); past it, no more are
        // stored.
        let (counted, limit) = match self.no_files_limit {
            Some(limit) => (&mut self.mp.no_files_length, limit),
            None => (&mut self.name_copies, PART_HEADERS_NAME_LIMIT),
        };
        for line in &c.lines {
            if *counted > limit {
                break;
            }
            *counted += c.name.len();
            if *counted > limit {
                self.mp.part_headers_limit_exceeded |= self.no_files_limit.is_none();
                break;
            }
            self.mp
                .part_headers
                .push((c.name.clone(), crate::bytes::text(line)));
        }
        if c.name.is_empty() {
            self.mp.flags.invalid_part = true;
            return;
        }
        let raw_value_span = c
            .raw_value_start
            .filter(|&start| c.raw_value_end > start)
            .map(|start| start..c.raw_value_end);
        if let Some(span) = &raw_value_span {
            self.mp.value_spans.push((c.name.clone(), span.clone()));
        }
        // Only a non-empty `filename` makes a part a file (v3.0.19's
        // `process_part_header`); `FILES` then holds `filename*` and
        // `filename` both when they differ (`multipart_complete`)
        let mut filenames = Vec::new();
        if !c.filename.is_empty() {
            if !c.filename_star.is_empty() {
                filenames.push(crate::bytes::text(&c.filename_star));
            }
            if c.filename != c.filename_star {
                filenames.push(crate::bytes::text(&c.filename));
            }
        }
        // A form field sent quoted-printable or base64 is also inspected
        // decoded, as a backend that decodes it reads it (as Coraza does):
        // RFC 7578 deprecates the header, and it still sets the strict error.
        let decoded_views = if filenames.is_empty() {
            transfer_decoded(&c.headers, &c.value)
        } else {
            Vec::new()
        };
        if !decoded_views.is_empty() {
            self.mp.parts.push(Part {
                name: c.name.clone(),
                filenames: Vec::new(),
                value: c.value,
                raw_value_span: raw_value_span.clone(),
            });
            for decoded in decoded_views {
                self.mp.parts.push(Part {
                    name: c.name.clone(),
                    filenames: Vec::new(),
                    value: decoded,
                    raw_value_span: raw_value_span.clone(),
                });
            }
            return;
        }
        self.mp.parts.push(Part {
            name: c.name,
            filenames,
            value: c.value,
            raw_value_span,
        });
    }

    /// Parsing stopped in a part's headers: the file names its
    /// Content-Disposition headers give are still exposed as `FILES` (see
    /// the module note).
    fn salvage(&mut self) {
        let Some(c) = self.current.take() else {
            return;
        };
        if !c.in_headers {
            // Cut short in its data: the part keeps what it held so far
            // (the module note), as close_part keeps a complete one.
            self.current = Some(c);
            self.close_part();
            return;
        }
        let mut given = Vec::new();
        let mut name = c.name;
        for (header, value) in &c.headers {
            if !header.eq_ignore_ascii_case(b"content-disposition") {
                continue;
            }
            let mut scratch = Current::default();
            let _ = content_disposition(
                value,
                &mut scratch,
                &mut MultipartFlags::default(),
                &mut Vec::new(),
                &mut (false, false),
            );
            given.extend(scratch.given_filenames);
            if name.is_empty() {
                name = scratch.name;
            }
        }
        // Then those of a repeated Content-Disposition, or of a parameter
        // repeated in it
        given.extend(c.given_filenames);
        let mut filenames: Vec<String> = Vec::new();
        for f in given.iter().filter(|f| !f.is_empty()) {
            let f = crate::bytes::text(f);
            if !filenames.contains(&f) {
                filenames.push(f);
            }
        }
        if !filenames.is_empty() {
            self.mp.parts.push(Part {
                name,
                filenames,
                value: Vec::new(),
                raw_value_span: None,
            });
        }
    }

    /// Parsing stopped on a fatal line error (e.g. NUL byte in part headers,
    /// malformed/duplicate header, invalid Content-Disposition, or a boundary
    /// line with trailing whitespace/quotes): keep all v3 flags and errors
    /// intact while linearly salvaging the current part and every remaining
    /// part into `mp.parts` and `mp.value_spans` so backend-readable fields
    /// are never dropped uninspected when no `REQBODY_ERROR` rule denies.
    fn salvage_from(
        &mut self,
        body: &[u8],
        failed_line_start: usize,
        next_pos: usize,
        fail: LineFail,
    ) {
        let failed_line = &body[failed_line_start..next_pos];
        let (failed_content, failed_ending) = match failed_line.strip_suffix(b"\r\n") {
            Some(c) => (c, Ending::Crlf),
            None => match failed_line.strip_suffix(b"\n") {
                Some(c) => (c, Ending::Lf),
                None => (failed_line, Ending::None),
            },
        };
        // First salvage any earlier disjoint skipped-delimiter ranges.
        self.salvage_skipped_ranges(body);

        // If the currently failing part swallowed an earlier real delimiter
        // (e.g., `boundary="a:b"` accepted as header `--a: b` before Part 2's
        // duplicate `Content-Disposition` failed), emit Part 1 cleanly and
        // re-salvage from that skipped delimiter so Part 2 is not merged into
        // Part 1's `filename` file part.
        if let Some(skip_start) = self.open_skipped_start.take() {
            let mut skip_budget = SalvageBudget::new(body.len());
            if let Some(c) = self.current.take() {
                SalvagePart::from_current(c, Ending::None).finish(self.mp, &mut skip_budget);
            }
            let mut pass_budget = SalvageBudget::new(body.len());
            salvage_lines(
                self.boundary,
                body,
                skip_start,
                None,
                self.mp,
                &mut pass_budget,
                false,
            );
            return;
        }

        let mut budget = SalvageBudget::new(body.len());
        // Only treat `-- <boundary>` / `--"<boundary>"` as delimiters when no
        // standard `--<boundary>` has appeared yet. Even then, if a standard
        // `--<boundary>` delimiter appears later in `body[next_pos..]` (for
        // example a preamble `-- B\r\n` before standard `--B\r\n` parts),
        // also run a strict-delimiter pass (`allow_quoted_or_ws = false`) so
        // an attacker cannot use preamble `-- B` to enable later in-body
        // `-- B--` truncation of RFC 2046 parts.
        let allow_qws = self.boundaries == 0 && fail == LineFail::QuotedOrWsBoundary;

        let initial_part: Option<SalvagePart> = match fail {
            LineFail::Header => {
                if let Some(is_final) = is_lenient_delimiter(failed_content, self.boundary, false) {
                    if let Some(c) = self.current.take() {
                        SalvagePart::from_current(c, Ending::None).finish(self.mp, &mut budget);
                    }
                    if is_final {
                        None
                    } else {
                        Some(SalvagePart::new())
                    }
                } else {
                    self.current.take().map(|c| {
                        let mut part = SalvagePart::from_current(c, Ending::None);
                        part.push_header_line(failed_content);
                        part
                    })
                }
            }
            LineFail::EndOfHeaders => self.current.take().map(|c| {
                let mut part = SalvagePart::from_current(c, Ending::None);
                part.in_headers = false;
                part
            }),
            LineFail::Delimiter | LineFail::QuotedOrWsBoundary => {
                let delim_match = if fail == LineFail::Delimiter {
                    is_lenient_delimiter(failed_content, self.boundary, false)
                } else if allow_qws {
                    is_lenient_delimiter(failed_content, self.boundary, true)
                } else {
                    None
                };
                if let Some(is_final) = delim_match {
                    if let Some(c) = self.current.take() {
                        if !c.in_headers {
                            self.current = Some(c);
                            self.close_part();
                        } else {
                            SalvagePart::from_current(c, Ending::None).finish(self.mp, &mut budget);
                        }
                    }
                    if is_final {
                        None
                    } else {
                        Some(SalvagePart::new())
                    }
                } else {
                    // Non-whitespace trailing text (e.g. `--B--notaboundary`,
                    // `--Bx`) or `-- B` after a real `--B` is RFC 2046 body or
                    // header text, NOT a boundary delimiter: keep the current
                    // part open and append the failed line verbatim.
                    self.current.take().map(|c| {
                        let mut part = SalvagePart::from_current(c, self.held);
                        if part.in_headers {
                            part.push_header_line(failed_content);
                        } else {
                            part.push_data_line(
                                failed_content,
                                failed_line_start,
                                failed_ending,
                                &mut budget,
                            );
                        }
                        part
                    })
                }
            }
        };

        if allow_qws {
            let std_delim = [b"--", self.boundary].concat();
            if wafi_common::find::Finder::new(&std_delim)
                .find(&body[next_pos..])
                .is_some()
            {
                let mut strict_budget = SalvageBudget::new(body.len());
                salvage_lines(
                    self.boundary,
                    body,
                    next_pos,
                    None,
                    self.mp,
                    &mut strict_budget,
                    false,
                );
            }
        }

        salvage_lines(
            self.boundary,
            body,
            next_pos,
            initial_part,
            self.mp,
            &mut budget,
            allow_qws,
        );
    }

    /// v3's `process_part_header`, for one line of a part's head, its line
    /// ending included. An error stops parsing.
    fn header(&mut self, line: &[u8]) -> Result<(), String> {
        if line.contains(&0) {
            return Err("Multipart: Nul byte in part headers.".into());
        }
        self.mp.no_files_length += line.len();
        let mut content = &line[..line.len() - 1];
        if let Some(c) = content.strip_suffix(b"\r") {
            self.mp.flags.crlf_line = true;
            content = c;
        } else {
            self.mp.flags.lf_line = true;
        }
        // A CR only in the CRLF that ends the line: backends that end a
        // header line at a bare CR read the part headers differently
        // (GHSA-fh6q-524m-g494)
        if content.contains(&b'\r') {
            self.mp.flags.invalid_part = true;
        }
        if line == b"\r\n" || line == b"\n" {
            return self.end_of_headers();
        }
        let current = self.current.as_mut().expect("in a part");
        if is_space(line[0]) {
            self.mp.flags.header_folding = true;
            let n = line.iter().take_while(|&&c| is_space(c)).count();
            // RFC 2557: folding is SP or HTAB, but PHP and perhaps others
            // take any whitespace, so it is accepted, flagged
            if line[..n].iter().any(|&c| c != b' ' && c != b'\t') {
                self.mp.flags.invalid_header_folding = true;
            }
            let Some(last) = current.last_header else {
                return Err("Multipart: Invalid part header (folding error).".into());
            };
            let value = &mut current.headers[last].1;
            value.push(b' ');
            value.extend_from_slice(chomp(&line[n..]));
            if value.len() > MAX_HEADER {
                return Err("Multipart: Part header too long.".into());
            }
            current.last_line_folded = true;
            return Ok(());
        }
        current.end_line();
        let Some(colon) = wafi_common::find::byte(b':', line) else {
            return Err(format!(
                "Multipart: Invalid part header (colon missing): {}",
                crate::bytes::text(line)
            ));
        };
        let name = &line[..colon];
        if name.is_empty() {
            return Err("Multipart: Invalid part header (header name missing).".into());
        }
        if name.iter().any(|&c| !(33..=126).contains(&c)) {
            return Err("Multipart: Invalid part header (contains invalid character).".into());
        }
        let value = chomp(trim_start(&line[colon + 1..]));
        if current.has_header(name) {
            self.mp.flags.duplicate_part_header = true;
            // Kept for `salvage`, not as the part's header
            if name.eq_ignore_ascii_case(b"content-disposition") {
                let mut scratch = Current::default();
                let _ = content_disposition(
                    value,
                    &mut scratch,
                    &mut MultipartFlags::default(),
                    &mut Vec::new(),
                    &mut (false, false),
                );
                current.given_filenames.extend(scratch.given_filenames);
            }
            return Err(format!(
                "Multipart: Duplicate part header: {}.",
                crate::bytes::text(name)
            ));
        }
        current.add_header(name, value);
        current.last_line = content.to_vec();
        Ok(())
    }

    /// The empty line after a part's headers.
    fn end_of_headers(&mut self) -> Result<(), String> {
        let current = self.current.as_mut().expect("in a part");
        current.end_line();
        let Some(disposition) = current.header("Content-Disposition").map(<[u8]>::to_vec) else {
            return Err("Multipart: Part missing Content-Disposition header.".into());
        };
        let mut spaces = (false, false);
        if let Err(rc) = content_disposition(
            &disposition,
            current,
            &mut self.mp.flags,
            &mut self.mp.names,
            &mut spaces,
        ) {
            return Err(format!(
                "Multipart: Invalid Content-Disposition header ({rc}): {}: {}",
                disposition_error(rc),
                crate::bytes::text(&disposition)
            ));
        }
        file_names(current, self.mp);
        if current.name.is_empty() {
            return Err("Multipart: Content-Disposition header missing name field.".into());
        }
        // Whitespace around the `=` of a parameter: backends with crude
        // parsers may not see the parameter at all (GHSA-mm72-hhwm-8428)
        let (filename_space, name_space) = spaces;
        if filename_space {
            return Err("Multipart: Invalid Content-Disposition header (filename).".into());
        }
        if name_space {
            return Err("Multipart: Invalid Content-Disposition header (name).".into());
        }
        // A part with a multipart media type of its own holds a nested body,
        // which is not parsed: report it (GHSA-f2wv-xwh6-49f2). Leading
        // control characters and non-ASCII (Unicode white space) are
        // skipped, as backends trim them before they read the media type.
        if let Some(ct) = current.header("Content-Type") {
            let start = ct.iter().take_while(|&&c| c <= 0x20 || c >= 0x80).count();
            let media = &ct[start..];
            if media.len() >= 9
                && media[..9].eq_ignore_ascii_case(b"multipart")
                && media
                    .get(9)
                    .is_none_or(|&c| c == b'/' || c == b';' || c <= 0x20 || c >= 0x80)
            {
                self.mp.flags.nested_multipart = true;
                self.mp.flags.invalid_part = true;
            }
        }
        current.in_headers = false;
        current.is_file = !current.filename.is_empty();
        current.last_header = None;
        self.data_read = false;
        Ok(())
    }

    /// v3's `multipart_complete`, for a body that did not end in its final
    /// boundary; `rest` is what follows the last line ending. A final
    /// boundary with no line ending after it is the end; anything else is
    /// an error, but not one of the strict checks (v3 computes
    /// `MULTIPART_STRICT_ERROR` before it looks).
    fn finish(&mut self, rest: &[u8], rest_start: usize) {
        // An unterminated line long enough for v3 to read some of it
        if rest.len() >= MAX_HEADER {
            match &self.current {
                None => self.mp.flags.data_before = true,
                Some(c) if c.in_headers => {
                    self.mp.flags.invalid_part = true;
                    self.mp.fatal(format!(
                        "Multipart: Part header line over {MAX_HEADER} bytes long"
                    ));
                    self.salvage();
                    return;
                }
                Some(_) => {}
            }
        }
        if self.boundaries == 0 {
            self.mp.fail("Multipart: No boundaries found in payload.");
            return;
        }
        let b = self.boundary;
        if rest.len() == b.len() + 4
            && rest.starts_with(b"--")
            && rest[2..].starts_with(b)
            && rest.ends_with(b"--")
        {
            if self.after_lf {
                self.mp.flags.lf_line = true;
            }
            if !self.data_read {
                // It looks like the final boundary, but it is where part
                // data should begin
                self.mp.flags.invalid_part = true;
            }
            self.close_part();
            self.next_part(true);
            return;
        }
        // The part the body ended in, with no final boundary, keeps what it
        // held, the unterminated last line too (the module note): its value
        // is inspected, and its span recorded for audit redaction.
        if let Some(c) = self.current.as_mut().filter(|c| !c.in_headers) {
            if !rest.is_empty() {
                if !c.is_file {
                    self.mp.no_files_length += self.held.bytes().len() + rest.len();
                }
                c.value.extend_from_slice(self.held.bytes());
                c.value.extend_from_slice(rest);
                c.raw_value_start.get_or_insert(rest_start);
                c.raw_value_end = rest_start + rest.len();
            }
            self.close_part();
        }
        self.mp.fail("Multipart: Final boundary missing.");
    }
}

pub(super) fn trim_start(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&c| c == b' ' || c == b'\t').count();
    &s[n..]
}

/// RFC 2616's token characters, as v3's `is_token_char`.
pub(super) fn is_token_char(c: u8) -> bool {
    c > 32 && c < 127 && !b"()<>@,;:\\\"/[]?=".contains(&c)
}

/// What an unquoted `name` or `filename` value may hold without
/// `invalid_quoting`: RFC 9110's tchar without `*` and `'`, which some
/// backends end or drop a value at.
pub(super) fn is_unquoted_value_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&+-.^_`|~".contains(&c)
}
