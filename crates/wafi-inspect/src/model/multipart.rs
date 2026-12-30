//! The `multipart/form-data` request body processor.
//!
//! It follows libmodsecurity v3.0.19's (`src/request_body_processor/multipart.cc`):
//! the boundary's checks in the Content-Type, the body read line by line, the
//! part headers and their Content-Disposition parsed as strictly, and the
//! flags behind `MULTIPART_STRICT_ERROR`, which a deployment denies on (the
//! recommended rule 200003). The body is bytes: a file part is never decoded
//! as text to be split.
//!
//! v3 reads lines through a 4 KiB buffer, so a part header line longer than
//! that is an error, as here; other lines are read whole, which gives the
//! same parts.
//!
//! Departures, where ModSecurity's behaviour is a gap rather than a
//! semantic:
//! - The parts read before an error are kept, the one the body or the error
//!   cut short included, with what it held so far. v3 drops every argument
//!   and file of a body that did not parse to its final boundary, which
//!   leaves them to no rule but one on `REQBODY_ERROR`; backends (PHP, Go's
//!   `mime/multipart`) still read such a body's parts.
//! - After a part-header or Content-Type error (#126 / WAFFLED E14), `REQBODY_ERROR`
//!   and the strict flags are still set, and the processor salvages remaining
//!   parts and best-effort boundaries (including RFC 2231 `boundary*0`+`boundary*1`
//!   and quoted/NUL-tainted part headers) into `ARGS_POST` / `FILES` so OWASP CRS
//!   still inspects embedded payloads even when `200002` is disabled.
//! - A part whose headers are rejected (v3 stops there) still has the file
//!   names of each of its Content-Disposition headers in `FILES`: a backend
//!   that reads the header its own way, or takes the other of two, would
//!   store the file under one of them.
//! - The file limit (`MULTIPART_FILE_LIMIT_EXCEEDED`) is reached only when
//!   uploads are written to disk (`SecUploadFileLimit` with
//!   `SecUploadKeepFiles` or `SecTmpSaveUploadedFiles`), as in v3; the
//!   request data sets it (`super::uploads`).
//!
//! Ported from the processor in PQCrypta/pqcrypta-proxy's vendored copy of
//! this crate (Apache-2.0).

/// What the strict checks found, each backing a `MULTIPART_*` variable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartFlags {
    /// `MULTIPART_BOUNDARY_QUOTED`: the boundary was quoted in the Content-Type.
    pub boundary_quoted: bool,
    /// `MULTIPART_BOUNDARY_WHITESPACE`: whitespace around `boundary=`.
    pub boundary_whitespace: bool,
    /// `MULTIPART_MISSING_SEMICOLON`: no `;` before the boundary parameter.
    pub missing_semicolon: bool,
    /// `MULTIPART_DATA_BEFORE`: content before the first boundary.
    pub data_before: bool,
    /// `MULTIPART_DATA_AFTER`: content after the final boundary.
    pub data_after: bool,
    /// `MULTIPART_HEADER_FOLDING`: a part header continued on the next line.
    pub header_folding: bool,
    /// `MULTIPART_INVALID_HEADER_FOLDING`: folded with neither space nor tab.
    pub invalid_header_folding: bool,
    /// `MULTIPART_LF_LINE`: a header or boundary line ended in LF alone.
    pub lf_line: bool,
    /// A header or boundary line ended in CRLF (with `lf_line`,
    /// `MULTIPART_CRLF_LF_LINES`: mixed line endings).
    pub crlf_line: bool,
    /// `MULTIPART_INVALID_QUOTING`: a Content-Disposition value quoted, or
    /// left unquoted, so that backends can read it differently; or an
    /// unquoted boundary with a character that needs quoting.
    pub invalid_quoting: bool,
    /// `MULTIPART_INVALID_PART`: a part without a name, a boundary where a
    /// part's data should begin or inside a line, a part header that could
    /// not be read, `filename*` without `filename`, or a nested multipart
    /// part.
    pub invalid_part: bool,
    /// A part header, or a Content-Disposition parameter, given twice.
    pub duplicate_part_header: bool,
    /// `MULTIPART_FILE_LIMIT_EXCEEDED`: more files than SecUploadFileLimit
    /// were to be written (see the module note).
    pub file_limit_exceeded: bool,
    /// A part declares a multipart media type: its body is not parsed, so
    /// the files in it reach no rule (GHSA-f2wv-xwh6-49f2). Part of the
    /// strict error, with `invalid_part`.
    pub nested_multipart: bool,
    /// `MULTIPART_UNMATCHED_BOUNDARY`: 1 for a line that looks like a
    /// boundary but is not this body's (or the boundary inside a line), 2
    /// once a delimiter follows such a line inside a part, which is most
    /// likely part data such as a PEM file. 0 for a body without one. Not
    /// part of the strict error.
    pub unmatched_boundary: u8,
    /// Parsing stopped on an error (v3's `m_flag_error`).
    pub fatal: bool,
}

impl MultipartFlags {
    /// `MULTIPART_STRICT_ERROR`: the flags v3 ORs into it.
    pub fn strict_error(&self) -> bool {
        self.fatal
            || self.boundary_quoted
            || self.boundary_whitespace
            || self.data_before
            || self.data_after
            || self.duplicate_part_header
            || self.header_folding
            || self.lf_line
            || self.missing_semicolon
            || self.invalid_quoting
            || self.invalid_part
            || self.invalid_header_folding
            || self.file_limit_exceeded
            || self.nested_multipart
    }
}

/// One named part of the body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Part {
    /// The Content-Disposition `name`.
    pub name: String,
    /// The part's `FILES` values; empty for a form field. A part is a file
    /// only with a non-empty `filename`, as in v3.0.19 and PHP: `filename*`
    /// alone leaves it a form field (and sets `invalid_part`). With both,
    /// the decoded `filename*` comes first, then `filename` when it differs,
    /// so a rule on `FILES` sees the name whichever one a backend takes.
    pub filenames: Vec<String>,
    /// The part's content, its framing removed.
    pub value: Vec<u8>,
    /// Raw byte span of this part's value in the original request body, if
    /// non-empty, carried 1-to-1 onto every emitted `Part` (including
    /// transfer-decoded views) so `Ir::spans()` needs no name-based matching.
    pub raw_value_span: Option<std::ops::Range<usize>>,
}

impl Part {
    /// Whether the part is a file upload (`FILES`) rather than a form field.
    pub fn is_file(&self) -> bool {
        !self.filenames.is_empty()
    }
}

/// What the processor extracted, and what it found wrong.
#[derive(Debug, Clone, Default)]
pub struct Multipart {
    /// The named parts, in order. A part without a name is dropped (and
    /// `invalid_part` set), as in v3.
    pub parts: Vec<Part>,
    /// `MULTIPART_PART_HEADERS`: (part name, the header line as received,
    /// without its line ending; a folded header as `Name: value` with its
    /// lines joined by one space), for every part, named or not.
    pub part_headers: Vec<(String, String)>,
    /// `MULTIPART_NAME`: the `name` of every Content-Disposition, as it is
    /// read (before the rest of the header is).
    pub names: Vec<String>,
    /// `MULTIPART_FILENAME`: (part name, file name) for every
    /// Content-Disposition that parsed, as v3 sets it: `filename*` when not
    /// empty, else `filename`; both, `filename` first, when they differ.
    pub filenames: Vec<(String, String)>,
    /// `MULTIPART_FILENAME_CHARSET`: (part name, charset) of a non-empty
    /// `filename*`.
    pub filename_charsets: Vec<(String, String)>,
    /// `MULTIPART_FILENAME_LANGUAGE`: (part name, language) of a non-empty
    /// `filename*` that gives one.
    pub filename_languages: Vec<(String, String)>,
    /// A part's `filename` and `filename*` differ (v3.0.19 sets
    /// `TX:MSC_MULTIPART_FILENAME_MISMATCH`, which the recommended rule
    /// 200005 denies on). Not part of the strict error.
    pub filename_mismatch: bool,
    /// The part names `MULTIPART_PART_HEADERS` repeats for each header line
    /// went over [`PART_HEADERS_NAME_LIMIT`]; the lines after that are not
    /// stored. A request body error (GHSA-rhcj-369w-cjx7).
    pub part_headers_limit_exceeded: bool,
    /// What `SecRequestBodyNoFilesLimit` counts (v3's
    /// `m_reqbody_no_files_length`): the part header lines, the content of
    /// the form fields and, when that limit is set, the part names
    /// `MULTIPART_PART_HEADERS` repeats.
    pub no_files_length: usize,
    /// The flags.
    pub flags: MultipartFlags,
    /// Raw byte ranges `(field_name, value_range)` within the original request
    /// body for every named part (including file uploads and unclosed trailing
    /// parts), so audit redaction uses the exact spans parsed here with zero
    /// parser differential.
    pub value_spans: Vec<(String, std::ops::Range<usize>)>,
    /// The first error, for `REQBODY_ERROR_MSG`; any error sets `REQBODY_ERROR`.
    pub error: Option<String>,
}

impl Multipart {
    fn fail(&mut self, msg: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(msg.into());
        }
    }

    fn fatal(&mut self, msg: impl Into<String>) {
        self.flags.fatal = true;
        self.fail(msg);
    }
}

/// v3's `MULTIPART_BUF_SIZE`: the longest part header line, its line ending
/// included, and the longest part header, folded lines joined.
const MAX_HEADER: usize = 4096;

/// v3's `kRequestBodyNoFilesDefaultLimit`, which bounds the copies of the
/// part name that `MULTIPART_PART_HEADERS` stores, one per header line.
pub const PART_HEADERS_NAME_LIMIT: usize = 1 << 20;

/// Extract the boundary token from a `multipart/form-data` Content-Type using
/// the exact same rules as [`parse`].
pub fn extract_boundary(content_type: &str) -> Option<String> {
    let content_type = content_type.trim_matches([' ', '\t']);
    boundary(content_type, &mut MultipartFlags::default()).ok()
}

/// Parse a `multipart/form-data` body given its Content-Type, and
/// `SecRequestBodyNoFilesLimit` if set.
pub fn parse(content_type: &str, body: &[u8], no_files_limit: Option<usize>) -> Multipart {
    parse_with_extra_cts(content_type, &[], body, no_files_limit)
}

/// Parse a `multipart/form-data` body using `content_type` for primary ModSecurity
/// v3 validation/flags, and when `extra_cts` is non-empty (multiple or comma-folded
/// `Content-Type` headers), also salvage boundaries from every header in `extra_cts`
/// so first-wins and last-wins backends cannot hide parts behind an ambiguous header.
pub fn parse_with_extra_cts(
    content_type: &str,
    extra_cts: &[&str],
    body: &[u8],
    no_files_limit: Option<usize>,
) -> Multipart {
    let mut mp = Multipart::default();
    // Whitespace around a header value is not part of it (RFC 9110, section
    // 5.5); v3.0.19 trims it when the header is added
    let content_type = content_type.trim_matches([' ', '\t']);
    match boundary(content_type, &mut mp.flags) {
        Ok(b) => {
            Parser::new(&b, &mut mp, no_files_limit).run(body);
            if !extra_cts.is_empty() {
                salvage_on_ct_headers(extra_cts, Some(b.as_str()), body, &mut mp);
            } else if mp.flags.invalid_quoting {
                // Unquoted boundary with tspecials/whitespace/quotes (e.g.
                // `boundary=real,charset=utf-8` or `boundary='real'`): backends
                // such as Tomcat truncate at the delimiter while v3 uses the
                // whole token. Salvage backend-truncated boundary variants too.
                salvage_on_ct_headers(&[content_type], Some(b.as_str()), body, &mut mp);
            }
        }
        Err(e) => {
            mp.fatal(e);
            if extra_cts.is_empty() {
                salvage_on_ct_headers(&[content_type], None, body, &mut mp);
            } else {
                salvage_on_ct_headers(extra_cts, None, body, &mut mp);
            }
        }
    }
    mp
}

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

/// The boundary, from the Content-Type, with v3's checks and flags.
fn boundary(ct: &str, flags: &mut MultipartFlags) -> Result<String, String> {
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
    // Only whitespace and one `;` between the media type and the parameter
    let mut semicolon = false;
    for c in ct[MIME.len()..at].bytes() {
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

/// C's `isspace`: space, and tab through carriage return.
fn is_space(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

/// The bytes before the first NUL: v3 compares boundary lines as C strings.
fn until_nul(s: &[u8]) -> &[u8] {
    wafi_common::find::byte(0, s).map_or(s, |i| &s[..i])
}

/// `s` without its trailing CRs and LFs (v3's `chomp`).
fn chomp(s: &[u8]) -> &[u8] {
    let n = s
        .iter()
        .rev()
        .take_while(|&&c| c == b'\r' || c == b'\n')
        .count();
    &s[..s.len() - n]
}

/// How a line ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Crlf,
    Lf,
    /// Nothing held (no data line before).
    None,
}

impl Ending {
    fn bytes(self) -> &'static [u8] {
        match self {
            Ending::Crlf => b"\r\n",
            Ending::Lf => b"\n",
            Ending::None => b"",
        }
    }
}

/// The part being read.
#[derive(Default)]
struct Current {
    name: String,
    /// Whether each parameter was given, whatever its value: a repeat is a
    /// duplicate even after an empty first value
    has_name: bool,
    has_filename: bool,
    has_filename_star: bool,
    filename: Vec<u8>,
    /// `filename*`, decoded
    filename_star: Vec<u8>,
    filename_charset: String,
    filename_language: String,
    /// Every `filename` and decoded `filename*` value the Content-Disposition
    /// gave, repeats included, for a part whose headers are rejected
    given_filenames: Vec<Vec<u8>>,
    /// (name, value), the value folded lines joined
    headers: Vec<(Vec<u8>, Vec<u8>)>,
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
    value: Vec<u8>,
    /// Byte offset inside the raw request body where this part's value begins
    /// (`None` if no data line has been read yet) and ends (exclusive).
    raw_value_start: Option<usize>,
    raw_value_end: usize,
    in_headers: bool,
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

struct Parser<'a> {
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
    fn new(boundary: &'a str, mp: &'a mut Multipart, no_files_limit: Option<usize>) -> Self {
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

    fn run(mut self, body: &[u8]) {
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

fn trim_start(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&c| c == b' ' || c == b'\t').count();
    &s[n..]
}

/// RFC 2616's token characters, as v3's `is_token_char`.
fn is_token_char(c: u8) -> bool {
    c > 32 && c < 127 && !b"()<>@,;:\\\"/[]?=".contains(&c)
}

/// What an unquoted `name` or `filename` value may hold without
/// `invalid_quoting`: RFC 9110's tchar without `*` and `'`, which some
/// backends end or drop a value at.
fn is_unquoted_value_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&+-.^_`|~".contains(&c)
}

/// A part's value as its `Content-Transfer-Encoding` (quoted-printable or
/// base64) decodes it, returning distinct non-empty decoded views that differ
/// from `value`.
fn transfer_decoded(headers: &[(Vec<u8>, Vec<u8>)], value: &[u8]) -> Vec<Vec<u8>> {
    let Some(hdr) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-transfer-encoding"))
    else {
        return Vec::new();
    };
    let encoding = hdr.1.trim_ascii().to_ascii_lowercase();
    let mut views = Vec::new();
    let mut push_unique = |decoded: Vec<u8>| {
        if !decoded.is_empty() && decoded != value && !views.contains(&decoded) {
            views.push(decoded);
        }
    };
    match encoding.as_slice() {
        b"quoted-printable" => push_unique(quoted_printable(value)),
        b"base64" => {
            let has_pad = value.contains(&b'=');
            let has_nl = value.contains(&b'\n');
            let has_url_chars = value.contains(&b'-') || value.contains(&b'_');
            let alphabets: &[bool] = if has_url_chars {
                &[false, true]
            } else {
                &[false]
            };
            for &url_safe in alphabets {
                if let Some(v) = lenient_base64(value, url_safe) {
                    push_unique(v);
                }
                if has_pad {
                    // Node.js `Buffer.from(..., 'base64')` and Perl
                    // `MIME::Base64::decode_base64` stop at the first `=`.
                    if let Some(v) = base64_stop_at_pad(value, url_safe) {
                        push_unique(v);
                    }
                    // PHP non-strict `base64_decode` ignores all `=` bytes and
                    // continues decoding subsequent Base64 characters.
                    if let Some(v) = base64_skip_padding(value, url_safe) {
                        push_unique(v);
                    }
                    // Streaming decoders (GNU `base64 -d`, OpenSSL
                    // `EVP_DecodeUpdate`) flush on padding and continue
                    // decoding concatenated Base64 blocks.
                    if let Some(v) = base64_concatenated(value, url_safe) {
                        push_unique(v);
                    }
                    // OpenSSL `EVP_DecodeBlock` / `openssl base64 -d -A`
                    // (`BIO_FLAGS_BASE64_NO_NL`) reads raw 1024-byte chunks,
                    // decodes `=` as sextet `0`, ignores trailing `len % 4`
                    // bytes on the final chunk, and trims trailing `=` on the
                    // last complete quantum of each 1024-byte chunk.
                    if let Some(v) = base64_pad_as_zero_chunked(value, url_safe) {
                        push_unique(v);
                    }
                    if let Some(v) = base64_pad_as_zero(value, url_safe) {
                        push_unique(v);
                    }
                }
                if has_nl {
                    // Exact OpenSSL MIME mode (`BIO_f_base64` / `openssl base64 -d`):
                    // runs OpenSSL's `b64_read` + `EVP_DecodeUpdate`/`EVP_DecodeFinal`
                    // state machine (1024-byte `tmp` buffer, `'-'` `B64_EOF`, blank-line
                    // `start` exit, `>= 1024`-byte line remainder handling).
                    if !url_safe {
                        if let Some(v) = openssl_mime_base64(value) {
                            push_unique(v);
                        }
                    }
                    // Valid-line fallback for URL-safe or mid-stream-skipping
                    // line-oriented MIME Base64 decoders.
                    if let Some(v) = base64_valid_lines(value, url_safe) {
                        push_unique(v);
                    }
                }
            }
        }
        _ => {}
    }
    views
}

fn b64_val(b: u8, url_safe: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

/// Lenient MIME Base64 decoding (RFC 2045 §6.8 + unpadded inputs): ignores
/// non-alphabet bytes, ignores stray `=` characters that do not form a valid
/// end-of-quantum padding terminator (matching Python `binascii.a2b_base64`),
/// accepts missing `=` padding, and ignores non-zero unused trailing bits.
fn lenient_base64(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        i += 1;
        if b == b'=' {
            match q_len {
                3 => {
                    out.push((q[0] << 2) | (q[1] >> 4));
                    out.push((q[1] << 4) | (q[2] >> 2));
                    q_len = 0;
                    break;
                }
                2 => {
                    // Stop only if a second `=` arrives before the next Base64
                    // alphabet character (matching `binascii.a2b_base64`).
                    let has_second_pad = value[i..].iter().find_map(|&next| {
                        if next == b'=' {
                            Some(true)
                        } else if b64_val(next, url_safe).is_some() {
                            Some(false)
                        } else {
                            None
                        }
                    });
                    if has_second_pad == Some(true) {
                        out.push((q[0] << 2) | (q[1] >> 4));
                        q_len = 0;
                        break;
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// Node.js `Buffer.from(..., 'base64')` / Perl `MIME::Base64::decode_base64`
/// view: terminates immediately upon encountering any `=` character regardless
/// of quantum alignment.
fn base64_stop_at_pad(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    for &b in value {
        if b == b'=' {
            break;
        }
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// PHP non-strict `base64_decode` view: ignores all `=` and non-alphabet bytes
/// so mid-stream `=` cannot hide trailing Base64 characters.
fn base64_skip_padding(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    for &b in value {
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// Concatenated-block streaming Base64 view (GNU `base64 -d`, OpenSSL
/// `EVP_DecodeUpdate`): flushes the partial quantum on `=` padding (including
/// OpenSSL's `q_len == 1` `===` padding block) and resets `q_len` to keep
/// decoding subsequent Base64 blocks.
fn base64_concatenated(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_len = 0usize;
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        i += 1;
        if b == b'=' {
            match q_len {
                3 => {
                    out.push((q[0] << 2) | (q[1] >> 4));
                    out.push((q[1] << 4) | (q[2] >> 2));
                    q_len = 0;
                }
                2 => {
                    let mut j = i;
                    let mut second_pad = None;
                    while j < value.len() {
                        if value[j] == b'=' {
                            second_pad = Some(j);
                            break;
                        }
                        if b64_val(value[j], url_safe).is_some() {
                            break;
                        }
                        j += 1;
                    }
                    if let Some(pad_idx) = second_pad {
                        out.push((q[0] << 2) | (q[1] >> 4));
                        q_len = 0;
                        i = pad_idx + 1;
                    }
                }
                1 => {
                    // OpenSSL `EVP_DecodeUpdate` completes a 4-char quantum on
                    // `c===` (`q_len == 1` followed by two more `=` pads) and
                    // continues decoding the next 4-char block cleanly.
                    let mut j = i;
                    let mut pads_seen = 1usize;
                    let mut end_idx = None;
                    while j < value.len() {
                        if value[j] == b'=' {
                            pads_seen += 1;
                            if pads_seen == 3 {
                                end_idx = Some(j);
                                break;
                            }
                        } else if b64_val(value[j], url_safe).is_some() {
                            break;
                        }
                        j += 1;
                    }
                    if let Some(pad_idx) = end_idx {
                        q_len = 0;
                        i = pad_idx + 1;
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some(v) = b64_val(b, url_safe) {
            q[q_len] = v;
            q_len += 1;
            if q_len == 4 {
                out.push((q[0] << 2) | (q[1] >> 4));
                out.push((q[1] << 4) | (q[2] >> 2));
                out.push((q[2] << 6) | q[3]);
                q_len = 0;
            }
        }
    }
    match q_len {
        2 => out.push((q[0] << 2) | (q[1] >> 4)),
        3 => {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
        }
        _ => {}
    }
    (!out.is_empty()).then_some(out)
}

/// Exact OpenSSL `BIO_FLAGS_BASE64_NO_NL` (`openssl base64 -d -A` /
/// `EVP_DecodeBlock`) view: processes raw 1024-byte (`B64_BLOCK_SIZE2`)
/// chunks, records trailing `=` trim from the raw 4-byte-aligned chunk
/// (matching `b64_read`), strips leading `SP`/`HTAB` (`B64_WS`) and trailing
/// `SP`/`HTAB`/`CR`/`LF`/`'-'` (`B64_NOT_BASE64`, while `len > 3`), verifies
/// the stripped length is a non-empty multiple of 4, decodes every `=` as
/// sextet `0`, and applies the recorded trailing `=` trim per chunk.
fn base64_pad_as_zero_chunked(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    const B64_BLOCK_SIZE2: usize = 1024;
    let is_leading_ws = |b: u8| matches!(b, b' ' | b'\t');
    let is_trailing_ignorable = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'-');
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    for chunk in value.chunks(B64_BLOCK_SIZE2) {
        let usable = chunk.len() & !3;
        if usable == 0 {
            continue;
        }
        let raw_usable = &chunk[..usable];
        let pad_trim = if raw_usable[usable - 1] == b'=' {
            if usable >= 2 && raw_usable[usable - 2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        let mut slice = raw_usable;
        while let Some(&first) = slice.first() {
            if is_leading_ws(first) {
                slice = &slice[1..];
            } else {
                break;
            }
        }
        while slice.len() > 3 && is_trailing_ignorable(slice[slice.len() - 1]) {
            slice = &slice[..slice.len() - 1];
        }
        if slice.is_empty() || !slice.len().is_multiple_of(4) {
            return (!out.is_empty()).then_some(out);
        }
        let start_len = out.len();
        let (quads, _) = slice.as_chunks::<4>();
        for quad in quads {
            let mut q = [0u8; 4];
            for (idx, &b) in quad.iter().enumerate() {
                if b == b'=' {
                    q[idx] = 0;
                } else if let Some(v) = b64_val(b, url_safe) {
                    q[idx] = v;
                } else {
                    return (!out.is_empty()).then_some(out);
                }
            }
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
            out.push((q[2] << 6) | q[3]);
        }
        let emitted = out.len() - start_len;
        out.truncate(out.len() - pad_trim.min(emitted));
    }
    (!out.is_empty()).then_some(out)
}

/// Lenient `EVP_DecodeBlock` view (ignoring whitespace / non-alphabet bytes):
/// decodes every `=` byte inside a 4-character quantum as sextet `0` and trims
/// trailing `=` padding at the end of the final complete quantum.
fn base64_pad_as_zero(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let mut q = [0u8; 4];
    let mut q_pad = [false; 4];
    let mut q_len = 0usize;
    let mut last_q_pad = [false; 4];
    let mut had_full_q = false;
    for &b in value {
        let (v, is_pad) = if b == b'=' {
            (0u8, true)
        } else if let Some(v) = b64_val(b, url_safe) {
            (v, false)
        } else {
            continue;
        };
        q[q_len] = v;
        q_pad[q_len] = is_pad;
        q_len += 1;
        if q_len == 4 {
            out.push((q[0] << 2) | (q[1] >> 4));
            out.push((q[1] << 4) | (q[2] >> 2));
            out.push((q[2] << 6) | q[3]);
            last_q_pad = q_pad;
            had_full_q = true;
            q_len = 0;
        }
    }
    if q_len == 0 && had_full_q {
        if last_q_pad[3] {
            out.pop();
            if last_q_pad[2] {
                out.pop();
            }
        }
    } else {
        match q_len {
            2 => out.push((q[0] << 2) | (q[1] >> 4)),
            3 => {
                out.push((q[0] << 2) | (q[1] >> 4));
                if !q_pad[2] {
                    out.push((q[1] << 4) | (q[2] >> 2));
                }
            }
            _ => {}
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Exact OpenSSL 3.x MIME Base64 decoder (`BIO_f_base64` / `openssl base64 -d`),
/// matching `crypto/evp/bio_b64.c::b64_read` + `crypto/evp/encode.c::EVP_DecodeUpdate`
/// / `EVP_DecodeFinal` byte-for-byte:
/// - 1024-byte (`B64_BLOCK_SIZE2`) `tmp` buffer and `tmp_nl` long-line flag.
/// - `SP`/`HTAB` (`B64_WS`), `CR` (`B64_CR`), `LF` (`B64_EOLN`), and `'-'` (`B64_EOF`).
/// - Blank/whitespace lines exit `start` (`k == 1`), PEM/dash lines return `k == 0`
///   with empty output and stay in `start` until a valid line begins, and once
///   started `'-'` stops decoding (`seof = 0`) and flushes buffered quads.
fn openssl_mime_base64(value: &[u8]) -> Option<Vec<u8>> {
    const B64_BLOCK_SIZE2: usize = 1024;
    const B64_WS: u8 = 0xE0;
    const B64_CR: u8 = 0xF0;
    const B64_EOLN: u8 = 0xF1;
    const B64_EOF: u8 = 0xF2;
    const B64_ERROR: u8 = 0xFF;

    #[inline]
    fn conv_ascii2bin(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 0,
            b' ' | b'\t' => B64_WS,
            b'\r' => B64_CR,
            b'\n' => B64_EOLN,
            b'-' => B64_EOF,
            _ => B64_ERROR,
        }
    }

    #[inline]
    fn is_not_b64(v: u8) -> bool {
        (v | 0x13) == 0xF3
    }

    fn evp_decode_block(d: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        let mut i = 0;
        let mut n = d.len();
        while i < n && conv_ascii2bin(d[i]) == B64_WS {
            i += 1;
        }
        while n > i && is_not_b64(conv_ascii2bin(d[n - 1])) {
            n -= 1;
        }
        let len = n - i;
        if !len.is_multiple_of(4) {
            return None;
        }
        let start = out.len();
        let (quads, _) = d[i..n].as_chunks::<4>();
        for quad in quads {
            let a = conv_ascii2bin(quad[0]);
            let b = conv_ascii2bin(quad[1]);
            let c = conv_ascii2bin(quad[2]);
            let e = conv_ascii2bin(quad[3]);
            if (a | b | c | e) & 0x80 != 0 {
                out.truncate(start);
                return None;
            }
            let l = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (e as u32);
            out.push(((l >> 16) & 0xFF) as u8);
            out.push(((l >> 8) & 0xFF) as u8);
            out.push((l & 0xFF) as u8);
        }
        Some(out.len() - start)
    }

    struct EvpCtx {
        num: usize,
        enc_data: [u8; 64],
    }

    impl EvpCtx {
        fn new() -> Self {
            Self {
                num: 0,
                enc_data: [0u8; 64],
            }
        }
        fn init(&mut self) {
            self.num = 0;
        }
    }

    /// Exact OpenSSL 3.x `crypto/evp/encode.c::EVP_DecodeUpdate` returning
    /// `(rv, written)` so `b64_read` sees OpenSSL's `*outl` (`num`) even when
    /// `rv == -1` after flushing an earlier 64-byte block.
    fn evp_decode_update(ctx: &mut EvpCtx, data: &[u8], out: &mut Vec<u8>) -> (i32, usize) {
        let mut n = ctx.num;
        let mut eof = 0usize;
        let mut seof = -1i32;
        if n > 0 && ctx.enc_data[n - 1] == b'=' {
            eof += 1;
            if n > 1 && ctx.enc_data[n - 2] == b'=' {
                eof += 1;
            }
        }
        if data.is_empty() {
            return (0, 0);
        }
        let out_start = out.len();
        for &b in data {
            let v = conv_ascii2bin(b);
            if v == B64_ERROR {
                ctx.num = n;
                return (-1, out.len() - out_start);
            }
            if b == b'=' {
                eof += 1;
                if eof > 2 {
                    ctx.num = n;
                    return (-1, out.len() - out_start);
                }
            } else if eof > 0 && !is_not_b64(v) {
                ctx.num = n;
                return (-1, out.len() - out_start);
            }
            if v == B64_EOF {
                seof = 0;
                break;
            }
            if !is_not_b64(v) {
                ctx.enc_data[n] = b;
                n += 1;
                if n == 64 {
                    let Some(written) = evp_decode_block(&ctx.enc_data[..64], out) else {
                        ctx.num = n;
                        return (-1, out.len() - out_start);
                    };
                    if eof > written {
                        ctx.num = n;
                        return (-1, out.len() - out_start);
                    }
                    out.truncate(out.len() - eof);
                    n = 0;
                }
            }
        }
        if n > 0 {
            if n.is_multiple_of(4) {
                let Some(written) = evp_decode_block(&ctx.enc_data[..n], out) else {
                    ctx.num = n;
                    return (-1, out.len() - out_start);
                };
                if eof > written {
                    ctx.num = n;
                    return (-1, out.len() - out_start);
                }
                out.truncate(out.len() - eof);
                n = 0;
            } else if seof == 0 {
                ctx.num = n;
                return (-1, out.len() - out_start);
            }
        }
        ctx.num = n;
        let written = out.len() - out_start;
        let rv = if seof == 0 || (eof > 0 && n == 0) {
            0
        } else {
            1
        };
        (rv, written)
    }

    fn evp_decode_final(ctx: &mut EvpCtx, out: &mut Vec<u8>) -> i32 {
        if ctx.num != 0 {
            let n = ctx.num;
            let mut eof = 0usize;
            if ctx.enc_data[n - 1] == b'=' {
                eof += 1;
                if n > 1 && ctx.enc_data[n - 2] == b'=' {
                    eof += 1;
                }
            }
            let out_start = out.len();
            let Some(written) = evp_decode_block(&ctx.enc_data[..n], out) else {
                out.truncate(out_start);
                return -1;
            };
            if eof > written {
                out.truncate(out_start);
                return -1;
            }
            out.truncate(out.len() - eof);
            ctx.init();
        }
        1
    }

    // Mirror OpenSSL 3.x `crypto/evp/bio_b64.c::b64_read` with a fixed
    // 1024-byte `tmp` array so shift lengths, `p == q` fall-throughs, and
    // post-loop `(j == i) && (num == 0)` double-shifts match byte-for-byte.
    let mut tmp = [0u8; B64_BLOCK_SIZE2];
    let mut tmp_len = 0usize;
    let mut probe = Vec::with_capacity(B64_BLOCK_SIZE2);
    let mut tmp_nl = false;
    let mut start = true;
    let mut cont = 1i32;
    let mut ctx = EvpCtx::new();
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(value.len() * 3 / 4);

    while cont > 0 {
        let take = (B64_BLOCK_SIZE2 - tmp_len).min(value.len() - pos);
        let (mut i, read_ok) = if take == 0 {
            cont = 0;
            if tmp_len == 0 {
                break;
            }
            let i = tmp_len;
            tmp_len = 0;
            (i, false)
        } else {
            tmp[tmp_len..tmp_len + take].copy_from_slice(&value[pos..pos + take]);
            pos += take;
            let i = tmp_len + take;
            tmp_len = i;
            (i, true)
        };
        if read_ok && start {
            let mut p = 0usize;
            let mut q = 0usize;
            let mut num = 0usize;
            let mut j = 0usize;
            while j < i {
                let ch = tmp[q];
                q += 1;
                if ch != b'\n' {
                    j += 1;
                    continue;
                }
                if tmp_nl {
                    p = q;
                    tmp_nl = false;
                    j += 1;
                    continue;
                }
                probe.clear();
                let (k, written) = evp_decode_update(&mut ctx, &tmp[p..q], &mut probe);
                num = written;
                if k <= 0 && num == 0 && start {
                    ctx.init();
                } else {
                    if p != 0 {
                        i -= p;
                        tmp.copy_within(p..p + i, 0);
                    }
                    start = false;
                    break;
                }
                p = q;
                j += 1;
            }
            if j == i && num == 0 {
                if p == 0 {
                    if i == B64_BLOCK_SIZE2 {
                        tmp_nl = true;
                        tmp_len = 0;
                    }
                    continue;
                } else if p != q {
                    let n = q - p;
                    tmp.copy_within(p..p + n, 0);
                    tmp_len = n;
                    ctx.init();
                    continue;
                } else {
                    tmp_len = 0;
                }
            } else {
                tmp_len = 0;
            }
            ctx.init();
            start = false;
        } else if read_ok {
            tmp_len = 0;
        }
        if !read_ok && start {
            break;
        }
        let out_start = out.len();
        let (k, _) = evp_decode_update(&mut ctx, &tmp[..i], &mut out);
        if k < 0 {
            out.truncate(out_start);
            cont = -1;
            break;
        }
        if k == 0 {
            cont = 0;
            break;
        }
    }
    if cont == 0 {
        let _ = evp_decode_final(&mut ctx, &mut out);
    }
    (!out.is_empty()).then_some(out)
}

/// Line-oriented MIME Base64 view for URL-safe inputs and non-OpenSSL
/// line-filtering decoders:
/// - Treats only `SP`, `HTAB`, and `CR` (`B64_WS`, never `0x0B`/`0x0C`) as
///   ignorable whitespace anywhere inside a line.
/// - Treats blank/whitespace-only lines as exiting the leading-header phase
///   (`started = true`) and treats `'-'` as an end-of-stream marker when
///   `!url_safe` (matching OpenSSL `B64_EOF`).
/// - Skips invalid lines (non-Base64 bytes, malformed `=`, or leading lines
///   whose raw length before `\n` is `>= 1024` bytes, including `\r`).
/// - Counts only non-`B64_WS` Base64/`=` bytes toward quantum alignment.
fn base64_valid_lines(value: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    const B64_BLOCK_SIZE2: usize = 1024;
    let is_b64_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\r');
    let mut filtered = Vec::with_capacity(value.len());
    let mut line_buf = Vec::new();
    let mut skipped_any = false;
    let mut started = false;
    let mut accumulated = 0usize;
    let mut pos = 0usize;
    while pos < value.len() {
        let (mut raw_line, is_eof_line, next_pos) =
            match wafi_common::find::byte(b'\n', &value[pos..]) {
                Some(rel) => {
                    let nl = pos + rel;
                    (&value[pos..nl], nl + 1 == value.len(), nl + 1)
                }
                None => (&value[pos..], false, value.len()),
            };
        pos = next_pos;
        if !started && raw_line.len() >= B64_BLOCK_SIZE2 {
            skipped_any = true;
            if is_eof_line {
                let rem_start = (raw_line.len() / B64_BLOCK_SIZE2) * B64_BLOCK_SIZE2;
                raw_line = &raw_line[rem_start..];
            } else {
                continue;
            }
        }
        line_buf.clear();
        let mut valid = true;
        let mut hit_dash_eof = false;
        let mut pad_count = 0usize;
        for &b in raw_line {
            if is_b64_ws(b) {
                continue;
            }
            if !url_safe && b == b'-' {
                hit_dash_eof = true;
                break;
            }
            if b == b'=' {
                pad_count += 1;
                line_buf.push(b);
            } else if pad_count == 0 && b64_val(b, url_safe).is_some() {
                line_buf.push(b);
            } else {
                valid = false;
                break;
            }
        }
        if valid && line_buf.is_empty() {
            if hit_dash_eof {
                skipped_any = true;
                if started {
                    break;
                }
            } else {
                started = true;
            }
            continue;
        }
        if valid
            && pad_count > 0
            && (pad_count > 2 || !(accumulated + line_buf.len()).is_multiple_of(4))
        {
            valid = false;
        }
        if valid {
            started = true;
            filtered.extend_from_slice(&line_buf);
            accumulated += line_buf.len();
            if hit_dash_eof {
                skipped_any = true;
                break;
            }
        } else {
            skipped_any = true;
        }
    }
    if !skipped_any || filtered.is_empty() {
        return None;
    }
    lenient_base64(&filtered, url_safe)
}

/// Quoted-printable decoded (RFC 2045 §6.7): `=XX` a byte, `=` followed by
/// optional horizontal transport padding (`SP`/`HTAB`) and CRLF/LF a soft
/// line break, anything else as it is.
fn quoted_printable(value: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'=' {
            if let (Some(&h), Some(&l)) = (value.get(i + 1), value.get(i + 2)) {
                if let (Some(h), Some(l)) = (hex(h), hex(l)) {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
            }
            // RFC 2045 §6.7 rule 5: soft line break permits trailing SP/HTAB
            // transport padding between `=` and the line break.
            let mut j = i + 1;
            while matches!(value.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            match &value[j..] {
                [b'\r', b'\n', ..] => {
                    i = j + 2;
                    continue;
                }
                [b'\n', ..] => {
                    i = j + 1;
                    continue;
                }
                _ => {}
            }
        }
        out.push(value[i]);
        i += 1;
    }
    out
}

/// v3's `contains_rfc2047_encoded_word`: `=?charset?B?text?=` or `?Q?`, the
/// charset any text without `?`, the text possibly empty.
fn contains_rfc2047_encoded_word(s: &[u8]) -> bool {
    let Some(last_end) = wafi_common::find::sub_rev(s, b"?=") else {
        return false;
    };
    for p in wafi_common::find::sub_iter(s, b"=?") {
        let Some(q) = wafi_common::find::byte(b'?', &s[p + 2..]).map(|i| p + 2 + i) else {
            return false;
        };
        if q + 2 < s.len()
            && matches!(s[q + 1], b'B' | b'b' | b'Q' | b'q')
            && s[q + 2] == b'?'
            && last_end >= q + 3
        {
            return true;
        }
    }
    false
}

/// v3's `contentDispositionErrorMessage`.
fn disposition_error(rc: i32) -> &'static str {
    match rc {
        -1 => "disposition type is not form-data",
        -2 => "expected ';' after form-data",
        -3 => "missing parameter after ';'",
        -4 => "parameter has no value",
        -5 => "missing '=' after parameter name",
        -6 => "parameter value is empty",
        -7 => "end of header after opening quote",
        -8 => "backslash at end of quoted value",
        -10 => "closing quote not found",
        -11 => "unknown parameter",
        -12 => "expected ';' after parameter value",
        -13 => "expected '=' after parameter name",
        -14 => "duplicate name parameter",
        -15 => "duplicate filename or filename* parameter",
        -16 => "filename*: missing or invalid charset",
        -17 => "filename*: invalid language or closing quote not found",
        -18 => "filename*: invalid percent-encoding",
        -19 => "filename*: invalid character",
        _ => "unknown error",
    }
}

/// v3.0.19's `parse_content_disposition`: `form-data`, then `;`-separated
/// `name`, `filename` and `filename*` parameters, quoted or tokens. Anything
/// else is an error, numbered as v3 numbers it. `names` gets each `name` as
/// it is read (`MULTIPART_NAME`); `spaces` is whether a `filename`/`filename*`
/// and a `name` had whitespace around their `=`.
fn content_disposition(
    v: &[u8],
    part: &mut Current,
    flags: &mut MultipartFlags,
    names: &mut Vec<String>,
    spaces: &mut (bool, bool),
) -> Result<(), i32> {
    let at = |p: usize| v.get(p).copied().unwrap_or(0);
    let blank = |c: u8| c == b' ' || c == b'\t';
    let skip = |p: &mut usize| {
        while blank(at(*p)) {
            *p += 1;
        }
    };
    if !v.starts_with(b"form-data") {
        return Err(-1);
    }
    let mut p = "form-data".len();
    skip(&mut p);
    if p == v.len() {
        return Ok(());
    }
    if v[p] != b';' {
        return Err(-2);
    }
    p += 1;
    while p < v.len() {
        skip(&mut p);
        if p == v.len() {
            return Err(-3);
        }
        let start = p;
        while p < v.len() && v[p] != b'=' && !blank(v[p]) {
            p += 1;
        }
        if p == v.len() {
            return Err(-4);
        }
        let param = &v[start..p];
        let space_before_eq = v[p] != b'=';
        skip(&mut p);
        if p == v.len() {
            return Err(-5);
        }
        if v[p] != b'=' {
            return Err(-13);
        }
        p += 1;
        if space_before_eq || blank(at(p)) {
            match param {
                b"filename" | b"filename*" => spaces.0 = true,
                b"name" => spaces.1 = true,
                _ => {}
            }
        }
        skip(&mut p);
        if p == v.len() {
            return Err(-6);
        }
        let mut quote = 0u8;
        let mut value = Vec::new();
        if param == b"filename*" {
            ext_value(v, &mut p, part, flags, &mut value)?;
        } else if v[p] == b'"' || v[p] == b'\'' {
            // Both quotes are accepted, as some backends accept them, but
            // `'` is invalid quoting
            quote = v[p];
            if quote == b'\'' {
                flags.invalid_quoting = true;
            }
            p += 1;
            if p == v.len() {
                flags.invalid_quoting = true;
                return Err(-7);
            }
            while p < v.len() {
                if v[p] == b'\\' {
                    // Backends disagree on a backslash in a quoted field
                    // name (GHSA-qgf7-g997-9888)
                    if param == b"name" {
                        flags.invalid_quoting = true;
                    }
                    if p + 1 == v.len() {
                        flags.invalid_quoting = true;
                        return Err(-8);
                    }
                    // Only the quote and `\` can be escaped; another
                    // backslash is kept, as IE sends paths unescaped
                    if v[p + 1] == quote || v[p + 1] == b'\\' {
                        p += 1;
                    }
                } else if v[p] == quote {
                    break;
                }
                value.push(v[p]);
                p += 1;
            }
            if at(p) == quote {
                p += 1;
            } else {
                flags.invalid_quoting = true;
                return Err(-10);
            }
        } else {
            let s = p;
            while p < v.len() && is_token_char(v[p]) {
                p += 1;
            }
            value.extend_from_slice(&v[s..p]);
            if matches!(param, b"name" | b"filename")
                && !value.iter().all(|&c| is_unquoted_value_char(c))
            {
                flags.invalid_quoting = true;
            }
        }
        // A single quote in a value not in double quotes
        let validate_quotes = |flags: &mut MultipartFlags, value: &[u8]| {
            if quote != b'"' && value.contains(&b'\'') {
                flags.invalid_quoting = true;
            }
        };
        match param {
            b"name" => {
                validate_quotes(flags, &value);
                // Some backends decode an encoded-word in a field name
                // (GHSA-m5gx-rm2g-vhx4)
                if quote != 0 && contains_rfc2047_encoded_word(&value) {
                    flags.invalid_quoting = true;
                }
                if part.has_name {
                    flags.duplicate_part_header = true;
                    return Err(-14);
                }
                let name = crate::bytes::text(&value);
                names.push(name.clone());
                part.has_name = true;
                part.name = name;
            }
            b"filename" => {
                part.given_filenames.push(value.clone());
                if part.has_filename {
                    flags.duplicate_part_header = true;
                    return Err(-15);
                }
                validate_quotes(flags, &value);
                part.has_filename = true;
                part.filename = value;
            }
            b"filename*" => {
                part.given_filenames.push(value.clone());
                if part.has_filename_star {
                    flags.duplicate_part_header = true;
                    return Err(-15);
                }
                match charset_check(&part.filename_charset, &value) {
                    CharsetCheck::Allowed => {}
                    CharsetCheck::Label | CharsetCheck::Byte => flags.invalid_part = true,
                }
                part.has_filename_star = true;
                part.filename_star = value;
            }
            _ => return Err(-11),
        }
        if p < v.len() {
            // Whitespace after an unquoted name: parsers that read the
            // value up to the next `;` keep it in the name
            if param == b"name" && quote == 0 && blank(v[p]) {
                flags.invalid_quoting = true;
            }
            // A name or filename that ends the header with whitespace or a
            // `;`, or a filename followed by anything but `; `: some
            // backends then read the part otherwise (GHSA-mm72-hhwm-8428)
            if matches!(param, b"name" | b"filename") {
                let mut q = p;
                skip(&mut q);
                if at(q) == b';' {
                    q += 1;
                    skip(&mut q);
                }
                if q == v.len() || (param == b"filename" && !(v[p] == b';' && at(p + 1) == b' ')) {
                    flags.invalid_quoting = true;
                }
            }
            skip(&mut p);
            if p < v.len() {
                if v[p] != b';' {
                    // A quote before the bad character, or as it
                    if matches!(v[p - 1], b'\'' | b'"') || matches!(v[p], b'\'' | b'"') {
                        flags.invalid_quoting = true;
                    }
                    return Err(-12);
                }
                p += 1;
            }
        }
    }
    Ok(())
}

/// The end of v3.0.19's `parse_content_disposition`, once the header has
/// parsed: what `filename` and `filename*` together mean. Backends disagree
/// on which one they use (PHP and RFC 7578 take `filename`, RFC 2231
/// decoders `filename*`), so a difference is flagged and both are exposed.
fn file_names(part: &Current, mp: &mut Multipart) {
    let control = |s: &[u8]| s.iter().any(|&c| c < 0x20 || c == 0x7f);
    // `filename*` without a non-empty `filename`: a form field to backends
    // that know only `filename`, and so here (`close_part`)
    if part.has_filename_star && part.filename.is_empty() {
        mp.flags.invalid_part = true;
    }
    if part.has_filename_star && part.has_filename && part.filename_star != part.filename {
        mp.filename_mismatch = true;
        mp.filenames
            .push((part.name.clone(), crate::bytes::text(&part.filename)));
    }
    if (part.has_filename_star && part.filename_star.is_empty() && !part.filename.is_empty())
        || control(&part.filename)
        || control(&part.filename_star)
    {
        mp.flags.invalid_part = true;
    }
    if !part.filename_star.is_empty() {
        mp.filenames
            .push((part.name.clone(), crate::bytes::text(&part.filename_star)));
        if !part.filename_charset.is_empty() {
            mp.filename_charsets
                .push((part.name.clone(), part.filename_charset.clone()));
        }
        if !part.filename_language.is_empty() {
            mp.filename_languages
                .push((part.name.clone(), part.filename_language.clone()));
        }
    } else if !part.filename.is_empty() {
        mp.filenames
            .push((part.name.clone(), crate::bytes::text(&part.filename)));
    }
}

/// RFC 8187's ext-value for `filename*`: `charset'language'percent-encoded`,
/// its syntax checked as v3.0.19 checks it. The charset and language go to
/// `part`, the decoded value to `value`.
fn ext_value(
    v: &[u8],
    p: &mut usize,
    part: &mut Current,
    flags: &mut MultipartFlags,
    value: &mut Vec<u8>,
) -> Result<(), i32> {
    let start = *p;
    while *p < v.len() && (v[*p].is_ascii_alphanumeric() || b"!#$%&+-^_`{}~".contains(&v[*p])) {
        *p += 1;
    }
    if *p == start || v.get(*p) != Some(&b'\'') {
        // A double quote where the charset should be is a quoting problem
        if v.get(*p) == Some(&b'"') {
            flags.invalid_quoting = true;
        }
        return Err(-16);
    }
    part.filename_charset = crate::bytes::text(&v[start..*p]);
    *p += 1;
    // RFC 5646 language tag or nothing: any other byte would let a parser
    // that does not know `filename*` split the header differently
    // (GHSA-9mcv-6mfg-5rh7)
    let start = *p;
    while *p < v.len() && v[*p] != b'\'' {
        if !(v[*p].is_ascii_alphanumeric() || v[*p] == b'-') {
            flags.invalid_quoting = true;
            return Err(-17);
        }
        *p += 1;
    }
    if *p == v.len() {
        flags.invalid_quoting = true;
        return Err(-17);
    }
    part.filename_language = crate::bytes::text(&v[start..*p]);
    *p += 1;
    while *p < v.len() && v[*p] != b';' {
        let c = v[*p];
        if c == b'%' {
            let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16));
            match (hex(v.get(*p + 1)), hex(v.get(*p + 2))) {
                (Some(h), Some(l)) => value.push((h * 16 + l) as u8),
                _ => return Err(-18),
            }
            *p += 3;
        } else if c.is_ascii_alphanumeric() || b"!#$&+-.^_`~".contains(&c) {
            value.push(c);
            *p += 1;
        } else {
            if c == b'"' || c == b'\'' {
                flags.invalid_quoting = true;
            }
            return Err(-19);
        }
    }
    Ok(())
}

/// v3.0.19's `filename_star_charset_check`.
enum CharsetCheck {
    Allowed,
    /// A charset other than utf-8, iso-8859-1 or us-ascii
    Label,
    /// A byte the charset does not allow: 0x80-0x9f under iso-8859-1 (the
    /// WHATWG Encoding Standard reads that label as windows-1252, so
    /// backends disagree on them), 0x80 and up under us-ascii
    Byte,
}

fn charset_check(charset: &str, value: &[u8]) -> CharsetCheck {
    let high = if charset.eq_ignore_ascii_case("utf-8") {
        return CharsetCheck::Allowed;
    } else if charset.eq_ignore_ascii_case("iso-8859-1") {
        0x9f
    } else if charset.eq_ignore_ascii_case("us-ascii") {
        0xff
    } else {
        return CharsetCheck::Label;
    };
    if value.iter().any(|&c| (0x80..=high).contains(&c)) {
        CharsetCheck::Byte
    } else {
        CharsetCheck::Allowed
    }
}

/// Bounds CPU and memory consumed by lenient multipart salvage so hostile
/// bodies stay strictly `O(N)`.
struct SalvageBudget {
    remaining_bytes: usize,
    remaining_parts: usize,
}

impl SalvageBudget {
    fn new(body_len: usize) -> Self {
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

struct SalvagePart {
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
    in_headers: bool,
}

impl SalvagePart {
    fn new() -> Self {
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

    fn from_current(c: Current, held: Ending) -> Self {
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

    fn push_header_line(&mut self, line: &[u8]) {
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

    fn push_data_line(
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

    fn finish(self, mp: &mut Multipart, budget: &mut SalvageBudget) {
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

fn trim_ascii_slice(s: &[u8]) -> &[u8] {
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
fn is_lenient_delimiter(content: &[u8], boundary: &[u8], allow_quoted_or_ws: bool) -> Option<bool> {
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
fn salvage_lines(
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
fn decode_lenient_ext_value(raw: &[u8]) -> Vec<u8> {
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

/// Leniently extract candidate boundaries from one or more `Content-Type`
/// headers that actually occur in `body` (skipping `skip` when already parsed
/// strictly) and salvage their parts for inspection while keeping `mp.flags.fatal`
/// and `mp.error` untouched.
fn salvage_on_ct_headers<S: AsRef<str>>(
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Without SecRequestBodyNoFilesLimit.
    fn parse(content_type: &str, body: &[u8]) -> Multipart {
        super::parse(content_type, body, None)
    }

    const CT: &str = "multipart/form-data; boundary=XyZ";

    fn body(lines: &[&str], ending: &str) -> Vec<u8> {
        lines.join(ending).into_bytes()
    }

    fn ordinary() -> Vec<u8> {
        body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"field1\"",
                "",
                "value1",
                "--XyZ",
                "Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"",
                "Content-Type: text/plain",
                "",
                "line one",
                "line two",
                "--XyZ--",
                "",
            ],
            "\r\n",
        )
    }

    #[test]
    fn a_browser_body_is_clean() {
        let mp = parse(CT, &ordinary());
        assert_eq!(mp.error, None);
        assert!(!mp.flags.strict_error(), "{:?}", mp.flags);
        assert_eq!(mp.parts.len(), 2);
        assert_eq!(mp.parts[0].name, "field1");
        assert_eq!(mp.parts[0].value, b"value1");
        assert_eq!(mp.parts[1].filenames, ["a.txt"]);
        assert_eq!(mp.parts[1].value, b"line one\r\nline two");
        assert!(
            mp.part_headers
                .contains(&("upload".into(), "Content-Type: text/plain".into()))
        );
    }

    #[test]
    fn binary_content_is_kept_byte_for_byte() {
        let mut b =
            b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\n\r\n"
                .to_vec();
        b.extend_from_slice(&[0xff, 0x00, 0xfe, b'\r', b'\n', 0x80]);
        b.extend_from_slice(b"\r\n--XyZ--\r\n");
        let mp = parse(CT, &b);
        assert_eq!(mp.error, None);
        assert_eq!(mp.parts[0].value, [0xff, 0x00, 0xfe, b'\r', b'\n', 0x80]);
    }

    #[test]
    fn lf_line_endings_are_flagged_and_still_parsed() {
        let mp = parse(
            CT,
            &body(
                &[
                    "--XyZ",
                    "Content-Disposition: form-data; name=\"k\"",
                    "",
                    "v",
                    "--XyZ--",
                    "",
                ],
                "\n",
            ),
        );
        assert!(mp.flags.lf_line && mp.flags.strict_error());
        assert_eq!(mp.parts[0].value, b"v");
    }

    #[test]
    fn the_boundary_checks() {
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary=\"b1\"", &mut f).unwrap(),
            "b1"
        );
        assert!(f.boundary_quoted);
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary = b1", &mut f).unwrap(),
            " b1"
        );
        assert!(f.boundary_whitespace);
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data boundary=b1", &mut f).unwrap(),
            "b1"
        );
        assert!(f.missing_semicolon);
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary=b1; charset=utf-8", &mut f).unwrap(),
            "b1"
        );
        assert!(!f.boundary_quoted && !f.boundary_whitespace && !f.missing_semicolon);
        for bad in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=a; boundary=b",
            "multipart/form-data; BOUNDARY=a",
            "multipart/form-data; boundary=\"a",
            "multipart/form-data; boundary=a<b",
            "multipart/form-data; x=y; boundary=a",
        ] {
            assert!(
                boundary(bad, &mut MultipartFlags::default()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn data_before_and_after_are_flagged() {
        let mut b = b"preamble\r\n".to_vec();
        b.extend(ordinary());
        let mp = parse(CT, &b);
        assert!(mp.flags.data_before && mp.flags.strict_error());
        let mut b = ordinary();
        b.extend_from_slice(b"trailing");
        let mp = parse(CT, &b);
        assert!(mp.flags.data_after && mp.flags.strict_error());
    }

    #[test]
    fn a_missing_final_boundary_is_an_error() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "b",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Final boundary missing.")
        );
        assert!(!mp.flags.strict_error());
        // ...but an unterminated final boundary at the very end is accepted
        let mut b = ordinary();
        b.truncate(b.len() - 2);
        assert_eq!(parse(CT, &b).error, None);
    }

    #[test]
    fn header_folding_and_its_invalid_form() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data;",
                " name=\"a\"",
                "",
                "b",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.flags.header_folding && !mp.flags.invalid_header_folding);
        assert_eq!(mp.parts[0].name, "a");
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data;",
                "\x0bname=\"a\"",
                "",
                "b",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        assert!(parse(CT, &b).flags.invalid_header_folding);
    }

    #[test]
    fn content_disposition_quoting_and_parameters() {
        let cd = |s: &str| {
            let mut c = Current::default();
            let mut f = MultipartFlags::default();
            let r = content_disposition(
                s.as_bytes(),
                &mut c,
                &mut f,
                &mut Vec::new(),
                &mut (false, false),
            );
            (r, c, f)
        };
        let (r, c, f) = cd(r#"form-data; name="a"; filename="C:\dir\x.txt""#);
        assert_eq!(r, Ok(()));
        assert_eq!(c.name, "a");
        assert_eq!(c.filename, b"C:\\dir\\x.txt");
        assert!(!f.invalid_quoting);
        // A backslash in a quoted name is invalid quoting (v3.0.19)
        let (r, c, f) = cd(r#"form-data; name="a\"b""#);
        assert_eq!(r, Ok(()));
        assert_eq!(c.name, "a\"b");
        assert!(f.invalid_quoting);
        let (r, _, f) = cd("form-data; name='a'");
        assert_eq!(r, Ok(()));
        assert!(f.invalid_quoting);
        let (r, _, f) = cd(r#"form-data; name="a"#);
        assert_eq!(r, Err(-10));
        assert!(f.invalid_quoting);
        assert_eq!(cd(r#"form-data; name="a" filename="b""#).0, Err(-12));
        assert_eq!(cd(r#"form-data; name="a"; size=3"#).0, Err(-11));
        let (r, _, f) = cd(r#"form-data; name="a"; name="b""#);
        assert_eq!(r, Err(-14));
        assert!(f.duplicate_part_header);
        assert_eq!(cd("attachment; name=a").0, Err(-1));
        assert_eq!(cd("form-data name=a").0, Err(-2));
        // A trailing `;` is accepted, but is invalid quoting (v3.0.19)
        let (r, _, f) = cd("form-data; name=a;");
        assert_eq!(r, Ok(()));
        assert!(f.invalid_quoting);
        assert_eq!(cd("form-data; name=a; ").0, Err(-3));
        let (r, c, _) = cd("form-data; name=f; filename*=UTF-8''%E2%82%AC%20rates.txt");
        assert_eq!(r, Ok(()));
        assert_eq!(
            String::from_utf8(c.filename_star).unwrap(),
            "\u{20ac} rates.txt"
        );
        assert_eq!(cd("form-data; name=f; filename*=UTF-8''a%zz").0, Err(-18));
        assert_eq!(cd("form-data; name=f; filename*=UTF-8''a b").0, Err(-19));
    }

    #[test]
    fn a_part_without_a_disposition_stops_parsing() {
        let b = body(
            &["--XyZ", "Content-Type: text/plain", "", "x", "--XyZ--", ""],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.parts.is_empty());
        assert!(mp.flags.invalid_part && mp.flags.fatal);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Part missing Content-Disposition header.")
        );
        // Parsing stopped in the part, which is not recorded (as in v3)
        assert!(mp.part_headers.is_empty());
    }

    #[test]
    fn a_duplicate_part_header_sets_error_and_salvages_parts() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "content-disposition: form-data; name=\"b\"",
                "",
                "x",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.flags.duplicate_part_header && mp.flags.fatal && mp.flags.strict_error());
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Duplicate part header: content-disposition.")
        );
        // Both candidate names are salvaged with their value so content rules
        // still inspect whichever header an origin framework accepts.
        assert!(mp.parts.iter().any(|p| p.name == "a" && p.value == b"x"));
        assert!(mp.parts.iter().any(|p| p.name == "b" && p.value == b"x"));
    }

    #[test]
    fn a_line_that_looks_like_another_boundary_is_noted() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "--Other",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        // 1 for the stray line, then 2 once a delimiter follows it: most
        // likely part data
        assert_eq!(mp.flags.unmatched_boundary, 2);
        assert!(!mp.flags.strict_error());
        assert_eq!(mp.parts[0].value, b"--Other");
    }

    #[test]
    fn extra_data_after_a_boundary_stops_parsing() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "x",
                "--XyZ junk",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.flags.fatal);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Invalid boundary: --XyZ junk\r\n")
        );
    }

    #[test]
    fn a_quoted_or_indented_boundary_in_the_body_stops_parsing() {
        let b = body(
            &[
                "--\"XyZ\"",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "x",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse("multipart/form-data; boundary=\"XyZ\"", &b);
        assert!(mp.flags.fatal && mp.flags.strict_error());
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Invalid boundary (quotes).")
        );
        let b = body(&["-- XyZ", "", "--XyZ--", ""], "\r\n");
        let mp = parse(CT, &b);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Invalid boundary (whitespace).")
        );
    }

    #[test]
    fn an_empty_body_is_not_an_error() {
        let mp = parse(CT, b"");
        assert_eq!(mp.error, None);
        assert!(!mp.flags.strict_error());
    }

    /// One part with these header lines and this content.
    fn one_part(headers: &[&str], content: &str) -> Vec<u8> {
        let mut lines = vec!["--XyZ"];
        lines.extend_from_slice(headers);
        lines.extend(["", content, "--XyZ--", ""]);
        body(&lines, "\r\n")
    }

    #[test]
    fn a_valid_body_has_no_unmatched_boundary() {
        // 0, not 2 for every delimiter after the first: a rule denying on
        // any other value would otherwise refuse every multipart body
        let mp = parse(CT, &ordinary());
        assert_eq!(mp.flags.unmatched_boundary, 0);
        // A line of part data that starts with `--` is 2: part data
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"m\""],
                "Regards,\r\n-- \r\nAlice",
            ),
        );
        assert_eq!(mp.flags.unmatched_boundary, 2);
        assert!(!mp.flags.strict_error(), "{:?}", mp.flags);
        assert_eq!(mp.parts[0].value, b"Regards,\r\n-- \r\nAlice");
        // ...but 1 before the first delimiter, where it is not part data
        let mut b = b"--Other\r\n".to_vec();
        b.extend(ordinary());
        assert_eq!(parse(CT, &b).flags.unmatched_boundary, 1);
    }

    #[test]
    fn the_boundary_inside_a_line_is_an_invalid_part() {
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"a\""],
                "x--XyZ\r\nContent-Disposition: form-data; name=\"b\"",
            ),
        );
        assert!(mp.flags.invalid_part && mp.flags.strict_error());
        assert_eq!(mp.flags.unmatched_boundary, 2);
    }

    #[test]
    fn a_repeated_file_name_stops_parsing_and_both_names_are_kept() {
        for headers in [
            &["Content-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"; filename=\"b.php\""]
                [..],
            &[
                "Content-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"",
                "Content-Disposition: form-data; name=\"f\"; filename=\"b.php\"",
            ],
        ] {
            let mp = parse(CT, &one_part(headers, "x"));
            assert!(
                mp.flags.fatal && mp.flags.duplicate_part_header,
                "{headers:?}"
            );
            assert!(mp.error.is_some());
            assert_eq!(mp.parts.len(), 1, "{headers:?}");
            assert_eq!(mp.parts[0].name, "f");
            assert_eq!(mp.parts[0].filenames, ["a.jpg", "b.php"]);
        }
        // An empty first value is repeated too
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"f\"; filename=\"\"; filename=\"b.php\""],
                "x",
            ),
        );
        assert!(mp.flags.duplicate_part_header);
        assert_eq!(mp.parts[0].filenames, ["b.php"]);
    }

    #[test]
    fn filename_star_alone_is_a_form_field() {
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"f\"; filename*=utf-8''a.php"],
                "x",
            ),
        );
        assert!(!mp.parts[0].is_file());
        assert_eq!(mp.filenames, [("f".into(), "a.php".into())]);
        assert!(mp.flags.invalid_part);
        assert_eq!(mp.error, None);
    }

    #[test]
    fn a_nested_multipart_part_is_flagged() {
        for ct in [
            "multipart/mixed; boundary=inner",
            "Multipart/Related",
            "\u{a0}multipart/alternative",
            "multipart",
        ] {
            let header = format!("Content-Type: {ct}");
            let mp = parse(
                CT,
                &one_part(
                    &["Content-Disposition: form-data; name=\"f\"", &header],
                    "--inner\r\nContent-Disposition: file; filename=\"a.php\"\r\n\r\nx\r\n--inner--",
                ),
            );
            assert!(mp.flags.nested_multipart && mp.flags.invalid_part, "{ct}");
            assert!(mp.flags.strict_error());
        }
        let mp = parse(
            CT,
            &one_part(
                &[
                    "Content-Disposition: form-data; name=\"f\"",
                    "Content-Type: multiparty/x",
                ],
                "x",
            ),
        );
        assert!(!mp.flags.nested_multipart);
    }

    #[test]
    fn part_header_errors_set_error_and_salvage_parts() {
        let long = format!("X-Long: {}", "a".repeat(MAX_HEADER));
        for (headers, error, expect_file) in [
            (
                &["Content-Disposition: form-data; name=\"a\"", long.as_str()][..],
                "Multipart: Part header line over 4096 bytes long",
                false,
            ),
            (
                &["Content-Disposition: form-data; name =\"a\""],
                "Multipart: Invalid Content-Disposition header (name).",
                false,
            ),
            (
                &["Content-Disposition: form-data; filename=\"a\""],
                "Multipart: Content-Disposition header missing name field.",
                true,
            ),
            (
                &["Content-Disposition: form-data; name=\"a\"; size=1"],
                "Multipart: Invalid Content-Disposition header (-11): unknown parameter: \
                 form-data; name=\"a\"; size=1",
                false,
            ),
        ] {
            let mp = parse(CT, &one_part(headers, "x"));
            assert!(mp.flags.fatal && mp.flags.invalid_part, "{error}");
            assert_eq!(mp.error.as_deref(), Some(error));
            // Exact v3 error and flags are kept while the part's value / file
            // name is still salvaged for defense-in-depth inspection.
            assert_eq!(mp.parts.len(), 1, "{error}");
            assert_eq!(mp.parts[0].is_file(), expect_file, "{error}");
            assert_eq!(mp.parts[0].value, b"x", "{error}");
        }
    }

    #[test]
    fn a_bare_cr_in_a_part_header_is_an_invalid_part() {
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"a\"", "X-Y: a\rb"],
                "x",
            ),
        );
        assert!(mp.flags.invalid_part && !mp.flags.fatal);
    }

    #[test]
    fn an_unquoted_boundary_with_a_tspecial_is_invalid_quoting() {
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary=----=_Part_1", &mut f).unwrap(),
            "----=_Part_1"
        );
        assert!(f.invalid_quoting);
        let mut f = MultipartFlags::default();
        boundary("multipart/form-data; boundary=\"----=_Part_1\"", &mut f).unwrap();
        assert!(!f.invalid_quoting && f.boundary_quoted);
    }

    #[test]
    fn content_disposition_quoting_v3_0_19() {
        let flags = |s: &str| {
            let mut f = MultipartFlags::default();
            let r = content_disposition(
                s.as_bytes(),
                &mut Current::default(),
                &mut f,
                &mut Vec::new(),
                &mut (false, false),
            );
            (r, f.invalid_quoting, f.invalid_part)
        };
        // Unquoted values with characters some backends end the value at
        assert_eq!(flags("form-data; name=a{b}"), (Ok(()), true, false));
        // A filename not followed by `; `
        assert_eq!(
            flags("form-data; filename=\"b\";name=\"a\""),
            (Ok(()), true, false)
        );
        // An RFC 2047 encoded-word in a quoted name
        assert_eq!(
            flags("form-data; name=\"=?utf-8?B?YQ==?=\""),
            (Ok(()), true, false)
        );
        // `filename*` language with a quote, and a charset not allowed
        assert_eq!(
            flags("form-data; name=a; filename*=utf-8'e\"n'a"),
            (Err(-17), true, false)
        );
        assert_eq!(
            flags("form-data; name=a; filename*=utf-16''a"),
            (Ok(()), false, true)
        );
        assert_eq!(
            flags("form-data; name=a; filename*=iso-8859-1''%9f"),
            (Ok(()), false, true)
        );
        assert_eq!(
            flags("form-data; name=a; filename*=iso-8859-1''%e9"),
            (Ok(()), false, false)
        );
    }

    #[test]
    fn many_part_headers_are_checked_for_repeats() {
        let headers: Vec<String> = (0..20_000).map(|i| format!("X-H{i}: v")).collect();
        let mut lines = vec!["Content-Disposition: form-data; name=\"a\""];
        lines.extend(headers.iter().map(String::as_str));
        lines.push("x-h7: again");
        let started = std::time::Instant::now();
        let mp = parse(CT, &one_part(&lines, "x"));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(mp.flags.duplicate_part_header);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Duplicate part header: x-h7.")
        );
    }

    #[test]
    fn part_header_name_copies_are_bounded() {
        // Each header line repeats the part name in MULTIPART_PART_HEADERS
        let name = "n".repeat(3000);
        let disposition = format!("Content-Disposition: form-data; name=\"{name}\"");
        let headers: Vec<String> = (0..200).map(|i| format!("X-H{i}: v")).collect();
        let mut lines = vec![disposition.as_str()];
        lines.extend(headers.iter().map(String::as_str));
        let mut b = Vec::new();
        for _ in 0..3 {
            b.extend(one_part(&lines, "x"));
            b.truncate(b.len() - "--XyZ--\r\n".len());
        }
        b.extend_from_slice(b"--XyZ--\r\n");
        let mp = parse(CT, &b);
        assert!(mp.part_headers_limit_exceeded);
        assert!(mp.part_headers.len() * name.len() <= PART_HEADERS_NAME_LIMIT);
        assert_eq!(mp.error, None);
    }

    #[test]
    fn multipart_salvage_resists_header_floods_decoy_boundaries_and_ambiguous_parts() {
        // Alert 1: Flood of irrelevant X-* headers (>64 headers or >16 KiB)
        // must not starve Content-Disposition during multipart salvage.
        let mut flood_body = b"--XyZ\r\n".to_vec();
        for i in 0..70 {
            flood_body.extend_from_slice(format!("X-Pad-{i}: {}\r\n", "a".repeat(300)).as_bytes());
        }
        // Duplicate Content-Disposition triggers strict parser error -> salvage path.
        flood_body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n",
        );
        let mp = parse(CT, &flood_body);
        assert!(mp.error.is_some());
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"' OR 1=1--"),
            "Alert 1: header flood starved Content-Disposition: {:?}",
            mp.parts
        );

        // Alert 2a: Decoy closing delimiter `--A--` must not win over real `--B`.
        let body_decoy = b"--A--\r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1--\r\n--B--\r\n";
        let mp = super::parse_with_extra_cts(
            "multipart/form-data; boundary=A",
            &["multipart/form-data; boundary=B"],
            body_decoy,
            None,
        );
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"' OR 1=1--"),
            "Alert 2a: decoy closing delimiter prevented real boundary salvage: {:?}",
            mp.parts
        );

        // Alert 2b: >4 boundary parameters + >8 KiB Content-Type padding must
        // still retain the last boundary, lowercase (PHP), and RFC 2231 boundary*.
        let mut ct_many = "multipart/form-data; boundary=b0; ".to_string();
        for i in 1..=8 {
            ct_many.push_str(&format!("boundary=d{i}; "));
        }
        ct_many.push_str(&format!("x={}; ", "p".repeat(10_000)));
        ct_many.push_str("boundary=REAL_LAST");
        let body_last =
            b"--REAL_LAST\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nTAIL_SQLI\r\n--REAL_LAST--\r\n";
        let mp = parse(&ct_many, body_last);
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"TAIL_SQLI"),
            "Alert 2b: tail boundary lost behind >4 params / >8 KiB padding: {:?}",
            mp.parts
        );

        // Alert 2c: RFC 2231 boundary* kept even after 6 decoy boundaries.
        let ct_star = "multipart/form-data; boundary=d0; boundary=d1; boundary=d2; boundary=d3; boundary=d4; boundary=d5; boundary*=UTF-8''STAR_B";
        let body_star =
            b"--STAR_B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nSTAR_SQLI\r\n--STAR_B--\r\n";
        let mp = parse(ct_star, body_star);
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"STAR_SQLI"),
            "Alert 2c: RFC 2231 boundary* evicted by decoys: {:?}",
            mp.parts
        );

        // Alert 3: Ambiguous Content-Disposition (one with filename, one without;
        // or filename="x"; filename="") must emit BOTH file and form-field parts.
        let body_ambig_1 = b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"; filename=\"decoy.txt\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n";
        let mp = parse(CT, body_ambig_1);
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.iter().any(|f| f == "decoy.txt")),
            "Alert 3: missing file part: {:?}",
            mp.parts
        );
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"' OR 1=1--"),
            "Alert 3: missing form-field part for ambiguous duplicate CD: {:?}",
            mp.parts
        );

        let body_ambig_2 = b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename=\"decoy.txt\"; filename=\"\"\r\n\r\n' OR 2=2--\r\n--XyZ--\r\n";
        let mp = parse(CT, body_ambig_2);
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"' OR 2=2--"),
            "Alert 3: empty secondary filename= did not emit form-field part: {:?}",
            mp.parts
        );

        // Alert 4: RFC 2231 name*, name*0..N, and filename*0..N decoded during salvage.
        let body_2231 = b"--XyZ\r\nContent-Disposition: form-data; name*=UTF-8''q%31; name*0=p; name*1=a; name*2=y; filename*0*=UTF-8''sh%65; filename*1=ll.php\r\n\r\n' OR 3=3--\r\n--XyZ--\r\n";
        let mp = parse(CT, body_2231);
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q1" && p.value == b"' OR 3=3--"),
            "Alert 4: name*=UTF-8''q%31 not salvaged: {:?}",
            mp.parts
        );
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "pay" && p.value == b"' OR 3=3--"),
            "Alert 4: name*0..2 not assembled: {:?}",
            mp.parts
        );
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.iter().any(|f| f == "shell.php")),
            "Alert 4: filename*0*..1 not assembled: {:?}",
            mp.parts
        );

        // Turn 1 Alert 1: 64+ Content-Transfer-Encoding or parameterless
        // Content-Disposition headers must NOT starve real Content-Disposition.
        let mut cte_flood = Vec::new();
        cte_flood.extend_from_slice(b"--XyZ\r\n");
        for _ in 0..70 {
            cte_flood.extend_from_slice(b"Content-Transfer-Encoding: 8bit\r\n");
        }
        for _ in 0..70 {
            cte_flood.extend_from_slice(b"Content-Disposition: form-data\r\n");
        }
        cte_flood.extend_from_slice(
            b"Content-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n",
        );
        let mp = parse(CT, &cte_flood);
        assert!(
            mp.parts
                .iter()
                .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"' OR 1=1--"),
            "Turn 1 Alert 1: CTE/paramless-CD flood starved Content-Disposition: {:?}",
            mp.parts
        );

        // Turn 1 Alert 2: Lenient filename syntax (`filename\0=`, `filename = `,
        // single-quoted, unclosed) must emit BOTH file and form-field views.
        for (label, body) in [
            (
                "nul in filename",
                &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename\0=\"decoy.txt\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n"[..],
            ),
            (
                "space around =",
                &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename = \"decoy.txt\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n"[..],
            ),
            (
                "single-quoted filename in salvage",
                &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename='decoy.txt'; size=1\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n"[..],
            ),
            (
                "unclosed quote filename",
                &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename=\"decoy.txt\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n"[..],
            ),
        ] {
            let mp = parse(CT, body);
            assert!(
                mp.parts
                    .iter()
                    .any(|p| p.filenames.is_empty() && p.name == "q" && p.value == b"' OR 1=1--"),
                "Turn 1 Alert 2 ({label}): form-field view dropped: {:?}",
                mp.parts
            );
            assert!(
                mp.parts
                    .iter()
                    .any(|p| p.filenames.iter().any(|f| f == "decoy.txt")),
                "Turn 1 Alert 2 ({label}): file view dropped: {:?}",
                mp.parts
            );
        }

        // Turn 2 Alert 1: NUL byte placed between parameters (`;\x00 filename=`
        // or `name="q"\x00; filename=`) must also mark the filename lenient so
        // Python/PHP form-field interpretations remain covered in ARGS_POST.
        for (label, body) in [
            (
                "nul after semicolon before filename",
                &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\";\x00 filename=\"decoy.txt\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n"[..],
            ),
            (
                "nul after name quote before semicolon",
                &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\x00; filename=\"decoy.txt\"\r\n\r\n' OR 1=1--\r\n--XyZ--\r\n"[..],
            ),
        ] {
            let mp = parse(CT, body);
            assert!(
                mp.parts
                    .iter()
                    .any(|p| p.filenames.is_empty() && p.value == b"' OR 1=1--"),
                "Turn 2 Alert 1 ({label}): form-field view dropped: {:?}",
                mp.parts
            );
            assert!(
                mp.parts
                    .iter()
                    .any(|p| p.filenames.iter().any(|f| f == "decoy.txt")),
                "Turn 2 Alert 1 ({label}): file view dropped: {:?}",
                mp.parts
            );
        }

        // Turn 1 Alert 3: RFC 2231 leading-zero section decoy (`filename*01`)
        // must not evict canonical `filename*1` (and vice versa).
        for body in [
            &b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename*0=\"shell\"; filename*01=\".txt\"; filename*1=\".php\"\r\n\r\nx\r\n--XyZ--\r\n"[..],
            &b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename*0=\"shell\"; filename*01=\".php\"; filename*1=\".txt\"\r\n\r\nx\r\n--XyZ--\r\n"[..],
        ] {
            let mp = parse(CT, body);
            assert!(
                mp.parts
                    .iter()
                    .any(|p| p.filenames.iter().any(|f| f == "shell.php")),
                "Turn 1 Alert 3: shell.php missing under leading-zero RFC 2231 conflict: {:?}",
                mp.parts
            );
            assert!(
                mp.parts
                    .iter()
                    .any(|p| p.filenames.iter().any(|f| f == "shell.txt")),
                "Turn 1 Alert 3: shell.txt missing under leading-zero RFC 2231 conflict: {:?}",
                mp.parts
            );
        }
    }
}
