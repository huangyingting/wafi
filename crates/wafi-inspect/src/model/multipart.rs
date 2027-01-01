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

mod boundary;
mod disposition;
mod parser;
mod salvage;
mod transfer;

use boundary::{boundary, salvage_on_ct_headers};
use parser::Parser;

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
    /// `MULTIPART_FILENAME_CHARSET`: (part name, charset, which may be
    /// empty) of a non-empty `filename*`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use disposition::content_disposition;
    use parser::Current;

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
        for ct in [
            "multipart/form-data; charset=utf-8; boundary=b1",
            "multipart/form-data;Charset=ISO-8859-1;boundary=b1",
        ] {
            let mut f = MultipartFlags::default();
            assert_eq!(boundary(ct, &mut f).unwrap(), "b1", "{ct}");
            assert!(!f.strict_error(), "{ct}");
        }
        for bad in [
            "multipart/form-data",
            // Only a `charset` with a token value may come first
            "multipart/form-data; x=y; boundary=b1",
            "multipart/form-data; charset=\"utf-8\"; boundary=b1",
            "multipart/form-data; charset=; boundary=b1",
            "multipart/form-data; charset=utf-8; charset=utf-8; boundary=b1",
            "multipart/form-data; charset=utf-8, x/y; boundary=b1",
            "multipart/form-data; charset=boundary; boundary=b1",
            "multipart/form-data; charset=utf-8boundary=b1",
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
