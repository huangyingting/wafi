//! Content-Type routing helpers of wafi-modsec's transaction (moved with the
//! request model; see `super`).

fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Skip RFC 2045 CFWS (linear whitespace and possibly nested `(...)` comments
/// with backslash escapes) starting at `i`. Returns the next byte offset.
fn skip_rfc2045_cfws(bytes: &[u8], mut i: usize) -> usize {
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let mut depth = 1usize;
            i += 1;
            let mut esc = false;
            while i < bytes.len() && depth > 0 {
                if esc {
                    esc = false;
                } else {
                    match bytes[i] {
                        b'\\' => esc = true,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                }
                i += 1;
            }
            continue;
        }
        break;
    }
    i
}

/// The trimmed, lowercased leading media type (`type/subtype`), tolerating
/// RFC 2045 comments and whitespace before `type` and around `/`.
pub(crate) fn media_type_essence(ct: &str) -> String {
    let bytes = ct.as_bytes();
    let mut i = skip_rfc2045_cfws(bytes, 0);
    let type_start = i;
    while i < bytes.len() && is_rfc9110_tchar(bytes[i]) {
        i += 1;
    }
    let ty = &ct[type_start..i];
    if ty.is_empty() {
        return String::new();
    }
    let after_type = skip_rfc2045_cfws(bytes, i);
    if after_type < bytes.len() && bytes[after_type] == b'/' {
        let sub_start = skip_rfc2045_cfws(bytes, after_type + 1);
        let mut sub_end = sub_start;
        while sub_end < bytes.len() && is_rfc9110_tchar(bytes[sub_end]) {
            sub_end += 1;
        }
        let sub = &ct[sub_start..sub_end];
        let mut out = String::with_capacity(ty.len() + 1 + sub.len());
        out.push_str(&ty.to_ascii_lowercase());
        out.push('/');
        out.push_str(&sub.to_ascii_lowercase());
        out
    } else {
        ty.to_ascii_lowercase()
    }
}

pub(crate) fn is_multipart_content_type(ct: &str) -> bool {
    const MIME: &str = "multipart/form-data";
    let trimmed = ct.trim_start();
    trimmed
        .get(..MIME.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(MIME))
        || media_type_essence(ct) == MIME
}

/// Whether `Content-Type` denotes `application/x-www-form-urlencoded`,
/// matching both the v3 prefix compare and RFC 2045 CFWS variants so
/// `SecRequestBodyNoFilesLimit` applies to them.
pub(crate) fn is_urlencoded_content_type(ct: &str) -> bool {
    const MIME: &str = "application/x-www-form-urlencoded";
    ct.trim_start()
        .get(..MIME.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(MIME))
        || media_type_essence(ct) == MIME
}

/// Whether a lowercased Content-Type denotes a JSON body.
///
/// Covers the `+json` structured suffix (RFC 6839) as well as `application/json`,
/// so `application/vnd.api+json`, `application/problem+json` and friends are
/// inspected rather than silently falling through to the urlencoded parser.
pub(crate) fn is_json_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// Whether a lowercased Content-Type denotes an XML body.
///
/// Covers the `+xml` structured suffix (RFC 6839), so SOAP
/// (`application/soap+xml`), Atom and friends are inspected rather than
/// falling through to a parser that finds nothing in them.
pub(crate) fn is_xml_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/xml" || media_type == "text/xml" || media_type.ends_with("+xml")
}

// From wafi-modsec's engine/transaction.rs (as of 6626167): how the
// transaction splits Content-Type headers to route a body (see
// crate::ir::route).
/// Printable non-delimiter bytes permitted in an unquoted parameter value by
/// `split_unquoted_commas` without entering quoted-string mode or flagging a
/// quoting/comment syntax error. Excludes `"`, `(`, `)`, `,`, `;`, `\`,
/// whitespace, and non-ASCII/control bytes so stray quotes and RFC 2045
/// comments can never hide a folded comma, while preserving ModSecurity v3's
/// `MULTIPART_INVALID_QUOTING` (non-fatal) handling for unquoted RFC 2046
/// multipart boundaries containing `=` / `:` / `/` (e.g. `boundary=----=_Part_1`)
/// and keeping strict RFC 9110 `tchar` validation in JSON/XML body processors.
fn is_unquoted_param_value_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'"' | b'(' | b')' | b',' | b';' | b'\\')
}

/// Split a `Content-Type` header value on unquoted commas (RFC 9110 §5.3 header
/// folding) while enforcing RFC 9110 §5.6.6 parameter-quoting boundaries so
/// stray or comment-embedded `"` characters (such as
/// `text/plain; ("a), application/json; ("b)` or `image/png; "a, text/html; "b`)
/// can never toggle quote mode to hide a folded media type.
///
/// Returns `(parts, malformed_params)`. A `"` only enters quoted-string mode
/// immediately after `=` of a valid parameter name; any stray/unclosed quote,
/// RFC 2045 comment `(`/`)`, backslash outside quotes, bare parameter without
/// `=`, or trailing junk after a quoted value sets `malformed_params = true`.
/// Unquoted commas inside token values (e.g. RFC 2046
/// `multipart/form-data; boundary=ab,cd`) split without setting
/// `malformed_params = true`, leaving the caller to distinguish folded media
/// types (`is_media_type(p)`) from unquoted boundary commas.
/// Strictly monotonic quote-aware comma splitting of a `Content-Type` header.
///
/// Always returns slices in ascending byte-offset order covering `value`
/// without appending out-of-order quote-blind duplicates.
pub(crate) fn split_quote_aware_commas(value: &str) -> (Vec<&str>, bool) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        MediaType,
        ExpectParamName,
        InParamName,
        ExpectParamValue,
        InTokenValue,
        InQuotedValue,
        AfterParamValue,
        InvalidAfterParam,
    }

    let mut parts = Vec::new();
    let mut state = State::MediaType;
    let mut escaped = false;
    let mut malformed = false;
    let mut start = 0usize;

    for (i, &b) in value.as_bytes().iter().enumerate() {
        if state == State::InQuotedValue {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                b'"' => state = State::AfterParamValue,
                _ => {}
            }
            continue;
        }
        match state {
            State::MediaType => match b {
                b';' => state = State::ExpectParamName,
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                }
                b'"' | b'(' | b')' => malformed = true,
                _ => {}
            },
            State::ExpectParamName => match b {
                b' ' | b'\t' | b';' => {}
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b if is_rfc9110_tchar(b) => state = State::InParamName,
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::InParamName => match b {
                b if is_rfc9110_tchar(b) => {}
                b'=' => state = State::ExpectParamValue,
                b',' => {
                    malformed = true;
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b';' => {
                    malformed = true;
                    state = State::ExpectParamName;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::ExpectParamValue => match b {
                b'"' => state = State::InQuotedValue,
                b if is_unquoted_param_value_byte(b) => state = State::InTokenValue,
                b',' => {
                    malformed = true;
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b';' => {
                    malformed = true;
                    state = State::ExpectParamName;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::InTokenValue => match b {
                b if is_unquoted_param_value_byte(b) => {}
                b';' => state = State::ExpectParamName,
                b' ' | b'\t' => state = State::AfterParamValue,
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::AfterParamValue => match b {
                b' ' | b'\t' => {}
                b';' => state = State::ExpectParamName,
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::InvalidAfterParam => match b {
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b';' => state = State::ExpectParamName,
                _ => {}
            },
            State::InQuotedValue => unreachable!(),
        }
    }

    let unclosed_quote = state == State::InQuotedValue || escaped;
    if unclosed_quote || matches!(state, State::InParamName | State::ExpectParamValue) {
        malformed = true;
    }
    if unclosed_quote {
        for piece in value[start..].split(',') {
            parts.push(piece);
        }
    } else {
        parts.push(&value[start..]);
    }
    (parts, malformed)
}

/// Split a `Content-Type` header on unquoted commas, appending quote-blind
/// comma pieces when parameter quoting is malformed so media-type detection
/// sees folded declarations regardless of quote parity.
pub(crate) fn split_unquoted_commas(value: &str) -> (Vec<&str>, bool) {
    let (mut parts, malformed) = split_quote_aware_commas(value);
    if malformed {
        // When quoting/parameter syntax is malformed (e.g. an unclosed `"`
        // paired with a later parameter's opening `"` in
        // `text/plain; x="unclosed, multipart/form-data; boundary="real"`),
        // append quote-blind comma-split pieces alongside the quote-aware
        // parts so body-processor routing and audit redaction see folded
        // media types regardless of quote parity.
        let mut extra = Vec::new();
        for &part in &parts {
            if part.contains(',') {
                for piece in part.split(',') {
                    if !parts.contains(&piece) && !extra.contains(&piece) {
                        extra.push(piece);
                    }
                }
            }
        }
        parts.extend(extra);
    }
    (parts, malformed)
}

/// Returns `true` if the leading media-type prefix before `;` is not strict
/// RFC 9110 `token/token` (e.g. RFC 2045 comments `(x)application/xml`,
/// whitespace around `/`, or stray quotes before `;`).
pub(crate) fn has_malformed_media_type_prefix(value: &str) -> bool {
    let media_part = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches([' ', '\t']);
    match media_part.split_once('/') {
        Some((ty, sub)) => {
            ty.is_empty()
                || sub.is_empty()
                || !ty.bytes().all(is_rfc9110_tchar)
                || !sub.bytes().all(is_rfc9110_tchar)
        }
        None => true,
    }
}

pub(crate) fn is_media_type(text: &str) -> bool {
    media_type_essence(text)
        .split_once('/')
        .is_some_and(|(kind, subtype)| !kind.is_empty() && !subtype.is_empty())
}
