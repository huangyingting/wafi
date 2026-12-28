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
