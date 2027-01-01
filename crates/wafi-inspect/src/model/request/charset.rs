//! Charsets: the `charset` parameters of a Content-Type (RFC 9110), and
//! an XML body's declared encoding.

/// Validate `charset` parameters in an HTTP `Content-Type` header using an
/// RFC 9110 quote-aware parameter scanner.
/// RFC 9110 §5.6.2 `token` check (`1*tchar`).
fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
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
        })
}

/// Validate an RFC 9110 `quoted-string` parameter value and return its
/// unescaped inner text; returns `Err(())` on unclosed quotes, dangling
/// escapes, or stray unescaped quotes.
fn parse_rfc9110_quoted_string(v: &str) -> Result<String, ()> {
    if v.len() < 2 || !v.starts_with('"') || !v.ends_with('"') {
        return Err(());
    }
    let inner = &v[1..v.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Err(());
        } else {
            out.push(ch);
        }
    }
    if esc {
        return Err(());
    }
    Ok(out)
}

/// Check whether an encoding name denotes UTF-8 or US-ASCII (RFC 8259 §8.1).
fn is_json_utf8_charset(name: &str) -> bool {
    let mut upper = [0u8; 32];
    let mut n = 0usize;
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() {
            if n == upper.len() {
                return false;
            }
            upper[n] = b.to_ascii_uppercase();
            n += 1;
        }
    }
    matches!(
        std::str::from_utf8(&upper[..n]).ok(),
        Some("UTF8" | "USASCII" | "ASCII")
    )
}

///
/// Rejects:
/// - unquoted commas (RFC 9110 §5.3 header folding),
/// - malformed media type (quotes, comments, semicolons, or invalid RFC 9110
///   `token/token` syntax before the first `;`),
/// - unclosed quoted strings, trailing backslash escapes, non-token parameter
///   names, non-token unquoted parameter values (RFC 9110 §5.6.6), or missing
///   `=`,
/// - RFC 2231/5987 extended `charset*` parameters (`charset*`, `charset*0`, ...),
/// - any parameter segment containing both `;` and `charset` (before OR after
///   quoted-string unescaping, defeating quoted-pair smuggling like `c\harset`),
/// - duplicate `charset` parameters,
/// - empty or non-token `charset` values,
/// - any `charset` outside the allowlist (UTF-8/ASCII for JSON; ASCII-compatible
///   XML encodings for XML).
pub(super) fn validate_content_type_charset(
    content_type: &str,
    json_only: bool,
) -> Result<Option<String>, ()> {
    let bytes = content_type.as_bytes();
    let mut segments: Vec<&str> = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut seg_start = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b',' => return Err(()),
            b';' => {
                segments.push(&content_type[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err(());
    }
    segments.push(&content_type[seg_start..]);

    // Validate media type (`segments[0]`) so quotes or comments before the
    // first `;` (e.g. `application/xml ";charset=utf-7;"` or
    // `application/xml(x); charset=utf-7`) cannot hide parameters.
    let media_type = segments[0].trim();
    let Some((mt, mst)) = media_type.split_once('/') else {
        return Err(());
    };
    if !is_rfc9110_token(mt) || !is_rfc9110_token(mst) {
        return Err(());
    }

    let mut seen_charset = false;
    let mut found_charset: Option<String> = None;
    for raw_param in segments.into_iter().skip(1) {
        let param = raw_param.trim();
        if param.is_empty() {
            continue;
        }
        if param.contains(';') && param.to_ascii_lowercase().contains("charset") {
            return Err(());
        }
        let Some((raw_k, raw_v)) = param.split_once('=') else {
            return Err(());
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        if !is_rfc9110_token(k) {
            return Err(());
        }
        let decoded = if v.starts_with('"') {
            parse_rfc9110_quoted_string(v)?
        } else {
            if !is_rfc9110_token(v) {
                return Err(());
            }
            v.to_string()
        };
        // Reject RFC 2231 / RFC 5987 extended `charset*` parameters.
        if k.len() > 7 && k[..8].eq_ignore_ascii_case("charset*") {
            return Err(());
        }
        // Reject quoted-semicolon `charset` smuggling AFTER quoted-pair
        // unescaping too (e.g. `x="a; c\harset=utf-7"`).
        if (param.contains(';') || decoded.contains(';'))
            && (param.to_ascii_lowercase().contains("charset")
                || decoded.to_ascii_lowercase().contains("charset"))
        {
            return Err(());
        }
        if !k.eq_ignore_ascii_case("charset") {
            continue;
        }
        if seen_charset {
            return Err(());
        }
        seen_charset = true;

        let charset = decoded.trim();
        if charset.is_empty()
            || !charset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
        {
            return Err(());
        }
        let allowed = if json_only {
            is_json_utf8_charset(charset)
        } else {
            xml_encoding_name(charset.as_bytes()) == XmlEncoding::Ascii
        };
        if !allowed {
            return Err(());
        }
        found_charset = Some(charset.to_string());
    }
    Ok(found_charset)
}

/// XML 1.0 §2.3 white space (`S ::= (#x20 | #x9 | #xD | #xA)+`).
pub(super) fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether `name` is one of the allowed ASCII-compatible encodings other than
/// UTF-8 / US-ASCII (e.g. `ISO-8859-1`, `Windows-1252`), where raw bytes
/// `0x80..=0xFF` are legal single-byte / EUC characters rather than invalid
/// UTF-8.
pub(super) fn is_xml_non_utf8_ascii_encoding(name: &[u8]) -> bool {
    if xml_encoding_name(name) != XmlEncoding::Ascii {
        return false;
    }
    let norm: String = name
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase() as char)
        .collect();
    !matches!(norm.as_str(), "UTF8" | "USASCII" | "ASCII")
}

/// The encoding families v3.0.19 tells apart (`EncodingFamily`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum XmlEncoding {
    Refused,
    Ascii,
    Utf16,
    Ucs4,
}

/// The family of an encoding name (v3.0.19's `encodingFamily`): compared
/// upper case and without punctuation, so `utf-8`, `UTF8` and `Utf_8` are
/// one name.
pub(super) fn xml_encoding_name(name: &[u8]) -> XmlEncoding {
    const ASCII: &[&str] = &[
        "UTF8",
        "USASCII",
        "ASCII",
        "ISOLATIN1",
        "LATIN1",
        "LATIN2",
        "LATIN3",
        "LATIN4",
        "LATIN5",
        "LATIN6",
        "LATIN7",
        "LATIN8",
        "LATIN9",
        "LATIN10",
        "ISO88591",
        "ISO88592",
        "ISO88593",
        "ISO88594",
        "ISO88595",
        "ISO88596",
        "ISO88597",
        "ISO88598",
        "ISO88599",
        "ISO885910",
        "ISO885911",
        "ISO885913",
        "ISO885914",
        "ISO885915",
        "ISO885916",
        "WINDOWS1250",
        "WINDOWS1251",
        "WINDOWS1252",
        "WINDOWS1253",
        "WINDOWS1254",
        "WINDOWS1255",
        "WINDOWS1256",
        "WINDOWS1257",
        "WINDOWS1258",
        "WINDOWS874",
        "CP1250",
        "CP1251",
        "CP1252",
        "CP1253",
        "CP1254",
        "CP1255",
        "CP1256",
        "CP1257",
        "CP1258",
        "CP874",
        "KOI8R",
        "KOI8U",
        "TIS620",
        // multi-byte, but every byte of a multi-byte character is 0x80 or more
        "EUCJP",
        "EUCKR",
        "EUCCN",
        "GB2312",
    ];
    const UTF16: &[&str] = &[
        "UTF16",
        "UTF16LE",
        "UTF16BE",
        "UCS2",
        "UCS2LE",
        "UCS2BE",
        "ISO10646UCS2",
    ];
    const UCS4: &[&str] = &[
        "UCS4",
        "UCS4LE",
        "UCS4BE",
        "ISO10646UCS4",
        "UTF32",
        "UTF32LE",
        "UTF32BE",
    ];
    let name: String = name
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase() as char)
        .collect();
    if name.len() > 31 {
        XmlEncoding::Refused
    } else if ASCII.contains(&name.as_str()) {
        XmlEncoding::Ascii
    } else if UTF16.contains(&name.as_str()) {
        XmlEncoding::Utf16
    } else if UCS4.contains(&name.as_str()) {
        XmlEncoding::Ucs4
    } else {
        XmlEncoding::Refused
    }
}

pub(super) fn is_xml_after_lt(b: u8) -> bool {
    matches!(b, b'?' | b'!' | b'/' | b'_' | b':' | b'A'..=b'Z' | b'a'..=b'z')
}

/// The family the first bytes of a body show, as libxml2's
/// `xmlDetectCharEncoding` reads them: `<` / `<?` in UTF-16 or UCS-4, or their
/// byte order mark; `<?xm` in EBCDIC is refused; anything else is read as
/// ASCII-compatible.
pub(super) fn xml_body_encoding(body: &[u8]) -> XmlEncoding {
    match body {
        [0x00, 0x00, 0xFE, 0xFF, ..]
        | [0xFF, 0xFE, 0x00, 0x00, ..]
        | [0, 0, 0, 0x3c, ..]
        | [0x3c, 0, 0, 0, ..]
        | [0, 0, 0x3c, 0, ..]
        | [0, 0x3c, 0, 0, ..] => XmlEncoding::Ucs4,
        [0x4c, 0x6f, 0xa7, 0x94, ..] => XmlEncoding::Refused,
        [0xfe, 0xff, ..] | [0xff, 0xfe, ..] => XmlEncoding::Utf16,
        [0, 0x3c, 0, b, ..] | [0x3c, 0, b, 0, ..] if is_xml_after_lt(*b) => XmlEncoding::Utf16,
        _ => XmlEncoding::Ascii,
    }
}

/// Whether a DOCTYPE (its text after `<!DOCTYPE`) has an internal subset:
/// a `[` outside the quoted literals of its external identifier.
pub(super) fn has_internal_subset(doctype: &[u8]) -> bool {
    let mut quote = None;
    for &c in doctype {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None if c == b'[' => return true,
            None => {}
        }
    }
    false
}
