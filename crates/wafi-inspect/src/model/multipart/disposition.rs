//! Content-Disposition: its parameters, file names, RFC 2047 and RFC 2231
//! values, and charset checks.

use super::parser::{Current, is_token_char, is_unquoted_value_char};
use super::{Multipart, MultipartFlags};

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
pub(super) fn disposition_error(rc: i32) -> &'static str {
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
pub(super) fn content_disposition(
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
pub(super) fn file_names(part: &Current, mp: &mut Multipart) {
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
        // An empty charset too (Coraza): a rule that allows only the
        // charsets it names sees it.
        mp.filename_charsets
            .push((part.name.clone(), part.filename_charset.clone()));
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
