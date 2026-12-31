//! The `format` assertions.

use super::Format;

pub(super) fn valid(format: &Format, s: &str) -> bool {
    match format {
        Format::DateTime => date_time(s),
        Format::Date => date(s),
        Format::Time => time(s),
        Format::Email => email(s),
        Format::Hostname { idna } => crate::idna::hostname(s, *idna),
        Format::IdnHostname => crate::idna::idn_hostname(s),
        Format::Ipv4 => ipv4(s),
        Format::Ipv6 => s.parse::<std::net::Ipv6Addr>().is_ok() && !s.contains('%'),
        Format::Uri => uri(s, true),
        Format::UriReference => uri(s, false),
        // IRIs are URIs with non-ASCII characters (RFC 3987).
        Format::Iri => iri(s, true),
        Format::IriReference => iri(s, false),
        // The local part may hold any Unicode (RFC 6531), the domain
        // is an internationalized host name.
        Format::IdnEmail => match s.rsplit_once('@') {
            Some((local, domain)) if !domain.starts_with('[') => {
                email(&format!("{}@a", ascii(local))) && crate::idna::idn_hostname(domain)
            }
            _ => email(&ascii(s)),
        },
        Format::UriTemplate => uri_template(s),
        Format::Uuid => uuid(s),
        Format::Regex => crate::ecma_regex::is_valid(s),
        Format::JsonPointer => json_pointer(s),
        Format::RelativeJsonPointer => relative_json_pointer(s),
        Format::Duration => duration(s),
    }
}

fn digits(s: &str, n: usize) -> Option<u32> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
}

fn date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (
        digits(&s[0..4], 4),
        digits(&s[5..7], 2),
        digits(&s[8..10], 2),
    ) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

fn time(s: &str) -> bool {
    // (A time is ASCII; other text would be sliced inside a character.)
    let b = s.as_bytes();
    if !s.is_ascii() || b.len() < 9 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let (Some(h), Some(m), Some(sec)) = (
        digits(&s[0..2], 2),
        digits(&s[3..5], 2),
        digits(&s[6..8], 2),
    ) else {
        return false;
    };
    let mut rest = &s[8..];
    if let Some(frac) = rest.strip_prefix('.') {
        let n = frac.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return false;
        }
        rest = &frac[n..];
    }
    let offset = match rest {
        "Z" | "z" => Some(0i32),
        _ if rest.len() == 6
            && (rest.starts_with('+') || rest.starts_with('-'))
            && &rest[3..4] == ":" =>
        {
            match (digits(&rest[1..3], 2), digits(&rest[4..6], 2)) {
                (Some(oh), Some(om)) if oh <= 23 && om <= 59 => {
                    let total = (oh * 60 + om) as i32;
                    Some(if rest.starts_with('-') { -total } else { total })
                }
                _ => None,
            }
        }
        _ => None,
    };
    let Some(offset) = offset else { return false };
    if h > 23 || m > 59 || sec > 60 {
        return false;
    }
    // A leap second only at 23:59:60 UTC.
    sec < 60 || (h as i32 * 60 + m as i32 - offset).rem_euclid(1440) == 23 * 60 + 59
}

fn date_time(s: &str) -> bool {
    s.len() > 11 && matches!(s.as_bytes()[10], b'T' | b't') && date(&s[..10]) && time(&s[11..])
}

/// An address (RFC 5321 `Mailbox`): a dot-atom or quoted local part,
/// at a host name or an address literal.
fn email(s: &str) -> bool {
    let (local, domain) = if let Some(quoted) = s.strip_prefix('"') {
        // The quoted string's end: the first unescaped quote.
        let bytes = quoted.as_bytes();
        let mut i = 0;
        let mut end = None;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() && (0x20..=0x7e).contains(&bytes[i + 1]) => i += 2,
                b'\\' => return false,
                b'"' => {
                    end = Some(i);
                    break;
                }
                0x20..=0x7e => i += 1,
                _ => return false,
            }
        }
        let Some(end) = end else { return false };
        match quoted[end + 1..].strip_prefix('@') {
            Some(domain) => (None, domain),
            None => return false,
        }
    } else {
        let Some((local, domain)) = s.split_once('@') else {
            return false;
        };
        (Some(local), domain)
    };
    if let Some(local) = local {
        let atom = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
        if local.is_empty()
            || local.len() > 64
            || !local
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(atom))
        {
            return false;
        }
    }
    match domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        Some(literal) => match literal
            .get(..5)
            .filter(|tag| tag.eq_ignore_ascii_case("IPv6:"))
        {
            Some(_) => literal[5..].parse::<std::net::Ipv6Addr>().is_ok(),
            None => ipv4(literal),
        },
        None => crate::idna::hostname(domain, true),
    }
}

fn ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// A URI (`absolute`) or URI reference, by RFC 3986's grammar.
fn uri(s: &str, absolute: bool) -> bool {
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    let sub_delim = |b: u8| b"!$&'()*+,;=".contains(&b);
    // Every byte one of `ok`, or a %XX escape.
    let chars = |part: &str, ok: &dyn Fn(u8) -> bool| -> bool {
        let b = part.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                if !b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    || !b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
                {
                    return false;
                }
                i += 3;
            } else if ok(b[i]) {
                i += 1;
            } else {
                return false;
            }
        }
        true
    };
    let pchar = |b: u8| unreserved(b) || sub_delim(b) || b == b':' || b == b'@';
    let (rest, fragment) = s.split_once('#').map_or((s, None), |(r, f)| (r, Some(f)));
    let (rest, query) = rest
        .split_once('?')
        .map_or((rest, None), |(r, q)| (r, Some(q)));
    for part in [fragment, query].into_iter().flatten() {
        if !chars(part, &|b| pchar(b) || b == b'/' || b == b'?') {
            return false;
        }
    }
    let scheme_end = rest.find(':').filter(|i| !rest[..*i].contains('/'));
    let rest = match scheme_end {
        Some(i) => {
            let scheme = &rest[..i];
            if !(scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
            {
                return false;
            }
            &rest[i + 1..]
        }
        None if absolute => return false,
        None => rest,
    };
    let path = match rest.strip_prefix("//") {
        Some(after) => {
            let end = after.find('/').unwrap_or(after.len());
            let authority = &after[..end];
            let (userinfo, hostport) = match authority.rsplit_once('@') {
                Some((u, h)) => (Some(u), h),
                None => (None, authority),
            };
            if userinfo.is_some_and(|u| !chars(u, &|b| unreserved(b) || sub_delim(b) || b == b':'))
            {
                return false;
            }
            let (host, port) = if let Some(literal) = hostport.strip_prefix('[') {
                let Some((inside, after)) = literal.split_once(']') else {
                    return false;
                };
                let ok = inside.parse::<std::net::Ipv6Addr>().is_ok()
                    || (inside.starts_with(['v', 'V']) && inside.contains('.'));
                if !ok {
                    return false;
                }
                match after.strip_prefix(':') {
                    Some(port) => ("", Some(port)),
                    None if after.is_empty() => ("", None),
                    None => return false,
                }
            } else {
                match hostport.split_once(':') {
                    Some((h, p)) => (h, Some(p)),
                    None => (hostport, None),
                }
            };
            if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit()))
                || !chars(host, &|b| unreserved(b) || sub_delim(b))
            {
                return false;
            }
            &after[end..]
        }
        None => {
            // Without a scheme, the first segment may not hold a colon.
            if scheme_end.is_none() && rest.split('/').next().is_some_and(|seg| seg.contains(':')) {
                return false;
            }
            rest
        }
    };
    chars(path, &|b| pchar(b) || b == b'/')
}

/// `s` with its non-ASCII characters as letters, for internationalised
/// addresses, whose grammar allows them where letters go.
fn ascii(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii() { c } else { 'a' })
        .collect()
}

/// An IRI (RFC 3987): a URI with non-ASCII characters where escapes may
/// be (as one, so never in a scheme), private-use ones in a query only.
fn iri(s: &str, absolute: bool) -> bool {
    let private = |c: char| matches!(c, '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}');
    let (before, fragment) = s.split_once('#').map_or((s, ""), |(b, f)| (b, f));
    let outside_query = before.split_once('?').map_or(before, |(b, _)| b);
    if outside_query.chars().chain(fragment.chars()).any(private) {
        return false;
    }
    let escaped: String = s
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_string()
            } else {
                "%41".into()
            }
        })
        .collect();
    uri(&escaped, absolute)
}

/// Whether every `%` in `s` starts a %XX escape.
fn escapes(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, c)| {
        *c != b'%'
            || (b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
    })
}

/// An RFC 6570 template: literals, and `{...}` expressions of variables
/// with an optional operator and modifiers.
fn uri_template(s: &str) -> bool {
    let literal = |part: &str| {
        escapes(part)
            && part.chars().all(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}'
                    )
            })
    };
    let mut rest = s;
    while let Some(open) = rest.find(['{', '}']) {
        if rest.as_bytes()[open] == b'}' || !literal(&rest[..open]) {
            return false;
        }
        let Some(close) = rest[open..].find('}') else {
            return false;
        };
        let expr = &rest[open + 1..open + close];
        let expr = expr
            .strip_prefix(['+', '#', '.', '/', ';', '?', '&', '=', ',', '!', '@', '|'])
            .unwrap_or(expr);
        let ok = !expr.is_empty()
            && expr.split(',').all(|spec| {
                let name = match (spec.strip_suffix('*'), spec.rsplit_once(':')) {
                    (Some(name), _) => name,
                    (None, Some((name, length))) => {
                        // 1 to 9999, no leading zero.
                        if length.is_empty()
                            || length.len() > 4
                            || length.starts_with('0')
                            || !length.bytes().all(|b| b.is_ascii_digit())
                        {
                            return false;
                        }
                        name
                    }
                    (None, None) => spec,
                };
                !name.is_empty()
                    && escapes(name)
                    && name.split('.').all(|part| {
                        !part.is_empty()
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'%')
                    })
            });
        if !ok {
            return false;
        }
        rest = &rest[open + close + 1..];
    }
    literal(rest)
}

fn uuid(s: &str) -> bool {
    // Hex digits where a byte is 1, dashes where 2.
    const SHAPE: &[u8; 36] = b"111111112111121111211112111111111111";
    const HEX: [bool; 256] = {
        let mut hex = [false; 256];
        let mut b = 0;
        while b < 256 {
            hex[b] = (b as u8).is_ascii_hexdigit();
            b += 1;
        }
        hex
    };
    s.len() == 36
        && s.bytes().zip(SHAPE).all(|(b, shape)| {
            if *shape == b'2' {
                b == b'-'
            } else {
                HEX[usize::from(b)]
            }
        })
}

fn json_pointer(s: &str) -> bool {
    (s.is_empty() || s.starts_with('/')) && {
        let mut chars = s.chars();
        let mut ok = true;
        while let Some(c) = chars.next() {
            if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
                ok = false;
            }
        }
        ok
    }
}

fn relative_json_pointer(s: &str) -> bool {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 || (n > 1 && s.starts_with('0')) {
        return false;
    }
    let rest = &s[n..];
    rest == "#" || json_pointer(rest)
}

fn duration(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('P') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if let Some(weeks) = rest.strip_suffix('W') {
        return !weeks.is_empty() && weeks.bytes().all(|b| b.is_ascii_digit());
    }
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    let units = |part: &str, order: &[u8]| -> Option<usize> {
        let mut at = 0;
        let mut count = 0;
        let mut digits = 0;
        for b in part.bytes() {
            if b.is_ascii_digit() {
                digits += 1;
                continue;
            }
            let pos = order[at..].iter().position(|u| *u == b)?;
            if digits == 0 {
                return None;
            }
            at += pos + 1;
            count += 1;
            digits = 0;
        }
        (digits == 0).then_some(count)
    };
    let Some(d) = units(date, b"YMD") else {
        return false;
    };
    match time {
        Some(t) => units(t, b"HMS").is_some_and(|n| n > 0),
        None => d > 0,
    }
}
