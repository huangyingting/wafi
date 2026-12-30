//! Differential: wafi-http-types' `Uri` against the `http` crate (1.6.0)
//! it replaces. Both must accept or refuse alike, with equal parts and
//! text, except for the one deliberate difference (the `uri` module docs):
//! bytes `http` refuses in a path (`<`, `>`, `` ` ``) or query (`"`, `<`,
//! `>`) are percent-encoded, and the result must then equal `http`'s parse
//! of the input encoded that way. Anything else panics, with both sides.
//!
//! The second deliberate difference (the `uri` module docs): stricter
//! RFC 3986 validation of the scheme, the authority and the port. Where
//! `http` accepts and ours refuses, the target asks that one of those rules
//! explain it (`stricter_rfc3986`). When both refuse, the error kinds must
//! agree, except where ours refused early under one of those rules ("invalid
//! authority", or "invalid format" for a `scheme://` prefix whose scheme breaks
//! the RFC 3986 grammar): `http` then scans on and names whatever it trips
//! over later. The gateway answers both with 400.
#![no_main]

use libfuzzer_sys::fuzz_target;

/// The input with the encode set percent-encoded where it applies.
fn encoded(input: &[u8]) -> Vec<u8> {
    let start = if matches!(input.first(), Some(b'/' | b'?' | b'#')) {
        0
    } else if let Some(i) = input.windows(3).position(|w| w == b"://") {
        match input[i + 3..]
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
        {
            Some(j) => i + 3 + j,
            None => return input.to_vec(),
        }
    } else {
        return input.to_vec();
    };
    let mut out = input[..start].to_vec();
    let mut in_query = false;
    for (k, &b) in input[start..].iter().enumerate() {
        if b == b'#' {
            out.extend_from_slice(&input[start + k..]);
            break;
        }
        if b == b'?' && !in_query {
            in_query = true;
            out.push(b);
            continue;
        }
        let encode = if in_query {
            matches!(b, b'"' | b'<' | b'>')
        } else {
            matches!(b, b'<' | b'>' | b'`')
        };
        if encode {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

fn seen(u: &wafi_http_types::Uri) -> [Option<String>; 6] {
    [
        u.scheme_str().map(str::to_owned),
        u.authority().map(|a| a.as_str().to_owned()),
        u.port_u16().map(|p| p.to_string()),
        Some(u.path().to_owned()),
        u.query().map(str::to_owned),
        Some(u.to_string()),
    ]
}

fn their_seen(u: &http_orig::Uri) -> [Option<String>; 6] {
    [
        u.scheme_str().map(str::to_owned),
        u.authority().map(|a| a.as_str().to_owned()),
        u.port_u16().map(|p| p.to_string()),
        Some(u.path().to_owned()),
        u.query().map(str::to_owned),
        Some(u.to_string()),
    ]
}

/// Whether `http`'s accepted parse breaks one of the uri module's stricter
/// RFC 3986 rules: a scheme outside the RFC grammar;
/// a repeated `@`, or `@` after a `[`; a `[` that does not start the host,
/// an empty `[]`, or bytes after `]` but `:port`; a port that is not
/// digits within 0..=65535.
fn stricter_rfc3986(t: &http_orig::Uri) -> bool {
    let scheme_bad = t
        .scheme_str()
        .is_some_and(|s| !rfc3986_scheme(s.as_bytes()));
    let Some(a) = t.authority().map(|a| a.as_str()) else {
        return scheme_bad;
    };
    let host_start = a.rfind('@').map_or(0, |i| i + 1);
    let host = &a[host_start..];
    let ats = a.matches('@').count() > 1
        || matches!((a.find('['), a.rfind('@')), (Some(b), Some(at)) if at > b);
    let brackets = a.find('[').is_some_and(|i| i != host_start)
        || a.contains("[]")
        || host.find(']').is_some_and(|j| {
            let rest = &host[j + 1..];
            !(rest.is_empty() || rest.starts_with(':'))
        });
    let port = if host.starts_with('[') {
        host.find(']').and_then(|j| host[j + 1..].strip_prefix(':'))
    } else {
        host.rsplit_once(':').map(|(_, p)| p)
    };
    let port_bad = port.is_some_and(|p| {
        !p.is_empty()
            && (!p.bytes().all(|b| b.is_ascii_digit())
                || p.parse::<u32>().map_or(true, |v| v > 65535))
    });
    scheme_bad || ats || brackets || port_bad
}

/// RFC 3986 §3.1: `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
fn rfc3986_scheme(s: &[u8]) -> bool {
    s.first().is_some_and(u8::is_ascii_alphabetic)
        && s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Both refused: the same error, or ours refused the authority by a
/// stricter rule while `http` went on to some other error.
fn same_refusal(ours: &str, theirs: &str, data: &[u8]) {
    let bad_scheme = data
        .windows(3)
        .position(|w| w == b"://")
        .is_some_and(|i| !rfc3986_scheme(&data[..i]));
    if ours == "invalid authority" || (ours == "invalid format" && bad_scheme) {
        return;
    }
    assert_eq!(ours, theirs, "{data:?}");
}

fuzz_target!(|data: &[u8]| {
    let ours = wafi_http_types::Uri::try_from(data);
    let theirs = http_orig::Uri::try_from(data);
    match (&ours, &theirs) {
        (Ok(o), Ok(t)) => assert_eq!(seen(o), their_seen(t), "{data:?}"),
        (Err(o), Err(t)) => same_refusal(&o.to_string(), &t.to_string(), data),
        (Err(_), Ok(t)) if stricter_rfc3986(t) => {}
        _ => {
            let enc = encoded(data);
            assert!(
                theirs.is_err() && enc != data,
                "{data:?}: ours {ours:?} theirs {theirs:?}"
            );
            match (&ours, http_orig::Uri::try_from(&enc[..])) {
                (Ok(o), Ok(t)) => assert_eq!(seen(o), their_seen(&t), "{data:?}"),
                (Err(o), Err(t)) => same_refusal(&o.to_string(), &t.to_string(), data),
                (o, t) => panic!("{data:?}: ours {o:?}, theirs on the encoded {t:?}"),
            }
        }
    }
});
