//! Differential: wafi-http-types' `Uri` against the `http` crate (1.6.0)
//! it replaces. Both must accept or refuse alike, with equal parts and
//! text, except for the one deliberate difference (the `uri` module docs):
//! bytes `http` refuses in a path (`<`, `>`, `` ` ``) or query (`"`, `<`,
//! `>`) are percent-encoded, and the result must then equal `http`'s parse
//! of the input encoded that way. Anything else panics, with both sides.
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

fuzz_target!(|data: &[u8]| {
    let ours = wafi_http_types::Uri::try_from(data);
    let theirs = http_orig::Uri::try_from(data);
    match (&ours, &theirs) {
        (Ok(o), Ok(t)) => assert_eq!(seen(o), their_seen(t), "{data:?}"),
        (Err(o), Err(t)) => assert_eq!(o.to_string(), t.to_string(), "{data:?}"),
        _ => {
            let enc = encoded(data);
            assert!(
                theirs.is_err() && enc != data,
                "{data:?}: ours {ours:?} theirs {theirs:?}"
            );
            match (&ours, http_orig::Uri::try_from(&enc[..])) {
                (Ok(o), Ok(t)) => assert_eq!(seen(o), their_seen(&t), "{data:?}"),
                (Err(o), Err(t)) => assert_eq!(o.to_string(), t.to_string(), "{data:?}"),
                (o, t) => panic!("{data:?}: ours {o:?}, theirs on the encoded {t:?}"),
            }
        }
    }
});
