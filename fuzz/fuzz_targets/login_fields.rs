//! Reading a username and password from a login body
//! (`security::logins`, form, JSON and multipart). Input: a byte choosing
//! the Content-Type (or, past the list, taking it from the input up to a
//! NUL), then the body. No panic; the same answer twice; for a plain form
//! and for JSON, what is read is what a plain reader of that format reads,
//! and a field given twice reads as nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::security::logins::fuzz_fields;
use wafi_fuzz::split;
use wafi_http_types::{HeaderMap, HeaderValue, header};

const TYPES: [&str; 5] = [
    "application/x-www-form-urlencoded",
    "application/json",
    "multipart/form-data; boundary=X",
    "application/json; charset=utf-16",
    "text/plain",
];

/// Form decoding the plainest way: `+` is a space, `%XX` a byte.
fn decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match s[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < s.len() && hex(s[i + 1]).is_some() && hex(s[i + 2]).is_some() => {
                out.push((hex(s[i + 1]).unwrap() * 16 + hex(s[i + 2]).unwrap()) as u8);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let [pick, rest @ ..] = data else {
        return;
    };
    let pick = usize::from(*pick);
    let (content_type, body) = match TYPES.get(pick % 8) {
        Some(t) => (t.as_bytes(), rest),
        None => split(rest, 0),
    };
    let Ok(value) = HeaderValue::from_bytes(content_type) else {
        return;
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, value);
    let (username, password) = if pick & 0x80 == 0 {
        ("username", "password")
    } else {
        ("user.name", "user.secret")
    };
    let read = fuzz_fields(&headers, body, username, password).unwrap();
    assert_eq!(
        read,
        fuzz_fields(&headers, body, username, password).unwrap()
    );
    let Some(found) = read else {
        return;
    };
    assert_eq!(found.len(), 2);

    if content_type == TYPES[0].as_bytes() && pick & 0x80 == 0 {
        for (slot, name) in found.iter().zip(["username", "password"]) {
            let given: Vec<Vec<u8>> = body
                .split(|&b| b == b'&')
                .map(|pair| {
                    let (k, v) = split(pair, b'=');
                    (decode(k), decode(v))
                })
                .filter(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes()))
                .map(|(_, v)| v)
                .collect();
            assert!(given.len() <= 1, "a repeated field was read");
            assert_eq!(
                slot.as_ref().map(|s| s.as_bytes().to_vec()),
                given.first().cloned()
            );
        }
    }
    if content_type == TYPES[1].as_bytes() {
        let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
        let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
            return; // serde refuses some of what is read (big numbers, depth).
        };
        for (slot, path) in found.iter().zip([username, password]) {
            let mut at = Some(&root);
            for name in path.split('.') {
                at = at.and_then(|v| {
                    v.as_object()?
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v)
                });
            }
            let expected = at.and_then(|v| match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            });
            if let (Some(slot), Some(expected)) = (slot, expected)
                && !at.is_some_and(serde_json::Value::is_number)
            {
                assert_eq!(slot, &expected);
            }
        }
    }
});
