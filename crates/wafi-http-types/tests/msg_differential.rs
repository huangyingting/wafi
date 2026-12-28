//! Method, StatusCode, Version, Extensions, Request and Response against
//! the `http` crate they replace (`http-orig`): the same accepted inputs,
//! text, and printed forms.

use wafi_http_types as ours;

/// Every byte string a method may be, up to 2 bytes exhaustively, 3 bytes
/// over a wide alphabet, and longer ones around the in-place limit.
#[test]
fn methods_accept_and_print_as_http_does() {
    let mut inputs: Vec<Vec<u8>> = vec![Vec::new()];
    for a in 0..=255u8 {
        inputs.push(vec![a]);
        for b in 0..=255u8 {
            inputs.push(vec![a, b]);
        }
    }
    let alphabet: Vec<u8> = (0x20..0x7f).chain([0x00, 0x09, 0x80, 0xc3, 0xff]).collect();
    for &a in &alphabet {
        for &b in &alphabet {
            for &c in &alphabet {
                inputs.push(vec![a, b, c]);
            }
        }
    }
    for name in [
        "GET",
        "POST",
        "PUT",
        "HEAD",
        "DELETE",
        "OPTIONS",
        "PATCH",
        "TRACE",
        "CONNECT",
        "QUERY",
        "get",
        "PROPFIND",
        "MKCALENDAR",
        "VERSION-CONTROL",
        "BASELINE-CONTROLX",
        "This_is_a_very_long_method.It_is_valid_but_unlikely.",
    ] {
        inputs.push(name.as_bytes().to_vec());
    }
    for len in 13..=18 {
        inputs.push(vec![b'A'; len]);
        let mut bad = vec![b'A'; len];
        bad[len - 1] = b' ';
        inputs.push(bad);
    }
    for input in &inputs {
        let a = ours::Method::from_bytes(input);
        let b = http_orig::Method::from_bytes(input);
        assert_eq!(a.is_ok(), b.is_ok(), "{input:?}");
        if let (Ok(a), Ok(b)) = (a, b) {
            assert_eq!(a.as_str(), b.as_str());
            assert_eq!(format!("{a}"), format!("{b}"));
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            assert_eq!(a.is_safe(), b.is_safe(), "{a}");
            assert_eq!(a.is_idempotent(), b.is_idempotent(), "{a}");
        }
    }
    let a = ours::Method::from_bytes(b"").unwrap_err();
    let b = http_orig::Method::from_bytes(b"").unwrap_err();
    assert_eq!(format!("{a}"), format!("{b}"));
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    // Ordering is by name, as http's.
    let names = ["PUT", "GET", "X", "DELETE"];
    let mut a: Vec<ours::Method> = names.iter().map(|m| m.parse().unwrap()).collect();
    let mut b: Vec<http_orig::Method> = names.iter().map(|m| m.parse().unwrap()).collect();
    a.sort();
    b.sort();
    let a: Vec<String> = a.iter().map(|m| m.to_string()).collect();
    let b: Vec<String> = b.iter().map(|m| m.to_string()).collect();
    assert_eq!(a, b);
}

#[test]
fn status_codes_as_http_has_them() {
    for n in 0..=u16::MAX {
        let a = ours::StatusCode::from_u16(n);
        let b = http_orig::StatusCode::from_u16(n);
        assert_eq!(a.is_ok(), b.is_ok(), "{n}");
        if let (Ok(a), Ok(b)) = (a, b) {
            assert_eq!(a.as_u16(), b.as_u16());
            assert_eq!(a.as_str(), b.as_str());
            assert_eq!(a.canonical_reason(), b.canonical_reason(), "{n}");
            assert_eq!(format!("{a}"), format!("{b}"));
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            let classes = |s: [bool; 5]| s;
            assert_eq!(
                classes([
                    a.is_informational(),
                    a.is_success(),
                    a.is_redirection(),
                    a.is_client_error(),
                    a.is_server_error()
                ]),
                classes([
                    b.is_informational(),
                    b.is_success(),
                    b.is_redirection(),
                    b.is_client_error(),
                    b.is_server_error()
                ])
            );
        }
    }
    for a in 0..=255u8 {
        for b in [b'0', b'4', b'9', b':', b'/', 0x80] {
            for c in [b'0', b'1', b'9', b'a', b' '] {
                let s = [a, b, c];
                assert_eq!(
                    ours::StatusCode::from_bytes(&s).ok().map(|c| c.as_u16()),
                    http_orig::StatusCode::from_bytes(&s)
                        .ok()
                        .map(|c| c.as_u16()),
                    "{s:?}"
                );
            }
        }
    }
    for s in [&b""[..], b"2", b"20", b"2000", b"200 "] {
        assert_eq!(
            ours::StatusCode::from_bytes(s).is_ok(),
            http_orig::StatusCode::from_bytes(s).is_ok()
        );
    }
    let a = ours::StatusCode::from_u16(1).unwrap_err();
    let b = http_orig::StatusCode::from_u16(1).unwrap_err();
    assert_eq!(format!("{a} {a:?}"), format!("{b} {b:?}"));
    assert_eq!(
        ours::StatusCode::default().as_u16(),
        http_orig::StatusCode::default().as_u16()
    );
}

#[test]
fn versions_print_as_http_does() {
    let pairs = [
        (ours::Version::HTTP_09, http_orig::Version::HTTP_09),
        (ours::Version::HTTP_10, http_orig::Version::HTTP_10),
        (ours::Version::HTTP_11, http_orig::Version::HTTP_11),
        (ours::Version::HTTP_2, http_orig::Version::HTTP_2),
        (ours::Version::HTTP_3, http_orig::Version::HTTP_3),
    ];
    for (a, b) in pairs {
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
    }
    assert_eq!(
        format!("{:?}", ours::Version::default()),
        format!("{:?}", http_orig::Version::default())
    );
    for (i, (a, _)) in pairs.iter().enumerate() {
        for (j, (b, _)) in pairs.iter().enumerate() {
            assert_eq!(a < b, i < j);
        }
    }
}

#[test]
fn extensions_as_http_has_them() {
    let mut a = ours::Extensions::new();
    let mut b = http_orig::Extensions::new();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(a.insert(1u32), b.insert(1u32));
    assert_eq!(a.insert(2u32), b.insert(2u32));
    assert_eq!(a.insert("x"), b.insert("x"));
    assert_eq!((a.len(), a.is_empty()), (b.len(), b.is_empty()));
    assert_eq!(a.get::<u32>(), b.get::<u32>());
    assert_eq!(a.remove::<&str>(), b.remove::<&str>());
    assert_eq!(a.get::<&str>(), b.get::<&str>());
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn requests_and_responses_as_http_builds_them() {
    let a = ours::Request::builder()
        .method("POST")
        .version(ours::Version::HTTP_2)
        .extension(7u8)
        .body("body")
        .unwrap();
    let b = http_orig::Request::builder()
        .method("POST")
        .version(http_orig::Version::HTTP_2)
        .extension(7u8)
        .body("body")
        .unwrap();
    assert_eq!(a.method().as_str(), b.method().as_str());
    assert_eq!(format!("{:?}", a.version()), format!("{:?}", b.version()));
    assert_eq!(a.extensions().get::<u8>(), b.extensions().get::<u8>());
    assert_eq!(a.body(), b.body());
    let (parts, body) = a.into_parts();
    let a = ours::Request::from_parts(parts, body).map(|s| s.len());
    assert_eq!(*a.body(), 4);
    // A bad method: the error survives the later calls.
    let a = ours::Request::builder()
        .method("BAD METHOD")
        .version(ours::Version::HTTP_11)
        .body(())
        .unwrap_err();
    let b = http_orig::Request::builder()
        .method("BAD METHOD")
        .version(http_orig::Version::HTTP_11)
        .body(())
        .unwrap_err();
    assert_eq!(format!("{a} {a:?}"), format!("{b} {b:?}"));
    assert!(a.is::<ours::method::InvalidMethod>());

    let a = ours::Response::builder().status(404).body(()).unwrap();
    let b = http_orig::Response::builder().status(404).body(()).unwrap();
    assert_eq!(a.status().as_u16(), b.status().as_u16());
    assert_eq!(format!("{:?}", a.status()), format!("{:?}", b.status()));
    let a = ours::Response::builder()
        .status(1000u16)
        .body(())
        .unwrap_err();
    let b = http_orig::Response::builder()
        .status(1000u16)
        .body(())
        .unwrap_err();
    assert_eq!(format!("{a} {a:?}"), format!("{b} {b:?}"));
    assert_eq!(
        ours::Response::new(()).status().as_u16(),
        http_orig::Response::new(()).status().as_u16()
    );
}
