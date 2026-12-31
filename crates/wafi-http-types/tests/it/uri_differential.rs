//! `wafi_http_types::uri` against the `http` crate it replaces (dev-dependency
//! `http-orig`): for every input both accept or refuse alike, with equal
//! parts, text, equality and hashes, except the documented encode set
//! (`uri` module docs): there `http` refuses and ours equals `http`'s parse
//! of the input with those bytes percent-encoded.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use http_orig::uri as theirs;
use wafi_http_types::uri as ours;

fn hash<T: Hash>(t: &T) -> u64 {
    let mut h = DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

/// The input with the encode set percent-encoded where it applies: in the
/// path `<`, `>`, `` ` ``; in the query `"`, `<`, `>`; nothing in a scheme,
/// authority or fragment.
fn browser_encoded(input: &[u8]) -> Vec<u8> {
    // Where the path starts: 0 for a target starting with `/`, `?` or `#`,
    // else after `scheme://authority`.
    let start = if matches!(input.first(), Some(b'/' | b'?' | b'#')) {
        0
    } else if let Some(i) = find(input, b"://") {
        let rest = &input[i + 3..];
        match rest.iter().position(|b| matches!(b, b'/' | b'?' | b'#')) {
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

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn same(o: &ours::Uri, t: &http_orig::Uri, input: &[u8]) {
    let ctx = String::from_utf8_lossy(input);
    assert_eq!(o.scheme_str(), t.scheme_str(), "scheme {ctx:?}");
    assert_eq!(
        o.authority().map(|a| a.as_str()),
        t.authority().map(|a| a.as_str()),
        "authority {ctx:?}"
    );
    assert_eq!(o.host(), t.host(), "host {ctx:?}");
    assert_eq!(o.port_u16(), t.port_u16(), "port {ctx:?}");
    assert_eq!(
        o.port().map(|p| p.as_str().to_owned()),
        t.port().map(|p| p.as_str().to_owned()),
        "port text {ctx:?}"
    );
    assert_eq!(o.path(), t.path(), "path {ctx:?}");
    assert_eq!(o.query(), t.query(), "query {ctx:?}");
    assert_eq!(
        o.path_and_query().map(|p| p.as_str()),
        t.path_and_query().map(|p| p.as_str()),
        "p&q {ctx:?}"
    );
    assert_eq!(
        o.path_and_query().map(|p| p.to_string()),
        t.path_and_query().map(|p| p.to_string()),
        "p&q text {ctx:?}"
    );
    assert_eq!(o.to_string(), t.to_string(), "display {ctx:?}");
    assert_eq!(format!("{o:?}"), format!("{t:?}"), "debug {ctx:?}");
    assert_eq!(hash(o), hash(t), "hash {ctx:?}");
    let text = t.to_string();
    assert_eq!(o == text.as_str(), t == text.as_str(), "eq str {ctx:?}");
    if let Some(a) = o.authority() {
        let b = t.authority().unwrap();
        assert_eq!(hash(a), hash(b), "authority hash {ctx:?}");
        assert_eq!(a.to_string(), b.to_string());
    }
    if let Some(s) = o.scheme() {
        assert_eq!(hash(s), hash(t.scheme().unwrap()), "scheme hash {ctx:?}");
        assert_eq!(format!("{s:?}"), format!("{:?}", t.scheme().unwrap()));
    }
    let (op, tp) = (o.clone().into_parts(), t.clone().into_parts());
    assert_eq!(op.scheme.is_some(), tp.scheme.is_some());
    assert_eq!(op.authority.is_some(), tp.authority.is_some());
    assert_eq!(op.path_and_query.is_some(), tp.path_and_query.is_some());
    // Rebuilt from its parts, it is itself.
    assert_eq!(&ours::Uri::from_parts(op).expect("from its own parts"), o);
}

/// Whether `s` satisfies our documented RFC 3986 §3.1 scheme rules (stricter
/// than `http 1.x`, which accepts empty, digit-leading, and `~` schemes).
fn is_strict_rfc3986_scheme(s: &[u8]) -> bool {
    !s.is_empty()
        && s[0].is_ascii_alphabetic()
        && s[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Whether `a` satisfies our documented RFC 3986 §3.2 authority & §3.2.3 port
/// rules (stricter than `http 1.x`, which accepts `[::1]evil`, `[a@b]`, `a[b]`,
/// `u@v@h`, `[]`, and non-digit / `> 65535` ports).
fn is_strict_rfc3986_authority(a: &[u8]) -> bool {
    if a.is_empty() {
        return false;
    }
    let at_count = a.iter().filter(|&&b| b == b'@').count();
    if at_count > 1 {
        return false;
    }
    let host_port = match a.iter().position(|&b| b == b'@') {
        Some(i) => {
            if a[..i].iter().any(|&b| b == b'[' || b == b']') || i + 1 == a.len() {
                return false;
            }
            &a[i + 1..]
        }
        None => a,
    };
    let port = if host_port.starts_with(b"[") {
        let Some(end) = host_port.iter().position(|&b| b == b']') else {
            return false;
        };
        if end <= 1
            || host_port[1..end]
                .iter()
                .any(|&b| b == b'[' || b == b']' || b == b'@')
        {
            return false;
        }
        let rest = &host_port[end + 1..];
        if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(b":") {
            Some(p)
        } else {
            return false;
        }
    } else {
        if host_port.iter().any(|&b| b == b'[' || b == b']') {
            return false;
        }
        host_port
            .iter()
            .position(|&b| b == b':')
            .map(|c| &host_port[c + 1..])
    };
    if let Some(p) = port
        && !p.is_empty()
    {
        if !p.iter().all(u8::is_ascii_digit) {
            return false;
        }
        let Ok(s) = std::str::from_utf8(p) else {
            return false;
        };
        if s.parse::<u16>().is_err() {
            return false;
        }
    }
    true
}

fn is_strict_rfc3986_uri(t: &http_orig::Uri) -> bool {
    if let Some(s) = t.scheme_str()
        && !is_strict_rfc3986_scheme(s.as_bytes())
    {
        return false;
    }
    if let Some(a) = t.authority()
        && !is_strict_rfc3986_authority(a.as_str().as_bytes())
    {
        return false;
    }
    true
}

/// Checks one input; true when it took the encode path.
fn check(input: &[u8]) -> bool {
    let o = ours::Uri::try_from(input);
    let t = http_orig::Uri::try_from(input);
    let ctx = String::from_utf8_lossy(input).into_owned();
    match (&o, &t) {
        (Ok(o), Ok(t)) => {
            same(o, t, input);
            false
        }
        (Err(_), Err(_)) => false,
        (Err(_), Ok(t)) => {
            assert!(
                !is_strict_rfc3986_uri(t),
                "ours refused valid RFC 3986 URI {ctx:?}: ours {o:?} theirs {t:?}"
            );
            false
        }
        (Ok(o), Err(_)) => {
            // Only the encode set may be accepted when `http` refuses, and then
            // it must equal `http`'s parse of the encoded input.
            let enc = browser_encoded(input);
            assert_ne!(
                enc,
                input,
                "accepted without an encodable byte: {ctx:?} ours {:?}",
                o.to_string(),
            );
            let te = http_orig::Uri::try_from(&enc[..])
                .unwrap_or_else(|e| panic!("{ctx:?}: ours {o:?}, theirs on encoded err {e}"));
            same(o, &te, &enc);
            true
        }
    }
}

const CORPUS: &[&str] = &[
    "/",
    "*",
    "/a",
    "/a/b?c=d",
    "/a?b",
    "/?",
    "/??",
    "/a?b?c",
    "/a#f",
    "/a?b#f",
    "/#",
    "?a",
    "#a",
    "/a/../b",
    "/%20",
    "/%zz",
    "/a%",
    "http://example.com",
    "http://example.com/",
    "HTTP://EXAMPLE.COM/A?B",
    "https://a.b:443/c",
    "https://a.b:65535/",
    "https://a.b:65536/",
    "https://a.b:/",
    "https://a.b:x/",
    "http://u:p@h:1/p",
    "http://u@/",
    "http://@h/",
    "http://[::1]/",
    "http://[::1]:8080/x",
    "http://[fe80::1%25eth0]/",
    "http://[::1",
    "http://::1]/",
    "http://a:b:c/",
    "http://a%20b/",
    "ftp://x/y",
    "x://y",
    "a+b.c-d~e://h/",
    "://h/",
    "1://h/",
    "http:/x",
    "http:x",
    "localhost",
    "localhost:8080",
    "127.0.0.1:80",
    "[::1]:443",
    "example.com:abc",
    "a:1:2",
    "user@host:1",
    "/a b",
    "/a\tb",
    "/é",
    "/\u{20ac}?\u{20ac}",
    "/a\"b",
    "/a?b\"c",
    "/a<b>",
    "/a?<script>alert(1)</script>",
    "/a`b",
    "/a?`b",
    "/a{b}?{c}",
    "/a|b?c|d",
    "/a\\b?c\\d",
    "/a^b?c^d",
    "/abcdefg/hijklmn/a.html?1%20AND%201=1%20UNION%20ALL%20SELECT%201,NULL,%27<script>alert(\"XSS\")</script>%27,table_name%20FROM%20information_schema.tables%20WHERE%202>1--/**/;%20EXEC%20xp_cmdshell(%27cat%20../../../etc/passwd%27)#",
    "/search?q=<>\"&x=1",
    "/p<a>?q<b>#<c>",
    "/?\"",
    "/\"",
    "http://h/<a>?\"b\"",
    "http://h?\"",
    "http://h#<",
    "/x?y=%3Cscript%3E",
    "/index.php?id=1'%20or%20'1'='1",
    "/a/b;c=d/e",
    "/a//b",
    "https://example.com:8443/api/v1/users?id=1&name=bob#frag",
    "mailto:x@y",
    "urn:a:b",
    "*x",
    "/*",
    "**",
    "/a?*",
    "http://*",
    "http://h/*",
    "",
];

#[test]
fn corpus() {
    let mut encoded = 0;
    for s in CORPUS {
        encoded += check(s.as_bytes()) as usize;
    }
    assert!(encoded >= 8, "the encode path was taken {encoded} times");
}

#[test]
fn every_byte_in_every_position() {
    let templates: &[(&str, &str)] = &[
        ("/a", "b"),
        ("/", ""),
        ("/a?b", "c"),
        ("/?", ""),
        ("http://h", "x/"),
        ("http://h/", "x"),
        ("http://h/?", "x"),
        ("", "/a"),
        ("", ""),
        ("h", "x:1"),
        ("http://", "h/"),
        ("http://[::1", "]/"),
        ("http://u", "@h/"),
        ("ht", "tp://h/"),
        ("/a#", "b"),
        ("http://h:", "1/"),
    ];
    for (pre, post) in templates {
        for b in 0u8..=255 {
            let mut v = pre.as_bytes().to_vec();
            v.push(b);
            v.extend_from_slice(post.as_bytes());
            check(&v);
        }
    }
}

/// A small deterministic generator (xorshift64*).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn random_targets() {
    const PIECES: &[&str] = &[
        "/",
        "?",
        "#",
        "a",
        "Z",
        "0",
        "9",
        ":",
        "@",
        "[",
        "]",
        "%",
        "%2",
        "%41",
        "\"",
        "<",
        ">",
        "`",
        "{",
        "}",
        "|",
        "\\",
        "^",
        " ",
        "\t",
        "\x7f",
        "\x00",
        "é",
        "\u{20ac}",
        "\u{1F600}",
        ".",
        "..",
        "-",
        "_",
        "~",
        "!",
        "$",
        "&",
        "'",
        "(",
        ")",
        "*",
        "+",
        ",",
        ";",
        "=",
        "http://",
        "https://",
        "x://",
        "::",
        "[::1]",
        "localhost",
        ":8080",
        "user:pw@",
        "\u{ff}",
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut encoded = 0;
    for _ in 0..200_000 {
        let mut s = String::new();
        for _ in 0..rng.below(12) + 1 {
            s.push_str(PIECES[rng.below(PIECES.len())]);
        }
        encoded += check(s.as_bytes()) as usize;
        // Raw bytes too (invalid UTF-8 included).
        let mut v = s.into_bytes();
        if !v.is_empty() && rng.below(4) == 0 {
            let i = rng.below(v.len());
            v[i] = rng.next() as u8;
            check(&v);
        }
    }
    assert!(encoded > 500, "the encode path was taken {encoded} times");
}

type Seen<'a> = Result<(&'a str, &'a str, Option<u16>), String>;

fn authority_seen(a: &Result<ours::Authority, ours::InvalidUri>) -> Seen<'_> {
    a.as_ref()
        .map(|a| (a.as_str(), a.host(), a.port_u16()))
        .map_err(|e| e.to_string())
}

fn their_authority_seen(a: &Result<theirs::Authority, theirs::InvalidUri>) -> Seen<'_> {
    a.as_ref()
        .map(|a| (a.as_str(), a.host(), a.port_u16()))
        .map_err(|e| e.to_string())
}

#[test]
fn parts_parse_alike() {
    let mut rng = Rng(42);
    const PIECES: &[&str] = &[
        "", "/", "/a", "?q", "#f", "a", "h:1", "[::1]", "u@h", "%", "<", "\"", "`", ":", "http",
        "HTTPS", "x+y", "a b", "*", "é", "~", "1", "-", ".", "::",
    ];
    for _ in 0..50_000 {
        let mut s = String::new();
        for _ in 0..rng.below(4) {
            s.push_str(PIECES[rng.below(PIECES.len())]);
        }
        let (oa, ta) = (
            ours::Authority::try_from(s.as_str()),
            theirs::Authority::try_from(s.as_str()),
        );
        match (&oa, &ta) {
            (Err(_), Ok(t)) => assert!(
                !is_strict_rfc3986_authority(t.as_str().as_bytes()),
                "ours refused valid RFC 3986 authority {s:?}"
            ),
            (Err(_), Err(_)) => {}
            _ => assert_eq!(
                authority_seen(&oa),
                their_authority_seen(&ta),
                "authority {s:?}"
            ),
        }
        let (os, ts) = (s.parse::<ours::Scheme>(), s.parse::<theirs::Scheme>());
        match (&os, &ts) {
            (Err(_), Ok(t)) => assert!(
                !is_strict_rfc3986_scheme(t.as_str().as_bytes()),
                "ours refused valid RFC 3986 scheme {s:?}"
            ),
            (Err(_), Err(_)) => {}
            _ => assert_eq!(
                os.as_ref().map(|x| x.as_str()).map_err(|e| e.to_string()),
                ts.as_ref().map(|x| x.as_str()).map_err(|e| e.to_string()),
                "scheme {s:?}"
            ),
        }
        let (op, tp) = (
            ours::PathAndQuery::try_from(s.as_str()),
            theirs::PathAndQuery::try_from(s.as_str()),
        );
        match (&op, &tp) {
            (Ok(o), Ok(t)) => assert_eq!(
                (o.as_str(), o.path(), o.query(), o.to_string()),
                (t.as_str(), t.path(), t.query(), t.to_string()),
                "p&q {s:?}"
            ),
            (Err(o), Err(t)) => assert_eq!(o.to_string(), t.to_string(), "p&q error {s:?}"),
            _ => {
                let enc = browser_encoded(s.as_bytes());
                let t = theirs::PathAndQuery::try_from(&enc[..]);
                assert_eq!(
                    op.as_ref().map(|o| o.as_str()).map_err(|e| e.to_string()),
                    t.as_ref().map(|t| t.as_str()).map_err(|e| e.to_string()),
                    "p&q encoded {s:?}"
                );
            }
        }
        // Built from parts, both ways alike.
        let a = PIECES[rng.below(PIECES.len())];
        let p = PIECES[rng.below(PIECES.len())];
        let sch = ["http", "https", "", "x"][rng.below(4)];
        let mut ob = ours::Uri::builder();
        let mut tb = http_orig::Uri::builder();
        if !sch.is_empty() {
            ob = ob.scheme(sch);
            tb = tb.scheme(sch);
        }
        if !a.is_empty() {
            ob = ob.authority(a);
            tb = tb.authority(a);
        }
        if rng.below(2) == 0 {
            ob = ob.path_and_query(p);
            tb = tb.path_and_query(p);
        }
        let (o, t) = (ob.build(), tb.build());
        match (&o, &t) {
            (Ok(o), Ok(t)) => assert_eq!(o.to_string(), t.to_string(), "built {sch:?} {a:?} {p:?}"),
            (Err(_), Err(_)) => {}
            (Err(_), Ok(t)) => assert!(
                !is_strict_rfc3986_uri(t),
                "built refused valid RFC 3986 URI {sch:?} {a:?} {p:?}: theirs {t:?}"
            ),
            (Ok(o), Err(_)) => assert!(
                p.contains(['<', '`', '"']),
                "built {sch:?} {a:?} {p:?}: ours {:?}",
                o.to_string()
            ),
        }
    }
}

#[test]
fn equality_and_hashes_agree() {
    let inputs: Vec<&str> = CORPUS
        .iter()
        .copied()
        .chain([
            "/A",
            "http://EXAMPLE.com",
            "http://example.com/",
            "http://example.com",
        ])
        .collect();
    for a in &inputs {
        for b in &inputs {
            if let (Ok(oa), Ok(ob), Ok(ta), Ok(tb)) = (
                a.parse::<ours::Uri>(),
                b.parse::<ours::Uri>(),
                a.parse::<http_orig::Uri>(),
                b.parse::<http_orig::Uri>(),
            ) {
                assert_eq!(oa == ob, ta == tb, "{a:?} == {b:?}");
                assert_eq!(oa == *b, ta == *b, "{a:?} == str {b:?}");
                if oa == ob {
                    assert_eq!(hash(&oa), hash(&ob));
                }
            }
        }
    }
}

#[test]
fn the_encode_set_is_encoded_and_shared_bytes_are_not_copied() {
    let u: ours::Uri = "/a<b>`c?\"q\"<r>`s#\"<>".parse().unwrap();
    assert_eq!(u.path(), "/a%3Cb%3E%60c");
    assert_eq!(u.query(), Some("%22q%22%3Cr%3E`s"));
    let u: ours::Uri = "/p\"{x}?{y}".parse().unwrap();
    assert_eq!(u.path(), "/p\"{x}", "http's raw path bytes stay raw");
    assert_eq!(u.query(), Some("{y}"));
    let b = bytes::Bytes::from_static(b"/plain/path?q=1");
    let u = ours::Uri::from_maybe_shared(b.clone()).unwrap();
    assert_eq!(
        u.path_and_query().unwrap().as_str().as_ptr(),
        b.as_ptr(),
        "no copy from Bytes"
    );
    // Still refused: controls, space, DEL, and the encode set where it is
    // not a path or query.
    for bad in [
        "/a b",
        "/a\x7f",
        "/a\x00",
        "http://h<x>/",
        "<",
        "http://h\"/",
    ] {
        assert!(bad.parse::<ours::Uri>().is_err(), "{bad:?}");
    }
    // The length limit holds after encoding.
    let long = format!("/{}", "<".repeat(30_000));
    assert_eq!(
        long.parse::<ours::Uri>().unwrap_err().to_string(),
        "uri too long"
    );
}

#[test]
fn statics_parse_as_the_runtime_parsers() {
    const P: ours::PathAndQuery = ours::PathAndQuery::from_static("/a/b?c=d&e={f}");
    const A: ours::Authority = ours::Authority::from_static("user@example.com:8443");
    assert_eq!(
        P.as_str(),
        theirs::PathAndQuery::from_static("/a/b?c=d&e={f}").as_str()
    );
    assert_eq!(P.query(), Some("c=d&e={f}"));
    assert_eq!((A.host(), A.port_u16()), ("example.com", Some(8443)));
    for s in [
        "/",
        "*",
        "/x?y",
        "http://h/p?q",
        "https://[::1]:8443/",
        "h:1",
    ] {
        assert_eq!(
            ours::Uri::from_static(s).to_string(),
            http_orig::Uri::from_static(s).to_string()
        );
    }
    // A long run of plain bytes in each scanner's static and run-time
    // forms.
    let long = format!("/{}?{}", "a".repeat(1000), "b=c&".repeat(250));
    let t: http_orig::Uri = long.parse().unwrap();
    assert_eq!(
        long.parse::<ours::Uri>().unwrap().to_string(),
        t.to_string()
    );
    let host = format!("http://{}.example:1/", "h".repeat(200));
    assert_eq!(
        host.parse::<ours::Uri>().unwrap().host(),
        host.parse::<http_orig::Uri>().unwrap().host()
    );
}

#[test]
#[should_panic(expected = "static str is not valid path")]
fn a_static_path_needing_encoding_panics() {
    let _ = ours::PathAndQuery::from_static("/a<b>");
}

#[test]
fn strict_rfc3986_rejects_malformed_scheme_authority_and_port() {
    for bad_uri in [
        "http://[::1]evil.com/",
        "http://[::1]@evil.com/",
        "http://[::1@evil.com]/",
        "http://a[b]/",
        "http://[]/",
        "http://u@v@h/",
        "http://example.com:+80/",
        "http://example.com:abc/",
        "http://example.com:65536/",
        "://example.com/",
        "1://example.com/",
        "a~b://example.com/",
    ] {
        assert!(
            bad_uri.parse::<ours::Uri>().is_err(),
            "malformed URI {bad_uri:?} must be rejected"
        );
    }
    for bad_auth in [
        "[::1]evil.com",
        "[::1@evil.com]",
        "a[b]",
        "[]",
        "u@v@h",
        "example.com:+80",
        "example.com:abc",
        "example.com:65536",
    ] {
        assert!(
            ours::Authority::try_from(bad_auth).is_err(),
            "malformed authority {bad_auth:?} must be rejected"
        );
    }
    for bad_scheme in ["", "1http", "+http", "a~b"] {
        assert!(
            bad_scheme.parse::<ours::Scheme>().is_err(),
            "malformed scheme {bad_scheme:?} must be rejected"
        );
    }
    // Userinfo colon must never be misparsed as a port.
    let a = ours::Authority::try_from("user:8080@example.com").unwrap();
    assert_eq!(a.host(), "example.com");
    assert_eq!(a.port_u16(), None);
}
