#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_http::proto::h1::{BodyFraming, HeadReader, Limits, ParseStatus, parse_request_head};
use wafi_http::headers::ParsedHeaders;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    let mut headers = ParsedHeaders::with_capacity(32);
    let limits = Limits::default();

    if let Ok(ParseStatus::Complete(head)) = parse_request_head(data, &mut headers, limits) {
        assert!(head.head_len <= data.len());
        assert!(head.head_len >= 16);

        let mut saw_cl = false;
        let mut saw_te = false;
        for h in headers.as_slice() {
            let name = h.name(data);
            let val = h.value(data);
            assert!(!name.is_empty());
            assert!(wafi_http_types::header::HeaderName::from_bytes(name).is_ok());
            assert!(wafi_http_types::header::HeaderValue::from_bytes(val).is_ok());
            for &b in val {
                assert!(b != b'\r' && b != b'\n' && b != 0);
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                saw_cl = true;
            }
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                saw_te = true;
            }
        }
        // RFC 9112 §6.3 smuggling invariant: NEVER accept both CL and TE.
        assert!(!(saw_cl && saw_te), "accepted both Content-Length and Transfer-Encoding");
        if saw_te {
            assert_eq!(head.framing, BodyFraming::Chunked);
        }

        // Prefix consistency: every strict prefix of a complete head must be Incomplete.
        let mut prefix_headers = ParsedHeaders::with_capacity(32);
        for &cut in &[
            1usize,
            head.head_len / 2,
            head.head_len.saturating_sub(3),
            head.head_len.saturating_sub(1),
        ] {
            if cut > 0 && cut < head.head_len {
                let res = parse_request_head(&data[..cut], &mut prefix_headers, limits);
                assert!(
                    matches!(res, Ok(ParseStatus::Incomplete)),
                    "strict prefix {cut}/{} of valid request head did not return Incomplete: {res:?}",
                    head.head_len
                );
            }
        }
    }

    // Read in pieces: the same head or the same refusal. A fault inside an
    // unfinished line may wait for the rest of the line.
    let piece = data.first().map_or(1, |&b| usize::from(b % 16) + 1);
    let mut whole_headers = ParsedHeaders::with_capacity(32);
    let whole = parse_request_head(data, &mut whole_headers, limits);
    let mut reader = HeadReader::default();
    let mut piece_headers = ParsedHeaders::with_capacity(32);
    let mut got = Ok(ParseStatus::Incomplete);
    let mut end = 0;
    while end < data.len() && matches!(got, Ok(ParseStatus::Incomplete)) {
        end = (end + piece).min(data.len());
        got = reader.request(&data[..end], &mut piece_headers, limits);
    }
    match whole {
        Err(e) => assert!(matches!(got, Ok(ParseStatus::Incomplete)) || got == Err(e)),
        whole => assert_eq!(got, whole),
    }

    // Also exercise tight limits to stress limit-enforcement branches.
    let tight = Limits {
        max_header_bytes: 256,
        max_headers: 6,
    };
    let mut tight_headers = ParsedHeaders::with_capacity(8);
    if let Ok(ParseStatus::Complete(head)) = parse_request_head(data, &mut tight_headers, tight) {
        assert!(head.head_len <= 256);
        assert!(tight_headers.len() <= 6);
    }
});
