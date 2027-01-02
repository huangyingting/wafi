#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_http::proto::h1::{BodyFraming, HeadReader, Limits, ParseStatus, parse_response_head};
use wafi_http::headers::{KnownHeader, ParsedHeaders};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    let limits = Limits::default();
    let mut headers = ParsedHeaders::with_capacity(32);

    // Read in pieces: the same head or the same refusal. A fault inside an
    // unfinished line may wait for the rest of the line.
    let piece = data.first().map_or(1, |&b| usize::from(b % 16) + 1);
    let whole = parse_response_head(data, false, &mut headers, limits);
    let mut reader = HeadReader::default();
    let mut piece_headers = ParsedHeaders::with_capacity(32);
    let mut got = Ok(ParseStatus::Incomplete);
    let mut end = 0;
    while end < data.len() && matches!(got, Ok(ParseStatus::Incomplete)) {
        end = (end + piece).min(data.len());
        got = reader.response(&data[..end], false, &mut piece_headers, limits);
    }
    match whole {
        Err(e) => assert!(matches!(got, Ok(ParseStatus::Incomplete)) || got == Err(e)),
        whole => assert_eq!(got, whole),
    }

    for &req_is_head in &[false, true] {
        if let Ok(ParseStatus::Complete(head)) =
            parse_response_head(data, req_is_head, &mut headers, limits)
        {
            assert!(head.head_len <= data.len());
            assert!((100..=599).contains(&head.status));

            if req_is_head || (100..200).contains(&head.status) || matches!(head.status, 204 | 304)
            {
                assert_eq!(head.framing, BodyFraming::Empty);
            }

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
            assert!(!(saw_cl && saw_te), "response accepted both CL and TE");

            // The proxied build of the fields: every non-hop-by-hop field
            // not nominated by `Connection` is kept, with its value.
            let stripped = headers
                .to_header_map_stripped(data)
                .expect("parsed fields convert");
            let full = headers.to_header_map(data).expect("parsed fields convert");
            assert!(stripped.len() <= full.len());
            let nominated = |name: &[u8]| {
                headers.iter_known(KnownHeader::Connection).any(|c| {
                    c.value(data)
                        .split(|&b| b == b',')
                        .any(|t| t.trim_ascii().eq_ignore_ascii_case(name))
                })
            };
            let kept: Vec<_> = headers
                .as_slice()
                .iter()
                .filter(|h| !h.known.is_hop_by_hop() && !nominated(h.name(data)))
                .collect();
            assert_eq!(stripped.len(), kept.len());
            for h in &kept {
                let name = wafi_http_types::header::HeaderName::from_bytes(h.name(data)).unwrap();
                assert!(
                    stripped
                        .get_all(&name)
                        .iter()
                        .any(|v| v.as_bytes() == h.value(data)),
                    "kept field lost its value"
                );
            }
            // The same map as plain `append`s of each kept field make (the
            // builder's bit-set lookup and the one-pass value check change
            // nothing), every name spelled as on the wire, lowercased.
            let mut reference = wafi_http_types::HeaderMap::new();
            for h in &kept {
                reference.append(
                    wafi_http_types::header::HeaderName::from_bytes(h.name(data)).unwrap(),
                    wafi_http_types::header::HeaderValue::from_bytes(h.value(data)).unwrap(),
                );
            }
            assert!(stripped.iter().eq(reference.iter()), "builder differs from append");
            for (name, _) in stripped.iter().chain(full.iter()) {
                assert!(
                    headers
                        .as_slice()
                        .iter()
                        .any(|h| h.name(data).to_ascii_lowercase() == name.as_str().as_bytes()),
                    "name not spelled as on the wire"
                );
            }

            let mut prefix_headers = ParsedHeaders::with_capacity(32);
            for &cut in &[
                1usize,
                head.head_len / 2,
                head.head_len.saturating_sub(1),
            ] {
                if cut > 0 && cut < head.head_len {
                    let res =
                        parse_response_head(&data[..cut], req_is_head, &mut prefix_headers, limits);
                    assert!(
                        matches!(res, Ok(ParseStatus::Incomplete)),
                        "strict prefix {cut}/{} of valid response did not return Incomplete: {res:?}",
                        head.head_len
                    );
                }
            }
        }
    }
});
