//! A head or a chunked body cut into small reads: read once, with the same
//! result as in one piece. The work is the bytes the scanners look at.

use std::cell::Cell;

use super::*;

thread_local!(static SCANNED: Cell<usize> = const { Cell::new(0) });

pub(super) fn count(bytes: usize) {
    SCANNED.set(SCANNED.get() + bytes);
}

const PIECES: [usize; 3] = [1, 7, 64];

/// A start line and a header value near the limits, and many lines between.
fn head(start_line: String) -> Vec<u8> {
    let mut head = format!("{start_line}\r\nHost: a\r\n");
    for i in 0..100 {
        head.push_str(&format!("X-{i}: v\r\n"));
    }
    head.push_str(&format!("X-Long: {}\r\n\r\n", "b".repeat(6000)));
    head.into_bytes()
}

/// Feeds `bytes` to `read` in growing prefixes until it has an answer.
fn in_pieces<T>(
    bytes: &[u8],
    piece: usize,
    mut read: impl FnMut(&[u8]) -> Result<ParseStatus<T>, ParseError>,
) -> Result<ParseStatus<T>, ParseError> {
    let mut end = 0;
    while end < bytes.len() {
        end = (end + piece).min(bytes.len());
        match read(&bytes[..end]) {
            Ok(ParseStatus::Incomplete) => {}
            answer => return answer,
        }
    }
    Ok(ParseStatus::Incomplete)
}

fn fields(headers: &ParsedHeaders) -> String {
    format!("{:?}", headers.as_slice())
}

#[test]
fn a_request_head_is_read_once_however_it_arrives() {
    let bytes = head(format!("GET /{} HTTP/1.1", "a".repeat(8000)));
    let limits = Limits::default();
    let mut whole_headers = ParsedHeaders::default();
    let whole = parse_request_head(&bytes, &mut whole_headers, limits).unwrap();
    assert!(matches!(whole, ParseStatus::Complete(_)));
    for piece in PIECES {
        let (mut reader, mut headers) = (HeadReader::default(), ParsedHeaders::default());
        SCANNED.set(0);
        let got = in_pieces(&bytes, piece, |b| reader.request(b, &mut headers, limits));
        assert!(
            SCANNED.get() <= 4 * bytes.len(),
            "{} bytes in pieces of {piece}: {} looked at",
            bytes.len(),
            SCANNED.get()
        );
        assert_eq!(got.unwrap(), whole);
        assert_eq!(fields(&headers), fields(&whole_headers));
    }
}

#[test]
fn a_response_head_is_read_once_however_it_arrives() {
    let bytes = head(format!("HTTP/1.1 200 {}", "a".repeat(8000)));
    let limits = Limits::default();
    let mut whole_headers = ParsedHeaders::default();
    let whole = parse_response_head(&bytes, false, &mut whole_headers, limits).unwrap();
    assert!(matches!(whole, ParseStatus::Complete(_)));
    for piece in PIECES {
        let (mut reader, mut headers) = (HeadReader::default(), ParsedHeaders::default());
        SCANNED.set(0);
        // Twice: a completed head leaves the reader ready for the next.
        for _ in 0..2 {
            let got = in_pieces(&bytes, piece, |b| {
                reader.response(b, false, &mut headers, limits)
            });
            assert_eq!(got.unwrap(), whole);
            assert_eq!(fields(&headers), fields(&whole_headers));
        }
        assert!(
            SCANNED.get() <= 8 * bytes.len(),
            "{} looked at",
            SCANNED.get()
        );
    }
}

#[test]
fn a_refused_head_is_refused_the_same_in_pieces() {
    let long = [b"GET / HTTP/1.1\r\nX: ".as_slice(), &[b'a'; 20_000]].concat();
    let heads: [&[u8]; 9] = [
        b"GET / HTTP/1.1\r\nBad Header: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: y\rz\r\n\r\n",
        b"GET / HTTP/1.1\nHost: a\r\n\r\n",
        b"GET  HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET / HTTP/1.1\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\x00",
        b"\x16\x03\x01\x02\x00",
        b"GET /\x01",
        &long,
    ];
    let limits = Limits::default();
    for bytes in heads {
        let mut headers = ParsedHeaders::default();
        let whole = parse_request_head(bytes, &mut headers, limits).unwrap_err();
        for piece in PIECES {
            let mut reader = HeadReader::default();
            let got = in_pieces(bytes, piece, |b| reader.request(b, &mut headers, limits));
            assert_eq!(
                got.unwrap_err(),
                whole,
                "{:?}",
                &bytes[..bytes.len().min(40)]
            );
        }
    }
}

#[test]
fn chunk_and_trailer_lines_are_searched_once() {
    let mut body = format!("4;e={}\r\nabcd\r\n0\r\n", "a".repeat(4000));
    for i in 0..4 {
        body.push_str(&format!("X-{i}: {}\r\n", "b".repeat(3000)));
    }
    body.push_str("\r\n");
    let bytes = body.into_bytes();
    for piece in PIECES {
        let mut decoder = ChunkDecoder::new();
        let (mut buf, mut data, mut done) = (Vec::new(), Vec::new(), false);
        SCANNED.set(0);
        for part in bytes.chunks(piece) {
            buf.extend_from_slice(part);
            loop {
                match decoder.decode(&buf).unwrap() {
                    ChunkStep::NeedMore => break,
                    ChunkStep::Data {
                        start,
                        end,
                        consumed,
                    } => {
                        data.extend_from_slice(&buf[start..end]);
                        buf.drain(..consumed);
                    }
                    ChunkStep::Done { consumed } => {
                        buf.drain(..consumed);
                        done = true;
                        break;
                    }
                }
            }
        }
        assert!(done && buf.is_empty());
        assert_eq!(data, b"abcd");
        assert!(
            SCANNED.get() <= 3 * bytes.len(),
            "{} bytes in pieces of {piece}: {} looked at",
            bytes.len(),
            SCANNED.get()
        );
    }
}
