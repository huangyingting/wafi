//! HTTP/3 frames (wafi_http::proto::h3::frame) as the server reads a
//! stream: frame headers one after another, and every payload decoder the
//! server uses (SETTINGS, the ID frames) on what follows each header. No
//! input may panic; a decoded SETTINGS re-encodes to what decodes alike;
//! the stream instruction parsers never claim more bytes than they have.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_http::proto::h3::frame;
use wafi_http::proto::h3::qpack::instructions;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Some(h) = frame::decode_header(rest) {
        rest = &rest[h.header_len..];
        let len = usize::try_from(h.len).unwrap_or(usize::MAX).min(rest.len());
        let payload = &rest[..len];
        if let Ok(s) = frame::decode_settings(payload) {
            let mut pairs = Vec::new();
            if let Some(v) = s.max_field_section_size {
                pairs.push((frame::setting::MAX_FIELD_SECTION_SIZE, v));
            }
            let mut out = Vec::new();
            frame::encode_settings(&pairs, &mut out);
            let again = frame::decode_header(&out).unwrap();
            let s2 = frame::decode_settings(&out[again.header_len..]).unwrap();
            assert_eq!(s2.max_field_section_size, s.max_field_section_size);
        }
        let _ = frame::decode_id(payload);
        rest = &rest[len..];
    }
    for parse in [
        (|b: &[u8]| instructions::encoder_instruction(b, 0)) as fn(&[u8]) -> _,
        instructions::decoder_instruction,
    ] {
        let mut buf = data;
        while let Ok(Some(n)) = parse(buf) {
            assert!(n > 0 && n <= buf.len());
            buf = &buf[n..];
        }
    }
});
