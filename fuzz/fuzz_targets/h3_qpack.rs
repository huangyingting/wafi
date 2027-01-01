//! QPACK field sections (wafi_http::proto::h3::qpack): any block decodes to
//! fields within the size limit or to an error, without a panic, and what
//! decodes re-encodes (static entries and literals) to a block that decodes
//! to the same fields.
#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use wafi_http::proto::h3::qpack::{decoder, encoder, field_size};

fuzz_target!(|data: &[u8]| {
    let max = 8 * 1024;
    let block = Bytes::copy_from_slice(data);
    if let Ok(fields) = decoder::decode(&block, max) {
        let size: usize = fields
            .iter()
            .map(|f| field_size(f.name.len(), f.value.len()))
            .sum();
        assert!(size <= max);
        let mut out = Vec::new();
        encoder::encode(fields.iter().map(|f| (&f.name[..], &f.value[..])), &mut out);
        let again = decoder::decode(&Bytes::from(out), usize::MAX).unwrap();
        assert_eq!(again, fields);
    }
});
