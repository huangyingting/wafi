//! HTTP dates (wafi-common's `http_date`: IMF-fixdate, RFC 850, asctime),
//! as headers bring them. No panic; a date read, written as IMF-fixdate,
//! reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::http_date;

fuzz_target!(|data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    if let Some(t) = http_date::parse(text) {
        let written = http_date::format(t);
        assert_eq!(http_date::parse(&written), Some(t), "{written}");
    }
});
