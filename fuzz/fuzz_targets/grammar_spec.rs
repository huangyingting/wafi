//! The spec compiler of wafi-grammar on any text, and the compiled spec on a
//! value: input is `<spec>\n===\n<value>`. No panic, no hang; a span lies in
//! the value; the derived prefilter never changes a verdict.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_grammar::{Presence, Scratch, Spec};

fuzz_target!(|data: &[u8]| {
    let (src, value) = match data.windows(5).position(|w| w == b"\n===\n") {
        Some(i) => (&data[..i], &data[i + 5..]),
        None => (data, &b""[..]),
    };
    if src.len() > 4096 || value.len() > 4096 {
        return;
    }
    let Ok(src) = std::str::from_utf8(src) else {
        return;
    };
    let Ok(spec) = Spec::compile(src) else {
        return;
    };
    let mut s = Scratch::default();
    let filtered = spec.inspect(value, &Presence::of(value), &mut s).best;
    let all = spec.inspect_unfiltered(value, &mut s).best;
    assert_eq!(filtered, all, "the derived prefilter changed a verdict");
    if let Some(m) = filtered {
        assert!(m.span.start < m.span.end && m.span.end <= value.len());
    }
    let _ = spec.check_expects();
});
