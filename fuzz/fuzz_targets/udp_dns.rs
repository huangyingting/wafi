//! The DNS checks of `[[udp]]` listeners. Input: a flag byte, a size limit,
//! then a datagram, read both as a query and as a reply. No panic; a refusal
//! is no larger than its query; a limited reply keeps to the limit or to
//! header and question.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::l4_protocols::dns::{Query, check_query, limit_response};

fuzz_target!(|data: &[u8]| {
    let [bits, a, b, message @ ..] = data else {
        return;
    };
    if let Ok(Query::Refuse(reply)) = check_query(message, bits & 1 != 0) {
        assert!(reply.len() <= message.len());
        assert_eq!(reply[..2], message[..2]);
        assert_ne!(reply[2] & 0x80, 0);
    }
    let max = usize::from(u16::from_le_bytes([*a, *b]));
    if let Some(out) = limit_response(message, max) {
        // Header, a name of at most 255 bytes, type and class.
        assert!(max == 0 || out.len() <= max.max(12 + 255 + 4));
        assert!(out.len() <= message.len());
    }
});
