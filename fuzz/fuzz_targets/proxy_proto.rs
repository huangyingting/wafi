//! The PROXY protocol header (`proxy_proto`, v1 and v2), read from a
//! stream in fuzz-chosen reads. Input: a read size, then the bytes. No
//! panic; exactly the header is consumed (v1 at most 107 bytes, v2 at most
//! 4096); the header parsed alone gives the same answer; an address read
//! from a v1 line, written again, reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::proxy_proto::{ProxyHeader, parse_v1, parse_v2, read_header};
use wafi_fuzz::{Chunks, block_on};

fuzz_target!(|data: &[u8]| {
    let [chunk, stream @ ..] = data else {
        return;
    };
    let mut reader = Chunks {
        data: stream,
        chunk: usize::from(*chunk).max(1),
    };
    let read = block_on(read_header(&mut reader));
    let used = stream.len() - reader.data.len();
    assert!(used <= 4096, "{used} bytes consumed");
    let Ok(header) = read else {
        return;
    };
    let exact = &stream[..used];
    let again = if stream[0] == b'P' {
        assert!(used <= 107);
        parse_v1(exact)
    } else {
        parse_v2(exact)
    };
    assert_eq!(again.expect("the consumed bytes are the header"), header);
    if let ProxyHeader::Proxied {
        client,
        destination,
    } = header
        && stream[0] == b'P'
    {
        let family = if client.is_ipv4() && destination.is_ipv4() {
            "TCP4"
        } else if client.is_ipv6() && destination.is_ipv6() {
            "TCP6"
        } else {
            return; // IPv4-mapped addresses come out canonical.
        };
        let line = format!(
            "PROXY {family} {} {} {} {}\r\n",
            client.ip(),
            destination.ip(),
            client.port(),
            destination.port()
        );
        assert_eq!(parse_v1(line.as_bytes()).expect(&line), header);
    }
});
