//! The PostgreSQL proxy (`l4_protocols`): the startup the pre-connect
//! stage reads, then client and server reads through the inspector.
//! Input: policy bits, a read size, flags (bit 0: the client's startup is a
//! valid one; bit 1: the server is ready for queries), the startup's
//! length (two bytes), the startup, then events (a side byte, a length,
//! the bytes). No panic; splitting the reads changes nothing; a `DROP` or
//! `TRUNCATE` that the policy blocks never reaches the server in a simple
//! query.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::config::TcpProtocol;
use wafi_fuzz::l4::{Event, drive_both, events, open, policy, same};

const READY: &[u8] = b"Z\0\0\0\x05I";

fn startup() -> Vec<u8> {
    let params = b"user\0app\0database\0shop\0\0";
    let mut out = (8 + params.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&196_608u32.to_be_bytes());
    out.extend_from_slice(params);
    out
}

/// Every simple query in the frames the server got.
fn queries(mut wire: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let [kind, a, b, c, d, rest @ ..] = wire {
        let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let Some(len) = len.checked_sub(4).filter(|&n| n <= rest.len()) else {
            break;
        };
        if *kind == b'Q' {
            out.push(&rest[..len]);
        }
        wire = &rest[len..];
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let [bits, chunk, flags, hi, lo, rest @ ..] = data else {
        return;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
    let (own_hello, rest) = rest.split_at(len);
    let valid = startup();
    let hello = if flags & 1 != 0 {
        &valid[..]
    } else {
        own_hello
    };
    let chunk = usize::from(*chunk).max(1);
    let policy = policy(TcpProtocol::Postgres, *bits);
    let (Some(whole), split) = (
        open(policy.clone(), hello, usize::MAX),
        open(policy.clone(), hello, chunk),
    ) else {
        assert!(
            open(policy, hello, chunk).is_none(),
            "refused only when read whole"
        );
        return;
    };
    let split = split.expect("refused only when split");
    assert_eq!(whole.prefetched, split.prefetched);
    assert_eq!(whole.unread, split.unread);
    assert_eq!(whole.route_key, split.route_key);

    let mut seen = Vec::new();
    if flags & 2 != 0 {
        seen.push(Event {
            upstream: true,
            data: READY,
        });
    }
    seen.push(Event {
        upstream: false,
        data: &whole.unread,
    });
    seen.extend(events(rest));
    let fresh = |size| {
        open(policy.clone(), hello, size)
            .expect("opened above")
            .inspector
    };
    let (a, b) = drive_both(fresh, &seen, chunk);
    same(&a, &b);

    if bits & 2 != 0 {
        for sql in queries(&b.to_upstream) {
            let text = sql
                .split(|&b| b == 0)
                .next()
                .unwrap_or(sql)
                .trim_ascii_start();
            for verb in [&b"drop "[..], b"truncate "] {
                assert!(
                    !text
                        .get(..verb.len())
                        .is_some_and(|t| t.eq_ignore_ascii_case(verb)),
                    "a blocked statement reached the server: {:?}",
                    String::from_utf8_lossy(text)
                );
            }
        }
    }
});
