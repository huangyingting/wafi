//! The MySQL proxy (`l4_protocols`): client and server reads through the
//! inspector. Input: policy bits, a read size, flags (bit 0: start from an
//! authenticated session), then events (a side byte, a length, the bytes).
//! No panic; splitting the reads changes nothing; once authenticated, a
//! `DROP` or `TRUNCATE` that the policy blocks never reaches the server in
//! a `COM_QUERY`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::config::TcpProtocol;
use wafi_fuzz::l4::{Event, drive, events, open, policy, same};

fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() as u32).to_le_bytes();
    let mut out = vec![len[0], len[1], len[2], seq];
    out.extend_from_slice(payload);
    out
}

/// A v10 greeting, a protocol 4.1 login of user `app` on database `shop`,
/// and the server's OK.
fn login() -> [(bool, Vec<u8>); 3] {
    let mut greeting = vec![10];
    greeting.extend_from_slice(b"8.0.36\0");
    greeting.extend_from_slice(&[1, 0, 0, 0]);
    greeting.extend_from_slice(b"aaaaaaaa\0");
    greeting.extend_from_slice(&0xf7ffu16.to_le_bytes());
    greeting.push(45);
    greeting.extend_from_slice(&[2, 0]);
    greeting.extend_from_slice(&0x81ffu16.to_le_bytes());
    greeting.push(21);
    greeting.extend_from_slice(&[0; 10]);
    greeting.extend_from_slice(b"bbbbbbbbbbbb\0mysql_native_password\0");
    let mut response = 0x0000_8209u32.to_le_bytes().to_vec(); // CONNECT_WITH_DB | PROTOCOL_41 | SECURE_CONNECTION
    response.extend_from_slice(&[0, 0, 0, 1, 45]);
    response.extend_from_slice(&[0; 23]);
    response.extend_from_slice(b"app\0\x14aaaaaaaaaaaaaaaaaaaashop\0");
    [
        (true, packet(0, &greeting)),
        (false, packet(1, &response)),
        (true, packet(2, &[0, 0, 0, 2, 0, 0, 0])),
    ]
}

/// Every `COM_QUERY` in the packets the server got.
fn queries(mut wire: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let [a, b, c, seq, rest @ ..] = wire {
        let len = usize::from(*a) | usize::from(*b) << 8 | usize::from(*c) << 16;
        if len > rest.len() {
            break;
        }
        if *seq == 0 && rest[..len].first() == Some(&3) {
            out.push(&rest[1..len]);
        }
        wire = &rest[len..];
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let [bits, chunk, flags, rest @ ..] = data else {
        return;
    };
    let chunk = usize::from(*chunk).max(1);
    let policy = policy(TcpProtocol::Mysql, *bits);
    let mut whole = open(policy.clone(), b"", usize::MAX).expect("MySQL opens");
    let mut split = open(policy, b"", chunk).expect("MySQL opens");
    let preamble = login();
    let mut seen: Vec<Event<'_>> = Vec::new();
    if flags & 1 != 0 {
        seen.extend(preamble.iter().map(|(upstream, data)| Event {
            upstream: *upstream,
            data,
        }));
    }
    let before = seen.len();
    seen.extend(events(rest));
    let a = drive(&mut *whole.inspector, &seen, usize::MAX);
    let b = drive(&mut *split.inspector, &seen, chunk);
    same(&a, &b);

    // The login passes whatever the policy that names `app` and `shop`.
    if flags & 1 != 0 && bits & 2 != 0 {
        let mut base = open(policy_of(*bits), b"", usize::MAX).expect("MySQL opens");
        let logged = drive(&mut *base.inspector, &seen[..before], usize::MAX);
        assert!(!logged.closed, "the login was refused");
        let after = b
            .to_upstream
            .get(logged.to_upstream.len()..)
            .unwrap_or_default();
        for sql in queries(after) {
            let text = sql.trim_ascii_start();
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

fn policy_of(bits: u8) -> std::sync::Arc<wafi_core::l4_protocols::CompiledProtocolPolicy> {
    policy(TcpProtocol::Mysql, bits)
}
