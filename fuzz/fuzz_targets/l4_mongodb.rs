//! The MongoDB proxy (`l4_protocols`): client and server reads through the
//! inspector. Input: policy bits, a read size, then events (a side byte, a
//! length, the bytes). No panic; splitting the reads changes nothing; a
//! blocked `drop`, or any write when read-only, never reaches the server.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::config::TcpProtocol;
use wafi_fuzz::l4::{drive, events, open, policy, same};

/// The first element's name of each forwarded `OP_MSG` body.
fn commands(mut wire: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while wire.len() >= 16 {
        let len = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        let Some(message) = wire.get(..len).filter(|m| m.len() >= 16) else {
            break;
        };
        wire = &wire[len..];
        if message[12..16] == 2013u32.to_le_bytes() && message.len() > 26 && message[20] == 0 {
            if let Some(end) = message[26..].iter().position(|&b| b == 0) {
                out.push(&message[26..26 + end]);
            }
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let [bits, chunk, rest @ ..] = data else {
        return;
    };
    let chunk = usize::from(*chunk).max(1);
    let policy = policy(TcpProtocol::Mongodb, *bits);
    // With nothing to enforce, bytes pass as they are.
    if policy.allow_scripts && *bits & 31 == 0 {
        return;
    }
    let mut whole = open(policy.clone(), b"", usize::MAX).expect("MongoDB opens");
    let mut split = open(policy, b"", chunk).expect("MongoDB opens");
    let seen = events(rest);
    let a = drive(&mut *whole.inspector, &seen, usize::MAX);
    let b = drive(&mut *split.inspector, &seen, chunk);
    same(&a, &b);
    let blocked: &[&[u8]] = match (bits & 1 != 0, bits & 2 != 0) {
        (true, _) => &[b"insert", b"update", b"delete", b"drop"],
        (false, true) => &[b"drop"],
        (false, false) => &[],
    };
    for run in [&a, &b] {
        for command in commands(&run.to_upstream) {
            assert!(
                !blocked.contains(&command),
                "a refused command reached the server"
            );
        }
    }
});
