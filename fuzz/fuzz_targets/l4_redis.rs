//! The Redis proxy (`l4_protocols`): inline and multibulk client commands
//! and server replies through the inspector. Input: policy bits, a read
//! size, then events (a side byte, a length, the bytes). No panic;
//! splitting the reads changes nothing; a blocked `FLUSHALL` never reaches
//! the server.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::config::TcpProtocol;
use wafi_fuzz::l4::{drive, events, open, policy, same};

/// The names of the commands in `wire`, read the plainest way: multibulk
/// requests and inline lines' first words.
fn commands(mut wire: &[u8]) -> Vec<&[u8]> {
    fn line<'a>(wire: &mut &'a [u8]) -> Option<&'a [u8]> {
        let end = wire.iter().position(|&b| b == b'\n')?;
        let line = &wire[..end];
        *wire = &wire[end + 1..];
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }
    let mut out = Vec::new();
    while let Some(head) = line(&mut wire) {
        if let Some(count) = head.strip_prefix(b"*") {
            let Some(count) = std::str::from_utf8(count)
                .ok()
                .and_then(|c| c.parse::<usize>().ok())
            else {
                break;
            };
            for i in 0..count {
                let Some(len) = line(&mut wire)
                    .and_then(|l| l.strip_prefix(b"$"))
                    .and_then(|l| std::str::from_utf8(l).ok())
                    .and_then(|l| l.parse::<usize>().ok())
                else {
                    return out;
                };
                if len + 2 > wire.len() {
                    return out;
                }
                if i == 0 {
                    out.push(&wire[..len]);
                }
                wire = &wire[len + 2..];
            }
        } else if let Some(name) = head
            .split(|b| b.is_ascii_whitespace())
            .find(|w| !w.is_empty())
        {
            out.push(name);
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let [bits, chunk, rest @ ..] = data else {
        return;
    };
    let chunk = usize::from(*chunk).max(1);
    let policy = policy(TcpProtocol::Redis, *bits);
    let mut whole = open(policy.clone(), b"", usize::MAX).expect("Redis opens");
    let mut split = open(policy, b"", chunk).expect("Redis opens");
    let seen = events(rest);
    let a = drive(&mut *whole.inspector, &seen, usize::MAX);
    let b = drive(&mut *split.inspector, &seen, chunk);
    same(&a, &b);
    if bits & 2 != 0 {
        for run in [&a, &b] {
            assert!(
                !commands(&run.to_upstream)
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(b"FLUSHALL")),
                "a blocked command reached the server"
            );
        }
    }
});
