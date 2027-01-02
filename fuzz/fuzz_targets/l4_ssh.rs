//! The SSH proxy's banner check (`l4_protocols`): the client's first line,
//! then server reads. Input: policy bits (bit 0: protocol 2 only; 1: a
//! blocked client name; 2: an allowed one), a read size, the client's
//! bytes' length (two bytes), those bytes, then events. No panic; an
//! accepted banner is one line of at most 255 bytes that the policy
//! allows.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::config::{ProtocolPolicy, TcpProtocol};
use wafi_core::l4_protocols::CompiledProtocolPolicy;
use wafi_fuzz::l4::{drive_both, events, open, same};

fuzz_target!(|data: &[u8]| {
    let [bits, chunk, hi, lo, rest @ ..] = data else {
        return;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
    let (hello, rest) = rest.split_at(len);
    let named = |on: bool, name: &str| {
        if on {
            vec![name.to_string()]
        } else {
            Vec::new()
        }
    };
    let raw = ProtocolPolicy {
        ssh_require_v2: bits & 1 != 0,
        ssh_blocked_clients: named(bits & 2 != 0, "libssh"),
        ssh_allowed_clients: named(bits & 4 != 0, "openssh"),
        ..ProtocolPolicy::default()
    };
    let policy = CompiledProtocolPolicy::compile("fuzz", TcpProtocol::Ssh, &raw);
    let chunk = usize::from(*chunk).max(1);
    let (whole, split) = (
        open(policy.clone(), hello, usize::MAX),
        open(policy.clone(), hello, chunk),
    );
    let (Some(whole), Some(split)) = (whole, split) else {
        return;
    };
    assert_eq!(whole.prefetched, split.prefetched);
    assert_eq!(whole.unread, split.unread);
    let banner = &whole.prefetched;
    assert!(banner.len() <= 255 && banner.ends_with(b"\n"));
    assert!(banner.iter().filter(|&&b| b == b'\n').count() == 1);
    assert!(banner.starts_with(if bits & 1 != 0 { b"SSH-2.0-" } else { b"SSH-" }));
    let lower = String::from_utf8_lossy(banner).to_ascii_lowercase();
    assert!(bits & 2 == 0 || !lower.contains("libssh"));
    assert!(bits & 4 == 0 || lower.contains("openssh"));

    let seen = events(rest);
    let fresh = |size| {
        open(policy.clone(), hello, size)
            .expect("opened above")
            .inspector
    };
    let (a, b) = drive_both(fresh, &seen, chunk);
    same(&a, &b);
});
