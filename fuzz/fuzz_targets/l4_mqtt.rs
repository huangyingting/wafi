//! The MQTT proxy (`l4_protocols`): client and server reads through the
//! inspector. Input: policy bits, a read size, then events (a side byte, a
//! length, the bytes). No panic; splitting the reads changes nothing; no
//! publish outside the topic list, and none when read-only, reaches the
//! server.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::config::{ProtocolPolicy, TcpProtocol};
use wafi_core::l4_protocols::CompiledProtocolPolicy;
use wafi_fuzz::l4::{drive, events, open, same};

/// The topics of the whole PUBLISH packets that reached the server.
fn published(mut wire: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some(&first) = wire.first() {
        let mut len = 0;
        let mut at = 1;
        loop {
            let Some(&b) = wire.get(at) else { return out };
            len |= usize::from(b & 0x7f) << (7 * (at - 1));
            at += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        let Some(body) = wire.get(at..at + len) else {
            return out;
        };
        if first >> 4 == 3 {
            let n = usize::from(u16::from_be_bytes([body[0], body[1]]));
            out.push(&body[2..2 + n]);
        }
        wire = &wire[at + len..];
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let [bits, chunk, rest @ ..] = data else {
        return;
    };
    let chunk = usize::from(*chunk).max(1);
    let list = |on: bool, item: &str| if on { vec![item.into()] } else { Vec::new() };
    let raw = ProtocolPolicy {
        read_only: bits & 1 != 0,
        mqtt_publish_topics: list(bits & 2 != 0, "a/#"),
        mqtt_subscribe_topics: list(bits & 4 != 0, "b/+"),
        allowed_users: list(bits & 8 != 0, "u"),
        ..ProtocolPolicy::default()
    };
    let read_only = raw.read_only;
    let listed = !raw.mqtt_publish_topics.is_empty();
    let policy = CompiledProtocolPolicy::compile("fuzz", TcpProtocol::Mqtt, &raw);
    let mut whole = open(policy.clone(), b"", usize::MAX).expect("MQTT opens");
    let mut split = open(policy, b"", chunk).expect("MQTT opens");
    let seen = events(rest);
    let a = drive(&mut *whole.inspector, &seen, usize::MAX);
    let b = drive(&mut *split.inspector, &seen, chunk);
    same(&a, &b);
    for run in [&a, &b] {
        for topic in published(&run.to_upstream) {
            assert!(!read_only, "a publish while read-only");
            // An empty topic is an alias of a listed one.
            assert!(
                !listed || topic.is_empty() || topic == b"a" || topic.starts_with(b"a/"),
                "a publish outside the list"
            );
        }
    }
});
