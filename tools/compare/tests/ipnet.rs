//! `wafi_common::ipnet` against ipnet 2.12.3 (which it replaced): random
//! network text, well formed and broken, read by both (accepted or not,
//! the value, its text); random networks' first and last address,
//! truncation, containment and order; random lists aggregated by both.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wafi_common::ipnet as ours;
use wafi_compare::{Rng, each, same};

/// A network written as people and tools write them, or mangled.
fn text(rng: &mut Rng) -> String {
    let v4 = |rng: &mut Rng| {
        let octet = |rng: &mut Rng| match rng.u8(..10) {
            0 => format!("0{}", rng.u8(..10)),
            1 => format!("{}", rng.u16(..400)),
            2 => String::new(),
            _ => format!("{}", rng.u8(..)),
        };
        let n = if rng.u8(..10) == 0 {
            rng.usize(2..6)
        } else {
            4
        };
        (0..n).map(|_| octet(rng)).collect::<Vec<_>>().join(".")
    };
    let v6 = |rng: &mut Rng| {
        let group = |rng: &mut Rng| match rng.u8(..12) {
            0 => format!("{:05x}", rng.u32(..0x10_0000)),
            1 => String::new(),
            2 => format!("{:X}", rng.u16(..)),
            _ => format!("{:x}", rng.u16(..)),
        };
        let groups = rng.usize(1..10);
        let mut parts: Vec<String> = (0..groups).map(|_| group(rng)).collect();
        if rng.bool() {
            let at = rng.usize(..=parts.len());
            parts.insert(at, String::new());
        }
        if rng.u8(..4) == 0 {
            parts.push(v4(rng));
        }
        let mut s = parts.join(":");
        if rng.u8(..5) == 0 {
            s = format!("::{s}");
        }
        s
    };
    let addr = if rng.bool() { v4(rng) } else { v6(rng) };
    let prefix = match rng.u8(..12) {
        0 => String::new(),
        1 => format!("/0{}", rng.u8(..20)),
        2 => format!("/{}", rng.u16(..300)),
        3 => "/".into(),
        4 => format!("/{} ", rng.u8(..33)),
        _ => format!("/{}", rng.u8(..129)),
    };
    let mut s = format!("{addr}{prefix}");
    if rng.u8(..20) == 0 && !s.is_empty() {
        let at = rng.usize(..s.len());
        if s.is_char_boundary(at) {
            s.insert(at, [' ', ':', '.', '/', 'g', '-'][rng.usize(..6)]);
        }
    }
    s
}

#[test]
fn text_is_read_alike() {
    each(
        "ipnet-parse",
        200_000,
        |rng, _| text(rng),
        |s| wafi_compare::diff::ipnet::compare(s),
    );
}

/// A random network of either family, as both crates make it.
fn network(rng: &mut Rng) -> (ours::IpNet, ipnet::IpNet) {
    let (addr, max) = if rng.bool() {
        (IpAddr::V4(Ipv4Addr::from(rng.u32(..))), 32)
    } else {
        let addr = if rng.bool() {
            u128::from(rng.u64(..)) << 64
        } else {
            u128::from(rng.u64(..)) << 64 | u128::from(rng.u64(..))
        };
        (IpAddr::V6(Ipv6Addr::from(addr)), 128)
    };
    let len = if rng.u8(..8) == 0 {
        rng.u8(..=max)
    } else {
        rng.u8(..=max).max(max - 24)
    };
    (
        ours::IpNet::new(addr, len).unwrap(),
        ipnet::IpNet::new(addr, len).unwrap(),
    )
}

#[test]
fn networks_are_alike() {
    each(
        "ipnet-net",
        100_000,
        |rng, _| {
            let a = network(rng);
            // Often one inside the other.
            let b = if rng.bool() {
                let (o, t) = (a.0.trunc(), a.1.trunc());
                let len = rng.u8(o.prefix_len()..=o.max_prefix_len());
                let addr = o.broadcast();
                (
                    ours::IpNet::new(addr, len).unwrap(),
                    ipnet::IpNet::new(t.broadcast(), len).unwrap(),
                )
            } else {
                network(rng)
            };
            let probe: IpAddr = match a.0.network() {
                IpAddr::V4(v) => IpAddr::V4(Ipv4Addr::from(u32::from(v) ^ (1 << rng.u32(..32)))),
                IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from(u128::from(v) ^ (1 << rng.u32(..128)))),
            };
            (a, b, probe)
        },
        |((o, t), (o2, t2), probe)| {
            same("text", o.to_string(), t.to_string())?;
            same("network", o.network(), t.network())?;
            same("broadcast", o.broadcast(), t.broadcast())?;
            same("netmask", o.netmask(), t.netmask())?;
            same("trunc", o.trunc().to_string(), t.trunc().to_string())?;
            same("contains net", o.contains(o2), t.contains(t2))?;
            same("contained", o2.contains(o), t2.contains(t))?;
            same("contains addr", o.contains(probe), t.contains(probe))?;
            same("order", o.cmp(o2), t.cmp(t2))
        },
    );
}

#[test]
fn aggregates_are_alike() {
    each(
        "ipnet-aggregate",
        5_000,
        |rng, _| {
            let n = rng.usize(..60);
            let base = network(rng);
            (0..n)
                .map(|_| {
                    // Clustered, so that blocks touch and overlap.
                    if rng.bool() {
                        let (o, _) = base;
                        let len = rng.u8(o.prefix_len()..=o.max_prefix_len());
                        let addr = match o.network() {
                            IpAddr::V4(v) => IpAddr::V4(Ipv4Addr::from(
                                u32::from(v).wrapping_add(rng.u32(..4096)),
                            )),
                            IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from(
                                u128::from(v).wrapping_add(u128::from(rng.u32(..4096))),
                            )),
                        };
                        (
                            ours::IpNet::new(addr, len).unwrap(),
                            ipnet::IpNet::new(addr, len).unwrap(),
                        )
                    } else {
                        network(rng)
                    }
                })
                .collect::<Vec<_>>()
        },
        |list| {
            let o: Vec<ours::IpNet> = list.iter().map(|(o, _)| *o).collect();
            let t: Vec<ipnet::IpNet> = list.iter().map(|(_, t)| *t).collect();
            let o: Vec<String> = ours::IpNet::aggregate(&o)
                .iter()
                .map(|n| n.to_string())
                .collect();
            let t: Vec<String> = ipnet::IpNet::aggregate(&t)
                .iter()
                .map(|n| n.to_string())
                .collect();
            same("aggregate", o, t)
        },
    );
}
