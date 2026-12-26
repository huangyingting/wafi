//! `wafi_common::ipnet` against `ipnet` 2.12.3: network text read by both
//! (accepted or not, the value and its text), the comparison
//! tests/ipnet.rs and the differential fuzz target make. No deliberate
//! difference.

use wafi_common::ipnet as ours;

use crate::same;

/// `text` read as each kind of network by both.
pub fn compare(text: &str) -> Result<(), String> {
    let o = text
        .parse::<ours::IpNet>()
        .ok()
        .map(|n| (n.to_string(), n.prefix_len(), n.trunc().to_string()));
    let t = text
        .parse::<ipnet::IpNet>()
        .ok()
        .map(|n| (n.to_string(), n.prefix_len(), n.trunc().to_string()));
    same("IpNet", o, t)?;
    let o = text.parse::<ours::Ipv4Net>().ok().map(|n| n.to_string());
    let t = text.parse::<ipnet::Ipv4Net>().ok().map(|n| n.to_string());
    same("Ipv4Net", o, t)?;
    let o = text.parse::<ours::Ipv6Net>().ok().map(|n| n.to_string());
    let t = text.parse::<ipnet::Ipv6Net>().ok().map(|n| n.to_string());
    same("Ipv6Net", o, t)
}
