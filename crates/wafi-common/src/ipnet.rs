//! IP networks (CIDR blocks): what the gateway's allow and deny lists,
//! bans and GeoIP networks are made of. In place of the `ipnet` crate:
//! the same types and methods, the same text accepted and written
//! (`tools/compare` checks both against it), and [`IpNet::aggregate`]
//! merging lists of networks into the fewest blocks.
//!
//! The text form is `address/prefix`, the prefix written in decimal with at
//! most two digits (IPv4) or three (IPv6). Addresses are read as the `ipnet`
//! crate reads them: IPv4 as four decimal octets, none with a leading zero;
//! IPv6 as up to eight groups of one to four hex digits, one `::`, and an
//! IPv4 address in place of the last two groups.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An IPv4 or IPv6 network.
#[derive(Copy, Clone, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum IpNet {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

/// An IPv4 network: an address and a prefix length up to 32. The address
/// is kept as given; [`Ipv4Net::network`] is the network's first address.
#[derive(Copy, Clone, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix_len: u8,
}

/// An IPv6 network: an address and a prefix length up to 128.
#[derive(Copy, Clone, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct Ipv6Net {
    addr: Ipv6Addr,
    prefix_len: u8,
}

/// A prefix length too long for the address family.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PrefixLenError;

impl fmt::Display for PrefixLenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid IP prefix length")
    }
}

impl std::error::Error for PrefixLenError {}

/// Text that is not an IP network.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AddrParseError;

impl fmt::Display for AddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid IP address syntax")
    }
}

impl std::error::Error for AddrParseError {}

/// What a network can be asked whether it contains.
pub trait Contains<T> {
    fn contains(&self, other: T) -> bool;
}

macro_rules! contains_method {
    ($t:ty) => {
        impl $t {
            /// Whether the network contains `other` (an address or a
            /// network of its family).
            pub fn contains<T>(&self, other: T) -> bool
            where
                Self: Contains<T>,
            {
                Contains::contains(self, other)
            }
        }
    };
}
contains_method!(IpNet);
contains_method!(Ipv4Net);
contains_method!(Ipv6Net);

/// The mask of the first `len` bits of 32 (`len` at most 32).
const fn mask32(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len) }
}

/// The mask of the first `len` bits of 128 (`len` at most 128).
const fn mask128(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}

impl Ipv4Net {
    /// The network of `addr` with `prefix_len` bits.
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        if prefix_len > 32 {
            return Err(PrefixLenError);
        }
        Ok(Self { addr, prefix_len })
    }

    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub const fn max_prefix_len(&self) -> u8 {
        32
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask32(self.prefix_len))
    }

    pub fn hostmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(!mask32(self.prefix_len))
    }

    /// The first address.
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & mask32(self.prefix_len))
    }

    /// The last address.
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !mask32(self.prefix_len))
    }

    /// The network with its address made the first one.
    pub fn trunc(&self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }

    /// The fewest networks covering exactly what `networks` cover, in
    /// address order.
    pub fn aggregate(networks: &[Ipv4Net]) -> Vec<Ipv4Net> {
        let mut ranges: Vec<(u32, u32)> = networks
            .iter()
            .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
            .collect();
        let mut out = Vec::new();
        for (start, end) in merge(&mut ranges) {
            cover(u64::from(start), u64::from(end), 32, &mut |base, len| {
                out.push(Ipv4Net {
                    addr: Ipv4Addr::from(base as u32),
                    prefix_len: len,
                })
            });
        }
        out
    }
}

impl Ipv6Net {
    /// The network of `addr` with `prefix_len` bits.
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        if prefix_len > 128 {
            return Err(PrefixLenError);
        }
        Ok(Self { addr, prefix_len })
    }

    pub const fn addr(&self) -> Ipv6Addr {
        self.addr
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub const fn max_prefix_len(&self) -> u8 {
        128
    }

    pub fn netmask(&self) -> Ipv6Addr {
        Ipv6Addr::from(mask128(self.prefix_len))
    }

    pub fn hostmask(&self) -> Ipv6Addr {
        Ipv6Addr::from(!mask128(self.prefix_len))
    }

    /// The first address.
    pub fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.addr) & mask128(self.prefix_len))
    }

    /// The last address.
    pub fn broadcast(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.addr) | !mask128(self.prefix_len))
    }

    /// The network with its address made the first one.
    pub fn trunc(&self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }

    /// The fewest networks covering exactly what `networks` cover, in
    /// address order.
    pub fn aggregate(networks: &[Ipv6Net]) -> Vec<Ipv6Net> {
        let mut ranges: Vec<(u128, u128)> = networks
            .iter()
            .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
            .collect();
        let mut out = Vec::new();
        for (start, end) in merge(&mut ranges) {
            cover128(start, end, &mut |base, len| {
                out.push(Ipv6Net {
                    addr: Ipv6Addr::from(base),
                    prefix_len: len,
                })
            });
        }
        out
    }
}

/// Sorted, overlapping and adjacent ranges joined.
fn merge<T: Copy + Ord + Step>(ranges: &mut [(T, T)]) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges.iter() {
        if let Some(last) = merged.last_mut()
            && start <= last.1.next_or_max()
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

trait Step {
    fn next_or_max(self) -> Self;
}

impl Step for u32 {
    fn next_or_max(self) -> Self {
        self.saturating_add(1)
    }
}

impl Step for u128 {
    fn next_or_max(self) -> Self {
        self.saturating_add(1)
    }
}

/// The CIDR blocks covering `start..=end` of a `bits`-bit space (at most
/// 32, so that the arithmetic fits in u64), largest first at each place.
fn cover(mut start: u64, end: u64, bits: u8, push: &mut impl FnMut(u64, u8)) {
    while start <= end {
        // The largest block aligned at `start` that ends by `end`.
        let align = if start == 0 {
            u32::from(bits)
        } else {
            start.trailing_zeros().min(u32::from(bits))
        };
        let span = (end - start + 1).ilog2();
        let size = align.min(span);
        push(start, bits - size as u8);
        start += 1 << size;
    }
}

/// [`cover`] for 128-bit addresses.
fn cover128(mut start: u128, end: u128, push: &mut impl FnMut(u128, u8)) {
    loop {
        let align = if start == 0 {
            128
        } else {
            start.trailing_zeros()
        };
        let span = match (end - start).checked_add(1) {
            Some(count) => count.ilog2(),
            None => 128,
        };
        let size = align.min(span);
        push(start, (128 - size) as u8);
        let Some(next) = (if size == 128 {
            None
        } else {
            start.checked_add(1 << size)
        }) else {
            return;
        };
        if next > end {
            return;
        }
        start = next;
    }
}

impl IpNet {
    /// The network of `addr` with `prefix_len` bits.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        Ok(match addr {
            IpAddr::V4(a) => IpNet::V4(Ipv4Net::new(a, prefix_len)?),
            IpAddr::V6(a) => IpNet::V6(Ipv6Net::new(a, prefix_len)?),
        })
    }

    pub fn addr(&self) -> IpAddr {
        match self {
            IpNet::V4(n) => IpAddr::V4(n.addr()),
            IpNet::V6(n) => IpAddr::V6(n.addr()),
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match self {
            IpNet::V4(n) => n.prefix_len(),
            IpNet::V6(n) => n.prefix_len(),
        }
    }

    pub fn max_prefix_len(&self) -> u8 {
        match self {
            IpNet::V4(_) => 32,
            IpNet::V6(_) => 128,
        }
    }

    pub fn network(&self) -> IpAddr {
        match self {
            IpNet::V4(n) => IpAddr::V4(n.network()),
            IpNet::V6(n) => IpAddr::V6(n.network()),
        }
    }

    pub fn broadcast(&self) -> IpAddr {
        match self {
            IpNet::V4(n) => IpAddr::V4(n.broadcast()),
            IpNet::V6(n) => IpAddr::V6(n.broadcast()),
        }
    }

    pub fn netmask(&self) -> IpAddr {
        match self {
            IpNet::V4(n) => IpAddr::V4(n.netmask()),
            IpNet::V6(n) => IpAddr::V6(n.netmask()),
        }
    }

    pub fn trunc(&self) -> Self {
        match self {
            IpNet::V4(n) => IpNet::V4(n.trunc()),
            IpNet::V6(n) => IpNet::V6(n.trunc()),
        }
    }

    /// [`Ipv4Net::aggregate`] and [`Ipv6Net::aggregate`] of the networks of
    /// each family: the IPv4 blocks first.
    pub fn aggregate(networks: &[IpNet]) -> Vec<IpNet> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for n in networks {
            match *n {
                IpNet::V4(n) => v4.push(n),
                IpNet::V6(n) => v6.push(n),
            }
        }
        let mut out: Vec<IpNet> = Ipv4Net::aggregate(&v4).into_iter().map(IpNet::V4).collect();
        out.extend(Ipv6Net::aggregate(&v6).into_iter().map(IpNet::V6));
        out
    }
}

impl Default for IpNet {
    fn default() -> Self {
        IpNet::V4(Ipv4Net::default())
    }
}

impl Default for Ipv4Net {
    fn default() -> Self {
        Self {
            addr: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        }
    }
}

impl Default for Ipv6Net {
    fn default() -> Self {
        Self {
            addr: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
        }
    }
}

impl From<Ipv4Addr> for Ipv4Net {
    fn from(addr: Ipv4Addr) -> Self {
        Self {
            addr,
            prefix_len: 32,
        }
    }
}

impl From<Ipv6Addr> for Ipv6Net {
    fn from(addr: Ipv6Addr) -> Self {
        Self {
            addr,
            prefix_len: 128,
        }
    }
}

impl From<IpAddr> for IpNet {
    fn from(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(a) => IpNet::V4(a.into()),
            IpAddr::V6(a) => IpNet::V6(a.into()),
        }
    }
}

impl From<Ipv4Net> for IpNet {
    fn from(n: Ipv4Net) -> Self {
        IpNet::V4(n)
    }
}

impl From<Ipv6Net> for IpNet {
    fn from(n: Ipv6Net) -> Self {
        IpNet::V6(n)
    }
}

impl Contains<&Ipv4Addr> for Ipv4Net {
    fn contains(&self, other: &Ipv4Addr) -> bool {
        u32::from(*other) & mask32(self.prefix_len) == u32::from(self.network())
    }
}

impl Contains<&Ipv4Net> for Ipv4Net {
    fn contains(&self, other: &Ipv4Net) -> bool {
        self.network() <= other.network() && other.broadcast() <= self.broadcast()
    }
}

impl Contains<&Ipv6Addr> for Ipv6Net {
    fn contains(&self, other: &Ipv6Addr) -> bool {
        u128::from(*other) & mask128(self.prefix_len) == u128::from(self.network())
    }
}

impl Contains<&Ipv6Net> for Ipv6Net {
    fn contains(&self, other: &Ipv6Net) -> bool {
        self.network() <= other.network() && other.broadcast() <= self.broadcast()
    }
}

impl Contains<&IpAddr> for IpNet {
    fn contains(&self, other: &IpAddr) -> bool {
        match (self, other) {
            (IpNet::V4(n), IpAddr::V4(a)) => n.contains(a),
            (IpNet::V6(n), IpAddr::V6(a)) => n.contains(a),
            _ => false,
        }
    }
}

impl Contains<&IpNet> for IpNet {
    fn contains(&self, other: &IpNet) -> bool {
        match (self, other) {
            (IpNet::V4(n), IpNet::V4(o)) => n.contains(o),
            (IpNet::V6(n), IpNet::V6(o)) => n.contains(o),
            _ => false,
        }
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl fmt::Display for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpNet::V4(n) => n.fmt(f),
            IpNet::V6(n) => n.fmt(f),
        }
    }
}

impl fmt::Debug for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// ---------------------------------------------------------------- parsing

/// A decimal number of at most `max_digits` digits and below `upto` at
/// `s[*at..]`, consumed; nothing consumed when there is none.
fn number(s: &[u8], at: &mut usize, radix: u32, max_digits: u32, upto: u32) -> Option<u32> {
    let mut value = 0u32;
    let mut digits = 0;
    let mut i = *at;
    while let Some(d) = s.get(i).and_then(|&c| (c as char).to_digit(radix)) {
        value = value * radix + d;
        digits += 1;
        if digits > max_digits || value >= upto {
            return None;
        }
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    *at = i;
    Some(value)
}

/// Four octets at `s[*at..]`, consumed; none with a leading zero.
fn ipv4(s: &[u8], at: &mut usize) -> Option<Ipv4Addr> {
    let mut i = *at;
    let mut octets = [0u8; 4];
    for (k, octet) in octets.iter_mut().enumerate() {
        if k > 0 {
            if s.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
        let start = i;
        let n = number(s, &mut i, 10, 3, 0x100)?;
        if i - start > 1 && s[start] == b'0' {
            return None;
        }
        *octet = n as u8;
    }
    *at = i;
    Some(Ipv4Addr::from(octets))
}

/// Up to `limit` groups (the last two may be an IPv4 address) at
/// `s[*at..]`, consumed: how many, and whether an IPv4 address ended them.
fn groups(s: &[u8], at: &mut usize, out: &mut [u16; 8], limit: usize) -> (usize, bool) {
    let mut i = 0;
    while i < limit {
        if i < limit - 1 {
            let mut j = *at;
            let separated = i == 0 || {
                if s.get(j) == Some(&b':') {
                    j += 1;
                    true
                } else {
                    false
                }
            };
            if separated && let Some(v4) = ipv4(s, &mut j) {
                let o = v4.octets();
                out[i] = u16::from(o[0]) << 8 | u16::from(o[1]);
                out[i + 1] = u16::from(o[2]) << 8 | u16::from(o[3]);
                *at = j;
                return (i + 2, true);
            }
        }
        let mut j = *at;
        if i > 0 {
            if s.get(j) != Some(&b':') {
                return (i, false);
            }
            j += 1;
        }
        match number(s, &mut j, 16, 4, 0x10000) {
            Some(g) => {
                out[i] = g as u16;
                *at = j;
            }
            None => return (i, false),
        }
        i += 1;
    }
    (i, false)
}

fn ipv6(s: &[u8], at: &mut usize) -> Option<Ipv6Addr> {
    let mut i = *at;
    let mut head = [0u16; 8];
    let (head_len, head_v4) = groups(s, &mut i, &mut head, 8);
    if head_len == 8 {
        *at = i;
        return Some(Ipv6Addr::from(head));
    }
    if head_v4 || s.get(i..i + 2) != Some(b"::") {
        return None;
    }
    i += 2;
    let mut tail = [0u16; 8];
    let (tail_len, _) = groups(s, &mut i, &mut tail, 7 - head_len);
    let mut all = [0u16; 8];
    all[..head_len].copy_from_slice(&head[..head_len]);
    all[8 - tail_len..].copy_from_slice(&tail[..tail_len]);
    *at = i;
    Some(Ipv6Addr::from(all))
}

fn ipv4_net(s: &[u8]) -> Option<Ipv4Net> {
    let mut i = 0;
    let addr = ipv4(s, &mut i)?;
    if s.get(i) != Some(&b'/') {
        return None;
    }
    i += 1;
    let len = number(s, &mut i, 10, 2, 33)?;
    (i == s.len()).then_some(Ipv4Net {
        addr,
        prefix_len: len as u8,
    })
}

fn ipv6_net(s: &[u8]) -> Option<Ipv6Net> {
    let mut i = 0;
    let addr = ipv6(s, &mut i)?;
    if s.get(i) != Some(&b'/') {
        return None;
    }
    i += 1;
    let len = number(s, &mut i, 10, 3, 129)?;
    (i == s.len()).then_some(Ipv6Net {
        addr,
        prefix_len: len as u8,
    })
}

impl FromStr for Ipv4Net {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, AddrParseError> {
        ipv4_net(s.as_bytes()).ok_or(AddrParseError)
    }
}

impl FromStr for Ipv6Net {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, AddrParseError> {
        ipv6_net(s.as_bytes()).ok_or(AddrParseError)
    }
}

impl FromStr for IpNet {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, AddrParseError> {
        let s = s.as_bytes();
        ipv4_net(s)
            .map(IpNet::V4)
            .or_else(|| ipv6_net(s).map(IpNet::V6))
            .ok_or(AddrParseError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn text_is_read_as_the_ipnet_crate_reads_it() {
        for ok in [
            "10.0.0.0/8",
            "0.0.0.0/0",
            "1.2.3.4/32",
            "::/0",
            "::1/128",
            "2001:db8::/32",
            "::ffff:1.2.3.4/96",
            "1:2:3:4:5:6:7:8/64",
            "1::2:3:4:5:6:7/9",
            "1.2.3.4/08",
        ] {
            assert!(ok.parse::<IpNet>().is_ok(), "{ok}");
        }
        for bad in [
            "10.0.0.0",
            "10.0.0/8",
            "010.0.0.0/8",
            "1.2.3.4/33",
            "1.2.3.4/123",
            "::/129",
            ":1::/8",
            "1:2:3:4:5:6:7:8:9/8",
            "1::2::3/8",
            "1.2.3.4/ 8",
            " 1.2.3.4/8",
            "1.2.3.256/8",
            "::1.2.3.4:5/8",
            "1:2:3:4:5:6:1.2.3.4:7/8",
            "12345::/8",
            "",
        ] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
        assert_eq!(net("10.1.2.3/8").to_string(), "10.1.2.3/8");
        assert_eq!(net("10.1.2.3/8").trunc().to_string(), "10.0.0.0/8");
        assert_eq!(net("2001:db8::1/32").trunc().to_string(), "2001:db8::/32");
    }

    #[test]
    fn networks_contain_their_addresses_and_subnets() {
        let n = net("192.168.0.0/16");
        assert!(n.contains(&"192.168.255.1".parse::<IpAddr>().unwrap()));
        assert!(!n.contains(&"192.169.0.1".parse::<IpAddr>().unwrap()));
        assert!(n.contains(&net("192.168.4.0/24")));
        assert!(!net("192.168.4.0/24").contains(&n));
        assert!(!n.contains(&net("::/0")));
        assert_eq!(
            IpNet::V4(Ipv4Net::from(Ipv4Addr::new(1, 2, 3, 4))).to_string(),
            "1.2.3.4/32"
        );
    }

    #[test]
    fn aggregation_merges_into_the_fewest_blocks() {
        let list: Vec<IpNet> = [
            "10.0.0.0/24",
            "10.0.1.0/24",
            "10.0.2.0/23",
            "10.0.0.128/25",
            "192.168.0.1/32",
            "::/1",
            "8000::/1",
            "2001:db8::/48",
        ]
        .iter()
        .map(|s| net(s))
        .collect();
        let merged: Vec<String> = IpNet::aggregate(&list)
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(merged, ["10.0.0.0/22", "192.168.0.1/32", "::/0"]);
        let all: Vec<String> = IpNet::aggregate(&[net("0.0.0.0/0"), net("1.2.3.4/32")])
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(all, ["0.0.0.0/0"]);
        let odd: Vec<String> = Ipv4Net::aggregate(&[
            "10.0.0.1/32".parse().unwrap(),
            "10.0.0.2/31".parse().unwrap(),
            "10.0.0.4/32".parse().unwrap(),
        ])
        .iter()
        .map(|n| n.to_string())
        .collect();
        assert_eq!(odd, ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/32"]);
    }
}
