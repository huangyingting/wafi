//! Server-Side Request Forgery (SSRF): parses URL-shaped values, resolves
//! every IPv4 spelling (dotted, single decimal integer, octal, hex,
//! shorthand) and IPv6 literal (including IPv4-mapped `::ffff:...`), and
//! flags dangerous schemes, loopback, private networks, and cloud metadata
//! endpoints.

use crate::profile::{
    ByteClass, ByteProfile, contains_ci, find, find_byte, find_ci, head_tail_slices,
};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_URL_PROBES: usize = 64;

/// Standard public out-of-band application security testing (OAST) callback domains
/// used by Burp Collaborator, ProjectDiscovery Interactsh, DNSLog, Ceye, and Canarytokens.
const DEFAULT_OAST_DOMAINS: &[&[u8]] = &[
    b"oastify.com",
    b"burpcollaborator.net",
    b"oast.pro",
    b"oast.live",
    b"oast.site",
    b"oast.online",
    b"oast.fun",
    b"oast.me",
    b"interact.sh",
    b"interactsh.com",
    b"dnslog.cn",
    b"ceye.io",
    b"canarytokens.com",
    b"oast.example.invalid",
];

/// Fast prefilter: URLs need `:` + `/` or `\` (`http://`, `http:\`, `file:/`),
/// `//`, or a bare hostname/IP (`Dot` + alpha/digit, len >= 7).
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 6 {
        return false;
    }
    if (profile.has(ByteClass::Slash) || profile.has(ByteClass::Backslash))
        && (profile.has(ByteClass::Colon) || profile.has(ByteClass::Dot) || profile.has_alpha())
    {
        return true;
    }
    profile.len >= 7
        && profile.has(ByteClass::Dot)
        && (profile.has_alpha() || profile.has(ByteClass::Digit))
}

pub struct SsrfAnalyser;

impl Analyser for SsrfAnalyser {
    fn language(&self) -> Language {
        Language::Ssrf
    }

    fn maybe_matches(&self, profile: &ByteProfile) -> bool {
        maybe_matches(profile)
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        detect(input)
    }

    fn detect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> Option<Finding> {
        detect_with_profile(input, profile)
    }

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
    }
}

fn is_dangerous_scheme(scheme: &[u8]) -> bool {
    const SCHEMES: &[&[u8]] = &[
        b"gopher", b"dict", b"file", b"php", b"expect", b"ldap", b"ldaps", b"tftp", b"jar",
        b"netdoc", b"sftp", b"smb",
    ];
    SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s))
}

fn is_http_like_scheme(scheme: &[u8]) -> bool {
    scheme.eq_ignore_ascii_case(b"http")
        || scheme.eq_ignore_ascii_case(b"https")
        || scheme.eq_ignore_ascii_case(b"ws")
        || scheme.eq_ignore_ascii_case(b"wss")
        || scheme.eq_ignore_ascii_case(b"ftp")
}

/// Parse one IPv4 component in decimal, octal (`0...`), or hex (`0x...`) per
/// WHATWG URL §3.5.
fn parse_ipv4_number(part: &[u8]) -> Option<u64> {
    if part.is_empty() || part.len() > 20 {
        return None;
    }
    let (radix, digits) =
        if part.len() >= 2 && part[0] == b'0' && (part[1] == b'x' || part[1] == b'X') {
            (16u64, &part[2..])
        } else if part.len() >= 2 && part[0] == b'0' {
            (8u64, &part[1..])
        } else {
            (10u64, part)
        };
    if digits.is_empty() {
        return if radix == 16 { Some(0) } else { None };
    }
    let mut val = 0u64;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' if radix == 16 => (b - b'a' + 10) as u64,
            b'A'..=b'F' if radix == 16 => (b - b'A' + 10) as u64,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        val = val.checked_mul(radix)?.checked_add(d)?;
    }
    Some(val)
}

/// WHATWG IPv4 parser: supports dotted decimal, octal, hex, single 32-bit
/// integer (`2130706433`), and 2-/3-part shorthand (`127.1`).
fn parse_ipv4_any_spelling(host: &[u8]) -> Option<[u8; 4]> {
    let trimmed = host.strip_suffix(b".").unwrap_or(host);
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = [0u64; 4];
    let mut count = 0usize;
    for seg in trimmed.split(|&b| b == b'.') {
        if count >= 4 {
            return None;
        }
        parts[count] = parse_ipv4_number(seg)?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    // Check for overflow-wrapping IPv4 evasion (e.g. `425.510.425.510` -> `169.254.169.254`,
    // or 64-bit integer `7147006462` / `0x41414141A9FEA9FE` -> `169.254.169.254`).
    // Only accept overflowed values when they wrap to a high-signal metadata/loopback IP
    // so benign dotted numbers like `2025.10.12.1` never false-positive.
    if count == 4 && parts.iter().any(|&p| p > 255) && parts.iter().all(|&p| p <= 1023) {
        let wrapped = [
            (parts[0] & 0xff) as u8,
            (parts[1] & 0xff) as u8,
            (parts[2] & 0xff) as u8,
            (parts[3] & 0xff) as u8,
        ];
        if classify_ipv4(wrapped).is_some_and(|(t, _)| t == Tier::High) {
            return Some(wrapped);
        }
        return None;
    }
    if count == 1 && parts[0] > u32::MAX as u64 {
        let wrapped = (parts[0] as u32).to_be_bytes();
        if classify_ipv4(wrapped).is_some_and(|(t, _)| t == Tier::High) {
            return Some(wrapped);
        }
        return None;
    }
    // All parts except the last must fit in a byte (0..=255).
    for &p in &parts[..count - 1] {
        if p > 255 {
            return None;
        }
    }
    let last_limit: u64 = 1u64 << ((5 - count) * 8);
    let last = parts[count - 1];
    if last >= last_limit {
        return None;
    }
    let mut ipv4: u32 = last as u32;
    for (idx, &p) in parts[..count - 1].iter().enumerate() {
        ipv4 |= (p as u32) << ((3 - idx) * 8);
    }
    Some(ipv4.to_be_bytes())
}

/// Parse an IPv6 address literal (without enclosing `[` `]`), supporting `::`
/// compression and embedded IPv4 tail (`::ffff:127.0.0.1`).
fn parse_ipv6(host: &[u8]) -> Option<[u16; 8]> {
    // Strip optional zone ID (`%eth0` or `%25eth0`).
    let host = match host.iter().position(|&b| b == b'%') {
        Some(p) => &host[..p],
        None => host,
    };
    if host.is_empty() || host.len() > 64 {
        return None;
    }
    let mut groups = [0u16; 8];
    let mut g_idx = 0usize;
    let mut compress_pos: Option<usize> = None;

    let mut i = 0usize;
    if host.starts_with(b"::") {
        compress_pos = Some(0);
        i = 2;
        if i == host.len() {
            return Some(groups);
        }
    } else if host.starts_with(b":") {
        return None;
    }

    while i < host.len() {
        if g_idx >= 8 {
            return None;
        }
        // Check for embedded IPv4 tail (contains `.`).
        let seg_end = host[i..]
            .iter()
            .position(|&b| b == b':')
            .map(|r| i + r)
            .unwrap_or(host.len());
        let seg = &host[i..seg_end];
        if seg.contains(&b'.') {
            if seg_end != host.len() || g_idx > 6 {
                return None;
            }
            let v4 = parse_ipv4_any_spelling(seg)?;
            groups[g_idx] = u16::from_be_bytes([v4[0], v4[1]]);
            groups[g_idx + 1] = u16::from_be_bytes([v4[2], v4[3]]);
            g_idx += 2;
            break;
        }
        if seg.is_empty() || seg.len() > 4 {
            return None;
        }
        let mut val = 0u16;
        for &b in seg {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
            val = (val << 4) | d;
        }
        groups[g_idx] = val;
        g_idx += 1;

        if seg_end == host.len() {
            break;
        }
        i = seg_end + 1;
        if i < host.len() && host[i] == b':' {
            if compress_pos.is_some() {
                return None;
            }
            compress_pos = Some(g_idx);
            i += 1;
            if i == host.len() {
                break;
            }
        } else if i == host.len() {
            return None;
        }
    }

    match compress_pos {
        Some(pos) => {
            if g_idx >= 8 {
                return None;
            }
            let shift = 8 - g_idx;
            for k in (pos..g_idx).rev() {
                groups[k + shift] = groups[k];
                groups[k] = 0;
            }
            Some(groups)
        }
        None if g_idx == 8 => Some(groups),
        None => None,
    }
}

fn classify_ipv4(ip: [u8; 4]) -> Option<(Tier, &'static str)> {
    // Cloud metadata endpoints (AWS/GCP/Azure IMDS, ECS, Alibaba).
    if ip == [169, 254, 169, 254] || ip == [169, 254, 170, 2] || ip == [100, 100, 100, 200] {
        return Some((Tier::High, "ssrf.cloud_metadata"));
    }
    // Loopback (127.0.0.0/8) and unspecified 0.0.0.0 (not 0.0.0.1 shard paths).
    // Oracle Cloud Infrastructure (OCI) metadata IP: 192.0.0.192
    if ip == [192, 0, 0, 192] {
        return Some((Tier::High, "ssrf.cloud_metadata"));
    }
    if ip[0] == 127 || ip == [0, 0, 0, 0] {
        return Some((Tier::High, "ssrf.loopback"));
    }
    // Link-local (169.254.0.0/16).
    if ip[0] == 169 && ip[1] == 254 {
        return Some((Tier::Medium, "ssrf.private_network"));
    }
    // RFC 1918 private ranges: 10/8, 172.16/12, 192.168/16.
    if ip[0] == 10 || (ip[0] == 172 && (16..=31).contains(&ip[1])) || (ip[0] == 192 && ip[1] == 168)
    {
        return Some((Tier::Medium, "ssrf.private_network"));
    }
    // Shared address space / CGNAT (100.64.0.0/10).
    if ip[0] == 100 && (64..=127).contains(&ip[1]) {
        return Some((Tier::Medium, "ssrf.private_network"));
    }
    None
}

fn classify_ipv6(g: [u16; 8]) -> Option<(Tier, &'static str)> {
    // AWS IPv6 IMDS: fd00:ec2::254
    if g == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Some((Tier::High, "ssrf.cloud_metadata"));
    }
    // IPv4-mapped `::ffff:a.b.c.d` and IPv4-compatible `::a.b.c.d` (excluding :: and ::1).
    if g[0..5] == [0, 0, 0, 0, 0] && (g[5] == 0xffff || (g[5] == 0 && (g[6] != 0 || g[7] > 1))) {
        let hi = g[6].to_be_bytes();
        let lo = g[7].to_be_bytes();
        return classify_ipv4([hi[0], hi[1], lo[0], lo[1]]);
    }
    // Loopback `::1` and unspecified `::`.
    if g == [0, 0, 0, 0, 0, 0, 0, 1] || g == [0; 8] {
        return Some((Tier::High, "ssrf.loopback"));
    }
    // Link-local `fe80::/10` and unique-local `fc00::/7`.
    if (g[0] & 0xffc0) == 0xfe80 || (g[0] & 0xfe00) == 0xfc00 {
        return Some((Tier::Medium, "ssrf.private_network"));
    }
    None
}

fn classify_hostname(host: &[u8]) -> Option<(Tier, &'static str)> {
    let trimmed = host.strip_suffix(b".").unwrap_or(host);
    if trimmed.is_empty() {
        return None;
    }
    // Bracketed IPv6 literal, or unbracketed IPv6 (`http://fd00:ec2::254/...`).
    if trimmed.starts_with(b"[") && trimmed.ends_with(b"]") {
        let inner = &trimmed[1..trimmed.len() - 1];
        if let Some(v6) = parse_ipv6(inner) {
            return classify_ipv6(v6);
        }
        return None;
    }
    if trimmed.iter().filter(|&&b| b == b':').count() >= 2
        && let Some(v6) = parse_ipv6(trimmed)
    {
        return classify_ipv6(v6);
    }
    // Metadata hostnames.
    const METADATA_HOSTS: &[&[u8]] = &[
        b"metadata.google.internal",
        b"metadata.goog",
        b"metadata.azure.com",
        b"metadata.tencentyun.com",
        b"rancher-metadata",
        b"instance-data",
    ];
    if METADATA_HOSTS
        .iter()
        .any(|h| trimmed.eq_ignore_ascii_case(h))
    {
        return Some((Tier::High, "ssrf.cloud_metadata"));
    }
    // Loopback hostnames (including wildcard loopback DNS services).
    if trimmed.eq_ignore_ascii_case(b"localhost")
        || trimmed.eq_ignore_ascii_case(b"localhost.localdomain")
        || trimmed.eq_ignore_ascii_case(b"ip6-localhost")
        || trimmed.eq_ignore_ascii_case(b"ip6-loopback")
        || trimmed.eq_ignore_ascii_case(b"localtest.me")
        || trimmed.eq_ignore_ascii_case(b"lvh.me")
        || (trimmed.len() > 10 && trimmed[trimmed.len() - 10..].eq_ignore_ascii_case(b".localhost"))
        || (trimmed.len() > 22
            && trimmed[trimmed.len() - 22..].eq_ignore_ascii_case(b".localhost.localdomain"))
        || (trimmed.len() > 13
            && trimmed[trimmed.len() - 13..].eq_ignore_ascii_case(b".localtest.me"))
        || (trimmed.len() > 7 && trimmed[trimmed.len() - 7..].eq_ignore_ascii_case(b".lvh.me"))
    {
        return Some((Tier::High, "ssrf.loopback"));
    }
    // Wildcard IP-resolving DNS services (`169.254.169.254.nip.io`, `127-0-0-1.sslip.io`, `.xip.io`).
    for suffix in [b".nip.io".as_slice(), b".xip.io", b".sslip.io"] {
        if trimmed.len() > suffix.len()
            && trimmed[trimmed.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            let prefix = &trimmed[..trimmed.len() - suffix.len()];
            if let Some(v4) = parse_ipv4_any_spelling(prefix) {
                return classify_ipv4(v4);
            }
            // Dashed form `169-254-169-254.nip.io`.
            let dashed: Vec<u8> = prefix
                .iter()
                .map(|&b| if b == b'-' { b'.' } else { b })
                .collect();
            if let Some(v4) = parse_ipv4_any_spelling(&dashed) {
                return classify_ipv4(v4);
            }
            // Behind labels (`app.127.0.0.1.nip.io`, `app-127-0-0-1.sslip.io`)
            // the services read the address from the last four.
            let mut labels = dashed.rsplitn(5, |&b| b == b'.');
            let last: Vec<&[u8]> = labels.by_ref().take(4).collect();
            if labels.next().is_some()
                && last
                    .iter()
                    .all(|l| (1..=3).contains(&l.len()) && l.iter().all(u8::is_ascii_digit))
                && let Some(v4) =
                    parse_ipv4_any_spelling(&[last[3], last[2], last[1], last[0]].join(&b'.'))
            {
                return classify_ipv4(v4);
            }
        }
    }
    // DNS-rebinding services (`1u.ms`, `rbndr.us`) and hostnames whose leading 4 labels
    // are a high-signal loopback/metadata IPv4 (`127.0.0.1.evil.com`, `169.254.169.254.evil.com`).
    if let Some(hit) = classify_embedded_ipv4_or_rebind(trimmed) {
        return Some(hit);
    }
    // IPv4 in any spelling.
    if let Some(v4) = parse_ipv4_any_spelling(trimmed) {
        return classify_ipv4(v4);
    }
    None
}

/// Detect hostnames starting with a loopback/metadata IPv4 (`127.0.0.1.<domain>`,
/// `169.254.169.254.<domain>`) or DNS-rebinding services (`*.1u.ms`, `*.rbndr.us`).
fn classify_embedded_ipv4_or_rebind(trimmed: &[u8]) -> Option<(Tier, &'static str)> {
    // 1. Leading 4 dot-separated labels forming a Tier::High loopback/metadata IPv4.
    if trimmed[0].is_ascii_digit() {
        let mut dots = [0usize; 4];
        let mut dcount = 0usize;
        for (idx, &b) in trimmed.iter().enumerate() {
            if b == b'.' {
                if dcount < 4 {
                    dots[dcount] = idx;
                }
                dcount += 1;
                if dcount == 4 {
                    break;
                }
            }
        }
        if dcount == 4
            && let Some(v4) = parse_ipv4_any_spelling(&trimmed[..dots[3]])
            && let Some((Tier::High, construct)) = classify_ipv4(v4)
        {
            return Some((Tier::High, construct));
        }
    }
    // 2. Known DNS-rebinding services (`*.1u.ms`, `*.rbndr.us`) or explicit `-rebind-` hosts.
    let is_rebind_host = (trimmed.len() > 6
        && trimmed[trimmed.len() - 6..].eq_ignore_ascii_case(b".1u.ms"))
        || (trimmed.len() > 9 && trimmed[trimmed.len() - 9..].eq_ignore_ascii_case(b".rbndr.us"))
        || contains_ci(trimmed, b"-rebind-");
    if is_rebind_host {
        if trimmed
            .windows(15)
            .any(|w| w == b"169.254.169.254" || w == b"169-254-169-254" || w == b"169.254-169.254")
        {
            return Some((Tier::High, "ssrf.cloud_metadata"));
        }
        if trimmed
            .windows(9)
            .any(|w| w == b"127.0.0.1" || w == b"127-0-0-1")
            || trimmed
                .windows(7)
                .any(|w| w == b"0.0.0.0" || w == b"0-0-0-0")
            || (trimmed.len() > 9
                && trimmed[trimmed.len() - 9..].eq_ignore_ascii_case(b".rbndr.us"))
        {
            return Some((Tier::High, "ssrf.loopback"));
        }
    }
    None
}

/// Extract host from an authority slice (handling `userinfo@host:port`,
/// NUL-byte truncation `127.0.0.1%00.evil.com`, bracketed `[ipv6]:port`, and unbracketed IPv6).
fn extract_host(authority: &[u8]) -> &[u8] {
    // Truncate at NUL byte or `%00` (classic authority parser differential).
    let authority = match authority.iter().position(|&b| b == 0) {
        Some(p) => &authority[..p],
        None => authority,
    };
    let authority = match authority.windows(3).position(|w| w == b"%00") {
        Some(p) => &authority[..p],
        None => authority,
    };
    // Take part after the last `@` (standard authority host).
    let after_at = match authority.iter().rposition(|&b| b == b'@') {
        Some(p) => &authority[p + 1..],
        None => authority,
    };
    if after_at.starts_with(b"[") {
        if let Some(end) = after_at.iter().position(|&b| b == b']') {
            return &after_at[..=end];
        }
        return after_at;
    }
    // Unbracketed IPv6 literal (`fd00:ec2::254`, `::1`): keep all colons.
    if after_at.iter().filter(|&&b| b == b':').count() >= 2 {
        return after_at;
    }
    match after_at.iter().position(|&b| b == b':') {
        Some(p) => &after_at[..p],
        None => after_at,
    }
}

fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

#[inline]
fn matches_domain_suffix(trimmed: &[u8], dom: &[u8]) -> bool {
    !dom.is_empty()
        && (trimmed.eq_ignore_ascii_case(dom)
            || (trimmed.len() > dom.len()
                && trimmed[trimmed.len() - dom.len() - 1] == b'.'
                && trimmed[trimmed.len() - dom.len()..].eq_ignore_ascii_case(dom)))
}

fn classify_hostname_with_oast(
    host: &[u8],
    oast_domains: &[String],
) -> Option<(Tier, &'static str)> {
    if let Some(hit) = classify_hostname(host) {
        return Some(hit);
    }
    let trimmed = host.strip_suffix(b".").unwrap_or(host);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case(b"kubernetes.default.svc")
        || matches_domain_suffix(trimmed, b"svc.cluster.local")
        || matches_domain_suffix(trimmed, b"default.svc")
    {
        return Some((Tier::High, "ssrf.internal_service"));
    }
    if DEFAULT_OAST_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(trimmed, d))
    {
        return Some((Tier::High, "ssrf.oast_domain"));
    }
    for dom in oast_domains {
        if matches_domain_suffix(trimmed, dom.as_bytes()) {
            return Some((Tier::High, "ssrf.oast_domain"));
        }
    }
    None
}

#[inline]
fn is_host_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
}

/// Single-pass bounded scan for bare/header/JSON OAST callback domains (e.g.
/// `X-Forwarded-For: abc.oastify.com`, `{"url":"oast.example.invalid/..."}`,
/// `/\\oast.example.invalid/`). Pivots on `.` bytes in one linear pass so benign
/// values incur near-zero CPU overhead.
fn find_bare_oast_domain(slice: &[u8], oast_domains: &[String]) -> Option<Finding> {
    let make_finding = |dot_pos: usize, left_len: usize, right_len: usize| -> Option<Finding> {
        let dom_start = dot_pos - left_len;
        let dom_end = dot_pos + right_len;
        let left_ok =
            dom_start == 0 || !is_host_char(slice[dom_start - 1]) || slice[dom_start - 1] == b'.';
        let right_ok = dom_end == slice.len() || !is_host_char(slice[dom_end]);
        if !left_ok || !right_ok {
            return None;
        }
        let mut start = dom_start;
        while start > 0 && is_host_char(slice[start - 1]) {
            start -= 1;
        }
        Some(Finding {
            tier: Tier::High,
            construct: "ssrf.oast_domain",
            context: "oast_host",
            span: start..dom_end,
        })
    };

    // Single pass over `.` positions for all built-in OAST domains.
    let mut from = 0usize;
    while let Some(k) = find_byte(&slice[from..], b'.') {
        let i = from + k;
        from = i + 1;
        if i < 4 || i + 3 > slice.len() {
            continue;
        }
        let tail = &slice[i..];
        match slice[i - 1] | 0x20 {
            b't' => {
                if slice[i - 4..i].eq_ignore_ascii_case(b"oast") {
                    for sfx in [
                        b".pro".as_slice(),
                        b".live",
                        b".site",
                        b".online",
                        b".fun",
                        b".me",
                        b".example.invalid",
                    ] {
                        if tail.len() >= sfx.len()
                            && tail[..sfx.len()].eq_ignore_ascii_case(sfx)
                            && let Some(f) = make_finding(i, 4, sfx.len())
                        {
                            return Some(f);
                        }
                    }
                } else if i >= 8
                    && slice[i - 8..i].eq_ignore_ascii_case(b"interact")
                    && tail.len() >= 3
                    && tail[..3].eq_ignore_ascii_case(b".sh")
                    && let Some(f) = make_finding(i, 8, 3)
                {
                    return Some(f);
                }
            }
            b'y' => {
                if i >= 7
                    && slice[i - 7..i].eq_ignore_ascii_case(b"oastify")
                    && tail.len() >= 4
                    && tail[..4].eq_ignore_ascii_case(b".com")
                    && let Some(f) = make_finding(i, 7, 4)
                {
                    return Some(f);
                }
            }
            b'r' => {
                if i >= 16
                    && slice[i - 16..i].eq_ignore_ascii_case(b"burpcollaborator")
                    && tail.len() >= 4
                    && tail[..4].eq_ignore_ascii_case(b".net")
                    && let Some(f) = make_finding(i, 16, 4)
                {
                    return Some(f);
                }
            }
            b'h' => {
                if i >= 10
                    && slice[i - 10..i].eq_ignore_ascii_case(b"interactsh")
                    && tail.len() >= 4
                    && tail[..4].eq_ignore_ascii_case(b".com")
                    && let Some(f) = make_finding(i, 10, 4)
                {
                    return Some(f);
                }
            }
            b'g' => {
                if i >= 6
                    && slice[i - 6..i].eq_ignore_ascii_case(b"dnslog")
                    && tail.len() >= 3
                    && tail[..3].eq_ignore_ascii_case(b".cn")
                    && let Some(f) = make_finding(i, 6, 3)
                {
                    return Some(f);
                }
            }
            b'e' => {
                if slice[i - 4..i].eq_ignore_ascii_case(b"ceye")
                    && tail.len() >= 3
                    && tail[..3].eq_ignore_ascii_case(b".io")
                    && let Some(f) = make_finding(i, 4, 3)
                {
                    return Some(f);
                }
            }
            b's' => {
                if i >= 12
                    && slice[i - 12..i].eq_ignore_ascii_case(b"canarytokens")
                    && tail.len() >= 4
                    && tail[..4].eq_ignore_ascii_case(b".com")
                    && let Some(f) = make_finding(i, 12, 4)
                {
                    return Some(f);
                }
            }
            _ => {}
        }
    }

    // Optional user-configured custom OAST domains.
    for dom in oast_domains {
        let dom_bytes = dom.as_bytes();
        if dom_bytes.len() < 2 || slice.len() < dom_bytes.len() {
            continue;
        }
        let d0 = dom_bytes[0].to_ascii_lowercase();
        let d1 = dom_bytes[1].to_ascii_lowercase();
        let mut i = 0usize;
        while i + dom_bytes.len() <= slice.len() {
            if slice[i].to_ascii_lowercase() == d0
                && slice[i + 1].to_ascii_lowercase() == d1
                && slice[i..i + dom_bytes.len()].eq_ignore_ascii_case(dom_bytes)
            {
                let left_ok = i == 0 || !is_host_char(slice[i - 1]) || slice[i - 1] == b'.';
                let end = i + dom_bytes.len();
                let right_ok = end == slice.len() || !is_host_char(slice[end]);
                if left_ok && right_ok {
                    let mut start = i;
                    while start > 0 && is_host_char(slice[start - 1]) {
                        start -= 1;
                    }
                    return Some(Finding {
                        tier: Tier::High,
                        construct: "ssrf.oast_domain",
                        context: "oast_host",
                        span: start..end,
                    });
                }
            }
            i += 1;
        }
    }
    None
}

/// Strict W3C Content-Security-Policy header check (#159):
/// Every non-empty `;`-separated segment MUST begin with a valid W3C CSP
/// directive name, so an attacker cannot prepend `img-src 'self'; ` before an
/// arbitrary SSRF URL (`img-src 'self'; http://169.254.169.254/`).
/// Even when valid, callers MUST NOT exempt `cloud_metadata`, `dangerous_scheme`,
/// or `oast_domain` findings.
fn is_strict_csp_policy(slice: &[u8]) -> bool {
    const CSP_DIRECTIVE_NAMES: &[&[u8]] = &[
        b"default-src",
        b"script-src",
        b"script-src-elem",
        b"script-src-attr",
        b"style-src",
        b"style-src-elem",
        b"style-src-attr",
        b"img-src",
        b"connect-src",
        b"font-src",
        b"frame-src",
        b"frame-ancestors",
        b"object-src",
        b"media-src",
        b"child-src",
        b"worker-src",
        b"base-uri",
        b"form-action",
        b"manifest-src",
        b"prefetch-src",
        b"navigate-to",
        b"report-uri",
        b"report-to",
        b"sandbox",
        b"upgrade-insecure-requests",
        b"block-all-mixed-content",
        b"require-trusted-types-for",
        b"trusted-types",
        b"plugin-types",
    ];
    let trimmed = slice.trim_ascii();
    if !trimmed.contains(&b';') {
        return false;
    }
    let mut directives = 0usize;
    let mut has_src_or_token = false;
    for seg in trimmed.split(|&b| b == b';') {
        let seg = seg.trim_ascii();
        if seg.is_empty() {
            continue;
        }
        let name_end = seg
            .iter()
            .position(|&b| b.is_ascii_whitespace())
            .unwrap_or(seg.len());
        let name = &seg[..name_end];
        if !CSP_DIRECTIVE_NAMES
            .iter()
            .any(|d| name.eq_ignore_ascii_case(d))
        {
            return false;
        }
        if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(b"-src") {
            has_src_or_token = true;
        }
        directives += 1;
    }
    directives >= 2
        && (has_src_or_token
            || trimmed
                .windows(6)
                .any(|w| w.eq_ignore_ascii_case(b"'self'") || w.eq_ignore_ascii_case(b"'none'")))
}

/// Detect bare cloud metadata IPv4 (`169.254.169.254`) in compact values.
fn find_bare_metadata_ip(slice: &[u8]) -> Option<Finding> {
    const META: &[u8] = b"169.254.169.254";
    if slice.len() < META.len() {
        return None;
    }
    let mut i = 0usize;
    while i + META.len() <= slice.len() {
        match find(&slice[i..], META) {
            Some(k) => i += k,
            None => break,
        }
        if &slice[i..i + META.len()] == META {
            let left_ok = i == 0 || !slice[i - 1].is_ascii_digit();
            let end = i + META.len();
            let right_ok = end == slice.len() || !slice[end].is_ascii_digit();
            if left_ok && right_ok {
                return Some(Finding {
                    tier: Tier::High,
                    construct: "ssrf.cloud_metadata",
                    context: "bare_ip",
                    span: i..end,
                });
            }
        }
        i += 1;
    }
    None
}

/// Stricter URL-parameter SSRF check (used when `FieldContext.content_kind == ContentKind::Url`):
/// also detects schemeless `localhost:<port>`, `127.0.0.1:<port>`, `[::1]:<port>` (#163).
pub(crate) fn detect_schemeless_url_host(input: &[u8]) -> Option<Finding> {
    let trimmed = input.trim_ascii();
    let lead = input.len() - input.trim_ascii_start().len();
    let host_end = trimmed
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(trimmed.len());
    let authority = &trimmed[..host_end];
    if authority.len() > 512 || !authority.contains(&b':') {
        return None;
    }
    let host = extract_host(authority);
    if let Some((tier, construct)) = classify_hostname(host) {
        return Some(Finding {
            tier,
            construct,
            context: "url_host",
            span: lead..lead + host_end,
        });
    }
    None
}

/// A `Refresh` header's value, `[seconds;]url='http://…'`, where the value or
/// a path segment starts (#198): open-redirect scanners send it, and it
/// redirects if the application writes it into `Refresh` or a meta refresh.
/// Strict: an absolute or scheme-relative URL, quoted, the same quote closing
/// it, then the end, `/` or `?`. Only the bytes just before `url=` are read
/// back and the URL ends at the next quote or space, so linear.
fn find_refresh_redirect(slice: &[u8], value_start: bool) -> Option<Finding> {
    let lead = slice.len() - slice.trim_ascii_start().len();
    let mut from = 0;
    while let Some(k) = find_ci(&slice[from..], b"url=") {
        let at = from + k;
        from = at + 4;
        let Some(&quote @ (b'\'' | b'"')) = slice.get(at + 4) else {
            continue;
        };
        let mut head = &slice[..at];
        if let Some(before) = head.trim_ascii_end().strip_suffix(b";") {
            let before = before.trim_ascii_end();
            let digits = before
                .iter()
                .rev()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if digits == 0 {
                continue;
            }
            head = &before[..before.len() - digits];
        }
        if !(head.ends_with(b"/") || value_start && head.len() <= lead) {
            continue;
        }
        let url = &slice[at + 5..];
        let host_at = [&b"http://"[..], b"https://", b"//"]
            .iter()
            .find(|p| {
                url.get(..p.len())
                    .is_some_and(|u| u.eq_ignore_ascii_case(p))
            })
            .map(|p| p.len());
        let Some(host_at) = host_at else { continue };
        let Some(end) = url
            .iter()
            .position(|&b| b == quote || b.is_ascii_whitespace() || matches!(b, b'<' | b'>'))
        else {
            continue;
        };
        let after = &url[end + 1..];
        if url[end] != quote
            || end <= host_at
            || url[host_at] == b'/'
            || !(matches!(after.first(), None | Some(b'/' | b'?'))
                || after.iter().all(u8::is_ascii_whitespace))
        {
            continue;
        }
        return Some(Finding {
            tier: Tier::Medium,
            construct: "ssrf.refresh_redirect",
            context: "url",
            span: head.len()..at + 5 + end + 1,
        });
    }
    None
}

/// Inspect one URL starting at `start` inside `input`.
fn inspect_url_at(input: &[u8], start: usize, oast_domains: &[String], best: &mut Option<Finding>) {
    let slice = &input[start..];

    // Scheme-relative URL `//host/...`
    if slice.starts_with(b"//") {
        let auth_start = 2;
        let auth_end = slice[auth_start..]
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n'))
            .map(|r| auth_start + r)
            .unwrap_or(slice.len());
        let host = extract_host(&slice[auth_start..auth_end]);
        // Reject tiny bare decimal path segments like `//1/payments-portal-log/...`
        // or `//0/api/...` that arise from double-slash URI paths rather than SSRF.
        let is_tiny_bare_int =
            !host.is_empty() && host.len() <= 5 && host.iter().all(|b| b.is_ascii_digit());
        if !is_tiny_bare_int
            && let Some((tier, construct)) = classify_hostname_with_oast(host, oast_domains)
        {
            update_best(
                best,
                Finding {
                    tier,
                    construct,
                    context: "url",
                    span: start..start + auth_end,
                },
            );
        }
        return;
    }

    let Some(colon) = slice.iter().position(|&b| b == b':') else {
        return;
    };
    if colon == 0 || colon > 12 {
        return;
    }
    let scheme = &slice[..colon];
    if !scheme[0].is_ascii_alphabetic()
        || !scheme[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return;
    }
    let after_colon = &slice[colon + 1..];

    // Dangerous non-HTTP schemes (`gopher://`, `dict://`, `file:///`, `php://`, etc.).
    // For single-slash `file:/...` (not `file://`), require a system path root so
    // app-internal route markers like `url[file:/product/main]` do not false-positive.
    let single_slash_file_system = scheme.eq_ignore_ascii_case(b"file")
        && after_colon.starts_with(b"/")
        && !after_colon.starts_with(b"//")
        && (after_colon
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"/etc/"))
            || after_colon
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/proc/"))
            || after_colon
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/var/"))
            || after_colon
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/root/"))
            || after_colon
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/dev/"))
            || after_colon
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/tmp/"))
            || after_colon
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/usr/"))
            || after_colon
                .get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/windows/"))
            || after_colon
                .get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"/boot.ini"))
            || after_colon.windows(2).any(|w| w == b"..")
            || (after_colon.len() >= 3
                && after_colon[1].is_ascii_alphabetic()
                && after_colon[2] == b':'));
    // Java `jar:http://...!/`, `jar:https://...!/`, `jar:file:/...!/` nested URL scheme.
    let jar_nested = scheme.eq_ignore_ascii_case(b"jar")
        && (after_colon
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
            || after_colon
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
            || after_colon
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
            || after_colon
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"ftp://")));
    if is_dangerous_scheme(scheme)
        && (after_colon.starts_with(b"//") || single_slash_file_system || jar_nested)
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "ssrf.dangerous_scheme",
                context: "url",
                span: start..input.len(),
            },
        );
        return;
    }

    if !is_http_like_scheme(scheme) {
        return;
    }
    // WHATWG URL §4.3 normalizes any combination of `/` and `\` after special
    // schemes (`http://`, `http:\\`, `http:/`, `http:\`, `http:127.0.0.1/`).
    let slash_count = after_colon
        .iter()
        .take_while(|&&b| b == b'/' || b == b'\\')
        .count();
    let (auth_slice, high_only) = if slash_count >= 2 {
        (&after_colon[slash_count..], false)
    } else if slash_count == 1 || (!after_colon.is_empty() && after_colon[0] != b'/') {
        (&after_colon[slash_count..], true)
    } else {
        return;
    };
    let auth_end = auth_slice
        .iter()
        .position(|&b| {
            matches!(
                b,
                b'/' | b'\\'
                    | b'?'
                    | b'#'
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'"'
                    | b'\''
                    | b'<'
                    | b'>'
            )
        })
        .unwrap_or(auth_slice.len());
    let authority = &auth_slice[..auth_end];
    let span_end = (start + colon + 1 + slash_count + auth_end).min(input.len());

    // Check both the post-`@` host and (in case of `@` parser differential) pre-`@` host.
    let host = extract_host(authority);
    let url_tail = &auth_slice[auth_end..];
    if host.eq_ignore_ascii_case(b"metadata") && contains_ci(url_tail, b"/computemetadata") {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "ssrf.cloud_metadata",
                context: "url",
                span: start..span_end,
            },
        );
    }
    if let Some((tier, construct)) = classify_hostname_with_oast(host, oast_domains)
        && (!high_only || tier == Tier::High)
    {
        update_best(
            best,
            Finding {
                tier,
                construct,
                context: "url",
                span: start..span_end,
            },
        );
    }
    if let Some(at) = authority.iter().position(|&b| b == b'@') {
        let pre_host = extract_host(&authority[..at]);
        if let Some((tier, construct)) = classify_hostname_with_oast(pre_host, oast_domains)
            && (!high_only || tier == Tier::High)
        {
            update_best(
                best,
                Finding {
                    tier,
                    construct,
                    context: "url_userinfo",
                    span: start..span_end,
                },
            );
        }
    }
    // Fragment `@` parser differential (`http://evil.com#@127.0.0.1/`).
    if let Some(after_frag_at) = url_tail.strip_prefix(b"#@") {
        let fh_end = after_frag_at
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(after_frag_at.len());
        let fh = extract_host(&after_frag_at[..fh_end]);
        if let Some((Tier::High, construct)) = classify_hostname_with_oast(fh, oast_domains) {
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct,
                    context: "url_fragment_diff",
                    span: start..(span_end + 2 + fh_end).min(input.len()),
                },
            );
        }
    }
}

/// Detect SSRF URLs targeting internal, loopback, metadata, or dangerous schemes.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    detect_with_profile_and_oast(input, profile, &[])
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    inspect_with_profile_and_oast(input, profile, &[])
}

/// Detect SSRF URLs, additionally flagging URLs whose host equals or is a
/// subdomain of any configured out-of-band (OAST) callback domain.
pub fn detect_with_profile_and_oast(
    input: &[u8],
    profile: &ByteProfile,
    oast_domains: &[String],
) -> Option<Finding> {
    inspect_with_profile_and_oast(input, profile, oast_domains).finding
}

/// `value_start`: `slice` begins where the value does.
fn detect_window(
    slice: &[u8],
    value_start: bool,
    profile: &ByteProfile,
    oast_domains: &[String],
) -> (Option<Finding>, Option<&'static str>) {
    if !maybe_matches(profile) {
        return (None, None);
    }

    // Fast path when no `/` or `\` is present: check bare metadata IP or bare OAST hostname.
    // Scans both head and tail windows on oversized inputs so padding cannot hide an OAST host (#158).
    if !profile.has(ByteClass::Slash) && !profile.has(ByteClass::Backslash) {
        if profile.has(ByteClass::Digit)
            && let Some(meta) = find_bare_metadata_ip(slice)
        {
            return (Some(meta), None);
        }
        const BARE_OAST_WINDOW: usize = 4096;
        if slice.len() <= BARE_OAST_WINDOW {
            return (find_bare_oast_domain(slice, oast_domains), None);
        }
        let head = &slice[..BARE_OAST_WINDOW / 2];
        if let Some(f) = find_bare_oast_domain(head, oast_domains) {
            return (Some(f), Some("bare_oast_window"));
        }
        let tail_off = slice.len() - BARE_OAST_WINDOW / 2;
        if let Some(mut f) = find_bare_oast_domain(&slice[tail_off..], oast_domains) {
            f.span = (f.span.start + tail_off)..(f.span.end + tail_off);
            return (Some(f), Some("bare_oast_window"));
        }
        return (None, Some("bare_oast_window"));
    }

    let strict_csp = is_strict_csp_policy(slice);
    let mut best: Option<Finding> = None;
    let mut budget_reason: Option<&'static str> = None;

    // Trim leading whitespace and check if the value starts with a URL.
    if let Some(start) = slice.iter().position(|&b| !b.is_ascii_whitespace()) {
        inspect_url_at(slice, start, oast_domains, &mut best);
    }

    // Scan for embedded `scheme://`, `scheme:\\`, `scheme:/`, `scheme:\` URLs.
    let mut i = 0usize;
    let mut scanned = 0usize;
    while i + 2 < slice.len() {
        match find_byte(&slice[i..slice.len() - 2], b':') {
            Some(k) => i += k,
            None => break,
        }
        if slice[i] == b':' && matches!(slice[i + 1], b'/' | b'\\') {
            let mut s = i;
            while s > 0
                && i - s < 12
                && (slice[s - 1].is_ascii_alphanumeric()
                    || matches!(slice[s - 1], b'+' | b'-' | b'.'))
            {
                s -= 1;
            }
            if s < i && slice[s].is_ascii_alphabetic() {
                if scanned >= MAX_URL_PROBES {
                    budget_reason = Some("url_probe_budget");
                    break;
                }
                inspect_url_at(slice, s, oast_domains, &mut best);
                if best.as_ref().is_some_and(|b| b.tier == Tier::High) && !strict_csp {
                    return (best, None);
                }
                scanned += 1;
            }
            i += 2;
        } else {
            i += 1;
        }
    }

    // In a genuine W3C CSP policy header, suppress only loopback/private_network origins
    // (such as dev `connect-src http://localhost:3000`); never exempt cloud metadata,
    // dangerous schemes, or OAST domains (#159).
    if strict_csp
        && best
            .as_ref()
            .is_some_and(|b| matches!(b.construct, "ssrf.loopback" | "ssrf.private_network"))
    {
        best = None;
    }

    if best.as_ref().is_none_or(|b| b.tier < Tier::High)
        && profile.has(ByteClass::Digit)
        && let Some(meta) = find_bare_metadata_ip(slice)
    {
        update_best(&mut best, meta);
    }

    if best.as_ref().is_none_or(|b| b.tier < Tier::Medium)
        && profile.has_quote()
        && let Some(redirect) = find_refresh_redirect(slice, value_start)
    {
        update_best(&mut best, redirect);
    }

    // Check bare / schemeless OAST domains embedded in paths, headers, or JSON.
    if profile.has(ByteClass::Dot) && best.as_ref().is_none_or(|b| b.tier < Tier::High) {
        const EMBED_OAST_WINDOW: usize = 8192;
        if slice.len() <= EMBED_OAST_WINDOW {
            if let Some(oast) = find_bare_oast_domain(slice, oast_domains) {
                update_best(&mut best, oast);
            }
        } else {
            if let Some(oast) = find_bare_oast_domain(&slice[..EMBED_OAST_WINDOW / 2], oast_domains)
            {
                update_best(&mut best, oast);
            } else {
                let tail_off = slice.len() - EMBED_OAST_WINDOW / 2;
                if let Some(mut oast) = find_bare_oast_domain(&slice[tail_off..], oast_domains) {
                    oast.span = (oast.span.start + tail_off)..(oast.span.end + tail_off);
                    update_best(&mut best, oast);
                }
            }
        }
    }

    (best, budget_reason)
}

pub fn inspect_with_profile_and_oast(
    input: &[u8],
    profile: &ByteProfile,
    oast_domains: &[String],
) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (head, tail) = head_tail_slices(input, MAX_SCAN_BYTES);
    let (mut best, mut reason) = if tail.is_none() {
        detect_window(head, true, profile, oast_domains)
    } else {
        let hp = profile.head_profile(input, MAX_SCAN_BYTES);
        detect_window(head, true, &hp, oast_domains)
    };
    let mut incomplete = None;
    if let Some((tail_offset, tail_slice)) = tail {
        if best.as_ref().is_none_or(|b| b.tier < Tier::High) {
            let tp = profile.tail_profile(input, MAX_SCAN_BYTES);
            let (tf, tr) = detect_window(tail_slice, false, &tp, oast_domains);
            reason = reason.or(tr);
            if let Some(mut tf) = tf {
                tf.span = (tf.span.start + tail_offset).min(input.len())
                    ..(tf.span.end + tail_offset).min(input.len());
                update_best(&mut best, tf);
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Ssrf),
            reason: "scan_bytes_truncated",
            scanned_bytes: head.len() + tail_slice.len(),
            input_bytes: input.len(),
        });
    }
    if let Some(r) = reason
        && incomplete.is_none()
    {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Ssrf),
            reason: r,
            scanned_bytes: input.len().min(MAX_SCAN_BYTES),
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
