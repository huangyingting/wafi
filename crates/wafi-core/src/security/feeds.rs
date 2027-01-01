//! IP lists downloaded from URLs (Spamhaus DROP, cloud provider ranges, your
//! own blocklist service), refreshed in the background and cached on disk so
//! a restart does not depend on the feed being reachable. An entry written as
//! a JSON line may carry a category and an expiry ([`Entries`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use wafi_common::current::Current;
use wafi_common::future::StreamExt;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

use super::ipset::IpSet;

const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;
const RETRY_SECS: u64 = 300;
const MAX_CATEGORY_BYTES: usize = 64;
/// Distinct categories one list may name.
const MAX_CATEGORIES: usize = 256;
/// The expiry of an entry that has none.
const NEVER: u64 = u64::MAX;

pub(crate) fn now_secs() -> u64 {
    wafi_common::util::unix_now() as u64
}

/// A category is a short name, which a SIEM can filter on.
pub(crate) fn check_category(category: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        (1..=MAX_CATEGORY_BYTES).contains(&category.len())
            && category
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')),
        "a category is 1 to {MAX_CATEGORY_BYTES} of A-Z a-z 0-9 _ - . :"
    );
    Ok(())
}

/// Addresses of the entries that carry a category or an expiry; IPv4 as its
/// 32-bit value.
#[derive(Clone, Copy, Debug)]
struct Segment {
    start: u128,
    end: u128,
    /// Unix seconds from which it no longer matches.
    expires_at: u64,
    category: Option<u16>,
}

/// Cut nested entries into disjoint segments, each with the expiry and
/// category of the covering entry that lasts longest (of equals, the
/// narrowest that names one). CIDR blocks nest or are apart, so a stack of
/// the open ones is enough.
fn flatten(mut nets: Vec<Segment>) -> Vec<Segment> {
    fn push(out: &mut Vec<Segment>, start: u128, end: u128, of: Segment) {
        if start > end {
            return;
        }
        if let Some(last) = out.last_mut()
            && last.end + 1 == start
            && (last.expires_at, last.category) == (of.expires_at, of.category)
        {
            last.end = end;
            return;
        }
        out.push(Segment { start, end, ..of });
    }
    nets.sort_unstable_by_key(|n| (n.start, std::cmp::Reverse(n.end)));
    let mut out = Vec::new();
    let mut open: Vec<Segment> = Vec::new();
    // The first address of the innermost open block not yet written.
    let mut at = 0u128;
    for mut net in nets {
        while let Some(&top) = open.last()
            && top.end < net.start
        {
            push(&mut out, at, top.end, top);
            at = at.max(top.end + 1);
            open.pop();
        }
        if let Some(&top) = open.last() {
            if at < net.start {
                push(&mut out, at, net.start - 1, top);
            }
            if top.expires_at > net.expires_at {
                (net.expires_at, net.category) = (top.expires_at, top.category);
            } else if top.expires_at == net.expires_at {
                net.category = net.category.or(top.category);
            }
        }
        at = net.start;
        open.push(net);
    }
    while let Some(top) = open.pop() {
        push(&mut out, at, top.end, top);
        let Some(next) = top.end.checked_add(1) else {
            break;
        };
        at = at.max(next);
    }
    out
}

fn segment_of(segments: &[Segment], address: u128) -> Option<&Segment> {
    let after = segments.partition_point(|s| s.start <= address);
    segments[..after].last().filter(|s| address <= s.end)
}

/// A list of addresses and CIDRs. A JSON line with a `cidr` may also give
/// `category` (a string) and `expires_at` (unix seconds, from which the entry
/// no longer matches).
#[derive(Clone, Debug, Default)]
pub struct Entries {
    /// Entries with neither: all of a plain list.
    plain: IpSet,
    v4: Vec<Segment>,
    v6: Vec<Segment>,
    categories: Vec<Box<str>>,
}

impl From<IpSet> for Entries {
    fn from(plain: IpSet) -> Self {
        Self {
            plain,
            ..Self::default()
        }
    }
}

/// The addresses of a document of the form
/// `{"prefixes":[{"ipv4Prefix":..},{"ipv6Prefix":..}]}`; None for a list.
fn published_prefixes(text: &str) -> anyhow::Result<Option<Vec<String>>> {
    if !text.trim_start().starts_with('{') {
        return Ok(None);
    }
    // A list of several JSON lines is not one value.
    let Ok(value) = wafi_common::json::from_str::<Value>(text) else {
        return Ok(None);
    };
    let Some(prefixes) = value.get("prefixes") else {
        return Ok(None);
    };
    prefixes
        .as_array()
        .context("prefixes must be an array")?
        .iter()
        .map(|p| {
            p.get("ipv4Prefix")
                .or_else(|| p.get("ipv6Prefix"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .context("a prefix needs ipv4Prefix or ipv6Prefix")
        })
        .collect::<anyhow::Result<_>>()
        .map(Some)
}

impl Entries {
    /// Parse a list in the format of [`IpSet::parse_text`], or a crawler
    /// operator's published `{"prefixes": [..]}` document. One bad entry
    /// refuses the whole list.
    pub fn parse_text(text: &str) -> anyhow::Result<Self> {
        if let Some(prefixes) = published_prefixes(text)? {
            return Ok(IpSet::parse(prefixes.iter().map(String::as_str))?.into());
        }
        // One item per line, so that errors give line numbers.
        let mut plain: Vec<String> = Vec::new();
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let mut categories: Vec<Box<str>> = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                plain.push(line.to_string());
                continue;
            }
            plain.push(String::new());
            let number = idx + 1;
            let value: Value = wafi_common::json::from_str(trimmed)
                .with_context(|| format!("invalid JSON entry on line {number}"))?;
            // A line without a `cidr` is metadata (Spamhaus' last line).
            let Some(cidr) = value.get("cidr").and_then(|v| v.as_str()) else {
                continue;
            };
            let (category, expires_at) = (value.get("category"), value.get("expires_at"));
            if category.is_none() && expires_at.is_none() {
                plain[idx] = cidr.to_string();
                continue;
            }
            let category = match category {
                None => None,
                Some(c) => {
                    let c = c
                        .as_str()
                        .with_context(|| format!("line {number}: category must be a string"))?;
                    check_category(c).with_context(|| format!("line {number}"))?;
                    let at = match categories.iter().position(|known| &**known == c) {
                        Some(at) => at,
                        None => {
                            anyhow::ensure!(
                                categories.len() < MAX_CATEGORIES,
                                "line {number}: more than {MAX_CATEGORIES} categories"
                            );
                            categories.push(c.into());
                            categories.len() - 1
                        }
                    };
                    Some(at as u16)
                }
            };
            let expires_at = match expires_at {
                None => NEVER,
                Some(v) => v
                    .as_u64()
                    .with_context(|| format!("line {number}: expires_at must be unix seconds"))?,
            };
            let net = IpSet::parse([cidr]).with_context(|| format!("line {number}"))?;
            let segment = |start, end| Segment {
                start,
                end,
                expires_at,
                category,
            };
            v4.extend(
                net.v4_ranges()
                    .iter()
                    .map(|&(a, b)| segment(a.into(), b.into())),
            );
            v6.extend(net.v6_ranges().iter().map(|&(a, b)| segment(a, b)));
        }
        Ok(Self {
            plain: IpSet::parse(plain.iter().map(String::as_str))?,
            v4: flatten(v4),
            v6: flatten(v6),
            categories,
        })
    }

    /// The same list with `addresses` added, which never expire.
    pub(crate) fn with(mut self, addresses: &IpSet) -> Self {
        self.plain = self.plain.union(addresses);
        self
    }

    /// No entries at all, expired or not.
    pub fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of ranges (for logs).
    pub fn ranges(&self) -> usize {
        self.plain.ranges() + self.v4.len() + self.v6.len()
    }

    /// `Some` when an entry unexpired at `now` holds `ip`, with the category
    /// it names.
    pub fn lookup(&self, ip: IpAddr, now: u64) -> Option<Option<&str>> {
        let segment = match ip.to_canonical() {
            IpAddr::V4(v4) => segment_of(&self.v4, u32::from(v4).into()),
            IpAddr::V6(v6) => segment_of(&self.v6, v6.into()),
        };
        match segment {
            Some(s) if s.expires_at > now => Some(
                s.category
                    .and_then(|at| self.categories.get(usize::from(at)))
                    .map(|c| &**c),
            ),
            _ => self.plain.contains(ip).then_some(None),
        }
    }

    /// The addresses that match at `now`.
    pub fn active(&self, now: u64) -> IpSet {
        if self.v4.is_empty() && self.v6.is_empty() {
            return self.plain.clone();
        }
        let live = |segments: &[Segment]| -> Vec<(u128, u128)> {
            segments
                .iter()
                .filter(|s| s.expires_at > now)
                .map(|s| (s.start, s.end))
                .collect()
        };
        let v4 = live(&self.v4)
            .into_iter()
            .map(|(a, b)| (a as u32, b as u32))
            .collect();
        self.plain.union(&IpSet::from_ranges(v4, live(&self.v6)))
    }
}

/// Returns `true` iff `ip` is a globally routable unicast address (rejects
/// loopback, RFC 1918 private, link-local / cloud metadata `169.254.0.0/16`,
/// CGNAT `100.64.0.0/10`, multicast, unspecified, documentation, ULA, and
/// IPv4-mapped non-global IPv6 addresses).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved = o[0] >= 240;
    let is_this_net = o[0] == 0;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_cgnat
        || is_benchmark
        || is_reserved
        || is_this_net)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if crate::is_forbidden_backend_v6(ip) {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segs = ip.segments();
    let tail_v4 = Ipv4Addr::new(
        (segs[6] >> 8) as u8,
        segs[6] as u8,
        (segs[7] >> 8) as u8,
        segs[7] as u8,
    );
    // IPv4-compatible (`::a.b.c.d`, excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        return is_public_v4(tail_v4);
    }
    // IPv4-translated / SIIT (`::ffff:0:a.b.c.d`, RFC 2765).
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return is_public_v4(tail_v4);
    }
    // NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052).
    if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(tail_v4);
    }
    // NAT64 local-use prefix (`64:ff9b:1::/48`, RFC 8215).
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // 6to4 (`2002::/16`, RFC 3056) embeds IPv4 in segments 1..3.
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        return is_public_v4(embedded);
    }
    // Teredo (`2001:0000::/32`, RFC 4380) is a deprecated tunneling range.
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    let is_discard = segs[0..4] == [0x0100, 0, 0, 0];
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_benchmark = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
    let is_orchid = segs[0] == 0x2001 && (segs[1] & 0xfff0 == 0x0010 || segs[1] & 0xfff0 == 0x0020);
    !(ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_ula
        || is_link_local
        || is_site_local
        || is_discard
        || is_doc
        || is_benchmark
        || is_orchid)
}

/// Parse an `https://` feed URL using the WHATWG parser (handling IDNA/punycode
/// and alternate IP encodings), reject userinfo/internal hostnames/private IPs,
/// and resolve its canonical ASCII host verifying every address is globally routable.
pub fn validate_public_feed_url(url: &str) -> anyhow::Result<(String, Vec<SocketAddr>)> {
    let (canonical_url, host, addrs) = validate_public_feed_target(url)?;
    let _ = canonical_url;
    Ok((host, addrs))
}

pub(crate) fn validate_public_feed_target(
    url: &str,
) -> anyhow::Result<(String, String, Vec<SocketAddr>)> {
    let parsed = wafi_http::url::Url::parse(url)
        .map_err(|e| anyhow::anyhow!("remote feed url is invalid: {e}"))?;
    anyhow::ensure!(
        parsed.scheme() == "https",
        "remote feed url must use https://"
    );
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "remote feed url must not include userinfo"
    );
    anyhow::ensure!(parsed.port() != Some(0), "remote feed url has invalid port");
    let port = parsed.port_or_known_default();
    let canonical_url = parsed.to_string();
    match parsed.host() {
        wafi_http::url::Host::Ipv4(v4) => {
            let ip = IpAddr::V4(*v4);
            anyhow::ensure!(
                is_public_ip(ip),
                "remote feed url cannot target private or non-public IP addresses"
            );
            Ok((
                canonical_url,
                v4.to_string(),
                vec![SocketAddr::new(ip, port)],
            ))
        }
        wafi_http::url::Host::Ipv6(v6) => {
            let ip = IpAddr::V6(*v6);
            anyhow::ensure!(
                is_public_ip(ip),
                "remote feed url cannot target private or non-public IP addresses"
            );
            Ok((
                canonical_url,
                v6.to_string(),
                vec![SocketAddr::new(ip, port)],
            ))
        }
        wafi_http::url::Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            anyhow::ensure!(
                lower != "localhost"
                    && !lower.ends_with(".localhost")
                    && !lower.ends_with(".local")
                    && !lower.ends_with(".internal")
                    && !crate::is_forbidden_metadata_host(&lower),
                "remote feed url cannot target local/internal hostnames"
            );
            let addrs: Vec<SocketAddr> = (domain.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| anyhow::anyhow!("remote feed host could not be resolved"))?
                .collect();
            anyhow::ensure!(
                !addrs.is_empty(),
                "remote feed host resolved to no addresses"
            );
            for addr in &addrs {
                anyhow::ensure!(
                    is_public_ip(addr.ip()),
                    "remote feed host resolves to private or non-public IP address"
                );
            }
            Ok((canonical_url, domain.clone(), addrs))
        }
    }
}

/// A list as last downloaded.
#[derive(Default)]
struct Download {
    entries: Entries,
    /// Unix seconds; a set with `ttl_secs` counts from here.
    fetched_at: u64,
}

impl Download {
    fn live(&self, ttl_secs: Option<u64>, now: u64) -> bool {
        ttl_secs.is_none_or(|ttl| now < self.fetched_at.saturating_add(ttl))
    }
}

pub struct Feed {
    pub url: String,
    /// Request headers (another deployment's export needs its token).
    headers: Current<Vec<(String, String)>>,
    refresh_secs: AtomicU64,
    public_only: AtomicBool,
    set: Current<Download>,
    next_due: AtomicU64,
    cache_file: Option<PathBuf>,
}

impl Feed {
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.lookup(ip, None, now_secs(), |_| ()).is_some()
    }

    /// [`Entries::lookup`] on the last download, unless it is older than
    /// `ttl_secs`; `with` reads the category.
    pub(crate) fn lookup<R>(
        &self,
        ip: IpAddr,
        ttl_secs: Option<u64>,
        now: u64,
        with: impl FnOnce(Option<&str>) -> R,
    ) -> Option<R> {
        let download = self.set.load();
        if !download.live(ttl_secs, now) {
            return None;
        }
        download.entries.lookup(ip, now).map(with)
    }

    pub fn ranges(&self) -> usize {
        self.set.load().entries.ranges()
    }

    /// The addresses that match at `now`.
    pub(crate) fn active(&self, ttl_secs: Option<u64>, now: u64) -> IpSet {
        let download = self.set.load();
        if !download.live(ttl_secs, now) {
            return IpSet::default();
        }
        download.entries.active(now)
    }
}

pub struct Feeds {
    by_url: ShardedMap<String, Arc<Feed>>,
    cache_dir: Option<PathBuf>,
}

impl Feeds {
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self {
            by_url: ShardedMap::new(),
            cache_dir,
        }
    }

    /// The feed for `url`, created (from the disk cache when present) on
    /// first use.
    pub fn register(&self, url: &str, refresh_secs: u64) -> Arc<Feed> {
        self.register_with(url, refresh_secs, Vec::new())
    }

    /// [`register`](Self::register) with request headers.
    pub fn register_with(
        &self,
        url: &str,
        refresh_secs: u64,
        headers: Vec<(String, String)>,
    ) -> Arc<Feed> {
        self.register_with_policy(url, refresh_secs, headers, false)
    }

    /// Register a feed with optional SSRF-hardened `public_only` enforcement
    /// (requires HTTPS, re-validates public DNS, pins the resolved IP, and
    /// disables HTTP redirects — used for feeds introduced via remote policy API).
    pub fn register_with_policy(
        &self,
        url: &str,
        refresh_secs: u64,
        headers: Vec<(String, String)>,
        public_only: bool,
    ) -> Arc<Feed> {
        if let Some(feed) = self.by_url.get(url) {
            feed.refresh_secs.store(refresh_secs, Ordering::Relaxed);
            feed.headers.store(Arc::new(headers));
            if public_only {
                feed.public_only.store(true, Ordering::Relaxed);
            }
            return feed.clone();
        }
        let cache_file = self.cache_dir.as_ref().map(|dir| {
            let digest = wafi_common::hex::encode(
                &wafi_common::sha256::Sha256::digest(url.as_bytes())[..12],
            );
            dir.join(format!("feed-{digest}.txt"))
        });
        let cached = cache_file.as_ref().and_then(|f| {
            let entries = Entries::parse_text(&std::fs::read_to_string(f).ok()?).ok()?;
            // Written when it was downloaded.
            let fetched_at = std::fs::metadata(f)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            Some(Download {
                entries,
                fetched_at,
            })
        });
        if let Some(download) = &cached {
            tracing::info!(%url, ranges = download.entries.ranges(), "IP feed loaded from cache");
        }
        let feed = Arc::new(Feed {
            url: url.to_string(),
            headers: Current::from_pointee(headers),
            refresh_secs: AtomicU64::new(refresh_secs),
            public_only: AtomicBool::new(public_only),
            set: Current::from_pointee(cached.unwrap_or_default()),
            next_due: AtomicU64::new(0),
            cache_file,
        });
        self.by_url.insert(url.to_string(), feed.clone());
        feed
    }

    /// Forget feeds no longer referenced by the policy.
    pub fn retain(&self, urls: &std::collections::HashSet<String>) {
        self.by_url.retain(|url, _| urls.contains(url));
    }

    pub fn all(&self) -> Vec<Arc<Feed>> {
        self.by_url.iter().map(|e| e.value().clone()).collect()
    }

    /// Download every feed that is due.
    pub async fn refresh_due(&self, client: &wafi_http::client::Client) {
        let now = now_secs();
        for feed in self.all() {
            if feed.next_due.load(Ordering::Relaxed) > now {
                continue;
            }
            let next = match fetch(
                client,
                &feed.url,
                &feed.headers.load_full(),
                feed.public_only.load(Ordering::Relaxed),
            )
            .await
            {
                Ok((entries, text)) => {
                    tracing::info!(url = %feed.url, ranges = entries.ranges(), "IP feed refreshed");
                    feed.set.store(Arc::new(Download {
                        entries,
                        fetched_at: now_secs(),
                    }));
                    if let Some(file) = &feed.cache_file {
                        let file = file.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Some(dir) = file.parent() {
                                let _ = std::fs::create_dir_all(dir);
                            }
                            wafi_common::util::atomic_write(&file, text.as_bytes(), 0o640)
                        })
                        .await;
                    }
                    feed.refresh_secs.load(Ordering::Relaxed)
                }
                Err(e) => {
                    tracing::warn!(url = %feed.url, error = %format!("{e:#}"), "IP feed refresh failed; keeping the previous list");
                    RETRY_SECS.min(feed.refresh_secs.load(Ordering::Relaxed))
                }
            };
            feed.next_due.store(now + next, Ordering::Relaxed);
        }
    }
}

async fn fetch(
    client: &wafi_http::client::Client,
    url: &str,
    headers: &[(String, String)],
    public_only: bool,
) -> anyhow::Result<(Entries, String)> {
    let pinned_client;
    let effective_url;
    let effective_client = if public_only {
        let url_owned = url.to_string();
        let (canonical_url, host, addrs) =
            tokio::task::spawn_blocking(move || validate_public_feed_target(&url_owned))
                .await
                .map_err(|e| anyhow::anyhow!("feed DNS validation task failed: {e}"))??;
        effective_url = canonical_url;
        anyhow::ensure!(
            !addrs.is_empty()
                && addrs
                    .iter()
                    .all(|a| is_public_ip(a.ip()) && !crate::is_forbidden_backend_ip(a.ip())),
            "remote feed resolved to a non-public or forbidden IP address"
        );
        pinned_client = wafi_http::client::Client::builder()
            .redirect(wafi_http::client::Redirect::none())
            .no_proxy()
            .dns_resolver(Arc::new(crate::SafeBackendDnsResolver))
            .resolve_to_addrs(&host, &addrs)
            .timeout(Duration::from_secs(60))
            .build()?;
        &pinned_client
    } else {
        effective_url = url.to_string();
        client
    };
    let mut request = effective_client
        .get(&effective_url)
        .timeout(Duration::from_secs(60));
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send().await?.error_for_status()?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        anyhow::ensure!(
            body.len() + chunk.len() <= MAX_FEED_BYTES,
            "feed larger than {MAX_FEED_BYTES} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(body)?;
    let entries = Entries::parse_text(&text)?;
    // An empty download is far more likely an outage page than a real list.
    anyhow::ensure!(!entries.is_empty(), "feed is empty");
    Ok((entries, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_published_prefix_documents() {
        for text in [
            r#"{"creationTime":"x","prefixes":[{"ipv4Prefix":"192.0.2.0/28"},{"ipv6Prefix":"2001:db8::/64"}]}"#,
            "{\n \"prefixes\": [\n  {\"ipv4Prefix\": \"192.0.2.1\"},\n  {\"ipv6Prefix\": \"2001:db8::1\"}\n ]\n}\n",
        ] {
            let list = Entries::parse_text(text).unwrap();
            for ip in ["192.0.2.1", "2001:db8::1"] {
                assert!(list.lookup(ip.parse().unwrap(), 0).is_some(), "{text}");
            }
            assert!(list.lookup("192.0.2.99".parse().unwrap(), 0).is_none());
        }
        for bad in [
            r#"{"prefixes":{}}"#,
            r#"{"prefixes":[{"ipv4":"192.0.2.1"}]}"#,
            r#"{"prefixes":[{"ipv4Prefix":"not an address"}]}"#,
        ] {
            assert!(Entries::parse_text(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn downloads_caches_and_survives_failures() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-feeds");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = healthy.clone();
        let app = wafi_http::router::Router::new().route(
            "/drop.txt",
            wafi_http::router::get(move || {
                let ok = flag.load(Ordering::Relaxed);
                async move {
                    if ok {
                        (
                            wafi_http_types::StatusCode::OK,
                            "; Spamhaus DROP\n192.0.2.0/24 ; SBL1\n",
                        )
                    } else {
                        (wafi_http_types::StatusCode::SERVICE_UNAVAILABLE, "")
                    }
                }
            }),
        );
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await });
        let url = format!("http://{addr}/drop.txt");
        let client = wafi_http::client::Client::new();

        let feeds = Feeds::new(Some(dir.to_path_buf()));
        let feed = feeds.register(&url, 3600);
        assert!(!feed.contains("192.0.2.9".parse().unwrap()));
        feeds.refresh_due(&client).await;
        assert!(feed.contains("192.0.2.9".parse().unwrap()));

        // A failed refresh keeps the list.
        healthy.store(false, Ordering::Relaxed);
        feed.next_due.store(0, Ordering::Relaxed);
        feeds.refresh_due(&client).await;
        assert!(feed.contains("192.0.2.9".parse().unwrap()));

        // A new process starts from the cache.
        let restarted = Feeds::new(Some(dir.to_path_buf()));
        assert!(
            restarted
                .register(&url, 3600)
                .contains("192.0.2.9".parse().unwrap())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn entries_carry_categories_and_expire() {
        let list = Entries::parse_text(concat!(
            "# plain and tagged entries\n",
            "198.51.100.0/24 ; SBL1\n",
            "{\"cidr\":\"203.0.113.0/24\",\"category\":\"tor_exit\",\"expires_at\":1000}\n",
            "{\"cidr\":\"203.0.113.64/26\",\"category\":\"botnet_c2\",\"expires_at\":2000}\n",
            "{\"cidr\":\"203.0.113.128/25\",\"category\":\"scanner\",\"expires_at\":500}\n",
            "{\"cidr\":\"203.0.113.7\",\"expires_at\":3000}\n",
            "{\"cidr\":\"2001:db8::/48\",\"category\":\"vpn\"}\n",
            "{\"cidr\":\"192.0.2.0/24\",\"sblid\":\"SBL2\"}\n",
            "{\"type\":\"metadata\",\"category\":7}\n",
        ))
        .unwrap();
        let at = |a: &str, now| list.lookup(ip(a), now);
        assert_eq!(at("198.51.100.1", 5000), Some(None));
        assert_eq!(at("192.0.2.1", 5000), Some(None));
        assert_eq!(at("198.18.0.1", 0), None);
        assert_eq!(at("203.0.113.1", 999), Some(Some("tor_exit")));
        assert_eq!(at("203.0.113.1", 1000), None, "expired");
        // A nested entry lasts as long as the longest that covers it.
        assert_eq!(at("203.0.113.65", 1500), Some(Some("botnet_c2")));
        assert_eq!(at("203.0.113.63", 1500), None);
        assert_eq!(at("203.0.113.129", 999), Some(Some("tor_exit")));
        assert_eq!(at("203.0.113.255", 1000), None);
        assert_eq!(at("203.0.113.7", 2999), Some(None));
        assert_eq!(at("::ffff:203.0.113.1", 0), Some(Some("tor_exit")));
        assert_eq!(at("2001:db8::1", u64::MAX - 1), Some(Some("vpn")));
        assert_eq!(at("2001:db8:1::1", 0), None);

        assert!(list.active(999).contains(ip("203.0.113.1")));
        let later = list.active(1500);
        assert!(later.contains(ip("203.0.113.65")) && later.contains(ip("203.0.113.7")));
        assert!(!later.contains(ip("203.0.113.1")) && later.contains(ip("198.51.100.1")));
    }

    #[test]
    fn nested_entries_match_as_any_one_of_them() {
        // Every block of a few sizes around one /28, against a direct scan.
        let mut lines = String::new();
        let mut blocks = Vec::new();
        for (i, (base, len)) in [
            (0u32, 28),
            (0, 30),
            (2, 31),
            (4, 30),
            (4, 30),
            (7, 32),
            (8, 29),
            (15, 32),
            (0, 32),
            (12, 30),
        ]
        .into_iter()
        .enumerate()
        {
            let expires = (i as u64 * 7) % 10;
            lines.push_str(&format!(
                "{{\"cidr\":\"10.0.0.{base}/{len}\",\"expires_at\":{expires}}}\n"
            ));
            blocks.push((base, base + (1 << (32 - len)) - 1, expires));
        }
        let list = Entries::parse_text(&lines).unwrap();
        for host in 0..20u32 {
            for now in 0..11 {
                let want = blocks
                    .iter()
                    .any(|&(a, b, e)| a <= host && host <= b && e > now);
                let got = list.lookup(ip(&format!("10.0.0.{host}")), now).is_some();
                assert_eq!(got, want, "10.0.0.{host} at {now}");
            }
        }
        // The last address of a family.
        let top = Entries::parse_text(concat!(
            "{\"cidr\":\"ffff::/16\",\"category\":\"a\"}\n",
            "{\"cidr\":\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\",\"expires_at\":1}\n",
        ))
        .unwrap();
        assert_eq!(
            top.lookup(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 5),
            Some(Some("a"))
        );
    }

    #[test]
    fn one_bad_entry_refuses_the_list() {
        for bad in [
            r#"{"cidr":"192.0.2.1","category":7}"#,
            r#"{"cidr":"192.0.2.1","category":""}"#,
            r#"{"cidr":"192.0.2.1","category":"two words"}"#,
            r#"{"cidr":"192.0.2.1","category":"a\nb"}"#,
            r#"{"cidr":"192.0.2.1","expires_at":"2026-01-01"}"#,
            r#"{"cidr":"192.0.2.1","expires_at":-1}"#,
            r#"{"cidr":"192.0.2.1","expires_at":1.5}"#,
            r#"{"cidr":"secret","expires_at":1}"#,
            r#"{"cidr":"192.0.2.1""#,
        ] {
            let text = format!("192.0.2.9\n{bad}\n");
            let err = format!("{:#}", Entries::parse_text(&text).unwrap_err());
            assert!(
                err.contains("line 2") || err.contains("entry 2"),
                "{bad}: {err}"
            );
            assert!(!err.contains("secret"), "{err}");
        }
        let many: String = (0..=MAX_CATEGORIES)
            .map(|i| format!("{{\"cidr\":\"192.0.2.1\",\"category\":\"c{i}\"}}\n"))
            .collect();
        assert!(Entries::parse_text(&many).is_err());
    }

    #[test]
    fn public_feed_url_rejects_ssrf_and_smuggling() {
        assert!(validate_public_feed_url("https://www.spamhaus.org/drop/drop.txt").is_ok());
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/drop.txt",
            "https://[::1]/drop.txt",
            "https://user:pass@www.spamhaus.org/drop/drop.txt",
            "https://www.spamhaus.org:0/drop/drop.txt",
            "http://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
            // IPv6 transition/special SSRF ranges must all be rejected:
            "http://[::169.254.169.254]/drop.txt",
            "http://[::ffff:0:169.254.169.254]/drop.txt",
            "http://[64:ff9b::169.254.169.254]/drop.txt",
            "http://[64:ff9b:1::10.0.0.1]/drop.txt",
            "http://[2002:a9fe:a9fe::1]/drop.txt",
            "http://[2001:0:4136:e378:8000:63bf:5601:5601]/drop.txt", // Teredo client 169.254.169.254
            "http://[2001:0:a9fe:a9fe::1]/drop.txt", // Teredo server 169.254.169.254
            "http://[fec0::1]/drop.txt",
            "http://[100::1]/drop.txt",
            "http://[2001:2::1]/drop.txt",
            "http://[2001:10::1]/drop.txt",
            "http://[2001:20::1]/drop.txt",
        ] {
            assert!(
                validate_public_feed_url(bad).is_err(),
                "expected rejection for feed URL: {bad}"
            );
        }
        // Public 6to4 / NAT64 / global unicast remain allowed where non-private.
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_public_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(crate::is_forbidden_backend_ip("100::1".parse().unwrap()));
        assert!(crate::is_forbidden_backend_ip(
            "2001:0:a9fe:a9fe:0:0:feff:feff".parse().unwrap()
        ));
    }
}
