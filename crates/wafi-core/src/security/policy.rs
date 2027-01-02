//! Security policy file: IP sets, geography, request rules, automatic bans,
//! and the profiles protecting each site and route (`profiles.rs`).
//! Compiled into matchers once per (re)load.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use regex::Regex;
use serde::Deserialize;
use wafi_http_types::{HeaderMap, HeaderName};

use super::antivirus::AntivirusConfig;
use super::audit::SecurityEvent;
use super::bots::{Bot, BotCategory, BotConfig, Lookups, compile_bots};
use super::challenge::ChallengeConfig;
use super::feeds::{Entries, Feed, Feeds, now_secs};
use super::geo::{Geo, GeoInfo};
use super::ipset::IpSet;
use crate::mode::Mode;
use crate::scope::ScopeKey;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    #[serde(default)]
    pub geo: GeoFiles,
    /// Named address lists usable in rule conditions.
    #[serde(default)]
    pub ip_sets: BTreeMap<String, IpSetSource>,
    /// Ban addresses that keep getting blocked.
    pub auto_ban: Option<AutoBan>,
    /// Evaluated in order before the WAF; the first allow, block,
    /// rate-limit, ban or challenge decision ends evaluation.
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// Proof-of-work settings for challenge rules.
    pub challenge: Option<ChallengeConfig>,
    /// Crawlers verified by reverse DNS, in addition to the built-in ones
    /// (Googlebot, Bingbot, Applebot, Yandex, Baidu, Petal, Naver, Sogou).
    #[serde(default)]
    pub bots: Vec<BotConfig>,
    /// Named sets of capabilities (WAF, API and LLM protection, deep
    /// inspection) that attachments apply ([`super::profiles`]).
    #[serde(default)]
    pub profiles: BTreeMap<String, super::profiles::Layer>,
    /// The attachment of every request: a profile and overrides.
    #[serde(default)]
    pub defaults: super::profiles::Layer,
    /// The attachments of sites (by their `name` in gateway.toml) and of
    /// their routes (`routes."<path>"`).
    #[serde(default)]
    pub sites: BTreeMap<String, super::profiles::SiteAttachment>,
    /// What every site and route keeps, whatever its attachments say.
    #[serde(default)]
    pub floor: super::profiles::Floor,
    #[serde(default)]
    pub limits: super::profiles::Limits,
    /// ClamAV daemon for `scan_uploads`.
    pub antivirus: Option<AntivirusConfig>,
    /// Client reputation: signals, the ladder of responses, escalation.
    pub reputation: Option<super::reputation::ReputationConfig>,
    /// JA4 fingerprints refused before the TLS handshake.
    #[serde(default)]
    pub ja4_deny: Vec<String>,
    /// The under-attack mode's settings and automatic trigger.
    pub under_attack: Option<super::under_attack::UnderAttackConfig>,
    /// Behaviour detectors over responses (failed logins, 404 bursts...).
    #[serde(default)]
    pub behavior: Vec<super::behavior::BehaviorConfig>,
    /// Client consistency checks: a browser User-Agent its TLS fingerprint,
    /// headers or HTTP/2 settings contradict.
    pub client_checks: Option<ClientChecks>,
    /// Threat intelligence export on the public listener (`/.wafi/intel`).
    pub intel: Option<IntelConfig>,
    /// What the account protections record (`[account]`).
    #[serde(default)]
    pub account: super::logins::AccountConfig,
    /// Sections of extension modules, compiled by them (a module's
    /// capability, `llm`, is a key of profiles and attachments instead).
    #[serde(skip)]
    pub ext: BTreeMap<String, toml::Value>,
}

/// The capabilities of profiles and attachments: never sections of their
/// own (the old global `[waf]` and `[llm]` are refused).
const CAPABILITIES: &[&str] = &["waf", "api", "llm"];

/// Deep inspection of a proxy or static site or route (its keys in a
/// profile or attachment, merged).
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteInspection {
    /// Run the CRS response rules (data leakage, SQL error pages, web
    /// shells) over upstream responses.
    #[serde(default)]
    pub inspect_responses: bool,
    /// Scan upstream responses for server errors, source code, system
    /// files and secrets (`wafi_semantic::response`, #147): `off` (the
    /// default), `detect` (recorded, forwarded unchanged) or `block`.
    pub response_leaks: Option<Mode>,
    /// How much of a response body the leak scan reads ([`LEAK_WINDOWS`];
    /// default [`LEAK_WINDOW`]).
    #[serde(default = "default_leak_window")]
    pub response_leak_bytes: usize,
    /// Responses are buffered and inspected up to this size; beyond it only
    /// the first part is inspected.
    #[serde(default = "default_response_limit")]
    pub response_limit_bytes: usize,
    /// Response content types inspected.
    #[serde(default = "default_response_types")]
    pub response_types: Vec<String>,
    /// Scan multipart uploads and binary bodies with ClamAV.
    #[serde(default)]
    pub scan_uploads: bool,
    /// Inspect WebSocket messages.
    pub websocket: Option<WebSocketInspection>,
}

impl SiteInspection {
    /// Whether it inspects anything.
    pub fn is_on(&self) -> bool {
        self.inspect_responses
            || self.response_leaks.is_some_and(Mode::is_on)
            || self.scan_uploads
            || self.websocket.is_some()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebSocketInspection {
    /// Run the WAF over client messages (text as JSON; other text wrapped;
    /// binary as `binary` says).
    #[serde(default = "default_true")]
    pub waf: bool,
    #[serde(default = "default_ws_message")]
    pub max_message_bytes: usize,
    /// Client messages per minute per connection; 0: unlimited.
    #[serde(default)]
    pub max_messages_per_minute: u32,
    #[serde(default = "default_true")]
    pub allow_binary: bool,
    /// How binary messages are judged when the WAF runs (`waf = true`).
    #[serde(default)]
    pub binary: BinaryMessages,
    /// Accept permessage-deflate (RFC 7692) from clients: their compressed
    /// messages are inflated (within `max_message_bytes` and
    /// `edge.max_decompression_ratio`) and inspected; the gateway never
    /// compresses what it sends. Off: the extension is declined and clients
    /// send uncompressed.
    #[serde(default = "default_true")]
    pub compression: bool,
}

/// How a site's binary WebSocket messages are judged. The opcode is the
/// client's claim, so a binary message that is valid UTF-8 is judged as
/// text either way.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BinaryMessages {
    /// Every binary message is judged as text, each invalid UTF-8 sequence
    /// read as U+FFFD (as browsers, Node, Java and Go decode them).
    #[default]
    Waf,
    /// A binary message that is not valid UTF-8 keeps the size, rate and
    /// decompression limits but is not run through the WAF rules (CRS is
    /// written for text and refuses random bytes).
    Limits,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GeoFiles {
    /// MaxMind GeoLite2/GeoIP2 Country or DB-IP Country Lite (.mmdb).
    pub country_database: Option<PathBuf>,
    /// MaxMind GeoLite2 ASN or DB-IP ASN Lite (.mmdb).
    pub asn_database: Option<PathBuf>,
}

/// Any combination of inline addresses, a local file and a URL feed.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpSetSource {
    #[serde(default)]
    pub addresses: Vec<String>,
    /// One address or CIDR per line; `#` and `;` start comments.
    pub file: Option<PathBuf>,
    /// Downloaded list in the same format (e.g. Spamhaus DROP), refreshed
    /// periodically and cached on disk.
    pub url: Option<String>,
    #[serde(default = "default_refresh")]
    pub refresh_secs: u64,
    /// Request headers for `url`.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// A bearer token for `url` (another deployment's intelligence export).
    pub bearer_token_file: Option<PathBuf>,
    /// What the set's addresses are (`tor_exit`, `scanner`), in the audit
    /// log; an entry's own `category` comes first.
    pub category: Option<String>,
    /// What was downloaded from `url` stops matching this long after the
    /// last successful download.
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AutoBan {
    /// Blocked requests from one address within `window_secs`...
    #[serde(default = "default_ban_threshold")]
    pub threshold: u64,
    #[serde(default = "default_ban_window")]
    pub window_secs: u64,
    /// ...ban it for this long.
    #[serde(default = "default_ban_secs")]
    pub ban_secs: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Skip the remaining rules and the WAF.
    Allow,
    Block,
    /// Record and continue.
    Log,
    RateLimit,
    /// Block and ban the address for `ban_secs`.
    Ban,
    /// Require a browser proof-of-work challenge.
    Challenge,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    pub action: ActionKind,
    /// All given conditions must hold; a list matches any of its entries.
    /// Without conditions the rule matches every request.
    #[serde(default)]
    pub when: Conditions,
    /// The rule does not apply when these conditions hold.
    pub unless: Option<Conditions>,
    /// Response status for block and ban (403) or rate_limit (429).
    pub status: Option<u16>,
    pub limit: Option<RateLimitConfig>,
    pub ban_secs: Option<u64>,
    /// Record what the rule would do without doing it.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// On average `requests` every `window_secs` (a token bucket).
    pub requests: u64,
    pub window_secs: u64,
    /// How many may come at once (the bucket's size); `requests` if unset.
    pub burst: Option<u64>,
    /// What a counter is kept per: any of ip, host, path, method, country,
    /// asn, header:<name>. Empty: one counter for all matching requests.
    #[serde(default = "default_limit_by")]
    pub by: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Conditions {
    /// Addresses or CIDRs.
    #[serde(default)]
    pub ip: Vec<String>,
    /// Names from `[ip_sets]`.
    #[serde(default)]
    pub ip_set: Vec<String>,
    /// ISO country codes (needs `[geo] country_database`).
    #[serde(default)]
    pub country: Vec<String>,
    /// Autonomous system numbers (needs an ASN database).
    #[serde(default)]
    pub asn: Vec<u32>,
    /// Hostnames; `*.example.com` matches subdomains.
    #[serde(default)]
    pub host: Vec<String>,
    /// Path prefixes (after percent-decoding and dot-segment removal).
    #[serde(default)]
    pub path: Vec<String>,
    pub path_regex: Option<String>,
    #[serde(default)]
    pub method: Vec<String>,
    pub user_agent: Option<String>,
    /// Header name to regex; the header must be present and match.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Regex over the raw query string.
    pub query: Option<String>,
    /// JA4 TLS client fingerprints.
    #[serde(default)]
    pub ja4: Vec<String>,
    /// The client is (true) or is not (false) a crawler verified through
    /// reverse and forward DNS.
    pub verified_bot: Option<bool>,
    /// The User-Agent claims to be a known search engine or operator's bot
    /// (verified or not).
    pub claimed_bot: Option<bool>,
    /// Verified crawlers by name (googlebot, bingbot, ...).
    #[serde(default)]
    pub bot: Vec<String>,
    /// The User-Agent claims to be a crawler of one of these categories
    /// (verified or not). `verified_bot` and `bot` then speak of it.
    #[serde(default)]
    pub bot_category: Vec<BotCategory>,
    /// DNS blocklist zones (e.g. zen.spamhaus.org); matches when listed in any.
    #[serde(default)]
    pub dnsbl: Vec<String>,
    /// The client is (true) or is not (false) the browser its User-Agent
    /// claims, by its TLS fingerprint, headers and HTTP/2 settings.
    pub client_mismatch: Option<bool>,
    /// HTTP/2 fingerprints (`SETTINGS|WINDOW_UPDATE`, as
    /// `1:65536;2:0;4:6291456;6:262144|15663105`).
    #[serde(default)]
    pub h2_fingerprint: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelConfig {
    /// Bearer token other deployments present (`GET /.wafi/intel`).
    pub export_token_file: PathBuf,
    /// Clients listed from this reputation score up.
    #[serde(default = "default_intel_score")]
    pub min_score: f64,
    /// Bans (clients and networks) listed too.
    #[serde(default = "default_true")]
    pub include_bans: bool,
}

/// `[intel]`, with its token read.
#[derive(Clone, Debug)]
pub struct IntelExport {
    pub token: String,
    pub min_score: f64,
    pub include_bans: bool,
}

fn default_intel_score() -> f64 {
    20.0
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientChecks {
    /// Signal the reputation (`client_mismatch`) and audit, once per client
    /// every ten minutes.
    #[serde(default = "default_true")]
    pub signal: bool,
}

fn default_refresh() -> u64 {
    86_400
}
fn default_ban_threshold() -> u64 {
    20
}
fn default_ban_window() -> u64 {
    60
}
fn default_ban_secs() -> u64 {
    3_600
}
fn default_true() -> bool {
    true
}
fn default_response_limit() -> usize {
    1024 * 1024
}
/// The bytes of a response body `response_leaks` scans unless
/// `response_leak_bytes` says otherwise.
pub const LEAK_WINDOW: usize = 64 * 1024;
/// What `response_leak_bytes` may be.
pub const LEAK_WINDOWS: std::ops::RangeInclusive<usize> = 4 * 1024..=1024 * 1024;
fn default_leak_window() -> usize {
    LEAK_WINDOW
}
fn default_response_types() -> Vec<String> {
    [
        "text/html",
        "text/plain",
        "application/json",
        "application/xml",
        "text/xml",
    ]
    .map(String::from)
    .to_vec()
}
fn default_ws_message() -> usize {
    1024 * 1024
}
fn default_limit_by() -> Vec<String> {
    vec!["ip".into()]
}

/// What the rules see of a request.
pub struct Facts<'a> {
    /// The site that serves the request; empty when none does.
    pub site: &'a str,
    pub ip: IpAddr,
    pub geo: &'a GeoInfo,
    pub host: &'a str,
    pub method: &'a str,
    /// Normalized with [`normalize_path`].
    pub path: &'a str,
    /// How the request's site compares paths: `path` conditions so.
    pub path_case: crate::paths::PathCase,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub ja4: Option<&'a str>,
    /// DNS answers (verified bots, blocklists), looked up on demand.
    pub lookups: &'a Lookups,
    /// Why the client is not the browser it claims (`client_checks`).
    pub mismatch: Option<&'a str>,
    /// The HTTP/2 fingerprint of the client's connection.
    pub h2: Option<&'a str>,
    /// Mirrored traffic (a tap site): no bans, counters or challenges.
    pub tap: bool,
}

impl Facts<'_> {
    pub fn user_agent(&self) -> Option<&str> {
        self.headers
            .get(wafi_http_types::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
    }
}

/// Percent-decode, use `/` for `\`, drop path parameters (`;...` in a
/// segment), collapse repeated slashes and resolve `.`/`..` segments, so
/// `/%61dmin`, `//admin`, `/x/../admin`, `/admin;x` and `/x/..;/admin` all
/// match a rule for `/admin`: Java servers (Tomcat, Jetty, Spring) route
/// `/public/..;/admin` to `/admin`, and a rule must see what they see.
pub fn normalize_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            decoded.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8_lossy(&decoded).replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();
    for segment in text.split('/') {
        let segment = segment.split(';').next().unwrap_or_default();
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut out = String::with_capacity(text.len());
    for s in &segments {
        out.push('/');
        out.push_str(s);
    }
    if out.is_empty() || (text.ends_with('/') && !segments.is_empty()) {
        out.push('/');
    }
    out
}

/// A named set: fixed addresses plus any URL feeds (updated in place).
#[derive(Clone, Default)]
pub struct IpMatcher {
    /// The `[ip_sets]` name (empty for a rule's own `ip` list).
    name: Arc<str>,
    category: Option<Arc<str>>,
    ttl_secs: Option<u64>,
    fixed: Arc<Entries>,
    feeds: Vec<Arc<Feed>>,
}

impl IpMatcher {
    /// A set of the given addresses, with no feeds.
    pub(crate) fn fixed(set: IpSet) -> Self {
        Self {
            fixed: Arc::new(set.into()),
            ..Self::default()
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.lookup(ip, |_| ()).is_some()
    }

    /// The category of the entry that holds `ip`, or else the set's.
    pub fn category(&self, ip: IpAddr) -> Option<String> {
        self.lookup(ip, |entry| {
            entry.or(self.category.as_deref()).map(str::to_string)
        })?
    }

    fn lookup<R>(&self, ip: IpAddr, with: impl Fn(Option<&str>) -> R) -> Option<R> {
        let now = now_secs();
        if let Some(category) = self.fixed.lookup(ip, now) {
            return Some(with(category));
        }
        self.feeds
            .iter()
            .find_map(|f| f.lookup(ip, self.ttl_secs, now, &with))
    }

    /// Everything in the set now (feeds as last downloaded, expired entries
    /// left out).
    pub fn snapshot(&self) -> IpSet {
        let now = now_secs();
        self.feeds.iter().fold(self.fixed.active(now), |set, feed| {
            set.union(&feed.active(self.ttl_secs, now))
        })
    }
}

enum HostPattern {
    Exact(String),
    Suffix(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitPart {
    Ip,
    Host,
    Path,
    Method,
    Country,
    Asn,
    Ja4,
    Header(HeaderName),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block {
        status: u16,
    },
    Log,
    RateLimit {
        rate: crate::ratelimit::Rate,
        by: Vec<LimitPart>,
        status: u16,
    },
    Ban {
        secs: u64,
        status: u16,
    },
    Challenge,
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Block { .. } => "block",
            Action::Log => "log",
            Action::RateLimit { .. } => "rate_limit",
            Action::Ban { .. } => "ban",
            Action::Challenge => "challenge",
        }
    }
}

#[derive(Default)]
struct Matcher {
    ip: Vec<IpMatcher>,
    country: HashSet<String>,
    asn: HashSet<u32>,
    host: Vec<HostPattern>,
    path: Vec<String>,
    path_regex: Option<Regex>,
    method: Vec<String>,
    user_agent: Option<Regex>,
    headers: Vec<(HeaderName, Regex)>,
    query: Option<Regex>,
    ja4: HashSet<String>,
    verified_bot: Option<bool>,
    claimed_bot: Option<bool>,
    bot: Vec<String>,
    bot_category: Vec<BotCategory>,
    dnsbl: Vec<String>,
    client_mismatch: Option<bool>,
    h2: HashSet<String>,
}

impl Matcher {
    fn needs_dns(&self) -> bool {
        self.verified_bot.is_some() || !self.bot.is_empty() || !self.dnsbl.is_empty()
    }

    async fn matches(&self, f: &Facts<'_>, bots: &[Bot]) -> bool {
        if !self.matches_local(f, bots) {
            return false;
        }
        if !self.needs_dns() {
            return true;
        }
        if self.verified_bot.is_some() || !self.bot.is_empty() {
            let mut verified = false;
            for bot in f
                .user_agent()
                .map_or_else(Vec::new, |ua| self.crawlers(bots, ua))
            {
                if f.lookups.checks.verify_bot(f.ip, bot).await {
                    verified = true;
                    break;
                }
            }
            if self.verified_bot.is_some_and(|want| want != verified)
                || (!self.bot.is_empty() && !verified)
            {
                return false;
            }
        }
        if !self.dnsbl.is_empty() {
            let mut listed = false;
            for zone in &self.dnsbl {
                if f.lookups.listed(f.ip, zone).await {
                    listed = true;
                    break;
                }
            }
            if !listed {
                return false;
            }
        }
        true
    }

    /// The crawlers the User-Agent claims to be that the bot conditions
    /// speak of.
    fn crawlers<'a>(&self, bots: &'a [Bot], ua: &str) -> Vec<&'a Bot> {
        let named = |b: &Bot| self.bot.is_empty() || self.bot.contains(&b.name);
        if !self.bot_category.is_empty() {
            return bots
                .iter()
                .filter(|b| b.in_category(&self.bot_category) && named(b) && b.claims(ua))
                .collect();
        }
        let mut out: Vec<&Bot> = super::bots::claimed(bots, ua)
            .into_iter()
            .filter(|b| named(b))
            .collect();
        // AI crawlers are only spoken of by name.
        out.extend(
            bots.iter()
                .filter(|b| !b.standard() && self.bot.contains(&b.name) && b.claims(ua)),
        );
        out
    }

    /// Conditions that need no network lookups.
    fn matches_local(&self, f: &Facts<'_>, bots: &[Bot]) -> bool {
        (self.ip.is_empty() || self.ip.iter().any(|s| s.contains(f.ip)))
            && (self.country.is_empty()
                || f.geo
                    .country
                    .as_ref()
                    .is_some_and(|c| self.country.contains(c)))
            && (self.asn.is_empty() || f.geo.asn.is_some_and(|a| self.asn.contains(&a)))
            && (self.host.is_empty()
                || self.host.iter().any(|p| match p {
                    HostPattern::Exact(h) => f.host == h,
                    HostPattern::Suffix(s) => f.host.ends_with(s.as_str()),
                }))
            && (self.path.is_empty()
                || self
                    .path
                    .iter()
                    .any(|p| f.path_case.starts_with(f.path, p.as_str())))
            && self.path_regex.as_ref().is_none_or(|r| r.is_match(f.path))
            && (self.method.is_empty()
                || self.method.iter().any(|m| m.eq_ignore_ascii_case(f.method)))
            && self.user_agent.as_ref().is_none_or(|r| {
                f.headers
                    .get(wafi_http_types::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ua| r.is_match(ua))
            })
            && self.headers.iter().all(|(name, r)| {
                f.headers
                    .get_all(name)
                    .iter()
                    .any(|v| v.to_str().is_ok_and(|v| r.is_match(v)))
            })
            && self.query.as_ref().is_none_or(|r| r.is_match(f.query))
            && (self.ja4.is_empty() || f.ja4.is_some_and(|j| self.ja4.contains(j)))
            && self
                .client_mismatch
                .is_none_or(|want| want == f.mismatch.is_some())
            && (self.h2.is_empty() || f.h2.is_some_and(|h| self.h2.contains(h)))
            && if self.bot_category.is_empty() {
                self.claimed_bot.is_none_or(|want| {
                    want == f
                        .user_agent()
                        .and_then(|ua| super::bots::claimed(bots, ua))
                        .is_some()
                })
            } else {
                // Any of them: naming a second crawler does not hide one.
                f.user_agent().is_some_and(|ua| {
                    bots.iter()
                        .any(|b| b.in_category(&self.bot_category) && b.claims(ua))
                })
            }
    }
}

pub struct Rule {
    pub name: String,
    pub action: Action,
    pub dry_run: bool,
    when: Matcher,
    unless: Option<Matcher>,
}

impl Rule {
    pub async fn matches(&self, facts: &Facts<'_>, bots: &[Bot]) -> bool {
        if !self.when.matches(facts, bots).await {
            return false;
        }
        match &self.unless {
            Some(unless) => !unless.matches(facts, bots).await,
            None => true,
        }
    }

    /// The rate-limit counter this request belongs to.
    pub fn limit_key(&self, f: &Facts<'_>) -> String {
        let Action::RateLimit { by, .. } = &self.action else {
            return self.name.clone();
        };
        let mut key = self.name.clone();
        for part in by {
            key.push('|');
            match part {
                LimitPart::Ip => key.push_str(&super::ipset::client_key(f.ip).to_string()),
                LimitPart::Host => key.push_str(f.host),
                // One counter for the spellings the site's upstreams serve
                // as one path.
                LimitPart::Path => match f.path_case {
                    crate::paths::PathCase::Sensitive => key.push_str(f.path),
                    crate::paths::PathCase::Insensitive => {
                        key.push_str(&f.path.to_ascii_lowercase())
                    }
                },
                LimitPart::Method => key.push_str(f.method),
                LimitPart::Country => key.push_str(f.geo.country.as_deref().unwrap_or("-")),
                LimitPart::Asn => key.push_str(&f.geo.asn.unwrap_or(0).to_string()),
                LimitPart::Ja4 => key.push_str(f.ja4.unwrap_or("-")),
                LimitPart::Header(name) => key.push_str(
                    f.headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map_or("-", |v| &v[..v.len().min(256)]),
                ),
            }
        }
        key
    }
}

#[derive(Default)]
pub struct Policy {
    pub rules: Vec<Rule>,
    pub auto_ban: Option<AutoBan>,
    pub geo: Geo,
    /// The WAF settings of each scope (`None`: requests no site takes),
    /// which the tuning makes presets of.
    pub waf: Vec<(Option<ScopeKey>, super::profiles::WafScope)>,
    /// `waf.mode` by scope ([`Policy::waf_mode`]).
    modes: HashMap<ScopeKey, Mode>,
    default_mode: Mode,
    /// Whether `waf.semantic.mode` is `off`, by scope
    /// ([`Policy::semantic_off`]).
    semantic_off: HashMap<ScopeKey, bool>,
    default_semantic_off: bool,
    /// The profile of each scope, for the audit log.
    profile_names: HashMap<ScopeKey, Arc<str>>,
    default_profile: Arc<str>,
    pub floor: super::profiles::Floor,
    /// `[limits]`.
    pub limits: super::profiles::Limits,
    /// The rules for the field kinds the sites' API contracts declare
    /// (`crate::api::kinds`), as the floor lets them apply.
    pub(crate) api_kind_rules: String,
    /// Files whose changes trigger a reload (policy, IP lists, databases).
    pub watched: Vec<PathBuf>,
    /// Feed URLs in use.
    pub feed_urls: HashSet<String>,
    /// `[ip_sets]` by name.
    pub ip_sets: BTreeMap<String, IpMatcher>,
    pub bots: Vec<Bot>,
    pub challenge: ChallengeConfig,
    /// Deep inspection and API protection by site name, for the sites
    /// that have either.
    pub sites: HashMap<String, Arc<SitePolicy>>,
    /// Deep inspection of the routes inspected otherwise than their site.
    pub routes: HashMap<ScopeKey, Arc<SitePolicy>>,
    /// `client_scripts` of the scopes that have it on (#79).
    pub client_scripts: HashMap<ScopeKey, Arc<super::client_scripts::Compiled>>,
    pub antivirus: Option<AntivirusConfig>,
    pub reputation: Option<super::reputation::ReputationPolicy>,
    pub ja4_deny: HashSet<String>,
    pub under_attack: super::under_attack::UnderAttackConfig,
    pub behavior: Vec<super::behavior::Detector>,
    /// Signal client mismatches (`[client_checks]`).
    pub client_checks: Option<ClientChecks>,
    /// Requests' consistency is checked (signalled, or a rule asks).
    pub checks_clients: bool,
    /// A rule asks for HTTP/2 fingerprints.
    pub uses_h2: bool,
    pub intel: Option<IntelExport>,
    /// Login endpoints by site (`[[sites.<name>.logins]]`).
    pub logins: super::logins::Logins,
    /// Compiled sections of extension modules, by section name.
    pub parts: HashMap<String, crate::ext::PolicyPart>,
    /// Compiled capabilities of modules (`llm`) by scope, for the scopes a
    /// module serves; `None` for requests no site takes.
    scoped_parts: HashMap<String, ScopedParts>,
}

#[derive(Default)]
struct ScopedParts {
    by_scope: HashMap<ScopeKey, crate::ext::PolicyPart>,
    default: Option<crate::ext::PolicyPart>,
}

pub struct SitePolicy {
    pub inspect_responses: bool,
    /// `response_leaks`; `off` costs nothing.
    pub response_leaks: Mode,
    pub response_leak_bytes: usize,
    pub response_limit_bytes: usize,
    pub response_types: Vec<String>,
    pub scan_uploads: bool,
    pub websocket: Option<WebSocketInspection>,
    /// API protection (`api`, its mode not `off`). Kept across reloads
    /// that leave the site's `api` and the files it names unchanged
    /// (inventory, BOLA trackers, runtime contract edits); rebuilt
    /// otherwise ([`Policy::compile_with_trusted_feeds`]).
    pub api: Option<Arc<crate::api::SiteApi>>,
}

impl SitePolicy {
    /// Whether responses of this content type are inspected.
    pub fn inspects(&self, content_type: Option<&str>) -> bool {
        if !self.inspect_responses {
            return false;
        }
        // RFC 9110 §5.3 allows proxies/HTTP2 to fold multiple `Content-Type`
        // headers into one comma-separated value (e.g. `image/png, text/html`);
        // treat any unquoted comma as an ambiguous multi-value Content-Type.
        if content_type.is_some_and(has_unquoted_comma) {
            return true;
        }
        let media = content_type
            .and_then(|c| c.split(';').next())
            .map(|c| c.trim().to_ascii_lowercase())
            .unwrap_or_default();
        self.response_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&media))
    }

    /// Whether a response with `headers` should be inspected: checks every
    /// `Content-Type` header value and treats duplicate, comma-folded, or
    /// non-UTF-8 `Content-Type` headers as inspectable when response inspection
    /// is on.
    pub fn inspects_headers(&self, headers: &wafi_http_types::HeaderMap) -> bool {
        if !self.inspect_responses {
            return false;
        }
        let mut cts = headers
            .get_all(wafi_http_types::header::CONTENT_TYPE)
            .iter();
        let Some(first) = cts.next() else {
            return self.inspects(None);
        };
        let mut matched = first.to_str().map_or(true, |s| self.inspects(Some(s)));
        let mut duplicate = false;
        for next in cts {
            duplicate = true;
            if next.to_str().map_or(true, |s| self.inspects(Some(s))) {
                matched = true;
            }
        }
        matched || duplicate
    }
}

fn has_unquoted_comma(value: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for b in value.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return true,
            _ => {}
        }
    }
    false
}

fn regex(field: &str, rule: &str, pattern: &str) -> anyhow::Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .with_context(|| format!("rule {rule}: invalid {field} regex"))
}

/// Host-trusted local filesystem paths (scoped strictly by role), secret-bearing
/// feeds, and endpoints loaded from the local on-disk `policy_file`. Remote HTTP
/// policy submissions (`POST /admin/v1/security/policy/validate` and
/// `POST /admin/v1/security/policy`) may keep these unchanged in their original
/// role, but cannot introduce new local filesystem paths, reuse a path across
/// roles (e.g. `intel.export_token_file` as an `ip_sets.*.file`), redirect
/// `bearer_token_file` to a different URL, mutate `antivirus.clamd`, or alter
/// extension endpoints/credential files.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TrustedPolicyRefs {
    #[serde(default)]
    pub ip_set_files: HashSet<PathBuf>,
    #[serde(default)]
    pub geo_country_db: Option<PathBuf>,
    #[serde(default)]
    pub geo_asn_db: Option<PathBuf>,
    /// `sites.*.api.openapi`.
    #[serde(default)]
    pub api_openapi_files: HashSet<PathBuf>,
    /// `sites.*.api.grpc.descriptor_set`.
    #[serde(default)]
    pub api_descriptor_sets: HashSet<PathBuf>,
    #[serde(default)]
    pub intel_export_token_file: Option<PathBuf>,
    #[serde(default)]
    pub bearer_token_feeds: HashSet<(String, PathBuf)>,
    #[serde(default)]
    pub feed_urls: HashSet<String>,
    #[serde(default)]
    pub antivirus_clamd: Option<String>,
    #[serde(default)]
    pub ext_sensitive: BTreeMap<String, toml::Value>,
}

fn collect_ext_sensitive(
    prefix: &str,
    value: &toml::Value,
    out: &mut BTreeMap<String, toml::Value>,
) {
    match value {
        toml::Value::Table(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if matches!(
                    k.as_str(),
                    "endpoint" | "auth" | "model_dir" | "url" | "clamd"
                ) || k.ends_with("_file")
                    || k.ends_with("_dir")
                    || k.ends_with("_path")
                    || k.ends_with("_database")
                {
                    out.insert(path, v.clone());
                } else {
                    collect_ext_sensitive(&path, v, out);
                }
            }
        }
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_ext_sensitive(&format!("{prefix}[{idx}]"), item, out);
            }
        }
        _ => {}
    }
}

impl PolicyFile {
    /// Every profile and attachment, with where it is written.
    pub fn layers(&self) -> Vec<(String, super::profiles::Layer)> {
        let mut out: Vec<(String, super::profiles::Layer)> = self
            .profiles
            .iter()
            .map(|(name, layer)| (format!("profiles.{name}"), layer.clone()))
            .collect();
        out.push(("defaults".into(), self.defaults.clone()));
        for (site, attachment) in &self.sites {
            out.push((format!("sites.{site}"), attachment.layer()));
            for (path, route) in &attachment.routes {
                out.push((format!("sites.{site}.routes.{path:?}"), route.clone()));
            }
        }
        out
    }

    /// The files of the API protections of every profile and attachment:
    /// where, the OpenAPI description, the gRPC descriptor set.
    fn api_files(&self) -> Vec<(String, Option<PathBuf>, Option<PathBuf>)> {
        let path = |v: Option<&toml::Value>| v.and_then(toml::Value::as_str).map(PathBuf::from);
        self.layers()
            .into_iter()
            .filter_map(|(at, layer)| {
                let api = layer.api?;
                Some((
                    at,
                    path(api.get("openapi")),
                    path(api.get("grpc").and_then(|g| g.get("descriptor_set"))),
                ))
            })
            .collect()
    }

    /// Extension sections and the module capabilities of every profile
    /// and attachment (`llm`), by where they are written.
    fn ext_values(&self) -> Vec<(String, toml::Value)> {
        let mut out: Vec<(String, toml::Value)> = self
            .ext
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (at, layer) in self.layers() {
            if let Some(llm) = layer.llm {
                out.push((format!("{at}.llm"), toml::Value::Table(llm)));
            }
        }
        out
    }

    /// Extract the set of host-trusted local file references, secret-bearing
    /// feeds, and sensitive endpoints from a policy loaded from local disk.
    pub fn extract_trusted_refs(&self) -> TrustedPolicyRefs {
        let mut refs = TrustedPolicyRefs::default();
        for source in self.ip_sets.values() {
            if let Some(p) = &source.file {
                refs.ip_set_files.insert(p.clone());
            }
            if let Some(url) = &source.url {
                refs.feed_urls.insert(url.clone());
                if let Some(tok) = &source.bearer_token_file {
                    refs.bearer_token_feeds.insert((url.clone(), tok.clone()));
                }
            }
        }
        refs.geo_country_db = self.geo.country_database.clone();
        refs.geo_asn_db = self.geo.asn_database.clone();
        for (_, openapi, descriptor_set) in self.api_files() {
            refs.api_openapi_files.extend(openapi);
            refs.api_descriptor_sets.extend(descriptor_set);
        }
        refs.intel_export_token_file = self.intel.as_ref().map(|i| i.export_token_file.clone());
        if let Some(av) = &self.antivirus {
            refs.antivirus_clamd = Some(av.clamd.clone());
        }
        for (section, value) in self.ext_values() {
            collect_ext_sensitive(&section, &value, &mut refs.ext_sensitive);
        }
        refs
    }

    /// Verify that a policy submitted over the HTTP admin API does not
    /// introduce arbitrary host filesystem paths, swap paths across roles,
    /// redirect secret token files to new URLs, target private/internal SSRF
    /// destinations, or alter host-only sockets/endpoints.
    pub fn validate_remote_submission(&self, trusted: &TrustedPolicyRefs) -> anyhow::Result<()> {
        for (name, source) in &self.ip_sets {
            if let Some(path) = &source.file {
                ensure!(
                    trusted.ip_set_files.contains(path),
                    "ip_sets.{name}.file cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
            if let Some(tok) = &source.bearer_token_file {
                let url = source.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("ip_sets.{name}.bearer_token_file requires a trusted url")
                })?;
                ensure!(
                    trusted
                        .bearer_token_feeds
                        .contains(&(url.to_string(), tok.clone())),
                    "ip_sets.{name}.bearer_token_file cannot reference a new file or redirect to a different url via HTTP policy API"
                );
            }
            if let Some(url) = &source.url
                && !trusted.feed_urls.contains(url)
            {
                super::feeds::validate_public_feed_url(url)
                    .with_context(|| format!("ip_sets.{name}.url"))?;
            }
        }
        if let Some(path) = &self.geo.country_database {
            ensure!(
                trusted.geo_country_db.as_ref() == Some(path),
                "geo.country_database cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        if let Some(path) = &self.geo.asn_database {
            ensure!(
                trusted.geo_asn_db.as_ref() == Some(path),
                "geo.asn_database cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        for (at, openapi, descriptor_set) in self.api_files() {
            if let Some(path) = &openapi {
                ensure!(
                    trusted.api_openapi_files.contains(path),
                    "{at}.api.openapi cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
            if let Some(path) = &descriptor_set {
                ensure!(
                    trusted.api_descriptor_sets.contains(path),
                    "{at}.api.grpc.descriptor_set cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
        }
        if let Some(intel) = &self.intel {
            ensure!(
                trusted.intel_export_token_file.as_ref() == Some(&intel.export_token_file),
                "intel.export_token_file cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        if let Some(av) = &self.antivirus {
            ensure!(
                trusted.antivirus_clamd.as_deref() == Some(av.clamd.as_str()),
                "antivirus.clamd cannot introduce or change local socket/TCP endpoints via HTTP policy API"
            );
        }
        let mut incoming_ext = BTreeMap::new();
        for (section, value) in self.ext_values() {
            collect_ext_sensitive(&section, &value, &mut incoming_ext);
        }
        for (key, value) in &incoming_ext {
            ensure!(
                trusted.ext_sensitive.get(key) == Some(value),
                "extension field `{key}` cannot introduce or change local files/endpoints via HTTP policy API"
            );
        }
        Ok(())
    }
}

impl Policy {
    /// Whether the site's responses are inspected (`inspect_responses`).
    pub fn inspects_responses(&self, site: &str) -> bool {
        self.sites.get(site).is_some_and(|s| s.inspect_responses)
    }

    /// Whether any site or route has deep inspection or API protection.
    #[inline]
    pub fn inspects_any(&self) -> bool {
        !self.sites.is_empty() || !self.routes.is_empty()
    }

    /// The deep inspection (and API protection) of a scope: its route's
    /// when it is inspected otherwise, else its site's.
    #[inline]
    pub fn inspection(&self, scope: &ScopeKey) -> Option<&Arc<SitePolicy>> {
        if scope.route.is_some()
            && !self.routes.is_empty()
            && let Some(route) = self.routes.get(scope)
        {
            return Some(route);
        }
        self.sites.get(&*scope.site)
    }

    /// The scope's `client_scripts` settings, when on.
    #[inline]
    pub fn client_scripts(
        &self,
        scope: &ScopeKey,
    ) -> Option<&Arc<super::client_scripts::Compiled>> {
        if self.client_scripts.is_empty() {
            return None;
        }
        self.client_scripts.get(scope)
    }

    /// Whether any scope of the site has `client_scripts` on (its report
    /// endpoint answers).
    pub fn client_scripts_on(&self, site: &str) -> bool {
        self.client_scripts.keys().any(|k| &*k.site == site)
    }

    /// The site's API protection (`[sites.<name>] api`), by site name.
    #[inline]
    pub fn api(&self, site: &str) -> Option<&Arc<crate::api::SiteApi>> {
        if self.sites.is_empty() {
            return None;
        }
        self.sites.get(site)?.api.as_ref()
    }

    /// `event` with the category of the address list by which its rule
    /// matched `ip` (`ip_set=partner category=botnet_c2`), when the event is
    /// a rule's and the list names one.
    pub(crate) fn with_category(&self, event: SecurityEvent, ip: IpAddr) -> SecurityEvent {
        let rule = match (event.source.as_str(), event.rule.as_deref()) {
            ("rule", Some(name)) => self.rules.iter().find(|r| r.name == name),
            _ => None,
        };
        let detail = rule.and_then(|rule| {
            rule.when.ip.iter().find_map(|set| {
                let category = set.category(ip)?;
                Some(format!("ip_set={} category={category}", set.name))
            })
        });
        match detail {
            Some(detail) => event.detail(detail),
            None => event,
        }
    }

    /// The WAF's mode for a scope (`waf.mode`; `None`: requests no site
    /// takes). Each capability's own mode (`waf.crs.mode`,
    /// `waf.semantic.mode`) is in its preset's rules.
    #[inline]
    pub fn waf_mode(&self, scope: Option<&ScopeKey>) -> Mode {
        if self.modes.is_empty() {
            return self.default_mode;
        }
        *super::profiles::lookup(&self.modes, &self.default_mode, scope)
    }

    /// Whether a scope leaves the semantic rules out (`waf.semantic.mode`
    /// `off`), whether or not gateway.toml loads them.
    #[inline]
    pub fn semantic_off(&self, scope: Option<&ScopeKey>) -> bool {
        if self.semantic_off.is_empty() {
            return self.default_semantic_off;
        }
        *super::profiles::lookup(&self.semantic_off, &self.default_semantic_off, scope)
    }

    /// The profile of a scope: the one its most specific attachment names,
    /// else the built-in one of its kind.
    pub fn profile_of(&self, scope: Option<&ScopeKey>) -> &Arc<str> {
        super::profiles::lookup(&self.profile_names, &self.default_profile, scope)
    }

    /// Parse a policy file. Sections of installed modules are set aside
    /// for them; any other unknown section is an error.
    pub fn parse(text: &str) -> anyhow::Result<PolicyFile> {
        use serde::Deserialize;
        let with_input = |mut e: toml::de::Error| {
            e.set_input(Some(text));
            anyhow::anyhow!("{e}")
        };
        let mut root = toml::de::DeTable::parse(text).map_err(with_input)?;
        let mut ext = BTreeMap::new();
        for module in crate::ext::modules() {
            for name in module.policy_sections() {
                if CAPABILITIES.contains(name) {
                    continue;
                }
                if let Some(value) = root.get_mut().remove(*name) {
                    let value = toml::Value::deserialize(toml::de::ValueDeserializer::from(value))
                        .map_err(with_input)?;
                    ext.insert(name.to_string(), value);
                }
            }
        }
        let mut file =
            PolicyFile::deserialize(toml::de::Deserializer::from(root)).map_err(with_input)?;
        file.ext = ext;
        Ok(file)
    }

    /// A module's compiled section; for a module's capability (`llm`), the
    /// one of requests no site takes, else of some scope ([`Self::part_for`]).
    pub fn part<T: std::any::Any + Send + Sync>(&self, name: &str) -> Option<Arc<T>> {
        let part = self.parts.get(name).or_else(|| {
            let scoped = self.scoped_parts.get(name)?;
            scoped
                .default
                .as_ref()
                .or_else(|| scoped.by_scope.values().next())
        })?;
        part.clone().downcast::<T>().ok()
    }

    /// A module's capability (`llm`) as a scope has it.
    pub fn part_for<T: std::any::Any + Send + Sync>(
        &self,
        name: &str,
        scope: Option<&ScopeKey>,
    ) -> Option<Arc<T>> {
        let scoped = self.scoped_parts.get(name)?;
        let part = match scope {
            Some(scope) => scoped
                .by_scope
                .get(scope)
                .or_else(|| {
                    scope
                        .route
                        .as_ref()
                        .and_then(|_| scoped.by_scope.get(&ScopeKey::site(scope.site.clone())))
                })
                .or(scoped.default.as_ref()),
            None => scoped.default.as_ref(),
        }?;
        part.clone().downcast::<T>().ok()
    }

    /// The distinct compiled capabilities of a module (`llm`).
    pub fn parts_of(&self, name: &str) -> Vec<crate::ext::PolicyPart> {
        let mut out: Vec<crate::ext::PolicyPart> = Vec::new();
        if let Some(scoped) = self.scoped_parts.get(name) {
            for part in scoped.default.iter().chain(scoped.by_scope.values()) {
                if !out.iter().any(|p| Arc::ptr_eq(p, part)) {
                    out.push(part.clone());
                }
            }
        }
        out
    }

    /// Compile a policy. Reads IP list files and geo databases; feeds are
    /// registered with `feeds` (their content arrives asynchronously).
    pub fn compile(
        file: PolicyFile,
        feeds: &Feeds,
        config: &crate::config::Config,
    ) -> anyhow::Result<Self> {
        Self::compile_with_trusted_feeds(file, feeds, config, None, None)
    }

    /// Compile a policy while enforcing SSRF-hardened `public_only` fetching on
    /// any feed URL not listed in `trusted_feed_urls`. A site's API protection
    /// is taken over from `previous` (the policy in force) when its `api` and
    /// the files it names are unchanged, so its runtime state survives.
    pub fn compile_with_trusted_feeds(
        file: PolicyFile,
        feeds: &Feeds,
        config: &crate::config::Config,
        trusted_feed_urls: Option<&HashSet<String>>,
        previous: Option<&Policy>,
    ) -> anyhow::Result<Self> {
        // Each table is split into shards (eight a core): with only a few
        // keys in each, a busy key goes when a new one lands beside it.
        ensure!(
            file.limits.counter_keys >= 65_536,
            "limits.counter_keys must be at least 65536"
        );
        let mut watched = Vec::new();
        // The export token file is watched: a rotated token reloads.
        let file_intel_path = file.intel.as_ref().map(|i| i.export_token_file.clone());
        let mut feed_urls = HashSet::new();
        let mut sets: BTreeMap<String, IpMatcher> = BTreeMap::new();
        for (name, source) in &file.ip_sets {
            let addresses = IpSet::parse(source.addresses.iter().map(String::as_str))
                .with_context(|| format!("ip_sets.{name}"))?;
            let mut fixed = Entries::default();
            if let Some(category) = &source.category {
                super::feeds::check_category(category)
                    .with_context(|| format!("ip_sets.{name}: category"))?;
            }
            if let Some(ttl) = source.ttl_secs {
                ensure!(
                    source.url.is_some() && ttl >= source.refresh_secs,
                    "ip_sets.{name}: ttl_secs needs a url and at least refresh_secs"
                );
            }
            if let Some(path) = &source.file {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("ip_sets.{name}: reading {}", path.display()))?;
                fixed = Entries::parse_text(&text)
                    .with_context(|| format!("ip_sets.{name}: {}", path.display()))?;
                watched.push(path.clone());
            }
            let fixed = fixed.with(&addresses);
            let mut set_feeds = Vec::new();
            if let Some(url) = &source.url {
                ensure!(
                    url.starts_with("https://") || url.starts_with("http://"),
                    "ip_sets.{name}: url must be http(s)"
                );
                ensure!(
                    source.refresh_secs >= 60,
                    "ip_sets.{name}: refresh_secs must be at least 60"
                );
                let mut headers: Vec<(String, String)> = source
                    .headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if let Some(file) = &source.bearer_token_file {
                    let token = wafi_common::util::read_secret(file)
                        .with_context(|| format!("ip_sets.{name}: bearer_token_file"))?;
                    headers.push(("authorization".into(), format!("Bearer {token}")));
                }
                let public_only = trusted_feed_urls.is_some_and(|trusted| !trusted.contains(url));
                set_feeds.push(feeds.register_with_policy(
                    url,
                    source.refresh_secs,
                    headers,
                    public_only,
                ));
                feed_urls.insert(url.clone());
            }
            ensure!(
                !fixed.is_empty() || !set_feeds.is_empty() || source.file.is_some(),
                "ip_sets.{name} has no addresses, file or url"
            );
            sets.insert(
                name.clone(),
                IpMatcher {
                    name: name.as_str().into(),
                    category: source.category.as_deref().map(Into::into),
                    ttl_secs: source.ttl_secs,
                    fixed: Arc::new(fixed),
                    feeds: set_feeds,
                },
            );
        }

        let geo = Geo::open(
            file.geo.country_database.as_deref(),
            file.geo.asn_database.as_deref(),
        )?;
        watched.extend(file.geo.country_database.iter().cloned());
        watched.extend(file.geo.asn_database.iter().cloned());

        let bots = compile_bots(&file.bots, &sets)?;
        let compile_matcher = |rule: &str, c: &Conditions| -> anyhow::Result<Matcher> {
            let mut m = Matcher::default();
            if !c.ip.is_empty() {
                let set = IpSet::parse(c.ip.iter().map(String::as_str))
                    .with_context(|| format!("rule {rule}: ip"))?;
                m.ip.push(IpMatcher::fixed(set));
            }
            for name in &c.ip_set {
                match sets.get(name) {
                    Some(set) => m.ip.push(set.clone()),
                    None => bail!("rule {rule}: unknown ip_set {name}"),
                }
            }
            if !c.country.is_empty() {
                ensure!(
                    file.geo.country_database.is_some(),
                    "rule {rule} uses country but [geo] country_database is not set"
                );
                m.country = c.country.iter().map(|s| s.to_ascii_uppercase()).collect();
            }
            if !c.asn.is_empty() {
                ensure!(
                    file.geo.asn_database.is_some() || file.geo.country_database.is_some(),
                    "rule {rule} uses asn but no geo database is set"
                );
                m.asn = c.asn.iter().copied().collect();
            }
            for host in &c.host {
                let host = host.to_ascii_lowercase();
                m.host.push(match host.strip_prefix('*') {
                    Some(suffix) => {
                        ensure!(
                            suffix.starts_with('.'),
                            "rule {rule}: host wildcards look like *.example.com"
                        );
                        HostPattern::Suffix(suffix.to_string())
                    }
                    None => HostPattern::Exact(host),
                });
            }
            for path in &c.path {
                ensure!(
                    path.starts_with('/'),
                    "rule {rule}: path {path} must start with /"
                );
                m.path.push(path.clone());
            }
            m.path_regex = c
                .path_regex
                .as_deref()
                .map(|p| regex("path_regex", rule, p))
                .transpose()?;
            m.method = c.method.clone();
            m.user_agent = c
                .user_agent
                .as_deref()
                .map(|p| regex("user_agent", rule, p))
                .transpose()?;
            for (name, pattern) in &c.headers {
                let header = HeaderName::try_from(name.to_ascii_lowercase())
                    .with_context(|| format!("rule {rule}: invalid header name {name}"))?;
                m.headers.push((header, regex("header", rule, pattern)?));
            }
            m.query = c
                .query
                .as_deref()
                .map(|p| regex("query", rule, p))
                .transpose()?;
            for fp in &c.ja4 {
                ensure!(
                    fp.len() == 36 && fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                    "rule {rule}: {fp:?} is not a JA4 fingerprint"
                );
                m.ja4.insert(fp.to_ascii_lowercase());
            }
            m.verified_bot = c.verified_bot;
            m.claimed_bot = c.claimed_bot;
            m.client_mismatch = c.client_mismatch;
            m.h2 = c.h2_fingerprint.iter().cloned().collect();
            for name in &c.bot {
                ensure!(
                    bots.iter().any(|b| &b.name == name),
                    "rule {rule}: unknown bot {name}"
                );
                ensure!(
                    bots.iter().any(|b| &b.name == name && b.verifiable()),
                    "rule {rule}: bot {name} cannot be verified: give it an ip_set, or match it by bot_category"
                );
            }
            m.bot = c.bot.clone();
            ensure!(
                c.bot_category.is_empty() || c.claimed_bot != Some(false),
                "rule {rule}: bot_category needs a claim; claimed_bot = false never matches with it"
            );
            m.bot_category = c.bot_category.clone();
            for zone in &c.dnsbl {
                ensure!(
                    zone.contains('.')
                        && zone
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-'),
                    "rule {rule}: {zone:?} is not a DNS zone"
                );
            }
            m.dnsbl = c.dnsbl.iter().map(|z| z.to_ascii_lowercase()).collect();
            Ok(m)
        };

        let mut names = HashSet::new();
        let mut rules = Vec::new();
        for rule in &file.rules {
            let name = rule.name.as_str();
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
                "rule names use letters, digits, - _ . ({name:?})"
            );
            ensure!(names.insert(name), "duplicate rule name {name}");
            if let Some(status) = rule.status {
                ensure!(
                    (400..=599).contains(&status),
                    "rule {name}: status must be 4xx or 5xx"
                );
            }
            let action = match rule.action {
                ActionKind::Allow => Action::Allow,
                ActionKind::Log => Action::Log,
                ActionKind::Challenge => Action::Challenge,
                ActionKind::Block => Action::Block {
                    status: rule.status.unwrap_or(403),
                },
                ActionKind::Ban => Action::Ban {
                    secs: rule.ban_secs.unwrap_or(default_ban_secs()),
                    status: rule.status.unwrap_or(403),
                },
                ActionKind::RateLimit => {
                    let Some(limit) = &rule.limit else {
                        bail!("rule {name}: rate_limit needs limit = {{ requests, window_secs }}");
                    };
                    ensure!(
                        limit.requests >= 1 && limit.window_secs >= 1 && limit.burst != Some(0),
                        "rule {name}: limit must be positive"
                    );
                    let by = limit
                        .by
                        .iter()
                        .map(|part| {
                            Ok(match part.as_str() {
                                "ip" => LimitPart::Ip,
                                "host" => LimitPart::Host,
                                "path" => LimitPart::Path,
                                "method" => LimitPart::Method,
                                "country" => LimitPart::Country,
                                "asn" => LimitPart::Asn,
                                "ja4" => LimitPart::Ja4,
                                other => match other.strip_prefix("header:") {
                                    Some(h) => LimitPart::Header(
                                        HeaderName::try_from(h.to_ascii_lowercase()).with_context(
                                            || format!("rule {name}: bad header in by"),
                                        )?,
                                    ),
                                    None => bail!("rule {name}: unknown limit key {other}"),
                                },
                            })
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    Action::RateLimit {
                        rate: crate::ratelimit::Rate {
                            requests: limit.requests,
                            window_secs: limit.window_secs,
                            burst: limit.burst.unwrap_or(limit.requests),
                        },
                        by,
                        status: rule.status.unwrap_or(429),
                    }
                }
            };
            ensure!(
                rule.limit.is_none() || matches!(action, Action::RateLimit { .. }),
                "rule {name}: limit only applies to rate_limit"
            );
            rules.push(Rule {
                name: name.to_string(),
                action,
                dry_run: rule.dry_run,
                when: compile_matcher(name, &rule.when)?,
                unless: rule
                    .unless
                    .as_ref()
                    .map(|u| compile_matcher(name, u))
                    .transpose()?,
            });
        }

        if let Some(ban) = &file.auto_ban {
            ensure!(
                ban.threshold >= 1 && ban.window_secs >= 1 && ban.ban_secs >= 1,
                "auto_ban values must be positive"
            );
        }

        // Profiles and attachments: every scope of the configuration
        // resolved, the floor checked (refused otherwise, the policy in
        // force staying).
        let resolved = super::profiles::resolve(
            &super::profiles::Attachments {
                profiles: &file.profiles,
                defaults: &file.defaults,
                sites: &file.sites,
                floor: &file.floor,
                limits: &file.limits,
            },
            config,
        )?;
        let mut sites = HashMap::new();
        let mut routes = HashMap::new();
        let mut modes = HashMap::new();
        let mut profile_names = HashMap::new();
        let mut default_mode = Mode::Detect;
        let mut semantic_off = HashMap::new();
        let mut default_semantic_off = false;
        let mut default_profile: Arc<str> = Arc::from("web");
        let mut waf = Vec::with_capacity(resolved.len());
        let mut client_scripts = HashMap::new();
        // Scopes with the same inspection share one.
        let mut site_apis: HashMap<String, Option<Arc<crate::api::SiteApi>>> = HashMap::new();
        for r in &resolved {
            waf.push((r.scope.clone(), r.waf.clone()));
            let Some(scope) = &r.scope else {
                default_mode = r.waf.profile.mode;
                default_semantic_off = !r.waf.profile.semantic.is_on();
                default_profile = Arc::from(r.profile.as_str());
                continue;
            };
            modes.insert(scope.clone(), r.waf.profile.mode);
            semantic_off.insert(scope.clone(), !r.waf.profile.semantic.is_on());
            profile_names.insert(scope.clone(), Arc::from(r.profile.as_str()));
            let at = r.describe();
            if let Some(settings) = &r.client_scripts
                && let Some(compiled) = settings.compile().with_context(|| at.clone())?
            {
                if let Some(name) = compiled
                    .threat_lists
                    .iter()
                    .find(|n| !sets.contains_key(*n))
                {
                    bail!("{at}: client_scripts.threat_lists: unknown ip_set {name}");
                }
                client_scripts.insert(scope.clone(), Arc::new(compiled));
            }
            let site = config.sites.iter().find(|s| s.name == *scope.site);
            if scope.route.is_none() {
                let api = match &r.api {
                    Some(api) => {
                        ensure!(
                            site.is_some_and(|s| s.grpc) || api.grpc.is_none(),
                            "{at}: api.grpc needs the site's grpc = true (it forwards no gRPC calls)"
                        );
                        watched.extend(api.files().map(Path::to_path_buf));
                        api.mode
                            .is_on()
                            .then(|| {
                                crate::api::SiteApi::reuse_or_build(
                                    api,
                                    crate::api::persist_path(
                                        config.security.state_dir.as_deref(),
                                        &scope.site,
                                    ),
                                    crate::api::state_path(
                                        config.security.state_dir.as_deref(),
                                        &scope.site,
                                    ),
                                    previous.and_then(|p| p.api(&scope.site)),
                                )
                            })
                            .transpose()
                            .with_context(|| format!("{at}: api"))?
                    }
                    None => None,
                };
                site_apis.insert(scope.site.to_string(), api);
            }
            let Some(inspection) = &r.inspection else {
                continue;
            };
            ensure!(
                !inspection.scan_uploads || file.antivirus.is_some(),
                "{at}: scan_uploads needs [antivirus]"
            );
            ensure!(
                inspection.response_limit_bytes >= 1024,
                "{at}: response_limit_bytes is too small"
            );
            ensure!(
                LEAK_WINDOWS.contains(&inspection.response_leak_bytes),
                "{at}: response_leak_bytes must be from {} to {}",
                LEAK_WINDOWS.start(),
                LEAK_WINDOWS.end()
            );
            if let Some(ws) = &inspection.websocket {
                ensure!(
                    ws.binary == BinaryMessages::Waf || (ws.waf && ws.allow_binary),
                    "{at}: websocket.binary = \"limits\" needs waf = true and allow_binary = true"
                );
            }
        }
        // The field kinds the contracts declare (#196), which the built-in
        // rules then judge those fields by. A contract edited without a
        // reload keeps the rules of the fields it declared before.
        let api_kind_rules = if config.waf.as_ref().is_some_and(|w| w.semantic) {
            let specs: Vec<_> = site_apis
                .values()
                .flatten()
                .filter_map(|api| api.current_spec())
                .collect();
            crate::api::kinds::seclang(
                specs
                    .iter()
                    .flat_map(|spec| spec.every_operation())
                    .map(|op| (op.kinds_key.as_str(), &op.kinds[..])),
                file.floor.relaxes_api_kinds(),
            )?
        } else {
            String::new()
        };
        // A site's entry: its inspection and API protection, where either
        // is on; a route's, where it is inspected otherwise than its site.
        let entry = |r: &super::profiles::Resolved, api: Option<Arc<crate::api::SiteApi>>| {
            let i = r.inspection.clone().unwrap_or_default();
            SitePolicy {
                inspect_responses: i.inspect_responses,
                response_leaks: i.response_leaks.unwrap_or(Mode::Off),
                response_leak_bytes: i.response_leak_bytes,
                response_limit_bytes: i.response_limit_bytes,
                response_types: i.response_types,
                scan_uploads: i.scan_uploads,
                websocket: i.websocket,
                api,
            }
        };
        for r in &resolved {
            let Some(scope) = &r.scope else { continue };
            let api = site_apis.get(&*scope.site).cloned().flatten();
            let on = r.inspection.as_ref().is_some_and(SiteInspection::is_on);
            if scope.route.is_none() {
                if on || api.is_some() {
                    sites.insert(scope.site.to_string(), Arc::new(entry(r, api)));
                }
                continue;
            }
            let site = resolved.iter().find(|s| {
                s.scope
                    .as_ref()
                    .is_some_and(|s| s.site == scope.site && s.route.is_none())
            });
            let site_on = site
                .and_then(|s| s.inspection.as_ref())
                .is_some_and(SiteInspection::is_on);
            if site.is_none_or(|s| s.inspection != r.inspection) && (on || site_on) {
                routes.insert(scope.clone(), Arc::new(entry(r, api)));
            }
        }

        // A module's capability (`llm`), compiled once per distinct
        // setting, for the scopes the module serves.
        let mut scoped_parts: HashMap<String, ScopedParts> = HashMap::new();
        for module in crate::ext::modules() {
            for name in module
                .policy_sections()
                .iter()
                .filter(|n| CAPABILITIES.contains(n))
            {
                let mut compiled: Vec<(toml::Value, crate::ext::PolicyPart)> = Vec::new();
                let mut parts = ScopedParts::default();
                for r in &resolved {
                    let served = match &r.scope {
                        Some(_) => module.site_kinds().contains(&r.kind.as_str()),
                        None => false,
                    };
                    if !served {
                        continue;
                    }
                    let value = r
                        .table
                        .get(*name)
                        .cloned()
                        .unwrap_or_else(|| toml::Value::Table(toml::Table::new()));
                    let part = match compiled.iter().find(|(v, _)| *v == value) {
                        Some((_, part)) => part.clone(),
                        None => {
                            ensure!(
                                compiled.len() < file.limits.llm_guards.max(1),
                                "the policy makes more than [limits] llm_guards = {} distinct {name} settings",
                                file.limits.llm_guards
                            );
                            let part = module
                                .compile_policy(name, value.clone())
                                .with_context(|| format!("{}: {name}", r.describe()))?;
                            compiled.push((value, part.clone()));
                            part
                        }
                    };
                    if let Some(scope) = &r.scope {
                        parts.by_scope.insert(scope.clone(), part);
                    }
                }
                // Requests no site takes, where the product serves the
                // module's kind alone (no sites).
                if config.sites.is_empty()
                    && let Some(part) = parts.by_scope.values().next()
                {
                    parts.default = Some(part.clone());
                }
                if !parts.by_scope.is_empty() {
                    scoped_parts.insert(name.to_string(), parts);
                }
            }
        }
        let owned = |name: &str| {
            crate::ext::modules()
                .iter()
                .any(|m| m.policy_sections().contains(&name))
        };
        for (at, layer) in file.layers() {
            ensure!(
                layer.llm.is_none() || owned("llm"),
                "{at}.llm: this gateway has no LLM API"
            );
        }
        if let Some(av) = &file.antivirus {
            av.validate()?;
        }

        let challenge = file.challenge;
        if let Some(c) = &challenge {
            c.validate(file.reputation.is_some())?;
        }
        let reputation = file
            .reputation
            .map(|r| {
                super::reputation::ReputationPolicy::compile(r, &|name| sets.contains_key(name))
            })
            .transpose()
            .context("[reputation]")?;
        let under_attack = file.under_attack.unwrap_or_default();
        under_attack.validate()?;
        let mut behavior = Vec::new();
        for detector in file.behavior {
            let detector = super::behavior::Detector::compile(detector)?;
            ensure!(
                !behavior
                    .iter()
                    .any(|d: &super::behavior::Detector| d.name == detector.name),
                "behavior: two detectors named {}",
                detector.name
            );
            behavior.push(detector);
        }
        for ja4 in &file.ja4_deny {
            ensure!(
                ja4.len() == 36 && ja4.as_bytes()[10] == b'_' && ja4.as_bytes()[23] == b'_',
                "ja4_deny: {ja4:?} is not a JA4 fingerprint (a_b_c, 36 characters)"
            );
        }
        let rule_conditions = || {
            file.rules
                .iter()
                .flat_map(|r| std::iter::once(&r.when).chain(r.unless.as_ref()))
        };
        let checks_clients =
            file.client_checks.is_some() || rule_conditions().any(|c| c.client_mismatch.is_some());
        let uses_h2 = rule_conditions().any(|c| !c.h2_fingerprint.is_empty());
        let intel = file
            .intel
            .map(|i| {
                let token = wafi_common::util::read_secret(&i.export_token_file)
                    .context("intel.export_token_file")?;
                ensure!(
                    token.len() >= 16,
                    "intel: the export token needs 16 characters or more"
                );
                Ok::<_, anyhow::Error>(IntelExport {
                    token,
                    min_score: i.min_score,
                    include_bans: i.include_bans,
                })
            })
            .transpose()?;
        if let Some(file) = &file_intel_path {
            watched.push(file.clone());
        }
        // Every scope with the default's mode: no lookup per request.
        if modes.values().all(|m| *m == default_mode) {
            modes.clear();
        }
        if semantic_off
            .values()
            .all(|off| *off == default_semantic_off)
        {
            semantic_off.clear();
        }
        watched.extend(file.account.files().cloned());
        let logins = super::logins::Logins::compile(
            file.sites
                .iter()
                .map(|(name, a)| (name.as_str(), a.logins.as_slice())),
            &file.account,
            config,
            previous.map(|p| &p.logins),
        )?;
        Ok(Self {
            intel,
            logins,
            client_checks: file.client_checks,
            checks_clients,
            uses_h2,
            behavior,
            reputation,
            ja4_deny: file.ja4_deny.into_iter().collect(),
            under_attack,
            rules,
            auto_ban: file.auto_ban,
            geo,
            waf,
            modes,
            default_mode,
            semantic_off,
            default_semantic_off,
            profile_names,
            default_profile,
            api_kind_rules,
            floor: file.floor,
            limits: file.limits,
            watched,
            feed_urls,
            ip_sets: sets,
            bots,
            challenge: challenge.unwrap_or_default(),
            sites,
            routes,
            client_scripts,
            scoped_parts,
            antivirus: file.antivirus,
            parts: file
                .ext
                .into_iter()
                .map(|(name, value)| {
                    let module = crate::ext::modules()
                        .iter()
                        .find(|m| m.policy_sections().contains(&name.as_str()))
                        .ok_or_else(|| anyhow::anyhow!("no module owns policy section [{name}]"))?;
                    let part = module
                        .compile_policy(&name, value)
                        .with_context(|| format!("[{name}]"))?;
                    Ok((name, part))
                })
                .collect::<anyhow::Result<_>>()?,
        })
    }

    pub fn uses_geo(&self) -> bool {
        !self.geo.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookups() -> &'static Lookups {
        static LOOKUPS: std::sync::OnceLock<Lookups> = std::sync::OnceLock::new();
        LOOKUPS.get_or_init(|| {
            Lookups::new(Arc::new(super::super::bots::DnsChecks::new(
                super::super::bots::Dns::Unavailable,
            )))
        })
    }

    fn facts<'a>(ip: &str, path: &'a str, headers: &'a HeaderMap, geo: &'a GeoInfo) -> Facts<'a> {
        Facts {
            site: "",
            ip: ip.parse().unwrap(),
            geo,
            host: "app.example.com",
            method: "GET",
            path,
            path_case: Default::default(),
            query: "",
            headers,
            ja4: None,
            lookups: lookups(),
            mismatch: None,
            h2: None,
            tap: false,
        }
    }

    fn compile(text: &str) -> anyhow::Result<Policy> {
        Policy::compile(
            Policy::parse(text)?,
            &Feeds::new(None),
            &crate::config::Config::default(),
        )
    }

    #[test]
    fn path_normalization_defeats_encoding_tricks() {
        assert_eq!(normalize_path("/%61dmin/x"), "/admin/x");
        assert_eq!(normalize_path("//admin"), "/admin");
        assert_eq!(normalize_path("/x/../admin"), "/admin");
        assert_eq!(normalize_path("/x/./y/"), "/x/y/");
        assert_eq!(normalize_path("/..\\admin"), "/admin");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("/a%2"), "/a%2");
        // Path parameters, as Java servers read them.
        assert_eq!(normalize_path("/admin;jsessionid=1"), "/admin");
        assert_eq!(normalize_path("/admin;x/panel"), "/admin/panel");
        assert_eq!(normalize_path("/public/..;/admin"), "/admin");
        assert_eq!(normalize_path("/public/%2e%2e%3b/admin"), "/admin");
        assert_eq!(normalize_path("/;x/admin"), "/admin");
    }

    #[tokio::test]
    async fn bot_categories_match_claims_and_leave_the_other_bot_conditions_alone() {
        let policy = compile(
            r#"
            [ip_sets.openai]
            addresses = ["192.0.2.0/28"]

            [[bots]]
            name = "gptbot"
            ip_set = "openai"

            [[rules]]
            name = "no-training"
            action = "block"
            when = { bot_category = ["ai_training"] }

            [[rules]]
            name = "impostors"
            action = "block"
            when = { bot_category = ["ai_training"], verified_bot = false }

            [[rules]]
            name = "gptbot"
            action = "allow"
            when = { bot = ["gptbot"] }

            [[rules]]
            name = "claimed"
            action = "log"
            when = { claimed_bot = true }
            "#,
        )
        .unwrap();
        let geo = GeoInfo::default();
        let matching = async |ua: &str, ip: &str| {
            let mut h = HeaderMap::new();
            h.insert("user-agent", ua.parse().unwrap());
            let mut names = Vec::new();
            for rule in &policy.rules {
                if rule.matches(&facts(ip, "/", &h, &geo), &policy.bots).await {
                    names.push(rule.name.clone());
                }
            }
            names
        };
        let gptbot = "Mozilla/5.0; compatible; GPTBot/1.1";
        assert_eq!(
            matching(gptbot, "192.0.2.1").await,
            ["no-training", "gptbot"]
        );
        assert_eq!(
            matching(gptbot, "198.51.100.1").await,
            ["no-training", "impostors"]
        );
        // Naming a search engine too does not hide the AI crawler.
        assert_eq!(
            matching("GPTBot/1.1 Googlebot/2.1", "198.51.100.1").await,
            ["no-training", "impostors", "claimed"]
        );
        assert_eq!(matching("Googlebot/2.1", "198.51.100.1").await, ["claimed"]);
        assert!(matching("ChatGPT-User/1.0", "192.0.2.1").await.is_empty());

        for bad in [
            r#"when = { bot_category = ["ai_training"], claimed_bot = false }"#,
            r#"when = { bot_category = ["ai"] }"#,
            r#"when = { bot = ["claudebot"] }"#,
        ] {
            let text = format!("[[rules]]\nname = \"x\"\naction = \"block\"\n{bad}\n");
            assert!(compile(&text).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn conditions_combine_with_and_lists_with_or() {
        let policy = compile(
            r#"
            [ip_sets.office]
            addresses = ["203.0.113.0/24"]

            [[rules]]
            name = "admin-office-only"
            action = "block"
            when = { path = ["/admin"] }
            unless = { ip_set = ["office"] }

            [[rules]]
            name = "scanners"
            action = "block"
            status = 404
            when = { user_agent = "(?i)nikto|masscan", method = ["GET", "HEAD"] }

            [[rules]]
            name = "api-header"
            action = "log"
            when = { host = ["*.example.com"], headers = { "x-debug" = "^1$" } }
            "#,
        )
        .unwrap();
        let geo = GeoInfo::default();
        let h = HeaderMap::new();
        let rule = |i: usize| &policy.rules[i];
        assert!(
            rule(0)
                .matches(&facts("198.51.100.1", "/admin/users", &h, &geo), &[])
                .await
        );
        assert!(
            !rule(0)
                .matches(&facts("203.0.113.5", "/admin/users", &h, &geo), &[])
                .await
        );
        assert!(
            !rule(0)
                .matches(&facts("198.51.100.1", "/public", &h, &geo), &[])
                .await
        );
        // Another case is another path, unless the site's upstreams ignore
        // case (`path_case`).
        let mut cased = facts("198.51.100.1", "/ADMIN/users", &h, &geo);
        assert!(!rule(0).matches(&cased, &[]).await);
        cased.path_case = crate::paths::PathCase::Insensitive;
        assert!(rule(0).matches(&cased, &[]).await);
        let mut ua = HeaderMap::new();
        ua.insert("user-agent", "Mozilla/5.0 Nikto/2.5".parse().unwrap());
        assert!(
            rule(1)
                .matches(&facts("198.51.100.1", "/", &ua, &geo), &[])
                .await
        );
        assert_eq!(rule(1).action, Action::Block { status: 404 });
        assert!(
            !rule(1)
                .matches(&facts("198.51.100.1", "/", &h, &geo), &[])
                .await
        );
        let mut debug = HeaderMap::new();
        debug.insert("x-debug", "1".parse().unwrap());
        assert!(
            rule(2)
                .matches(&facts("198.51.100.1", "/", &debug, &geo), &[])
                .await
        );
        assert!(
            !rule(2)
                .matches(&facts("198.51.100.1", "/", &h, &geo), &[])
                .await
        );
    }

    #[tokio::test]
    async fn geo_conditions_and_rate_limit_keys() {
        let rate = |limit: &str| {
            let toml =
                format!("[[rules]]\nname = \"r\"\naction = \"rate_limit\"\nlimit = {limit}\n");
            let file: PolicyFile = toml::from_str(&toml).unwrap();
            Policy::compile(
                file,
                &super::super::feeds::Feeds::new(None),
                &Default::default(),
            )
            .map(|p| match p.rules[0].action {
                Action::RateLimit { rate, .. } => rate,
                _ => unreachable!(),
            })
        };
        let plain = rate("{ requests = 5, window_secs = 60 }").unwrap();
        assert_eq!((plain.requests, plain.window_secs, plain.burst), (5, 60, 5));
        let bursty = rate("{ requests = 5, window_secs = 60, burst = 20 }").unwrap();
        assert_eq!(bursty.burst, 20);
        assert!(rate("{ requests = 5, window_secs = 60, burst = 0 }").is_err());
        let small: PolicyFile = toml::from_str("[limits]\ncounter_keys = 65535\n").unwrap();
        assert!(
            Policy::compile(
                small,
                &super::super::feeds::Feeds::new(None),
                &Default::default()
            )
            .is_err()
        );
        let dir = wafi_common::scratch::Scratch::dir("wafi-policy");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("geo.mmdb");
        std::fs::write(
            &db,
            super::super::geo::testdb::build(&[("198.51.100.0/24", "KP", 64500)]),
        )
        .unwrap();
        let policy = compile(&format!(
            r#"
            [geo]
            country_database = "{}"

            [[rules]]
            name = "geo"
            action = "block"
            when = {{ country = ["kp"] }}

            [[rules]]
            name = "login"
            action = "rate_limit"
            limit = {{ requests = 5, window_secs = 60, by = ["ip", "header:x-tenant"] }}

            [[rules]]
            name = "paths"
            action = "rate_limit"
            limit = {{ requests = 5, window_secs = 60, by = ["path"] }}
            "#,
            db.display()
        ))
        .unwrap();
        assert_eq!(policy.watched, vec![db.clone()]);
        let kp = policy.geo.lookup("198.51.100.7".parse().unwrap());
        let other = policy.geo.lookup("192.0.2.1".parse().unwrap());
        let h = HeaderMap::new();
        assert!(
            policy.rules[0]
                .matches(&facts("198.51.100.7", "/", &h, &kp), &[])
                .await
        );
        assert!(
            !policy.rules[0]
                .matches(&facts("192.0.2.1", "/", &h, &other), &[])
                .await
        );
        let mut tenant = HeaderMap::new();
        tenant.insert("x-tenant", "acme".parse().unwrap());
        assert_eq!(
            policy.rules[1].limit_key(&facts("192.0.2.1", "/", &tenant, &other)),
            "login|192.0.2.1|acme"
        );
        // Spellings of one path share a counter where the site's upstreams
        // ignore case.
        let mut cased = facts("192.0.2.1", "/Login", &h, &other);
        assert_eq!(policy.rules[2].limit_key(&cased), "paths|/Login");
        cased.path_case = crate::paths::PathCase::Insensitive;
        assert_eq!(policy.rules[2].limit_key(&cased), "paths|/login");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_invalid_policies() {
        for (text, needle) in [
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { ip_set = [\"x\"] }",
                "unknown ip_set",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"rate_limit\"",
                "needs limit",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { country = [\"CN\"] }",
                "country_database",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { path_regex = \"(\" }",
                "regex",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"log\"\n[[rules]]\nname = \"a\"\naction = \"log\"",
                "duplicate",
            ),
            ("[defaults]\nwaf = { paranoia = 7 }", "paranoia"),
            // No old keys (no compatibility): the global `[waf]` and
            // `[llm]` are `[defaults]`'s, per-host tuning is per site name.
            ("[waf]\nparanoia = 2", "unknown field"),
            ("[waf.sites.\"a.test\"]\nparanoia = 2", "unknown field"),
            ("[llm]\ninput = { pii = \"redact\" }", "unknown field"),
            (
                "[defaults]\nwaf = { exclusions = [{ tags = [\"attack-xss\"], target = \"ARGS:a\", path = \"/x\" }] }",
                "unknown field",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nbogus = 1",
                "unknown field",
            ),
        ] {
            let err = format!(
                "{:#}",
                compile(text)
                    .err()
                    .unwrap_or_else(|| panic!("accepted: {text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn remote_policy_blocks_arbitrary_files_secret_exfil_and_ssrf() {
        // Baseline host-trusted policy loaded from local disk.
        let trusted_file = Policy::parse(
            r#"
            [ip_sets.partner]
            url = "https://partner.internal/.wafi/intel"
            bearer_token_file = "/etc/wafi/partner.token"
            [antivirus]
            clamd = "unix:/run/clamav/clamd.ctl"
            "#,
        )
        .unwrap();
        let trusted = trusted_file.extract_trusted_refs();

        // Keeping trusted references intact while editing rules succeeds.
        let ok_remote = Policy::parse(
            r#"
            [ip_sets.partner]
            url = "https://partner.internal/.wafi/intel"
            bearer_token_file = "/etc/wafi/partner.token"
            [antivirus]
            clamd = "unix:/run/clamav/clamd.ctl"
            [[rules]]
            name = "new-rule"
            action = "block"
            when = { path = ["/evil"] }
            "#,
        )
        .unwrap();
        assert!(ok_remote.validate_remote_submission(&trusted).is_ok());

        // Introducing arbitrary local file paths, redirecting bearer_token_file,
        // targeting private/metadata URLs, or mutating antivirus.clamd fails.
        for bad_toml in [
            "[ip_sets.leak]\nfile = \"/var/lib/wafi/admin-session.key\"",
            "[geo]\ncountry_database = \"/etc/passwd\"",
            "[intel]\nexport_token_file = \"/etc/wafi/admin.token\"",
            "[ip_sets.exfil]\nurl = \"https://attacker.example/steal\"\nbearer_token_file = \"/etc/wafi/partner.token\"",
            "[ip_sets.ssrf]\nurl = \"http://169.254.169.254/latest/meta-data/\"",
            "[ip_sets.ssrf2]\nurl = \"https://127.0.0.1/internal\"",
            "[antivirus]\nclamd = \"tcp:127.0.0.1:6379\"",
        ] {
            let parsed = Policy::parse(bad_toml).unwrap();
            assert!(
                parsed.validate_remote_submission(&trusted).is_err(),
                "remote policy must reject: {bad_toml}"
            );
        }

        // IpSet::parse error must not echo raw file contents verbatim.
        let secret = "super-secret-admin-session-key-deadbeef";
        let err = format!("{:#}", IpSet::parse([secret]).unwrap_err());
        assert!(
            !err.contains(secret),
            "IpSet::parse error leaked raw content: {err}"
        );
    }

    #[test]
    fn inspects_headers_checks_all_content_type_values() {
        let insp = SitePolicy {
            inspect_responses: true,
            response_leaks: Mode::Off,
            response_leak_bytes: LEAK_WINDOW,
            response_types: vec!["text/html".into(), "application/json".into()],
            response_limit_bytes: 1024,
            scan_uploads: false,
            websocket: None,
            api: None,
        };
        let mut single_safe = wafi_http_types::HeaderMap::new();
        single_safe.insert(
            wafi_http_types::header::CONTENT_TYPE,
            wafi_http_types::HeaderValue::from_static("image/png"),
        );
        assert!(!insp.inspects_headers(&single_safe));

        let mut dup = wafi_http_types::HeaderMap::new();
        dup.append(
            wafi_http_types::header::CONTENT_TYPE,
            wafi_http_types::HeaderValue::from_static("image/png"),
        );
        dup.append(
            wafi_http_types::header::CONTENT_TYPE,
            wafi_http_types::HeaderValue::from_static("text/html"),
        );
        assert!(insp.inspects_headers(&dup));
    }

    #[test]
    fn trusted_refs_are_role_scoped() {
        let trusted_file = Policy::parse(
            r#"
            [geo]
            country_database = "/var/lib/wafi/geo.mmdb"
            [intel]
            export_token_file = "/etc/wafi/intel-export.token"
            [sites.app.api]
            openapi = "/etc/wafi/api.yaml"
            [sites.app.api.grpc]
            descriptor_set = "/etc/wafi/api.pb"
            "#,
        )
        .unwrap();
        let trusted = trusted_file.extract_trusted_refs();

        // The trusted API files, kept in their roles, pass (on any site or
        // profile).
        for ok_toml in [
            "[sites.app.api]\nopenapi = \"/etc/wafi/api.yaml\"\nmode = \"block\"",
            "[sites.other.api.grpc]\ndescriptor_set = \"/etc/wafi/api.pb\"",
            "[profiles.shop.api]\nopenapi = \"/etc/wafi/api.yaml\"",
        ] {
            let parsed = Policy::parse(ok_toml).unwrap();
            parsed.validate_remote_submission(&trusted).unwrap();
        }
        // Cross-role file reuse must fail: none of the non-ip_set files may be
        // referenced as an `ip_sets.*.file` (nor may an API file be swapped
        // into geo, or one API role's file into the other).
        for bad_toml in [
            "[ip_sets.leak1]\nfile = \"/etc/wafi/intel-export.token\"",
            "[ip_sets.leak2]\nfile = \"/etc/wafi/api.yaml\"",
            "[ip_sets.leak3]\nfile = \"/var/lib/wafi/geo.mmdb\"",
            "[geo]\nasn_database = \"/var/lib/wafi/geo.mmdb\"",
            "[geo]\ncountry_database = \"/etc/wafi/api.pb\"",
            "[sites.app.api]\nopenapi = \"/etc/wafi/intel-export.token\"",
            "[sites.app.api]\nopenapi = \"/etc/wafi/api.pb\"",
            "[sites.app.api.grpc]\ndescriptor_set = \"/etc/wafi/api.yaml\"",
            "[sites.app.api.grpc]\ndescriptor_set = \"/etc/shadow\"",
            "[sites.app.api]\nopenapi = \"/etc/passwd\"",
            "[profiles.shop.api]\nopenapi = \"/etc/passwd\"",
            "[profiles.shop.api.grpc]\ndescriptor_set = \"/etc/shadow\"",
            "[defaults.llm.injection_model]\nmodel_dir = \"/etc\"",
            "[profiles.p.llm.content_safety]\nendpoint = \"https://attacker.example\"",
        ] {
            let parsed = Policy::parse(bad_toml).unwrap();
            assert!(
                parsed.validate_remote_submission(&trusted).is_err(),
                "cross-role file reuse must be rejected: {bad_toml}"
            );
        }
    }

    /// `websocket.binary`: "waf" by default, "limits" only where binary
    /// messages are accepted and the WAF runs, anything else refused at load.
    #[test]
    fn websocket_binary_is_validated_at_load() {
        let config = crate::config::Config::parse(
            "admin_token_file = \"/unused\"\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u\"]\n",
        )
        .unwrap();
        let load = |ws: &str| {
            Policy::compile(
                Policy::parse(&format!("[sites.a]\nwebsocket = {{ {ws} }}\n"))?,
                &Feeds::new(None),
                &config,
            )
        };
        let binary = |ws: &str| load(ws).unwrap().sites["a"].websocket.unwrap().binary;
        assert_eq!(binary(""), BinaryMessages::Waf);
        assert_eq!(binary("binary = \"waf\""), BinaryMessages::Waf);
        assert_eq!(binary("binary = \"limits\""), BinaryMessages::Limits);
        for bad in [
            "binary = \"none\"",
            "binary = \"Limits\"",
            "binary = true",
            "binary = \"limits\", allow_binary = false",
            "binary = \"limits\", waf = false",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }

    /// `[sites.<name>] api`: its parts' switches, a gRPC guard only on a
    /// site that forwards gRPC, no old or removed keys. A reload keeps a
    /// site's API protection (and its state) while its settings and the
    /// files they name are unchanged, and builds it anew otherwise, from
    /// the runtime contract edits persisted under `state_dir`.
    #[test]
    fn site_api_is_compiled_and_kept_across_reloads() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-policy-api");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = dir.join("shop.yaml");
        let shop = |path: &str| {
            format!(
                "openapi: 3.0.3\ninfo: {{title: shop, version: \"1\"}}\npaths:\n  {path}:\n    get: {{}}\n"
            )
        };
        std::fs::write(&spec, shop("/v1/orders")).unwrap();
        let config = crate::config::Config::parse(&format!(
            "admin_token_file = \"/unused\"\n\
             [security]\nstate_dir = \"{}\"\n\
             [[sites]]\nname = \"a\"\nhosts = [\"a.test\", \"www.a.test\"]\nkind = \"proxy\"\n\
             upstreams = [\"http://u\"]\ngrpc = true\n\
             [[sites]]\nname = \"b\"\nhosts = [\"b.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u\"]\n\
             [[sites.routes]]\npath = \"/v1/\"\nupstreams = [\"http://u\"]\n",
            dir.join("state").display()
        ))
        .unwrap();
        let compile = |text: &str, previous: Option<&Policy>| {
            Policy::compile_with_trusted_feeds(
                Policy::parse(text)?,
                &Feeds::new(None),
                &config,
                None,
                previous,
            )
        };
        let text = |mode: &str| {
            format!(
                "[sites.a.api]\nmode = \"{mode}\"\nopenapi = \"{}\"\n\
                 [sites.a.api.bola]\nmode = \"off\"\n\
                 [sites.a.api.grpc]\nmode = \"detect\"\n\
                 [sites.a.api.sensitive_data]\nmode = \"redact\"\n",
                spec.display()
            )
        };
        let first = compile(&text("block"), None).unwrap();
        let api = first.api("a").expect("by the site's name").clone();
        assert!(api.bola.is_none() && api.grpc.is_some() && api.sensitive.is_some());
        assert!(first.watched.contains(&spec));
        assert!(first.api("b").is_none());

        // Unchanged: the same one.
        let same = compile(&text("block"), Some(&first)).unwrap();
        assert!(Arc::ptr_eq(&api, same.api("a").unwrap()));
        // A runtime contract edit (persisted), then the settings change: a
        // new one, which starts from the edit.
        let edited = wafi_common::json!({
            "openapi": "3.0.3",
            "info": {"title": "edited", "version": "2"},
            "paths": {"/v2/invoices": {"get": {}}},
        });
        api.replace_contract(edited).unwrap();
        let changed = compile(&text("detect"), Some(&same)).unwrap();
        let rebuilt = changed.api("a").unwrap();
        assert!(!Arc::ptr_eq(&api, rebuilt));
        assert!(rebuilt.current_doc().unwrap()["paths"]["/v2/invoices"].is_object());
        // The description changing on disk builds it anew too.
        let again = compile(&text("detect"), Some(&changed)).unwrap();
        assert!(Arc::ptr_eq(rebuilt, again.api("a").unwrap()));
        std::fs::write(&spec, shop("/v1/carts")).unwrap();
        let reread = compile(&text("detect"), Some(&again)).unwrap();
        assert!(!Arc::ptr_eq(rebuilt, reread.api("a").unwrap()));
        // Off: none.
        assert!(
            compile(&text("off"), Some(&reread))
                .unwrap()
                .api("a")
                .is_none()
        );

        for (bad, needle) in [
            ("[sites.b.api.grpc]\nmode = \"block\"\n", "grpc = true"),
            ("[sites.nope.api]\nmode = \"block\"\n", "no site named"),
            (
                "[sites.\"b.test\".api]\nmode = \"block\"\n",
                "no site named",
            ),
            ("[sites.b.api]\nenforce = \"block\"\n", "unknown field"),
            ("[sites.b.api]\nschema = \"/x.yaml\"\n", "unknown field"),
            ("[sites.b.api.bola]\nenabled = true\n", "unknown field"),
            (
                "[sites.b]\nschemas = [{ path = \"/x\", schema_file = \"/x.json\" }]\n",
                "unknown field",
            ),
            (
                "[sites.b.api]\nopenapi = \"/nonexistent/x.yaml\"\n",
                "nonexistent",
            ),
            // API protection is per site: not a route's, nor every site's.
            (
                "[sites.b.routes.\"/v1/\".api]\nmode = \"block\"\n",
                "per site",
            ),
            ("[defaults.api]\nmode = \"block\"\n", "per site"),
            (
                "[profiles.p.api]\nmode = \"block\"\n[sites.b.routes.\"/v1/\"]\nprofile = \"p\"\n",
                "per site",
            ),
        ] {
            let err = format!("{:#}", compile(bad, None).err().expect(bad));
            assert!(err.contains(needle), "{bad}: {err}");
        }
    }
}
