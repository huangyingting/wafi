//! The policy file as written: its sections and their defaults.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use crate::mode::Mode;
use crate::security::antivirus::AntivirusConfig;
use crate::security::bots::{BotCategory, BotConfig};
use crate::security::challenge::ChallengeConfig;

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
    pub profiles: BTreeMap<String, crate::security::profiles::Layer>,
    /// The attachment of every request: a profile and overrides.
    #[serde(default)]
    pub defaults: crate::security::profiles::Layer,
    /// The attachments of sites (by their `name` in gateway.toml) and of
    /// their routes (`routes."<path>"`).
    #[serde(default)]
    pub sites: BTreeMap<String, crate::security::profiles::SiteAttachment>,
    /// What every site and route keeps, whatever its attachments say.
    #[serde(default)]
    pub floor: crate::security::profiles::Floor,
    #[serde(default)]
    pub limits: crate::security::profiles::Limits,
    /// ClamAV daemon for `scan_uploads`.
    pub antivirus: Option<AntivirusConfig>,
    /// Client reputation: signals, the ladder of responses, escalation.
    pub reputation: Option<crate::security::reputation::ReputationConfig>,
    /// JA4 fingerprints refused before the TLS handshake.
    #[serde(default)]
    pub ja4_deny: Vec<String>,
    /// The under-attack mode's settings and automatic trigger.
    pub under_attack: Option<crate::security::under_attack::UnderAttackConfig>,
    /// Behaviour detectors over responses (failed logins, 404 bursts...).
    #[serde(default)]
    pub behavior: Vec<crate::security::behavior::BehaviorConfig>,
    /// Client consistency checks: a browser User-Agent its TLS fingerprint,
    /// headers or HTTP/2 settings contradict.
    pub client_checks: Option<ClientChecks>,
    /// Threat intelligence export on the public listener (`/.wafi/intel`).
    pub intel: Option<IntelConfig>,
    /// What the account protections record (`[account]`).
    #[serde(default)]
    pub account: crate::security::logins::AccountConfig,
    /// Sections of extension modules, compiled by them (a module's
    /// capability, `llm`, is a key of profiles and attachments instead).
    #[serde(skip)]
    pub ext: BTreeMap<String, toml::Value>,
}

/// The capabilities of profiles and attachments: never sections of their
/// own (the old global `[waf]` and `[llm]` are refused).
pub(super) const CAPABILITIES: &[&str] = &["waf", "api", "llm"];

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
pub(super) fn default_ban_secs() -> u64 {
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

impl PolicyFile {
    /// Every profile and attachment, with where it is written.
    pub fn layers(&self) -> Vec<(String, crate::security::profiles::Layer)> {
        let mut out: Vec<(String, crate::security::profiles::Layer)> = self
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
    pub(super) fn api_files(&self) -> Vec<(String, Option<PathBuf>, Option<PathBuf>)> {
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
    pub(super) fn ext_values(&self) -> Vec<(String, toml::Value)> {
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
}
