//! What a request is matched against: the facts of a request, address
//! matchers and the compiled request rules.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use regex::Regex;
use wafi_http_types::{HeaderMap, HeaderName};

use crate::security::bots::{Bot, BotCategory, Lookups};
use crate::security::feeds::{Entries, Feed, now_secs};
use crate::security::geo::GeoInfo;
use crate::security::ipset::IpSet;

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
    pub(super) name: Arc<str>,
    pub(super) category: Option<Arc<str>>,
    pub(super) ttl_secs: Option<u64>,
    pub(super) fixed: Arc<Entries>,
    pub(super) feeds: Vec<Arc<Feed>>,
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

pub(super) enum HostPattern {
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
pub(super) struct Matcher {
    pub(super) ip: Vec<IpMatcher>,
    pub(super) country: HashSet<String>,
    pub(super) asn: HashSet<u32>,
    pub(super) host: Vec<HostPattern>,
    pub(super) path: Vec<String>,
    pub(super) path_regex: Option<Regex>,
    pub(super) method: Vec<String>,
    pub(super) user_agent: Option<Regex>,
    pub(super) headers: Vec<(HeaderName, Regex)>,
    pub(super) query: Option<Regex>,
    pub(super) ja4: HashSet<String>,
    pub(super) verified_bot: Option<bool>,
    pub(super) claimed_bot: Option<bool>,
    pub(super) bot: Vec<String>,
    pub(super) bot_category: Vec<BotCategory>,
    pub(super) dnsbl: Vec<String>,
    pub(super) client_mismatch: Option<bool>,
    pub(super) h2: HashSet<String>,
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
        let mut out: Vec<&Bot> = crate::security::bots::claimed(bots, ua)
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
                        .and_then(|ua| crate::security::bots::claimed(bots, ua))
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
    pub(super) when: Matcher,
    pub(super) unless: Option<Matcher>,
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
                LimitPart::Ip => {
                    key.push_str(&crate::security::ipset::client_key(f.ip).to_string())
                }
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
