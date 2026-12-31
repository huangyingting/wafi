//! Crawlers and DNS-based client checks: the catalogue of search-engine and
//! AI crawlers, their verification (published addresses, or reverse DNS then
//! forward confirmation, as Google and Bing document) and DNS blocklists.
//! DNS results are cached; lookups only happen when a rule's other conditions
//! already matched.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use wafi_common::sharded::ShardedMap;

use super::policy::IpMatcher;

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(1500);
const BOT_TTL: Duration = Duration::from_secs(3600);
const DNSBL_TTL: Duration = Duration::from_secs(1800);

/// What a catalogued crawler is for (`bot_category` in rule conditions).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BotCategory {
    SearchEngine,
    /// Collects content to train models.
    AiTraining,
    /// Indexes content for an AI answer engine.
    AiSearch,
    /// Fetches a page because a user of an assistant asked.
    AiAssistant,
}

/// A crawler: how it names itself and how it can be verified.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    pub name: String,
    /// Regex over the User-Agent identifying the bot's claim. Without one,
    /// the entry changes the built-in bot of that name.
    pub user_agent: Option<String>,
    /// Hostname suffixes its reverse DNS must end with (e.g. ".googlebot.com").
    #[serde(default)]
    pub domains: Vec<String>,
    /// The `[ip_sets]` entry holding its published addresses.
    pub ip_set: Option<String>,
    pub category: Option<BotCategory>,
}

/// The crawlers known without configuration. Operators' published address
/// lists are not built in: name them with `ip_set`.
pub fn builtin_bots() -> Vec<BotConfig> {
    use BotCategory::{AiAssistant, AiSearch, AiTraining, SearchEngine};
    let bot = |name: &str, category, ua: &str, domains: &[&str]| BotConfig {
        name: name.into(),
        user_agent: Some(ua.into()),
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ip_set: None,
        category: Some(category),
    };
    vec![
        bot(
            "googlebot",
            SearchEngine,
            r"(?i)googlebot|google-inspectiontool|googleother|storebot-google|adsbot-google|mediapartners-google|apis-google|feedfetcher-google",
            // Not googleusercontent.com: every Google Cloud VM has a
            // forward-confirmed name there, so it proves nothing.
            &[".googlebot.com", ".google.com"],
        ),
        bot(
            "bingbot",
            SearchEngine,
            r"(?i)bingbot|bingpreview|msnbot|adidxbot",
            &[".search.msn.com"],
        ),
        bot(
            "applebot",
            SearchEngine,
            r"(?i)applebot",
            &[".applebot.apple.com"],
        ),
        bot(
            "yandexbot",
            SearchEngine,
            r"(?i)yandex(bot|images|mobilebot|metrika|webmaster)",
            &[".yandex.ru", ".yandex.net", ".yandex.com"],
        ),
        bot(
            "baiduspider",
            SearchEngine,
            r"(?i)baiduspider",
            &[".baidu.com", ".baidu.jp"],
        ),
        bot(
            "petalbot",
            SearchEngine,
            r"(?i)petalbot",
            &[".petalsearch.com"],
        ),
        bot("naver", SearchEngine, r"(?i)\byeti\b", &[".naver.com"]),
        bot(
            "sogou",
            SearchEngine,
            r"(?i)sogou web spider",
            &[".sogou.com"],
        ),
        bot("gptbot", AiTraining, r"(?i)\bgptbot\b", &[]),
        bot("claudebot", AiTraining, r"(?i)claudebot|anthropic-ai", &[]),
        bot(
            "ccbot",
            AiTraining,
            r"(?i)\bccbot\b",
            &[".crawl.commoncrawl.org"],
        ),
        bot("bytespider", AiTraining, r"(?i)bytespider", &[]),
        bot(
            "meta-externalagent",
            AiTraining,
            r"(?i)meta-externalagent",
            &[],
        ),
        bot("facebookbot", AiTraining, r"(?i)\bfacebookbot\b", &[]),
        bot("amazonbot", AiTraining, r"(?i)\bamazonbot\b", &[]),
        bot(
            "google-cloudvertexbot",
            AiTraining,
            r"(?i)google-cloudvertexbot",
            &[],
        ),
        bot(
            "cohere-training",
            AiTraining,
            r"(?i)cohere-training-data-crawler",
            &[],
        ),
        bot("diffbot", AiTraining, r"(?i)diffbot", &[]),
        bot("omgili", AiTraining, r"(?i)omgili", &[]),
        bot("imagesiftbot", AiTraining, r"(?i)imagesiftbot", &[]),
        bot("pangubot", AiTraining, r"(?i)pangubot", &[]),
        bot("ai2bot", AiTraining, r"(?i)ai2bot", &[]),
        bot("oai-searchbot", AiSearch, r"(?i)oai-searchbot", &[]),
        bot("claude-searchbot", AiSearch, r"(?i)claude-searchbot", &[]),
        bot("perplexitybot", AiSearch, r"(?i)perplexitybot", &[]),
        bot("duckassistbot", AiSearch, r"(?i)duckassistbot", &[]),
        bot("youbot", AiSearch, r"(?i)\byoubot\b", &[]),
        bot("amzn-searchbot", AiSearch, r"(?i)amzn-searchbot", &[]),
        bot("chatgpt-user", AiAssistant, r"(?i)chatgpt-user", &[]),
        bot(
            "claude-user",
            AiAssistant,
            r"(?i)claude-user|claude-web",
            &[],
        ),
        bot("perplexity-user", AiAssistant, r"(?i)perplexity-user", &[]),
        bot("mistralai-user", AiAssistant, r"(?i)mistralai-user", &[]),
        bot(
            "meta-externalfetcher",
            AiAssistant,
            r"(?i)meta-externalfetcher",
            &[],
        ),
        bot("cohere-ai", AiAssistant, r"(?i)\bcohere-ai\b", &[]),
        bot("amzn-user", AiAssistant, r"(?i)amzn-user", &[]),
    ]
}

pub struct Bot {
    pub name: String,
    user_agent: Regex,
    domains: Vec<String>,
    ips: Option<IpMatcher>,
    category: Option<BotCategory>,
}

impl Bot {
    /// A search engine or an operator's own entry: what `claimed_bot`,
    /// `verified_bot` and `bot` speak of without naming AI crawlers.
    pub fn standard(&self) -> bool {
        matches!(self.category, None | Some(BotCategory::SearchEngine))
    }

    pub fn in_category(&self, categories: &[BotCategory]) -> bool {
        self.category.is_some_and(|c| categories.contains(&c))
    }

    pub fn claims(&self, user_agent: &str) -> bool {
        self.user_agent.is_match(user_agent)
    }

    pub fn verifiable(&self) -> bool {
        !self.domains.is_empty() || self.ips.is_some()
    }
}

/// The built-in crawlers followed by the configured ones. A configured entry
/// without `user_agent` replaces the built-in of its name, keeping what it
/// does not set.
pub fn compile_bots(
    extra: &[BotConfig],
    ip_sets: &BTreeMap<String, IpMatcher>,
) -> anyhow::Result<Vec<Bot>> {
    let mut configs = builtin_bots();
    let builtins = configs.len();
    for b in extra {
        if b.user_agent.is_some() {
            configs.push(b.clone());
            continue;
        }
        let base = configs[..builtins]
            .iter_mut()
            .find(|base| base.name == b.name)
            .ok_or_else(|| anyhow::anyhow!("bot {} needs a user_agent", b.name))?;
        if !b.domains.is_empty() {
            base.domains.clone_from(&b.domains);
        }
        base.ip_set = b.ip_set.clone().or_else(|| base.ip_set.take());
        base.category = b.category.or(base.category);
    }
    let mut bots = Vec::new();
    for b in &configs {
        let user_agent = b.user_agent.as_deref().unwrap_or_default();
        let ips = b
            .ip_set
            .as_ref()
            .map(|name| {
                ip_sets
                    .get(name)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("bot {}: unknown ip_set {name}", b.name))
            })
            .transpose()?;
        let bot = Bot {
            name: b.name.clone(),
            user_agent: Regex::new(user_agent)
                .map_err(|e| anyhow::anyhow!("bot {}: invalid user_agent regex: {e}", b.name))?,
            domains: b
                .domains
                .iter()
                .map(|d| {
                    let d = d.to_ascii_lowercase();
                    if d.starts_with('.') {
                        d
                    } else {
                        format!(".{d}")
                    }
                })
                .collect(),
            ips,
            category: b.category,
        };
        // Only a crawler of an AI category may be known by its claim alone.
        anyhow::ensure!(
            bot.verifiable() || !bot.standard(),
            "bot {} needs domains or an ip_set",
            bot.name
        );
        bots.push(bot);
    }
    Ok(bots)
}

/// The search engine or operator's bot a User-Agent claims to be.
pub fn claimed<'a>(bots: &'a [Bot], user_agent: &str) -> Option<&'a Bot> {
    // Custom bots come last but are more specific; prefer them.
    bots.iter()
        .rev()
        .find(|b| b.standard() && b.claims(user_agent))
}

/// Fixed answers instead of real DNS (tests, air-gapped setups).
#[derive(Default)]
pub struct StaticDns {
    pub ptr: HashMap<IpAddr, Vec<String>>,
    pub ip: HashMap<String, Vec<IpAddr>>,
}

pub enum Dns {
    System(crate::dns::Resolver),
    Static(StaticDns),
    Unavailable,
}

impl Dns {
    pub fn system() -> Self {
        match crate::dns::Resolver::system() {
            Ok(resolver) => Dns::System(
                resolver
                    .with_timeout(Duration::from_millis(1000))
                    .with_attempts(1),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "no DNS resolver; bot verification and DNS blocklists are disabled");
                Dns::Unavailable
            }
        }
    }

    async fn ptr(&self, ip: IpAddr) -> Vec<String> {
        match self {
            Dns::System(r) => match tokio::time::timeout(LOOKUP_TIMEOUT, r.reverse(ip)).await {
                Ok(Ok(names)) => names,
                _ => Vec::new(),
            },
            Dns::Static(s) => s.ptr.get(&ip).cloned().unwrap_or_default(),
            Dns::Unavailable => Vec::new(),
        }
    }

    async fn ips(&self, name: &str) -> Vec<IpAddr> {
        match self {
            Dns::System(r) => match tokio::time::timeout(LOOKUP_TIMEOUT, r.ips(name)).await {
                Ok(Ok(ips)) => ips,
                _ => Vec::new(),
            },
            Dns::Static(s) => s.ip.get(name).cloned().unwrap_or_default(),
            Dns::Unavailable => Vec::new(),
        }
    }
}

/// The DNSBL query name for `ip` in `zone`.
pub fn dnsbl_name(ip: IpAddr, zone: &str) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.{zone}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut parts: Vec<String> = Vec::with_capacity(33);
            for byte in v6.octets().iter().rev() {
                parts.push(format!("{:x}", byte & 0x0f));
                parts.push(format!("{:x}", byte >> 4));
            }
            parts.push(zone.to_string());
            parts.join(".")
        }
    }
}

/// Listed: an answer in 127.0.0.0/8, except 127.255.255.0/24, which
/// blocklists use for errors (e.g. Spamhaus refusing public resolvers).
fn listed(answers: &[IpAddr]) -> bool {
    answers.iter().any(|a| match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127 && !(o[1] == 255 && o[2] == 255)
        }
        IpAddr::V6(_) => false,
    })
}

pub struct DnsChecks {
    dns: Dns,
    /// (ip, bot) -> verified
    bots: ShardedMap<(IpAddr, String), (bool, Instant)>,
    /// (ip, zone) -> listed
    lists: ShardedMap<(IpAddr, String), (bool, Instant)>,
}

impl DnsChecks {
    pub fn new(dns: Dns) -> Self {
        Self {
            dns,
            bots: ShardedMap::new(),
            lists: ShardedMap::new(),
        }
    }

    /// The address is in the bot's published set, or its reverse DNS ends
    /// in one of the bot's domains and that name resolves back to it.
    pub async fn verify_bot(&self, ip: IpAddr, bot: &Bot) -> bool {
        let ip = ip.to_canonical();
        // Not cached: feeds are refreshed in place.
        if bot.ips.as_ref().is_some_and(|ips| ips.contains(ip)) {
            return true;
        }
        if bot.domains.is_empty() {
            return false;
        }
        let key = (ip, bot.name.clone());
        if let Some(hit) = self.bots.get(&key)
            && hit.1.elapsed() < BOT_TTL
        {
            return hit.0;
        }
        let mut verified = false;
        for name in self.dns.ptr(ip).await {
            let host = name.trim_end_matches('.').to_ascii_lowercase();
            if !bot.domains.iter().any(|d| host.ends_with(d.as_str())) {
                continue;
            }
            if self
                .dns
                .ips(&host)
                .await
                .iter()
                .any(|a| a.to_canonical() == ip)
            {
                verified = true;
                break;
            }
        }
        self.bots.insert(key, (verified, Instant::now()));
        verified
    }

    pub async fn listed(&self, ip: IpAddr, zone: &str) -> bool {
        let ip = ip.to_canonical();
        let key = (ip, zone.to_string());
        if let Some(hit) = self.lists.get(&key)
            && hit.1.elapsed() < DNSBL_TTL
        {
            return hit.0;
        }
        let result = listed(&self.dns.ips(&dnsbl_name(ip, zone)).await);
        self.lists.insert(key, (result, Instant::now()));
        result
    }

    pub fn sweep(&self) {
        self.bots.retain(|_, v| v.1.elapsed() < BOT_TTL);
        self.lists.retain(|_, v| v.1.elapsed() < DNSBL_TTL);
    }
}

/// Per-request memo of DNS blocklist answers, so several rules share one
/// lookup (bot verification is cached in [`DnsChecks`]).
pub struct Lookups {
    pub checks: Arc<DnsChecks>,
    lists: tokio::sync::Mutex<HashMap<String, bool>>,
}

impl Lookups {
    pub fn new(checks: Arc<DnsChecks>) -> Self {
        Self {
            checks,
            lists: Default::default(),
        }
    }

    pub async fn listed(&self, ip: IpAddr, zone: &str) -> bool {
        if let Some(hit) = self.lists.lock().await.get(zone) {
            return *hit;
        }
        let result = self.checks.listed(ip, zone).await;
        self.lists.lock().await.insert(zone.to_string(), result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checks() -> DnsChecks {
        let mut dns = StaticDns::default();
        let google: IpAddr = "66.249.66.1".parse().unwrap();
        let fake: IpAddr = "198.51.100.66".parse().unwrap();
        dns.ptr
            .insert(google, vec!["crawl-66-249-66-1.googlebot.com.".into()]);
        dns.ip
            .insert("crawl-66-249-66-1.googlebot.com".into(), vec![google]);
        // A spoofer controls its own reverse zone but not googlebot.com.
        dns.ptr.insert(fake, vec!["crawl-1.googlebot.com.".into()]);
        dns.ip.insert(
            "crawl-1.googlebot.com".into(),
            vec!["66.249.66.9".parse().unwrap()],
        );
        dns.ip.insert(
            "66.100.51.198.zen.example".into(),
            vec!["127.0.0.2".parse().unwrap()],
        );
        dns.ip.insert(
            "1.2.0.192.zen.example".into(),
            vec!["127.255.255.254".parse().unwrap()],
        );
        DnsChecks::new(Dns::Static(dns))
    }

    #[tokio::test]
    async fn verifies_bots_by_reverse_and_forward_dns() {
        let bots = compile_bots(&[], &BTreeMap::new()).unwrap();
        let checks = checks();
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let google = claimed(&bots, ua).unwrap();
        assert_eq!(google.name, "googlebot");
        assert!(
            checks
                .verify_bot("66.249.66.1".parse().unwrap(), google)
                .await
        );
        assert!(
            !checks
                .verify_bot("198.51.100.66".parse().unwrap(), google)
                .await
        );
        assert!(
            !checks
                .verify_bot("192.0.2.1".parse().unwrap(), google)
                .await
        );
        assert!(claimed(&bots, "Mozilla/5.0 Chrome/120").is_none());
        assert_eq!(
            claimed(
                &bots,
                "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)"
            )
            .unwrap()
            .name,
            "naver"
        );
    }

    #[tokio::test]
    async fn ai_crawlers_are_catalogued_and_verified_by_published_addresses() {
        let checks = checks();
        let bots = compile_bots(&[], &BTreeMap::new()).unwrap();
        let by_ua = |ua: &str| -> Vec<(&str, BotCategory)> {
            bots.iter()
                .filter(|b| !b.standard() && b.claims(ua))
                .map(|b| (b.name.as_str(), b.category.unwrap()))
                .collect()
        };
        for (ua, name, category) in [
            (
                "Mozilla/5.0; compatible; GPTBot/1.1; +https://openai.com/gptbot",
                "gptbot",
                BotCategory::AiTraining,
            ),
            (
                "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
                "claudebot",
                BotCategory::AiTraining,
            ),
            (
                "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)",
                "oai-searchbot",
                BotCategory::AiSearch,
            ),
            (
                "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)",
                "chatgpt-user",
                BotCategory::AiAssistant,
            ),
        ] {
            assert_eq!(by_ua(ua), [(name, category)], "{ua}");
            assert!(claimed(&bots, ua).is_none(), "not a standard bot: {ua}");
        }
        assert!(by_ua("Mozilla/5.0 Chrome/120").is_empty());
        assert!(by_ua("facebookexternalhit/1.1").is_empty());

        let verifiable = |bots: &[Bot]| bots.iter().any(|b| b.name == "gptbot" && b.verifiable());
        assert!(!verifiable(&bots));

        // An entry without user_agent gives the built-in its published list.
        let sets = BTreeMap::from([(
            "openai".to_string(),
            IpMatcher::fixed(super::super::ipset::IpSet::parse(["192.0.2.0/28"]).unwrap()),
        )]);
        let extra = [BotConfig {
            name: "gptbot".into(),
            ip_set: Some("openai".into()),
            ..Default::default()
        }];
        let with_ips = compile_bots(&extra, &sets).unwrap();
        assert_eq!(with_ips.len(), bots.len(), "replaced, not added");
        assert!(verifiable(&with_ips));
        let bot = with_ips.iter().find(|b| b.name == "gptbot").unwrap();
        assert!(bot.in_category(&[BotCategory::AiTraining]));
        assert!(checks.verify_bot("192.0.2.7".parse().unwrap(), bot).await);
        assert!(
            checks
                .verify_bot("::ffff:192.0.2.7".parse().unwrap(), bot)
                .await
        );
        assert!(!checks.verify_bot("192.0.2.77".parse().unwrap(), bot).await);

        for bad in [
            BotConfig {
                name: "mine".into(),
                ..Default::default()
            },
            BotConfig {
                name: "mine".into(),
                user_agent: Some("mine".into()),
                ..Default::default()
            },
            BotConfig {
                name: "gptbot".into(),
                ip_set: Some("missing".into()),
                ..Default::default()
            },
        ] {
            assert!(compile_bots(&[bad], &sets).is_err());
        }
    }

    #[tokio::test]
    async fn dns_blocklists() {
        assert_eq!(
            dnsbl_name("198.51.100.66".parse().unwrap(), "zen.example"),
            "66.100.51.198.zen.example"
        );
        assert!(dnsbl_name("2001:db8::1".parse().unwrap(), "z").starts_with("1.0.0.0.0.0.0.0"));
        assert!(dnsbl_name("2001:db8::1".parse().unwrap(), "z").ends_with("8.b.d.0.1.0.0.2.z"));
        let checks = checks();
        assert!(
            checks
                .listed("198.51.100.66".parse().unwrap(), "zen.example")
                .await
        );
        assert!(
            !checks
                .listed("192.0.2.1".parse().unwrap(), "zen.example")
                .await,
            "error codes are not listings"
        );
        assert!(
            !checks
                .listed("192.0.2.9".parse().unwrap(), "zen.example")
                .await
        );
    }
}
