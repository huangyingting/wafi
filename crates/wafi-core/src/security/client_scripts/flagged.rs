//! `client_script_flagged` (`client_scripts`, #80): the hosts scripts are
//! loaded from and connections go to are checked against the threat lists:
//! `threat_hosts` by name, and `threat_lists`, the `[ip_sets]` feeds, by
//! address. Only destinations at least
//! [`FEW_REPORTERS`](super::FEW_REPORTERS) addresses reported are checked,
//! and names are looked up a few per pass.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::monitor::{load, store};
use super::{Item, Kind, split_url};
use crate::security::Security;
use crate::security::audit::SecurityEvent;
use crate::security::policy::IpMatcher;
use crate::security::shared::{Shared, attempt};

/// Flagged hosts remembered per site.
const MAX_FLAGS: usize = 512;
/// Names looked up per site and pass.
const LOOKUPS_PER_PASS: usize = 32;
/// New flags audited per site and pass.
const ALERTS_PER_PASS: usize = 32;
/// How long a looked-up name is not looked up again.
const RECHECK_SECS: u64 = 3600;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADDRESSES: usize = 16;
const CLAIM_TTL_SECS: u64 = 30 * 24 * 3600;

/// Why a host is flagged.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Flag {
    pub since: u64,
    /// `threat_hosts`, or the `[ip_sets]` name.
    pub list: String,
    /// The list entry's category, when the feed gives one.
    pub category: Option<String>,
    /// The host's address that is listed.
    pub address: Option<IpAddr>,
}

/// What a site's hosts are checked against.
pub struct Lists<'a> {
    pub ip_sets: Vec<(&'a str, &'a IpMatcher)>,
    /// Exact names, or (`true`) a domain's subdomains.
    pub hosts: Vec<(&'a str, bool)>,
}

impl Lists<'_> {
    fn name(&self, host: &str) -> bool {
        self.hosts.iter().any(|(name, below)| {
            if *below {
                host.strip_suffix(name)
                    .is_some_and(|rest| rest.ends_with('.'))
            } else {
                host == *name
            }
        })
    }

    fn address(&self, addresses: &[IpAddr], now: u64) -> Option<Flag> {
        addresses.iter().take(MAX_ADDRESSES).find_map(|&ip| {
            self.ip_sets.iter().find_map(|(name, set)| {
                set.contains(ip).then(|| Flag {
                    since: now,
                    list: (*name).to_string(),
                    category: set.category(ip),
                    address: Some(ip),
                })
            })
        })
    }
}

/// A host newly flagged.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub host: String,
    /// One URL on it, and a page that loaded that.
    pub url: String,
    pub page: String,
    pub flag: Flag,
}

impl Found {
    fn event(&self, site: &str) -> SecurityEvent {
        let mut detail = format!(
            "host={} url={} list={}",
            self.host, self.url, self.flag.list
        );
        if let Some(category) = &self.flag.category {
            detail.push_str(" category=");
            detail.push_str(category);
        }
        if let Some(address) = self.flag.address {
            detail.push_str(&format!(" address={address}"));
        }
        SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "detect".into(),
            source: "client_scripts".into(),
            rule: Some("client_script_flagged".into()),
            site: Some(site.to_string()),
            path: self.page.clone(),
            detail: Some(detail),
            ..Default::default()
        }
    }
}

/// A name's addresses; only tests take anything but the system's resolver.
type Lookup = fn(&str) -> Vec<IpAddr>;

fn system_lookup(host: &str) -> Vec<IpAddr> {
    (host, 443)
        .to_socket_addrs()
        .map(|found| found.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// The flagged hosts by site.
type Sites = BTreeMap<String, BTreeMap<String, Flag>>;

pub struct Flags {
    sites: Mutex<Sites>,
    /// When each name was last looked up, by site.
    looked: Mutex<BTreeMap<String, HashMap<String, u64>>>,
    lookup: Lookup,
    path: Option<PathBuf>,
    dirty: AtomicBool,
}

impl Default for Flags {
    fn default() -> Self {
        Self {
            sites: Mutex::default(),
            looked: Mutex::default(),
            lookup: system_lookup,
            path: None,
            dirty: AtomicBool::new(false),
        }
    }
}

impl Flags {
    pub fn open(state_dir: Option<&Path>) -> Self {
        let path = state_dir.map(|d| d.join("client_script_flags.json"));
        Self {
            sites: Mutex::new(path.as_deref().map(load).unwrap_or_default()),
            path,
            ..Self::default()
        }
    }

    /// The flagged hosts of `site`.
    pub fn of(&self, site: &str) -> BTreeMap<String, Flag> {
        self.sites
            .lock()
            .unwrap()
            .get(site)
            .cloned()
            .unwrap_or_default()
    }

    pub fn forget(&self, site: &str) {
        self.looked.lock().unwrap().remove(site);
        if self.sites.lock().unwrap().remove(site).is_some() {
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    pub fn save(&self) {
        if let Some(path) = &self.path
            && self.dirty.swap(false, Ordering::Relaxed)
        {
            store(path, &*self.sites.lock().unwrap());
        }
    }

    /// Check the hosts of `site`'s inventory; the newly flagged ones.
    pub async fn check(
        &self,
        site: &str,
        lists: &Lists<'_>,
        items: &[Item],
        now: u64,
    ) -> Vec<Found> {
        // Each host once, with one URL on it.
        let mut hosts: BTreeMap<String, &Item> = BTreeMap::new();
        for item in items {
            if matches!(item.kind, Kind::Script | Kind::Connect)
                && !item.few_reporters
                && let Some(host) = host_of(&item.value)
            {
                hosts.entry(host).or_insert(item);
            }
        }
        let known = self.of(site);
        let mut verdicts: Vec<(&str, Option<Flag>)> = Vec::new();
        let mut names: Vec<(u64, &str)> = Vec::new();
        for host in hosts.keys() {
            if lists.name(host) {
                let flag = Flag {
                    since: now,
                    list: "threat_hosts".into(),
                    category: None,
                    address: None,
                };
                verdicts.push((host, Some(flag)));
            } else if let Ok(ip) = host.parse::<IpAddr>() {
                verdicts.push((host, lists.address(&[ip], now)));
            } else if lists.ip_sets.is_empty() {
                verdicts.push((host, None));
            } else {
                let at = self
                    .looked
                    .lock()
                    .unwrap()
                    .get(site)
                    .and_then(|s| s.get(host).copied())
                    .unwrap_or(0);
                if now >= at.saturating_add(RECHECK_SECS) {
                    names.push((at, host));
                }
            }
        }
        // The longest unchecked first, all at once.
        names.sort_unstable();
        let lookups: Vec<_> = names
            .into_iter()
            .take(LOOKUPS_PER_PASS)
            .map(|(_, host)| {
                let (lookup, asked) = (self.lookup, host.to_string());
                (host, tokio::task::spawn_blocking(move || lookup(&asked)))
            })
            .collect();
        let deadline = tokio::time::Instant::now() + LOOKUP_TIMEOUT;
        for (host, task) in lookups {
            let addresses = match tokio::time::timeout_at(deadline, task).await {
                Ok(Ok(addresses)) => addresses,
                _ => Vec::new(),
            };
            let mut looked = self.looked.lock().unwrap();
            let looked = looked.entry(site.to_string()).or_default();
            looked.retain(|h, _| hosts.contains_key(h));
            looked.insert(host.to_string(), now);
            // A failed lookup says nothing about the host.
            if !addresses.is_empty() {
                verdicts.push((host, lists.address(&addresses, now)));
            }
        }

        let mut found = Vec::new();
        let mut sites = self.sites.lock().unwrap();
        let flags = sites.entry(site.to_string()).or_default();
        for (host, verdict) in verdicts {
            let Some(flag) = verdict else {
                if known.contains_key(host) && flags.remove(host).is_some() {
                    self.dirty.store(true, Ordering::Relaxed);
                }
                continue;
            };
            if flags.contains_key(host) || found.len() >= ALERTS_PER_PASS {
                continue;
            }
            if flags.len() >= MAX_FLAGS {
                // Only a host no longer in the inventory makes room.
                let Some(gone) = flags.keys().find(|h| !hosts.contains_key(*h)).cloned() else {
                    continue;
                };
                flags.remove(&gone);
            }
            flags.insert(host.to_string(), flag.clone());
            self.dirty.store(true, Ordering::Relaxed);
            let item = hosts[host];
            found.push(Found {
                host: host.to_string(),
                url: item.value.clone(),
                page: item.pages.first().cloned().unwrap_or_default(),
                flag,
            });
        }
        found
    }
}

/// The host of an inventory entry's URL, as the lists name it.
pub fn host_of(url: &str) -> Option<String> {
    let (host, _) = split_url(url, &["http://", "https://", "ws://", "wss://"])?;
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Whether this instance is the one to audit the flag of `host`.
async fn claim(shared: &Shared, site: &str, host: &str) -> anyhow::Result<bool> {
    let conn = shared.conn().await?;
    let key = shared.key_for(&format!("csf:{site}"));
    let new = conn.hset_nx(&key, host, "1").await?;
    let ttl = CLAIM_TTL_SECS.to_string();
    conn.cmd(&[b"EXPIRE", key.as_bytes(), ttl.as_bytes()])
        .await?;
    Ok(new)
}

/// Delete the shared claims of `site`.
pub(super) async fn clear_shared(site: &str, shared: &Shared) -> anyhow::Result<()> {
    let conn = shared.conn().await?;
    conn.del(&shared.key_for(&format!("csf:{site}"))).await
}

/// A site's `threat_lists` and `threat_hosts`, over its scopes.
type Named<'a> = (BTreeSet<&'a str>, BTreeSet<(&'a str, bool)>);

/// One pass over every site with threat lists.
pub(super) async fn run(security: &Security, now: u64) {
    let policy = security.policy.load_full();
    let mut sites: BTreeMap<&str, Named> = BTreeMap::new();
    for (scope, settings) in &policy.client_scripts {
        if settings.threat_lists.is_empty() && settings.threat_hosts.is_empty() {
            continue;
        }
        let (lists, hosts) = sites.entry(&scope.site).or_default();
        lists.extend(settings.threat_lists.iter().map(String::as_str));
        hosts.extend(settings.threat_hosts.iter().map(|(h, b)| (h.as_str(), *b)));
    }
    let inventory = &security.client_scripts;
    let shared = security.state.shared.as_deref();
    for (site, (names, hosts)) in sites {
        let lists = Lists {
            ip_sets: names
                .into_iter()
                .filter_map(|n| policy.ip_sets.get(n).map(|set| (n, set)))
                .collect(),
            hosts: hosts.into_iter().collect(),
        };
        let (items, _) = inventory.list(site, shared).await;
        for found in inventory.flags.check(site, &lists, &items, now).await {
            if let Some(shared) = shared
                && attempt(shared, "client_scripts", claim(shared, site, &found.host)).await
                    == Some(false)
            {
                continue;
            }
            super::report(security, found.event(site)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::ipset::IpSet;

    fn item(kind: Kind, value: &str, few_reporters: bool) -> Item {
        Item {
            kind,
            value: value.into(),
            pages: vec!["/pay".into()],
            first_seen: 1,
            last_seen: 1,
            reports: 3,
            reporters: 3,
            few_reporters,
            content: None,
            flagged: None,
        }
    }

    fn lookup(host: &str) -> Vec<IpAddr> {
        match host {
            "bad.test" => vec!["192.0.2.9".parse().unwrap(), "203.0.113.7".parse().unwrap()],
            "gone.test" => Vec::new(),
            _ => vec!["198.51.100.1".parse().unwrap()],
        }
    }

    #[tokio::test]
    async fn listed_names_and_addresses_are_flagged_once() {
        let set = IpMatcher::fixed(IpSet::parse(["203.0.113.0/24"]).unwrap());
        let lists = Lists {
            ip_sets: vec![("intel", &set)],
            hosts: vec![("polyfill.example", false), ("evil.test", true)],
        };
        let flags = Flags {
            lookup,
            ..Flags::default()
        };
        let items = [
            item(Kind::Script, "https://cdn.good.test/a.js", false),
            item(Kind::Script, "https://Polyfill.Example./v3.js", false),
            item(Kind::Script, "https://polyfill.example/v4.js", false),
            item(Kind::Connect, "wss://a.b.evil.test:8443/x", false),
            item(Kind::Connect, "https://evil.test/apex", false),
            item(Kind::Connect, "https://notevil.test/", false),
            item(Kind::Connect, "https://bad.test/collect", false),
            item(Kind::Connect, "https://203.0.113.4/collect", false),
            item(Kind::Connect, "https://gone.test/", false),
            item(Kind::Script, "https://203.0.113.5/forged.js", true),
            item(Kind::Script, "data:", false),
        ];
        let found = flags.check("shop", &lists, &items, 10_000).await;
        let hosts: Vec<&str> = found.iter().map(|f| f.host.as_str()).collect();
        assert_eq!(
            hosts,
            [
                "203.0.113.4",
                "a.b.evil.test",
                "polyfill.example",
                "bad.test"
            ]
        );
        assert_eq!(found[3].flag.list, "intel");
        assert_eq!(found[3].flag.address, Some("203.0.113.7".parse().unwrap()));
        assert!(flags.check("shop", &lists, &items, 20_000).await.is_empty());
        // Taken off the list: no longer flagged.
        let lists = Lists {
            ip_sets: vec![("intel", &set)],
            hosts: Vec::new(),
        };
        flags.check("shop", &lists, &items, 30_000).await;
        let left: Vec<String> = flags.of("shop").into_keys().collect();
        assert_eq!(left, ["203.0.113.4", "bad.test"]);
    }

    #[tokio::test]
    async fn lookups_and_alerts_are_bounded_per_pass() {
        let set = IpMatcher::fixed(IpSet::parse(["198.51.100.0/24"]).unwrap());
        let lists = Lists {
            ip_sets: vec![("intel", &set)],
            hosts: Vec::new(),
        };
        let flags = Flags {
            lookup,
            ..Flags::default()
        };
        let items: Vec<Item> = (0..100)
            .map(|i| item(Kind::Connect, &format!("https://h{i}.test/"), false))
            .collect();
        for pass in 0..4 {
            let found = flags.check("shop", &lists, &items, 10_000 + pass).await;
            assert!(found.len() <= ALERTS_PER_PASS);
        }
        assert_eq!(flags.of("shop").len(), 100);
    }

    #[tokio::test]
    async fn instances_share_claims_and_the_change_log() {
        use crate::security::client_scripts::changes::{Change, ChangeLog, share};
        let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
            return;
        };
        let config: crate::security::shared::RedisConfig = toml::from_str(&format!(
            "url = {url:?}\nkey_prefix = \"wafi-test-csf-{:x}:\"",
            wafi_common::rand::u64(..)
        ))
        .unwrap();
        let shared = || {
            let metrics = crate::metrics::Metrics::new();
            Shared::new(config.clone(), metrics.redis_errors, metrics.redis_unshared).unwrap()
        };
        let (a, b) = (shared(), shared());
        assert!(claim(&a, "shop", "x.test").await.unwrap());
        assert!(!claim(&b, "shop", "x.test").await.unwrap());
        clear_shared("shop", &a).await.unwrap();
        assert!(claim(&b, "shop", "x.test").await.unwrap());

        let change = Change {
            ts: 100,
            rule: "client_script_flagged".into(),
            page: "/pay".into(),
            detail: "host=x.test".into(),
        };
        let log = ChangeLog::default();
        log.add("shop", change.clone());
        share(&a, "shop", &change).await.unwrap();
        let expected = std::slice::from_ref(&change);
        assert_eq!(log.since("shop", 0, Some(&a)).await, expected);
        let other = ChangeLog::default();
        assert_eq!(other.since("shop", 0, Some(&b)).await, expected);
    }

    #[tokio::test]
    async fn flags_survive_a_restart() {
        let dir = wafi_common::scratch::Scratch::dir("client-script-flags");
        let lists = Lists {
            ip_sets: Vec::new(),
            hosts: vec![("x.test", false)],
        };
        let items = [item(Kind::Script, "https://x.test/a.js", false)];
        let flags = Flags::open(Some(&dir));
        assert_eq!(flags.check("shop", &lists, &items, 1).await.len(), 1);
        flags.save();
        let again = Flags::open(Some(&dir));
        assert!(again.check("shop", &lists, &items, 2).await.is_empty());
        again.forget("shop");
        assert_eq!(again.check("shop", &lists, &items, 3).await.len(), 1);
    }
}
