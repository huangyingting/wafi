//! State shared by several gateway instances through Redis (Azure Managed
//! Redis with the Enterprise clustering policy, or any Redis 6+): rate-limit
//! buckets, auto-ban counters, and the ban list.
//!
//! Limits and counters are one round trip (a Lua script) with a short timeout;
//! when Redis is unavailable each instance counts locally. Bans live in a
//! hash and are announced over pub/sub; every instance keeps a local copy,
//! refreshed periodically in case a message was missed, so ban checks never
//! wait for the network. A change Redis does not take (it is unreachable,
//! or a read-only replica) stays in force here and is written again until
//! Redis takes it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::ratelimit::Rate;
use crate::redis::{Client, Endpoint, Subscription};

use super::state::{AsnFlag, Ban, Expiring, Ja4Ban, Throttle, UnderAttack};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    /// `redis://host:6379`, or `rediss://` for TLS (Azure Managed Redis:
    /// `rediss://<name>.<region>.redis.azure.net:10000`). Several addresses
    /// (`redis://a:6379,b:6379`) use the primary among them;
    /// `redis-sentinel://s1,s2,s3#<master>` asks Redis Sentinel for it.
    pub url: String,
    /// The sentinels' password, if they require one.
    pub sentinel_password_file: Option<PathBuf>,
    /// Password or access key.
    pub password_file: Option<PathBuf>,
    /// Microsoft Entra authentication with the VM's managed identity: the
    /// identity's object (principal) ID, which Azure uses as the user name
    /// (it needs a data access policy assignment on the database).
    pub managed_identity_object_id: Option<String>,
    /// User-assigned identity to use (client ID).
    pub managed_identity_client_id: Option<String>,
    #[serde(default = "default_prefix")]
    pub key_prefix: String,
    /// Per-operation timeout before falling back to local state.
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    /// How often everything shared is read again, so that how long a missed
    /// announcement stays missed.
    #[serde(default = "default_resync")]
    pub resync_secs: u64,
    /// How often the WAF's persistent collections (IP, SESSION, ...) are
    /// synced; 0 keeps them on this instance alone.
    #[serde(default = "default_collections_sync")]
    pub collections_sync_ms: u64,
}

fn default_prefix() -> String {
    "wafi:".into()
}
fn default_timeout() -> u64 {
    250
}
fn default_resync() -> u64 {
    30
}
fn default_collections_sync() -> u64 {
    100
}

/// Changes waiting for Redis beyond this many are not kept.
const MAX_UNSHARED: usize = 1 << 16;

/// The hash of what was removed on purpose: by change key, when.
const REMOVED: &str = "removed";
/// How long a removal is remembered: an instance away longer may bring the
/// entry back.
const REMOVAL_KEPT_SECS: u64 = 7 * 86_400;

impl RedisConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        let endpoint = Endpoint::parse(&self.url).context("security.redis.url")?;
        anyhow::ensure!(
            self.sentinel_password_file.is_none() || endpoint.master.is_some(),
            "security.redis.sentinel_password_file needs a redis-sentinel:// url"
        );
        anyhow::ensure!(
            !(self.password_file.is_some() && self.managed_identity_object_id.is_some()),
            "security.redis: use password_file or managed identity, not both"
        );
        anyhow::ensure!(
            (1..=3600).contains(&self.resync_secs),
            "security.redis.resync_secs must be between 1 and 3600"
        );
        anyhow::ensure!(
            self.collections_sync_ms == 0 || (10..=10_000).contains(&self.collections_sync_ms),
            "security.redis.collections_sync_ms must be 0 or between 10 and 10000"
        );
        Ok(())
    }
}

/// Count one hit in a window, setting its expiry on the first.
const COUNTER: &str = "local c = redis.call('INCR', KEYS[1]) \
     if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end \
     return c";

/// Count one event in a window of a key's hash: ARGV, the window, the one
/// before, the one before that (no longer needed) and the key's lifetime.
/// Replies the window's count and the one before's. One key, so a cluster's
/// hash slots do not matter.
const SLIDING: &str = "local c = redis.call('HINCRBY', KEYS[1], ARGV[1], 1) \
     if c == 1 then redis.call('HDEL', KEYS[1], ARGV[3]) end \
     redis.call('EXPIRE', KEYS[1], ARGV[4]) \
     return {c, tonumber(redis.call('HGET', KEYS[1], ARGV[2]) or '0')}";

/// Take one request from a token bucket (GCRA) kept as the time, in
/// microseconds on Redis's clock (so instances agree), at which it is full
/// again: ARGV, a request's microseconds and the bucket's. Replies 0, or the
/// microseconds until a request may be taken. Both paths write, so a
/// read-only replica (another region's) refuses the script and the instance
/// counts on its own, rather than judging by what was copied to it.
const BUCKET: &str = "local t = redis.call('TIME') \
     local now = tonumber(t[1]) * 1000000 + tonumber(t[2]) \
     local tat = tonumber(redis.call('GET', KEYS[1]) or now) \
     if tat < now then tat = now end \
     local new = tat + tonumber(ARGV[1]) \
     local wait = new - now - tonumber(ARGV[2]) \
     if wait > 0 then \
       redis.call('PEXPIRE', KEYS[1], math.ceil((tat - now) / 1000) + 1) \
       return math.ceil(wait) \
     end \
     redis.call('SET', KEYS[1], string.format('%.0f', new), \
                'PX', math.ceil((new - now) / 1000) + 1) \
     return 0";

/// Decay, add and return a score atomically; a string, as Redis truncates
/// Lua numbers to integers.
const SCORE: &str = "local v = tonumber(redis.call('HGET', KEYS[1], 'v') or '0') \
     local now = tonumber(ARGV[1]) \
     local t = tonumber(redis.call('HGET', KEYS[1], 't') or ARGV[1]) \
     if now > t then v = v * math.pow(0.5, (now - t) / tonumber(ARGV[2])) end \
     v = v + tonumber(ARGV[3]) \
     redis.call('HSET', KEYS[1], 'v', tostring(v), 't', tostring(now)) \
     redis.call('EXPIRE', KEYS[1], ARGV[4]) \
     return tostring(v)";

/// Add one hashed object ID to a bounded HyperLogLog key in Redis, expiring
/// the key with its window and returning the cluster-wide cardinality.
const BOLA_HLL: &str = "redis.call('PFADD', KEYS[1], ARGV[1]) \
     if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end \
     return redis.call('PFCOUNT', KEYS[1])";

/// Entra tokens last at least an hour; reconnect well before.
const TOKEN_CONNECTION_TTL: Duration = Duration::from_secs(45 * 60);
const RESOURCE: &str = "https://redis.azure.com";

/// A change announced to the other instances.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Message {
    Ban {
        ban: Ban,
    },
    Unban {
        ip: IpAddr,
        /// A network ban's prefix length.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_len: Option<u8>,
    },
    Throttle {
        throttle: Throttle,
    },
    Unthrottle {
        ip: IpAddr,
    },
    Ja4Ban {
        ban: Ja4Ban,
    },
    Ja4Unban {
        ja4: String,
    },
    Asn {
        flag: AsnFlag,
    },
    AsnClear {
        asn: u32,
    },
    UnderAttack {
        mode: Option<UnderAttack>,
    },
    /// A client's reputation crossed a step of the ladder.
    Score {
        ip: IpAddr,
        value: f64,
        /// Unix milliseconds.
        at: u64,
    },
    /// Virtual patches changed: read them again.
    Patches,
    /// A policy version was published (or promoted) to a stage.
    Policy {
        version: u64,
        stage: super::distribution::Stage,
    },
    /// A site's runtime API contract changed in Redis (`api_contracts` hash).
    ApiContract {
        site: String,
    },
    /// A site's script inventory was cleared: forget its entries.
    ClientScriptsCleared {
        site: String,
    },
}

/// A change made here that Redis has not taken yet.
#[derive(Clone)]
enum Pending {
    Change(Message),
    /// A site's API contract, as JSON.
    Contract {
        site: String,
        doc: String,
    },
}

#[derive(Clone)]
struct Unshared {
    change: Pending,
    /// When it was made (Unix seconds): a later change written by another
    /// instance replaces it.
    at: u64,
    /// Tells a write of this entry from a newer one under the same key.
    seq: u64,
}

/// Changes waiting for Redis, by what they change, so the latest wins.
#[derive(Default)]
struct Outbox {
    entries: BTreeMap<String, Unshared>,
    seq: u64,
}

/// The host or network a ban field names.
fn unban_field(ip: IpAddr, prefix_len: Option<u8>) -> String {
    match prefix_len.and_then(|len| wafi_common::cidr::IpNet::new(ip, len).ok()) {
        Some(net) => net.trunc().to_string(),
        None => super::ipset::client_key(ip).to_string(),
    }
}

/// What a change is about, for the changes that are kept until written.
fn change_key(change: &Message) -> Option<String> {
    let client = |ip: &IpAddr| super::ipset::client_key(*ip).to_string();
    Some(match change {
        Message::Ban { ban } => format!("ban:{}", ban_field(ban)),
        Message::Unban { ip, prefix_len } => format!("ban:{}", unban_field(*ip, *prefix_len)),
        Message::Throttle { throttle } => format!("throttle:{}", client(&throttle.ip)),
        Message::Unthrottle { ip } => format!("throttle:{}", client(ip)),
        Message::Ja4Ban { ban } => format!("ja4:{}", ban.ja4),
        Message::Ja4Unban { ja4 } => format!("ja4:{ja4}"),
        Message::Asn { flag } => format!("asn:{}", flag.asn),
        Message::AsnClear { asn } => format!("asn:{asn}"),
        Message::UnderAttack { .. } => "under_attack".into(),
        Message::Score { .. }
        | Message::Patches
        | Message::Policy { .. }
        | Message::ApiContract { .. }
        | Message::ClientScriptsCleared { .. } => return None,
    })
}

/// When the entry a change writes was made (removals carry no time).
fn made(change: &Message) -> Option<u64> {
    match change {
        Message::Ban { ban } => Some(ban.created),
        Message::Throttle { throttle } => Some(throttle.created),
        Message::Ja4Ban { ban } => Some(ban.created),
        Message::Asn { flag } => Some(flag.created),
        Message::UnderAttack { mode } => mode.as_ref().map(|m| m.since),
        _ => None,
    }
}

/// Whether the change has nothing left to do.
fn lapsed(change: &Message, now: u64) -> bool {
    let until = match change {
        Message::Ban { ban } => ban.until,
        Message::Throttle { throttle } => throttle.until,
        Message::Ja4Ban { ban } => ban.until,
        Message::Asn { flag } => flag.until,
        Message::UnderAttack { mode: Some(mode) } => mode.until,
        _ => return false,
    };
    until <= now
}

impl Snapshot {
    /// When the entry under `key` was made, if it is there.
    fn made(&self, key: &str) -> Option<u64> {
        let (kind, name) = key.split_once(':').unwrap_or((key, ""));
        match kind {
            "ban" => self
                .bans
                .iter()
                .find(|b| ban_field(b) == name)
                .map(|b| b.created),
            "throttle" => self
                .throttles
                .iter()
                .find(|t| super::ipset::client_key(t.ip).to_string() == name)
                .map(|t| t.created),
            "ja4" => self
                .ja4_bans
                .iter()
                .find(|b| b.ja4 == name)
                .map(|b| b.created),
            "asn" => self
                .asn_flags
                .iter()
                .find(|f| f.asn.to_string() == name)
                .map(|f| f.created),
            _ => self.under_attack.as_ref().map(|m| m.since),
        }
    }

    /// The entries, as the changes that would make them.
    fn changes(&self) -> impl Iterator<Item = Message> + '_ {
        let bans = self
            .bans
            .iter()
            .map(|ban| Message::Ban { ban: ban.clone() });
        let throttles = self.throttles.iter().map(|t| Message::Throttle {
            throttle: t.clone(),
        });
        let ja4 = self
            .ja4_bans
            .iter()
            .map(|ban| Message::Ja4Ban { ban: ban.clone() });
        let asn = self
            .asn_flags
            .iter()
            .map(|flag| Message::Asn { flag: flag.clone() });
        let mode = self.under_attack.iter().map(|m| Message::UnderAttack {
            mode: Some(m.clone()),
        });
        bans.chain(throttles).chain(ja4).chain(asn).chain(mode)
    }

    /// Take into this snapshot (Redis's) what `local` holds and Redis lost:
    /// neither there, nor removed since it was made. Returns what was taken.
    pub fn keep_lost(&mut self, local: &Snapshot, now: u64) -> Vec<Message> {
        let lost: Vec<Message> = local
            .changes()
            .filter(|change| !lapsed(change, now))
            .filter(|change| {
                change_key(change).is_some_and(|key| {
                    self.made(&key).is_none() && self.removed.get(&key).copied() < made(change)
                })
            })
            .collect();
        for change in &lost {
            self.apply(change);
        }
        lost
    }

    /// Make this snapshot show `change`.
    fn apply(&mut self, change: &Message) {
        let client = |ip: &IpAddr| super::ipset::client_key(*ip);
        match change {
            Message::Ban { ban } => {
                let field = ban_field(ban);
                self.bans.retain(|b| ban_field(b) != field);
                self.bans.push(ban.clone());
            }
            Message::Unban { ip, prefix_len } => {
                let field = unban_field(*ip, *prefix_len);
                self.bans.retain(|b| ban_field(b) != field);
            }
            Message::Throttle { throttle } => {
                self.throttles
                    .retain(|t| client(&t.ip) != client(&throttle.ip));
                self.throttles.push(throttle.clone());
            }
            Message::Unthrottle { ip } => self.throttles.retain(|t| client(&t.ip) != client(ip)),
            Message::Ja4Ban { ban } => {
                self.ja4_bans.retain(|b| b.ja4 != ban.ja4);
                self.ja4_bans.push(ban.clone());
            }
            Message::Ja4Unban { ja4 } => self.ja4_bans.retain(|b| b.ja4 != *ja4),
            Message::Asn { flag } => {
                self.asn_flags.retain(|f| f.asn != flag.asn);
                self.asn_flags.push(flag.clone());
            }
            Message::AsnClear { asn } => self.asn_flags.retain(|f| f.asn != *asn),
            Message::UnderAttack { mode } => self.under_attack = mode.clone(),
            Message::Score { .. }
            | Message::Patches
            | Message::Policy { .. }
            | Message::ApiContract { .. }
            | Message::ClientScriptsCleared { .. } => {}
        }
    }
}

/// Everything the instances enforce together.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// What was removed on purpose (read from Redis): when, by change key.
    pub removed: BTreeMap<String, u64>,
    pub bans: Vec<Ban>,
    pub throttles: Vec<Throttle>,
    pub ja4_bans: Vec<Ja4Ban>,
    pub asn_flags: Vec<AsnFlag>,
    pub under_attack: Option<UnderAttack>,
}

/// The Redis hash field of a ban: the client key, or the network.
fn ban_field(ban: &Ban) -> String {
    match ban.prefix_len {
        Some(_) => ban.network().to_string(),
        None => super::ipset::client_key(ban.ip).to_string(),
    }
}

pub struct Shared {
    config: RedisConfig,
    password: Option<String>,
    sentinel_password: Option<String>,
    imds: wafi_http::client::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    /// The shared connection and when it was made (read without waiting);
    /// `connecting` lets one task at a time replace it.
    conn: wafi_common::current::CurrentOption<(Client, Instant)>,
    connecting: tokio::sync::Mutex<()>,
    pub errors: wafi_common::metrics::IntCounter,
    outbox: Mutex<Outbox>,
    unshared: wafi_common::metrics::IntGauge,
    /// Unix time of the last warning, so an outage does not flood the log.
    last_warning: std::sync::atomic::AtomicU64,
}

impl Shared {
    pub fn new(
        config: RedisConfig,
        errors: wafi_common::metrics::IntCounter,
        unshared: wafi_common::metrics::IntGauge,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        let password = config
            .password_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        let sentinel_password = config
            .sentinel_password_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        Ok(Self {
            config,
            password,
            sentinel_password,
            imds: wafi_http::client::Client::builder().no_proxy().build()?,
            token: tokio::sync::Mutex::new(None),
            conn: wafi_common::current::CurrentOption::empty(),
            connecting: tokio::sync::Mutex::new(()),
            errors,
            outbox: Mutex::default(),
            unshared,
            last_warning: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn warn(&self, what: &str, error: &str) {
        use std::sync::atomic::Ordering;
        self.errors.inc();
        let now = super::state::now();
        let last = self.last_warning.load(Ordering::Relaxed);
        if now >= last + 10
            && self
                .last_warning
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                operation = what,
                error,
                "Redis operation failed; using local state"
            );
        }
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms)
    }

    pub fn resync(&self) -> Duration {
        Duration::from_secs(self.config.resync_secs)
    }

    /// How often the WAF's collections are synced, if they are.
    pub fn collections_sync(&self) -> Option<Duration> {
        (self.config.collections_sync_ms > 0)
            .then(|| Duration::from_millis(self.config.collections_sync_ms))
    }

    /// Write a change and announce it. One Redis does not take is kept, to
    /// be written again by [`flush`](Self::flush).
    pub async fn share(&self, change: Message) -> bool {
        let delivered = attempt(self, "share", self.write(&change)).await.is_some();
        if let Some(key) = change_key(&change) {
            self.settle(key, (!delivered).then_some(Pending::Change(change)));
        }
        delivered
    }

    /// As [`share`](Self::share), for a site's API contract.
    pub async fn share_contract(&self, site: &str, doc: String) -> bool {
        let at = super::state::now();
        let delivered = attempt(
            self,
            "share contract",
            self.put_api_contract(site, &doc, at),
        )
        .await
        .is_some();
        let pending = (!delivered).then(|| Pending::Contract {
            site: site.to_string(),
            doc,
        });
        self.settle(format!("contract:{site}"), pending);
        delivered
    }

    /// Whether a change made here to `site`'s contract waits for Redis and
    /// is newer than the contract there; an older one is dropped.
    pub async fn contract_waiting(&self, site: &str) -> bool {
        let key = format!("contract:{site}");
        let waiting = self.outbox.lock().unwrap().entries.get(&key).map(|u| u.at);
        let Some(at) = waiting else {
            return false;
        };
        let theirs = attempt(self, "contract time", self.contract_time(site)).await;
        let replaced = theirs.is_some_and(|theirs| theirs > at);
        if replaced {
            self.settle(key, None);
        }
        !replaced
    }

    /// Keep `pending` under `key` to be written, or with `None` forget what
    /// is kept there.
    fn settle(&self, key: String, pending: Option<Pending>) {
        let mut outbox = self.outbox.lock().unwrap();
        match pending {
            Some(change) => {
                if outbox.entries.len() >= MAX_UNSHARED && !outbox.entries.contains_key(&key) {
                    drop(outbox);
                    return self.warn("share", "too many changes are waiting for Redis");
                }
                outbox.seq += 1;
                let entry = Unshared {
                    change,
                    at: super::state::now(),
                    seq: outbox.seq,
                };
                outbox.entries.insert(key, entry);
            }
            None => {
                outbox.entries.remove(&key);
            }
        }
        self.unshared.set(outbox.entries.len() as i64);
    }

    /// Another instance's announcement: newer than what waits here under
    /// the same key, which it replaces.
    pub fn superseded(&self, remote: &Message) {
        let Some(key) = change_key(remote) else {
            return;
        };
        let mut outbox = self.outbox.lock().unwrap();
        // An announcement replayed from before the change here does not.
        if outbox
            .entries
            .get(&key)
            .is_some_and(|u| made(remote).is_none_or(|made| made >= u.at))
        {
            outbox.entries.remove(&key);
            self.unshared.set(outbox.entries.len() as i64);
        }
    }

    /// Show the waiting changes in a snapshot read from Redis, so a resync
    /// does not undo them; those a newer entry there replaced are dropped.
    pub fn overlay(&self, snapshot: &mut Snapshot) {
        let now = super::state::now();
        let mut outbox = self.outbox.lock().unwrap();
        outbox.entries.retain(|key, u| match &u.change {
            Pending::Change(change) => {
                !lapsed(change, now) && snapshot.made(key).is_none_or(|made| made <= u.at)
            }
            Pending::Contract { .. } => true,
        });
        for entry in outbox.entries.values() {
            if let Pending::Change(change) = &entry.change {
                snapshot.apply(change);
            }
        }
        self.unshared.set(outbox.entries.len() as i64);
    }

    /// Write the waiting changes, oldest first, until Redis refuses one.
    pub async fn flush(&self) {
        let now = super::state::now();
        let mut waiting: Vec<(String, Unshared)> = {
            let outbox = self.outbox.lock().unwrap();
            outbox
                .entries
                .iter()
                .map(|(k, u)| (k.clone(), u.clone()))
                .collect()
        };
        waiting.sort_by_key(|(_, u)| u.seq);
        let mut written = 0;
        for (key, entry) in waiting {
            let delivered = match &entry.change {
                Pending::Change(change) if lapsed(change, now) => true,
                Pending::Change(change) => {
                    attempt(self, "share", self.write(change)).await.is_some()
                }
                Pending::Contract { site, .. } if !self.contract_waiting(site).await => true,
                Pending::Contract { site, doc } => attempt(
                    self,
                    "share contract",
                    self.put_api_contract(site, doc, entry.at),
                )
                .await
                .is_some(),
            };
            if !delivered {
                break;
            }
            written += 1;
            let mut outbox = self.outbox.lock().unwrap();
            if outbox.entries.get(&key).is_some_and(|u| u.seq == entry.seq) {
                outbox.entries.remove(&key);
                self.unshared.set(outbox.entries.len() as i64);
            }
        }
        if written > 0 {
            tracing::info!(changes = written, "changes made here are now shared");
        }
    }

    async fn write(&self, change: &Message) -> anyhow::Result<()> {
        match change {
            Message::Ban { ban } => self.ban(ban).await,
            Message::Unban { ip, prefix_len } => {
                let net = match prefix_len {
                    Some(len) => wafi_common::cidr::IpNet::new(*ip, *len)?.trunc(),
                    None => super::state::client_net(*ip),
                };
                self.unban(net, *prefix_len).await
            }
            Message::Throttle { throttle } => self.throttle(throttle).await,
            Message::Unthrottle { ip } => self.unthrottle(*ip).await,
            Message::Ja4Ban { ban } => self.ban_ja4(ban).await,
            Message::Ja4Unban { ja4 } => self.unban_ja4(ja4).await,
            Message::Asn { flag } => self.flag_asn(flag).await,
            Message::AsnClear { asn } => self.clear_asn(*asn).await,
            Message::UnderAttack { mode } => self.set_under_attack(mode.as_ref()).await,
            other => self.announce(other).await,
        }
    }

    fn key(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.config.key_prefix)
    }

    /// A key under this deployment's prefix.
    pub fn key_for(&self, suffix: &str) -> String {
        self.key(suffix)
    }

    /// A connection (for modules that keep their own keys).
    pub async fn conn(&self) -> anyhow::Result<Client> {
        self.connection().await
    }

    /// Announce a change to the other instances.
    pub async fn announce(&self, message: &Message) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        self.publish(&conn, message).await
    }

    pub fn channel(&self) -> String {
        self.key("bans:events")
    }

    /// Where to connect, with current credentials.
    async fn target(&self) -> anyhow::Result<Endpoint> {
        let mut endpoint = Endpoint::parse(&self.config.url)?;
        endpoint.sentinel_password = self.sentinel_password.clone();
        let target = &mut endpoint.target;
        if let Some(password) = &self.password {
            target.password = Some(password.clone());
        }
        if let Some(object_id) = &self.config.managed_identity_object_id {
            let token = crate::azure::managed_identity_token(
                &self.imds,
                RESOURCE,
                self.config.managed_identity_client_id.as_deref(),
                &self.token,
            )
            .await
            .context("managed identity token for Redis")?;
            target.username = Some(object_id.clone());
            target.password = Some(token);
        }
        Ok(endpoint)
    }

    /// Whether connections must be renewed (token-based authentication).
    pub fn renews(&self) -> bool {
        self.config.managed_identity_object_id.is_some()
    }

    /// The shared connection: a new one if it failed (or, with tokens,
    /// before they expire).
    async fn connection(&self) -> anyhow::Result<Client> {
        if let Some(conn) = self.usable_connection() {
            return Ok(conn);
        }
        let _connecting = self.connecting.lock().await;
        if let Some(conn) = self.usable_connection() {
            return Ok(conn);
        }
        let conn = Client::discover(
            &self.target().await?,
            None,
            Duration::from_secs(5),
            self.timeout(),
        )
        .await
        .context("connecting to Redis")?;
        self.conn
            .store(Some(std::sync::Arc::new((conn.clone(), Instant::now()))));
        Ok(conn)
    }

    fn usable_connection(&self) -> Option<Client> {
        let current = self.conn.load();
        let (conn, created) = current.as_deref()?;
        (!conn.is_closed() && (!self.renews() || created.elapsed() < TOKEN_CONNECTION_TTL))
            .then(|| conn.clone())
    }

    /// Count one event in the window; the window index is part of the key.
    pub async fn hit(&self, key: &str, window: u64, window_secs: u64) -> anyhow::Result<u64> {
        let conn = self.connection().await?;
        let key = format!("{}rl:{key}:{window}", self.config.key_prefix);
        let count = conn
            .eval(COUNTER, &[&key], &[&(window_secs * 2).to_string()])
            .await?
            .int()?;
        Ok(count.max(0) as u64)
    }

    /// Count one event of `key` in `window`: that window's count and the
    /// one before's.
    pub async fn hit_sliding(
        &self,
        key: &str,
        window: u64,
        window_secs: u64,
    ) -> anyhow::Result<(u64, u64)> {
        let conn = self.connection().await?;
        let key = format!("{}sw:{key}", self.config.key_prefix);
        let args = [
            window.to_string(),
            window.saturating_sub(1).to_string(),
            window.saturating_sub(2).to_string(),
            window_secs.saturating_mul(2).to_string(),
        ];
        let reply = conn
            .eval(SLIDING, &[&key], &[&args[0], &args[1], &args[2], &args[3]])
            .await?;
        let crate::redis::Value::Array(counts) = reply else {
            anyhow::bail!("Redis: counter reply is not an array");
        };
        let mut counts = counts.into_iter();
        let (Some(current), Some(previous)) = (counts.next(), counts.next()) else {
            anyhow::bail!("Redis: counter reply is short");
        };
        Ok((current.int()?.max(0) as u64, previous.int()?.max(0) as u64))
    }

    /// Take one request of `rate` from `key`'s bucket: 0, or the
    /// microseconds until one may be taken.
    pub async fn take(&self, key: &str, rate: Rate) -> anyhow::Result<u64> {
        // Lua's numbers are doubles: exact below 2^53 microseconds.
        const LONGEST: u64 = 1 << 50;
        let interval = rate.interval_ns().div_ceil(1_000).clamp(1, LONGEST);
        let bucket = interval.saturating_mul(rate.burst.max(1)).min(LONGEST);
        let conn = self.connection().await?;
        let key = format!("{}tb:{key}", self.config.key_prefix);
        let wait = conn
            .eval(
                BUCKET,
                &[&key],
                &[&interval.to_string(), &bucket.to_string()],
            )
            .await?
            .int()?;
        Ok(wait.max(0) as u64)
    }

    async fn publish(&self, conn: &Client, message: &Message) -> anyhow::Result<()> {
        conn.publish(&self.channel(), &wafi_common::json::to_string(message)?)
            .await
    }

    /// Store an entry in a shared table and announce it.
    async fn put<T: Serialize>(
        &self,
        table: &str,
        field: &str,
        value: &T,
        message: &Message,
    ) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        conn.hset(
            &self.key(table),
            field,
            &wafi_common::json::to_string(value)?,
        )
        .await?;
        self.publish(&conn, message).await
    }

    /// Record that the entry under `key` is removed on purpose, before it
    /// goes: an instance that still holds it then drops it, rather than
    /// taking Redis to have lost it.
    pub(super) async fn record_removal(&self, conn: &Client, key: &str) -> anyhow::Result<()> {
        let at = super::state::now().to_string();
        conn.hset(&self.key(REMOVED), key, &at).await
    }

    /// The removals remembered; older ones are forgotten.
    pub(super) async fn removals(
        &self,
        conn: &Client,
        now: u64,
    ) -> anyhow::Result<BTreeMap<String, u64>> {
        let mut removed = BTreeMap::new();
        let mut old = Vec::new();
        for (key, at) in conn.hgetall(&self.key(REMOVED)).await? {
            match at.parse::<u64>() {
                Ok(at) if at.saturating_add(REMOVAL_KEPT_SECS) > now => {
                    removed.insert(key, at);
                }
                _ => old.push(key),
            }
        }
        if let Err(e) = conn.hdel(&self.key(REMOVED), &old).await {
            tracing::debug!(error = %format!("{e:#}"), "old removals not forgotten");
        }
        Ok(removed)
    }

    /// Write what Redis had lost; once one write fails, the rest wait.
    pub async fn write_back(&self, changes: Vec<Message>) {
        let mut down = false;
        for change in changes {
            if !down {
                down = !self.share(change).await;
            } else if let Some(key) = change_key(&change) {
                self.settle(key, Some(Pending::Change(change)));
            }
        }
    }

    /// Remove an entry from a shared table and announce it.
    async fn remove(&self, table: &str, field: &str, message: &Message) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        if let Some(key) = change_key(message) {
            self.record_removal(&conn, &key).await?;
        }
        conn.hdel(&self.key(table), &[field]).await?;
        self.publish(&conn, message).await
    }

    /// A shared table's live entries; expired ones are removed from Redis.
    async fn live<T: serde::de::DeserializeOwned + Expiring + 'static>(
        &self,
        conn: &Client,
        table: &str,
        now: u64,
    ) -> anyhow::Result<Vec<T>> {
        let all = conn.hgetall(&self.key(table)).await?;
        let mut live = Vec::new();
        let mut expired = Vec::new();
        for (field, value) in all {
            match wafi_common::json::from_str::<T>(&value) {
                Ok(entry) if entry.until() > now => live.push(entry),
                _ => expired.push(field),
            }
        }
        // Only tidying: a read-only replica refuses it, and the entries are
        // left out either way.
        if let Err(e) = conn.hdel(&self.key(table), &expired).await {
            tracing::debug!(error = %format!("{e:#}"), "expired shared entries not removed");
        }
        Ok(live)
    }

    pub async fn ban(&self, ban: &Ban) -> anyhow::Result<()> {
        self.put(
            "bans",
            &ban_field(ban),
            ban,
            &Message::Ban { ban: ban.clone() },
        )
        .await
    }

    /// Lift a client ban (`net` its client network) or a network ban.
    pub async fn unban(
        &self,
        net: wafi_common::cidr::IpNet,
        prefix_len: Option<u8>,
    ) -> anyhow::Result<()> {
        let field = match prefix_len {
            Some(_) => net.to_string(),
            None => net.addr().to_string(),
        };
        self.remove(
            "bans",
            &field,
            &Message::Unban {
                ip: net.addr(),
                prefix_len,
            },
        )
        .await
    }

    pub async fn throttle(&self, throttle: &Throttle) -> anyhow::Result<()> {
        self.put(
            "throttles",
            &super::ipset::client_key(throttle.ip).to_string(),
            throttle,
            &Message::Throttle {
                throttle: throttle.clone(),
            },
        )
        .await
    }

    pub async fn unthrottle(&self, ip: IpAddr) -> anyhow::Result<()> {
        self.remove(
            "throttles",
            &super::ipset::client_key(ip).to_string(),
            &Message::Unthrottle { ip },
        )
        .await
    }

    pub async fn ban_ja4(&self, ban: &Ja4Ban) -> anyhow::Result<()> {
        self.put(
            "ja4_bans",
            &ban.ja4,
            ban,
            &Message::Ja4Ban { ban: ban.clone() },
        )
        .await
    }

    pub async fn unban_ja4(&self, ja4: &str) -> anyhow::Result<()> {
        self.remove(
            "ja4_bans",
            ja4,
            &Message::Ja4Unban {
                ja4: ja4.to_string(),
            },
        )
        .await
    }

    pub async fn flag_asn(&self, flag: &AsnFlag) -> anyhow::Result<()> {
        self.put(
            "asn_flags",
            &flag.asn.to_string(),
            flag,
            &Message::Asn { flag: flag.clone() },
        )
        .await
    }

    pub async fn clear_asn(&self, asn: u32) -> anyhow::Result<()> {
        self.remove("asn_flags", &asn.to_string(), &Message::AsnClear { asn })
            .await
    }

    pub async fn set_under_attack(&self, mode: Option<&UnderAttack>) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        match mode {
            Some(mode) => {
                let ttl = mode.until.saturating_sub(super::state::now()).max(1);
                conn.set_ex(
                    &self.key("under_attack"),
                    &wafi_common::json::to_string(mode)?,
                    ttl,
                )
                .await?;
            }
            None => {
                self.record_removal(&conn, "under_attack").await?;
                conn.del(&self.key("under_attack")).await?;
            }
        }
        self.publish(
            &conn,
            &Message::UnderAttack {
                mode: mode.cloned(),
            },
        )
        .await
    }

    /// The shared ban list; expired entries are removed from Redis.
    pub async fn bans(&self, now: u64) -> anyhow::Result<Vec<Ban>> {
        let conn = self.connection().await?;
        self.live(&conn, "bans", now).await
    }

    /// Everything shared; expired entries are removed from Redis.
    pub async fn snapshot(&self, now: u64) -> anyhow::Result<Snapshot> {
        let conn = self.connection().await?;
        let under_attack = conn.get(&self.key("under_attack")).await?;
        let mut snapshot = Snapshot {
            removed: BTreeMap::new(),
            bans: self.live(&conn, "bans", now).await?,
            throttles: self.live(&conn, "throttles", now).await?,
            ja4_bans: self.live(&conn, "ja4_bans", now).await?,
            asn_flags: self.live(&conn, "asn_flags", now).await?,
            under_attack: under_attack
                .and_then(|m| wafi_common::json::from_str::<UnderAttack>(&m).ok())
                .filter(|m| m.until > now),
        };
        // After the tables: what went between the reads is then listed here.
        snapshot.removed = self.removals(&conn, now).await?;
        Ok(snapshot)
    }

    /// Add to a client's shared reputation; its new value. `now_ms` and
    /// `half_life_ms` in milliseconds.
    pub async fn add_score(
        &self,
        client: IpAddr,
        points: f64,
        now_ms: u64,
        half_life_ms: u64,
    ) -> anyhow::Result<f64> {
        let conn = self.connection().await?;
        let key = self.key(&format!("rep:{client}"));
        let args = [
            now_ms.to_string(),
            half_life_ms.max(1).to_string(),
            points.to_string(),
            // Kept for ten half-lives (a thousandth of what it was).
            (half_life_ms / 1000 * 10).max(60).to_string(),
        ];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let value = conn
            .eval(SCORE, &[&key], &args)
            .await?
            .text()?
            .unwrap_or_default();
        Ok(value.parse()?)
    }

    pub async fn announce_score(&self, ip: IpAddr, value: f64, at: u64) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        self.publish(&conn, &Message::Score { ip, value, at }).await
    }

    /// Record one hashed object ID in a shared HyperLogLog key for cluster-wide
    /// BOLA distinct-object cardinality (stores only a 16-hex-char hash, never
    /// raw object IDs).
    pub async fn bola_add(&self, key: &str, id_hash: u64, window_secs: u64) -> anyhow::Result<u64> {
        let conn = self.connection().await?;
        let full_key = self.key(key);
        let id_arg = format!("{id_hash:016x}");
        let ttl_arg = window_secs.max(1).to_string();
        let val = conn
            .eval(BOLA_HLL, &[&full_key], &[&id_arg, &ttl_arg])
            .await?;
        match val {
            crate::redis::Value::Int(n) => Ok(n.max(0) as u64),
            other => Ok(other.text()?.unwrap_or_default().parse().unwrap_or(0)),
        }
    }

    /// Short-lived values (login detection) under this deployment's prefix,
    /// in one round trip.
    pub async fn values(&self, suffixes: &[String]) -> anyhow::Result<Vec<Option<String>>> {
        let conn = self.connection().await?;
        let keys: Vec<String> = suffixes.iter().map(|s| self.key(s)).collect();
        let mut args: Vec<&[u8]> = vec![b"MGET"];
        args.extend(keys.iter().map(|k| k.as_bytes()));
        let crate::redis::Value::Array(items) = conn.cmd(&args).await? else {
            anyhow::bail!("MGET gave no array");
        };
        anyhow::ensure!(items.len() == keys.len(), "MGET gave the wrong count");
        items.into_iter().map(crate::redis::Value::text).collect()
    }

    /// Set a short-lived value for `ttl` seconds; whether none was set.
    /// `keep`: an existing one is left as it is.
    pub async fn put_value(
        &self,
        suffix: &str,
        value: &str,
        ttl: u64,
        keep: bool,
    ) -> anyhow::Result<bool> {
        let conn = self.connection().await?;
        let key = self.key(suffix);
        let ttl = ttl.max(1).to_string();
        let set: [&[u8]; 6] = [
            b"SET",
            key.as_bytes(),
            value.as_bytes(),
            b"EX",
            ttl.as_bytes(),
            b"NX",
        ];
        let new = !matches!(conn.cmd(&set).await?, crate::redis::Value::Nil);
        if !new && !keep {
            conn.cmd(&set[..5]).await?;
        }
        Ok(new)
    }

    /// Delete short-lived values.
    pub async fn forget(&self, suffixes: &[String]) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        for suffix in suffixes {
            conn.del(&self.key(suffix)).await?;
        }
        Ok(())
    }

    /// Persist a site's updated OpenAPI contract JSON in Redis, with when it
    /// was made (Unix seconds), and notify peer gateway instances to
    /// hot-reload it.
    pub async fn put_api_contract(
        &self,
        site: &str,
        doc_json: &str,
        at: u64,
    ) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        conn.hset(&self.key("api_contract_times"), site, &at.to_string())
            .await?;
        conn.hset(&self.key("api_contracts"), site, doc_json)
            .await?;
        self.publish(
            &conn,
            &Message::ApiContract {
                site: site.to_string(),
            },
        )
        .await
    }

    /// When the shared contract of `site` was made (0: unknown).
    async fn contract_time(&self, site: &str) -> anyhow::Result<u64> {
        let conn = self.connection().await?;
        let at = conn.hget(&self.key("api_contract_times"), site).await?;
        Ok(at.and_then(|at| at.parse().ok()).unwrap_or(0))
    }

    /// Fetch one site's shared OpenAPI contract JSON from Redis.
    pub async fn get_api_contract(&self, site: &str) -> anyhow::Result<Option<String>> {
        let conn = self.connection().await?;
        conn.hget(&self.key("api_contracts"), site).await
    }

    /// Fetch all shared per-site OpenAPI contracts from Redis (startup catch-up).
    pub async fn all_api_contracts(
        &self,
    ) -> anyhow::Result<std::collections::HashMap<String, String>> {
        let conn = self.connection().await?;
        conn.hgetall(&self.key("api_contracts")).await
    }

    /// A pub/sub subscription to changes.
    pub async fn subscribe(&self) -> anyhow::Result<Subscription> {
        Subscription::discover(
            &self.target().await?,
            None,
            Duration::from_secs(5),
            &[&self.channel()],
        )
        .await
    }
}

/// Run a Redis operation with the configured timeout, counting failures.
pub async fn attempt<T>(
    shared: &Shared,
    what: &str,
    op: impl Future<Output = anyhow::Result<T>>,
) -> Option<T> {
    match tokio::time::timeout(shared.timeout(), op).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(e)) => {
            shared.warn(what, &format!("{e:#}"));
            None
        }
        Err(_) => {
            shared.warn(what, "timed out");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared() -> Shared {
        let config = RedisConfig {
            url: "redis://127.0.0.1:1".into(),
            sentinel_password_file: None,
            password_file: None,
            managed_identity_object_id: None,
            managed_identity_client_id: None,
            key_prefix: default_prefix(),
            timeout_ms: 100,
            resync_secs: default_resync(),
            collections_sync_ms: 0,
        };
        let errors = wafi_common::metrics::IntCounter::new("e", "e").unwrap();
        let unshared = wafi_common::metrics::IntGauge::new("u", "u").unwrap();
        Shared::new(config, errors, unshared).unwrap()
    }

    fn ban(ip: &str, created: u64) -> Ban {
        Ban {
            ip: ip.parse().unwrap(),
            until: super::super::state::now() + 600,
            created,
            reason: "t".into(),
            prefix_len: None,
        }
    }

    fn banned(snapshot: &Snapshot) -> Vec<String> {
        let mut ips: Vec<String> = snapshot.bans.iter().map(|b| b.ip.to_string()).collect();
        ips.sort();
        ips
    }

    #[tokio::test]
    async fn changes_redis_refuses_outlive_a_resync_until_replaced() {
        let shared = shared();
        let now = super::super::state::now();
        // Nothing listens: both are kept.
        assert!(
            !shared
                .share(Message::Ban {
                    ban: ban("192.0.2.1", now)
                })
                .await
        );
        let ip = "192.0.2.2".parse().unwrap();
        assert!(
            !shared
                .share(Message::Unban {
                    ip,
                    prefix_len: None
                })
                .await
        );
        let mut snapshot = Snapshot {
            bans: vec![ban("192.0.2.2", now - 60), ban("192.0.2.3", now)],
            ..Default::default()
        };
        shared.overlay(&mut snapshot);
        assert_eq!(banned(&snapshot), ["192.0.2.1", "192.0.2.3"]);
        // Another instance banned it again since: theirs stands.
        let mut newer = Snapshot {
            bans: vec![ban("192.0.2.2", now + 60)],
            ..Default::default()
        };
        shared.overlay(&mut newer);
        assert_eq!(banned(&newer), ["192.0.2.1", "192.0.2.2"]);
        // And an announcement of the other one replaces the kept unban.
        shared.superseded(&Message::Ban {
            ban: ban("192.0.2.1", now + 60),
        });
        let mut empty = Snapshot::default();
        shared.overlay(&mut empty);
        assert!(empty.bans.is_empty(), "{:?}", banned(&empty));
    }

    /// The bucket script against a server (WAFI_TEST_REDIS_URL): as many at
    /// once as the burst, then one per interval, the key expiring once full.
    #[tokio::test]
    async fn buckets_in_redis_take_a_burst_then_the_rate() {
        let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
            return;
        };
        let password_file = std::env::var("WAFI_TEST_REDIS_PASSWORD").ok().map(|p| {
            let file = wafi_common::scratch::Scratch::file("wafi-redis-password", "txt");
            std::fs::write(&file, p).unwrap();
            file
        });
        let config = RedisConfig {
            url,
            password_file: password_file.as_ref().map(|f| f.to_path_buf()),
            sentinel_password_file: None,
            managed_identity_object_id: None,
            managed_identity_client_id: None,
            key_prefix: format!("wafi-test-{}:", std::process::id()),
            timeout_ms: 2_000,
            resync_secs: default_resync(),
            collections_sync_ms: 0,
        };
        let errors = wafi_common::metrics::IntCounter::new("e", "e").unwrap();
        let unshared = wafi_common::metrics::IntGauge::new("u", "u").unwrap();
        let shared = Shared::new(config, errors, unshared).unwrap();
        let rate = Rate {
            requests: 10,
            window_secs: 1,
            burst: 3,
        };
        let mut taken = 0;
        let mut wait = 0;
        for _ in 0..10 {
            match shared.take("edge", rate).await.unwrap() {
                0 => taken += 1,
                micros => wait = micros,
            }
        }
        // The burst, and at most what refilled while asking.
        assert!((3..=5).contains(&taken), "{taken}");
        assert!((1..=100_000).contains(&wait), "{wait}");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(shared.take("edge", rate).await.unwrap(), 0);
        // Sliding counts: this window's and the one before's, whatever the
        // older ones held.
        for (window, want) in [(5, (1, 0)), (5, (2, 0)), (6, (1, 2)), (7, (1, 1))] {
            assert_eq!(shared.hit_sliding("s", window, 60).await.unwrap(), want);
        }
        assert_eq!(shared.hit_sliding("s", 9, 60).await.unwrap(), (1, 0));
        // Long windows keep their precision and expiry.
        let slow = Rate::new(2, 86_400 * 365);
        assert_eq!(shared.take("slow", slow).await.unwrap(), 0);
        assert_eq!(shared.take("slow", slow).await.unwrap(), 0);
        let wait = shared.take("slow", slow).await.unwrap();
        assert!(wait > 86_400 * 180 * 1_000_000, "{wait}");
    }
}
