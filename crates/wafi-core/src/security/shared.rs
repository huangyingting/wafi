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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::ratelimit::Rate;
use crate::redis::{Client, Endpoint, Subscription};

use super::circuit::Circuit;
use super::state::{AsnFlag, Ban, Expiring, Ja4Ban, Throttle, UnderAttack};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    /// `redis://host:6379`, or `rediss://` for TLS (Azure Managed Redis:
    /// `rediss://<name>.<region>.redis.azure.net:10000`). Several addresses
    /// (`redis://a:6379,b:6379`) use the primary among them;
    /// `redis-sentinel://s1,s2,s3#<master>` asks Redis Sentinel for it.
    pub url: String,
    /// With `rediss://`, CA certificates (PEM) trusted instead of the
    /// system's roots, for servers and sentinels alike.
    pub ca_file: Option<PathBuf>,
    /// With `rediss://`, the client certificate (PEM, with its chain) and
    /// key presented to servers and sentinels.
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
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
/// How often a Redis that stopped answering is probed.
const PROBE_EVERY: Duration = Duration::from_secs(1);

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
            self.cert_file.is_some() == self.key_file.is_some(),
            "security.redis: cert_file and key_file go together"
        );
        anyhow::ensure!(
            endpoint.target.tls || (self.ca_file.is_none() && self.cert_file.is_none()),
            "security.redis: ca_file, cert_file and key_file need a rediss:// url"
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

/// A set, and a bit string, that live `ARGV[1]` seconds from their first
/// write.
const SET_ADD: &str = "redis.call('SADD', KEYS[1], unpack(ARGV, 2)) \
     if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end \
     return 0";
const SET_HAS: &str = "for i = 1, #ARGV do \
     if redis.call('SISMEMBER', KEYS[1], ARGV[i]) == 0 then return 0 end end return 1";
const BITS_SET: &str = "for i = 2, #ARGV do redis.call('SETBIT', KEYS[1], ARGV[i], 1) end \
     if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end \
     return 0";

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
    /// When each entry here was made, by change key: one pass over the
    /// lists, for a caller that looks up many.
    fn index(&self) -> HashMap<String, u64> {
        self.changes()
            .filter_map(|change| Some((change_key(&change)?, made(&change)?)))
            .collect()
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
    /// `local` holds one entry for a key at most.
    pub fn keep_lost(&mut self, local: &Snapshot, now: u64) -> Vec<Message> {
        let here = self.index();
        let lost: Vec<Message> = local
            .changes()
            .filter(|change| !lapsed(change, now))
            .filter(|change| {
                change_key(change).is_some_and(|key| {
                    !here.contains_key(&key) && self.removed.get(&key).copied() < made(change)
                })
            })
            .collect();
        for change in &lost {
            self.add(change);
        }
        lost
    }

    /// Make this snapshot show `changes`, at most one for each key, in one
    /// pass over its lists.
    fn apply_all(&mut self, changes: &[&Message]) {
        let changed: HashSet<String> = changes.iter().filter_map(|c| change_key(c)).collect();
        let client = super::ipset::client_key;
        self.bans
            .retain(|b| !changed.contains(&format!("ban:{}", ban_field(b))));
        self.throttles
            .retain(|t| !changed.contains(&format!("throttle:{}", client(t.ip))));
        self.ja4_bans
            .retain(|b| !changed.contains(&format!("ja4:{}", b.ja4)));
        self.asn_flags
            .retain(|f| !changed.contains(&format!("asn:{}", f.asn)));
        for change in changes {
            self.add(change);
        }
    }

    /// Add the entry `change` makes, where none is held under its key.
    fn add(&mut self, change: &Message) {
        match change {
            Message::Ban { ban } => self.bans.push(ban.clone()),
            Message::Throttle { throttle } => self.throttles.push(throttle.clone()),
            Message::Ja4Ban { ban } => self.ja4_bans.push(ban.clone()),
            Message::Asn { flag } => self.asn_flags.push(flag.clone()),
            Message::UnderAttack { mode } => self.under_attack = mode.clone(),
            Message::Unban { .. }
            | Message::Unthrottle { .. }
            | Message::Ja4Unban { .. }
            | Message::AsnClear { .. }
            | Message::Score { .. }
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
    #[cfg(test)]
    tests::FIELDS.with(|n| n.set(n.get() + 1));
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
    /// Open while Redis does not answer.
    circuit: Circuit,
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
        // Files that cannot be used stop the start.
        let client = config.cert_file.as_deref().zip(config.key_file.as_deref());
        if config.ca_file.is_some() || client.is_some() {
            crate::redis::tls_config(config.ca_file.as_deref(), client)
                .context("security.redis")?;
        }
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
            circuit: Circuit::default(),
            last_warning: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Show the circuit's state in `gauge`.
    pub(super) fn reporting(mut self, gauge: wafi_common::metrics::IntGauge) -> Self {
        self.circuit.gauge = gauge;
        self
    }

    /// An operation got no answer in time.
    fn stalled(&self) {
        if self.circuit.timed_out() {
            tracing::warn!(
                "Redis does not answer: using local state without waiting until it does"
            );
        }
    }

    /// Wait until the circuit has opened and Redis answers a probe again.
    /// Without this running, the circuit never opens.
    pub(super) async fn recovered(&self) {
        self.circuit.tripped().await;
        loop {
            tokio::time::sleep(PROBE_EVERY).await;
            // Each probe on a connection of its own: one that stopped
            // answering may still owe replies.
            self.conn.store(None);
            let probe = async {
                let conn = self.connect().await?;
                conn.cmd(&[b"PING"]).await
            };
            match probe.await {
                Ok(_) => break,
                Err(e) => {
                    tracing::debug!(error = %format!("{e:#}"), "Redis still does not answer")
                }
            }
        }
        self.circuit.close();
        tracing::info!("Redis answers again");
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
        let there = snapshot.index();
        let mut outbox = self.outbox.lock().unwrap();
        outbox.entries.retain(|key, u| match &u.change {
            Pending::Change(change) => {
                !lapsed(change, now) && there.get(key).is_none_or(|made| *made <= u.at)
            }
            Pending::Contract { .. } => true,
        });
        let waiting: Vec<&Message> = outbox
            .entries
            .values()
            .filter_map(|entry| match &entry.change {
                Pending::Change(change) => Some(change),
                Pending::Contract { .. } => None,
            })
            .collect();
        snapshot.apply_all(&waiting);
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

    /// TLS with the configured files, read at each connection so that a
    /// renewed certificate is used; None for the system's roots alone.
    fn tls(&self) -> anyhow::Result<Option<std::sync::Arc<rustls::ClientConfig>>> {
        let config = &self.config;
        let client = config.cert_file.as_deref().zip(config.key_file.as_deref());
        if config.ca_file.is_none() && client.is_none() {
            return Ok(None);
        }
        crate::redis::tls_config(config.ca_file.as_deref(), client)
            .context("security.redis")
            .map(Some)
    }

    /// Whether connections must be renewed (token-based authentication).
    pub fn renews(&self) -> bool {
        self.config.managed_identity_object_id.is_some()
    }

    /// The shared connection: a new one if it failed (or, with tokens,
    /// before they expire). Refused while the circuit is open.
    async fn connection(&self) -> anyhow::Result<Client> {
        anyhow::ensure!(
            !self.circuit.is_open(),
            "Redis does not answer; using local state"
        );
        self.connect().await
    }

    async fn connect(&self) -> anyhow::Result<Client> {
        if let Some(conn) = self.usable_connection() {
            return Ok(conn);
        }
        let _connecting = self.connecting.lock().await;
        if let Some(conn) = self.usable_connection() {
            return Ok(conn);
        }
        let conn = Client::discover(
            &self.target().await?,
            self.tls()?,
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

    /// Add `members` to the set at `suffix`, which lives `ttl` seconds.
    pub async fn add_members(
        &self,
        suffix: &str,
        members: &[&str],
        ttl: u64,
    ) -> anyhow::Result<()> {
        self.script_on(SET_ADD, suffix, ttl, members).await
    }

    /// Whether the set at `suffix` holds every one of `members`.
    pub async fn has_members(&self, suffix: &str, members: &[&str]) -> anyhow::Result<bool> {
        let conn = self.connection().await?;
        let key = self.key(suffix);
        let found = conn.eval(SET_HAS, &[&key], members).await?;
        Ok(matches!(found, crate::redis::Value::Int(1)))
    }

    /// Set the bits at `offsets` of `suffix`, which lives `ttl` seconds.
    pub async fn set_bits(&self, suffix: &str, offsets: &[u16], ttl: u64) -> anyhow::Result<()> {
        let offsets: Vec<String> = offsets.iter().map(ToString::to_string).collect();
        let offsets: Vec<&str> = offsets.iter().map(String::as_str).collect();
        self.script_on(BITS_SET, suffix, ttl, &offsets).await
    }

    async fn script_on(
        &self,
        script: &str,
        suffix: &str,
        ttl: u64,
        args: &[&str],
    ) -> anyhow::Result<()> {
        let conn = self.connection().await?;
        let key = self.key(suffix);
        let ttl = ttl.max(1).to_string();
        let mut all = vec![ttl.as_str()];
        all.extend_from_slice(args);
        conn.eval(script, &[&key], &all).await?;
        Ok(())
    }

    /// The bytes at `suffix`, if any.
    pub async fn bytes(&self, suffix: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let conn = self.connection().await?;
        let key = self.key(suffix);
        match conn.cmd(&[b"GET", key.as_bytes()]).await? {
            crate::redis::Value::Nil => Ok(None),
            crate::redis::Value::Bulk(bytes) => Ok(Some(bytes)),
            other => anyhow::bail!("GET gave {other:?}"),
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
            self.tls()?,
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
    // Not waited for while Redis does not answer.
    if shared.circuit.is_open() {
        return None;
    }
    match tokio::time::timeout(shared.timeout(), op).await {
        Ok(Ok(value)) => {
            shared.circuit.answered();
            Some(value)
        }
        Ok(Err(e)) => {
            // A command's own timeout.
            if e.chain().any(|c| c.is::<tokio::time::error::Elapsed>()) {
                shared.stalled();
            }
            shared.warn(what, &format!("{e:#}"));
            None
        }
        Err(_) => {
            shared.stalled();
            shared.warn(what, "timed out");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Ban fields made on this thread: the work of comparing bans.
        pub(super) static FIELDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn a_resync_reads_each_entry_a_fixed_number_of_times() {
        const N: usize = 2000;
        let shared = shared();
        let now = super::super::state::now();
        let bans: Vec<Ban> = (0..N as u32)
            .map(|i| ban(&std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string(), now))
            .collect();
        let local = Snapshot {
            bans: bans.clone(),
            ..Default::default()
        };
        // Redis as it was, holding half, and flushed.
        for held in [N, N / 2, 0] {
            let mut redis = Snapshot {
                bans: bans[..held].to_vec(),
                ..Default::default()
            };
            FIELDS.set(0);
            assert_eq!(redis.keep_lost(&local, now).len(), N - held);
            assert_eq!(redis.bans.len(), N);
            assert!(FIELDS.get() <= 3 * N, "{held} held: {}", FIELDS.get());
        }
        // Every ban waiting for Redis, over one that holds them all.
        for ban in &bans {
            let change = Message::Ban { ban: ban.clone() };
            shared.settle(change_key(&change).unwrap(), Some(Pending::Change(change)));
        }
        let mut redis = Snapshot {
            bans,
            ..Default::default()
        };
        FIELDS.set(0);
        shared.overlay(&mut redis);
        assert_eq!(redis.bans.len(), N);
        assert!(FIELDS.get() <= 3 * N, "overlay: {}", FIELDS.get());
    }

    fn shared() -> Shared {
        let config = RedisConfig {
            url: "redis://127.0.0.1:1".into(),
            ca_file: None,
            cert_file: None,
            key_file: None,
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

    /// A server that reads and answers PING only once told to.
    async fn silent_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", listener.local_addr().unwrap());
        let answering = std::sync::Arc::new(AtomicBool::new(false));
        let answers = answering.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let answers = answers.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n @ 1..) = stream.read(&mut buf).await {
                        if answers.load(Ordering::Relaxed)
                            && buf[..n].windows(4).any(|w| w == b"PING")
                            && stream.write_all(b"+PONG\r\n").await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        (url, answering)
    }

    #[tokio::test]
    async fn a_redis_that_does_not_answer_is_not_waited_for() {
        let (url, answering) = silent_server().await;
        let config: RedisConfig =
            toml::from_str(&format!("url = \"{url}\"\ntimeout_ms = 100")).unwrap();
        let errors = wafi_common::metrics::IntCounter::new("e", "e").unwrap();
        let unshared = wafi_common::metrics::IntGauge::new("u", "u").unwrap();
        let gauge = wafi_common::metrics::IntGauge::new("open", "open").unwrap();
        let shared = std::sync::Arc::new(
            Shared::new(config, errors, unshared)
                .unwrap()
                .reporting(gauge.clone()),
        );
        let probing = shared.clone();
        let recovered = tokio::spawn(async move { probing.recovered().await });
        tokio::task::yield_now().await;
        let take = async || {
            let rate = Rate {
                requests: 10,
                window_secs: 1,
                burst: 3,
            };
            let started = Instant::now();
            let taken = attempt(&shared, "take", shared.take("k", rate)).await;
            (taken, started.elapsed())
        };
        for _ in 0..3 {
            let (taken, waited) = take().await;
            assert!(taken.is_none() && waited >= Duration::from_millis(100));
        }
        assert_eq!(gauge.get(), 1);
        let started = Instant::now();
        for _ in 0..100 {
            assert!(take().await.0.is_none());
        }
        // 100 operations without one timeout's wait between them.
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(shared.conn().await.is_err());

        answering.store(true, std::sync::atomic::Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(10), recovered)
            .await
            .expect("the probe closes the circuit")
            .unwrap();
        assert_eq!(gauge.get(), 0);
        assert!(shared.conn().await.is_ok());
    }

    #[test]
    fn redis_tls_files_need_rediss_and_go_together() {
        let parse = |toml: &str| {
            let config: RedisConfig = toml::from_str(toml).unwrap();
            config.validate()
        };
        assert!(parse("url = \"rediss://h:1\"\nca_file = \"ca\"").is_ok());
        assert!(parse("url = \"redis://h:1\"\nca_file = \"ca\"").is_err());
        assert!(parse("url = \"rediss://h:1\"\ncert_file = \"c\"").is_err());
        assert!(
            parse("url = \"rediss-sentinel://h:1#m\"\ncert_file = \"c\"\nkey_file = \"k\"").is_ok()
        );
    }

    /// Shared state over TLS with a private CA and a client certificate, as
    /// `[security.redis]` names them.
    #[tokio::test]
    async fn shared_state_over_tls_with_a_client_certificate() {
        use wafi_common::test_env::require;
        let (Some(url), Some(ca), Some(cert), Some(key)) = (
            require("WAFI_TEST_REDIS_TLS_URL"),
            require("WAFI_TEST_REDIS_CA"),
            require("WAFI_TEST_REDIS_CLIENT_CERT"),
            require("WAFI_TEST_REDIS_CLIENT_KEY"),
        ) else {
            return;
        };
        let config: RedisConfig = toml::from_str(&format!(
            "url = \"{url}\"\nca_file = \"{ca}\"\ncert_file = \"{cert}\"\nkey_file = \"{key}\"\nkey_prefix = \"wafi-test-tls-{}:\"\ntimeout_ms = 2000",
            std::process::id()
        ))
        .unwrap();
        let errors = wafi_common::metrics::IntCounter::new("e", "e").unwrap();
        let unshared = wafi_common::metrics::IntGauge::new("u", "u").unwrap();
        let shared = Shared::new(config, errors, unshared).unwrap();
        assert_eq!(shared.hit("tls", 1, 60).await.unwrap(), 1);
        shared.subscribe().await.unwrap();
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
            ca_file: None,
            cert_file: None,
            key_file: None,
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
