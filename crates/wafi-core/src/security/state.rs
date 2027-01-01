//! Security state: rate-limit buckets and event counters (both in tables of
//! bounded size) and what the edge enforces: address and network bans, throttles, JA4 bans, flagged
//! networks (ASNs) and the under-attack mode. Enforcement survives restarts
//! through JSON files, and every change is announced on a broadcast channel
//! (`changes`), which the XDP guard follows (`admin::enforcement_stream`).

use super::ipset::client_key;
use crate::ratelimit::{Buckets, MAX_KEYS, Rate};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use wafi_common::cache::Cache;
use wafi_common::cidr::IpNet;
use wafi_common::current::CurrentOption;
use wafi_common::sharded::ShardedMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub ip: IpAddr,
    /// Unix seconds.
    pub until: u64,
    pub created: u64,
    pub reason: String,
    /// A network ban: `ip` is the network, this its prefix length. A client
    /// ban (an address, or an IPv6 /64) has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
}

impl Ban {
    /// What the ban covers: the network, or the client (an IPv4 address or
    /// an IPv6 /64).
    pub fn network(&self) -> IpNet {
        match self.prefix_len {
            Some(len) => IpNet::new(self.ip, len)
                .map(|n| n.trunc())
                .unwrap_or_else(|_| client_net(self.ip)),
            None => client_net(self.ip),
        }
    }
}

/// A client's network: an IPv4 address, or an IPv6 /64.
pub fn client_net(ip: IpAddr) -> IpNet {
    match client_key(ip) {
        IpAddr::V4(v4) => IpNet::V4(wafi_common::cidr::Ipv4Net::from(v4)),
        IpAddr::V6(v6) => IpNet::new(IpAddr::V6(v6), 64).expect("valid prefix"),
    }
}

/// A source slowed down: new connections per second in the driver (XDP),
/// requests per second at the edge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Throttle {
    pub ip: IpAddr,
    pub until: u64,
    pub created: u64,
    pub reason: String,
    pub connections_per_second: u32,
    pub requests_per_second: u32,
}

/// A TLS client fingerprint refused before the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4Ban {
    pub ja4: String,
    pub until: u64,
    pub created: u64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagAction {
    /// Browsers solve the challenge; other clients are rate-limited.
    Challenge,
    RateLimit,
}

/// A network (autonomous system) many banned clients came from: its
/// requests are challenged or rate-limited for a while.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AsnFlag {
    pub asn: u32,
    pub until: u64,
    pub created: u64,
    pub reason: String,
    pub action: FlagAction,
    /// For `rate_limit` (and `challenge` for non-browser clients).
    pub requests_per_minute: u32,
}

/// The under-attack mode (`[under_attack]`): browsers must hold a challenge
/// clearance, budgets tighten, the driver's SYN rates too.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnderAttack {
    pub since: u64,
    pub until: u64,
    pub reason: String,
    /// Turned on by the automatic trigger (and so off by it).
    #[serde(default)]
    pub auto: bool,
}

/// Something with an expiry.
pub trait Expiring {
    fn until(&self) -> u64;
}

impl Expiring for Ban {
    fn until(&self) -> u64 {
        self.until
    }
}
impl Expiring for Throttle {
    fn until(&self) -> u64 {
        self.until
    }
}
impl Expiring for Ja4Ban {
    fn until(&self) -> u64 {
        self.until
    }
}
impl Expiring for AsnFlag {
    fn until(&self) -> u64 {
        self.until
    }
}

/// A change to what the driver enforces, for the XDP guard.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    Ban {
        cidr: String,
    },
    Unban {
        cidr: String,
    },
    Throttle {
        cidr: String,
        connections_per_second: u32,
    },
    Unthrottle {
        cidr: String,
    },
    /// The under-attack mode began or ended (SYN rates scaled by this).
    Mode {
        syn_factor: f64,
    },
    /// The lists were replaced wholesale (a sync with other instances):
    /// take a fresh snapshot.
    Resync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Events counted in the current window, including this one.
    pub count: u64,
    /// Seconds until the window resets.
    pub retry_after: u64,
}

/// Counter keys longer than this are kept as their start and their SHA-256,
/// so that a request (a long path or header in a limit's `by`) cannot make
/// an entry large. Longer than any kept as it is, so the two cannot collide.
const MAX_KEY: usize = 128;

fn bounded(key: &str) -> Cow<'_, str> {
    if key.len() <= MAX_KEY {
        return Cow::Borrowed(key);
    }
    let start = (0..=MAX_KEY / 2)
        .rev()
        .find(|&i| key.is_char_boundary(i))
        .unwrap_or(0);
    let digest = wafi_common::sha256::Sha256::digest(key);
    let mut out = String::with_capacity(MAX_KEY + 1);
    out.push_str(&key[..start]);
    // Padded to one length: the start may be cut at a character.
    out.extend(std::iter::repeat_n('~', MAX_KEY / 2 - start));
    out.push('#');
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Cow::Owned(out)
}

struct Window {
    end: u64,
    count: u64,
    /// The count of the window before `end`'s.
    previous: u64,
}

/// The events of the last `window_secs`, estimated from those of the
/// current window and of the one before, as much of it as that span still
/// covers: a threshold cannot be doubled by straddling a window's edge.
fn sliding(current: u64, previous: u64, window_secs: u64, now: u64) -> u64 {
    let left = window_secs - now % window_secs;
    let carried = u128::from(previous) * u128::from(left) / u128::from(window_secs);
    current.saturating_add(u64::try_from(carried).unwrap_or(u64::MAX))
}

/// What is persisted besides bans.
#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    throttles: Vec<Throttle>,
    #[serde(default)]
    ja4_bans: Vec<Ja4Ban>,
    #[serde(default)]
    asn_flags: Vec<AsnFlag>,
    #[serde(default)]
    under_attack: Option<UnderAttack>,
}

/// How many networks of each prefix length are banned.
#[derive(Default)]
struct PrefixLengths {
    counts: std::sync::Mutex<HashMap<(bool, u8), usize>>,
    /// The lengths counted, as bits: IPv4's in one word, IPv6's in three.
    present: [AtomicU64; 4],
}

impl PrefixLengths {
    fn add(&self, net: IpNet) {
        self.change(net, true);
    }

    fn remove(&self, net: IpNet) {
        self.change(net, false);
    }

    fn change(&self, net: IpNet, add: bool) {
        let key = (net.addr().is_ipv4(), net.prefix_len());
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key).or_insert(0);
        *count = if add {
            *count + 1
        } else {
            count.saturating_sub(1)
        };
        let (word, bit) = Self::place(key.0, key.1);
        if *count > 0 {
            self.present[word].fetch_or(bit, Ordering::Relaxed);
        } else {
            self.present[word].fetch_and(!bit, Ordering::Relaxed);
        }
    }

    fn place(v4: bool, len: u8) -> (usize, u64) {
        let word = usize::from(!v4) + usize::from(len / 64);
        (word, 1 << (len % 64))
    }

    /// The lengths present in one address family.
    fn longest_first(&self, v4: bool) -> impl Iterator<Item = u8> + '_ {
        let (first, words) = if v4 { (0, 1) } else { (1, 3) };
        (0..words).rev().flat_map(move |i: u8| {
            let mut bits = self.present[first + usize::from(i)].load(Ordering::Relaxed);
            std::iter::from_fn(move || {
                let top = u8::try_from(bits.checked_ilog2()?).ok()?;
                bits &= !(1 << top);
                Some(i * 64 + top)
            })
        })
    }
}

pub struct State {
    /// Events counted in fixed windows: strikes toward a ban, escalation,
    /// behaviour detectors, and what is logged once.
    windows: Cache<String, Arc<Mutex<Window>>>,
    /// Rate limits' token buckets.
    buckets: Buckets<String>,
    /// Client bans, by client key.
    bans: ShardedMap<IpAddr, Ban>,
    /// Number of entries in `bans` (checked on every request).
    ban_count: AtomicUsize,
    /// Network bans, by network.
    net_bans: ShardedMap<IpNet, Ban>,
    /// The prefix lengths `net_bans` has: the ones a lookup tries.
    net_lengths: PrefixLengths,
    /// Whether there are any network bans (checked on every request).
    net_count: AtomicUsize,
    throttles: ShardedMap<IpAddr, Throttle>,
    throttle_count: AtomicUsize,
    ja4_bans: ShardedMap<String, Ja4Ban>,
    asn_flags: ShardedMap<u32, AsnFlag>,
    asn_flag_count: AtomicUsize,
    under_attack: CurrentOption<UnderAttack>,
    /// The SYN factor the under-attack mode applies in the driver.
    pub syn_factor: std::sync::Mutex<f64>,
    bans_file: Option<PathBuf>,
    enforcement_file: Option<PathBuf>,
    dirty: AtomicBool,
    /// Counts the changes to the lists, so that a snapshot fetched from
    /// Redis is not adopted over a change that arrived while it was fetched
    /// (`generation`).
    generation: AtomicU64,
    /// Handed over to a successor process: it owns the state file now.
    retired: AtomicBool,
    changes: tokio::sync::broadcast::Sender<Change>,
    /// Window evictions already reported.
    windows_reported: AtomicU64,
    /// Redis, when several instances share counters and enforcement.
    pub shared: Option<std::sync::Arc<super::shared::Shared>>,
}

pub fn now() -> u64 {
    wafi_common::util::unix_now() as u64
}

fn read_json<T: serde::de::DeserializeOwned + 'static>(
    path: &std::path::Path,
    what: &str,
) -> Option<T> {
    match std::fs::read(path) {
        Ok(raw) => match wafi_common::json::from_slice::<T>(&raw) {
            Ok(value) => Some(value),
            Err(e) => {
                tracing::warn!(error = %e, file = what, "ignoring a corrupt state file");
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!(error = %e, file = what, "could not read a state file");
            None
        }
    }
}

impl State {
    pub fn new(bans_file: Option<PathBuf>) -> Self {
        Self::with_shared(bans_file, None)
    }

    pub fn with_shared(
        bans_file: Option<PathBuf>,
        shared: Option<std::sync::Arc<super::shared::Shared>>,
    ) -> Self {
        let enforcement_file = bans_file
            .as_ref()
            .map(|f| f.with_file_name("enforcement.json"));
        let state = Self {
            windows: Cache::new(MAX_KEYS),
            buckets: Buckets::new(MAX_KEYS),
            bans: ShardedMap::new(),
            ban_count: AtomicUsize::new(0),
            net_bans: ShardedMap::new(),
            net_lengths: PrefixLengths::default(),
            net_count: AtomicUsize::new(0),
            throttles: ShardedMap::new(),
            throttle_count: AtomicUsize::new(0),
            ja4_bans: ShardedMap::new(),
            asn_flags: ShardedMap::new(),
            asn_flag_count: AtomicUsize::new(0),
            under_attack: CurrentOption::empty(),
            syn_factor: std::sync::Mutex::new(1.0),
            bans_file,
            enforcement_file,
            dirty: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            retired: AtomicBool::new(false),
            changes: tokio::sync::broadcast::channel(4096).0,
            windows_reported: AtomicU64::new(0),
            shared,
        };
        let now = now();
        if let Some(list) = state
            .bans_file
            .as_deref()
            .and_then(|p| read_json::<Vec<Ban>>(p, "bans"))
        {
            for ban in list.into_iter().filter(|b| b.until > now) {
                state.insert_ban(ban);
            }
            tracing::info!(
                bans = state.bans.len() + state.net_bans.len(),
                "restored address bans"
            );
        }
        if let Some(saved) = state
            .enforcement_file
            .as_deref()
            .and_then(|p| read_json::<Persisted>(p, "enforcement"))
        {
            for t in saved.throttles.into_iter().filter(|t| t.until > now) {
                state.insert_throttle(t);
            }
            for b in saved.ja4_bans.into_iter().filter(|b| b.until > now) {
                state.ja4_bans.insert(b.ja4.clone(), b);
            }
            for f in saved.asn_flags.into_iter().filter(|f| f.until > now) {
                if state.asn_flags.insert(f.asn, f).is_none() {
                    state.asn_flag_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            if let Some(mode) = saved.under_attack.filter(|m| m.until > now) {
                state.under_attack.store(Some(std::sync::Arc::new(mode)));
            }
        }
        state
    }

    /// Changes to what the driver enforces, from now on.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Change> {
        self.changes.subscribe()
    }

    fn announce(&self, change: Change) {
        let _ = self.changes.send(change);
    }

    /// Keys each of the tables of buckets and of windows keeps at most.
    pub fn set_max_keys(&self, max_keys: u64) {
        self.windows.set_capacity(max_keys);
        self.buckets.set_max_keys(max_keys);
    }

    /// Keys dropped to make room since the last call: (rate limits', event
    /// windows').
    pub fn take_evictions(&self) -> (u64, u64) {
        let total = self.windows.evictions();
        let reported = self.windows_reported.swap(total, Ordering::Relaxed);
        (
            self.buckets.take_evictions(),
            total.saturating_sub(reported),
        )
    }

    /// Takes one request of `rate` for `key`: or, when none is left, the
    /// seconds until one is. Shared between instances through Redis (on this
    /// instance alone while it fails).
    pub async fn take(&self, key: &str, rate: Rate) -> Result<(), u64> {
        // The Redis exchanges' futures are large: boxed, so that every
        // caller's future (the request paths', copied about) does not hold
        // one. A round trip dwarfs the allocation.
        if rate.requests != 0
            && let Some(shared) = &self.shared
            && let Some(wait) = Box::pin(super::shared::attempt(
                shared,
                "limit",
                shared.take(&bounded(key), rate),
            ))
            .await
        {
            return match wait {
                0 => Ok(()),
                micros => Err(micros.div_ceil(1_000_000)),
            };
        }
        self.take_local(key, rate)
    }

    /// [`take`](Self::take) on this instance only (limits that need no
    /// agreement, such as per-second throttles).
    pub fn take_local(&self, key: &str, rate: Rate) -> Result<(), u64> {
        // Nothing is allowed: no bucket to keep.
        if rate.requests == 0 {
            return Err(rate.window_secs.max(1));
        }
        self.buckets
            .take(
                bounded(key).as_ref(),
                rate.interval_ns(),
                rate.tolerance_ns(),
            )
            .map_err(|wait| wait.div_ceil(1_000_000_000).max(1))
    }

    /// Count one event for `key` in a fixed window of `window_secs`.
    pub async fn hit(&self, key: &str, window_secs: u64) -> Hit {
        let now = now();
        let window_secs = window_secs.max(1);
        if let Some(shared) = &self.shared {
            let window = now / window_secs;
            if let Some((current, previous)) = Box::pin(super::shared::attempt(
                shared,
                "count",
                shared.hit_sliding(&bounded(key), window, window_secs),
            ))
            .await
            {
                return Hit {
                    count: sliding(current, previous, window_secs, now),
                    retry_after: ((window + 1) * window_secs).saturating_sub(now).max(1),
                };
            }
        }
        self.count_at(key, window_secs, now, true)
    }

    /// [`hit`](Self::hit) on this instance only (counts that need no
    /// agreement, such as what is logged once).
    pub fn hit_local(&self, key: &str, window_secs: u64) -> Hit {
        self.hit_at(key, window_secs, now())
    }

    fn hit_at(&self, key: &str, window_secs: u64, now: u64) -> Hit {
        self.count_at(key, window_secs, now, false)
    }

    /// One event of `key` in its window; `slide` counts what of the window
    /// before is within `window_secs` too.
    fn count_at(&self, key: &str, window_secs: u64, now: u64, slide: bool) -> Hit {
        let window_secs = window_secs.max(1);
        let key = bounded(key);
        let window = self.windows.get(key.as_ref()).unwrap_or_else(|| {
            self.windows.get_or_insert_with(key.into_owned(), 1, || {
                Arc::new(Mutex::new(Window {
                    end: 0,
                    count: 0,
                    previous: 0,
                }))
            })
        });
        let mut entry = window.lock().unwrap_or_else(PoisonError::into_inner);
        if now >= entry.end {
            let end = (now / window_secs + 1) * window_secs;
            entry.previous = if end == entry.end + window_secs {
                entry.count
            } else {
                0
            };
            entry.end = end;
            entry.count = 0;
        }
        entry.count += 1;
        Hit {
            count: if slide {
                sliding(entry.count, entry.previous, window_secs, now)
            } else {
                entry.count
            },
            retry_after: entry.end.saturating_sub(now).max(1),
        }
    }

    // ----- bans

    fn insert_ban(&self, ban: Ban) {
        match ban.prefix_len {
            Some(_) => {
                let net = ban.network();
                // The length first: a lookup may try one with no ban yet,
                // never miss one with.
                self.net_lengths.add(net);
                if self.net_bans.insert(net, ban).is_none() {
                    self.net_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.net_lengths.remove(net);
                }
            }
            None => {
                if self.bans.insert(client_key(ban.ip), ban).is_none() {
                    self.ban_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn remove_ban(&self, net: IpNet, prefix: bool) -> Option<Ban> {
        if prefix {
            let removed = self.net_bans.remove(&net).map(|(_, b)| b);
            if removed.is_some() {
                self.net_count.fetch_sub(1, Ordering::Relaxed);
                self.net_lengths.remove(net);
            }
            removed
        } else {
            let removed = self.bans.remove(&net.addr()).map(|(_, b)| b);
            if removed.is_some() {
                self.ban_count.fetch_sub(1, Ordering::Relaxed);
            }
            removed
        }
    }

    /// The ban covering `ip`: its own, or its network's.
    pub fn banned(&self, ip: IpAddr) -> Option<Ban> {
        let has_bans = self.ban_count.load(Ordering::Relaxed) != 0;
        let has_nets = self.net_count.load(Ordering::Relaxed) != 0;
        if !has_bans && !has_nets {
            return None;
        }
        let now = now();
        if has_bans
            && let Some(ban) = self.bans.get(&client_key(ip))
            && ban.until > now
        {
            return Some(ban.clone());
        }
        if !has_nets {
            return None;
        }
        // The longest prefix first: one lookup for each length banned.
        let ip = ip.to_canonical();
        for len in self.net_lengths.longest_first(ip.is_ipv4()) {
            if let Ok(net) = IpNet::new(ip, len)
                && let Some(ban) = self.net_bans.get(&net.trunc())
                && ban.until > now
            {
                return Some(ban.clone());
            }
        }
        None
    }

    /// Whether this network is banned as a whole.
    pub fn net_banned(&self, net: IpNet) -> bool {
        self.net_bans
            .get(&net.trunc())
            .is_some_and(|b| b.until > now())
    }

    /// Ban a client: the ban records the address, and covers its /64 for
    /// IPv6.
    pub async fn ban(&self, ip: IpAddr, secs: u64, reason: &str) -> Ban {
        self.ban_ban(Ban {
            ip: ip.to_canonical(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
            prefix_len: None,
        })
        .await
    }

    /// Ban a whole network.
    pub async fn ban_net(&self, net: IpNet, secs: u64, reason: &str) -> Ban {
        let net = net.trunc();
        self.ban_ban(Ban {
            ip: net.addr(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
            prefix_len: Some(net.prefix_len()),
        })
        .await
    }

    async fn ban_ban(&self, ban: Ban) -> Ban {
        let cidr = ban.network().to_string();
        self.insert_ban(ban.clone());
        self.changed();
        self.announce(Change::Ban { cidr });
        if let Some(shared) = &self.shared {
            shared
                .share(super::shared::Message::Ban { ban: ban.clone() })
                .await;
        }
        ban
    }

    /// Lift a client ban, or with `prefix_len` a network ban.
    pub async fn unban_net(&self, ip: IpAddr, prefix_len: Option<u8>) -> bool {
        let net = match prefix_len {
            Some(len) => match IpNet::new(ip.to_canonical(), len) {
                Ok(n) => n.trunc(),
                Err(_) => return false,
            },
            None => client_net(ip),
        };
        let mut removed = self.remove_ban(net, prefix_len.is_some()).is_some();
        if let Some(shared) = &self.shared {
            // Another instance may hold the ban even if this one does not.
            let ip = net.addr();
            removed |= shared
                .share(super::shared::Message::Unban { ip, prefix_len })
                .await;
        }
        if removed {
            self.changed();
            self.announce(Change::Unban {
                cidr: net.to_string(),
            });
        }
        removed
    }

    pub async fn unban(&self, ip: IpAddr) -> bool {
        self.unban_net(ip, None).await
    }

    pub fn bans(&self) -> Vec<Ban> {
        let now = now();
        let mut list: Vec<Ban> = self
            .bans
            .iter()
            .map(|b| b.clone())
            .chain(self.net_bans.iter().map(|b| b.clone()))
            .filter(|b| b.until > now)
            .collect();
        list.sort_by_key(|b| b.created);
        list
    }

    // ----- throttles

    fn insert_throttle(&self, throttle: Throttle) {
        if self
            .throttles
            .insert(client_key(throttle.ip), throttle)
            .is_none()
        {
            self.throttle_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The throttle on `ip`'s client, if any.
    pub fn throttled(&self, ip: IpAddr) -> Option<Throttle> {
        if self.throttle_count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let throttle = self.throttles.get(&client_key(ip))?;
        (throttle.until > now()).then(|| throttle.clone())
    }

    pub async fn throttle(
        &self,
        ip: IpAddr,
        secs: u64,
        connections_per_second: u32,
        requests_per_second: u32,
        reason: &str,
    ) -> Throttle {
        let throttle = Throttle {
            ip: ip.to_canonical(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
            connections_per_second: connections_per_second.max(1),
            requests_per_second: requests_per_second.max(1),
        };
        self.insert_throttle(throttle.clone());
        self.changed();
        self.announce(Change::Throttle {
            cidr: client_net(ip).to_string(),
            connections_per_second: throttle.connections_per_second,
        });
        if let Some(shared) = &self.shared {
            let change = super::shared::Message::Throttle {
                throttle: throttle.clone(),
            };
            shared.share(change).await;
        }
        throttle
    }

    pub async fn unthrottle(&self, ip: IpAddr) -> bool {
        let mut removed = self.throttles.remove(&client_key(ip)).is_some();
        if removed {
            self.throttle_count.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(shared) = &self.shared {
            removed |= shared
                .share(super::shared::Message::Unthrottle { ip })
                .await;
        }
        if removed {
            self.changed();
            self.announce(Change::Unthrottle {
                cidr: client_net(ip).to_string(),
            });
        }
        removed
    }

    pub fn throttles(&self) -> Vec<Throttle> {
        let now = now();
        let mut list: Vec<Throttle> = self
            .throttles
            .iter()
            .map(|t| t.clone())
            .filter(|t| t.until > now)
            .collect();
        list.sort_by_key(|t| t.created);
        list
    }

    // ----- JA4 bans

    pub fn ja4_banned(&self, ja4: &str) -> Option<Ja4Ban> {
        if self.ja4_bans.is_empty() {
            return None;
        }
        let ban = self.ja4_bans.get(ja4)?;
        (ban.until > now()).then(|| ban.clone())
    }

    pub async fn ban_ja4(&self, ja4: &str, secs: u64, reason: &str) -> Ja4Ban {
        let ban = Ja4Ban {
            ja4: ja4.to_string(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
        };
        self.ja4_bans.insert(ban.ja4.clone(), ban.clone());
        self.changed();
        if let Some(shared) = &self.shared {
            shared
                .share(super::shared::Message::Ja4Ban { ban: ban.clone() })
                .await;
        }
        ban
    }

    pub async fn unban_ja4(&self, ja4: &str) -> bool {
        let mut removed = self.ja4_bans.remove(ja4).is_some();
        if let Some(shared) = &self.shared {
            let change = super::shared::Message::Ja4Unban { ja4: ja4.into() };
            removed |= shared.share(change).await;
        }
        if removed {
            self.changed();
        }
        removed
    }

    pub fn ja4_bans(&self) -> Vec<Ja4Ban> {
        let now = now();
        let mut list: Vec<Ja4Ban> = self
            .ja4_bans
            .iter()
            .map(|b| b.clone())
            .filter(|b| b.until > now)
            .collect();
        list.sort_by_key(|b| b.created);
        list
    }

    /// Fast lock-free check for whether any client throttle exists.
    #[inline]
    pub fn has_throttles(&self) -> bool {
        self.throttle_count.load(Ordering::Relaxed) != 0
    }

    /// Fast lock-free check for whether any ASN flag exists.
    #[inline]
    pub fn has_asn_flags(&self) -> bool {
        self.asn_flag_count.load(Ordering::Relaxed) != 0
    }

    /// Fast lock-free check for whether an under-attack record is loaded
    /// (avoids cloning `Arc<UnderAttack>` and calling `SystemTime::now()` when off).
    #[inline]
    pub fn has_under_attack(&self) -> bool {
        self.under_attack.load().is_some()
    }

    // ----- flagged networks

    pub fn asn_flag(&self, asn: u32) -> Option<AsnFlag> {
        if self.asn_flag_count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let flag = self.asn_flags.get(&asn)?;
        (flag.until > now()).then(|| flag.clone())
    }

    pub async fn flag_asn(&self, flag: AsnFlag) -> AsnFlag {
        if self.asn_flags.insert(flag.asn, flag.clone()).is_none() {
            self.asn_flag_count.fetch_add(1, Ordering::Relaxed);
        }
        self.changed();
        if let Some(shared) = &self.shared {
            shared
                .share(super::shared::Message::Asn { flag: flag.clone() })
                .await;
        }
        flag
    }

    pub async fn clear_asn(&self, asn: u32) -> bool {
        let mut removed = self.asn_flags.remove(&asn).is_some();
        if removed {
            self.asn_flag_count.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(shared) = &self.shared {
            removed |= shared.share(super::shared::Message::AsnClear { asn }).await;
        }
        if removed {
            self.changed();
        }
        removed
    }

    pub fn asn_flags(&self) -> Vec<AsnFlag> {
        let now = now();
        let mut list: Vec<AsnFlag> = self
            .asn_flags
            .iter()
            .map(|f| f.clone())
            .filter(|f| f.until > now)
            .collect();
        list.sort_by_key(|f| f.created);
        list
    }

    // ----- under-attack mode

    pub fn under_attack(&self) -> Option<std::sync::Arc<UnderAttack>> {
        self.under_attack
            .load_full()
            .filter(|mode| mode.until > now())
    }

    /// Turn the mode on (`Some`) or off (`None`), here and on every
    /// instance.
    pub async fn set_under_attack(&self, mode: Option<UnderAttack>) {
        self.store_under_attack(mode.clone());
        if let Some(shared) = &self.shared {
            shared
                .share(super::shared::Message::UnderAttack { mode })
                .await;
        }
    }

    fn store_under_attack(&self, mode: Option<UnderAttack>) {
        let was = self.under_attack().is_some();
        let now_on = mode.as_ref().is_some_and(|m| m.until > now());
        self.under_attack.store(mode.map(std::sync::Arc::new));
        self.changed();
        if was != now_on {
            let factor = if now_on {
                *self.syn_factor.lock().unwrap()
            } else {
                1.0
            };
            self.announce(Change::Mode { syn_factor: factor });
        }
    }

    /// The SYN factor in force (1 outside the mode).
    pub fn current_syn_factor(&self) -> f64 {
        if self.under_attack().is_some() {
            *self.syn_factor.lock().unwrap()
        } else {
            1.0
        }
    }

    // ----- sharing

    /// Apply a change announced by another instance.
    pub fn apply(&self, message: super::shared::Message) {
        use super::shared::Message;
        match message {
            Message::Ban { ban } => {
                let cidr = ban.network().to_string();
                self.insert_ban(ban);
                self.announce(Change::Ban { cidr });
            }
            Message::Unban { ip, prefix_len } => {
                let net = match prefix_len {
                    Some(len) => IpNet::new(ip, len).map(|n| n.trunc()).ok(),
                    None => Some(client_net(ip)),
                };
                if let Some(net) = net
                    && self.remove_ban(net, prefix_len.is_some()).is_some()
                {
                    self.announce(Change::Unban {
                        cidr: net.to_string(),
                    });
                }
            }
            Message::Throttle { throttle } => {
                let change = Change::Throttle {
                    cidr: client_net(throttle.ip).to_string(),
                    connections_per_second: throttle.connections_per_second,
                };
                self.insert_throttle(throttle);
                self.announce(change);
            }
            Message::Unthrottle { ip } => {
                if self.throttles.remove(&client_key(ip)).is_some() {
                    self.throttle_count.fetch_sub(1, Ordering::Relaxed);
                    self.announce(Change::Unthrottle {
                        cidr: client_net(ip).to_string(),
                    });
                }
            }
            Message::Ja4Ban { ban } => {
                self.ja4_bans.insert(ban.ja4.clone(), ban);
            }
            Message::Ja4Unban { ja4 } => {
                self.ja4_bans.remove(&ja4);
            }
            Message::Asn { flag } => {
                if self.asn_flags.insert(flag.asn, flag).is_none() {
                    self.asn_flag_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Message::AsnClear { asn } => {
                if self.asn_flags.remove(&asn).is_some() {
                    self.asn_flag_count.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Message::UnderAttack { mode } => self.store_under_attack(mode),
            // Scores, policies, patches, API contracts and script inventories
            // are handled by their modules.
            Message::Score { .. }
            | Message::Policy { .. }
            | Message::Patches
            | Message::ApiContract { .. }
            | Message::ClientScriptsCleared { .. } => {}
        }
        self.changed();
    }

    /// The lists changed: to be persisted, and no older snapshot adopted.
    fn changed(&self) {
        self.dirty.store(true, Ordering::Relaxed);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// The number of changes to the lists so far. A snapshot fetched from
    /// Redis while it moved may lack a change that arrived meanwhile (a ban
    /// announced over pub/sub): `replace` would drop it until the next
    /// sync.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The shared lists from Redis (`fetch`), fetched while no change
    /// reached this state. A change that arrived meanwhile (a ban announced
    /// over pub/sub while the snapshot was in flight) is missing from that
    /// snapshot, and `replace` would drop it until the next sync, up to 30
    /// seconds unenforced; such a snapshot is fetched again. Up to three
    /// tries; `None` when the fetch fails or changes kept arriving (the
    /// next sync tries again).
    pub async fn settled<F, Fut>(&self, mut fetch: F) -> Option<super::shared::Snapshot>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Option<super::shared::Snapshot>>,
    {
        for _ in 0..3 {
            let before = self.generation();
            let snapshot = fetch().await?;
            if self.generation() == before {
                return Some(snapshot);
            }
        }
        None
    }

    /// Adopt the shared lists.
    pub fn replace(&self, shared: super::shared::Snapshot) {
        let keep: std::collections::HashSet<IpNet> = shared.bans.iter().map(Ban::network).collect();
        self.bans.retain(|_, b| keep.contains(&b.network()));
        self.net_bans.retain(|net, _| {
            let kept = keep.contains(net);
            if !kept {
                self.net_lengths.remove(*net);
            }
            kept
        });
        for ban in shared.bans {
            self.insert_ban(ban);
        }
        self.ban_count.store(self.bans.len(), Ordering::Relaxed);
        self.net_count.store(self.net_bans.len(), Ordering::Relaxed);
        let keep: std::collections::HashSet<IpAddr> =
            shared.throttles.iter().map(|t| client_key(t.ip)).collect();
        self.throttles.retain(|ip, _| keep.contains(ip));
        for throttle in shared.throttles {
            self.throttles.insert(client_key(throttle.ip), throttle);
        }
        self.throttle_count
            .store(self.throttles.len(), Ordering::Relaxed);
        self.ja4_bans.clear();
        for ban in shared.ja4_bans {
            self.ja4_bans.insert(ban.ja4.clone(), ban);
        }
        self.asn_flags.clear();
        for flag in shared.asn_flags {
            self.asn_flags.insert(flag.asn, flag);
        }
        self.asn_flag_count
            .store(self.asn_flags.len(), Ordering::Relaxed);
        if self.under_attack.load_full().as_deref() != shared.under_attack.as_ref() {
            self.store_under_attack(shared.under_attack);
        }
        self.changed();
        self.announce(Change::Resync);
    }

    /// Everything this instance enforces, for seeding Redis.
    pub fn snapshot(&self) -> super::shared::Snapshot {
        super::shared::Snapshot {
            removed: Default::default(),
            bans: self.bans(),
            throttles: self.throttles(),
            ja4_bans: self.ja4_bans(),
            asn_flags: self.asn_flags(),
            under_attack: self.under_attack().map(|m| (*m).clone()),
        }
    }

    /// Drop expired windows and enforcement.
    pub fn sweep(&self) {
        let now = now();
        self.windows
            .retain(|_, w| w.lock().unwrap_or_else(PoisonError::into_inner).end > now);
        self.buckets.sweep();
        let mut expired = Vec::new();
        self.bans.retain(|_, b| {
            let live = b.until > now;
            if !live {
                expired.push(Change::Unban {
                    cidr: b.network().to_string(),
                });
            }
            live
        });
        self.net_bans.retain(|net, b| {
            let live = b.until > now;
            if !live {
                self.net_lengths.remove(*net);
                expired.push(Change::Unban {
                    cidr: net.to_string(),
                });
            }
            live
        });
        self.ban_count.store(self.bans.len(), Ordering::Relaxed);
        self.net_count.store(self.net_bans.len(), Ordering::Relaxed);
        self.throttles.retain(|_, t| {
            let live = t.until > now;
            if !live {
                expired.push(Change::Unthrottle {
                    cidr: client_net(t.ip).to_string(),
                });
            }
            live
        });
        self.throttle_count
            .store(self.throttles.len(), Ordering::Relaxed);
        let before = self.ja4_bans.len() + self.asn_flags.len();
        self.ja4_bans.retain(|_, b| b.until > now);
        self.asn_flags.retain(|_, f| f.until > now);
        self.asn_flag_count
            .store(self.asn_flags.len(), Ordering::Relaxed);
        if let Some(mode) = self.under_attack.load_full()
            && mode.until <= now
        {
            self.store_under_attack(None);
        }
        if !expired.is_empty() || before != self.ja4_bans.len() + self.asn_flags.len() {
            self.changed();
        }
        for change in expired {
            self.announce(change);
        }
    }

    /// Stop writing the state file (a successor process has taken over).
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Relaxed);
    }

    pub fn retired(&self) -> bool {
        self.retired.load(Ordering::Relaxed)
    }

    /// Write the state files if anything changed.
    pub async fn persist(&self) {
        if self.retired.load(Ordering::Relaxed) || !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let mut writes = Vec::new();
        if let Some(path) = self.bans_file.clone()
            && let Ok(bytes) = wafi_common::json::to_vec_pretty(&self.bans())
        {
            writes.push((path, bytes));
        }
        if let Some(path) = self.enforcement_file.clone()
            && let Ok(bytes) = wafi_common::json::to_vec_pretty(&Persisted {
                throttles: self.throttles(),
                ja4_bans: self.ja4_bans(),
                asn_flags: self.asn_flags(),
                under_attack: self.under_attack().map(|m| (*m).clone()),
            })
        {
            writes.push((path, bytes));
        }
        if writes.is_empty() {
            return;
        }
        let written = tokio::task::spawn_blocking(move || {
            for (path, bytes) in writes {
                wafi_common::util::atomic_write(&path, &bytes, 0o640)?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            self.dirty.store(true, Ordering::Relaxed);
            tracing::warn!("could not persist the security state");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_windows() {
        let state = State::new(None);
        assert_eq!(
            state.hit_at("k", 60, 120),
            Hit {
                count: 1,
                retry_after: 60
            }
        );
        assert_eq!(
            state.hit_at("k", 60, 150),
            Hit {
                count: 2,
                retry_after: 30
            }
        );
        assert_eq!(state.hit_at("other", 60, 150).count, 1);
        assert_eq!(
            state.hit_at("k", 60, 180),
            Hit {
                count: 1,
                retry_after: 60
            }
        );
    }

    /// Ten events before a window's edge and ten after are nineteen or so
    /// of the last minute, not ten.
    #[test]
    fn a_window_edge_does_not_double_a_threshold() {
        let state = State::new(None);
        let count = |at| state.count_at("k", 60, at, true).count;
        for _ in 0..9 {
            count(179);
        }
        assert_eq!(count(179), 10);
        assert_eq!(count(180), 11);
        assert_eq!(count(181), 11);
        // Half the window later half of them are within the last minute.
        assert_eq!(count(210), 8);
        // Two windows later none are.
        assert_eq!(count(300), 1);
    }

    /// Long keys (a long path or header) are kept at a bounded size and
    /// still counted apart.
    #[test]
    fn long_keys_are_hashed() {
        let state = State::new(None);
        let a = format!("rule|{}a", "é".repeat(100_000));
        let b = format!("rule|{}b", "é".repeat(100_000));
        assert_eq!(bounded(&a).len(), MAX_KEY / 2 + 1 + 64);
        assert!(bounded(&a).len() > MAX_KEY);
        assert_ne!(bounded(&a), bounded(&b));
        assert_eq!(bounded("rule|1"), "rule|1");
        let rate = Rate::new(1, 3600);
        assert!(state.take_local(&a, rate).is_ok());
        assert!(state.take_local(&a, rate).is_err());
        assert!(state.take_local(&b, rate).is_ok());
        assert_eq!(state.hit_at(&a, 60, 0).count, 1);
        assert_eq!(state.hit_at(&a, 60, 1).count, 2);
        assert_eq!(state.hit_at(&b, 60, 1).count, 1);
    }

    #[test]
    fn tables_are_bounded() {
        let state = State::new(None);
        state.set_max_keys(100);
        for i in 0..5_000 {
            state.hit_at(&format!("w{i}"), 60, 0);
            let _ = state.take_local(&format!("b{i}"), Rate::new(1, 60));
        }
        assert!(state.windows.len() <= 100 && state.buckets.len() <= 100);
        let (buckets, windows) = state.take_evictions();
        assert!(buckets >= 4_900 && windows >= 4_900, "{buckets} {windows}");
        assert_eq!(state.take_evictions(), (0, 0));
    }

    #[test]
    fn a_zero_rate_takes_nothing() {
        let state = State::new(None);
        assert_eq!(state.take_local("k", Rate::new(0, 60)), Err(60));
        assert!(state.buckets.is_empty());
    }

    #[tokio::test]
    async fn bans_expire_and_persist() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-state");
        let file = dir.join("bans.json");
        let state = State::new(Some(file.clone()));
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        state.ban(ip, 600, "manual").await;
        state.ban("2001:db8::1".parse().unwrap(), 600, "x").await;
        assert_eq!(
            state
                .banned("::ffff:198.51.100.4".parse().unwrap())
                .unwrap()
                .reason,
            "manual"
        );
        state.persist().await;

        let restored = State::new(Some(file.clone()));
        assert_eq!(restored.bans().len(), 2);
        assert!(restored.unban(ip).await);
        assert!(restored.banned(ip).is_none());
        restored.persist().await;
        assert_eq!(State::new(Some(file)).bans().len(), 1);

        state.ban(ip, 0, "expired").await;
        assert!(state.banned(ip).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every change to the lists moves the generation, local or from
    /// another instance, so a sync does not adopt a snapshot of Redis
    /// fetched before it (a ban announced over pub/sub while the snapshot
    /// was in flight was dropped until the next sync).
    #[tokio::test]
    async fn changes_move_the_generation() {
        let state = State::new(None);
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let start = state.generation();
        state.apply(super::super::shared::Message::Ban {
            ban: Ban {
                ip,
                until: now() + 600,
                created: now(),
                reason: "shared".into(),
                prefix_len: None,
            },
        });
        let after_apply = state.generation();
        assert!(after_apply > start);
        assert!(state.unban(ip).await);
        assert!(state.generation() > after_apply);
        let before_read = state.generation();
        let _ = state.snapshot();
        assert!(state.banned(ip).is_none());
        assert_eq!(state.generation(), before_read, "reading is no change");
    }

    /// The race the generation closes, step by step: a sync fetches the
    /// shared lists; before the answer arrives, a ban comes in over pub/sub
    /// (written to Redis after the fetch read it); the stale answer must not
    /// be adopted, or the ban is gone until the next sync.
    #[tokio::test]
    async fn a_ban_arriving_during_a_sync_survives_it() {
        let state = State::new(None);
        let ip: IpAddr = "198.51.100.8".parse().unwrap();
        let ban = Ban {
            ip,
            until: now() + 600,
            created: now(),
            reason: "shared".into(),
            prefix_len: None,
        };
        let empty = || super::super::shared::Snapshot {
            removed: Default::default(),
            bans: vec![],
            throttles: vec![],
            ja4_bans: vec![],
            asn_flags: vec![],
            under_attack: None,
        };
        // Without the check: the stale snapshot drops the ban.
        state.apply(super::super::shared::Message::Ban { ban: ban.clone() });
        state.replace(empty());
        assert!(state.banned(ip).is_none(), "the race this test is about");

        let fetches = std::cell::Cell::new(0);
        let snapshot = state
            .settled(|| {
                fetches.set(fetches.get() + 1);
                let first = fetches.get() == 1;
                if first {
                    // The ban arrives while the first fetch is in flight.
                    state.apply(super::super::shared::Message::Ban { ban: ban.clone() });
                }
                let mut snapshot = empty();
                if !first {
                    snapshot.bans.push(ban.clone());
                }
                std::future::ready(Some(snapshot))
            })
            .await
            .expect("settles on the second fetch");
        assert_eq!(fetches.get(), 2, "the stale snapshot is fetched again");
        state.replace(snapshot);
        assert_eq!(state.banned(ip).unwrap().reason, "shared");

        // Changes that never stop: no snapshot is adopted.
        let mut n = 0u8;
        let none = state
            .settled(|| {
                n += 1;
                state.apply(super::super::shared::Message::Unban {
                    ip,
                    prefix_len: None,
                });
                state.apply(super::super::shared::Message::Ban { ban: ban.clone() });
                std::future::ready(Some(empty()))
            })
            .await;
        assert!(none.is_none());
        assert_eq!(n, 3);
        assert!(state.banned(ip).is_some());
    }

    /// Every request asks whether its address is banned: the cost must not
    /// grow with the number of network bans.
    #[test]
    fn a_ban_check_does_not_walk_the_network_bans() {
        let state = State::new(None);
        let until = now() + 600;
        for i in 0..100_000u32 {
            let [_, a, b, _] = (i << 8).to_be_bytes();
            state.insert_ban(Ban {
                ip: IpAddr::from([10, a, b, 0]),
                until,
                created: 0,
                reason: "test".into(),
                prefix_len: Some(24),
            });
        }
        let started = std::time::Instant::now();
        for i in 0..20_000u32 {
            let [_, _, a, b] = i.to_be_bytes();
            assert!(state.banned(IpAddr::from([192, 0, a, b])).is_none());
        }
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    }

    #[tokio::test]
    async fn the_longest_banned_prefix_wins_until_it_goes() {
        let state = State::new(None);
        for (net, reason) in [
            ("198.51.0.0/16", "wide"),
            ("198.51.100.0/24", "narrow"),
            ("2001:db8::/32", "wide6"),
            ("2001:db8:1::/48", "narrow6"),
            ("2001:db8:1:2::7/128", "one"),
        ] {
            state.ban_net(net.parse().unwrap(), 600, reason).await;
        }
        let reason = |ip: &str| state.banned(ip.parse().unwrap()).map(|b| b.reason);
        assert_eq!(reason("198.51.100.7").as_deref(), Some("narrow"));
        assert_eq!(reason("::ffff:198.51.100.7").as_deref(), Some("narrow"));
        assert_eq!(reason("198.51.9.7").as_deref(), Some("wide"));
        assert_eq!(reason("2001:db8:1:2::7").as_deref(), Some("one"));
        assert_eq!(reason("2001:db8:1::1").as_deref(), Some("narrow6"));
        assert_eq!(reason("2001:db8:9::1").as_deref(), Some("wide6"));
        // Banned again, then lifted once: the length is counted once.
        state
            .ban_net("198.51.100.0/24".parse().unwrap(), 600, "again")
            .await;
        state.remove_ban("198.51.100.0/24".parse().unwrap(), true);
        assert_eq!(reason("198.51.100.7").as_deref(), Some("wide"));
        assert_eq!(state.net_lengths.longest_first(true).count(), 1);
        state.remove_ban("198.51.0.0/16".parse().unwrap(), true);
        assert_eq!(reason("198.51.100.7"), None);
        assert_eq!(
            state.net_lengths.longest_first(false).collect::<Vec<_>>(),
            [128, 48, 32]
        );
    }

    #[tokio::test]
    async fn network_bans_cover_their_addresses() {
        let state = State::new(None);
        let mut changes = state.subscribe();
        state
            .ban_net("203.0.113.77/24".parse().unwrap(), 600, "escalation")
            .await;
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Ban {
                cidr: "203.0.113.0/24".into()
            }
        );
        assert!(state.banned("203.0.113.9".parse().unwrap()).is_some());
        assert!(state.banned("203.0.114.9".parse().unwrap()).is_none());
        assert!(state.net_banned("203.0.113.0/24".parse().unwrap()));
        // A client ban and a network ban side by side.
        state.ban("2001:db8::7".parse().unwrap(), 600, "x").await;
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Ban {
                cidr: "2001:db8::/64".into()
            }
        );
        assert_eq!(state.bans().len(), 2);
        assert!(
            state
                .unban_net("203.0.113.0".parse().unwrap(), Some(24))
                .await
        );
        assert!(state.banned("203.0.113.9".parse().unwrap()).is_none());
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Unban {
                cidr: "203.0.113.0/24".into()
            }
        );
    }

    #[tokio::test]
    async fn throttles_flags_and_modes_persist_and_expire() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-state");
        let file = dir.join("bans.json");
        let state = State::new(Some(file.clone()));
        let ip: IpAddr = "198.51.100.8".parse().unwrap();
        state.throttle(ip, 600, 2, 3, "reputation").await;
        state
            .ban_ja4("t13d1516h2_8daaf6152771_e5627efa2ab1", 600, "tool")
            .await;
        state
            .flag_asn(AsnFlag {
                asn: 64500,
                until: now() + 600,
                created: now(),
                reason: "bans".into(),
                action: FlagAction::Challenge,
                requests_per_minute: 30,
            })
            .await;
        *state.syn_factor.lock().unwrap() = 0.5;
        let mut changes = state.subscribe();
        state
            .set_under_attack(Some(UnderAttack {
                since: now(),
                until: now() + 600,
                reason: "test".into(),
                auto: false,
            }))
            .await;
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Mode { syn_factor: 0.5 }
        );
        assert_eq!(state.current_syn_factor(), 0.5);
        state.persist().await;

        let restored = State::new(Some(file));
        assert_eq!(restored.throttled(ip).unwrap().requests_per_second, 3);
        assert!(
            restored
                .ja4_banned("t13d1516h2_8daaf6152771_e5627efa2ab1")
                .is_some()
        );
        assert_eq!(
            restored.asn_flag(64500).unwrap().action,
            FlagAction::Challenge
        );
        assert!(restored.under_attack().is_some());

        assert!(restored.unthrottle(ip).await);
        assert!(restored.throttled(ip).is_none());
        restored.set_under_attack(None).await;
        assert!(restored.under_attack().is_none());
        // Expired entries are swept, and the driver is told.
        let mut changes = restored.subscribe();
        restored.throttle(ip, 0, 1, 1, "short").await;
        let _ = changes.try_recv();
        restored.sweep();
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Unthrottle {
                cidr: "198.51.100.8/32".into()
            }
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
