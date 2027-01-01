//! UDP proxies (`[[udp]]`): datagrams from clients forwarded to upstreams
//! (DNS, game servers, VoIP, syslog), replies sent back.
//!
//! * Sessions: one per client address, with its own upstream socket (so
//!   replies find their way back); closed after `idle_timeout_secs` without
//!   traffic either way; at most `max_sessions`, and `max_sessions_per_source`
//!   per client (IPv6 per /64). An idle session holds no buffer, so a flood
//!   of new sources (UDP sources are easily forged) costs little memory.
//! * A full table makes room: the oldest session whose client never sent
//!   again after a reply (what a forged source looks like) is closed. Those
//!   that did hold at most three quarters of the table.
//! * Protection: bans and network bans (as for HTTP; the XDP filter drops
//!   them before they arrive, and caps each source's packet rate on these
//!   ports), throttles (their requests per second as packets per second),
//!   `packets_per_second_per_source` (IPv6 per /64), an allow list.
//! * Upstreams in turn, per new session. Names are resolved beside the
//!   receive loop, which never waits for a lookup.
//! * `protocol = "dns"`: only single standard queries go on, `ANY` and zone
//!   transfers are refused, and large replies are truncated
//!   (`l4_protocols::dns`).

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::{AbortHandle, JoinSet};
use wafi_common::sharded::ShardedMap;

use crate::config::{DnsPolicy, UdpProtocol, UdpProxy};
use crate::dns::CachingResolver;
use crate::ext::Gateway;
use crate::l4_protocols::dns;
use crate::ratelimit::{Buckets, MAX_KEYS, Rate};
use crate::security::ipset::{IpSet, client_key};
use crate::tcp::refusals::{Kind, Refusals};

fn now_ms() -> u64 {
    crate::security::reputation::now_ms()
}

/// How long one lookup of a named upstream may take, and how often its
/// address is asked for again (the resolver caches it for its TTL).
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const LOOKUP_EVERY: Duration = Duration::from_secs(5);
/// The first lookup, before the listener receives.
const FIRST_LOOKUP_TIMEOUT: Duration = Duration::from_secs(1);

struct Session {
    upstream: Arc<UdpSocket>,
    /// Last datagram either way (Unix ms).
    last: AtomicU64,
    /// The upstream has answered.
    replied: AtomicBool,
    /// The client sent again after an answer, as one that receives at its
    /// address does: not closed to make room.
    confirmed: AtomicBool,
    reader: OnceLock<AbortHandle>,
}

/// An upstream as configured, and where it is now.
struct Target {
    name: String,
    /// `None` for an address: nothing to look up.
    host: Option<(String, u16)>,
    addresses: RwLock<Vec<SocketAddr>>,
    /// The last lookup failed (said once, not on every try).
    failing: AtomicBool,
}

impl Target {
    fn new(name: &str) -> anyhow::Result<Self> {
        let (host, addresses) = match name.parse::<SocketAddr>() {
            Ok(address) => (None, vec![address]),
            Err(_) => {
                let (host, port) = name
                    .rsplit_once(':')
                    .ok_or_else(|| anyhow::anyhow!("upstream {name:?} is not host:port"))?;
                (Some((host.to_string(), port.parse()?)), Vec::new())
            }
        };
        Ok(Self {
            name: name.to_string(),
            host,
            addresses: RwLock::new(addresses),
            failing: AtomicBool::new(false),
        })
    }

    /// Look the name up. Kept as it was when the resolver does not answer in
    /// `wait`; emptied when it says there is no address.
    async fn resolve(&self, dns: &Arc<CachingResolver>, wait: Duration, listener: &str) {
        let Some((host, port)) = &self.host else {
            return;
        };
        let (found, error) = match tokio::time::timeout(wait, dns.resolve_addr(host, *port)).await {
            Ok(Ok(found)) => (Some(found), None),
            Ok(Err(e)) => (Some(Vec::new()), Some(e.to_string())),
            Err(_) => (None, Some("lookup timed out".to_string())),
        };
        let failed = error.is_some();
        if let Some(error) = error
            && !self.failing.load(Ordering::Relaxed)
        {
            tracing::warn!(udp = listener, upstream = %self.name, %error, "upstream does not resolve");
        }
        self.failing.store(failed, Ordering::Relaxed);
        if let Some(found) = found {
            *self.addresses.write().unwrap() = found;
        }
    }
}

struct Listener {
    gw: Arc<Gateway>,
    config: UdpProxy,
    allow: Option<IpSet>,
    socket: Arc<UdpSocket>,
    targets: Vec<Arc<Target>>,
    sessions: ShardedMap<SocketAddr, Arc<Session>>,
    /// Sessions not confirmed, oldest first: the ones to close for a new one
    /// when the table is full.
    fresh: Mutex<VecDeque<(SocketAddr, Weak<Session>)>>,
    confirmed: AtomicUsize,
    /// Sessions per source (IPv6 per /64).
    per_source: ShardedMap<IpAddr, usize>,
    /// Datagrams per second per source (bounded: sources can be forged).
    buckets: Buckets<IpAddr>,
    next: AtomicUsize,
    packets: wafi_common::metrics::IntCounterVec,
    active: wafi_common::metrics::IntGauge,
    refusals: Refusals,
}

impl Listener {
    fn count(&self, result: &str) {
        self.packets
            .with_label_values(&[self.config.name.as_str(), result])
            .inc();
    }

    /// Counts a datagram refused, and records it in the security log.
    fn refused(&self, ip: IpAddr, kind: Kind, result: &str) {
        self.count(result);
        let protocol = match self.config.protocol {
            UdpProtocol::Dns => "dns",
            UdpProtocol::Raw => "raw",
        };
        self.refusals
            .record(&self.gw.app.security, ip, kind, protocol, result);
    }

    /// Whether a source may send another packet now.
    fn within_rate(&self, ip: IpAddr, per_second: u32) -> bool {
        if per_second == 0 {
            return true;
        }
        let rate = Rate::new(u64::from(per_second), 1);
        self.buckets
            .take(&client_key(ip), rate.interval_ns(), rate.tolerance_ns())
            .is_ok()
    }

    /// The DNS limits of a `protocol = "dns"` listener.
    fn dns(&self) -> Option<DnsPolicy> {
        (self.config.protocol == UdpProtocol::Dns).then(|| self.config.dns.unwrap_or_default())
    }

    /// Whether a datagram from `client` goes on.
    fn admit(&self, client: SocketAddr) -> bool {
        let ip = client.ip().to_canonical();
        let security = &self.gw.app.security;
        if self.allow.as_ref().is_some_and(|a| !a.contains(ip)) {
            self.refused(ip, Kind::Policy, "not_allowed");
            return false;
        }
        if security.client_ip.is_trusted(ip) {
            return true;
        }
        if security.state.banned(ip).is_some() {
            self.refused(ip, Kind::Note, "banned");
            return false;
        }
        let mut rate = self.config.packets_per_second_per_source;
        if let Some(throttle) = security.state.throttled(ip) {
            rate = match rate {
                0 => throttle.requests_per_second,
                r => r.min(throttle.requests_per_second),
            };
        }
        if !self.within_rate(ip, rate) {
            self.refused(ip, Kind::RateLimited, "rate_limited");
            return false;
        }
        true
    }

    /// A socket connected to the next upstream.
    async fn connect(&self) -> Option<Arc<UdpSocket>> {
        let next = self.next.fetch_add(1, Ordering::Relaxed);
        let target = &self.targets[next % self.targets.len()];
        let addresses = target.addresses.read().unwrap().clone();
        for address in addresses {
            let bind: SocketAddr = if address.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            if let Ok(socket) = UdpSocket::bind(bind).await
                && socket.connect(address).await.is_ok()
            {
                return Some(Arc::new(socket));
            }
        }
        None
    }

    /// Forget `session`, if it is still `client`'s, and free its place.
    fn close(&self, client: SocketAddr, session: &Arc<Session>) -> bool {
        if self
            .sessions
            .remove_if(&client, |_, held| Arc::ptr_eq(held, session))
            .is_none()
        {
            return false;
        }
        let source = client_key(client.ip().to_canonical());
        if let wafi_common::sharded::Entry::Occupied(mut n) = self.per_source.entry(source) {
            *n.get_mut() -= 1;
            if *n.get() == 0 {
                n.remove();
            }
        }
        if session.confirmed.load(Ordering::Relaxed) {
            self.confirmed.fetch_sub(1, Ordering::Relaxed);
        }
        self.active.dec();
        true
    }

    /// Close the oldest session not confirmed, to make room.
    fn evict(&self) -> bool {
        let mut fresh = self.fresh.lock().unwrap();
        while let Some((client, session)) = fresh.pop_front() {
            let Some(session) = session.upgrade() else {
                continue;
            };
            if session.confirmed.load(Ordering::Relaxed) || !self.close(client, &session) {
                continue;
            }
            if let Some(reader) = session.reader.get() {
                reader.abort();
            }
            self.count("evicted");
            return true;
        }
        false
    }

    /// A datagram on a session already open: after an answer, it confirms it.
    fn confirm(&self, client: SocketAddr, session: &Arc<Session>) {
        if session.confirmed.load(Ordering::Relaxed) || !session.replied.load(Ordering::Relaxed) {
            return;
        }
        let max = self.config.max_sessions;
        // Held while marking, so `close` cannot come between.
        if let Some(held) = self.sessions.get(&client)
            && Arc::ptr_eq(&held, session)
            && self.confirmed.load(Ordering::Relaxed) < max - max.div_ceil(4)
        {
            session.confirmed.store(true, Ordering::Relaxed);
            self.confirmed.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn session(self: &Arc<Self>, client: SocketAddr) -> Option<Arc<Session>> {
        if let Some(session) = self.sessions.get(&client).map(|s| s.clone()) {
            self.confirm(client, &session);
            return Some(session);
        }
        let source = client_key(client.ip().to_canonical());
        if self
            .per_source
            .get(&source)
            .is_some_and(|n| *n >= self.config.max_sessions_per_source)
        {
            self.count("full");
            return None;
        }
        let Some(upstream) = self.connect().await else {
            self.count("error");
            return None;
        };
        if self.sessions.len() >= self.config.max_sessions && !self.evict() {
            self.count("full");
            return None;
        }
        let session = Arc::new(Session {
            upstream,
            last: AtomicU64::new(now_ms()),
            replied: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
            reader: OnceLock::new(),
        });
        self.sessions.insert(client, session.clone());
        *self.per_source.entry(source).or_default() += 1;
        self.active.inc();
        {
            let mut fresh = self.fresh.lock().unwrap();
            // Entries of sessions since gone, dropped once they are most.
            if fresh.len() >= self.config.max_sessions.max(64).saturating_mul(2) {
                fresh.retain(|(_, s)| {
                    s.upgrade()
                        .is_some_and(|s| !s.confirmed.load(Ordering::Relaxed))
                });
            }
            fresh.push_back((client, Arc::downgrade(&session)));
        }
        // Replies back to the client, until the session idles out.
        let this = self.clone();
        let reader = session.clone();
        let task = tokio::spawn(async move {
            let idle = Duration::from_secs(this.config.idle_timeout_secs.max(1));
            loop {
                match tokio::time::timeout(idle, reader.upstream.readable()).await {
                    Ok(Ok(())) => match receive(&reader.upstream) {
                        Some(Ok(reply)) => {
                            reader.last.store(now_ms(), Ordering::Relaxed);
                            reader.replied.store(true, Ordering::Relaxed);
                            let max = this.dns().map_or(0, |d| d.max_response_bytes);
                            let Some(reply) = dns::limit_response(&reply, usize::from(max)) else {
                                this.count("dns_invalid");
                                continue;
                            };
                            if matches!(reply, std::borrow::Cow::Owned(_)) {
                                this.count("dns_truncated");
                            }
                            if this.socket.send_to(&reply, client).await.is_ok() {
                                this.count("returned");
                            }
                        }
                        // Readiness that was not (it happens): wait again.
                        None => {}
                        // A port unreachable from the upstream, say: try
                        // again until idle.
                        Some(Err(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
                    },
                    Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(_) => {
                        let quiet = now_ms().saturating_sub(reader.last.load(Ordering::Relaxed));
                        if quiet >= idle.as_millis() as u64 {
                            break;
                        }
                    }
                }
            }
            this.close(client, &reader);
        });
        let _ = session.reader.set(task.abort_handle());
        Some(session)
    }
}

/// One datagram waiting on a socket, copied out of a per-thread buffer
/// (sessions hold none while they wait); `None` when nothing was there.
fn receive(socket: &UdpSocket) -> Option<std::io::Result<bytes::Bytes>> {
    thread_local! {
        static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 65_535]);
    }
    BUFFER.with_borrow_mut(|buf| match socket.try_recv(buf) {
        Ok(n) => Some(Ok(bytes::Bytes::copy_from_slice(&buf[..n]))),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
        Err(e) => Some(Err(e)),
    })
}

/// Serve one `[[udp]]` listener until `stop`.
pub async fn serve(
    gw: Arc<Gateway>,
    config: UdpProxy,
    socket: UdpSocket,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let dns = gw.app.dns_cache.clone();
    serve_resolving(gw, config, socket, stop, dns).await
}

/// [`serve`], looking upstream names up with `resolver`.
#[doc(hidden)]
pub async fn serve_resolving(
    gw: Arc<Gateway>,
    config: UdpProxy,
    socket: UdpSocket,
    stop: tokio::sync::watch::Receiver<bool>,
    resolver: Arc<CachingResolver>,
) -> anyhow::Result<()> {
    let targets = config
        .upstreams
        .iter()
        .map(|name| Target::new(name).map(Arc::new))
        .collect::<anyhow::Result<Vec<_>>>()?;
    // Aborted when the listener stops.
    let mut lookups = JoinSet::new();
    for target in targets.iter().filter(|t| t.host.is_some()) {
        target
            .resolve(&resolver, FIRST_LOOKUP_TIMEOUT, &config.name)
            .await;
        let (target, resolver, name) = (target.clone(), resolver.clone(), config.name.clone());
        lookups.spawn(async move {
            loop {
                let unknown = target.addresses.read().unwrap().is_empty();
                let pause = if unknown {
                    Duration::from_secs(1)
                } else {
                    LOOKUP_EVERY
                };
                tokio::time::sleep(pause).await;
                target.resolve(&resolver, LOOKUP_TIMEOUT, &name).await;
            }
        });
    }
    let metrics = &gw.app.metrics;
    let allow = if config.allow.is_empty() {
        None
    } else {
        Some(IpSet::parse(config.allow.iter().map(String::as_str))?)
    };
    let listener = Arc::new(Listener {
        refusals: Refusals::new("udp", &config.name),
        active: metrics
            .udp_sessions
            .with_label_values(&[config.name.as_str()]),
        packets: metrics.udp_packets.clone(),
        gw,
        allow,
        socket: Arc::new(socket),
        targets,
        sessions: ShardedMap::new(),
        fresh: Mutex::default(),
        confirmed: AtomicUsize::new(0),
        per_source: ShardedMap::new(),
        buckets: Buckets::new(MAX_KEYS),
        next: AtomicUsize::new(0),
        config,
    });
    tracing::info!(udp = %listener.config.name, listen = %listener.config.listen, "UDP proxy listening");
    // Full buckets need no memory.
    let sweeper = {
        let l = listener.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                l.buckets.sweep();
                l.gw.app
                    .metrics
                    .counter_evictions
                    .with_label_values(&["udp"])
                    .inc_by(l.buckets.take_evictions());
            }
        })
    };
    let stopped = crate::edge::until_set(stop);
    tokio::pin!(stopped);
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, client) = tokio::select! {
            _ = &mut stopped => break,
            received = listener.socket.recv_from(&mut buf) => match received {
                Ok(received) => received,
                // ICMP errors surface here on some systems: keep serving.
                Err(_) => continue,
            },
        };
        if !listener.admit(client) {
            continue;
        }
        if let Some(policy) = listener.dns() {
            match dns::check_query(&buf[..n], policy.refuse_any) {
                Ok(dns::Query::Forward) => {}
                Ok(dns::Query::Refuse(reply)) => {
                    let ip = client.ip().to_canonical();
                    listener.refused(ip, Kind::Policy, "dns_refused");
                    let _ = listener.socket.send_to(&reply, client).await;
                    continue;
                }
                Err(dns::Bad) => {
                    let ip = client.ip().to_canonical();
                    listener.refused(ip, Kind::Policy, "dns_invalid");
                    continue;
                }
            }
        }
        let Some(session) = listener.session(client).await else {
            continue;
        };
        session.last.store(now_ms(), Ordering::Relaxed);
        if session.upstream.send(&buf[..n]).await.is_ok() {
            listener.count("forwarded");
        } else {
            listener.count("error");
        }
    }
    sweeper.abort();
    tracing::info!(udp = %listener.config.name, "UDP proxy stopped");
    Ok(())
}
