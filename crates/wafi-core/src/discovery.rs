//! Upstreams found in DNS (`discovery`): each address of an upstream's name
//! is an upstream of its own, with its own health, circuit, concurrency
//! limit and place in load balancing. Connections go to the address; TLS and
//! the `Host` header still use the name.
//!
//! Names are looked up again when their records expire (within the
//! `discovery` bounds). A lookup that fails or answers nothing keeps the
//! addresses found last; after `max_stale_secs` of that the name is resolved
//! per connection again, as without discovery. Addresses the gateway never
//! connects to (link-local, cloud metadata, ...) are left out.

use std::net::IpAddr;
use std::ops::Deref;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use wafi_common::current::Current;

use crate::bulkhead::Bulkhead;
use crate::config::Discovery;
use crate::dns::CachingResolver;
use crate::sites::Upstream;

/// A route's upstreams: the configured ones, or what discovery finds.
pub enum RouteUpstreams {
    Fixed(Vec<Arc<Upstream>>),
    Discovered(Arc<Discovered>),
}

impl RouteUpstreams {
    /// The upstreams now.
    #[inline]
    pub fn load(&self) -> Members<'_> {
        match self {
            Self::Fixed(list) => Members::Fixed(list),
            Self::Discovered(found) => Members::Found(found.current.load_full()),
        }
    }

    /// How many upstreams there are now.
    #[inline]
    pub fn len(&self) -> usize {
        self.load().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.load().is_empty()
    }

    pub fn discovered(&self) -> Option<&Arc<Discovered>> {
        match self {
            Self::Fixed(_) => None,
            Self::Discovered(found) => Some(found),
        }
    }
}

/// The upstreams of a route at one moment.
pub enum Members<'a> {
    Fixed(&'a [Arc<Upstream>]),
    Found(Arc<Vec<Arc<Upstream>>>),
}

impl Deref for Members<'_> {
    type Target = [Arc<Upstream>];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Fixed(list) => list,
            Self::Found(list) => list,
        }
    }
}

/// A per-upstream concurrency limit for each address found.
#[derive(Clone, Copy)]
pub struct PerUpstreamLimit {
    pub max_in_flight: usize,
    pub queue_timeout: Duration,
    pub retry_after_secs: u64,
}

impl PerUpstreamLimit {
    pub fn bulkhead(&self) -> Arc<Bulkhead> {
        Bulkhead::new(
            self.max_in_flight,
            self.queue_timeout,
            self.retry_after_secs,
            false,
            1,
        )
    }
}

pub struct Discovered {
    site: String,
    settings: Discovery,
    limit: Option<PerUpstreamLimit>,
    sources: Vec<Source>,
    current: Current<Vec<Arc<Upstream>>>,
}

/// One configured upstream.
struct Source {
    /// The upstream resolved per connection, as configured.
    named: Arc<Upstream>,
    /// The name to look up; None for an address, which stays as it is.
    host: Option<String>,
    found: Mutex<Found>,
}

#[derive(Default)]
struct Found {
    /// One per address; empty: `named` stands for them.
    members: Vec<Arc<Upstream>>,
    /// When a lookup last answered with addresses.
    at: Option<Instant>,
}

impl Discovered {
    pub fn new(
        site: &str,
        settings: Discovery,
        named: Vec<Arc<Upstream>>,
        limit: Option<PerUpstreamLimit>,
    ) -> Arc<Self> {
        let sources = named
            .iter()
            .map(|upstream| Source {
                named: upstream.clone(),
                host: upstream
                    .origin
                    .as_ref()
                    .filter(|origin| origin.unix_path().is_none())
                    .and_then(|origin| {
                        let bare = origin.host.trim_start_matches('[').trim_end_matches(']');
                        (bare.parse::<IpAddr>().is_err()).then(|| origin.host.to_ascii_lowercase())
                    }),
                found: Mutex::new(Found::default()),
            })
            .collect();
        Arc::new(Self {
            site: site.to_string(),
            settings,
            limit,
            sources,
            current: Current::from_pointee(named),
        })
    }

    /// Looks every name up once; how long until the next lookup is due.
    pub async fn refresh(&self, dns: &CachingResolver) -> Duration {
        let lookups = self.sources.iter().map(|source| async move {
            match source.host.as_deref() {
                Some(host) if !crate::is_forbidden_metadata_host(host) => {
                    Some(dns.lookup_fresh(host).await)
                }
                _ => None,
            }
        });
        let answers = wafi_common::future::join_all(lookups).await;
        let min = Duration::from_secs(self.settings.min_refresh_secs);
        let mut next = Duration::from_secs(self.settings.max_refresh_secs);
        let now = Instant::now();
        let mut all = Vec::new();
        for (source, answer) in self.sources.iter().zip(answers) {
            let mut found = source.found.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(host), Some(answer)) = (source.host.as_deref(), answer) {
                let (addresses, ttl, problem) = match answer {
                    Ok((addresses, ttl)) => {
                        let allowed = self.usable(host, addresses);
                        let problem = allowed.is_empty().then(|| "no usable address".into());
                        (allowed, ttl, problem)
                    }
                    Err(e) => (Vec::new(), 0, Some(format!("{e:#}"))),
                };
                match problem {
                    None => {
                        next = next.min(Duration::from_secs(u64::from(ttl)).max(min));
                        self.replace(source, &mut found, &addresses);
                        found.at = Some(now);
                    }
                    Some(problem) => {
                        next = min;
                        let stale = found.at.is_none_or(|at| {
                            now.duration_since(at)
                                >= Duration::from_secs(self.settings.max_stale_secs)
                        });
                        if stale {
                            found.members.clear();
                        }
                        tracing::warn!(
                            site = %self.site,
                            upstream = %source.named.base,
                            %problem,
                            kept = found.members.len(),
                            "upstream discovery failed"
                        );
                    }
                }
            }
            if found.members.is_empty() {
                all.push(source.named.clone());
            } else {
                all.extend(found.members.iter().cloned());
            }
        }
        let current = self.current.load_full();
        if current.len() != all.len() || !current.iter().zip(&all).all(|(a, b)| Arc::ptr_eq(a, b)) {
            self.current.store(Arc::new(all));
        }
        next
    }

    /// The addresses to use, sorted, without repeats, at most `max_addresses`.
    fn usable(&self, host: &str, mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        addresses.retain(|ip| {
            let forbidden = crate::is_forbidden_backend_ip(*ip);
            if forbidden {
                tracing::warn!(site = %self.site, %host, %ip, "discovered address is forbidden");
            }
            !forbidden
        });
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.len() > self.settings.max_addresses {
            tracing::warn!(
                site = %self.site,
                %host,
                found = addresses.len(),
                used = self.settings.max_addresses,
                "more addresses than discovery.max_addresses"
            );
            addresses.truncate(self.settings.max_addresses);
        }
        addresses
    }

    /// `source`'s members for `addresses`; one already there keeps its state.
    fn replace(&self, source: &Source, found: &mut Found, addresses: &[IpAddr]) {
        let members: Vec<Arc<Upstream>> = addresses
            .iter()
            .map(|ip| {
                found
                    .members
                    .iter()
                    .find(|u| u.address() == Some(*ip))
                    .cloned()
                    .unwrap_or_else(|| {
                        Upstream::at(
                            &source.named.base,
                            *ip,
                            self.limit.as_ref().map(PerUpstreamLimit::bulkhead),
                        )
                    })
            })
            .collect();
        if members.len() != found.members.len()
            || !members
                .iter()
                .zip(&found.members)
                .all(|(a, b)| Arc::ptr_eq(a, b))
        {
            tracing::info!(
                site = %self.site,
                upstream = %source.named.base,
                addresses = ?addresses,
                "upstream addresses"
            );
        }
        found.members = members;
    }
}

/// Keeps a route's upstreams current while it is in use.
pub async fn run(found: Weak<Discovered>, dns: Arc<CachingResolver>) {
    loop {
        let Some(route) = found.upgrade() else {
            return;
        };
        let next = route.refresh(&dns).await;
        drop(route);
        tokio::time::sleep(next).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::dns::Resolver;

    /// A DNS server answering A queries for any name by `mode`: 0 two
    /// addresses, 1 one of them and another, 2 none, 3 silence.
    async fn server(mode: Arc<AtomicUsize>) -> SocketAddr {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let mut end = 12;
                while end < n && buf[end] != 0 {
                    end += 1 + usize::from(buf[end]);
                }
                let question = &buf[12..end + 5];
                let kind = u16::from_be_bytes([buf[end + 1], buf[end + 2]]);
                let addresses: &[[u8; 4]] = match (mode.load(Ordering::SeqCst), kind) {
                    (3, _) => continue,
                    // 169.254.169.254 is never used.
                    (0, 1) => &[[10, 0, 0, 2], [10, 0, 0, 1], [169, 254, 169, 254]],
                    (1, 1) => &[[10, 0, 0, 2], [10, 0, 0, 3]],
                    _ => &[],
                };
                let mut out = buf[..2].to_vec();
                out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, addresses.len() as u8, 0, 0, 0, 0]);
                out.extend_from_slice(question);
                for a in addresses {
                    out.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                    out.extend_from_slice(a);
                }
                let _ = udp.send_to(&out, from).await;
            }
        });
        addr
    }

    fn addresses(route: &RouteUpstreams) -> Vec<Option<IpAddr>> {
        route.load().iter().map(|u| u.address()).collect()
    }

    fn v4(last: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    #[tokio::test]
    async fn addresses_follow_dns_and_survive_failures() {
        let mode = Arc::new(AtomicUsize::new(0));
        let addr = server(mode.clone()).await;
        let dns = CachingResolver::with_resolver(
            Resolver::new(vec![addr])
                .with_timeout(Duration::from_millis(100))
                .with_attempts(1),
            Duration::from_secs(1),
            Duration::from_secs(60),
            Duration::from_secs(60),
            None,
        );
        let settings = Discovery {
            max_stale_secs: 3600,
            ..Discovery::default()
        };
        let named = vec![
            Upstream::with_bulkhead("http://svc.internal:8080", None),
            Upstream::with_bulkhead("http://192.0.2.9:80", None),
        ];
        let found = Discovered::new("s", settings, named, None);
        let route = RouteUpstreams::Discovered(found.clone());
        let literal: Option<IpAddr> = None;
        // Before the first lookup, the names as configured.
        assert_eq!(addresses(&route), [None, literal]);

        assert_eq!(found.refresh(&dns).await, Duration::from_secs(30));
        assert_eq!(addresses(&route), [v4(1), v4(2), literal]);
        let kept = route.load()[1].clone();
        assert_eq!(kept.base, "http://svc.internal:8080");
        assert_ne!(kept.id, route.load()[0].id);
        kept.set_down(true);

        mode.store(1, Ordering::SeqCst);
        found.refresh(&dns).await;
        assert_eq!(addresses(&route), [v4(2), v4(3), literal]);
        // The address that stayed keeps its state.
        assert!(Arc::ptr_eq(&route.load()[0], &kept) && kept.is_down());

        for failing in [2, 3] {
            mode.store(failing, Ordering::SeqCst);
            assert_eq!(found.refresh(&dns).await, Duration::from_secs(5));
            assert_eq!(addresses(&route), [v4(2), v4(3), literal]);
        }

        // Too long without an answer: the name again.
        let stale = Discovered::new(
            "s",
            Discovery {
                max_stale_secs: 0,
                ..settings
            },
            vec![Upstream::with_bulkhead("http://svc.internal:8080", None)],
            None,
        );
        let route = RouteUpstreams::Discovered(stale.clone());
        mode.store(0, Ordering::SeqCst);
        stale.refresh(&dns).await;
        assert_eq!(addresses(&route), [v4(1), v4(2)]);
        mode.store(3, Ordering::SeqCst);
        stale.refresh(&dns).await;
        assert_eq!(addresses(&route), [None]);
    }
}
