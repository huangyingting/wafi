//! Sites: which hostnames are served and how (reverse proxy, files, or an
//! extension's kind such as the LLM API), and the dispatch of requests to
//! them.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{Request, StatusCode, header};

use crate::config::{Config, SiteKind};
use crate::edge_guard::WafBodyPending;
use crate::ext::Gateway;
use crate::paths::PathCase;
use crate::scope::ScopeKey;
use crate::waf::WafWireHeaders;

/// Serializes rare circuit-breaker ejection checks (`max_ejection_percent`)
/// across concurrent requests so two peers cannot simultaneously read
/// `already_ejected < max_ejected` and both trip past the configured cap.
static EJECTION_LOCK: Mutex<()> = Mutex::new(());

/// RAII guard for a single half-open recovery probe on an [`Upstream`].
pub struct HalfOpenPermit<'a> {
    upstream: &'a Upstream,
}

impl Drop for HalfOpenPermit<'_> {
    fn drop(&mut self) {
        self.upstream
            .half_open_probe
            .store(false, Ordering::Release);
    }
}

/// One upstream server of a proxy route, with passive health (failed
/// requests), active health (probes), optional per-upstream concurrency
/// bulkhead, EWMA latency, and slow-start recovery ramp.
pub struct Upstream {
    pub base: String,
    /// `base` parsed (None: not an http(s) URL or a `unix:` socket).
    pub(crate) origin: Option<Arc<crate::upstream_pool::Origin>>,
    /// Names it in sticky-session cookies without revealing its address.
    pub id: String,
    /// `base`, with the address for one found by discovery: what tells
    /// upstreams apart.
    label: String,
    circuit_open_until: AtomicU64,
    /// Monotonic generation incremented on every `trip()`; prevents stale
    /// in-flight responses from clearing a newer circuit trip.
    circuit_gen: AtomicU64,
    /// True while a single half-open probe is in flight after `circuit_open_until`
    /// expires, preventing thundering-herd retries against a recovering peer.
    half_open_probe: AtomicBool,
    /// Timestamp (ms since `epoch`) at which the circuit exited open state for
    /// slow-start weight ramping (`0` = not in slow start).
    recovered_at_ms: AtomicU64,
    consecutive_failures: AtomicU32,
    consecutive_5xx: AtomicU32,
    /// Exponentially weighted moving average upstream latency in microseconds.
    ewma_latency_us: AtomicU64,
    /// When the latest latency was measured (ms since `epoch`).
    latency_at_ms: AtomicU64,
    epoch: Instant,
    /// Failed its health checks.
    down: AtomicBool,
    /// Requests in flight (`least_conn`).
    pub(crate) active: AtomicUsize,
    /// Optional per-upstream concurrency bulkhead (`max_upstream_in_flight`).
    pub bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
}

impl Upstream {
    #[cfg(test)]
    pub(crate) fn new(base: &str) -> Arc<Self> {
        Self::with_bulkhead(base, None)
    }

    pub(crate) fn with_bulkhead(
        base: &str,
        bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
    ) -> Arc<Self> {
        Self::build(base, None, bulkhead)
    }

    /// `base` at one of its addresses (`discovery`).
    pub(crate) fn at(
        base: &str,
        address: std::net::IpAddr,
        bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
    ) -> Arc<Self> {
        Self::build(base, Some(address), bulkhead)
    }

    /// The address it connects to, if discovery found it.
    pub fn address(&self) -> Option<std::net::IpAddr> {
        self.origin.as_ref().and_then(|o| o.address())
    }

    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    fn build(
        base: &str,
        address: Option<std::net::IpAddr>,
        bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
    ) -> Arc<Self> {
        let base = base.trim_end_matches('/').to_string();
        let label = match address {
            Some(ip) => format!("{base}@{ip}"),
            None => base.clone(),
        };
        let id =
            wafi_common::hex::encode(&wafi_common::sha256::Sha256::digest(label.as_bytes())[..8]);
        // `unix:` only here: these come from the configuration.
        let origin = match base.strip_prefix("unix:") {
            Some(path) => crate::upstream_pool::Origin::unix(path),
            None => crate::upstream_pool::Origin::parse(&base),
        };
        Arc::new(Self {
            origin: match address {
                Some(ip) => origin.map(|o| o.at(ip)),
                None => origin,
            }
            .map(Arc::new),
            base,
            label,
            id,
            circuit_open_until: AtomicU64::new(0),
            circuit_gen: AtomicU64::new(0),
            half_open_probe: AtomicBool::new(false),
            recovered_at_ms: AtomicU64::new(0),
            consecutive_failures: AtomicU32::new(0),
            consecutive_5xx: AtomicU32::new(0),
            ewma_latency_us: AtomicU64::new(0),
            latency_at_ms: AtomicU64::new(0),
            epoch: Instant::now(),
            down: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            bulkhead,
        })
    }

    pub fn in_flight(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn ewma_latency_us(&self) -> u64 {
        self.ewma_latency_us.load(Ordering::Relaxed)
    }

    /// The latency (µs) `least_latency` goes by: the average, halved for
    /// each 10 s without a measurement, so a slow upstream is tried again;
    /// None before the first.
    pub(crate) fn latency_estimate(&self) -> Option<u64> {
        let ewma = self.ewma_latency_us.load(Ordering::Relaxed);
        if ewma == 0 {
            return None;
        }
        let age = (self.epoch.elapsed().as_millis() as u64)
            .saturating_sub(self.latency_at_ms.load(Ordering::Relaxed));
        Some((ewma >> (age / 10_000).min(63)).max(1))
    }

    pub fn is_circuit_open(&self) -> bool {
        let until = self.circuit_open_until.load(Ordering::Acquire);
        until != 0 && (self.epoch.elapsed().as_millis() as u64) < until
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    pub fn consecutive_5xx(&self) -> u32 {
        self.consecutive_5xx.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn circuit_generation(&self) -> u64 {
        self.circuit_gen.load(Ordering::Acquire)
    }

    #[inline]
    pub fn healthy(&self) -> bool {
        if self.down.load(Ordering::Relaxed) {
            return false;
        }
        let until = self.circuit_open_until.load(Ordering::Acquire);
        if until == 0 {
            return true;
        }
        if (self.epoch.elapsed().as_millis() as u64) < until {
            return false;
        }
        !self.half_open_probe.load(Ordering::Acquire)
    }

    /// Begin a request attempt to this upstream, returning its current circuit
    /// generation and (if the circuit was half-open) a guard limiting recovery
    /// probes to one concurrent request. Returns `None` when another request
    /// is already running the single half-open probe.
    pub fn try_begin_attempt(&self) -> Option<(u64, Option<HalfOpenPermit<'_>>)> {
        let until = self.circuit_open_until.load(Ordering::Acquire);
        if until == 0 {
            return Some((self.circuit_gen.load(Ordering::Acquire), None));
        }
        let now = self.epoch.elapsed().as_millis() as u64;
        if now < until {
            return Some((self.circuit_gen.load(Ordering::Acquire), None));
        }
        self.half_open_probe
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some((
            self.circuit_gen.load(Ordering::Acquire),
            Some(HalfOpenPermit { upstream: self }),
        ))
    }

    /// True when the upstream is healthy AND its per-upstream bulkhead (if
    /// configured) currently has spare capacity.
    #[inline]
    pub fn has_bulkhead_capacity(&self) -> bool {
        self.bulkhead.as_ref().is_none_or(|b| b.has_capacity())
    }

    /// Set by health checks.
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Relaxed);
    }

    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::Relaxed)
    }

    pub fn trip(&self, duration: Duration) {
        let now = self.epoch.elapsed().as_millis() as u64;
        let until = now.saturating_add(duration.as_millis() as u64).max(1);
        self.circuit_gen.fetch_add(1, Ordering::AcqRel);
        self.circuit_open_until.store(until, Ordering::Release);
        self.half_open_probe.store(false, Ordering::Release);
        if self.recovered_at_ms.load(Ordering::Relaxed) != 0 {
            self.recovered_at_ms.store(0, Ordering::Relaxed);
        }
    }

    /// Trip the circuit breaker only if `max_ejection_percent` permits ejecting
    /// another peer in `siblings` (serialized atomically across threads).
    pub fn trip_within_ejection_cap(
        &self,
        cfg: &crate::config::Circuit,
        siblings: &[Arc<Upstream>],
    ) -> bool {
        if cfg.max_ejection_percent < 100 && !siblings.is_empty() {
            let _guard = EJECTION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let max_ejected = (siblings.len() * usize::from(cfg.max_ejection_percent)) / 100;
            let already_ejected = siblings
                .iter()
                .filter(|u| !std::ptr::eq(u.as_ref(), self) && (u.is_down() || u.is_circuit_open()))
                .count();
            if already_ejected >= max_ejected {
                return false;
            }
            self.trip(Duration::from_millis(cfg.open_ms));
            return true;
        }
        self.trip(Duration::from_millis(cfg.open_ms));
        true
    }

    #[inline]
    pub fn reset(&self) {
        if self.circuit_open_until.load(Ordering::Acquire) != 0 {
            self.circuit_open_until.store(0, Ordering::Release);
        }
        if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
            self.consecutive_failures.store(0, Ordering::Relaxed);
        }
        if self.consecutive_5xx.load(Ordering::Relaxed) != 0 {
            self.consecutive_5xx.store(0, Ordering::Relaxed);
        }
    }

    /// Record a successful upstream response, updating EWMA latency and
    /// preserving any active slow-start recovery window. Only clears failure
    /// counters / open circuit when `observed_gen` matches the current circuit
    /// generation so stale in-flight completions never clear a newer trip.
    #[inline]
    pub fn record_success(&self, observed_gen: u64, latency_us: Option<u64>, slow_start_ms: u64) {
        if self.circuit_gen.load(Ordering::Acquire) == observed_gen {
            if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
                self.consecutive_failures.store(0, Ordering::Relaxed);
            }
            if self.consecutive_5xx.load(Ordering::Relaxed) != 0 {
                self.consecutive_5xx.store(0, Ordering::Relaxed);
            }
            let prev_until = self.circuit_open_until.load(Ordering::Acquire);
            if prev_until != 0 {
                let swapped = self.circuit_open_until.swap(0, Ordering::AcqRel);
                if swapped != 0 && slow_start_ms > 0 {
                    let now = self.epoch.elapsed().as_millis() as u64;
                    if now.saturating_sub(swapped) < slow_start_ms {
                        self.recovered_at_ms
                            .store(swapped.max(1), Ordering::Relaxed);
                    }
                }
            }
        }
        if let Some(us) = latency_us {
            let sample = us.max(1);
            let prev = self.ewma_latency_us.load(Ordering::Relaxed);
            let next = if prev == 0 {
                sample
            } else {
                (prev * 3 + sample) / 4
            };
            self.ewma_latency_us.store(next, Ordering::Relaxed);
            self.latency_at_ms
                .store(self.epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }

    /// Record a transport/timeout failure (`is_5xx = false`) or 502/503/504
    /// response (`is_5xx = true`), tripping the passive circuit breaker when
    /// the consecutive threshold is reached, or at once for a failed probe of
    /// a half-open circuit, and `max_ejection_percent` permits. Returns `true`
    /// if this call ejected the upstream.
    pub fn record_failure(
        &self,
        cfg: &crate::config::Circuit,
        siblings: &[Arc<Upstream>],
        is_5xx: bool,
    ) -> bool {
        // A half-open circuit (open, its time past) does not wait for the
        // threshold again.
        let half_open =
            self.circuit_open_until.load(Ordering::Acquire) != 0 && !self.is_circuit_open();
        if is_5xx {
            if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
                self.consecutive_failures.store(0, Ordering::Relaxed);
            }
            if cfg.consecutive_5xx == 0 {
                return false;
            }
            let count = self.consecutive_5xx.fetch_add(1, Ordering::Relaxed) + 1;
            if count < cfg.consecutive_5xx && !half_open {
                return false;
            }
            self.consecutive_5xx.store(0, Ordering::Relaxed);
        } else {
            if self.consecutive_5xx.load(Ordering::Relaxed) != 0 {
                self.consecutive_5xx.store(0, Ordering::Relaxed);
            }
            let threshold = cfg.consecutive_failures.max(1);
            let count = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if count < threshold && !half_open {
                return false;
            }
            self.consecutive_failures.store(0, Ordering::Relaxed);
        }

        self.trip_within_ejection_cap(cfg, siblings)
    }

    /// Slow-start traffic weight multiplier in `10..=100` percent. Returns
    /// `100` immediately when `slow_start_ms == 0` or the upstream is in steady
    /// state.
    #[inline]
    pub fn slow_start_factor(&self, slow_start_ms: u64) -> u32 {
        if slow_start_ms == 0 {
            return 100;
        }
        let until = self.circuit_open_until.load(Ordering::Relaxed);
        let start = if until != 0 {
            let now = self.epoch.elapsed().as_millis() as u64;
            if now < until {
                return 10;
            }
            let elapsed = now.saturating_sub(until);
            if elapsed >= slow_start_ms {
                return 100;
            }
            return 10 + ((elapsed * 90) / slow_start_ms) as u32;
        } else {
            self.recovered_at_ms.load(Ordering::Relaxed)
        };
        if start == 0 {
            return 100;
        }
        let elapsed = (self.epoch.elapsed().as_millis() as u64).saturating_sub(start);
        if elapsed >= slow_start_ms {
            self.recovered_at_ms.store(0, Ordering::Relaxed);
            return 100;
        }
        10 + ((elapsed * 90) / slow_start_ms) as u32
    }
}

/// A directory served as files.
pub type Files = crate::static_files::Files;

fn files(root: &std::path::Path, spa: bool) -> Files {
    Files::new(root, spa)
}

pub struct ProxyRoute {
    pub prefix: String,
    /// What serves it: `proxy` (upstreams), `static` (files), or a module's
    /// kind (its handler).
    pub kind: SiteKind,
    /// Its scope: the site's and the route's path, or the site's alone for
    /// the site's own upstreams or root.
    pub scope: ScopeKey,
    /// Upstreams get the path without the prefix.
    pub strip: bool,
    pub upstreams: crate::discovery::RouteUpstreams,
    /// Instead of upstreams: files.
    pub files: Option<Files>,
    /// Credentials for the upstreams (`upstream_auth`).
    pub auth: Option<Arc<crate::upstream_auth::Credentials>>,
    /// Clients with the route's `upstream_tls` (or its own connect
    /// timeout); None: the shared ones.
    pub tls: Option<Arc<crate::upstream_tls::TlsClients>>,
    pub balancer: crate::balance::Balancer,
    pub retries: crate::config::Retries,
    pub retry_budget: crate::balance::RetryBudget,
    /// Where copies of its requests go.
    pub(crate) mirror: Option<Arc<crate::site_proxy::Mirror>>,
    /// Instead of the global first-byte timeout.
    pub first_byte: Option<Duration>,
    /// Effective idle read timeout for streaming upstream responses.
    pub idle_timeout: Option<Duration>,
    /// Effective total request/response deadline.
    pub total_timeout: Option<Duration>,
    /// Optional route/site concurrency bulkhead.
    pub bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
    /// True when any upstream on this route has its own concurrency bulkhead.
    pub has_upstream_bulkhead: bool,
    /// The route's header changes (after the site's).
    pub headers: crate::site_rules::Headers,
    /// When its upstreams are taken out after failures.
    pub circuit: crate::config::Circuit,
    /// Their active health check.
    pub health_check: Option<crate::config::HealthCheck>,
    /// How its site compares paths: its prefix too.
    pub path_case: PathCase,
    /// What its requests are worth when overload sheds.
    pub priority: crate::overload::Priority,
    /// The largest request body it takes: its own, else its site's.
    pub max_body_bytes: usize,
}

/// A site's page named by `setting`, read.
fn page(
    setting: &str,
    path: &Option<std::path::PathBuf>,
    site: &str,
) -> anyhow::Result<Option<crate::refusal::Page>> {
    path.as_deref()
        .map(|path| crate::refusal::Page::load(setting, path))
        .transpose()
        .map_err(|e| e.context(format!("site {site}")))
}

#[inline]
fn needs_route_normalization(path: &str) -> bool {
    let b = path.as_bytes();
    b.contains(&b'%')
        || b.contains(&b'\\')
        || b.contains(&b';')
        || b.windows(2).any(|w| w == b"//" || w == b"/.")
}

#[inline]
fn has_path_ambiguity(path: &str) -> bool {
    let b = path.as_bytes();
    b.contains(&b'%')
        || b.contains(&b'\\')
        || b.contains(&b';')
        || b.windows(2).any(|w| w == b".." || w == b"//" || w == b"/.")
}

#[inline]
fn route_matches_prefix(norm_path: &str, prefix: &str, case: PathCase) -> bool {
    if prefix == "/" {
        return norm_path.starts_with('/');
    }
    if prefix.ends_with('/') {
        case.starts_with(norm_path, prefix)
    } else {
        case.strip_prefix(norm_path, prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// Re-encode any byte that is not valid raw inside an HTTP request-target path
/// (e.g., spaces decoded from `%20`, `?` from `%3F`, or `%` from `%25` during
/// normalization) so downstream origins never double-decode or confuse path
/// delimiters with query strings.
pub(crate) fn encode_uri_path_bytes(path: &str) -> String {
    let needs_encode = path.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'%' | b'<' | b'>' | b'"' | b'#' | b'?' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
            )
    });
    if !needs_encode {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len() + 8);
    for b in path.bytes() {
        if b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'%' | b'<' | b'>' | b'"' | b'#' | b'?' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
            )
        {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

impl ProxyRoute {
    /// The path (and query) the upstream gets for `path_and_query`, and the
    /// prefix taken off, if any. Paths containing traversal or normalization
    /// ambiguity (`..`, `..;`, `\\`, `%2e`, `%2f`, etc.) are normalized before
    /// forwarding or prefix stripping so upstream resolution matches gateway
    /// routing and policy enforcement.
    pub fn upstream_target<'a>(&self, path_and_query: &'a str) -> (Cow<'a, str>, Option<&str>) {
        let prefix = self.prefix.trim_end_matches('/');
        let (raw_path, query) = match path_and_query.find('?') {
            Some(q) => (&path_and_query[..q], Some(&path_and_query[q..])),
            None => (path_and_query, None),
        };
        let case = self.path_case;
        let raw_matches = !prefix.is_empty() && route_matches_prefix(raw_path, prefix, case);
        let must_normalize =
            has_path_ambiguity(raw_path) || (self.strip && !prefix.is_empty() && !raw_matches);
        if !must_normalize {
            return match case.strip_prefix(path_and_query, prefix) {
                Some(rest) if self.strip && !prefix.is_empty() => {
                    let rest = if rest.starts_with('/') {
                        Cow::Borrowed(rest)
                    } else {
                        // "/api" -> "/", "/api?x" -> "/?x"
                        Cow::Owned(format!("/{rest}"))
                    };
                    (rest, Some(prefix))
                }
                _ => (Cow::Borrowed(path_and_query), None),
            };
        }
        let norm = encode_uri_path_bytes(&crate::security::policy::normalize_path(raw_path));
        if self.strip && !prefix.is_empty() && route_matches_prefix(&norm, prefix, case) {
            let stripped = &norm[prefix.len()..];
            let mut target = if stripped.starts_with('/') {
                stripped.to_string()
            } else {
                format!("/{stripped}")
            };
            if let Some(q) = query {
                target.push_str(q);
            }
            (Cow::Owned(target), Some(prefix))
        } else {
            let mut target = norm;
            if let Some(q) = query {
                target.push_str(q);
            }
            (Cow::Owned(target), None)
        }
    }

    /// Upstreams in the order to try (by the route's `lb`), healthy
    /// first.
    pub fn order(&self) -> Vec<Arc<Upstream>> {
        self.balancer.order(&self.upstreams.load(), None)
    }

    /// As [`order`](Self::order), for a request (hashing, sticky sessions).
    pub fn order_for(&self, pick: &crate::balance::Pick) -> Vec<Arc<Upstream>> {
        self.balancer.order(&self.upstreams.load(), Some(pick))
    }

    /// The first upstream to try for a request, without allocating an ordered list.
    pub fn first_for(&self, pick: &crate::balance::Pick) -> Option<Arc<Upstream>> {
        self.balancer.first(&self.upstreams.load(), Some(pick))
    }
}

/// Pre-resolved `site_requests` counters for common HTTP statuses, eliminating
/// per-request `MetricVec::with_label_values` ShardedMap lookups on the hot path.
pub(crate) struct SiteRequestCounters {
    s200: wafi_common::metrics::IntCounter,
    s204: wafi_common::metrics::IntCounter,
    s301: wafi_common::metrics::IntCounter,
    s302: wafi_common::metrics::IntCounter,
    s304: wafi_common::metrics::IntCounter,
    s400: wafi_common::metrics::IntCounter,
    s403: wafi_common::metrics::IntCounter,
    s404: wafi_common::metrics::IntCounter,
    s500: wafi_common::metrics::IntCounter,
    s502: wafi_common::metrics::IntCounter,
    s503: wafi_common::metrics::IntCounter,
    s504: wafi_common::metrics::IntCounter,
}

impl SiteRequestCounters {
    fn new(vec: &wafi_common::metrics::IntCounterVec, site: &str) -> Self {
        Self {
            s200: vec.with_label_values(&[site, "200"]),
            s204: vec.with_label_values(&[site, "204"]),
            s301: vec.with_label_values(&[site, "301"]),
            s302: vec.with_label_values(&[site, "302"]),
            s304: vec.with_label_values(&[site, "304"]),
            s400: vec.with_label_values(&[site, "400"]),
            s403: vec.with_label_values(&[site, "403"]),
            s404: vec.with_label_values(&[site, "404"]),
            s500: vec.with_label_values(&[site, "500"]),
            s502: vec.with_label_values(&[site, "502"]),
            s503: vec.with_label_values(&[site, "503"]),
            s504: vec.with_label_values(&[site, "504"]),
        }
    }

    #[inline]
    fn get(&self, status: u16) -> Option<&wafi_common::metrics::IntCounter> {
        Some(match status {
            200 => &self.s200,
            204 => &self.s204,
            301 => &self.s301,
            302 => &self.s302,
            304 => &self.s304,
            400 => &self.s400,
            403 => &self.s403,
            404 => &self.s404,
            500 => &self.s500,
            502 => &self.s502,
            503 => &self.s503,
            504 => &self.s504,
            _ => return None,
        })
    }
}

pub struct Site {
    /// Its configured `name` (`default` for the implicit site): in the
    /// security policy, logs, metrics and the admin API.
    pub name: String,
    /// The scope of requests no route takes.
    pub scope: ScopeKey,
    /// All configured hostnames routing to this site (empty for the default
    /// catch-all site). Used by admin virtual patches so multi-host sites block
    /// every configured hostname, not only `hosts[0]`.
    pub hosts: Vec<String>,
    /// Pre-promoted `HeaderValue` of the first host, when there is one,
    /// avoiding per-request `HeaderValue::from_str` + `promotable_even_clone`.
    pub(crate) host_header: Option<wafi_http_types::HeaderValue>,
    /// Pre-resolved `site_requests` counters for common status codes.
    pub(crate) request_counters: Option<SiteRequestCounters>,
    pub kind: SiteKind,
    pub max_body_bytes: usize,
    /// Longest prefix first.
    pub routes: Vec<ProxyRoute>,
    pub compress: bool,
    /// How `compress` encodes.
    pub compression: crate::config::Compression,
    /// The page a browser gets for a security refusal.
    pub refusal_page: Option<crate::refusal::Page>,
    /// The page a browser gets for the gateway's own 502, 503 or 504.
    pub error_page: Option<crate::refusal::Page>,
    pub forward_auth: Option<crate::config::ForwardAuth>,
    /// Identity headers client requests keep (`trusted_identity_headers`,
    /// lowercase); the others are removed before forwarding
    /// (`crate::identity_headers`).
    pub trusted_identity_headers: Vec<wafi_http_types::HeaderName>,
    /// Forwards gRPC.
    pub grpc: bool,
    /// Takes gRPC-Web too.
    pub grpc_web: bool,
    /// Rewrites, redirects, header changes, CORS.
    pub rules: crate::site_rules::SiteRules,
    pub cache: Option<Arc<crate::cache::Cache>>,
    pub client_certs: Option<crate::config::ClientCertMode>,
    pub client_cert_principal: Option<crate::config::CertificateName>,
    pub forward_client_cert: bool,
    pub early_hints: bool,
    /// Its requests' worth when overload sheds, for paths no route takes.
    pub priority: crate::overload::Priority,
    /// Proof of origin on upstream requests (`origin_auth`).
    pub origin_auth: Option<Arc<crate::origin::OriginAuth>>,
    /// How its upstreams compare paths (`path_case`): its routes, rules and
    /// the policy's path conditions compare them so.
    pub path_case: PathCase,
}

impl Site {
    #[inline]
    pub(crate) fn inc_request_status(
        &self,
        status: u16,
        fallback: &wafi_common::metrics::IntCounterVec,
    ) {
        if let Some(counters) = &self.request_counters
            && let Some(c) = counters.get(status)
        {
            c.inc();
            return;
        }
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        fallback
            .with_label_values(&[self.name.as_str(), code.as_str()])
            .inc();
    }

    /// The route of a request path: the longest prefix it is (normalized:
    /// decoded, dot segments and `;` parameters resolved, as upstreams get
    /// it) one of or below. Resolved once, by the edge guard; the rest of
    /// the pipeline uses its [`RouteMatch`].
    pub fn resolve(&self, path: &str) -> RouteMatch {
        let norm: Cow<'_, str> = if needs_route_normalization(path) {
            Cow::Owned(crate::security::policy::normalize_path(path))
        } else {
            Cow::Borrowed(path)
        };
        RouteMatch(
            self.routes
                .iter()
                .position(|r| route_matches_prefix(&norm, &r.prefix, self.path_case)),
        )
    }

    /// The route resolved.
    #[inline]
    pub fn route_at(&self, route: RouteMatch) -> Option<&ProxyRoute> {
        route.0.and_then(|i| self.routes.get(i))
    }

    /// The route of a request path ([`resolve`](Self::resolve)).
    pub fn route(&self, path: &str) -> Option<&ProxyRoute> {
        self.route_at(self.resolve(path))
    }

    /// Judges mirrored traffic ([`crate::tap`]) rather than serving.
    #[inline]
    pub fn is_tap(&self) -> bool {
        self.kind == SiteKind::TAP
    }

    /// The largest request body of a route resolved: the route's, else the
    /// site's.
    #[inline]
    pub fn body_limit(&self, route: RouteMatch) -> usize {
        self.route_at(route)
            .map_or(self.max_body_bytes, |r| r.max_body_bytes)
    }

    /// The scope of a route resolved.
    #[inline]
    pub fn scope_of(&self, route: RouteMatch) -> &ScopeKey {
        self.route_at(route).map_or(&self.scope, |r| &r.scope)
    }

    /// The URI a module's route gives its handler: without the route's
    /// prefix when it strips it, as a proxy route's upstream gets it (None:
    /// the request's own).
    pub fn handler_uri(
        &self,
        route: RouteMatch,
        uri: &wafi_http_types::Uri,
    ) -> Option<wafi_http_types::Uri> {
        let r = self.route_at(route).filter(|r| r.strip)?;
        let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str());
        let (target, _) = r.upstream_target(path_and_query);
        if target == path_and_query {
            return None;
        }
        crate::site_rules::rewrite_uri(uri, &target)
    }

    /// What serves a route resolved: its kind, or the site's without one.
    #[inline]
    pub fn kind_of(&self, route: RouteMatch) -> &SiteKind {
        self.route_at(route).map_or(&self.kind, |r| &r.kind)
    }
}

/// The route of a request, resolved by the edge guard before the WAF looks
/// at it (#175): an index into its site's routes, None when no route takes
/// the path. The request carries it, with its [`ScopeKey`], to whatever
/// serves it, so the protections and the handler agree on the route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteMatch(pub Option<usize>);

/// The route the edge guard resolved for a request (resolved now for one
/// that did not pass it).
pub fn route_of(site: &Site, req: &wafi_http::router::Request) -> RouteMatch {
    req.extensions()
        .get::<RouteMatch>()
        .copied()
        .unwrap_or_else(|| site.resolve(req.uri().path()))
}

/// The request's URI as the edge guard saw it, before a module's route
/// took its prefix off (`strip_prefix`): what the WAF's later phases
/// evaluate, as for proxied requests.
#[derive(Clone, Debug)]
pub struct RoutedUri(pub wafi_http_types::Uri);

pub struct Sites {
    by_host: HashMap<String, Arc<Site>>,
    default: Option<Arc<Site>>,
    /// A site has a `refusal_page` or `error_page`: only then do requests need
    /// looking at.
    pub(crate) pages: bool,
    /// A site takes gRPC-Web: only then is a request looked at for it.
    pub(crate) grpc_web: bool,
}

impl Sites {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        Self::build(config, None)
    }

    /// The sites, their caches counted in `metrics`.
    pub fn build(
        config: &Config,
        metrics: Option<&crate::metrics::Metrics>,
    ) -> anyhow::Result<Self> {
        let mut by_host = HashMap::new();
        let mut default = None;
        let product = crate::ext::product();
        let sites: Vec<crate::config::Site> = if config.sites.is_empty() && product.implicit_site {
            vec![crate::config::Site {
                name: "default".into(),
                kind: SiteKind::new(product.default_kind),
                ..Default::default()
            }]
        } else {
            config.sites.clone()
        };
        for site in sites {
            let name = site.name.clone();
            let site_kind = SiteKind::new(site.kind.resolved());
            let tap = site_kind == SiteKind::TAP;
            let site_scope = ScopeKey {
                tap,
                ..ScopeKey::site(name.as_str())
            };
            // Routes without their own share the site's (and its tokens).
            let site_auth = site
                .upstream_auth
                .as_ref()
                .map(|a| crate::upstream_auth::Credentials::new(a).map(Arc::new))
                .transpose()?;
            let pool_policy = config.upstream_pool.policy();
            let global_write = config.timeouts.write_opt();
            let resolve_opt_ms =
                |route_v: Option<u64>, site_v: Option<u64>, global: Option<Duration>| match route_v
                    .or(site_v)
                {
                    Some(0) => None,
                    Some(ms) => Some(Duration::from_millis(ms)),
                    None => global,
                };
            // Clients for `upstream_tls`, or for a connect/write timeout of the
            // site's or route's own (merging route & site timeout fields
            // independently so overriding only `write_ms` preserves site
            // `connect_ms` and vice versa).
            let clients =
                |tls: Option<&crate::config::UpstreamTls>,
                 connect_ms: Option<u64>,
                 write_ms: Option<u64>|
                 -> anyhow::Result<Option<Arc<crate::upstream_tls::TlsClients>>> {
                    let connect = connect_ms.map(Duration::from_millis);
                    let write = write_ms.map(|ms| (ms > 0).then(|| Duration::from_millis(ms)));
                    if tls.is_none() && connect.is_none() && write.is_none() {
                        return Ok(None);
                    }
                    let tls = tls.cloned().unwrap_or_default();
                    Ok(Some(Arc::new(
                        crate::upstream_tls::TlsClients::new_with_policy(
                            &tls,
                            connect.unwrap_or(config.timeouts.connect()),
                            pool_policy,
                            write.unwrap_or(global_write),
                        )?,
                    )))
                };
            let site_connect_ms = site.timeouts.as_ref().and_then(|t| t.connect_ms);
            let site_write_ms = site.timeouts.as_ref().and_then(|t| t.write_ms);
            let site_tls = clients(site.upstream_tls.as_ref(), site_connect_ms, site_write_ms)?;
            let build_route_bulkhead = |cfg: Option<&crate::config::BulkheadConfig>| {
                cfg.filter(|b| b.max_in_flight > 0).map(|b| {
                    crate::bulkhead::Bulkhead::new(
                        b.max_in_flight,
                        Duration::from_millis(b.queue_timeout_ms),
                        b.retry_after_secs,
                        b.adaptive,
                        b.adaptive_min_limit,
                    )
                })
            };
            let site_bulkhead = build_route_bulkhead(site.bulkhead.as_ref());
            let route = |prefix: &str,
                         strip: bool,
                         upstreams: &[String],
                         route: Option<&crate::config::SiteRoute>,
                         files: Option<Files>|
             -> anyhow::Result<ProxyRoute> {
                // Routes of the configuration have scopes of their own; the
                // site's upstreams or root, the site's.
                let (kind, scope) = match route {
                    Some(r) => (
                        SiteKind::new(r.kind_in(site_kind.as_str())),
                        ScopeKey {
                            tap,
                            ..ScopeKey::route(name.as_str(), r.path.as_str())
                        },
                    ),
                    None if files.is_some() => (SiteKind::static_files(), site_scope.clone()),
                    None => (SiteKind::proxy(), site_scope.clone()),
                };
                let has_upstreams = !upstreams.is_empty();
                let auth = match route.and_then(|r| r.upstream_auth.as_ref()) {
                    Some(a) => Some(Arc::new(crate::upstream_auth::Credentials::new(a)?)),
                    None => site_auth.clone().filter(|_| has_upstreams),
                };
                let own_tls = route.and_then(|r| r.upstream_tls.as_ref());
                let own_timeouts = route.and_then(|r| r.timeouts.as_ref());
                let route_connect_ms = own_timeouts.and_then(|t| t.connect_ms);
                let route_write_ms = own_timeouts.and_then(|t| t.write_ms);
                let tls = if own_tls.is_some()
                    || route_connect_ms.is_some()
                    || route_write_ms.is_some()
                {
                    clients(
                        own_tls.or(site.upstream_tls.as_ref()),
                        route_connect_ms.or(site_connect_ms),
                        route_write_ms.or(site_write_ms),
                    )?
                } else {
                    site_tls.clone().filter(|_| has_upstreams)
                };
                let first_byte = own_timeouts
                    .and_then(|t| t.first_byte_ms)
                    .or_else(|| site.timeouts.as_ref().and_then(|t| t.first_byte_ms))
                    .map(Duration::from_millis);
                let idle_timeout = resolve_opt_ms(
                    own_timeouts.and_then(|t| t.idle_ms),
                    site.timeouts.as_ref().and_then(|t| t.idle_ms),
                    config.timeouts.idle_opt(),
                );
                let total_timeout = resolve_opt_ms(
                    own_timeouts.and_then(|t| t.total_ms),
                    site.timeouts.as_ref().and_then(|t| t.total_ms),
                    config.timeouts.total_opt(),
                );
                let own_bulkhead_cfg = route.and_then(|r| r.bulkhead.as_ref());
                let eff_bulkhead_cfg = own_bulkhead_cfg.or(site.bulkhead.as_ref());
                let bulkhead = match own_bulkhead_cfg {
                    Some(cfg) => build_route_bulkhead(Some(cfg)),
                    None => site_bulkhead.clone(),
                };
                let has_upstream_bulkhead =
                    eff_bulkhead_cfg.is_some_and(|b| b.max_upstream_in_flight > 0);
                let built_upstreams: Vec<Arc<Upstream>> = upstreams
                    .iter()
                    .map(|u| {
                        let ubh = eff_bulkhead_cfg
                            .filter(|b| b.max_upstream_in_flight > 0)
                            .map(|b| {
                                crate::bulkhead::Bulkhead::new(
                                    b.max_upstream_in_flight,
                                    Duration::from_millis(b.queue_timeout_ms),
                                    b.retry_after_secs,
                                    false,
                                    1,
                                )
                            });
                        Upstream::with_bulkhead(u, ubh)
                    })
                    .collect();
                let mut circuit = config.circuit.clone();
                for own in [site.circuit, route.and_then(|r| r.circuit)]
                    .into_iter()
                    .flatten()
                {
                    circuit = own.over(circuit);
                }
                let health_check = route
                    .and_then(|r| r.health_check.as_ref())
                    .or(site.health_check.as_ref())
                    .filter(|_| has_upstreams)
                    .cloned();
                let retries = route
                    .and_then(|r| r.retries.clone())
                    .or_else(|| site.retries.clone())
                    .unwrap_or_default();
                Ok(ProxyRoute {
                    priority: route.and_then(|r| r.priority).unwrap_or(site.priority),
                    max_body_bytes: route
                        .and_then(|r| r.max_body_bytes)
                        .or(site.max_body_bytes)
                        .unwrap_or(config.max_body_bytes),
                    prefix: prefix.into(),
                    kind,
                    scope,
                    strip,
                    upstreams: match route.and_then(|r| r.discovery).or(site.discovery) {
                        Some(settings) if has_upstreams => {
                            crate::discovery::RouteUpstreams::Discovered(
                                crate::discovery::Discovered::new(
                                    &name,
                                    settings,
                                    built_upstreams,
                                    eff_bulkhead_cfg
                                        .filter(|b| b.max_upstream_in_flight > 0)
                                        .map(|b| crate::discovery::PerUpstreamLimit {
                                            max_in_flight: b.max_upstream_in_flight,
                                            queue_timeout: Duration::from_millis(
                                                b.queue_timeout_ms,
                                            ),
                                            retry_after_secs: b.retry_after_secs,
                                        }),
                                ),
                            )
                        }
                        _ => crate::discovery::RouteUpstreams::Fixed(built_upstreams),
                    },
                    files,
                    auth,
                    tls,
                    balancer: crate::balance::Balancer::new_with_slow_start(
                        route.and_then(|r| r.lb.as_ref()).or(site.lb.as_ref()),
                        upstreams.len(),
                        circuit.slow_start_ms,
                    ),
                    retry_budget: crate::balance::RetryBudget::new(&retries),
                    retries,
                    mirror: match route
                        .and_then(|r| r.mirror.as_ref())
                        .or(site.mirror.as_ref())
                    {
                        Some(mirror) if has_upstreams => {
                            Some(Arc::new(crate::site_proxy::Mirror::new(mirror)?))
                        }
                        _ => None,
                    },
                    first_byte,
                    idle_timeout,
                    total_timeout,
                    bulkhead,
                    has_upstream_bulkhead,
                    headers: match route {
                        Some(r) => crate::site_rules::Headers::new(&r.headers)?,
                        None => crate::site_rules::Headers::default(),
                    },
                    circuit,
                    health_check,
                    path_case: site.path_case,
                })
            };
            let mut routes: Vec<ProxyRoute> = Vec::new();
            for r in &site.routes {
                let files = r.root.as_deref().map(|root| files(root, site.spa));
                routes.push(route(
                    &r.path,
                    r.strip_prefix,
                    &r.upstreams,
                    Some(r),
                    files,
                )?);
            }
            if !site.upstreams.is_empty() {
                routes.push(route("/", false, &site.upstreams, None, None)?);
            }
            if let Some(root) = &site.root {
                routes.push(route("/", false, &[], None, Some(files(root, site.spa)))?);
            }
            routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
            let cache = site.cache.as_ref().map(|c| {
                let (lookups, bytes) = match metrics {
                    Some(m) => (
                        m.cache_lookups.clone(),
                        m.cache_bytes.with_label_values(&[name.as_str()]),
                    ),
                    None => (
                        wafi_common::metrics::IntCounterVec::new(
                            wafi_common::metrics::Opts::new("cache_lookups_total", "-"),
                            &["site", "result"],
                        )
                        .expect("metric"),
                        wafi_common::metrics::IntGauge::new("cache_bytes", "-").expect("metric"),
                    ),
                };
                Arc::new(crate::cache::Cache::new(
                    c,
                    &name,
                    site.path_case,
                    lookups,
                    bytes,
                ))
            });
            let origin_auth = site
                .origin_auth
                .as_ref()
                .map(|o| crate::origin::OriginAuth::new(o).map(Arc::new))
                .transpose()
                .map_err(|e| e.context(format!("site {name}: origin_auth")))?;
            let host_header = site
                .hosts
                .first()
                .and_then(|h| wafi_http_types::HeaderValue::from_str(h).ok())
                .inspect(|v| {
                    // Promote once so per-request clones never hit `promotable_even_clone`.
                    let _promoted = v.clone();
                });
            let request_counters =
                metrics.map(|m| SiteRequestCounters::new(&m.site_requests, &name));
            let runtime = Arc::new(Site {
                origin_auth,
                name,
                scope: site_scope,
                hosts: site.hosts.clone(),
                host_header,
                request_counters,
                kind: site_kind,
                max_body_bytes: site.max_body_bytes.unwrap_or(config.max_body_bytes),
                routes,
                compress: site.compress,
                compression: site.compression.unwrap_or_default(),
                refusal_page: page("refusal_page", &site.refusal_page, &site.name)?,
                error_page: page("error_page", &site.error_page, &site.name)?,
                forward_auth: site.forward_auth.clone(),
                trusted_identity_headers: site
                    .trusted_identity_headers
                    .iter()
                    .filter_map(|n| wafi_http_types::HeaderName::from_bytes(n.as_bytes()).ok())
                    .collect(),
                grpc: site.grpc,
                grpc_web: site.grpc_web,
                rules: crate::site_rules::SiteRules::new(
                    &site.rewrites,
                    &site.redirects,
                    &site.headers,
                    site.cors.as_ref(),
                    site.path_case,
                )?,
                cache,
                client_certs: site.client_certs,
                client_cert_principal: site.client_cert_principal,
                forward_client_cert: site.forward_client_cert,
                early_hints: site.early_hints,
                priority: site.priority,
                path_case: site.path_case,
            });
            if site.hosts.is_empty() {
                default = Some(runtime.clone());
            }
            for host in site.hosts {
                by_host.insert(host, runtime.clone());
            }
        }
        let pages = config
            .sites
            .iter()
            .any(|s| s.refusal_page.is_some() || s.error_page.is_some());
        let grpc_web = config.sites.iter().any(|s| s.grpc && s.grpc_web);
        Ok(Self {
            by_host,
            default,
            pages,
            grpc_web,
        })
    }

    /// Every site once.
    pub fn all(&self) -> Vec<Arc<Site>> {
        let mut all: Vec<Arc<Site>> = Vec::new();
        for site in self.by_host.values().chain(self.default.iter()) {
            if !all.iter().any(|s| Arc::ptr_eq(s, site)) {
                all.push(site.clone());
            }
        }
        all
    }

    pub fn find(&self, host: Option<&str>) -> Option<Arc<Site>> {
        self.find_ref(host).cloned()
    }

    #[inline]
    pub fn find_ref(&self, host: Option<&str>) -> Option<&Arc<Site>> {
        if self.by_host.is_empty() {
            return self.default.as_ref();
        }
        host.and_then(|h| self.by_host.get(h))
            .or(self.default.as_ref())
    }
}

/// Marks a response the site wants compressed, and how.
#[derive(Clone, Copy)]
pub struct Compress(pub crate::config::Compression);

/// Serve a request that passed the edge guard: its site's `forward_auth`,
/// request filters, the site (proxy, files or an extension's handler), then
/// response filters.
pub async fn dispatch(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    mut req: wafi_http::router::Request,
) -> Response {
    let app = gw.app.clone();
    // The edge guard found the host and the site already.
    let host = match req.extensions().get::<crate::security::RequestContext>() {
        Some(ctx) if !ctx.host.is_empty() => Some(ctx.host.clone()),
        _ => request_host(&req),
    };
    let found = req.extensions().get::<Arc<Site>>().cloned();
    let Some(site) = found.or_else(|| app.sites.find(host.as_deref())) else {
        if crate::grpc::is_grpc(req.headers()) {
            return crate::grpc::refusal(StatusCode::MISDIRECTED_REQUEST, "unknown host");
        }
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response();
    };
    let host = host.unwrap_or_default();
    if let Some(resp) = crate::site_proxy::check_rss_shed(&app, &site, &req) {
        return resp;
    }
    // The edge guard resolved the route too; a request that did not pass it
    // is resolved here.
    let route = match req.extensions().get::<RouteMatch>() {
        Some(route) => *route,
        None => {
            let route = site.resolve(req.uri().path());
            req.extensions_mut().insert(route);
            req.extensions_mut().insert(site.scope_of(route).clone());
            route
        }
    };
    if req
        .extensions()
        .get::<crate::security::RequestContext>()
        .is_none()
    {
        let ctx = crate::edge_guard::context(&app, peer, &req);
        req.extensions_mut().insert(ctx);
    }
    let mark = app.security.policy.load().logins.leaks().cloned();
    crate::site_proxy::strip_client_headers_for_dispatch(&mut req, &site, mark.as_ref(), |req| {
        req.extensions()
            .get::<crate::edge_guard::WafBodyPending>()
            .is_some()
            || req.extensions().get::<crate::waf::PendingHead>().is_some()
            || app.waf().is_some()
    });
    let web = site.kind_of(route).is_web();
    if web
        && site.forward_auth.is_some()
        && let Some(response) = Box::pin(crate::site_proxy::forward_auth(
            &app, &site, peer, &host, &mut req,
        ))
        .await
    {
        return response;
    }
    if site.rules.has_redirects() {
        let ctx = req
            .extensions()
            .get::<crate::security::RequestContext>()
            .cloned()
            .unwrap_or_else(|| crate::edge_guard::context(&app, peer, &req));
        if let Some(response) = crate::site_rules::apply_redirect(&app, &site, &ctx, &req) {
            let handler = gw.handler(&site, route).map(AsRef::as_ref);
            let judged = crate::edge_guard::judge_unread(&app, handler, &ctx, peer, req, b"");
            return Box::pin(judged).await.err().unwrap_or(response);
        }
    }
    let handler = gw.handler(&site, route).cloned();
    req = match Box::pin(judge_unread_answer(&app, handler.as_deref(), peer, req)).await {
        Ok(req) => req,
        Err(refusal) => return refusal,
    };
    let serve = {
        let (app, site) = (app.clone(), site.clone());
        move |req: wafi_http::router::Request| async move {
            match (handler, site.cache.clone()) {
                (Some(handler), _) => {
                    let mut req = req;
                    for_handler(&site, route, &mut req);
                    handler.handle(site, req).await
                }
                (None, Some(cache)) => {
                    Box::pin(serve_cached(app, site, route, peer, host, cache, req)).await
                }
                (None, None) => crate::site_proxy::handle(app, site, route, peer, host, req).await,
            }
        }
    };
    let filters = gw.filters(&site, route);
    let mut response = if filters.is_empty() {
        serve(req).await
    } else {
        let handler = gw.handler(&site, route).map(AsRef::as_ref);
        Box::pin(crate::filters::run(
            &app, &site, filters, peer, req, handler, serve,
        ))
        .await
    };
    if web && site.compress {
        response.extensions_mut().insert(Compress(site.compression));
    }
    response
}

/// A proxy request through the site's cache. Response rules and CORS are
/// applied to each response served, with this request's values.
async fn serve_cached(
    app: Arc<crate::App>,
    site: Arc<Site>,
    route: RouteMatch,
    peer: std::net::SocketAddr,
    host: String,
    cache: Arc<crate::cache::Cache>,
    mut req: wafi_http::router::Request,
) -> Response {
    // A caller the gateway, forward_auth, or mTLS authenticated: only
    // responses meant for any caller are shared.
    let authenticated = site.forward_auth.is_some()
        || site.client_certs.is_some()
        || has_verified_client_cert(&req)
        || req.extensions().get::<crate::ext::Principal>().is_some();
    prepare_cached_client_cert(&site, &mut req);
    // One spelling for the key and the upstream alike. (Compressing for the
    // client goes by what it sent, taken before.)
    use wafi_http_types::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD)
        && !req.headers().contains_key(header::UPGRADE)
    {
        // The WAF's later phases judge what the client sent.
        if app.waf().is_some() && req.extensions().get::<WafWireHeaders>().is_none() {
            let wire = req.headers().clone();
            req.extensions_mut().insert(WafWireHeaders(wire));
        }
        crate::compress::normalize_accept_encoding(req.headers_mut());
    }
    let rules = site.has_response_rules().then(|| {
        Arc::new(crate::site_rules::ResponseRuleContext::capture(
            &app, peer, &host, &req,
        ))
    });
    let as_sent = rules.clone().map(|rules| {
        let site = site.clone();
        Box::new(move |headers: &mut wafi_http_types::HeaderMap| {
            rules.apply_headers(&site, headers)
        }) as crate::cache::AsSent
    });
    let vary_headers = crate::site_proxy::canonical_cache_headers(&app, &site, peer, &host, &req);
    let upstream_site = site.clone();
    let judge = req.extensions().get::<WafBodyPending>().is_some().then(|| {
        let app = app.clone();
        let judge: crate::cache::Judge =
            Box::new(move |req| Box::pin(judge_bodyless(app, peer, req)));
        judge
    });
    let mut response = cache
        .serve_with_vary_headers(
            req,
            Some(vary_headers),
            authenticated,
            as_sent,
            judge,
            move |req| crate::site_proxy::handle(app, upstream_site, route, peer, host, req),
        )
        .await;
    if let Some(rules) = rules {
        rules.apply(&site, &mut response);
    }
    response
}

/// Fast-path direct dispatch for requests that already passed
/// [`crate::edge_guard::try_guard_fast`]: keeps the async state machine minimal by
/// boxing `forward_auth`, custom `SiteHandler`, cache, and WASM filter paths.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_fast(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    peer_ip: Option<wafi_http_types::HeaderValue>,
    site: Arc<Site>,
    route: RouteMatch,
    ip: std::net::IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    mut req: wafi_http::router::Request,
) -> Response {
    if let Some(resp) = crate::site_proxy::check_rss_shed(&gw.app, &site, &req) {
        return resp;
    }
    // WAF-enabled sites reach this path too (bodyless requests the edge
    // guard's WAF passed): keep the wire headers for the WAF's later phases
    // (WebSocket messages, responses), as `dispatch_direct` does.
    crate::site_proxy::strip_client_headers_for_dispatch(
        &mut req,
        &site,
        policy.logins.leaks(),
        |_| gw.app.waf().is_some(),
    );
    let web = site.kind_of(route).is_web();
    if (web && site.forward_auth.is_some())
        || site.cache.is_some()
        || gw.handler(&site, route).is_some()
        || !gw.filters(&site, route).is_empty()
    {
        let ctx = crate::edge_guard::context_for_fast(&gw.app, peer, ip, &site, &req);
        return Box::pin(dispatch_direct(
            gw,
            peer,
            peer_ip,
            Some(site),
            route,
            ctx,
            policy,
            req,
        ))
        .await;
    }
    let compress = (web && site.compress).then_some(site.compression);
    let mut response =
        crate::site_proxy::handle_fast(gw.app.clone(), site, route, peer, peer_ip, ip, policy, req)
            .await;
    if let Some(options) = compress {
        response.extensions_mut().insert(Compress(options));
    }
    response
}

/// Direct-pipeline dispatch bypassing `req.extensions()` lookups for
/// `Arc<Site>` and `RequestContext` on the pure reverse-proxy fast path.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_direct(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    peer_ip: Option<wafi_http_types::HeaderValue>,
    site: Option<Arc<Site>>,
    route: RouteMatch,
    mut ctx: crate::security::RequestContext,
    policy: Arc<crate::security::policy::Policy>,
    mut req: wafi_http::router::Request,
) -> Response {
    let app = &gw.app;
    let Some(site) = site else {
        if crate::grpc::is_grpc(req.headers()) {
            return crate::grpc::refusal(StatusCode::MISDIRECTED_REQUEST, "unknown host");
        }
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response();
    };
    if let Some(resp) = crate::site_proxy::check_rss_shed(app, &site, &req) {
        return resp;
    }
    let mark = app.security.policy.load().logins.leaks().cloned();
    crate::site_proxy::strip_client_headers_for_dispatch(&mut req, &site, mark.as_ref(), |req| {
        req.extensions()
            .get::<crate::edge_guard::WafBodyPending>()
            .is_some()
            || req.extensions().get::<crate::waf::PendingHead>().is_some()
            || app.waf().is_some()
    });
    let web = site.kind_of(route).is_web();
    if web && site.forward_auth.is_some() {
        crate::edge_guard::ensure_request_id(&mut ctx);
        let host = ctx.host.clone();
        req.extensions_mut().insert(ctx.clone());
        if let Some(response) = Box::pin(crate::site_proxy::forward_auth(
            app, &site, peer, &host, &mut req,
        ))
        .await
        {
            return response;
        }
    }
    if site.rules.has_redirects()
        && let Some(response) = crate::site_rules::apply_redirect(app, &site, &ctx, &req)
    {
        let handler = gw.handler(&site, route).map(AsRef::as_ref);
        let judged = crate::edge_guard::judge_unread(app, handler, &ctx, peer, req, b"");
        return Box::pin(judged).await.err().unwrap_or(response);
    }
    let handler = gw.handler(&site, route).cloned();
    let filters = gw.filters(&site, route);
    if handler.is_none() && site.cache.is_none() && filters.is_empty() {
        let mut response = crate::site_proxy::handle_direct(
            gw.app.clone(),
            site.clone(),
            route,
            peer,
            peer_ip,
            ctx,
            policy,
            req,
        )
        .await;
        if web && site.compress {
            response.extensions_mut().insert(Compress(site.compression));
        }
        return response;
    }
    Box::pin(dispatch_cold(gw, peer, site, route, ctx, handler, req)).await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn dispatch_cold(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    site: Arc<Site>,
    route: RouteMatch,
    mut ctx: crate::security::RequestContext,
    handler: Option<Arc<dyn crate::ext::SiteHandler>>,
    mut req: wafi_http::router::Request,
) -> Response {
    let web = site.kind_of(route).is_web();
    let filters = gw.filters(&site, route);
    // Cold/optional path (custom SiteHandler, cache, or WASM filters): populate
    // ConnectInfo + request_id + extensions identically to the Router path.
    crate::edge_guard::ensure_request_id(&mut ctx);
    let host = ctx.host.clone();
    req.extensions_mut()
        .insert(wafi_http::router::ConnectInfo(peer));
    req.extensions_mut().insert(site.clone());
    req.extensions_mut().insert(ctx);
    req.extensions_mut().insert(route);
    // From the fast path, which passes it along without the extension.
    if req.extensions().get::<ScopeKey>().is_none() {
        req.extensions_mut().insert(site.scope_of(route).clone());
    }
    let app = gw.app.clone();
    req = match Box::pin(judge_unread_answer(&app, handler.as_deref(), peer, req)).await {
        Ok(req) => req,
        Err(refusal) => return refusal,
    };
    let serve = {
        let (app, site) = (app.clone(), site.clone());
        move |req: wafi_http::router::Request| async move {
            match (handler, site.cache.clone()) {
                (Some(handler), _) => {
                    let mut req = req;
                    for_handler(&site, route, &mut req);
                    handler.handle(site, req).await
                }
                (None, Some(cache)) => {
                    Box::pin(serve_cached(app, site, route, peer, host, cache, req)).await
                }
                (None, None) => crate::site_proxy::handle(app, site, route, peer, host, req).await,
            }
        }
    };
    let mut response = if filters.is_empty() {
        serve(req).await
    } else {
        let handler = gw.handler(&site, route).map(AsRef::as_ref);
        Box::pin(crate::filters::run(
            &app, &site, filters, peer, req, handler, serve,
        ))
        .await
    };
    if web && site.compress {
        response.extensions_mut().insert(Compress(site.compression));
    }
    response
}

/// [`crate::edge_guard::judge_unread`] for a module's handler that does not
/// read the request's body. (What the cache may answer itself it has judged
/// through [`judge_bodyless`].)
async fn judge_unread_answer(
    app: &Arc<crate::App>,
    handler: Option<&dyn crate::ext::SiteHandler>,
    peer: std::net::SocketAddr,
    req: wafi_http::router::Request,
) -> Result<wafi_http::router::Request, Response> {
    let Some(handler) = handler.filter(|handler| !handler.inspects_body(&req)) else {
        return Ok(req);
    };
    let Some(ctx) = req.extensions().get::<crate::security::RequestContext>() else {
        return Ok(req);
    };
    let ctx = ctx.clone();
    let mut req = crate::edge_guard::judge_unread(app, Some(handler), &ctx, peer, req, b"").await?;
    // No phase is to come, and what a filter then changes is judged again.
    req.extensions_mut().remove::<WafBodyPending>();
    Ok(req)
}

/// The WAF's pending body phase of a request without a body, run once: the
/// cache, and the proxy behind it, then owe it none.
async fn judge_bodyless(
    app: Arc<crate::App>,
    peer: std::net::SocketAddr,
    req: wafi_http::router::Request,
) -> Result<wafi_http::router::Request, Response> {
    let ctx = req
        .extensions()
        .get::<crate::security::RequestContext>()
        .cloned()
        .unwrap_or_else(|| crate::edge_guard::context(&app, peer, &req));
    let mut req = crate::edge_guard::judge_unread(&app, None, &ctx, peer, req, b"").await?;
    req.extensions_mut().remove::<WafBodyPending>();
    Ok(req)
}

/// A request on a module's route, for its handler: the route's prefix
/// taken off (`strip_prefix`), the URI the edge guard saw kept beside it.
fn for_handler(site: &Site, route: RouteMatch, req: &mut wafi_http::router::Request) {
    if let Some(uri) = site.handler_uri(route, req.uri()) {
        let routed = std::mem::replace(req.uri_mut(), uri);
        req.extensions_mut().insert(RoutedUri(routed));
    }
}

fn has_verified_client_cert(req: &wafi_http::router::Request) -> bool {
    req.extensions()
        .get::<Arc<crate::edge::TlsInfo>>()
        .and_then(|t| t.client_cert.as_ref())
        .is_some()
}

impl Site {
    pub(crate) fn has_response_rules(&self) -> bool {
        !self.rules.headers.response.is_empty()
            || self.rules.cors.is_some()
            || self.routes.iter().any(|r| !r.headers.response.is_empty())
    }
}

/// Replace any client-supplied `Client-Cert` / `Client-Cert-Chain` headers with
/// the verified TLS client certificate before `Cache::serve` clones request
/// headers for `Vary` matching, preventing spoofed or missing `Vary: Client-Cert`
/// cache keys.
fn prepare_cached_client_cert(site: &Site, req: &mut wafi_http::router::Request) {
    let cert = if site.forward_client_cert {
        req.extensions()
            .get::<Arc<crate::edge::TlsInfo>>()
            .and_then(|t| t.client_cert.as_ref())
            .map(|c| c.rfc9440())
    } else {
        None
    };
    let headers = req.headers_mut();
    headers.remove("client-cert");
    headers.remove("client-cert-chain");
    if let Some((leaf, chain)) = cert {
        headers.insert(
            wafi_http_types::HeaderName::from_static("client-cert"),
            leaf,
        );
        if let Some(chain) = chain {
            headers.insert(
                wafi_http_types::HeaderName::from_static("client-cert-chain"),
                chain,
            );
        }
    }
}

/// Strip an optional numeric `:port` suffix from a `Host` / `:authority` value
/// while preserving bracketed IPv6 literals (`[::1]:8443` -> `[::1]`).
/// Malformed suffixes (empty `host:` or non-numeric `host:x`) are left intact
/// so site routing, WAF per-site preset selection, and CRS Host-header regexes
/// (`^(?:...)(?::[0-9]+)?$`) agree 100% (in addition to H1/H2/H3 wire rejection).
#[inline]
pub(crate) fn strip_host_port_bytes(raw: &[u8]) -> &[u8] {
    if raw.starts_with(b"[") {
        if let Some(end) = raw.iter().position(|&b| b == b']') {
            let rest = &raw[end + 1..];
            if rest.is_empty()
                || (rest.len() > 1 && rest[0] == b':' && rest[1..].iter().all(u8::is_ascii_digit))
            {
                return &raw[..=end];
            }
        }
        return raw;
    }
    match raw.iter().rposition(|&b| b == b':') {
        Some(colon)
            if colon + 1 < raw.len()
                && raw[colon + 1..].iter().all(u8::is_ascii_digit)
                && !raw[..colon].contains(&b':') =>
        {
            &raw[..colon]
        }
        _ => raw,
    }
}

/// Strip an optional leading `userinfo@` and numeric `:port` suffix from a URI
/// authority while preserving malformed suffixes (`host:`, `host:x`) so site
/// routing and WAF per-site preset selection share one canonicalization path.
#[inline]
pub(crate) fn strip_authority_host_port_bytes(raw: &[u8]) -> &[u8] {
    let after_userinfo = match raw.iter().position(|&b| b == b'@') {
        Some(at) => &raw[at + 1..],
        None => raw,
    };
    strip_host_port_bytes(after_userinfo)
}

/// Host of a request (HTTP/2/3 `:authority` or `Host` header), lower case, no
/// port, borrowing directly from the request without allocation when already
/// clean. Shares [`strip_authority_host_port_bytes`] / [`strip_host_port_bytes`]
/// with WAF per-site preset selection so site routing and WAF presets agree 100%.
#[inline]
pub fn request_host_cow<B>(req: &Request<B>) -> Option<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    let host = if let Some(auth) = req.uri().authority() {
        let raw = auth.as_str();
        std::str::from_utf8(strip_authority_host_port_bytes(raw.as_bytes())).unwrap_or(raw)
    } else {
        let raw = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())?;
        std::str::from_utf8(strip_host_port_bytes(raw.as_bytes())).unwrap_or(raw)
    };
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(host.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(host))
    }
}

/// Host of a request (HTTP/2 authority or Host header), lower case, no port.
pub fn request_host<B>(req: &Request<B>) -> Option<String> {
    request_host_cow(req).map(std::borrow::Cow::into_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Site as SiteConfig, SiteRoute};

    fn config() -> Config {
        Config {
            sites: vec![
                SiteConfig {
                    name: "llm".into(),
                    hosts: vec!["llm.example.com".into()],
                    kind: SiteKind::new("llm"),
                    upstreams: vec![],
                    routes: vec![],
                    max_body_bytes: None,
                    ..Default::default()
                },
                SiteConfig {
                    name: "app".into(),
                    hosts: vec!["app.example.com".into()],
                    kind: SiteKind::proxy(),
                    upstreams: vec!["http://root".into()],
                    routes: vec![SiteRoute {
                        path: "/api/".into(),
                        upstreams: vec!["http://api1".into(), "http://api2".into()],
                        ..Default::default()
                    }],
                    max_body_bytes: Some(10),
                    ..Default::default()
                },
            ],
            ..Config::default()
        }
    }

    #[test]
    fn routes_resolve_to_their_scope_and_kind() {
        let mut cfg = Config::default();
        cfg.sites.push(SiteConfig {
            name: "app".into(),
            hosts: vec!["app.example.com".into()],
            kind: SiteKind::proxy(),
            upstreams: vec!["http://root".into()],
            routes: vec![
                SiteRoute {
                    path: "/ai/".into(),
                    kind: SiteKind::new("llm"),
                    strip_prefix: true,
                    ..SiteRoute::default()
                },
                SiteRoute {
                    path: "/api".into(),
                    upstreams: vec!["http://api".into()],
                    ..SiteRoute::default()
                },
            ],
            ..Default::default()
        });
        let sites = Sites::from_config(&cfg).unwrap();
        let site = sites.find(Some("app.example.com")).unwrap();
        assert_eq!(site.name, "app");

        let ai = site.resolve("/x/../ai/v1/chat/completions");
        assert_eq!(site.scope_of(ai), &ScopeKey::route("app", "/ai/"));
        assert_eq!(site.kind_of(ai).as_str(), "llm");
        let uri: wafi_http_types::Uri = "/ai/v1/chat/completions?x=1".parse().unwrap();
        assert_eq!(
            site.handler_uri(ai, &uri).unwrap(),
            "/v1/chat/completions?x=1"
        );
        let api = site.resolve("/api/users");
        assert_eq!(site.scope_of(api), &ScopeKey::route("app", "/api"));
        assert_eq!(site.kind_of(api).as_str(), "proxy");
        assert!(
            site.handler_uri(api, &"/api/users".parse().unwrap())
                .is_none()
        );
        // The site's own upstreams have the site's scope; so has a path no
        // route takes.
        let root = site.resolve("/apix");
        assert_eq!(site.route_at(root).unwrap().prefix, "/");
        assert_eq!(site.scope_of(root), &ScopeKey::site("app"));
        let none = site.resolve("*");
        assert!(site.route_at(none).is_none());
        assert_eq!(site.scope_of(none), &ScopeKey::site("app"));
        assert_eq!(site.kind_of(none).as_str(), "proxy");
    }

    #[test]
    fn finds_sites_by_host_and_routes_by_longest_prefix() {
        let sites = Sites::from_config(&config()).unwrap();
        assert!(
            sites.find(Some("unknown.example.com")).is_none(),
            "no default site configured"
        );
        let app = sites.find(Some("app.example.com")).unwrap();
        assert_eq!(app.route("/api/users").unwrap().prefix, "/api/");
        assert_eq!(app.route("/index.html").unwrap().prefix, "/");
        assert_eq!(
            sites.find(Some("llm.example.com")).unwrap().kind,
            SiteKind::new("llm")
        );
    }

    #[test]
    fn round_robin_prefers_healthy_upstreams() {
        let sites = Sites::from_config(&config()).unwrap();
        let app = sites.find(Some("app.example.com")).unwrap();
        let route = app.route("/api/x").unwrap();
        let first: Vec<String> = (0..4).map(|_| route.order()[0].base.clone()).collect();
        assert_eq!(
            first,
            ["http://api1", "http://api2", "http://api1", "http://api2"]
        );
        route.upstreams.load()[0].trip(Duration::from_secs(60));
        for _ in 0..4 {
            assert_eq!(route.order()[0].base, "http://api2");
        }
    }

    #[test]
    fn host_parsing() {
        let req = |host: &str| {
            Request::builder()
                .uri("/")
                .header(header::HOST, host)
                .body(())
                .unwrap()
        };
        assert_eq!(
            request_host(&req("App.Example.com:8443")).unwrap(),
            "app.example.com"
        );
        assert_eq!(request_host(&req("[::1]:443")).unwrap(), "[::1]");
        let h2 = Request::builder()
            .uri("https://llm.example.com/v1/models")
            .body(())
            .unwrap();
        assert_eq!(request_host(&h2).unwrap(), "llm.example.com");
        // `request_host` must match `req.uri().host()` on authority with port/userinfo/IPv6.
        for (uri, want) in [
            (
                "https://user:pass@Tenant.Example.com:8443/v1",
                "tenant.example.com",
            ),
            ("https://[::1]:8443/v1", "[::1]"),
        ] {
            let r = Request::builder().uri(uri).body(()).unwrap();
            assert_eq!(request_host(&r).unwrap(), want, "{uri}");
            assert_eq!(
                r.uri().host().unwrap().to_ascii_lowercase(),
                request_host(&r).unwrap(),
                "{uri}"
            );
        }
    }

    #[test]
    fn without_sites_the_bare_core_serves_nothing() {
        // Products with an implicit site (wafi-gateway: the LLM API) get one
        // catch-all site; the bare core has none.
        let sites = Sites::from_config(&Config::default()).unwrap();
        assert!(sites.find(Some("anything")).is_none());
    }

    #[test]
    fn circuit_generation_prevents_stale_success_clearing_trip_and_limits_half_open() {
        let u = Upstream::new("http://u1");
        let stale_gen = u.circuit_generation();
        u.trip(Duration::from_millis(60));
        assert!(u.is_circuit_open());

        // Stale in-flight success from before the trip must NOT clear the open circuit.
        u.record_success(stale_gen, Some(100), 0);
        assert!(u.is_circuit_open());

        // Wait for open window to expire -> only 1 concurrent half-open probe allowed.
        std::thread::sleep(Duration::from_millis(75));
        let (probe_gen, guard) = u.try_begin_attempt().expect("first half-open probe");
        assert!(guard.is_some());
        assert!(
            !u.healthy(),
            "peer with active half-open probe stays out of general pool"
        );
        assert!(
            u.try_begin_attempt().is_none(),
            "second concurrent probe rejected"
        );

        u.record_success(probe_gen, Some(50), 0);
        drop(guard);
        assert!(u.healthy());
    }

    #[test]
    fn record_failure_resets_opposite_counter_on_interleaved_errors() {
        let u = Upstream::new("http://u1");
        let cfg = crate::config::Circuit {
            open_ms: 10_000,
            consecutive_failures: 2,
            consecutive_5xx: 2,
            max_ejection_percent: 100,
            slow_start_ms: 0,
        };
        let siblings = vec![u.clone()];
        assert!(!u.record_failure(&cfg, &siblings, false));
        assert_eq!(u.consecutive_failures(), 1);
        assert!(!u.record_failure(&cfg, &siblings, true));
        assert_eq!(u.consecutive_failures(), 0);
        assert_eq!(u.consecutive_5xx(), 1);
        assert!(!u.record_failure(&cfg, &siblings, false));
        assert_eq!(u.consecutive_5xx(), 0);
        assert_eq!(u.consecutive_failures(), 1);
        assert!(!u.is_circuit_open());
    }

    #[test]
    fn a_failed_half_open_probe_opens_the_circuit_again() {
        let u = Upstream::new("http://u1");
        let cfg = crate::config::Circuit {
            open_ms: 50,
            consecutive_failures: 3,
            consecutive_5xx: 3,
            max_ejection_percent: 100,
            slow_start_ms: 0,
        };
        let siblings = vec![u.clone()];
        for is_5xx in [false, true] {
            for _ in 0..2 {
                assert!(!u.record_failure(&cfg, &siblings, is_5xx));
            }
            assert!(u.record_failure(&cfg, &siblings, is_5xx));
            std::thread::sleep(std::time::Duration::from_millis(60));
            let (generation, probe) = u.try_begin_attempt().unwrap();
            assert!(probe.is_some() && !u.is_circuit_open());
            assert!(u.record_failure(&cfg, &siblings, is_5xx), "{is_5xx}");
            assert!(u.is_circuit_open(), "{is_5xx}");
            drop(probe);
            u.record_success(generation.wrapping_add(1), None, 0);
            std::thread::sleep(std::time::Duration::from_millis(60));
            // A successful probe closes it; the threshold counts again.
            let (generation, probe) = u.try_begin_attempt().unwrap();
            u.record_success(generation, None, 0);
            drop(probe);
            assert!(!u.record_failure(&cfg, &siblings, is_5xx));
            u.reset();
        }
    }

    #[test]
    fn path_case_insensitive_sites_route_every_case() {
        let site = |path_case| {
            let mut cfg = Config::default();
            cfg.sites.push(SiteConfig {
                name: "app".into(),
                hosts: vec!["app.example.com".into()],
                kind: SiteKind::proxy(),
                upstreams: vec!["http://root".into()],
                path_case,
                routes: vec![
                    SiteRoute {
                        path: "/admin/".into(),
                        upstreams: vec!["http://admin".into()],
                        strip_prefix: true,
                        ..SiteRoute::default()
                    },
                    SiteRoute {
                        path: "/api".into(),
                        upstreams: vec!["http://api".into()],
                        strip_prefix: true,
                        ..SiteRoute::default()
                    },
                ],
                ..SiteConfig::default()
            });
            Sites::from_config(&cfg)
                .unwrap()
                .find(Some("app.example.com"))
                .unwrap()
        };
        let (sensitive, insensitive) = (site(PathCase::Sensitive), site(PathCase::Insensitive));
        for (path, route, target) in [
            ("/Admin/x?q=1", "/admin/", "/x?q=1"),
            ("/ADMIN/x", "/admin/", "/x"),
            ("/aDmIn/x", "/admin/", "/x"),
            ("/%41dmin/x", "/admin/", "/x"),
            ("/%2541dmin/x", "/", "/%2541dmin/x"),
            ("/x/../ADMIN/x", "/admin/", "/x"),
            ("/ADMIN;a=1/x", "/admin/", "/x"),
            ("/API", "/api", "/"),
            ("/Api/users", "/api", "/users"),
            ("/APIx", "/", "/APIx"),
        ] {
            let r = insensitive.route(path).unwrap();
            assert_eq!(r.prefix, route, "{path}");
            assert_eq!(insensitive.scope_of(insensitive.resolve(path)), &r.scope);
            let (got, stripped) = r.upstream_target(path);
            if route != "/" {
                assert_eq!(got, target, "{path}");
                assert_eq!(stripped, Some(route.trim_end_matches('/')), "{path}");
            }
            // Where the upstreams compare case, another case is another path.
            if path.bytes().any(|b| b.is_ascii_uppercase()) && !path.contains("%41") {
                assert_eq!(sensitive.route(path).unwrap().prefix, "/", "{path}");
                assert_eq!(
                    sensitive.scope_of(sensitive.resolve(path)),
                    &ScopeKey::site("app")
                );
            }
        }
    }

    #[test]
    fn site_route_and_upstream_target_normalize_ambiguous_paths() {
        let mut cfg = Config::default();
        cfg.sites.push(SiteConfig {
            name: "app".into(),
            hosts: vec!["app.example.com".into()],
            kind: SiteKind::proxy(),
            routes: vec![
                SiteRoute {
                    path: "/admin".into(),
                    upstreams: vec!["http://admin".into()],
                    strip_prefix: true,
                    ..SiteRoute::default()
                },
                SiteRoute {
                    path: "/".into(),
                    upstreams: vec!["http://web".into()],
                    ..SiteRoute::default()
                },
            ],
            ..SiteConfig::default()
        });
        let sites = Sites::from_config(&cfg).unwrap();
        let app = sites.find(Some("app.example.com")).unwrap();

        // Encoded prefix, double slashes, dot-segments, and path-parameter traversal
        // must route to `/admin`, NOT fall through to `/`.
        for bypass in [
            "/%61dmin/users",
            "//admin/users",
            "/public/../admin/users",
            "/public/..;/admin/users",
            "/admin",
            "/admin/",
        ] {
            let r = app.route(bypass).expect("route");
            assert_eq!(
                r.prefix, "/admin",
                "bypass path `{bypass}` must match /admin"
            );
        }

        // Segment boundary: `/administrator` must NOT match `/admin`.
        let other = app.route("/administrator").expect("route");
        assert_eq!(other.prefix, "/");

        // `upstream_target` normalizes traversal and percent-encoded segments before
        // stripping prefix or joining to upstream base path.
        let admin_route = app.route("/admin").unwrap();
        assert_eq!(
            admin_route.upstream_target("/%61dmin/users?x=1").0,
            "/users?x=1"
        );

        // `/admin/../secret` normalizes to `/secret`, so it routes to `/` not `/admin`!
        let r2 = app.route("/admin/../secret").unwrap();
        assert_eq!(r2.prefix, "/");
        assert_eq!(r2.upstream_target("/admin/../secret").0, "/secret");

        let r3 = app.route("/admin/%2e%2e/secret").unwrap();
        assert_eq!(r3.prefix, "/");
        assert_eq!(r3.upstream_target("/admin/%2e%2e/secret").0, "/secret");

        // Clean paths with benign percent-encoding keep exact encoding.
        assert_eq!(
            admin_route.upstream_target("/admin/hello%20world?q=1").0,
            "/hello%20world?q=1"
        );
        // Encoded prefix + benign space keeps valid URI encoding after normalization.
        assert_eq!(
            admin_route.upstream_target("/%61dmin/hello%20world?q=1").0,
            "/hello%20world?q=1"
        );
    }
}
