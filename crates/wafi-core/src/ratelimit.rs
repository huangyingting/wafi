//! Token buckets: rule rate limits, the per-address request budget checked
//! before authentication, connection and datagram rates, and the LLM keys'
//! budgets.
//!
//! The request limits are a token bucket kept as one number (GCRA), in a
//! table of bounded size ([`Buckets`]).

use std::borrow::Borrow;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use wafi_common::cache::Cache;

use crate::security::ipset::client_key;

/// Keys a table of limits keeps by default: beyond that the least used go,
/// and start with a full bucket when they return.
pub const MAX_KEYS: u64 = 500_000;

const SECOND_NS: u64 = 1_000_000_000;

/// What a limit allows: `requests` per `window_secs` on average, and at most
/// `burst` at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    pub requests: u64,
    pub window_secs: u64,
    pub burst: u64,
}

impl Rate {
    /// `requests` per `window_secs`, all of which may come at once.
    pub fn new(requests: u64, window_secs: u64) -> Self {
        Self {
            requests,
            window_secs,
            burst: requests,
        }
    }

    /// Nanoseconds a request takes to come back to the bucket.
    pub(crate) fn interval_ns(&self) -> u64 {
        let window = u128::from(self.window_secs.max(1)) * u128::from(SECOND_NS);
        u64::try_from(window.div_ceil(u128::from(self.requests.max(1)))).unwrap_or(u64::MAX)
    }

    /// Nanoseconds' worth of requests the bucket holds.
    pub(crate) fn tolerance_ns(&self) -> u64 {
        self.interval_ns().saturating_mul(self.burst.max(1))
    }
}

/// Nanoseconds since the first call: the buckets' clock.
pub(crate) fn clock() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    u64::try_from(START.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// GCRA: `tat` is when the bucket is full again (on [`clock`]). Takes a
/// request worth `cost` nanoseconds from a bucket holding `tolerance`
/// nanoseconds' worth: or, if it has not that much, the nanoseconds until it
/// does. A refused request takes nothing.
fn gcra(tat: &AtomicU64, now: u64, cost: u64, tolerance: u64) -> Result<(), u64> {
    let mut seen = tat.load(Ordering::Relaxed);
    loop {
        let new = seen.max(now).saturating_add(cost);
        let wait = new.saturating_sub(now.saturating_add(tolerance));
        if wait > 0 {
            return Err(wait);
        }
        match tat.compare_exchange_weak(seen, new, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(()),
            Err(actual) => seen = actual,
        }
    }
}

/// Token buckets by key, at most [`MAX_KEYS`] (or as set) of them: when
/// full, the keys used least go first (S3-FIFO), so a flood of new keys
/// does not push out the ones being limited.
pub struct Buckets<K> {
    map: Cache<K, Arc<AtomicU64>>,
    /// Evictions already reported by [`take_evictions`](Self::take_evictions).
    reported: AtomicU64,
}

impl<K: Hash + Eq + Clone> Buckets<K> {
    pub fn new(max_keys: u64) -> Self {
        Self {
            map: Cache::new(max_keys),
            reported: AtomicU64::new(0),
        }
    }

    /// Takes a request worth `cost` nanoseconds from `key`'s bucket, which
    /// holds `tolerance` nanoseconds' worth; or the nanoseconds to wait.
    pub(crate) fn take<Q>(&self, key: &Q, cost: u64, tolerance: u64) -> Result<(), u64>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        self.take_at(key, clock(), cost, tolerance)
    }

    pub(crate) fn take_at<Q>(&self, key: &Q, now: u64, cost: u64, tolerance: u64) -> Result<(), u64>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let tat = self.map.get(key).unwrap_or_else(|| {
            self.map
                .get_or_insert_with(key.to_owned(), 1, Default::default)
        });
        gcra(&tat, now, cost, tolerance)
    }

    /// Gives back `cost` nanoseconds' worth to `key`'s bucket.
    pub(crate) fn refund<Q>(&self, key: &Q, cost: u64)
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if let Some(tat) = self.map.get(key) {
            let _ = tat.try_update(Ordering::Relaxed, Ordering::Relaxed, |t| {
                Some(t.saturating_sub(cost))
            });
        }
    }

    /// Forgets the keys whose bucket is full again.
    pub fn sweep(&self) {
        let now = clock();
        self.map.retain(|_, tat| tat.load(Ordering::Relaxed) > now);
    }

    pub fn set_max_keys(&self, max_keys: u64) {
        self.map.set_capacity(max_keys);
    }

    /// Keys dropped to make room since the last call.
    pub fn take_evictions(&self) -> u64 {
        let total = self.map.evictions();
        total.saturating_sub(self.reported.swap(total, Ordering::Relaxed))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Token bucket refilled continuously at `capacity` units per minute. The
/// balance may go negative so post-paid usage (actual tokens) is enforced on
/// later requests.
#[derive(Debug)]
pub struct Bucket {
    pub capacity: f64,
    pub balance: f64,
    pub updated: Instant,
}

impl Bucket {
    pub fn new(capacity: f64, now: Instant) -> Self {
        Self {
            capacity,
            balance: capacity,
            updated: now,
        }
    }

    pub fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.balance = (self.balance + elapsed * self.capacity / 60.0).min(self.capacity);
        self.updated = now;
    }

    /// Seconds until the balance becomes positive again.
    pub fn wait_secs(&self) -> u64 {
        if self.balance > 0.0 || self.capacity <= 0.0 {
            return 0;
        }
        ((1.0 - self.balance) * 60.0 / self.capacity)
            .ceil()
            .max(1.0) as u64
    }
}

/// Pre-authentication request budget per client IP.
pub struct IpRateLimiter {
    rate: Rate,
    buckets: Buckets<IpAddr>,
}

impl IpRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self::with_max_keys(per_minute, MAX_KEYS)
    }

    fn with_max_keys(per_minute: u32, max_keys: u64) -> Self {
        Self {
            rate: Rate::new(u64::from(per_minute), 60),
            buckets: Buckets::new(max_keys),
        }
    }

    /// Take one request; on refusal returns seconds until one is available.
    pub fn check(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_scaled(ip, 1.0)
    }

    /// [`check`](Self::check) with the budget multiplied by `factor` (0-1]:
    /// each request costs `1 / factor`.
    pub fn check_scaled(&self, ip: IpAddr, factor: f64) -> Result<(), u64> {
        // 0: no per-IP budget.
        if self.rate.requests == 0 {
            return Ok(());
        }
        let cost = (self.rate.interval_ns() as f64 / factor.clamp(0.01, 1.0)) as u64;
        self.buckets
            .take(&client_key(ip), cost, self.rate.tolerance_ns())
            .map_err(|wait| wait.div_ceil(SECOND_NS).max(1))
    }

    /// Give back one request [`check`](Self::check) took, for a request
    /// that goes on to be checked again (the edge guard's fast path handing
    /// it to the full guard), so that it is counted once.
    pub fn refund(&self, ip: IpAddr) {
        if self.rate.requests != 0 {
            self.buckets
                .refund(&client_key(ip), self.rate.interval_ns());
        }
    }

    /// Forget addresses whose budget is full again.
    pub fn sweep(&self) {
        self.buckets.sweep();
    }

    /// Addresses dropped to make room since the last call.
    pub fn take_evictions(&self) -> u64 {
        self.buckets.take_evictions()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_of_keys_stays_within_the_table() {
        let buckets = Buckets::<u64>::new(1000);
        wafi_common::work::assert_bounded(
            "rate limit buckets",
            1000,
            |i| {
                let _ = buckets.take(&i, 1, 1);
            },
            || buckets.len(),
        );
    }

    #[test]
    fn per_ip_budget() {
        let limiter = IpRateLimiter::new(2);
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(a).unwrap_err() >= 1);
        assert!(limiter.check("198.51.100.2".parse().unwrap()).is_ok());
    }

    /// 0 is no budget, not a budget of nothing (it refused every request).
    #[test]
    fn zero_is_unlimited() {
        let limiter = IpRateLimiter::new(0);
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        for _ in 0..1000 {
            assert!(limiter.check(a).is_ok());
        }
    }

    const MINUTE: u64 = 60 * SECOND_NS;

    fn take(b: &Buckets<String>, rate: Rate, at: u64) -> bool {
        b.take_at("k", at, rate.interval_ns(), rate.tolerance_ns())
            .is_ok()
    }

    /// Fixed windows let `requests` through just before a window ends and as
    /// many again just after; a bucket lets the second lot through only as it
    /// refills.
    #[test]
    fn no_second_burst_at_a_window_edge() {
        let buckets = Buckets::new(16);
        let rate = Rate::new(100, 60);
        let t = MINUTE - SECOND_NS;
        let first = (0..200).filter(|_| take(&buckets, rate, t)).count();
        assert_eq!(first, 100);
        let second = (0..200)
            .filter(|_| take(&buckets, rate, t + SECOND_NS))
            .count();
        assert_eq!(second, 1, "one second refills 100/60 requests");
        // A whole window later the bucket is full again, never fuller.
        let later = (0..200)
            .filter(|_| take(&buckets, rate, 10 * MINUTE))
            .count();
        assert_eq!(later, 100);
    }

    #[test]
    fn burst_is_what_comes_at_once() {
        let buckets = Buckets::new(16);
        let paced = Rate {
            requests: 60,
            window_secs: 60,
            burst: 1,
        };
        assert!(take(&buckets, paced, 0));
        assert!(!take(&buckets, paced, 0));
        assert!(!take(&buckets, paced, SECOND_NS - 1));
        assert!(take(&buckets, paced, SECOND_NS));

        let buckets = Buckets::new(16);
        let spiky = Rate {
            requests: 1,
            window_secs: 60,
            burst: 5,
        };
        assert_eq!((0..9).filter(|_| take(&buckets, spiky, 0)).count(), 5);
        assert!(take(&buckets, spiky, MINUTE));
        assert!(!take(&buckets, spiky, MINUTE));
    }

    #[test]
    fn a_refused_request_takes_nothing_and_says_how_long() {
        let buckets = Buckets::<String>::new(16);
        let rate = Rate::new(2, 60);
        assert!(take(&buckets, rate, 0) && take(&buckets, rate, 0));
        for _ in 0..10 {
            assert_eq!(
                buckets.take_at("k", 0, rate.interval_ns(), rate.tolerance_ns()),
                Err(30 * SECOND_NS)
            );
        }
        assert!(take(&buckets, rate, 30 * SECOND_NS));
    }

    /// Extreme settings saturate rather than overflow or refuse everything.
    #[test]
    fn extreme_rates() {
        let buckets = Buckets::new(16);
        let huge = Rate {
            requests: 1,
            window_secs: u64::MAX,
            burst: u64::MAX,
        };
        assert!(take(&buckets, huge, 0) && take(&buckets, huge, 0));
        let fast = Rate::new(u64::MAX, 1);
        assert!(fast.interval_ns() >= 1);
    }

    /// The table stays within its bound under a flood of new keys, and the
    /// key being limited stays in it.
    #[test]
    fn a_flood_of_keys_is_bounded_and_keeps_the_limited_one() {
        // The smallest bound the policy accepts.
        let buckets: Buckets<String> = Buckets::new(65_536);
        let rate = Rate::new(1, 3600);
        assert!(take(&buckets, rate, 0));
        assert!(!take(&buckets, rate, 0));
        for i in 0..200_000 {
            let key = format!("flood{i}");
            assert!(
                buckets
                    .take_at(key.as_str(), 0, rate.interval_ns(), rate.tolerance_ns())
                    .is_ok()
            );
            if i % 100 == 0 {
                assert!(!take(&buckets, rate, 0), "evicted after {i} keys");
            }
        }
        assert!(buckets.len() <= 65_536, "{}", buckets.len());
        let evicted = buckets.take_evictions();
        assert!(evicted >= 134_000, "{evicted}");
        assert_eq!(buckets.take_evictions(), 0);
    }

    #[test]
    fn scaled_budgets_cost_more() {
        let limiter = IpRateLimiter::new(10);
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(
            (0..20)
                .filter(|_| limiter.check_scaled(a, 0.5).is_ok())
                .count(),
            5
        );
    }

    #[test]
    fn a_refunded_request_is_not_counted() {
        let limiter = IpRateLimiter::new(2);
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(limiter.check(a).is_ok());
        limiter.refund(a);
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(a).is_err());
        // Never above the budget.
        limiter.refund(a);
        limiter.refund(a);
        limiter.refund(a);
        assert!(limiter.check(a).is_ok() && limiter.check(a).is_ok());
        assert!(limiter.check(a).is_err());
    }

    #[test]
    fn ipv6_clients_are_limited_by_their_64() {
        let limiter = IpRateLimiter::new(2);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(limiter.check(a).is_ok() && limiter.check(b).is_ok());
        assert!(limiter.check(a).is_err(), "the /64 shares one budget");
        assert!(limiter.check(other).is_ok());
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(crate::security::ipset::client_key(v4), v4);
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(crate::security::ipset::client_key(mapped), v4);
    }
}
