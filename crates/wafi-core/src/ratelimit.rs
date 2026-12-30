//! Token buckets and the per-address request budget checked before
//! authentication.

use std::net::IpAddr;
use std::time::Instant;

use wafi_common::sharded::ShardedMap;

use crate::security::ipset::client_key;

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
    per_minute: f64,
    buckets: ShardedMap<IpAddr, Bucket>,
}

impl IpRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute: per_minute as f64,
            buckets: ShardedMap::new(),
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
        if self.per_minute == 0.0 {
            return Ok(());
        }
        let cost = 1.0 / factor.clamp(0.01, 1.0);
        let now = Instant::now();
        let mut bucket = self
            .buckets
            .entry(client_key(ip))
            .or_insert_with(|| Bucket::new(self.per_minute, now));
        bucket.refill(now);
        if bucket.balance >= cost {
            bucket.balance -= cost;
            Ok(())
        } else {
            Err(((cost - bucket.balance) * 60.0 / self.per_minute.max(1.0))
                .ceil()
                .max(1.0) as u64)
        }
    }

    /// Give back one request [`check`](Self::check) took, for a request
    /// that goes on to be checked again (the edge guard's fast path handing
    /// it to the full guard), so that it is counted once.
    pub fn refund(&self, ip: IpAddr) {
        if let Some(mut bucket) = self.buckets.get_mut(&client_key(ip)) {
            bucket.balance = (bucket.balance + 1.0).min(bucket.capacity);
        }
    }

    /// Forget addresses whose budget is full again.
    pub fn sweep(&self) {
        let now = Instant::now();
        self.buckets.retain(|_, b| {
            b.refill(now);
            b.balance < b.capacity
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
