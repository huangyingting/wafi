//! Credential stuffing and brute force on the declared logins
//! (`[account.detection]`, issue #67), counted per account (by the HMAC of its
//! user name), per address and per site, in Redis when `[security.redis]` is
//! set, else in bounded local maps.
//!
//! No account is ever locked: an attack on one is answered with a challenge
//! (browsers) or a short delay (other clients), and refusals only ever name an
//! address that has itself failed. An address that signed in to the account
//! before is left alone.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::ensure;
use serde::Deserialize;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderMap, Method, StatusCode, Uri, header};

use super::RequestContext;
use super::audit::SecurityEvent;
use super::logins::{Kind, LoginRequest, Outcome};
use super::shared::{Shared, attempt};
use crate::App;
use crate::mode::Mode;

/// Entries of each local map (counts, flags, distinct sets).
const MAX_ENTRIES: usize = 100_000;
/// Requests delayed at once; past it, a delay is skipped (never a refusal).
const MAX_DELAYED: usize = 4096;
/// The longest delay configurable.
const MAX_DELAY_MS: u64 = 10_000;

fn detect() -> Mode {
    Mode::Detect
}

/// `[account.detection]` of the policy.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct DetectionConfig {
    /// `detect` (default) records; `block` also challenges, delays and
    /// refuses; `off`.
    pub mode: Mode,
    /// The window failures are counted over.
    pub window_secs: u64,
    /// Failures of one account, from any address.
    pub username_failures: u64,
    /// Addresses that failed for one account.
    pub username_ips: u64,
    /// Accounts one address failed for.
    pub ip_usernames: u64,
    /// Failures of one address for one account before its attempts at it
    /// are refused.
    pub address_failures: u64,
    /// Failures of an address that tries many accounts before its attempts
    /// are refused.
    pub stuffing_failures: u64,
    /// How long an account, an address or a refusal stays so.
    pub protect_secs: u64,
    /// How long an address that signed in to an account is trusted for it.
    pub known_secs: u64,
    /// For clients that cannot solve a challenge.
    pub api: ApiAction,
    /// The first delay, doubled with each failure of the address.
    pub delay_ms: u64,
    pub max_delay_ms: u64,
    /// When a site's logins as a whole are under attack.
    pub login_mode: LoginModeConfig,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            mode: detect(),
            window_secs: 600,
            username_failures: 10,
            username_ips: 5,
            ip_usernames: 5,
            address_failures: 10,
            stuffing_failures: 50,
            protect_secs: 900,
            known_secs: 30 * 24 * 3600,
            api: ApiAction::Delay,
            delay_ms: 500,
            max_delay_ms: 5000,
            login_mode: LoginModeConfig::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApiAction {
    /// A growing delay, then the request is forwarded.
    #[default]
    Delay,
    /// As `delay` for a first attempt; an address that already failed for a
    /// protected account is refused.
    Block,
}

/// `login_mode`: every login of a site is challenged (or delayed) while
/// failures spike against their running average.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LoginModeConfig {
    /// Failures over attempts in the window.
    pub failure_ratio: f64,
    /// Attempts in the window at least.
    pub min_attempts: u64,
    /// Failures over their average per window.
    pub factor: f64,
    /// How long it lasts; 0: never enter it.
    pub for_secs: u64,
}

impl Default for LoginModeConfig {
    fn default() -> Self {
        Self {
            failure_ratio: 0.5,
            min_attempts: 200,
            factor: 5.0,
            for_secs: 900,
        }
    }
}

impl DetectionConfig {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1..=86_400).contains(&self.window_secs),
            "window_secs must be 1 to 86400"
        );
        ensure!(
            self.username_failures >= 2 && self.username_ips >= 2 && self.ip_usernames >= 2,
            "username_failures, username_ips and ip_usernames must be at least 2"
        );
        ensure!(
            self.address_failures >= 2 && self.stuffing_failures >= 2,
            "address_failures and stuffing_failures must be at least 2"
        );
        // Each is a set kept per account or address.
        ensure!(
            self.username_ips <= 10_000 && self.ip_usernames <= 10_000,
            "username_ips and ip_usernames must be at most 10000"
        );
        ensure!(
            (1..=7 * 86_400).contains(&self.protect_secs),
            "protect_secs must be 1 to 604800"
        );
        ensure!(
            (1..=365 * 86_400).contains(&self.known_secs),
            "known_secs must be 1 to 31536000"
        );
        ensure!(
            self.delay_ms <= self.max_delay_ms && self.max_delay_ms <= MAX_DELAY_MS,
            "delay_ms must not exceed max_delay_ms, at most {MAX_DELAY_MS}"
        );
        let m = &self.login_mode;
        ensure!(
            m.failure_ratio > 0.0 && m.failure_ratio <= 1.0,
            "login_mode.failure_ratio must be over 0 and at most 1"
        );
        ensure!(
            m.factor.is_finite() && m.factor >= 1.0 && m.min_attempts >= 1,
            "login_mode: factor and min_attempts must be at least 1"
        );
        ensure!(
            m.for_secs <= 7 * 86_400,
            "login_mode.for_secs at most 604800"
        );
        Ok(())
    }
}

/// What a login request meets.
#[derive(Clone, Copy, Debug, Default)]
struct Facts {
    site: bool,
    account: bool,
    stuffing: bool,
    refused: bool,
    known: bool,
    pair_failures: u64,
    address_failures: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Challenge,
    Delay(Duration),
    Refuse,
}

/// The disposition of one login request. Refusals name only an address that
/// has itself failed, so no one can lock another out of an account.
fn decide(c: &DetectionConfig, f: &Facts, browser: bool, cleared: bool) -> Verdict {
    let brute = f.refused || f.pair_failures >= c.address_failures;
    if f.known && !brute {
        return Verdict::Pass;
    }
    if brute || (f.stuffing && f.address_failures >= c.stuffing_failures) {
        return Verdict::Refuse;
    }
    if !(f.account || f.stuffing || f.site) || cleared {
        return Verdict::Pass;
    }
    if browser {
        return Verdict::Challenge;
    }
    if c.api == ApiAction::Block && f.pair_failures > 0 {
        return Verdict::Refuse;
    }
    let doubled = c.delay_ms.saturating_mul(1 << f.pair_failures.min(10));
    Verdict::Delay(Duration::from_millis(doubled.min(c.max_delay_ms)))
}

/// A site's failures per window against their running average (this
/// instance; the counts are shared).
#[derive(Default)]
struct SiteStats {
    window: u64,
    attempts: u64,
    failures: u64,
    average: f64,
    spiked: bool,
}

impl SiteStats {
    /// Take in the window's counts; whether it has just spiked.
    fn observe(&mut self, c: &LoginModeConfig, window: u64, attempts: u64, failures: u64) -> bool {
        if window != self.window {
            // A spike does not become the average it is compared with.
            if !self.spiked {
                self.average = 0.8 * self.average + 0.2 * self.failures as f64;
            }
            let idle = window.saturating_sub(self.window + 1).min(64) as i32;
            self.average *= 0.8f64.powi(idle);
            self.window = window;
            self.attempts = 0;
            self.failures = 0;
            self.spiked = false;
        }
        self.attempts = self.attempts.max(attempts);
        self.failures = self.failures.max(failures);
        let spike = self.attempts >= c.min_attempts
            && self.failures as f64 >= c.failure_ratio * self.attempts as f64
            && self.failures as f64 >= c.factor * self.average;
        let new = spike && !self.spiked;
        self.spiked |= spike;
        new
    }
}

struct Entry {
    until: u64,
    count: u64,
    value: String,
    members: HashSet<u64>,
}

/// Entries looked at to choose the one a full map drops.
const EVICTION_SAMPLE: usize = 32;

/// A bounded map of short-lived entries, and when it was last cleared out
/// for room.
#[derive(Default)]
struct Local {
    map: ShardedMap<String, Entry>,
    swept: AtomicU64,
    cursor: AtomicUsize,
}

impl Local {
    /// Change the live entry `key` (made anew, expiring at `until`, when
    /// there is none). A full map first drops the expired, then the single
    /// counts, then the entry expiring soonest of a few: a new key is always
    /// tracked.
    fn update<T>(
        &self,
        key: &str,
        now: u64,
        until: u64,
        change: impl FnOnce(&mut Entry) -> T,
    ) -> T {
        if !self.map.contains_key(key) && self.map.len() >= MAX_ENTRIES {
            self.make_room(now);
        }
        let fresh = || Entry {
            until,
            count: 0,
            value: String::new(),
            members: HashSet::new(),
        };
        let mut entry = self.map.entry(key.to_string()).or_insert_with(fresh);
        if entry.until <= now {
            *entry = fresh();
        }
        change(&mut entry)
    }

    fn make_room(&self, now: u64) {
        // A pass over the whole map once a second at most: a map full of
        // live entries must not cost every new key one.
        if self.swept.swap(now, Ordering::Relaxed) != now {
            self.map.retain(|_, e| e.until > now);
            if self.map.len() >= MAX_ENTRIES {
                self.map.retain(|_, e| e.count != 1);
            }
            if self.map.len() >= MAX_ENTRIES {
                tracing::warn!(
                    entries = MAX_ENTRIES,
                    "login detection state is full: the entries expiring soonest are dropped"
                );
            }
        }
        if self.map.len() >= MAX_ENTRIES {
            let mut soonest: Option<(String, u64)> = None;
            let cursor = self.cursor.fetch_add(1, Ordering::Relaxed);
            self.map.sample(cursor, EVICTION_SAMPLE, |key, e| {
                if soonest.as_ref().is_none_or(|(_, until)| e.until < *until) {
                    soonest = Some((key.clone(), e.until));
                }
            });
            if let Some((key, _)) = soonest {
                self.map.remove(&key);
            }
        }
    }

    fn read<T>(&self, key: &str, now: u64, read: impl FnOnce(&Entry) -> T) -> Option<T> {
        self.map
            .get(key)
            .filter(|e| e.until > now)
            .map(|e| read(&e))
    }

    fn remove(&self, key: &str) {
        self.map.remove(key);
    }

    fn sweep(&self, now: u64) {
        self.map.retain(|_, e| e.until > now);
    }
}

/// The counts and flags of login detection, kept across policy reloads.
pub struct Tracker {
    counts: Local,
    flags: Local,
    /// Where accounts signed in from: long-lived and many, so apart from the
    /// protective flags, which they would crowd out.
    known: Local,
    distinct: Local,
    sites: Mutex<HashMap<String, SiteStats>>,
    delayed: tokio::sync::Semaphore,
}

impl Default for Tracker {
    fn default() -> Self {
        Self {
            counts: Local::default(),
            flags: Local::default(),
            known: Local::default(),
            distinct: Local::default(),
            sites: Mutex::default(),
            delayed: tokio::sync::Semaphore::new(MAX_DELAYED),
        }
    }
}

/// The member a value counts as in a distinct set, the same on every
/// instance.
fn member(value: &str) -> u64 {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, value.as_bytes());
    u64::from_be_bytes(digest.as_ref()[..8].try_into().expect("8 bytes"))
}

/// Who a login attempt is from and for.
struct Who<'a> {
    site: &'a str,
    ip: IpAddr,
    user: Option<&'a str>,
}

impl Who<'_> {
    fn pair(&self) -> String {
        format!("{}:{}:{}", self.site, self.user.unwrap_or("-"), self.ip)
    }

    fn account(&self) -> String {
        format!("{}:{}", self.site, self.user.unwrap_or("-"))
    }

    fn address(&self) -> String {
        format!("{}:{}", self.site, self.ip)
    }
}

/// The request a detection is recorded with.
type Head<'a> = (&'a Method, &'a Uri, &'a HeaderMap);

impl Tracker {
    // ----- storage: Redis when configured, else (or when it fails) local

    fn flag_map(&self, key: &str) -> &Local {
        if key.starts_with("login:known:") {
            &self.known
        } else {
            &self.flags
        }
    }

    fn counter_key(kind: &str, key: &str, window: u64) -> String {
        format!("rl:login:{kind}:{key}:{window}")
    }

    /// Values and counts by their Redis suffix (the local maps use the same
    /// names), in one round trip.
    async fn values(&self, shared: Option<&Shared>, keys: &[String]) -> Vec<Option<String>> {
        if let Some(shared) = shared
            && let Some(values) = attempt(shared, "login read", shared.values(keys)).await
        {
            return values;
        }
        let now = super::state::now();
        keys.iter()
            .map(|k| {
                if k.starts_with("rl:") {
                    self.counts.read(k, now, |e| e.count.to_string())
                } else {
                    self.flag_map(k).read(k, now, |e| e.value.clone())
                }
            })
            .collect()
    }

    /// Count one event; the new count.
    async fn bump(&self, shared: Option<&Shared>, kind: &str, key: &str, window_secs: u64) -> u64 {
        let now = super::state::now();
        let window = now / window_secs;
        if let Some(shared) = shared {
            let name = format!("login:{kind}:{key}");
            if let Some(n) = attempt(
                shared,
                "login count",
                shared.hit(&name, window, window_secs),
            )
            .await
            {
                return n;
            }
        }
        let name = Self::counter_key(kind, key, window);
        self.counts
            .update(&name, now, (window + 1) * window_secs, |e| {
                e.count += 1;
                e.count
            })
    }

    /// Count a member of a set; how many distinct the window has (the local
    /// set stops just past `limit`).
    async fn distinct(
        &self,
        shared: Option<&Shared>,
        key: &str,
        value: u64,
        window_secs: u64,
        limit: u64,
    ) -> u64 {
        let now = super::state::now();
        let window = now / window_secs;
        let name = format!("login:distinct:{key}:{window}");
        if let Some(shared) = shared
            && let Some(n) = attempt(
                shared,
                "login distinct",
                shared.bola_add(&name, value, window_secs),
            )
            .await
        {
            return n;
        }
        self.distinct
            .update(&name, now, (window + 1) * window_secs, |e| {
                if e.members.len() as u64 <= limit {
                    e.members.insert(value);
                }
                e.count = e.members.len() as u64;
                e.count
            })
    }

    /// Set a value for `ttl` seconds; whether none was set. `keep`: an
    /// existing one is left as it is.
    async fn set(
        &self,
        shared: Option<&Shared>,
        key: &str,
        value: &str,
        ttl: u64,
        keep: bool,
    ) -> bool {
        if let Some(shared) = shared
            && let Some(new) = attempt(
                shared,
                "login flag",
                shared.put_value(key, value, ttl, keep),
            )
            .await
        {
            return new;
        }
        let now = super::state::now();
        self.flag_map(key).update(key, now, now + ttl, |e| {
            let new = e.count == 0;
            if new || !keep {
                e.count = 2;
                e.until = now + ttl;
                e.value = value.to_string();
            }
            new
        })
    }

    async fn forget(&self, shared: Option<&Shared>, keys: &[String]) {
        if let Some(shared) = shared {
            attempt(shared, "login forget", shared.forget(keys)).await;
        }
        for key in keys {
            self.flag_map(key).remove(key);
            self.counts.remove(key);
        }
    }

    // ----- the request

    /// Before a login is forwarded: `Some` answers it instead (a challenge
    /// or a refusal); a delay is waited here.
    #[cold]
    #[inline(never)]
    pub(crate) async fn guard(
        &self,
        app: &App,
        c: &DetectionConfig,
        site: &str,
        login: &LoginRequest,
        ctx: &RequestContext,
        (method, uri, headers): Head<'_>,
    ) -> Option<Response> {
        if login.kind() == Kind::Signup {
            return None;
        }
        let shared = app.security.state.shared.as_deref();
        let who = Who {
            site,
            ip: super::ipset::client_key(ctx.ip),
            user: login.user_hmac(),
        };
        let window = super::state::now() / c.window_secs;
        let mut keys = vec![
            format!("login:mode:{site}"),
            format!("login:stuffing:{}", who.address()),
            Self::counter_key("address", &who.address(), window),
        ];
        if who.user.is_some() {
            keys.extend([
                format!("login:account:{}", who.account()),
                format!("login:refused:{}", who.pair()),
                format!("login:known:{}", who.pair()),
                Self::counter_key("pair", &who.pair(), window),
            ]);
        }
        let values = self.values(shared, &keys).await;
        let set = |i: usize| values.get(i).is_some_and(Option::is_some);
        let count = |i: usize| {
            values
                .get(i)
                .and_then(|v| v.as_deref())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        let facts = Facts {
            site: set(0),
            stuffing: set(1),
            address_failures: count(2),
            account: set(3),
            refused: set(4),
            known: set(5),
            pair_failures: count(6),
        };
        let mut verdict = decide(
            c,
            &facts,
            super::is_browser_navigation(headers),
            super::logins::cleared(app, ctx, headers),
        );
        // Counted before the answer (a success takes it back), so that
        // guesses sent at once are held too.
        if who.user.is_some()
            && !facts.known
            && matches!(verdict, Verdict::Pass | Verdict::Delay(_))
            && self.bump(shared, "tries", &who.pair(), c.window_secs).await
                > c.address_failures.saturating_mul(2)
        {
            verdict = Verdict::Refuse;
        }
        let action = match verdict {
            Verdict::Pass => return None,
            Verdict::Challenge => "challenge",
            Verdict::Delay(_) => "delay",
            Verdict::Refuse => "refuse",
        };
        let enforced = c.mode == Mode::Block;
        app.metrics
            .login_actions
            .with_label_values(&[site, action, if enforced { "yes" } else { "no" }])
            .inc();
        if !enforced {
            return None;
        }
        match verdict {
            Verdict::Pass => None,
            Verdict::Challenge => Some(crate::edge_guard::challenge_response(
                app,
                ctx,
                (method, uri, headers),
                "login_detection",
                None,
            )),
            Verdict::Delay(delay) => {
                if let Ok(_slot) = self.delayed.try_acquire() {
                    tokio::time::sleep(delay).await;
                }
                None
            }
            Verdict::Refuse => {
                let detail = format!("user={}", who.user.unwrap_or("-"));
                let event = SecurityEvent::new(
                    ctx,
                    method.as_str(),
                    uri,
                    headers,
                    "block",
                    "login_detection",
                    429,
                )
                .rule("login.refused")
                .detail(detail);
                app.security.audit.record(event);
                Some(
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [
                            (header::CONTENT_TYPE, "text/plain; charset=utf-8".into()),
                            (header::CACHE_CONTROL, "no-store".into()),
                            (header::RETRY_AFTER, c.protect_secs.to_string()),
                        ],
                        "Too many failed sign-in attempts from this address. Try again later.\n",
                    )
                        .into_response(),
                )
            }
        }
    }

    // ----- the answer

    /// The application answered a login: count it and judge what it shows.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn answered(
        &self,
        app: &App,
        c: &DetectionConfig,
        site: &str,
        login: &LoginRequest,
        outcome: Outcome,
        ctx: &RequestContext,
        head: Head<'_>,
    ) {
        if login.kind() == Kind::Signup {
            return;
        }
        let shared = app.security.state.shared.as_deref();
        let who = Who {
            site,
            ip: super::ipset::client_key(ctx.ip),
            user: login.user_hmac(),
        };
        if outcome == Outcome::Unknown {
            // Not seen to fail: not held against the address.
            let window = super::state::now() / c.window_secs;
            let tries = Self::counter_key("tries", &who.pair(), window);
            self.forget(shared, &[tries]).await;
            return;
        }
        let failed = outcome == Outcome::Failure;
        if failed {
            self.failed(app, c, &who, ctx, head).await;
        } else if who.user.is_some() {
            self.succeeded(app, c, &who, ctx, head).await;
        }
        if c.login_mode.for_secs == 0 {
            return;
        }
        let window = super::state::now() / c.window_secs;
        let attempts = self.bump(shared, "attempts", site, c.window_secs).await;
        let failures = if failed {
            self.bump(shared, "failures", site, c.window_secs).await
        } else {
            0
        };
        let spike = self
            .sites
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(site.to_string())
            .or_default()
            .observe(&c.login_mode, window, attempts, failures);
        if spike {
            let until = super::state::now() + c.login_mode.for_secs;
            let key = format!("login:mode:{site}");
            let value = format!("auto:{until}");
            if self
                .set(shared, &key, &value, c.login_mode.for_secs, true)
                .await
            {
                self.record(app, c, site, "login_mode", None, ctx, head);
            }
        }
    }

    async fn failed(
        &self,
        app: &App,
        c: &DetectionConfig,
        who: &Who<'_>,
        ctx: &RequestContext,
        head: Head<'_>,
    ) {
        let shared = app.security.state.shared.as_deref();
        let window = c.window_secs;
        self.bump(shared, "address", &who.address(), window).await;
        let Some(user) = who.user else {
            return;
        };
        let pair = self.bump(shared, "pair", &who.pair(), window).await;
        let failures = self.bump(shared, "account", &who.account(), window).await;
        let addresses = self
            .distinct(
                shared,
                &format!("addresses:{}", who.account()),
                member(&who.ip.to_string()),
                window,
                c.username_ips,
            )
            .await;
        let accounts = self
            .distinct(
                shared,
                &format!("accounts:{}", who.address()),
                member(user),
                window,
                c.ip_usernames,
            )
            .await;
        let mut signals = Vec::new();
        if failures >= c.username_failures {
            signals.push(("username_targeted", "account:username_targeted"));
        }
        if addresses >= c.username_ips {
            signals.push(("distributed_bruteforce", "account:distributed_bruteforce"));
        }
        if !signals.is_empty() {
            let key = format!("login:account:{}", who.account());
            self.set(shared, &key, "1", c.protect_secs, false).await;
        }
        if accounts >= c.ip_usernames {
            let key = format!("login:stuffing:{}", who.address());
            self.set(shared, &key, "1", c.protect_secs, false).await;
            signals.push(("stuffing", "account:stuffing"));
        }
        if pair >= c.address_failures {
            let key = format!("login:refused:{}", who.pair());
            if self.set(shared, &key, "1", c.protect_secs, false).await {
                self.record(app, c, who.site, "address_bruteforce", who.user, ctx, head);
            }
        }
        for (detection, signal) in signals {
            let subject = if detection == "stuffing" {
                who.address()
            } else {
                who.account()
            };
            let seen = format!("login:seen:{detection}:{subject}");
            if self.set(shared, &seen, "1", c.protect_secs, true).await {
                self.record(app, c, who.site, detection, who.user, ctx, head);
            }
            // Reputation acts on its ladder, so only where blocking.
            if c.mode == Mode::Block {
                app.security.signal(ctx.ip, signal).await;
            }
        }
    }

    async fn succeeded(
        &self,
        app: &App,
        c: &DetectionConfig,
        who: &Who<'_>,
        ctx: &RequestContext,
        head: Head<'_>,
    ) {
        let shared = app.security.state.shared.as_deref();
        let window = super::state::now() / c.window_secs;
        let known = format!("login:known:{}", who.pair());
        let values = self
            .values(
                shared,
                &[
                    known.clone(),
                    format!("login:account:{}", who.account()),
                    Self::counter_key("account", &who.account(), window),
                ],
            )
            .await;
        let failures: u64 = values[2]
            .as_deref()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        // After failures for this account, from an address it has not signed
        // in from: perhaps guessed. Recorded, never penalised.
        if values[0].is_none()
            && (values[1].is_some() || failures >= (c.username_failures / 2).max(3))
        {
            self.record(app, c, who.site, "suspicious_success", who.user, ctx, head);
        }
        self.set(shared, &known, "1", c.known_secs, false).await;
        self.forget(
            shared,
            &[
                format!("login:refused:{}", who.pair()),
                Self::counter_key("pair", &who.pair(), window),
                Self::counter_key("tries", &who.pair(), window),
            ],
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        app: &App,
        c: &DetectionConfig,
        site: &str,
        detection: &str,
        user: Option<&str>,
        ctx: &RequestContext,
        (method, uri, headers): Head<'_>,
    ) {
        app.metrics
            .login_detections
            .with_label_values(&[site, detection])
            .inc();
        tracing::warn!(site, detection, "login attack detected");
        let action = if c.mode == Mode::Block {
            "log"
        } else {
            "detect"
        };
        let event = SecurityEvent::new(
            ctx,
            method.as_str(),
            uri,
            headers,
            action,
            "login_detection",
            0,
        )
        .rule(format!("login.{detection}"))
        .detail(format!("user={}", user.unwrap_or("-")));
        app.security.audit.record(event);
    }

    // ----- login protection mode, for the operator

    /// Each site of `sites` and, while it is in login protection mode, how
    /// it got there and until when.
    pub(crate) async fn status(&self, shared: Option<&Shared>, sites: &[&str]) -> Value {
        let keys: Vec<String> = sites.iter().map(|s| format!("login:mode:{s}")).collect();
        let values = if keys.is_empty() {
            Vec::new()
        } else {
            self.values(shared, &keys).await
        };
        let sites: Vec<Value> = sites
            .iter()
            .zip(values)
            .map(|(site, value)| {
                let mode = value.as_deref().and_then(|v| v.split_once(':'));
                json!({
                    "site": *site,
                    "active": value.is_some(),
                    "by": mode.map(|(by, _)| by.to_string()),
                    "until": mode.and_then(|(_, until)| until.parse::<u64>().ok()),
                })
            })
            .collect();
        json!({ "sites": sites })
    }

    /// Put `site` in login protection mode for `secs`, or take it out
    /// (`None`).
    pub(crate) async fn set_mode(&self, shared: Option<&Shared>, site: &str, secs: Option<u64>) {
        let key = format!("login:mode:{site}");
        match secs {
            Some(secs) => {
                let value = format!("manual:{}", super::state::now() + secs);
                self.set(shared, &key, &value, secs, false).await;
            }
            None => self.forget(shared, &[key]).await,
        }
    }

    pub(crate) fn sweep(&self, now: u64) {
        self.counts.sweep(now);
        self.flags.sweep(now);
        self.known.sweep(now);
        self.distinct.sweep(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DetectionConfig {
        DetectionConfig {
            mode: Mode::Block,
            ..DetectionConfig::default()
        }
    }

    #[test]
    fn an_attack_on_an_account_never_refuses_another_address() {
        let c = config();
        // The account is under attack and the victim comes from a new
        // address: a challenge or a delay, never a refusal.
        for (site, stuffing) in [(false, false), (true, false), (false, true)] {
            let victim = Facts {
                site,
                stuffing,
                account: true,
                ..Facts::default()
            };
            assert_eq!(decide(&c, &victim, true, false), Verdict::Challenge);
            assert_eq!(
                decide(&c, &victim, false, false),
                Verdict::Delay(Duration::from_millis(500))
            );
            assert_eq!(decide(&c, &victim, true, true), Verdict::Pass);
        }
        // Where the victim signed in before: nothing at all.
        let known = Facts {
            account: true,
            site: true,
            stuffing: true,
            address_failures: 10_000,
            known: true,
            ..Facts::default()
        };
        assert_eq!(decide(&c, &known, true, false), Verdict::Pass);
        // With `api = "block"`, still not before an address has failed.
        let block = DetectionConfig {
            api: ApiAction::Block,
            ..config()
        };
        let victim = Facts {
            account: true,
            ..Facts::default()
        };
        assert!(matches!(
            decide(&block, &victim, false, false),
            Verdict::Delay(_)
        ));
        let failed = Facts {
            pair_failures: 1,
            ..victim
        };
        assert_eq!(decide(&block, &failed, false, false), Verdict::Refuse);
    }

    #[test]
    fn attacking_addresses_are_slowed_then_refused() {
        let c = config();
        let quiet = Facts::default();
        assert_eq!(decide(&c, &quiet, true, false), Verdict::Pass);
        let failed = Facts {
            account: true,
            pair_failures: 3,
            ..quiet
        };
        assert_eq!(
            decide(&c, &failed, false, false),
            Verdict::Delay(Duration::from_millis(4000))
        );
        let many = Facts {
            pair_failures: 9,
            ..failed
        };
        assert_eq!(
            decide(&c, &many, false, false),
            Verdict::Delay(Duration::from_millis(5000))
        );
        // Ten failures at one account: refused, clearance or not, and even
        // where the address once signed in.
        for known in [false, true] {
            let brute = Facts {
                pair_failures: 10,
                known,
                ..quiet
            };
            assert_eq!(decide(&c, &brute, true, true), Verdict::Refuse);
        }
        let stuffer = Facts {
            stuffing: true,
            address_failures: 50,
            ..quiet
        };
        assert_eq!(decide(&c, &stuffer, true, true), Verdict::Refuse);
    }

    #[test]
    fn a_spike_over_the_average_is_seen_once() {
        let c = LoginModeConfig {
            min_attempts: 10,
            ..LoginModeConfig::default()
        };
        let mut stats = SiteStats::default();
        // Ordinary windows: 2 failures in 20.
        for window in 1..20 {
            assert!(!stats.observe(&c, window, 20, 2), "window {window}");
        }
        // Enough failures but under five times the average.
        assert!(!stats.observe(&c, 20, 12, 9));
        // A spike, reported once.
        assert!(stats.observe(&c, 21, 100, 80));
        assert!(!stats.observe(&c, 21, 120, 90));
        // It does not raise the average: the next window spikes again.
        assert!(stats.observe(&c, 22, 100, 80));
        // Few attempts never spike.
        assert!(!SiteStats::default().observe(&c, 1, 9, 9));
    }

    #[tokio::test]
    async fn flags_are_still_stored_when_the_maps_are_full() {
        let tracker = Tracker::default();
        let month = 30 * 24 * 3600;
        for i in 0..MAX_ENTRIES {
            tracker
                .set(None, &format!("login:known:{i}"), "1", month, false)
                .await;
        }
        for key in ["login:account:a", "login:known:new"] {
            assert!(tracker.set(None, key, "1", 900, false).await);
            let stored = tracker.values(None, &[key.to_string()]).await;
            assert!(stored[0].is_some(), "{key}");
        }
        // Full of protective flags: the oldest make room.
        for i in 0..MAX_ENTRIES {
            tracker
                .set(None, &format!("login:refused:{i}"), "1", 900, false)
                .await;
        }
        tracker.set(None, "login:stuffing:s", "1", 900, false).await;
        let stored = tracker
            .values(None, &["login:stuffing:s".to_string()])
            .await;
        assert!(stored[0].is_some());
    }

    #[test]
    fn local_maps_are_bounded() {
        let map = Local::default();
        for i in 0..MAX_ENTRIES + 10 {
            map.update(&format!("k{i}"), 100, 200, |e| {
                e.count += 1;
            });
        }
        assert!(map.map.len() <= MAX_ENTRIES);
        map.sweep(300);
        assert!(map.map.is_empty());
    }

    #[test]
    fn settings_are_checked() {
        let parse = |toml: &str| {
            toml::from_str::<DetectionConfig>(toml)
                .map_err(anyhow::Error::from)
                .and_then(|c| c.validate().map(|()| c))
        };
        assert_eq!(parse("").unwrap().mode, Mode::Detect);
        let c = parse("mode = \"block\"\napi = \"block\"\nlogin_mode = { for_secs = 60 }").unwrap();
        assert_eq!((c.api, c.login_mode.for_secs), (ApiAction::Block, 60));
        assert_eq!(c.login_mode.min_attempts, 200);
        for bad in [
            "window_secs = 0",
            "username_failures = 1",
            "delay_ms = 6000",
            "max_delay_ms = 60000",
            "login_mode = { failure_ratio = 0.0 }",
            "login_mode = { factor = 0.5 }",
            "lock_secs = 60",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
